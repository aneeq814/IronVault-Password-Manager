use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    decrypt_aead, derive_master_key, encrypt_aead, sha256_bytes, KdfParams, SecretKey256,
};

pub const PIN_FILE_MAGIC: &str = "IRONVAULT_PIN_V1";
pub const DEFAULT_PIN_MAX_ATTEMPTS: u32 = 5;
pub const MIN_PIN_LEN: usize = 4;
pub const MAX_PIN_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum PinError {
    #[error("PIN must be between 4 and 32 characters")]
    InvalidPinLength,
    #[error("PIN Quick-Unlock is not enabled for this vault")]
    NotEnabled,
    #[error("PIN Quick-Unlock requires Master Password unlock on a fresh app launch")]
    MasterPasswordRequiredOnLaunch,
    #[error("Invalid PIN ({remaining} attempt(s) remaining before PIN is permanently wiped)")]
    WrongPin { remaining: u32 },
    #[error("Too many wrong PIN attempts — PIN Quick-Unlock has been permanently wiped. Unlock with your Master Password.")]
    AutoWipedAfterMaxAttempts,
    #[error("PIN unlock file does not match the current vault; unlock with Master Password and set up PIN again")]
    VaultMismatch,
    #[error("Invalid PIN unlock file format")]
    InvalidFormat,
    #[error("Cryptography error")]
    CryptoFailed,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinStatusDto {
    pub enabled_for_vault: bool,
    pub require_master_on_launch: bool,
    pub can_unlock_now: bool,
    pub failed_attempts: u32,
    pub max_attempts: u32,
    pub remaining_attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinDiskFile {
    pub magic: String,
    pub vault_path_sha256: String,
    pub kdf_salt_b64: String,
    pub pin_kdf_params: KdfParams,
    pub require_master_on_launch: bool,
    pub max_attempts: u32,
    pub failed_attempts: u32,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PinSecretPayload {
    vault_path_sha256: String,
    kdf_salt_b64: String,
    master_key_b64: String,
    keyfile_hash_b64: Option<String>,
}

pub fn pin_blob_path_for(vault_path: &Path) -> PathBuf {
    let stem = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("personal");
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    parent.join(format!("{}.pin.bin", stem))
}

fn legacy_pin_blob_path_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("pin.bin"))
        .unwrap_or_else(|| PathBuf::from(".").join("pin.bin"))
}

pub fn normalize_vault_path_key(vault_path: &Path) -> String {
    let raw = vault_path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut norm = stripped.replace('/', "\\").to_ascii_lowercase();
    while norm.ends_with('\\') && norm.len() > 3 {
        norm.pop();
    }
    norm
}

fn hash_vault_path(vault_path: &Path) -> String {
    let norm = normalize_vault_path_key(vault_path);
    let digest = sha256_bytes(norm.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn ensure_not_symlink_and_writable(path: &Path) -> Result<(), PinError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PinError::InvalidFormat);
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

fn atomic_write_pin_disk_file(path: &Path, disk: &PinDiskFile) -> Result<(), PinError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    ensure_not_symlink_and_writable(path)?;
    let bytes = serde_json::to_vec_pretty(disk).map_err(|_| PinError::InvalidFormat)?;
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let tmp = PathBuf::from(tmp_os);
    let res = (|| -> Result<(), PinError> {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn shred_single_pin_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            // Never follow symlinks when wiping; only unlink the symlink itself.
            let _ = fs::remove_file(path);
            return;
        }
        if meta.is_file() {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
            if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                let len = meta.len() as usize;
                let mut rand_buf = Zeroizing::new(vec![0u8; len.min(256 * 1024)]);
                OsRng.fill_bytes(&mut rand_buf);
                let _ = f.seek(SeekFrom::Start(0));
                let _ = f.write_all(&rand_buf);
                let _ = f.sync_all();
                let _ = f.set_len(0);
                let _ = f.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(path.with_extension("bin.tmp"));
}

/// Securely overwrites the vault's PIN blob with random bytes, flushes, truncates, and removes it.
pub fn wipe_pin_blob(vault_path: &Path) {
    let path = pin_blob_path_for(vault_path);
    shred_single_pin_file(&path);
    // Also clean legacy `pin.bin` only if it belongs to this vault_path
    let legacy = legacy_pin_blob_path_for(vault_path);
    if legacy != path {
        if let Ok(raw) = fs::read(&legacy) {
            if let Ok(disk) = serde_json::from_slice::<PinDiskFile>(&raw) {
                if disk.vault_path_sha256 == hash_vault_path(vault_path) {
                    shred_single_pin_file(&legacy);
                }
            }
        }
    }
}

fn resolve_pin_path_and_read(vault_path: &Path) -> Option<(PathBuf, PinDiskFile)> {
    let primary = pin_blob_path_for(vault_path);
    let legacy = legacy_pin_blob_path_for(vault_path);
    let candidates = if primary == legacy {
        vec![primary]
    } else {
        vec![primary, legacy]
    };

    let expected_hash = hash_vault_path(vault_path);
    for path in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        let Ok(disk) = serde_json::from_slice::<PinDiskFile>(&raw) else {
            continue;
        };
        if disk.magic != PIN_FILE_MAGIC {
            continue;
        }
        if disk.vault_path_sha256 != expected_hash {
            continue;
        }
        if disk.max_attempts == 0 || disk.failed_attempts >= disk.max_attempts {
            shred_single_pin_file(&path);
            return None;
        }
        return Some((path, disk));
    }
    None
}

pub fn read_pin_disk_file(vault_path: &Path) -> Option<PinDiskFile> {
    resolve_pin_path_and_read(vault_path).map(|(_, d)| d)
}

pub fn read_pin_disk_file_for_salt(
    vault_path: &Path,
    expected_salt_b64: Option<&str>,
) -> Option<PinDiskFile> {
    let disk = read_pin_disk_file(vault_path)?;
    if let Some(salt) = expected_salt_b64 {
        if disk.kdf_salt_b64 != salt {
            return None;
        }
    }
    Some(disk)
}

fn canonical_pin_aad(disk: &PinDiskFile) -> Result<Vec<u8>, PinError> {
    let val = serde_json::json!({
        "magic": disk.magic,
        "vault_path_sha256": disk.vault_path_sha256,
        "kdf_salt_b64": disk.kdf_salt_b64,
        "pin_kdf_params": disk.pin_kdf_params,
        "require_master_on_launch": disk.require_master_on_launch,
        "max_attempts": disk.max_attempts,
    });
    serde_json::to_vec(&val).map_err(|_| PinError::InvalidFormat)
}

/// Encrypts `master_key` (+ optional `keyfile_hash`) under an Argon2id key derived from `pin`
/// and saves `<stem>.pin.bin` atomically next to `vault_path`.
#[allow(clippy::too_many_arguments)]
pub fn save_pin_blob(
    vault_path: &Path,
    vault_kdf_salt_b64: &str,
    master_key: &SecretKey256,
    keyfile_hash: Option<&SecretKey256>,
    pin: &Zeroizing<String>,
    pin_kdf_params: KdfParams,
    require_master_on_launch: bool,
    max_attempts: u32,
) -> Result<(), PinError> {
    let trimmed = pin.trim();
    let len = trimmed.chars().count();
    if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&len) {
        return Err(PinError::InvalidPinLength);
    }

    let pin_key = derive_master_key(trimmed.as_bytes(), &pin_kdf_params, None)
        .map_err(|_| PinError::CryptoFailed)?;

    let payload = PinSecretPayload {
        vault_path_sha256: hash_vault_path(vault_path),
        kdf_salt_b64: vault_kdf_salt_b64.to_string(),
        master_key_b64: B64.encode(master_key.expose()),
        keyfile_hash_b64: keyfile_hash.map(|k| B64.encode(k.expose())),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| PinError::InvalidFormat)?);

    let mut disk = PinDiskFile {
        magic: PIN_FILE_MAGIC.to_string(),
        vault_path_sha256: payload.vault_path_sha256.clone(),
        kdf_salt_b64: vault_kdf_salt_b64.to_string(),
        pin_kdf_params,
        require_master_on_launch,
        max_attempts: max_attempts.clamp(3, 10),
        failed_attempts: 0,
        nonce_b64: String::new(),
        ciphertext_b64: String::new(),
    };

    let aad = canonical_pin_aad(&disk)?;
    let (nonce, ct) = encrypt_aead(&pin_key, &plain, &aad).map_err(|_| PinError::CryptoFailed)?;
    disk.nonce_b64 = B64.encode(nonce);
    disk.ciphertext_b64 = B64.encode(ct);

    atomic_write_pin_disk_file(&pin_blob_path_for(vault_path), &disk)
}

/// Attempts to unwrap `pin.bin` using `pin`.
/// On failure, atomically increments `failed_attempts`; once `failed_attempts >= max_attempts` (default 5),
/// permanently shreds and deletes `pin.bin` and returns `PinError::AutoWipedAfterMaxAttempts`.
pub fn unwrap_pin_blob_with_attempt_limit(
    vault_path: &Path,
    expected_vault_salt_b64: &str,
    pin: &Zeroizing<String>,
) -> Result<(SecretKey256, Option<SecretKey256>), PinError> {
    let (path, mut disk) = resolve_pin_path_and_read(vault_path).ok_or(PinError::NotEnabled)?;

    if disk.kdf_salt_b64 != expected_vault_salt_b64 {
        wipe_pin_blob(vault_path);
        return Err(PinError::VaultMismatch);
    }

    // Persist incremented attempt counter BEFORE decryption so read-only / unwritable disk
    // attacks or mid-attempt crashes can NEVER grant free PIN guesses.
    disk.failed_attempts = disk.failed_attempts.saturating_add(1);
    atomic_write_pin_disk_file(&path, &disk)?;

    let trimmed = pin.trim();
    let pin_key = derive_master_key(trimmed.as_bytes(), &disk.pin_kdf_params, None)
        .map_err(|_| PinError::CryptoFailed)?;
    let aad = canonical_pin_aad(&disk)?;
    let nonce_vec = B64
        .decode(disk.nonce_b64.as_bytes())
        .map_err(|_| PinError::InvalidFormat)?;
    if nonce_vec.len() != 12 {
        return Err(PinError::InvalidFormat);
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct = B64
        .decode(disk.ciphertext_b64.as_bytes())
        .map_err(|_| PinError::InvalidFormat)?;

    match decrypt_aead(&pin_key, &nonce, &ct, &aad) {
        Ok(plain) => {
            let payload: PinSecretPayload =
                serde_json::from_slice(&plain).map_err(|_| PinError::InvalidFormat)?;
            if payload.vault_path_sha256 != hash_vault_path(vault_path)
                || payload.kdf_salt_b64 != expected_vault_salt_b64
            {
                wipe_pin_blob(vault_path);
                return Err(PinError::VaultMismatch);
            }

            let mk_bytes = Zeroizing::new(
                B64.decode(payload.master_key_b64.as_bytes())
                    .map_err(|_| PinError::InvalidFormat)?,
            );
            let master_key =
                SecretKey256::from_slice(&mk_bytes).map_err(|_| PinError::InvalidFormat)?;

            let keyfile_hash = match payload.keyfile_hash_b64 {
                Some(ref b64) => {
                    let kf_bytes = Zeroizing::new(
                        B64.decode(b64.as_bytes())
                            .map_err(|_| PinError::InvalidFormat)?,
                    );
                    let kf_key =
                        SecretKey256::from_slice(&kf_bytes).map_err(|_| PinError::InvalidFormat)?;
                    Some(kf_key)
                }
                None => None,
            };

            // Successful unlock -> reset failed_attempts back to 0 cleanly
            disk.failed_attempts = 0;
            let _ = atomic_write_pin_disk_file(&path, &disk);

            Ok((master_key, keyfile_hash))
        }
        Err(_) => {
            if disk.failed_attempts >= disk.max_attempts {
                wipe_pin_blob(vault_path);
                Err(PinError::AutoWipedAfterMaxAttempts)
            } else {
                let remaining = disk.max_attempts.saturating_sub(disk.failed_attempts);
                Err(PinError::WrongPin { remaining })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pin_blob_roundtrip_wrong_pin_counter_and_auto_wipe_after_5_attempts() {
        let dir = std::env::temp_dir().join(format!(
            "ironvault_pin_test_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("personal.vault");
        let mk = SecretKey256::from_bytes([0xAB; 32]);
        let kf = SecretKey256::from_bytes([0xCD; 32]);
        let fast_kdf = KdfParams::new_custom(8192, 1, 1);

        save_pin_blob(
            &vault_path,
            "salt-b64-test",
            &mk,
            Some(&kf),
            &Zeroizing::new("258099".to_string()),
            fast_kdf.clone(),
            false,
            5,
        )
        .unwrap();

        // 2 wrong attempts -> decrements remaining cleanly (3 left)
        let e1 = unwrap_pin_blob_with_attempt_limit(
            &vault_path,
            "salt-b64-test",
            &Zeroizing::new("000000".to_string()),
        );
        assert!(matches!(e1, Err(PinError::WrongPin { remaining: 4 })));

        let e2 = unwrap_pin_blob_with_attempt_limit(
            &vault_path,
            "salt-b64-test",
            &Zeroizing::new("111111".to_string()),
        );
        assert!(matches!(e2, Err(PinError::WrongPin { remaining: 3 })));

        // Correct PIN succeeds & resets counter to 0!
        let (unwrapped_mk, unwrapped_kf) = unwrap_pin_blob_with_attempt_limit(
            &vault_path,
            "salt-b64-test",
            &Zeroizing::new("258099".to_string()),
        )
        .unwrap();
        assert_eq!(unwrapped_mk.expose(), mk.expose());
        assert_eq!(unwrapped_kf.unwrap().expose(), kf.expose());
        assert_eq!(read_pin_disk_file(&vault_path).unwrap().failed_attempts, 0);

        // Now fail 5 consecutive times -> 5th attempt MUST auto-wipe pin.bin!
        for expected_rem in [4u32, 3, 2, 1] {
            let err = unwrap_pin_blob_with_attempt_limit(
                &vault_path,
                "salt-b64-test",
                &Zeroizing::new("999999".to_string()),
            );
            assert!(matches!(err, Err(PinError::WrongPin { remaining }) if remaining == expected_rem));
        }

        let wipe_err = unwrap_pin_blob_with_attempt_limit(
            &vault_path,
            "salt-b64-test",
            &Zeroizing::new("999999".to_string()),
        );
        assert!(matches!(wipe_err, Err(PinError::AutoWipedAfterMaxAttempts)));
        assert!(
            !pin_blob_path_for(&vault_path).exists(),
            "pin.bin must be shredded & removed after 5 failed attempts"
        );

        // Even the formerly valid PIN now fails with NotEnabled
        let after_wipe = unwrap_pin_blob_with_attempt_limit(
            &vault_path,
            "salt-b64-test",
            &Zeroizing::new("258099".to_string()),
        );
        assert!(matches!(after_wipe, Err(PinError::NotEnabled)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pin_blob_tampering_aad_is_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "ironvault_pin_tamper_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("personal.vault");
        let mk = SecretKey256::from_bytes([0x42; 32]);
        save_pin_blob(
            &vault_path,
            "salt-1",
            &mk,
            None,
            &Zeroizing::new("741852".to_string()),
            KdfParams::new_custom(8192, 1, 1),
            true,
            5,
        )
        .unwrap();

        // Tamper `require_master_on_launch` from true -> false in pin.bin; AAD check MUST reject!
        let p = pin_blob_path_for(&vault_path);
        let mut disk: PinDiskFile = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        disk.require_master_on_launch = false;
        fs::write(&p, serde_json::to_vec_pretty(&disk).unwrap()).unwrap();

        let err = unwrap_pin_blob_with_attempt_limit(
            &vault_path,
            "salt-1",
            &Zeroizing::new("741852".to_string()),
        );
        assert!(err.is_err(), "Tampering AAD fields must fail AES-GCM verification");

        let _ = fs::remove_dir_all(&dir);
    }
}
