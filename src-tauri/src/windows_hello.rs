use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{sha256_bytes, SecretKey256, KEY_LEN};

pub const HELLO_FILE_MAGIC: &str = "IRONVAULT_HELLO_V1";
const DPAPI_ENTROPY: &[u8] = b"IronVault-WindowsHello-DPAPI-Entropy-v1";

#[derive(Debug, Error)]
pub enum HelloError {
    #[error("Windows Hello is not available on this device: {0}")]
    Unavailable(String),
    #[error("Windows Hello verification failed or was cancelled: {0}")]
    VerificationFailed(String),
    #[error("Windows DPAPI protection failed")]
    DpapiProtectFailed,
    #[error("Windows DPAPI decryption failed (blob tampered or wrong Windows user)")]
    DpapiUnprotectFailed,
    #[error("Windows Hello is not enabled for this vault")]
    NotEnabled,
    #[error("Windows Hello requires Master Password unlock on a fresh app launch")]
    MasterPasswordRequiredOnLaunch,
    #[error("Windows Hello unlock blob does not match the current vault; please unlock with Master Password and re-enable Windows Hello")]
    VaultMismatch,
    #[error("Invalid Windows Hello blob format")]
    InvalidFormat,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloAvailabilityInfo {
    pub available: bool,
    pub status: String, // "available" | "device_not_present" | "not_configured" | "disabled_by_policy" | "busy" | "unavailable"
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloStatusDto {
    pub available: bool,
    pub availability_status: String,
    pub availability_message: String,
    pub enabled_for_vault: bool,
    pub require_master_on_launch: bool,
    pub can_unlock_now: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloDiskFile {
    pub magic: String,
    pub vault_path_sha256: String,
    pub kdf_salt_b64: String,
    pub require_master_on_launch: bool,
    pub dpapi_blob_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct HelloSecretPayload {
    vault_path_sha256: String,
    kdf_salt_b64: String,
    master_key_b64: String,
    keyfile_hash_b64: Option<String>,
}

pub fn hello_blob_path_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map(|p| p.join("hello.bin"))
        .unwrap_or_else(|| PathBuf::from(".").join("hello.bin"))
}

fn hash_vault_path(vault_path: &Path) -> String {
    let norm = vault_path
        .to_string_lossy()
        .to_ascii_lowercase();
    let digest = sha256_bytes(norm.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ptr;
    use windows::core::{HSTRING, PCWSTR};
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    pub fn check_availability() -> HelloAvailabilityInfo {
        let op = match UserConsentVerifier::CheckAvailabilityAsync() {
            Ok(o) => o,
            Err(e) => {
                return HelloAvailabilityInfo {
                    available: false,
                    status: "unavailable".to_string(),
                    message: format!("Windows Hello API unavailable: {}", e),
                }
            }
        };
        let res = match op.get() {
            Ok(r) => r,
            Err(e) => {
                return HelloAvailabilityInfo {
                    available: false,
                    status: "unavailable".to_string(),
                    message: format!("Could not query Windows Hello status: {}", e),
                }
            }
        };

        match res {
            UserConsentVerifierAvailability::Available => HelloAvailabilityInfo {
                available: true,
                status: "available".to_string(),
                message: "Windows Hello (Fingerprint, Face, or PIN) is ready on this PC."
                    .to_string(),
            },
            UserConsentVerifierAvailability::DeviceNotPresent => HelloAvailabilityInfo {
                available: false,
                status: "device_not_present".to_string(),
                message: "No Windows Hello biometric or PIN hardware detected on this PC."
                    .to_string(),
            },
            UserConsentVerifierAvailability::NotConfiguredForUser => HelloAvailabilityInfo {
                available: false,
                status: "not_configured".to_string(),
                message: "Windows Hello is not set up in Windows Settings → Accounts → Sign-in options."
                    .to_string(),
            },
            UserConsentVerifierAvailability::DisabledByPolicy => HelloAvailabilityInfo {
                available: false,
                status: "disabled_by_policy".to_string(),
                message: "Windows Hello is disabled by Windows Group Policy.".to_string(),
            },
            UserConsentVerifierAvailability::DeviceBusy => HelloAvailabilityInfo {
                available: false,
                status: "busy".to_string(),
                message: "Windows Hello device is currently busy. Try again in a moment."
                    .to_string(),
            },
            _ => HelloAvailabilityInfo {
                available: false,
                status: "unavailable".to_string(),
                message: "Windows Hello is unavailable.".to_string(),
            },
        }
    }

    pub fn request_verification(prompt_message: &str) -> Result<(), HelloError> {
        let msg = HSTRING::from(prompt_message);
        let op = UserConsentVerifier::RequestVerificationAsync(&msg)
            .map_err(|e| HelloError::Unavailable(e.to_string()))?;
        let res = op
            .get()
            .map_err(|e| HelloError::VerificationFailed(e.to_string()))?;

        match res {
            UserConsentVerificationResult::Verified => Ok(()),
            UserConsentVerificationResult::Canceled => {
                Err(HelloError::VerificationFailed("Cancelled by user".into()))
            }
            UserConsentVerificationResult::RetriesExhausted => Err(
                HelloError::VerificationFailed("Too many failed Windows Hello attempts".into()),
            ),
            UserConsentVerificationResult::DeviceNotPresent => Err(HelloError::Unavailable(
                "No Windows Hello device present".into(),
            )),
            UserConsentVerificationResult::NotConfiguredForUser => Err(HelloError::Unavailable(
                "Windows Hello is not configured for this Windows account".into(),
            )),
            UserConsentVerificationResult::DisabledByPolicy => Err(HelloError::Unavailable(
                "Windows Hello is disabled by policy".into(),
            )),
            UserConsentVerificationResult::DeviceBusy => Err(HelloError::VerificationFailed(
                "Windows Hello device is busy".into(),
            )),
            _ => Err(HelloError::VerificationFailed(
                "Verification was not granted".into(),
            )),
        }
    }

    pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, HelloError> {
        let mut data_in = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut entropy = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        unsafe {
            CryptProtectData(
                &mut data_in,
                PCWSTR::null(),
                Some(&mut entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
            .map_err(|_| HelloError::DpapiProtectFailed)?;

            if data_out.pbData.is_null() {
                return Err(HelloError::DpapiProtectFailed);
            }
            let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
            let out = slice.to_vec();
            let _ = LocalFree(HLOCAL(data_out.pbData as *mut _));
            Ok(out)
        }
    }

    pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        let mut data_in = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut entropy = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        unsafe {
            CryptUnprotectData(
                &mut data_in,
                None,
                Some(&mut entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
            .map_err(|_| HelloError::DpapiUnprotectFailed)?;

            if data_out.pbData.is_null() {
                return Err(HelloError::DpapiUnprotectFailed);
            }
            let slice = std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize);
            let out = Zeroizing::new(slice.to_vec());
            // Zeroize Win32-allocated plaintext buffer before LocalFree
            slice.zeroize();
            let _ = LocalFree(HLOCAL(data_out.pbData as *mut _));
            Ok(out)
        }
    }
}

pub fn check_windows_hello_availability() -> HelloAvailabilityInfo {
    #[cfg(windows)]
    {
        win_impl::check_availability()
    }
    #[cfg(not(windows))]
    {
        HelloAvailabilityInfo {
            available: false,
            status: "unavailable".to_string(),
            message: "Windows Hello is only supported on Windows 10/11.".to_string(),
        }
    }
}

pub fn request_windows_hello_verification(prompt_message: &str) -> Result<(), HelloError> {
    #[cfg(windows)]
    {
        win_impl::request_verification(prompt_message)
    }
    #[cfg(not(windows))]
    {
        let _ = prompt_message;
        Err(HelloError::Unavailable(
            "Windows Hello is only supported on Windows".into(),
        ))
    }
}

/// Reads the non-secret metadata wrapper from `hello.bin` if it exists and matches `vault_path`.
pub fn read_hello_disk_file(vault_path: &Path) -> Option<HelloDiskFile> {
    let p = hello_blob_path_for(vault_path);
    let raw = fs::read(&p).ok()?;
    let disk: HelloDiskFile = serde_json::from_slice(&raw).ok()?;
    if disk.magic != HELLO_FILE_MAGIC {
        return None;
    }
    if disk.vault_path_sha256 != hash_vault_path(vault_path) {
        return None;
    }
    Some(disk)
}

/// Encrypts `master_key` (+ optional `keyfile_hash`) with Windows DPAPI scoped to the current
/// Windows user and atomically writes `hello.bin` beside the active vault file.
pub fn save_hello_blob(
    vault_path: &Path,
    kdf_salt_b64: &str,
    master_key: &SecretKey256,
    keyfile_hash: Option<&SecretKey256>,
    require_master_on_launch: bool,
) -> Result<(), HelloError> {
    #[cfg(windows)]
    {
        let vp_hash = hash_vault_path(vault_path);
        let secret = HelloSecretPayload {
            vault_path_sha256: vp_hash.clone(),
            kdf_salt_b64: kdf_salt_b64.to_string(),
            master_key_b64: B64.encode(master_key.expose()),
            keyfile_hash_b64: keyfile_hash.map(|k| B64.encode(k.expose())),
        };
        let plain_json = Zeroizing::new(
            serde_json::to_vec(&secret).map_err(|_| HelloError::InvalidFormat)?,
        );
        let dpapi_ct = win_impl::dpapi_protect(&plain_json)?;

        let disk = HelloDiskFile {
            magic: HELLO_FILE_MAGIC.to_string(),
            vault_path_sha256: vp_hash,
            kdf_salt_b64: kdf_salt_b64.to_string(),
            require_master_on_launch,
            dpapi_blob_b64: B64.encode(&dpapi_ct),
        };
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|_| HelloError::InvalidFormat)?;
        let dest = hello_blob_path_for(vault_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = PathBuf::from(format!("{}.tmp", dest.display()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &dest)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (
            vault_path,
            kdf_salt_b64,
            master_key,
            keyfile_hash,
            require_master_on_launch,
        );
        Err(HelloError::Unavailable(
            "Windows Hello is only supported on Windows".into(),
        ))
    }
}

/// Unwraps `hello.bin` via Windows DPAPI and verifies vault path + KDF salt binding.
/// Caller MUST have already verified the user via `request_windows_hello_verification`!
pub fn unwrap_hello_blob(
    vault_path: &Path,
    expected_kdf_salt_b64: &str,
) -> Result<(SecretKey256, Option<SecretKey256>), HelloError> {
    #[cfg(windows)]
    {
        let disk = read_hello_disk_file(vault_path).ok_or(HelloError::NotEnabled)?;
        if disk.kdf_salt_b64 != expected_kdf_salt_b64 {
            return Err(HelloError::VaultMismatch);
        }
        let ct = B64
            .decode(&disk.dpapi_blob_b64)
            .map_err(|_| HelloError::InvalidFormat)?;
        let plain = win_impl::dpapi_unprotect(&ct)?;
        let secret: HelloSecretPayload =
            serde_json::from_slice(&plain).map_err(|_| HelloError::InvalidFormat)?;

        if secret.vault_path_sha256 != hash_vault_path(vault_path)
            || secret.kdf_salt_b64 != expected_kdf_salt_b64
        {
            return Err(HelloError::VaultMismatch);
        }

        let mk_raw = Zeroizing::new(
            B64.decode(&secret.master_key_b64)
                .map_err(|_| HelloError::InvalidFormat)?,
        );
        if mk_raw.len() != KEY_LEN {
            return Err(HelloError::InvalidFormat);
        }
        let mut mk_arr = [0u8; KEY_LEN];
        mk_arr.copy_from_slice(&mk_raw);
        let master_key = SecretKey256::from_bytes(mk_arr);

        let kf_hash = match &secret.keyfile_hash_b64 {
            Some(b64) => {
                let raw = Zeroizing::new(B64.decode(b64).map_err(|_| HelloError::InvalidFormat)?);
                if raw.len() != KEY_LEN {
                    return Err(HelloError::InvalidFormat);
                }
                let mut arr = [0u8; KEY_LEN];
                arr.copy_from_slice(&raw);
                Some(SecretKey256::from_bytes(arr))
            }
            None => None,
        };

        Ok((master_key, kf_hash))
    }
    #[cfg(not(windows))]
    {
        let _ = (vault_path, expected_kdf_salt_b64);
        Err(HelloError::Unavailable(
            "Windows Hello is only supported on Windows".into(),
        ))
    }
}

/// Securely removes `hello.bin` if present.
pub fn delete_hello_blob(vault_path: &Path) {
    let p = hello_blob_path_for(vault_path);
    let _ = fs::remove_file(p);
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn test_dpapi_hello_blob_roundtrip_and_tamper_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "ironvault_hello_test_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("personal.vault");
        let mk = SecretKey256::generate();
        let kf = SecretKey256::generate();
        let salt = "c2FsdF90ZXN0XzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=";

        save_hello_blob(&vault_path, salt, &mk, Some(&kf), true).unwrap();
        assert!(read_hello_disk_file(&vault_path).is_some());

        // Round-trip unwrap succeeds
        let (unwrapped_mk, unwrapped_kf) = unwrap_hello_blob(&vault_path, salt).unwrap();
        assert_eq!(unwrapped_mk.expose(), mk.expose());
        assert_eq!(unwrapped_kf.unwrap().expose(), kf.expose());

        // Salt mismatch fails cleanly
        assert!(matches!(
            unwrap_hello_blob(&vault_path, "different_salt"),
            Err(HelloError::VaultMismatch)
        ));

        // Tampering with DPAPI ciphertext fails cleanly
        let blob_path = hello_blob_path_for(&vault_path);
        let mut disk: HelloDiskFile =
            serde_json::from_slice(&fs::read(&blob_path).unwrap()).unwrap();
        let mut ct = B64.decode(&disk.dpapi_blob_b64).unwrap();
        let mid = ct.len() / 2;
        ct[mid] ^= 0xFF;
        disk.dpapi_blob_b64 = B64.encode(&ct);
        fs::write(&blob_path, serde_json::to_vec(&disk).unwrap()).unwrap();

        assert!(matches!(
            unwrap_hello_blob(&vault_path, salt),
            Err(HelloError::DpapiUnprotectFailed)
        ));

        delete_hello_blob(&vault_path);
        assert!(!blob_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
