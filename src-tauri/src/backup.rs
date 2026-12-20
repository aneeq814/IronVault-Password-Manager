use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::attachments::attachments_dir_for;
use crate::crypto::{decrypt_aead, derive_master_key, encrypt_aead, KdfParams};
use crate::media::media_dir_for;
use crate::windows_hello::delete_hello_blob;

pub const BACKUP_MAGIC: &str = "IRONVAULT_BACKUP";
pub const BACKUP_VERSION: u32 = 1;
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("Backup passphrase must be at least 12 characters")]
    WeakPassphrase,
    #[error("Invalid or corrupted backup file format: {0}")]
    InvalidFormat(String),
    #[error("Backup decryption failed: wrong passphrase or tampered backup file")]
    AuthenticationFailed,
    #[error("Backup integrity check failed: {0}")]
    ChecksumMismatch(String),
    #[error("Unsafe path inside backup archive")]
    UnsafeArchivePath,
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupHeader {
    pub magic: String,
    pub version: u32,
    pub kdf_params: KdfParams,
    pub nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub app_version: String,
    pub exported_at: String,
    pub files: Vec<ManifestFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupCreateSummary {
    pub dest_path: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreSummary {
    pub app_version: String,
    pub exported_at: String,
    pub restored_files: usize,
    pub pre_restore_backup_path: String,
}

fn sha256_file_hex(path: &Path) -> Result<(String, u64), BackupError> {
    use sha2::{Digest, Sha256};
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    Ok((out, total))
}

fn collect_dir_files(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) -> Result<(), BackupError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    for path in entries {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            // Skip any leftover temporary files
            if name.ends_with(".tmp") {
                continue;
            }
            out.push((format!("{}/{}", prefix, name), path));
        }
    }
    Ok(())
}

/// Packages `personal.vault`, `media/`, `attachments/`, and SHA-256 `manifest.json`
/// into an Argon2id + AES-256-GCM encrypted `.ivbackup` bundle with header AAD.
pub fn create_full_backup_bundle(
    vault_path: &Path,
    passphrase: Zeroizing<String>,
    dest_path: &Path,
) -> Result<BackupCreateSummary, BackupError> {
    create_full_backup_bundle_with_kdf(vault_path, passphrase, dest_path, KdfParams::new_default())
}

pub fn create_full_backup_bundle_with_kdf(
    vault_path: &Path,
    passphrase: Zeroizing<String>,
    dest_path: &Path,
    kdf_params: KdfParams,
) -> Result<BackupCreateSummary, BackupError> {
    if passphrase.chars().count() < 12 {
        return Err(BackupError::WeakPassphrase);
    }
    if !vault_path.exists() {
        return Err(BackupError::InvalidFormat("Active vault file does not exist".into()));
    }

    let mut source_files: Vec<(String, PathBuf)> = Vec::new();
    source_files.push(("personal.vault".to_string(), vault_path.to_path_buf()));
    collect_dir_files(&media_dir_for(vault_path), "media", &mut source_files)?;
    collect_dir_files(&attachments_dir_for(vault_path), "attachments", &mut source_files)?;

    // Compute deterministic manifest with SHA-256 checksums
    let mut manifest_entries = Vec::with_capacity(source_files.len());
    for (rel_path, abs_path) in &source_files {
        let (hash, size) = sha256_file_hex(abs_path)?;
        manifest_entries.push(ManifestFileEntry {
            rel_path: rel_path.clone(),
            size_bytes: size,
            sha256: hash,
        });
    }

    let manifest = BackupManifest {
        app_version: APP_VERSION.to_string(),
        exported_at: Utc::now().to_rfc3339(),
        files: manifest_entries,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| BackupError::EncryptionFailed)?;

    // Build deterministic tar.gz archive in memory
    let archive_bytes = Zeroizing::new({
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar_builder = tar::Builder::new(encoder);

        // Append manifest.json first
        let mut m_hdr = tar::Header::new_gnu();
        m_hdr.set_size(manifest_bytes.len() as u64);
        m_hdr.set_mode(0o600);
        m_hdr.set_mtime(0);
        m_hdr.set_cksum();
        tar_builder.append_data(&mut m_hdr, "manifest.json", Cursor::new(&manifest_bytes))?;

        for (rel_path, abs_path) in &source_files {
            let mut f = File::open(abs_path)?;
            tar_builder.append_file(rel_path, &mut f)?;
        }

        let encoder = tar_builder.into_inner()?;
        encoder.finish()?
    });

    // Derive Argon2id key and encrypt with AES-256-GCM binding header as AAD
    let key = derive_master_key(passphrase.as_bytes(), &kdf_params, None)
        .map_err(|_| BackupError::EncryptionFailed)?;

    let aad_obj = serde_json::json!({
        "magic": BACKUP_MAGIC,
        "version": BACKUP_VERSION,
        "kdf_params": &kdf_params,
    });
    let aad_bytes = serde_json::to_vec(&aad_obj).map_err(|_| BackupError::EncryptionFailed)?;

    let (nonce, ciphertext) = encrypt_aead(&key, &archive_bytes, &aad_bytes)
        .map_err(|_| BackupError::EncryptionFailed)?;

    let header = BackupHeader {
        magic: BACKUP_MAGIC.to_string(),
        version: BACKUP_VERSION,
        kdf_params,
        nonce_b64: B64.encode(nonce),
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|_| BackupError::EncryptionFailed)?;
    let header_len = header_bytes.len() as u32;

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", dest_path.display()));
    let write_res = (|| -> Result<(), BackupError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&header_len.to_le_bytes())?;
        f.write_all(&header_bytes)?;
        f.write_all(&ciphertext)?;
        f.sync_all()?;
        Ok(())
    })();

    match write_res {
        Ok(()) => {
            fs::rename(&tmp, dest_path)?;
            let (bundle_hash, bundle_size) = sha256_file_hex(dest_path)?;
            Ok(BackupCreateSummary {
                dest_path: dest_path.to_string_lossy().to_string(),
                total_files: manifest.files.len(),
                total_bytes: bundle_size,
                sha256: bundle_hash,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn validate_safe_rel_path(rel: &Path) -> Result<(), BackupError> {
    if rel.is_absolute() {
        return Err(BackupError::UnsafeArchivePath);
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(BackupError::UnsafeArchivePath),
        }
    }
    Ok(())
}

fn copy_dir_files_if_exists(src_dir: &Path, dst_dir: &Path) -> Result<(), BackupError> {
    if !src_dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name() {
                fs::copy(&p, dst_dir.join(name))?;
            }
        }
    }
    Ok(())
}

fn replace_dir_from_staging(staging_subdir: &Path, live_subdir: &Path) -> Result<(), BackupError> {
    if live_subdir.exists() {
        fs::remove_dir_all(live_subdir)?;
    }
    if staging_subdir.exists() {
        fs::create_dir_all(live_subdir)?;
        copy_dir_files_if_exists(staging_subdir, live_subdir)?;
    }
    Ok(())
}

/// Verifies GCM tag, header AAD, and every file's SHA-256 checksum inside a temporary staging
/// directory, snapshots existing live data into `pre-restore-backup/`, and atomically restores.
pub fn verify_and_restore_backup_bundle(
    backup_path: &Path,
    passphrase: Zeroizing<String>,
    live_vault_path: &Path,
) -> Result<BackupRestoreSummary, BackupError> {
    let raw = fs::read(backup_path)?;
    if raw.len() < 4 + 16 {
        return Err(BackupError::InvalidFormat("File too short".into()));
    }
    let header_len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES || 4 + header_len >= raw.len() {
        return Err(BackupError::InvalidFormat("Invalid header length".into()));
    }
    let header: BackupHeader = serde_json::from_slice(&raw[4..4 + header_len])
        .map_err(|_| BackupError::InvalidFormat("Invalid header JSON".into()))?;
    if header.magic != BACKUP_MAGIC {
        return Err(BackupError::InvalidFormat("Unrecognized backup magic".into()));
    }
    if header.version != BACKUP_VERSION {
        return Err(BackupError::InvalidFormat(format!(
            "Unsupported backup version {}",
            header.version
        )));
    }
    let nonce = B64
        .decode(&header.nonce_b64)
        .map_err(|_| BackupError::InvalidFormat("Invalid nonce base64".into()))?;
    let ciphertext = &raw[4 + header_len..];

    let aad_obj = serde_json::json!({
        "magic": &header.magic,
        "version": header.version,
        "kdf_params": &header.kdf_params,
    });
    let aad_bytes = serde_json::to_vec(&aad_obj)
        .map_err(|_| BackupError::InvalidFormat("Header serialization failed".into()))?;

    let key = derive_master_key(passphrase.as_bytes(), &header.kdf_params, None)
        .map_err(|_| BackupError::AuthenticationFailed)?;
    let archive_bytes = decrypt_aead(&key, &nonce, ciphertext, &aad_bytes)
        .map_err(|_| BackupError::AuthenticationFailed)?;

    // Extract into isolated staging directory
    let staging_dir = std::env::temp_dir().join(format!(
        "ironvault_restore_stage_{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&staging_dir)?;

    let restore_res = (|| -> Result<BackupRestoreSummary, BackupError> {
        let decoder = GzDecoder::new(Cursor::new(&archive_bytes[..]));
        let mut archive = tar::Archive::new(decoder);

        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let rel_path = entry.path()?.into_owned();
            validate_safe_rel_path(&rel_path)?;
            let out_path = staging_dir.join(&rel_path);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out_path)?;
            std::io::copy(&mut entry, &mut out_file)?;
            out_file.sync_all()?;
        }

        // Verify manifest.json and every file's SHA-256 + size
        let manifest_path = staging_dir.join("manifest.json");
        if !manifest_path.exists() {
            return Err(BackupError::InvalidFormat("Missing manifest.json".into()));
        }
        let manifest: BackupManifest = serde_json::from_slice(&fs::read(&manifest_path)?)
            .map_err(|_| BackupError::InvalidFormat("Corrupted manifest.json".into()))?;

        let mut has_vault_file = false;
        for fentry in &manifest.files {
            let rel = Path::new(&fentry.rel_path);
            validate_safe_rel_path(rel)?;
            let staged = staging_dir.join(rel);
            if !staged.exists() {
                return Err(BackupError::ChecksumMismatch(format!(
                    "Missing file in archive: {}",
                    fentry.rel_path
                )));
            }
            let (actual_hash, actual_size) = sha256_file_hex(&staged)?;
            if actual_hash != fentry.sha256 || actual_size != fentry.size_bytes {
                return Err(BackupError::ChecksumMismatch(format!(
                    "Checksum mismatch for {}",
                    fentry.rel_path
                )));
            }
            if fentry.rel_path == "personal.vault" {
                has_vault_file = true;
            }
        }
        if !has_vault_file {
            return Err(BackupError::InvalidFormat(
                "Backup manifest does not contain personal.vault".into(),
            ));
        }

        // Snapshot existing live data into pre-restore-backup/<timestamp>/
        let live_parent = live_vault_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        fs::create_dir_all(&live_parent)?;
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let snapshot_dir = live_parent
            .join("pre-restore-backup")
            .join(format!("backup-{}", ts));
        fs::create_dir_all(&snapshot_dir)?;

        if live_vault_path.exists() {
            let vname = live_vault_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("personal.vault");
            fs::copy(live_vault_path, snapshot_dir.join(vname))?;
        }
        copy_dir_files_if_exists(&media_dir_for(live_vault_path), &snapshot_dir.join("media"))?;
        copy_dir_files_if_exists(
            &attachments_dir_for(live_vault_path),
            &snapshot_dir.join("attachments"),
        )?;

        // Atomically swap restored personal.vault, media/, and attachments/ into place
        let staged_vault = staging_dir.join("personal.vault");
        let vault_tmp = PathBuf::from(format!("{}.restore.tmp", live_vault_path.display()));
        fs::copy(&staged_vault, &vault_tmp)?;
        {
            let f = OpenOptions::new().write(true).open(&vault_tmp)?;
            f.sync_all()?;
        }
        fs::rename(&vault_tmp, live_vault_path)?;

        replace_dir_from_staging(&staging_dir.join("media"), &media_dir_for(live_vault_path))?;
        replace_dir_from_staging(
            &staging_dir.join("attachments"),
            &attachments_dir_for(live_vault_path),
        )?;

        // Invalidate any stale Windows Hello blob so user unlocks cleanly into restored vault
        delete_hello_blob(live_vault_path);

        Ok(BackupRestoreSummary {
            app_version: manifest.app_version,
            exported_at: manifest.exported_at,
            restored_files: manifest.files.len(),
            pre_restore_backup_path: snapshot_dir.to_string_lossy().to_string(),
        })
    })();

    let _ = fs::remove_dir_all(&staging_dir);
    restore_res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams::new_custom(8192, 1, 1)
    }

    #[test]
    fn test_full_backup_bundle_roundtrip_tamper_and_safe_restore() {
        let root = std::env::temp_dir().join(format!(
            "ironvault_backup_test_{}",
            uuid::Uuid::new_v4()
        ));
        let src_dir = root.join("src_vault");
        let dst_dir = root.join("dst_vault");
        fs::create_dir_all(src_dir.join("media")).unwrap();
        fs::create_dir_all(src_dir.join("attachments")).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let src_vault = src_dir.join("personal.vault");
        fs::write(&src_vault, b"ENCRYPTED_VAULT_V1_DATA").unwrap();
        fs::write(src_dir.join("media").join("m1.ivblob"), b"ENC_MEDIA_1").unwrap();
        fs::write(src_dir.join("attachments").join("a1.ivatt"), b"ENC_ATT_1").unwrap();

        let backup_file = root.join("IronVault-Backup.ivbackup");
        let summary = create_full_backup_bundle_with_kdf(
            &src_vault,
            Zeroizing::new("BackupPassphrase!2026".to_string()),
            &backup_file,
            fast_kdf(),
        )
        .unwrap();
        assert_eq!(summary.total_files, 3);
        assert!(backup_file.exists());

        // Wrong passphrase must fail
        let live_vault = dst_dir.join("personal.vault");
        fs::write(&live_vault, b"OLD_LIVE_VAULT").unwrap();
        assert!(matches!(
            verify_and_restore_backup_bundle(
                &backup_file,
                Zeroizing::new("WrongPassphrase!2026".to_string()),
                &live_vault,
            ),
            Err(BackupError::AuthenticationFailed)
        ));

        // Tampered ciphertext must fail
        let tampered = root.join("tampered.ivbackup");
        let mut raw = fs::read(&backup_file).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&tampered, &raw).unwrap();
        assert!(matches!(
            verify_and_restore_backup_bundle(
                &tampered,
                Zeroizing::new("BackupPassphrase!2026".to_string()),
                &live_vault,
            ),
            Err(BackupError::AuthenticationFailed)
        ));

        // Valid restore succeeds, restores all 3 files, AND preserves pre-restore snapshot!
        let restored = verify_and_restore_backup_bundle(
            &backup_file,
            Zeroizing::new("BackupPassphrase!2026".to_string()),
            &live_vault,
        )
        .unwrap();
        assert_eq!(restored.restored_files, 3);
        assert_eq!(fs::read(&live_vault).unwrap(), b"ENCRYPTED_VAULT_V1_DATA");
        assert_eq!(
            fs::read(dst_dir.join("media").join("m1.ivblob")).unwrap(),
            b"ENC_MEDIA_1"
        );
        assert_eq!(
            fs::read(dst_dir.join("attachments").join("a1.ivatt")).unwrap(),
            b"ENC_ATT_1"
        );
        let snap = PathBuf::from(&restored.pre_restore_backup_path).join("personal.vault");
        assert_eq!(fs::read(snap).unwrap(), b"OLD_LIVE_VAULT");

        let _ = fs::remove_dir_all(&root);
    }
}
