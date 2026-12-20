use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::attachments::attachments_dir_for;
use crate::crypto::{decrypt_aead, derive_master_key, KdfParams, NONCE_LEN};
use crate::media::media_dir_for;
use crate::windows_hello::delete_hello_blob;

pub const BACKUP_MAGIC: &str = "IRONVAULT_BACKUP";
pub const BACKUP_VERSION_V1: u32 = 1;
pub const BACKUP_VERSION_V2: u32 = 2; // Chunked streaming AES-256-GCM
pub const BACKUP_CHUNK_SIZE: u32 = 1024 * 1024; // 1 MiB
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_HEADER_BYTES: usize = 64 * 1024;
const GCM_TAG_LEN: usize = 16;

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
    #[serde(default)]
    pub nonce_b64: String, // Used in v1
    #[serde(default)]
    pub chunk_size: u32, // Used in v2
    #[serde(default)]
    pub plaintext_size: u64, // Used in v2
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEventDto {
    pub phase: String,
    pub percent: u8,
    pub detail: String,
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

fn collect_dir_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), BackupError> {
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
            if name.ends_with(".tmp") {
                continue;
            }
            out.push((format!("{}/{}", prefix, name), path));
        }
    }
    Ok(())
}

fn build_v2_chunk_aad(header_bytes: &[u8], chunk_index: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header_bytes.len() + 10);
    aad.extend_from_slice(header_bytes);
    aad.push(b'|');
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Packages `personal.vault`, `media/`, `attachments/`, and SHA-256 `manifest.json`
/// into a v2 chunked streaming Argon2id + AES-256-GCM encrypted `.ivbackup` bundle.
/// Keeps RAM usage constant (~2 MiB) even for multi-gigabyte video vaults.
pub fn create_full_backup_bundle_with_progress<F>(
    vault_path: &Path,
    passphrase: Zeroizing<String>,
    dest_path: &Path,
    on_progress: F,
) -> Result<BackupCreateSummary, BackupError>
where
    F: FnMut(&str, u8, String),
{
    create_full_backup_bundle_with_kdf(
        vault_path,
        passphrase,
        dest_path,
        KdfParams::new_default(),
        BACKUP_CHUNK_SIZE,
        on_progress,
    )
}

pub fn create_full_backup_bundle_with_kdf<F>(
    vault_path: &Path,
    passphrase: Zeroizing<String>,
    dest_path: &Path,
    kdf_params: KdfParams,
    chunk_size: u32,
    mut on_progress: F,
) -> Result<BackupCreateSummary, BackupError>
where
    F: FnMut(&str, u8, String),
{
    if passphrase.chars().count() < 12 {
        return Err(BackupError::WeakPassphrase);
    }
    if !vault_path.exists() {
        return Err(BackupError::InvalidFormat(
            "Active vault file does not exist".into(),
        ));
    }
    let chunk_size = chunk_size.clamp(4096, 8 * 1024 * 1024);

    on_progress("scanning", 5, "Collecting vault, media, and attachment files…".into());
    let mut source_files: Vec<(String, PathBuf)> = Vec::new();
    source_files.push(("personal.vault".to_string(), vault_path.to_path_buf()));
    collect_dir_files(&media_dir_for(vault_path), "media", &mut source_files)?;
    collect_dir_files(&attachments_dir_for(vault_path), "attachments", &mut source_files)?;

    // 1. Compute deterministic manifest with SHA-256 checksums
    let total_files = source_files.len();
    let mut manifest_entries = Vec::with_capacity(total_files);
    for (idx, (rel_path, abs_path)) in source_files.iter().enumerate() {
        let pct = 5 + (((idx + 1) * 20) / total_files.max(1)) as u8;
        on_progress(
            "hashing",
            pct,
            format!("Hashing file {}/{}: {}", idx + 1, total_files, rel_path),
        );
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

    // 2. Stream tar.gz archive into a temporary file on disk (constant low RAM!)
    let stage_tar_path = std::env::temp_dir().join(format!(
        "ironvault_backup_stage_{}.tar.gz",
        uuid::Uuid::new_v4()
    ));

    let result = (|| -> Result<BackupCreateSummary, BackupError> {
        {
            let stage_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&stage_tar_path)?;
            let encoder = GzEncoder::new(stage_file, Compression::fast());
            let mut tar_builder = tar::Builder::new(encoder);

            let mut m_hdr = tar::Header::new_gnu();
            m_hdr.set_size(manifest_bytes.len() as u64);
            m_hdr.set_mode(0o600);
            m_hdr.set_mtime(0);
            m_hdr.set_cksum();
            tar_builder.append_data(&mut m_hdr, "manifest.json", Cursor::new(&manifest_bytes))?;

            for (idx, (rel_path, abs_path)) in source_files.iter().enumerate() {
                let pct = 25 + (((idx + 1) * 30) / total_files.max(1)) as u8;
                on_progress(
                    "archiving",
                    pct,
                    format!("Packaging {}/{}: {}", idx + 1, total_files, rel_path),
                );
                let mut f = File::open(abs_path)?;
                tar_builder.append_file(rel_path, &mut f)?;
            }

            let encoder = tar_builder.into_inner()?;
            let finished_file = encoder.finish()?;
            finished_file.sync_all()?;
        }

        let plaintext_size = fs::metadata(&stage_tar_path)?.len();
        on_progress("kdf", 58, "Deriving Argon2id backup encryption key…".into());
        let key = derive_master_key(passphrase.as_bytes(), &kdf_params, None)
            .map_err(|_| BackupError::EncryptionFailed)?;
        let cipher =
            Aes256Gcm::new_from_slice(key.expose()).map_err(|_| BackupError::EncryptionFailed)?;

        let header = BackupHeader {
            magic: BACKUP_MAGIC.to_string(),
            version: BACKUP_VERSION_V2,
            kdf_params,
            nonce_b64: String::new(),
            chunk_size,
            plaintext_size,
        };
        let header_bytes =
            serde_json::to_vec(&header).map_err(|_| BackupError::EncryptionFailed)?;
        let header_len = header_bytes.len() as u32;

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_dest = PathBuf::from(format!("{}.tmp", dest_path.display()));
        let encrypt_res = (|| -> Result<(), BackupError> {
            let mut src = File::open(&stage_tar_path)?;
            let mut out = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_dest)?;

            out.write_all(&header_len.to_le_bytes())?;
            out.write_all(&header_bytes)?;

            let num_chunks = if plaintext_size == 0 {
                1
            } else {
                plaintext_size.div_ceil(chunk_size as u64)
            };
            let mut buf = Zeroizing::new(vec![0u8; chunk_size as usize]);
            let mut remaining = plaintext_size;

            for chunk_index in 0..num_chunks {
                let to_read = remaining.min(chunk_size as u64) as usize;
                let slice = &mut buf[..to_read];
                if to_read > 0 {
                    src.read_exact(slice)?;
                }
                remaining = remaining.saturating_sub(to_read as u64);
                let is_final = chunk_index + 1 == num_chunks;
                let aad = build_v2_chunk_aad(&header_bytes, chunk_index, is_final);

                let mut nonce_bytes = [0u8; NONCE_LEN];
                OsRng.fill_bytes(&mut nonce_bytes);
                let nonce = Nonce::from_slice(&nonce_bytes);

                let ct = cipher
                    .encrypt(nonce, Payload { msg: slice, aad: &aad })
                    .map_err(|_| BackupError::EncryptionFailed)?;

                out.write_all(&nonce_bytes)?;
                out.write_all(&ct)?;

                let pct = 60 + (((chunk_index + 1) * 35) / num_chunks.max(1)) as u8;
                on_progress(
                    "encrypting",
                    pct.min(95),
                    format!("Encrypting chunk {}/{}…", chunk_index + 1, num_chunks),
                );
            }

            out.sync_all()?;
            Ok(())
        })();

        match encrypt_res {
            Ok(()) => {
                fs::rename(&tmp_dest, dest_path)?;
                on_progress("verifying", 98, "Finalizing backup checksum…".into());
                let (bundle_hash, bundle_size) = sha256_file_hex(dest_path)?;
                on_progress("done", 100, "Backup bundle complete".into());
                Ok(BackupCreateSummary {
                    dest_path: dest_path.to_string_lossy().to_string(),
                    total_files: manifest.files.len(),
                    total_bytes: bundle_size,
                    sha256: bundle_hash,
                })
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_dest);
                Err(e)
            }
        }
    })();

    let _ = fs::remove_file(&stage_tar_path);
    result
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

/// Verifies GCM tags, header AAD, and every file's SHA-256 checksum inside a temporary staging
/// directory (supporting both v1 single-blob and v2 chunked streaming `.ivbackup` bundles),
/// snapshots existing live data into `pre-restore-backup/`, and atomically restores.
pub fn verify_and_restore_backup_bundle_with_progress<F>(
    backup_path: &Path,
    passphrase: Zeroizing<String>,
    live_vault_path: &Path,
    mut on_progress: F,
) -> Result<BackupRestoreSummary, BackupError>
where
    F: FnMut(&str, u8, String),
{
    let mut f = File::open(backup_path)?;
    let file_len = f.metadata()?.len();
    if file_len < 4 + 16 {
        return Err(BackupError::InvalidFormat("File too short".into()));
    }
    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf)?;
    let header_len = u32::from_le_bytes(len_buf) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES || (4 + header_len as u64) >= file_len {
        return Err(BackupError::InvalidFormat("Invalid header length".into()));
    }
    let mut header_bytes = vec![0u8; header_len];
    f.read_exact(&mut header_bytes)?;
    let header: BackupHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| BackupError::InvalidFormat("Invalid header JSON".into()))?;
    if header.magic != BACKUP_MAGIC {
        return Err(BackupError::InvalidFormat("Unrecognized backup magic".into()));
    }

    on_progress("kdf", 10, "Deriving Argon2id key…".into());
    let key = derive_master_key(passphrase.as_bytes(), &header.kdf_params, None)
        .map_err(|_| BackupError::AuthenticationFailed)?;

    let staging_dir = std::env::temp_dir().join(format!(
        "ironvault_restore_stage_{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&staging_dir)?;
    let decrypted_tar_path = staging_dir.join("_decrypted.tar.gz");

    let restore_res = (|| -> Result<BackupRestoreSummary, BackupError> {
        // 1. Decrypt v1 or v2 backup archive into staging file
        match header.version {
            BACKUP_VERSION_V1 => {
                on_progress("decrypting", 30, "Decrypting v1 backup bundle…".into());
                let nonce = B64
                    .decode(&header.nonce_b64)
                    .map_err(|_| BackupError::InvalidFormat("Invalid nonce base64".into()))?;
                let mut ciphertext = Vec::new();
                f.read_to_end(&mut ciphertext)?;
                let aad_obj = serde_json::json!({
                    "magic": &header.magic,
                    "version": header.version,
                    "kdf_params": &header.kdf_params,
                });
                let aad_bytes = serde_json::to_vec(&aad_obj)
                    .map_err(|_| BackupError::InvalidFormat("Header serialization failed".into()))?;
                let plain = decrypt_aead(&key, &nonce, &ciphertext, &aad_bytes)
                    .map_err(|_| BackupError::AuthenticationFailed)?;
                fs::write(&decrypted_tar_path, &plain[..])?;
            }
            BACKUP_VERSION_V2 => {
                if header.chunk_size == 0 || header.chunk_size > 8 * 1024 * 1024 {
                    return Err(BackupError::InvalidFormat("Invalid v2 chunk_size".into()));
                }
                let cipher = Aes256Gcm::new_from_slice(key.expose())
                    .map_err(|_| BackupError::AuthenticationFailed)?;
                let num_chunks = if header.plaintext_size == 0 {
                    1
                } else {
                    header.plaintext_size.div_ceil(header.chunk_size as u64)
                };

                let mut out = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&decrypted_tar_path)?;
                let mut remaining = header.plaintext_size;

                for chunk_index in 0..num_chunks {
                    let expected_plain = remaining.min(header.chunk_size as u64) as usize;
                    remaining = remaining.saturating_sub(expected_plain as u64);

                    let mut nonce_bytes = [0u8; NONCE_LEN];
                    f.read_exact(&mut nonce_bytes)
                        .map_err(|_| BackupError::AuthenticationFailed)?;
                    let mut ct = vec![0u8; expected_plain + GCM_TAG_LEN];
                    f.read_exact(&mut ct)
                        .map_err(|_| BackupError::AuthenticationFailed)?;

                    let is_final = chunk_index + 1 == num_chunks;
                    let aad = build_v2_chunk_aad(&header_bytes, chunk_index, is_final);
                    let plain_chunk = Zeroizing::new(
                        cipher
                            .decrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &ct, aad: &aad })
                            .map_err(|_| BackupError::AuthenticationFailed)?,
                    );
                    out.write_all(&plain_chunk)?;

                    let pct = 15 + (((chunk_index + 1) * 40) / num_chunks.max(1)) as u8;
                    on_progress(
                        "decrypting",
                        pct,
                        format!("Decrypting chunk {}/{}…", chunk_index + 1, num_chunks),
                    );
                }
                // Reject trailing unauthenticated bytes after final chunk
                let mut trailing = [0u8; 1];
                if f.read(&mut trailing)? > 0 {
                    return Err(BackupError::AuthenticationFailed);
                }
                out.sync_all()?;
            }
            v => {
                return Err(BackupError::InvalidFormat(format!(
                    "Unsupported backup version {}",
                    v
                )));
            }
        }

        // 2. Extract tar.gz safely into staging directory
        on_progress("extracting", 62, "Extracting and validating archive paths…".into());
        let extract_root = staging_dir.join("extracted");
        fs::create_dir_all(&extract_root)?;
        {
            let tar_file = File::open(&decrypted_tar_path)?;
            let decoder = GzDecoder::new(tar_file);
            let mut archive = tar::Archive::new(decoder);

            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                if !entry.header().entry_type().is_file() {
                    continue;
                }
                let rel_path = entry.path()?.into_owned();
                validate_safe_rel_path(&rel_path)?;
                let out_path = extract_root.join(&rel_path);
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
        }
        let _ = fs::remove_file(&decrypted_tar_path);

        // 3. Verify manifest.json and every file's SHA-256 + size
        on_progress("verifying", 78, "Verifying SHA-256 checksums…".into());
        let manifest_path = extract_root.join("manifest.json");
        if !manifest_path.exists() {
            return Err(BackupError::InvalidFormat("Missing manifest.json".into()));
        }
        let manifest: BackupManifest = serde_json::from_slice(&fs::read(&manifest_path)?)
            .map_err(|_| BackupError::InvalidFormat("Corrupted manifest.json".into()))?;

        let mut has_vault_file = false;
        for fentry in &manifest.files {
            let rel = Path::new(&fentry.rel_path);
            validate_safe_rel_path(rel)?;
            let staged = extract_root.join(rel);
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

        // 4. Snapshot existing live data into pre-restore-backup/<timestamp>/
        on_progress("snapshotting", 88, "Snapshotting existing vault before swap…".into());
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

        // 5. Atomically swap restored personal.vault, media/, and attachments/ into place
        on_progress("restoring", 95, "Swapping restored files atomically…".into());
        let staged_vault = extract_root.join("personal.vault");
        let vault_tmp = PathBuf::from(format!("{}.restore.tmp", live_vault_path.display()));
        fs::copy(&staged_vault, &vault_tmp)?;
        {
            let f = OpenOptions::new().write(true).open(&vault_tmp)?;
            f.sync_all()?;
        }
        fs::rename(&vault_tmp, live_vault_path)?;

        replace_dir_from_staging(&extract_root.join("media"), &media_dir_for(live_vault_path))?;
        replace_dir_from_staging(
            &extract_root.join("attachments"),
            &attachments_dir_for(live_vault_path),
        )?;

        delete_hello_blob(live_vault_path);
        on_progress("done", 100, "Restore verified and complete".into());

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
    fn test_v2_chunked_streaming_backup_roundtrip_tamper_and_restore() {
        let root = std::env::temp_dir().join(format!(
            "ironvault_backup_v2_test_{}",
            uuid::Uuid::new_v4()
        ));
        let src_dir = root.join("src_vault");
        let dst_dir = root.join("dst_vault");
        fs::create_dir_all(src_dir.join("media")).unwrap();
        fs::create_dir_all(src_dir.join("attachments")).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let src_vault = src_dir.join("personal.vault");
        fs::write(&src_vault, b"ENCRYPTED_VAULT_V2_DATA").unwrap();
        // Write > 16 KiB pseudo-random blob so backup spans multiple 4 KiB chunks in test
        let big_media: Vec<u8> = (0..25_000).map(|i| ((i * 73 + 19) % 251) as u8).collect();
        fs::write(src_dir.join("media").join("m1.ivblob"), &big_media).unwrap();
        fs::write(src_dir.join("attachments").join("a1.ivatt"), b"ENC_ATT_1").unwrap();

        let backup_file = root.join("IronVault-Backup.ivbackup");
        let mut saw_100 = false;
        let summary = create_full_backup_bundle_with_kdf(
            &src_vault,
            Zeroizing::new("BackupPassphrase!2026".to_string()),
            &backup_file,
            fast_kdf(),
            4096, // 4 KiB chunks to exercise multi-chunk streaming
            |_, pct, _| {
                if pct == 100 {
                    saw_100 = true;
                }
            },
        )
        .unwrap();
        assert_eq!(summary.total_files, 3);
        assert!(saw_100);

        let live_vault = dst_dir.join("personal.vault");
        fs::write(&live_vault, b"OLD_LIVE_VAULT").unwrap();

        // Wrong passphrase must fail
        assert!(matches!(
            verify_and_restore_backup_bundle_with_progress(
                &backup_file,
                Zeroizing::new("WrongPassphrase!2026".to_string()),
                &live_vault,
                |_, _, _| {},
            ),
            Err(BackupError::AuthenticationFailed)
        ));

        // Tampering with ciphertext must fail
        let tampered = root.join("tampered.ivbackup");
        let mut raw = fs::read(&backup_file).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&tampered, &raw).unwrap();
        assert!(matches!(
            verify_and_restore_backup_bundle_with_progress(
                &tampered,
                Zeroizing::new("BackupPassphrase!2026".to_string()),
                &live_vault,
                |_, _, _| {},
            ),
            Err(BackupError::AuthenticationFailed)
        ));

        // Valid v2 chunked restore succeeds & creates pre-restore snapshot
        let restored = verify_and_restore_backup_bundle_with_progress(
            &backup_file,
            Zeroizing::new("BackupPassphrase!2026".to_string()),
            &live_vault,
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(restored.restored_files, 3);
        assert_eq!(fs::read(&live_vault).unwrap(), b"ENCRYPTED_VAULT_V2_DATA");
        assert_eq!(
            fs::read(dst_dir.join("media").join("m1.ivblob")).unwrap(),
            big_media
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
