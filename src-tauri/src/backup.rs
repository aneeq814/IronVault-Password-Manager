use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::attachments::attachments_dir_for;
use crate::crypto::{
    decrypt_aead, derive_master_key, validate_kdf_params, KdfParams, NONCE_LEN,
};
use crate::media::media_dir_for;
use crate::pin_unlock::wipe_pin_blob;
use crate::windows_hello::delete_hello_blob;

pub const BACKUP_MAGIC: &str = "IRONVAULT_BACKUP";
pub const BACKUP_VERSION_V1: u32 = 1;
pub const BACKUP_VERSION_V2: u32 = 2; // Chunked streaming AES-256-GCM
pub const BACKUP_CHUNK_SIZE: u32 = 1024 * 1024; // 1 MiB
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_V1_CIPHERTEXT_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap for legacy V1
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB cap for manifest.json
const MAX_ARCHIVE_ENTRY_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB per entry
const MAX_TOTAL_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB total restore cap
const GCM_TAG_LEN: usize = 16;

struct TempFileGuard(Option<PathBuf>);
impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

struct TempDirGuard(Option<PathBuf>);
impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn unique_sibling_tmp(dest: &Path, tag: &str) -> PathBuf {
    let mut os = OsString::from(dest.as_os_str());
    os.push(format!(".{}.{}.tmp", tag, uuid::Uuid::new_v4().simple()));
    PathBuf::from(os)
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes_read: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_read: 0,
        }
    }
    fn finish(self) -> (String, u64) {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{:02x}", b);
        }
        (out, self.bytes_read)
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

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

fn sha256_bytes_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn sha256_file_hex(path: &Path) -> Result<(String, u64), BackupError> {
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

fn is_allowed_dir_entry(prefix: &str, name: &str) -> bool {
    if name.ends_with(".tmp") || name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    match prefix {
        "media" => lower.ends_with(".ivblob") || lower.ends_with(".ivthumb"),
        "attachments" => lower.ends_with(".ivatt"),
        _ => false,
    }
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
            if !is_allowed_dir_entry(prefix, name) {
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
    // Snapshot encrypted personal.vault bytes ONCE so concurrent vault activity can never
    // desync the tar entry from its manifest SHA-256 checksum.
    let vault_bytes = fs::read(vault_path)?;
    let vault_hash = sha256_bytes_hex(&vault_bytes);
    let vault_size = vault_bytes.len() as u64;

    let mut extra_files: Vec<(String, PathBuf)> = Vec::new();
    collect_dir_files(&media_dir_for(vault_path), "media", &mut extra_files)?;
    collect_dir_files(&attachments_dir_for(vault_path), "attachments", &mut extra_files)?;
    let total_files = 1 + extra_files.len();

    ensure_parent_dir(dest_path)?;

    // 1. Stream tar.gz archive into a sibling staging file on the destination volume (not C:\%TEMP%),
    // hashing the EXACT bytes written into the tar so manifest.json is 100% TOCTOU-free!
    let stage_tar_guard = TempFileGuard::new(unique_sibling_tmp(dest_path, "ivstage"));
    let mut manifest_entries = Vec::with_capacity(total_files);

    {
        let stage_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(stage_tar_guard.path())?;
        let encoder = GzEncoder::new(stage_file, Compression::fast());
        let mut tar_builder = tar::Builder::new(encoder);

        on_progress(
            "archiving",
            10,
            format!("Packaging 1/{}: personal.vault", total_files),
        );
        let mut v_hdr = tar::Header::new_gnu();
        v_hdr.set_size(vault_size);
        v_hdr.set_mode(0o600);
        v_hdr.set_mtime(0);
        v_hdr.set_cksum();
        tar_builder.append_data(&mut v_hdr, "personal.vault", Cursor::new(&vault_bytes))?;
        manifest_entries.push(ManifestFileEntry {
            rel_path: "personal.vault".to_string(),
            size_bytes: vault_size,
            sha256: vault_hash,
        });

        for (idx, (rel_path, abs_path)) in extra_files.iter().enumerate() {
            let pct = 10 + (((idx + 2) * 42) / total_files.max(1)) as u8;
            on_progress(
                "archiving",
                pct.min(54),
                format!("Packaging {}/{}: {}", idx + 2, total_files, rel_path),
            );
            let f = File::open(abs_path)?;
            let file_size = f.metadata()?.len();
            let mut h_hdr = tar::Header::new_gnu();
            h_hdr.set_size(file_size);
            h_hdr.set_mode(0o600);
            h_hdr.set_mtime(0);
            h_hdr.set_cksum();

            let mut hashing_reader = HashingReader::new(f.take(file_size));
            tar_builder.append_data(&mut h_hdr, rel_path, &mut hashing_reader)?;
            let (hash, bytes_read) = hashing_reader.finish();
            if bytes_read != file_size {
                return Err(BackupError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("File '{}' changed size during backup", rel_path),
                )));
            }
            manifest_entries.push(ManifestFileEntry {
                rel_path: rel_path.clone(),
                size_bytes: file_size,
                sha256: hash,
            });
        }

        let manifest = BackupManifest {
            app_version: APP_VERSION.to_string(),
            exported_at: Utc::now().to_rfc3339(),
            files: manifest_entries.clone(),
        };
        let manifest_bytes =
            serde_json::to_vec_pretty(&manifest).map_err(|_| BackupError::EncryptionFailed)?;

        let mut m_hdr = tar::Header::new_gnu();
        m_hdr.set_size(manifest_bytes.len() as u64);
        m_hdr.set_mode(0o600);
        m_hdr.set_mtime(0);
        m_hdr.set_cksum();
        tar_builder.append_data(&mut m_hdr, "manifest.json", Cursor::new(&manifest_bytes))?;

        let encoder = tar_builder.into_inner()?;
        let finished_file = encoder.finish()?;
        finished_file.sync_all()?;
    }

    let plaintext_size = fs::metadata(stage_tar_guard.path())?.len();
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

    let mut tmp_dest_guard = TempFileGuard::new(unique_sibling_tmp(dest_path, "ivbak"));
    {
        let mut src = File::open(stage_tar_guard.path())?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp_dest_guard.path())?;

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
    }

    fs::rename(tmp_dest_guard.path(), dest_path)?;
    tmp_dest_guard.disarm();
    drop(stage_tar_guard);

    on_progress("verifying", 98, "Finalizing backup checksum…".into());
    let (bundle_hash, bundle_size) = sha256_file_hex(dest_path)?;
    on_progress("done", 100, "Backup bundle complete".into());
    Ok(BackupCreateSummary {
        dest_path: dest_path.to_string_lossy().to_string(),
        total_files: manifest_entries.len(),
        total_bytes: bundle_size,
        sha256: bundle_hash,
    })
}

fn is_windows_reserved_name(name: &str) -> bool {
    let base = name
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_safe_filename_component(name: &str) -> Result<(), BackupError> {
    if name.is_empty()
        || name.len() > 128
        || name.contains(['/', '\\', ':', '\0'])
        || name.ends_with('.')
        || name.ends_with(' ')
        || is_windows_reserved_name(name)
    {
        return Err(BackupError::UnsafeArchivePath);
    }
    Ok(())
}

/// Strictly allowlists archive paths to ONLY IronVault bundle entries:
/// - `manifest.json`
/// - `personal.vault`
/// - `media/<safe>.ivblob` | `media/<safe>.ivthumb`
/// - `attachments/<safe>.ivatt`
///
/// Returns the normalized forward-slash relative path string.
fn validate_allowed_archive_rel_path(rel: &Path) -> Result<String, BackupError> {
    if rel.is_absolute() {
        return Err(BackupError::UnsafeArchivePath);
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or(BackupError::UnsafeArchivePath)?;
                validate_safe_filename_component(s)?;
                parts.push(s.to_string());
            }
            _ => return Err(BackupError::UnsafeArchivePath),
        }
    }
    match parts.as_slice() {
        [single] if single == "manifest.json" || single == "personal.vault" => Ok(single.clone()),
        [dir, file] if (dir == "media" || dir == "attachments") && is_allowed_dir_entry(dir, file) => {
            Ok(format!("{}/{}", dir, file))
        }
        _ => Err(BackupError::UnsafeArchivePath),
    }
}

fn copy_dir_files_if_exists(
    src_dir: &Path,
    dst_dir: &Path,
    prefix: &str,
) -> Result<(), BackupError> {
    if !src_dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if is_allowed_dir_entry(prefix, name) {
                    fs::copy(&p, dst_dir.join(name))?;
                }
            }
        }
    }
    Ok(())
}

/// Atomically swaps `personal.vault`, `media/`, and `attachments/` on the same volume with
/// transactional rollback if ANY rename fails mid-swap (preventing mixed-VaultKey corruption).
fn transactional_swap_live_vault(
    extract_root: &Path,
    live_vault_path: &Path,
    live_parent: &Path,
) -> Result<(), BackupError> {
    let swap_id = uuid::Uuid::new_v4().simple().to_string();
    let live_media = media_dir_for(live_vault_path);
    let live_att = attachments_dir_for(live_vault_path);

    let staged_vault = extract_root.join("personal.vault");
    let staged_media = extract_root.join("media");
    let staged_att = extract_root.join("attachments");

    let old_vault = live_parent.join(format!(".ivold_vault_{}", swap_id));
    let old_media = live_parent.join(format!(".ivold_media_{}", swap_id));
    let old_att = live_parent.join(format!(".ivold_att_{}", swap_id));

    let mut moved_old_vault = false;
    let mut installed_new_vault = false;
    let mut moved_old_media = false;
    let mut installed_new_media = false;
    let mut moved_old_att = false;
    let mut installed_new_att = false;

    let res = (|| -> Result<(), BackupError> {
        // 1. Swap personal.vault
        if live_vault_path.exists() {
            fs::rename(live_vault_path, &old_vault)?;
            moved_old_vault = true;
        }
        fs::rename(&staged_vault, live_vault_path)?;
        installed_new_vault = true;

        // 2. Swap media/
        if live_media.exists() {
            fs::rename(&live_media, &old_media)?;
            moved_old_media = true;
        }
        if staged_media.exists() {
            fs::rename(&staged_media, &live_media)?;
            installed_new_media = true;
        }

        // 3. Swap attachments/
        if live_att.exists() {
            fs::rename(&live_att, &old_att)?;
            moved_old_att = true;
        }
        if staged_att.exists() {
            fs::rename(&staged_att, &live_att)?;
            installed_new_att = true;
        }

        Ok(())
    })();

    if let Err(err) = res {
        // Best-effort full rollback in reverse order so live vault stays 100% consistent!
        if installed_new_att {
            let _ = fs::rename(&live_att, &staged_att);
        }
        if moved_old_att {
            let _ = fs::rename(&old_att, &live_att);
        }
        if installed_new_media {
            let _ = fs::rename(&live_media, &staged_media);
        }
        if moved_old_media {
            let _ = fs::rename(&old_media, &live_media);
        }
        if installed_new_vault {
            let _ = fs::rename(live_vault_path, &staged_vault);
        }
        if moved_old_vault {
            let _ = fs::rename(&old_vault, live_vault_path);
        }
        return Err(err);
    }

    // All three swapped cleanly — remove old live copies
    if moved_old_vault {
        let _ = fs::remove_file(&old_vault);
    }
    if moved_old_media {
        let _ = fs::remove_dir_all(&old_media);
    }
    if moved_old_att {
        let _ = fs::remove_dir_all(&old_att);
    }
    Ok(())
}

/// Verifies GCM tags, header AAD, and every file's SHA-256 checksum inside a same-volume
/// staging directory (supporting both v1 single-blob and v2 chunked streaming `.ivbackup` bundles),
/// snapshots existing live data into `pre-restore-backup/`, and transactionally restores.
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
    // Validate Argon2id KDF parameters BEFORE allocating memory or running KDF!
    validate_kdf_params(&header.kdf_params)
        .map_err(|_| BackupError::InvalidFormat("Invalid Argon2id KDF parameters".into()))?;

    let live_parent = live_vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&live_parent)?;

    on_progress("kdf", 10, "Deriving Argon2id key…".into());
    let key = derive_master_key(passphrase.as_bytes(), &header.kdf_params, None)
        .map_err(|_| BackupError::AuthenticationFailed)?;

    // Stage on the SAME volume as live_vault_path so final swap is atomic O(1) rename with zero 2x %TEMP% copy!
    let staging_guard = TempDirGuard::new(live_parent.join(format!(
        ".ivrestore_stage_{}",
        uuid::Uuid::new_v4().simple()
    )));
    fs::create_dir_all(staging_guard.path())?;
    let decrypted_tar_path = staging_guard.path().join("_decrypted.tar.gz");

    let payload_file_bytes = file_len - (4 + header_len as u64);

    // 1. Decrypt v1 or v2 backup archive into staging file
    match header.version {
        BACKUP_VERSION_V1 => {
            if payload_file_bytes > MAX_V1_CIPHERTEXT_BYTES {
                return Err(BackupError::InvalidFormat(
                    "V1 backup exceeds maximum allowed size".into(),
                ));
            }
            on_progress("decrypting", 30, "Decrypting v1 backup bundle…".into());
            let nonce = B64
                .decode(&header.nonce_b64)
                .map_err(|_| BackupError::InvalidFormat("Invalid nonce base64".into()))?;
            let mut ciphertext = Vec::new();
            f.take(MAX_V1_CIPHERTEXT_BYTES + 1)
                .read_to_end(&mut ciphertext)?;
            if ciphertext.len() as u64 > MAX_V1_CIPHERTEXT_BYTES {
                return Err(BackupError::InvalidFormat(
                    "V1 backup exceeds maximum allowed size".into(),
                ));
            }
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
            let num_chunks = if header.plaintext_size == 0 {
                1
            } else {
                header.plaintext_size.div_ceil(header.chunk_size as u64)
            };
            // Pre-validate header.plaintext_size against actual file length to prevent spoofed headers
            let expected_payload_bytes = num_chunks
                .checked_mul((NONCE_LEN + GCM_TAG_LEN) as u64)
                .and_then(|ov| ov.checked_add(header.plaintext_size))
                .ok_or_else(|| BackupError::InvalidFormat("Backup size overflow".into()))?;
            if expected_payload_bytes != payload_file_bytes {
                return Err(BackupError::AuthenticationFailed);
            }

            let cipher = Aes256Gcm::new_from_slice(key.expose())
                .map_err(|_| BackupError::AuthenticationFailed)?;

            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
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

    // 2. Extract tar.gz safely into staging directory with strict allowlist, no overwrites, and size caps
    on_progress("extracting", 62, "Extracting and validating archive paths…".into());
    let extract_root = staging_guard.path().join("extracted");
    fs::create_dir_all(&extract_root)?;
    let mut extracted_data_files: HashSet<String> = HashSet::new();
    let mut total_extracted_bytes: u64 = 0;

    {
        let tar_file = File::open(&decrypted_tar_path)?;
        let decoder = GzDecoder::new(tar_file);
        let mut archive = tar::Archive::new(decoder);

        for entry_res in archive.entries()? {
            let entry = entry_res?;
            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                continue;
            }
            if !entry_type.is_file() {
                // Reject symlinks, hardlinks, FIFOs, devices inside backup archive
                return Err(BackupError::UnsafeArchivePath);
            }
            let rel_path = entry.path()?.into_owned();
            let norm_rel = validate_allowed_archive_rel_path(&rel_path)?;
            let out_path = extract_root.join(&norm_rel);
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let entry_cap = if norm_rel == "manifest.json" {
                MAX_MANIFEST_BYTES
            } else {
                MAX_ARCHIVE_ENTRY_BYTES
            };
            let mut out_file = OpenOptions::new()
                .write(true)
                .create_new(true) // Reject duplicate tar entries
                .open(&out_path)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        BackupError::InvalidFormat(format!(
                            "Duplicate archive entry: {}",
                            norm_rel
                        ))
                    } else {
                        BackupError::Io(e)
                    }
                })?;

            let copied = std::io::copy(&mut entry.take(entry_cap + 1), &mut out_file)?;
            if copied > entry_cap {
                return Err(BackupError::InvalidFormat(format!(
                    "Archive entry '{}' exceeds safety size limit",
                    norm_rel
                )));
            }
            total_extracted_bytes = total_extracted_bytes.saturating_add(copied);
            if total_extracted_bytes > MAX_TOTAL_ARCHIVE_BYTES {
                return Err(BackupError::InvalidFormat(
                    "Backup archive exceeds maximum total uncompressed size".into(),
                ));
            }
            out_file.sync_all()?;

            if norm_rel != "manifest.json" {
                extracted_data_files.insert(norm_rel);
            }
        }
    }
    let _ = fs::remove_file(&decrypted_tar_path);

    // 3. Verify manifest.json and strict 1-to-1 bijection with extracted files + SHA-256 + size
    on_progress("verifying", 78, "Verifying SHA-256 checksums…".into());
    let manifest_path = extract_root.join("manifest.json");
    if !manifest_path.exists() {
        return Err(BackupError::InvalidFormat("Missing manifest.json".into()));
    }
    let manifest: BackupManifest = serde_json::from_slice(&fs::read(&manifest_path)?)
        .map_err(|_| BackupError::InvalidFormat("Corrupted manifest.json".into()))?;

    let mut manifest_set: HashSet<String> = HashSet::new();
    let mut has_vault_file = false;
    for fentry in &manifest.files {
        let norm_rel = validate_allowed_archive_rel_path(Path::new(&fentry.rel_path))?;
        if norm_rel == "manifest.json" {
            return Err(BackupError::UnsafeArchivePath);
        }
        if !manifest_set.insert(norm_rel.clone()) {
            return Err(BackupError::InvalidFormat(format!(
                "Duplicate entry in manifest.json: {}",
                norm_rel
            )));
        }
        let staged = extract_root.join(&norm_rel);
        if !staged.exists() {
            return Err(BackupError::ChecksumMismatch(format!(
                "Missing file in archive: {}",
                norm_rel
            )));
        }
        let (actual_hash, actual_size) = sha256_file_hex(&staged)?;
        if actual_hash != fentry.sha256 || actual_size != fentry.size_bytes {
            return Err(BackupError::ChecksumMismatch(format!(
                "Checksum mismatch for {}",
                norm_rel
            )));
        }
        if norm_rel == "personal.vault" {
            has_vault_file = true;
        }
    }
    if !has_vault_file {
        return Err(BackupError::InvalidFormat(
            "Backup manifest does not contain personal.vault".into(),
        ));
    }
    // Reject any unmanifested rogue files extracted from the archive!
    if manifest_set != extracted_data_files {
        return Err(BackupError::ChecksumMismatch(
            "Archive contains unexpected unmanifested files".into(),
        ));
    }

    // 4. Snapshot existing live data into pre-restore-backup/backup-<ts>-<uuid8>/
    on_progress("snapshotting", 88, "Snapshotting existing vault before swap…".into());
    let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let snapshot_dir = live_parent
        .join("pre-restore-backup")
        .join(format!("backup-{}-{}", ts, suffix));
    fs::create_dir_all(&snapshot_dir)?;

    if live_vault_path.exists() {
        let vname = live_vault_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("personal.vault");
        fs::copy(live_vault_path, snapshot_dir.join(vname))?;
    }
    copy_dir_files_if_exists(
        &media_dir_for(live_vault_path),
        &snapshot_dir.join("media"),
        "media",
    )?;
    copy_dir_files_if_exists(
        &attachments_dir_for(live_vault_path),
        &snapshot_dir.join("attachments"),
        "attachments",
    )?;

    // 5. Transactionally swap restored personal.vault, media/, and attachments/ on the same volume
    on_progress("restoring", 95, "Swapping restored files atomically…".into());
    transactional_swap_live_vault(&extract_root, live_vault_path, &live_parent)?;

    // Invalidate BOTH Windows Hello and PIN quick-unlock blobs for the restored vault!
    delete_hello_blob(live_vault_path);
    wipe_pin_blob(live_vault_path);
    on_progress("done", 100, "Restore verified and complete".into());

    Ok(BackupRestoreSummary {
        app_version: manifest.app_version,
        exported_at: manifest.exported_at,
        restored_files: manifest.files.len(),
        pre_restore_backup_path: snapshot_dir.to_string_lossy().to_string(),
    })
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

    #[test]
    fn test_restore_wipes_pin_and_rejects_unmanifested_archive_files() {
        let root = std::env::temp_dir().join(format!(
            "ironvault_backup_sec_reg_{}",
            uuid::Uuid::new_v4()
        ));
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let src_vault = src_dir.join("personal.vault");
        fs::write(&src_vault, b"VALID_VAULT_BYTES").unwrap();

        let backup_file = root.join("good.ivbackup");
        create_full_backup_bundle_with_kdf(
            &src_vault,
            Zeroizing::new("BackupPassphrase!2026".to_string()),
            &backup_file,
            fast_kdf(),
            4096,
            |_, _, _| {},
        )
        .unwrap();

        // Plant a stale pin.bin next to live_vault -> restore MUST wipe it! (CRIT-07)
        let live_vault = dst_dir.join("personal.vault");
        fs::write(&live_vault, b"OLD_LIVE").unwrap();
        let pin_path = crate::pin_unlock::pin_blob_path_for(&live_vault);
        fs::write(&pin_path, b"STALE_PIN_BLOB").unwrap();
        assert!(pin_path.exists());

        verify_and_restore_backup_bundle_with_progress(
            &backup_file,
            Zeroizing::new("BackupPassphrase!2026".to_string()),
            &live_vault,
            |_, _, _| {},
        )
        .unwrap();
        assert!(!pin_path.exists(), "pin.bin must be wiped on backup restore");

        // Validate strict archive path allowlist rejects rogue/traversal/reserved paths (HIGH-19)
        assert!(validate_allowed_archive_rel_path(Path::new("../evil.vault")).is_err());
        assert!(validate_allowed_archive_rel_path(Path::new("media/CON.ivblob")).is_err());
        assert!(validate_allowed_archive_rel_path(Path::new("rogue.exe")).is_err());
        assert!(validate_allowed_archive_rel_path(Path::new("media/sub/a.ivblob")).is_err());
        assert!(validate_allowed_archive_rel_path(Path::new("personal.vault")).is_ok());
        assert!(validate_allowed_archive_rel_path(Path::new("media/abc.ivblob")).is_ok());
        assert!(validate_allowed_archive_rel_path(Path::new("attachments/xyz.ivatt")).is_ok());

        let _ = fs::remove_dir_all(&root);
    }
}
