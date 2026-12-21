use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{SecretKey256, KEY_LEN, NONCE_LEN};
use crate::vault::MediaKind;

pub const MEDIA_BLOB_MAGIC: &[u8; 8] = b"IVBLOB01";
pub const MEDIA_HEADER_LEN: usize = 56;
pub const MEDIA_GCM_TAG_LEN: usize = 16;
pub const DEFAULT_MEDIA_CHUNK_SIZE: u32 = 1024 * 1024; // 1 MiB
pub const MAX_MEDIA_CHUNK_SIZE: u32 = 8 * 1024 * 1024; // 8 MiB safety cap
pub const MAX_THUMBNAIL_BYTES: usize = 2 * 1024 * 1024; // 2 MiB max thumbnail
pub const MAX_RANGE_DECRYPT_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB hard per-request decrypt cap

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

fn unique_sibling_tmp(dest: &Path, tag: &str) -> PathBuf {
    let mut os = OsString::from(dest.as_os_str());
    os.push(format!(".{}.{}.tmp", tag, uuid::Uuid::new_v4().simple()));
    PathBuf::from(os)
}

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("Unsupported media file type: {0}")]
    UnsupportedType(String),
    #[error("Invalid media identifier")]
    InvalidId,
    #[error("Invalid or corrupted encrypted media header")]
    InvalidHeader,
    #[error("Encrypted media authentication failed (tampered or wrong key)")]
    AuthenticationFailed,
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Key derivation failed")]
    KdfFailed,
    #[error("Media blob not found on disk")]
    NotFound,
    #[error("Requested byte range is out of bounds")]
    InvalidRange,
    #[error("Thumbnail exceeds maximum allowed size")]
    ThumbnailTooLarge,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaVariant {
    Blob,
    Thumb,
}

impl MediaVariant {
    pub fn purpose_tag(self) -> &'static [u8] {
        match self {
            MediaVariant::Blob => b"blob",
            MediaVariant::Thumb => b"thumb",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            MediaVariant::Blob => "ivblob",
            MediaVariant::Thumb => "ivthumb",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MediaBlobHeader {
    pub chunk_size: u32,
    pub plaintext_size: u64,
    pub file_salt: [u8; 32],
}

impl MediaBlobHeader {
    pub fn to_bytes(&self) -> [u8; MEDIA_HEADER_LEN] {
        let mut buf = [0u8; MEDIA_HEADER_LEN];
        buf[0..8].copy_from_slice(MEDIA_BLOB_MAGIC);
        buf[8..12].copy_from_slice(&self.chunk_size.to_le_bytes());
        buf[12..20].copy_from_slice(&self.plaintext_size.to_le_bytes());
        buf[20..52].copy_from_slice(&self.file_salt);
        // bytes 52..56 reserved = 0
        buf
    }

    pub fn from_bytes(buf: &[u8; MEDIA_HEADER_LEN]) -> Result<Self, MediaError> {
        if &buf[0..8] != MEDIA_BLOB_MAGIC {
            return Err(MediaError::InvalidHeader);
        }
        let chunk_size = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if chunk_size == 0 || chunk_size > MAX_MEDIA_CHUNK_SIZE {
            return Err(MediaError::InvalidHeader);
        }
        let plaintext_size = u64::from_le_bytes(buf[12..20].try_into().unwrap());
        let mut file_salt = [0u8; 32];
        file_salt.copy_from_slice(&buf[20..52]);
        Ok(Self {
            chunk_size,
            plaintext_size,
            file_salt,
        })
    }

    pub fn num_chunks(&self) -> u64 {
        if self.plaintext_size == 0 {
            1
        } else {
            self.plaintext_size.div_ceil(self.chunk_size as u64)
        }
    }

    pub fn full_chunk_disk_len(&self) -> u64 {
        (NONCE_LEN + self.chunk_size as usize + MEDIA_GCM_TAG_LEN) as u64
    }

    pub fn expected_chunk_plaintext_len(&self, chunk_index: u64) -> usize {
        if self.plaintext_size == 0 {
            return 0;
        }
        let num_chunks = self.num_chunks();
        if chunk_index + 1 < num_chunks {
            self.chunk_size as usize
        } else {
            let rem = self.plaintext_size % (self.chunk_size as u64);
            if rem == 0 {
                self.chunk_size as usize
            } else {
                rem as usize
            }
        }
    }

    pub fn chunk_disk_offset(&self, chunk_index: u64) -> Result<u64, MediaError> {
        chunk_index
            .checked_mul(self.full_chunk_disk_len())
            .and_then(|off| off.checked_add(MEDIA_HEADER_LEN as u64))
            .ok_or(MediaError::InvalidHeader)
    }

    pub fn expected_total_disk_len(&self) -> Result<u64, MediaError> {
        let overhead_per_chunk = (NONCE_LEN + MEDIA_GCM_TAG_LEN) as u64;
        let num_chunks = self.num_chunks();
        let total_overhead = num_chunks
            .checked_mul(overhead_per_chunk)
            .ok_or(MediaError::InvalidHeader)?;
        (MEDIA_HEADER_LEN as u64)
            .checked_add(self.plaintext_size)
            .and_then(|v| v.checked_add(total_overhead))
            .ok_or(MediaError::InvalidHeader)
    }

    pub fn validate_against_disk_len(&self, disk_len: u64) -> Result<(), MediaError> {
        let expected = self.expected_total_disk_len()?;
        if disk_len != expected {
            return Err(MediaError::InvalidHeader);
        }
        Ok(())
    }
}

/// Validates that a media ID contains only safe filename characters (UUID/hex/hyphen).
pub fn validate_media_id(media_id: &str) -> Result<(), MediaError> {
    if media_id.is_empty() || media_id.len() > 64 {
        return Err(MediaError::InvalidId);
    }
    if !media_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(MediaError::InvalidId);
    }
    Ok(())
}

/// Returns the encrypted media directory located alongside the `.vault` file.
pub fn media_dir_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map(|p| p.join("media"))
        .unwrap_or_else(|| PathBuf::from(".").join("media"))
}

pub fn media_file_path(
    media_dir: &Path,
    media_id: &str,
    variant: MediaVariant,
) -> Result<PathBuf, MediaError> {
    validate_media_id(media_id)?;
    Ok(media_dir.join(format!("{}.{}", media_id, variant.extension())))
}

/// Detects supported picture/video MIME type and `MediaKind` from file extension.
pub fn detect_media_type(path: &Path) -> Result<(MediaKind, &'static str), MediaError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "jpg" | "jpeg" => Ok((MediaKind::Image, "image/jpeg")),
        "png" => Ok((MediaKind::Image, "image/png")),
        "webp" => Ok((MediaKind::Image, "image/webp")),
        "gif" => Ok((MediaKind::Image, "image/gif")),
        "bmp" => Ok((MediaKind::Image, "image/bmp")),
        "avif" => Ok((MediaKind::Image, "image/avif")),
        "ico" => Ok((MediaKind::Image, "image/x-icon")),
        "mp4" | "m4v" => Ok((MediaKind::Video, "video/mp4")),
        "webm" => Ok((MediaKind::Video, "video/webm")),
        "mov" => Ok((MediaKind::Video, "video/quicktime")),
        "mkv" => Ok((MediaKind::Video, "video/x-matroska")),
        "ogv" | "ogg" => Ok((MediaKind::Video, "video/ogg")),
        _ => Err(MediaError::UnsupportedType(if ext.is_empty() {
            "unknown".to_string()
        } else {
            format!(".{}", ext)
        })),
    }
}

/// Derives an independent 256-bit AES-GCM key for a specific media blob or thumbnail
/// from the vault's `VaultKey` using HKDF-SHA256.
fn derive_media_file_key(
    vault_key: &SecretKey256,
    file_salt: &[u8; 32],
    media_id: &str,
    variant: MediaVariant,
) -> Result<SecretKey256, MediaError> {
    let hk = Hkdf::<Sha256>::new(Some(file_salt), vault_key.expose());
    let mut info = Vec::with_capacity(32 + media_id.len());
    info.extend_from_slice(b"IronVault-MediaKey-v1|");
    info.extend_from_slice(media_id.as_bytes());
    info.push(b'|');
    info.extend_from_slice(variant.purpose_tag());

    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| MediaError::KdfFailed)?;
    Ok(SecretKey256::from_bytes_mut(&mut okm))
}

/// Constructs canonical AAD for a chunk binding magic, media_id, variant, header fields,
/// chunk index, and final-chunk flag. Prevents chunk reordering, truncation, or transplant.
fn build_chunk_aad(
    media_id: &str,
    variant: MediaVariant,
    header: &MediaBlobHeader,
    chunk_index: u64,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(80 + media_id.len());
    aad.extend_from_slice(MEDIA_BLOB_MAGIC);
    aad.push(b'|');
    aad.extend_from_slice(media_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(variant.purpose_tag());
    aad.extend_from_slice(&header.file_salt);
    aad.extend_from_slice(&header.chunk_size.to_le_bytes());
    aad.extend_from_slice(&header.plaintext_size.to_le_bytes());
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Streams a plaintext file from `src_path` and atomically writes an authenticated,
/// chunk-encrypted `.ivblob` file into `media_dir`. Returns plaintext size in bytes.
pub fn encrypt_file_to_blob(
    src_path: &Path,
    media_dir: &Path,
    media_id: &str,
    vault_key: &SecretKey256,
    chunk_size: u32,
) -> Result<u64, MediaError> {
    validate_media_id(media_id)?;
    let chunk_size = chunk_size.clamp(4096, MAX_MEDIA_CHUNK_SIZE);

    let mut src = File::open(src_path)?;
    let plaintext_size = src.metadata()?.len();

    fs::create_dir_all(media_dir)?;
    let dest_path = media_file_path(media_dir, media_id, MediaVariant::Blob)?;
    let mut tmp_guard = TempFileGuard::new(unique_sibling_tmp(&dest_path, "ivblob"));

    encrypt_reader_to_path(
        &mut src,
        plaintext_size,
        tmp_guard.path(),
        media_id,
        MediaVariant::Blob,
        vault_key,
        chunk_size,
    )?;
    fs::rename(tmp_guard.path(), &dest_path)?;
    tmp_guard.disarm();
    Ok(plaintext_size)
}

/// Atomically encrypts raw bytes (e.g. a thumbnail) into `<media_id>.ivthumb`.
pub fn encrypt_bytes_to_variant(
    plaintext: &[u8],
    media_dir: &Path,
    media_id: &str,
    variant: MediaVariant,
    vault_key: &SecretKey256,
) -> Result<(), MediaError> {
    validate_media_id(media_id)?;
    if variant == MediaVariant::Thumb && plaintext.len() > MAX_THUMBNAIL_BYTES {
        return Err(MediaError::ThumbnailTooLarge);
    }

    fs::create_dir_all(media_dir)?;
    let dest_path = media_file_path(media_dir, media_id, variant)?;
    let mut tmp_guard = TempFileGuard::new(unique_sibling_tmp(&dest_path, "ivvar"));

    let mut cursor = std::io::Cursor::new(plaintext);
    encrypt_reader_to_path(
        &mut cursor,
        plaintext.len() as u64,
        tmp_guard.path(),
        media_id,
        variant,
        vault_key,
        DEFAULT_MEDIA_CHUNK_SIZE,
    )?;
    fs::rename(tmp_guard.path(), &dest_path)?;
    tmp_guard.disarm();
    Ok(())
}

fn encrypt_reader_to_path<R: Read>(
    reader: &mut R,
    plaintext_size: u64,
    tmp_path: &Path,
    media_id: &str,
    variant: MediaVariant,
    vault_key: &SecretKey256,
    chunk_size: u32,
) -> Result<(), MediaError> {
    let mut file_salt = [0u8; 32];
    OsRng.fill_bytes(&mut file_salt);

    let header = MediaBlobHeader {
        chunk_size,
        plaintext_size,
        file_salt,
    };

    let file_key = derive_media_file_key(vault_key, &file_salt, media_id, variant)?;
    let cipher =
        Aes256Gcm::new_from_slice(file_key.expose()).map_err(|_| MediaError::EncryptionFailed)?;

    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp_path)?;

    out.write_all(&header.to_bytes())?;

    let num_chunks = header.num_chunks();
    let mut buf = Zeroizing::new(vec![0u8; chunk_size as usize]);
    let mut total_written: u64 = 0;

    for chunk_index in 0..num_chunks {
        let expected_len = header.expected_chunk_plaintext_len(chunk_index);
        let slice = &mut buf[..expected_len];
        if expected_len > 0 {
            reader.read_exact(slice)?;
        }
        let is_final = chunk_index + 1 == num_chunks;
        let aad = build_chunk_aad(media_id, variant, &header, chunk_index, is_final);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: slice, aad: &aad })
            .map_err(|_| MediaError::EncryptionFailed)?;

        out.write_all(&nonce_bytes)?;
        out.write_all(&ciphertext)?;
        total_written += expected_len as u64;
    }

    if total_written != plaintext_size {
        return Err(MediaError::EncryptionFailed);
    }

    // Probe 1 byte past expected EOF so a source file growing concurrently during import
    // fails cleanly rather than being silently truncated (especially before delete_originals!).
    let mut probe = [0u8; 1];
    if reader.read(&mut probe)? > 0 {
        return Err(MediaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Source media file was modified while encrypting — aborting import to prevent truncation",
        )));
    }

    out.sync_all()?;
    Ok(())
}

/// Reads and validates the encrypted media header against the actual disk length without decrypting chunks.
pub fn read_media_header(
    media_dir: &Path,
    media_id: &str,
    variant: MediaVariant,
) -> Result<MediaBlobHeader, MediaError> {
    let path = media_file_path(media_dir, media_id, variant)?;
    if !path.exists() {
        return Err(MediaError::NotFound);
    }
    let mut f = File::open(&path)?;
    let disk_len = f.metadata()?.len();
    let mut hdr_bytes = [0u8; MEDIA_HEADER_LEN];
    f.read_exact(&mut hdr_bytes)
        .map_err(|_| MediaError::InvalidHeader)?;
    let header = MediaBlobHeader::from_bytes(&hdr_bytes)?;
    header.validate_against_disk_len(disk_len)?;
    Ok(header)
}

/// Decrypts an arbitrary inclusive byte range `[start..=end]` directly from the encrypted
/// chunked file in O(range_len) time and memory — enabling smooth HTTP Range video seeking
/// with zero temporary files on disk.
pub fn decrypt_media_range(
    media_dir: &Path,
    media_id: &str,
    variant: MediaVariant,
    vault_key: &SecretKey256,
    start: u64,
    end: u64,
) -> Result<(Vec<u8>, u64), MediaError> {
    let path = media_file_path(media_dir, media_id, variant)?;
    if !path.exists() {
        return Err(MediaError::NotFound);
    }

    let mut f = File::open(&path)?;
    let disk_len = f.metadata()?.len();
    let mut hdr_bytes = [0u8; MEDIA_HEADER_LEN];
    f.read_exact(&mut hdr_bytes)
        .map_err(|_| MediaError::InvalidHeader)?;
    let header = MediaBlobHeader::from_bytes(&hdr_bytes)?;
    header.validate_against_disk_len(disk_len)?;
    let total = header.plaintext_size;

    let file_key = derive_media_file_key(vault_key, &header.file_salt, media_id, variant)?;
    let cipher = Aes256Gcm::new_from_slice(file_key.expose())
        .map_err(|_| MediaError::AuthenticationFailed)?;

    if total == 0 {
        if start == 0 && end == 0 {
            // Still authenticate chunk 0 so tampering on empty files is detected
            let _ = decrypt_single_chunk(&mut f, &cipher, &header, media_id, variant, 0)?;
            return Ok((Vec::new(), 0));
        }
        return Err(MediaError::InvalidRange);
    }

    if start >= total || end < start || end >= total {
        return Err(MediaError::InvalidRange);
    }

    let range_len = end - start + 1;
    if range_len > MAX_RANGE_DECRYPT_BYTES {
        return Err(MediaError::InvalidRange);
    }

    let chunk_size_u64 = header.chunk_size as u64;
    let first_chunk = start / chunk_size_u64;
    let last_chunk = end / chunk_size_u64;
    let out_len = range_len as usize;
    let mut output = Vec::with_capacity(out_len);

    for chunk_index in first_chunk..=last_chunk {
        let plain_chunk =
            decrypt_single_chunk(&mut f, &cipher, &header, media_id, variant, chunk_index)?;

        let chunk_start_byte = chunk_index * chunk_size_u64;
        let slice_start = if chunk_index == first_chunk {
            (start - chunk_start_byte) as usize
        } else {
            0
        };
        let slice_end = if chunk_index == last_chunk {
            (end - chunk_start_byte + 1) as usize
        } else {
            plain_chunk.len()
        };

        output.extend_from_slice(&plain_chunk[slice_start..slice_end]);
    }

    Ok((output, total))
}

fn decrypt_single_chunk(
    file: &mut File,
    cipher: &Aes256Gcm,
    header: &MediaBlobHeader,
    media_id: &str,
    variant: MediaVariant,
    chunk_index: u64,
) -> Result<Zeroizing<Vec<u8>>, MediaError> {
    let offset = header.chunk_disk_offset(chunk_index)?;
    file.seek(SeekFrom::Start(offset))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    file.read_exact(&mut nonce_bytes)
        .map_err(|_| MediaError::AuthenticationFailed)?;

    let expected_plain_len = header.expected_chunk_plaintext_len(chunk_index);
    let mut ct = vec![0u8; expected_plain_len + MEDIA_GCM_TAG_LEN];
    file.read_exact(&mut ct)
        .map_err(|_| MediaError::AuthenticationFailed)?;

    let is_final = chunk_index + 1 == header.num_chunks();
    let aad = build_chunk_aad(media_id, variant, header, chunk_index, is_final);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plain = cipher
        .decrypt(nonce, Payload { msg: &ct, aad: &aad })
        .map_err(|_| MediaError::AuthenticationFailed)?;

    Ok(Zeroizing::new(plain))
}

/// Streams a full encrypted media blob directly to an explicit user-chosen export path
/// chunk-by-chunk (constant low memory usage even for multi-GB videos).
pub fn export_blob_to_file(
    media_dir: &Path,
    media_id: &str,
    vault_key: &SecretKey256,
    dest_path: &Path,
) -> Result<(), MediaError> {
    let src_path = media_file_path(media_dir, media_id, MediaVariant::Blob)?;
    if !src_path.exists() {
        return Err(MediaError::NotFound);
    }

    let mut f = File::open(&src_path)?;
    let disk_len = f.metadata()?.len();
    let mut hdr_bytes = [0u8; MEDIA_HEADER_LEN];
    f.read_exact(&mut hdr_bytes)
        .map_err(|_| MediaError::InvalidHeader)?;
    let header = MediaBlobHeader::from_bytes(&hdr_bytes)?;
    header.validate_against_disk_len(disk_len)?;

    let file_key = derive_media_file_key(vault_key, &header.file_salt, media_id, MediaVariant::Blob)?;
    let cipher = Aes256Gcm::new_from_slice(file_key.expose())
        .map_err(|_| MediaError::AuthenticationFailed)?;

    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    // RAII guard ensures decrypted plaintext temp file is ALWAYS deleted if write OR fs::rename fails!
    let mut tmp_guard = TempFileGuard::new(unique_sibling_tmp(dest_path, "ironvault"));
    {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp_guard.path())?;

        let num_chunks = header.num_chunks();
        for chunk_index in 0..num_chunks {
            let plain = decrypt_single_chunk(
                &mut f,
                &cipher,
                &header,
                media_id,
                MediaVariant::Blob,
                chunk_index,
            )?;
            out.write_all(&plain)?;
        }
        out.sync_all()?;
    }
    fs::rename(tmp_guard.path(), dest_path)?;
    tmp_guard.disarm();
    Ok(())
}

/// Deletes a single media variant file with brief retry on transient Windows sharing violations.
pub fn delete_media_variant(media_dir: &Path, media_id: &str, variant: MediaVariant) {
    if let Ok(p) = media_file_path(media_dir, media_id, variant) {
        for attempt in 0..5 {
            match fs::remove_file(&p) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) => {
                    if attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
            }
        }
    }
}

/// Deletes both `.ivblob` and `.ivthumb` files for a purged media item (ignoring NotFound).
pub fn delete_media_blobs(media_dir: &Path, media_id: &str) {
    for variant in [MediaVariant::Blob, MediaVariant::Thumb] {
        delete_media_variant(media_dir, media_id, variant);
    }
}

/// Parses an HTTP `Range` header of the form `bytes=START-END`, `bytes=START-`, or `bytes=-SUFFIX`
/// (case-insensitive `bytes=` prefix), clamping ALL forms strictly to `max_window`.
pub fn parse_http_range(range_header: &str, total_len: u64, max_window: u64) -> Option<(u64, u64)> {
    if total_len == 0 || max_window == 0 {
        return None;
    }
    let trimmed = range_header.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = &trimmed[6..];
    // Take first range if multiple are comma-separated
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;

    if start_s.is_empty() {
        // Suffix range: bytes=-N (clamped to max_window to prevent unbounded OOM allocation)
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let clamped_suffix = suffix.min(max_window);
        let start = total_len.saturating_sub(clamped_suffix);
        let end = total_len - 1;
        return Some((start, end));
    }

    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }

    let max_end = start
        .saturating_add(max_window)
        .saturating_sub(1)
        .min(total_len - 1);

    let end = if end_s.is_empty() {
        max_end
    } else {
        let parsed_end: u64 = end_s.parse().ok()?;
        if parsed_end < start {
            return None;
        }
        parsed_end.min(max_end)
    };

    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_media_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ironvault_media_test_{}_{}",
            label,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_chunked_encrypt_range_decrypt_and_export() {
        let dir = temp_media_dir("roundtrip");
        let src_file = dir.join("sample.mp4");

        // Create 250 KiB pseudo-random test payload spanning multiple 64 KiB chunks
        let mut original = vec![0u8; 250 * 1024 + 137];
        for (i, b) in original.iter_mut().enumerate() {
            *b = ((i * 31 + 17) % 251) as u8;
        }
        fs::write(&src_file, &original).unwrap();

        let vault_key = SecretKey256::generate();
        let media_id = uuid::Uuid::new_v4().to_string();

        let written_size =
            encrypt_file_to_blob(&src_file, &dir, &media_id, &vault_key, 64 * 1024).unwrap();
        assert_eq!(written_size, original.len() as u64);

        // Full range decrypt
        let (full, total) = decrypt_media_range(
            &dir,
            &media_id,
            MediaVariant::Blob,
            &vault_key,
            0,
            (original.len() - 1) as u64,
        )
        .unwrap();
        assert_eq!(total, original.len() as u64);
        assert_eq!(full, original);

        // Cross-chunk partial range (simulating video seek across chunks 1..=3)
        let start = 64 * 1024 - 100;
        let end = 64 * 1024 * 3 + 50;
        let (slice, _) = decrypt_media_range(
            &dir,
            &media_id,
            MediaVariant::Blob,
            &vault_key,
            start as u64,
            end as u64,
        )
        .unwrap();
        assert_eq!(slice, &original[start..=end]);

        // Streamed export to disk
        let export_file = dir.join("exported.mp4");
        export_blob_to_file(&dir, &media_id, &vault_key, &export_file).unwrap();
        let exported = fs::read(&export_file).unwrap();
        assert_eq!(exported, original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tampering_or_wrong_key_or_chunk_swap_fails() {
        let dir = temp_media_dir("tamper");
        let src_file = dir.join("photo.jpg");
        let original = vec![42u8; 140 * 1024]; // 3 chunks at 64 KiB
        fs::write(&src_file, &original).unwrap();

        let vault_key = SecretKey256::generate();
        let wrong_key = SecretKey256::generate();
        let media_id = uuid::Uuid::new_v4().to_string();

        encrypt_file_to_blob(&src_file, &dir, &media_id, &vault_key, 64 * 1024).unwrap();

        // 1. Wrong VaultKey must fail
        let wrong_res =
            decrypt_media_range(&dir, &media_id, MediaVariant::Blob, &wrong_key, 0, 100);
        assert!(matches!(wrong_res, Err(MediaError::AuthenticationFailed)));

        // 2. Transplanting blob under a different media_id must fail AAD + HKDF
        let other_id = uuid::Uuid::new_v4().to_string();
        let blob_path = media_file_path(&dir, &media_id, MediaVariant::Blob).unwrap();
        let transplanted = media_file_path(&dir, &other_id, MediaVariant::Blob).unwrap();
        fs::copy(&blob_path, &transplanted).unwrap();
        let transplant_res =
            decrypt_media_range(&dir, &other_id, MediaVariant::Blob, &vault_key, 0, 100);
        assert!(matches!(
            transplant_res,
            Err(MediaError::AuthenticationFailed)
        ));

        // 3. Swapping chunk 0 and chunk 1 on disk must fail AAD chunk_index verification
        let mut raw = fs::read(&blob_path).unwrap();
        let chunk_disk_len = NONCE_LEN + 64 * 1024 + MEDIA_GCM_TAG_LEN;
        let c0 = raw[MEDIA_HEADER_LEN..MEDIA_HEADER_LEN + chunk_disk_len].to_vec();
        let c1 = raw[MEDIA_HEADER_LEN + chunk_disk_len..MEDIA_HEADER_LEN + chunk_disk_len * 2]
            .to_vec();
        raw[MEDIA_HEADER_LEN..MEDIA_HEADER_LEN + chunk_disk_len].copy_from_slice(&c1);
        raw[MEDIA_HEADER_LEN + chunk_disk_len..MEDIA_HEADER_LEN + chunk_disk_len * 2]
            .copy_from_slice(&c0);
        fs::write(&blob_path, &raw).unwrap();

        let swap_res = decrypt_media_range(&dir, &media_id, MediaVariant::Blob, &vault_key, 0, 100);
        assert!(matches!(swap_res, Err(MediaError::AuthenticationFailed)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_http_range_parsing() {
        assert_eq!(parse_http_range("bytes=0-99", 1000, 500), Some((0, 99)));
        assert_eq!(parse_http_range("bytes=0-", 1000, 500), Some((0, 499)));
        assert_eq!(parse_http_range("bytes=800-", 1000, 500), Some((800, 999)));
        assert_eq!(parse_http_range("bytes=-100", 1000, 500), Some((900, 999)));
        assert_eq!(parse_http_range("bytes=1000-", 1000, 500), None);
        // Regression checks (HIGH-14): explicit end & suffix clamped to max_window, case-insensitive, max_window == 0 rejected
        assert_eq!(parse_http_range("BYTES=0-9999", 10_000, 500), Some((0, 499)));
        assert_eq!(parse_http_range("bytes=-9999", 10_000, 500), Some((9500, 9999)));
        assert_eq!(parse_http_range("bytes=0-10", 1000, 0), None);
        assert_eq!(parse_http_range("bytes=50-10", 1000, 500), None);
    }
}
