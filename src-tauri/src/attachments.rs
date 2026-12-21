use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use chrono::Utc;
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{sha256_bytes, SecretKey256, KEY_LEN, NONCE_LEN};
use crate::vault::AttachmentMeta;

pub const ATTACHMENT_MAGIC: &[u8; 8] = b"IVATT001";
pub const MAX_ATTACHMENT_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB cap

#[derive(Debug, Error)]
pub enum AttachmentError {
    #[error("Attachment exceeds the maximum allowed size of 50 MB")]
    FileTooLarge,
    #[error("Invalid attachment identifier")]
    InvalidId,
    #[error("Attachment file not found on disk")]
    NotFound,
    #[error("Invalid encrypted attachment format")]
    InvalidFormat,
    #[error("Attachment authentication failed (tampered file, wrong key, or metadata mismatch)")]
    AuthenticationFailed,
    #[error("Attachment encryption failed")]
    EncryptionFailed,
    #[error("Key derivation failed")]
    KdfFailed,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn attachments_dir_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map(|p| p.join("attachments"))
        .unwrap_or_else(|| PathBuf::from(".").join("attachments"))
}

pub fn validate_attachment_id(id: &str) -> Result<(), AttachmentError> {
    if id.is_empty() || id.len() > 64 {
        return Err(AttachmentError::InvalidId);
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AttachmentError::InvalidId);
    }
    Ok(())
}

pub fn attachment_blob_path(
    attachments_dir: &Path,
    attachment_id: &str,
) -> Result<PathBuf, AttachmentError> {
    validate_attachment_id(attachment_id)?;
    Ok(attachments_dir.join(format!("{}.ivatt", attachment_id)))
}

fn derive_attachment_key(
    vault_key: &SecretKey256,
    attachment_id: &str,
) -> Result<SecretKey256, AttachmentError> {
    let hk = Hkdf::<Sha256>::new(Some(attachment_id.as_bytes()), vault_key.expose());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"IronVault-AttachmentKey-v1", &mut *okm)
        .map_err(|_| AttachmentError::KdfFailed)?;
    Ok(SecretKey256::from_bytes(*okm))
}

fn build_attachment_aad(
    attachment_id: &str,
    item_id: &str,
    filename: &str,
    size_bytes: u64,
) -> Vec<u8> {
    serde_json::json!({
        "magic": "IVATT001",
        "attachment_uuid": attachment_id,
        "item_id": item_id,
        "original_filename": filename,
        "byte_size": size_bytes,
    })
    .to_string()
    .into_bytes()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_bytes(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn guess_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "pem" | "crt" | "cer" | "key" | "pub" => "application/x-pem-file",
        "p12" | "pfx" => "application/x-pkcs12",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "zip" => "application/zip",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}

fn unique_temp_path(dest: &Path, suffix: &str) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(format!(".{}.{}", uuid::Uuid::new_v4(), suffix));
    PathBuf::from(os)
}

/// Encrypts raw bytes (<= 50 MiB) into `<attachments_dir>/<uuid>.ivatt`
/// using per-attachment HKDF-SHA256 key + AES-256-GCM with metadata AAD.
pub fn encrypt_bytes_to_attachment(
    plaintext: &[u8],
    filename: String,
    mime_type: String,
    attachments_dir: &Path,
    item_id: &str,
    vault_key: &SecretKey256,
) -> Result<AttachmentMeta, AttachmentError> {
    if plaintext.len() as u64 > MAX_ATTACHMENT_BYTES {
        return Err(AttachmentError::FileTooLarge);
    }
    let sha256 = sha256_hex(plaintext);
    let attachment_id = uuid::Uuid::new_v4().to_string();

    let file_key = derive_attachment_key(vault_key, &attachment_id)?;
    let cipher = Aes256Gcm::new_from_slice(file_key.expose())
        .map_err(|_| AttachmentError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_attachment_aad(&attachment_id, item_id, &filename, plaintext.len() as u64);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| AttachmentError::EncryptionFailed)?;

    fs::create_dir_all(attachments_dir)?;
    let dest = attachment_blob_path(attachments_dir, &attachment_id)?;
    let tmp = unique_temp_path(&dest, "tmp");
    let write_res = (|| -> Result<(), AttachmentError> {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(ATTACHMENT_MAGIC)?;
            f.write_all(&nonce_bytes)?;
            f.write_all(&ciphertext)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();

    match write_res {
        Ok(()) => Ok(AttachmentMeta {
            id: attachment_id,
            filename,
            mime_type,
            size_bytes: plaintext.len() as u64,
            sha256,
            created_at: Utc::now().to_rfc3339(),
        }),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Encrypts an arbitrary user file (<= 50 MiB) into `<attachments_dir>/<uuid>.ivatt`
/// using per-attachment HKDF-SHA256 key + AES-256-GCM with metadata AAD.
pub fn encrypt_file_to_attachment(
    src_path: &Path,
    attachments_dir: &Path,
    item_id: &str,
    vault_key: &SecretKey256,
) -> Result<AttachmentMeta, AttachmentError> {
    let meta_fs = fs::metadata(src_path)?;
    if !meta_fs.is_file() {
        return Err(AttachmentError::InvalidFormat);
    }
    let size_bytes = meta_fs.len();
    if size_bytes > MAX_ATTACHMENT_BYTES {
        return Err(AttachmentError::FileTooLarge);
    }

    let filename = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin")
        .to_string();
    let mime_type = guess_mime_type(src_path).to_string();

    // Bounded read (MAX_ATTACHMENT_BYTES + 1) to prevent TOCTOU OOM if source grows while reading
    let file = File::open(src_path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(size_bytes.min(MAX_ATTACHMENT_BYTES) as usize));
    file.take(MAX_ATTACHMENT_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_ATTACHMENT_BYTES {
        return Err(AttachmentError::FileTooLarge);
    }

    encrypt_bytes_to_attachment(&buf, filename, mime_type, attachments_dir, item_id, vault_key)
}

/// Decrypts `<attachments_dir>/<id>.ivatt` into `Zeroizing<Vec<u8>>`, verifying both
/// AES-256-GCM AAD `(uuid, item_id, filename, size)` and SHA-256 integrity.
pub fn decrypt_attachment_bytes(
    attachments_dir: &Path,
    item_id: &str,
    meta: &AttachmentMeta,
    vault_key: &SecretKey256,
) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
    let path = attachment_blob_path(attachments_dir, &meta.id)?;
    let fmeta = match fs::metadata(&path) {
        Ok(m) if m.is_file() => m,
        _ => return Err(AttachmentError::NotFound),
    };
    let max_disk_bytes = MAX_ATTACHMENT_BYTES + ATTACHMENT_MAGIC.len() as u64 + NONCE_LEN as u64 + 16;
    if fmeta.len() > max_disk_bytes {
        return Err(AttachmentError::InvalidFormat);
    }
    let file = File::open(&path)?;
    let mut raw = Vec::with_capacity(fmeta.len() as usize);
    file.take(max_disk_bytes + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > max_disk_bytes || raw.len() < ATTACHMENT_MAGIC.len() + NONCE_LEN + 16 {
        return Err(AttachmentError::InvalidFormat);
    }
    if &raw[0..8] != ATTACHMENT_MAGIC {
        return Err(AttachmentError::InvalidFormat);
    }
    let nonce_bytes = &raw[8..8 + NONCE_LEN];
    let ciphertext = &raw[8 + NONCE_LEN..];

    let file_key = derive_attachment_key(vault_key, &meta.id)?;
    let cipher = Aes256Gcm::new_from_slice(file_key.expose())
        .map_err(|_| AttachmentError::AuthenticationFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let aad = build_attachment_aad(&meta.id, item_id, &meta.filename, meta.size_bytes);

    let plain = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| AttachmentError::AuthenticationFailed)?,
    );

    if sha256_hex(&plain) != meta.sha256 {
        return Err(AttachmentError::AuthenticationFailed);
    }
    Ok(plain)
}

/// Decrypts an attachment and writes it atomically to a user-chosen export path.
pub fn export_attachment_to_file(
    attachments_dir: &Path,
    item_id: &str,
    meta: &AttachmentMeta,
    vault_key: &SecretKey256,
    dest_path: &Path,
) -> Result<(), AttachmentError> {
    let plain = decrypt_attachment_bytes(attachments_dir, item_id, meta, vault_key)?;
    if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_temp_path(dest_path, "ironvault.tmp");
    let res = (|| -> Result<(), AttachmentError> {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(&plain)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, dest_path)?;
        Ok(())
    })();
    if res.is_err() {
        // Ensure plaintext temp file is NEVER left on disk if write or rename fails
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Removes `<attachments_dir>/<id>.ivatt` from disk, retrying briefly for transient Windows sharing locks.
pub fn delete_attachment_blob(attachments_dir: &Path, attachment_id: &str) {
    if let Ok(p) = attachment_blob_path(attachments_dir, attachment_id) {
        for attempt in 0..5 {
            match fs::remove_file(&p) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) if attempt < 4 => std::thread::sleep(Duration::from_millis(60)),
                Err(_) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ironvault_att_test_{}_{}",
            label,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_attachment_roundtrip_aad_tamper_and_cleanup() {
        let dir = temp_dir("roundtrip");
        let att_dir = dir.join("attachments");
        let src = dir.join("server.pem");
        let content = b"-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_KEY_MATERIAL\n-----END PRIVATE KEY-----\n";
        fs::write(&src, content).unwrap();

        let vk = SecretKey256::generate();
        let item_id = "item-123";
        let meta = encrypt_file_to_attachment(&src, &att_dir, item_id, &vk).unwrap();
        assert_eq!(meta.filename, "server.pem");
        assert_eq!(meta.size_bytes, content.len() as u64);

        // Round-trip decrypt succeeds
        let decrypted = decrypt_attachment_bytes(&att_dir, item_id, &meta, &vk).unwrap();
        assert_eq!(&decrypted[..], content);

        // Filename swap fails GCM AAD
        let mut renamed = meta.clone();
        renamed.filename = "other.pem".to_string();
        assert!(matches!(
            decrypt_attachment_bytes(&att_dir, item_id, &renamed, &vk),
            Err(AttachmentError::AuthenticationFailed)
        ));

        // Item ID swap fails GCM AAD
        assert!(matches!(
            decrypt_attachment_bytes(&att_dir, "item-999", &meta, &vk),
            Err(AttachmentError::AuthenticationFailed)
        ));

        // Wrong VaultKey fails
        let wrong_vk = SecretKey256::generate();
        assert!(matches!(
            decrypt_attachment_bytes(&att_dir, item_id, &meta, &wrong_vk),
            Err(AttachmentError::AuthenticationFailed)
        ));

        // UUID transplant fails HKDF + AAD
        let other_uuid = uuid::Uuid::new_v4().to_string();
        let orig_path = attachment_blob_path(&att_dir, &meta.id).unwrap();
        let trans_path = attachment_blob_path(&att_dir, &other_uuid).unwrap();
        fs::copy(&orig_path, &trans_path).unwrap();
        let mut trans_meta = meta.clone();
        trans_meta.id = other_uuid;
        assert!(matches!(
            decrypt_attachment_bytes(&att_dir, item_id, &trans_meta, &vk),
            Err(AttachmentError::AuthenticationFailed)
        ));

        // Export to file works
        let exported = dir.join("exported.pem");
        export_attachment_to_file(&att_dir, item_id, &meta, &vk, &exported).unwrap();
        assert_eq!(fs::read(&exported).unwrap(), content);

        // Delete removes blob
        delete_attachment_blob(&att_dir, &meta.id);
        assert!(!orig_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
