use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_MAGIC: &str = "IRONVAULT";
pub const VAULT_VERSION: u32 = 1;

pub const DEFAULT_ARGON2_MEM_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

pub const MIN_ARGON2_MEM_KIB: u32 = 8_192; // 8 MiB
pub const MAX_ARGON2_MEM_KIB: u32 = 524_288; // 512 MiB cap to prevent OOM DoS
pub const MIN_ARGON2_ITERATIONS: u32 = 1;
pub const MAX_ARGON2_ITERATIONS: u32 = 20;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Invalid vault format: {0}")]
    InvalidFormat(String),
    #[error("Key derivation failed")]
    KdfFailed,
    #[error("Authentication failed: invalid master password, keyfile, or tampered vault")]
    AuthenticationFailed,
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Keyfile is required to unlock this vault")]
    KeyfileRequired,
    #[error("Serialization error")]
    SerializationFailed,
}

/// 256-bit secret key wrapped in `SecretBox` so memory is zeroized on drop
/// and never leaked in debug output.
pub struct SecretKey256 {
    inner: SecretBox<[u8; KEY_LEN]>,
}

impl SecretKey256 {
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let boxed = SecretBox::new(Box::new(bytes));
        bytes.zeroize();
        Self { inner: boxed }
    }

    pub fn from_bytes_mut(bytes: &mut [u8; KEY_LEN]) -> Self {
        let boxed = SecretBox::new(Box::new(*bytes));
        bytes.zeroize();
        Self { inner: boxed }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != KEY_LEN {
            return Err(CryptoError::InvalidFormat("invalid key length".into()));
        }
        let mut buf = Zeroizing::new([0u8; KEY_LEN]);
        buf.copy_from_slice(slice);
        Ok(Self::from_bytes_mut(&mut buf))
    }

    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(&mut *bytes);
        Self::from_bytes_mut(&mut bytes)
    }

    pub fn expose(&self) -> &[u8; KEY_LEN] {
        self.inner.expose_secret()
    }

    pub fn clone_key(&self) -> Self {
        let mut copy = Zeroizing::new(*self.expose());
        Self::from_bytes_mut(&mut copy)
    }
}

impl std::fmt::Debug for SecretKey256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey256([REDACTED])")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub algorithm: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

impl KdfParams {
    pub fn new_default() -> Self {
        Self::new_custom(
            DEFAULT_ARGON2_MEM_KIB,
            DEFAULT_ARGON2_ITERATIONS,
            DEFAULT_ARGON2_PARALLELISM,
        )
    }

    pub fn new_custom(mem_kib: u32, iterations: u32, parallelism: u32) -> Self {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self {
            algorithm: "argon2id".to_string(),
            mem_kib,
            iterations,
            parallelism,
            salt_b64: B64.encode(salt),
        }
    }

    pub fn decode_salt(&self) -> Result<[u8; SALT_LEN], CryptoError> {
        let raw = B64
            .decode(&self.salt_b64)
            .map_err(|_| CryptoError::InvalidFormat("invalid salt base64".into()))?;
        if raw.len() != SALT_LEN {
            return Err(CryptoError::InvalidFormat("invalid salt length".into()));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw);
        Ok(salt)
    }
}

/// Canonical header fields authenticated via AES-256-GCM AAD.
/// Any tampering with these fields invalidates both VaultKey and payload GCM tags.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalHeader {
    pub magic: String,
    pub version: u32,
    pub kdf_params: KdfParams,
    pub keyfile_required: bool,
    pub totp_required: bool,
}

impl CanonicalHeader {
    pub fn to_aad_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        serde_json::to_vec(self).map_err(|_| CryptoError::SerializationFailed)
    }
}

/// On-disk tamper-proof `.vault` envelope format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub magic: String,
    pub version: u32,
    pub kdf_params: KdfParams,
    pub keyfile_required: bool,
    pub totp_required: bool,
    pub vault_key_nonce_b64: String,
    pub encrypted_vault_key_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_secret_nonce_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_totp_secret_b64: Option<String>,
    pub payload_nonce_b64: String,
    pub encrypted_payload_b64: String,
}

impl VaultEnvelope {
    pub fn canonical_header(&self) -> Result<CanonicalHeader, CryptoError> {
        if self.magic != VAULT_MAGIC {
            return Err(CryptoError::InvalidFormat("unrecognized vault magic".into()));
        }
        if self.version != VAULT_VERSION {
            return Err(CryptoError::InvalidFormat(format!(
                "unsupported vault version: {}",
                self.version
            )));
        }
        if self.kdf_params.algorithm != "argon2id" {
            return Err(CryptoError::InvalidFormat("unsupported KDF algorithm".into()));
        }
        Ok(CanonicalHeader {
            magic: self.magic.clone(),
            version: self.version,
            kdf_params: self.kdf_params.clone(),
            keyfile_required: self.keyfile_required,
            totp_required: self.totp_required,
        })
    }

    pub fn aad_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.canonical_header()?.to_aad_bytes()
    }
}

/// Validates Argon2id KDF parameters before executing untrusted on-disk headers,
/// preventing pre-authentication OOM crashes or CPU lockups.
pub fn validate_kdf_params(kdf_params: &KdfParams) -> Result<(), CryptoError> {
    if kdf_params.algorithm != "argon2id" {
        return Err(CryptoError::InvalidFormat("unsupported KDF algorithm".into()));
    }
    if !(MIN_ARGON2_MEM_KIB..=MAX_ARGON2_MEM_KIB).contains(&kdf_params.mem_kib) {
        return Err(CryptoError::InvalidFormat(format!(
            "Argon2 memory parameter out of bounds ({} KiB)",
            kdf_params.mem_kib
        )));
    }
    if !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&kdf_params.iterations) {
        return Err(CryptoError::InvalidFormat(format!(
            "Argon2 iteration parameter out of bounds ({})",
            kdf_params.iterations
        )));
    }
    if !(MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&kdf_params.parallelism) {
        return Err(CryptoError::InvalidFormat(format!(
            "Argon2 parallelism parameter out of bounds ({})",
            kdf_params.parallelism
        )));
    }
    let _ = kdf_params.decode_salt()?;
    Ok(())
}

/// Derives the 256-bit `MasterKey` using Argon2id and optional HKDF-SHA256 keyfile mixing.
pub fn derive_master_key(
    password: &[u8],
    kdf_params: &KdfParams,
    keyfile_bytes: Option<&[u8]>,
) -> Result<SecretKey256, CryptoError> {
    let kf_hash = keyfile_bytes.map(|kf| {
        let mut digest = Zeroizing::new(sha256_bytes(kf));
        SecretKey256::from_bytes_mut(&mut digest)
    });
    derive_master_key_with_hash(password, kdf_params, kf_hash.as_ref())
}

/// Derives the 256-bit `MasterKey` using Argon2id and an optional pre-hashed 32-byte keyfile digest.
pub fn derive_master_key_with_hash(
    password: &[u8],
    kdf_params: &KdfParams,
    keyfile_hash: Option<&SecretKey256>,
) -> Result<SecretKey256, CryptoError> {
    validate_kdf_params(kdf_params)?;
    let salt = kdf_params.decode_salt()?;
    let params = Params::new(
        kdf_params.mem_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::KdfFailed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut argon_out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, &salt, &mut *argon_out)
        .map_err(|_| CryptoError::KdfFailed)?;

    match keyfile_hash {
        None => Ok(SecretKey256::from_bytes_mut(&mut argon_out)),
        Some(kf_hash) => {
            let mut ikm = Zeroizing::new(Vec::with_capacity(KEY_LEN * 2));
            ikm.extend_from_slice(&*argon_out);
            ikm.extend_from_slice(kf_hash.expose());

            let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
            let mut okm = Zeroizing::new([0u8; KEY_LEN]);
            hk.expand(b"IronVault-MasterKey-v1-Keyfile", &mut *okm)
                .map_err(|_| CryptoError::KdfFailed)?;

            Ok(SecretKey256::from_bytes_mut(&mut okm))
        }
    }
}

/// Computes the SHA-256 digest of a keyfile by streaming in 64 KiB chunks (constant RAM even for huge files).
pub fn sha256_file_streaming(path: &Path) -> Result<SecretKey256, std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new([0u8; 64 * 1024]);
    loop {
        let n = file.read(&mut *buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out = hasher.finalize();
    let mut arr = Zeroizing::new([0u8; KEY_LEN]);
    arr.copy_from_slice(&out);
    Ok(SecretKey256::from_bytes_mut(&mut arr))
}

/// Encrypts `plaintext` with AES-256-GCM using a fresh CSPRNG 96-bit nonce and `aad`.
pub fn encrypt_aead(
    key: &SecretKey256,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CryptoError::EncryptionFailed)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok((nonce_bytes, ciphertext))
}

/// Decrypts `ciphertext` with AES-256-GCM verifying `aad`. Returns `Zeroizing<Vec<u8>>`.
pub fn decrypt_aead(
    key: &SecretKey256,
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce_bytes.len() != NONCE_LEN {
        return Err(CryptoError::InvalidFormat("invalid nonce length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CryptoError::AuthenticationFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Builds a complete encrypted `VaultEnvelope` binding canonical header fields in AAD
/// for VaultKey, optional TOTP secret, and payload.
pub fn seal_envelope(
    master_key: &SecretKey256,
    vault_key: &SecretKey256,
    kdf_params: KdfParams,
    keyfile_required: bool,
    totp_secret: Option<&[u8]>,
    payload_json: &[u8],
) -> Result<VaultEnvelope, CryptoError> {
    let totp_required = totp_secret.is_some();
    let header = CanonicalHeader {
        magic: VAULT_MAGIC.to_string(),
        version: VAULT_VERSION,
        kdf_params: kdf_params.clone(),
        keyfile_required,
        totp_required,
    };
    let aad = header.to_aad_bytes()?;

    let (vk_nonce, vk_ct) = encrypt_aead(master_key, vault_key.expose(), &aad)?;
    let (pl_nonce, pl_ct) = encrypt_aead(vault_key, payload_json, &aad)?;

    let (totp_secret_nonce_b64, encrypted_totp_secret_b64) = match totp_secret {
        Some(secret) => {
            let mut totp_aad = aad.clone();
            totp_aad.extend_from_slice(b"|totp");
            let (t_nonce, t_ct) = encrypt_aead(master_key, secret, &totp_aad)?;
            (Some(B64.encode(t_nonce)), Some(B64.encode(t_ct)))
        }
        None => (None, None),
    };

    Ok(VaultEnvelope {
        magic: VAULT_MAGIC.to_string(),
        version: VAULT_VERSION,
        kdf_params,
        keyfile_required,
        totp_required,
        vault_key_nonce_b64: B64.encode(vk_nonce),
        encrypted_vault_key_b64: B64.encode(vk_ct),
        totp_secret_nonce_b64,
        encrypted_totp_secret_b64,
        payload_nonce_b64: B64.encode(pl_nonce),
        encrypted_payload_b64: B64.encode(pl_ct),
    })
}

/// Stage 1 of unlocking: verifies header AAD and decrypts `VaultKey` (and optional `totp_secret`).
/// Does NOT decrypt the vault payload yet so 2FA can be enforced before payload decryption.
#[allow(clippy::type_complexity)]
pub fn unlock_envelope_keys(
    envelope: &VaultEnvelope,
    master_key: &SecretKey256,
) -> Result<(SecretKey256, Option<Zeroizing<Vec<u8>>>), CryptoError> {
    let aad = envelope.aad_bytes()?;

    let vk_nonce = B64
        .decode(&envelope.vault_key_nonce_b64)
        .map_err(|_| CryptoError::InvalidFormat("invalid vault_key_nonce_b64".into()))?;
    let vk_ct = B64
        .decode(&envelope.encrypted_vault_key_b64)
        .map_err(|_| CryptoError::InvalidFormat("invalid encrypted_vault_key_b64".into()))?;

    let vk_plain = decrypt_aead(master_key, &vk_nonce, &vk_ct, &aad)?;
    let vault_key = SecretKey256::from_slice(&vk_plain)?;

    let totp_secret = if envelope.totp_required {
        let t_nonce_b64 = envelope
            .totp_secret_nonce_b64
            .as_deref()
            .ok_or_else(|| CryptoError::InvalidFormat("missing totp_secret_nonce_b64".into()))?;
        let t_ct_b64 = envelope
            .encrypted_totp_secret_b64
            .as_deref()
            .ok_or_else(|| CryptoError::InvalidFormat("missing encrypted_totp_secret_b64".into()))?;

        let t_nonce = B64
            .decode(t_nonce_b64)
            .map_err(|_| CryptoError::InvalidFormat("invalid totp_secret_nonce_b64".into()))?;
        let t_ct = B64
            .decode(t_ct_b64)
            .map_err(|_| CryptoError::InvalidFormat("invalid encrypted_totp_secret_b64".into()))?;

        let mut totp_aad = aad;
        totp_aad.extend_from_slice(b"|totp");
        let secret = decrypt_aead(master_key, &t_nonce, &t_ct, &totp_aad)?;
        Some(secret)
    } else {
        None
    };

    Ok((vault_key, totp_secret))
}

/// Stage 2 of unlocking: decrypts the vault payload JSON using `VaultKey` and header AAD.
pub fn decrypt_envelope_payload(
    envelope: &VaultEnvelope,
    vault_key: &SecretKey256,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let aad = envelope.aad_bytes()?;
    let pl_nonce = B64
        .decode(&envelope.payload_nonce_b64)
        .map_err(|_| CryptoError::InvalidFormat("invalid payload_nonce_b64".into()))?;
    let pl_ct = B64
        .decode(&envelope.encrypted_payload_b64)
        .map_err(|_| CryptoError::InvalidFormat("invalid encrypted_payload_b64".into()))?;

    decrypt_aead(vault_key, &pl_nonce, &pl_ct, &aad)
}

/// Generates 64 bytes of CSPRNG entropy for an optional local keyfile.
pub fn generate_keyfile_bytes() -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(vec![0u8; 64]);
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Salted SHA-256 hash of a normalized emergency recovery code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct HashedRecoveryCode {
    pub salt_b64: String,
    pub hash_b64: String,
}

pub fn normalize_recovery_code(code: &str) -> Zeroizing<String> {
    let cleaned: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    Zeroizing::new(cleaned)
}

pub fn hash_recovery_code(code: &str) -> HashedRecoveryCode {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let normalized = normalize_recovery_code(code);
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    HashedRecoveryCode {
        salt_b64: B64.encode(salt),
        hash_b64: B64.encode(digest),
    }
}

pub fn verify_recovery_code(code: &str, stored: &HashedRecoveryCode) -> bool {
    let Ok(salt) = B64.decode(&stored.salt_b64) else {
        return false;
    };
    let Ok(expected) = B64.decode(&stored.hash_b64) else {
        return false;
    };
    let normalized = normalize_recovery_code(code);
    let mut hasher = Sha256::new();
    hasher.update(&salt);
    hasher.update(normalized.as_bytes());
    let actual = hasher.finalize();
    if actual.len() != expected.len() {
        return false;
    }
    actual.as_slice().ct_eq(expected.as_slice()).into()
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}
