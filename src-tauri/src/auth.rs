use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::attachments::{attachments_dir_for, delete_attachment_blob, AttachmentError};
use crate::autotype::{match_login_items_for_window, AutoTypeCandidateDto};
use crate::crypto::{
    decrypt_envelope_payload, derive_master_key_with_hash, hash_recovery_code, seal_envelope,
    sha256_bytes, unlock_envelope_keys, verify_recovery_code, CryptoError, KdfParams, SecretKey256,
    VaultEnvelope,
};
use crate::import_export::{
    commit_chrome_edge_csv, preview_chrome_edge_csv, ChromeCsvCommitResult, ChromeCsvPreview,
    DuplicateMode, ImportExportError,
};
use crate::media::{delete_media_blobs, media_dir_for, MediaError, MediaVariant};
use crate::totp::{
    build_ironvault_otpauth_uri, compute_item_totp, current_unix_secs, encode_base32_secret,
    generate_recovery_codes, generate_totp_secret, render_qr_svg, verify_totp_at, TotpError,
};
use crate::vault::{
    atomic_save_envelope, create_new_vault_file, load_configured_vault_path, read_envelope,
    save_configured_vault_path, AttachmentMeta, Folder, ItemData, LoginData, MediaItem,
    PasswordHistoryEntry, VaultError, VaultItem, VaultPayload, VaultSettings, MAX_PASSWORD_HISTORY,
};
use crate::windows_hello::{
    check_windows_hello_availability, delete_hello_blob, read_hello_disk_file,
    request_windows_hello_verification, save_hello_blob, unwrap_hello_blob, HelloError,
    HelloStatusDto,
};

pub const REPROMPT_GRANT_SECS: u64 = 15;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Vault is locked")]
    Locked,
    #[error("Two-factor authentication code is required before accessing vault data")]
    TotpRequired,
    #[error("No pending two-factor verification session")]
    NotPendingTotp,
    #[error("Vault already exists at this location")]
    VaultAlreadyExists,
    #[error("Vault not found at configured path")]
    VaultNotFound,
    #[error("Too many failed attempts. Try again in {wait_secs}s")]
    RateLimited { wait_secs: u64 },
    #[error("Invalid 6-digit authenticator code or recovery code")]
    InvalidTotpOrRecoveryCode,
    #[error("This 6-digit code was already used. Wait for the next 30-second code")]
    TotpReplayDetected,
    #[error("Master password verification failed")]
    InvalidMasterPassword,
    #[error("Master password must be at least 12 characters")]
    WeakMasterPassword,
    #[error("No pending Google Authenticator setup found")]
    NoPendingTotpSetup,
    #[error("Google Authenticator 2FA is not enabled")]
    TotpNotEnabled,
    #[error("Item not found")]
    ItemNotFound,
    #[error("Master Password re-verification is required to access this protected item")]
    RepromptRequired,
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Vault storage error: {0}")]
    Vault(#[from] VaultError),
    #[error("TOTP error: {0}")]
    Totp(#[from] TotpError),
    #[error("Media error: {0}")]
    Media(#[from] MediaError),
    #[error("Attachment error: {0}")]
    Attachment(#[from] AttachmentError),
    #[error("Windows Hello error: {0}")]
    Hello(#[from] HelloError),
    #[error("Import/Export error: {0}")]
    ImportExport(#[from] ImportExportError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatorEntryDto {
    pub item_id: String,
    pub title: String,
    pub username: String,
    pub reprompt: bool,
    pub locked_by_reprompt: bool,
    pub code: Option<String>,
    pub period: u64,
    pub remaining_secs: u64,
}

fn generate_media_session_token() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusDto {
    pub vault_exists: bool,
    pub vault_path: String,
    pub state: String, // "locked" | "pending_totp" | "unlocked"
    pub keyfile_required: bool,
    pub totp_required: bool,
    pub rate_limit_wait_secs: u64,
    pub settings: Option<VaultSettings>,
    pub remaining_recovery_codes: Option<usize>,
    pub media_session_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpSetupInitDto {
    pub qr_svg: String,
    pub secret_base32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpSetupConfirmDto {
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockStepResult {
    pub state: String, // "pending_totp" | "unlocked"
    pub purged_trash_count: usize,
}

pub struct PendingTotpSession {
    pub vault_path: PathBuf,
    pub envelope: VaultEnvelope,
    pub master_key: SecretKey256,
    pub vault_key: SecretKey256,
    pub keyfile_hash: Option<SecretKey256>,
    pub totp_secret: Zeroizing<Vec<u8>>,
}

pub struct PendingTotpSetup {
    pub secret: Zeroizing<Vec<u8>>,
}

pub struct UnlockedSession {
    pub vault_path: PathBuf,
    pub kdf_params: KdfParams,
    pub master_key: SecretKey256,
    pub vault_key: SecretKey256,
    pub keyfile_required: bool,
    pub keyfile_hash: Option<SecretKey256>,
    pub totp_secret: Option<Zeroizing<Vec<u8>>>,
    pub payload: VaultPayload,
    pub pending_totp_setup: Option<PendingTotpSetup>,
    pub media_session_token: String,
    pub reprompt_grants: HashMap<String, Instant>,
}

pub enum VaultState {
    Locked,
    PendingTotp(PendingTotpSession),
    Unlocked(UnlockedSession),
}

/// Exponential backoff rate limiter: 1s, 2s, 4s, 8s, 16s, max 30s.
#[derive(Debug, Default)]
pub struct RateLimiter {
    consecutive_failures: u32,
    locked_until: Option<Instant>,
}

impl RateLimiter {
    pub fn check(&self, now: Instant) -> Result<(), AuthError> {
        if let Some(until) = self.locked_until {
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return Err(AuthError::RateLimited {
                    wait_secs: remaining,
                });
            }
        }
        Ok(())
    }

    pub fn remaining_secs(&self, now: Instant) -> u64 {
        match self.locked_until {
            Some(until) if now < until => until.saturating_duration_since(now).as_secs().max(1),
            _ => 0,
        }
    }

    pub fn record_failure(&mut self, now: Instant) -> u64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = (self.consecutive_failures - 1).min(5);
        let delay = (1u64 << shift).min(30);
        self.locked_until = Some(now + Duration::from_secs(delay));
        delay
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.locked_until = None;
    }
}

pub struct VaultManager {
    pub vault_path: PathBuf,
    pub state: VaultState,
    pub rate_limiter: RateLimiter,
    /// Tracks the last accepted TOTP time-step so identical codes cannot be replayed.
    last_used_totp_step: Option<u64>,
    /// Tracks whether the user has unlocked with Master Password at least once in this app launch.
    unlocked_with_master_this_launch: bool,
    /// Override KDF params only for tests (defaults to hardened Argon2id 64 MiB / 3 / 4).
    kdf_override: Option<(u32, u32, u32)>,
}

impl VaultManager {
    pub fn new() -> Self {
        Self::with_path(load_configured_vault_path())
    }

    pub fn with_path(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            state: VaultState::Locked,
            rate_limiter: RateLimiter::default(),
            last_used_totp_step: None,
            unlocked_with_master_this_launch: false,
            kdf_override: None,
        }
    }

    #[cfg(test)]
    pub fn with_fast_kdf_for_tests(vault_path: PathBuf) -> Self {
        let mut mgr = Self::with_path(vault_path);
        mgr.kdf_override = Some((8192, 1, 1));
        mgr
    }

    fn make_kdf_params(&self) -> KdfParams {
        match self.kdf_override {
            Some((m, t, p)) => KdfParams::new_custom(m, t, p),
            None => KdfParams::new_default(),
        }
    }

    pub fn set_vault_path(&mut self, new_path: PathBuf, persist_config: bool) -> Result<(), AuthError> {
        let old_path = self.vault_path.clone();
        self.lock();
        if old_path != new_path {
            delete_hello_blob(&old_path);
            self.unlocked_with_master_this_launch = false;
        }
        self.vault_path = new_path.clone();
        if persist_config {
            save_configured_vault_path(&new_path)?;
        }
        Ok(())
    }

    /// Immediately wipes all decrypted secrets & keys by transitioning to `VaultState::Locked`.
    pub fn lock(&mut self) {
        self.state = VaultState::Locked;
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.state, VaultState::Unlocked(_))
    }

    pub fn status(&self) -> VaultStatusDto {
        let now = Instant::now();
        let vault_exists = self.vault_path.exists();
        let state_str = match &self.state {
            VaultState::Locked => "locked",
            VaultState::PendingTotp(_) => "pending_totp",
            VaultState::Unlocked(_) => "unlocked",
        }
        .to_string();

        let (keyfile_required, totp_required) = match &self.state {
            VaultState::Unlocked(s) => (s.keyfile_required, s.totp_secret.is_some()),
            VaultState::PendingTotp(p) => (p.envelope.keyfile_required, p.envelope.totp_required),
            VaultState::Locked => match read_envelope(&self.vault_path) {
                Ok(env) => (env.keyfile_required, env.totp_required),
                Err(_) => (false, false),
            },
        };

        let (settings, remaining_recovery_codes, media_session_token) = match &self.state {
            VaultState::Unlocked(s) => (
                Some(s.payload.settings.clone()),
                Some(s.payload.recovery_codes.len()),
                Some(s.media_session_token.clone()),
            ),
            _ => (None, None, None),
        };

        VaultStatusDto {
            vault_exists,
            vault_path: self.vault_path.to_string_lossy().to_string(),
            state: state_str,
            keyfile_required,
            totp_required,
            rate_limit_wait_secs: self.rate_limiter.remaining_secs(now),
            settings,
            remaining_recovery_codes,
            media_session_token,
        }
    }

    /// Creates a brand new encrypted `.vault` file and unlocks it immediately.
    pub fn create_vault(
        &mut self,
        master_password: Zeroizing<String>,
        keyfile_path: Option<&Path>,
    ) -> Result<VaultStatusDto, AuthError> {
        if master_password.chars().count() < 12 {
            return Err(AuthError::WeakMasterPassword);
        }
        if self.vault_path.exists() {
            return Err(AuthError::VaultAlreadyExists);
        }

        let keyfile_bytes = match keyfile_path {
            Some(p) => Some(Zeroizing::new(fs::read(p)?)),
            None => None,
        };
        let keyfile_hash = keyfile_bytes
            .as_ref()
            .map(|b| SecretKey256::from_bytes(sha256_bytes(b)));

        let kdf_params = self.make_kdf_params();
        let payload = VaultPayload::new_empty();
        let (master_key, vault_key, _env) = create_new_vault_file(
            &self.vault_path,
            master_password.as_bytes(),
            keyfile_bytes.as_deref().map(|v| v.as_slice()),
            kdf_params.clone(),
            &payload,
        )?;

        self.rate_limiter.reset();
        self.unlocked_with_master_this_launch = true;
        self.state = VaultState::Unlocked(UnlockedSession {
            vault_path: self.vault_path.clone(),
            kdf_params,
            master_key,
            vault_key,
            keyfile_required: keyfile_hash.is_some(),
            keyfile_hash,
            totp_secret: None,
            payload,
            pending_totp_setup: None,
            media_session_token: generate_media_session_token(),
            reprompt_grants: HashMap::new(),
        });

        Ok(self.status())
    }

    /// Stage 1 of Unlock: verifies Master Password (+ optional Keyfile) and header AAD.
    /// If `totp_required == true`, transitions to `VaultState::PendingTotp` WITHOUT decrypting payload.
    /// If `totp_required == false`, decrypts payload and transitions to `VaultState::Unlocked`.
    pub fn unlock_with_password(
        &mut self,
        master_password: Zeroizing<String>,
        keyfile_path: Option<&Path>,
    ) -> Result<UnlockStepResult, AuthError> {
        let now = Instant::now();
        self.rate_limiter.check(now)?;

        let envelope = read_envelope(&self.vault_path).map_err(|e| match e {
            VaultError::NotFound => AuthError::VaultNotFound,
            other => AuthError::Vault(other),
        })?;

        if envelope.keyfile_required && keyfile_path.is_none() {
            return Err(AuthError::Crypto(CryptoError::KeyfileRequired));
        }

        let keyfile_hash = match keyfile_path {
            Some(p) => {
                let bytes = Zeroizing::new(fs::read(p)?);
                Some(SecretKey256::from_bytes(sha256_bytes(&bytes)))
            }
            None => None,
        };

        let master_key = match derive_master_key_with_hash(
            master_password.as_bytes(),
            &envelope.kdf_params,
            keyfile_hash.as_ref(),
        ) {
            Ok(mk) => mk,
            Err(e) => {
                self.rate_limiter.record_failure(Instant::now());
                return Err(AuthError::Crypto(e));
            }
        };

        let (vault_key, totp_secret) = match unlock_envelope_keys(&envelope, &master_key) {
            Ok(pair) => pair,
            Err(e) => {
                self.rate_limiter.record_failure(Instant::now());
                return Err(AuthError::Crypto(e));
            }
        };

        if envelope.totp_required {
            let secret = totp_secret.ok_or_else(|| {
                AuthError::Crypto(CryptoError::InvalidFormat(
                    "totp_required is true but secret missing".into(),
                ))
            })?;
            // Move into PendingTotp; payload remains strictly encrypted!
            self.state = VaultState::PendingTotp(PendingTotpSession {
                vault_path: self.vault_path.clone(),
                envelope,
                master_key,
                vault_key,
                keyfile_hash,
                totp_secret: secret,
            });
            return Ok(UnlockStepResult {
                state: "pending_totp".to_string(),
                purged_trash_count: 0,
            });
        }

        // No 2FA enabled: decrypt payload and transition to Unlocked.
        let plain = decrypt_envelope_payload(&envelope, &vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;
        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();

        self.rate_limiter.reset();
        self.unlocked_with_master_this_launch = true;
        self.state = VaultState::Unlocked(UnlockedSession {
            vault_path: self.vault_path.clone(),
            kdf_params: envelope.kdf_params,
            master_key,
            vault_key,
            keyfile_required: envelope.keyfile_required,
            keyfile_hash,
            totp_secret: None,
            payload,
            pending_totp_setup: None,
            media_session_token: generate_media_session_token(),
            reprompt_grants: HashMap::new(),
        });

        if purged > 0 {
            self.persist_unlocked_vault()?;
            let mdir = media_dir_for(&self.vault_path);
            for mid in purged_media_ids {
                delete_media_blobs(&mdir, &mid);
            }
            let adir = attachments_dir_for(&self.vault_path);
            for aid in purged_att_ids {
                delete_attachment_blob(&adir, &aid);
            }
        }

        Ok(UnlockStepResult {
            state: "unlocked".to_string(),
            purged_trash_count: purged,
        })
    }

    /// Stage 2 of Unlock (when in `PendingTotp`): verifies a 6-digit Google Authenticator code
    /// OR a single-use 16-character emergency recovery code.
    pub fn verify_unlock_totp(&mut self, code: &str) -> Result<UnlockStepResult, AuthError> {
        let unix_now = current_unix_secs()?;
        self.verify_unlock_totp_at(code, unix_now)
    }

    pub fn verify_unlock_totp_at(
        &mut self,
        code: &str,
        unix_time: u64,
    ) -> Result<UnlockStepResult, AuthError> {
        let now = Instant::now();
        self.rate_limiter.check(now)?;

        let pending = match &self.state {
            VaultState::PendingTotp(p) => p,
            _ => return Err(AuthError::NotPendingTotp),
        };

        // First check live 6-digit TOTP code (±1 step clock drift)
        let mut used_recovery_index: Option<usize> = None;
        let mut matched_totp_step: Option<u64> = None;

        if let Some(step) = verify_totp_at(&pending.totp_secret, code, unix_time) {
            if let Some(last_step) = self.last_used_totp_step {
                if step <= last_step {
                    self.rate_limiter.record_failure(Instant::now());
                    return Err(AuthError::TotpReplayDetected);
                }
            }
            matched_totp_step = Some(step);
        }

        // If not a valid live TOTP code, check single-use emergency recovery codes
        // Note: recovery code hashes live inside the encrypted payload, so we temporarily
        // decrypt in a zeroizing local buffer strictly inside Rust to check hashes, and
        // immediately drop it on failure without changing VaultState!
        let plain = decrypt_envelope_payload(&pending.envelope, &pending.vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;

        if matched_totp_step.is_none() {
            for (idx, stored_hash) in payload.recovery_codes.iter().enumerate() {
                if verify_recovery_code(code, stored_hash) {
                    used_recovery_index = Some(idx);
                    break;
                }
            }
            if used_recovery_index.is_none() {
                // `payload` drops here and is automatically zeroized!
                self.rate_limiter.record_failure(Instant::now());
                return Err(AuthError::InvalidTotpOrRecoveryCode);
            }
        }

        // Verification succeeded! Consume recovery code if used and transition to Unlocked.
        let mut needs_save = false;
        if let Some(idx) = used_recovery_index {
            payload.recovery_codes.remove(idx);
            needs_save = true;
        }
        if let Some(step) = matched_totp_step {
            self.last_used_totp_step = Some(step);
        }
        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();
        if purged > 0 {
            needs_save = true;
        }

        let prev = std::mem::replace(&mut self.state, VaultState::Locked);
        let pending = match prev {
            VaultState::PendingTotp(p) => p,
            _ => unreachable!(),
        };

        let vault_path_for_cleanup = pending.vault_path.clone();
        self.rate_limiter.reset();
        self.unlocked_with_master_this_launch = true;
        self.state = VaultState::Unlocked(UnlockedSession {
            vault_path: pending.vault_path,
            kdf_params: pending.envelope.kdf_params,
            master_key: pending.master_key,
            vault_key: pending.vault_key,
            keyfile_required: pending.envelope.keyfile_required,
            keyfile_hash: pending.keyfile_hash,
            totp_secret: Some(pending.totp_secret),
            payload,
            pending_totp_setup: None,
            media_session_token: generate_media_session_token(),
            reprompt_grants: HashMap::new(),
        });

        if needs_save {
            self.persist_unlocked_vault()?;
            let mdir = media_dir_for(&vault_path_for_cleanup);
            for mid in purged_media_ids {
                delete_media_blobs(&mdir, &mid);
            }
            let adir = attachments_dir_for(&vault_path_for_cleanup);
            for aid in purged_att_ids {
                delete_attachment_blob(&adir, &aid);
            }
        }

        Ok(UnlockStepResult {
            state: "unlocked".to_string(),
            purged_trash_count: purged,
        })
    }

    fn require_unlocked(&self) -> Result<&UnlockedSession, AuthError> {
        match &self.state {
            VaultState::Locked => Err(AuthError::Locked),
            VaultState::PendingTotp(_) => Err(AuthError::TotpRequired),
            VaultState::Unlocked(s) => Ok(s),
        }
    }

    fn require_unlocked_mut(&mut self) -> Result<&mut UnlockedSession, AuthError> {
        match &mut self.state {
            VaultState::Locked => Err(AuthError::Locked),
            VaultState::PendingTotp(_) => Err(AuthError::TotpRequired),
            VaultState::Unlocked(s) => Ok(s),
        }
    }

    /// Re-verifies the active session's Master Password before any sensitive action.
    pub fn verify_session_master_password(
        &self,
        master_password: &Zeroizing<String>,
    ) -> Result<(), AuthError> {
        let session = self.require_unlocked()?;
        let derived = derive_master_key_with_hash(
            master_password.as_bytes(),
            &session.kdf_params,
            session.keyfile_hash.as_ref(),
        )?;
        let matches: bool = derived
            .expose()
            .ct_eq(session.master_key.expose())
            .into();
        if !matches {
            return Err(AuthError::InvalidMasterPassword);
        }
        Ok(())
    }

    /// Re-verifies Master Password AND (if 2FA is active) a live Google Authenticator code.
    pub fn verify_sensitive_action_with_totp(
        &mut self,
        master_password: &Zeroizing<String>,
        totp_code: Option<&str>,
    ) -> Result<(), AuthError> {
        self.verify_session_master_password(master_password)?;
        let totp_secret_clone = {
            let session = self.require_unlocked()?;
            session.totp_secret.clone()
        };
        if let Some(secret) = totp_secret_clone {
            let code = totp_code.ok_or(AuthError::InvalidTotpOrRecoveryCode)?;
            let now = current_unix_secs()?;
            let step = verify_totp_at(&secret, code, now)
                .ok_or(AuthError::InvalidTotpOrRecoveryCode)?;
            if let Some(last) = self.last_used_totp_step {
                if step <= last {
                    return Err(AuthError::TotpReplayDetected);
                }
            }
            self.last_used_totp_step = Some(step);
        }
        Ok(())
    }

    pub fn persist_unlocked_vault(&mut self) -> Result<(), AuthError> {
        let session = self.require_unlocked_mut()?;
        session.payload.updated_at = Utc::now().to_rfc3339();
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&session.payload).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
        );
        let envelope = seal_envelope(
            &session.master_key,
            &session.vault_key,
            session.kdf_params.clone(),
            session.keyfile_required,
            session.totp_secret.as_deref().map(|v| v.as_slice()),
            &payload_bytes,
        )?;
        atomic_save_envelope(&session.vault_path, &envelope)?;
        Ok(())
    }

    // --- Google Authenticator 2FA Enrollment & Management ---

    pub fn begin_totp_setup(
        &mut self,
        master_password: Zeroizing<String>,
    ) -> Result<TotpSetupInitDto, AuthError> {
        self.verify_session_master_password(&master_password)?;
        let secret = generate_totp_secret();
        let secret_b32 = encode_base32_secret(&secret);
        let uri = build_ironvault_otpauth_uri(&secret);
        let qr_svg = render_qr_svg(&uri)?;

        let session = self.require_unlocked_mut()?;
        session.pending_totp_setup = Some(PendingTotpSetup { secret });

        Ok(TotpSetupInitDto {
            qr_svg,
            secret_base32: secret_b32.to_string(),
            otpauth_uri: uri.to_string(),
        })
    }

    pub fn confirm_totp_setup(&mut self, code: &str) -> Result<TotpSetupConfirmDto, AuthError> {
        let now = current_unix_secs()?;
        self.confirm_totp_setup_at(code, now)
    }

    pub fn confirm_totp_setup_at(
        &mut self,
        code: &str,
        unix_time: u64,
    ) -> Result<TotpSetupConfirmDto, AuthError> {
        let pending_secret = {
            let session = self.require_unlocked()?;
            session
                .pending_totp_setup
                .as_ref()
                .ok_or(AuthError::NoPendingTotpSetup)?
                .secret
                .clone()
        };

        let matched_step = verify_totp_at(&pending_secret, code, unix_time)
            .ok_or(AuthError::InvalidTotpOrRecoveryCode)?;
        self.last_used_totp_step = Some(matched_step);

        let raw_codes = generate_recovery_codes();
        let hashed_codes = raw_codes.iter().map(|c| hash_recovery_code(c)).collect();
        let display_codes: Vec<String> = raw_codes.iter().map(|c| c.to_string()).collect();

        {
            let session = self.require_unlocked_mut()?;
            session.totp_secret = Some(pending_secret);
            session.pending_totp_setup = None;
            session.payload.recovery_codes = hashed_codes;
        }
        self.persist_unlocked_vault()?;

        Ok(TotpSetupConfirmDto {
            recovery_codes: display_codes,
        })
    }

    pub fn cancel_totp_setup(&mut self) -> Result<(), AuthError> {
        let session = self.require_unlocked_mut()?;
        session.pending_totp_setup = None;
        Ok(())
    }

    pub fn disable_totp(
        &mut self,
        master_password: Zeroizing<String>,
        totp_or_recovery_code: &str,
    ) -> Result<(), AuthError> {
        self.verify_session_master_password(&master_password)?;
        let now = current_unix_secs()?;
        let (secret, recovery_hashes) = {
            let session = self.require_unlocked()?;
            let secret = session
                .totp_secret
                .clone()
                .ok_or(AuthError::TotpNotEnabled)?;
            (secret, session.payload.recovery_codes.clone())
        };

        let totp_ok = verify_totp_at(&secret, totp_or_recovery_code, now).is_some();
        let rec_ok = recovery_hashes
            .iter()
            .any(|h| verify_recovery_code(totp_or_recovery_code, h));

        if !totp_ok && !rec_ok {
            return Err(AuthError::InvalidTotpOrRecoveryCode);
        }

        {
            let session = self.require_unlocked_mut()?;
            session.totp_secret = None;
            session.payload.recovery_codes.clear();
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn regenerate_recovery_codes(
        &mut self,
        master_password: Zeroizing<String>,
    ) -> Result<Vec<String>, AuthError> {
        self.verify_session_master_password(&master_password)?;
        {
            let session = self.require_unlocked()?;
            if session.totp_secret.is_none() {
                return Err(AuthError::TotpNotEnabled);
            }
        }
        let raw_codes = generate_recovery_codes();
        let hashed = raw_codes.iter().map(|c| hash_recovery_code(c)).collect();
        let display: Vec<String> = raw_codes.iter().map(|c| c.to_string()).collect();

        {
            let session = self.require_unlocked_mut()?;
            session.payload.recovery_codes = hashed;
        }
        self.persist_unlocked_vault()?;
        Ok(display)
    }

    pub fn change_master_password(
        &mut self,
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
        keyfile_action: KeyfileChangeAction,
    ) -> Result<(), AuthError> {
        self.verify_session_master_password(&current_password)?;
        if new_password.chars().count() < 12 {
            return Err(AuthError::WeakMasterPassword);
        }

        let new_kdf = self.make_kdf_params();
        let new_keyfile_hash = match keyfile_action {
            KeyfileChangeAction::KeepExisting => self
                .require_unlocked()?
                .keyfile_hash
                .as_ref()
                .map(|k| k.clone_key()),
            KeyfileChangeAction::Remove => None,
            KeyfileChangeAction::SetFromPath(path) => {
                let bytes = Zeroizing::new(fs::read(path)?);
                Some(SecretKey256::from_bytes(sha256_bytes(&bytes)))
            }
        };

        let new_master_key = derive_master_key_with_hash(
            new_password.as_bytes(),
            &new_kdf,
            new_keyfile_hash.as_ref(),
        )?;

        {
            let session = self.require_unlocked_mut()?;
            session.kdf_params = new_kdf;
            session.master_key = new_master_key;
            session.keyfile_required = new_keyfile_hash.is_some();
            session.keyfile_hash = new_keyfile_hash;
            session.payload.settings.windows_hello_enabled = false;
        }
        delete_hello_blob(&self.vault_path);
        self.persist_unlocked_vault()?;
        Ok(())
    }

    // --- Windows Hello Fast-Unlock (WinRT UserConsentVerifier + Windows DPAPI) ---

    pub fn get_hello_status(&self) -> HelloStatusDto {
        let avail = check_windows_hello_availability();
        let disk = read_hello_disk_file(&self.vault_path);
        let enabled_for_vault = disk.is_some();
        let require_master_on_launch = match (&self.state, &disk) {
            (VaultState::Unlocked(s), _) => s.payload.settings.windows_hello_require_master_on_launch,
            (_, Some(d)) => d.require_master_on_launch,
            _ => true,
        };
        let can_unlock_now = avail.available
            && enabled_for_vault
            && (!require_master_on_launch || self.unlocked_with_master_this_launch);

        HelloStatusDto {
            available: avail.available,
            availability_status: avail.status,
            availability_message: avail.message,
            enabled_for_vault,
            require_master_on_launch,
            can_unlock_now,
        }
    }

    pub fn enable_windows_hello(
        &mut self,
        master_password: Zeroizing<String>,
        totp_code: Option<&str>,
        require_master_on_launch: bool,
    ) -> Result<HelloStatusDto, AuthError> {
        self.verify_sensitive_action_with_totp(&master_password, totp_code)?;
        let avail = check_windows_hello_availability();
        if !avail.available {
            return Err(AuthError::Hello(HelloError::Unavailable(avail.message)));
        }
        request_windows_hello_verification(
            "Verify your identity to enable Windows Hello for IronVault",
        )?;

        {
            let session = self.require_unlocked_mut()?;
            save_hello_blob(
                &session.vault_path,
                &session.kdf_params.salt_b64,
                &session.master_key,
                session.keyfile_hash.as_ref(),
                require_master_on_launch,
            )?;
            session.payload.settings.windows_hello_enabled = true;
            session.payload.settings.windows_hello_require_master_on_launch =
                require_master_on_launch;
        }
        self.persist_unlocked_vault()?;
        Ok(self.get_hello_status())
    }

    pub fn disable_windows_hello(&mut self) -> Result<HelloStatusDto, AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            session.payload.settings.windows_hello_enabled = false;
        }
        delete_hello_blob(&self.vault_path);
        self.persist_unlocked_vault()?;
        Ok(self.get_hello_status())
    }

    /// Unlocks the vault directly via Windows Hello consent + DPAPI-protected unlock blob.
    pub fn unlock_with_windows_hello(&mut self) -> Result<UnlockStepResult, AuthError> {
        let now = Instant::now();
        self.rate_limiter.check(now)?;

        let disk = read_hello_disk_file(&self.vault_path)
            .ok_or(AuthError::Hello(HelloError::NotEnabled))?;
        if disk.require_master_on_launch && !self.unlocked_with_master_this_launch {
            return Err(AuthError::Hello(HelloError::MasterPasswordRequiredOnLaunch));
        }

        let envelope = read_envelope(&self.vault_path).map_err(|e| match e {
            VaultError::NotFound => AuthError::VaultNotFound,
            other => AuthError::Vault(other),
        })?;

        request_windows_hello_verification("Unlock IronVault with Windows Hello")?;

        let (master_key, keyfile_hash) =
            match unwrap_hello_blob(&self.vault_path, &envelope.kdf_params.salt_b64) {
                Ok(pair) => pair,
                Err(e) => {
                    self.rate_limiter.record_failure(Instant::now());
                    return Err(AuthError::Hello(e));
                }
            };

        let (vault_key, totp_secret) = match unlock_envelope_keys(&envelope, &master_key) {
            Ok(pair) => pair,
            Err(e) => {
                self.rate_limiter.record_failure(Instant::now());
                return Err(AuthError::Crypto(e));
            }
        };

        let plain = decrypt_envelope_payload(&envelope, &vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;
        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();

        self.rate_limiter.reset();
        self.state = VaultState::Unlocked(UnlockedSession {
            vault_path: self.vault_path.clone(),
            kdf_params: envelope.kdf_params,
            master_key,
            vault_key,
            keyfile_required: envelope.keyfile_required,
            keyfile_hash,
            totp_secret,
            payload,
            pending_totp_setup: None,
            media_session_token: generate_media_session_token(),
            reprompt_grants: HashMap::new(),
        });

        if purged > 0 {
            self.persist_unlocked_vault()?;
            let mdir = media_dir_for(&self.vault_path);
            for mid in purged_media_ids {
                delete_media_blobs(&mdir, &mid);
            }
            let adir = attachments_dir_for(&self.vault_path);
            for aid in purged_att_ids {
                delete_attachment_blob(&adir, &aid);
            }
        }

        Ok(UnlockStepResult {
            state: "unlocked".to_string(),
            purged_trash_count: purged,
        })
    }

    // --- Per-Item Master Password Re-prompt Enforcement ---

    fn has_reprompt_clearance(session: &UnlockedSession, item: &VaultItem) -> bool {
        if !item.reprompt {
            return true;
        }
        session
            .reprompt_grants
            .get(&item.id)
            .map(|exp| Instant::now() < *exp)
            .unwrap_or(false)
    }

    fn require_item_clearance(session: &UnlockedSession, item_id: &str) -> Result<(), AuthError> {
        let item = session
            .payload
            .items
            .iter()
            .find(|i| i.id == item_id)
            .ok_or(AuthError::ItemNotFound)?;
        if !Self::has_reprompt_clearance(session, item) {
            return Err(AuthError::RepromptRequired);
        }
        Ok(())
    }

    /// Re-verifies Master Password in Rust and grants a short-lived (15s) item-scoped clearance.
    pub fn verify_item_reprompt(
        &mut self,
        item_id: &str,
        master_password: Zeroizing<String>,
    ) -> Result<u64, AuthError> {
        self.verify_session_master_password(&master_password)?;
        let session = self.require_unlocked_mut()?;
        if !session.payload.items.iter().any(|i| i.id == item_id) {
            return Err(AuthError::ItemNotFound);
        }
        session.reprompt_grants.insert(
            item_id.to_string(),
            Instant::now() + Duration::from_secs(REPROMPT_GRANT_SECS),
        );
        Ok(REPROMPT_GRANT_SECS)
    }

    /// Returns items for the list view, strictly redacting `reprompt: true` items unless cleared.
    pub fn get_items(&self) -> Result<Vec<VaultItem>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session
            .payload
            .items
            .iter()
            .map(|item| {
                if Self::has_reprompt_clearance(session, item) {
                    item.clone()
                } else {
                    item.redacted_for_reprompt()
                }
            })
            .collect())
    }

    /// Returns full unredacted items strictly for Rust-internal auditing (never sent raw to UI).
    pub fn get_items_for_internal_audit(&self) -> Result<Vec<VaultItem>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session.payload.items.clone())
    }

    /// Returns the unredacted `VaultItem` ONLY if `!reprompt` or a valid re-prompt grant is active.
    pub fn get_item_unredacted(&self, id: &str) -> Result<VaultItem, AuthError> {
        let session = self.require_unlocked()?;
        Self::require_item_clearance(session, id)?;
        session
            .payload
            .items
            .iter()
            .find(|i| i.id == id)
            .cloned()
            .ok_or(AuthError::ItemNotFound)
    }

    /// Extracts a specific field secret strictly in Rust (enforcing `reprompt`) for protected clipboard copy.
    pub fn extract_item_secret_for_copy(
        &self,
        id: &str,
        field: &str,
    ) -> Result<(Zeroizing<String>, String), AuthError> {
        let session = self.require_unlocked()?;
        let item = session
            .payload
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or(AuthError::ItemNotFound)?;

        // Username/email copy is allowed without reprompt on non-sensitive fields; secrets always enforce reprompt!
        let requires_clearance = field != "username";
        if requires_clearance && !Self::has_reprompt_clearance(session, item) {
            return Err(AuthError::RepromptRequired);
        }

        match (&item.data, field) {
            (ItemData::Login(l), "username") => {
                Ok((Zeroizing::new(l.username.clone()), "Username".to_string()))
            }
            (ItemData::Login(l), "password") => {
                Ok((Zeroizing::new(l.password.clone()), "Password".to_string()))
            }
            (ItemData::Login(l), "totp") => {
                let secret = l
                    .totp_secret
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or(AuthError::Totp(TotpError::InvalidSecret))?;
                let info = compute_item_totp(secret)?;
                Ok((Zeroizing::new(info.code), "2FA Code".to_string()))
            }
            (ItemData::Card(c), "username") => {
                Ok((Zeroizing::new(c.cardholder.clone()), "Cardholder".to_string()))
            }
            (ItemData::Card(c), "password") => {
                Ok((Zeroizing::new(c.number.clone()), "Card Number".to_string()))
            }
            (ItemData::SecureNote(n), "password") => {
                Ok((Zeroizing::new(n.content.clone()), "Secure Note".to_string()))
            }
            (ItemData::RecoveryKey(k), "username") => {
                Ok((Zeroizing::new(k.identifier.clone()), "Identifier".to_string()))
            }
            (ItemData::RecoveryKey(k), "password") => {
                Ok((Zeroizing::new(k.secret_value.clone()), "Secret Key".to_string()))
            }
            (ItemData::Identity(id_data), "username") => {
                let val = if !id_data.email.is_empty() {
                    id_data.email.clone()
                } else if !id_data.username.is_empty() {
                    id_data.username.clone()
                } else {
                    id_data.full_name.clone()
                };
                Ok((Zeroizing::new(val), "Email / Username".to_string()))
            }
            (ItemData::Identity(id_data), "password") => {
                let val = if !id_data.national_id.is_empty() {
                    id_data.national_id.clone()
                } else if !id_data.passport_number.is_empty() {
                    id_data.passport_number.clone()
                } else {
                    id_data.phone.clone()
                };
                Ok((Zeroizing::new(val), "Primary ID".to_string()))
            }
            _ => Err(AuthError::ItemNotFound),
        }
    }

    // --- Live TOTP Authenticator Dashboard ---

    pub fn get_authenticator_entries(&self) -> Result<Vec<AuthenticatorEntryDto>, AuthError> {
        let session = self.require_unlocked()?;
        let now = current_unix_secs()?;
        let mut entries = Vec::new();

        for item in &session.payload.items {
            if item.deleted_at.is_some() {
                continue;
            }
            let ItemData::Login(ref l) = item.data else {
                continue;
            };
            let Some(ref secret) = l.totp_secret else {
                continue;
            };
            if secret.trim().is_empty() {
                continue;
            }

            let cleared = Self::has_reprompt_clearance(session, item);
            if !cleared {
                let period = 30u64;
                let remaining = period - (now % period);
                entries.push(AuthenticatorEntryDto {
                    item_id: item.id.clone(),
                    title: item.title.clone(),
                    username: l.username.clone(),
                    reprompt: item.reprompt,
                    locked_by_reprompt: true,
                    code: None,
                    period,
                    remaining_secs: remaining,
                });
            } else if let Ok(info) = compute_item_totp(secret) {
                entries.push(AuthenticatorEntryDto {
                    item_id: item.id.clone(),
                    title: item.title.clone(),
                    username: l.username.clone(),
                    reprompt: item.reprompt,
                    locked_by_reprompt: false,
                    code: Some(info.code),
                    period: info.period,
                    remaining_secs: info.remaining_secs,
                });
            }
        }

        entries.sort_by(|a, b| a.title.cmp(&b.title));
        Ok(entries)
    }

    // --- Auto-Type Helpers ---

    pub fn get_autotype_candidates(
        &self,
        window_title: &str,
    ) -> Result<Vec<AutoTypeCandidateDto>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(match_login_items_for_window(
            &session.payload.items,
            window_title,
        ))
    }

    pub fn get_login_for_autotype(&self, item_id: &str) -> Result<(LoginData, u64), AuthError> {
        let session = self.require_unlocked()?;
        Self::require_item_clearance(session, item_id)?;
        let item = session
            .payload
            .items
            .iter()
            .find(|i| i.id == item_id && i.deleted_at.is_none())
            .ok_or(AuthError::ItemNotFound)?;
        match &item.data {
            ItemData::Login(l) => Ok((l.clone(), session.payload.settings.auto_type_delay_ms)),
            _ => Err(AuthError::ItemNotFound),
        }
    }

    // --- Encrypted Document Attachments ---

    pub fn attachment_crypto_context(
        &self,
        item_id: &str,
    ) -> Result<(PathBuf, SecretKey256), AuthError> {
        let session = self.require_unlocked()?;
        Self::require_item_clearance(session, item_id)?;
        Ok((
            attachments_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
        ))
    }

    pub fn add_attachment_metadata(
        &mut self,
        item_id: &str,
        meta: AttachmentMeta,
    ) -> Result<VaultItem, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, item_id)?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == item_id)
                .ok_or(AuthError::ItemNotFound)?;
            item.attachments.push(meta);
            item.updated_at = Utc::now().to_rfc3339();
            item.clone()
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    pub fn get_attachment_export_context(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(PathBuf, SecretKey256, AttachmentMeta), AuthError> {
        let session = self.require_unlocked()?;
        Self::require_item_clearance(session, item_id)?;
        let item = session
            .payload
            .items
            .iter()
            .find(|i| i.id == item_id)
            .ok_or(AuthError::ItemNotFound)?;
        let meta = item
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)
            .cloned()
            .ok_or(AuthError::Attachment(AttachmentError::NotFound))?;
        Ok((
            attachments_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            meta,
        ))
    }

    pub fn delete_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<VaultItem, AuthError> {
        let (adir, updated) = {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, item_id)?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == item_id)
                .ok_or(AuthError::ItemNotFound)?;
            let before = item.attachments.len();
            item.attachments.retain(|a| a.id != attachment_id);
            if item.attachments.len() == before {
                return Err(AuthError::Attachment(AttachmentError::NotFound));
            }
            item.updated_at = Utc::now().to_rfc3339();
            (attachments_dir_for(&session.vault_path), item.clone())
        };
        self.persist_unlocked_vault()?;
        delete_attachment_blob(&adir, attachment_id);
        Ok(updated)
    }

    // --- Chrome / Edge CSV Preview & Commit ---

    pub fn preview_chrome_csv(&self, raw_csv: &str) -> Result<ChromeCsvPreview, AuthError> {
        let session = self.require_unlocked()?;
        Ok(preview_chrome_edge_csv(raw_csv, &session.payload.items)?)
    }

    pub fn commit_chrome_csv(
        &mut self,
        raw_csv: &str,
        duplicate_mode: DuplicateMode,
        target_folder_name: Option<String>,
    ) -> Result<ChromeCsvCommitResult, AuthError> {
        let result = {
            let session = self.require_unlocked_mut()?;
            commit_chrome_edge_csv(
                raw_csv,
                &mut session.payload.items,
                &mut session.payload.folders,
                duplicate_mode,
                target_folder_name,
            )?
        };
        self.persist_unlocked_vault()?;
        Ok(result)
    }

    pub fn get_folders(&self) -> Result<Vec<Folder>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session.payload.folders.clone())
    }

    pub fn get_settings(&self) -> Result<VaultSettings, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session.payload.settings.clone())
    }

    pub fn get_payload_ref(&self) -> Result<&VaultPayload, AuthError> {
        let session = self.require_unlocked()?;
        Ok(&session.payload)
    }

    pub fn upsert_item(&mut self, mut item: VaultItem) -> Result<VaultItem, AuthError> {
        let now = Utc::now().to_rfc3339();
        {
            let session = self.require_unlocked_mut()?;
            if let Some(existing) = session.payload.items.iter().find(|i| i.id == item.id) {
                if !Self::has_reprompt_clearance(session, existing) {
                    return Err(AuthError::RepromptRequired);
                }
            }
            if let Some(existing) = session.payload.items.iter_mut().find(|i| i.id == item.id) {
                // Automatic Password History tracking (keeps last 10 previous passwords)
                if let (ItemData::Login(old_login), ItemData::Login(new_login)) =
                    (&existing.data, &mut item.data)
                {
                    let mut history = old_login.password_history.clone();
                    if old_login.password != new_login.password {
                        if !old_login.password.is_empty() {
                            history.insert(
                                0,
                                PasswordHistoryEntry {
                                    password: old_login.password.clone(),
                                    changed_at: now.clone(),
                                },
                            );
                            history.truncate(MAX_PASSWORD_HISTORY);
                        }
                        new_login.password_updated_at = now.clone();
                    } else {
                        new_login.password_updated_at = old_login.password_updated_at.clone();
                    }
                    new_login.password_history = history;
                }
                // Always preserve server-side attachment metadata when saving edits
                item.attachments = existing.attachments.clone();
                item.created_at = existing.created_at.clone();
                item.updated_at = now;
                *existing = item.clone();
            } else {
                if item.id.trim().is_empty() {
                    item.id = uuid::Uuid::new_v4().to_string();
                }
                item.attachments.clear();
                item.created_at = now.clone();
                item.updated_at = now.clone();
                if let ItemData::Login(ref mut l) = item.data {
                    if l.password_updated_at.trim().is_empty() {
                        l.password_updated_at = now;
                    }
                }
                session.payload.items.push(item.clone());
            }
        }
        self.persist_unlocked_vault()?;
        Ok(item)
    }

    pub fn toggle_favorite(&mut self, id: &str) -> Result<VaultItem, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.favorite = !item.favorite;
            item.updated_at = Utc::now().to_rfc3339();
            item.clone()
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    pub fn soft_delete_item(&mut self, id: &str) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, id)?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.deleted_at = Some(Utc::now().to_rfc3339());
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn restore_item(&mut self, id: &str) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.deleted_at = None;
            item.updated_at = Utc::now().to_rfc3339();
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn purge_item(&mut self, id: &str) -> Result<(), AuthError> {
        let (adir, att_ids) = {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, id)?;
            let mut removed_atts = Vec::new();
            let before = session.payload.items.len();
            session.payload.items.retain(|i| {
                if i.id == id {
                    for a in &i.attachments {
                        removed_atts.push(a.id.clone());
                    }
                    false
                } else {
                    true
                }
            });
            if session.payload.items.len() == before {
                return Err(AuthError::ItemNotFound);
            }
            (attachments_dir_for(&session.vault_path), removed_atts)
        };
        self.persist_unlocked_vault()?;
        for aid in att_ids {
            delete_attachment_blob(&adir, &aid);
        }
        Ok(())
    }

    pub fn empty_trash(&mut self) -> Result<usize, AuthError> {
        let (removed, adir, att_ids) = {
            let session = self.require_unlocked_mut()?;
            let mut removed_atts = Vec::new();
            let before = session.payload.items.len();
            session.payload.items.retain(|i| {
                if i.deleted_at.is_some() {
                    for a in &i.attachments {
                        removed_atts.push(a.id.clone());
                    }
                    false
                } else {
                    true
                }
            });
            (
                before.saturating_sub(session.payload.items.len()),
                attachments_dir_for(&session.vault_path),
                removed_atts,
            )
        };
        if removed > 0 {
            self.persist_unlocked_vault()?;
            for aid in att_ids {
                delete_attachment_blob(&adir, &aid);
            }
        }
        Ok(removed)
    }

    pub fn create_folder(&mut self, name: String) -> Result<Folder, AuthError> {
        let folder = Folder {
            id: format!("folder-{}", uuid::Uuid::new_v4()),
            name: name.trim().to_string(),
        };
        {
            let session = self.require_unlocked_mut()?;
            session.payload.folders.push(folder.clone());
        }
        self.persist_unlocked_vault()?;
        Ok(folder)
    }

    pub fn rename_folder(&mut self, id: &str, new_name: String) -> Result<Folder, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            let f = session
                .payload
                .folders
                .iter_mut()
                .find(|f| f.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            f.name = new_name.trim().to_string();
            f.clone()
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    pub fn delete_folder(&mut self, id: &str) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            session.payload.folders.retain(|f| f.id != id);
            for item in &mut session.payload.items {
                if item.folder_id.as_deref() == Some(id) {
                    item.folder_id = None;
                }
            }
            for media in &mut session.payload.media_items {
                if media.folder_id.as_deref() == Some(id) {
                    media.folder_id = None;
                }
            }
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn update_settings(
        &mut self,
        new_settings: VaultSettings,
        master_password_for_shield_change: Option<Zeroizing<String>>,
    ) -> Result<VaultSettings, AuthError> {
        let shield_changed = {
            let session = self.require_unlocked()?;
            session.payload.settings.screen_shield_enabled != new_settings.screen_shield_enabled
        };

        if shield_changed {
            let pw = master_password_for_shield_change.ok_or(AuthError::InvalidMasterPassword)?;
            self.verify_session_master_password(&pw)?;
        }

        {
            let session = self.require_unlocked_mut()?;
            let hello_launch_changed = session.payload.settings.windows_hello_require_master_on_launch
                != new_settings.windows_hello_require_master_on_launch;
            session.payload.settings = new_settings.clone();
            if hello_launch_changed && read_hello_disk_file(&session.vault_path).is_some() {
                let _ = save_hello_blob(
                    &session.vault_path,
                    &session.kdf_params.salt_b64,
                    &session.master_key,
                    session.keyfile_hash.as_ref(),
                    new_settings.windows_hello_require_master_on_launch,
                );
            }
        }
        self.persist_unlocked_vault()?;
        Ok(new_settings)
    }

    pub fn import_items_and_folders(
        &mut self,
        new_folders: Vec<Folder>,
        new_items: Vec<VaultItem>,
    ) -> Result<usize, AuthError> {
        let imported_count = new_items.len();
        {
            let session = self.require_unlocked_mut()?;
            for folder in new_folders {
                if !session
                    .payload
                    .folders
                    .iter()
                    .any(|f| f.name.eq_ignore_ascii_case(&folder.name))
                {
                    session.payload.folders.push(folder);
                }
            }
            for item in new_items {
                session.payload.items.push(item);
            }
        }
        self.persist_unlocked_vault()?;
        Ok(imported_count)
    }

    // --- Encrypted Media Vault CRUD & Streaming Authorization ---

    pub fn get_media_items(&self) -> Result<Vec<MediaItem>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session.payload.media_items.clone())
    }

    /// Returns `(media_dir, cloned_vault_key)` strictly while unlocked so heavy disk I/O
    /// (encryption/export) can run without holding the `VaultManager` mutex.
    pub fn media_crypto_context(&self) -> Result<(PathBuf, SecretKey256), AuthError> {
        let session = self.require_unlocked()?;
        Ok((media_dir_for(&session.vault_path), session.vault_key.clone_key()))
    }

    /// Verifies the active unlock session & constant-time session token for `ivmedia` protocol requests.
    /// Returns `(media_dir, cloned_vault_key, mime_type)` if authorized.
    pub fn authorize_media_stream(
        &self,
        token: &str,
        media_id: &str,
        variant: MediaVariant,
    ) -> Option<(PathBuf, SecretKey256, String)> {
        let session = match &self.state {
            VaultState::Unlocked(s) => s,
            _ => return None,
        };
        let expected = session.media_session_token.as_bytes();
        let provided = token.as_bytes();
        if expected.len() != provided.len() || !bool::from(expected.ct_eq(provided)) {
            return None;
        }
        let item = session
            .payload
            .media_items
            .iter()
            .find(|m| m.id == media_id)?;
        let mime = match variant {
            MediaVariant::Blob => item.mime_type.clone(),
            MediaVariant::Thumb => "image/jpeg".to_string(),
        };
        Some((
            media_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            mime,
        ))
    }

    pub fn add_media_item_metadata(&mut self, item: MediaItem) -> Result<MediaItem, AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            session.payload.media_items.push(item.clone());
        }
        self.persist_unlocked_vault()?;
        Ok(item)
    }

    pub fn mark_media_thumbnail_saved(
        &mut self,
        id: &str,
        width: Option<u32>,
        height: Option<u32>,
        duration_ms: Option<u64>,
    ) -> Result<MediaItem, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .media_items
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.has_thumbnail = true;
            if width.is_some() {
                item.width = width;
            }
            if height.is_some() {
                item.height = height;
            }
            if duration_ms.is_some() {
                item.duration_ms = duration_ms;
            }
            item.updated_at = Utc::now().to_rfc3339();
            item.clone()
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    pub fn update_media_item(
        &mut self,
        id: &str,
        title: String,
        folder_id: Option<String>,
        tags: Vec<String>,
        notes: String,
        favorite: bool,
    ) -> Result<MediaItem, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .media_items
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            let trimmed = title.trim();
            if !trimmed.is_empty() {
                item.title = trimmed.to_string();
            }
            item.folder_id = folder_id;
            item.tags = tags;
            item.notes = notes;
            item.favorite = favorite;
            item.updated_at = Utc::now().to_rfc3339();
            item.clone()
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    pub fn toggle_media_favorite(&mut self, id: &str) -> Result<MediaItem, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .media_items
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.favorite = !item.favorite;
            item.updated_at = Utc::now().to_rfc3339();
            item.clone()
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    pub fn soft_delete_media_item(&mut self, id: &str) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .media_items
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.deleted_at = Some(Utc::now().to_rfc3339());
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn restore_media_item(&mut self, id: &str) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            let item = session
                .payload
                .media_items
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            item.deleted_at = None;
            item.updated_at = Utc::now().to_rfc3339();
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn purge_media_item(&mut self, id: &str) -> Result<(), AuthError> {
        let mdir = {
            let session = self.require_unlocked_mut()?;
            let before = session.payload.media_items.len();
            session.payload.media_items.retain(|m| m.id != id);
            if session.payload.media_items.len() == before {
                return Err(AuthError::ItemNotFound);
            }
            media_dir_for(&session.vault_path)
        };
        self.persist_unlocked_vault()?;
        delete_media_blobs(&mdir, id);
        Ok(())
    }

    pub fn empty_media_trash(&mut self) -> Result<usize, AuthError> {
        let (mdir, removed_ids) = {
            let session = self.require_unlocked_mut()?;
            let mut ids = Vec::new();
            session.payload.media_items.retain(|m| {
                if m.deleted_at.is_some() {
                    ids.push(m.id.clone());
                    false
                } else {
                    true
                }
            });
            (media_dir_for(&session.vault_path), ids)
        };
        let count = removed_ids.len();
        if count > 0 {
            self.persist_unlocked_vault()?;
            for mid in removed_ids {
                delete_media_blobs(&mdir, &mid);
            }
        }
        Ok(count)
    }

    pub fn get_media_export_context(
        &self,
        id: &str,
    ) -> Result<(PathBuf, SecretKey256, String), AuthError> {
        let session = self.require_unlocked()?;
        let item = session
            .payload
            .media_items
            .iter()
            .find(|m| m.id == id)
            .ok_or(AuthError::ItemNotFound)?;
        Ok((
            media_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            item.original_filename.clone(),
        ))
    }
}

impl Default for VaultManager {
    fn default() -> Self {
        Self::new()
    }
}

pub enum KeyfileChangeAction {
    KeepExisting,
    Remove,
    SetFromPath(PathBuf),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::totp::{decode_base32_secret, generate_totp_code_at};
    use crate::vault::LoginData;

    fn temp_vault_path(label: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ironvault_auth_test_{}_{}",
            label,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("personal.vault");
        (dir, file)
    }

    fn make_login_item(title: &str, pw: &str) -> VaultItem {
        let now = Utc::now().to_rfc3339();
        VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title: title.to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "user@local".to_string(),
                password: pw.to_string(),
                urls: vec!["https://example.local".to_string()],
                totp_secret: None,
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: now.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
            }),
            reprompt: false,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now,
            deleted_at: None,
        }
    }

    #[test]
    fn test_pending_totp_strictly_rejects_get_items_and_replay() {
        let (dir, path) = temp_vault_path("pending_totp");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(path);

        // 1. Create vault & add an item
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        mgr.upsert_item(make_login_item("Proton", "SecretPass!123"))
            .unwrap();

        // 2. Enroll Google Authenticator 2FA
        let setup = mgr
            .begin_totp_setup(Zeroizing::new("MasterPassword!2026".to_string()))
            .unwrap();
        assert!(setup.qr_svg.contains("<svg"));
        let secret_bytes = decode_base32_secret(&setup.secret_base32).unwrap();

        let t0 = 1_700_000_000u64;
        let setup_code = generate_totp_code_at(&secret_bytes, t0).unwrap();
        let confirm = mgr.confirm_totp_setup_at(&setup_code, t0).unwrap();
        assert_eq!(confirm.recovery_codes.len(), 8);

        // 3. Lock vault -> get_items must fail with Locked
        mgr.lock();
        assert!(matches!(mgr.get_items(), Err(AuthError::Locked)));

        // 4. Unlock Step 1 with Master Password -> must enter PendingTotp
        let step1 = mgr
            .unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        assert_eq!(step1.state, "pending_totp");

        // CRITICAL GATE: get_items MUST be strictly rejected while in PendingTotp!
        assert!(matches!(mgr.get_items(), Err(AuthError::TotpRequired)));
        assert!(matches!(mgr.get_folders(), Err(AuthError::TotpRequired)));
        assert!(matches!(mgr.get_settings(), Err(AuthError::TotpRequired)));

        // 5. Replaying the exact same setup_code in the same time window MUST be blocked
        let replay = mgr.verify_unlock_totp_at(&setup_code, t0);
        assert!(matches!(replay, Err(AuthError::TotpReplayDetected)));

        // Reset rate limiter for test speed and advance to next 30s window
        mgr.rate_limiter.reset();
        let t1 = t0 + 30;
        let next_code = generate_totp_code_at(&secret_bytes, t1).unwrap();
        let step2 = mgr.verify_unlock_totp_at(&next_code, t1).unwrap();
        assert_eq!(step2.state, "unlocked");

        // 6. Now get_items succeeds!
        let items = mgr.get_items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Proton");

        // 7. Lock again and unlock using a single-use Emergency Recovery Code
        mgr.lock();
        mgr.unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let rec_code = &confirm.recovery_codes[0];
        let step2_rec = mgr.verify_unlock_totp_at(rec_code, t1 + 60).unwrap();
        assert_eq!(step2_rec.state, "unlocked");
        assert_eq!(mgr.status().remaining_recovery_codes, Some(7));

        // 8. Reusing the consumed recovery code MUST fail
        mgr.lock();
        mgr.unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let reused_rec = mgr.verify_unlock_totp_at(rec_code, t1 + 90);
        assert!(matches!(
            reused_rec,
            Err(AuthError::InvalidTotpOrRecoveryCode)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_exponential_backoff_rate_limiter() {
        let mut rl = RateLimiter::default();
        let t0 = Instant::now();
        assert_eq!(rl.record_failure(t0), 1);
        assert_eq!(rl.record_failure(t0), 2);
        assert_eq!(rl.record_failure(t0), 4);
        assert_eq!(rl.record_failure(t0), 8);
        assert_eq!(rl.record_failure(t0), 16);
        assert_eq!(rl.record_failure(t0), 30);
        assert_eq!(rl.record_failure(t0), 30);
        assert!(matches!(rl.check(t0), Err(AuthError::RateLimited { .. })));
        rl.reset();
        assert!(rl.check(t0).is_ok());
    }

    #[test]
    fn test_password_history_keeps_last_10() {
        let (dir, path) = temp_vault_path("pw_history");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        let mut item = mgr
            .upsert_item(make_login_item("Bank", "Pass-00"))
            .unwrap();
        for i in 1..=12 {
            if let ItemData::Login(ref mut l) = item.data {
                l.password = format!("Pass-{:02}", i);
            }
            item = mgr.upsert_item(item).unwrap();
        }

        if let ItemData::Login(ref l) = item.data {
            assert_eq!(l.password, "Pass-12");
            assert_eq!(l.password_history.len(), 10);
            assert_eq!(l.password_history[0].password, "Pass-11");
            assert_eq!(l.password_history[9].password, "Pass-02");
        } else {
            panic!("expected login item");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_media_stream_auth_and_purge_cleans_encrypted_blobs() {
        use crate::media::{encrypt_bytes_to_variant, media_file_path};
        use crate::vault::MediaKind;

        let (dir, path) = temp_vault_path("media_auth");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        let token = mgr
            .status()
            .media_session_token
            .expect("unlocked session should have media token");
        let (mdir, vkey) = mgr.media_crypto_context().unwrap();

        let media_id = uuid::Uuid::new_v4().to_string();
        encrypt_bytes_to_variant(
            b"fake-jpeg-bytes-secret",
            &mdir,
            &media_id,
            MediaVariant::Blob,
            &vkey,
        )
        .unwrap();
        encrypt_bytes_to_variant(
            b"fake-thumb-bytes",
            &mdir,
            &media_id,
            MediaVariant::Thumb,
            &vkey,
        )
        .unwrap();

        let now = Utc::now().to_rfc3339();
        mgr.add_media_item_metadata(MediaItem {
            id: media_id.clone(),
            title: "Passport Scan".to_string(),
            original_filename: "passport.jpg".to_string(),
            mime_type: "image/jpeg".to_string(),
            kind: MediaKind::Image,
            size_bytes: 22,
            width: Some(800),
            height: Some(600),
            duration_ms: None,
            favorite: false,
            folder_id: None,
            tags: vec!["id".to_string()],
            notes: String::new(),
            has_thumbnail: true,
            created_at: now.clone(),
            updated_at: now,
            deleted_at: None,
        })
        .unwrap();

        // Valid token succeeds; wrong token is rejected
        assert!(mgr
            .authorize_media_stream(&token, &media_id, MediaVariant::Blob)
            .is_some());
        assert!(mgr
            .authorize_media_stream("wrong-token", &media_id, MediaVariant::Blob)
            .is_none());

        // Locking immediately invalidates stream authorization and get_media_items
        mgr.lock();
        assert!(mgr
            .authorize_media_stream(&token, &media_id, MediaVariant::Blob)
            .is_none());
        assert!(matches!(mgr.get_media_items(), Err(AuthError::Locked)));

        // Re-unlock issues a fresh token; old token stays invalid
        mgr.unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let new_token = mgr.status().media_session_token.unwrap();
        assert_ne!(token, new_token);
        assert!(mgr
            .authorize_media_stream(&token, &media_id, MediaVariant::Blob)
            .is_none());
        assert!(mgr
            .authorize_media_stream(&new_token, &media_id, MediaVariant::Blob)
            .is_some());

        // Purging deletes both .ivblob and .ivthumb on disk
        let blob_path = media_file_path(&mdir, &media_id, MediaVariant::Blob).unwrap();
        let thumb_path = media_file_path(&mdir, &media_id, MediaVariant::Thumb).unwrap();
        assert!(blob_path.exists());
        assert!(thumb_path.exists());

        mgr.purge_media_item(&media_id).unwrap();
        assert!(!blob_path.exists());
        assert!(!thumb_path.exists());
        assert!(mgr.get_media_items().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reprompt_backend_enforcement_identity_and_authenticator_masking() {
        use crate::vault::IdentityData;

        let (dir, path) = temp_vault_path("reprompt_identity");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        // 1. Add a reprompt-protected Login with TOTP
        let mut login = make_login_item("Bank Admin", "UltraSecret!99");
        login.reprompt = true;
        if let ItemData::Login(ref mut l) = login.data {
            l.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        }
        let saved_login = mgr.upsert_item(login).unwrap();

        // 2. Add an Identity item
        let now = Utc::now().to_rfc3339();
        let identity = VaultItem {
            id: String::new(),
            title: "Personal Identity".to_string(),
            favorite: true,
            folder_id: None,
            tags: vec!["id".to_string()],
            data: ItemData::Identity(IdentityData {
                full_name: "Muhammad Aneeq Khan".to_string(),
                prefix: "Mr.".to_string(),
                username: "aneeq".to_string(),
                email: "aneeq@example.local".to_string(),
                phone: "+92-300-0000000".to_string(),
                company: "IronVault".to_string(),
                address1: "123 Street".to_string(),
                address2: String::new(),
                city: "Islamabad".to_string(),
                state: "ICT".to_string(),
                postal_code: "44000".to_string(),
                country: "Pakistan".to_string(),
                national_id: "12345-1234567-1".to_string(),
                passport_number: "AB1234567".to_string(),
                drivers_license: "DL-9988".to_string(),
                tax_id: "TX-4422".to_string(),
                custom_fields: vec![],
                notes: "Primary ID".to_string(),
            }),
            reprompt: true,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now,
            deleted_at: None,
        };
        let saved_id = mgr.upsert_item(identity).unwrap();

        // Without reprompt clearance: get_items MUST redact secret fields
        let list = mgr.get_items().unwrap();
        let listed_login = list.iter().find(|i| i.id == saved_login.id).unwrap();
        if let ItemData::Login(ref l) = listed_login.data {
            assert!(l.password.is_empty(), "password must be redacted before reprompt");
        }
        let listed_id = list.iter().find(|i| i.id == saved_id.id).unwrap();
        if let ItemData::Identity(ref d) = listed_id.data {
            assert!(d.national_id.is_empty(), "national_id must be redacted before reprompt");
        }

        // Sensitive Rust endpoints MUST reject with RepromptRequired
        assert!(matches!(
            mgr.get_item_unredacted(&saved_login.id),
            Err(AuthError::RepromptRequired)
        ));
        assert!(matches!(
            mgr.extract_item_secret_for_copy(&saved_login.id, "password"),
            Err(AuthError::RepromptRequired)
        ));
        assert!(matches!(
            mgr.get_login_for_autotype(&saved_login.id),
            Err(AuthError::RepromptRequired)
        ));
        assert!(matches!(
            mgr.soft_delete_item(&saved_login.id),
            Err(AuthError::RepromptRequired)
        ));

        // Authenticator dashboard MUST mask protected TOTP code
        let auth_entries = mgr.get_authenticator_entries().unwrap();
        assert_eq!(auth_entries.len(), 1);
        assert!(auth_entries[0].locked_by_reprompt);
        assert!(auth_entries[0].code.is_none());

        // Wrong Master Password fails reprompt
        assert!(matches!(
            mgr.verify_item_reprompt(
                &saved_login.id,
                Zeroizing::new("WrongPassword!2026".to_string()),
            ),
            Err(AuthError::InvalidMasterPassword)
        ));

        // Valid Master Password grants clearance for that item
        let ttl = mgr
            .verify_item_reprompt(
                &saved_login.id,
                Zeroizing::new("MasterPassword!2026".to_string()),
            )
            .unwrap();
        assert_eq!(ttl, REPROMPT_GRANT_SECS);

        // Now unredacted fetch, copy, and Authenticator code succeed for saved_login
        let unredacted = mgr.get_item_unredacted(&saved_login.id).unwrap();
        if let ItemData::Login(ref l) = unredacted.data {
            assert_eq!(l.password, "UltraSecret!99");
        }
        let auth_entries_after = mgr.get_authenticator_entries().unwrap();
        assert!(!auth_entries_after[0].locked_by_reprompt);
        assert_eq!(auth_entries_after[0].code.as_ref().unwrap().len(), 6);

        // Meanwhile saved_id is STILL blocked (clearance is strictly item-scoped!)
        assert!(matches!(
            mgr.get_item_unredacted(&saved_id.id),
            Err(AuthError::RepromptRequired)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
