use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::attachments::{
    attachments_dir_for, decrypt_attachment_bytes, delete_attachment_blob,
    encrypt_bytes_to_attachment, AttachmentError,
};
use crate::autotype::{match_login_items_for_window, AutoTypeCandidateDto};
use crate::crypto::{
    decrypt_envelope_payload, derive_master_key_with_hash, hash_recovery_code, seal_envelope,
    sha256_file_streaming, unlock_envelope_keys, verify_recovery_code, CryptoError, KdfParams,
    SecretKey256, VaultEnvelope,
};
use crate::import_export::{
    commit_chrome_edge_csv, parse_bitwarden_csv, parse_bitwarden_json, parse_keepass_csv,
    preview_chrome_edge_csv, secure_delete_file, ChromeCsvCommitResult, ChromeCsvPreview,
    DuplicateMode, GenericImportResult, ImportExportError,
};
use crate::media::{delete_media_blobs, media_dir_for, MediaError, MediaVariant};
use crate::pin_unlock::{
    normalize_vault_path_key, read_pin_disk_file_for_salt, save_pin_blob,
    unwrap_pin_blob_with_attempt_limit, wipe_pin_blob, PinError, PinStatusDto,
    DEFAULT_PIN_MAX_ATTEMPTS,
};
use crate::totp::{
    build_ironvault_otpauth_uri, compute_item_totp, current_unix_secs, encode_base32_secret,
    generate_recovery_codes, generate_totp_secret, render_qr_svg, verify_totp_at, TotpError,
};
use crate::vault::{
    atomic_save_envelope, atomic_save_envelope_opts, load_configured_vault_path, read_envelope,
    save_configured_vault_path, AccessLogEntry, AttachmentMeta, BrowserPairedClient, Folder,
    ItemData, LoginData, MediaItem, PasswordHistoryEntry, VaultError, VaultItem, VaultPayload,
    VaultSettings, MAX_PASSWORD_HISTORY,
};
use crate::windows_hello::{
    check_windows_hello_availability, delete_hello_blob, read_hello_disk_file,
    read_hello_disk_file_for_salt, request_windows_hello_verification, save_hello_blob,
    unwrap_hello_blob, HelloAvailabilityInfo, HelloError, HelloStatusDto,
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
    #[error("Google Authenticator 2FA is already enabled")]
    TotpAlreadyEnabled,
    #[error("Google Authenticator 2FA is not enabled")]
    TotpNotEnabled,
    #[error("Item not found")]
    ItemNotFound,
    #[error("Master Password re-verification is required to access this protected item")]
    RepromptRequired,
    #[error("Vault session changed or locked during operation")]
    SessionChanged,
    #[error("Invalid input: {0}")]
    InvalidInput(String),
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
    #[error("PIN unlock error: {0}")]
    Pin(#[from] PinError),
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

fn generate_media_session_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(&mut *bytes);
    let mut out = String::with_capacity(32);
    for b in bytes.iter() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    Zeroizing::new(out)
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
    pub last_activity: Instant,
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
    pub media_session_token: Zeroizing<String>,
    pub reprompt_grants: HashMap<String, Instant>,
    /// Short-lived upload tokens binding an authorized attachment upload across async encryption.
    pub pending_attachment_uploads: HashMap<String, (String, Instant)>,
    /// Exact path of a source `.csv` whose post-import shred failed (e.g., locked by Excel),
    /// strictly bounding `retry_shred_csv` to that exact file and automatically cleared on lock.
    pub pending_shred_csv_path: Option<PathBuf>,
    /// Timestamp of last user activity inside IronVault (for accurate app-level idle auto-lock).
    pub last_activity: Instant,
}

#[allow(clippy::large_enum_variant)]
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

    pub fn record_failure_with_grace(&mut self, now: Instant) -> u64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures <= 1 {
            return 0;
        }
        let shift = (self.consecutive_failures - 2).min(5);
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
    /// Rate limiter for post-unlock sensitive verification attempts (re-prompt, 2FA, password rotation).
    session_verify_limiter: RateLimiter,
    /// Tracks the last accepted TOTP time-step so identical codes cannot be replayed.
    last_used_totp_step: Option<u64>,
    /// Tracks whether the user has unlocked with Master Password at least once in this app launch.
    unlocked_with_master_this_launch: bool,
    /// Buffers failed unlock attempts while locked so they are persisted into the encrypted access log on next unlock.
    pending_failed_log_entries: Vec<AccessLogEntry>,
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
            session_verify_limiter: RateLimiter::default(),
            last_used_totp_step: None,
            unlocked_with_master_this_launch: false,
            pending_failed_log_entries: Vec::new(),
            kdf_override: None,
        }
    }

    pub fn reset_launch_master_flag(&mut self) {
        self.unlocked_with_master_this_launch = false;
    }

    fn buffer_failed_unlock(&mut self, detail: &str) {
        self.pending_failed_log_entries.push(AccessLogEntry {
            timestamp: Utc::now().to_rfc3339(),
            event: "unlock_failed".to_string(),
            detail: detail.to_string(),
            success: false,
        });
        if self.pending_failed_log_entries.len() > 25 {
            self.pending_failed_log_entries.remove(0);
        }
    }

    fn flush_access_logs_on_unlock(
        &mut self,
        payload: &mut VaultPayload,
        unlock_event: &str,
        unlock_detail: &str,
    ) -> bool {
        if payload.settings.access_log_enabled {
            let drained = std::mem::take(&mut self.pending_failed_log_entries);
            for e in drained {
                payload.access_log.insert(0, e);
            }
            payload.push_access_log(unlock_event, unlock_detail.to_string(), true);
            true
        } else {
            self.pending_failed_log_entries.clear();
            false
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
        let switched =
            normalize_vault_path_key(&self.vault_path) != normalize_vault_path_key(&new_path);
        if persist_config {
            save_configured_vault_path(&new_path)?;
        }
        self.lock();
        if switched {
            // Do NOT destroy Vault A's per-vault quick-unlock blobs on path switch; blobs are
            // keyed per vault stem and bound to vault_path_sha256 + kdf_salt_b64.
            self.unlocked_with_master_this_launch = false;
            self.last_used_totp_step = None;
            self.pending_failed_log_entries.clear();
            self.rate_limiter.reset();
            self.session_verify_limiter.reset();
        }
        self.vault_path = new_path;
        Ok(())
    }

    /// Immediately wipes all decrypted secrets & keys by transitioning to `VaultState::Locked`.
    pub fn lock(&mut self) {
        self.state = VaultState::Locked;
        self.session_verify_limiter.reset();
    }

    /// Records explicit user activity inside IronVault so app-level inactivity auto-lock
    /// only triggers when the user has actually stopped interacting with IronVault.
    pub fn touch_activity(&mut self) {
        self.touch_activity_at(Instant::now());
    }

    pub fn touch_activity_at(&mut self, now: Instant) {
        match &mut self.state {
            VaultState::Unlocked(s) => s.last_activity = now,
            VaultState::PendingTotp(p) => p.last_activity = now,
            VaultState::Locked => {}
        }
    }

    /// Returns `true` if the active session has exceeded its configured `idle_timeout_secs`
    /// based on EITHER IronVault app-level inactivity OR system-wide OS idle time.
    pub fn should_auto_lock_for_inactivity(&self, now: Instant, system_idle_secs: u64) -> bool {
        match &self.state {
            VaultState::Unlocked(s) => {
                let timeout_secs = s.payload.settings.idle_timeout_secs;
                if timeout_secs == 0 {
                    return false;
                }
                let app_idle_secs = now.saturating_duration_since(s.last_activity).as_secs();
                app_idle_secs >= timeout_secs || system_idle_secs >= timeout_secs
            }
            VaultState::PendingTotp(p) => {
                let timeout_secs = 120u64;
                let app_idle_secs = now.saturating_duration_since(p.last_activity).as_secs();
                app_idle_secs >= timeout_secs || system_idle_secs >= timeout_secs
            }
            VaultState::Locked => false,
        }
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.state, VaultState::Unlocked(_))
    }

    /// Returns `true` if minimizing/closing to tray should lock the vault.
    /// Always locks `VaultState::PendingTotp` so decrypted keys never linger in RAM in the tray.
    pub fn should_lock_on_minimize_to_tray(&self) -> bool {
        match &self.state {
            VaultState::Unlocked(s) => s.payload.settings.lock_on_minimize_to_tray,
            VaultState::PendingTotp(_) => true,
            VaultState::Locked => false,
        }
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
                Some((*s.media_session_token).clone()),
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

        let keyfile_hash = match keyfile_path {
            Some(p) => Some(sha256_file_streaming(p)?),
            None => None,
        };

        let kdf_params = self.make_kdf_params();
        let payload = VaultPayload::new_empty();
        let master_key = derive_master_key_with_hash(
            master_password.as_bytes(),
            &kdf_params,
            keyfile_hash.as_ref(),
        )?;
        let vault_key = SecretKey256::generate();
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
        );
        let envelope = seal_envelope(
            &master_key,
            &vault_key,
            kdf_params.clone(),
            keyfile_hash.is_some(),
            None,
            &payload_bytes,
        )?;
        atomic_save_envelope(&self.vault_path, &envelope)?;

        self.rate_limiter.reset();
        self.session_verify_limiter.reset();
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
            pending_attachment_uploads: HashMap::new(),
            pending_shred_csv_path: None,
            last_activity: Instant::now(),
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
            Some(p) => Some(sha256_file_streaming(p)?),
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
                self.buffer_failed_unlock("Master Password or Keyfile authentication failed");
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
                last_activity: Instant::now(),
            });
            return Ok(UnlockStepResult {
                state: "pending_totp".to_string(),
                purged_trash_count: 0,
            });
        }

        // No 2FA enabled: decrypt payload, persist BEFORE transitioning state to Unlocked.
        let plain = decrypt_envelope_payload(&envelope, &vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;
        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();
        let log_written = self.flush_access_logs_on_unlock(
            &mut payload,
            "unlock_password",
            "Unlocked with Master Password",
        );

        if purged > 0 || log_written {
            payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let new_env = seal_envelope(
                &master_key,
                &vault_key,
                envelope.kdf_params.clone(),
                envelope.keyfile_required,
                None,
                &payload_bytes,
            )?;
            let save_res = atomic_save_envelope_opts(&self.vault_path, &new_env, purged > 0);
            if purged > 0 {
                save_res?;
                let mdir = media_dir_for(&self.vault_path);
                for mid in purged_media_ids {
                    delete_media_blobs(&mdir, &mid);
                }
                let adir = attachments_dir_for(&self.vault_path);
                for aid in purged_att_ids {
                    delete_attachment_blob(&adir, &aid);
                }
            } else {
                // Access-log-only persist on unlock is best-effort (allows opening read-only vaults)
                let _ = save_res;
            }
        }

        self.rate_limiter.reset();
        self.session_verify_limiter.reset();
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
            pending_attachment_uploads: HashMap::new(),
            pending_shred_csv_path: None,
            last_activity: Instant::now(),
        });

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

        // Strictly classify 6-digit TOTP vs 16-character recovery code BEFORE decrypting VaultPayload
        // so wrong TOTP guesses never decrypt vault secrets into RAM and recovery codes never collide with TOTP replay.
        let stripped: String = code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        let is_six_digit_totp = stripped.len() == 6 && stripped.chars().all(|c| c.is_ascii_digit());
        let is_recovery_format =
            stripped.len() == 16 && stripped.chars().all(|c| c.is_ascii_alphanumeric());

        if !is_six_digit_totp && !is_recovery_format {
            self.rate_limiter.record_failure(Instant::now());
            self.buffer_failed_unlock("Invalid 2FA TOTP or recovery code");
            return Err(AuthError::InvalidTotpOrRecoveryCode);
        }

        let mut used_recovery_index: Option<usize> = None;
        let mut matched_totp_step: Option<u64> = None;

        if is_six_digit_totp {
            let Some(step) = verify_totp_at(&pending.totp_secret, &stripped, unix_time) else {
                self.rate_limiter.record_failure(Instant::now());
                self.buffer_failed_unlock("Invalid 2FA TOTP code");
                return Err(AuthError::InvalidTotpOrRecoveryCode);
            };
            if let Some(last_step) = self.last_used_totp_step {
                if step <= last_step {
                    self.rate_limiter.record_failure(Instant::now());
                    return Err(AuthError::TotpReplayDetected);
                }
            }
            matched_totp_step = Some(step);
        }

        // Only now decrypt the vault payload (TOTP already verified, OR verifying 16-char recovery code)
        let plain = decrypt_envelope_payload(&pending.envelope, &pending.vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;

        if is_recovery_format {
            for (idx, stored_hash) in payload.recovery_codes.iter().enumerate() {
                if verify_recovery_code(code, stored_hash) {
                    used_recovery_index = Some(idx);
                    break;
                }
            }
            if used_recovery_index.is_none() {
                // `payload` drops here and is automatically zeroized!
                self.rate_limiter.record_failure(Instant::now());
                self.buffer_failed_unlock("Invalid 2FA recovery code");
                return Err(AuthError::InvalidTotpOrRecoveryCode);
            }
        }

        // Verification succeeded! Prepare changes & persist BEFORE transitioning VaultState.
        let mut mandatory_save = false;
        let (unlock_ev, unlock_desc) = if let Some(idx) = used_recovery_index {
            payload.recovery_codes.remove(idx);
            mandatory_save = true;
            (
                "unlock_recovery_code",
                "Unlocked with single-use emergency recovery code",
            )
        } else {
            (
                "unlock_totp",
                "Unlocked with Master Password + Google Authenticator 2FA",
            )
        };
        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();
        if purged > 0 {
            mandatory_save = true;
        }
        let log_written = self.flush_access_logs_on_unlock(&mut payload, unlock_ev, unlock_desc);

        if mandatory_save || log_written {
            let pending_ref = match &self.state {
                VaultState::PendingTotp(p) => p,
                _ => unreachable!(),
            };
            payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let new_env = seal_envelope(
                &pending_ref.master_key,
                &pending_ref.vault_key,
                pending_ref.envelope.kdf_params.clone(),
                pending_ref.envelope.keyfile_required,
                Some(pending_ref.totp_secret.as_slice()),
                &payload_bytes,
            )?;
            let save_res =
                atomic_save_envelope_opts(&pending_ref.vault_path, &new_env, mandatory_save);
            if mandatory_save {
                save_res?;
                let mdir = media_dir_for(&pending_ref.vault_path);
                for mid in purged_media_ids {
                    delete_media_blobs(&mdir, &mid);
                }
                let adir = attachments_dir_for(&pending_ref.vault_path);
                for aid in purged_att_ids {
                    delete_attachment_blob(&adir, &aid);
                }
            } else {
                let _ = save_res;
            }
        }

        if let Some(step) = matched_totp_step {
            self.last_used_totp_step = Some(step);
        }

        let prev = std::mem::replace(&mut self.state, VaultState::Locked);
        let pending = match prev {
            VaultState::PendingTotp(p) => p,
            _ => unreachable!(),
        };

        self.rate_limiter.reset();
        self.session_verify_limiter.reset();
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
            pending_attachment_uploads: HashMap::new(),
            pending_shred_csv_path: None,
            last_activity: Instant::now(),
        });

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

    /// Re-verifies the active session's Master Password before any sensitive action,
    /// with rate limiting against repeated brute-force attempts while unlocked.
    pub fn verify_session_master_password(
        &mut self,
        master_password: &Zeroizing<String>,
    ) -> Result<(), AuthError> {
        self.session_verify_limiter.check(Instant::now())?;
        let derived = {
            let session = self.require_unlocked()?;
            let d = derive_master_key_with_hash(
                master_password.as_bytes(),
                &session.kdf_params,
                session.keyfile_hash.as_ref(),
            )?;
            let matches: bool = d.expose().ct_eq(session.master_key.expose()).into();
            matches
        };
        if !derived {
            self.session_verify_limiter
                .record_failure_with_grace(Instant::now());
            return Err(AuthError::InvalidMasterPassword);
        }
        self.session_verify_limiter.reset();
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
            let Some(step) = verify_totp_at(&secret, code, now) else {
                self.session_verify_limiter
                    .record_failure_with_grace(Instant::now());
                return Err(AuthError::InvalidTotpOrRecoveryCode);
            };
            if let Some(last) = self.last_used_totp_step {
                if step <= last {
                    self.session_verify_limiter
                        .record_failure_with_grace(Instant::now());
                    return Err(AuthError::TotpReplayDetected);
                }
            }
            self.last_used_totp_step = Some(step);
        }
        Ok(())
    }

    pub fn persist_unlocked_vault(&mut self) -> Result<(), AuthError> {
        self.persist_unlocked_vault_opts(true)
    }

    pub fn persist_unlocked_vault_opts(&mut self, create_backup: bool) -> Result<(), AuthError> {
        let session = self.require_unlocked_mut()?;
        session.payload.updated_at = Utc::now().to_rfc3339();
        let payload_bytes = Zeroizing::new(
            serde_json::to_vec(&session.payload)
                .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
        );
        let envelope = seal_envelope(
            &session.master_key,
            &session.vault_key,
            session.kdf_params.clone(),
            session.keyfile_required,
            session.totp_secret.as_deref().map(|v| v.as_slice()),
            &payload_bytes,
        )?;
        atomic_save_envelope_opts(&session.vault_path, &envelope, create_backup)?;
        Ok(())
    }

    /// Re-reads and cryptographically verifies the persisted `.vault` file on disk
    /// (header, key wrapping, AEAD payload decryption, and JSON deserialization).
    /// Used as a mandatory gate before shredding a source plaintext `.csv`.
    pub fn verify_persisted_vault_readable(&self) -> Result<(), AuthError> {
        let session = self.require_unlocked()?;
        let env = read_envelope(&session.vault_path)?;
        let (vault_key, _totp) = unlock_envelope_keys(&env, &session.master_key)?;
        let plain = decrypt_envelope_payload(&env, &vault_key)?;
        let _payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;
        Ok(())
    }

    // --- Google Authenticator 2FA Enrollment & Management ---

    pub fn begin_totp_setup(
        &mut self,
        master_password: Zeroizing<String>,
    ) -> Result<TotpSetupInitDto, AuthError> {
        self.verify_session_master_password(&master_password)?;
        {
            let session = self.require_unlocked()?;
            if session.totp_secret.is_some() {
                return Err(AuthError::TotpAlreadyEnabled);
            }
        }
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
        self.session_verify_limiter.check(Instant::now())?;
        let pending_secret = {
            let session = self.require_unlocked()?;
            if session.totp_secret.is_some() {
                return Err(AuthError::TotpAlreadyEnabled);
            }
            session
                .pending_totp_setup
                .as_ref()
                .ok_or(AuthError::NoPendingTotpSetup)?
                .secret
                .clone()
        };

        let Some(matched_step) = verify_totp_at(&pending_secret, code, unix_time) else {
            self.session_verify_limiter
                .record_failure_with_grace(Instant::now());
            return Err(AuthError::InvalidTotpOrRecoveryCode);
        };

        let raw_codes = generate_recovery_codes();
        let hashed_codes: Vec<_> = raw_codes.iter().map(|c| hash_recovery_code(c)).collect();
        let display_codes: Vec<String> = raw_codes.iter().map(|c| c.to_string()).collect();

        // Atomic persist BEFORE mutating live session state so failed disk writes never
        // leave unshown recovery codes or active 2FA silently committed in RAM.
        {
            let session = self.require_unlocked()?;
            let mut candidate_payload = session.payload.clone();
            candidate_payload.recovery_codes = hashed_codes.clone();
            candidate_payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&candidate_payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let envelope = seal_envelope(
                &session.master_key,
                &session.vault_key,
                session.kdf_params.clone(),
                session.keyfile_required,
                Some(pending_secret.as_slice()),
                &payload_bytes,
            )?;
            atomic_save_envelope(&session.vault_path, &envelope)?;
        }

        self.last_used_totp_step = Some(matched_step);
        self.session_verify_limiter.reset();
        {
            let session = self.require_unlocked_mut()?;
            session.totp_secret = Some(pending_secret);
            session.pending_totp_setup = None;
            session.payload.recovery_codes = hashed_codes;
            session.payload.updated_at = Utc::now().to_rfc3339();
        }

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

        let stripped: String = totp_or_recovery_code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        let is_six_digit = stripped.len() == 6 && stripped.chars().all(|c| c.is_ascii_digit());

        let mut matched_step: Option<u64> = None;
        let mut verified = false;
        if is_six_digit {
            if let Some(step) = verify_totp_at(&secret, &stripped, now) {
                if let Some(last_step) = self.last_used_totp_step {
                    if step <= last_step {
                        self.session_verify_limiter
                            .record_failure_with_grace(Instant::now());
                        return Err(AuthError::TotpReplayDetected);
                    }
                }
                matched_step = Some(step);
                verified = true;
            }
        } else {
            verified = recovery_hashes
                .iter()
                .any(|h| verify_recovery_code(totp_or_recovery_code, h));
        }

        if !verified {
            self.session_verify_limiter
                .record_failure_with_grace(Instant::now());
            return Err(AuthError::InvalidTotpOrRecoveryCode);
        }

        // Persist BEFORE mutating in-memory session state
        {
            let session = self.require_unlocked()?;
            let mut candidate_payload = session.payload.clone();
            candidate_payload.recovery_codes.clear();
            candidate_payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&candidate_payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let envelope = seal_envelope(
                &session.master_key,
                &session.vault_key,
                session.kdf_params.clone(),
                session.keyfile_required,
                None,
                &payload_bytes,
            )?;
            atomic_save_envelope(&session.vault_path, &envelope)?;
        }

        if let Some(step) = matched_step {
            self.last_used_totp_step = Some(step);
        }
        self.session_verify_limiter.reset();
        {
            let session = self.require_unlocked_mut()?;
            session.totp_secret = None;
            session.payload.recovery_codes.clear();
            session.payload.updated_at = Utc::now().to_rfc3339();
        }
        Ok(())
    }

    pub fn regenerate_recovery_codes(
        &mut self,
        master_password: Zeroizing<String>,
        totp_code: Option<&str>,
    ) -> Result<Vec<String>, AuthError> {
        {
            let session = self.require_unlocked()?;
            if session.totp_secret.is_none() {
                return Err(AuthError::TotpNotEnabled);
            }
        }
        self.verify_sensitive_action_with_totp(&master_password, totp_code)?;
        let raw_codes = generate_recovery_codes();
        let hashed: Vec<_> = raw_codes.iter().map(|c| hash_recovery_code(c)).collect();
        let display: Vec<String> = raw_codes.iter().map(|c| c.to_string()).collect();

        // Atomic persist BEFORE mutating live session recovery codes
        {
            let session = self.require_unlocked()?;
            let mut candidate_payload = session.payload.clone();
            candidate_payload.recovery_codes = hashed.clone();
            candidate_payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&candidate_payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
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
        }

        {
            let session = self.require_unlocked_mut()?;
            session.payload.recovery_codes = hashed;
            session.payload.updated_at = Utc::now().to_rfc3339();
        }
        Ok(display)
    }

    pub fn change_master_password(
        &mut self,
        current_password: Zeroizing<String>,
        totp_code: Option<&str>,
        new_password: Zeroizing<String>,
        keyfile_action: KeyfileChangeAction,
    ) -> Result<(), AuthError> {
        if new_password.chars().count() < 12 {
            return Err(AuthError::WeakMasterPassword);
        }
        self.verify_sensitive_action_with_totp(&current_password, totp_code)?;

        let new_kdf = self.make_kdf_params();
        let new_keyfile_hash = match keyfile_action {
            KeyfileChangeAction::KeepExisting => self
                .require_unlocked()?
                .keyfile_hash
                .as_ref()
                .map(|k| k.clone_key()),
            KeyfileChangeAction::Remove => None,
            KeyfileChangeAction::SetFromPath(path) => Some(sha256_file_streaming(&path)?),
        };

        let new_master_key = derive_master_key_with_hash(
            new_password.as_bytes(),
            &new_kdf,
            new_keyfile_hash.as_ref(),
        )?;

        // Seal & atomically write to disk BEFORE mutating in-memory keys or deleting quick-unlock blobs!
        {
            let session = self.require_unlocked()?;
            let mut candidate_payload = session.payload.clone();
            candidate_payload.settings.windows_hello_enabled = false;
            candidate_payload.push_access_log(
                "master_password_changed",
                "Master Password / Keyfile rotated".to_string(),
                true,
            );
            candidate_payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&candidate_payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let envelope = seal_envelope(
                &new_master_key,
                &session.vault_key,
                new_kdf.clone(),
                new_keyfile_hash.is_some(),
                session.totp_secret.as_deref().map(|v| v.as_slice()),
                &payload_bytes,
            )?;
            atomic_save_envelope(&session.vault_path, &envelope)?;
        }

        // Disk write succeeded -> now commit in-memory keys and clean up old quick-unlock blobs
        {
            let session = self.require_unlocked_mut()?;
            session.kdf_params = new_kdf;
            session.master_key = new_master_key;
            session.keyfile_required = new_keyfile_hash.is_some();
            session.keyfile_hash = new_keyfile_hash;
            session.payload.settings.windows_hello_enabled = false;
            session.payload.push_access_log(
                "master_password_changed",
                "Master Password / Keyfile rotated".to_string(),
                true,
            );
            session.payload.updated_at = Utc::now().to_rfc3339();
        }
        delete_hello_blob(&self.vault_path);
        wipe_pin_blob(&self.vault_path);
        Ok(())
    }

    // --- Windows Hello Fast-Unlock (WinRT UserConsentVerifier + Windows DPAPI) ---

    fn current_vault_salt_b64(&self) -> Option<String> {
        match &self.state {
            VaultState::Unlocked(s) => Some(s.kdf_params.salt_b64.clone()),
            VaultState::PendingTotp(p) => Some(p.envelope.kdf_params.salt_b64.clone()),
            VaultState::Locked => read_envelope(&self.vault_path)
                .ok()
                .map(|e| e.kdf_params.salt_b64),
        }
    }

    pub fn get_hello_status(&self) -> HelloStatusDto {
        let avail = check_windows_hello_availability();
        self.get_hello_status_with_avail(avail)
    }

    pub fn get_hello_status_with_avail(&self, avail: HelloAvailabilityInfo) -> HelloStatusDto {
        let salt = self.current_vault_salt_b64();
        let disk = read_hello_disk_file_for_salt(&self.vault_path, salt.as_deref());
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

    /// Phase 1 (under mutex): verifies Master Password + 2FA before releasing mutex for WinRT prompt.
    pub fn verify_enable_windows_hello_prereqs(
        &mut self,
        master_password: Zeroizing<String>,
        totp_code: Option<&str>,
    ) -> Result<String, AuthError> {
        self.verify_sensitive_action_with_totp(&master_password, totp_code)?;
        let session = self.require_unlocked()?;
        Ok((*session.media_session_token).clone())
    }

    /// Phase 3 (under mutex after WinRT prompt succeeds): atomically saves `.vault` and `<stem>.hello.bin`.
    pub fn finalize_enable_windows_hello(
        &mut self,
        expected_session_token: &str,
        require_master_on_launch: bool,
        avail: HelloAvailabilityInfo,
    ) -> Result<HelloStatusDto, AuthError> {
        let (vault_path, salt_b64, master_key, keyfile_hash, prev_enabled, prev_req, prev_log_len) = {
            let session = self.require_unlocked_mut()?;
            if session.media_session_token.as_str() != expected_session_token {
                return Err(AuthError::SessionChanged);
            }
            let prev_enabled = session.payload.settings.windows_hello_enabled;
            let prev_req = session.payload.settings.windows_hello_require_master_on_launch;
            let prev_log_len = session.payload.access_log.len();
            session.payload.settings.windows_hello_enabled = true;
            session.payload.settings.windows_hello_require_master_on_launch =
                require_master_on_launch;
            session.payload.push_access_log(
                "hello_enabled",
                "Enabled Windows Hello DPAPI fast-unlock".to_string(),
                true,
            );
            (
                session.vault_path.clone(),
                session.kdf_params.salt_b64.clone(),
                session.master_key.clone_key(),
                session.keyfile_hash.as_ref().map(|k| k.clone_key()),
                prev_enabled,
                prev_req,
                prev_log_len,
            )
        };

        if let Err(e) = save_hello_blob(
            &vault_path,
            &salt_b64,
            &master_key,
            keyfile_hash.as_ref(),
            require_master_on_launch,
        ) {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.settings.windows_hello_enabled = prev_enabled;
                session.payload.settings.windows_hello_require_master_on_launch = prev_req;
                if session.payload.access_log.len() > prev_log_len {
                    session.payload.access_log.remove(0);
                }
            }
            return Err(AuthError::Hello(e));
        }

        if let Err(e) = self.persist_unlocked_vault() {
            delete_hello_blob(&vault_path);
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.settings.windows_hello_enabled = prev_enabled;
                session.payload.settings.windows_hello_require_master_on_launch = prev_req;
                if session.payload.access_log.len() > prev_log_len {
                    session.payload.access_log.remove(0);
                }
            }
            return Err(e);
        }

        Ok(self.get_hello_status_with_avail(avail))
    }

    pub fn enable_windows_hello(
        &mut self,
        master_password: Zeroizing<String>,
        totp_code: Option<&str>,
        require_master_on_launch: bool,
    ) -> Result<HelloStatusDto, AuthError> {
        let token = self.verify_enable_windows_hello_prereqs(master_password, totp_code)?;
        let avail = check_windows_hello_availability();
        if !avail.available {
            return Err(AuthError::Hello(HelloError::Unavailable(avail.message)));
        }
        request_windows_hello_verification(
            "Verify your identity to enable Windows Hello for IronVault",
        )?;
        self.finalize_enable_windows_hello(&token, require_master_on_launch, avail)
    }

    pub fn disable_windows_hello(&mut self) -> Result<HelloStatusDto, AuthError> {
        let avail = check_windows_hello_availability();
        self.disable_windows_hello_with_avail(avail)
    }

    pub fn disable_windows_hello_with_avail(
        &mut self,
        avail: HelloAvailabilityInfo,
    ) -> Result<HelloStatusDto, AuthError> {
        let (prev_enabled, prev_log_len) = {
            let session = self.require_unlocked_mut()?;
            let prev_enabled = session.payload.settings.windows_hello_enabled;
            let prev_log_len = session.payload.access_log.len();
            session.payload.settings.windows_hello_enabled = false;
            session.payload.push_access_log(
                "hello_disabled",
                "Disabled Windows Hello fast-unlock".to_string(),
                true,
            );
            (prev_enabled, prev_log_len)
        };
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.settings.windows_hello_enabled = prev_enabled;
                if session.payload.access_log.len() > prev_log_len {
                    session.payload.access_log.remove(0);
                }
            }
            return Err(e);
        }
        delete_hello_blob(&self.vault_path);
        Ok(self.get_hello_status_with_avail(avail))
    }

    /// Phase 1 (under mutex): validates pre-conditions before releasing mutex for WinRT prompt.
    pub fn prepare_windows_hello_unlock(&self) -> Result<PathBuf, AuthError> {
        let now = Instant::now();
        self.rate_limiter.check(now)?;
        let envelope = read_envelope(&self.vault_path).map_err(|e| match e {
            VaultError::NotFound => AuthError::VaultNotFound,
            other => AuthError::Vault(other),
        })?;
        let disk = read_hello_disk_file_for_salt(
            &self.vault_path,
            Some(&envelope.kdf_params.salt_b64),
        )
        .ok_or(AuthError::Hello(HelloError::NotEnabled))?;
        if disk.require_master_on_launch && !self.unlocked_with_master_this_launch {
            return Err(AuthError::Hello(HelloError::MasterPasswordRequiredOnLaunch));
        }
        Ok(self.vault_path.clone())
    }

    /// Phase 3 (under mutex after WinRT consent succeeds): unwraps DPAPI blob, enforces encrypted
    /// vault settings (`windows_hello_enabled` + `windows_hello_require_master_on_launch`) and 2FA
    /// cold-launch policy, persists before unlocking, and transitions state cleanly.
    pub fn complete_windows_hello_unlock(
        &mut self,
        expected_vault_path: &Path,
    ) -> Result<UnlockStepResult, AuthError> {
        if normalize_vault_path_key(&self.vault_path)
            != normalize_vault_path_key(expected_vault_path)
        {
            return Err(AuthError::SessionChanged);
        }
        let now = Instant::now();
        self.rate_limiter.check(now)?;

        let envelope = read_envelope(&self.vault_path).map_err(|e| match e {
            VaultError::NotFound => AuthError::VaultNotFound,
            other => AuthError::Vault(other),
        })?;

        let disk = read_hello_disk_file_for_salt(
            &self.vault_path,
            Some(&envelope.kdf_params.salt_b64),
        )
        .ok_or(AuthError::Hello(HelloError::NotEnabled))?;
        if disk.require_master_on_launch && !self.unlocked_with_master_this_launch {
            return Err(AuthError::Hello(HelloError::MasterPasswordRequiredOnLaunch));
        }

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
                self.buffer_failed_unlock("Master Password or Keyfile authentication failed");
                return Err(AuthError::Crypto(e));
            }
        };

        let plain = decrypt_envelope_payload(&envelope, &vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;

        // Enforce authoritative encrypted settings inside VaultPayload (prevents restoring an old
        // hello.bin after disabling Windows Hello or editing plaintext JSON).
        if !payload.settings.windows_hello_enabled {
            delete_hello_blob(&self.vault_path);
            return Err(AuthError::Hello(HelloError::NotEnabled));
        }
        if payload.settings.windows_hello_require_master_on_launch
            && !self.unlocked_with_master_this_launch
        {
            return Err(AuthError::Hello(HelloError::MasterPasswordRequiredOnLaunch));
        }

        // On cold launch with 2FA enabled, do NOT bypass 2FA: enter PendingTotp so user verifies 2FA.
        if envelope.totp_required && !self.unlocked_with_master_this_launch {
            let secret = totp_secret.ok_or_else(|| {
                AuthError::Crypto(CryptoError::InvalidFormat(
                    "totp_required is true but secret missing".into(),
                ))
            })?;
            self.state = VaultState::PendingTotp(PendingTotpSession {
                vault_path: self.vault_path.clone(),
                envelope,
                master_key,
                vault_key,
                keyfile_hash,
                totp_secret: secret,
                last_activity: Instant::now(),
            });
            return Ok(UnlockStepResult {
                state: "pending_totp".to_string(),
                purged_trash_count: 0,
            });
        }

        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();
        let log_written = self.flush_access_logs_on_unlock(
            &mut payload,
            "unlock_windows_hello",
            "Unlocked with Windows Hello",
        );

        if purged > 0 || log_written {
            payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let new_env = seal_envelope(
                &master_key,
                &vault_key,
                envelope.kdf_params.clone(),
                envelope.keyfile_required,
                totp_secret.as_deref().map(|v| v.as_slice()),
                &payload_bytes,
            )?;
            let save_res = atomic_save_envelope_opts(&self.vault_path, &new_env, purged > 0);
            if purged > 0 {
                save_res?;
                let mdir = media_dir_for(&self.vault_path);
                for mid in purged_media_ids {
                    delete_media_blobs(&mdir, &mid);
                }
                let adir = attachments_dir_for(&self.vault_path);
                for aid in purged_att_ids {
                    delete_attachment_blob(&adir, &aid);
                }
            } else {
                let _ = save_res;
            }
        }

        self.rate_limiter.reset();
        self.session_verify_limiter.reset();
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
            pending_attachment_uploads: HashMap::new(),
            pending_shred_csv_path: None,
            last_activity: Instant::now(),
        });

        Ok(UnlockStepResult {
            state: "unlocked".to_string(),
            purged_trash_count: purged,
        })
    }

    /// Unlocks the vault directly via Windows Hello consent + DPAPI-protected unlock blob.
    pub fn unlock_with_windows_hello(&mut self) -> Result<UnlockStepResult, AuthError> {
        let vp = self.prepare_windows_hello_unlock()?;
        request_windows_hello_verification("Unlock IronVault with Windows Hello")?;
        self.complete_windows_hello_unlock(&vp)
    }

    // --- PIN Quick-Unlock (Argon2id + AES-256-GCM with Strict Auto-Wipe Limit) ---

    pub fn get_pin_status(&self) -> PinStatusDto {
        let salt = self.current_vault_salt_b64();
        match read_pin_disk_file_for_salt(&self.vault_path, salt.as_deref()) {
            Some(disk) => {
                let remaining = disk.max_attempts.saturating_sub(disk.failed_attempts);
                let can_unlock_now = remaining > 0
                    && (!disk.require_master_on_launch || self.unlocked_with_master_this_launch);
                PinStatusDto {
                    enabled_for_vault: true,
                    require_master_on_launch: disk.require_master_on_launch,
                    can_unlock_now,
                    failed_attempts: disk.failed_attempts,
                    max_attempts: disk.max_attempts,
                    remaining_attempts: remaining,
                }
            }
            None => PinStatusDto {
                enabled_for_vault: false,
                require_master_on_launch: true,
                can_unlock_now: false,
                failed_attempts: 0,
                max_attempts: DEFAULT_PIN_MAX_ATTEMPTS,
                remaining_attempts: DEFAULT_PIN_MAX_ATTEMPTS,
            },
        }
    }

    pub fn enable_pin_unlock(
        &mut self,
        master_password: Zeroizing<String>,
        totp_code: Option<&str>,
        pin: Zeroizing<String>,
        require_master_on_launch: bool,
        max_attempts: u32,
    ) -> Result<PinStatusDto, AuthError> {
        self.verify_sensitive_action_with_totp(&master_password, totp_code)?;
        let pin_kdf = self.make_kdf_params();
        let (vault_path, prev_log_len) = {
            let session = self.require_unlocked_mut()?;
            let prev_log_len = session.payload.access_log.len();
            save_pin_blob(
                &session.vault_path,
                &session.kdf_params.salt_b64,
                &session.master_key,
                session.keyfile_hash.as_ref(),
                &pin,
                pin_kdf,
                require_master_on_launch,
                max_attempts,
            )?;
            session.payload.push_access_log(
                "pin_enabled",
                format!(
                    "Enabled PIN Quick-Unlock (auto-wipe after {} failed attempts)",
                    max_attempts.clamp(3, 10)
                ),
                true,
            );
            (session.vault_path.clone(), prev_log_len)
        };
        if let Err(e) = self.persist_unlocked_vault() {
            wipe_pin_blob(&vault_path);
            if let Ok(session) = self.require_unlocked_mut() {
                if session.payload.access_log.len() > prev_log_len {
                    session.payload.access_log.remove(0);
                }
            }
            return Err(e);
        }
        Ok(self.get_pin_status())
    }

    pub fn disable_pin_unlock(&mut self) -> Result<PinStatusDto, AuthError> {
        let prev_log_len = {
            let session = self.require_unlocked_mut()?;
            let prev_log_len = session.payload.access_log.len();
            session.payload.push_access_log(
                "pin_disabled",
                "Disabled and wiped PIN Quick-Unlock".to_string(),
                true,
            );
            prev_log_len
        };
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                if session.payload.access_log.len() > prev_log_len {
                    session.payload.access_log.remove(0);
                }
            }
            return Err(e);
        }
        wipe_pin_blob(&self.vault_path);
        Ok(self.get_pin_status())
    }

    pub fn unlock_with_pin(&mut self, pin: Zeroizing<String>) -> Result<UnlockStepResult, AuthError> {
        let now = Instant::now();
        self.rate_limiter.check(now)?;

        let envelope = read_envelope(&self.vault_path).map_err(|e| match e {
            VaultError::NotFound => AuthError::VaultNotFound,
            other => AuthError::Vault(other),
        })?;

        let disk = read_pin_disk_file_for_salt(&self.vault_path, Some(&envelope.kdf_params.salt_b64))
            .ok_or(AuthError::Pin(PinError::NotEnabled))?;
        if disk.require_master_on_launch && !self.unlocked_with_master_this_launch {
            return Err(AuthError::Pin(PinError::MasterPasswordRequiredOnLaunch));
        }

        let (master_key, keyfile_hash) = match unwrap_pin_blob_with_attempt_limit(
            &self.vault_path,
            &envelope.kdf_params.salt_b64,
            &pin,
        ) {
            Ok(pair) => pair,
            Err(PinError::AutoWipedAfterMaxAttempts) => {
                self.rate_limiter.record_failure(Instant::now());
                self.buffer_failed_unlock(
                    "PIN Quick-Unlock permanently auto-wiped after max wrong attempts",
                );
                return Err(AuthError::Pin(PinError::AutoWipedAfterMaxAttempts));
            }
            Err(e) => {
                self.rate_limiter.record_failure(Instant::now());
                self.buffer_failed_unlock("Invalid PIN Quick-Unlock attempt");
                return Err(AuthError::Pin(e));
            }
        };

        let (vault_key, totp_secret) = match unlock_envelope_keys(&envelope, &master_key) {
            Ok(pair) => pair,
            Err(e) => {
                wipe_pin_blob(&self.vault_path);
                self.rate_limiter.record_failure(Instant::now());
                return Err(AuthError::Crypto(e));
            }
        };

        // On cold launch with 2FA enabled, do NOT bypass 2FA: enter PendingTotp!
        if envelope.totp_required && !self.unlocked_with_master_this_launch {
            let secret = totp_secret.ok_or_else(|| {
                AuthError::Crypto(CryptoError::InvalidFormat(
                    "totp_required is true but secret missing".into(),
                ))
            })?;
            self.state = VaultState::PendingTotp(PendingTotpSession {
                vault_path: self.vault_path.clone(),
                envelope,
                master_key,
                vault_key,
                keyfile_hash,
                totp_secret: secret,
                last_activity: Instant::now(),
            });
            return Ok(UnlockStepResult {
                state: "pending_totp".to_string(),
                purged_trash_count: 0,
            });
        }

        let plain = decrypt_envelope_payload(&envelope, &vault_key)?;
        let mut payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| AuthError::Vault(VaultError::InvalidJson))?;
        let (purged, purged_media_ids, purged_att_ids) = payload.purge_expired_trash();
        let log_written = self.flush_access_logs_on_unlock(
            &mut payload,
            "unlock_pin",
            "Unlocked with PIN Quick-Unlock",
        );

        if purged > 0 || log_written {
            payload.updated_at = Utc::now().to_rfc3339();
            let payload_bytes = Zeroizing::new(
                serde_json::to_vec(&payload)
                    .map_err(|_| AuthError::Vault(VaultError::InvalidJson))?,
            );
            let new_env = seal_envelope(
                &master_key,
                &vault_key,
                envelope.kdf_params.clone(),
                envelope.keyfile_required,
                totp_secret.as_deref().map(|v| v.as_slice()),
                &payload_bytes,
            )?;
            let save_res = atomic_save_envelope_opts(&self.vault_path, &new_env, purged > 0);
            if purged > 0 {
                save_res?;
                let mdir = media_dir_for(&self.vault_path);
                for mid in purged_media_ids {
                    delete_media_blobs(&mdir, &mid);
                }
                let adir = attachments_dir_for(&self.vault_path);
                for aid in purged_att_ids {
                    delete_attachment_blob(&adir, &aid);
                }
            } else {
                let _ = save_res;
            }
        }

        self.rate_limiter.reset();
        self.session_verify_limiter.reset();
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
            pending_attachment_uploads: HashMap::new(),
            pending_shred_csv_path: None,
            last_activity: Instant::now(),
        });

        Ok(UnlockStepResult {
            state: "unlocked".to_string(),
            purged_trash_count: purged,
        })
    }

    // --- Health Audit Action Helpers (Upgrade HTTP -> HTTPS & Merge Duplicates) ---

    /// Upgrades external `http://` URLs on a Login item to `https://` (leaving local dev hosts untouched,
    /// stripping redundant `:80` ports, and deduplicating URLs).
    pub fn upgrade_login_urls_to_https(&mut self, item_id: &str) -> Result<VaultItem, AuthError> {
        let updated = {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, item_id)?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == item_id && i.deleted_at.is_none())
                .ok_or(AuthError::ItemNotFound)?;
            let ItemData::Login(ref mut login) = item.data else {
                return Err(AuthError::ItemNotFound);
            };
            let mut upgraded_count = 0usize;
            for u in &mut login.urls {
                let trimmed = u.trim();
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("http://") {
                    let is_local = crate::autotype::extract_url_host(trimmed)
                        .map(|h| {
                            h == "localhost"
                                || h == "127.0.0.1"
                                || h == "[::1]"
                                || h == "::1"
                                || h.ends_with(".local")
                        })
                        .unwrap_or(false);
                    if !is_local {
                        if let Ok(mut parsed) = url::Url::parse(trimmed) {
                            let _ = parsed.set_scheme("https");
                            if parsed.port() == Some(80) {
                                let _ = parsed.set_port(None);
                            }
                            *u = parsed.to_string();
                        } else {
                            *u = format!("https://{}", &trimmed["http://".len()..]);
                        }
                        upgraded_count += 1;
                    }
                }
            }
            // Deduplicate URLs case-insensitively while preserving order
            let mut deduped: Vec<String> = Vec::with_capacity(login.urls.len());
            for u in login.urls.drain(..) {
                let norm = u.trim().trim_end_matches('/').to_ascii_lowercase();
                if !deduped
                    .iter()
                    .any(|e| e.trim().trim_end_matches('/').to_ascii_lowercase() == norm)
                {
                    deduped.push(u);
                }
            }
            login.urls = deduped;

            item.updated_at = Utc::now().to_rfc3339();
            let item_clone = item.clone();
            if upgraded_count > 0 {
                session.payload.push_access_log(
                    "urls_upgraded_https",
                    format!(
                        "Upgraded {} http:// URL(s) to https:// on \"{}\"",
                        upgraded_count, item_clone.title
                    ),
                    true,
                );
            }
            item_clone
        };
        self.persist_unlocked_vault()?;
        Ok(updated)
    }

    /// Merges unique URLs, TOTP secret, notes, custom fields, tags, auto-type rules, attachments,
    /// `reprompt`/`favorite` flags, and full password history from `duplicate_ids` into `keep_id`,
    /// then safely moves Login duplicates to Trash.
    pub fn merge_duplicate_logins(
        &mut self,
        keep_id: &str,
        duplicate_ids: &[String],
    ) -> Result<VaultItem, AuthError> {
        let now = Utc::now().to_rfc3339();
        let (updated, newly_created_att_ids, adir) = {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, keep_id)?;
            for dup_id in duplicate_ids {
                if dup_id != keep_id {
                    Self::require_item_clearance(session, dup_id)?;
                }
            }

            let adir = attachments_dir_for(&session.vault_path);
            let vkey = session.vault_key.clone_key();

            // Collect data from Login duplicates only
            let mut extra_urls: Vec<String> = Vec::new();
            let mut extra_notes: Vec<Zeroizing<String>> = Vec::new();
            let mut extra_tags: Vec<String> = Vec::new();
            let mut extra_fields: Vec<crate::vault::CustomField> = Vec::new();
            let mut extra_passwords: Vec<(Zeroizing<String>, String)> = Vec::new();
            let mut fallback_totp: Option<Zeroizing<String>> = None;
            let mut extra_auto_patterns: Vec<String> = Vec::new();
            let mut extra_auto_rules: Vec<crate::vault::AutoTypeWindowRule> = Vec::new();
            let mut fallback_auto_seq: Option<String> = None;
            let mut any_auto_obfuscate = false;
            let mut any_reprompt = false;
            let mut any_favorite = false;
            let mut dup_attachments: Vec<(String, AttachmentMeta)> = Vec::new();
            let mut merged_count = 0usize;

            for item in session.payload.items.iter() {
                if item.id == keep_id
                    || item.deleted_at.is_some()
                    || !duplicate_ids.iter().any(|d| d == &item.id)
                {
                    continue;
                }
                let ItemData::Login(ref dup_login) = item.data else {
                    continue;
                };
                merged_count += 1;
                any_reprompt |= item.reprompt;
                any_favorite |= item.favorite;
                any_auto_obfuscate |= dup_login.auto_type_obfuscate;

                for u in &dup_login.urls {
                    if !u.trim().is_empty() {
                        extra_urls.push(u.trim().to_string());
                    }
                }
                if !dup_login.notes.trim().is_empty() {
                    extra_notes.push(Zeroizing::new(dup_login.notes.trim().to_string()));
                }
                for t in &item.tags {
                    if !t.trim().is_empty() {
                        extra_tags.push(t.clone());
                    }
                }
                for cf in &dup_login.custom_fields {
                    extra_fields.push(cf.clone());
                }
                if fallback_totp.is_none() {
                    if let Some(ref s) = dup_login.totp_secret {
                        if !s.trim().is_empty() {
                            fallback_totp = Some(Zeroizing::new(s.clone()));
                        }
                    }
                }
                if fallback_auto_seq.is_none() {
                    if let Some(ref seq) = dup_login.auto_type_sequence {
                        if !seq.trim().is_empty() {
                            fallback_auto_seq = Some(seq.clone());
                        }
                    }
                }
                for p in &dup_login.auto_type_window_patterns {
                    if !p.trim().is_empty() {
                        extra_auto_patterns.push(p.clone());
                    }
                }
                for r in &dup_login.auto_type_rules {
                    extra_auto_rules.push(r.clone());
                }
                if !dup_login.password.is_empty() {
                    extra_passwords.push((
                        Zeroizing::new(dup_login.password.clone()),
                        dup_login.password_updated_at.clone(),
                    ));
                }
                for h in &dup_login.password_history {
                    if !h.password.is_empty() {
                        extra_passwords.push((
                            Zeroizing::new(h.password.clone()),
                            h.changed_at.clone(),
                        ));
                    }
                }
                for att in &item.attachments {
                    dup_attachments.push((item.id.clone(), att.clone()));
                }
            }

            if merged_count == 0 {
                return Err(AuthError::ItemNotFound);
            }

            // Re-encrypt any duplicate attachments under `keep_id` (since AAD binds item_id)
            // so moving duplicates to Trash never causes attachment loss after 30 days.
            let mut migrated_attachments: Vec<AttachmentMeta> = Vec::new();
            let mut created_att_ids: Vec<String> = Vec::new();
            for (dup_item_id, att) in &dup_attachments {
                match decrypt_attachment_bytes(&adir, dup_item_id, att, &vkey) {
                    Ok(plain) => match encrypt_bytes_to_attachment(
                        &plain,
                        att.filename.clone(),
                        att.mime_type.clone(),
                        &adir,
                        keep_id,
                        &vkey,
                    ) {
                        Ok(new_meta) => {
                            created_att_ids.push(new_meta.id.clone());
                            migrated_attachments.push(new_meta);
                        }
                        Err(e) => {
                            for cid in &created_att_ids {
                                delete_attachment_blob(&adir, cid);
                            }
                            return Err(AuthError::Attachment(e));
                        }
                    },
                    Err(e) => {
                        for cid in &created_att_ids {
                            delete_attachment_blob(&adir, cid);
                        }
                        return Err(AuthError::Attachment(e));
                    }
                }
            }

            // Merge into keep_id
            let keep_title = {
                let keep = session
                    .payload
                    .items
                    .iter_mut()
                    .find(|i| i.id == keep_id && i.deleted_at.is_none())
                    .ok_or(AuthError::ItemNotFound)?;
                let ItemData::Login(ref mut kl) = keep.data else {
                    for cid in &created_att_ids {
                        delete_attachment_blob(&adir, cid);
                    }
                    return Err(AuthError::ItemNotFound);
                };
                keep.reprompt |= any_reprompt;
                keep.favorite |= any_favorite;
                kl.auto_type_obfuscate |= any_auto_obfuscate;

                for u in extra_urls {
                    if !kl.urls.iter().any(|existing| existing.eq_ignore_ascii_case(&u)) {
                        kl.urls.push(u);
                    }
                }
                if kl
                    .totp_secret
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    if let Some(totp) = fallback_totp {
                        kl.totp_secret = Some((*totp).clone());
                    }
                }
                if kl
                    .auto_type_sequence
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    if let Some(seq) = fallback_auto_seq {
                        kl.auto_type_sequence = Some(seq);
                    }
                }
                for pat in extra_auto_patterns {
                    if !kl
                        .auto_type_window_patterns
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&pat))
                    {
                        kl.auto_type_window_patterns.push(pat);
                    }
                }
                for rule in extra_auto_rules {
                    if !kl.auto_type_rules.iter().any(|e| {
                        e.window_pattern.eq_ignore_ascii_case(&rule.window_pattern)
                            && e.sequence == rule.sequence
                    }) {
                        kl.auto_type_rules.push(rule);
                    }
                }
                for note in extra_notes {
                    if !kl.notes.contains(note.as_str()) {
                        if !kl.notes.trim().is_empty() {
                            kl.notes.push_str("\n---\n");
                        }
                        kl.notes.push_str(&note);
                    }
                }
                for cf in extra_fields {
                    if !kl
                        .custom_fields
                        .iter()
                        .any(|e| e.name == cf.name && e.value == cf.value)
                    {
                        kl.custom_fields.push(cf);
                    }
                }
                // Prepend merged passwords newest-first BEFORE truncating so merged passwords are never lost!
                for (pw, ts) in extra_passwords {
                    if pw.as_str() != kl.password
                        && !kl.password_history.iter().any(|h| h.password == pw.as_str())
                    {
                        kl.password_history.insert(
                            0,
                            PasswordHistoryEntry {
                                password: (*pw).clone(),
                                changed_at: if ts.is_empty() { now.clone() } else { ts },
                            },
                        );
                    }
                }
                kl.password_history.sort_by(|a, b| b.changed_at.cmp(&a.changed_at));
                kl.password_history.truncate(MAX_PASSWORD_HISTORY);

                for t in extra_tags {
                    if !keep
                        .tags
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(&t))
                    {
                        keep.tags.push(t);
                    }
                }
                for att in migrated_attachments {
                    keep.attachments.push(att);
                }
                keep.updated_at = now.clone();
                keep.title.clone()
            };

            // Move ONLY Login duplicates safely to Trash (never trash non-Login items!)
            for item in session.payload.items.iter_mut() {
                if item.id != keep_id
                    && item.deleted_at.is_none()
                    && matches!(item.data, ItemData::Login(_))
                    && duplicate_ids.iter().any(|d| d == &item.id)
                {
                    item.deleted_at = Some(now.clone());
                }
            }

            session.payload.push_access_log(
                "duplicates_merged",
                format!(
                    "Merged {} duplicate login(s) into \"{}\"",
                    merged_count, keep_title
                ),
                true,
            );

            let kept = session
                .payload
                .items
                .iter()
                .find(|i| i.id == keep_id)
                .cloned()
                .ok_or(AuthError::ItemNotFound)?;
            (kept, created_att_ids, adir)
        };
        if let Err(e) = self.persist_unlocked_vault() {
            for cid in &newly_created_att_ids {
                delete_attachment_blob(&adir, cid);
            }
            return Err(e);
        }
        Ok(updated)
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

    /// Returns the set of item IDs that currently hold an active (non-expired) reprompt grant.
    pub fn get_cleared_reprompt_ids(&self) -> Result<HashSet<String>, AuthError> {
        let session = self.require_unlocked()?;
        let now = Instant::now();
        Ok(session
            .reprompt_grants
            .iter()
            .filter_map(|(id, exp)| if now < *exp { Some(id.clone()) } else { None })
            .collect())
    }

    /// Re-verifies Master Password in Rust and grants a short-lived (15s) item-scoped clearance.
    pub fn verify_item_reprompt(
        &mut self,
        item_id: &str,
        master_password: Zeroizing<String>,
    ) -> Result<u64, AuthError> {
        if let Err(e) = self.verify_session_master_password(&master_password) {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.push_access_log(
                    "reprompt_failed",
                    "Failed Master Password re-prompt verification".to_string(),
                    false,
                );
            }
            let _ = self.persist_unlocked_vault_opts(false);
            return Err(e);
        }
        let now = Instant::now();
        {
            let session = self.require_unlocked_mut()?;
            // Prune expired reprompt grants
            session.reprompt_grants.retain(|_, exp| now < *exp);
            let item = session
                .payload
                .items
                .iter()
                .find(|i| i.id == item_id)
                .ok_or(AuthError::ItemNotFound)?;
            let title = item.title.clone();
            session.reprompt_grants.insert(
                item_id.to_string(),
                now + Duration::from_secs(REPROMPT_GRANT_SECS),
            );
            session.payload.push_access_log(
                "reprompt_verified",
                format!("Verified re-prompt for \"{}\"", title),
                true,
            );
        }
        let _ = self.persist_unlocked_vault_opts(false);
        Ok(REPROMPT_GRANT_SECS)
    }

    // --- Paired Offline Browser Extension Clients ---

    pub fn get_paired_browser_clients(&self) -> Result<Vec<BrowserPairedClient>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session.payload.browser_clients.clone())
    }

    pub fn add_paired_browser_client(&mut self, client: BrowserPairedClient) -> Result<(), AuthError> {
        let desc = format!("Paired browser extension \"{}\" ({})", client.name, client.browser);
        {
            let session = self.require_unlocked_mut()?;
            session.payload.browser_clients.push(client);
            session.payload.push_access_log("browser_paired", desc, true);
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn revoke_paired_browser_client(&mut self, client_id: &str) -> Result<(), AuthError> {
        let removed_name = {
            let session = self.require_unlocked_mut()?;
            let found = session
                .payload
                .browser_clients
                .iter()
                .find(|c| c.client_id == client_id)
                .map(|c| c.name.clone())
                .ok_or(AuthError::ItemNotFound)?;
            session
                .payload
                .browser_clients
                .retain(|c| c.client_id != client_id);
            session.payload.push_access_log(
                "browser_revoked",
                format!("Revoked paired browser extension \"{}\"", found),
                true,
            );
            found
        };
        let _ = removed_name;
        self.persist_unlocked_vault()?;
        Ok(())
    }

    // --- Encrypted Local Access & Security Log ---

    pub fn get_access_log(&self) -> Result<Vec<AccessLogEntry>, AuthError> {
        let session = self.require_unlocked()?;
        Ok(session.payload.access_log.clone())
    }

    pub fn clear_access_log(&mut self) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            session.payload.access_log.clear();
        }
        self.persist_unlocked_vault()?;
        Ok(())
    }

    pub fn record_access_event(
        &mut self,
        event: &str,
        detail: String,
        success: bool,
    ) -> Result<(), AuthError> {
        {
            let session = self.require_unlocked_mut()?;
            session.payload.push_access_log(event, detail, success);
        }
        // Access-log-only writes do NOT rotate the 5 vault data backups
        self.persist_unlocked_vault_opts(false)?;
        Ok(())
    }

    /// Authorizes in-app encrypted attachment preview via the `ivmedia` local protocol,
    /// strictly enforcing `Unlocked`, constant-time session token, and `reprompt` clearance.
    pub fn authorize_attachment_preview(
        &self,
        token: &str,
        item_id: &str,
        attachment_id: &str,
    ) -> Option<(PathBuf, SecretKey256, AttachmentMeta)> {
        let session = match &self.state {
            VaultState::Unlocked(s) => s,
            _ => return None,
        };
        let expected = session.media_session_token.as_bytes();
        let provided = token.as_bytes();
        if expected.len() != provided.len() || !bool::from(expected.ct_eq(provided)) {
            return None;
        }
        let item = session.payload.items.iter().find(|i| i.id == item_id)?;
        if !Self::has_reprompt_clearance(session, item) {
            return None;
        }
        let meta = item
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)?
            .clone();
        Some((
            attachments_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            meta,
        ))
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

    /// Returns the unredacted active (non-trashed) `VaultItem` ONLY if cleared.
    /// Used by Browser Bridge so soft-deleted Trash items can never be autofilled or extracted.
    pub fn get_active_item_unredacted(&self, id: &str) -> Result<VaultItem, AuthError> {
        let session = self.require_unlocked()?;
        let item = session
            .payload
            .items
            .iter()
            .find(|i| i.id == id && i.deleted_at.is_none())
            .ok_or(AuthError::ItemNotFound)?;
        if !Self::has_reprompt_clearance(session, item) {
            return Err(AuthError::RepromptRequired);
        }
        Ok(item.clone())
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

    /// Authorizes an attachment upload once under mutex and returns a short-lived upload token
    /// bound to this exact unlocked session + `item_id` so large-file encryption won't fail if the
    /// 15s reprompt window elapses mid-encryption.
    pub fn begin_attachment_upload(
        &mut self,
        item_id: &str,
    ) -> Result<(PathBuf, SecretKey256, String, String), AuthError> {
        let session = self.require_unlocked_mut()?;
        Self::require_item_clearance(session, item_id)?;
        let now = Instant::now();
        session.pending_attachment_uploads.retain(|_, (_, exp)| now < *exp);
        let upload_token = uuid::Uuid::new_v4().to_string();
        session.pending_attachment_uploads.insert(
            upload_token.clone(),
            (item_id.to_string(), now + Duration::from_secs(300)),
        );
        Ok((
            attachments_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            (*session.media_session_token).clone(),
            upload_token,
        ))
    }

    pub fn commit_attachment_upload(
        &mut self,
        item_id: &str,
        meta: AttachmentMeta,
        expected_session_token: &str,
        upload_token: &str,
    ) -> Result<VaultItem, AuthError> {
        let (prev_atts, prev_updated_at, updated) = {
            let session = self.require_unlocked_mut()?;
            if session.media_session_token.as_str() != expected_session_token {
                return Err(AuthError::SessionChanged);
            }
            let now = Instant::now();
            let valid_token = session
                .pending_attachment_uploads
                .remove(upload_token)
                .map(|(tok_item, exp)| tok_item == item_id && now < exp)
                .unwrap_or(false);
            if !valid_token {
                Self::require_item_clearance(session, item_id)?;
            }
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == item_id)
                .ok_or(AuthError::ItemNotFound)?;
            let prev_atts = item.attachments.clone();
            let prev_updated_at = item.updated_at.clone();
            item.attachments.push(meta);
            item.updated_at = Utc::now().to_rfc3339();
            (prev_atts, prev_updated_at, item.clone())
        };
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                if let Some(item) = session.payload.items.iter_mut().find(|i| i.id == item_id) {
                    item.attachments = prev_atts;
                    item.updated_at = prev_updated_at;
                }
            }
            return Err(e);
        }
        Ok(updated)
    }

    pub fn add_attachment_metadata(
        &mut self,
        item_id: &str,
        meta: AttachmentMeta,
    ) -> Result<VaultItem, AuthError> {
        let (prev_atts, prev_updated_at, updated) = {
            let session = self.require_unlocked_mut()?;
            Self::require_item_clearance(session, item_id)?;
            let item = session
                .payload
                .items
                .iter_mut()
                .find(|i| i.id == item_id)
                .ok_or(AuthError::ItemNotFound)?;
            let prev_atts = item.attachments.clone();
            let prev_updated_at = item.updated_at.clone();
            item.attachments.push(meta);
            item.updated_at = Utc::now().to_rfc3339();
            (prev_atts, prev_updated_at, item.clone())
        };
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                if let Some(item) = session.payload.items.iter_mut().find(|i| i.id == item_id) {
                    item.attachments = prev_atts;
                    item.updated_at = prev_updated_at;
                }
            }
            return Err(e);
        }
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

    pub fn preview_generic_csv(&self, format: &str, file_path: &Path) -> Result<usize, AuthError> {
        let _session = self.require_unlocked()?;
        let raw = Zeroizing::new(fs::read_to_string(file_path)?);
        let parsed = match format {
            "bitwarden_csv" => parse_bitwarden_csv(&raw)?,
            "keepass_csv" => parse_keepass_csv(&raw)?,
            _ => {
                return Err(AuthError::ImportExport(ImportExportError::ParseFailed(
                    "Unsupported CSV preview format".into(),
                )))
            }
        };
        Ok(parsed.items.len())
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

    pub fn commit_chrome_csv_with_shred(
        &mut self,
        file_path: &Path,
        duplicate_mode: DuplicateMode,
        target_folder_name: Option<String>,
        shred_source_csv: bool,
    ) -> Result<ChromeCsvCommitResult, AuthError> {
        let _ = self.require_unlocked()?;
        let raw = Zeroizing::new(fs::read_to_string(file_path)?);
        let source_filename = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("import.csv")
            .to_string();
        let source_path = file_path.to_string_lossy().to_string();

        let (prev_items, prev_folders, mut result) = {
            let session = self.require_unlocked_mut()?;
            let prev_items = session.payload.items.clone();
            let prev_folders = session.payload.folders.clone();
            let res = commit_chrome_edge_csv(
                &raw,
                &mut session.payload.items,
                &mut session.payload.folders,
                duplicate_mode,
                target_folder_name,
            );
            match res {
                Ok(r) => (prev_items, prev_folders, r),
                Err(e) => {
                    session.payload.items = prev_items;
                    session.payload.folders = prev_folders;
                    return Err(AuthError::ImportExport(e));
                }
            }
        };

        result.source_filename = source_filename.clone();
        result.source_path = source_path;
        result.shred_requested = shred_source_csv;

        let written_count = result.imported_new + result.overwritten;
        if written_count == 0 {
            // Roll back any newly created empty folder so no ghost folder remains in memory
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.items = prev_items;
                session.payload.folders = prev_folders;
            }
            if shred_source_csv {
                result.csv_deleted = false;
                result.delete_error = Some(
                    "No new or updated credentials were imported, so the original CSV file was left untouched."
                        .to_string(),
                );
            }
            return Ok(result);
        }

        // Persist & verify vault on disk BEFORE touching the source CSV!
        if let Err(e) = self.persist_unlocked_vault().and_then(|()| self.verify_persisted_vault_readable()) {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.items = prev_items;
                session.payload.folders = prev_folders;
            }
            return Err(e);
        }

        if shred_source_csv {
            if let Ok(session) = self.require_unlocked_mut() {
                session.pending_shred_csv_path = None;
            }
        }

        if shred_source_csv {
            match secure_delete_file(file_path) {
                Ok(()) => {
                    result.csv_deleted = true;
                    result.delete_error = None;
                    let _ = self.record_access_event(
                        "csv_shredded",
                        format!("Permanently shredded imported CSV \"{}\"", source_filename),
                        true,
                    );
                }
                Err(e) => {
                    result.csv_deleted = false;
                    result.delete_error = Some(e.to_string());
                    if let Ok(session) = self.require_unlocked_mut() {
                        session.pending_shred_csv_path = Some(file_path.to_path_buf());
                    }
                    let _ = self.record_access_event(
                        "csv_shred_failed",
                        format!("Could not shred imported CSV \"{}\"", source_filename),
                        false,
                    );
                }
            }
        }

        Ok(result)
    }

    pub fn import_from_file_with_shred(
        &mut self,
        format: &str,
        file_path: &Path,
        shred_source_csv: bool,
    ) -> Result<GenericImportResult, AuthError> {
        let _ = self.require_unlocked()?;
        let raw = Zeroizing::new(fs::read_to_string(file_path)?);
        let parsed = match format {
            "bitwarden_json" => parse_bitwarden_json(&raw)?,
            "bitwarden_csv" => parse_bitwarden_csv(&raw)?,
            "keepass_csv" => parse_keepass_csv(&raw)?,
            _ => {
                return Err(AuthError::ImportExport(ImportExportError::ParseFailed(
                    "Unsupported import format".into(),
                )))
            }
        };

        let is_csv_format = matches!(format, "bitwarden_csv" | "keepass_csv");
        let effective_shred = shred_source_csv && is_csv_format;
        let source_filename = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("import.csv")
            .to_string();
        let source_path = file_path.to_string_lossy().to_string();
        let imported_count = parsed.items.len();

        if imported_count == 0 {
            return Ok(GenericImportResult {
                imported_count: 0,
                source_filename,
                source_path,
                shred_requested: effective_shred,
                csv_deleted: false,
                delete_error: if effective_shred {
                    Some(
                        "No credentials were imported, so the original CSV file was left untouched."
                            .to_string(),
                    )
                } else {
                    None
                },
            });
        }

        let (prev_items, prev_folders) = {
            let session = self.require_unlocked_mut()?;
            let prev_items = session.payload.items.clone();
            let prev_folders = session.payload.folders.clone();
            let mut folder_id_remap: HashMap<String, String> = HashMap::new();
            for folder in parsed.folders {
                if let Some(existing) = session
                    .payload
                    .folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&folder.name))
                {
                    folder_id_remap.insert(folder.id, existing.id.clone());
                } else {
                    session.payload.folders.push(folder);
                }
            }
            for mut item in parsed.items {
                if let Some(ref fid) = item.folder_id {
                    if let Some(remapped) = folder_id_remap.get(fid) {
                        item.folder_id = Some(remapped.clone());
                    }
                }
                session.payload.items.push(item);
            }
            (prev_items, prev_folders)
        };

        // Persist & verify vault on disk BEFORE touching the source CSV!
        if let Err(e) = self.persist_unlocked_vault().and_then(|()| self.verify_persisted_vault_readable()) {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.items = prev_items;
                session.payload.folders = prev_folders;
            }
            return Err(e);
        }

        if effective_shred {
            if let Ok(session) = self.require_unlocked_mut() {
                session.pending_shred_csv_path = None;
            }
        }

        let mut csv_deleted = false;
        let mut delete_error = None;

        if effective_shred {
            match secure_delete_file(file_path) {
                Ok(()) => {
                    csv_deleted = true;
                    let _ = self.record_access_event(
                        "csv_shredded",
                        format!("Permanently shredded imported CSV \"{}\"", source_filename),
                        true,
                    );
                }
                Err(e) => {
                    csv_deleted = false;
                    delete_error = Some(e.to_string());
                    if let Ok(session) = self.require_unlocked_mut() {
                        session.pending_shred_csv_path = Some(file_path.to_path_buf());
                    }
                    let _ = self.record_access_event(
                        "csv_shred_failed",
                        format!("Could not shred imported CSV \"{}\"", source_filename),
                        false,
                    );
                }
            }
        }

        Ok(GenericImportResult {
            imported_count,
            source_filename,
            source_path,
            shred_requested: effective_shred,
            csv_deleted,
            delete_error,
        })
    }

    /// Retries shredding ONLY the exact `.csv` path whose post-import shred failed in this unlocked session.
    pub fn retry_shred_pending_csv(&mut self, file_path: &Path) -> Result<(), AuthError> {
        let expected = {
            let session = self.require_unlocked()?;
            session.pending_shred_csv_path.clone()
        };
        let Some(expected_path) = expected else {
            return Err(AuthError::ImportExport(
                ImportExportError::SecureDeleteRejected(
                    "No pending CSV file is awaiting deletion".into(),
                ),
            ));
        };
        if expected_path != file_path {
            return Err(AuthError::ImportExport(
                ImportExportError::SecureDeleteRejected(
                    "Retry path does not match the previously imported CSV file".into(),
                ),
            ));
        }

        // Re-verify vault on disk is still intact before shredding
        self.verify_persisted_vault_readable()?;
        secure_delete_file(&expected_path)?;

        let source_filename = expected_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("import.csv")
            .to_string();
        if let Ok(session) = self.require_unlocked_mut() {
            session.pending_shred_csv_path = None;
        }
        let _ = self.record_access_event(
            "csv_shredded",
            format!("Permanently shredded imported CSV \"{}\" on retry", source_filename),
            true,
        );
        Ok(())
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
            let idx = session
                .payload
                .items
                .iter()
                .position(|i| i.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            let cleared = Self::has_reprompt_clearance(session, &session.payload.items[idx]);
            let item = &mut session.payload.items[idx];
            item.favorite = !item.favorite;
            item.updated_at = Utc::now().to_rfc3339();
            if cleared {
                item.clone()
            } else {
                item.redacted_for_reprompt()
            }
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
            Self::require_item_clearance(session, id)?;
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
            // Enforce per-item re-prompt protection: refuse emptying Trash if any trashed item
            // requires Master Password re-verification and lacks active clearance.
            for item in &session.payload.items {
                if item.deleted_at.is_some() && !Self::has_reprompt_clearance(session, item) {
                    return Err(AuthError::RepromptRequired);
                }
            }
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
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return Err(AuthError::InvalidInput("Folder name cannot be empty".into()));
        }
        let folder = Folder {
            id: format!("folder-{}", uuid::Uuid::new_v4()),
            name: trimmed,
        };
        {
            let session = self.require_unlocked_mut()?;
            session.payload.folders.push(folder.clone());
        }
        self.persist_unlocked_vault()?;
        Ok(folder)
    }

    pub fn rename_folder(&mut self, id: &str, new_name: String) -> Result<Folder, AuthError> {
        let trimmed = new_name.trim().to_string();
        if trimmed.is_empty() {
            return Err(AuthError::InvalidInput("Folder name cannot be empty".into()));
        }
        let updated = {
            let session = self.require_unlocked_mut()?;
            let f = session
                .payload
                .folders
                .iter_mut()
                .find(|f| f.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            f.name = trimmed;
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
        master_password_for_sensitive_change: Option<Zeroizing<String>>,
    ) -> Result<VaultSettings, AuthError> {
        self.update_settings_with_totp(new_settings, master_password_for_sensitive_change, None)
    }

    pub fn update_settings_with_totp(
        &mut self,
        mut new_settings: VaultSettings,
        master_password_for_sensitive_change: Option<Zeroizing<String>>,
        totp_code: Option<&str>,
    ) -> Result<VaultSettings, AuthError> {
        let (shield_changed, hello_launch_weakened, current_hello_enabled) = {
            let session = self.require_unlocked()?;
            let shield_changed =
                session.payload.settings.screen_shield_enabled != new_settings.screen_shield_enabled;
            let hello_launch_weakened = session.payload.settings.windows_hello_require_master_on_launch
                && !new_settings.windows_hello_require_master_on_launch;
            (
                shield_changed,
                hello_launch_weakened,
                session.payload.settings.windows_hello_enabled,
            )
        };

        if shield_changed {
            let pw = master_password_for_sensitive_change
                .as_ref()
                .ok_or(AuthError::InvalidMasterPassword)?;
            self.verify_session_master_password(pw)?;
        } else if hello_launch_weakened {
            let pw = master_password_for_sensitive_change
                .as_ref()
                .ok_or(AuthError::InvalidMasterPassword)?;
            self.verify_sensitive_action_with_totp(pw, totp_code)?;
        }

        // Preserve `windows_hello_enabled` strictly managed by enable/disable commands
        new_settings.windows_hello_enabled = current_hello_enabled;

        let (prev_settings, hello_launch_changed, vault_path, salt_b64, master_key, keyfile_hash) = {
            let session = self.require_unlocked_mut()?;
            let prev_settings = session.payload.settings.clone();
            let hello_launch_changed = prev_settings.windows_hello_require_master_on_launch
                != new_settings.windows_hello_require_master_on_launch;
            session.payload.settings = new_settings.clone();
            // Reset idle timer when settings are updated so lowering the timeout starts a fresh countdown
            session.last_activity = Instant::now();
            (
                prev_settings,
                hello_launch_changed,
                session.vault_path.clone(),
                session.kdf_params.salt_b64.clone(),
                session.master_key.clone_key(),
                session.keyfile_hash.as_ref().map(|k| k.clone_key()),
            )
        };

        let should_update_hello_blob =
            hello_launch_changed && read_hello_disk_file(&vault_path).is_some();
        if should_update_hello_blob {
            if let Err(e) = save_hello_blob(
                &vault_path,
                &salt_b64,
                &master_key,
                keyfile_hash.as_ref(),
                new_settings.windows_hello_require_master_on_launch,
            ) {
                if let Ok(session) = self.require_unlocked_mut() {
                    session.payload.settings = prev_settings;
                }
                return Err(AuthError::Hello(e));
            }
        }

        if let Err(e) = self.persist_unlocked_vault() {
            if should_update_hello_blob {
                let _ = save_hello_blob(
                    &vault_path,
                    &salt_b64,
                    &master_key,
                    keyfile_hash.as_ref(),
                    prev_settings.windows_hello_require_master_on_launch,
                );
            }
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.settings = prev_settings;
            }
            return Err(e);
        }

        Ok(new_settings)
    }

    pub fn import_items_and_folders(
        &mut self,
        new_folders: Vec<Folder>,
        new_items: Vec<VaultItem>,
    ) -> Result<usize, AuthError> {
        let imported_count = new_items.len();
        let (prev_items, prev_folders) = {
            let session = self.require_unlocked_mut()?;
            let prev_items = session.payload.items.clone();
            let prev_folders = session.payload.folders.clone();
            let mut folder_id_remap: HashMap<String, String> = HashMap::new();
            for folder in new_folders {
                if let Some(existing) = session
                    .payload
                    .folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&folder.name))
                {
                    folder_id_remap.insert(folder.id, existing.id.clone());
                } else {
                    session.payload.folders.push(folder);
                }
            }
            for mut item in new_items {
                if let Some(ref fid) = item.folder_id {
                    if let Some(remapped) = folder_id_remap.get(fid) {
                        item.folder_id = Some(remapped.clone());
                    }
                }
                session.payload.items.push(item);
            }
            (prev_items, prev_folders)
        };
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.items = prev_items;
                session.payload.folders = prev_folders;
            }
            return Err(e);
        }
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
        Ok((
            media_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
        ))
    }

    /// Returns `(media_dir, cloned_vault_key, media_session_token)` so async media commands
    /// verify the active vault/session has not changed before committing metadata or deleting originals.
    pub fn media_crypto_context_with_session(
        &self,
    ) -> Result<(PathBuf, SecretKey256, String), AuthError> {
        let session = self.require_unlocked()?;
        Ok((
            media_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            (*session.media_session_token).clone(),
        ))
    }

    pub fn media_crypto_context_for_item(
        &self,
        media_id: &str,
    ) -> Result<(PathBuf, SecretKey256, String), AuthError> {
        let session = self.require_unlocked()?;
        if !session.payload.media_items.iter().any(|m| m.id == media_id) {
            return Err(AuthError::ItemNotFound);
        }
        Ok((
            media_dir_for(&session.vault_path),
            session.vault_key.clone_key(),
            (*session.media_session_token).clone(),
        ))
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
        let token = {
            let session = self.require_unlocked()?;
            (*session.media_session_token).clone()
        };
        self.add_media_item_metadata_for_session(item, &token)
    }

    pub fn add_media_item_metadata_for_session(
        &mut self,
        item: MediaItem,
        expected_session_token: &str,
    ) -> Result<MediaItem, AuthError> {
        let media_id = item.id.clone();
        {
            let session = self.require_unlocked_mut()?;
            if session.media_session_token.as_str() != expected_session_token {
                return Err(AuthError::SessionChanged);
            }
            session.payload.media_items.push(item.clone());
        }
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                session.payload.media_items.retain(|m| m.id != media_id);
            }
            return Err(e);
        }
        Ok(item)
    }

    pub fn mark_media_thumbnail_saved(
        &mut self,
        id: &str,
        width: Option<u32>,
        height: Option<u32>,
        duration_ms: Option<u64>,
    ) -> Result<MediaItem, AuthError> {
        let token = {
            let session = self.require_unlocked()?;
            (*session.media_session_token).clone()
        };
        self.mark_media_thumbnail_saved_for_session(id, width, height, duration_ms, &token)
    }

    pub fn mark_media_thumbnail_saved_for_session(
        &mut self,
        id: &str,
        width: Option<u32>,
        height: Option<u32>,
        duration_ms: Option<u64>,
        expected_session_token: &str,
    ) -> Result<MediaItem, AuthError> {
        let (prev_item, updated) = {
            let session = self.require_unlocked_mut()?;
            if session.media_session_token.as_str() != expected_session_token {
                return Err(AuthError::SessionChanged);
            }
            let item = session
                .payload
                .media_items
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or(AuthError::ItemNotFound)?;
            let prev = item.clone();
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
            (prev, item.clone())
        };
        if let Err(e) = self.persist_unlocked_vault() {
            if let Ok(session) = self.require_unlocked_mut() {
                if let Some(item) = session.payload.media_items.iter_mut().find(|m| m.id == id) {
                    *item = prev_item;
                }
            }
            return Err(e);
        }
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
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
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

    #[test]
    fn test_csv_import_shred_false_leaves_file_untouched() {
        let (dir, vault_path) = temp_vault_path("csv_shred_false");
        let csv_path = dir.join("chrome_export.csv");
        let original_csv = concat!(
            "name,url,username,password,note\n",
            "GitHub,https://github.com,aneeq@example.com,SuperSecret!123,work account\n"
        );
        fs::write(&csv_path, original_csv).unwrap();

        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        let res = mgr
            .commit_chrome_csv_with_shred(&csv_path, DuplicateMode::Skip, None, false)
            .unwrap();
        assert_eq!(res.imported_new, 1);
        assert!(!res.shred_requested);
        assert!(!res.csv_deleted);
        assert!(res.delete_error.is_none());

        // Original CSV must still exist with byte-for-byte identical contents
        assert!(csv_path.exists());
        assert_eq!(fs::read_to_string(&csv_path).unwrap(), original_csv);

        // Lock & re-unlock from disk to verify credentials decrypt cleanly from .vault
        mgr.lock();
        mgr.unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let items = mgr.get_items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "GitHub");
        if let ItemData::Login(ref l) = items[0].data {
            assert_eq!(l.password, "SuperSecret!123");
        } else {
            panic!("expected Login item");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_csv_import_shred_true_deletes_csv_after_vault_verified() {
        let (dir, vault_path) = temp_vault_path("csv_shred_true");
        let chrome_csv = dir.join("edge_passwords.csv");
        fs::write(
            &chrome_csv,
            "name,url,username,password,note\nGitLab,https://gitlab.local,dev,GitLabPass!999,ops\n",
        )
        .unwrap();

        let bw_csv = dir.join("bitwarden_export.csv");
        fs::write(
            &bw_csv,
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,Jira,notes,,0,https://jira.local,alice,JiraPass!777,\n",
        )
        .unwrap();

        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        // 1. Chrome/Edge CSV with shred = true
        let r1 = mgr
            .commit_chrome_csv_with_shred(&chrome_csv, DuplicateMode::Skip, None, true)
            .unwrap();
        assert_eq!(r1.imported_new, 1);
        assert!(r1.shred_requested);
        assert!(r1.csv_deleted);
        assert!(r1.delete_error.is_none());
        assert!(!chrome_csv.exists(), "Chrome CSV must be permanently deleted");

        // 2. Bitwarden CSV with shred = true
        let r2 = mgr
            .import_from_file_with_shred("bitwarden_csv", &bw_csv, true)
            .unwrap();
        assert_eq!(r2.imported_count, 1);
        assert!(r2.shred_requested);
        assert!(r2.csv_deleted);
        assert!(r2.delete_error.is_none());
        assert!(!bw_csv.exists(), "Bitwarden CSV must be permanently deleted");

        // Lock & re-unlock from .vault on disk to prove all credentials persisted & decrypt cleanly
        mgr.lock();
        mgr.unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let items = mgr.get_items().unwrap();
        assert_eq!(items.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_csv_import_shred_true_preserves_csv_on_malformed_or_save_failure() {
        let (dir, vault_path) = temp_vault_path("csv_shred_fail");
        let malformed_csv = dir.join("malformed.csv");
        let malformed_content = "col_a,col_b\nfoo,bar\n";
        fs::write(&malformed_csv, malformed_content).unwrap();

        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path.clone());
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        // 1. Malformed CSV must fail parse and leave file completely untouched
        let err1 = mgr.commit_chrome_csv_with_shred(&malformed_csv, DuplicateMode::Skip, None, true);
        assert!(err1.is_err());
        assert!(malformed_csv.exists());
        assert_eq!(fs::read_to_string(&malformed_csv).unwrap(), malformed_content);

        let err2 = mgr.import_from_file_with_shred("bitwarden_csv", &malformed_csv, true);
        assert!(err2.is_err());
        assert!(malformed_csv.exists());
        assert_eq!(fs::read_to_string(&malformed_csv).unwrap(), malformed_content);

        // 2. Simulated vault save failure: point active session's vault_path to a directory
        // so atomic_save_envelope fails; original valid CSV MUST remain completely untouched!
        let valid_csv = dir.join("valid_keepass.csv");
        let valid_content = "Group,Title,Username,Password,URL,Notes,TOTP\nBank,MyBank,alice,BankPass!999,https://bank.local,note,\n";
        fs::write(&valid_csv, valid_content).unwrap();

        let bad_dir_as_vault = dir.join("unwritable_dir_target");
        fs::create_dir_all(&bad_dir_as_vault).unwrap();
        if let VaultState::Unlocked(ref mut session) = mgr.state {
            session.vault_path = bad_dir_as_vault;
        }

        let save_err = mgr.import_from_file_with_shred("keepass_csv", &valid_csv, true);
        assert!(save_err.is_err(), "Vault save to directory path must fail");
        assert!(
            valid_csv.exists(),
            "Original CSV MUST NOT be deleted when vault save fails"
        );
        assert_eq!(fs::read_to_string(&valid_csv).unwrap(), valid_content);
        // Also verify in-memory payload rolled back cleanly
        assert_eq!(mgr.get_items().unwrap().len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_csv_import_shred_true_handles_readonly_csv() {
        let (dir, vault_path) = temp_vault_path("csv_shred_readonly");
        let ro_csv = dir.join("readonly_passwords.csv");
        fs::write(
            &ro_csv,
            "name,url,username,password,note\nProton,https://proton.me,me@proton.me,ProtonPass!555,\n",
        )
        .unwrap();

        // Mark CSV as READONLY
        let mut perms = fs::metadata(&ro_csv).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_csv, perms).unwrap();
        assert!(fs::metadata(&ro_csv).unwrap().permissions().readonly());

        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        let res = mgr
            .commit_chrome_csv_with_shred(&ro_csv, DuplicateMode::Skip, None, true)
            .unwrap();
        assert_eq!(res.imported_new, 1);
        assert!(res.csv_deleted);
        assert!(res.delete_error.is_none());
        assert!(!ro_csv.exists(), "Read-only CSV must have attribute cleared and be deleted");

        // Verify credential decrypts from persisted vault
        mgr.lock();
        mgr.unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let items = mgr.get_items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Proton");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_csv_import_locked_file_keeps_import_and_allows_scoped_retry() {
        use std::os::windows::fs::OpenOptionsExt;

        let (dir, vault_path) = temp_vault_path("csv_shred_locked_retry");
        let locked_csv = dir.join("locked_by_excel.csv");
        let other_csv = dir.join("unrelated.csv");
        fs::write(
            &locked_csv,
            "name,url,username,password,note\nStripe,https://stripe.com,dev,StripePass!888,\n",
        )
        .unwrap();
        fs::write(&other_csv, "name,url,username,password,note\n").unwrap();

        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        // Hold an open handle with FILE_SHARE_READ (1) only: reading succeeds, write/delete fails!
        let lock_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&locked_csv)
            .unwrap();

        let res = mgr
            .commit_chrome_csv_with_shred(&locked_csv, DuplicateMode::Skip, None, true)
            .unwrap();
        // Import MUST succeed even though file was locked
        assert_eq!(res.imported_new, 1);
        assert!(res.shred_requested);
        assert!(!res.csv_deleted);
        assert!(res.delete_error.is_some());
        assert!(locked_csv.exists());

        // Retry with an unrelated CSV path MUST be strictly rejected!
        assert!(mgr.retry_shred_pending_csv(&other_csv).is_err());
        assert!(other_csv.exists());

        // Release lock handle (user closes Excel), then retry deletes exact CSV cleanly
        drop(lock_handle);
        mgr.retry_shred_pending_csv(&locked_csv).unwrap();
        assert!(!locked_csv.exists(), "Locked CSV should be shredded after retry");
        assert!(other_csv.exists(), "Unrelated CSV must remain untouched");

        // Second retry now has no pending CSV and fails cleanly
        assert!(mgr.retry_shred_pending_csv(&locked_csv).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_app_level_idle_auto_lock_triggers_even_when_os_is_active() {
        let (dir, vault_path) = temp_vault_path("idle_autolock");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        // Configure 1-minute (60s) idle auto-lock timeout
        let mut settings = mgr.get_settings().unwrap();
        settings.idle_timeout_secs = 60;
        mgr.update_settings(settings, None).unwrap();

        let t0 = Instant::now();
        mgr.touch_activity_at(t0);

        // At 59s with active PC (system_idle_secs = 0): must NOT lock yet
        assert!(!mgr.should_auto_lock_for_inactivity(t0 + Duration::from_secs(59), 0));

        // At 60s with active PC (system_idle_secs = 0, user working in Chrome/other apps): MUST lock!
        assert!(mgr.should_auto_lock_for_inactivity(t0 + Duration::from_secs(60), 0));

        // Explicit in-app activity at t0 + 45s resets the countdown cleanly
        mgr.touch_activity_at(t0 + Duration::from_secs(45));
        assert!(!mgr.should_auto_lock_for_inactivity(t0 + Duration::from_secs(104), 0));
        assert!(mgr.should_auto_lock_for_inactivity(t0 + Duration::from_secs(105), 0));

        // System-wide OS idle also triggers lock independently
        assert!(mgr.should_auto_lock_for_inactivity(t0 + Duration::from_secs(50), 60));

        // Locked vault never reports should_auto_lock
        mgr.lock();
        assert!(!mgr.should_auto_lock_for_inactivity(t0 + Duration::from_secs(500), 500));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pin_quick_unlock_lifecycle_auto_wipe_and_master_fallback() {
        let (dir, vault_path) = temp_vault_path("pin_quick_unlock");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        mgr.upsert_item(make_login_item("GitHub", "GhPass!123")).unwrap();

        // Enable PIN Quick-Unlock (5-attempt auto-wipe limit, allow on launch = false for testing)
        let st = mgr
            .enable_pin_unlock(
                Zeroizing::new("MasterPassword!2026".to_string()),
                None,
                Zeroizing::new("482917".to_string()),
                false,
                5,
            )
            .unwrap();
        assert!(st.enabled_for_vault);
        assert_eq!(st.max_attempts, 5);
        assert_eq!(st.remaining_attempts, 5);

        // Lock -> unlock cleanly with PIN!
        mgr.lock();
        let unlock_res = mgr
            .unlock_with_pin(Zeroizing::new("482917".to_string()))
            .unwrap();
        assert_eq!(unlock_res.state, "unlocked");
        assert_eq!(mgr.get_items().unwrap().len(), 1);

        // Lock -> fail PIN 5 times -> MUST permanently auto-wipe PIN!
        mgr.lock();
        for _ in 0..4 {
            mgr.rate_limiter.reset();
            let err = mgr.unlock_with_pin(Zeroizing::new("000000".to_string()));
            assert!(matches!(err, Err(AuthError::Pin(PinError::WrongPin { .. }))));
        }
        mgr.rate_limiter.reset();
        let wipe_err = mgr.unlock_with_pin(Zeroizing::new("000000".to_string()));
        assert!(matches!(
            wipe_err,
            Err(AuthError::Pin(PinError::AutoWipedAfterMaxAttempts))
        ));
        assert!(!mgr.get_pin_status().enabled_for_vault);

        // Master Password fallback MUST still unlock the vault cleanly with zero data loss!
        mgr.rate_limiter.reset();
        let mp_res = mgr
            .unlock_with_password(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        assert_eq!(mp_res.state, "unlocked");
        assert_eq!(mgr.get_items().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_upgrade_http_to_https_and_merge_duplicates() {
        let (dir, vault_path) = temp_vault_path("audit_actions");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        let mut primary = make_login_item("GitHub Primary", "NewStrong!Pass99");
        if let ItemData::Login(ref mut l) = primary.data {
            l.urls = vec![
                "http://github.com/login".to_string(),
                "http://localhost:3000".to_string(),
            ];
            l.notes = "Main note".to_string();
        }
        let primary = mgr.upsert_item(primary).unwrap();

        let mut dup = make_login_item("GitHub Duplicate", "OlderStrong!Pass77");
        if let ItemData::Login(ref mut l) = dup.data {
            l.urls = vec!["https://github.com/settings".to_string()];
            l.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
            l.notes = "Backup recovery note".to_string();
        }
        let dup = mgr.upsert_item(dup).unwrap();

        // 1. Upgrade HTTP -> HTTPS (external upgraded, localhost preserved!)
        let upgraded = mgr.upgrade_login_urls_to_https(&primary.id).unwrap();
        if let ItemData::Login(ref l) = upgraded.data {
            assert_eq!(l.urls[0], "https://github.com/login");
            assert_eq!(l.urls[1], "http://localhost:3000");
        } else {
            panic!("expected login");
        }

        // 2. Merge duplicate into primary -> inherits TOTP, URL, note, password history, and trashes duplicate!
        let merged = mgr
            .merge_duplicate_logins(&primary.id, std::slice::from_ref(&dup.id))
            .unwrap();
        if let ItemData::Login(ref l) = merged.data {
            assert_eq!(l.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
            assert!(l.urls.iter().any(|u| u == "https://github.com/settings"));
            assert!(l.notes.contains("Main note") && l.notes.contains("Backup recovery note"));
            assert!(l
                .password_history
                .iter()
                .any(|h| h.password == "OlderStrong!Pass77"));
        } else {
            panic!("expected login");
        }
        let all = mgr.get_items().unwrap();
        let trashed_dup = all.iter().find(|i| i.id == dup.id).unwrap();
        assert!(trashed_dup.deleted_at.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_security_regressions_reprompt_redaction_2fa_takeover_and_merge_reprompt() {
        let (dir, vault_path) = temp_vault_path("sec_regressions");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();

        // 1. toggle_favorite on uncleared reprompt item MUST return redacted secrets!
        let mut bank = make_login_item("Vault Bank", "SuperSecretBank!99");
        bank.reprompt = true;
        let saved_bank = mgr.upsert_item(bank).unwrap();
        let toggled = mgr.toggle_favorite(&saved_bank.id).unwrap();
        assert!(toggled.favorite);
        if let ItemData::Login(ref l) = toggled.data {
            assert_ne!(l.password, "SuperSecretBank!99");
            assert!(l.password.is_empty());
        } else {
            panic!("expected login");
        }

        // 2. Active 2FA cannot be silently overwritten via begin_totp_setup, and sensitive ops require TOTP
        let init = mgr
            .begin_totp_setup(Zeroizing::new("MasterPassword!2026".to_string()))
            .unwrap();
        let secret = crate::totp::decode_base32_secret(&init.secret_base32).unwrap();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let live_code = crate::totp::generate_totp_code_at(&secret, now_unix).unwrap();
        mgr.confirm_totp_setup(&live_code).unwrap();

        // Attempting a second begin_totp_setup without disabling 2FA first MUST fail!
        assert!(mgr
            .begin_totp_setup(Zeroizing::new("MasterPassword!2026".to_string()))
            .is_err());

        // regenerate_recovery_codes without TOTP MUST fail when 2FA is active!
        assert!(mgr
            .regenerate_recovery_codes(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .is_err());

        // change_master_password without TOTP MUST fail when 2FA is active!
        assert!(mgr
            .change_master_password(
                Zeroizing::new("MasterPassword!2026".to_string()),
                None,
                Zeroizing::new("NewMasterPassword!2027".to_string()),
                KeyfileChangeAction::KeepExisting,
            )
            .is_err());

        // 3. Merging a reprompt-protected duplicate without clearance MUST fail; with clearance, reprompt=true is preserved!
        let normal = mgr
            .upsert_item(make_login_item("Normal Bank Copy", "OldPass!123"))
            .unwrap();
        assert!(matches!(
            mgr.merge_duplicate_logins(&normal.id, std::slice::from_ref(&saved_bank.id)),
            Err(AuthError::RepromptRequired)
        ));
        mgr.verify_item_reprompt(
            &saved_bank.id,
            Zeroizing::new("MasterPassword!2026".to_string()),
        )
        .unwrap();
        let merged = mgr
            .merge_duplicate_logins(&normal.id, std::slice::from_ref(&saved_bank.id))
            .unwrap();
        assert!(merged.reprompt, "reprompt protection must carry over from merged duplicate");

        let _ = fs::remove_dir_all(&dir);
    }
}
