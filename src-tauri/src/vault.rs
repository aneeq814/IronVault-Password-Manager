use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    decrypt_envelope_payload, derive_master_key, seal_envelope, unlock_envelope_keys, CryptoError,
    HashedRecoveryCode, KdfParams, SecretKey256, VaultEnvelope,
};

pub const MAX_BACKUPS: usize = 5;
pub const MAX_PASSWORD_HISTORY: usize = 10;
pub const MAX_ACCESS_LOG_ENTRIES: usize = 200;
pub const TRASH_RETENTION_DAYS: i64 = 30;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Cryptography error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid vault JSON data")]
    InvalidJson,
    #[error("Vault file does not exist")]
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldType {
    Text,
    Hidden,
    Boolean,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[zeroize(skip)]
    pub field_type: CustomFieldType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentMeta {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    #[zeroize(skip)]
    pub size_bytes: u64,
    pub sha256: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AutoTypeWindowRule {
    pub window_pattern: String,
    pub sequence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AccessLogEntry {
    pub timestamp: String,
    pub event: String,
    pub detail: String,
    #[zeroize(skip)]
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LoginData {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub totp_secret: Option<String>,
    pub notes: String,
    pub custom_fields: Vec<CustomField>,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub password_updated_at: String,
    #[serde(default)]
    pub auto_type_sequence: Option<String>,
    #[serde(default)]
    pub auto_type_window_patterns: Vec<String>,
    #[serde(default)]
    pub auto_type_rules: Vec<AutoTypeWindowRule>,
    #[serde(default)]
    pub auto_type_obfuscate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CardData {
    pub cardholder: String,
    pub number: String,
    pub expiry_month: String,
    pub expiry_year: String,
    pub cvv: String,
    pub pin: String,
    pub brand: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecureNoteData {
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKeyData {
    pub key_type: String,
    pub identifier: String,
    pub secret_value: String,
    pub passphrase: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IdentityData {
    pub full_name: String,
    pub prefix: String,
    pub username: String,
    pub email: String,
    pub phone: String,
    pub company: String,
    pub address1: String,
    pub address2: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    pub national_id: String,
    pub passport_number: String,
    pub drivers_license: String,
    pub tax_id: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemData {
    Login(LoginData),
    Card(CardData),
    SecureNote(SecureNoteData),
    RecoveryKey(RecoveryKeyData),
    Identity(IdentityData),
}

impl Zeroize for ItemData {
    fn zeroize(&mut self) {
        match self {
            ItemData::Login(d) => d.zeroize(),
            ItemData::Card(d) => d.zeroize(),
            ItemData::SecureNote(d) => d.zeroize(),
            ItemData::RecoveryKey(d) => d.zeroize(),
            ItemData::Identity(d) => d.zeroize(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultItem {
    pub id: String,
    pub title: String,
    pub favorite: bool,
    pub folder_id: Option<String>,
    pub tags: Vec<String>,
    pub data: ItemData,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub attachments: Vec<AttachmentMeta>,
    pub created_at: String,
    pub updated_at: String,
    pub deleted_at: Option<String>,
}

impl VaultItem {
    /// Returns a redacted copy of a `reprompt: true` item so secret fields are never
    /// transmitted to the frontend before Master Password re-verification in Rust.
    pub fn redacted_for_reprompt(&self) -> Self {
        let mut copy = self.clone();
        match &mut copy.data {
            ItemData::Login(l) => {
                l.password.zeroize();
                if let Some(ref mut s) = l.totp_secret {
                    s.zeroize();
                    *s = "PROTECTED".to_string();
                }
                l.notes.zeroize();
                for h in &mut l.password_history {
                    h.zeroize();
                }
                l.password_history.clear();
                if let Some(ref mut seq) = l.auto_type_sequence {
                    seq.zeroize();
                }
                l.auto_type_sequence = None;
                for r in &mut l.auto_type_rules {
                    r.zeroize();
                }
                l.auto_type_rules.clear();
                for f in &mut l.custom_fields {
                    if f.field_type == CustomFieldType::Hidden {
                        f.value.zeroize();
                    }
                }
            }
            ItemData::Card(c) => {
                let last4 = zeroize::Zeroizing::new(
                    c.number
                        .chars()
                        .filter(|ch| ch.is_ascii_digit())
                        .collect::<String>(),
                );
                let masked = if last4.len() >= 4 {
                    format!("••••{}", &last4[last4.len() - 4..])
                } else {
                    String::new()
                };
                c.number.zeroize();
                c.number = masked;
                c.cvv.zeroize();
                c.pin.zeroize();
                c.notes.zeroize();
                for f in &mut c.custom_fields {
                    if f.field_type == CustomFieldType::Hidden {
                        f.value.zeroize();
                    }
                }
            }
            ItemData::SecureNote(n) => {
                n.content.zeroize();
            }
            ItemData::RecoveryKey(k) => {
                k.secret_value.zeroize();
                k.passphrase.zeroize();
                k.notes.zeroize();
                for f in &mut k.custom_fields {
                    if f.field_type == CustomFieldType::Hidden {
                        f.value.zeroize();
                    }
                }
            }
            ItemData::Identity(id) => {
                id.national_id.zeroize();
                id.passport_number.zeroize();
                id.drivers_license.zeroize();
                id.tax_id.zeroize();
                id.notes.zeroize();
                for f in &mut id.custom_fields {
                    if f.field_type == CustomFieldType::Hidden {
                        f.value.zeroize();
                    }
                }
            }
        }
        copy
    }
}

impl Zeroize for VaultItem {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.tags.zeroize();
        self.data.zeroize();
        for a in &mut self.attachments {
            a.zeroize();
        }
        self.attachments.clear();
    }
}

impl Drop for VaultItem {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Image,
    Video,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaItem {
    pub id: String,
    pub title: String,
    pub original_filename: String,
    pub mime_type: String,
    pub kind: MediaKind,
    pub size_bytes: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub favorite: bool,
    pub folder_id: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub has_thumbnail: bool,
    pub created_at: String,
    pub updated_at: String,
    pub deleted_at: Option<String>,
}

impl Zeroize for MediaItem {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.original_filename.zeroize();
        self.tags.zeroize();
        self.notes.zeroize();
    }
}

impl Drop for MediaItem {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Folder {
    pub id: String,
    pub name: String,
}

fn default_auto_type_hotkey() -> String {
    "Ctrl+Alt+A".to_string()
}

fn default_auto_type_delay_ms() -> u64 {
    20
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BrowserPairedClient {
    pub client_id: String,
    pub name: String,
    pub browser: String,
    pub extension_id: String,
    /// Base64-encoded 256-bit AES-GCM pairing key (encrypted at rest inside `.vault`, zeroized on lock).
    pub shared_key_b64: String,
    pub paired_at: String,
    pub last_used_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSettings {
    pub idle_timeout_secs: u64,
    pub clipboard_clear_secs: u64,
    pub lock_on_minimize_to_tray: bool,
    pub screen_shield_enabled: bool,
    pub global_hotkey: String,
    #[serde(default = "default_auto_type_hotkey")]
    pub auto_type_hotkey: String,
    #[serde(default = "default_auto_type_delay_ms")]
    pub auto_type_delay_ms: u64,
    #[serde(default)]
    pub windows_hello_enabled: bool,
    #[serde(default = "default_true")]
    pub windows_hello_require_master_on_launch: bool,
    #[serde(default = "default_true")]
    pub access_log_enabled: bool,
    #[serde(default)]
    pub browser_integration_enabled: bool,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 180,
            clipboard_clear_secs: 20,
            lock_on_minimize_to_tray: false,
            screen_shield_enabled: true,
            global_hotkey: "Ctrl+Alt+Space".to_string(),
            auto_type_hotkey: default_auto_type_hotkey(),
            auto_type_delay_ms: default_auto_type_delay_ms(),
            windows_hello_enabled: false,
            windows_hello_require_master_on_launch: true,
            access_log_enabled: true,
            browser_integration_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub items: Vec<VaultItem>,
    #[serde(default)]
    pub media_items: Vec<MediaItem>,
    pub folders: Vec<Folder>,
    pub recovery_codes: Vec<HashedRecoveryCode>,
    pub settings: VaultSettings,
    #[serde(default)]
    pub access_log: Vec<AccessLogEntry>,
    #[serde(default)]
    pub browser_clients: Vec<BrowserPairedClient>,
    pub created_at: String,
    pub updated_at: String,
}

impl VaultPayload {
    pub fn new_empty() -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            items: Vec::new(),
            media_items: Vec::new(),
            folders: vec![
                Folder {
                    id: "folder-personal".to_string(),
                    name: "Personal".to_string(),
                },
                Folder {
                    id: "folder-finance".to_string(),
                    name: "Finance".to_string(),
                },
                Folder {
                    id: "folder-dev".to_string(),
                    name: "Development".to_string(),
                },
            ],
            recovery_codes: Vec::new(),
            settings: VaultSettings::default(),
            access_log: Vec::new(),
            browser_clients: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }

    pub fn push_access_log(&mut self, event: &str, detail: String, success: bool) {
        if !self.settings.access_log_enabled {
            return;
        }
        self.access_log.insert(
            0,
            AccessLogEntry {
                timestamp: Utc::now().to_rfc3339(),
                event: event.to_string(),
                detail,
                success,
            },
        );
        self.access_log.truncate(MAX_ACCESS_LOG_ENTRIES);
    }

    /// Purges items and media items that have been in Trash for more than 30 days.
    /// Returns `(total_purged_count, purged_media_ids, purged_attachment_ids)` so encrypted
    /// sidecar files can be removed from disk.
    pub fn purge_expired_trash(&mut self) -> (usize, Vec<String>, Vec<String>) {
        let cutoff = Utc::now() - Duration::days(TRASH_RETENTION_DAYS);
        let mut purged_items = 0usize;
        let mut purged_attachment_ids = Vec::new();
        self.items.retain(|item| {
            let keep = match &item.deleted_at {
                None => true,
                Some(ts) => match chrono::DateTime::parse_from_rfc3339(ts) {
                    Ok(dt) => dt.with_timezone(&Utc) > cutoff,
                    Err(_) => true,
                },
            };
            if !keep {
                purged_items += 1;
                for att in &item.attachments {
                    purged_attachment_ids.push(att.id.clone());
                }
            }
            keep
        });

        let mut purged_media_ids = Vec::new();
        self.media_items.retain(|m| {
            let keep = match &m.deleted_at {
                None => true,
                Some(ts) => match chrono::DateTime::parse_from_rfc3339(ts) {
                    Ok(dt) => dt.with_timezone(&Utc) > cutoff,
                    Err(_) => true,
                },
            };
            if !keep {
                purged_media_ids.push(m.id.clone());
            }
            keep
        });

        let total = purged_items + purged_media_ids.len();
        (total, purged_media_ids, purged_attachment_ids)
    }
}

impl Zeroize for VaultPayload {
    fn zeroize(&mut self) {
        for item in &mut self.items {
            item.zeroize();
        }
        self.items.clear();
        for m in &mut self.media_items {
            m.zeroize();
        }
        self.media_items.clear();
        for f in &mut self.folders {
            f.name.zeroize();
        }
        self.folders.clear();
        for entry in &mut self.access_log {
            entry.zeroize();
        }
        self.access_log.clear();
        for client in &mut self.browser_clients {
            client.zeroize();
        }
        self.browser_clients.clear();
        for rc in &mut self.recovery_codes {
            rc.zeroize();
        }
        self.recovery_codes.clear();
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Non-secret pointer file storing only the user's configured `.vault` path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPointerConfig {
    pub vault_path: String,
}

pub fn default_app_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("KeyAnvil");
    }
    PathBuf::from(".").join("KeyAnvil")
}

fn legacy_app_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("IronVault");
    }
    PathBuf::from(".").join("IronVault")
}

pub fn default_vault_path() -> PathBuf {
    default_app_data_dir().join("personal.vault")
}

fn pointer_config_path() -> PathBuf {
    default_app_data_dir().join("config.json")
}

pub fn load_configured_vault_path() -> PathBuf {
    let cfg_path = pointer_config_path();
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(cfg) = serde_json::from_str::<AppPointerConfig>(&raw) {
            if !cfg.vault_path.trim().is_empty() {
                return PathBuf::from(cfg.vault_path);
            }
        }
    }
    // Seamless migration fallback: check legacy config/vault if KeyAnvil config doesn't exist yet
    let legacy_dir = legacy_app_data_dir();
    if let Ok(raw) = fs::read_to_string(legacy_dir.join("config.json")) {
        if let Ok(cfg) = serde_json::from_str::<AppPointerConfig>(&raw) {
            if !cfg.vault_path.trim().is_empty() && Path::new(&cfg.vault_path).exists() {
                return PathBuf::from(cfg.vault_path);
            }
        }
    }
    let legacy_vault = legacy_dir.join("personal.vault");
    if !default_vault_path().exists() && legacy_vault.exists() {
        return legacy_vault;
    }
    default_vault_path()
}

pub fn save_configured_vault_path(path: &Path) -> Result<(), VaultError> {
    let cfg_path = pointer_config_path();
    if let Some(parent) = cfg_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let cfg = AppPointerConfig {
        vault_path: path.to_string_lossy().to_string(),
    };
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|_| VaultError::InvalidJson)?;
    let mut tmp_os = cfg_path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let tmp = PathBuf::from(tmp_os);
    let res = (|| -> Result<(), VaultError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &cfg_path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn backups_dir_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("backups"))
        .unwrap_or_else(|| default_app_data_dir().join("backups"))
}

pub fn read_envelope(vault_path: &Path) -> Result<VaultEnvelope, VaultError> {
    if !vault_path.exists() {
        return Err(VaultError::NotFound);
    }
    let raw = fs::read(vault_path)?;
    serde_json::from_slice::<VaultEnvelope>(&raw).map_err(|_| VaultError::InvalidJson)
}

/// Atomically saves an encrypted `VaultEnvelope` with rotating backups (keeping last 5 per vault stem).
pub fn atomic_save_envelope(vault_path: &Path, envelope: &VaultEnvelope) -> Result<(), VaultError> {
    atomic_save_envelope_opts(vault_path, envelope, true)
}

/// Atomically saves an encrypted `VaultEnvelope`:
/// 1. Writes to a unique sibling temp file and calls `file.sync_all()`.
/// 2. Optionally copies existing `<vault_path>` into `<parent>/backups/` with timestamp, keeping last 5 per vault stem.
/// 3. Atomically replaces `<vault_path>` with the temp file, cleaning up the temp file on any failure.
pub fn atomic_save_envelope_opts(
    vault_path: &Path,
    envelope: &VaultEnvelope,
    create_backup: bool,
) -> Result<(), VaultError> {
    if let Some(parent) = vault_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let serialized = serde_json::to_vec_pretty(envelope).map_err(|_| VaultError::InvalidJson)?;
    let mut tmp_os = vault_path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let tmp_path = PathBuf::from(tmp_os);

    let res = (|| -> Result<(), VaultError> {
        {
            let mut tmp_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            tmp_file.write_all(&serialized)?;
            tmp_file.sync_all()?;
        }

        if create_backup && vault_path.exists() {
            let bdir = backups_dir_for(vault_path);
            fs::create_dir_all(&bdir)?;
            let stem = vault_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("personal");
            let ts = Utc::now().format("%Y%m%dT%H%M%S%.6fZ");
            let backup_file = bdir.join(format!("{}.{}.vault.bak", stem, ts));
            fs::copy(vault_path, &backup_file)?;
            prune_old_backups(&bdir, stem, MAX_BACKUPS)?;
        }

        fs::rename(&tmp_path, vault_path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn prune_old_backups(
    backups_dir: &Path,
    vault_stem: &str,
    max_keep: usize,
) -> Result<(), VaultError> {
    let prefix_lower = format!("{}.", vault_stem.to_ascii_lowercase());
    let mut entries: Vec<(String, PathBuf)> = fs::read_dir(backups_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter_map(|p| {
            if !p.is_file() {
                return None;
            }
            let name = p.file_name()?.to_str()?.to_string();
            let lower = name.to_ascii_lowercase();
            if lower.starts_with(&prefix_lower) && lower.ends_with(".vault.bak") {
                Some((lower, p))
            } else {
                None
            }
        })
        .collect();

    // Filenames for a single vault stem share the exact same prefix and end with ISO UTC timestamps.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    if entries.len() > max_keep {
        let remove_count = entries.len() - max_keep;
        for (_, old) in entries.into_iter().take(remove_count) {
            let _ = fs::remove_file(old);
        }
    }
    Ok(())
}

/// High-level helper to create and save a brand new vault on disk.
pub fn create_new_vault_file(
    vault_path: &Path,
    master_password: &[u8],
    keyfile_bytes: Option<&[u8]>,
    kdf_params: KdfParams,
    payload: &VaultPayload,
) -> Result<(SecretKey256, SecretKey256, VaultEnvelope), VaultError> {
    let keyfile_required = keyfile_bytes.is_some();
    let master_key = derive_master_key(master_password, &kdf_params, keyfile_bytes)?;
    let vault_key = SecretKey256::generate();

    let payload_bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(payload).map_err(|_| VaultError::InvalidJson)?,
    );

    let envelope = seal_envelope(
        &master_key,
        &vault_key,
        kdf_params,
        keyfile_required,
        None,
        &payload_bytes,
    )?;

    atomic_save_envelope(vault_path, &envelope)?;
    Ok((master_key, vault_key, envelope))
}

/// Helper used for full verification & tests: decrypts an envelope completely.
pub fn decrypt_vault_payload_from_envelope(
    envelope: &VaultEnvelope,
    master_password: &[u8],
    keyfile_bytes: Option<&[u8]>,
) -> Result<VaultPayload, VaultError> {
    if envelope.keyfile_required && keyfile_bytes.is_none() {
        return Err(VaultError::Crypto(CryptoError::KeyfileRequired));
    }
    let master_key = derive_master_key(master_password, &envelope.kdf_params, keyfile_bytes)?;
    let (vault_key, _totp) = unlock_envelope_keys(envelope, &master_key)?;
    let plain = decrypt_envelope_payload(envelope, &vault_key)?;
    serde_json::from_slice::<VaultPayload>(&plain).map_err(|_| VaultError::InvalidJson)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use std::thread;
    use std::time::Duration as StdDuration;

    fn test_kdf() -> KdfParams {
        // Fast parameters for unit tests; production uses 65536 KiB / 3 iters / 4 lanes.
        KdfParams::new_custom(8192, 1, 1)
    }

    fn temp_vault_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "keyanvil_test_{}_{}",
            name,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_payload() -> VaultPayload {
        let mut payload = VaultPayload::new_empty();
        let now = Utc::now().to_rfc3339();
        payload.items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title: "GitHub".to_string(),
            favorite: true,
            folder_id: Some("folder-dev".to_string()),
            tags: vec!["code".to_string()],
            data: ItemData::Login(LoginData {
                username: "aneeq@example.local".to_string(),
                password: "Correct-Horse-Battery-Staple!99".to_string(),
                urls: vec!["https://github.com".to_string()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                notes: "Personal account".to_string(),
                custom_fields: vec![CustomField {
                    name: "Recovery Email".to_string(),
                    value: "backup@example.local".to_string(),
                    field_type: CustomFieldType::Text,
                }],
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
        });
        payload
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let dir = temp_vault_dir("roundtrip");
        let path = dir.join("personal.vault");
        let payload = sample_payload();

        create_new_vault_file(&path, b"SuperSecretMaster!123", None, test_kdf(), &payload)
            .expect("vault creation should succeed");

        let env = read_envelope(&path).expect("reading envelope should succeed");
        assert_eq!(env.magic, "IRONVAULT");
        assert_eq!(env.version, 1);
        assert!(!env.keyfile_required);
        assert!(!env.totp_required);

        let decrypted =
            decrypt_vault_payload_from_envelope(&env, b"SuperSecretMaster!123", None)
                .expect("decryption should succeed");

        assert_eq!(decrypted.items.len(), 1);
        assert_eq!(decrypted.items[0].title, "GitHub");
        if let ItemData::Login(ref l) = decrypted.items[0].data {
            assert_eq!(l.password, "Correct-Horse-Battery-Staple!99");
        } else {
            panic!("expected Login item");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wrong_master_password_fails() {
        let dir = temp_vault_dir("wrong_pw");
        let path = dir.join("personal.vault");
        let payload = sample_payload();

        create_new_vault_file(&path, b"RightPassword!2026", None, test_kdf(), &payload).unwrap();
        let env = read_envelope(&path).unwrap();

        let res = decrypt_vault_payload_from_envelope(&env, b"WrongPassword!2026", None);
        assert!(matches!(
            res,
            Err(VaultError::Crypto(CryptoError::AuthenticationFailed))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_keyfile_missing_or_wrong_fails() {
        let dir = temp_vault_dir("keyfile");
        let path = dir.join("personal.vault");
        let payload = sample_payload();
        let kf = b"this-is-a-usb-keyfile-secret-bytes-0123456789";

        create_new_vault_file(
            &path,
            b"MasterWithKeyfile!",
            Some(kf),
            test_kdf(),
            &payload,
        )
        .unwrap();
        let env = read_envelope(&path).unwrap();
        assert!(env.keyfile_required);

        // Missing keyfile must fail
        let missing = decrypt_vault_payload_from_envelope(&env, b"MasterWithKeyfile!", None);
        assert!(matches!(
            missing,
            Err(VaultError::Crypto(CryptoError::KeyfileRequired))
        ));

        // Wrong keyfile must fail
        let wrong = decrypt_vault_payload_from_envelope(
            &env,
            b"MasterWithKeyfile!",
            Some(b"wrong-keyfile-contents"),
        );
        assert!(matches!(
            wrong,
            Err(VaultError::Crypto(CryptoError::AuthenticationFailed))
        ));

        // Correct password + correct keyfile must succeed
        let ok = decrypt_vault_payload_from_envelope(&env, b"MasterWithKeyfile!", Some(kf));
        assert!(ok.is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tampering_totp_required_or_kdf_params_fails_aad() {
        let kdf = test_kdf();
        let mk = derive_master_key(b"MasterPw!AAD", &kdf, None).unwrap();
        let vk = SecretKey256::generate();
        let payload_bytes = serde_json::to_vec(&sample_payload()).unwrap();
        let totp_secret = b"0123456789abcdef0123";

        let envelope = seal_envelope(
            &mk,
            &vk,
            kdf,
            false,
            Some(totp_secret),
            &payload_bytes,
        )
        .unwrap();
        assert!(envelope.totp_required);

        // Tamper 1: Flip totp_required from true to false
        let mut flipped = envelope.clone();
        flipped.totp_required = false;
        flipped.totp_secret_nonce_b64 = None;
        flipped.encrypted_totp_secret_b64 = None;
        assert!(matches!(
            unlock_envelope_keys(&flipped, &mk),
            Err(CryptoError::AuthenticationFailed)
        ));
        assert!(matches!(
            decrypt_envelope_payload(&flipped, &vk),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Tamper 2: Downgrade KDF mem_kib in header
        let mut downgraded = envelope.clone();
        downgraded.kdf_params.mem_kib = 4096;
        assert!(matches!(
            unlock_envelope_keys(&downgraded, &mk),
            Err(CryptoError::AuthenticationFailed)
        ));
        assert!(matches!(
            decrypt_envelope_payload(&downgraded, &vk),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Tamper 3: Flip keyfile_required
        let mut kf_tampered = envelope.clone();
        kf_tampered.keyfile_required = true;
        assert!(matches!(
            unlock_envelope_keys(&kf_tampered, &mk),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn test_tampering_ciphertext_bytes_fails() {
        let kdf = test_kdf();
        let mk = derive_master_key(b"MasterPw!CT", &kdf, None).unwrap();
        let vk = SecretKey256::generate();
        let payload_bytes = serde_json::to_vec(&sample_payload()).unwrap();

        let mut env = seal_envelope(&mk, &vk, kdf, false, None, &payload_bytes).unwrap();
        let mut ct = B64.decode(&env.encrypted_payload_b64).unwrap();
        ct[0] ^= 0xFF;
        env.encrypted_payload_b64 = B64.encode(ct);

        assert!(matches!(
            decrypt_envelope_payload(&env, &vk),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn test_atomic_save_creates_rotating_backups_max_5() {
        let dir = temp_vault_dir("backups");
        let path = dir.join("personal.vault");
        let payload = sample_payload();
        let kdf = test_kdf();

        let (mk, vk, env0) =
            create_new_vault_file(&path, b"BackupPw!123", None, kdf.clone(), &payload).unwrap();
        let bdir = backups_dir_for(&path);
        assert!(!bdir.exists(), "no backup on initial creation");

        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        // Perform 7 subsequent saves -> should create 7 backups and prune to MAX_BACKUPS (5)
        for _ in 0..7 {
            thread::sleep(StdDuration::from_millis(5));
            let env = seal_envelope(&mk, &vk, kdf.clone(), false, None, &payload_bytes).unwrap();
            atomic_save_envelope(&path, &env).unwrap();
        }

        let _ = env0;
        assert!(path.exists());
        assert!(!PathBuf::from(format!("{}.tmp", path.display())).exists());

        let backup_count = fs::read_dir(&bdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.ends_with(".vault.bak"))
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(backup_count, MAX_BACKUPS);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_backward_compatibility_with_v1_payload_json() {
        let legacy_json = r#"{
            "items": [{
                "id": "legacy-1",
                "title": "Old GitHub",
                "favorite": true,
                "folder_id": "folder-dev",
                "tags": ["work"],
                "data": {
                    "type": "login",
                    "username": "alice",
                    "password": "LegacyPassword!123",
                    "urls": ["https://github.com"],
                    "totp_secret": null,
                    "notes": "old note",
                    "custom_fields": [],
                    "password_history": [],
                    "password_updated_at": "2026-01-01T00:00:00Z"
                },
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "deleted_at": null
            }],
            "folders": [{"id": "folder-dev", "name": "Development"}],
            "recovery_codes": [],
            "settings": {
                "idle_timeout_secs": 180,
                "clipboard_clear_secs": 20,
                "lock_on_minimize_to_tray": false,
                "screen_shield_enabled": true,
                "global_hotkey": "Ctrl+Alt+Space"
            },
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        }"#;

        let payload: VaultPayload =
            serde_json::from_str(legacy_json).expect("legacy v1 vault JSON must deserialize");
        assert_eq!(payload.items.len(), 1);
        assert!(!payload.items[0].reprompt);
        assert!(payload.items[0].attachments.is_empty());
        assert!(payload.media_items.is_empty());
        assert_eq!(payload.settings.auto_type_hotkey, "Ctrl+Alt+A");
        assert_eq!(payload.settings.auto_type_delay_ms, 20);
        assert!(!payload.settings.windows_hello_enabled);
        assert!(payload.settings.windows_hello_require_master_on_launch);
    }
}
