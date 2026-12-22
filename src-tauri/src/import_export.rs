use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::autotype::extract_url_host;
use crate::crypto::{
    decrypt_aead, derive_master_key, encrypt_aead, validate_kdf_params, KdfParams, NONCE_LEN,
};
use crate::vault::{
    CardData, CustomField, CustomFieldType, Folder, IdentityData, ItemData, LoginData,
    PasswordHistoryEntry, SecureNoteData, VaultItem, VaultPayload,
};

const MAX_PASSWORD_HISTORY_ENTRIES: usize = 10;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

fn ensure_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn unique_sibling_tmp(dest: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(dest.as_os_str());
    os.push(format!(".{}.{}.tmp", suffix, uuid::Uuid::new_v4().simple()));
    PathBuf::from(os)
}

#[derive(Debug, Error)]
pub enum ImportExportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse import file: {0}")]
    ParseFailed(String),
    #[error("Export password must be at least 12 characters")]
    WeakExportPassword,
    #[error("Encryption error")]
    EncryptionFailed,
    #[error("Secure delete rejected: {0}")]
    SecureDeleteRejected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub folders: Vec<Folder>,
    pub items: Vec<VaultItem>,
}

// --- Bitwarden JSON Import ---

#[derive(Debug, Deserialize)]
struct BwExportJson {
    #[serde(default)]
    encrypted: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Option<Vec<BwItem>>,
}

#[derive(Debug, Deserialize)]
struct BwFolder {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(rename = "type")]
    item_type: u8,
    name: Option<String>,
    notes: Option<String>,
    favorite: Option<bool>,
    reprompt: Option<u8>,
    folder_id: Option<String>,
    login: Option<BwLogin>,
    card: Option<BwCard>,
    identity: Option<BwIdentity>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    fields: Vec<BwField>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    password_history: Vec<BwPasswordHistory>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwPasswordHistory {
    last_used_date: Option<String>,
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BwLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    uris: Vec<BwUri>,
}

#[derive(Debug, Deserialize)]
struct BwUri {
    uri: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    ssn: Option<String>,
    passport_number: Option<String>,
    license_number: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BwField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    field_type: Option<u8>,
}

pub fn parse_bitwarden_json(raw: &str) -> Result<ImportResult, ImportExportError> {
    let parsed: BwExportJson = serde_json::from_str(raw)
        .map_err(|e| ImportExportError::ParseFailed(format!("Invalid Bitwarden JSON: {}", e)))?;

    if parsed.encrypted {
        return Err(ImportExportError::ParseFailed(
            "Encrypted Bitwarden JSON exports are not supported. Export an unencrypted Bitwarden JSON instead and shred it after importing."
                .to_string(),
        ));
    }

    let parsed_items = parsed.items.ok_or_else(|| {
        ImportExportError::ParseFailed(
            "Unrecognized Bitwarden JSON: missing 'items' array".to_string(),
        )
    })?;

    let now = Utc::now().to_rfc3339();
    let mut folder_map: HashMap<String, String> = HashMap::new();
    let mut folders = Vec::new();

    for f in parsed.folders {
        let trimmed_name = f.name.trim().to_string();
        if trimmed_name.is_empty() {
            continue;
        }
        let new_id = format!("folder-{}", uuid::Uuid::new_v4());
        folder_map.insert(f.id, new_id.clone());
        folders.push(Folder {
            id: new_id,
            name: trimmed_name,
        });
    }

    let mut items = Vec::new();
    for item in parsed_items {
        let title = item
            .name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Untitled Imported Item".to_string());
        let folder_id = item
            .folder_id
            .and_then(|fid| folder_map.get(&fid).cloned());
        let favorite = item.favorite.unwrap_or(false);
        let reprompt = item.reprompt.unwrap_or(0) == 1;
        let notes = item.notes.unwrap_or_default();

        let custom_fields: Vec<CustomField> = item
            .fields
            .into_iter()
            .map(|f| CustomField {
                name: f.name.unwrap_or_default(),
                value: f.value.unwrap_or_default(),
                field_type: match f.field_type.unwrap_or(0) {
                    1 => CustomFieldType::Hidden,
                    2 => CustomFieldType::Boolean,
                    _ => CustomFieldType::Text,
                },
            })
            .collect();

        let password_history: Vec<PasswordHistoryEntry> = item
            .password_history
            .into_iter()
            .filter_map(|h| {
                let pw = h.password?;
                if pw.is_empty() {
                    return None;
                }
                Some(PasswordHistoryEntry {
                    password: pw,
                    changed_at: h.last_used_date.unwrap_or_else(|| now.clone()),
                })
            })
            .take(MAX_PASSWORD_HISTORY_ENTRIES)
            .collect();

        let data = match item.item_type {
            1 => {
                let l = item.login.unwrap_or(BwLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: vec![],
                });
                let urls: Vec<String> = l
                    .uris
                    .into_iter()
                    .filter_map(|u| u.uri)
                    .filter(|u| !u.trim().is_empty())
                    .collect();
                ItemData::Login(LoginData {
                    username: l.username.unwrap_or_default(),
                    password: l.password.unwrap_or_default(),
                    urls,
                    totp_secret: l.totp.filter(|s| !s.trim().is_empty()),
                    notes,
                    custom_fields,
                    password_history,
                    password_updated_at: now.clone(),
                    auto_type_sequence: None,
                    auto_type_window_patterns: vec![],
                    auto_type_rules: vec![],
                    auto_type_obfuscate: false,
                })
            }
            3 => {
                let c = item.card.unwrap_or(BwCard {
                    cardholder_name: None,
                    brand: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                });
                ItemData::Card(CardData {
                    cardholder: c.cardholder_name.unwrap_or_default(),
                    number: c.number.unwrap_or_default(),
                    expiry_month: c.exp_month.unwrap_or_default(),
                    expiry_year: c.exp_year.unwrap_or_default(),
                    cvv: c.code.unwrap_or_default(),
                    pin: String::new(),
                    brand: c.brand.unwrap_or_default(),
                    custom_fields,
                    notes,
                })
            }
            4 => {
                let id = item.identity.unwrap_or(BwIdentity {
                    title: None,
                    first_name: None,
                    middle_name: None,
                    last_name: None,
                    address1: None,
                    address2: None,
                    address3: None,
                    city: None,
                    state: None,
                    postal_code: None,
                    country: None,
                    company: None,
                    email: None,
                    phone: None,
                    ssn: None,
                    passport_number: None,
                    license_number: None,
                });
                let full_name = [id.first_name, id.middle_name, id.last_name]
                    .into_iter()
                    .flatten()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                let address2 = [id.address2, id.address3]
                    .into_iter()
                    .flatten()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ");
                ItemData::Identity(IdentityData {
                    full_name,
                    prefix: id.title.unwrap_or_default(),
                    username: String::new(),
                    email: id.email.unwrap_or_default(),
                    phone: id.phone.unwrap_or_default(),
                    company: id.company.unwrap_or_default(),
                    address1: id.address1.unwrap_or_default(),
                    address2,
                    city: id.city.unwrap_or_default(),
                    state: id.state.unwrap_or_default(),
                    postal_code: id.postal_code.unwrap_or_default(),
                    country: id.country.unwrap_or_default(),
                    national_id: id.ssn.unwrap_or_default(),
                    passport_number: id.passport_number.unwrap_or_default(),
                    drivers_license: id.license_number.unwrap_or_default(),
                    tax_id: String::new(),
                    custom_fields,
                    notes,
                })
            }
            _ => {
                let mut content = notes;
                if !custom_fields.is_empty() {
                    if !content.is_empty() {
                        content.push_str("\n\n");
                    }
                    for cf in custom_fields {
                        if !cf.name.is_empty() || !cf.value.is_empty() {
                            content.push_str(&format!("{}: {}\n", cf.name, cf.value));
                        }
                    }
                }
                ItemData::SecureNote(SecureNoteData { content })
            }
        };

        items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            favorite,
            folder_id,
            tags: vec!["imported".to_string()],
            data,
            reprompt,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        });
    }

    Ok(ImportResult { folders, items })
}

// --- Bitwarden CSV Import ---

pub fn parse_bitwarden_csv(raw: &str) -> Result<ImportResult, ImportExportError> {
    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(cleaned.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| ImportExportError::ParseFailed(e.to_string()))?
        .clone();

    let idx = |name: &str| {
        headers
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(name))
    };

    let i_folder = idx("folder");
    let i_fav = idx("favorite");
    let i_type = idx("type");
    let i_name = idx("name");
    let i_notes = idx("notes");
    let i_fields = idx("fields");
    let i_reprompt = idx("reprompt");
    let i_uri = idx("login_uri");
    let i_user = idx("login_username");
    let i_pass = idx("login_password");
    let i_totp = idx("login_totp");

    if i_name.is_none() && i_uri.is_none() && i_user.is_none() && i_pass.is_none() {
        return Err(ImportExportError::ParseFailed(
            "Unrecognized Bitwarden CSV columns (expected name, login_uri, login_username, login_password)".into(),
        ));
    }

    let now = Utc::now().to_rfc3339();
    let mut folder_by_name: HashMap<String, String> = HashMap::new();
    let mut folders = Vec::new();
    let mut items = Vec::new();

    for rec in rdr.records() {
        let rec = rec.map_err(|e| ImportExportError::ParseFailed(e.to_string()))?;
        // Skip completely empty CSV rows
        if rec.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let get = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
        };
        // Never trim passwords — leading/trailing whitespace is significant!
        let get_raw = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i)).unwrap_or("").to_string()
        };

        let folder_name = get(i_folder);
        let folder_id = if !folder_name.is_empty() {
            let entry = folder_by_name.entry(folder_name.clone()).or_insert_with(|| {
                let id = format!("folder-{}", uuid::Uuid::new_v4());
                folders.push(Folder {
                    id: id.clone(),
                    name: folder_name.clone(),
                });
                id
            });
            Some(entry.clone())
        } else {
            None
        };

        let title = {
            let n = get(i_name);
            if n.is_empty() {
                "Imported Item".to_string()
            } else {
                n
            }
        };
        let favorite = matches!(get(i_fav).to_ascii_lowercase().as_str(), "1" | "true");
        let reprompt = matches!(get(i_reprompt).to_ascii_lowercase().as_str(), "1" | "true");
        let item_type = get(i_type).to_ascii_lowercase();
        let notes = get_raw(i_notes);
        let custom_fields: Vec<CustomField> = get_raw(i_fields)
            .lines()
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                let name = k.trim().to_string();
                let value = v.trim_start().to_string();
                if name.is_empty() && value.is_empty() {
                    return None;
                }
                Some(CustomField {
                    name,
                    value,
                    field_type: CustomFieldType::Text,
                })
            })
            .collect();

        let data = if item_type == "note" {
            let mut content = notes;
            if !custom_fields.is_empty() {
                if !content.is_empty() {
                    content.push_str("\n\n");
                }
                for cf in custom_fields {
                    content.push_str(&format!("{}: {}\n", cf.name, cf.value));
                }
            }
            ItemData::SecureNote(SecureNoteData { content })
        } else {
            let urls: Vec<String> = get(i_uri)
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let totp = get(i_totp);
            ItemData::Login(LoginData {
                username: get(i_user),
                password: get_raw(i_pass),
                urls,
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes,
                custom_fields,
                password_history: vec![],
                password_updated_at: now.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
            })
        };

        items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            favorite,
            folder_id,
            tags: vec!["imported".to_string()],
            data,
            reprompt,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        });
    }

    Ok(ImportResult { folders, items })
}

// --- KeePass / KeePassXC CSV Import ---

pub fn parse_keepass_csv(raw: &str) -> Result<ImportResult, ImportExportError> {
    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(cleaned.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| ImportExportError::ParseFailed(e.to_string()))?
        .clone();

    let find_any = |names: &[&str]| {
        headers.iter().position(|h| {
            let clean = h.trim();
            names.iter().any(|n| clean.eq_ignore_ascii_case(n))
        })
    };

    let i_group = find_any(&["Group", "Folder"]);
    let i_title = find_any(&["Title", "Account", "Name"]);
    let i_user = find_any(&["Username", "Login Name", "User Name"]);
    let i_pass = find_any(&["Password"]);
    let i_url = find_any(&["URL", "Web Site", "Website"]);
    let i_notes = find_any(&["Notes", "Comments"]);
    let i_totp = find_any(&["TOTP", "OTP"]);

    if i_title.is_none() && i_user.is_none() && i_pass.is_none() && i_url.is_none() {
        return Err(ImportExportError::ParseFailed(
            "Unrecognized KeePass CSV columns (expected Title, Username, Password, URL)".into(),
        ));
    }

    let now = Utc::now().to_rfc3339();
    let mut folder_by_name: HashMap<String, String> = HashMap::new();
    let mut folders = Vec::new();
    let mut items = Vec::new();

    for rec in rdr.records() {
        let rec = rec.map_err(|e| ImportExportError::ParseFailed(e.to_string()))?;
        if rec.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let get = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let get_raw = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i)).unwrap_or("").to_string()
        };

        let group_name = get(i_group);
        let folder_id = if !group_name.is_empty() && !group_name.eq_ignore_ascii_case("Root") {
            let entry = folder_by_name.entry(group_name.clone()).or_insert_with(|| {
                let id = format!("folder-{}", uuid::Uuid::new_v4());
                folders.push(Folder {
                    id: id.clone(),
                    name: group_name.clone(),
                });
                id
            });
            Some(entry.clone())
        } else {
            None
        };

        let title = {
            let t = get(i_title);
            if t.is_empty() {
                "Imported KeePass Entry".to_string()
            } else {
                t
            }
        };
        let url = get(i_url);
        let totp = get(i_totp);

        items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            favorite: false,
            folder_id,
            tags: vec!["imported".to_string()],
            data: ItemData::Login(LoginData {
                username: get(i_user),
                password: get_raw(i_pass),
                urls: if url.is_empty() { vec![] } else { vec![url] },
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes: get_raw(i_notes),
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
            updated_at: now.clone(),
            deleted_at: None,
        });
    }

    Ok(ImportResult { folders, items })
}

// --- Google Chrome & Microsoft Edge CSV Importer (RFC 4180 + Duplicate Preview) ---

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateMode {
    Skip,
    KeepBoth,
    Overwrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeCsvSkippedRow {
    pub line_number: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeCsvDuplicateInfo {
    pub line_number: usize,
    pub title: String,
    pub host: String,
    pub username: String,
    pub existing_item_id: String,
    pub existing_title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeCsvPreview {
    pub total_rows: usize,
    pub valid_rows: usize,
    pub new_rows: usize,
    pub duplicates: Vec<ChromeCsvDuplicateInfo>,
    pub skipped: Vec<ChromeCsvSkippedRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenericImportResult {
    pub imported_count: usize,
    pub source_filename: String,
    pub source_path: String,
    pub shred_requested: bool,
    pub csv_deleted: bool,
    pub delete_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeCsvCommitResult {
    pub imported_new: usize,
    pub overwritten: usize,
    pub skipped_duplicates: usize,
    pub skipped_malformed: usize,
    pub source_filename: String,
    pub source_path: String,
    pub shred_requested: bool,
    pub csv_deleted: bool,
    pub delete_error: Option<String>,
}

struct ParsedChromeRow {
    line_number: usize,
    title: String,
    url: String,
    host: String,
    username: String,
    password: Zeroizing<String>,
    note: String,
}

fn normalized_login_key(url: &str, username: &str) -> Option<(String, String)> {
    let host = extract_url_host(url)?;
    let user = username.trim().to_ascii_lowercase();
    if user.is_empty() {
        return None;
    }
    Some((host, user))
}

fn parse_chrome_edge_rows(
    raw: &str,
) -> Result<(Vec<ParsedChromeRow>, Vec<ChromeCsvSkippedRow>), ImportExportError> {
    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(cleaned.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| ImportExportError::ParseFailed(format!("Invalid CSV header: {}", e)))?
        .clone();

    let idx = |names: &[&str]| {
        headers.iter().position(|h| {
            let h = h.trim();
            names.iter().any(|n| h.eq_ignore_ascii_case(n))
        })
    };

    let i_name = idx(&["name", "title"]);
    let i_url = idx(&["url", "origin_url", "website"]);
    let i_user = idx(&["username", "login"]);
    let i_pass = idx(&["password"]);
    let i_note = idx(&["note", "notes"]);

    if i_url.is_none() && i_user.is_none() && i_pass.is_none() {
        return Err(ImportExportError::ParseFailed(
            "Unrecognized Chrome/Edge CSV columns (expected name,url,username,password,note)".into(),
        ));
    }

    let mut rows = Vec::new();
    let mut skipped = Vec::new();

    for (record_idx, rec_res) in rdr.records().enumerate() {
        let rec = match rec_res {
            Ok(r) => r,
            Err(e) => {
                let line_number = e
                    .position()
                    .map(|p| p.line() as usize)
                    .unwrap_or(record_idx + 2);
                skipped.push(ChromeCsvSkippedRow {
                    line_number,
                    reason: "Malformed CSV row syntax".to_string(),
                });
                continue;
            }
        };
        let line_number = rec
            .position()
            .map(|p| p.line() as usize)
            .unwrap_or(record_idx + 2);

        let get = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
        };

        let name = get(i_name);
        let url = get(i_url);
        let username = get(i_user);
        let password = Zeroizing::new(i_pass.and_then(|i| rec.get(i)).unwrap_or("").to_string());
        let note = get(i_note);

        if name.is_empty() && url.is_empty() && username.is_empty() && password.is_empty() {
            skipped.push(ChromeCsvSkippedRow {
                line_number,
                reason: "Empty row".to_string(),
            });
            continue;
        }
        if password.is_empty() && username.is_empty() {
            skipped.push(ChromeCsvSkippedRow {
                line_number,
                reason: "Missing both username and password".to_string(),
            });
            continue;
        }

        let host = extract_url_host(&url).unwrap_or_default();
        let title = if !name.is_empty() {
            name
        } else if !host.is_empty() {
            host.clone()
        } else {
            "Imported Chrome/Edge Login".to_string()
        };

        rows.push(ParsedChromeRow {
            line_number,
            title,
            url,
            host,
            username,
            password,
            note,
        });
    }

    Ok((rows, skipped))
}

fn build_existing_login_index(
    existing_items: &[VaultItem],
) -> HashMap<(String, String), (String, String)> {
    let mut map = HashMap::new();
    for item in existing_items {
        if item.deleted_at.is_some() {
            continue;
        }
        if let ItemData::Login(ref l) = item.data {
            for u in &l.urls {
                if let Some(key) = normalized_login_key(u, &l.username) {
                    map.entry(key)
                        .or_insert_with(|| (item.id.clone(), item.title.clone()));
                }
            }
        }
    }
    map
}

pub fn preview_chrome_edge_csv(
    raw: &str,
    existing_items: &[VaultItem],
) -> Result<ChromeCsvPreview, ImportExportError> {
    let (rows, skipped) = parse_chrome_edge_rows(raw)?;
    let mut existing_index = build_existing_login_index(existing_items);

    let mut duplicates = Vec::new();
    let mut new_rows = 0usize;

    for row in &rows {
        let key_opt = normalized_login_key(&row.url, &row.username);
        let dup = key_opt.as_ref().and_then(|k| existing_index.get(k));
        if let Some((existing_id, existing_title)) = dup {
            duplicates.push(ChromeCsvDuplicateInfo {
                line_number: row.line_number,
                title: row.title.clone(),
                host: row.host.clone(),
                username: row.username.clone(),
                existing_item_id: existing_id.clone(),
                existing_title: existing_title.clone(),
            });
        } else {
            new_rows += 1;
            if let Some(k) = key_opt {
                existing_index.insert(
                    k,
                    (
                        format!("csv-line-{}", row.line_number),
                        format!("{} (earlier CSV row #{})", row.title, row.line_number),
                    ),
                );
            }
        }
    }

    Ok(ChromeCsvPreview {
        total_rows: rows.len() + skipped.len(),
        valid_rows: rows.len(),
        new_rows,
        duplicates,
        skipped,
    })
}

pub fn commit_chrome_edge_csv(
    raw: &str,
    existing_items: &mut Vec<VaultItem>,
    folders: &mut Vec<Folder>,
    duplicate_mode: DuplicateMode,
    target_folder_name: Option<String>,
) -> Result<ChromeCsvCommitResult, ImportExportError> {
    let (rows, skipped) = parse_chrome_edge_rows(raw)?;
    let mut existing_index = build_existing_login_index(existing_items);

    let clean_folder_name = target_folder_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut resolved_folder_id: Option<String> = None;

    let now = Utc::now().to_rfc3339();
    let mut imported_new = 0usize;
    let mut overwritten = 0usize;
    let mut skipped_duplicates = 0usize;

    for row in rows {
        let key_opt = normalized_login_key(&row.url, &row.username);
        let dup_id = key_opt
            .as_ref()
            .and_then(|k| existing_index.get(k))
            .map(|(id, _)| id.clone());

        if let Some(existing_id) = dup_id {
            match duplicate_mode {
                DuplicateMode::Skip => {
                    skipped_duplicates += 1;
                    continue;
                }
                DuplicateMode::Overwrite => {
                    if let Some(target) = existing_items.iter_mut().find(|i| i.id == existing_id) {
                        // Never overwrite Master-Password-protected items silently during CSV import
                        if target.reprompt {
                            skipped_duplicates += 1;
                            continue;
                        }
                        if let ItemData::Login(ref mut l) = target.data {
                            if l.password != *row.password {
                                if !l.password.is_empty() {
                                    let prev_pw = l.password.clone();
                                    let prev_ts = if l.password_updated_at.is_empty() {
                                        target.updated_at.clone()
                                    } else {
                                        l.password_updated_at.clone()
                                    };
                                    l.password_history.insert(
                                        0,
                                        PasswordHistoryEntry {
                                            password: prev_pw,
                                            changed_at: prev_ts,
                                        },
                                    );
                                    l.password_history.truncate(MAX_PASSWORD_HISTORY_ENTRIES);
                                }
                                l.password = (*row.password).clone();
                                l.password_updated_at = now.clone();
                            }
                            if !row.note.is_empty() && !l.notes.contains(&row.note) {
                                if l.notes.trim().is_empty() {
                                    l.notes = row.note;
                                } else {
                                    l.notes = format!("{}\n\n{}", l.notes.trim_end(), row.note);
                                }
                            }
                            if !row.url.is_empty()
                                && !l.urls.iter().any(|u| u.eq_ignore_ascii_case(&row.url))
                            {
                                l.urls.push(row.url);
                            }
                        }
                        target.updated_at = now.clone();
                        overwritten += 1;
                        continue;
                    }
                }
                DuplicateMode::KeepBoth => {}
            }
        }

        // Lazily create/resolve target folder only when at least one new item is inserted
        if resolved_folder_id.is_none() {
            if let Some(ref fname) = clean_folder_name {
                let fid = if let Some(existing) = folders
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(fname))
                {
                    existing.id.clone()
                } else {
                    let id = format!("folder-{}", uuid::Uuid::new_v4());
                    folders.push(Folder {
                        id: id.clone(),
                        name: fname.clone(),
                    });
                    id
                };
                resolved_folder_id = Some(fid);
            }
        }

        let new_id = uuid::Uuid::new_v4().to_string();
        if let Some(k) = key_opt {
            existing_index
                .entry(k)
                .or_insert_with(|| (new_id.clone(), row.title.clone()));
        }

        existing_items.push(VaultItem {
            id: new_id,
            title: row.title,
            favorite: false,
            folder_id: resolved_folder_id.clone(),
            tags: vec!["imported".to_string(), "chrome-edge".to_string()],
            data: ItemData::Login(LoginData {
                username: row.username,
                password: (*row.password).clone(),
                urls: if row.url.is_empty() {
                    vec![]
                } else {
                    vec![row.url]
                },
                totp_secret: None,
                notes: row.note,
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
            updated_at: now.clone(),
            deleted_at: None,
        });
        imported_new += 1;
    }

    Ok(ChromeCsvCommitResult {
        imported_new,
        overwritten,
        skipped_duplicates,
        skipped_malformed: skipped.len(),
        source_filename: String::new(),
        source_path: String::new(),
        shred_requested: false,
        csv_deleted: false,
        delete_error: None,
    })
}

/// Permanently overwrites, truncates, renames, and deletes a plaintext `.csv` file
/// (bypassing the Windows Recycle Bin).
///
/// Strict safety checks:
/// - Rejects directories, symlinks, and non-regular files via `symlink_metadata`.
/// - Rejects any path without a `.csv` extension (case-insensitive).
/// - Clears the Windows `READONLY` attribute if set.
/// - Overwrites the exact byte length once with `OsRng` random bytes, calls `sync_all()`,
///   truncates to 0 bytes, closes the handle, renames to a random sibling filename,
///   and removes it permanently via `fs::remove_file`.
pub fn secure_delete_file(path: &Path) -> Result<(), ImportExportError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ImportExportError::SecureDeleteRejected("CSV file no longer exists on disk".into())
        } else {
            ImportExportError::Io(e)
        }
    })?;

    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(ImportExportError::SecureDeleteRejected(
            "Refusing to shred a symbolic link".into(),
        ));
    }
    if !ft.is_file() {
        return Err(ImportExportError::SecureDeleteRejected(
            "Target path is not a regular file".into(),
        ));
    }

    let is_csv = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("csv"))
        .unwrap_or(false);
    if !is_csv {
        return Err(ImportExportError::SecureDeleteRejected(
            "Refusing to shred non-.csv file".into(),
        ));
    }

    // Clear Windows READONLY attribute if present so the file can be overwritten and removed.
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }

    let file_len = meta.len();
    {
        #[cfg(windows)]
        let mut file = {
            use std::os::windows::fs::OpenOptionsExt;
            use std::os::windows::io::AsRawHandle;
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::Storage::FileSystem::{
                GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
            };

            // Open without following reparse points and with exclusive share_mode(0) to prevent TOCTOU
            // symlink swaps and sharing violations after overwrite.
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(path)?;

            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            let ok = unsafe {
                GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info).is_ok()
            };
            if !ok
                || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
                || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
            {
                return Err(ImportExportError::SecureDeleteRejected(
                    "Refusing to shred a symlink, junction, or non-regular file".into(),
                ));
            }
            f
        };
        #[cfg(not(windows))]
        let mut file = OpenOptions::new().write(true).open(path)?;

        let actual_len = file.metadata()?.len().max(file_len);
        file.seek(SeekFrom::Start(0))?;

        let mut remaining = actual_len;
        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        while remaining > 0 {
            let chunk_len = remaining.min(buf.len() as u64) as usize;
            OsRng.fill_bytes(&mut buf[..chunk_len]);
            file.write_all(&buf[..chunk_len])?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()?;
        file.set_len(0)?;
        file.sync_all()?;
    } // file handle dropped & closed here before rename/remove on Windows

    // Rename in the same directory to obscure the original filename in directory metadata, then unlink.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let random_name = format!(".ivshred_{}.tmp", uuid::Uuid::new_v4().simple());
    let temp_path = parent.join(random_name);
    if fs::rename(path, &temp_path).is_ok() {
        let mut last_err = None;
        for attempt in 0..5 {
            match fs::remove_file(&temp_path) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
            }
        }
        if let Some(e) = last_err {
            return Err(ImportExportError::Io(e));
        }
    } else {
        fs::remove_file(path)?;
    }

    Ok(())
}

// --- Encrypted Backup & Password-Protected JSON Export / Import ---

#[derive(Debug, Serialize, Deserialize)]
pub struct PasswordProtectedExportEnvelope {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub kdf_params: KdfParams,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Serialize)]
struct ExportEnvelopeAad<'a> {
    format: &'a str,
    version: u32,
    exported_at: &'a str,
    kdf_params: &'a KdfParams,
}

#[derive(Debug, Serialize)]
struct ExportPlainPayloadRef<'a> {
    format: &'static str,
    exported_at: &'a str,
    folders: &'a [Folder],
    items: &'a [VaultItem],
}

#[derive(Debug, Deserialize)]
struct ExportPlainPayloadOwned {
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    items: Vec<VaultItem>,
}

/// Copies the existing encrypted `.vault` file atomically to `dest_path`.
pub fn export_encrypted_vault_backup(
    source_vault_path: &Path,
    dest_path: &Path,
) -> Result<(), ImportExportError> {
    let bytes = fs::read(source_vault_path)?;
    ensure_parent_dir(dest_path)?;
    let tmp = unique_sibling_tmp(dest_path, "vaultexp");
    let write_res = (|| -> Result<(), std::io::Error> {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, dest_path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ImportExportError::Io(e));
    }
    Ok(())
}

/// Exports vault items/folders into a password-protected AES-256-GCM + Argon2id encrypted JSON file.
pub fn export_password_protected_json(
    payload: &VaultPayload,
    export_password: Zeroizing<String>,
    dest_path: &Path,
) -> Result<(), ImportExportError> {
    if export_password.chars().count() < 12 {
        return Err(ImportExportError::WeakExportPassword);
    }

    let kdf_params = KdfParams::new_default();
    let export_key = derive_master_key(export_password.as_bytes(), &kdf_params, None)
        .map_err(|_| ImportExportError::EncryptionFailed)?;

    let exported_at = Utc::now().to_rfc3339();
    let export_data = ExportPlainPayloadRef {
        format: "keyanvil-payload-v1",
        exported_at: &exported_at,
        folders: &payload.folders,
        items: &payload.items,
    };
    // Serialize directly from borrowed struct into a Zeroizing buffer (no unzeroized serde_json::Value)
    let plain = Zeroizing::new(
        serde_json::to_vec_pretty(&export_data)
            .map_err(|_| ImportExportError::EncryptionFailed)?,
    );

    let format = "KEYANVIL-ENCRYPTED-EXPORT";
    let version = 2u32;
    let aad_struct = ExportEnvelopeAad {
        format,
        version,
        exported_at: &exported_at,
        kdf_params: &kdf_params,
    };
    let aad = serde_json::to_vec(&aad_struct).map_err(|_| ImportExportError::EncryptionFailed)?;
    let (nonce, ct) =
        encrypt_aead(&export_key, &plain, &aad).map_err(|_| ImportExportError::EncryptionFailed)?;

    let envelope = PasswordProtectedExportEnvelope {
        format: format.to_string(),
        version,
        exported_at,
        kdf_params,
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
    };

    let bytes =
        serde_json::to_vec_pretty(&envelope).map_err(|_| ImportExportError::EncryptionFailed)?;
    ensure_parent_dir(dest_path)?;
    let tmp = unique_sibling_tmp(dest_path, "jsonexp");
    let write_res = (|| -> Result<(), std::io::Error> {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, dest_path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ImportExportError::Io(e));
    }
    Ok(())
}

/// Decrypts and imports a `KEYANVIL-ENCRYPTED-EXPORT` (or legacy `IRONVAULT-ENCRYPTED-EXPORT`) JSON file (v1 or v2) produced by
/// `export_password_protected_json`.
pub fn parse_password_protected_json(
    raw: &str,
    export_password: Zeroizing<String>,
) -> Result<ImportResult, ImportExportError> {
    let envelope: PasswordProtectedExportEnvelope = serde_json::from_str(raw).map_err(|e| {
        ImportExportError::ParseFailed(format!("Invalid KeyAnvil encrypted export: {}", e))
    })?;
    if envelope.format != "KEYANVIL-ENCRYPTED-EXPORT"
        && envelope.format != "IRONVAULT-ENCRYPTED-EXPORT"
    {
        return Err(ImportExportError::ParseFailed(
            "Unrecognized encrypted export format".to_string(),
        ));
    }
    validate_kdf_params(&envelope.kdf_params).map_err(|_| {
        ImportExportError::ParseFailed("Invalid KDF parameters in encrypted export".to_string())
    })?;
    let nonce_vec = B64
        .decode(envelope.nonce_b64.as_bytes())
        .map_err(|_| ImportExportError::ParseFailed("Invalid nonce in encrypted export".into()))?;
    if nonce_vec.len() != NONCE_LEN {
        return Err(ImportExportError::ParseFailed(
            "Invalid nonce length in encrypted export".into(),
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_vec);
    let ct = B64.decode(envelope.ciphertext_b64.as_bytes()).map_err(|_| {
        ImportExportError::ParseFailed("Invalid ciphertext in encrypted export".into())
    })?;

    let export_key = derive_master_key(export_password.as_bytes(), &envelope.kdf_params, None)
        .map_err(|_| ImportExportError::EncryptionFailed)?;

    let aad = match envelope.version {
        1 => serde_json::to_vec(&envelope.kdf_params)
            .map_err(|_| ImportExportError::EncryptionFailed)?,
        2 => serde_json::to_vec(&ExportEnvelopeAad {
            format: &envelope.format,
            version: envelope.version,
            exported_at: &envelope.exported_at,
            kdf_params: &envelope.kdf_params,
        })
        .map_err(|_| ImportExportError::EncryptionFailed)?,
        v => {
            return Err(ImportExportError::ParseFailed(format!(
                "Unsupported encrypted export version {}",
                v
            )))
        }
    };

    let plain = decrypt_aead(&export_key, &nonce, &ct, &aad).map_err(|_| {
        ImportExportError::ParseFailed(
            "Incorrect export password or corrupted encrypted export file".to_string(),
        )
    })?;
    let owned: ExportPlainPayloadOwned = serde_json::from_slice(&plain).map_err(|e| {
        ImportExportError::ParseFailed(format!("Corrupted export payload: {}", e))
    })?;

    // Assign fresh IDs to avoid colliding with existing items/folders on import
    let mut folder_remap: HashMap<String, String> = HashMap::new();
    let mut folders = Vec::with_capacity(owned.folders.len());
    for f in owned.folders {
        let new_id = format!("folder-{}", uuid::Uuid::new_v4());
        folder_remap.insert(f.id, new_id.clone());
        folders.push(Folder {
            id: new_id,
            name: f.name,
        });
    }
    let mut items = Vec::with_capacity(owned.items.len());
    for mut item in owned.items {
        item.id = uuid::Uuid::new_v4().to_string();
        item.folder_id = item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_remap.get(fid).cloned());
        // Attachments are blob-referenced and not embedded in JSON export
        item.attachments.clear();
        items.push(item);
    }

    Ok(ImportResult { folders, items })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bitwarden_json_and_csv_and_keepass_csv() {
        let bw_json = r#"{
            "folders": [{"id": "f1", "name": "Work"}],
            "items": [{
                "type": 1,
                "name": "GitLab",
                "folderId": "f1",
                "favorite": true,
                "login": {
                    "username": "dev@local",
                    "password": "Strong!Password99",
                    "uris": [{"uri": "https://gitlab.local"}],
                    "totp": "JBSWY3DPEHPK3PXP"
                }
            }]
        }"#;
        let res = parse_bitwarden_json(bw_json).unwrap();
        assert_eq!(res.folders.len(), 1);
        assert_eq!(res.items.len(), 1);
        assert_eq!(res.items[0].title, "GitLab");

        let bw_csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nPersonal,1,login,Email,hi,,0,https://mail.local,me@local,Pass123!Long,JBSWY3DPEHPK3PXP\n";
        let res_csv = parse_bitwarden_csv(bw_csv).unwrap();
        assert_eq!(res_csv.items.len(), 1);
        assert_eq!(res_csv.folders.len(), 1);

        let kp_csv = "Group,Title,Username,Password,URL,Notes,TOTP\nFinance,Bank,alice,BankPass!999,https://bank.local,main,\n";
        let res_kp = parse_keepass_csv(kp_csv).unwrap();
        assert_eq!(res_kp.items.len(), 1);
        assert_eq!(res_kp.items[0].title, "Bank");
    }

    #[test]
    fn test_chrome_edge_csv_preview_multiline_notes_and_duplicate_modes() {
        let now = Utc::now().to_rfc3339();
        let mut existing = vec![VaultItem {
            id: "existing-gh".to_string(),
            title: "GitHub".to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "aneeq@example.com".to_string(),
                password: "OldPassword!123".to_string(),
                urls: vec!["https://www.github.com/login".to_string()],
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
        }];

        let csv_data = concat!(
            "name,url,username,password,note\n",
            "GitHub,https://github.com/session,aneeq@example.com,NewPassword!999,\"line 1, with comma\nline 2 note\"\n",
            "Reddit,https://reddit.com,devuser,RedditPass!456,\n",
            ",,,\n"
        );

        let preview = preview_chrome_edge_csv(csv_data, &existing).unwrap();
        assert_eq!(preview.total_rows, 3);
        assert_eq!(preview.valid_rows, 2);
        assert_eq!(preview.new_rows, 1);
        assert_eq!(preview.duplicates.len(), 1);
        assert_eq!(preview.duplicates[0].existing_item_id, "existing-gh");
        assert_eq!(preview.skipped.len(), 1);

        let mut items_skip = existing.clone();
        let mut folders_skip = vec![];
        let r_skip = commit_chrome_edge_csv(
            csv_data,
            &mut items_skip,
            &mut folders_skip,
            DuplicateMode::Skip,
            Some("Imported from Chrome/Edge".to_string()),
        )
        .unwrap();
        assert_eq!(r_skip.imported_new, 1);
        assert_eq!(r_skip.skipped_duplicates, 1);
        assert_eq!(items_skip.len(), 2);
        assert_eq!(folders_skip.len(), 1);

        let mut folders_ow = vec![];
        let r_ow = commit_chrome_edge_csv(
            csv_data,
            &mut existing,
            &mut folders_ow,
            DuplicateMode::Overwrite,
            None,
        )
        .unwrap();
        assert_eq!(r_ow.imported_new, 1);
        assert_eq!(r_ow.overwritten, 1);
        if let ItemData::Login(ref l) = existing[0].data {
            assert_eq!(l.password, "NewPassword!999");
            assert!(l.notes.contains("line 2 note"));
        } else {
            panic!("expected login");
        }
    }

    #[test]
    fn test_secure_delete_file_rejects_directory_and_non_csv() {
        let dir = std::env::temp_dir().join(format!(
            "keyanvil_shred_guard_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Directory must be rejected
        let dir_res = secure_delete_file(&dir);
        assert!(matches!(
            dir_res,
            Err(ImportExportError::SecureDeleteRejected(_))
        ));
        assert!(dir.exists());

        // 2. Non-.csv file must be rejected and remain completely intact
        let txt_path = dir.join("important_notes.txt");
        fs::write(&txt_path, b"do not delete me").unwrap();
        let txt_res = secure_delete_file(&txt_path);
        assert!(matches!(
            txt_res,
            Err(ImportExportError::SecureDeleteRejected(_))
        ));
        assert_eq!(fs::read(&txt_path).unwrap(), b"do not delete me");

        // 3. .json file must also be rejected
        let json_path = dir.join("export.json");
        fs::write(&json_path, b"{}").unwrap();
        assert!(matches!(
            secure_delete_file(&json_path),
            Err(ImportExportError::SecureDeleteRejected(_))
        ));
        assert!(json_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
