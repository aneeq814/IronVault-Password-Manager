use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::autotype::extract_url_host;
use crate::crypto::{derive_master_key, encrypt_aead, KdfParams};
use crate::vault::{
    CardData, CustomField, CustomFieldType, Folder, ItemData, LoginData, SecureNoteData, VaultItem,
    VaultPayload,
};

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
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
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
    folder_id: Option<String>,
    login: Option<BwLogin>,
    card: Option<BwCard>,
    #[serde(default)]
    fields: Vec<BwField>,
}

#[derive(Debug, Deserialize)]
struct BwLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default)]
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
struct BwField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    field_type: Option<u8>,
}

pub fn parse_bitwarden_json(raw: &str) -> Result<ImportResult, ImportExportError> {
    let parsed: BwExportJson = serde_json::from_str(raw)
        .map_err(|e| ImportExportError::ParseFailed(format!("Invalid Bitwarden JSON: {}", e)))?;

    let now = Utc::now().to_rfc3339();
    let mut folder_map: HashMap<String, String> = HashMap::new();
    let mut folders = Vec::new();

    for f in parsed.folders {
        let new_id = format!("folder-{}", uuid::Uuid::new_v4());
        folder_map.insert(f.id, new_id.clone());
        folders.push(Folder {
            id: new_id,
            name: f.name,
        });
    }

    let mut items = Vec::new();
    for item in parsed.items {
        let title = item
            .name
            .unwrap_or_else(|| "Untitled Imported Item".to_string());
        let folder_id = item
            .folder_id
            .and_then(|fid| folder_map.get(&fid).cloned());
        let favorite = item.favorite.unwrap_or(false);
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
                    password_history: vec![],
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
            _ => ItemData::SecureNote(SecureNoteData { content: notes }),
        };

        items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            favorite,
            folder_id,
            tags: vec!["imported".to_string()],
            data,
            reprompt: false,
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
        let get = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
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
        let item_type = get(i_type).to_ascii_lowercase();
        let notes = get(i_notes);

        let data = if item_type == "note" {
            ItemData::SecureNote(SecureNoteData { content: notes })
        } else {
            let urls: Vec<String> = get(i_uri)
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let totp = get(i_totp);
            ItemData::Login(LoginData {
                username: get(i_user),
                password: get(i_pass),
                urls,
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes,
                custom_fields: vec![],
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
            reprompt: false,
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
        let get = |pos: Option<usize>| -> String {
            pos.and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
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
                password: get(i_pass),
                urls: if url.is_empty() { vec![] } else { vec![url] },
                totp_secret: if totp.is_empty() { None } else { Some(totp) },
                notes: get(i_notes),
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
        let line_number = record_idx + 2;
        let rec = match rec_res {
            Ok(r) => r,
            Err(_) => {
                skipped.push(ChromeCsvSkippedRow {
                    line_number,
                    reason: "Malformed CSV row syntax".to_string(),
                });
                continue;
            }
        };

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
    let existing_index = build_existing_login_index(existing_items);

    let mut duplicates = Vec::new();
    let mut new_rows = 0usize;

    for row in &rows {
        let dup = normalized_login_key(&row.url, &row.username)
            .and_then(|k| existing_index.get(&k));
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
    let existing_index = build_existing_login_index(existing_items);

    let folder_id = target_folder_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|fname| {
            if let Some(existing) = folders
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(&fname))
            {
                existing.id.clone()
            } else {
                let id = format!("folder-{}", uuid::Uuid::new_v4());
                folders.push(Folder {
                    id: id.clone(),
                    name: fname,
                });
                id
            }
        });

    let now = Utc::now().to_rfc3339();
    let mut imported_new = 0usize;
    let mut overwritten = 0usize;
    let mut skipped_duplicates = 0usize;

    for row in rows {
        let dup_id = normalized_login_key(&row.url, &row.username)
            .and_then(|k| existing_index.get(&k))
            .map(|(id, _)| id.clone());

        if let Some(existing_id) = dup_id {
            match duplicate_mode {
                DuplicateMode::Skip => {
                    skipped_duplicates += 1;
                    continue;
                }
                DuplicateMode::Overwrite => {
                    if let Some(target) = existing_items.iter_mut().find(|i| i.id == existing_id) {
                        if let ItemData::Login(ref mut l) = target.data {
                            l.password = (*row.password).clone();
                            l.password_updated_at = now.clone();
                            if !row.note.is_empty() {
                                l.notes = row.note;
                            }
                            if !row.url.is_empty() && !l.urls.iter().any(|u| u == &row.url) {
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

        existing_items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title: row.title,
            favorite: false,
            folder_id: folder_id.clone(),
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
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }

    let file_len = meta.len();
    {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(0))?;

        let mut remaining = file_len;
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
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let random_name = format!(".ivshred_{}.tmp", uuid::Uuid::new_v4().simple());
    let temp_path = parent.join(random_name);
    fs::rename(path, &temp_path)?;
    fs::remove_file(&temp_path)?;

    Ok(())
}

// --- Encrypted Backup & Password-Protected JSON Export ---

#[derive(Debug, Serialize, Deserialize)]
pub struct PasswordProtectedExportEnvelope {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub kdf_params: KdfParams,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Copies the existing encrypted `.vault` file atomically to `dest_path`.
pub fn export_encrypted_vault_backup(
    source_vault_path: &Path,
    dest_path: &Path,
) -> Result<(), ImportExportError> {
    let bytes = fs::read(source_vault_path)?;
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest_path.with_extension("vault.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest_path)?;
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

    let export_data = serde_json::json!({
        "format": "ironvault-payload-v1",
        "exported_at": Utc::now().to_rfc3339(),
        "folders": payload.folders,
        "items": payload.items,
    });
    let plain = Zeroizing::new(
        serde_json::to_vec_pretty(&export_data)
            .map_err(|_| ImportExportError::EncryptionFailed)?,
    );

    let aad = serde_json::to_vec(&kdf_params).map_err(|_| ImportExportError::EncryptionFailed)?;
    let (nonce, ct) =
        encrypt_aead(&export_key, &plain, &aad).map_err(|_| ImportExportError::EncryptionFailed)?;

    let envelope = PasswordProtectedExportEnvelope {
        format: "IRONVAULT-ENCRYPTED-EXPORT".to_string(),
        version: 1,
        exported_at: Utc::now().to_rfc3339(),
        kdf_params,
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
    };

    let bytes =
        serde_json::to_vec_pretty(&envelope).map_err(|_| ImportExportError::EncryptionFailed)?;
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest_path.with_extension("json.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest_path)?;
    Ok(())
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
            "ironvault_shred_guard_{}",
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
