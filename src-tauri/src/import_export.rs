use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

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
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        });
    }

    Ok(ImportResult { folders, items })
}

// --- Bitwarden CSV Import ---

pub fn parse_bitwarden_csv(raw: &str) -> Result<ImportResult, ImportExportError> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(raw.as_bytes());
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
            })
        };

        items.push(VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title,
            favorite,
            folder_id,
            tags: vec!["imported".to_string()],
            data,
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        });
    }

    Ok(ImportResult { folders, items })
}

// --- KeePass / KeePassXC CSV Import ---

pub fn parse_keepass_csv(raw: &str) -> Result<ImportResult, ImportExportError> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(raw.as_bytes());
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
            }),
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        });
    }

    Ok(ImportResult { folders, items })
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
}
