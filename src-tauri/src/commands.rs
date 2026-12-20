use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
use zeroize::Zeroizing;

use crate::audit::{run_vault_health_audit, VaultHealthReport};
use crate::auth::{
    KeyfileChangeAction, TotpSetupConfirmDto, TotpSetupInitDto, UnlockStepResult, VaultManager,
    VaultStatusDto,
};
use crate::crypto::generate_keyfile_bytes;
use crate::generator::{
    generate_passphrase, generate_password, GeneratedSecret, PassphraseGenOptions,
    PasswordGenOptions,
};
use crate::import_export::{
    export_encrypted_vault_backup, export_password_protected_json, parse_bitwarden_csv,
    parse_bitwarden_json, parse_keepass_csv,
};
use crate::media::{
    delete_media_blobs, detect_media_type, encrypt_bytes_to_variant, encrypt_file_to_blob,
    export_blob_to_file, MediaVariant, DEFAULT_MEDIA_CHUNK_SIZE,
};
use crate::totp::{compute_item_totp, TotpCodeInfo};
use crate::vault::{Folder, MediaItem, VaultItem, VaultSettings};
use crate::windows_sec::{
    clear_clipboard_if_owned, copy_secret_to_clipboard, set_window_screen_shield,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};

pub struct AppState {
    pub vault: Arc<Mutex<VaultManager>>,
}

pub fn lock_vault_and_notify(app: &AppHandle, state: &Arc<Mutex<VaultManager>>, reason: &str) {
    let was_active = {
        let mut mgr = state.lock().unwrap_or_else(|e| e.into_inner());
        let active = !matches!(mgr.state, crate::auth::VaultState::Locked);
        mgr.lock();
        active
    };
    clear_clipboard_if_owned();
    if was_active {
        let _ = app.emit("vault-locked", reason);
    }
}

pub fn apply_window_screen_shield(app: &AppHandle, enabled: bool) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("main") {
        #[cfg(windows)]
        {
            let hwnd = window
                .hwnd()
                .map_err(|e| format!("Failed to read window handle: {}", e))?;
            set_window_screen_shield(hwnd.0 as isize, enabled).map_err(|e| e.to_string())?;
        }
        #[cfg(not(windows))]
        {
            let _ = (window, enabled);
        }
    }
    Ok(())
}

pub fn summon_main_window_for_search(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = app.emit("summon-search", ());
    }
}

pub fn register_global_hotkey(app: &AppHandle, hotkey_str: &str) -> Result<(), String> {
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();

    let trimmed = hotkey_str.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let normalized = trimmed
        .replace("Ctrl+", "Control+")
        .replace("ctrl+", "Control+");
    let shortcut: Shortcut = normalized
        .parse()
        .map_err(|_| format!("Invalid global hotkey: {}", hotkey_str))?;

    let app_clone = app.clone();
    gs.on_shortcut(shortcut, move |_app, _shortcut, event| {
        if event.state == ShortcutState::Pressed {
            summon_main_window_for_search(&app_clone);
        }
    })
    .map_err(|e| format!("Failed to register global hotkey '{}': {}", hotkey_str, e))?;

    Ok(())
}

// --- Vault Lifecycle & Authentication Commands ---

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> Result<VaultStatusDto, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    Ok(mgr.status())
}

#[tauri::command]
pub fn set_vault_path(
    state: State<'_, AppState>,
    path: String,
) -> Result<VaultStatusDto, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.set_vault_path(PathBuf::from(path), true)
        .map_err(|e| e.to_string())?;
    Ok(mgr.status())
}

#[tauri::command]
pub fn generate_keyfile(dest_path: String) -> Result<String, String> {
    let bytes = generate_keyfile_bytes();
    let path = PathBuf::from(&dest_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    f.write_all(&bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(dest_path)
}

#[tauri::command]
pub fn create_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> Result<VaultStatusDto, String> {
    let pw = Zeroizing::new(master_password);
    let kf_path = keyfile_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let status = {
        let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        mgr.create_vault(pw, kf_path.as_deref())
            .map_err(|e| e.to_string())?
    };
    if let Some(ref s) = status.settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkey(&app, &s.global_hotkey);
    }
    Ok(status)
}

#[tauri::command]
pub fn unlock_with_password(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> Result<UnlockStepResult, String> {
    let pw = Zeroizing::new(master_password);
    let kf_path = keyfile_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let (res, settings) = {
        let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        let res = mgr
            .unlock_with_password(pw, kf_path.as_deref())
            .map_err(|e| e.to_string())?;
        let settings = mgr.get_settings().ok();
        (res, settings)
    };
    if let Some(s) = settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkey(&app, &s.global_hotkey);
    }
    Ok(res)
}

#[tauri::command]
pub fn verify_unlock_totp(
    app: AppHandle,
    state: State<'_, AppState>,
    code: String,
) -> Result<UnlockStepResult, String> {
    let code_z = Zeroizing::new(code);
    let (res, settings) = {
        let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        let res = mgr
            .verify_unlock_totp(&code_z)
            .map_err(|e| e.to_string())?;
        let settings = mgr.get_settings().ok();
        (res, settings)
    };
    if let Some(s) = settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkey(&app, &s.global_hotkey);
    }
    Ok(res)
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    lock_vault_and_notify(&app, &state.vault, "manual");
    Ok(())
}

// --- Google Authenticator 2FA Setup & Management ---

#[tauri::command]
pub fn begin_totp_setup(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<TotpSetupInitDto, String> {
    let pw = Zeroizing::new(master_password);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.begin_totp_setup(pw).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn confirm_totp_setup(
    state: State<'_, AppState>,
    code: String,
) -> Result<TotpSetupConfirmDto, String> {
    let code_z = Zeroizing::new(code);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.confirm_totp_setup(&code_z).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn cancel_totp_setup(state: State<'_, AppState>) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.cancel_totp_setup().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn disable_totp(
    state: State<'_, AppState>,
    master_password: String,
    code: String,
) -> Result<(), String> {
    let pw = Zeroizing::new(master_password);
    let code_z = Zeroizing::new(code);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.disable_totp(pw, &code_z).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn regenerate_recovery_codes(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<Vec<String>, String> {
    let pw = Zeroizing::new(master_password);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.regenerate_recovery_codes(pw)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn change_master_password(
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
    keyfile_mode: String, // "keep" | "remove" | "set"
    keyfile_path: Option<String>,
) -> Result<(), String> {
    let cur = Zeroizing::new(current_password);
    let next = Zeroizing::new(new_password);
    let action = match keyfile_mode.as_str() {
        "remove" => KeyfileChangeAction::Remove,
        "set" => {
            let p = keyfile_path
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Select a keyfile path".to_string())?;
            KeyfileChangeAction::SetFromPath(PathBuf::from(p))
        }
        _ => KeyfileChangeAction::KeepExisting,
    };
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.change_master_password(cur, next, action)
        .map_err(|e| e.to_string())
}

// --- Vault Items & Folders ---

#[tauri::command]
pub fn get_items(state: State<'_, AppState>) -> Result<Vec<VaultItem>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_items().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_folders(state: State<'_, AppState>) -> Result<Vec<Folder>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_folders().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn upsert_item(state: State<'_, AppState>, item: VaultItem) -> Result<VaultItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.upsert_item(item).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn toggle_favorite(state: State<'_, AppState>, id: String) -> Result<VaultItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.toggle_favorite(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn soft_delete_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.soft_delete_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn restore_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.restore_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn purge_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.purge_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn empty_trash(state: State<'_, AppState>) -> Result<usize, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.empty_trash().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn create_folder(state: State<'_, AppState>, name: String) -> Result<Folder, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.create_folder(name).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn rename_folder(
    state: State<'_, AppState>,
    id: String,
    name: String,
) -> Result<Folder, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.rename_folder(&id, name).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_folder(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.delete_folder(&id).map_err(|e| e.to_string())
}

// --- Built-in Website TOTP, Generator, Health Audit ---

#[tauri::command]
pub fn get_item_totp(secret_or_uri: String) -> Result<TotpCodeInfo, String> {
    let s = Zeroizing::new(secret_or_uri);
    compute_item_totp(&s).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn generate_random_password(opts: PasswordGenOptions) -> Result<GeneratedSecret, String> {
    generate_password(&opts).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn generate_diceware_passphrase(
    opts: PassphraseGenOptions,
) -> Result<GeneratedSecret, String> {
    generate_passphrase(&opts).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn run_health_audit(state: State<'_, AppState>) -> Result<VaultHealthReport, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    let items = mgr.get_items().map_err(|e| e.to_string())?;
    Ok(run_vault_health_audit(&items))
}

// --- Settings, Clipboard, Native File Pickers, Import/Export ---

#[tauri::command]
pub fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: VaultSettings,
    master_password: Option<String>,
) -> Result<VaultSettings, String> {
    let pw = master_password.map(Zeroizing::new);
    let saved = {
        let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        mgr.update_settings(settings, pw)
            .map_err(|e| e.to_string())?
    };
    apply_window_screen_shield(&app, saved.screen_shield_enabled)?;
    let _ = register_global_hotkey(&app, &saved.global_hotkey);
    Ok(saved)
}

#[tauri::command]
pub fn copy_secret(state: State<'_, AppState>, secret: String) -> Result<u64, String> {
    let clear_secs = {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        mgr.get_settings()
            .map(|s| s.clipboard_clear_secs)
            .unwrap_or(20)
    };
    copy_secret_to_clipboard(Zeroizing::new(secret), clear_secs).map_err(|e| e.to_string())?;
    Ok(clear_secs)
}

#[tauri::command]
pub fn minimize_to_tray(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let should_lock = {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        mgr.get_settings()
            .map(|s| s.lock_on_minimize_to_tray)
            .unwrap_or(false)
    };
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    if should_lock {
        lock_vault_and_notify(&app, &state.vault, "minimize_to_tray");
    }
    Ok(())
}

#[tauri::command]
pub async fn pick_open_file(
    app: AppHandle,
    title: String,
    filter_name: Option<String>,
    extensions: Option<Vec<String>>,
) -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut builder = app.dialog().file().set_title(&title);
    if let (Some(name), Some(exts)) = (filter_name, extensions) {
        let ext_refs: Vec<&str> = exts.iter().map(|s| s.as_str()).collect();
        builder = builder.add_filter(&name, &ext_refs);
    }
    builder.pick_file(move |file_path| {
        let res = file_path.map(|fp| fp.to_string());
        let _ = tx.send(res);
    });
    rx.recv().map_err(|_| "File dialog cancelled".to_string())
}

#[tauri::command]
pub async fn pick_save_file(
    app: AppHandle,
    title: String,
    default_file_name: String,
    filter_name: Option<String>,
    extensions: Option<Vec<String>>,
) -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut builder = app
        .dialog()
        .file()
        .set_title(&title)
        .set_file_name(&default_file_name);
    if let (Some(name), Some(exts)) = (filter_name, extensions) {
        let ext_refs: Vec<&str> = exts.iter().map(|s| s.as_str()).collect();
        builder = builder.add_filter(&name, &ext_refs);
    }
    builder.save_file(move |file_path| {
        let res = file_path.map(|fp| fp.to_string());
        let _ = tx.send(res);
    });
    rx.recv().map_err(|_| "File dialog cancelled".to_string())
}

#[tauri::command]
pub fn import_from_file(
    state: State<'_, AppState>,
    format: String, // "bitwarden_json" | "bitwarden_csv" | "keepass_csv"
    file_path: String,
) -> Result<usize, String> {
    let raw = Zeroizing::new(fs::read_to_string(&file_path).map_err(|e| e.to_string())?);
    let parsed = match format.as_str() {
        "bitwarden_json" => parse_bitwarden_json(&raw),
        "bitwarden_csv" => parse_bitwarden_csv(&raw),
        "keepass_csv" => parse_keepass_csv(&raw),
        _ => return Err("Unsupported import format".to_string()),
    }
    .map_err(|e| e.to_string())?;

    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.import_items_and_folders(parsed.folders, parsed.items)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn export_vault_backup(
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    dest_path: String,
) -> Result<(), String> {
    let pw = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.verify_sensitive_action_with_totp(&pw, totp.as_deref().map(|s| s.as_str()))
        .map_err(|e| e.to_string())?;
    let src = mgr.vault_path.clone();
    export_encrypted_vault_backup(&src, &PathBuf::from(dest_path)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn export_protected_json(
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    export_password: String,
    dest_path: String,
) -> Result<(), String> {
    let pw = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);
    let exp_pw = Zeroizing::new(export_password);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.verify_sensitive_action_with_totp(&pw, totp.as_deref().map(|s| s.as_str()))
        .map_err(|e| e.to_string())?;
    let payload = mgr.get_payload_ref().map_err(|e| e.to_string())?;
    export_password_protected_json(payload, exp_pw, &PathBuf::from(dest_path))
        .map_err(|e| e.to_string())
}

// --- Encrypted Photos & Videos Vault Commands ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaImportSummary {
    pub imported: Vec<MediaItem>,
    pub failed: Vec<String>,
    pub originals_deleted: usize,
    pub delete_errors: Vec<String>,
}

#[tauri::command]
pub async fn pick_open_media_files(app: AppHandle) -> Result<Vec<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .set_title("Import Photos & Videos into IronVault")
        .add_filter(
            "Photos & Videos",
            &[
                "jpg", "jpeg", "png", "webp", "gif", "bmp", "avif", "mp4", "m4v", "webm", "mov",
                "mkv", "ogv", "ogg",
            ],
        )
        .add_filter("Photos", &["jpg", "jpeg", "png", "webp", "gif", "bmp", "avif"])
        .add_filter("Videos", &["mp4", "m4v", "webm", "mov", "mkv", "ogv", "ogg"])
        .pick_files(move |file_paths| {
            let res: Vec<String> = file_paths
                .unwrap_or_default()
                .into_iter()
                .map(|fp| fp.to_string())
                .collect();
            let _ = tx.send(res);
        });
    rx.recv().map_err(|_| "File dialog cancelled".to_string())
}

#[tauri::command]
pub fn get_media_items(state: State<'_, AppState>) -> Result<Vec<MediaItem>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_media_items().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn import_media_files(
    state: State<'_, AppState>,
    paths: Vec<String>,
    folder_id: Option<String>,
    delete_originals: bool,
) -> Result<MediaImportSummary, String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let mut summary = MediaImportSummary {
            imported: Vec::new(),
            failed: Vec::new(),
            originals_deleted: 0,
            delete_errors: Vec::new(),
        };

        for raw_path in paths {
            let src_path = PathBuf::from(&raw_path);
            let file_name = src_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("media")
                .to_string();

            let (kind, mime_type) = match detect_media_type(&src_path) {
                Ok(pair) => pair,
                Err(e) => {
                    summary.failed.push(format!("{}: {}", file_name, e));
                    continue;
                }
            };

            // Lock briefly to verify unlocked session & clone VaultKey + media_dir
            let (media_dir, vault_key) = {
                let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
                match mgr.media_crypto_context() {
                    Ok(ctx) => ctx,
                    Err(e) => return Err(e.to_string()),
                }
            };

            let media_id = uuid::Uuid::new_v4().to_string();

            // Stream-encrypt file in 1 MiB AES-256-GCM chunks WITHOUT holding VaultManager lock
            let size_bytes = match encrypt_file_to_blob(
                &src_path,
                &media_dir,
                &media_id,
                &vault_key,
                DEFAULT_MEDIA_CHUNK_SIZE,
            ) {
                Ok(sz) => sz,
                Err(e) => {
                    summary.failed.push(format!("{}: {}", file_name, e));
                    continue;
                }
            };

            let title = src_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&file_name)
                .to_string();
            let now = Utc::now().to_rfc3339();
            let item = MediaItem {
                id: media_id.clone(),
                title,
                original_filename: file_name.clone(),
                mime_type: mime_type.to_string(),
                kind,
                size_bytes,
                width: None,
                height: None,
                duration_ms: None,
                favorite: false,
                folder_id: folder_id.clone(),
                tags: Vec::new(),
                notes: String::new(),
                has_thumbnail: false,
                created_at: now.clone(),
                updated_at: now,
                deleted_at: None,
            };

            // Re-lock and persist encrypted metadata into personal.vault
            let save_res = {
                let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
                mgr.add_media_item_metadata(item)
            };

            match save_res {
                Ok(saved_item) => {
                    // Only remove original file AFTER both encrypted blob and vault metadata succeeded
                    if delete_originals {
                        match fs::remove_file(&src_path) {
                            Ok(()) => summary.originals_deleted += 1,
                            Err(e) => summary.delete_errors.push(format!(
                                "Encrypted '{}' safely, but could not delete original: {}",
                                file_name, e
                            )),
                        }
                    }
                    summary.imported.push(saved_item);
                }
                Err(e) => {
                    // Clean up orphan encrypted blob if vault locked or persist failed
                    delete_media_blobs(&media_dir, &media_id);
                    summary.failed.push(format!("{}: {}", file_name, e));
                }
            }
        }

        Ok(summary)
    })
    .await
    .map_err(|e| format!("Import task failed: {}", e))?
}

#[tauri::command]
pub async fn save_media_thumbnail(
    state: State<'_, AppState>,
    id: String,
    jpeg_bytes: Vec<u8>,
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
) -> Result<MediaItem, String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let (media_dir, vault_key) = {
            let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.media_crypto_context().map_err(|e| e.to_string())?
        };
        encrypt_bytes_to_variant(
            &jpeg_bytes,
            &media_dir,
            &id,
            MediaVariant::Thumb,
            &vault_key,
        )
        .map_err(|e| e.to_string())?;

        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.mark_media_thumbnail_saved(&id, width, height, duration_ms)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Thumbnail task failed: {}", e))?
}

#[tauri::command]
pub fn update_media_item(
    state: State<'_, AppState>,
    id: String,
    title: String,
    folder_id: Option<String>,
    tags: Vec<String>,
    notes: String,
    favorite: bool,
) -> Result<MediaItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.update_media_item(&id, title, folder_id, tags, notes, favorite)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn toggle_media_favorite(state: State<'_, AppState>, id: String) -> Result<MediaItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.toggle_media_favorite(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn soft_delete_media_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.soft_delete_media_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn restore_media_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.restore_media_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn purge_media_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.purge_media_item(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn empty_media_trash(state: State<'_, AppState>) -> Result<usize, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.empty_media_trash().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn export_media_item(
    state: State<'_, AppState>,
    id: String,
    dest_path: String,
) -> Result<(), String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let (media_dir, vault_key, _filename) = {
            let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.get_media_export_context(&id)
                .map_err(|e| e.to_string())?
        };
        export_blob_to_file(&media_dir, &id, &vault_key, &PathBuf::from(dest_path))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Export task failed: {}", e))?
}
