use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
use zeroize::Zeroizing;

use crate::attachments::{
    decrypt_attachment_bytes, delete_attachment_blob, encrypt_file_to_attachment,
    export_attachment_to_file,
};
use crate::audit::{
    check_passwords_against_offline_hibp_file_with_clearance,
    run_vault_health_audit_with_clearance, OfflineHibpReport, VaultHealthReport,
};
use crate::auth::{
    AuthenticatorEntryDto, KeyfileChangeAction, TotpSetupConfirmDto, TotpSetupInitDto,
    UnlockStepResult, VaultManager, VaultStatusDto,
};
use crate::autotype::{
    capture_external_foreground_window, focus_and_inject_autotype, parse_autotype_sequence,
    resolve_autotype_actions, resolve_autotype_sequence_for_window, AutoTypeCandidateDto,
    CapturedWindow,
};
use crate::backup::{
    create_full_backup_bundle_with_progress, verify_and_restore_backup_bundle_with_progress,
    BackupCreateSummary, BackupRestoreSummary, ProgressEventDto,
};
use crate::browser_bridge::{
    get_browser_host_status as query_browser_host_status, install_native_messaging_hosts,
    uninstall_native_messaging_hosts, BrowserBridgeState, BrowserHostInstallStatus,
    BrowserPairedClientDto, PendingPairRequestDto,
};
use crate::crypto::generate_keyfile_bytes;
use crate::generator::{
    generate_passphrase, generate_password, generate_username, GeneratedSecret,
    PassphraseGenOptions, PasswordGenOptions, UsernameGenOptions,
};
use crate::import_export::{
    export_encrypted_vault_backup, export_password_protected_json, parse_password_protected_json,
    ChromeCsvCommitResult, ChromeCsvPreview, DuplicateMode, GenericImportResult,
};
use crate::media::{
    delete_media_blobs, delete_media_variant, detect_media_type, encrypt_bytes_to_variant,
    encrypt_file_to_blob, export_blob_to_file, MediaVariant, DEFAULT_MEDIA_CHUNK_SIZE,
};
use crate::pin_unlock::PinStatusDto;
use crate::qr_scan::{
    scan_totp_qr_from_clipboard, scan_totp_qr_from_file, scan_totp_qr_from_screen,
    ScannedTotpAccount,
};
use crate::totp::{compute_item_totp, TotpCodeInfo};
use crate::vault::{AccessLogEntry, Folder, MediaItem, VaultItem, VaultSettings};
use crate::windows_hello::{
    check_windows_hello_availability, request_windows_hello_verification_for_window, HelloError,
    HelloStatusDto,
};
use crate::windows_sec::{
    clear_clipboard_if_owned, copy_secret_to_clipboard, set_window_screen_shield,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};

const MAX_CSV_PREVIEW_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB cap

pub struct AppState {
    pub vault: Arc<Mutex<VaultManager>>,
    pub last_external_window: Arc<Mutex<Option<CapturedWindow>>>,
    pub pending_autotype_window: Arc<Mutex<Option<CapturedWindow>>>,
    pub browser_bridge: Arc<Mutex<BrowserBridgeState>>,
    pub autotype_in_flight: Arc<AtomicBool>,
    pub qr_screen_scan_busy: Arc<AtomicBool>,
    pub backup_restore_lock: Arc<Mutex<()>>,
}

pub fn lock_vault_and_notify(app: &AppHandle, state: &Arc<Mutex<VaultManager>>, reason: &str) {
    let was_active = {
        let mut mgr = state.lock().unwrap_or_else(|e| e.into_inner());
        let active = !matches!(mgr.state, crate::auth::VaultState::Locked);
        mgr.lock();
        active
    };
    if let Some(app_state) = app.try_state::<AppState>() {
        let mut p = app_state
            .pending_autotype_window
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *p = None;
    }
    // Always re-enable Screen Shield when locked so WDA_NONE never persists on UnlockScreen
    let _ = apply_window_screen_shield(app, true);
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

/// Surfaces the main window without resetting active navigation (used by tray icon & single-instance wake).
pub fn wake_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = app.emit("window-woken", ());
    }
}

/// Explicitly summons KeyAnvil and requests Quick Search focus (Global Search hotkey).
pub fn summon_main_window_for_search(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = app.emit("summon-search", ());
    }
}

fn parse_shortcut_str(hotkey_str: &str) -> Result<Shortcut, String> {
    let normalized = hotkey_str
        .trim()
        .split('+')
        .map(|part| {
            let p = part.trim();
            if p.eq_ignore_ascii_case("ctrl") || p.eq_ignore_ascii_case("control") {
                "Control".to_string()
            } else if p.eq_ignore_ascii_case("alt") {
                "Alt".to_string()
            } else if p.eq_ignore_ascii_case("shift") {
                "Shift".to_string()
            } else if p.eq_ignore_ascii_case("super")
                || p.eq_ignore_ascii_case("win")
                || p.eq_ignore_ascii_case("meta")
                || p.eq_ignore_ascii_case("cmd")
            {
                "Super".to_string()
            } else {
                p.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("+");
    normalized
        .parse()
        .map_err(|_| format!("Invalid global hotkey: {}", hotkey_str))
}

pub fn register_global_hotkeys(
    app: &AppHandle,
    summon_hotkey: &str,
    autotype_hotkey: &str,
    pending_autotype_window: Arc<Mutex<Option<CapturedWindow>>>,
) -> Result<(), String> {
    let summon_trimmed = summon_hotkey.trim();
    let autotype_trimmed = autotype_hotkey.trim();

    // Parse & validate BOTH shortcuts BEFORE touching currently registered hotkeys!
    let summon_parsed = if !summon_trimmed.is_empty() {
        Some(parse_shortcut_str(summon_trimmed)?)
    } else {
        None
    };
    let autotype_parsed = if !autotype_trimmed.is_empty() {
        Some(parse_shortcut_str(autotype_trimmed)?)
    } else {
        None
    };

    if let (Some(ref s1), Some(ref s2)) = (&summon_parsed, &autotype_parsed) {
        if s1 == s2 {
            return Err(
                "Global Search hotkey and Global Auto-Type hotkey cannot be identical".to_string(),
            );
        }
    }

    let gs = app.global_shortcut();
    let _ = gs.unregister_all();

    if let Some(shortcut) = summon_parsed {
        let app_clone = app.clone();
        gs.on_shortcut(shortcut, move |_app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                summon_main_window_for_search(&app_clone);
            }
        })
        .map_err(|e| format!("Failed to register global hotkey '{}': {}", summon_hotkey, e))?;
    }

    if let Some(shortcut) = autotype_parsed {
        let app_clone = app.clone();
        let pending_clone = Arc::clone(&pending_autotype_window);
        gs.on_shortcut(shortcut, move |_app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                // Capture active external target window BEFORE surfacing KeyAnvil (ignoring KeyAnvil's own PID)!
                let captured = capture_external_foreground_window(std::process::id());
                {
                    let mut p = pending_clone.lock().unwrap_or_else(|e| e.into_inner());
                    *p = captured.clone();
                }
                if let Some(window) = app_clone.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
                let _ = app_clone.emit("autotype-triggered", captured);
            }
        })
        .map_err(|e| {
            let _ = gs.unregister_all();
            format!(
                "Failed to register Auto-Type hotkey '{}': {}",
                autotype_hotkey, e
            )
        })?;
    }

    Ok(())
}

fn main_window_hwnd_raw(app: &AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        app.get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize)
            .filter(|&h| h != 0)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

// --- Vault Lifecycle & Authentication Commands ---

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> Result<VaultStatusDto, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    Ok(mgr.status())
}

#[tauri::command]
pub fn set_vault_path(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<VaultStatusDto, String> {
    let (status, was_active) = {
        let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        let active = !matches!(mgr.state, crate::auth::VaultState::Locked);
        mgr.set_vault_path(PathBuf::from(path), true)
            .map_err(|e| e.to_string())?;
        (mgr.status(), active)
    };
    {
        let mut p = state
            .pending_autotype_window
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *p = None;
    }
    let _ = apply_window_screen_shield(&app, true);
    clear_clipboard_if_owned();
    if was_active {
        let _ = app.emit("vault-locked", "vault_switched");
    }
    Ok(status)
}

#[tauri::command]
pub fn generate_keyfile(dest_path: String) -> Result<String, String> {
    let bytes = generate_keyfile_bytes();
    let path = PathBuf::from(&dest_path);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut tmp_os = OsString::from(path.as_os_str());
    tmp_os.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let tmp = PathBuf::from(tmp_os);
    let write_res = (|| -> Result<(), std::io::Error> {
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(dest_path)
}

#[tauri::command]
pub async fn create_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> Result<VaultStatusDto, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pending_at = Arc::clone(&state.pending_autotype_window);
    let pw = Zeroizing::new(master_password);
    let kf_path = keyfile_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let status = tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.create_vault(pw, kf_path.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Vault creation task failed: {}", e))??;

    if let Some(ref s) = status.settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkeys(&app, &s.global_hotkey, &s.auto_type_hotkey, pending_at);
    }
    Ok(status)
}

#[tauri::command]
pub async fn unlock_with_password(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    keyfile_path: Option<String>,
) -> Result<UnlockStepResult, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pending_at = Arc::clone(&state.pending_autotype_window);
    let pw = Zeroizing::new(master_password);
    let kf_path = keyfile_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let (res, settings) = tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        let res = mgr
            .unlock_with_password(pw, kf_path.as_deref())
            .map_err(|e| e.to_string())?;
        let settings = mgr.get_settings().ok();
        Ok::<_, String>((res, settings))
    })
    .await
    .map_err(|e| format!("Unlock task failed: {}", e))??;

    if let Some(s) = settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkeys(&app, &s.global_hotkey, &s.auto_type_hotkey, pending_at);
    }
    Ok(res)
}

#[tauri::command]
pub async fn verify_unlock_totp(
    app: AppHandle,
    state: State<'_, AppState>,
    code: String,
) -> Result<UnlockStepResult, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pending_at = Arc::clone(&state.pending_autotype_window);
    let code_z = Zeroizing::new(code);
    let (res, settings) = tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        let res = mgr
            .verify_unlock_totp(&code_z)
            .map_err(|e| e.to_string())?;
        let settings = mgr.get_settings().ok();
        Ok::<_, String>((res, settings))
    })
    .await
    .map_err(|e| format!("2FA verification task failed: {}", e))??;

    if let Some(s) = settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkeys(&app, &s.global_hotkey, &s.auto_type_hotkey, pending_at);
    }
    Ok(res)
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    lock_vault_and_notify(&app, &state.vault, "manual");
    Ok(())
}

#[tauri::command]
pub fn record_vault_activity(state: State<'_, AppState>) {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.touch_activity();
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
pub async fn regenerate_recovery_codes(
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
) -> Result<Vec<String>, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pw = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.regenerate_recovery_codes(pw, totp.as_deref().map(|s| s.as_str()))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Recovery code regeneration failed: {}", e))?
}

#[tauri::command]
pub async fn change_master_password(
    state: State<'_, AppState>,
    current_password: String,
    totp_code: Option<String>,
    new_password: String,
    keyfile_mode: String, // "keep" | "remove" | "set"
    keyfile_path: Option<String>,
) -> Result<(), String> {
    let vault_arc = Arc::clone(&state.vault);
    let cur = Zeroizing::new(current_password);
    let totp = totp_code.map(Zeroizing::new);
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
    tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.change_master_password(cur, totp.as_deref().map(|s| s.as_str()), next, action)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Master password change failed: {}", e))?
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
pub fn generate_offline_username(opts: UsernameGenOptions) -> Result<GeneratedSecret, String> {
    generate_username(&opts).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn upgrade_login_urls_to_https(
    state: State<'_, AppState>,
    item_id: String,
) -> Result<VaultItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.upgrade_login_urls_to_https(&item_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn merge_duplicate_logins(
    state: State<'_, AppState>,
    keep_id: String,
    duplicate_ids: Vec<String>,
) -> Result<VaultItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.merge_duplicate_logins(&keep_id, &duplicate_ids)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn run_health_audit(state: State<'_, AppState>) -> Result<VaultHealthReport, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    let items = mgr
        .get_items_for_internal_audit()
        .map_err(|e| e.to_string())?;
    let cleared = mgr.get_cleared_reprompt_ids().map_err(|e| e.to_string())?;
    Ok(run_vault_health_audit_with_clearance(
        &items,
        &cleared,
        Utc::now(),
    ))
}

// --- Settings, Clipboard, Native File Pickers, Import/Export ---

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: VaultSettings,
    master_password: Option<String>,
    totp_code: Option<String>,
) -> Result<VaultSettings, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pending_at = Arc::clone(&state.pending_autotype_window);
    let pw = master_password.map(Zeroizing::new);
    let totp = totp_code.map(Zeroizing::new);

    let prev_settings = {
        let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.get_settings().map_err(|e| e.to_string())?
    };

    // Validate & register hotkeys BEFORE persisting so invalid/conflicting hotkeys never reach disk
    let hotkeys_changed = prev_settings.global_hotkey != settings.global_hotkey
        || prev_settings.auto_type_hotkey != settings.auto_type_hotkey;
    if hotkeys_changed {
        register_global_hotkeys(
            &app,
            &settings.global_hotkey,
            &settings.auto_type_hotkey,
            Arc::clone(&pending_at),
        )?;
    }

    let settings_for_save = settings.clone();
    let save_res = tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.update_settings_with_totp(
            settings_for_save,
            pw,
            totp.as_deref().map(|s| s.as_str()),
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Settings update failed: {}", e))?;

    let saved = match save_res {
        Ok(s) => s,
        Err(e) => {
            if hotkeys_changed {
                let _ = register_global_hotkeys(
                    &app,
                    &prev_settings.global_hotkey,
                    &prev_settings.auto_type_hotkey,
                    pending_at,
                );
            }
            return Err(e);
        }
    };

    apply_window_screen_shield(&app, saved.screen_shield_enabled)?;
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
        mgr.should_lock_on_minimize_to_tray()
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
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut builder = app.dialog().file().set_title(&title);
    if let (Some(name), Some(exts)) = (filter_name, extensions) {
        let ext_refs: Vec<&str> = exts.iter().map(|s| s.as_str()).collect();
        builder = builder.add_filter(&name, &ext_refs);
    }
    builder.pick_file(move |file_path| {
        let res = file_path.map(|fp| fp.to_string());
        let _ = tx.send(res);
    });
    rx.await.map_err(|_| "File dialog cancelled".to_string())
}

#[tauri::command]
pub async fn pick_save_file(
    app: AppHandle,
    title: String,
    default_file_name: String,
    filter_name: Option<String>,
    extensions: Option<Vec<String>>,
) -> Result<Option<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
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
    rx.await.map_err(|_| "File dialog cancelled".to_string())
}

#[tauri::command]
pub fn preview_generic_csv_import(
    state: State<'_, AppState>,
    format: String, // "bitwarden_csv" | "keepass_csv"
    file_path: String,
) -> Result<usize, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.preview_generic_csv(&format, &PathBuf::from(file_path))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn import_from_file(
    state: State<'_, AppState>,
    format: String, // "bitwarden_json" | "bitwarden_csv" | "keepass_csv" | "keyanvil_protected_json"
    file_path: String,
    shred_source_csv: Option<bool>,
    import_password: Option<String>,
) -> Result<GenericImportResult, String> {
    let vault_arc = Arc::clone(&state.vault);
    let shred = shred_source_csv.unwrap_or(false);
    let import_pw = import_password.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let path = PathBuf::from(&file_path);
        if format == "keyanvil_protected_json" || format == "ironvault_protected_json" {
            {
                let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
                if !mgr.is_unlocked() {
                    return Err("Vault is locked".to_string());
                }
            }
            let pw = import_pw
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Enter the password used to encrypt this JSON export".to_string())?;
            let raw = Zeroizing::new(fs::read_to_string(&path).map_err(|e| e.to_string())?);
            let parsed = parse_password_protected_json(&raw, pw).map_err(|e| e.to_string())?;
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            let imported_count = mgr
                .import_items_and_folders(parsed.folders, parsed.items)
                .map_err(|e| e.to_string())?;
            let source_filename = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("export.json")
                .to_string();
            return Ok(GenericImportResult {
                imported_count,
                source_filename,
                source_path: file_path,
                shred_requested: false,
                csv_deleted: false,
                delete_error: None,
            });
        }
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.import_from_file_with_shred(&format, &path, shred)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Import task failed: {}", e))?
}

#[tauri::command]
pub async fn export_vault_backup(
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    dest_path: String,
) -> Result<(), String> {
    let vault_arc = Arc::clone(&state.vault);
    let pw = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let src = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.verify_sensitive_action_with_totp(&pw, totp.as_deref().map(|s| s.as_str()))
                .map_err(|e| e.to_string())?;
            mgr.vault_path.clone()
        };
        export_encrypted_vault_backup(&src, &PathBuf::from(dest_path)).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Export task failed: {}", e))?
}

#[tauri::command]
pub async fn export_protected_json(
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    export_password: String,
    dest_path: String,
) -> Result<(), String> {
    // Validate export passphrase BEFORE consuming a single-use TOTP code!
    if export_password.chars().count() < 12 {
        return Err("Export password must be at least 12 characters".to_string());
    }
    let vault_arc = Arc::clone(&state.vault);
    let pw = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);
    let exp_pw = Zeroizing::new(export_password);
    tauri::async_runtime::spawn_blocking(move || {
        let payload_clone = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.verify_sensitive_action_with_totp(&pw, totp.as_deref().map(|s| s.as_str()))
                .map_err(|e| e.to_string())?;
            mgr.get_payload_ref().map_err(|e| e.to_string())?.clone()
        };
        export_password_protected_json(&payload_clone, exp_pw, &PathBuf::from(dest_path))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Protected JSON export failed: {}", e))?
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
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Import Photos & Videos into KeyAnvil")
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
    rx.await.map_err(|_| "File dialog cancelled".to_string())
}

#[tauri::command]
pub fn get_media_items(state: State<'_, AppState>) -> Result<Vec<MediaItem>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_media_items().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn import_media_files(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
    folder_id: Option<String>,
    delete_originals: bool,
) -> Result<MediaImportSummary, String> {
    let vault_arc = Arc::clone(&state.vault);
    let total_files = paths.len().max(1);
    tauri::async_runtime::spawn_blocking(move || {
        let mut summary = MediaImportSummary {
            imported: Vec::new(),
            failed: Vec::new(),
            originals_deleted: 0,
            delete_errors: Vec::new(),
        };

        for (idx, raw_path) in paths.into_iter().enumerate() {
            let src_path = PathBuf::from(&raw_path);
            let file_name = src_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("media")
                .to_string();

            let pct = ((idx * 100) / total_files) as u8;
            let _ = app.emit(
                "media-import-progress",
                ProgressEventDto {
                    phase: "encrypting".to_string(),
                    percent: pct,
                    detail: format!("Encrypting {}/{}: {}", idx + 1, total_files, file_name),
                },
            );

            let (kind, mime_type) = match detect_media_type(&src_path) {
                Ok(pair) => pair,
                Err(e) => {
                    summary.failed.push(format!("{}: {}", file_name, e));
                    continue;
                }
            };

            // Lock briefly to verify unlocked session & clone VaultKey + media_dir + session token
            let (media_dir, vault_key, session_token) = {
                let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
                match mgr.media_crypto_context_with_session() {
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

            // Re-lock and persist encrypted metadata ONLY if exact same unlocked session is still active!
            let save_res = {
                let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
                mgr.add_media_item_metadata_for_session(item, &session_token)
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
                    // Clean up orphan encrypted blob if vault locked, switched, or persist failed
                    delete_media_blobs(&media_dir, &media_id);
                    let abort_batch = matches!(
                        e,
                        crate::auth::AuthError::Locked | crate::auth::AuthError::SessionChanged
                    );
                    summary.failed.push(format!("{}: {}", file_name, e));
                    if abort_batch {
                        break;
                    }
                }
            }
        }

        let _ = app.emit(
            "media-import-progress",
            ProgressEventDto {
                phase: "done".to_string(),
                percent: 100,
                detail: format!("Encrypted {} file(s)", summary.imported.len()),
            },
        );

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
        // Verify media item exists in current session BEFORE writing .ivthumb
        let (media_dir, vault_key, session_token) = {
            let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.media_crypto_context_for_item(&id)
                .map_err(|e| e.to_string())?
        };
        encrypt_bytes_to_variant(
            &jpeg_bytes,
            &media_dir,
            &id,
            MediaVariant::Thumb,
            &vault_key,
        )
        .map_err(|e| e.to_string())?;

        let commit_res = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.mark_media_thumbnail_saved_for_session(
                &id,
                width,
                height,
                duration_ms,
                &session_token,
            )
        };
        match commit_res {
            Ok(item) => Ok(item),
            Err(e) => {
                // Clean up orphaned .ivthumb if session changed, item deleted, or persist failed
                delete_media_variant(&media_dir, &id, MediaVariant::Thumb);
                Err(e.to_string())
            }
        }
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

// --- Feature 1: Windows Hello Unlock Commands (NEVER hold VaultManager mutex across WinRT OS dialogs!) ---

#[tauri::command]
pub async fn get_windows_hello_status(state: State<'_, AppState>) -> Result<HelloStatusDto, String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let avail = check_windows_hello_availability();
        let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.get_hello_status_with_avail(avail)
    })
    .await
    .map_err(|e| format!("Windows Hello check failed: {}", e))
}

#[tauri::command]
pub async fn enable_windows_hello(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    require_master_on_launch: bool,
) -> Result<HelloStatusDto, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pw = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);
    let hwnd_raw = main_window_hwnd_raw(&app);

    tauri::async_runtime::spawn_blocking(move || {
        // Phase 1: verify Master Password + 2FA under mutex and capture session token
        let session_token = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.verify_enable_windows_hello_prereqs(pw, totp.as_deref().map(|s| s.as_str()))
                .map_err(|e| e.to_string())?
        };

        // Phase 2: WinRT availability + foreground-anchored OS prompt WITHOUT holding state.vault!
        let avail = check_windows_hello_availability();
        if !avail.available {
            return Err(HelloError::Unavailable(avail.message).to_string());
        }
        request_windows_hello_verification_for_window(
            hwnd_raw,
            "Verify your identity to enable Windows Hello for KeyAnvil",
        )
        .map_err(|e| e.to_string())?;

        // Phase 3: re-acquire mutex, verify session unchanged, persist hello blob & vault
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.finalize_enable_windows_hello(&session_token, require_master_on_launch, avail)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Windows Hello enable failed: {}", e))?
}

#[tauri::command]
pub async fn disable_windows_hello(state: State<'_, AppState>) -> Result<HelloStatusDto, String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let avail = check_windows_hello_availability();
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.disable_windows_hello_with_avail(avail)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Windows Hello disable failed: {}", e))?
}

#[tauri::command]
pub async fn unlock_with_windows_hello(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UnlockStepResult, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pending_at = Arc::clone(&state.pending_autotype_window);
    let hwnd_raw = main_window_hwnd_raw(&app);

    let (res, settings) = tauri::async_runtime::spawn_blocking(move || {
        // Phase 1: check rate limiter & hello.bin pre-conditions under mutex
        let expected_vp = {
            let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.prepare_windows_hello_unlock()
                .map_err(|e| e.to_string())?
        };

        // Phase 2: WinRT availability + foreground-anchored prompt WITHOUT holding state.vault!
        let avail = check_windows_hello_availability();
        if !avail.available {
            return Err(HelloError::Unavailable(avail.message).to_string());
        }
        request_windows_hello_verification_for_window(hwnd_raw, "Unlock KeyAnvil")
            .map_err(|e| e.to_string())?;

        // Phase 3: re-acquire mutex, verify vault path unchanged, unwrap DPAPI blob & complete unlock
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        let res = mgr
            .complete_windows_hello_unlock(&expected_vp)
            .map_err(|e| e.to_string())?;
        let settings = mgr.get_settings().ok();
        Ok::<_, String>((res, settings))
    })
    .await
    .map_err(|e| format!("Windows Hello unlock failed: {}", e))??;

    if let Some(s) = settings {
        let _ = apply_window_screen_shield(&app, s.screen_shield_enabled);
        let _ = register_global_hotkeys(&app, &s.global_hotkey, &s.auto_type_hotkey, pending_at);
    }
    Ok(res)
}

// --- Feature 2: Per-Item Re-prompt & Encrypted Document Attachments ---

#[tauri::command]
pub fn verify_item_reprompt(
    state: State<'_, AppState>,
    item_id: String,
    master_password: String,
) -> Result<u64, String> {
    let pw = Zeroizing::new(master_password);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.verify_item_reprompt(&item_id, pw)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_item_unredacted(state: State<'_, AppState>, id: String) -> Result<VaultItem, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_item_unredacted(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn copy_item_field(
    state: State<'_, AppState>,
    item_id: String,
    field: String, // "username" | "password" | "totp"
) -> Result<(String, u64), String> {
    let (secret, label, clear_secs) = {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        let (secret, label) = mgr
            .extract_item_secret_for_copy(&item_id, &field)
            .map_err(|e| e.to_string())?;
        let clear_secs = mgr
            .get_settings()
            .map(|s| s.clipboard_clear_secs)
            .unwrap_or(20);
        (secret, label, clear_secs)
    };
    if secret.is_empty() {
        return Err(format!("No {} saved on this item", label));
    }
    copy_secret_to_clipboard(secret, clear_secs).map_err(|e| e.to_string())?;
    Ok((label, clear_secs))
}

#[tauri::command]
pub async fn add_item_attachment(
    state: State<'_, AppState>,
    item_id: String,
    file_path: String,
) -> Result<VaultItem, String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let (att_dir, vault_key, session_token, upload_token) = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.begin_attachment_upload(&item_id)
                .map_err(|e| e.to_string())?
        };

        let meta = encrypt_file_to_attachment(
            &PathBuf::from(&file_path),
            &att_dir,
            &item_id,
            &vault_key,
        )
        .map_err(|e| e.to_string())?;

        let att_id = meta.id.clone();
        let save_res = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.commit_attachment_upload(&item_id, meta, &session_token, &upload_token)
        };
        match save_res {
            Ok(updated) => Ok(updated),
            Err(e) => {
                delete_attachment_blob(&att_dir, &att_id);
                Err(e.to_string())
            }
        }
    })
    .await
    .map_err(|e| format!("Attachment upload failed: {}", e))?
}

#[tauri::command]
pub async fn export_item_attachment(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
    dest_path: String,
) -> Result<(), String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let (att_dir, vault_key, meta) = {
            let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.get_attachment_export_context(&item_id, &attachment_id)
                .map_err(|e| e.to_string())?
        };
        export_attachment_to_file(
            &att_dir,
            &item_id,
            &meta,
            &vault_key,
            &PathBuf::from(dest_path),
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Attachment export failed: {}", e))?
}

#[tauri::command]
pub fn delete_item_attachment(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<VaultItem, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.delete_attachment(&item_id, &attachment_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn preview_text_attachment(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<String, String> {
    let vault_arc = Arc::clone(&state.vault);
    tauri::async_runtime::spawn_blocking(move || {
        let (att_dir, vault_key, meta) = {
            let mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.get_attachment_export_context(&item_id, &attachment_id)
                .map_err(|e| e.to_string())?
        };
        if meta.size_bytes > 512 * 1024 {
            return Err("Text preview is limited to files up to 512 KB (use Save to export larger files)".to_string());
        }
        let plain = decrypt_attachment_bytes(&att_dir, &item_id, &meta, &vault_key)
            .map_err(|e| e.to_string())?;
        String::from_utf8(plain.to_vec())
            .map_err(|_| "File is not valid UTF-8 text".to_string())
    })
    .await
    .map_err(|e| format!("Preview task failed: {}", e))?
}

// --- Feature 3: Live TOTP Authenticator Dashboard ---

#[tauri::command]
pub fn get_authenticator_entries(
    state: State<'_, AppState>,
) -> Result<Vec<AuthenticatorEntryDto>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_authenticator_entries().map_err(|e| e.to_string())
}

// --- Feature 4: Global Auto-Type ---

#[tauri::command]
pub fn get_autotype_candidates(
    state: State<'_, AppState>,
    window_title: Option<String>,
) -> Result<(Option<CapturedWindow>, Vec<AutoTypeCandidateDto>), String> {
    let target = {
        let p = state
            .pending_autotype_window
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if p.is_some() {
            p.clone()
        } else {
            state
                .last_external_window
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }
    };
    let effective_title = window_title
        .or_else(|| target.as_ref().map(|w| w.title.clone()))
        .unwrap_or_default();

    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    let candidates = mgr
        .get_autotype_candidates(&effective_title)
        .map_err(|e| e.to_string())?;
    Ok((target, candidates))
}

#[tauri::command]
pub fn clear_pending_autotype(state: State<'_, AppState>) {
    let mut p = state
        .pending_autotype_window
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *p = None;
}

struct FlagResetGuard(Arc<AtomicBool>);
impl Drop for FlagResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub async fn execute_auto_type(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    target_hwnd: Option<isize>,
    sequence_override: Option<String>,
) -> Result<(), String> {
    let (login, delay_ms) = {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        mgr.get_login_for_autotype(&item_id)
            .map_err(|e| e.to_string())?
    };

    let pending_win = state
        .pending_autotype_window
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let last_ext_win = state
        .last_external_window
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let (hwnd, target_title) = if let Some(h) = target_hwnd {
        let title = pending_win
            .as_ref()
            .filter(|w| w.hwnd == h)
            .or_else(|| last_ext_win.as_ref().filter(|w| w.hwnd == h))
            .map(|w| w.title.clone())
            .unwrap_or_default();
        (h, title)
    } else if let Some(w) = pending_win {
        (w.hwnd, w.title)
    } else if let Some(w) = last_ext_win {
        (w.hwnd, w.title)
    } else {
        return Err("No previous external window detected. Focus the target app/browser first, or press the Global Auto-Type hotkey.".to_string());
    };

    // Evaluate per-window auto_type_rules when sequence_override is None, and validate BEFORE clearing pending_autotype_window!
    let effective_seq = sequence_override
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| resolve_autotype_sequence_for_window(&login, &target_title));
    let tokens = parse_autotype_sequence(&effective_seq).map_err(|e| e.to_string())?;
    let actions = resolve_autotype_actions(&tokens, &login).map_err(|e| e.to_string())?;
    let obfuscate = login.auto_type_obfuscate;

    // Sequence & TOTP validated -> now clear pending_autotype_window
    {
        let mut p = state
            .pending_autotype_window
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *p = None;
    }

    // Mark Auto-Type in-flight so lock_on_minimize_to_tray cannot lock & wipe clipboard mid-paste
    state.autotype_in_flight.store(true, Ordering::SeqCst);
    let _in_flight_guard = FlagResetGuard(Arc::clone(&state.autotype_in_flight));

    // Do NOT minimize KeyAnvil before SetForegroundWindow(target) — keeping foreground ownership
    // allows SetForegroundWindow(target) to reliably surface the target window over KeyAnvil!
    let _ = app;
    tauri::async_runtime::spawn_blocking(move || {
        focus_and_inject_autotype(hwnd, &actions, delay_ms, obfuscate).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Auto-Type execution failed: {}", e))?
}

// --- Feature 5: Full Encrypted .ivbackup Bundle (v2 Chunked Streaming) & Chrome/Edge CSV Importer ---

#[tauri::command]
pub async fn create_full_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    backup_passphrase: Option<String>,
    dest_path: String,
) -> Result<BackupCreateSummary, String> {
    let custom_bp = backup_passphrase
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);
    // Validate custom passphrase length BEFORE consuming a single-use 2FA TOTP step!
    if let Some(ref bp) = custom_bp {
        if bp.chars().count() < 12 {
            return Err("Backup passphrase must be at least 12 characters".to_string());
        }
    }

    let vault_arc = Arc::clone(&state.vault);
    let mp = Zeroizing::new(master_password);
    let totp = totp_code.map(Zeroizing::new);

    let summary = tauri::async_runtime::spawn_blocking(move || {
        let vault_path = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.verify_sensitive_action_with_totp(&mp, totp.as_deref().map(|s| s.as_str()))
                .map_err(|e| e.to_string())?;
            mgr.vault_path.clone()
        };
        let passphrase = custom_bp.unwrap_or(mp);
        let summary = create_full_backup_bundle_with_progress(
            &vault_path,
            passphrase,
            &PathBuf::from(&dest_path),
            |phase, percent, detail| {
                let _ = app.emit(
                    "backup-progress",
                    ProgressEventDto {
                        phase: phase.to_string(),
                        percent,
                        detail,
                    },
                );
            },
        )
        .map_err(|e| e.to_string())?;

        if let Ok(mut mgr) = vault_arc.lock() {
            let _ = mgr.record_access_event(
                "backup_exported",
                format!("Created full encrypted .ivbackup ({} files)", summary.total_files),
                true,
            );
        }
        Ok::<_, String>(summary)
    })
    .await
    .map_err(|e| format!("Backup creation failed: {}", e))??;

    Ok(summary)
}

#[tauri::command]
pub async fn restore_full_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    backup_path: String,
    backup_passphrase: String,
    master_password: Option<String>,
    totp_code: Option<String>,
) -> Result<BackupRestoreSummary, String> {
    let vault_arc = Arc::clone(&state.vault);
    let restore_lock = Arc::clone(&state.backup_restore_lock);
    let bp = Zeroizing::new(backup_passphrase);
    let mp = master_password.map(Zeroizing::new);
    let totp = totp_code.map(Zeroizing::new);
    let app_for_task = app.clone();

    let summary = tauri::async_runtime::spawn_blocking(move || {
        let _restore_guard = restore_lock.lock().unwrap_or_else(|e| e.into_inner());
        let live_vault_path = {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            let live_path = mgr.vault_path.clone();
            // If an existing live vault is present, require unlocked session + Master Password (+ 2FA)
            // so a locked vault can never be overwritten without authentication!
            if live_path.exists() {
                if !mgr.is_unlocked() {
                    return Err(
                        "Unlock the current vault before overwriting it with a backup restore"
                            .to_string(),
                    );
                }
                let mp_val = mp.as_ref().ok_or_else(|| {
                    "Current Master Password is required to authorize overwriting the live vault"
                        .to_string()
                })?;
                mgr.verify_sensitive_action_with_totp(mp_val, totp.as_deref().map(|s| s.as_str()))
                    .map_err(|e| e.to_string())?;
            }
            live_path
        };

        // Lock vault & reset fresh-launch flag BEFORE swapping disk files so no concurrent writes
        // or ivmedia streams can race with the swap and fresh Master Password is required afterward!
        lock_vault_and_notify(&app_for_task, &vault_arc, "backup_restored");
        {
            let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
            mgr.reset_launch_master_flag();
        }

        verify_and_restore_backup_bundle_with_progress(
            &PathBuf::from(backup_path),
            bp,
            &live_vault_path,
            |phase, percent, detail| {
                let _ = app_for_task.emit(
                    "backup-progress",
                    ProgressEventDto {
                        phase: phase.to_string(),
                        percent,
                        detail,
                    },
                );
            },
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Restore task failed: {}", e))??;

    Ok(summary)
}

// --- Local Encrypted Access Log & Offline HIBP SHA-1 Check ---

#[tauri::command]
pub fn get_access_log(state: State<'_, AppState>) -> Result<Vec<AccessLogEntry>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_access_log().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_access_log(state: State<'_, AppState>) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.clear_access_log().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn check_offline_hibp(
    state: State<'_, AppState>,
    hibp_path: String,
) -> Result<OfflineHibpReport, String> {
    let (items, cleared) = {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        let items = mgr
            .get_items_for_internal_audit()
            .map_err(|e| e.to_string())?;
        let cleared = mgr.get_cleared_reprompt_ids().map_err(|e| e.to_string())?;
        (items, cleared)
    };
    tauri::async_runtime::spawn_blocking(move || {
        check_passwords_against_offline_hibp_file_with_clearance(
            &items,
            &cleared,
            &PathBuf::from(hibp_path),
        )
    })
    .await
    .map_err(|e| format!("Offline HIBP scan failed: {}", e))?
}

#[tauri::command]
pub fn preview_chrome_edge_csv(
    state: State<'_, AppState>,
    file_path: String,
) -> Result<ChromeCsvPreview, String> {
    // Check unlocked state BEFORE touching arbitrary filesystem paths!
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    if !mgr.is_unlocked() {
        return Err("Vault is locked".to_string());
    }
    let file = File::open(&file_path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Selected path is not a regular file".to_string());
    }
    if meta.len() > MAX_CSV_PREVIEW_BYTES {
        return Err("CSV file is too large (max 32 MB)".to_string());
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_CSV_PREVIEW_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_CSV_PREVIEW_BYTES {
        return Err("CSV file is too large (max 32 MB)".to_string());
    }
    let raw = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *buf))
            .map_err(|_| "CSV file is not valid UTF-8".to_string())?,
    );
    mgr.preview_chrome_csv(&raw).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn commit_chrome_edge_csv(
    state: State<'_, AppState>,
    file_path: String,
    duplicate_mode: DuplicateMode,
    target_folder_name: Option<String>,
    shred_source_csv: Option<bool>,
) -> Result<ChromeCsvCommitResult, String> {
    let shred = shred_source_csv.unwrap_or(false);
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.commit_chrome_csv_with_shred(
        &PathBuf::from(file_path),
        duplicate_mode,
        target_folder_name,
        shred,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn retry_shred_csv(state: State<'_, AppState>, file_path: String) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.retry_shred_pending_csv(&PathBuf::from(file_path))
        .map_err(|e| e.to_string())
}

// --- Offline QR Code Screenshot / Screen / Clipboard Scanning for 2FA TOTP ---

struct ScreenScanRestoreGuard {
    app: AppHandle,
    was_visible: bool,
    busy_flag: Arc<AtomicBool>,
}

impl Drop for ScreenScanRestoreGuard {
    fn drop(&mut self) {
        if self.was_visible {
            if let Some(window) = self.app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
        self.busy_flag.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub async fn scan_totp_qr_screen(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<ScannedTotpAccount>, String> {
    {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.is_unlocked() {
            return Err("Vault is locked".to_string());
        }
    }

    if state
        .qr_screen_scan_busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("A QR screen scan is already in progress".to_string());
    }

    // Temporarily hide KeyAnvil (without minimizing, so lock-on-minimize is never tripped)
    // so a QR code directly behind our window is cleanly visible to screen capture.
    // RAII guard guarantees the window is ALWAYS restored even on JoinError or panic.
    let was_visible = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    let _restore_guard = ScreenScanRestoreGuard {
        app: app.clone(),
        was_visible,
        busy_flag: Arc::clone(&state.qr_screen_scan_busy),
    };

    if was_visible {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.hide();
        }
    }

    let scan_res = tauri::async_runtime::spawn_blocking(move || {
        if was_visible {
            std::thread::sleep(std::time::Duration::from_millis(240));
        }
        scan_totp_qr_from_screen()
    })
    .await
    .map_err(|e| format!("QR screen scan failed: {}", e))?;

    scan_res.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scan_totp_qr_clipboard(state: State<'_, AppState>) -> Result<Vec<ScannedTotpAccount>, String> {
    {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.is_unlocked() {
            return Err("Vault is locked".to_string());
        }
    }
    scan_totp_qr_from_clipboard().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scan_totp_qr_file(
    state: State<'_, AppState>,
    file_path: String,
) -> Result<Vec<ScannedTotpAccount>, String> {
    {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.is_unlocked() {
            return Err("Vault is locked".to_string());
        }
    }
    scan_totp_qr_from_file(&PathBuf::from(file_path)).map_err(|e| e.to_string())
}

// --- Offline Browser Extension Native Messaging Bridge Commands ---

#[tauri::command]
pub fn get_browser_host_status() -> Result<BrowserHostInstallStatus, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(query_browser_host_status(&exe))
}

#[tauri::command]
pub fn install_browser_hosts(
    state: State<'_, AppState>,
    extra_chromium_ids: Vec<String>,
) -> Result<BrowserHostInstallStatus, String> {
    {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.is_unlocked() {
            return Err("Unlock KeyAnvil before registering browser native messaging hosts".into());
        }
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    install_native_messaging_hosts(&exe, &extra_chromium_ids).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn uninstall_browser_hosts(state: State<'_, AppState>) -> Result<(), String> {
    {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.is_unlocked() {
            return Err("Vault is locked".into());
        }
    }
    uninstall_native_messaging_hosts().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_paired_browser_clients(
    state: State<'_, AppState>,
) -> Result<Vec<BrowserPairedClientDto>, String> {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    let clients = mgr.get_paired_browser_clients().map_err(|e| e.to_string())?;
    Ok(clients.iter().map(BrowserPairedClientDto::from).collect())
}

#[tauri::command]
pub fn revoke_paired_browser_client(
    state: State<'_, AppState>,
    client_id: String,
) -> Result<(), String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.revoke_paired_browser_client(&client_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_pending_browser_pair_requests(
    state: State<'_, AppState>,
) -> Result<Vec<PendingPairRequestDto>, String> {
    {
        let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.is_unlocked() {
            return Ok(vec![]);
        }
    }
    let mut bridge = state.browser_bridge.lock().unwrap_or_else(|e| e.into_inner());
    Ok(bridge.list_pending_pairs())
}

#[tauri::command]
pub fn approve_browser_pair(
    state: State<'_, AppState>,
    pending_id: String,
) -> Result<BrowserPairedClientDto, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    let mut bridge = state.browser_bridge.lock().unwrap_or_else(|e| e.into_inner());
    bridge.approve_pair(&pending_id, &mut mgr)
}

#[tauri::command]
pub fn deny_browser_pair(
    state: State<'_, AppState>,
    pending_id: String,
) -> Result<(), String> {
    let mut bridge = state.browser_bridge.lock().unwrap_or_else(|e| e.into_inner());
    bridge.deny_pair(&pending_id)
}

// --- PIN Quick-Unlock Commands ---

#[tauri::command]
pub fn get_pin_status(state: State<'_, AppState>) -> PinStatusDto {
    let mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.get_pin_status()
}

#[tauri::command]
pub async fn enable_pin_unlock(
    state: State<'_, AppState>,
    master_password: String,
    totp_code: Option<String>,
    pin: String,
    require_master_on_launch: bool,
    max_attempts: Option<u32>,
) -> Result<PinStatusDto, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pw = Zeroizing::new(master_password);
    let pin_z = Zeroizing::new(pin);
    let totp = totp_code.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        mgr.enable_pin_unlock(
            pw,
            totp.as_deref().map(|s| s.as_str()),
            pin_z,
            require_master_on_launch,
            max_attempts.unwrap_or(5),
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Enable PIN unlock failed: {}", e))?
}

#[tauri::command]
pub fn disable_pin_unlock(state: State<'_, AppState>) -> Result<PinStatusDto, String> {
    let mut mgr = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    mgr.disable_pin_unlock().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn unlock_with_pin(
    app: AppHandle,
    state: State<'_, AppState>,
    pin: String,
) -> Result<UnlockStepResult, String> {
    let vault_arc = Arc::clone(&state.vault);
    let pending_at = Arc::clone(&state.pending_autotype_window);
    let pin_z = Zeroizing::new(pin);
    let (res, settings_opt) = tauri::async_runtime::spawn_blocking(move || {
        let mut mgr = vault_arc.lock().unwrap_or_else(|e| e.into_inner());
        let res = mgr.unlock_with_pin(pin_z).map_err(|e| e.to_string())?;
        let s = mgr.get_settings().ok();
        Ok::<_, String>((res, s))
    })
    .await
    .map_err(|e| format!("PIN unlock failed: {}", e))??;

    if let Some(settings) = settings_opt {
        let _ = apply_window_screen_shield(&app, settings.screen_shield_enabled);
        let _ = register_global_hotkeys(
            &app,
            &settings.global_hotkey,
            &settings.auto_type_hotkey,
            pending_at,
        );
    }
    Ok(res)
}
