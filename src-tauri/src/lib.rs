pub mod audit;
pub mod auth;
pub mod commands;
pub mod crypto;
pub mod generator;
pub mod import_export;
pub mod totp;
pub mod vault;
pub mod windows_sec;
pub mod wordlist;

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

use crate::auth::{VaultManager, VaultState};
use crate::commands::{
    apply_window_screen_shield, lock_vault_and_notify, register_global_hotkey,
    summon_main_window_for_search, AppState,
};
use crate::windows_sec::{get_system_idle_secs, spawn_session_lock_listener};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vault_arc = Arc::new(Mutex::new(VaultManager::new()));
    let vault_for_setup = Arc::clone(&vault_arc);
    let vault_for_window = Arc::clone(&vault_arc);

    tauri::Builder::default()
        .manage(AppState { vault: vault_arc })
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .setup(move |app| {
            let handle = app.handle().clone();

            // 1. Enable Anti-Screen-Capture (WDA_EXCLUDEFROMCAPTURE) by default on launch
            let _ = apply_window_screen_shield(&handle, true);

            // 2. Register default global hotkey (Ctrl+Alt+Space)
            let _ = register_global_hotkey(&handle, "Ctrl+Alt+Space");

            // 3. Build Windows System Tray with Open / Lock Now / Quit
            let open_i = MenuItem::with_id(app, "tray_open", "Open IronVault", true, None::<&str>)?;
            let lock_i = MenuItem::with_id(app, "tray_lock", "Lock Now", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "tray_quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_i, &lock_i, &quit_i])?;

            let tray_vault = Arc::clone(&vault_for_setup);
            let mut tray_builder = TrayIconBuilder::with_id("ironvault-tray")
                .tooltip("IronVault — Offline Password Manager")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "tray_open" => {
                        summon_main_window_for_search(app);
                    }
                    "tray_lock" => {
                        lock_vault_and_notify(app, &tray_vault, "tray_lock");
                    }
                    "tray_quit" => {
                        lock_vault_and_notify(app, &tray_vault, "app_quit");
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        summon_main_window_for_search(tray.app_handle());
                    }
                });

            if let Ok(icon) = Image::from_bytes(include_bytes!("../icons/32x32.png")) {
                tray_builder = tray_builder.icon(icon);
            }
            let _ = tray_builder.build(app)?;

            // 4. Spawn Windows session lock (Win+L), user switch, and sleep/hibernate monitor
            let session_handle = handle.clone();
            let session_vault = Arc::clone(&vault_for_setup);
            spawn_session_lock_listener(Arc::new(move |reason| {
                lock_vault_and_notify(&session_handle, &session_vault, reason);
            }));

            // 5. Spawn OS-level idle timeout auto-lock monitor
            let idle_handle = handle.clone();
            let idle_vault = Arc::clone(&vault_for_setup);
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(2));
                let timeout_opt = {
                    let mgr = idle_vault.lock().unwrap_or_else(|e| e.into_inner());
                    match &mgr.state {
                        VaultState::Unlocked(s) => Some(s.payload.settings.idle_timeout_secs),
                        VaultState::PendingTotp(_) => Some(120),
                        VaultState::Locked => None,
                    }
                };
                if let Some(timeout_secs) = timeout_opt {
                    if timeout_secs > 0 && get_system_idle_secs() >= timeout_secs {
                        lock_vault_and_notify(&idle_handle, &idle_vault, "idle_timeout");
                    }
                }
            });

            Ok(())
        })
        .on_window_event(move |window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
                let should_lock = {
                    let mgr = vault_for_window.lock().unwrap_or_else(|e| e.into_inner());
                    mgr.get_settings()
                        .map(|s| s.lock_on_minimize_to_tray)
                        .unwrap_or(false)
                };
                if should_lock {
                    lock_vault_and_notify(window.app_handle(), &vault_for_window, "minimize_to_tray");
                }
            }
            WindowEvent::Resized(_) => {
                if window.is_minimized().unwrap_or(false) {
                    let should_lock = {
                        let mgr = vault_for_window.lock().unwrap_or_else(|e| e.into_inner());
                        mgr.get_settings()
                            .map(|s| s.lock_on_minimize_to_tray)
                            .unwrap_or(false)
                    };
                    if should_lock {
                        let _ = window.hide();
                        lock_vault_and_notify(
                            window.app_handle(),
                            &vault_for_window,
                            "minimize_to_tray",
                        );
                    }
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_status,
            commands::set_vault_path,
            commands::generate_keyfile,
            commands::create_vault,
            commands::unlock_with_password,
            commands::verify_unlock_totp,
            commands::lock_vault,
            commands::begin_totp_setup,
            commands::confirm_totp_setup,
            commands::cancel_totp_setup,
            commands::disable_totp,
            commands::regenerate_recovery_codes,
            commands::change_master_password,
            commands::get_items,
            commands::get_folders,
            commands::upsert_item,
            commands::toggle_favorite,
            commands::soft_delete_item,
            commands::restore_item,
            commands::purge_item,
            commands::empty_trash,
            commands::create_folder,
            commands::rename_folder,
            commands::delete_folder,
            commands::get_item_totp,
            commands::generate_random_password,
            commands::generate_diceware_passphrase,
            commands::run_health_audit,
            commands::update_settings,
            commands::copy_secret,
            commands::minimize_to_tray,
            commands::pick_open_file,
            commands::pick_save_file,
            commands::import_from_file,
            commands::export_vault_backup,
            commands::export_protected_json,
        ])
        .run(tauri::generate_context!())
        .expect("error while running IronVault");
}
