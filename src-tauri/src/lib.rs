pub mod audit;
pub mod auth;
pub mod commands;
pub mod crypto;
pub mod generator;
pub mod import_export;
pub mod media;
pub mod totp;
pub mod vault;
pub mod windows_sec;
pub mod wordlist;

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::http::{header, Response, StatusCode};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

use crate::auth::{VaultManager, VaultState};
use crate::commands::{
    apply_window_screen_shield, lock_vault_and_notify, register_global_hotkey,
    summon_main_window_for_search, AppState,
};
use crate::media::{
    decrypt_media_range, parse_http_range, read_media_header, MediaVariant,
};
use crate::windows_sec::{
    acquire_single_instance_or_wake, get_system_idle_secs, spawn_session_lock_listener,
};

const MAX_STREAM_WINDOW_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per open-ended HTTP Range
const MAX_FULL_NON_RANGE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB cap for non-range responses

fn empty_media_response(status: StatusCode) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate, private")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Vec::new())
        .unwrap_or_else(|_| Response::new(Vec::new()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Enforce single instance BEFORE starting Tauri or creating any window/tray icon.
    // If IronVault is already running (even hidden in the tray), wake it up and exit immediately.
    let _single_instance_guard = match acquire_single_instance_or_wake() {
        Some(guard) => guard,
        None => return,
    };

    let vault_arc = Arc::new(Mutex::new(VaultManager::new()));
    let vault_for_setup = Arc::clone(&vault_arc);
    let vault_for_window = Arc::clone(&vault_arc);
    let vault_for_media = Arc::clone(&vault_arc);

    tauri::Builder::default()
        .manage(AppState { vault: vault_arc })
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .register_asynchronous_uri_scheme_protocol("ivmedia", move |_ctx, request, responder| {
            if request.method() == tauri::http::Method::OPTIONS {
                let resp = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                    .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, HEAD, OPTIONS")
                    .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Range")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Vec::new())
                    .unwrap_or_else(|_| Response::new(Vec::new()));
                responder.respond(resp);
                return;
            }

            let raw_path = request.uri().path().trim_start_matches('/');
            let mut parts = raw_path.splitn(3, '.');
            let (Some(token), Some(variant_str), Some(media_id)) =
                (parts.next(), parts.next(), parts.next())
            else {
                responder.respond(empty_media_response(StatusCode::BAD_REQUEST));
                return;
            };

            let variant = match variant_str {
                "blob" => MediaVariant::Blob,
                "thumb" => MediaVariant::Thumb,
                _ => {
                    responder.respond(empty_media_response(StatusCode::BAD_REQUEST));
                    return;
                }
            };

            let auth = {
                let mgr = vault_for_media.lock().unwrap_or_else(|e| e.into_inner());
                mgr.authorize_media_stream(token, media_id, variant)
            };

            let Some((media_dir, vault_key, mime_type)) = auth else {
                responder.respond(empty_media_response(StatusCode::FORBIDDEN));
                return;
            };

            let range_header = request
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let is_head = request.method() == tauri::http::Method::HEAD;
            let media_id_owned = media_id.to_string();

            tauri::async_runtime::spawn_blocking(move || {
                let header_info = match read_media_header(&media_dir, &media_id_owned, variant) {
                    Ok(h) => h,
                    Err(_) => {
                        responder.respond(empty_media_response(StatusCode::NOT_FOUND));
                        return;
                    }
                };
                let total_len = header_info.plaintext_size;

                if let Some(ref rh) = range_header {
                    let Some((start, end)) =
                        parse_http_range(rh, total_len, MAX_STREAM_WINDOW_BYTES)
                    else {
                        let resp = Response::builder()
                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                            .header(header::CONTENT_RANGE, format!("bytes */{}", total_len))
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                            .body(Vec::new())
                            .unwrap_or_else(|_| Response::new(Vec::new()));
                        responder.respond(resp);
                        return;
                    };

                    let body = if is_head {
                        Vec::new()
                    } else {
                        match decrypt_media_range(
                            &media_dir,
                            &media_id_owned,
                            variant,
                            &vault_key,
                            start,
                            end,
                        ) {
                            Ok((bytes, _)) => bytes,
                            Err(_) => {
                                responder.respond(empty_media_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                ));
                                return;
                            }
                        }
                    };

                    let content_len = end - start + 1;
                    let resp = Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_TYPE, mime_type)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {}-{}/{}", start, end, total_len),
                        )
                        .header(header::CONTENT_LENGTH, content_len.to_string())
                        .header(
                            header::CACHE_CONTROL,
                            "no-store, no-cache, must-revalidate, private",
                        )
                        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                        .body(body)
                        .unwrap_or_else(|_| Response::new(Vec::new()));
                    responder.respond(resp);
                } else {
                    if total_len == 0 {
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, mime_type)
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(header::CONTENT_LENGTH, "0")
                            .header(
                                header::CACHE_CONTROL,
                                "no-store, no-cache, must-revalidate, private",
                            )
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                            .body(Vec::new())
                            .unwrap_or_else(|_| Response::new(Vec::new()));
                        responder.respond(resp);
                        return;
                    }

                    // If an un-ranged request arrives for a huge file (e.g. >64 MiB video),
                    // serve a bounded 206 Partial Content window so RAM stays low.
                    let (status, end) = if total_len > MAX_FULL_NON_RANGE_BYTES {
                        (
                            StatusCode::PARTIAL_CONTENT,
                            (MAX_STREAM_WINDOW_BYTES - 1).min(total_len - 1),
                        )
                    } else {
                        (StatusCode::OK, total_len - 1)
                    };

                    let body = if is_head {
                        Vec::new()
                    } else {
                        match decrypt_media_range(
                            &media_dir,
                            &media_id_owned,
                            variant,
                            &vault_key,
                            0,
                            end,
                        ) {
                            Ok((bytes, _)) => bytes,
                            Err(_) => {
                                responder.respond(empty_media_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                ));
                                return;
                            }
                        }
                    };

                    let content_len = end + 1;
                    let mut builder = Response::builder()
                        .status(status)
                        .header(header::CONTENT_TYPE, mime_type)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header(header::CONTENT_LENGTH, content_len.to_string())
                        .header(
                            header::CACHE_CONTROL,
                            "no-store, no-cache, must-revalidate, private",
                        )
                        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");

                    if status == StatusCode::PARTIAL_CONTENT {
                        builder = builder.header(
                            header::CONTENT_RANGE,
                            format!("bytes 0-{}/{}", end, total_len),
                        );
                    }

                    let resp = builder
                        .body(body)
                        .unwrap_or_else(|_| Response::new(Vec::new()));
                    responder.respond(resp);
                }
            });
        })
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

            // 4. Spawn Windows session lock (Win+L), user switch, sleep/hibernate, and single-instance wake monitor
            let session_handle = handle.clone();
            let session_vault = Arc::clone(&vault_for_setup);
            let wake_handle = handle.clone();
            spawn_session_lock_listener(
                Arc::new(move |reason| {
                    lock_vault_and_notify(&session_handle, &session_vault, reason);
                }),
                Arc::new(move || {
                    summon_main_window_for_search(&wake_handle);
                }),
            );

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
            commands::pick_open_media_files,
            commands::get_media_items,
            commands::import_media_files,
            commands::save_media_thumbnail,
            commands::update_media_item,
            commands::toggle_media_favorite,
            commands::soft_delete_media_item,
            commands::restore_media_item,
            commands::purge_media_item,
            commands::empty_media_trash,
            commands::export_media_item,
        ])
        .run(tauri::generate_context!())
        .expect("error while running IronVault");
}
