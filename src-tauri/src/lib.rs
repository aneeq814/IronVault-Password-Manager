pub mod attachments;
pub mod audit;
pub mod auth;
pub mod autotype;
pub mod backup;
pub mod browser_bridge;
pub mod commands;
pub mod crypto;
pub mod generator;
pub mod import_export;
pub mod media;
pub mod pin_unlock;
pub mod qr_scan;
pub mod totp;
pub mod vault;
pub mod windows_hello;
pub mod windows_sec;
pub mod wordlist;

use percent_encoding::percent_decode_str;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use tauri::http::{header, Method, Response, StatusCode};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, WindowEvent};

use crate::attachments::decrypt_attachment_bytes;
use crate::auth::VaultManager;
use crate::autotype::{capture_external_foreground_window, CapturedWindow};
use crate::browser_bridge::{
    is_native_messaging_invocation, run_native_messaging_proxy_main, spawn_browser_bridge_server,
    BridgeCallbacks, BrowserBridgeState,
};
use crate::commands::{
    apply_window_screen_shield, lock_vault_and_notify, register_global_hotkeys, wake_main_window,
    AppState,
};
use crate::media::{
    decrypt_media_range, parse_http_range, read_media_header, MediaVariant, MAX_RANGE_DECRYPT_BYTES,
};
use crate::windows_sec::{
    acquire_single_instance_or_wake, get_system_idle_secs, spawn_session_lock_listener,
};

const MAX_STREAM_WINDOW_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per HTTP Range window
const MEDIA_CSP: &str = "default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; script-src 'none'; object-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';";

fn allowed_cors_origin(req_origin: Option<&str>) -> &'static str {
    match req_origin.unwrap_or("") {
        "http://tauri.localhost" => "http://tauri.localhost",
        "https://tauri.localhost" => "https://tauri.localhost",
        "tauri://localhost" => "tauri://localhost",
        "http://127.0.0.1:1420" => "http://127.0.0.1:1420",
        "http://localhost:1420" => "http://localhost:1420",
        _ => "http://tauri.localhost",
    }
}

fn fallback_internal_error() -> Response<Vec<u8>> {
    let mut resp = Response::new(Vec::new());
    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    resp
}

fn empty_media_response(status: StatusCode, cors_origin: &'static str) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, private",
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
        .header(header::VARY, "Origin")
        .body(Vec::new())
        .unwrap_or_else(|_| fallback_internal_error())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // If Chrome, Edge, Brave, or Firefox launched ironvault.exe as a Native Messaging host,
    // run the lightweight headless stdio <-> Named Pipe proxy immediately (no GUI, no tray, no mutex).
    let cli_args: Vec<String> = std::env::args().collect();
    if is_native_messaging_invocation(&cli_args) {
        let code = run_native_messaging_proxy_main();
        std::process::exit(code);
    }

    // Enforce single instance BEFORE starting Tauri or creating any window/tray icon.
    // If IronVault is already running (even hidden in the tray), wake it up and exit immediately.
    let _single_instance_guard = match acquire_single_instance_or_wake() {
        Some(guard) => guard,
        None => return,
    };

    let vault_arc = Arc::new(Mutex::new(VaultManager::new()));
    let last_ext_arc: Arc<Mutex<Option<CapturedWindow>>> = Arc::new(Mutex::new(None));
    let pending_at_arc: Arc<Mutex<Option<CapturedWindow>>> = Arc::new(Mutex::new(None));
    let browser_bridge_arc = Arc::new(Mutex::new(BrowserBridgeState::default()));
    let autotype_in_flight_arc = Arc::new(AtomicBool::new(false));
    let qr_screen_scan_busy_arc = Arc::new(AtomicBool::new(false));
    let backup_restore_lock_arc = Arc::new(Mutex::new(()));

    let vault_for_setup = Arc::clone(&vault_arc);
    let vault_for_window = Arc::clone(&vault_arc);
    let vault_for_media = Arc::clone(&vault_arc);
    let last_ext_for_setup = Arc::clone(&last_ext_arc);
    let pending_at_for_setup = Arc::clone(&pending_at_arc);
    let bridge_for_setup = Arc::clone(&browser_bridge_arc);
    let autotype_in_flight_for_window = Arc::clone(&autotype_in_flight_arc);

    tauri::Builder::default()
        .manage(AppState {
            vault: vault_arc,
            last_external_window: last_ext_arc,
            pending_autotype_window: pending_at_arc,
            browser_bridge: browser_bridge_arc,
            autotype_in_flight: autotype_in_flight_arc,
            qr_screen_scan_busy: qr_screen_scan_busy_arc,
            backup_restore_lock: backup_restore_lock_arc,
        })
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .register_asynchronous_uri_scheme_protocol("ivmedia", move |_ctx, request, responder| {
            let cors_origin = allowed_cors_origin(
                request
                    .headers()
                    .get(header::ORIGIN)
                    .and_then(|v| v.to_str().ok()),
            );

            if request.method() == Method::OPTIONS {
                let resp = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                    .header(header::VARY, "Origin")
                    .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, HEAD, OPTIONS")
                    .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Range")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Vec::new())
                    .unwrap_or_else(|_| fallback_internal_error());
                responder.respond(resp);
                return;
            }

            if request.method() != Method::GET && request.method() != Method::HEAD {
                let resp = Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .header(header::ALLOW, "GET, HEAD, OPTIONS")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                    .body(Vec::new())
                    .unwrap_or_else(|_| fallback_internal_error());
                responder.respond(resp);
                return;
            }

            let is_head = request.method() == Method::HEAD;
            let raw_path_encoded = request.uri().path().trim_start_matches('/');
            let decoded_path = percent_decode_str(raw_path_encoded).decode_utf8_lossy();
            let mut parts = decoded_path.splitn(3, '.');
            let (Some(token), Some(variant_str), Some(target_id)) =
                (parts.next(), parts.next(), parts.next())
            else {
                responder.respond(empty_media_response(StatusCode::BAD_REQUEST, cors_origin));
                return;
            };

            // In-app encrypted attachment preview stream: /<token>.att.<item_id>~<attachment_id>
            if variant_str == "att" {
                let Some((item_id, att_id)) = target_id.rsplit_once('~') else {
                    responder.respond(empty_media_response(StatusCode::BAD_REQUEST, cors_origin));
                    return;
                };
                let auth = {
                    let mgr = vault_for_media.lock().unwrap_or_else(|e| e.into_inner());
                    mgr.authorize_attachment_preview(token, item_id, att_id)
                };
                let Some((att_dir, vault_key, meta)) = auth else {
                    responder.respond(empty_media_response(StatusCode::FORBIDDEN, cors_origin));
                    return;
                };
                if is_head {
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, meta.mime_type.as_str())
                        .header(header::CONTENT_DISPOSITION, "inline")
                        .header(header::CONTENT_LENGTH, meta.size_bytes.to_string())
                        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                        .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                        .header(
                            header::CACHE_CONTROL,
                            "no-store, no-cache, must-revalidate, private",
                        )
                        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                        .header(header::VARY, "Origin")
                        .body(Vec::new())
                        .unwrap_or_else(|_| fallback_internal_error());
                    responder.respond(resp);
                    return;
                }
                let item_id_owned = item_id.to_string();
                tauri::async_runtime::spawn_blocking(move || {
                    match decrypt_attachment_bytes(&att_dir, &item_id_owned, &meta, &vault_key) {
                        Ok(mut plain) => {
                            let body = std::mem::take(&mut *plain);
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, meta.mime_type.as_str())
                                .header(header::CONTENT_DISPOSITION, "inline")
                                .header(header::CONTENT_LENGTH, body.len().to_string())
                                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                                .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                                .header(
                                    header::CACHE_CONTROL,
                                    "no-store, no-cache, must-revalidate, private",
                                )
                                .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                                .header(header::VARY, "Origin")
                                .body(body)
                                .unwrap_or_else(|_| fallback_internal_error());
                            responder.respond(resp);
                        }
                        Err(_) => {
                            responder
                                .respond(empty_media_response(StatusCode::NOT_FOUND, cors_origin));
                        }
                    }
                });
                return;
            }

            let media_id = target_id;
            let variant = match variant_str {
                "blob" => MediaVariant::Blob,
                "thumb" => MediaVariant::Thumb,
                _ => {
                    responder.respond(empty_media_response(StatusCode::BAD_REQUEST, cors_origin));
                    return;
                }
            };

            let auth = {
                let mgr = vault_for_media.lock().unwrap_or_else(|e| e.into_inner());
                mgr.authorize_media_stream(token, media_id, variant)
            };

            let Some((media_dir, vault_key, mime_type)) = auth else {
                responder.respond(empty_media_response(StatusCode::FORBIDDEN, cors_origin));
                return;
            };

            let range_header = request
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let media_id_owned = media_id.to_string();

            tauri::async_runtime::spawn_blocking(move || {
                let header_info = match read_media_header(&media_dir, &media_id_owned, variant) {
                    Ok(h) => h,
                    Err(_) => {
                        responder.respond(empty_media_response(StatusCode::NOT_FOUND, cors_origin));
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
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                            .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                            .header(header::VARY, "Origin")
                            .body(Vec::new())
                            .unwrap_or_else(|_| fallback_internal_error());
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
                                    cors_origin,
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
                        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                        .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                        .header(
                            header::CACHE_CONTROL,
                            "no-store, no-cache, must-revalidate, private",
                        )
                        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                        .header(header::VARY, "Origin")
                        .body(body)
                        .unwrap_or_else(|_| fallback_internal_error());
                    responder.respond(resp);
                } else {
                    // Always return 200 OK + exact full Content-Length on HEAD probes (never unsolicited 206!)
                    if is_head {
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, mime_type)
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(header::CONTENT_LENGTH, total_len.to_string())
                            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                            .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                            .header(
                                header::CACHE_CONTROL,
                                "no-store, no-cache, must-revalidate, private",
                            )
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                            .header(header::VARY, "Origin")
                            .body(Vec::new())
                            .unwrap_or_else(|_| fallback_internal_error());
                        responder.respond(resp);
                        return;
                    }

                    if total_len == 0 {
                        // Still authenticate chunk 0 on 0-byte .ivblob files!
                        if decrypt_media_range(
                            &media_dir,
                            &media_id_owned,
                            variant,
                            &vault_key,
                            0,
                            0,
                        )
                        .is_err()
                        {
                            responder.respond(empty_media_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                cors_origin,
                            ));
                            return;
                        }
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, mime_type)
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(header::CONTENT_LENGTH, "0")
                            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                            .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                            .header(
                                header::CACHE_CONTROL,
                                "no-store, no-cache, must-revalidate, private",
                            )
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                            .header(header::VARY, "Origin")
                            .body(Vec::new())
                            .unwrap_or_else(|_| fallback_internal_error());
                        responder.respond(resp);
                        return;
                    }

                    // Never send unsolicited 206 Partial Content to a non-Range GET (violates RFC 9110
                    // and corrupts large images). Allow full GET up to MAX_RANGE_DECRYPT_BYTES (128 MiB).
                    if total_len > MAX_RANGE_DECRYPT_BYTES {
                        let resp = Response::builder()
                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(header::CONTENT_RANGE, format!("bytes */{}", total_len))
                            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                            .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                            .header(header::VARY, "Origin")
                            .body(Vec::new())
                            .unwrap_or_else(|_| fallback_internal_error());
                        responder.respond(resp);
                        return;
                    }

                    let body = match decrypt_media_range(
                        &media_dir,
                        &media_id_owned,
                        variant,
                        &vault_key,
                        0,
                        total_len - 1,
                    ) {
                        Ok((bytes, _)) => bytes,
                        Err(_) => {
                            responder.respond(empty_media_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                cors_origin,
                            ));
                            return;
                        }
                    };

                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, mime_type)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header(header::CONTENT_LENGTH, total_len.to_string())
                        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                        .header(header::CONTENT_SECURITY_POLICY, MEDIA_CSP)
                        .header(
                            header::CACHE_CONTROL,
                            "no-store, no-cache, must-revalidate, private",
                        )
                        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, cors_origin)
                        .header(header::VARY, "Origin")
                        .body(body)
                        .unwrap_or_else(|_| fallback_internal_error());
                    responder.respond(resp);
                }
            });
        })
        .setup(move |app| {
            let handle = app.handle().clone();

            // 1. Enable Anti-Screen-Capture (WDA_EXCLUDEFROMCAPTURE) by default on launch
            let _ = apply_window_screen_shield(&handle, true);

            // 2. Register default global hotkeys (Ctrl+Alt+Space summon + Ctrl+Alt+A Auto-Type)
            let _ = register_global_hotkeys(
                &handle,
                "Ctrl+Alt+Space",
                "Ctrl+Alt+A",
                Arc::clone(&pending_at_for_setup),
            );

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
                        wake_main_window(app);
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
                        wake_main_window(tray.app_handle());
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
                    wake_main_window(&wake_handle);
                }),
            );

            // 5. Spawn local Windows Named Pipe server for 100% offline Browser Extension Native Messaging
            let bridge_wake_handle = handle.clone();
            let bridge_pair_handle = handle.clone();
            let bridge_update_handle = handle.clone();
            spawn_browser_bridge_server(
                Arc::clone(&vault_for_setup),
                Arc::clone(&bridge_for_setup),
                BridgeCallbacks {
                    on_wake: Arc::new(move || {
                        if let Some(window) = bridge_wake_handle.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.unminimize();
                            let _ = window.set_focus();
                        }
                    }),
                    on_pair_request: Arc::new(move |dto| {
                        let _ = bridge_pair_handle.emit("browser-pair-request", dto);
                    }),
                    on_vault_updated: Arc::new(move || {
                        let _ = bridge_update_handle.emit("vault-updated", ());
                    }),
                },
            );

            // 6. Spawn OS-level idle timeout auto-lock + external foreground window tracker
            let idle_handle = handle.clone();
            let idle_vault = Arc::clone(&vault_for_setup);
            let ext_win_tracker = Arc::clone(&last_ext_for_setup);
            thread::spawn(move || {
                let mut tick: u64 = 0;
                loop {
                    thread::sleep(Duration::from_millis(500));
                    tick = tick.wrapping_add(1);

                    // Track last non-IronVault foreground window (excluding our own PID) for direct Auto-Type
                    #[cfg(windows)]
                    {
                        if let Some(fg) = capture_external_foreground_window(std::process::id()) {
                            if fg.hwnd != 0 {
                                let mut guard =
                                    ext_win_tracker.lock().unwrap_or_else(|e| e.into_inner());
                                *guard = Some(fg);
                            }
                        }
                    }

                    // Check IronVault app-level inactivity & OS idle timeout every ~1 second
                    if tick.is_multiple_of(2) {
                        let should_lock = {
                            let mgr = idle_vault.lock().unwrap_or_else(|e| e.into_inner());
                            mgr.should_auto_lock_for_inactivity(
                                Instant::now(),
                                get_system_idle_secs(),
                            )
                        };
                        if should_lock {
                            lock_vault_and_notify(&idle_handle, &idle_vault, "idle_timeout");
                        }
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
                    mgr.should_lock_on_minimize_to_tray()
                };
                if should_lock {
                    lock_vault_and_notify(window.app_handle(), &vault_for_window, "minimize_to_tray");
                }
            }
            WindowEvent::Resized(_)
                if window.is_minimized().unwrap_or(false)
                    && !autotype_in_flight_for_window.load(Ordering::SeqCst) =>
            {
                let should_lock = {
                    let mgr = vault_for_window.lock().unwrap_or_else(|e| e.into_inner());
                    mgr.should_lock_on_minimize_to_tray()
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
            commands::record_vault_activity,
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
            commands::generate_offline_username,
            commands::run_health_audit,
            commands::upgrade_login_urls_to_https,
            commands::merge_duplicate_logins,
            commands::update_settings,
            commands::copy_secret,
            commands::minimize_to_tray,
            commands::pick_open_file,
            commands::pick_save_file,
            commands::preview_generic_csv_import,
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
            commands::get_windows_hello_status,
            commands::enable_windows_hello,
            commands::disable_windows_hello,
            commands::unlock_with_windows_hello,
            commands::verify_item_reprompt,
            commands::get_item_unredacted,
            commands::copy_item_field,
            commands::add_item_attachment,
            commands::export_item_attachment,
            commands::delete_item_attachment,
            commands::preview_text_attachment,
            commands::get_authenticator_entries,
            commands::get_autotype_candidates,
            commands::clear_pending_autotype,
            commands::execute_auto_type,
            commands::create_full_backup,
            commands::restore_full_backup,
            commands::get_access_log,
            commands::clear_access_log,
            commands::check_offline_hibp,
            commands::preview_chrome_edge_csv,
            commands::commit_chrome_edge_csv,
            commands::retry_shred_csv,
            commands::scan_totp_qr_screen,
            commands::scan_totp_qr_clipboard,
            commands::scan_totp_qr_file,
            commands::get_browser_host_status,
            commands::install_browser_hosts,
            commands::uninstall_browser_hosts,
            commands::get_paired_browser_clients,
            commands::revoke_paired_browser_client,
            commands::get_pending_browser_pair_requests,
            commands::approve_browser_pair,
            commands::deny_browser_pair,
            commands::get_pin_status,
            commands::enable_pin_unlock,
            commands::disable_pin_unlock,
            commands::unlock_with_pin,
        ])
        .run(tauri::generate_context!())
        .expect("error while running IronVault");
}
