use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::sha256_bytes;

const MAX_CLIPBOARD_UTF16_UNITS: usize = 524_288;

#[derive(Debug, Error)]
pub enum WindowsSecError {
    #[error("Failed to access Windows clipboard")]
    ClipboardError,
    #[error("Failed to set window display affinity")]
    DisplayAffinityError,
}

struct ClipboardGuard {
    generation: u64,
    secret_hash: [u8; 32],
}

static CLIPBOARD_GUARD: OnceLock<Mutex<Option<ClipboardGuard>>> = OnceLock::new();
static CLIPBOARD_GEN: OnceLock<Mutex<u64>> = OnceLock::new();
static CLIPBOARD_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static SESSION_MONITOR_HWND: AtomicIsize = AtomicIsize::new(0);

fn guard_lock() -> &'static Mutex<Option<ClipboardGuard>> {
    CLIPBOARD_GUARD.get_or_init(|| Mutex::new(None))
}

fn io_lock() -> &'static Mutex<()> {
    CLIPBOARD_IO_LOCK.get_or_init(|| Mutex::new(()))
}

fn next_generation() -> u64 {
    let m = CLIPBOARD_GEN.get_or_init(|| Mutex::new(0));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    *g = g.wrapping_add(1);
    *g
}

/// Computes the canonical SHA-256 hash of a string as it will be stored in `CF_UNICODETEXT`
/// (truncated at the first embedded NUL and capped at `MAX_CLIPBOARD_UTF16_UNITS` UTF-16 code units).
fn canonical_clipboard_hash(secret: &str) -> [u8; 32] {
    let units: Zeroizing<Vec<u16>> = Zeroizing::new(
        secret
            .encode_utf16()
            .take_while(|&u| u != 0)
            .take(MAX_CLIPBOARD_UTF16_UNITS)
            .collect(),
    );
    let normalized = Zeroizing::new(String::from_utf16_lossy(&units));
    sha256_bytes(normalized.as_bytes())
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, GlobalFree, ERROR_ALREADY_EXISTS, HANDLE, HGLOBAL, HINSTANCE,
        HWND, LPARAM, LRESULT, WPARAM,
    };
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable,
        OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    use windows::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, DispatchMessageW, FindWindowExW,
        GetMessageW, PostMessageW, RegisterClassW, SetWindowDisplayAffinity, TranslateMessage,
        ASFW_ANY, DEVICE_NOTIFY_WINDOW_HANDLE, HWND_MESSAGE, MSG, PBT_APMSUSPEND,
        WDA_EXCLUDEFROMCAPTURE, WDA_NONE, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP,
        WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT,
        WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
    };

    const WM_IRONVAULT_WAKE: u32 = WM_APP + 42;
    const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\IronVault_SingleInstance_Mutex_v1";

    type LockCallback = Arc<dyn Fn(&'static str) + Send + Sync>;
    type WakeCallback = Arc<dyn Fn() + Send + Sync>;
    static SESSION_LOCK_CALLBACK: OnceLock<LockCallback> = OnceLock::new();
    static WAKE_INSTANCE_CALLBACK: OnceLock<WakeCallback> = OnceLock::new();

    pub struct WinSingleInstanceGuard {
        handle: HANDLE,
    }

    impl Drop for WinSingleInstanceGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }

    /// Acquires a named Win32 mutex for single-instance enforcement.
    /// Returns `Some(guard)` if this process is the primary instance, or `None` if already held.
    pub fn try_acquire_named_mutex(name: &str) -> Option<WinSingleInstanceGuard> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let handle = match CreateMutexW(None, false, PCWSTR(wide.as_ptr())) {
                Ok(h) => h,
                Err(_) => return None,
            };
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(handle);
                return None;
            }
            Some(WinSingleInstanceGuard { handle })
        }
    }

    /// Signals the already-running IronVault instance to unminimize/show and focus its main window.
    pub fn signal_existing_instance_to_wake() {
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            for _ in 0..10 {
                if let Ok(hwnd) = FindWindowExW(
                    HWND_MESSAGE,
                    None,
                    w!("IronVaultSessionMonitorClass"),
                    w!("IronVaultSessionMonitor"),
                ) {
                    if !hwnd.0.is_null() {
                        let _ = PostMessageW(hwnd, WM_IRONVAULT_WAKE, WPARAM(0), LPARAM(0));
                        return;
                    }
                }
                thread::sleep(Duration::from_millis(80));
            }
        }
    }

    pub fn acquire_single_instance_or_wake() -> Option<WinSingleInstanceGuard> {
        match try_acquire_named_mutex(SINGLE_INSTANCE_MUTEX_NAME) {
            Some(guard) => Some(guard),
            None => {
                signal_existing_instance_to_wake();
                None
            }
        }
    }

    fn clipboard_owner_hwnd() -> HWND {
        let raw = SESSION_MONITOR_HWND.load(Ordering::Acquire);
        if raw != 0 {
            HWND(raw as *mut c_void)
        } else {
            HWND::default()
        }
    }

    fn open_clipboard_with_retry() -> Result<(), WindowsSecError> {
        let owner = clipboard_owner_hwnd();
        for _ in 0..10 {
            unsafe {
                if OpenClipboard(owner).is_ok() {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(12));
        }
        Err(WindowsSecError::ClipboardError)
    }

    unsafe fn set_dword_format(format_name: PCWSTR, value: u32) -> Result<(), WindowsSecError> {
        let fmt = RegisterClipboardFormatW(format_name);
        if fmt == 0 {
            return Err(WindowsSecError::ClipboardError);
        }
        let hmem: HGLOBAL =
            GlobalAlloc(GMEM_MOVEABLE, 4).map_err(|_| WindowsSecError::ClipboardError)?;
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            return Err(WindowsSecError::ClipboardError);
        }
        ptr::copy_nonoverlapping(&value as *const u32 as *const u8, ptr as *mut u8, 4);
        let _ = GlobalUnlock(hmem);

        if SetClipboardData(fmt, HANDLE(hmem.0)).is_err() {
            let _ = GlobalFree(hmem);
            return Err(WindowsSecError::ClipboardError);
        }
        Ok(())
    }

    /// Writes a secret string to the Windows clipboard with:
    /// - `ExcludeClipboardContentFromMonitorProcessing` = 0
    /// - `CanIncludeInClipboardHistory` = 0
    /// - `CanUploadClipboardContentToCloudClipboard` = 0
    ///
    /// so it NEVER appears in `Win + V` Clipboard History or Windows Cloud Clipboard.
    pub fn write_protected_clipboard(secret: &str) -> Result<(), WindowsSecError> {
        open_clipboard_with_retry()?;

        let result = (|| -> Result<(), WindowsSecError> {
            unsafe {
                EmptyClipboard().map_err(|_| WindowsSecError::ClipboardError)?;

                // Register exclusion formats BEFORE placing CF_UNICODETEXT so partial failures
                // can never leak plaintext to Win+V / Cloud Clipboard.
                set_dword_format(w!("ExcludeClipboardContentFromMonitorProcessing"), 0)?;
                set_dword_format(w!("CanIncludeInClipboardHistory"), 0)?;
                set_dword_format(w!("CanUploadClipboardContentToCloudClipboard"), 0)?;

                let mut wide: Zeroizing<Vec<u16>> = Zeroizing::new(
                    secret
                        .encode_utf16()
                        .take_while(|&u| u != 0)
                        .take(MAX_CLIPBOARD_UTF16_UNITS)
                        .chain(std::iter::once(0))
                        .collect(),
                );
                let byte_len = wide.len() * std::mem::size_of::<u16>();

                let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, byte_len)
                    .map_err(|_| WindowsSecError::ClipboardError)?;
                let dst = GlobalLock(hmem);
                if dst.is_null() {
                    let _ = GlobalFree(hmem);
                    return Err(WindowsSecError::ClipboardError);
                }
                ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, dst as *mut u8, byte_len);
                let _ = GlobalUnlock(hmem);
                // Immediately zeroize our local UTF-16 copy
                wide.clear();

                if SetClipboardData(CF_UNICODETEXT.0 as u32, HANDLE(hmem.0)).is_err() {
                    let _ = GlobalFree(hmem);
                    return Err(WindowsSecError::ClipboardError);
                }
            }
            Ok(())
        })();

        unsafe {
            if result.is_err() {
                let _ = EmptyClipboard();
            }
            let _ = CloseClipboard();
        }
        result
    }

    /// Reads the current Unicode text from Windows clipboard and compares its SHA-256 hash
    /// against `expected_hash`. Only clears the clipboard if it still holds our exact secret.
    /// Returns `true` if clipboard was inspected (and cleared if matching), or `false` if busy.
    pub fn clear_clipboard_if_hash_matches(expected_hash: [u8; 32]) -> bool {
        if open_clipboard_with_retry().is_err() {
            return false;
        }

        unsafe {
            let matches = if IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).is_ok() {
                match GetClipboardData(CF_UNICODETEXT.0 as u32) {
                    Ok(handle) if !handle.0.is_null() => {
                        let hmem = HGLOBAL(handle.0);
                        let alloc_bytes = GlobalSize(hmem);
                        let max_u16 = (alloc_bytes / std::mem::size_of::<u16>())
                            .min(MAX_CLIPBOARD_UTF16_UNITS);
                        let ptr = GlobalLock(hmem) as *const u16;
                        if !ptr.is_null() {
                            let mut len = 0usize;
                            while len < max_u16 && *ptr.add(len) != 0 {
                                len += 1;
                            }
                            let slice = std::slice::from_raw_parts(ptr, len);
                            let text = Zeroizing::new(String::from_utf16_lossy(slice));
                            let current_hash = sha256_bytes(text.as_bytes());
                            let _ = GlobalUnlock(hmem);
                            current_hash == expected_hash
                        } else {
                            false
                        }
                    }
                    _ => false,
                }
            } else {
                false
            };

            let cleared_ok = if matches {
                EmptyClipboard().is_ok()
            } else {
                true
            };
            let _ = CloseClipboard();
            cleared_ok
        }
    }

    /// Calls `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE | WDA_NONE)`.
    pub fn set_window_screen_shield(hwnd_raw: isize, enabled: bool) -> Result<(), WindowsSecError> {
        let affinity = if enabled {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_NONE
        };
        unsafe {
            SetWindowDisplayAffinity(HWND(hwnd_raw as *mut c_void), affinity)
                .map_err(|_| WindowsSecError::DisplayAffinityError)
        }
    }

    /// Returns system-wide user idle time in seconds via `GetLastInputInfo`.
    pub fn get_system_idle_secs() -> u64 {
        unsafe {
            let mut lii = LASTINPUTINFO {
                cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if GetLastInputInfo(&mut lii).as_bool() {
                let now = GetTickCount();
                let elapsed_ms = now.wrapping_sub(lii.dwTime);
                // Guard against minor Windows tick-resolution skew where dwTime is slightly ahead of GetTickCount
                if elapsed_ms >= 0x8000_0000 {
                    0
                } else {
                    (elapsed_ms / 1000) as u64
                }
            } else {
                0
            }
        }
    }

    unsafe extern "system" fn session_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_WTSSESSION_CHANGE => {
                let event = wparam.0 as u32;
                if matches!(
                    event,
                    WTS_SESSION_LOCK
                        | WTS_CONSOLE_DISCONNECT
                        | WTS_REMOTE_DISCONNECT
                        | WTS_SESSION_LOGOFF
                ) {
                    if let Some(cb) = SESSION_LOCK_CALLBACK.get() {
                        cb("windows_session_lock");
                    }
                }
            }
            WM_POWERBROADCAST => {
                if wparam.0 as u32 == PBT_APMSUSPEND {
                    if let Some(cb) = SESSION_LOCK_CALLBACK.get() {
                        cb("windows_power_suspend");
                    }
                }
            }
            WM_IRONVAULT_WAKE => {
                if let Some(cb) = WAKE_INSTANCE_CALLBACK.get() {
                    cb();
                }
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    /// Spawns a dedicated background thread with a hidden `HWND_MESSAGE` window registered via
    /// `WTSRegisterSessionNotification` to auto-lock IronVault on Win+L, user switch, or sleep/hibernate,
    /// and to receive single-instance wake-up signals from secondary launches.
    pub fn spawn_session_lock_listener(
        on_lock: Arc<dyn Fn(&'static str) + Send + Sync>,
        on_wake: Arc<dyn Fn() + Send + Sync>,
    ) {
        let _ = SESSION_LOCK_CALLBACK.set(on_lock);
        let _ = WAKE_INSTANCE_CALLBACK.set(on_wake);
        thread::spawn(|| unsafe {
            let hmodule = match GetModuleHandleW(None) {
                Ok(h) => HINSTANCE(h.0),
                Err(_) => return,
            };
            let class_name = w!("IronVaultSessionMonitorClass");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(session_wnd_proc),
                hInstance: hmodule,
                lpszClassName: class_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);

            let hwnd = match CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!("IronVaultSessionMonitor"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                None,
                hmodule,
                None,
            ) {
                Ok(h) => h,
                Err(_) => return,
            };

            SESSION_MONITOR_HWND.store(hwnd.0 as isize, Ordering::Release);
            let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            // Explicitly register for suspend/resume notifications so HWND_MESSAGE receives
            // WM_POWERBROADCAST (PBT_APMSUSPEND) on sleep and hibernate.
            let _power_notify =
                RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, HWND::default(), 0, 0).0 > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            SESSION_MONITOR_HWND.store(0, Ordering::Release);
        });
    }
}

/// Copies a secret to the Windows clipboard with Clipboard History & Cloud Clipboard excluded,
/// and schedules automatic clearing after `clear_after_secs` ONLY if the clipboard still holds our secret.
pub fn copy_secret_to_clipboard(
    secret: Zeroizing<String>,
    clear_after_secs: u64,
) -> Result<(), WindowsSecError> {
    let secret_hash = canonical_clipboard_hash(&secret);
    let generation;
    {
        let _io = io_lock().lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(windows)]
        win_impl::write_protected_clipboard(&secret)?;

        generation = next_generation();
        let mut g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(ClipboardGuard {
            generation,
            secret_hash,
        });
    }

    let delay = clear_after_secs.clamp(5, 300);
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(delay));
        for attempt in 0..5 {
            let _io = io_lock().lock().unwrap_or_else(|e| e.into_inner());
            let expected_hash = {
                let g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
                match g.as_ref() {
                    Some(active) if active.generation == generation => Some(active.secret_hash),
                    _ => None,
                }
            };
            let Some(hash) = expected_hash else {
                return;
            };
            #[cfg(windows)]
            let cleared = win_impl::clear_clipboard_if_hash_matches(hash);
            #[cfg(not(windows))]
            let cleared = true;

            if cleared {
                let mut g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
                if matches!(g.as_ref(), Some(active) if active.generation == generation) {
                    *g = None;
                }
                return;
            }
            drop(_io);
            if attempt < 4 {
                thread::sleep(Duration::from_millis(200));
            }
        }
    });

    Ok(())
}

/// Immediately clears the clipboard if it still holds the last secret IronVault copied.
pub fn clear_clipboard_if_owned() {
    let retry_needed = {
        let _io = io_lock().lock().unwrap_or_else(|e| e.into_inner());
        let expected = {
            let g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.as_ref().map(|guard| (guard.generation, guard.secret_hash))
        };
        if let Some((gen_id, hash)) = expected {
            #[cfg(windows)]
            let cleared = win_impl::clear_clipboard_if_hash_matches(hash);
            #[cfg(not(windows))]
            let cleared = true;

            if cleared {
                let mut g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
                if matches!(g.as_ref(), Some(active) if active.generation == gen_id) {
                    *g = None;
                }
                None
            } else {
                Some((gen_id, hash))
            }
        } else {
            None
        }
    };

    // If another application temporarily held the clipboard open, retry asynchronously so the
    // secret is never left stranded on the clipboard after vault lock.
    if let Some((gen_id, hash)) = retry_needed {
        thread::spawn(move || {
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(150));
                let _io = io_lock().lock().unwrap_or_else(|e| e.into_inner());
                let still_active = {
                    let g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
                    matches!(g.as_ref(), Some(active) if active.generation == gen_id)
                };
                if !still_active {
                    return;
                }
                #[cfg(windows)]
                let cleared = win_impl::clear_clipboard_if_hash_matches(hash);
                #[cfg(not(windows))]
                let cleared = true;
                if cleared {
                    let mut g = guard_lock().lock().unwrap_or_else(|e| e.into_inner());
                    if matches!(g.as_ref(), Some(active) if active.generation == gen_id) {
                        *g = None;
                    }
                    return;
                }
            }
        });
    }
}

pub fn set_window_screen_shield(hwnd_raw: isize, enabled: bool) -> Result<(), WindowsSecError> {
    #[cfg(windows)]
    {
        win_impl::set_window_screen_shield(hwnd_raw, enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd_raw, enabled);
        Ok(())
    }
}

pub fn get_system_idle_secs() -> u64 {
    #[cfg(windows)]
    {
        win_impl::get_system_idle_secs()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Process-wide single-instance guard. Keeping this alive prevents a second IronVault window
/// or duplicate system tray icon from opening.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    _inner: win_impl::WinSingleInstanceGuard,
}

/// Attempts to acquire the global IronVault single-instance lock.
/// If IronVault is already running, wakes up the existing window and returns `None`.
pub fn acquire_single_instance_or_wake() -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        win_impl::acquire_single_instance_or_wake().map(|inner| SingleInstanceGuard { _inner: inner })
    }
    #[cfg(not(windows))]
    {
        Some(SingleInstanceGuard {})
    }
}

pub fn spawn_session_lock_listener(
    on_lock: Arc<dyn Fn(&'static str) + Send + Sync>,
    on_wake: Arc<dyn Fn() + Send + Sync>,
) {
    #[cfg(windows)]
    win_impl::spawn_session_lock_listener(on_lock, on_wake);
    #[cfg(not(windows))]
    {
        let _ = (on_lock, on_wake);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::win_impl::try_acquire_named_mutex;

    #[test]
    fn test_single_instance_mutex_blocks_second_acquire_until_dropped() {
        let name = format!("Local\\IronVault_Test_SingleInstance_{}", uuid::Uuid::new_v4());
        let first = try_acquire_named_mutex(&name);
        assert!(first.is_some(), "first instance must acquire mutex");

        let second = try_acquire_named_mutex(&name);
        assert!(second.is_none(), "second instance must be blocked while first is active");

        drop(first);

        let third = try_acquire_named_mutex(&name);
        assert!(third.is_some(), "mutex must be acquirable again after first exits");
    }
}
