use rand::{rngs::OsRng, Rng};
use serde::{Deserialize, Serialize};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::totp::compute_item_totp;
use crate::vault::{ItemData, LoginData, VaultItem};
use crate::windows_sec::{clear_clipboard_if_owned, copy_secret_to_clipboard};

pub const DEFAULT_AUTOTYPE_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
const MAX_DELAY_MS: u64 = 10_000;

#[derive(Debug, Error)]
pub enum AutoTypeError {
    #[error("Invalid Auto-Type sequence: {0}")]
    InvalidSequence(String),
    #[error("No target external window is available to receive Auto-Type input")]
    NoTargetWindow,
    #[error("Could not focus target window (it may have closed or be running as Administrator — Windows UIPI blocks input into elevated windows)")]
    FocusBlockedByUipi,
    #[error("Windows blocked simulated keystrokes (target window is likely running as Administrator / elevated privilege)")]
    InputBlockedByUipi,
    #[error("Failed to compute TOTP code for Auto-Type: {0}")]
    TotpFailed(String),
    #[error("Auto-Type is only supported on Windows")]
    UnsupportedPlatform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedWindow {
    pub hwnd: isize,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoTypeCandidateDto {
    pub id: String,
    pub title: String,
    pub username: String,
    pub primary_url: String,
    pub reprompt: bool,
    pub has_totp: bool,
    pub sequence: String,
    pub obfuscate: bool,
    pub match_score: u32,
    pub match_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoTypeToken {
    Username,
    Password,
    Totp,
    Tab,
    Enter,
    Space,
    DelayMs(u64),
    Literal(String),
}

pub enum ResolvedAction {
    Text(Zeroizing<String>),
    Tab,
    Enter,
    Space,
    DelayMs(u64),
}

/// Parses a KeePass-style Auto-Type sequence supporting:
/// `{USERNAME}`, `{PASSWORD}`, `{TOTP}`, `{TAB}`, `{ENTER}`, `{SPACE}`, `{DELAY <ms>}`,
/// escaped braces `{{` / `}}`, and literal text.
pub fn parse_autotype_sequence(seq: &str) -> Result<Vec<AutoTypeToken>, AutoTypeError> {
    let mut tokens = Vec::new();
    let mut literal = String::new();
    let chars: Vec<char> = seq.chars().collect();
    let mut i = 0;

    let flush_literal = |lit: &mut String, out: &mut Vec<AutoTypeToken>| {
        if !lit.is_empty() {
            out.push(AutoTypeToken::Literal(std::mem::take(lit)));
        }
    };

    while i < chars.len() {
        match chars[i] {
            '{' => {
                if i + 1 < chars.len() && chars[i + 1] == '{' {
                    literal.push('{');
                    i += 2;
                    continue;
                }
                flush_literal(&mut literal, &mut tokens);
                let start = i + 1;
                let mut end = start;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                if end >= chars.len() {
                    return Err(AutoTypeError::InvalidSequence(
                        "Unclosed '{' token".to_string(),
                    ));
                }
                let inner: String = chars[start..end].iter().collect();
                let trimmed = inner.trim();
                let upper = trimmed.to_ascii_uppercase();
                if upper == "USERNAME" {
                    tokens.push(AutoTypeToken::Username);
                } else if upper == "PASSWORD" {
                    tokens.push(AutoTypeToken::Password);
                } else if upper == "TOTP" {
                    tokens.push(AutoTypeToken::Totp);
                } else if upper == "TAB" {
                    tokens.push(AutoTypeToken::Tab);
                } else if upper == "ENTER" {
                    tokens.push(AutoTypeToken::Enter);
                } else if upper == "SPACE" {
                    tokens.push(AutoTypeToken::Space);
                } else if let Some(rest) = upper.strip_prefix("DELAY ") {
                    let ms: u64 = rest.trim().parse().map_err(|_| {
                        AutoTypeError::InvalidSequence(format!(
                            "Invalid delay value in '{{{}}}'",
                            trimmed
                        ))
                    })?;
                    tokens.push(AutoTypeToken::DelayMs(ms.min(MAX_DELAY_MS)));
                } else {
                    return Err(AutoTypeError::InvalidSequence(format!(
                        "Unknown token '{{{}}}'",
                        trimmed
                    )));
                }
                i = end + 1;
            }
            '}' => {
                if i + 1 < chars.len() && chars[i + 1] == '}' {
                    literal.push('}');
                    i += 2;
                    continue;
                }
                return Err(AutoTypeError::InvalidSequence(
                    "Unexpected unmatched '}' (escape with '}}')".to_string(),
                ));
            }
            ch => {
                literal.push(ch);
                i += 1;
            }
        }
    }

    flush_literal(&mut literal, &mut tokens);
    if tokens.is_empty() {
        return Err(AutoTypeError::InvalidSequence(
            "Auto-Type sequence cannot be empty".to_string(),
        ));
    }
    Ok(tokens)
}

/// Resolves parsed tokens against a Login item (computing live TOTP if `{TOTP}` is used).
/// All secret values are wrapped in `Zeroizing<String>` so they are scrubbed on drop.
pub fn resolve_autotype_actions(
    tokens: &[AutoTypeToken],
    login: &LoginData,
) -> Result<Vec<ResolvedAction>, AutoTypeError> {
    let mut actions = Vec::with_capacity(tokens.len());
    for tok in tokens {
        match tok {
            AutoTypeToken::Username => {
                actions.push(ResolvedAction::Text(Zeroizing::new(login.username.clone())));
            }
            AutoTypeToken::Password => {
                actions.push(ResolvedAction::Text(Zeroizing::new(login.password.clone())));
            }
            AutoTypeToken::Totp => {
                let secret = login.totp_secret.as_deref().ok_or_else(|| {
                    AutoTypeError::TotpFailed("This login has no TOTP secret configured".into())
                })?;
                let info = compute_item_totp(secret)
                    .map_err(|e| AutoTypeError::TotpFailed(e.to_string()))?;
                actions.push(ResolvedAction::Text(Zeroizing::new(info.code)));
            }
            AutoTypeToken::Tab => actions.push(ResolvedAction::Tab),
            AutoTypeToken::Enter => actions.push(ResolvedAction::Enter),
            AutoTypeToken::Space => actions.push(ResolvedAction::Space),
            AutoTypeToken::DelayMs(ms) => actions.push(ResolvedAction::DelayMs(*ms)),
            AutoTypeToken::Literal(s) => {
                actions.push(ResolvedAction::Text(Zeroizing::new(s.clone())));
            }
        }
    }
    Ok(actions)
}

/// Extracts a normalized lowercase hostname from a URL string (without network calls).
pub fn extract_url_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Simple case-insensitive wildcard pattern matching (`*` matches any sequence).
fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    let t = text.to_ascii_lowercase();
    if !p.contains('*') {
        return t.contains(&p);
    }
    let parts: Vec<&str> = p.split('*').collect();
    let mut cursor = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && !p.starts_with('*') {
            if !t.starts_with(part) {
                return false;
            }
            cursor = part.len();
        } else if idx + 1 == parts.len() && !p.ends_with('*') {
            if !t[cursor..].ends_with(part) {
                return false;
            }
            cursor = t.len();
        } else if let Some(pos) = t[cursor..].find(part) {
            cursor += pos + part.len();
        } else {
            return false;
        }
    }
    true
}

/// Scores and ranks active Login items against a captured foreground window title.
pub fn match_login_items_for_window(
    items: &[VaultItem],
    window_title: &str,
) -> Vec<AutoTypeCandidateDto> {
    let wt_lower = window_title.trim().to_ascii_lowercase();
    let mut out = Vec::new();

    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        let ItemData::Login(ref login) = item.data else {
            continue;
        };

        let mut score: u32 = 0;
        let mut reason: Option<String> = None;
        let mut matched_rule_sequence: Option<String> = None;

        if !wt_lower.is_empty() {
            // 0. Per-window sequence override rules (highest priority)
            for rule in &login.auto_type_rules {
                if !rule.sequence.trim().is_empty()
                    && wildcard_match_ci(&rule.window_pattern, window_title)
                {
                    score = 110;
                    reason = Some(format!("Rule \"{}\"", rule.window_pattern.trim()));
                    matched_rule_sequence = Some(rule.sequence.trim().to_string());
                    break;
                }
            }

            // 1. Custom per-item window patterns
            if score < 100 {
                for pat in &login.auto_type_window_patterns {
                    if wildcard_match_ci(pat, window_title) {
                        score = 100;
                        reason = Some(format!("Pattern \"{}\"", pat.trim()));
                        break;
                    }
                }
            }

            // 2. Hostnames parsed from saved URLs
            if score < 80 {
                for url in &login.urls {
                    if let Some(host) = extract_url_host(url) {
                        if wt_lower.contains(&host) {
                            score = 80;
                            reason = Some(format!("URL host {}", host));
                            break;
                        }
                        // Also check primary domain label (e.g. "github" from "github.com")
                        let brand = host.split('.').next().unwrap_or("");
                        if brand.len() >= 3 && wt_lower.contains(brand) {
                            if score < 65 {
                                score = 65;
                                reason = Some(format!("Domain {}", host));
                            }
                        }
                    }
                }
            }

            // 3. Item title match
            if score < 50 {
                let t = item.title.trim().to_ascii_lowercase();
                if t.len() >= 3 && wt_lower.contains(&t) {
                    score = 50;
                    reason = Some("Title match".to_string());
                }
            }
        }

        let sequence = matched_rule_sequence
            .or_else(|| {
                login
                    .auto_type_sequence
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| DEFAULT_AUTOTYPE_SEQUENCE.to_string());

        out.push(AutoTypeCandidateDto {
            id: item.id.clone(),
            title: item.title.clone(),
            username: login.username.clone(),
            primary_url: login.urls.first().cloned().unwrap_or_default(),
            reprompt: item.reprompt,
            has_totp: login
                .totp_secret
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            sequence,
            obfuscate: login.auto_type_obfuscate,
            match_score: score,
            match_reason: reason,
        });
    }

    out.sort_by(|a, b| {
        b.match_score
            .cmp(&a.match_score)
            .then_with(|| a.title.cmp(&b.title))
    });
    out
}

/// Splits a secret string into randomized interleaved two-channel segments:
/// `(use_clipboard, segment)`. Typing prefix/suffix via `SendInput` while pasting randomized
/// middle slice(s) via Win+V-excluded clipboard ensures neither a keyboard-only logger nor
/// a clipboard-only monitor sees the full secret, while staying 100% safe across all fields.
pub fn split_for_two_channel(text: &str) -> Vec<(bool, Zeroizing<String>)> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() < 6 {
        return vec![(false, Zeroizing::new(text.to_string()))];
    }

    let mut segments = Vec::new();
    let mut idx = 0usize;
    let mut use_clip = OsRng.gen_bool(0.5);

    while idx < chars.len() {
        let rem = chars.len() - idx;
        let take = if rem <= 3 {
            rem
        } else {
            let max_chunk = (rem / 2).max(2).min(5);
            OsRng.gen_range(1..=max_chunk)
        };
        let chunk: String = chars[idx..idx + take].iter().collect();
        segments.push((use_clip, Zeroizing::new(chunk)));
        idx += take;
        use_clip = !use_clip;
    }

    // Guarantee both channels are actually used whenever length >= 6
    if segments.len() >= 2 && segments.iter().all(|(c, _)| *c == segments[0].0) {
        segments[1].0 = !segments[0].0;
    }
    segments
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
        KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, VIRTUAL_KEY, VK_CONTROL,
        VK_LWIN, VK_MENU, VK_RETURN, VK_RWIN, VK_SHIFT, VK_SPACE, VK_TAB, VK_V,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, IsIconic, IsWindow,
        SetForegroundWindow, ShowWindow, SW_RESTORE,
    };

    pub fn capture_foreground_window() -> Option<CapturedWindow> {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null() {
                return None;
            }
            let len = GetWindowTextLengthW(hwnd);
            let title = if len > 0 {
                let mut buf = vec![0u16; (len as usize) + 1];
                let copied = GetWindowTextW(hwnd, &mut buf);
                String::from_utf16_lossy(&buf[..copied as usize])
            } else {
                String::new()
            };
            Some(CapturedWindow {
                hwnd: hwnd.0 as isize,
                title,
            })
        }
    }

    fn any_modifier_pressed() -> bool {
        let mods = [VK_CONTROL, VK_MENU, VK_SHIFT, VK_LWIN, VK_RWIN];
        unsafe { mods.iter().any(|vk| (GetAsyncKeyState(vk.0 as i32) as u16 & 0x8000) != 0) }
    }

    fn wait_for_modifiers_released(timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !any_modifier_pressed() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn send_vk(vk: VIRTUAL_KEY) -> Result<(), AutoTypeError> {
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: KEYBD_EVENT_FLAGS(0),
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        ];
        let sent = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
        if sent != inputs.len() as u32 {
            return Err(AutoTypeError::InputBlockedByUipi);
        }
        Ok(())
    }

    fn send_unicode_unit(unit: u16) -> Result<(), AutoTypeError> {
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: unit,
                        dwFlags: KEYEVENTF_UNICODE,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: unit,
                        dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        ];
        let sent = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
        if sent != inputs.len() as u32 {
            return Err(AutoTypeError::InputBlockedByUipi);
        }
        Ok(())
    }

    fn send_ctrl_v() -> Result<(), AutoTypeError> {
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_CONTROL,
                        wScan: 0,
                        dwFlags: KEYBD_EVENT_FLAGS(0),
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_V,
                        wScan: 0,
                        dwFlags: KEYBD_EVENT_FLAGS(0),
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_V,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_CONTROL,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            },
        ];
        let sent = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
        if sent != inputs.len() as u32 {
            return Err(AutoTypeError::InputBlockedByUipi);
        }
        Ok(())
    }

    pub fn focus_and_inject(
        target_hwnd_raw: isize,
        actions: &[ResolvedAction],
        inter_key_delay_ms: u64,
        obfuscate: bool,
    ) -> Result<(), AutoTypeError> {
        if target_hwnd_raw == 0 {
            return Err(AutoTypeError::NoTargetWindow);
        }
        let target = HWND(target_hwnd_raw as *mut c_void);
        unsafe {
            if !IsWindow(target).as_bool() {
                return Err(AutoTypeError::NoTargetWindow);
            }
            if IsIconic(target).as_bool() {
                let _ = ShowWindow(target, SW_RESTORE);
            }
            let _ = SetForegroundWindow(target);
        }

        // Wait briefly for focus transition and confirm target actually became foreground
        let mut focused = false;
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(35));
            let fg = unsafe { GetForegroundWindow() };
            if fg == target {
                focused = true;
                break;
            }
        }
        if !focused {
            return Err(AutoTypeError::FocusBlockedByUipi);
        }

        // Wait until physical Ctrl/Alt/Shift/Win keys are released so we never fire browser hotkeys
        wait_for_modifiers_released(Duration::from_millis(2500));
        thread::sleep(Duration::from_millis(40));

        let delay = Duration::from_millis(inter_key_delay_ms.clamp(5, 200));

        for action in actions {
            match action {
                ResolvedAction::Text(text) => {
                    if obfuscate && text.chars().count() >= 6 {
                        let segments = split_for_two_channel(text);
                        for (use_clipboard, seg) in segments {
                            if use_clipboard {
                                if copy_secret_to_clipboard(seg, 5).is_ok() {
                                    thread::sleep(Duration::from_millis(25));
                                    let paste_res = send_ctrl_v();
                                    thread::sleep(Duration::from_millis(35));
                                    clear_clipboard_if_owned();
                                    paste_res?;
                                }
                            } else {
                                for unit in seg.encode_utf16() {
                                    send_unicode_unit(unit)?;
                                    thread::sleep(delay);
                                }
                            }
                        }
                    } else {
                        for unit in text.encode_utf16() {
                            send_unicode_unit(unit)?;
                            thread::sleep(delay);
                        }
                    }
                }
                ResolvedAction::Tab => {
                    send_vk(VK_TAB)?;
                    thread::sleep(delay);
                }
                ResolvedAction::Enter => {
                    send_vk(VK_RETURN)?;
                    thread::sleep(delay);
                }
                ResolvedAction::Space => {
                    send_vk(VK_SPACE)?;
                    thread::sleep(delay);
                }
                ResolvedAction::DelayMs(ms) => {
                    thread::sleep(Duration::from_millis((*ms).min(MAX_DELAY_MS)));
                }
            }
        }

        Ok(())
    }
}

pub fn capture_foreground_window() -> Option<CapturedWindow> {
    #[cfg(windows)]
    {
        win_impl::capture_foreground_window()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn focus_and_inject_autotype(
    target_hwnd_raw: isize,
    actions: &[ResolvedAction],
    inter_key_delay_ms: u64,
    obfuscate: bool,
) -> Result<(), AutoTypeError> {
    #[cfg(windows)]
    {
        win_impl::focus_and_inject(target_hwnd_raw, actions, inter_key_delay_ms, obfuscate)
    }
    #[cfg(not(windows))]
    {
        let _ = (target_hwnd_raw, actions, inter_key_delay_ms, obfuscate);
        Err(AutoTypeError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn test_autotype_sequence_parser_valid_escaped_and_invalid() {
        let parsed = parse_autotype_sequence(
            "{USERNAME}{TAB}{PASSWORD}{DELAY 150}{TOTP}{SPACE}{{ok}}{ENTER}",
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                AutoTypeToken::Username,
                AutoTypeToken::Tab,
                AutoTypeToken::Password,
                AutoTypeToken::DelayMs(150),
                AutoTypeToken::Totp,
                AutoTypeToken::Space,
                AutoTypeToken::Literal("{ok}".to_string()),
                AutoTypeToken::Enter,
            ]
        );

        // Unknown token must error
        assert!(parse_autotype_sequence("{USERNAME}{UNKNOWN}").is_err());
        // Unclosed brace must error
        assert!(parse_autotype_sequence("{USERNAME").is_err());
        // Invalid delay must error
        assert!(parse_autotype_sequence("{DELAY abc}").is_err());
        // Unmatched closing brace must error
        assert!(parse_autotype_sequence("abc}").is_err());
    }

    #[test]
    fn test_window_title_matching_priority() {
        let now = Utc::now().to_rfc3339();
        let make_login = |id: &str, title: &str, urls: Vec<&str>, patterns: Vec<&str>| VaultItem {
            id: id.to_string(),
            title: title.to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "user@example.local".to_string(),
                password: "secret".to_string(),
                urls: urls.into_iter().map(String::from).collect(),
                totp_secret: None,
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: now.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: patterns.into_iter().map(String::from).collect(),
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
            }),
            reprompt: false,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        };

        let items = vec![
            make_login("1", "GitHub", vec!["https://github.com/login"], vec![]),
            make_login(
                "2",
                "Work GitHub Enterprise",
                vec!["https://ghe.corp.local"],
                vec!["*Sign in to GitHub*"],
            ),
            make_login("3", "Unrelated Bank", vec!["https://bank.local"], vec![]),
        ];

        let ranked = match_login_items_for_window(&items, "Sign in to GitHub · GitHub - Chrome");
        assert_eq!(ranked[0].id, "2");
        assert_eq!(ranked[0].match_score, 100);
        assert_eq!(ranked[1].id, "1");
        assert!(ranked[1].match_score >= 50);
        assert_eq!(ranked[2].id, "3");
        assert_eq!(ranked[2].match_score, 0);
    }

    #[test]
    fn test_two_channel_obfuscation_reconstructs_exact_secret_and_per_window_rule() {
        use crate::vault::AutoTypeWindowRule;

        let secret = "P@ssw0rd!#2026-Ünicode";
        let segs = split_for_two_channel(secret);
        let reconstructed: String = segs.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(reconstructed, secret);
        assert!(segs.iter().any(|(c, _)| *c), "must use clipboard channel");
        assert!(segs.iter().any(|(c, _)| !*c), "must use SendInput channel");

        let now = Utc::now().to_rfc3339();
        let item = VaultItem {
            id: "r1".to_string(),
            title: "GitHub".to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "aneeq".to_string(),
                password: "secret".to_string(),
                urls: vec!["https://github.com".to_string()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: now.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
                auto_type_rules: vec![AutoTypeWindowRule {
                    window_pattern: "*Two-factor authentication*".to_string(),
                    sequence: "{TOTP}{ENTER}".to_string(),
                }],
                auto_type_obfuscate: true,
            }),
            reprompt: false,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now,
            deleted_at: None,
        };

        let matched = match_login_items_for_window(&[item], "Two-factor authentication · GitHub");
        assert_eq!(matched[0].match_score, 110);
        assert_eq!(matched[0].sequence, "{TOTP}{ENTER}");
        assert!(matched[0].obfuscate);
    }
}
