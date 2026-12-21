use base64::{engine::general_purpose::STANDARD_NO_PAD as B64_NO_PAD, Engine as _};
use image::{DynamicImage, GrayImage, ImageBuffer, ImageReader, Limits, Luma};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::totp::{compute_item_totp, decode_base32_secret, encode_base32_secret};

const MAX_QR_IMAGE_BYTES: u64 = 25 * 1024 * 1024; // 25 MiB cap
const MAX_QR_IMAGE_DIM: u32 = 16_384;
const MAX_QR_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB decompression bomb cap
const MAX_SCREEN_CAPTURE_BYTES: usize = 256 * 1024 * 1024; // 256 MiB cap for multi-monitor 32bpp BGRA

#[derive(Debug, Error)]
pub enum QrScanError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Image file is too large to scan (max 25 MB)")]
    FileTooLarge,
    #[error("Could not decode image data: {0}")]
    InvalidImage(String),
    #[error("No QR code found in the image. Make sure the full QR code is visible and sharp.")]
    NoQrFound,
    #[error("QR code found, but it does not contain a valid 2FA TOTP secret or otpauth:// URI")]
    NotATotpQr,
    #[error("No screenshot or image found in the Windows clipboard (use Win+Shift+S first)")]
    NoClipboardImage,
    #[error("Failed to capture Windows screen or clipboard: {0}")]
    WindowsCaptureFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedTotpAccount {
    pub issuer: String,
    pub account_name: String,
    pub secret_or_uri: String,
    pub preview_code: String,
    pub period: u64,
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Converts any decoded image to grayscale while alpha-compositing transparent pixels
/// onto an opaque white background so transparent PNG/WebP/GIF QR codes remain readable.
fn to_luma_white_bg(img: &DynamicImage) -> GrayImage {
    if !img.color().has_alpha() {
        return img.to_luma8();
    }
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    let mut out = GrayImage::new(w, h);
    for (x, y, px) in rgba.enumerate_pixels() {
        let a = px.0[3] as u32;
        let inv_a = 255 - a;
        let r = (px.0[0] as u32 * a + 255 * inv_a + 127) / 255;
        let g = (px.0[1] as u32 * a + 255 * inv_a + 127) / 255;
        let b = (px.0[2] as u32 * a + 255 * inv_a + 127) / 255;
        let luma = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
        out.put_pixel(x, y, Luma([luma]));
    }
    out
}

fn qr_image_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_QR_IMAGE_DIM);
    limits.max_image_height = Some(MAX_QR_IMAGE_DIM);
    limits.max_alloc = Some(MAX_QR_DECODE_ALLOC_BYTES);
    limits
}

fn decode_image_bytes_to_gray(bytes: &[u8]) -> Result<GrayImage, QrScanError> {
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
    reader.limits(qr_image_limits());
    let dyn_img = reader
        .decode()
        .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
    Ok(to_luma_white_bg(&dyn_img))
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{:02X}", b);
        }
    }
    out
}

/// Parses a standard `otpauth://totp/...` URI into a validated `ScannedTotpAccount`.
fn parse_single_otpauth_uri(uri: &str) -> Result<ScannedTotpAccount, QrScanError> {
    let trimmed = uri.trim();
    if !trimmed.to_ascii_lowercase().starts_with("otpauth://totp/") {
        return Err(QrScanError::NotATotpQr);
    }

    // Validate cryptographic TOTP computation first
    let info = compute_item_totp(trimmed).map_err(|_| QrScanError::NotATotpQr)?;

    let without_scheme = &trimmed["otpauth://totp/".len()..];
    let without_fragment = without_scheme.split('#').next().unwrap_or(without_scheme);
    let (raw_label, raw_query) = match without_fragment.split_once('?') {
        Some((l, q)) => (l, q),
        None => (without_fragment, ""),
    };

    // RFC 3986 URI path labels treat `+` literally (critical for plus-addressed emails and "Disney+")
    let decoded_label = percent_decode(raw_label, false);
    let (label_issuer, label_account) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), decoded_label.trim().to_string()),
    };

    let mut query_issuer = String::new();
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("issuer") {
                query_issuer = percent_decode(v, true).trim().to_string();
            }
        }
    }

    let issuer = if !query_issuer.is_empty() {
        query_issuer
    } else if !label_issuer.is_empty() {
        label_issuer
    } else if !label_account.is_empty() {
        label_account.clone()
    } else {
        "Authenticator Account".to_string()
    };

    Ok(ScannedTotpAccount {
        issuer,
        account_name: label_account,
        secret_or_uri: trimmed.to_string(),
        preview_code: info.code,
        period: info.period,
    })
}

// --- Minimal Pure-Rust Protobuf Decoder for Google Authenticator `otpauth-migration://` ---

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let byte = buf[*pos];
        *pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Some(slice)
}

fn skip_wire_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            if *pos <= buf.len() { Some(()) } else { None }
        }
        2 => {
            read_len_delimited(buf, pos)?;
            Some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            if *pos <= buf.len() { Some(()) } else { None }
        }
        _ => None,
    }
}

fn parse_migration_otp_params(buf: &[u8]) -> Option<ScannedTotpAccount> {
    let mut pos = 0usize;
    let mut secret_bytes = Zeroizing::new(Vec::<u8>::new());
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = 1u64; // 1 = SHA1, 2 = SHA256, 3 = SHA512
    let mut digits = 1u64; // 1 = 6 digits, 2 = 8 digits
    let mut otp_type = 2u64; // 1 = HOTP, 2 = TOTP

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        match (field_num, wire_type) {
            (1, 2) => {
                let s = read_len_delimited(buf, &mut pos)?;
                secret_bytes = Zeroizing::new(s.to_vec());
            }
            (2, 2) => {
                let s = read_len_delimited(buf, &mut pos)?;
                name = String::from_utf8_lossy(s).trim().to_string();
            }
            (3, 2) => {
                let s = read_len_delimited(buf, &mut pos)?;
                issuer = String::from_utf8_lossy(s).trim().to_string();
            }
            (4, 0) => algorithm = read_varint(buf, &mut pos)?,
            (5, 0) => digits = read_varint(buf, &mut pos)?,
            (6, 0) => otp_type = read_varint(buf, &mut pos)?,
            _ => skip_wire_field(buf, &mut pos, wire_type)?,
        }
    }

    // Only import TOTP entries (type 0 unspecified or 2 = TOTP) with non-empty secrets
    if secret_bytes.is_empty() || (otp_type != 0 && otp_type != 2) {
        return None;
    }

    let b32 = encode_base32_secret(&secret_bytes);
    // Reject unsupported algorithms such as MD5 (4) rather than silently generating wrong SHA1 codes
    let alg_str = match algorithm {
        0 | 1 => "SHA1",
        2 => "SHA256",
        3 => "SHA512",
        _ => return None,
    };
    let digit_count = match digits {
        0 | 1 => 6,
        2 => 8,
        _ => return None,
    };

    let (clean_issuer, clean_account) = if !issuer.is_empty() {
        let acc = name
            .strip_prefix(&format!("{}:", issuer))
            .unwrap_or(&name)
            .trim()
            .to_string();
        (issuer.clone(), acc)
    } else if let Some((l_iss, l_acc)) = name.split_once(':') {
        (l_iss.trim().to_string(), l_acc.trim().to_string())
    } else {
        (
            if name.is_empty() {
                "Google Authenticator".to_string()
            } else {
                name.clone()
            },
            name.clone(),
        )
    };

    let label = if clean_account.is_empty() {
        percent_encode_component(&clean_issuer)
    } else {
        format!(
            "{}:{}",
            percent_encode_component(&clean_issuer),
            percent_encode_component(&clean_account)
        )
    };
    let uri = format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm={}&digits={}&period=30",
        label,
        *b32,
        percent_encode_component(&clean_issuer),
        alg_str,
        digit_count
    );

    let info = compute_item_totp(&uri).ok()?;
    Some(ScannedTotpAccount {
        issuer: clean_issuer,
        account_name: clean_account,
        secret_or_uri: uri,
        preview_code: info.code,
        period: info.period,
    })
}

fn parse_google_migration_uri(uri: &str) -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    let trimmed = uri.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let (_, query) = without_fragment
        .split_once('?')
        .ok_or(QrScanError::NotATotpQr)?;
    let mut data_b64: Option<Zeroizing<String>> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("data") {
                // Keep `+` literal in base64 payload; recover spaces below
                data_b64 = Some(Zeroizing::new(percent_decode(v, false)));
                break;
            }
        }
    }
    let b64_str = data_b64.ok_or(QrScanError::NotATotpQr)?;
    // Accept standard, unpadded, and URL-safe Base64 (recovering '+' from spaces if form-decoded)
    let normalized_b64 = Zeroizing::new(
        b64_str
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\t' | '='))
            .map(|c| match c {
                ' ' | '-' => '+',
                '_' => '/',
                other => other,
            })
            .collect::<String>(),
    );
    let raw = Zeroizing::new(
        B64_NO_PAD
            .decode(normalized_b64.as_bytes())
            .map_err(|_| QrScanError::NotATotpQr)?,
    );

    let mut pos = 0usize;
    let mut accounts = Vec::new();
    while pos < raw.len() {
        let Some(tag) = read_varint(&raw, &mut pos) else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        if field_num == 1 && wire_type == 2 {
            let Some(chunk) = read_len_delimited(&raw, &mut pos) else {
                break;
            };
            if let Some(acc) = parse_migration_otp_params(chunk) {
                accounts.push(acc);
            }
        } else if skip_wire_field(&raw, &mut pos, wire_type).is_none() {
            break;
        }
    }

    if accounts.is_empty() {
        Err(QrScanError::NotATotpQr)
    } else {
        Ok(accounts)
    }
}

/// Heuristic check so raw Base32 fallback accepts genuine setup keys (contiguous or 4-char grouped,
/// uniform casing) while rejecting ordinary English prose QR codes like "WELCOME TO OUR COFFEE SHOP".
fn looks_like_raw_base32_setup_key(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return false;
    }
    // Reject mixed-case prose (all alphabetic characters must be uniformly uppercase or lowercase)
    let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
    if has_upper && has_lower {
        return false;
    }
    // If whitespace or hyphens are used as visual separators, require uniform 4-char grouping
    // (like "JBSW Y3DP EHPK 3PXP" or "JBSW-Y3DP-EHPK-3PXP"), rejecting prose word lengths.
    if trimmed.contains(|c: char| c.is_whitespace() || c == '-') {
        let groups: Vec<&str> = trimmed
            .split(|c: char| c.is_whitespace() || c == '-')
            .filter(|g| !g.is_empty())
            .collect();
        if groups.len() > 1 {
            let leading_all_four = groups[..groups.len() - 1].iter().all(|g| g.len() == 4);
            let last_ok = groups
                .last()
                .map(|g| !g.is_empty() && g.len() <= 4)
                .unwrap_or(false);
            if !leading_all_four || !last_ok {
                return false;
            }
        }
    }
    true
}

/// Parses decoded QR text into one or more validated TOTP accounts.
/// Supports `otpauth://totp/...`, Google Authenticator `otpauth-migration://offline?data=...`,
/// and raw Base32 setup keys.
pub fn parse_totp_qr_payload(payload: &str) -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    let trimmed = payload.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("otpauth://totp/") {
        return Ok(vec![parse_single_otpauth_uri(trimmed)?]);
    }
    if lower.starts_with("otpauth-migration://") {
        return parse_google_migration_uri(trimmed);
    }
    // Fallback: raw Base32 TOTP secret (at least 10 bytes / 16 base32 chars)
    if looks_like_raw_base32_setup_key(trimmed) {
        if let Ok(raw) = decode_base32_secret(trimmed) {
            if raw.len() >= 10 {
                let clean_b32 = encode_base32_secret(&raw);
                let info = compute_item_totp(&clean_b32).map_err(|_| QrScanError::NotATotpQr)?;
                return Ok(vec![ScannedTotpAccount {
                    issuer: "Authenticator Account".to_string(),
                    account_name: String::new(),
                    secret_or_uri: clean_b32.to_string(),
                    preview_code: info.code,
                    period: info.period,
                }]);
            }
        }
    }
    Err(QrScanError::NotATotpQr)
}

fn decode_qr_strings_from_gray(gray: &GrayImage) -> Vec<Zeroizing<String>> {
    let mut prepared = rqrr::PreparedImage::prepare(gray.clone());
    let grids = prepared.detect_grids();
    let mut out = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            if !content.trim().is_empty() {
                out.push(Zeroizing::new(content));
            }
        }
    }
    out
}

/// Scans a grayscale image for TOTP QR codes, automatically retrying inverted (dark-mode)
/// and downscaled (4K/HiDPI screenshot) variants if needed.
pub fn scan_totp_qr_from_gray(gray: &GrayImage) -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    let mut saw_any_qr = false;

    let mut try_gray = |img: &GrayImage| -> Option<Vec<ScannedTotpAccount>> {
        let strings = decode_qr_strings_from_gray(img);
        if !strings.is_empty() {
            saw_any_qr = true;
        }
        let mut found = Vec::new();
        for s in strings {
            if let Ok(mut accs) = parse_totp_qr_payload(&s) {
                found.append(&mut accs);
            }
        }
        if found.is_empty() {
            None
        } else {
            Some(found)
        }
    };

    // 1. Direct full-resolution scan
    if let Some(accs) = try_gray(gray) {
        return Ok(accs);
    }

    // 2. Inverted grayscale (handles dark-mode / white-on-black QR codes)
    let mut inverted = gray.clone();
    for p in inverted.pixels_mut() {
        p.0[0] = 255u8.saturating_sub(p.0[0]);
    }
    let inv_res = try_gray(&inverted);
    inverted.as_mut().zeroize();
    if let Some(accs) = inv_res {
        return Ok(accs);
    }

    // 3. Downscaled pass (both normal and dark-mode inverted) for 4K / multi-monitor screenshots
    if gray.width() > 1600 || gray.height() > 1600 {
        let mut half = DynamicImage::ImageLuma8(gray.clone())
            .resize(
                (gray.width() / 2).max(1),
                (gray.height() / 2).max(1),
                image::imageops::FilterType::Triangle,
            )
            .to_luma8();
        let half_res = try_gray(&half);
        if let Some(accs) = half_res {
            half.as_mut().zeroize();
            return Ok(accs);
        }
        for p in half.pixels_mut() {
            p.0[0] = 255u8.saturating_sub(p.0[0]);
        }
        let half_inv_res = try_gray(&half);
        half.as_mut().zeroize();
        if let Some(accs) = half_inv_res {
            return Ok(accs);
        }
    }

    if saw_any_qr {
        Err(QrScanError::NotATotpQr)
    } else {
        Err(QrScanError::NoQrFound)
    }
}

/// Decodes an image file in memory (PNG, JPEG, WebP, BMP, GIF) and scans it for TOTP QR codes.
pub fn scan_totp_qr_from_image_bytes(bytes: &[u8]) -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    let mut gray = decode_image_bytes_to_gray(bytes)?;
    let res = scan_totp_qr_from_gray(&gray);
    gray.as_mut().zeroize();
    res
}

/// Reads an image file from disk into a bounded zeroizing buffer and scans it for TOTP QR codes.
pub fn scan_totp_qr_from_file(path: &Path) -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(QrScanError::InvalidImage("Not a regular file".to_string()));
    }
    if meta.len() > MAX_QR_IMAGE_BYTES {
        return Err(QrScanError::FileTooLarge);
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_QR_IMAGE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_QR_IMAGE_BYTES {
        return Err(QrScanError::FileTooLarge);
    }
    scan_totp_qr_from_image_bytes(&raw)
}

fn bgra_to_gray_image(width: u32, height: u32, bgra: &[u8], top_down: bool) -> Option<GrayImage> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || bgra.len() < w.checked_mul(h)?.checked_mul(4)? {
        return None;
    }
    let mut luma = Zeroizing::new(vec![0u8; w.checked_mul(h)?]);
    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let src_row = src_y * w * 4;
        let dst_row = y * w;
        for x in 0..w {
            let idx = src_row + x * 4;
            let b = bgra[idx] as u32;
            let g = bgra[idx + 1] as u32;
            let r = bgra[idx + 2] as u32;
            // Rec.601 luma
            luma[dst_row + x] = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
        }
    }
    // Move ownership directly into GrayImage without duplicating an unzeroized copy
    let raw_vec = std::mem::take(&mut *luma);
    ImageBuffer::<Luma<u8>, Vec<u8>>::from_raw(width, height, raw_vec)
}

#[cfg(windows)]
mod win_capture {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::thread;
    use std::time::Duration;
    use windows::core::w;
    use windows::Win32::Foundation::{HGLOBAL, HWND};
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
        DIB_RGB_COLORS, HBITMAP, HDC, SRCCOPY,
    };
    use windows::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows::Win32::System::Ole::CF_DIB;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    fn open_clipboard_retry() -> Result<(), QrScanError> {
        for _ in 0..8 {
            unsafe {
                if OpenClipboard(HWND::default()).is_ok() {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(12));
        }
        Err(QrScanError::WindowsCaptureFailed(
            "Windows clipboard is busy".to_string(),
        ))
    }

    /// Reads an image directly from the Windows clipboard (`PNG` format or `CF_DIB`) into RAM.
    pub fn read_clipboard_gray_image() -> Result<GrayImage, QrScanError> {
        open_clipboard_retry()?;

        let result = (|| -> Result<GrayImage, QrScanError> {
            unsafe {
                // 1. Prefer lossless PNG clipboard format if present (used by Snipping Tool & browsers)
                let png_fmt = RegisterClipboardFormatW(w!("PNG"));
                if png_fmt != 0 && IsClipboardFormatAvailable(png_fmt).is_ok() {
                    if let Ok(handle) = GetClipboardData(png_fmt) {
                        if !handle.0.is_null() {
                            let hmem = HGLOBAL(handle.0);
                            let sz = GlobalSize(hmem);
                            if sz > MAX_QR_IMAGE_BYTES as usize {
                                return Err(QrScanError::FileTooLarge);
                            }
                            let ptr = GlobalLock(hmem) as *const u8;
                            if !ptr.is_null() && sz > 8 {
                                let bytes =
                                    Zeroizing::new(std::slice::from_raw_parts(ptr, sz).to_vec());
                                let _ = GlobalUnlock(hmem);
                                if let Ok(gray) = decode_image_bytes_to_gray(&bytes) {
                                    return Ok(gray);
                                }
                            } else if !ptr.is_null() {
                                let _ = GlobalUnlock(hmem);
                            }
                        }
                    }
                }

                // 2. Standard CF_DIB (24-bit or 32-bit Windows screenshot bitmap)
                if IsClipboardFormatAvailable(CF_DIB.0 as u32).is_ok() {
                    let handle = GetClipboardData(CF_DIB.0 as u32)
                        .map_err(|_| QrScanError::NoClipboardImage)?;
                    if handle.0.is_null() {
                        return Err(QrScanError::NoClipboardImage);
                    }
                    let hmem = HGLOBAL(handle.0);
                    let sz = GlobalSize(hmem);
                    if sz > MAX_QR_IMAGE_BYTES as usize {
                        return Err(QrScanError::FileTooLarge);
                    }
                    let ptr = GlobalLock(hmem) as *const u8;
                    if ptr.is_null() || sz < size_of::<BITMAPINFOHEADER>() {
                        if !ptr.is_null() {
                            let _ = GlobalUnlock(hmem);
                        }
                        return Err(QrScanError::NoClipboardImage);
                    }
                    let raw = Zeroizing::new(std::slice::from_raw_parts(ptr, sz).to_vec());
                    let _ = GlobalUnlock(hmem);

                    // Decode CF_DIB directly without synthetic header offset overflow bugs
                    use image::ImageDecoder;
                    let mut decoder =
                        image::codecs::bmp::BmpDecoder::new_without_file_header(Cursor::new(&*raw))
                            .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
                    decoder
                        .set_limits(qr_image_limits())
                        .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
                    let img = DynamicImage::from_decoder(decoder)
                        .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
                    return Ok(to_luma_white_bg(&img));
                }

                Err(QrScanError::NoClipboardImage)
            }
        })();

        unsafe {
            let _ = CloseClipboard();
        }
        result
    }

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = ReleaseDC(HWND::default(), self.0);
            }
        }
    }

    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = DeleteDC(self.0);
            }
        }
    }

    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = DeleteObject(self.0);
            }
        }
    }

    /// Captures the current Windows virtual desktop directly into zeroized memory (no disk files).
    pub fn capture_virtual_screen_gray() -> Result<GrayImage, QrScanError> {
        unsafe {
            let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if w <= 0 || h <= 0 {
                return Err(QrScanError::WindowsCaptureFailed(
                    "Desktop dimensions unavailable".to_string(),
                ));
            }

            let byte_len = (w as usize)
                .checked_mul(h as usize)
                .and_then(|px| px.checked_mul(4))
                .ok_or_else(|| {
                    QrScanError::WindowsCaptureFailed("Desktop dimensions overflow".to_string())
                })?;
            if byte_len > MAX_SCREEN_CAPTURE_BYTES {
                return Err(QrScanError::FileTooLarge);
            }

            let screen_dc = GetDC(HWND::default());
            if screen_dc.is_invalid() {
                return Err(QrScanError::WindowsCaptureFailed(
                    "GetDC failed".to_string(),
                ));
            }
            let _screen_guard = ScreenDcGuard(screen_dc);

            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_invalid() {
                return Err(QrScanError::WindowsCaptureFailed(
                    "CreateCompatibleDC failed".to_string(),
                ));
            }
            let _mem_guard = MemDcGuard(mem_dc);

            let hbmp = CreateCompatibleBitmap(screen_dc, w, h);
            if hbmp.is_invalid() {
                return Err(QrScanError::WindowsCaptureFailed(
                    "CreateCompatibleBitmap failed".to_string(),
                ));
            }
            let _bmp_guard = BitmapGuard(hbmp);

            let old_obj = SelectObject(mem_dc, hbmp);
            if old_obj.is_invalid() {
                return Err(QrScanError::WindowsCaptureFailed(
                    "SelectObject failed".to_string(),
                ));
            }
            let blt_ok = BitBlt(
                mem_dc,
                0,
                0,
                w,
                h,
                screen_dc,
                x,
                y,
                SRCCOPY | CAPTUREBLT,
            )
            .is_ok();
            // Win32 GetDIBits contract: deselect hbmp from mem_dc BEFORE calling GetDIBits!
            SelectObject(mem_dc, old_obj);

            if !blt_ok {
                return Err(QrScanError::WindowsCaptureFailed(
                    "BitBlt failed".to_string(),
                ));
            }

            let mut pixels = Zeroizing::new(vec![0u8; byte_len]);
            let mut bi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let scanlines = GetDIBits(
                mem_dc,
                hbmp,
                0,
                h as u32,
                Some(pixels.as_mut_ptr() as *mut c_void),
                &mut bi,
                DIB_RGB_COLORS,
            );

            if scanlines == 0 {
                return Err(QrScanError::WindowsCaptureFailed(
                    "GetDIBits failed".to_string(),
                ));
            }

            bgra_to_gray_image(w as u32, h as u32, &pixels, true).ok_or_else(|| {
                QrScanError::WindowsCaptureFailed("Failed to convert desktop pixels".to_string())
            })
        }
    }
}

pub fn scan_totp_qr_from_clipboard() -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    #[cfg(windows)]
    {
        let mut gray = win_capture::read_clipboard_gray_image()?;
        let res = scan_totp_qr_from_gray(&gray);
        gray.as_mut().zeroize();
        res
    }
    #[cfg(not(windows))]
    {
        Err(QrScanError::WindowsCaptureFailed(
            "Clipboard image scan is only supported on Windows".to_string(),
        ))
    }
}

pub fn scan_totp_qr_from_screen() -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    #[cfg(windows)]
    {
        let mut gray = win_capture::capture_virtual_screen_gray()?;
        let res = scan_totp_qr_from_gray(&gray);
        gray.as_mut().zeroize();
        res
    }
    #[cfg(not(windows))]
    {
        Err(QrScanError::WindowsCaptureFailed(
            "Live screen QR scan is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcode::QrCode;

    /// Renders a QR code into a grayscale PNG byte buffer (simulating a browser screenshot!).
    fn render_qr_png(content: &str, inverted: bool) -> Vec<u8> {
        let code = QrCode::new(content.as_bytes()).unwrap();
        let modules = code.width();
        let scale = 6usize;
        let quiet = 4usize;
        let img_dim = ((modules + quiet * 2) * scale) as u32;
        let bg = if inverted { 0u8 } else { 255u8 };
        let fg = if inverted { 255u8 } else { 0u8 };
        let mut gray = GrayImage::from_pixel(img_dim, img_dim, Luma([bg]));

        for y in 0..modules {
            for x in 0..modules {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = ((x + quiet) * scale + dx) as u32;
                            let py = ((y + quiet) * scale + dy) as u32;
                            gray.put_pixel(px, py, Luma([fg]));
                        }
                    }
                }
            }
        }

        let mut png_bytes = Vec::new();
        let mut cursor = std::io::Cursor::new(&mut png_bytes);
        DynamicImage::ImageLuma8(gray)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .unwrap();
        png_bytes
    }

    #[test]
    fn test_scan_standard_otpauth_qr_normal_and_dark_mode() {
        let uri = "otpauth://totp/GitHub:aneeq%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30";

        // 1. Standard light-background QR screenshot
        let png = render_qr_png(uri, false);
        let accounts = scan_totp_qr_from_image_bytes(&png).unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].issuer, "GitHub");
        assert_eq!(accounts[0].account_name, "aneeq@example.com");
        assert_eq!(accounts[0].secret_or_uri, uri);
        assert_eq!(accounts[0].preview_code.len(), 6);

        // 2. Inverted dark-mode QR screenshot
        let dark_png = render_qr_png(uri, true);
        let dark_accounts = scan_totp_qr_from_image_bytes(&dark_png).unwrap();
        assert_eq!(dark_accounts.len(), 1);
        assert_eq!(dark_accounts[0].issuer, "GitHub");
        assert_eq!(dark_accounts[0].preview_code, accounts[0].preview_code);
    }

    #[test]
    fn test_scan_non_totp_qr_is_rejected_cleanly() {
        let url_png = render_qr_png("https://example.com/hello", false);
        let err = scan_totp_qr_from_image_bytes(&url_png);
        assert!(matches!(err, Err(QrScanError::NotATotpQr)));
    }

    #[test]
    fn test_parse_google_authenticator_migration_qr() {
        // Build a synthetic protobuf MigrationPayload with 1 TOTP account:
        // secret = b"Hello!\xde\xad\xbe\xef" (JBSWY3DPEHPK3PXP), name = "alice@gmail.com", issuer = "Google"
        let secret = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
        let mut otp_param = Vec::new();
        // field 1 (secret, wire 2)
        otp_param.push((1 << 3) | 2);
        otp_param.push(secret.len() as u8);
        otp_param.extend_from_slice(&secret);
        // field 2 (name, wire 2)
        let name = b"alice@gmail.com";
        otp_param.push((2 << 3) | 2);
        otp_param.push(name.len() as u8);
        otp_param.extend_from_slice(name);
        // field 3 (issuer, wire 2)
        let issuer = b"Google";
        otp_param.push((3 << 3) | 2);
        otp_param.push(issuer.len() as u8);
        otp_param.extend_from_slice(issuer);
        // field 6 (type = 2 TOTP, wire 0)
        otp_param.push(6 << 3);
        otp_param.push(2);

        let mut payload = Vec::new();
        payload.push((1 << 3) | 2);
        payload.push(otp_param.len() as u8);
        payload.extend_from_slice(&otp_param);

        let encoded = percent_encode_component(
            &base64::engine::general_purpose::STANDARD.encode(&payload),
        );
        let migration_uri = format!("otpauth-migration://offline?data={}", encoded);

        let png = render_qr_png(&migration_uri, false);
        let accounts = scan_totp_qr_from_image_bytes(&png).unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].issuer, "Google");
        assert_eq!(accounts[0].account_name, "alice@gmail.com");
        assert!(accounts[0].secret_or_uri.contains("secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(accounts[0].preview_code.len(), 6);
    }

    #[test]
    fn test_qr_transparent_png_plus_label_and_prose_rejection() {
        // 1. Transparent RGBA PNG QR (black modules on transparent alpha=0 background) must decode cleanly! (HIGH-33)
        let uri = "otpauth://totp/Acme+Bank:user+tag%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme+Bank";
        let code = QrCode::new(uri.as_bytes()).unwrap();
        let modules = code.width();
        let scale = 6usize;
        let quiet = 4usize;
        let dim = ((modules + quiet * 2) * scale) as u32;
        let mut rgba = image::RgbaImage::from_pixel(dim, dim, image::Rgba([0, 0, 0, 0]));
        for y in 0..modules {
            for x in 0..modules {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            rgba.put_pixel(
                                ((x + quiet) * scale + dx) as u32,
                                ((y + quiet) * scale + dy) as u32,
                                image::Rgba([0, 0, 0, 255]),
                            );
                        }
                    }
                }
            }
        }
        let mut png_bytes = Vec::new();
        let mut cursor = std::io::Cursor::new(&mut png_bytes);
        DynamicImage::ImageRgba8(rgba)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .unwrap();

        let accounts = scan_totp_qr_from_image_bytes(&png_bytes).unwrap();
        assert_eq!(accounts.len(), 1);
        // '+' in path label MUST stay literal '+' (not converted to space! HIGH-34)
        assert_eq!(accounts[0].account_name, "user+tag@example.com");

        // 2. Ordinary English prose QR must NOT be accepted as a raw Base32 setup key (HIGH-36)
        assert!(!looks_like_raw_base32_setup_key("HELLO WORLD THIS IS JUST A NOTE"));
        assert!(looks_like_raw_base32_setup_key("JBSW Y3DP EHPK 3PXP"));
    }
}
