use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use image::{DynamicImage, GrayImage, ImageBuffer, Luma};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::totp::{compute_item_totp, decode_base32_secret, encode_base32_secret};

const MAX_QR_IMAGE_BYTES: u64 = 25 * 1024 * 1024; // 25 MiB cap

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

fn percent_decode(input: &str) -> String {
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
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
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
    let (raw_label, raw_query) = match without_scheme.split_once('?') {
        Some((l, q)) => (l, q),
        None => (without_scheme, ""),
    };

    let decoded_label = percent_decode(raw_label);
    let (label_issuer, label_account) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), decoded_label.trim().to_string()),
    };

    let mut query_issuer = String::new();
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("issuer") {
                query_issuer = percent_decode(v).trim().to_string();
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
    if secret_bytes.is_empty() || otp_type == 1 {
        return None;
    }

    let b32 = encode_base32_secret(&secret_bytes);
    let alg_str = match algorithm {
        2 => "SHA256",
        3 => "SHA512",
        _ => "SHA1",
    };
    let digit_count = if digits == 2 { 8 } else { 6 };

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
        &*b32,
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
    let (_, query) = trimmed.split_once('?').ok_or(QrScanError::NotATotpQr)?;
    let mut data_b64 = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("data") {
                data_b64 = Some(percent_decode(v));
                break;
            }
        }
    }
    let b64_str = data_b64.ok_or(QrScanError::NotATotpQr)?;
    // Google Authenticator sometimes includes spaces where '+' was decoded
    let normalized_b64 = Zeroizing::new(b64_str.replace(' ', "+"));
    let raw = Zeroizing::new(
        B64.decode(normalized_b64.as_bytes())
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
    if let Some(accs) = try_gray(&inverted) {
        return Ok(accs);
    }

    // 3. Downscaled pass for very large 4K / multi-monitor screenshots
    if gray.width() > 1600 || gray.height() > 1600 {
        let half = DynamicImage::ImageLuma8(gray.clone())
            .resize(
                gray.width() / 2,
                gray.height() / 2,
                image::imageops::FilterType::Triangle,
            )
            .to_luma8();
        if let Some(accs) = try_gray(&half) {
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
    let dyn_img = image::load_from_memory(bytes)
        .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
    let gray = dyn_img.to_luma8();
    scan_totp_qr_from_gray(&gray)
}

/// Reads an image file from disk into a zeroizing buffer and scans it for TOTP QR codes.
pub fn scan_totp_qr_from_file(path: &Path) -> Result<Vec<ScannedTotpAccount>, QrScanError> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_QR_IMAGE_BYTES {
        return Err(QrScanError::FileTooLarge);
    }
    let raw = Zeroizing::new(fs::read(path)?);
    scan_totp_qr_from_image_bytes(&raw)
}

fn bgra_to_gray_image(width: u32, height: u32, bgra: &[u8], top_down: bool) -> Option<GrayImage> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || bgra.len() < w.checked_mul(h)?.checked_mul(4)? {
        return None;
    }
    let mut luma = Zeroizing::new(vec![0u8; w * h]);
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
    ImageBuffer::<Luma<u8>, Vec<u8>>::from_raw(width, height, luma.to_vec())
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
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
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
                            let hmem = HGLOBAL(handle.0 as *mut c_void);
                            let sz = GlobalSize(hmem);
                            let ptr = GlobalLock(hmem) as *const u8;
                            if !ptr.is_null() && sz > 8 {
                                let bytes =
                                    Zeroizing::new(std::slice::from_raw_parts(ptr, sz).to_vec());
                                let _ = GlobalUnlock(hmem);
                                if let Ok(img) = image::load_from_memory(&bytes) {
                                    return Ok(img.to_luma8());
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
                    let hmem = HGLOBAL(handle.0 as *mut c_void);
                    let sz = GlobalSize(hmem);
                    let ptr = GlobalLock(hmem) as *const u8;
                    if ptr.is_null() || sz < size_of::<BITMAPINFOHEADER>() {
                        if !ptr.is_null() {
                            let _ = GlobalUnlock(hmem);
                        }
                        return Err(QrScanError::NoClipboardImage);
                    }
                    let raw = Zeroizing::new(std::slice::from_raw_parts(ptr, sz).to_vec());
                    let _ = GlobalUnlock(hmem);

                    // Wrap CF_DIB in a 14-byte BITMAPFILEHEADER so `image` decodes every BITMAPINFOHEADER
                    // / BITMAPV4 / BITMAPV5 / BI_BITFIELDS / 24-bit / 32-bit layout accurately!
                    let header_size = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    let bit_count = u16::from_le_bytes([raw[14], raw[15]]);
                    let compression = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
                    let clr_used = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
                    let color_table_bytes = if clr_used > 0 {
                        clr_used * 4
                    } else if bit_count <= 8 {
                        (1u32 << bit_count) * 4
                    } else if compression == 3 && header_size == 40 {
                        // BI_BITFIELDS adds 3 DWORD masks right after a 40-byte BITMAPINFOHEADER
                        12
                    } else {
                        0
                    };
                    let pixel_offset = 14u32.saturating_add(header_size).saturating_add(color_table_bytes);
                    let total_file_size = 14u32.saturating_add(raw.len() as u32);

                    let mut bmp = Zeroizing::new(Vec::with_capacity(14 + raw.len()));
                    bmp.extend_from_slice(b"BM");
                    bmp.extend_from_slice(&total_file_size.to_le_bytes());
                    bmp.extend_from_slice(&0u32.to_le_bytes());
                    bmp.extend_from_slice(&pixel_offset.to_le_bytes());
                    bmp.extend_from_slice(&raw);

                    let img = image::load_from_memory_with_format(&bmp, image::ImageFormat::Bmp)
                        .map_err(|e| QrScanError::InvalidImage(e.to_string()))?;
                    return Ok(img.to_luma8());
                }

                Err(QrScanError::NoClipboardImage)
            }
        })();

        unsafe {
            let _ = CloseClipboard();
        }
        result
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

            let screen_dc = GetDC(HWND::default());
            if screen_dc.is_invalid() {
                return Err(QrScanError::WindowsCaptureFailed(
                    "GetDC failed".to_string(),
                ));
            }

            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_invalid() {
                let _ = ReleaseDC(HWND::default(), screen_dc);
                return Err(QrScanError::WindowsCaptureFailed(
                    "CreateCompatibleDC failed".to_string(),
                ));
            }

            let hbmp = CreateCompatibleBitmap(screen_dc, w, h);
            if hbmp.is_invalid() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(HWND::default(), screen_dc);
                return Err(QrScanError::WindowsCaptureFailed(
                    "CreateCompatibleBitmap failed".to_string(),
                ));
            }

            let old_obj = SelectObject(mem_dc, hbmp);
            let blt_ok = BitBlt(mem_dc, 0, 0, w, h, screen_dc, x, y, SRCCOPY).is_ok();

            let mut pixels = Zeroizing::new(vec![0u8; (w as usize) * (h as usize) * 4]);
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

            let scanlines = if blt_ok {
                GetDIBits(
                    mem_dc,
                    hbmp,
                    0,
                    h as u32,
                    Some(pixels.as_mut_ptr() as *mut c_void),
                    &mut bi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };

            SelectObject(mem_dc, old_obj);
            let _ = DeleteObject(hbmp);
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(HWND::default(), screen_dc);

            if !blt_ok || scanlines == 0 {
                return Err(QrScanError::WindowsCaptureFailed(
                    "BitBlt/GetDIBits failed".to_string(),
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
        let gray = win_capture::read_clipboard_gray_image()?;
        scan_totp_qr_from_gray(&gray)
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
        let gray = win_capture::capture_virtual_screen_gray()?;
        scan_totp_qr_from_gray(&gray)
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
        otp_param.push((6 << 3) | 0);
        otp_param.push(2);

        let mut payload = Vec::new();
        payload.push((1 << 3) | 2);
        payload.push(otp_param.len() as u8);
        payload.extend_from_slice(&otp_param);

        let encoded = percent_encode_component(&B64.encode(&payload));
        let migration_uri = format!("otpauth-migration://offline?data={}", encoded);

        let png = render_qr_png(&migration_uri, false);
        let accounts = scan_totp_qr_from_image_bytes(&png).unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].issuer, "Google");
        assert_eq!(accounts[0].account_name, "alice@gmail.com");
        assert!(accounts[0].secret_or_uri.contains("secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(accounts[0].preview_code.len(), 6);
    }
}
