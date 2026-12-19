use base32::Alphabet;
use qrcode::{render::svg, QrCode};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;
use totp_rs::{Algorithm, TOTP};
use zeroize::Zeroizing;

pub const TOTP_SECRET_LEN: usize = 20; // 160-bit secret per RFC 4226 / Google Authenticator
pub const TOTP_DIGITS: usize = 6;
pub const TOTP_PERIOD: u64 = 30;
pub const RECOVERY_CODE_COUNT: usize = 8;

const RECOVERY_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

#[derive(Debug, Error)]
pub enum TotpError {
    #[error("Invalid TOTP secret or otpauth URI")]
    InvalidSecret,
    #[error("Failed to render QR code")]
    QrRenderFailed,
    #[error("System clock error")]
    ClockError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCodeInfo {
    pub code: String,
    pub period: u64,
    pub remaining_secs: u64,
}

pub fn current_unix_secs() -> Result<u64, TotpError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| TotpError::ClockError)
}

/// Generates a 160-bit (20-byte) CSPRNG TOTP secret.
pub fn generate_totp_secret() -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0u8; TOTP_SECRET_LEN]);
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Encodes raw secret bytes into unpadded RFC 4648 Base32 (Google Authenticator format).
pub fn encode_base32_secret(secret: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(base32::encode(
        Alphabet::Rfc4648 { padding: false },
        secret,
    ))
}

/// Decodes a Base32 string (case-insensitive, strips spaces/dashes/padding) into raw bytes.
pub fn decode_base32_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(TotpError::InvalidSecret);
    }
    let decoded = base32::decode(Alphabet::Rfc4648 { padding: false }, &cleaned)
        .ok_or(TotpError::InvalidSecret)?;
    if decoded.is_empty() {
        return Err(TotpError::InvalidSecret);
    }
    Ok(Zeroizing::new(decoded))
}

/// Builds the exact Google Authenticator compatible otpauth URI for IronVault.
pub fn build_ironvault_otpauth_uri(secret_bytes: &[u8]) -> Zeroizing<String> {
    let b32 = encode_base32_secret(secret_bytes);
    Zeroizing::new(format!(
        "otpauth://totp/IronVault:Personal?secret={}&issuer=IronVault&algorithm=SHA1&digits=6&period=30",
        &*b32
    ))
}

/// Renders an inline SVG QR code 100% offline using the `qrcode` crate.
pub fn render_qr_svg(data: &str) -> Result<String, TotpError> {
    let code = QrCode::new(data.as_bytes()).map_err(|_| TotpError::QrRenderFailed)?;
    let svg = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(svg::Color("#09090b"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg)
}

/// Generates a 6-digit RFC 6238 SHA-1 TOTP code at the specified unix timestamp.
pub fn generate_totp_code_at(secret: &[u8], unix_time: u64) -> Result<String, TotpError> {
    let totp = TOTP::new_unchecked(
        Algorithm::SHA1,
        TOTP_DIGITS,
        1,
        TOTP_PERIOD,
        secret.to_vec(),
        Some("IronVault".to_string()),
        "Personal".to_string(),
    );
    Ok(totp.generate(unix_time))
}

/// Verifies a 6-digit TOTP code allowing ±1 time step (30s) clock drift.
/// Returns `Some(matched_step)` if valid, using constant-time comparison.
pub fn verify_totp_at(secret: &[u8], submitted_code: &str, unix_time: u64) -> Option<u64> {
    let cleaned: String = submitted_code
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if cleaned.len() != TOTP_DIGITS {
        return None;
    }

    let totp = TOTP::new_unchecked(
        Algorithm::SHA1,
        TOTP_DIGITS,
        1,
        TOTP_PERIOD,
        secret.to_vec(),
        Some("IronVault".to_string()),
        "Personal".to_string(),
    );

    let current_step = unix_time / TOTP_PERIOD;
    let candidate_steps = [
        current_step.saturating_sub(1),
        current_step,
        current_step.saturating_add(1),
    ];

    for step in candidate_steps {
        let expected = totp.generate(step * TOTP_PERIOD);
        if expected.as_bytes().ct_eq(cleaned.as_bytes()).into() {
            return Some(step);
        }
    }

    None
}

/// Computes a live TOTP code + remaining countdown seconds for a stored website login item.
/// Accepts either an `otpauth://totp/...` URI or a raw Base32 secret.
pub fn compute_item_totp(secret_or_uri: &str) -> Result<TotpCodeInfo, TotpError> {
    let now = current_unix_secs()?;
    compute_item_totp_at(secret_or_uri, now)
}

pub fn compute_item_totp_at(secret_or_uri: &str, unix_time: u64) -> Result<TotpCodeInfo, TotpError> {
    let trimmed = secret_or_uri.trim();
    if trimmed.is_empty() {
        return Err(TotpError::InvalidSecret);
    }

    let totp = if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        TOTP::from_url_unchecked(trimmed).map_err(|_| TotpError::InvalidSecret)?
    } else {
        let raw = decode_base32_secret(trimmed)?;
        TOTP::new_unchecked(
            Algorithm::SHA1,
            TOTP_DIGITS,
            1,
            TOTP_PERIOD,
            raw.to_vec(),
            None,
            "Account".to_string(),
        )
    };

    let period = totp.step.max(1);
    let code = totp.generate(unix_time);
    let remaining_secs = period - (unix_time % period);

    Ok(TotpCodeInfo {
        code,
        period,
        remaining_secs,
    })
}

/// Generates 8 single-use 16-character emergency recovery codes (`XXXX-XXXX-XXXX-XXXX`).
pub fn generate_recovery_codes() -> Vec<Zeroizing<String>> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut s = String::with_capacity(19);
        for i in 0..16 {
            if i > 0 && i % 4 == 0 {
                s.push('-');
            }
            let idx = OsRng.gen_range(0..RECOVERY_ALPHABET.len());
            s.push(RECOVERY_ALPHABET[idx] as char);
        }
        codes.push(Zeroizing::new(s));
    }
    codes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_totp_uri_and_offline_qr_svg() {
        let secret = generate_totp_secret();
        assert_eq!(secret.len(), 20);
        let uri = build_ironvault_otpauth_uri(&secret);
        assert!(uri.starts_with("otpauth://totp/IronVault:Personal?secret="));
        assert!(uri.ends_with("&issuer=IronVault&algorithm=SHA1&digits=6&period=30"));

        let svg = render_qr_svg(&uri).expect("QR SVG should render offline");
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn test_totp_verification_clock_drift() {
        let secret = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
        let t0 = 1_700_000_010u64;
        let code_prev = generate_totp_code_at(&secret, t0 - 30).unwrap();
        let code_curr = generate_totp_code_at(&secret, t0).unwrap();
        let code_next = generate_totp_code_at(&secret, t0 + 30).unwrap();
        let code_far = generate_totp_code_at(&secret, t0 + 90).unwrap();

        assert_eq!(verify_totp_at(&secret, &code_prev, t0), Some((t0 / 30) - 1));
        assert_eq!(verify_totp_at(&secret, &code_curr, t0), Some(t0 / 30));
        assert_eq!(verify_totp_at(&secret, &code_next, t0), Some((t0 / 30) + 1));
        assert_eq!(verify_totp_at(&secret, &code_far, t0), None);
    }

    #[test]
    fn test_website_item_totp_uri_and_base32() {
        let t0 = 1_700_000_010u64;
        let info_b32 = compute_item_totp_at("JBSW Y3DP EHPK 3PXP", t0).unwrap();
        let info_uri = compute_item_totp_at(
            "otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
            t0,
        )
        .unwrap();
        assert_eq!(info_b32.code, info_uri.code);
        assert_eq!(info_b32.code.len(), 6);
        assert_eq!(info_b32.period, 30);
        assert!(info_b32.remaining_secs >= 1 && info_b32.remaining_secs <= 30);
    }

    #[test]
    fn test_recovery_code_format() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), 8);
        for c in codes {
            assert_eq!(c.len(), 19);
            assert_eq!(&c[4..5], "-");
            assert_eq!(&c[9..10], "-");
            assert_eq!(&c[14..15], "-");
        }
    }
}
