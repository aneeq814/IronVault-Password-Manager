use base32::Alphabet;
use percent_encoding::percent_decode_str;
use qrcode::{render::svg, QrCode};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;
use totp_rs::{Algorithm, TOTP};
use url::Url;
use zeroize::Zeroizing;

pub const TOTP_SECRET_LEN: usize = 20; // 160-bit secret per RFC 4226 / Google Authenticator
pub const TOTP_DIGITS: usize = 6;
pub const TOTP_PERIOD: u64 = 30;
pub const MIN_TOTP_DIGITS: usize = 6;
pub const MAX_TOTP_DIGITS: usize = 8;
pub const MIN_TOTP_PERIOD: u64 = 1;
pub const MAX_TOTP_PERIOD: u64 = 3600;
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

/// Decodes a Base32 string (case-insensitive, strips spaces/dashes and trailing `=` padding) into raw bytes.
pub fn decode_base32_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let stripped = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>(),
    );
    let cleaned = stripped.trim_end_matches('=');
    // Reject mid-string padding or empty secrets
    if cleaned.is_empty() || cleaned.contains('=') {
        return Err(TotpError::InvalidSecret);
    }
    let decoded = base32::decode(Alphabet::Rfc4648 { padding: false }, cleaned)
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
        *b32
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
    if secret.is_empty() {
        return Err(TotpError::InvalidSecret);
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
    Ok(totp.generate(unix_time))
}

/// Verifies a 6-digit TOTP code allowing ±1 time step (30s) clock drift.
/// Returns `Some(matched_step)` if valid, using constant-time comparison.
pub fn verify_totp_at(secret: &[u8], submitted_code: &str, unix_time: u64) -> Option<u64> {
    if secret.is_empty() {
        return None;
    }
    // Only ignore whitespace and hyphens; reject arbitrary non-digit garbage like "abc123def456".
    let cleaned = Zeroizing::new(
        submitted_code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>(),
    );
    if cleaned.len() != TOTP_DIGITS || !cleaned.chars().all(|c| c.is_ascii_digit()) {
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
        let expected = Zeroizing::new(totp.generate(step * TOTP_PERIOD));
        if expected.as_bytes().ct_eq(cleaned.as_bytes()).into() {
            return Some(step);
        }
    }

    None
}

/// Strict, panic-free RFC 6238 / Key URI Format parser for `otpauth://totp/...` URIs.
/// Avoids all panics in `totp-rs::from_url_unchecked` (`period=0`, `digits>=10`/`32`, hostless
/// `otpauth://`) and accepts real-world padded/lowercase Base32 secrets, hyphenated algorithm
/// names, uppercase query keys, and label-vs-query issuer variations.
fn parse_otpauth_totp_uri(uri: &str) -> Result<TOTP, TotpError> {
    let parsed = Url::parse(uri).map_err(|_| TotpError::InvalidSecret)?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(TotpError::InvalidSecret);
    }
    let host = parsed.host_str().ok_or(TotpError::InvalidSecret)?;
    if !host.eq_ignore_ascii_case("totp") {
        return Err(TotpError::InvalidSecret);
    }

    let mut secret_str: Option<Zeroizing<String>> = None;
    let mut algorithm = Algorithm::SHA1;
    let mut digits = TOTP_DIGITS;
    let mut period = TOTP_PERIOD;
    let mut query_issuer: Option<String> = None;

    for (k, v) in parsed.query_pairs() {
        let key_lower = k.to_ascii_lowercase();
        match key_lower.as_str() {
            "secret" => {
                secret_str = Some(Zeroizing::new(v.into_owned()));
            }
            "algorithm" => {
                let norm = v.trim().to_ascii_uppercase().replace('-', "");
                algorithm = match norm.as_str() {
                    "" | "SHA1" => Algorithm::SHA1,
                    "SHA256" => Algorithm::SHA256,
                    "SHA512" => Algorithm::SHA512,
                    _ => return Err(TotpError::InvalidSecret),
                };
            }
            "digits" => {
                let d: usize = v.trim().parse().map_err(|_| TotpError::InvalidSecret)?;
                if !(MIN_TOTP_DIGITS..=MAX_TOTP_DIGITS).contains(&d) {
                    return Err(TotpError::InvalidSecret);
                }
                digits = d;
            }
            "period" => {
                let p: u64 = v.trim().parse().map_err(|_| TotpError::InvalidSecret)?;
                if !(MIN_TOTP_PERIOD..=MAX_TOTP_PERIOD).contains(&p) {
                    return Err(TotpError::InvalidSecret);
                }
                period = p;
            }
            "issuer" => {
                let iss = v.trim().to_string();
                if !iss.is_empty() {
                    query_issuer = Some(iss);
                }
            }
            _ => {}
        }
    }

    let secret_val = secret_str.ok_or(TotpError::InvalidSecret)?;
    let raw_secret = decode_base32_secret(&secret_val)?;

    // Decode label once without converting `+` to space.
    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = percent_decode_str(raw_label).decode_utf8_lossy();
    let (label_issuer, account_name) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (
            Some(iss.trim().to_string()).filter(|s| !s.is_empty()),
            acc.trim().to_string(),
        ),
        None => (None, decoded_label.trim().to_string()),
    };

    let issuer = query_issuer.or(label_issuer);
    let account = if account_name.is_empty() {
        "Account".to_string()
    } else {
        account_name
    };

    Ok(TOTP::new_unchecked(
        algorithm,
        digits,
        1,
        period,
        raw_secret.to_vec(),
        issuer,
        account,
    ))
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

    let totp = if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
        parse_otpauth_totp_uri(trimmed)?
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

    // Guaranteed within MIN_TOTP_PERIOD..=MAX_TOTP_PERIOD (1..=3600) and MIN_TOTP_DIGITS..=MAX_TOTP_DIGITS (6..=8)
    let period = totp.step;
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

    #[test]
    fn test_totp_rejects_malicious_uri_and_accepts_padded_lowercase_mismatch() {
        let t0 = 1_700_000_010u64;
        // Malicious / invalid URIs must return Err cleanly (never panic or divide by zero!)
        assert!(compute_item_totp_at("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0", t0).is_err());
        assert!(compute_item_totp_at("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=99999", t0).is_err());
        assert!(compute_item_totp_at("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=32", t0).is_err());
        assert!(compute_item_totp_at("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=5", t0).is_err());
        assert!(compute_item_totp_at("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1", t0).is_err());
        assert!(compute_item_totp_at("otpauth://GitHub:user?secret=JBSWY3DPEHPK3PXP", t0).is_err());
        assert!(compute_item_totp_at("otpauth://totp/Test?secret=", t0).is_err());
        assert!(decode_base32_secret("   ---  ").is_err());

        // Real-world padded lowercase secret, hyphenated algorithm, and issuer mismatch MUST succeed!
        let padded = compute_item_totp_at(
            "otpauth://totp/Amazon:alice%40example.com?SECRET=jbswy3dpehpk3pxp====&issuer=AWS&algorithm=SHA-256&digits=8&period=30",
            t0,
        )
        .unwrap();
        assert_eq!(padded.code.len(), 8);
        assert_eq!(padded.period, 30);
    }
}
