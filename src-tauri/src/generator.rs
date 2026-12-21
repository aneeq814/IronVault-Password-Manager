use rand::{rngs::OsRng, Rng};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::wordlist::EFF_WORDLIST;

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?/~";
const AMBIGUOUS: &str = "0O1lI";

#[derive(Debug, Error)]
pub enum GeneratorError {
    #[error("Password length must be between 8 and 128")]
    InvalidLength,
    #[error("Select at least one character set")]
    NoCharsetsSelected,
    #[error("Passphrase word count must be between 4 and 10")]
    InvalidWordCount,
    #[error("Enter a valid base email address (e.g. you@domain.com)")]
    InvalidBaseEmail,
    #[error("Enter a valid custom domain (e.g. yourdomain.com)")]
    InvalidCustomDomain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordGenOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphraseCapitalization {
    None,
    Title,
    Upper,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseGenOptions {
    pub word_count: usize,
    pub separator: String,
    pub capitalization: PassphraseCapitalization,
    pub include_number: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsernameGenMode {
    RandomWord,
    PlusAddressedEmail,
    CatchAllDomain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsernameGenOptions {
    pub mode: UsernameGenMode,
    /// Number of words for RandomWord mode (1..=3, default 2)
    #[serde(default = "default_username_words")]
    pub word_count: usize,
    #[serde(default = "default_true")]
    pub capitalize: bool,
    #[serde(default = "default_true")]
    pub include_number: bool,
    #[serde(default)]
    pub separator: String,
    /// Base email for PlusAddressedEmail mode (e.g. "you@domain.com")
    #[serde(default)]
    pub base_email: String,
    /// Custom catch-all domain for CatchAllDomain mode (e.g. "yourdomain.com")
    #[serde(default)]
    pub custom_domain: String,
    /// Optional website/service name or URL to embed cleanly (e.g. "github" or "https://github.com")
    #[serde(default)]
    pub website: String,
}

fn default_username_words() -> usize {
    2
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
    pub strength_label: String,
}

fn filter_charset(chars: &str, exclude_ambiguous: bool) -> Vec<char> {
    chars
        .chars()
        .filter(|c| !exclude_ambiguous || !AMBIGUOUS.contains(*c))
        .collect()
}

pub fn strength_label_from_entropy(bits: f64) -> String {
    if bits < 40.0 {
        "Weak".to_string()
    } else if bits < 60.0 {
        "Fair".to_string()
    } else if bits < 80.0 {
        "Strong".to_string()
    } else {
        "Very Strong".to_string()
    }
}

/// Computes exact valid-space entropy (in bits) using inclusion-exclusion over the enabled sets:
/// `log2(|V|) = L * log2(|C|) + log2(sum_{S} (-1)^|S| * (1 - |union(S)|/|C|)^L)`.
fn exact_constrained_entropy_bits(length: usize, sets: &[Vec<char>], combined_len: usize) -> f64 {
    let k = sets.len();
    let c_len = combined_len as f64;
    let l_i32 = length as i32;
    let mut valid_prob = 0.0f64;
    for mask in 0usize..(1usize << k) {
        let mut excluded = 0usize;
        let mut bits_set = 0u32;
        for (i, s) in sets.iter().enumerate() {
            if (mask & (1 << i)) != 0 {
                excluded += s.len();
                bits_set += 1;
            }
        }
        let ratio = ((combined_len - excluded) as f64) / c_len;
        let term = ratio.powi(l_i32);
        if bits_set.is_multiple_of(2) {
            valid_prob += term;
        } else {
            valid_prob -= term;
        }
    }
    let unconstrained = (length as f64) * c_len.log2();
    if valid_prob > 0.0 {
        (unconstrained + valid_prob.log2()).max(0.0)
    } else {
        unconstrained
    }
}

/// Cryptographically secure random password generator (OsRng only).
/// Uses unbiased rejection sampling so every valid password satisfying all enabled sets
/// has strictly identical probability `1 / |valid|`.
pub fn generate_password(opts: &PasswordGenOptions) -> Result<GeneratedSecret, GeneratorError> {
    if opts.length < 8 || opts.length > 128 {
        return Err(GeneratorError::InvalidLength);
    }

    let mut sets: Vec<Vec<char>> = Vec::new();
    if opts.uppercase {
        sets.push(filter_charset(UPPER, opts.exclude_ambiguous));
    }
    if opts.lowercase {
        sets.push(filter_charset(LOWER, opts.exclude_ambiguous));
    }
    if opts.digits {
        sets.push(filter_charset(DIGITS, opts.exclude_ambiguous));
    }
    if opts.symbols {
        sets.push(filter_charset(SYMBOLS, opts.exclude_ambiguous));
    }

    sets.retain(|s| !s.is_empty());
    if sets.is_empty() {
        return Err(GeneratorError::NoCharsetsSelected);
    }

    let mut combined: Vec<char> = Vec::new();
    for s in &sets {
        combined.extend(s.iter().copied());
    }

    let mut result_chars: Vec<char> = Vec::with_capacity(opts.length);
    loop {
        result_chars.clear();
        for _ in 0..opts.length {
            let idx = OsRng.gen_range(0..combined.len());
            result_chars.push(combined[idx]);
        }
        let satisfies_all = sets
            .iter()
            .all(|s| result_chars.iter().any(|c| s.contains(c)));
        if satisfies_all {
            break;
        }
    }

    let value: String = result_chars.into_iter().collect();
    let entropy_bits = exact_constrained_entropy_bits(opts.length, &sets, combined.len());
    let rounded = (entropy_bits * 10.0).round() / 10.0;

    Ok(GeneratedSecret {
        value,
        entropy_bits: rounded,
        strength_label: strength_label_from_entropy(rounded),
    })
}

/// Cryptographically secure Diceware passphrase generator using bundled offline wordlist.
pub fn generate_passphrase(opts: &PassphraseGenOptions) -> Result<GeneratedSecret, GeneratorError> {
    if opts.word_count < 4 || opts.word_count > 10 {
        return Err(GeneratorError::InvalidWordCount);
    }

    let mut words: Vec<String> = Vec::with_capacity(opts.word_count);
    for _ in 0..opts.word_count {
        let idx = OsRng.gen_range(0..EFF_WORDLIST.len());
        let raw = EFF_WORDLIST[idx];
        let formatted = match opts.capitalization {
            PassphraseCapitalization::None => raw.to_string(),
            PassphraseCapitalization::Upper => raw.to_ascii_uppercase(),
            PassphraseCapitalization::Title => {
                let mut chars = raw.chars();
                match chars.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                    None => String::new(),
                }
            }
        };
        words.push(formatted);
    }

    let mut extra_bits = 0.0;
    if opts.include_number {
        let target_idx = OsRng.gen_range(0..words.len());
        let digit = OsRng.gen_range(0..100u32);
        words[target_idx].push_str(&format!("{:02}", digit));
        extra_bits = (100.0 * words.len() as f64).log2();
    }

    // Allow empty separator `""` for CamelCase passphrases (e.g. CorrectHorseBatteryStaple)
    let value = words.join(&opts.separator);
    let entropy_bits = (opts.word_count as f64) * (EFF_WORDLIST.len() as f64).log2() + extra_bits;
    let rounded = (entropy_bits * 10.0).round() / 10.0;

    Ok(GeneratedSecret {
        value,
        entropy_bits: rounded,
        strength_label: strength_label_from_entropy(rounded),
    })
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

fn is_valid_email_local(local: &str) -> bool {
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    local.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '/' | '=' | '?' | '^'
                    | '_' | '`' | '{' | '|' | '}' | '~'
            )
    })
}

fn is_valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.contains('@')
        || domain.contains("..")
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains(char::is_whitespace)
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
    }
    // TLD must contain at least one letter
    labels
        .last()
        .map(|tld| tld.chars().any(|c| c.is_ascii_alphabetic()))
        .unwrap_or(false)
}

fn sanitize_site_tag(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    // Generic scheme stripping + subdomain skipping (e.g. "https://login.github.com" -> "github")
    let candidate = if trimmed.contains("://") || trimmed.contains('.') {
        let stripped = trimmed
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(&trimmed);
        let host = stripped.split(['/', '?', '#', ':']).next().unwrap_or("");
        let host = host.strip_prefix("www.").unwrap_or(host);
        let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
        const GENERIC: &[&str] = &[
            "login", "auth", "sso", "accounts", "account", "app", "mail", "portal", "my", "id",
            "secure", "signin", "www", "files", "web",
        ];
        if labels.len() >= 2 && GENERIC.contains(&labels[0]) {
            labels[1]
        } else {
            labels.first().copied().unwrap_or("")
        }
    } else {
        trimmed.as_str()
    };
    candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(20)
        .collect()
}

fn random_alnum_token(len: usize) -> String {
    const TOKEN_CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = OsRng.gen_range(0..TOKEN_CHARS.len());
        out.push(TOKEN_CHARS[idx] as char);
    }
    out
}

fn random_alpha_token(len: usize) -> String {
    const ALPHA_CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyz";
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = OsRng.gen_range(0..ALPHA_CHARS.len());
        out.push(ALPHA_CHARS[idx] as char);
    }
    out
}

/// 100% offline Username Generator (Random Word, Plus-Addressed Email, Catch-All Domain Alias).
pub fn generate_username(opts: &UsernameGenOptions) -> Result<GeneratedSecret, GeneratorError> {
    match opts.mode {
        UsernameGenMode::RandomWord => {
            let count = opts.word_count.clamp(1, 3);
            let mut parts: Vec<String> = Vec::with_capacity(count);
            for _ in 0..count {
                let raw = EFF_WORDLIST[OsRng.gen_range(0..EFF_WORDLIST.len())];
                parts.push(if opts.capitalize {
                    title_case(raw)
                } else {
                    raw.to_string()
                });
            }
            let sep = opts.separator.trim();
            let mut value = parts.join(sep);
            let mut extra_bits = 0.0;
            if opts.include_number {
                let n: u32 = OsRng.gen_range(100..1000);
                if !sep.is_empty() {
                    value.push_str(sep);
                }
                value.push_str(&n.to_string());
                extra_bits = (900.0f64).log2();
            }
            let entropy_bits = (count as f64) * (EFF_WORDLIST.len() as f64).log2() + extra_bits;
            Ok(GeneratedSecret {
                value,
                entropy_bits: (entropy_bits * 10.0).round() / 10.0,
                strength_label: "Offline Word Alias".to_string(),
            })
        }
        UsernameGenMode::PlusAddressedEmail => {
            let trimmed = opts.base_email.trim();
            if trimmed.contains(char::is_whitespace) {
                return Err(GeneratorError::InvalidBaseEmail);
            }
            let (raw_local, raw_domain) = trimmed
                .split_once('@')
                .ok_or(GeneratorError::InvalidBaseEmail)?;
            // Strip any existing +tag so repeated generation stays clean
            let base_local = raw_local.split('+').next().unwrap_or("").trim();
            let domain = raw_domain.trim().to_ascii_lowercase();
            if !is_valid_email_local(base_local) || !is_valid_dns_domain(&domain) {
                return Err(GeneratorError::InvalidBaseEmail);
            }

            let site = sanitize_site_tag(&opts.website);
            let (tag, entropy_bits) = if !site.is_empty() {
                if opts.include_number {
                    let suffix = format!("{:02}", OsRng.gen_range(10..100u32));
                    (format!("{}{}", site, suffix), (90.0f64).log2())
                } else {
                    let suffix = random_alpha_token(4);
                    (format!("{}{}", site, suffix), 4.0 * (23.0f64).log2())
                }
            } else {
                let word = EFF_WORDLIST[OsRng.gen_range(0..EFF_WORDLIST.len())];
                if opts.include_number {
                    let num = OsRng.gen_range(10..100u32);
                    (
                        format!("{}{}", word, num),
                        (EFF_WORDLIST.len() as f64).log2() + (90.0f64).log2(),
                    )
                } else {
                    (word.to_string(), (EFF_WORDLIST.len() as f64).log2())
                }
            };

            Ok(GeneratedSecret {
                value: format!("{}+{}@{}", base_local, tag, domain),
                entropy_bits: (entropy_bits * 10.0).round() / 10.0,
                strength_label: "Plus-Addressed Alias".to_string(),
            })
        }
        UsernameGenMode::CatchAllDomain => {
            let lowered = opts
                .custom_domain
                .trim()
                .to_ascii_lowercase();
            let stripped_at = lowered.trim_start_matches('@');
            let stripped_scheme = stripped_at
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or(stripped_at);
            let host_port = stripped_scheme
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .trim();
            let host_only = host_port.split(':').next().unwrap_or("").trim();
            let clean_dom = if host_only.starts_with("www.") && host_only[4..].contains('.') {
                &host_only[4..]
            } else {
                host_only
            };

            if !is_valid_dns_domain(clean_dom) {
                return Err(GeneratorError::InvalidCustomDomain);
            }

            let site = sanitize_site_tag(&opts.website);
            let token = if opts.include_number {
                random_alnum_token(4)
            } else {
                random_alpha_token(4)
            };
            let token_bits = if opts.include_number {
                4.0 * (31.0f64).log2()
            } else {
                4.0 * (23.0f64).log2()
            };
            let (local_part, entropy_bits) = if !site.is_empty() {
                (format!("{}.{}", site, token), token_bits)
            } else {
                let word = EFF_WORDLIST[OsRng.gen_range(0..EFF_WORDLIST.len())];
                (
                    format!("{}.{}", word, token),
                    (EFF_WORDLIST.len() as f64).log2() + token_bits,
                )
            };

            Ok(GeneratedSecret {
                value: format!("{}@{}", local_part, clean_dom),
                entropy_bits: (entropy_bits * 10.0).round() / 10.0,
                strength_label: "Catch-All Domain Alias".to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_generator_guarantees_all_sets_and_excludes_ambiguous() {
        let opts = PasswordGenOptions {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        };
        for _ in 0..20 {
            let gen = generate_password(&opts).unwrap();
            assert_eq!(gen.value.len(), 24);
            assert!(gen.value.chars().any(|c| c.is_ascii_uppercase()));
            assert!(gen.value.chars().any(|c| c.is_ascii_lowercase()));
            assert!(gen.value.chars().any(|c| c.is_ascii_digit()));
            assert!(gen.value.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!gen.value.chars().any(|c| AMBIGUOUS.contains(c)));
            assert!(gen.entropy_bits > 120.0);
        }
    }

    #[test]
    fn test_passphrase_generator() {
        let opts = PassphraseGenOptions {
            word_count: 6,
            separator: "-".to_string(),
            capitalization: PassphraseCapitalization::Title,
            include_number: true,
        };
        let gen = generate_passphrase(&opts).unwrap();
        let parts: Vec<&str> = gen.value.split('-').collect();
        assert_eq!(parts.len(), 6);
        assert!(gen.value.chars().any(|c| c.is_ascii_digit()));
        assert!(gen.entropy_bits > 60.0);
    }

    #[test]
    fn test_username_generator_all_three_offline_modes() {
        // 1. Random Word Username (e.g. CrispLantern482)
        let rw = generate_username(&UsernameGenOptions {
            mode: UsernameGenMode::RandomWord,
            word_count: 2,
            capitalize: true,
            include_number: true,
            separator: String::new(),
            base_email: String::new(),
            custom_domain: String::new(),
            website: String::new(),
        })
        .unwrap();
        assert!(rw.value.chars().next().unwrap().is_ascii_uppercase());
        assert!(rw.value.chars().last().unwrap().is_ascii_digit());
        assert!(rw.entropy_bits > 20.0);

        // 2. Plus-Addressed Email (strips existing +tag & sanitizes URL website)
        let plus = generate_username(&UsernameGenOptions {
            mode: UsernameGenMode::PlusAddressedEmail,
            word_count: 2,
            capitalize: false,
            include_number: true,
            separator: String::new(),
            base_email: "you+oldtag@domain.com".to_string(),
            custom_domain: String::new(),
            website: "https://www.github.com/login".to_string(),
        })
        .unwrap();
        assert!(plus.value.starts_with("you+github"));
        assert!(plus.value.ends_with("@domain.com"));
        assert_eq!(plus.value.matches('+').count(), 1);

        // Invalid base email rejected cleanly
        let bad_email = generate_username(&UsernameGenOptions {
            mode: UsernameGenMode::PlusAddressedEmail,
            word_count: 2,
            capitalize: false,
            include_number: true,
            separator: String::new(),
            base_email: "not-an-email".to_string(),
            custom_domain: String::new(),
            website: String::new(),
        });
        assert!(matches!(bad_email, Err(GeneratorError::InvalidBaseEmail)));

        // 3. Catch-All Domain Alias (e.g. github.x9k2@yourdomain.com)
        let catchall = generate_username(&UsernameGenOptions {
            mode: UsernameGenMode::CatchAllDomain,
            word_count: 2,
            capitalize: false,
            include_number: true,
            separator: String::new(),
            base_email: String::new(),
            custom_domain: "@YourDomain.com".to_string(),
            website: "github".to_string(),
        })
        .unwrap();
        assert!(catchall.value.starts_with("github."));
        assert!(catchall.value.ends_with("@yourdomain.com"));

        // 4. Reject embedded-@ and double-dot invalid domains/emails
        assert!(matches!(
            generate_username(&UsernameGenOptions {
                mode: UsernameGenMode::PlusAddressedEmail,
                word_count: 2,
                capitalize: false,
                include_number: true,
                separator: String::new(),
                base_email: "a@b@c.com".to_string(),
                custom_domain: String::new(),
                website: String::new(),
            }),
            Err(GeneratorError::InvalidBaseEmail)
        ));
        assert!(matches!(
            generate_username(&UsernameGenOptions {
                mode: UsernameGenMode::CatchAllDomain,
                word_count: 2,
                capitalize: false,
                include_number: true,
                separator: String::new(),
                base_email: String::new(),
                custom_domain: "you@yourdomain.com".to_string(),
                website: "github".to_string(),
            }),
            Err(GeneratorError::InvalidCustomDomain)
        ));
        assert!(matches!(
            generate_username(&UsernameGenOptions {
                mode: UsernameGenMode::CatchAllDomain,
                word_count: 2,
                capitalize: false,
                include_number: true,
                separator: String::new(),
                base_email: String::new(),
                custom_domain: "bad..domain.com".to_string(),
                website: String::new(),
            }),
            Err(GeneratorError::InvalidCustomDomain)
        ));
    }
}
