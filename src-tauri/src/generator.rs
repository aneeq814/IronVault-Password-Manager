use rand::{rngs::OsRng, seq::SliceRandom, Rng};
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

/// Cryptographically secure random password generator (OsRng only).
/// Guarantees at least one character from each enabled set and shuffles via Fisher-Yates.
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

    // Guarantee at least one character from each enabled set
    for s in &sets {
        if result_chars.len() < opts.length {
            let idx = OsRng.gen_range(0..s.len());
            result_chars.push(s[idx]);
        }
    }

    // Fill remainder from combined pool
    while result_chars.len() < opts.length {
        let idx = OsRng.gen_range(0..combined.len());
        result_chars.push(combined[idx]);
    }

    // CSPRNG Fisher-Yates shuffle
    result_chars.shuffle(&mut OsRng);

    let value: String = result_chars.into_iter().collect();
    let entropy_bits = (opts.length as f64) * (combined.len() as f64).log2();

    Ok(GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
        strength_label: strength_label_from_entropy(entropy_bits),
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

    let sep = if opts.separator.is_empty() {
        "-".to_string()
    } else {
        opts.separator.clone()
    };
    let value = words.join(&sep);
    let entropy_bits = (opts.word_count as f64) * (EFF_WORDLIST.len() as f64).log2() + extra_bits;

    Ok(GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
        strength_label: strength_label_from_entropy(entropy_bits),
    })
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
}
