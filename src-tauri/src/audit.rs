use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
struct ZeroizedSha1Hex(String);

use crate::autotype::extract_url_host;
use crate::crypto::sha256_bytes;
use crate::vault::{ItemData, VaultItem};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HibpBreachMatch {
    pub item_id: String,
    pub title: String,
    pub username: String,
    pub breach_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineHibpReport {
    pub checked_logins: usize,
    pub unique_passwords_checked: usize,
    pub breached_items: Vec<HibpBreachMatch>,
    pub hibp_file_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditItemRef {
    pub id: String,
    pub title: String,
    pub username: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReusedPasswordGroup {
    pub count: usize,
    pub items: Vec<AuditItemRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateLoginGroup {
    pub host: String,
    pub username: String,
    pub count: usize,
    pub items: Vec<AuditItemRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHealthReport {
    pub total_logins: usize,
    pub health_score: u32,
    pub weak_passwords: Vec<AuditItemRef>,
    pub reused_groups: Vec<ReusedPasswordGroup>,
    pub old_passwords: Vec<AuditItemRef>,
    pub missing_2fa: Vec<AuditItemRef>,
    #[serde(default)]
    pub unsecured_websites: Vec<AuditItemRef>,
    #[serde(default)]
    pub expiring_cards: Vec<AuditItemRef>,
    #[serde(default)]
    pub duplicate_groups: Vec<DuplicateLoginGroup>,
}

/// Estimates effective password entropy in bits locally (100% offline).
/// Accounts for character-set size, repeated runs, periodic patterns, arithmetic/digit
/// sequences, and unique-character deficit relative to expected random uniqueness.
pub fn estimate_password_entropy(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let chars: Vec<char> = pw.chars().collect();
    let len = chars.len();
    let has_lower = chars.iter().any(|c| c.is_ascii_lowercase());
    let has_upper = chars.iter().any(|c| c.is_ascii_uppercase());
    let has_digit = chars.iter().any(|c| c.is_ascii_digit());
    let has_symbol = chars.iter().any(|c| !c.is_ascii_alphanumeric());

    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 32;
    }
    if pool == 0 {
        pool = 26;
    }

    // Effective length: heavily discount consecutive repeats and sequential runs (e.g. "234567890", "abcdef")
    let mut eff_len = 1.0f64;
    let mut seq_run = 0usize;
    for i in 1..len {
        let prev = chars[i - 1];
        let curr = chars[i];
        if curr == prev {
            eff_len += 0.12;
            seq_run = 0;
            continue;
        }
        let is_seq = if prev.is_ascii_digit() && curr.is_ascii_digit() {
            let a = (prev as u8 - b'0') as i32;
            let b = (curr as u8 - b'0') as i32;
            (b - a + 10) % 10 == 1 || (a - b + 10) % 10 == 1
        } else if prev.is_ascii_alphabetic() && curr.is_ascii_alphabetic() {
            let a = prev.to_ascii_lowercase() as i32;
            let b = curr.to_ascii_lowercase() as i32;
            (b - a).abs() == 1
        } else {
            false
        };
        if is_seq {
            seq_run += 1;
            eff_len += if seq_run >= 2 { 0.18 } else { 0.65 };
        } else {
            seq_run = 0;
            eff_len += 1.0;
        }
    }

    // Detect exact short periodic repetition (e.g. "abcabcabcabc" or "aaaaaaaaaa")
    for period in 1..=(len / 2).min(12) {
        if (0..len).all(|i| chars[i] == chars[i % period]) {
            eff_len = eff_len.min((period as f64) + 0.5);
            break;
        }
    }

    let raw_bits = eff_len * (pool as f64).log2();

    // Penalize low uniqueness relative to the expected unique count for a random draw of length `len`
    // from `pool` — avoids unfairly penalizing long random passwords or 6-word Diceware passphrases.
    let unique_chars: HashSet<char> = chars.iter().copied().collect();
    let pool_f = pool as f64;
    let expected_unique = pool_f * (1.0 - ((pool_f - 1.0) / pool_f).powi(len.min(512) as i32));
    let mut adjusted = raw_bits;
    if expected_unique > 1.0 {
        let rel_unique = (unique_chars.len() as f64) / expected_unique;
        if rel_unique < 0.55 {
            adjusted *= (rel_unique / 0.55).clamp(0.15, 1.0);
        }
    }

    let lower = pw.to_ascii_lowercase();
    let common_weak = [
        "password", "123456", "qwerty", "admin", "letmein", "welcome", "iloveyou", "abc123",
    ];
    if common_weak.iter().any(|w| lower.contains(w)) {
        adjusted *= 0.45;
    }

    (adjusted * 10.0).round() / 10.0
}

fn is_local_dev_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "localhost"
        || h == "127.0.0.1"
        || h == "[::1]"
        || h == "::1"
        || h.ends_with(".local")
}

/// Computes the last calendar day of `(year, month)` for card expiration checks.
fn last_day_of_month(year: i32, month: u32) -> Option<NaiveDate> {
    if !(1..=12).contains(&month) {
        return None;
    }
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_of_next = NaiveDate::from_ymd_opt(next_year, next_month, 1)?;
    first_of_next.pred_opt()
}

fn parse_card_expiry_date(month_str: &str, year_str: &str) -> Option<(u32, i32, NaiveDate)> {
    let m: u32 = month_str.trim().parse().ok()?;
    let raw_y: i32 = year_str.trim().parse().ok()?;
    let y = if (0..100).contains(&raw_y) {
        2000 + raw_y
    } else if (1990..=2199).contains(&raw_y) {
        raw_y
    } else {
        return None;
    };
    let end_date = last_day_of_month(y, m)?;
    Some((m, y, end_date))
}

pub fn run_vault_health_audit(items: &[VaultItem]) -> VaultHealthReport {
    run_vault_health_audit_at(items, Utc::now())
}

pub fn run_vault_health_audit_at(items: &[VaultItem], now: DateTime<Utc>) -> VaultHealthReport {
    run_vault_health_audit_with_clearance(items, &HashSet::new(), now)
}

pub fn run_vault_health_audit_with_clearance(
    items: &[VaultItem],
    cleared_reprompt_ids: &HashSet<String>,
    now: DateTime<Utc>,
) -> VaultHealthReport {
    let old_cutoff = now - Duration::days(365);
    let today = now.date_naive();

    let mut total_logins = 0usize;
    let mut weak_passwords = Vec::new();
    let mut old_passwords = Vec::new();
    let mut missing_2fa = Vec::new();
    let mut unsecured_websites = Vec::new();
    let mut expiring_cards = Vec::new();
    let mut hash_groups: HashMap<[u8; 32], Vec<AuditItemRef>> = HashMap::new();
    let mut dup_buckets: HashMap<(String, String), Vec<AuditItemRef>> = HashMap::new();

    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        let is_protected = item.reprompt && !cleared_reprompt_ids.contains(&item.id);
        match item.data {
            ItemData::Card(ref card) => {
                if let Some((mm, yyyy, end_date)) =
                    parse_card_expiry_date(&card.expiry_month, &card.expiry_year)
                {
                    let days_left = (end_date - today).num_days();
                    let label_sub = if is_protected {
                        "Protected Payment Card".to_string()
                    } else {
                        let digits: String =
                            card.number.chars().filter(|c| c.is_ascii_digit()).collect();
                        if digits.len() >= 4 {
                            format!(
                                "{} •••• {}",
                                if card.brand.is_empty() { "Card" } else { &card.brand },
                                &digits[digits.len() - 4..]
                            )
                        } else {
                            card.cardholder.clone()
                        }
                    };
                    if days_left < 0 {
                        let ago = -days_left;
                        expiring_cards.push(AuditItemRef {
                            id: item.id.clone(),
                            title: item.title.clone(),
                            username: label_sub,
                            detail: format!(
                                "Expired ({:02}/{} — {} {} ago)",
                                mm,
                                yyyy,
                                ago,
                                if ago == 1 { "day" } else { "days" }
                            ),
                        });
                    } else if days_left == 0 {
                        expiring_cards.push(AuditItemRef {
                            id: item.id.clone(),
                            title: item.title.clone(),
                            username: label_sub,
                            detail: format!("Expires today ({:02}/{})", mm, yyyy),
                        });
                    } else if days_left <= 60 {
                        expiring_cards.push(AuditItemRef {
                            id: item.id.clone(),
                            title: item.title.clone(),
                            username: label_sub,
                            detail: format!(
                                "Expiring soon ({:02}/{} — in {} {})",
                                mm,
                                yyyy,
                                days_left,
                                if days_left == 1 { "day" } else { "days" }
                            ),
                        });
                    }
                }
                continue;
            }
            ItemData::Login(ref login) => {
                let has_totp = login
                    .totp_secret
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                // Standalone 2FA authenticator entries (no password and no URLs, only TOTP)
                // should not be penalized as weak-password website logins.
                let is_standalone_authenticator =
                    login.password.is_empty() && login.urls.is_empty() && has_totp;
                if is_standalone_authenticator {
                    continue;
                }

                total_logins += 1;

                if !is_protected {
                    let entropy = estimate_password_entropy(&login.password);
                    if login.password.chars().count() < 12 || entropy < 55.0 {
                        weak_passwords.push(AuditItemRef {
                            id: item.id.clone(),
                            title: item.title.clone(),
                            username: login.username.clone(),
                            detail: format!(
                                "{:.0} bits ({} chars)",
                                entropy,
                                login.password.chars().count()
                            ),
                        });
                    }
                }

                // Exclude uncleared reprompt items from password-equality grouping so health audit
                // cannot be abused as a zero-rate-limit password-guessing oracle.
                if !login.password.is_empty() && !is_protected {
                    let h = sha256_bytes(login.password.as_bytes());
                    hash_groups.entry(h).or_default().push(AuditItemRef {
                        id: item.id.clone(),
                        title: item.title.clone(),
                        username: login.username.clone(),
                        detail: "Shared password".to_string(),
                    });
                }

                let updated_ts = if !login.password_updated_at.trim().is_empty() {
                    &login.password_updated_at
                } else {
                    &item.updated_at
                };
                if let Ok(dt) = DateTime::parse_from_rfc3339(updated_ts) {
                    let dt_utc = dt.with_timezone(&Utc);
                    if dt_utc < old_cutoff {
                        let age_days = (now - dt_utc).num_days();
                        old_passwords.push(AuditItemRef {
                            id: item.id.clone(),
                            title: item.title.clone(),
                            username: login.username.clone(),
                            detail: format!("{} days old", age_days),
                        });
                    }
                }

                if !has_totp {
                    missing_2fa.push(AuditItemRef {
                        id: item.id.clone(),
                        title: item.title.clone(),
                        username: login.username.clone(),
                        detail: "No website TOTP configured".to_string(),
                    });
                }

                // 1. Unsecured Websites (all external http:// URLs)
                let http_urls: Vec<&str> = login
                    .urls
                    .iter()
                    .map(|u| u.trim())
                    .filter(|trimmed| {
                        let lower = trimmed.to_ascii_lowercase();
                        if !lower.starts_with("http://") {
                            return false;
                        }
                        extract_url_host(trimmed)
                            .map(|h| !is_local_dev_host(&h))
                            .unwrap_or(true)
                    })
                    .collect();
                if !http_urls.is_empty() {
                    let detail = if http_urls.len() == 1 {
                        http_urls[0].to_string()
                    } else {
                        http_urls.join(", ")
                    };
                    unsecured_websites.push(AuditItemRef {
                        id: item.id.clone(),
                        title: item.title.clone(),
                        username: login.username.clone(),
                        detail,
                    });
                }

                // 2. In-Vault Duplicate Finder (same normalized host + lowercase username)
                let norm_user = login.username.trim().to_ascii_lowercase();
                if !norm_user.is_empty() {
                    let mut seen_hosts = HashSet::new();
                    for u in &login.urls {
                        if let Some(host) = extract_url_host(u) {
                            if seen_hosts.insert(host.clone()) {
                                dup_buckets
                                    .entry((host, norm_user.clone()))
                                    .or_default()
                                    .push(AuditItemRef {
                                        id: item.id.clone(),
                                        title: item.title.clone(),
                                        username: login.username.clone(),
                                        detail: u.trim().to_string(),
                                    });
                            }
                        }
                    }
                }
            }
            _ => continue,
        }
    }

    let mut reused_groups: Vec<ReusedPasswordGroup> = hash_groups
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|items| ReusedPasswordGroup {
            count: items.len(),
            items,
        })
        .collect();
    reused_groups.sort_by_key(|a| std::cmp::Reverse(a.count));

    let mut duplicate_groups: Vec<DuplicateLoginGroup> = dup_buckets
        .into_iter()
        .filter(|(_, items)| items.len() > 1)
        .map(|((host, username), items)| DuplicateLoginGroup {
            host,
            username,
            count: items.len(),
            items,
        })
        .collect();
    duplicate_groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.host.cmp(&b.host)));

    let reused_item_count: usize = reused_groups.iter().map(|g| g.count).sum();
    // Deduplicate extra duplicate item IDs across groups so logins sharing multiple URLs are not double-counted
    let mut dup_extra_ids: HashSet<&str> = HashSet::new();
    for g in &duplicate_groups {
        for item in g.items.iter().skip(1) {
            dup_extra_ids.insert(item.id.as_str());
        }
    }
    let dup_extra_count = dup_extra_ids.len();

    let health_score = if total_logins == 0 && expiring_cards.is_empty() {
        100
    } else if total_logins == 0 {
        (100u32).saturating_sub((expiring_cards.len() as u32 * 8).min(20))
    } else {
        let weak_penalty = ((weak_passwords.len() as f64 / total_logins as f64) * 35.0).min(35.0);
        let reuse_penalty = ((reused_item_count as f64 / total_logins as f64) * 30.0).min(30.0);
        let old_penalty = ((old_passwords.len() as f64 / total_logins as f64) * 12.0).min(12.0);
        let tfa_penalty = ((missing_2fa.len() as f64 / total_logins as f64) * 8.0).min(8.0);
        let http_penalty = ((unsecured_websites.len() as f64 / total_logins as f64) * 8.0).min(8.0);
        let dup_penalty = ((dup_extra_count as f64 / total_logins as f64) * 5.0).min(5.0);
        let card_penalty = (expiring_cards.len() as f64 * 2.0).min(6.0);
        (100.0
            - weak_penalty
            - reuse_penalty
            - old_penalty
            - tfa_penalty
            - http_penalty
            - dup_penalty
            - card_penalty)
            .clamp(0.0, 100.0)
            .round() as u32
    };

    VaultHealthReport {
        total_logins,
        health_score,
        weak_passwords,
        reused_groups,
        old_passwords,
        missing_2fa,
        unsecured_websites,
        expiring_cards,
        duplicate_groups,
    }
}

fn sha1_upper_hex(password: &str) -> Zeroizing<String> {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02X}", b);
    }
    Zeroizing::new(out)
}

fn parse_hibp_line(line: &str) -> Option<(&str, u64)> {
    let trimmed = line.trim_start_matches('\u{feff}').trim();
    let (hash_part, count_part) = trimmed.split_once(':')?;
    if hash_part.len() != 40 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let count: u64 = count_part.trim().parse().ok()?;
    Some((hash_part, count))
}

/// Helper: seek to `offset` (checking the preceding byte when `offset > 0` so we NEVER skip a line
/// that starts exactly at `offset`), then read the first valid HIBP line starting before `limit`.
fn read_hibp_line_at_or_after(
    reader: &mut BufReader<&mut File>,
    offset: u64,
    limit: u64,
    line_buf: &mut String,
) -> Option<(u64, u64, String, u64)> {
    let mut cur_start = if offset == 0 {
        reader.seek(SeekFrom::Start(0)).ok()?;
        0u64
    } else {
        reader.seek(SeekFrom::Start(offset - 1)).ok()?;
        let mut prev = [0u8; 1];
        if reader.read(&mut prev).ok()? == 0 {
            return None;
        }
        if prev[0] == b'\n' {
            offset
        } else {
            line_buf.clear();
            let skipped = reader.read_line(line_buf).ok()?;
            offset.saturating_add(skipped as u64)
        }
    };

    // Scan past up to 64 blank/comment/unparseable lines within [cur_start..limit)
    for _ in 0..64 {
        if cur_start >= limit {
            return None;
        }
        line_buf.clear();
        let n = reader.read_line(line_buf).ok()?;
        if n == 0 {
            return None;
        }
        let next_pos = cur_start.saturating_add(n as u64);
        if let Some((hash_part, count)) = parse_hibp_line(line_buf) {
            return Some((cur_start, next_pos, hash_part.to_ascii_uppercase(), count));
        }
        cur_start = next_pos;
    }
    None
}

/// Samples multiple offsets across a large (>20 MB) HIBP file to confirm it is sorted
/// ascending by SHA-1 hash (`ordered-by-hash`) rather than `ordered-by-count` or invalid text.
fn verify_hibp_file_sorted(file: &mut File, file_len: u64) -> Result<(), String> {
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut line = String::new();
    let sample_points = 8u64;
    let mut prev_hash: Option<String> = None;
    let mut valid_samples = 0usize;

    for i in 0..sample_points {
        let off = (file_len / sample_points) * i;
        if let Some((_, _, hash, _)) =
            read_hibp_line_at_or_after(&mut reader, off, file_len, &mut line)
        {
            if let Some(ref prev) = prev_hash {
                if hash.as_str() < prev.as_str() {
                    return Err(
                        "HIBP file is not sorted by SHA-1 hash. Please use the 'ordered by hash' HIBP SHA-1 file (not 'ordered by prevalence/count')."
                            .to_string(),
                    );
                }
            }
            prev_hash = Some(hash);
            valid_samples += 1;
        }
    }

    if valid_samples == 0 {
        return Err(
            "Selected file does not contain valid HIBP 'SHA1:COUNT' lines.".to_string(),
        );
    }
    Ok(())
}

/// Performs O(log N) binary search over a sorted offline HIBP SHA-1 hash text file
/// (`<40-char-HEX>:<count>` per line), requiring constant RAM even on multi-GB files.
fn binary_search_sorted_hibp(
    file: &mut File,
    file_len: u64,
    target_upper_hex: &str,
) -> Option<u64> {
    if file_len == 0 {
        return None;
    }
    let mut lo: u64 = 0;
    let mut hi: u64 = file_len;
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut line = String::new();

    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match read_hibp_line_at_or_after(&mut reader, mid, hi, &mut line) {
            Some((_line_start, next_pos, hash_upper, count)) => {
                match hash_upper.as_str().cmp(target_upper_hex) {
                    std::cmp::Ordering::Equal => return Some(count),
                    std::cmp::Ordering::Less => lo = next_pos,
                    std::cmp::Ordering::Greater => hi = mid,
                }
            }
            None => {
                if mid == lo {
                    break;
                }
                hi = mid;
            }
        }
    }
    None
}

/// Checks all active Login passwords against a local offline Have I Been Pwned SHA-1
/// hash list (`SHA1:COUNT` format) with zero network access and zero plaintext leakage.
pub fn check_passwords_against_offline_hibp_file(
    items: &[VaultItem],
    hibp_path: &Path,
) -> Result<OfflineHibpReport, String> {
    check_passwords_against_offline_hibp_file_with_clearance(items, &HashSet::new(), hibp_path)
}

pub fn check_passwords_against_offline_hibp_file_with_clearance(
    items: &[VaultItem],
    cleared_reprompt_ids: &HashSet<String>,
    hibp_path: &Path,
) -> Result<OfflineHibpReport, String> {
    let mut file = File::open(hibp_path).map_err(|e| format!("Could not open HIBP file: {}", e))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("Could not read HIBP metadata: {}", e))?
        .len();

    if file_len > 20 * 1024 * 1024 {
        verify_hibp_file_sorted(&mut file, file_len)?;
    }

    let mut hash_to_logins: HashMap<ZeroizedSha1Hex, Vec<(&str, &str, &str)>> = HashMap::new();
    let mut checked_logins = 0usize;

    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        // Do not allow unverified callers to brute-force reprompt:true items with custom HIBP files
        if item.reprompt && !cleared_reprompt_ids.contains(&item.id) {
            continue;
        }
        if let ItemData::Login(ref l) = item.data {
            if l.password.is_empty() {
                continue;
            }
            checked_logins += 1;
            let mut h = sha1_upper_hex(&l.password);
            let key = ZeroizedSha1Hex(std::mem::take(&mut *h));
            hash_to_logins
                .entry(key)
                .or_default()
                .push((&item.id, &item.title, &l.username));
        }
    }

    let unique_passwords_checked = hash_to_logins.len();
    let mut found_counts: HashMap<ZeroizedSha1Hex, u64> = HashMap::new();

    for hash in hash_to_logins.keys() {
        if let Some(count) = binary_search_sorted_hibp(&mut file, file_len, &hash.0) {
            found_counts.insert(hash.clone(), count);
        }
    }

    if file_len <= 20 * 1024 * 1024 && found_counts.len() < hash_to_logins.len() {
        let _ = file.seek(SeekFrom::Start(0));
        let reader = BufReader::with_capacity(64 * 1024, &file);
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                continue;
            };
            if let Some((hash_part, count)) = parse_hibp_line(&line) {
                let upper = ZeroizedSha1Hex(hash_part.to_ascii_uppercase());
                if hash_to_logins.contains_key(&upper) {
                    found_counts.insert(upper, count);
                }
            }
        }
    }

    let mut breached_items = Vec::new();
    for (hash, count) in found_counts {
        if let Some(entries) = hash_to_logins.get(&hash) {
            for (id, title, username) in entries {
                breached_items.push(HibpBreachMatch {
                    item_id: (*id).to_string(),
                    title: (*title).to_string(),
                    username: (*username).to_string(),
                    breach_count: count,
                });
            }
        }
    }
    breached_items.sort_by_key(|a| std::cmp::Reverse(a.breach_count));

    Ok(OfflineHibpReport {
        checked_logins,
        unique_passwords_checked,
        breached_items,
        hibp_file_size_bytes: file_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::LoginData;

    fn mk_login(title: &str, pw: &str, days_ago: i64, totp: Option<&str>) -> VaultItem {
        let ts = (Utc::now() - Duration::days(days_ago)).to_rfc3339();
        VaultItem {
            id: uuid::Uuid::new_v4().to_string(),
            title: title.to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "me@local".to_string(),
                password: pw.to_string(),
                urls: vec![],
                totp_secret: totp.map(|s| s.to_string()),
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: ts.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
            }),
            reprompt: false,
            attachments: vec![],
            created_at: ts.clone(),
            updated_at: ts,
            deleted_at: None,
        }
    }

    #[test]
    fn test_vault_health_audit_flags_all_categories() {
        let items = vec![
            mk_login("WeakAndOld", "password123", 400, None),
            mk_login("Reused1", "SharedStrong#Pass9912", 10, Some("JBSWY3DPEHPK3PXP")),
            mk_login("Reused2", "SharedStrong#Pass9912", 10, None),
            mk_login("Healthy", "X9$kL2#mP7!qR4&vZ8@nW1", 5, Some("JBSWY3DPEHPK3PXP")),
        ];
        let report = run_vault_health_audit(&items);
        assert_eq!(report.total_logins, 4);
        assert_eq!(report.weak_passwords.len(), 1);
        assert_eq!(report.reused_groups.len(), 1);
        assert_eq!(report.reused_groups[0].count, 2);
        assert_eq!(report.old_passwords.len(), 1);
        assert_eq!(report.missing_2fa.len(), 2);
        assert!(report.health_score < 100);
    }

    #[test]
    fn test_offline_hibp_sha1_binary_search_check() {
        let dir = std::env::temp_dir().join(format!("ironvault_hibp_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let hibp_file = dir.join("pwned-passwords-sha1.txt");

        let mut lines = [
            "000000005AD76BD555C1D6D771DE417A4B87E4B4:10",
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824",
            "B7A875FC1EA228B9061041B7CEC4BD3C52AB3CE3:42010",
            "CBFDAC6008F9CAB4083784CBD1874F76618D2A97:126927",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1",
        ];
        lines.sort();
        std::fs::write(&hibp_file, format!("{}\n", lines.join("\n"))).unwrap();

        let items = vec![
            mk_login("BreachedOne", "password123", 10, None),
            mk_login("SafeUnique", "VeryUnique!Random#Phrase2026$XyZ", 5, None),
        ];

        let report = check_passwords_against_offline_hibp_file(&items, &hibp_file).unwrap();
        assert_eq!(report.checked_logins, 2);
        assert_eq!(report.breached_items.len(), 1);
        assert_eq!(report.breached_items[0].title, "BreachedOne");
        assert_eq!(report.breached_items[0].breach_count, 126927);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_expanded_audit_http_expiring_cards_and_duplicate_finder() {
        use crate::vault::CardData;
        use chrono::TimeZone;

        let fixed_now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let ts = fixed_now.to_rfc3339();

        let mk_url_login = |id: &str, title: &str, user: &str, url: &str| VaultItem {
            id: id.to_string(),
            title: title.to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: user.to_string(),
                password: "Strong!Unique#Pass991234".to_string(),
                urls: vec![url.to_string()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: ts.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
            }),
            reprompt: false,
            attachments: vec![],
            created_at: ts.clone(),
            updated_at: ts.clone(),
            deleted_at: None,
        };

        let mk_card = |id: &str, title: &str, mm: &str, yy: &str| VaultItem {
            id: id.to_string(),
            title: title.to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Card(CardData {
                cardholder: "Alex".to_string(),
                number: "4242424242424242".to_string(),
                expiry_month: mm.to_string(),
                expiry_year: yy.to_string(),
                cvv: "123".to_string(),
                pin: String::new(),
                brand: "Visa".to_string(),
                custom_fields: vec![],
                notes: String::new(),
            }),
            reprompt: false,
            attachments: vec![],
            created_at: ts.clone(),
            updated_at: ts.clone(),
            deleted_at: None,
        };

        let items = vec![
            mk_url_login("http-1", "Legacy Portal", "alice", "http://legacy.example.com/login"),
            // Localhost HTTP must NOT be flagged as unsecured!
            mk_url_login("local-1", "Local Dev", "dev", "http://localhost:3000/login"),
            // Two duplicate logins for github.com + aneeq@example.com (case-insensitive & www normalized)
            mk_url_login("dup-1", "GitHub Main", "Aneeq@Example.com", "https://www.github.com/login"),
            mk_url_login("dup-2", "GitHub Old", "aneeq@example.com", "https://github.com/session"),
            // Expired card (11/2026 before 2026-12-20)
            mk_card("card-exp", "Expired Visa", "11", "26"),
            // Expiring soon card (01/2027 — 42 days left)
            mk_card("card-soon", "Expiring Soon Visa", "01", "2027"),
            // Healthy future card (09/2029)
            mk_card("card-ok", "Future Visa", "09", "2029"),
        ];

        let report = run_vault_health_audit_at(&items, fixed_now);
        assert_eq!(report.unsecured_websites.len(), 1);
        assert_eq!(report.unsecured_websites[0].id, "http-1");

        assert_eq!(report.expiring_cards.len(), 2);
        assert!(report.expiring_cards.iter().any(|c| c.id == "card-exp" && c.detail.starts_with("Expired")));
        assert!(report.expiring_cards.iter().any(|c| c.id == "card-soon" && c.detail.starts_with("Expiring soon")));

        assert_eq!(report.duplicate_groups.len(), 1);
        assert_eq!(report.duplicate_groups[0].host, "github.com");
        assert_eq!(report.duplicate_groups[0].count, 2);
    }

    #[test]
    fn test_hibp_binary_search_exact_line_start_bom_and_reprompt_oracle() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "ironvault_hibp_reg_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hibp_path = dir.join("sorted_bom.txt");

        // Build 32 sorted SHA-1 lines with UTF-8 BOM and CRLF to force exact-line-start binary search hits
        let mut hashes: Vec<String> = (0..32u32)
            .map(|i| sha1_upper_hex(&format!("test-pw-{}", i)).to_string())
            .collect();
        hashes.sort();
        hashes.dedup();
        {
            let mut f = File::create(&hibp_path).unwrap();
            f.write_all(&[0xEF, 0xBB, 0xBF]).unwrap(); // UTF-8 BOM
            for (idx, h) in hashes.iter().enumerate() {
                write!(f, "{}:{}\r\n", h, idx + 10).unwrap();
            }
        }
        let file_len = std::fs::metadata(&hibp_path).unwrap().len();
        let mut f = File::open(&hibp_path).unwrap();
        // Every single line in the file MUST be found by binary_search_sorted_hibp!
        for (idx, h) in hashes.iter().enumerate() {
            assert_eq!(
                binary_search_sorted_hibp(&mut f, file_len, h),
                Some((idx + 10) as u64),
                "binary search missed line {} ({})",
                idx,
                h
            );
        }

        // Unsorted (prevalence-ordered) file MUST be rejected by verify_hibp_file_sorted
        let unsorted_path = dir.join("unsorted.txt");
        {
            let mut uf = File::create(&unsorted_path).unwrap();
            for h in hashes.iter().rev() {
                writeln!(uf, "{}:5", h).unwrap();
            }
        }
        let ulen = std::fs::metadata(&unsorted_path).unwrap().len();
        let mut uf = File::open(&unsorted_path).unwrap();
        assert!(verify_hibp_file_sorted(&mut uf, ulen).is_err());

        // Uncleared reprompt item must NOT be leaked to HIBP or password health audit!
        let mut protected = mk_login("SecretBank", "test-pw-0", 0, None);
        protected.id = "prot-1".to_string();
        protected.reprompt = true;
        let normal = mk_login("Normal", "test-pw-1", 0, None);

        let cleared_empty = HashSet::new();
        let rep_blocked = check_passwords_against_offline_hibp_file_with_clearance(
            &[protected.clone(), normal.clone()],
            &cleared_empty,
            &hibp_path,
        )
        .unwrap();
        assert_eq!(rep_blocked.checked_logins, 1);
        assert!(rep_blocked.breached_items.iter().all(|b| b.item_id != "prot-1"));

        let audit_blocked = run_vault_health_audit_with_clearance(
            &[protected.clone(), normal.clone()],
            &cleared_empty,
            Utc::now(),
        );
        assert!(audit_blocked.weak_passwords.iter().all(|w| w.id != "prot-1"));

        let mut cleared_one = HashSet::new();
        cleared_one.insert("prot-1".to_string());
        let rep_cleared = check_passwords_against_offline_hibp_file_with_clearance(
            &[protected, normal],
            &cleared_one,
            &hibp_path,
        )
        .unwrap();
        assert_eq!(rep_cleared.checked_logins, 2);
        assert!(rep_cleared.breached_items.iter().any(|b| b.item_id == "prot-1"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
