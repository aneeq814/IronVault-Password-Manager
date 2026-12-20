use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::crypto::sha256_bytes;
use crate::vault::{ItemData, VaultItem};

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
pub struct VaultHealthReport {
    pub total_logins: usize,
    pub health_score: u32,
    pub weak_passwords: Vec<AuditItemRef>,
    pub reused_groups: Vec<ReusedPasswordGroup>,
    pub old_passwords: Vec<AuditItemRef>,
    pub missing_2fa: Vec<AuditItemRef>,
}

/// Estimates effective password entropy in bits locally (100% offline).
pub fn estimate_password_entropy(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_symbol = pw.chars().any(|c| !c.is_ascii_alphanumeric());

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

    let len = pw.chars().count() as f64;
    let raw_bits = len * (pool as f64).log2();

    // Penalize common weak patterns (all same char, simple sequences, very common base words)
    let lower = pw.to_ascii_lowercase();
    let unique_chars: std::collections::HashSet<char> = pw.chars().collect();
    let uniqueness_ratio = (unique_chars.len() as f64) / len.max(1.0);

    let mut adjusted = raw_bits;
    if uniqueness_ratio < 0.45 {
        adjusted *= 0.55;
    }
    let common_weak = [
        "password", "123456", "qwerty", "admin", "letmein", "welcome", "iloveyou", "abc123",
    ];
    if common_weak.iter().any(|w| lower.contains(w)) {
        adjusted *= 0.45;
    }

    (adjusted * 10.0).round() / 10.0
}

pub fn run_vault_health_audit(items: &[VaultItem]) -> VaultHealthReport {
    let now = Utc::now();
    let old_cutoff = now - Duration::days(365);

    let mut total_logins = 0usize;
    let mut weak_passwords = Vec::new();
    let mut old_passwords = Vec::new();
    let mut missing_2fa = Vec::new();
    let mut hash_groups: HashMap<[u8; 32], Vec<AuditItemRef>> = HashMap::new();

    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        let ItemData::Login(ref login) = item.data else {
            continue;
        };
        total_logins += 1;

        let entropy = estimate_password_entropy(&login.password);
        if login.password.chars().count() < 12 || entropy < 55.0 {
            weak_passwords.push(AuditItemRef {
                id: item.id.clone(),
                title: item.title.clone(),
                username: login.username.clone(),
                detail: format!("{:.0} bits ({} chars)", entropy, login.password.chars().count()),
            });
        }

        if !login.password.is_empty() {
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

        if login
            .totp_secret
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            missing_2fa.push(AuditItemRef {
                id: item.id.clone(),
                title: item.title.clone(),
                username: login.username.clone(),
                detail: "No website TOTP configured".to_string(),
            });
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
    reused_groups.sort_by(|a, b| b.count.cmp(&a.count));

    let reused_item_count: usize = reused_groups.iter().map(|g| g.count).sum();

    let health_score = if total_logins == 0 {
        100
    } else {
        let weak_penalty = ((weak_passwords.len() as f64 / total_logins as f64) * 40.0).min(40.0);
        let reuse_penalty = ((reused_item_count as f64 / total_logins as f64) * 35.0).min(35.0);
        let old_penalty = ((old_passwords.len() as f64 / total_logins as f64) * 15.0).min(15.0);
        let tfa_penalty = ((missing_2fa.len() as f64 / total_logins as f64) * 10.0).min(10.0);
        (100.0 - weak_penalty - reuse_penalty - old_penalty - tfa_penalty)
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
    }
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
}
