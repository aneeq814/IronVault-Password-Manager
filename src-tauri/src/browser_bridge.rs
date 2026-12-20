use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::auth::{AuthError, VaultManager, VaultState};
use crate::generator::{generate_password, PasswordGenOptions};
use crate::totp::compute_item_totp;
use crate::vault::{
    BrowserPairedClient, ItemData, LoginData, PasswordHistoryEntry, VaultItem, MAX_PASSWORD_HISTORY,
};

pub const NATIVE_HOST_NAME: &str = "local.ironvault.browser";
pub const DEFAULT_CHROMIUM_EXT_ID: &str = "jbhaijcndmfbikgfbkbbolahdafegefj";
pub const FIREFOX_ADDON_ID: &str = "ironvault-browser@ironvault.local";
const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB safety limit
const MAX_TIMESTAMP_SKEW_SECS: i64 = 120;
const PAIR_TTL_SECS: u64 = 120;

#[derive(Debug, Error)]
pub enum BrowserBridgeError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Message framing error: {0}")]
    Framing(String),
    #[error("Cryptographic envelope error: {0}")]
    Crypto(String),
    #[error("Windows Native Messaging host error: {0}")]
    Registry(String),
    #[error("IronVault desktop app is not running")]
    NotRunning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserPairedClientDto {
    pub client_id: String,
    pub name: String,
    pub browser: String,
    pub extension_id: String,
    pub paired_at: String,
    pub last_used_at: String,
}

impl From<&BrowserPairedClient> for BrowserPairedClientDto {
    fn from(c: &BrowserPairedClient) -> Self {
        Self {
            client_id: c.client_id.clone(),
            name: c.name.clone(),
            browser: c.browser.clone(),
            extension_id: c.extension_id.clone(),
            paired_at: c.paired_at.clone(),
            last_used_at: c.last_used_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairRequestDto {
    pub pending_id: String,
    pub client_name: String,
    pub browser: String,
    pub extension_id: String,
    pub verification_code: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserHostInstallStatus {
    pub host_name: String,
    pub chromium_extension_id: String,
    pub firefox_addon_id: String,
    pub exe_path: String,
    pub chromium_manifest_path: String,
    pub firefox_manifest_path: String,
    pub chrome_registered: bool,
    pub edge_registered: bool,
    pub brave_registered: bool,
    pub firefox_registered: bool,
    pub extra_chromium_ids: Vec<String>,
}

struct PendingPairEntry {
    pending_id: String,
    client_name: String,
    browser: String,
    extension_id: String,
    verification_code: String,
    created_at: Instant,
    decision: PairDecision,
}

enum PairDecision {
    Pending,
    Approved {
        client_id: String,
        shared_key_b64: Zeroizing<String>,
    },
    Denied,
}

#[derive(Default)]
pub struct BrowserBridgeState {
    pending_pairs: HashMap<String, PendingPairEntry>,
    /// Tracks `(client_id, request_id) -> seen_at` to reject AES-GCM envelope replays.
    replay_cache: HashMap<(String, String), Instant>,
}

impl BrowserBridgeState {
    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.pending_pairs
            .retain(|_, v| now.saturating_duration_since(v.created_at) < Duration::from_secs(PAIR_TTL_SECS));
        self.replay_cache
            .retain(|_, seen| now.saturating_duration_since(*seen) < Duration::from_secs(300));
    }

    pub fn list_pending_pairs(&mut self) -> Vec<PendingPairRequestDto> {
        self.prune_expired();
        let now = Instant::now();
        self.pending_pairs
            .values()
            .filter(|e| matches!(e.decision, PairDecision::Pending))
            .map(|e| {
                let elapsed = now.saturating_duration_since(e.created_at).as_secs();
                PendingPairRequestDto {
                    pending_id: e.pending_id.clone(),
                    client_name: e.client_name.clone(),
                    browser: e.browser.clone(),
                    extension_id: e.extension_id.clone(),
                    verification_code: e.verification_code.clone(),
                    expires_in_secs: PAIR_TTL_SECS.saturating_sub(elapsed),
                }
            })
            .collect()
    }

    pub fn approve_pair(
        &mut self,
        pending_id: &str,
        mgr: &mut VaultManager,
    ) -> Result<BrowserPairedClientDto, String> {
        self.prune_expired();
        let entry = self
            .pending_pairs
            .get_mut(pending_id)
            .ok_or_else(|| "Pairing request expired or not found".to_string())?;
        if !matches!(entry.decision, PairDecision::Pending) {
            return Err("Pairing request was already handled".to_string());
        }

        let mut key_bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key_bytes);
        let shared_key_b64 = Zeroizing::new(B64.encode(*key_bytes));
        let client_id = uuid::Uuid::new_v4().to_string();
        let now_str = Utc::now().to_rfc3339();

        let client = BrowserPairedClient {
            client_id: client_id.clone(),
            name: entry.client_name.clone(),
            browser: entry.browser.clone(),
            extension_id: entry.extension_id.clone(),
            shared_key_b64: (*shared_key_b64).clone(),
            paired_at: now_str.clone(),
            last_used_at: now_str,
        };
        let dto = BrowserPairedClientDto::from(&client);

        mgr.add_paired_browser_client(client)
            .map_err(|e| e.to_string())?;

        entry.decision = PairDecision::Approved {
            client_id,
            shared_key_b64,
        };
        Ok(dto)
    }

    pub fn deny_pair(&mut self, pending_id: &str) -> Result<(), String> {
        self.prune_expired();
        let entry = self
            .pending_pairs
            .get_mut(pending_id)
            .ok_or_else(|| "Pairing request expired or not found".to_string())?;
        entry.decision = PairDecision::Denied;
        Ok(())
    }
}

pub fn default_pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
    let clean: String = user
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!(r"\\.\pipe\IronVault_BrowserBridge_v1_{}", clean)
}

/// Detects if `ironvault.exe` was spawned by Chrome, Edge, Brave, Firefox, or a test runner
/// as a Native Messaging host (so we run the headless stdio proxy instead of the GUI app).
pub fn is_native_messaging_invocation(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| {
        let low = a.to_ascii_lowercase();
        low == "--native-messaging-host"
            || low.starts_with("chrome-extension://")
            || low.starts_with("extension://")
            || low.starts_with("moz-extension://")
            || low.ends_with("ironvault-host-firefox.json")
            || low.ends_with("ironvault-host-chromium.json")
            || low == FIREFOX_ADDON_ID
    })
}

/// Reads a single 4-byte little-endian length-prefixed JSON frame.
/// Returns `Ok(None)` cleanly on EOF.
pub fn read_framed_message<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, BrowserBridgeError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(None),
        Err(e) => return Err(BrowserBridgeError::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(BrowserBridgeError::Framing(format!(
            "Invalid frame length: {} bytes",
            len
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes a single 4-byte little-endian length-prefixed JSON frame.
pub fn write_framed_message<W: Write>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), BrowserBridgeError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(BrowserBridgeError::Framing(
            "Response exceeds 1 MiB Native Messaging limit".into(),
        ));
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

// --- Strict URL Parsing & Anti-Phishing Domain Matching ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub base_domain: String,
}

fn is_two_part_public_suffix(s: &str) -> bool {
    matches!(
        s,
        "co.uk"
            | "org.uk"
            | "gov.uk"
            | "ac.uk"
            | "com.au"
            | "net.au"
            | "org.au"
            | "com.pk"
            | "edu.pk"
            | "gov.pk"
            | "org.pk"
            | "co.jp"
            | "ne.jp"
            | "or.jp"
            | "co.in"
            | "net.in"
            | "org.in"
            | "com.br"
            | "com.cn"
            | "com.sg"
            | "com.tr"
            | "co.nz"
            | "co.za"
            | "com.mx"
            | "co.kr"
    )
}

fn compute_base_domain(host: &str) -> String {
    // IP addresses or localhost have no parent domain
    if host == "localhost"
        || host.starts_with('[')
        || host.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return host.to_string();
    }
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return host.to_string();
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if is_two_part_public_suffix(&last_two) && parts.len() >= 3 {
        format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    } else {
        last_two
    }
}

/// Parses an HTTP/HTTPS URL into a normalized origin; strictly rejects `javascript:`, `file:`,
/// `data:`, `chrome:`, and malformed URLs.
pub fn parse_http_origin(raw: &str) -> Option<ParsedOrigin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else if trimmed.contains("://") || trimmed.to_ascii_lowercase().starts_with("javascript:")
        || trimmed.to_ascii_lowercase().starts_with("data:")
        || trimmed.to_ascii_lowercase().starts_with("file:")
        || trimmed.to_ascii_lowercase().starts_with("about:")
    {
        return None;
    } else {
        // Saved vault URLs occasionally omit scheme (e.g., "github.com/login")
        ("https".to_string(), trimmed)
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    // Strip optional userinfo (`user@host`)
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() || host_port.contains(char::is_whitespace) {
        return None;
    }

    let (host_raw, port) = if host_port.starts_with('[') {
        if let Some(end) = host_port.find(']') {
            let h = &host_port[..=end];
            let p = host_port[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok());
            (h, p)
        } else {
            return None;
        }
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h, Some(p))
    } else {
        (host_port, None)
    };

    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains("..") {
        return None;
    }
    let normalized_host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let base_domain = compute_base_domain(&normalized_host);

    Some(ParsedOrigin {
        scheme,
        host: normalized_host,
        port,
        base_domain,
    })
}

/// Strictly compares a browser tab's `page_url` against a saved item's `saved_url`.
/// Returns `Some(("exact_host", 100))` or `Some(("base_domain", 70))`, or `None` if no match.
pub fn match_url_domain(page_url: &str, saved_url: &str) -> Option<(&'static str, u32)> {
    // Tab URL MUST explicitly start with http:// or https://
    let lower_page = page_url.trim().to_ascii_lowercase();
    if !lower_page.starts_with("https://") && !lower_page.starts_with("http://") {
        return None;
    }
    let page = parse_http_origin(page_url)?;
    let saved = parse_http_origin(saved_url)?;

    // For localhost / 127.0.0.1, if both specify ports they must match so dev apps don't collide
    if page.host == "localhost" || page.host == "127.0.0.1" {
        if page.host != saved.host {
            return None;
        }
        if let (Some(pp), Some(sp)) = (page.port, saved.port) {
            if pp != sp {
                return None;
            }
        }
        return Some(("exact_host", 100));
    }

    if page.host == saved.host {
        return Some(("exact_host", 100));
    }

    if !page.base_domain.is_empty() && page.base_domain == saved.base_domain {
        return Some(("base_domain", 70));
    }

    None
}

// --- AES-256-GCM Authenticated Envelope Helpers (byte-for-byte compatible with WebCrypto) ---

pub fn request_aad(client_id: &str, request_id: &str, timestamp: i64) -> String {
    format!("ironvault-browser-v1|{}|{}|{}", client_id, request_id, timestamp)
}

pub fn response_aad(client_id: &str, request_id: &str) -> String {
    format!("ironvault-browser-resp-v1|{}|{}", client_id, request_id)
}

pub fn encrypt_envelope_json(
    key_bytes: &[u8; 32],
    aad: &str,
    plaintext_json: &[u8],
) -> Result<(String, String), BrowserBridgeError> {
    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| BrowserBridgeError::Crypto("Invalid AES-256 key".into()))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext_json,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| BrowserBridgeError::Crypto("AES-GCM encryption failed".into()))?;
    Ok((B64.encode(nonce_bytes), B64.encode(ct)))
}

pub fn decrypt_envelope_json(
    key_bytes: &[u8; 32],
    aad: &str,
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, BrowserBridgeError> {
    let nonce_vec = B64
        .decode(nonce_b64.as_bytes())
        .map_err(|_| BrowserBridgeError::Crypto("Invalid nonce base64".into()))?;
    if nonce_vec.len() != 12 {
        return Err(BrowserBridgeError::Crypto("Nonce must be 12 bytes".into()));
    }
    let ct = B64
        .decode(ciphertext_b64.as_bytes())
        .map_err(|_| BrowserBridgeError::Crypto("Invalid ciphertext base64".into()))?;
    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| BrowserBridgeError::Crypto("Invalid AES-256 key".into()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| BrowserBridgeError::Crypto("AES-GCM authentication failed".into()))?;
    Ok(Zeroizing::new(plain))
}

fn current_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn generate_verification_code() -> String {
    let n: u32 = OsRng.gen_range(0..1_000_000);
    format!("{:03}-{:03}", n / 1000, n % 1000)
}

// --- Core Request Processor (Used by Live Pipe Server & Automated Integration Tests) ---

#[derive(Clone)]
pub struct BridgeCallbacks {
    pub on_wake: Arc<dyn Fn() + Send + Sync>,
    pub on_pair_request: Arc<dyn Fn(PendingPairRequestDto) + Send + Sync>,
    pub on_vault_updated: Arc<dyn Fn() + Send + Sync>,
}

impl BridgeCallbacks {
    pub fn noop() -> Self {
        Self {
            on_wake: Arc::new(|| {}),
            on_pair_request: Arc::new(|_| {}),
            on_vault_updated: Arc::new(|| {}),
        }
    }
}

pub fn handle_bridge_request(
    raw_req: &[u8],
    vault: &Arc<Mutex<VaultManager>>,
    bridge: &Arc<Mutex<BrowserBridgeState>>,
    callbacks: &BridgeCallbacks,
) -> Value {
    let req: Value = match serde_json::from_slice(raw_req) {
        Ok(v) => v,
        Err(_) => {
            return json!({
                "ok": false,
                "error": "INVALID_JSON",
                "message": "Malformed JSON request"
            });
        }
    };

    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "ping" => {
            let mgr = vault.lock().unwrap_or_else(|e| e.into_inner());
            let (locked, enabled) = match &mgr.state {
                VaultState::Unlocked(s) => (false, s.payload.settings.browser_integration_enabled),
                _ => (true, true),
            };
            json!({
                "ok": true,
                "app": "IronVault",
                "version": env!("CARGO_PKG_VERSION"),
                "locked": locked,
                "enabled": enabled
            })
        }
        "wake_vault" => {
            (callbacks.on_wake)();
            json!({ "ok": true })
        }
        "pair_request" => handle_pair_request(&req, vault, bridge, callbacks),
        "pair_poll" => handle_pair_poll(&req, bridge),
        "encrypted" => handle_encrypted_request(&req, vault, bridge, callbacks),
        _ => json!({
            "ok": false,
            "error": "UNKNOWN_OP",
            "message": "Unsupported browser bridge operation"
        }),
    }
}

fn handle_pair_request(
    req: &Value,
    vault: &Arc<Mutex<VaultManager>>,
    bridge: &Arc<Mutex<BrowserBridgeState>>,
    callbacks: &BridgeCallbacks,
) -> Value {
    let (is_unlocked, is_enabled) = {
        let mgr = vault.lock().unwrap_or_else(|e| e.into_inner());
        match &mgr.state {
            VaultState::Unlocked(s) => (true, s.payload.settings.browser_integration_enabled),
            _ => (false, false),
        }
    };

    if !is_unlocked {
        (callbacks.on_wake)();
        return json!({
            "ok": false,
            "error": "VAULT_LOCKED",
            "message": "Unlock IronVault desktop first before pairing your browser extension."
        });
    }
    if !is_enabled {
        return json!({
            "ok": false,
            "error": "INTEGRATION_DISABLED",
            "message": "Enable Browser Integration in IronVault Settings first."
        });
    }

    let client_name = req
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("IronVault Browser Extension")
        .chars()
        .take(80)
        .collect::<String>();
    let browser = req
        .get("browser")
        .and_then(|v| v.as_str())
        .unwrap_or("chromium")
        .chars()
        .take(32)
        .collect::<String>();
    let extension_id = req
        .get("extension_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(128)
        .collect::<String>();

    let pending_id = uuid::Uuid::new_v4().to_string();
    let verification_code = generate_verification_code();
    let dto = PendingPairRequestDto {
        pending_id: pending_id.clone(),
        client_name: client_name.clone(),
        browser: browser.clone(),
        extension_id: extension_id.clone(),
        verification_code: verification_code.clone(),
        expires_in_secs: PAIR_TTL_SECS,
    };

    {
        let mut st = bridge.lock().unwrap_or_else(|e| e.into_inner());
        st.prune_expired();
        st.pending_pairs.insert(
            pending_id.clone(),
            PendingPairEntry {
                pending_id: pending_id.clone(),
                client_name,
                browser,
                extension_id,
                verification_code: verification_code.clone(),
                created_at: Instant::now(),
                decision: PairDecision::Pending,
            },
        );
    }

    (callbacks.on_wake)();
    (callbacks.on_pair_request)(dto);

    json!({
        "ok": true,
        "pending_id": pending_id,
        "verification_code": verification_code,
        "expires_in_secs": PAIR_TTL_SECS
    })
}

fn handle_pair_poll(req: &Value, bridge: &Arc<Mutex<BrowserBridgeState>>) -> Value {
    let pending_id = req.get("pending_id").and_then(|v| v.as_str()).unwrap_or("");
    let mut st = bridge.lock().unwrap_or_else(|e| e.into_inner());
    st.prune_expired();

    let decision_status = match st.pending_pairs.get(pending_id) {
        None => return json!({ "ok": true, "status": "expired" }),
        Some(e) => match &e.decision {
            PairDecision::Pending => return json!({ "ok": true, "status": "pending" }),
            PairDecision::Denied => "denied",
            PairDecision::Approved { .. } => "approved",
        },
    };

    if decision_status == "denied" {
        st.pending_pairs.remove(pending_id);
        return json!({ "ok": true, "status": "denied" });
    }

    // Consume the approved pairing key ONCE and immediately purge from pending store!
    if let Some(entry) = st.pending_pairs.remove(pending_id) {
        if let PairDecision::Approved {
            client_id,
            shared_key_b64,
        } = entry.decision
        {
            return json!({
                "ok": true,
                "status": "approved",
                "client_id": client_id,
                "shared_key_b64": &*shared_key_b64
            });
        }
    }

    json!({ "ok": true, "status": "expired" })
}

fn handle_encrypted_request(
    req: &Value,
    vault: &Arc<Mutex<VaultManager>>,
    bridge: &Arc<Mutex<BrowserBridgeState>>,
    callbacks: &BridgeCallbacks,
) -> Value {
    let Some(client_id) = req.get("client_id").and_then(|v| v.as_str()) else {
        return json!({ "ok": false, "error": "MISSING_CLIENT_ID" });
    };
    let Some(request_id) = req.get("request_id").and_then(|v| v.as_str()) else {
        return json!({ "ok": false, "error": "MISSING_REQUEST_ID" });
    };
    let Some(timestamp) = req.get("timestamp").and_then(|v| v.as_i64()) else {
        return json!({ "ok": false, "error": "MISSING_TIMESTAMP" });
    };
    let Some(nonce_b64) = req.get("nonce_b64").and_then(|v| v.as_str()) else {
        return json!({ "ok": false, "error": "MISSING_NONCE" });
    };
    let Some(ciphertext_b64) = req.get("ciphertext_b64").and_then(|v| v.as_str()) else {
        return json!({ "ok": false, "error": "MISSING_CIPHERTEXT" });
    };

    // 1. Freshness window check (±120s)
    let now_unix = current_unix_i64();
    if (now_unix - timestamp).abs() > MAX_TIMESTAMP_SKEW_SECS {
        return json!({
            "ok": false,
            "error": "STALE_TIMESTAMP",
            "message": "Request timestamp outside allowed clock window"
        });
    }

    // 2. Anti-replay check
    {
        let mut st = bridge.lock().unwrap_or_else(|e| e.into_inner());
        st.prune_expired();
        let key = (client_id.to_string(), request_id.to_string());
        if st.replay_cache.contains_key(&key) {
            return json!({
                "ok": false,
                "error": "REPLAY_DETECTED",
                "message": "Duplicate request_id rejected"
            });
        }
        st.replay_cache.insert(key, Instant::now());
    }

    // 3. Look up paired client's 256-bit key inside the UNLOCKED vault
    let shared_key: Zeroizing<[u8; 32]> = {
        let mgr = vault.lock().unwrap_or_else(|e| e.into_inner());
        let session = match &mgr.state {
            VaultState::Unlocked(s) => s,
            _ => {
                return json!({
                    "ok": false,
                    "error": "VAULT_LOCKED",
                    "locked": true,
                    "message": "IronVault is locked. Unlock IronVault desktop to continue."
                });
            }
        };

        if !session.payload.settings.browser_integration_enabled {
            return json!({
                "ok": false,
                "error": "INTEGRATION_DISABLED",
                "message": "Browser Integration is disabled in IronVault Settings."
            });
        }

        let Some(client) = session
            .payload
            .browser_clients
            .iter()
            .find(|c| c.client_id == client_id)
        else {
            return json!({
                "ok": false,
                "error": "UNPAIRED_CLIENT",
                "message": "This browser extension is not paired (or was revoked). Please pair again."
            });
        };

        let raw_key = match B64.decode(client.shared_key_b64.as_bytes()) {
            Ok(b) if b.len() == 32 => Zeroizing::new(b),
            _ => {
                return json!({ "ok": false, "error": "INVALID_CLIENT_KEY" });
            }
        };
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&raw_key);
        arr
    };

    // 4. Decrypt & authenticate incoming AES-256-GCM envelope
    let req_aad = request_aad(client_id, request_id, timestamp);
    let plain_bytes = match decrypt_envelope_json(&shared_key, &req_aad, nonce_b64, ciphertext_b64) {
        Ok(b) => b,
        Err(_) => {
            return json!({
                "ok": false,
                "error": "AUTH_FAILED",
                "message": "Failed to authenticate encrypted browser request"
            });
        }
    };

    let inner: Value = match serde_json::from_slice(&plain_bytes) {
        Ok(v) => v,
        Err(_) => {
            return json!({ "ok": false, "error": "INVALID_INNER_JSON" });
        }
    };

    // 5. Execute inner vault action strictly in Rust
    let inner_response = dispatch_inner_action(&inner, client_id, vault, callbacks);

    // 6. Encrypt response envelope with fresh 96-bit nonce + bound AAD
    let resp_plain = Zeroizing::new(serde_json::to_vec(&inner_response).unwrap_or_default());
    let resp_aad = response_aad(client_id, request_id);
    match encrypt_envelope_json(&shared_key, &resp_aad, &resp_plain) {
        Ok((resp_nonce_b64, resp_ct_b64)) => json!({
            "ok": true,
            "encrypted": true,
            "client_id": client_id,
            "request_id": request_id,
            "nonce_b64": resp_nonce_b64,
            "ciphertext_b64": resp_ct_b64
        }),
        Err(_) => json!({ "ok": false, "error": "RESPONSE_ENCRYPT_FAILED" }),
    }
}

fn dispatch_inner_action(
    inner: &Value,
    client_id: &str,
    vault: &Arc<Mutex<VaultManager>>,
    callbacks: &BridgeCallbacks,
) -> Value {
    let action = inner.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let mut mgr = vault.lock().unwrap_or_else(|e| e.into_inner());

    // Update last_used_at in memory (non-persisting to avoid disk thrashing on every tab switch)
    if let VaultState::Unlocked(ref mut s) = mgr.state {
        if let Some(c) = s
            .payload
            .browser_clients
            .iter_mut()
            .find(|c| c.client_id == client_id)
        {
            c.last_used_at = Utc::now().to_rfc3339();
        }
    }

    match action {
        "status" => {
            let VaultState::Unlocked(ref s) = mgr.state else {
                return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
            };
            let active = s.payload.items.iter().filter(|i| i.deleted_at.is_none());
            let mut logins = 0usize;
            let mut cards = 0usize;
            let mut identities = 0usize;
            for item in active {
                match item.data {
                    ItemData::Login(_) => logins += 1,
                    ItemData::Card(_) => cards += 1,
                    ItemData::Identity(_) => identities += 1,
                    _ => {}
                }
            }
            json!({
                "ok": true,
                "locked": false,
                "counts": { "logins": logins, "cards": cards, "identities": identities }
            })
        }

        "get_matches" => {
            let page_url = inner.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let VaultState::Unlocked(ref s) = mgr.state else {
                return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
            };

            let mut matches: Vec<(u32, Value)> = Vec::new();
            for item in &s.payload.items {
                if item.deleted_at.is_some() {
                    continue;
                }
                let ItemData::Login(ref l) = item.data else {
                    continue;
                };
                let mut best: Option<(&'static str, u32, &str)> = None;
                for u in &l.urls {
                    if let Some((kind, score)) = match_url_domain(page_url, u) {
                        if best.map(|b| score > b.1).unwrap_or(true) {
                            best = Some((kind, score, u.as_str()));
                        }
                    }
                }
                if let Some((kind, score, matched_url)) = best {
                    let has_totp = l
                        .totp_secret
                        .as_deref()
                        .map(|t| !t.trim().is_empty())
                        .unwrap_or(false);
                    let rank = score + if item.favorite { 10 } else { 0 };
                    matches.push((
                        rank,
                        json!({
                            "id": item.id,
                            "title": item.title,
                            "username": l.username,
                            "url": matched_url,
                            "has_totp": has_totp,
                            "reprompt": item.reprompt,
                            "favorite": item.favorite,
                            "match_kind": kind
                        }),
                    ));
                }
            }
            matches.sort_by(|a, b| b.0.cmp(&a.0));
            let list: Vec<Value> = matches.into_iter().map(|(_, v)| v).collect();
            json!({ "ok": true, "matches": list })
        }

        "get_fill_secret" => {
            let item_id = inner.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
            let page_url = inner.get("url").and_then(|v| v.as_str()).unwrap_or("");

            // Verify clearance & extract unredacted login strictly in Rust
            let item = match mgr.get_item_unredacted(item_id) {
                Ok(i) => i,
                Err(AuthError::RepromptRequired) => {
                    return json!({
                        "ok": false,
                        "error": "REPROMPT_REQUIRED",
                        "message": "This item requires Master Password re-verification inside IronVault desktop."
                    });
                }
                Err(AuthError::Locked | AuthError::TotpRequired) => {
                    return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
                }
                Err(_) => {
                    return json!({ "ok": false, "error": "ITEM_NOT_FOUND" });
                }
            };

            let ItemData::Login(ref l) = item.data else {
                return json!({ "ok": false, "error": "NOT_A_LOGIN" });
            };

            // Require a valid http/https page URL and verify origin match if item has URLs
            if !page_url.is_empty() && !l.urls.is_empty() {
                let matches_any = l
                    .urls
                    .iter()
                    .any(|u| match_url_domain(page_url, u).is_some());
                if !matches_any {
                    return json!({
                        "ok": false,
                        "error": "ORIGIN_MISMATCH",
                        "message": "Refused autofill because the active page domain does not match this login's saved URLs."
                    });
                }
            }

            let totp_info = l
                .totp_secret
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .and_then(|s| compute_item_totp(s).ok());

            let host_label = parse_http_origin(page_url)
                .map(|o| o.host)
                .unwrap_or_else(|| "browser".to_string());
            let _ = mgr.record_access_event(
                "browser_autofill",
                format!("Autofilled \"{}\" on {}", item.title, host_label),
                true,
            );

            json!({
                "ok": true,
                "item_id": item.id,
                "title": item.title,
                "username": l.username,
                "password": l.password,
                "totp_code": totp_info.as_ref().map(|t| t.code.clone()),
                "totp_remaining_secs": totp_info.as_ref().map(|t| t.remaining_secs)
            })
        }

        "get_totp" => {
            let item_id = inner.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
            let item = match mgr.get_item_unredacted(item_id) {
                Ok(i) => i,
                Err(AuthError::RepromptRequired) => {
                    return json!({
                        "ok": false,
                        "error": "REPROMPT_REQUIRED",
                        "message": "Master Password re-verification required inside IronVault desktop."
                    });
                }
                Err(_) => return json!({ "ok": false, "error": "ITEM_NOT_FOUND" }),
            };
            let ItemData::Login(ref l) = item.data else {
                return json!({ "ok": false, "error": "NO_TOTP" });
            };
            let Some(secret) = l.totp_secret.as_deref().filter(|s| !s.trim().is_empty()) else {
                return json!({ "ok": false, "error": "NO_TOTP" });
            };
            match compute_item_totp(secret) {
                Ok(info) => json!({
                    "ok": true,
                    "code": info.code,
                    "period": info.period,
                    "remaining_secs": info.remaining_secs
                }),
                Err(_) => json!({ "ok": false, "error": "INVALID_TOTP" }),
            }
        }

        "get_cards" => {
            let VaultState::Unlocked(ref s) = mgr.state else {
                return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
            };
            let cards: Vec<Value> = s
                .payload
                .items
                .iter()
                .filter(|i| i.deleted_at.is_none())
                .filter_map(|i| {
                    let ItemData::Card(ref c) = i.data else {
                        return None;
                    };
                    let digits: String = c.number.chars().filter(|ch| ch.is_ascii_digit()).collect();
                    let last4 = if digits.len() >= 4 {
                        digits[digits.len() - 4..].to_string()
                    } else {
                        String::new()
                    };
                    Some(json!({
                        "id": i.id,
                        "title": i.title,
                        "brand": c.brand,
                        "cardholder": c.cardholder,
                        "last4": last4,
                        "expiry_month": c.expiry_month,
                        "expiry_year": c.expiry_year,
                        "reprompt": i.reprompt
                    }))
                })
                .collect();
            json!({ "ok": true, "cards": cards })
        }

        "get_card_secret" => {
            let item_id = inner.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
            let item = match mgr.get_item_unredacted(item_id) {
                Ok(i) => i,
                Err(AuthError::RepromptRequired) => {
                    return json!({
                        "ok": false,
                        "error": "REPROMPT_REQUIRED",
                        "message": "Master Password re-verification required inside IronVault desktop."
                    });
                }
                Err(_) => return json!({ "ok": false, "error": "ITEM_NOT_FOUND" }),
            };
            let ItemData::Card(ref c) = item.data else {
                return json!({ "ok": false, "error": "NOT_A_CARD" });
            };
            let _ = mgr.record_access_event(
                "browser_autofill_card",
                format!("Autofilled card \"{}\"", item.title),
                true,
            );
            json!({
                "ok": true,
                "cardholder": c.cardholder,
                "number": c.number,
                "expiry_month": c.expiry_month,
                "expiry_year": c.expiry_year,
                "cvv": c.cvv
            })
        }

        "get_identities" => {
            let VaultState::Unlocked(ref s) = mgr.state else {
                return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
            };
            let ids: Vec<Value> = s
                .payload
                .items
                .iter()
                .filter(|i| i.deleted_at.is_none())
                .filter_map(|i| {
                    let ItemData::Identity(ref d) = i.data else {
                        return None;
                    };
                    Some(json!({
                        "id": i.id,
                        "title": i.title,
                        "full_name": d.full_name,
                        "email": d.email,
                        "reprompt": i.reprompt
                    }))
                })
                .collect();
            json!({ "ok": true, "identities": ids })
        }

        "get_identity_secret" => {
            let item_id = inner.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
            let item = match mgr.get_item_unredacted(item_id) {
                Ok(i) => i,
                Err(AuthError::RepromptRequired) => {
                    return json!({
                        "ok": false,
                        "error": "REPROMPT_REQUIRED",
                        "message": "Master Password re-verification required inside IronVault desktop."
                    });
                }
                Err(_) => return json!({ "ok": false, "error": "ITEM_NOT_FOUND" }),
            };
            let ItemData::Identity(ref d) = item.data else {
                return json!({ "ok": false, "error": "NOT_AN_IDENTITY" });
            };
            let _ = mgr.record_access_event(
                "browser_autofill_identity",
                format!("Autofilled identity \"{}\"", item.title),
                true,
            );
            json!({
                "ok": true,
                "full_name": d.full_name,
                "prefix": d.prefix,
                "username": d.username,
                "email": d.email,
                "phone": d.phone,
                "company": d.company,
                "address1": d.address1,
                "address2": d.address2,
                "city": d.city,
                "state": d.state,
                "postal_code": d.postal_code,
                "country": d.country
            })
        }

        "check_save_candidate" => {
            let page_url = inner.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let username = inner
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let password = Zeroizing::new(
                inner
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if password.is_empty() || parse_http_origin(page_url).is_none() {
                return json!({ "ok": true, "mode": "ignore" });
            }

            let VaultState::Unlocked(ref s) = mgr.state else {
                return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
            };

            let mut update_candidate: Option<(String, String)> = None;
            for item in &s.payload.items {
                if item.deleted_at.is_some() {
                    continue;
                }
                let ItemData::Login(ref l) = item.data else {
                    continue;
                };
                let url_matches = l
                    .urls
                    .iter()
                    .any(|u| match_url_domain(page_url, u).is_some());
                if !url_matches {
                    continue;
                }
                let user_matches = if username.is_empty() {
                    false
                } else {
                    l.username.trim().eq_ignore_ascii_case(username)
                };
                if user_matches {
                    if l.password == *password {
                        return json!({ "ok": true, "mode": "unchanged" });
                    }
                    update_candidate = Some((item.id.clone(), item.title.clone()));
                    break;
                }
            }

            if let Some((existing_id, existing_title)) = update_candidate {
                json!({
                    "ok": true,
                    "mode": "update",
                    "existing_item_id": existing_id,
                    "existing_title": existing_title
                })
            } else {
                let suggested_title = parse_http_origin(page_url)
                    .map(|o| o.host)
                    .unwrap_or_else(|| "New Login".to_string());
                json!({
                    "ok": true,
                    "mode": "new",
                    "suggested_title": suggested_title
                })
            }
        }

        "save_login" => {
            let page_url = inner
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let username = inner
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let password = Zeroizing::new(
                inner
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let title_input = inner
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let update_item_id = inner.get("update_item_id").and_then(|v| v.as_str());

            let Some(origin) = parse_http_origin(page_url) else {
                return json!({ "ok": false, "error": "INVALID_URL" });
            };
            if password.is_empty() {
                return json!({ "ok": false, "error": "EMPTY_PASSWORD" });
            }

            let now = Utc::now().to_rfc3339();
            if let Some(target_id) = update_item_id.filter(|s| !s.is_empty()) {
                let updated_title = {
                    let VaultState::Unlocked(ref mut s) = mgr.state else {
                        return json!({ "ok": false, "error": "VAULT_LOCKED", "locked": true });
                    };
                    let Some(item) = s
                        .payload
                        .items
                        .iter_mut()
                        .find(|i| i.id == target_id && i.deleted_at.is_none())
                    else {
                        return json!({ "ok": false, "error": "ITEM_NOT_FOUND" });
                    };
                    if item.reprompt {
                        return json!({
                            "ok": false,
                            "error": "REPROMPT_REQUIRED",
                            "message": "Protected items cannot be overwritten directly from the browser extension."
                        });
                    }
                    if let ItemData::Login(ref mut l) = item.data {
                        if l.password != *password {
                            if !l.password.is_empty() {
                                l.password_history.insert(
                                    0,
                                    PasswordHistoryEntry {
                                        password: l.password.clone(),
                                        changed_at: now.clone(),
                                    },
                                );
                                l.password_history.truncate(MAX_PASSWORD_HISTORY);
                            }
                            l.password = (*password).clone();
                            l.password_updated_at = now.clone();
                        }
                        if !username.is_empty() {
                            l.username = username;
                        }
                        if !l.urls.iter().any(|u| u == page_url) {
                            l.urls.push(page_url.to_string());
                        }
                    } else {
                        return json!({ "ok": false, "error": "NOT_A_LOGIN" });
                    }
                    item.updated_at = now.clone();
                    item.title.clone()
                };
                if let Err(e) = mgr.persist_unlocked_vault() {
                    return json!({ "ok": false, "error": "SAVE_FAILED", "message": e.to_string() });
                }
                let _ = mgr.record_access_event(
                    "browser_update_login",
                    format!("Updated password for \"{}\" from browser", updated_title),
                    true,
                );
                drop(mgr);
                (callbacks.on_vault_updated)();
                return json!({
                    "ok": true,
                    "action": "updated",
                    "item_id": target_id,
                    "title": updated_title
                });
            }

            let title = if title_input.is_empty() {
                origin.host.clone()
            } else {
                title_input
            };
            let new_item = VaultItem {
                id: String::new(),
                title: title.clone(),
                favorite: false,
                folder_id: None,
                tags: vec!["browser-saved".to_string()],
                data: ItemData::Login(LoginData {
                    username,
                    password: (*password).clone(),
                    urls: vec![page_url.to_string()],
                    totp_secret: None,
                    notes: String::new(),
                    custom_fields: vec![],
                    password_history: vec![],
                    password_updated_at: now.clone(),
                    auto_type_sequence: None,
                    auto_type_window_patterns: vec![],
                    auto_type_rules: vec![],
                    auto_type_obfuscate: false,
                }),
                reprompt: false,
                attachments: vec![],
                created_at: now.clone(),
                updated_at: now,
                deleted_at: None,
            };

            match mgr.upsert_item(new_item) {
                Ok(saved) => {
                    let _ = mgr.record_access_event(
                        "browser_save_login",
                        format!("Saved new login \"{}\" from browser", saved.title),
                        true,
                    );
                    drop(mgr);
                    (callbacks.on_vault_updated)();
                    json!({
                        "ok": true,
                        "action": "created",
                        "item_id": saved.id,
                        "title": saved.title
                    })
                }
                Err(e) => json!({ "ok": false, "error": "SAVE_FAILED", "message": e.to_string() }),
            }
        }

        "generate_password" => {
            let length = inner
                .get("length")
                .and_then(|v| v.as_u64())
                .unwrap_or(24)
                .clamp(12, 64) as usize;
            match generate_password(&PasswordGenOptions {
                length,
                uppercase: true,
                lowercase: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: true,
            }) {
                Ok(gen) => json!({
                    "ok": true,
                    "value": gen.value,
                    "entropy_bits": gen.entropy_bits,
                    "strength_label": gen.strength_label
                }),
                Err(e) => json!({
                    "ok": false,
                    "error": "GENERATOR_FAILED",
                    "message": e.to_string()
                }),
            }
        }

        _ => json!({ "ok": false, "error": "UNKNOWN_ACTION" }),
    }
}

// --- Windows Named Pipe Server, Client, Proxy & Native Messaging Host Registry ---

#[cfg(windows)]
mod win_pipe {
    use super::*;
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE,
        REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct OwnerSecurityDescriptor {
        sd: PSECURITY_DESCRIPTOR,
    }

    impl OwnerSecurityDescriptor {
        fn new() -> Option<Self> {
            // SDDL: Allow Generic All (GA) ONLY to Owner (OW) — blocks all other local users
            let sddl = to_wide("D:(A;;GA;;;OW)");
            let mut sd = PSECURITY_DESCRIPTOR::default();
            unsafe {
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
                .is_ok()
                {
                    Some(Self { sd })
                } else {
                    None
                }
            }
        }
    }

    impl Drop for OwnerSecurityDescriptor {
        fn drop(&mut self) {
            if !self.sd.0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.sd.0));
                }
            }
        }
    }

    /// Creates a single Named Pipe instance secured with owner-only DACL and `PIPE_REJECT_REMOTE_CLIENTS`.
    fn create_secure_pipe_instance(pipe_name: &str) -> Result<HANDLE, BrowserBridgeError> {
        let wide = to_wide(pipe_name);
        let owner_sd = OwnerSecurityDescriptor::new();
        let sa_opt = owner_sd.as_ref().map(|osd| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: osd.sd.0,
            bInheritHandle: false.into(),
        });
        let sa_ptr = sa_opt
            .as_ref()
            .map(|sa| sa as *const SECURITY_ATTRIBUTES)
            .unwrap_or(ptr::null());

        unsafe {
            let handle = CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                if sa_ptr.is_null() { None } else { Some(sa_ptr) },
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(BrowserBridgeError::Io(io::Error::last_os_error()));
            }
            Ok(handle)
        }
    }

    /// Spawns the multi-client Windows Named Pipe server loop on a background thread.
    pub fn spawn_named_pipe_server(
        pipe_name: String,
        vault: Arc<Mutex<VaultManager>>,
        bridge: Arc<Mutex<BrowserBridgeState>>,
        callbacks: BridgeCallbacks,
    ) {
        thread::spawn(move || loop {
            let handle = match create_secure_pipe_instance(&pipe_name) {
                Ok(h) => h,
                Err(_) => {
                    thread::sleep(Duration::from_millis(500));
                    continue;
                }
            };

            let connected = unsafe {
                match ConnectNamedPipe(handle, None) {
                    Ok(()) => true,
                    Err(_) => GetLastError() == ERROR_PIPE_CONNECTED,
                }
            };

            if !connected {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                continue;
            }

            let raw_handle = handle.0 as usize;
            let vault_c = Arc::clone(&vault);
            let bridge_c = Arc::clone(&bridge);
            let cb_c = callbacks.clone();

            thread::spawn(move || {
                // SAFETY: `raw_handle` is a valid, exclusively owned Win32 HANDLE
                let mut stream = unsafe { File::from_raw_handle(raw_handle as *mut c_void) };
                loop {
                    let req_bytes = match read_framed_message(&mut stream) {
                        Ok(Some(b)) => b,
                        Ok(None) => break,
                        Err(BrowserBridgeError::Io(ref e))
                            if e.raw_os_error() == Some(ERROR_BROKEN_PIPE.0 as i32) =>
                        {
                            break;
                        }
                        Err(_) => break,
                    };

                    let resp_val = handle_bridge_request(&req_bytes, &vault_c, &bridge_c, &cb_c);
                    let resp_bytes = serde_json::to_vec(&resp_val).unwrap_or_else(|_| {
                        br#"{"ok":false,"error":"SERIALIZE_ERROR"}"#.to_vec()
                    });
                    if write_framed_message(&mut stream, &resp_bytes).is_err() {
                        break;
                    }
                }
                unsafe {
                    let _ = DisconnectNamedPipe(HANDLE(raw_handle as *mut c_void));
                }
                // `stream` drops here and closes `raw_handle`
            });
        });
    }

    /// Connects a Native Messaging proxy (or test client) to IronVault's Windows Named Pipe.
    pub fn connect_to_pipe(pipe_name: &str) -> Result<File, BrowserBridgeError> {
        let wide = to_wide(pipe_name);
        for _ in 0..8 {
            unsafe {
                match CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                ) {
                    Ok(h) if h != INVALID_HANDLE_VALUE => {
                        return Ok(File::from_raw_handle(h.0 as *mut c_void));
                    }
                    _ => {
                        let err = GetLastError();
                        if err == ERROR_PIPE_BUSY {
                            let _ = WaitNamedPipeW(PCWSTR(wide.as_ptr()), 500);
                            continue;
                        }
                        return Err(BrowserBridgeError::NotRunning);
                    }
                }
            }
        }
        Err(BrowserBridgeError::NotRunning)
    }

    pub fn run_native_messaging_proxy(pipe_name: &str) -> i32 {
        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();
        let mut pipe_conn: Option<File> = None;

        while let Ok(Some(req_bytes)) = read_framed_message(&mut stdin) {
            if pipe_conn.is_none() {
                pipe_conn = connect_to_pipe(pipe_name).ok();
            }

            let resp_bytes = if let Some(ref mut pipe) = pipe_conn {
                match write_framed_message(pipe, &req_bytes)
                    .and_then(|_| read_framed_message(pipe))
                {
                    Ok(Some(b)) => b,
                    _ => {
                        // Pipe closed (e.g. IronVault restarted); try one reconnect
                        pipe_conn = connect_to_pipe(pipe_name).ok();
                        if let Some(ref mut pipe2) = pipe_conn {
                            match write_framed_message(pipe2, &req_bytes)
                                .and_then(|_| read_framed_message(pipe2))
                            {
                                Ok(Some(b)) => b,
                                _ => {
                                    pipe_conn = None;
                                    serde_json::to_vec(&json!({
                                        "ok": false,
                                        "error": "IRONVAULT_NOT_RUNNING",
                                        "message": "IronVault desktop app is not running. Launch IronVault to connect."
                                    }))
                                    .unwrap()
                                }
                            }
                        } else {
                            serde_json::to_vec(&json!({
                                "ok": false,
                                "error": "IRONVAULT_NOT_RUNNING",
                                "message": "IronVault desktop app is not running. Launch IronVault to connect."
                            }))
                            .unwrap()
                        }
                    }
                }
            } else {
                serde_json::to_vec(&json!({
                    "ok": false,
                    "error": "IRONVAULT_NOT_RUNNING",
                    "message": "IronVault desktop app is not running. Launch IronVault to connect."
                }))
                .unwrap()
            };

            if write_framed_message(&mut stdout, &resp_bytes).is_err() {
                break;
            }
        }
        0
    }

    // --- HKCU Native Messaging Host Registry Helpers ---

    const REG_PATHS: [(&str, &str); 4] = [
        ("chrome", r"Software\Google\Chrome\NativeMessagingHosts\local.ironvault.browser"),
        ("edge", r"Software\Microsoft\Edge\NativeMessagingHosts\local.ironvault.browser"),
        ("brave", r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\local.ironvault.browser"),
        ("firefox", r"Software\Mozilla\NativeMessagingHosts\local.ironvault.browser"),
    ];

    fn set_hkcu_default_value(subkey: &str, value: &str) -> Result<(), BrowserBridgeError> {
        let wide_key = to_wide(subkey);
        let wide_val = to_wide(value);
        let bytes = unsafe {
            std::slice::from_raw_parts(
                wide_val.as_ptr() as *const u8,
                wide_val.len() * std::mem::size_of::<u16>(),
            )
        };
        unsafe {
            let mut hkey = HKEY::default();
            let status = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_key.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            );
            if status.is_err() {
                return Err(BrowserBridgeError::Registry(format!(
                    "RegCreateKeyExW failed for {}",
                    subkey
                )));
            }
            let set_res = RegSetValueExW(hkey, PCWSTR::null(), 0, REG_SZ, Some(bytes));
            let _ = RegCloseKey(hkey);
            if set_res.is_err() {
                return Err(BrowserBridgeError::Registry(format!(
                    "RegSetValueExW failed for {}",
                    subkey
                )));
            }
        }
        Ok(())
    }

    fn read_hkcu_default_value(subkey: &str) -> Option<String> {
        let wide_key = to_wide(subkey);
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_key.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
            .is_err()
            {
                return None;
            }
            let mut buf_bytes = 0u32;
            let res = RegQueryValueExW(
                hkey,
                PCWSTR::null(),
                None,
                None,
                None,
                Some(&mut buf_bytes),
            );
            if res.is_err() || buf_bytes < 2 {
                let _ = RegCloseKey(hkey);
                return None;
            }
            let mut buf = vec![0u16; (buf_bytes as usize + 1) / 2];
            let res2 = RegQueryValueExW(
                hkey,
                PCWSTR::null(),
                None,
                None,
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut buf_bytes),
            );
            let _ = RegCloseKey(hkey);
            if res2.is_err() {
                return None;
            }
            let s = PWSTR(buf.as_mut_ptr()).to_string().ok()?;
            Some(s)
        }
    }

    fn delete_hkcu_key(subkey: &str) {
        let wide_key = to_wide(subkey);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(wide_key.as_ptr()));
        }
    }

    pub fn host_manifests_dir() -> PathBuf {
        let base = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        base.join("IronVault").join("browser")
    }

    pub fn write_and_register_hosts(
        exe_path: &Path,
        extra_chromium_ids: &[String],
    ) -> Result<BrowserHostInstallStatus, BrowserBridgeError> {
        let dir = host_manifests_dir();
        fs::create_dir_all(&dir)?;

        let chromium_manifest_path = dir.join("ironvault-host-chromium.json");
        let firefox_manifest_path = dir.join("ironvault-host-firefox.json");

        let mut allowed_origins = vec![format!("chrome-extension://{}/", DEFAULT_CHROMIUM_EXT_ID)];
        let mut clean_extras = Vec::new();
        for raw_id in extra_chromium_ids {
            let trimmed = raw_id
                .trim()
                .trim_start_matches("chrome-extension://")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if trimmed.len() == 32
                && trimmed.chars().all(|c| ('a'..='p').contains(&c))
                && trimmed != DEFAULT_CHROMIUM_EXT_ID
                && !clean_extras.contains(&trimmed)
            {
                clean_extras.push(trimmed.clone());
                allowed_origins.push(format!("chrome-extension://{}/", trimmed));
            }
        }

        let exe_str = exe_path.to_string_lossy().to_string();

        let chromium_manifest = json!({
            "name": NATIVE_HOST_NAME,
            "description": "IronVault 100% Offline Local Password Manager Bridge",
            "path": exe_str,
            "type": "stdio",
            "allowed_origins": allowed_origins
        });
        fs::write(
            &chromium_manifest_path,
            serde_json::to_vec_pretty(&chromium_manifest).unwrap(),
        )?;

        let firefox_manifest = json!({
            "name": NATIVE_HOST_NAME,
            "description": "IronVault 100% Offline Local Password Manager Bridge",
            "path": exe_str,
            "type": "stdio",
            "allowed_extensions": [FIREFOX_ADDON_ID]
        });
        fs::write(
            &firefox_manifest_path,
            serde_json::to_vec_pretty(&firefox_manifest).unwrap(),
        )?;

        let cr_str = chromium_manifest_path.to_string_lossy().to_string();
        let ff_str = firefox_manifest_path.to_string_lossy().to_string();

        for (browser, reg_path) in REG_PATHS {
            let target = if browser == "firefox" {
                &ff_str
            } else {
                &cr_str
            };
            set_hkcu_default_value(reg_path, target)?;
        }

        Ok(query_host_status(exe_path))
    }

    pub fn unregister_hosts() -> Result<(), BrowserBridgeError> {
        for (_, reg_path) in REG_PATHS {
            delete_hkcu_key(reg_path);
        }
        let dir = host_manifests_dir();
        let _ = fs::remove_file(dir.join("ironvault-host-chromium.json"));
        let _ = fs::remove_file(dir.join("ironvault-host-firefox.json"));
        Ok(())
    }

    pub fn query_host_status(exe_path: &Path) -> BrowserHostInstallStatus {
        let dir = host_manifests_dir();
        let cr_path = dir.join("ironvault-host-chromium.json");
        let ff_path = dir.join("ironvault-host-firefox.json");
        let cr_str = cr_path.to_string_lossy().to_string();
        let ff_str = ff_path.to_string_lossy().to_string();

        let check_reg = |key: &str, expected: &str| {
            read_hkcu_default_value(key)
                .map(|v| v.eq_ignore_ascii_case(expected) && Path::new(&v).exists())
                .unwrap_or(false)
        };

        let mut extra_chromium_ids = Vec::new();
        if let Ok(raw) = fs::read_to_string(&cr_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = v.get("allowed_origins").and_then(|a| a.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let id = s
                                .trim_start_matches("chrome-extension://")
                                .trim_end_matches('/')
                                .to_string();
                            if !id.is_empty() && id != DEFAULT_CHROMIUM_EXT_ID {
                                extra_chromium_ids.push(id);
                            }
                        }
                    }
                }
            }
        }

        BrowserHostInstallStatus {
            host_name: NATIVE_HOST_NAME.to_string(),
            chromium_extension_id: DEFAULT_CHROMIUM_EXT_ID.to_string(),
            firefox_addon_id: FIREFOX_ADDON_ID.to_string(),
            exe_path: exe_path.to_string_lossy().to_string(),
            chromium_manifest_path: cr_str.clone(),
            firefox_manifest_path: ff_str.clone(),
            chrome_registered: check_reg(REG_PATHS[0].1, &cr_str),
            edge_registered: check_reg(REG_PATHS[1].1, &cr_str),
            brave_registered: check_reg(REG_PATHS[2].1, &cr_str),
            firefox_registered: check_reg(REG_PATHS[3].1, &ff_str),
            extra_chromium_ids,
        }
    }
}

pub fn spawn_browser_bridge_server(
    vault: Arc<Mutex<VaultManager>>,
    bridge: Arc<Mutex<BrowserBridgeState>>,
    callbacks: BridgeCallbacks,
) {
    #[cfg(windows)]
    win_pipe::spawn_named_pipe_server(default_pipe_name(), vault, bridge, callbacks);
    #[cfg(not(windows))]
    {
        let _ = (vault, bridge, callbacks);
    }
}

pub fn run_native_messaging_proxy_main() -> i32 {
    #[cfg(windows)]
    {
        win_pipe::run_native_messaging_proxy(&default_pipe_name())
    }
    #[cfg(not(windows))]
    {
        1
    }
}

pub fn install_native_messaging_hosts(
    exe_path: &Path,
    extra_chromium_ids: &[String],
) -> Result<BrowserHostInstallStatus, BrowserBridgeError> {
    #[cfg(windows)]
    {
        win_pipe::write_and_register_hosts(exe_path, extra_chromium_ids)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, extra_chromium_ids);
        Err(BrowserBridgeError::Registry(
            "Only supported on Windows".into(),
        ))
    }
}

pub fn uninstall_native_messaging_hosts() -> Result<(), BrowserBridgeError> {
    #[cfg(windows)]
    {
        win_pipe::unregister_hosts()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn get_browser_host_status(exe_path: &Path) -> BrowserHostInstallStatus {
    #[cfg(windows)]
    {
        win_pipe::query_host_status(exe_path)
    }
    #[cfg(not(windows))]
    {
        BrowserHostInstallStatus {
            host_name: NATIVE_HOST_NAME.to_string(),
            chromium_extension_id: DEFAULT_CHROMIUM_EXT_ID.to_string(),
            firefox_addon_id: FIREFOX_ADDON_ID.to_string(),
            exe_path: exe_path.to_string_lossy().to_string(),
            chromium_manifest_path: String::new(),
            firefox_manifest_path: String::new(),
            chrome_registered: false,
            edge_registered: false,
            brave_registered: false,
            firefox_registered: false,
            extra_chromium_ids: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{CardData, IdentityData};

    fn make_test_vault_with_browser_enabled(label: &str) -> (PathBuf, Arc<Mutex<VaultManager>>) {
        let dir = std::env::temp_dir().join(format!(
            "ironvault_browser_test_{}_{}",
            label,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("personal.vault");
        let mut mgr = VaultManager::with_fast_kdf_for_tests(vault_path);
        mgr.create_vault(Zeroizing::new("MasterPassword!2026".to_string()), None)
            .unwrap();
        let mut settings = mgr.get_settings().unwrap();
        settings.browser_integration_enabled = true;
        mgr.update_settings(settings, None).unwrap();

        let now = Utc::now().to_rfc3339();
        // Normal login with TOTP
        mgr.upsert_item(VaultItem {
            id: "gh-1".to_string(),
            title: "GitHub".to_string(),
            favorite: true,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "dev@example.com".to_string(),
                password: "GhPassword!2026".to_string(),
                urls: vec!["https://github.com/login".to_string()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: now.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
            }),
            reprompt: false,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        })
        .unwrap();

        // Reprompt-protected login
        mgr.upsert_item(VaultItem {
            id: "bank-1".to_string(),
            title: "Vault Bank".to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Login(LoginData {
                username: "rich@example.com".to_string(),
                password: "UltraSecretBank!99".to_string(),
                urls: vec!["https://bank.example.co.uk/signin".to_string()],
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                notes: String::new(),
                custom_fields: vec![],
                password_history: vec![],
                password_updated_at: now.clone(),
                auto_type_sequence: None,
                auto_type_window_patterns: vec![],
                auto_type_rules: vec![],
                auto_type_obfuscate: false,
            }),
            reprompt: true,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        })
        .unwrap();

        // Payment card & Identity
        mgr.upsert_item(VaultItem {
            id: "card-1".to_string(),
            title: "Demo Visa".to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Card(CardData {
                cardholder: "Alex Mercer".to_string(),
                number: "4242 4242 4242 4242".to_string(),
                expiry_month: "09".to_string(),
                expiry_year: "2029".to_string(),
                cvv: "742".to_string(),
                pin: "1234".to_string(),
                brand: "Visa".to_string(),
                custom_fields: vec![],
                notes: String::new(),
            }),
            reprompt: false,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
            deleted_at: None,
        })
        .unwrap();

        mgr.upsert_item(VaultItem {
            id: "id-1".to_string(),
            title: "Primary Identity".to_string(),
            favorite: false,
            folder_id: None,
            tags: vec![],
            data: ItemData::Identity(IdentityData {
                full_name: "Alex Mercer".to_string(),
                prefix: "Mr.".to_string(),
                username: "alexm".to_string(),
                email: "alex@example.org".to_string(),
                phone: "+1-555-0100".to_string(),
                company: "Demo Inc".to_string(),
                address1: "742 Evergreen Terrace".to_string(),
                address2: String::new(),
                city: "Springfield".to_string(),
                state: "OR".to_string(),
                postal_code: "97477".to_string(),
                country: "USA".to_string(),
                national_id: "ID-1".to_string(),
                passport_number: "P-1".to_string(),
                drivers_license: "DL-1".to_string(),
                tax_id: "TX-1".to_string(),
                custom_fields: vec![],
                notes: String::new(),
            }),
            reprompt: false,
            attachments: vec![],
            created_at: now.clone(),
            updated_at: now,
            deleted_at: None,
        })
        .unwrap();

        (dir, Arc::new(Mutex::new(mgr)))
    }

    fn send_encrypted(
        vault: &Arc<Mutex<VaultManager>>,
        bridge: &Arc<Mutex<BrowserBridgeState>>,
        client_id: &str,
        key: &[u8; 32],
        inner: Value,
    ) -> Value {
        let request_id = uuid::Uuid::new_v4().to_string();
        let ts = current_unix_i64();
        let aad = request_aad(client_id, &request_id, ts);
        let plain = serde_json::to_vec(&inner).unwrap();
        let (nonce_b64, ct_b64) = encrypt_envelope_json(key, &aad, &plain).unwrap();
        let outer = json!({
            "op": "encrypted",
            "client_id": client_id,
            "request_id": request_id,
            "timestamp": ts,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ct_b64
        });
        let resp = handle_bridge_request(
            &serde_json::to_vec(&outer).unwrap(),
            vault,
            bridge,
            &BridgeCallbacks::noop(),
        );
        if resp.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
            let r_aad = response_aad(client_id, &request_id);
            let dec = decrypt_envelope_json(
                key,
                &r_aad,
                resp["nonce_b64"].as_str().unwrap(),
                resp["ciphertext_b64"].as_str().unwrap(),
            )
            .unwrap();
            serde_json::from_slice(&dec).unwrap()
        } else {
            resp
        }
    }

    #[test]
    fn test_strict_url_matching_blocks_phishing_and_non_http() {
        assert_eq!(
            match_url_domain("https://github.com/session", "https://www.github.com/login"),
            Some(("exact_host", 100))
        );
        assert_eq!(
            match_url_domain("https://gist.github.com/", "https://github.com/login"),
            Some(("base_domain", 70))
        );
        // Two-part public suffix (.co.uk)
        assert_eq!(
            match_url_domain(
                "https://login.bank.example.co.uk/auth",
                "https://bank.example.co.uk/signin"
            ),
            Some(("base_domain", 70))
        );
        assert_eq!(
            match_url_domain("https://evil.co.uk/", "https://bank.example.co.uk/signin"),
            None
        );
        // Phishing lookalikes MUST NOT match!
        assert_eq!(
            match_url_domain("https://github.com.evil.com/login", "https://github.com"),
            None
        );
        assert_eq!(
            match_url_domain("https://evilgithub.com/login", "https://github.com"),
            None
        );
        // Non-HTTP(S) schemes MUST NOT match!
        assert_eq!(
            match_url_domain("javascript:alert(1)//github.com", "https://github.com"),
            None
        );
        assert_eq!(
            match_url_domain("file:///C:/github.com/index.html", "https://github.com"),
            None
        );
        // Localhost port isolation
        assert_eq!(
            match_url_domain("http://localhost:3000/login", "http://localhost:3000"),
            Some(("exact_host", 100))
        );
        assert_eq!(
            match_url_domain("http://localhost:8080/login", "http://localhost:3000"),
            None
        );
    }

    #[test]
    fn test_pairing_encrypted_autofill_reprompt_replay_and_save_login() {
        let (dir, vault) = make_test_vault_with_browser_enabled("full_flow");
        let bridge = Arc::new(Mutex::new(BrowserBridgeState::default()));
        let cb = BridgeCallbacks::noop();

        // 1. Pair handshake (request -> approve -> poll once -> second poll expired)
        let pr = handle_bridge_request(
            br#"{"op":"pair_request","client_name":"Chrome Test","browser":"chrome","extension_id":"jbhaijcndmfbikgfbkbbolahdafegefj"}"#,
            &vault,
            &bridge,
            &cb,
        );
        assert_eq!(pr["ok"], true);
        let pending_id = pr["pending_id"].as_str().unwrap().to_string();

        // Pending before approval
        let poll1 = handle_bridge_request(
            serde_json::to_vec(&json!({"op":"pair_poll","pending_id":pending_id}))
                .unwrap()
                .as_slice(),
            &vault,
            &bridge,
            &cb,
        );
        assert_eq!(poll1["status"], "pending");

        // User clicks Approve inside IronVault desktop
        {
            let mut mgr = vault.lock().unwrap();
            let mut bst = bridge.lock().unwrap();
            bst.approve_pair(&pending_id, &mut mgr).unwrap();
        }

        let poll2 = handle_bridge_request(
            serde_json::to_vec(&json!({"op":"pair_poll","pending_id":pending_id}))
                .unwrap()
                .as_slice(),
            &vault,
            &bridge,
            &cb,
        );
        assert_eq!(poll2["status"], "approved");
        let client_id = poll2["client_id"].as_str().unwrap().to_string();
        let key_vec = B64
            .decode(poll2["shared_key_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);

        // Consumed once -> second poll must not leak the key again!
        let poll3 = handle_bridge_request(
            serde_json::to_vec(&json!({"op":"pair_poll","pending_id":pending_id}))
                .unwrap()
                .as_slice(),
            &vault,
            &bridge,
            &cb,
        );
        assert_eq!(poll3["status"], "expired");

        // 2. get_matches returns metadata ONLY (no password!)
        let matches = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_matches","url":"https://github.com/session"}),
        );
        assert_eq!(matches["ok"], true);
        assert_eq!(matches["matches"].as_array().unwrap().len(), 1);
        assert!(matches["matches"][0].get("password").is_none());

        // 3. get_fill_secret succeeds on matching origin and includes live 6-digit TOTP!
        let fill = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_fill_secret","item_id":"gh-1","url":"https://github.com/login"}),
        );
        assert_eq!(fill["ok"], true);
        assert_eq!(fill["password"], "GhPassword!2026");
        assert_eq!(fill["totp_code"].as_str().unwrap().len(), 6);

        // 4. Cross-domain origin mismatch MUST be rejected!
        let evil_fill = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_fill_secret","item_id":"gh-1","url":"https://github.com.evil.com/login"}),
        );
        assert_eq!(evil_fill["ok"], false);
        assert_eq!(evil_fill["error"], "ORIGIN_MISMATCH");

        // 5. Reprompt-protected item MUST be blocked!
        let bank_fill = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_fill_secret","item_id":"bank-1","url":"https://bank.example.co.uk/signin"}),
        );
        assert_eq!(bank_fill["ok"], false);
        assert_eq!(bank_fill["error"], "REPROMPT_REQUIRED");

        // 6. Card & Identity autofill work cleanly
        let card = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_card_secret","item_id":"card-1"}),
        );
        assert_eq!(card["ok"], true);
        assert_eq!(card["cvv"], "742");

        let ident = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_identity_secret","item_id":"id-1"}),
        );
        assert_eq!(ident["ok"], true);
        assert_eq!(ident["city"], "Springfield");

        // 7. Save newly typed login & update existing login (verifying password history!)
        let chk_new = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"check_save_candidate","url":"https://news.ycombinator.com/login","username":"hn_user","password":"HnPassword!123"}),
        );
        assert_eq!(chk_new["mode"], "new");

        let saved = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"save_login","url":"https://news.ycombinator.com/login","title":"Hacker News","username":"hn_user","password":"HnPassword!123"}),
        );
        assert_eq!(saved["ok"], true);
        assert_eq!(saved["action"], "created");
        let new_id = saved["item_id"].as_str().unwrap().to_string();

        // Identical password -> unchanged
        let chk_same = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"check_save_candidate","url":"https://news.ycombinator.com/login","username":"hn_user","password":"HnPassword!123"}),
        );
        assert_eq!(chk_same["mode"], "unchanged");

        // New password -> update candidate -> updates & records history!
        let chk_upd = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"check_save_candidate","url":"https://news.ycombinator.com/login","username":"hn_user","password":"HnPassword!456"}),
        );
        assert_eq!(chk_upd["mode"], "update");
        assert_eq!(chk_upd["existing_item_id"], new_id);

        let updated = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"save_login","url":"https://news.ycombinator.com/login","username":"hn_user","password":"HnPassword!456","update_item_id":new_id}),
        );
        assert_eq!(updated["ok"], true);
        assert_eq!(updated["action"], "updated");

        // 8. Replay detection & locked vault protection
        let req_id = uuid::Uuid::new_v4().to_string();
        let ts = current_unix_i64();
        let aad = request_aad(&client_id, &req_id, ts);
        let (nb, ct) = encrypt_envelope_json(&key, &aad, br#"{"action":"status"}"#).unwrap();
        let raw_replay = serde_json::to_vec(&json!({
            "op":"encrypted","client_id":client_id,"request_id":req_id,"timestamp":ts,"nonce_b64":nb,"ciphertext_b64":ct
        })).unwrap();
        let r1 = handle_bridge_request(&raw_replay, &vault, &bridge, &cb);
        assert_eq!(r1["ok"], true);
        let r2 = handle_bridge_request(&raw_replay, &vault, &bridge, &cb);
        assert_eq!(r2["ok"], false);
        assert_eq!(r2["error"], "REPLAY_DETECTED");

        // Lock vault -> zero data leaked!
        vault.lock().unwrap().lock();
        let locked_resp = send_encrypted(
            &vault,
            &bridge,
            &client_id,
            &key,
            json!({"action":"get_matches","url":"https://github.com"}),
        );
        assert_eq!(locked_resp["ok"], false);
        assert_eq!(locked_resp["error"], "VAULT_LOCKED");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_live_windows_named_pipe_roundtrip() {
        let (dir, vault) = make_test_vault_with_browser_enabled("live_pipe");
        let bridge = Arc::new(Mutex::new(BrowserBridgeState::default()));
        let pipe_name = format!(r"\\.\pipe\IronVault_TestPipe_{}", uuid::Uuid::new_v4().simple());

        win_pipe::spawn_named_pipe_server(
            pipe_name.clone(),
            Arc::clone(&vault),
            Arc::clone(&bridge),
            BridgeCallbacks::noop(),
        );
        thread::sleep(Duration::from_millis(120));

        let mut client = win_pipe::connect_to_pipe(&pipe_name).expect("connect to live named pipe");
        write_framed_message(&mut client, br#"{"op":"ping"}"#).unwrap();
        let resp_bytes = read_framed_message(&mut client).unwrap().unwrap();
        let resp: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["app"], "IronVault");
        assert_eq!(resp["locked"], false);
        assert_eq!(resp["enabled"], true);

        let _ = fs::remove_dir_all(&dir);
    }
}
