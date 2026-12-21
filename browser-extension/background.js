/**
 * IronVault Browser Extension Background Worker (Chrome / Edge / Brave / Firefox MV3)
 * Communicates strictly offline over Windows Native Messaging (`local.ironvault.browser`)
 * with AES-256-GCM authenticated encryption.
 */
if (typeof importScripts === "function" && !globalThis.IronVaultCrypto) {
  importScripts("crypto.js");
}

const IS_FIREFOX_BROWSER_API = typeof browser !== "undefined" && typeof browser.runtime !== "undefined";
const ext = IS_FIREFOX_BROWSER_API ? browser : chrome;
const NATIVE_HOST_NAME = "local.ironvault.browser";
const STORAGE_KEY = "ironvault_pairing_v1";
const SESSION_ACTIVE_PAIRING_KEY = "ironvault_active_pairing_v1";
const SESSION_PENDING_SAVES_KEY = "ironvault_pending_saves_v1";
const PENDING_SAVE_TTL_MS = 180_000;
const ACTIVE_PAIRING_TTL_MS = 125_000;

let activePortSession = null; // { port, queue }
let activePairingCache = null; // in-memory fallback when storage.session unavailable
const pendingSavesFallback = new Map(); // tabId -> candidate

// --- Cross-Browser Promise Wrappers (Firefox Promise-only `browser.*` + Chrome `chrome.*`) ---

function callApi(apiObj, methodName, ...args) {
  return new Promise((resolve, reject) => {
    try {
      const fn = apiObj && apiObj[methodName];
      if (typeof fn !== "function") {
        reject(new Error(`Extension API ${methodName} is unavailable.`));
        return;
      }
      if (IS_FIREFOX_BROWSER_API) {
        Promise.resolve(fn.apply(apiObj, args)).then(resolve, reject);
        return;
      }
      let settled = false;
      const ret = fn.apply(apiObj, [
        ...args,
        (res) => {
          if (settled) return;
          settled = true;
          const err = ext.runtime && ext.runtime.lastError;
          if (err) {
            reject(new Error(err.message || String(err)));
          } else {
            resolve(res);
          }
        },
      ]);
      if (ret && typeof ret.then === "function") {
        ret.then(
          (res) => {
            if (!settled) {
              settled = true;
              resolve(res);
            }
          },
          (err) => {
            if (!settled) {
              settled = true;
              reject(err);
            }
          },
        );
      }
    } catch (e) {
      reject(e);
    }
  });
}

function storageLocalGet(keys) {
  return callApi(ext.storage.local, "get", keys).catch(() => ({}));
}

function storageLocalSet(items) {
  return callApi(ext.storage.local, "set", items).catch(() => undefined);
}

function storageLocalRemove(keys) {
  return callApi(ext.storage.local, "remove", keys).catch(() => undefined);
}

function hasSessionStorage() {
  return !!(ext.storage && ext.storage.session && typeof ext.storage.session.get === "function");
}

function storageSessionGet(keys) {
  if (!hasSessionStorage()) return Promise.resolve({});
  return callApi(ext.storage.session, "get", keys).catch(() => ({}));
}

function storageSessionSet(items) {
  if (!hasSessionStorage()) return Promise.resolve();
  return callApi(ext.storage.session, "set", items).catch(() => undefined);
}

function storageSessionRemove(keys) {
  if (!hasSessionStorage()) return Promise.resolve();
  return callApi(ext.storage.session, "remove", keys).catch(() => undefined);
}

function tabsGet(tabId) {
  if (typeof tabId !== "number" || !Number.isFinite(tabId)) return Promise.resolve(null);
  return callApi(ext.tabs, "get", tabId).catch(() => null);
}

function tabsSendMessage(tabId, message, options) {
  if (typeof tabId !== "number" || !Number.isFinite(tabId)) {
    return Promise.resolve({ ok: false, error: "NO_TAB", message: "No active browser tab." });
  }
  const args = options ? [tabId, message, options] : [tabId, message];
  return callApi(ext.tabs, "sendMessage", ...args).catch((e) => ({
    ok: false,
    error: "CONTENT_SCRIPT_UNREACHABLE",
    message:
      "Page cannot be autofilled right now (reload the tab or check site permissions): " +
      (e && e.message ? e.message : String(e)),
  }));
}

function setBadgeForTab(tabId, text, color = "#06b6d4") {
  if (typeof tabId !== "number" || !ext.action) return;
  void callApi(ext.action, "setBadgeText", { tabId, text: text ? String(text) : "" }).catch(() => {});
  if (text) {
    void callApi(ext.action, "setBadgeBackgroundColor", { tabId, color }).catch(() => {});
  }
}

// --- URL & Origin Helpers ---

function parseHttpUrl(raw) {
  if (typeof raw !== "string") return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (!u.hostname) return null;
    return u;
  } catch {
    return null;
  }
}

function safeOrigin(raw) {
  const u = parseHttpUrl(raw);
  return u ? u.origin : null;
}

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
  "co.kr", "or.kr", "com.cn", "net.cn", "org.cn", "com.tw", "com.hk",
  "com.sg", "com.my", "com.vn", "co.id", "co.th", "com.ph", "co.in", "net.in", "org.in",
  "com.pk", "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.tr",
  "co.za", "co.il", "com.pl", "com.ua", "com.sa", "com.eg", "com.ng",
  "github.io", "gitlab.io", "herokuapp.com", "pages.dev", "netlify.app", "vercel.app",
  "appspot.com", "firebaseapp.com", "web.app", "azurewebsites.net", "cloudfront.net",
  "amazonaws.com", "fly.dev", "onrender.com", "railway.app", "workers.dev",
  "ngrok-free.app", "duckdns.org", "blogspot.com", "wordpress.com", "myshopify.com",
  "zendesk.com", "okta.com", "auth0.com", "b2clogin.com",
]);

function siteKeyForHost(hostname) {
  const h = (hostname || "").toLowerCase().replace(/\.$/, "");
  if (!h) return "";
  if (h === "localhost" || /^(\d{1,3}\.){3}\d{1,3}$/.test(h) || h.includes(":")) {
    return h;
  }
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    return parts.length >= 3 ? `${parts[parts.length - 3]}.${lastTwo}` : h;
  }
  return lastTwo;
}

/**
 * Checks whether `navUrl` is on the same site as `savedUrl` (allowing legitimate
 * post-login subdomain redirects like `login.example.com` -> `app.example.com`
 * and HTTP->HTTPS upgrades, while blocking unrelated sites and HTTPS->HTTP downgrades).
 */
function isSameSiteRedirect(navUrl, savedUrl) {
  const a = parseHttpUrl(navUrl);
  const b = parseHttpUrl(savedUrl);
  if (!a || !b) return false;
  if (b.protocol === "https:" && a.protocol !== "https:") return false;
  if (a.origin === b.origin) return true;
  const aKey = siteKeyForHost(a.hostname);
  const bKey = siteKeyForHost(b.hostname);
  if (!aKey || aKey !== bKey) return false;
  // Localhost / IP literals require exact port match too
  if (a.hostname === "localhost" || /^(\d{1,3}\.){3}\d{1,3}$/.test(a.hostname) || a.hostname.includes(":")) {
    return a.port === b.port;
  }
  return true;
}

function detectBrowserName() {
  const ua = (navigator.userAgent || "").toLowerCase();
  if (ua.includes("edg/")) return "edge";
  if (ua.includes("firefox/")) return "firefox";
  if (navigator.brave) return "brave";
  return "chrome";
}

// --- Pairing & Ephemeral Session State ---

async function getStoredPairing() {
  const res = await storageLocalGet([STORAGE_KEY]);
  return res && res[STORAGE_KEY] ? res[STORAGE_KEY] : null;
}

async function saveStoredPairing(pairing) {
  await storageLocalSet({ [STORAGE_KEY]: pairing });
}

async function clearStoredPairing() {
  await storageLocalRemove([STORAGE_KEY]);
}

async function getActivePairing() {
  let ap = activePairingCache;
  if (hasSessionStorage()) {
    const res = await storageSessionGet([SESSION_ACTIVE_PAIRING_KEY]);
    if (res && res[SESSION_ACTIVE_PAIRING_KEY]) {
      ap = res[SESSION_ACTIVE_PAIRING_KEY];
      activePairingCache = ap;
    }
  }
  if (ap && ap.expiresAt && ap.expiresAt <= Date.now()) {
    await setActivePairing(null);
    return null;
  }
  return ap;
}

async function setActivePairing(pairing) {
  activePairingCache = pairing || null;
  if (hasSessionStorage()) {
    if (pairing) {
      await storageSessionSet({ [SESSION_ACTIVE_PAIRING_KEY]: pairing });
    } else {
      await storageSessionRemove([SESSION_ACTIVE_PAIRING_KEY]);
    }
  }
}

async function loadPendingSavesMap() {
  const now = Date.now();
  if (hasSessionStorage()) {
    const res = await storageSessionGet([SESSION_PENDING_SAVES_KEY]);
    const raw = (res && res[SESSION_PENDING_SAVES_KEY]) || {};
    const cleaned = {};
    let changed = false;
    for (const [k, v] of Object.entries(raw)) {
      if (v && typeof v.expiresAt === "number" && v.expiresAt > now) {
        cleaned[k] = v;
      } else {
        changed = true;
      }
    }
    if (changed) {
      await storageSessionSet({ [SESSION_PENDING_SAVES_KEY]: cleaned });
    }
    return cleaned;
  }
  const obj = {};
  for (const [k, v] of pendingSavesFallback.entries()) {
    if (v && v.expiresAt > now) {
      obj[String(k)] = v;
    } else {
      pendingSavesFallback.delete(k);
    }
  }
  return obj;
}

async function getPendingSave(tabId) {
  if (typeof tabId !== "number") return null;
  const map = await loadPendingSavesMap();
  const entry = map[String(tabId)] || null;
  if (entry && entry.expiresAt <= Date.now()) {
    await deletePendingSave(tabId);
    return null;
  }
  return entry;
}

async function setPendingSave(tabId, candidate) {
  if (typeof tabId !== "number") return;
  if (hasSessionStorage()) {
    const map = await loadPendingSavesMap();
    map[String(tabId)] = candidate;
    await storageSessionSet({ [SESSION_PENDING_SAVES_KEY]: map });
  } else {
    pendingSavesFallback.set(tabId, candidate);
  }
}

async function deletePendingSave(tabId) {
  if (typeof tabId !== "number") return;
  pendingSavesFallback.delete(tabId);
  if (hasSessionStorage()) {
    const map = await loadPendingSavesMap();
    if (Object.prototype.hasOwnProperty.call(map, String(tabId))) {
      delete map[String(tabId)];
      await storageSessionSet({ [SESSION_PENDING_SAVES_KEY]: map });
    }
  }
}

// --- Per-Port Isolated Native Messaging Session ---

function disconnectSession(session, reasonMsg) {
  if (!session) return;
  if (activePortSession === session) {
    activePortSession = null;
  }
  try {
    session.port.disconnect();
  } catch {}
  const waiters = session.queue.splice(0, session.queue.length);
  for (const w of waiters) {
    clearTimeout(w.timer);
    w.resolve({
      ok: false,
      error: "NATIVE_HOST_DISCONNECTED",
      message: reasonMsg || "Disconnected from IronVault native host.",
    });
  }
}

function ensurePortSession() {
  if (activePortSession) return activePortSession;
  const port = ext.runtime.connectNative(NATIVE_HOST_NAME);
  const session = { port, queue: [] };

  port.onMessage.addListener((msg) => {
    if (activePortSession !== session) return;
    let idx = -1;
    if (msg && typeof msg.request_id === "string" && msg.request_id.length > 0) {
      idx = session.queue.findIndex((w) => w.requestId === msg.request_id);
    }
    if (idx < 0 && session.queue.length > 0) {
      idx = 0;
    }
    if (idx >= 0) {
      const [waiter] = session.queue.splice(idx, 1);
      clearTimeout(waiter.timer);
      waiter.resolve(msg);
    }
  });

  port.onDisconnect.addListener(() => {
    if (activePortSession !== session) return;
    const errMsg =
      (ext.runtime.lastError && ext.runtime.lastError.message) ||
      "IronVault native messaging host is not registered or IronVault is not running.";
    disconnectSession(session, errMsg);
  });

  activePortSession = session;
  return session;
}

function sendNativeRaw(payload, timeoutMs = 8000, expectedRequestId = null) {
  return new Promise((resolve) => {
    let session;
    try {
      session = ensurePortSession();
    } catch (e) {
      resolve({
        ok: false,
        error: "NATIVE_HOST_ERROR",
        message: String(e),
      });
      return;
    }

    const waiter = {
      resolve,
      requestId: expectedRequestId,
      timer: null,
    };

    waiter.timer = setTimeout(() => {
      const idx = session.queue.indexOf(waiter);
      if (idx >= 0) session.queue.splice(idx, 1);
      disconnectSession(session, "Timed out waiting for IronVault desktop response.");
      resolve({
        ok: false,
        error: "TIMEOUT",
        message: "Timed out waiting for IronVault desktop response.",
      });
    }, timeoutMs);

    session.queue.push(waiter);
    try {
      session.port.postMessage(payload);
    } catch (e) {
      clearTimeout(waiter.timer);
      const idx = session.queue.indexOf(waiter);
      if (idx >= 0) session.queue.splice(idx, 1);
      disconnectSession(session, String(e));
      resolve({
        ok: false,
        error: "POST_FAILED",
        message: String(e),
      });
    }
  });
}

async function sendEncryptedAction(innerPayload) {
  const pairing = await getStoredPairing();
  if (!pairing || !pairing.client_id || !pairing.shared_key_b64) {
    return { ok: false, error: "UNPAIRED_CLIENT", message: "Extension is not paired with IronVault." };
  }

  let encryptedReq;
  try {
    encryptedReq = await globalThis.IronVaultCrypto.encryptRequestEnvelope(
      pairing.shared_key_b64,
      pairing.client_id,
      innerPayload,
    );
  } catch (e) {
    return {
      ok: false,
      error: "CRYPTO_KEY_ERROR",
      message: "Stored pairing key is invalid: " + String(e),
    };
  }

  const { requestId, envelope } = encryptedReq;
  const rawResp = await sendNativeRaw(envelope, 8000, requestId);

  if (!rawResp) {
    return { ok: false, error: "EMPTY_RESPONSE", message: "No response received from IronVault." };
  }

  // Strictly reject unauthenticated plaintext success responses (anti-downgrade).
  if (rawResp.encrypted !== true) {
    if (rawResp.ok === false) {
      // Do NOT auto-wipe stored pairing keys on unauthenticated UNPAIRED_CLIENT;
      // surface the error so the user explicitly chooses to Reset & Re-pair.
      return rawResp;
    }
    return {
      ok: false,
      error: "UNAUTHENTICATED_RESPONSE",
      message: "Rejected unencrypted response from native messaging host.",
    };
  }

  try {
    return await globalThis.IronVaultCrypto.decryptResponseEnvelope(
      pairing.shared_key_b64,
      pairing.client_id,
      requestId,
      rawResp,
    );
  } catch (e) {
    return {
      ok: false,
      error: "DECRYPT_FAILED",
      message: "Failed to verify encrypted response from IronVault: " + String(e),
    };
  }
}

async function getBridgeOverview(tabUrl) {
  const ping = await sendNativeRaw({ op: "ping" });
  if (!ping || !ping.ok) {
    return {
      ok: false,
      state: "not_running",
      error: (ping && ping.error) || "IRONVAULT_NOT_RUNNING",
      message:
        (ping && ping.message) ||
        "IronVault desktop is not running or Native Messaging hosts are not registered yet.",
    };
  }
  if (ping.locked) {
    return { ok: true, state: "locked", version: ping.version };
  }
  if (!ping.enabled) {
    return { ok: true, state: "disabled", version: ping.version };
  }

  const pairing = await getStoredPairing();
  const activePairing = await getActivePairing();
  if (!pairing) {
    return {
      ok: true,
      state: "unpaired",
      version: ping.version,
      active_pairing: activePairing,
    };
  }

  const statusResp = await sendEncryptedAction({ action: "status" });
  if (!statusResp || !statusResp.ok) {
    if (statusResp && statusResp.error === "VAULT_LOCKED") {
      return { ok: true, state: "locked", version: ping.version };
    }
    if (statusResp && statusResp.error === "INTEGRATION_DISABLED") {
      return { ok: true, state: "disabled", version: ping.version };
    }
    if (
      statusResp &&
      (statusResp.error === "UNPAIRED_CLIENT" ||
        statusResp.error === "AUTH_FAILED" ||
        statusResp.error === "DECRYPT_FAILED" ||
        statusResp.error === "CRYPTO_KEY_ERROR")
    ) {
      return {
        ok: false,
        state: "pairing_error",
        error: statusResp.error,
        message:
          statusResp.error === "UNPAIRED_CLIENT"
            ? "This browser extension is no longer paired with the active IronVault (revoked or vault restored). Click Reset & Re-Pair to establish a fresh encrypted session."
            : statusResp.message || "Encrypted session mismatch with IronVault.",
      };
    }
    return {
      ok: false,
      state: "error",
      error: (statusResp && statusResp.error) || "UNKNOWN",
      message: (statusResp && statusResp.message) || "Failed to communicate with IronVault.",
    };
  }

  let matches = [];
  if (parseHttpUrl(tabUrl)) {
    const mResp = await sendEncryptedAction({ action: "get_matches", url: tabUrl });
    if (mResp && !mResp.ok && mResp.error === "VAULT_LOCKED") {
      return { ok: true, state: "locked", version: ping.version };
    }
    if (mResp && mResp.ok && Array.isArray(mResp.matches)) {
      matches = mResp.matches;
    }
  }

  return {
    ok: true,
    state: "unlocked",
    version: ping.version,
    counts: statusResp.counts,
    matches,
  };
}

async function pollPairingOnce() {
  const activePairing = await getActivePairing();
  if (!activePairing || activePairing.status !== "pending") {
    return { status: "expired" };
  }
  const resp = await sendNativeRaw({ op: "pair_poll", pending_id: activePairing.pending_id });
  if (!resp || !resp.ok) {
    // Only expire on explicit host/protocol rejection; keep retrying on transient timeout
    if (resp && resp.error === "TIMEOUT") {
      return {
        status: "pending",
        pending_id: activePairing.pending_id,
        verification_code: activePairing.verification_code,
      };
    }
    await setActivePairing(null);
    return { status: "expired" };
  }
  if (resp.status === "approved" && resp.client_id && resp.shared_key_b64) {
    await saveStoredPairing({
      client_id: resp.client_id,
      shared_key_b64: resp.shared_key_b64,
      paired_at: new Date().toISOString(),
    });
    await setActivePairing(null);
    return { status: "approved" };
  }
  if (resp.status === "denied" || resp.status === "expired") {
    const st = resp.status;
    await setActivePairing(null);
    return { status: st };
  }
  return {
    status: "pending",
    pending_id: activePairing.pending_id,
    verification_code: activePairing.verification_code,
  };
}

async function refreshTabBadge(tabId, url) {
  if (typeof tabId !== "number" || !parseHttpUrl(url)) {
    if (typeof tabId === "number") setBadgeForTab(tabId, "");
    return;
  }
  const pendingSave = await getPendingSave(tabId);
  if (pendingSave) {
    if (isSameSiteRedirect(url, pendingSave.url)) {
      setBadgeForTab(tabId, "+", "#10b981");
      if (!pendingSave.shownAfterNav) {
        pendingSave.shownAfterNav = true;
        await setPendingSave(tabId, pendingSave);
        const hostLabel = parseHttpUrl(url)?.hostname || "";
        void tabsSendMessage(
          tabId,
          {
            type: "show_pending_save_banner",
            mode: pendingSave.mode,
            titleLabel: pendingSave.existing_title || pendingSave.suggested_title || hostLabel,
            username: pendingSave.username,
          },
          { frameId: 0 },
        );
      }
      return;
    } else {
      // Tab navigated to an unrelated site: evict stale credential immediately
      await deletePendingSave(tabId);
    }
  }
  const pairing = await getStoredPairing();
  if (!pairing) {
    setBadgeForTab(tabId, "");
    return;
  }
  const resp = await sendEncryptedAction({ action: "get_matches", url });
  if (resp && resp.ok && Array.isArray(resp.matches) && resp.matches.length > 0) {
    setBadgeForTab(tabId, String(resp.matches.length), "#06b6d4");
  } else {
    setBadgeForTab(tabId, "");
  }
}

ext.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab && tab.url) {
    void refreshTabBadge(tabId, tab.url);
  }
});

ext.tabs.onActivated.addListener(({ tabId }) => {
  void tabsGet(tabId).then((tab) => {
    if (tab && tab.url) {
      void refreshTabBadge(tabId, tab.url);
    }
  });
});

ext.tabs.onRemoved.addListener((tabId) => {
  void deletePendingSave(tabId);
});

// --- Sender Privilege Verification ---

function isFromThisExtension(sender) {
  return !!(sender && sender.id && sender.id === ext.runtime.id);
}

function isPopupSender(sender) {
  return isFromThisExtension(sender) && !sender.tab;
}

function isContentScriptSender(sender) {
  return isFromThisExtension(sender) && !!(sender.tab && typeof sender.tab.id === "number");
}

async function resolveVerifiedLiveTab(tabId, expectedTabUrl) {
  if (typeof tabId !== "number") {
    return { ok: false, error: "NO_TAB", message: "No active browser tab selected." };
  }
  const liveTab = await tabsGet(tabId);
  if (!liveTab || !liveTab.url) {
    return { ok: false, error: "TAB_UNAVAILABLE", message: "Active browser tab is no longer available." };
  }
  const liveOrigin = safeOrigin(liveTab.url);
  if (!liveOrigin) {
    return {
      ok: false,
      error: "NON_HTTP_TAB",
      message: "Autofill is only allowed on http:// and https:// web pages.",
    };
  }
  if (expectedTabUrl) {
    const expOrigin = safeOrigin(expectedTabUrl);
    if (!expOrigin || expOrigin !== liveOrigin) {
      return {
        ok: false,
        error: "ORIGIN_CHANGED",
        message: "Tab navigated to a different site before autofill could complete. Re-open the popup and try again.",
      };
    }
  }
  return { ok: true, url: liveTab.url, origin: liveOrigin };
}

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (!msg || typeof msg.type !== "string") {
      return { ok: false, error: "INVALID_MESSAGE" };
    }

    // Content-script-accessible messages (strictly scoped to sender.tab)
    if (msg.type === "login_submitted_candidate") {
      if (!isContentScriptSender(sender)) {
        return { ok: false, error: "UNAUTHORIZED_SENDER" };
      }
      const tabId = sender.tab.id;
      const tabUrl = sender.tab.url || "";
      const tabOrigin = safeOrigin(tabUrl);
      if (!tabOrigin || !msg.password) return { ok: false };

      // Ignore submissions from cross-origin third-party iframes
      if (sender.frameId && sender.frameId !== 0) {
        const frameOrigin = safeOrigin(sender.url || "");
        if (!frameOrigin || frameOrigin !== tabOrigin) {
          return { ok: false, error: "CROSS_ORIGIN_FRAME" };
        }
      }

      const pairing = await getStoredPairing();
      if (!pairing) return { ok: false };

      const check = await sendEncryptedAction({
        action: "check_save_candidate",
        url: tabUrl,
        username: typeof msg.username === "string" ? msg.username : "",
        password: String(msg.password),
      });
      if (!check || !check.ok || (check.mode !== "new" && check.mode !== "update")) {
        return { ok: true, prompt: false };
      }
      const candidate = {
        url: tabUrl,
        username: typeof msg.username === "string" ? msg.username : "",
        password: String(msg.password),
        mode: check.mode,
        existing_item_id: check.existing_item_id || null,
        existing_title: check.existing_title || null,
        suggested_title: check.suggested_title || "",
        shownAfterNav: false,
        expiresAt: Date.now() + PENDING_SAVE_TTL_MS,
      };
      await setPendingSave(tabId, candidate);
      setBadgeForTab(tabId, "+", "#10b981");

      // If submitted inside a same-origin iframe, ask the top frame to display the banner cleanly
      if (sender.frameId && sender.frameId !== 0) {
        const hostLabel = parseHttpUrl(tabUrl)?.hostname || "";
        void tabsSendMessage(
          tabId,
          {
            type: "show_pending_save_banner",
            mode: candidate.mode,
            titleLabel: candidate.existing_title || candidate.suggested_title || hostLabel,
            username: candidate.username,
          },
          { frameId: 0 },
        );
        return { ok: true, prompt: false };
      }

      return {
        ok: true,
        prompt: true,
        mode: check.mode,
        existing_title: check.existing_title || null,
        suggested_title: check.suggested_title || "",
      };
    }

    if (msg.type === "confirm_pending_save") {
      if (!isPopupSender(sender) && !isContentScriptSender(sender)) {
        return { ok: false, error: "UNAUTHORIZED_SENDER" };
      }
      const tabId = sender.tab ? sender.tab.id : msg.tabId;
      const candidate = await getPendingSave(tabId);
      if (!candidate || candidate.expiresAt <= Date.now()) {
        if (typeof tabId === "number") await deletePendingSave(tabId);
        return { ok: false, error: "EXPIRED", message: "Save prompt expired." };
      }
      // Verify the tab is still on the same site as the captured login
      const liveTab = await tabsGet(tabId);
      const verifyUrl = (sender.tab && sender.tab.url) || (liveTab && liveTab.url) || "";
      if (!verifyUrl || !isSameSiteRedirect(verifyUrl, candidate.url)) {
        return {
          ok: false,
          error: "ORIGIN_MISMATCH",
          message: "Current tab no longer matches the site where this login was captured.",
        };
      }

      const saveResp = await sendEncryptedAction({
        action: "save_login",
        url: candidate.url,
        title: (typeof msg.title === "string" && msg.title.trim()) || candidate.suggested_title || "",
        username: candidate.username,
        password: candidate.password,
        update_item_id: candidate.mode === "update" ? candidate.existing_item_id : null,
      });
      if (saveResp && saveResp.ok) {
        await deletePendingSave(tabId);
        void refreshTabBadge(tabId, verifyUrl);
      }
      return saveResp;
    }

    if (msg.type === "dismiss_pending_save") {
      if (!isPopupSender(sender) && !isContentScriptSender(sender)) {
        return { ok: false, error: "UNAUTHORIZED_SENDER" };
      }
      const tabId = sender.tab ? sender.tab.id : msg.tabId;
      if (typeof tabId === "number") {
        const prev = await getPendingSave(tabId);
        await deletePendingSave(tabId);
        const liveTab = await tabsGet(tabId);
        const url = (liveTab && liveTab.url) || (prev && prev.url) || "";
        if (url) void refreshTabBadge(tabId, url);
      }
      return { ok: true };
    }

    // All remaining actions are strictly privileged popup-only operations
    if (!isPopupSender(sender)) {
      return {
        ok: false,
        error: "UNAUTHORIZED_SENDER",
        message: "This action can only be initiated from the IronVault extension popup.",
      };
    }

    switch (msg.type) {
      case "get_overview": {
        const tabId = typeof msg.tabId === "number" ? msg.tabId : null;
        const liveTab = tabId !== null ? await tabsGet(tabId) : null;
        const effectiveUrl = (liveTab && liveTab.url) || msg.tabUrl || "";
        const overview = await getBridgeOverview(effectiveUrl);
        if (tabId !== null && effectiveUrl) {
          const pendingSave = await getPendingSave(tabId);
          if (pendingSave && isSameSiteRedirect(effectiveUrl, pendingSave.url)) {
            overview.pending_save = {
              url: pendingSave.url,
              username: pendingSave.username,
              mode: pendingSave.mode,
              existing_item_id: pendingSave.existing_item_id || null,
              existing_title: pendingSave.existing_title || null,
              suggested_title: pendingSave.suggested_title || "",
            };
          }
        }
        return overview;
      }

      case "wake_vault":
        return await sendNativeRaw({ op: "wake_vault" });

      case "start_pairing": {
        const browserName = detectBrowserName();
        const label = `${browserName.charAt(0).toUpperCase() + browserName.slice(1)} — IronVault Extension`;
        const resp = await sendNativeRaw({
          op: "pair_request",
          client_name: label,
          browser: browserName,
          extension_id: ext.runtime.id || "",
        });
        if (resp && resp.ok && resp.pending_id) {
          await setActivePairing({
            pending_id: resp.pending_id,
            verification_code: resp.verification_code,
            status: "pending",
            expiresAt: Date.now() + ACTIVE_PAIRING_TTL_MS,
          });
        }
        return resp;
      }

      case "poll_pairing":
        return await pollPairingOnce();

      case "unpair_local":
        await clearStoredPairing();
        await setActivePairing(null);
        return { ok: true };

      case "fill_login": {
        const tabCheck = await resolveVerifiedLiveTab(msg.tabId, msg.tabUrl);
        if (!tabCheck.ok) return tabCheck;

        const secretResp = await sendEncryptedAction({
          action: "get_fill_secret",
          item_id: msg.item_id,
          url: tabCheck.url,
        });
        if (!secretResp || !secretResp.ok) return secretResp;

        // Re-verify tab origin right before sending secrets to content script (anti-TOCTOU)
        const postCheck = await resolveVerifiedLiveTab(msg.tabId, tabCheck.url);
        if (!postCheck.ok) return postCheck;

        const fillRes = await tabsSendMessage(msg.tabId, {
          type: "do_fill_login",
          expectedOrigin: postCheck.origin,
          username: secretResp.username,
          password: secretResp.password,
          totp_code: secretResp.totp_code || null,
        });
        if (!fillRes || !fillRes.ok) {
          return fillRes || { ok: false, error: "FILL_FAILED", message: "Could not fill login form." };
        }
        return {
          ok: true,
          filled: Number(fillRes.filled || 0),
          filled_totp: Number(fillRes.filled_totp || 0),
        };
      }

      case "get_fill_secret_for_copy": {
        const tabCheck = await resolveVerifiedLiveTab(msg.tabId, msg.tabUrl);
        if (!tabCheck.ok) return tabCheck;
        return await sendEncryptedAction({
          action: "get_fill_secret",
          item_id: msg.item_id,
          url: tabCheck.url,
        });
      }

      case "fill_totp": {
        const tabCheck = await resolveVerifiedLiveTab(msg.tabId, msg.tabUrl);
        if (!tabCheck.ok) return tabCheck;

        const totpResp = await sendEncryptedAction({
          action: "get_totp",
          item_id: msg.item_id,
          url: tabCheck.url,
        });
        if (!totpResp || !totpResp.ok) return totpResp;

        const postCheck = await resolveVerifiedLiveTab(msg.tabId, tabCheck.url);
        let filled = 0;
        if (postCheck.ok) {
          const fillRes = await tabsSendMessage(msg.tabId, {
            type: "do_fill_totp",
            expectedOrigin: postCheck.origin,
            code: totpResp.code,
          });
          if (fillRes && fillRes.ok) {
            filled = Number(fillRes.filled || 0);
          }
        }
        return {
          ok: true,
          code: totpResp.code,
          remaining_seconds: totpResp.remaining_seconds,
          filled,
        };
      }

      case "get_cards":
        return await sendEncryptedAction({ action: "get_cards" });

      case "fill_card": {
        const tabCheck = await resolveVerifiedLiveTab(msg.tabId, msg.tabUrl);
        if (!tabCheck.ok) return tabCheck;

        const cardResp = await sendEncryptedAction({
          action: "get_card_secret",
          item_id: msg.item_id,
        });
        if (!cardResp || !cardResp.ok) return cardResp;

        const postCheck = await resolveVerifiedLiveTab(msg.tabId, tabCheck.url);
        if (!postCheck.ok) return postCheck;

        const fillRes = await tabsSendMessage(msg.tabId, {
          type: "do_fill_card",
          expectedOrigin: postCheck.origin,
          card: cardResp,
        });
        if (!fillRes || !fillRes.ok) {
          return fillRes || { ok: false, error: "FILL_FAILED", message: "Could not fill payment card." };
        }
        return { ok: true, filled: Number(fillRes.filled || 0) };
      }

      case "get_identities":
        return await sendEncryptedAction({ action: "get_identities" });

      case "fill_identity": {
        const tabCheck = await resolveVerifiedLiveTab(msg.tabId, msg.tabUrl);
        if (!tabCheck.ok) return tabCheck;

        const idResp = await sendEncryptedAction({
          action: "get_identity_secret",
          item_id: msg.item_id,
        });
        if (!idResp || !idResp.ok) return idResp;

        const postCheck = await resolveVerifiedLiveTab(msg.tabId, tabCheck.url);
        if (!postCheck.ok) return postCheck;

        const fillRes = await tabsSendMessage(msg.tabId, {
          type: "do_fill_identity",
          expectedOrigin: postCheck.origin,
          identity: idResp,
        });
        if (!fillRes || !fillRes.ok) {
          return fillRes || { ok: false, error: "FILL_FAILED", message: "Could not fill identity." };
        }
        return { ok: true, filled: Number(fillRes.filled || 0) };
      }

      case "generate_password":
        return await sendEncryptedAction({
          action: "generate_password",
          length: msg.length || 24,
        });

      default:
        return { ok: false, error: "UNKNOWN_MESSAGE" };
    }
  })()
    .then(sendResponse)
    .catch((e) => {
      sendResponse({
        ok: false,
        error: "INTERNAL_ERROR",
        message: (e && e.message) || String(e),
      });
    });
  return true;
});
