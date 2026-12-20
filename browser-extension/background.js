/**
 * IronVault Browser Extension Background Worker (Chrome / Edge / Brave / Firefox MV3)
 * Communicates strictly offline over Windows Native Messaging (`local.ironvault.browser`)
 * with AES-256-GCM authenticated encryption.
 */
if (typeof importScripts === "function" && !globalThis.IronVaultCrypto) {
  importScripts("crypto.js");
}

const ext = typeof browser !== "undefined" ? browser : chrome;
const NATIVE_HOST_NAME = "local.ironvault.browser";
const STORAGE_KEY = "ironvault_pairing_v1";

let nativePort = null;
let pendingQueue = [];
let activePairing = null; // { pending_id, verification_code, status }
// Strictly in-memory map of tabId -> { url, username, password, mode, existing_item_id, existing_title, suggested_title, expiresAt }
const pendingSavesByTab = new Map();

function detectBrowserName() {
  const ua = (navigator.userAgent || "").toLowerCase();
  if (ua.includes("edg/")) return "edge";
  if (ua.includes("firefox/")) return "firefox";
  if (navigator.brave) return "brave";
  return "chrome";
}

function getStoredPairing() {
  return new Promise((resolve) => {
    ext.storage.local.get([STORAGE_KEY], (res) => {
      resolve(res && res[STORAGE_KEY] ? res[STORAGE_KEY] : null);
    });
  });
}

function saveStoredPairing(pairing) {
  return new Promise((resolve) => {
    ext.storage.local.set({ [STORAGE_KEY]: pairing }, resolve);
  });
}

function clearStoredPairing() {
  return new Promise((resolve) => {
    ext.storage.local.remove([STORAGE_KEY], resolve);
  });
}

function disconnectPort(reasonMsg) {
  const port = nativePort;
  nativePort = null;
  if (port) {
    try {
      port.disconnect();
    } catch {}
  }
  const waiters = pendingQueue.splice(0, pendingQueue.length);
  for (const w of waiters) {
    clearTimeout(w.timer);
    w.resolve({
      ok: false,
      error: "NATIVE_HOST_DISCONNECTED",
      message: reasonMsg || "Disconnected from IronVault native host.",
    });
  }
}

function ensurePort() {
  if (nativePort) return nativePort;
  const port = ext.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((msg) => {
    const waiter = pendingQueue.shift();
    if (waiter) {
      clearTimeout(waiter.timer);
      waiter.resolve(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    const errMsg =
      (ext.runtime.lastError && ext.runtime.lastError.message) ||
      "IronVault native messaging host is not registered or IronVault is not running.";
    disconnectPort(errMsg);
  });
  nativePort = port;
  return port;
}

function sendNativeRaw(payload, timeoutMs = 8000) {
  return new Promise((resolve) => {
    let port;
    try {
      port = ensurePort();
    } catch (e) {
      resolve({
        ok: false,
        error: "NATIVE_HOST_ERROR",
        message: String(e),
      });
      return;
    }

    const timer = setTimeout(() => {
      const idx = pendingQueue.findIndex((w) => w.resolve === resolve);
      if (idx >= 0) pendingQueue.splice(idx, 1);
      disconnectPort("Timed out waiting for IronVault desktop response.");
      resolve({
        ok: false,
        error: "TIMEOUT",
        message: "Timed out waiting for IronVault desktop response.",
      });
    }, timeoutMs);

    pendingQueue.push({ resolve, timer });
    try {
      port.postMessage(payload);
    } catch (e) {
      clearTimeout(timer);
      pendingQueue.pop();
      disconnectPort(String(e));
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

  const { requestId, envelope } = await globalThis.IronVaultCrypto.encryptRequestEnvelope(
    pairing.shared_key_b64,
    pairing.client_id,
    innerPayload,
  );

  const rawResp = await sendNativeRaw(envelope);
  if (!rawResp || rawResp.ok === false) {
    if (rawResp && rawResp.error === "UNPAIRED_CLIENT") {
      await clearStoredPairing();
    }
    return rawResp || { ok: false, error: "EMPTY_RESPONSE" };
  }

  if (rawResp.encrypted) {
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
  return rawResp;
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
    if (statusResp && statusResp.error === "UNPAIRED_CLIENT") {
      await clearStoredPairing();
      return { ok: true, state: "unpaired", version: ping.version, active_pairing: activePairing };
    }
    return {
      ok: false,
      state: "error",
      error: (statusResp && statusResp.error) || "UNKNOWN",
      message: (statusResp && statusResp.message) || "Failed to communicate with IronVault.",
    };
  }

  let matches = [];
  if (tabUrl && (tabUrl.startsWith("http://") || tabUrl.startsWith("https://"))) {
    const mResp = await sendEncryptedAction({ action: "get_matches", url: tabUrl });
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
  if (!activePairing || activePairing.status !== "pending") return activePairing;
  const resp = await sendNativeRaw({ op: "pair_poll", pending_id: activePairing.pending_id });
  if (!resp || !resp.ok) {
    activePairing = null;
    return { status: "expired" };
  }
  if (resp.status === "approved" && resp.client_id && resp.shared_key_b64) {
    await saveStoredPairing({
      client_id: resp.client_id,
      shared_key_b64: resp.shared_key_b64,
      paired_at: new Date().toISOString(),
    });
    activePairing = null;
    return { status: "approved" };
  }
  if (resp.status === "denied" || resp.status === "expired") {
    const st = resp.status;
    activePairing = null;
    return { status: st };
  }
  return {
    status: "pending",
    pending_id: activePairing.pending_id,
    verification_code: activePairing.verification_code,
  };
}

function setBadgeForTab(tabId, text, color = "#06b6d4") {
  try {
    ext.action.setBadgeText({ tabId, text: text ? String(text) : "" });
    if (text) {
      ext.action.setBadgeBackgroundColor({ tabId, color });
    }
  } catch {}
}

async function refreshTabBadge(tabId, url) {
  if (!tabId || !url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
    if (tabId) setBadgeForTab(tabId, "");
    return;
  }
  const pendingSave = pendingSavesByTab.get(tabId);
  if (pendingSave && pendingSave.expiresAt > Date.now()) {
    setBadgeForTab(tabId, "+", "#10b981");
    // Re-show Shadow DOM Save/Update prompt once after login redirect onto the same site
    try {
      const sameHost = new URL(url).hostname === new URL(pendingSave.url).hostname;
      if (sameHost && !pendingSave.shownAfterNav) {
        pendingSave.shownAfterNav = true;
        ext.tabs.sendMessage(
          tabId,
          {
            type: "show_pending_save_banner",
            mode: pendingSave.mode,
            titleLabel: pendingSave.existing_title || pendingSave.suggested_title || new URL(url).hostname,
            username: pendingSave.username,
          },
          () => {
            void ext.runtime.lastError;
          },
        );
      }
    } catch {}
    return;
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
  ext.tabs.get(tabId, (tab) => {
    if (tab && tab.url) {
      void refreshTabBadge(tabId, tab.url);
    }
  });
});

ext.tabs.onRemoved.addListener((tabId) => {
  pendingSavesByTab.delete(tabId);
});

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const tabId = (sender && sender.tab && sender.tab.id) || msg.tabId;
    switch (msg.type) {
      case "get_overview": {
        const overview = await getBridgeOverview(msg.tabUrl || "");
        const pendingSave = tabId ? pendingSavesByTab.get(tabId) : null;
        if (pendingSave && pendingSave.expiresAt > Date.now()) {
          overview.pending_save = {
            url: pendingSave.url,
            username: pendingSave.username,
            mode: pendingSave.mode,
            existing_item_id: pendingSave.existing_item_id || null,
            existing_title: pendingSave.existing_title || null,
            suggested_title: pendingSave.suggested_title || "",
          };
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
          activePairing = {
            pending_id: resp.pending_id,
            verification_code: resp.verification_code,
            status: "pending",
          };
        }
        return resp;
      }

      case "poll_pairing":
        return await pollPairingOnce();

      case "unpair_local":
        await clearStoredPairing();
        activePairing = null;
        return { ok: true };

      case "fill_login": {
        const secretResp = await sendEncryptedAction({
          action: "get_fill_secret",
          item_id: msg.item_id,
          url: msg.tabUrl || "",
        });
        if (!secretResp || !secretResp.ok) return secretResp;
        if (msg.tabId) {
          await new Promise((resolve) => {
            ext.tabs.sendMessage(
              msg.tabId,
              {
                type: "do_fill_login",
                username: secretResp.username,
                password: secretResp.password,
                totp_code: secretResp.totp_code || null,
              },
              () => resolve(),
            );
          });
        }
        return {
          ok: true,
          has_totp: !!secretResp.totp_code,
          totp_code: secretResp.totp_code || null,
        };
      }

      case "get_fill_secret_for_copy":
        return await sendEncryptedAction({
          action: "get_fill_secret",
          item_id: msg.item_id,
          url: msg.tabUrl || "",
        });

      case "fill_totp": {
        const totpResp = await sendEncryptedAction({
          action: "get_totp",
          item_id: msg.item_id,
        });
        if (!totpResp || !totpResp.ok) return totpResp;
        if (msg.tabId) {
          await new Promise((resolve) => {
            ext.tabs.sendMessage(
              msg.tabId,
              { type: "do_fill_totp", code: totpResp.code },
              () => resolve(),
            );
          });
        }
        return totpResp;
      }

      case "get_cards":
        return await sendEncryptedAction({ action: "get_cards" });

      case "fill_card": {
        const cardResp = await sendEncryptedAction({
          action: "get_card_secret",
          item_id: msg.item_id,
        });
        if (!cardResp || !cardResp.ok) return cardResp;
        if (msg.tabId) {
          await new Promise((resolve) => {
            ext.tabs.sendMessage(
              msg.tabId,
              { type: "do_fill_card", card: cardResp },
              () => resolve(),
            );
          });
        }
        return { ok: true };
      }

      case "get_identities":
        return await sendEncryptedAction({ action: "get_identities" });

      case "fill_identity": {
        const idResp = await sendEncryptedAction({
          action: "get_identity_secret",
          item_id: msg.item_id,
        });
        if (!idResp || !idResp.ok) return idResp;
        if (msg.tabId) {
          await new Promise((resolve) => {
            ext.tabs.sendMessage(
              msg.tabId,
              { type: "do_fill_identity", identity: idResp },
              () => resolve(),
            );
          });
        }
        return { ok: true };
      }

      case "generate_password":
        return await sendEncryptedAction({
          action: "generate_password",
          length: msg.length || 24,
        });

      case "login_submitted_candidate": {
        if (!tabId || !msg.password || !msg.url) return { ok: false };
        const pairing = await getStoredPairing();
        if (!pairing) return { ok: false };
        const check = await sendEncryptedAction({
          action: "check_save_candidate",
          url: msg.url,
          username: msg.username || "",
          password: msg.password,
        });
        if (!check || !check.ok || (check.mode !== "new" && check.mode !== "update")) {
          return { ok: true, prompt: false };
        }
        pendingSavesByTab.set(tabId, {
          url: msg.url,
          username: msg.username || "",
          password: msg.password,
          mode: check.mode,
          existing_item_id: check.existing_item_id || null,
          existing_title: check.existing_title || null,
          suggested_title: check.suggested_title || "",
          expiresAt: Date.now() + 180_000,
        });
        setBadgeForTab(tabId, "+", "#10b981");
        return {
          ok: true,
          prompt: true,
          mode: check.mode,
          existing_title: check.existing_title || null,
          suggested_title: check.suggested_title || "",
        };
      }

      case "confirm_pending_save": {
        const candidate = tabId ? pendingSavesByTab.get(tabId) : null;
        if (!candidate) {
          return { ok: false, error: "EXPIRED", message: "Save prompt expired." };
        }
        const saveResp = await sendEncryptedAction({
          action: "save_login",
          url: candidate.url,
          title: msg.title || candidate.suggested_title || "",
          username: candidate.username,
          password: candidate.password,
          update_item_id: candidate.mode === "update" ? candidate.existing_item_id : null,
        });
        if (saveResp && saveResp.ok) {
          pendingSavesByTab.delete(tabId);
          void refreshTabBadge(tabId, candidate.url);
        }
        return saveResp;
      }

      case "dismiss_pending_save": {
        if (tabId) {
          const prev = pendingSavesByTab.get(tabId);
          pendingSavesByTab.delete(tabId);
          if (prev) void refreshTabBadge(tabId, prev.url);
        }
        return { ok: true };
      }

      default:
        return { ok: false, error: "UNKNOWN_MESSAGE" };
    }
  })().then(sendResponse);
  return true;
});
