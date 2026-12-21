const IS_FIREFOX_BROWSER_API =
  typeof browser !== "undefined" && typeof browser.runtime !== "undefined";
const ext = IS_FIREFOX_BROWSER_API ? browser : chrome;

let activeTab = null;
let currentViewTab = "logins";
let cachedOverview = null;
let cachedCards = null;
let cachedIdentities = null;
let pairPollTimer = null;
let pairPollGeneration = 0;
let renderSeq = 0;
let clipboardClearTimer = null;
let lastCopiedSecret = null;

function callApi(apiObj, methodName, ...args) {
  return new Promise((resolve, reject) => {
    try {
      const fn = apiObj && apiObj[methodName];
      if (typeof fn !== "function") {
        reject(new Error(`API ${methodName} unavailable`));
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
          if (err) reject(new Error(err.message || String(err)));
          else resolve(res);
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

function sendBg(msg) {
  return callApi(ext.runtime, "sendMessage", msg)
    .then((resp) => resp || { ok: false })
    .catch((e) => ({ ok: false, error: "SEND_FAILED", message: (e && e.message) || String(e) }));
}

function showToast(text, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = text;
  el.className = isError ? "toast error" : "toast";
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => {
    el.className = "toast hidden";
  }, 2600);
}

function setPill(text, tone) {
  const pill = document.getElementById("status-pill");
  pill.textContent = text;
  pill.className = `pill pill-${tone}`;
}

function resetSubtitle() {
  const sub = document.getElementById("host-subtitle");
  if (sub) sub.textContent = "Offline Native Bridge";
}

function esc(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTotpCode(code) {
  const s = String(code || "").replace(/\s+/g, "");
  if (s.length === 8) return `${s.slice(0, 4)} ${s.slice(4)}`;
  if (s.length === 6) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length > 4) {
    const mid = Math.floor(s.length / 2);
    return `${s.slice(0, mid)} ${s.slice(mid)}`;
  }
  return s;
}

async function copyText(text, label, isSecret = true) {
  if (!text) {
    showToast(`Nothing to copy for ${label}`, true);
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    showToast(isSecret ? `Copied ${label} (auto-clears in 20s)` : `Copied ${label}`);
    if (isSecret) {
      lastCopiedSecret = text;
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = setTimeout(async () => {
        try {
          if (lastCopiedSecret !== null) {
            const cur = await navigator.clipboard.readText().catch(() => null);
            if (cur === null || cur === lastCopiedSecret) {
              await navigator.clipboard.writeText("");
            }
          }
        } catch {}
        lastCopiedSecret = null;
      }, 20000);
    }
  } catch {
    showToast(`Could not copy ${label}`, true);
  }
}

async function getCurrentTab() {
  try {
    const tabs = await callApi(ext.tabs, "query", { active: true, currentWindow: true });
    return (tabs && tabs[0]) || null;
  } catch {
    return null;
  }
}

async function hasHostPermissions() {
  if (!ext.permissions || typeof ext.permissions.contains !== "function") return true;
  try {
    return await callApi(ext.permissions, "contains", { origins: ["http://*/*", "https://*/*"] });
  } catch {
    return true;
  }
}

function stopPairPolling() {
  pairPollGeneration++;
  if (pairPollTimer !== null) {
    clearTimeout(pairPollTimer);
    pairPollTimer = null;
  }
}

function renderNotRunning(overview) {
  resetSubtitle();
  const isPairingErr = overview && overview.state === "pairing_error";
  setPill(isPairingErr ? "Session Reset Needed" : "Disconnected", "warn");
  const app = document.getElementById("app");
  app.innerHTML = `
    <div class="state-card">
      <div class="state-title">${isPairingErr ? "Extension Pairing Out of Sync" : "IronVault Desktop Not Connected"}</div>
      <div class="state-desc">${esc(overview.message || "Launch IronVault desktop and click Register Browser Hosts in Settings.")}</div>
      <div class="actions" style="justify-content:center;flex-wrap:wrap;">
        <button class="btn btn-primary" id="btn-retry">Retry Connection</button>
        <button class="btn" id="btn-reset-pair">Reset &amp; Re-Pair</button>
      </div>
    </div>
  `;
  document.getElementById("btn-retry").onclick = () => void boot();
  document.getElementById("btn-reset-pair").onclick = async () => {
    await sendBg({ type: "unpair_local" });
    showToast("Pairing cleared — ready to re-pair");
    void boot();
  };
}

function renderDisabled() {
  resetSubtitle();
  setPill("Bridge OFF", "warn");
  const app = document.getElementById("app");
  app.innerHTML = `
    <div class="state-card">
      <div class="state-title">Browser Integration Disabled</div>
      <div class="state-desc">Open IronVault Desktop → <strong>Settings → Local Browser Extension</strong> and enable the offline bridge.</div>
      <button class="btn btn-primary" id="btn-wake">Open IronVault Settings</button>
    </div>
  `;
  document.getElementById("btn-wake").onclick = async () => {
    await sendBg({ type: "wake_vault" });
  };
}

function renderLocked() {
  resetSubtitle();
  setPill("Locked", "warn");
  const app = document.getElementById("app");
  app.innerHTML = `
    <div class="state-card">
      <div class="state-title">IronVault Is Locked</div>
      <div class="state-desc">Unlock IronVault desktop with your Master Password or Windows Hello to autofill passwords, cards, identities, and 2FA codes.</div>
      <div class="actions" style="justify-content:center;">
        <button class="btn btn-primary" id="btn-unlock">Open &amp; Unlock IronVault</button>
        <button class="btn" id="btn-refresh">Refresh</button>
      </div>
    </div>
  `;
  document.getElementById("btn-unlock").onclick = async () => {
    await sendBg({ type: "wake_vault" });
  };
  document.getElementById("btn-refresh").onclick = () => void boot();
}

function renderUnpaired(activePairing) {
  resetSubtitle();
  setPill("Not Paired", "warn");
  const app = document.getElementById("app");
  if (activePairing && activePairing.status === "pending") {
    app.innerHTML = `
      <div class="state-card">
        <div class="state-title">Approve Pairing in IronVault</div>
        <div class="state-desc">Confirm that this 6-digit code matches the popup inside IronVault Desktop, then click <strong>Approve Pairing</strong>:</div>
        <div class="code-box">${esc(activePairing.verification_code)}</div>
        <div class="state-desc">Waiting for approval over offline Windows pipe…</div>
        <div class="actions" style="justify-content:center;margin-top:8px;">
          <button class="btn" id="btn-cancel-pair">Cancel</button>
        </div>
      </div>
    `;
    document.getElementById("btn-cancel-pair").onclick = async () => {
      stopPairPolling();
      await sendBg({ type: "unpair_local" });
      void boot();
    };

    stopPairPolling();
    const myGen = pairPollGeneration;
    const pollStep = async () => {
      if (myGen !== pairPollGeneration) return;
      const p = await sendBg({ type: "poll_pairing" });
      if (myGen !== pairPollGeneration) return;
      if (p && p.status === "approved") {
        stopPairPolling();
        showToast("Paired with IronVault!");
        void boot();
        return;
      }
      if (!p || !p.status || p.status === "denied" || p.status === "expired") {
        stopPairPolling();
        showToast(p && p.status === "denied" ? "Pairing denied" : "Pairing expired", true);
        void boot();
        return;
      }
      pairPollTimer = setTimeout(() => void pollStep(), 1000);
    };
    pairPollTimer = setTimeout(() => void pollStep(), 1000);
    return;
  }

  app.innerHTML = `
    <div class="state-card">
      <div class="state-title">Pair Extension with IronVault</div>
      <div class="state-desc">Establishes an AES-256-GCM encrypted session over Windows Native Messaging (100% offline, zero cloud).</div>
      <button class="btn btn-primary" id="btn-pair">Pair with IronVault</button>
    </div>
  `;
  const pairBtn = document.getElementById("btn-pair");
  pairBtn.onclick = async () => {
    if (pairBtn.disabled) return;
    pairBtn.disabled = true;
    pairBtn.textContent = "Requesting…";
    const resp = await sendBg({ type: "start_pairing" });
    if (!resp || !resp.ok) {
      pairBtn.disabled = false;
      pairBtn.textContent = "Pair with IronVault";
      showToast((resp && resp.message) || "Could not start pairing", true);
      return;
    }
    renderUnpaired({
      status: "pending",
      pending_id: resp.pending_id,
      verification_code: resp.verification_code,
    });
  };
}

async function renderUnlocked() {
  const mySeq = ++renderSeq;
  setPill("Offline Pipe • OK", "ok");
  const app = document.getElementById("app");
  const hostLabel = (() => {
    try {
      return activeTab && activeTab.url ? new URL(activeTab.url).hostname : "Current Tab";
    } catch {
      return "Current Tab";
    }
  })();
  document.getElementById("host-subtitle").textContent = hostLabel || "Offline Native Bridge";

  const needsHostPerm = !(await hasHostPermissions());
  if (mySeq !== renderSeq) return;

  let html = "";

  if (needsHostPerm) {
    html += `
      <div class="save-banner">
        <div class="item-title">Site Access Required for Autofill</div>
        <div class="item-sub">Firefox requires explicit permission before IronVault can autofill web pages.</div>
        <div class="actions">
          <button class="btn btn-primary" id="btn-grant-hosts">Grant Site Access</button>
        </div>
      </div>
    `;
  }

  if (cachedOverview.pending_save) {
    const ps = cachedOverview.pending_save;
    const isUpd = ps.mode === "update";
    html += `
      <div class="save-banner">
        <div class="item-title">${isUpd ? "Update Saved Password?" : "Save New Login to IronVault?"}</div>
        <div class="item-sub">${esc(ps.existing_title || ps.suggested_title || hostLabel)} • ${esc(ps.username || "(no username)")}</div>
        <div class="actions">
          <button class="btn btn-emerald" id="btn-save-pending">${isUpd ? "Update" : "Save"}</button>
          <button class="btn" id="btn-dismiss-pending">Dismiss</button>
        </div>
      </div>
    `;
  }

  html += `
    <div class="tabs">
      <button class="tab-btn ${currentViewTab === "logins" ? "active" : ""}" data-tab="logins">Logins (${cachedOverview.matches.length})</button>
      <button class="tab-btn ${currentViewTab === "cards" ? "active" : ""}" data-tab="cards">Cards</button>
      <button class="tab-btn ${currentViewTab === "identities" ? "active" : ""}" data-tab="identities">Identity</button>
      <button class="tab-btn ${currentViewTab === "generator" ? "active" : ""}" data-tab="generator">Gen</button>
    </div>
    <div id="tab-content" class="item-list"></div>
    <div style="display:flex;justify-content:flex-end;margin-top:8px;">
      <button class="btn" id="btn-unpair-footer" style="font-size:10px;opacity:0.75;">Unpair Extension</button>
    </div>
  `;

  app.innerHTML = html;

  const grantBtn = document.getElementById("btn-grant-hosts");
  if (grantBtn) {
    grantBtn.onclick = async () => {
      try {
        const granted = await callApi(ext.permissions, "request", {
          origins: ["http://*/*", "https://*/*"],
        });
        if (granted) {
          showToast("Site access granted — reload tab to autofill");
          void renderUnlocked();
        } else {
          showToast("Site access was not granted", true);
        }
      } catch (e) {
        showToast("Permission request failed: " + String(e), true);
      }
    };
  }

  document.getElementById("btn-unpair-footer").onclick = async () => {
    await sendBg({ type: "unpair_local" });
    showToast("Extension unpaired");
    void boot();
  };

  if (cachedOverview.pending_save) {
    document.getElementById("btn-save-pending").onclick = async () => {
      const r = await sendBg({
        type: "confirm_pending_save",
        tabId: activeTab ? activeTab.id : null,
      });
      if (r && r.ok) {
        showToast(r.action === "updated" ? "Password updated in IronVault" : "Saved to IronVault");
        void boot();
      } else {
        showToast((r && r.message) || "Save failed", true);
      }
    };
    document.getElementById("btn-dismiss-pending").onclick = async () => {
      await sendBg({ type: "dismiss_pending_save", tabId: activeTab ? activeTab.id : null });
      void boot();
    };
  }

  app.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.onclick = () => {
      currentViewTab = btn.dataset.tab;
      void renderUnlocked();
    };
  });

  const content = document.getElementById("tab-content");

  if (currentViewTab === "logins") {
    const list = cachedOverview.matches || [];
    if (list.length === 0) {
      content.innerHTML = `
        <div class="state-card">
          <div class="state-title">No Matching Logins</div>
          <div class="state-desc">No saved logins match <strong>${esc(hostLabel)}</strong>. Sign in normally and IronVault will offer to save it.</div>
        </div>
      `;
      return;
    }

    content.innerHTML = list
      .map(
        (m) => `
        <div class="item-card">
          <div class="item-head">
            <div style="min-width:0;">
              <div class="item-title">${esc(m.title)}</div>
              <div class="item-sub">${esc(m.username || "No username")}</div>
            </div>
            ${m.reprompt ? `<span class="badge-lock">Re-prompt</span>` : ""}
          </div>
          <div class="actions">
            <button class="btn btn-primary" data-act="fill" data-id="${esc(m.id)}">Fill</button>
            <button class="btn" data-act="copy-user" data-id="${esc(m.id)}">User</button>
            <button class="btn" data-act="copy-pass" data-id="${esc(m.id)}">Pass</button>
            ${m.has_totp ? `<button class="btn" data-act="totp" data-id="${esc(m.id)}">2FA</button>` : ""}
          </div>
        </div>
      `,
      )
      .join("");

    content.querySelectorAll("button[data-act]").forEach((btn) => {
      btn.onclick = async () => {
        const act = btn.dataset.act;
        const itemId = btn.dataset.id;
        if (act === "fill") {
          const r = await sendBg({
            type: "fill_login",
            item_id: itemId,
            tabId: activeTab ? activeTab.id : null,
            tabUrl: activeTab ? activeTab.url : "",
          });
          if (r && r.ok) {
            if (r.filled > 0) {
              showToast(r.filled_totp > 0 ? "Filled login & 2FA code" : "Filled login");
            } else {
              showToast("No visible login form found on this page", true);
            }
          } else {
            if (r && r.error === "VAULT_LOCKED") void boot();
            showToast((r && r.message) || "Autofill blocked", true);
          }
        } else if (act === "copy-user") {
          const match = list.find((m) => m.id === itemId);
          if (match && match.username) {
            await copyText(match.username, "Username", false);
          } else {
            showToast("No username stored for this item", true);
          }
        } else if (act === "copy-pass") {
          const r = await sendBg({
            type: "get_fill_secret_for_copy",
            item_id: itemId,
            tabId: activeTab ? activeTab.id : null,
            tabUrl: activeTab ? activeTab.url : "",
          });
          if (!r || !r.ok) {
            if (r && r.error === "VAULT_LOCKED") void boot();
            showToast((r && r.message) || "Access denied", true);
            return;
          }
          await copyText(r.password, "Password", true);
        } else if (act === "totp") {
          const r = await sendBg({
            type: "fill_totp",
            item_id: itemId,
            tabId: activeTab ? activeTab.id : null,
            tabUrl: activeTab ? activeTab.url : "",
          });
          if (r && r.ok && r.code) {
            const label = r.filled > 0
              ? `2FA filled & copied (${formatTotpCode(r.code)})`
              : `2FA Code (${formatTotpCode(r.code)})`;
            await copyText(r.code, label, true);
          } else {
            if (r && r.error === "VAULT_LOCKED") void boot();
            showToast((r && r.message) || "Could not get 2FA code", true);
          }
        }
      };
    });
  } else if (currentViewTab === "cards") {
    if (!cachedCards) {
      content.innerHTML = `<div class="state-card"><div class="state-desc">Loading cards…</div></div>`;
      const r = await sendBg({ type: "get_cards" });
      if (mySeq !== renderSeq) return;
      if (!r || !r.ok) {
        if (r && r.error === "VAULT_LOCKED") {
          void boot();
          return;
        }
        content.innerHTML = `
          <div class="state-card">
            <div class="state-desc">${esc((r && r.message) || "Could not load payment cards.")}</div>
            <button class="btn btn-primary" id="btn-retry-cards">Retry</button>
          </div>
        `;
        const retryBtn = document.getElementById("btn-retry-cards");
        if (retryBtn) retryBtn.onclick = () => void renderUnlocked();
        return;
      }
      cachedCards = Array.isArray(r.cards) ? r.cards : [];
    }
    if (cachedCards.length === 0) {
      content.innerHTML = `<div class="state-card"><div class="state-desc">No payment cards stored in IronVault.</div></div>`;
      return;
    }
    content.innerHTML = cachedCards
      .map(
        (c) => `
        <div class="item-card">
          <div class="item-head">
            <div style="min-width:0;">
              <div class="item-title">${esc(c.title)}</div>
              <div class="item-sub">${esc(c.brand || "Card")} •••• ${esc(c.last4 || "----")} (${esc(c.expiry_month)}/${esc(c.expiry_year)})</div>
            </div>
            ${c.reprompt ? `<span class="badge-lock">Re-prompt</span>` : ""}
          </div>
          <div class="actions">
            <button class="btn btn-primary" data-card-id="${esc(c.id)}">Fill Card</button>
          </div>
        </div>
      `,
      )
      .join("");
    content.querySelectorAll("button[data-card-id]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await sendBg({
          type: "fill_card",
          item_id: btn.dataset.cardId,
          tabId: activeTab ? activeTab.id : null,
          tabUrl: activeTab ? activeTab.url : "",
        });
        if (r && r.ok) {
          if (r.filled > 0) showToast(`Filled payment card (${r.filled} fields)`);
          else showToast("No payment card fields detected on this page", true);
        } else {
          if (r && r.error === "VAULT_LOCKED") void boot();
          showToast((r && r.message) || "Could not fill card", true);
        }
      };
    });
  } else if (currentViewTab === "identities") {
    if (!cachedIdentities) {
      content.innerHTML = `<div class="state-card"><div class="state-desc">Loading identities…</div></div>`;
      const r = await sendBg({ type: "get_identities" });
      if (mySeq !== renderSeq) return;
      if (!r || !r.ok) {
        if (r && r.error === "VAULT_LOCKED") {
          void boot();
          return;
        }
        content.innerHTML = `
          <div class="state-card">
            <div class="state-desc">${esc((r && r.message) || "Could not load identities.")}</div>
            <button class="btn btn-primary" id="btn-retry-ids">Retry</button>
          </div>
        `;
        const retryBtn = document.getElementById("btn-retry-ids");
        if (retryBtn) retryBtn.onclick = () => void renderUnlocked();
        return;
      }
      cachedIdentities = Array.isArray(r.identities) ? r.identities : [];
    }
    if (cachedIdentities.length === 0) {
      content.innerHTML = `<div class="state-card"><div class="state-desc">No identities stored in IronVault.</div></div>`;
      return;
    }
    content.innerHTML = cachedIdentities
      .map(
        (id) => `
        <div class="item-card">
          <div class="item-head">
            <div style="min-width:0;">
              <div class="item-title">${esc(id.title)}</div>
              <div class="item-sub">${esc(id.full_name || id.email || "Identity")}</div>
            </div>
            ${id.reprompt ? `<span class="badge-lock">Re-prompt</span>` : ""}
          </div>
          <div class="actions">
            <button class="btn btn-primary" data-ident-id="${esc(id.id)}">Fill Identity</button>
          </div>
        </div>
      `,
      )
      .join("");
    content.querySelectorAll("button[data-ident-id]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await sendBg({
          type: "fill_identity",
          item_id: btn.dataset.identId,
          tabId: activeTab ? activeTab.id : null,
          tabUrl: activeTab ? activeTab.url : "",
        });
        if (r && r.ok) {
          if (r.filled > 0) showToast(`Filled identity details (${r.filled} fields)`);
          else showToast("No identity fields detected on this page", true);
        } else {
          if (r && r.error === "VAULT_LOCKED") void boot();
          showToast((r && r.message) || "Could not fill identity", true);
        }
      };
    });
  } else if (currentViewTab === "generator") {
    content.innerHTML = `<div class="state-card"><div class="state-desc">Generating strong password…</div></div>`;
    const genResp = await sendBg({ type: "generate_password", length: 24 });
    if (mySeq !== renderSeq) return;
    if (!genResp || !genResp.ok || !genResp.value) {
      if (genResp && genResp.error === "VAULT_LOCKED") {
        void boot();
        return;
      }
      content.innerHTML = `
        <div class="state-card">
          <div class="state-desc">${esc((genResp && genResp.message) || "Could not generate password.")}</div>
          <button class="btn btn-primary" id="btn-gen-retry">Retry</button>
        </div>
      `;
      const retryBtn = document.getElementById("btn-gen-retry");
      if (retryBtn) retryBtn.onclick = () => void renderUnlocked();
      return;
    }
    const pw = genResp.value;
    content.innerHTML = `
      <div class="item-card">
        <div class="item-title">Rust CSPRNG Password Generator</div>
        <div class="gen-output" id="gen-val">${esc(pw)}</div>
        <div class="item-sub">${genResp.entropy_bits ? `${Math.round(genResp.entropy_bits)} bits • ${esc(genResp.strength_label)}` : ""}</div>
        <div class="actions">
          <button class="btn btn-primary" id="btn-gen-copy">Copy Password</button>
          <button class="btn" id="btn-gen-regen">Regenerate</button>
        </div>
      </div>
    `;
    const copyBtn = document.getElementById("btn-gen-copy");
    const regenBtn = document.getElementById("btn-gen-regen");
    if (copyBtn) copyBtn.onclick = () => void copyText(pw, "Generated Password", true);
    if (regenBtn) regenBtn.onclick = () => void renderUnlocked();
  }
}

async function boot() {
  stopPairPolling();
  renderSeq++;
  cachedCards = null;
  cachedIdentities = null;
  activeTab = await getCurrentTab();
  const overview = await sendBg({
    type: "get_overview",
    tabId: activeTab ? activeTab.id : null,
    tabUrl: activeTab ? activeTab.url : "",
  });
  cachedOverview = overview;

  if (
    !overview ||
    !overview.ok ||
    overview.state === "not_running" ||
    overview.state === "error" ||
    overview.state === "pairing_error"
  ) {
    renderNotRunning(overview || {});
  } else if (overview.state === "disabled") {
    renderDisabled();
  } else if (overview.state === "locked") {
    renderLocked();
  } else if (overview.state === "unpaired") {
    renderUnpaired(overview.active_pairing);
  } else {
    await renderUnlocked();
  }
}

void boot();
