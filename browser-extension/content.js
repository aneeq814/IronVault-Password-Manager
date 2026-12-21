/**
 * IronVault Browser Extension Content Script
 * - SPA-compatible & Shadow-DOM-capable form filler (Logins, 2FA/OTP, Cards, Identities)
 * - Detects newly submitted credentials (form submit, Enter, SPA button click, multi-step flows)
 *   and offers a CSS-isolated Shadow DOM Save/Update prompt
 * - Zero external network calls; never exposes vault secrets to webpage JavaScript
 */
(function () {
  if (window.__IRONVAULT_CONTENT_LOADED__) return;
  window.__IRONVAULT_CONTENT_LOADED__ = true;

  const IS_FIREFOX_BROWSER_API =
    typeof browser !== "undefined" && typeof browser.runtime !== "undefined";
  const ext = IS_FIREFOX_BROWSER_API
    ? browser
    : typeof chrome !== "undefined"
      ? chrome
      : null;

  function sendBgMessage(msg) {
    return new Promise((resolve) => {
      if (!ext || !ext.runtime || typeof ext.runtime.sendMessage !== "function") {
        resolve({ ok: false, error: "RUNTIME_UNAVAILABLE" });
        return;
      }
      try {
        if (IS_FIREFOX_BROWSER_API) {
          Promise.resolve(ext.runtime.sendMessage(msg))
            .then((r) => resolve(r || { ok: false }))
            .catch((e) => resolve({ ok: false, error: "SEND_FAILED", message: String(e) }));
          return;
        }
        let settled = false;
        const ret = ext.runtime.sendMessage(msg, (resp) => {
          if (settled) return;
          settled = true;
          if (ext.runtime.lastError) {
            resolve({ ok: false, error: "SEND_FAILED", message: ext.runtime.lastError.message });
          } else {
            resolve(resp || { ok: false });
          }
        });
        if (ret && typeof ret.then === "function") {
          ret.then(
            (r) => {
              if (!settled) {
                settled = true;
                resolve(r || { ok: false });
              }
            },
            (e) => {
              if (!settled) {
                settled = true;
                resolve({ ok: false, error: "SEND_FAILED", message: String(e) });
              }
            },
          );
        }
      } catch (e) {
        resolve({ ok: false, error: "SEND_FAILED", message: String(e) });
      }
    });
  }

  const FILLABLE_INPUT_TYPES = new Set([
    "",
    "text",
    "email",
    "tel",
    "password",
    "number",
    "search",
    "url",
  ]);

  function isFillableElement(el) {
    if (!el) return false;
    if (el.tagName === "SELECT" || el.tagName === "TEXTAREA") return true;
    if (el.tagName === "INPUT") {
      const t = (el.type || "text").toLowerCase();
      return FILLABLE_INPUT_TYPES.has(t);
    }
    return false;
  }

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    if (!isFillableElement(el)) return false;
    if (el.getAttribute("aria-hidden") === "true") return false;
    if (typeof el.checkVisibility === "function") {
      try {
        if (!el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
          return false;
        }
      } catch {}
    }
    const style = window.getComputedStyle(el);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse" ||
      parseFloat(style.opacity || "1") <= 0.01
    ) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    // Filter out 0x0 and 1x1 hidden honeypot/tracker inputs
    if (rect.width < 4 || rect.height < 4) return false;
    // Filter out off-screen honeypot inputs positioned far outside the viewport/document
    if (rect.right < -50 || rect.bottom < -50) return false;
    if (style.clip === "rect(0px, 0px, 0px, 0px)" || style.clipPath === "inset(100%)") {
      return false;
    }
    // Check clipped zero-size ancestors
    let cur = el.parentElement;
    let depth = 0;
    while (cur && depth < 12) {
      const ps = window.getComputedStyle(cur);
      if (parseFloat(ps.opacity || "1") <= 0.01) return false;
      if (ps.overflow === "hidden" || ps.overflow === "clip") {
        const pr = cur.getBoundingClientRect();
        if (pr.width < 4 || pr.height < 4) return false;
      }
      cur = cur.parentElement;
      depth++;
    }
    return true;
  }

  const MONTH_NAMES = [
    ["01", "1", "jan", "january"],
    ["02", "2", "feb", "february"],
    ["03", "3", "mar", "march"],
    ["04", "4", "apr", "april"],
    ["05", "5", "may"],
    ["06", "6", "jun", "june"],
    ["07", "7", "jul", "july"],
    ["08", "8", "aug", "august"],
    ["09", "9", "sep", "sept", "september"],
    ["10", "oct", "october"],
    ["11", "nov", "november"],
    ["12", "dec", "december"],
  ];

  function matchSelectOption(el, strVal) {
    const target = strVal.trim().toLowerCase();
    if (!target) return null;
    const opts = Array.from(el.options || []);
    const strippedTarget = target.replace(/^0+/, "");

    const direct =
      opts.find((o) => (o.value || "").trim().toLowerCase() === target) ||
      opts.find((o) => (o.textContent || "").trim().toLowerCase() === target);
    if (direct) return direct;

    if (strippedTarget.length > 0) {
      const zeroNorm = opts.find((o) => {
        const v = (o.value || "").trim().toLowerCase().replace(/^0+/, "");
        return v.length > 0 && v === strippedTarget;
      });
      if (zeroNorm) return zeroNorm;
    }

    // 4-digit year <-> 2-digit year matching
    if (/^\d{4}$/.test(target)) {
      const yy = target.slice(-2);
      const yMatch = opts.find(
        (o) => (o.value || "").trim() === yy || (o.textContent || "").trim() === yy,
      );
      if (yMatch) return yMatch;
    } else if (/^\d{2}$/.test(target)) {
      const yyyy = `20${target}`;
      const yMatch = opts.find(
        (o) => (o.value || "").trim() === yyyy || (o.textContent || "").trim() === yyyy,
      );
      if (yMatch) return yMatch;
    }

    // Numeric month <-> month name matching (e.g. "09" -> "September" / "09 - Sep")
    const monthEntry = MONTH_NAMES.find((aliases) => aliases.includes(target));
    if (monthEntry) {
      const mMatch = opts.find((o) => {
        const ov = (o.value || "").trim().toLowerCase();
        const ot = (o.textContent || "").trim().toLowerCase();
        return monthEntry.some(
          (alias) =>
            ov === alias ||
            ot === alias ||
            (alias.length >= 3 && ot.includes(alias)),
        );
      });
      if (mMatch) return mMatch;
    }

    return null;
  }

  /**
   * Sets value on standard HTML inputs AND React/Vue/Angular controlled inputs cleanly.
   */
  function setNativeValue(el, value, opts = {}) {
    if (!el || value === undefined || value === null) return false;
    if (!isFillableElement(el)) return false;
    const strVal = String(value);

    try {
      if (typeof el.focus === "function") el.focus();

      if (el.tagName === "SELECT") {
        const match = matchSelectOption(el, strVal);
        if (!match) return false;
        const selectDesc = Object.getOwnPropertyDescriptor(
          HTMLSelectElement.prototype,
          "value",
        );
        if (selectDesc && selectDesc.set) {
          selectDesc.set.call(el, match.value);
        } else {
          el.value = match.value;
        }
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        if (!opts.skipBlur) {
          el.dispatchEvent(new FocusEvent("blur", { bubbles: false }));
        }
        return true;
      }

      const proto =
        el.tagName === "TEXTAREA"
          ? HTMLTextAreaElement.prototype
          : HTMLInputElement.prototype;
      const desc = Object.getOwnPropertyDescriptor(proto, "value");
      if (desc && desc.set) {
        desc.set.call(el, strVal);
      } else {
        el.value = strVal;
      }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      if (!opts.skipBlur) {
        el.dispatchEvent(new FocusEvent("blur", { bubbles: false }));
      }
      return true;
    } catch {
      return false;
    }
  }

  function fieldHint(el) {
    const parts = [
      el.getAttribute("autocomplete") || "",
      el.name || "",
      el.id || "",
      el.placeholder || "",
      el.getAttribute("aria-label") || "",
    ];
    if (el.id) {
      try {
        const root = typeof el.getRootNode === "function" ? el.getRootNode() : document;
        if (root && typeof root.querySelector === "function") {
          const lbl = root.querySelector(`label[for="${CSS.escape(el.id)}"]`);
          if (lbl) parts.push(lbl.textContent || "");
        }
      } catch {}
    }
    const parentLabel = typeof el.closest === "function" ? el.closest("label") : null;
    if (parentLabel) parts.push(parentLabel.textContent || "");
    return parts.join(" ").toLowerCase();
  }

  function collectInputsDeep(root, out, visited) {
    if (!root || visited.has(root)) return;
    visited.add(root);
    let nodes;
    try {
      nodes = root.querySelectorAll("*");
    } catch {
      return;
    }
    for (let i = 0; i < nodes.length; i++) {
      const el = nodes[i];
      if (
        (el.tagName === "INPUT" || el.tagName === "SELECT" || el.tagName === "TEXTAREA") &&
        isVisible(el)
      ) {
        out.push(el);
      }
      if (el.shadowRoot) {
        collectInputsDeep(el.shadowRoot, out, visited);
      }
    }
  }

  function findInputs(root = document) {
    const out = [];
    collectInputsDeep(root, out, new WeakSet());
    return out;
  }

  // Track inputs that have ever been `type="password"` so show-password toggles still work
  const seenPasswordInputs = new WeakSet();

  function isPasswordInput(el) {
    if (!el || el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    if (t === "password") {
      seenPasswordInputs.add(el);
      return true;
    }
    if (seenPasswordInputs.has(el)) return true;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac === "current-password" || ac === "new-password") return true;
    return false;
  }

  const USERNAME_EXCLUSION_RE =
    /search|otp|totp|2fa|mfa|verification|captcha|card|cvv|cvc|csc|postal|zip|coupon|promo|comment|message|subject|title/;

  function isUsernameInput(el) {
    if (el.tagName !== "INPUT") return false;
    if (isPasswordInput(el)) return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel"].includes(t)) return false;
    const h = fieldHint(el);
    if (USERNAME_EXCLUSION_RE.test(h)) return false;
    return (
      t === "email" ||
      /user|email|login|account|identifier|handle|phone/.test(h)
    );
  }

  function isFallbackUsernameCandidate(el) {
    if (el.tagName !== "INPUT") return false;
    if (isPasswordInput(el)) return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel"].includes(t)) return false;
    const h = fieldHint(el);
    if (USERNAME_EXCLUSION_RE.test(h)) return false;
    return true;
  }

  function isOtpInput(el) {
    if (el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "tel", "number"].includes(t)) return false;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac === "one-time-code") return true;
    const h = fieldHint(el);
    // Explicitly exclude credit-card CVV / postal / ZIP inputs
    if (/\b(cvv|cvc|csc|card|credit|debit|expir|zip|postal)\b/.test(h)) return false;
    return /\b(one-time-code|otp|totp|2fa|mfa|passcode)\b|authenticator|verification.?code|auth.?code/.test(
      h,
    );
  }

  function getDeepActiveElement(root = document) {
    let active = root.activeElement;
    while (active && active.shadowRoot && active.shadowRoot.activeElement) {
      active = active.shadowRoot.activeElement;
    }
    return active;
  }

  function chooseBestPasswordInput(inputs) {
    const passInputs = inputs.filter(isPasswordInput);
    if (passInputs.length === 0) return null;
    if (passInputs.length === 1) return passInputs[0];

    const active = getDeepActiveElement();
    if (active) {
      if (passInputs.includes(active)) return active;
      if (active.form) {
        const inActiveForm = passInputs.find((p) => p.form === active.form);
        if (inActiveForm) return inActiveForm;
      }
    }
    const currentPw = passInputs.find(
      (p) => (p.getAttribute("autocomplete") || "").toLowerCase() === "current-password",
    );
    if (currentPw) return currentPw;
    return passInputs[0];
  }

  function fillLoginForm({ username, password, totp_code }) {
    const inputs = findInputs();
    const passInput = chooseBestPasswordInput(inputs);
    let userInput = null;

    if (passInput) {
      const scope = passInput.form ? findInputs(passInput.form) : inputs;
      const passIdx = scope.indexOf(passInput);
      // Prefer explicit username/email field before password field
      for (let i = passIdx - 1; i >= 0; i--) {
        if (isUsernameInput(scope[i])) {
          userInput = scope[i];
          break;
        }
      }
      // Fallback: closest safe text/email input immediately before password
      // (strictly inside the same <form>, or within 2 inputs when no <form> wrapper exists)
      if (!userInput) {
        const minIdx = passInput.form ? 0 : Math.max(0, passIdx - 2);
        for (let i = passIdx - 1; i >= minIdx; i--) {
          if (isFallbackUsernameCandidate(scope[i])) {
            userInput = scope[i];
            break;
          }
        }
      }
    } else {
      // Multi-step login page (username first, password on next screen)
      const active = getDeepActiveElement();
      if (active && inputs.includes(active) && isUsernameInput(active)) {
        userInput = active;
      } else {
        userInput = inputs.find(isUsernameInput) || null;
      }
    }

    let filled = 0;
    let filled_totp = 0;
    if (userInput && username) {
      if (setNativeValue(userInput, username)) filled++;
    }
    if (passInput && password) {
      if (setNativeValue(passInput, password)) filled++;
    }
    if (totp_code) {
      filled_totp = fillTotpCode(totp_code);
      if (filled_totp > 0) filled += filled_totp;
    }
    return { filled, filled_totp };
  }

  function findSplitOtpBoxes(inputs, expectedLen) {
    const candidates = inputs.filter(
      (el) =>
        el.tagName === "INPUT" &&
        ["text", "tel", "number"].includes((el.type || "text").toLowerCase()) &&
        el.maxLength === 1,
    );
    if (candidates.length < expectedLen) return null;

    // Group contiguous boxes sharing a common parent container (or grandparent wrapper)
    const groups = new Map();
    for (const el of candidates) {
      const container = el.parentElement && el.parentElement.parentElement
        ? el.parentElement.parentElement
        : el.parentElement || document.body;
      if (!groups.has(container)) groups.set(container, []);
      groups.get(container).push(el);
    }

    for (const [container, boxes] of groups.entries()) {
      if (boxes.length !== expectedLen && boxes.length < expectedLen) continue;
      // Require either exact count match (6 or 8) OR an explicit OTP hint on a box/container
      const hasOtpHint =
        boxes.some(isOtpInput) ||
        /\b(otp|totp|2fa|mfa|code|pin|token|verif)\b/i.test(
          `${container.id || ""} ${container.className || ""} ${container.getAttribute?.("aria-label") || ""}`,
        );
      if (boxes.length === expectedLen || hasOtpHint) {
        return boxes.slice(0, expectedLen);
      }
    }
    return null;
  }

  function fillTotpCode(code) {
    const clean = String(code || "").replace(/\s+/g, "");
    if (!clean) return 0;
    const inputs = findInputs();

    // 1. Check for split 6-box or 8-box single-character OTP inputs
    if (clean.length >= 6) {
      const splitBoxes = findSplitOtpBoxes(inputs, clean.length);
      if (splitBoxes) {
        let filled = 0;
        for (let i = 0; i < clean.length; i++) {
          // Skip blur on intermediate boxes so OTP widgets don't close/reset mid-fill
          if (setNativeValue(splitBoxes[i], clean[i], { skipBlur: i < clean.length - 1 })) {
            filled++;
          }
        }
        return filled;
      }
    }

    // 2. Standard single OTP input
    const otpField = inputs.find(isOtpInput);
    if (otpField) {
      return setNativeValue(otpField, clean) ? 1 : 0;
    }
    return 0;
  }

  function fillCardForm(card) {
    const inputs = findInputs();
    let filled = 0;
    const rawMm = (card.expiry_month || "").trim();
    const expMm = rawMm ? rawMm.padStart(2, "0") : "";
    const rawYear = (card.expiry_year || "").trim();
    const expYy = rawYear ? rawYear.slice(-2) : "";
    const expYyyy = rawYear;

    for (const el of inputs) {
      const h = fieldHint(el);
      const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
      if ((ac === "cc-name" || /card.?holder|name.?on.?card|cc-name/.test(h)) && card.cardholder) {
        if (setNativeValue(el, card.cardholder)) filled++;
      } else if (
        (ac === "cc-number" || /card.?num|cc-num|credit.?card|\bpan\b/.test(h)) &&
        card.number
      ) {
        if (setNativeValue(el, card.number)) filled++;
      } else if (
        (ac === "cc-exp-month" || /exp.?month|cc-exp-month|card.?month/.test(h)) &&
        expMm
      ) {
        if (setNativeValue(el, expMm)) filled++;
      } else if (
        (ac === "cc-exp-year" || /exp.?year|cc-exp-year|card.?year/.test(h)) &&
        expYyyy
      ) {
        if (setNativeValue(el, expYyyy)) filled++;
      } else if ((ac === "cc-exp" || /expir|mm\s*\/\s*yy|cc-exp/.test(h)) && expMm && expYy) {
        if (setNativeValue(el, `${expMm}/${expYy}`)) filled++;
      } else if ((ac === "cc-csc" || /\b(cvv|cvc|csc)\b|security.?code/.test(h)) && card.cvv) {
        if (setNativeValue(el, card.cvv)) filled++;
      }
    }
    return filled;
  }

  function fillIdentityForm(id) {
    const inputs = findInputs();
    let filled = 0;
    const nameParts = (id.full_name || "").trim().split(/\s+/);
    const firstName = nameParts[0] || "";
    const lastName = nameParts.length > 1 ? nameParts.slice(1).join(" ") : "";

    for (const el of inputs) {
      const h = fieldHint(el);
      const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
      if ((ac === "given-name" || /first.?name|given.?name/.test(h)) && firstName) {
        if (setNativeValue(el, firstName)) filled++;
      } else if ((ac === "family-name" || /last.?name|surname|family.?name/.test(h)) && lastName) {
        if (setNativeValue(el, lastName)) filled++;
      } else if ((ac === "name" || /full.?name|your.?name/.test(h)) && id.full_name) {
        if (setNativeValue(el, id.full_name)) filled++;
      } else if ((ac === "email" || el.type === "email" || /e-?mail/.test(h)) && id.email) {
        if (setNativeValue(el, id.email)) filled++;
      } else if ((ac === "tel" || el.type === "tel" || /phone|mobile|telephone/.test(h)) && id.phone) {
        if (setNativeValue(el, id.phone)) filled++;
      } else if ((ac === "organization" || /\b(company|organization|employer)\b/.test(h)) && id.company) {
        if (setNativeValue(el, id.company)) filled++;
      } else if ((ac === "address-level2" || /\b(city|town)\b/.test(h)) && id.city) {
        if (setNativeValue(el, id.city)) filled++;
      } else if ((ac === "address-level1" || /\b(state|province|region)\b/.test(h)) && id.state) {
        if (setNativeValue(el, id.state)) filled++;
      } else if ((ac === "postal-code" || /postal|zip.?code|\bzip\b/.test(h)) && id.postal_code) {
        if (setNativeValue(el, id.postal_code)) filled++;
      } else if ((ac === "country-name" || ac === "country" || /\bcountry\b/.test(h)) && id.country) {
        if (setNativeValue(el, id.country)) filled++;
      } else if (
        (ac === "address-line2" || /address.?2|\b(apt|apartment|suite|unit)\b/.test(h)) &&
        id.address2
      ) {
        if (setNativeValue(el, id.address2)) filled++;
      } else if (
        (ac === "street-address" ||
          ac === "address-line1" ||
          (/\b(street|address)\b/.test(h) && !/\b(email|e-mail|ip|wallet|mac|btc|eth|web|url)\b/.test(h))) &&
        id.address1
      ) {
        if (setNativeValue(el, id.address1)) filled++;
      }
    }
    return filled;
  }

  // --- CSS-Isolated Shadow DOM Save/Update Login Prompt ---

  let saveHostEl = null;
  let saveBannerTimer = null;

  function removeSaveBanner() {
    if (saveBannerTimer !== null) {
      clearTimeout(saveBannerTimer);
      saveBannerTimer = null;
    }
    if (saveHostEl) {
      saveHostEl.remove();
      saveHostEl = null;
    }
  }

  function showSaveBanner({ mode, titleLabel, username }) {
    if (window !== window.top) return;
    removeSaveBanner();
    const host = document.createElement("div");
    host.id = "ironvault-save-prompt-host";
    host.style.cssText =
      "position:fixed;top:16px;right:16px;z-index:2147483647;font-family:system-ui,-apple-system,Segoe UI,sans-serif;";
    const shadow = host.attachShadow({ mode: "closed" });

    const isUpdate = mode === "update";
    const heading = isUpdate ? "Update password in IronVault?" : "Save login to IronVault?";
    const btnText = isUpdate ? "Update Password" : "Save Login";

    shadow.innerHTML = `
      <style>
        :host {
          all: initial;
          position: fixed;
          top: 16px;
          right: 16px;
          z-index: 2147483647;
          font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
          direction: ltr;
        }
        .card {
          width: 320px;
          background: #09090b;
          color: #f4f4f5;
          border: 1px solid rgba(6, 182, 212, 0.45);
          border-radius: 14px;
          padding: 14px 16px;
          box-shadow: 0 18px 42px rgba(0, 0, 0, 0.65);
          font-size: 12px;
          line-height: 1.4;
          box-sizing: border-box;
        }
        .top { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
        .brand { font-weight: 700; color: #22d3ee; font-size: 13px; }
        .close { background: none; border: none; color: #a1a1aa; cursor: pointer; font-size: 16px; padding: 0 4px; }
        .close:hover { color: #f4f4f5; }
        .meta { color: #a1a1aa; font-size: 11px; margin-bottom: 10px; word-break: break-all; }
        .meta strong { color: #e4e4e7; }
        .err { color: #fca5a5; font-size: 11px; margin-bottom: 8px; display: none; }
        .actions { display: flex; justify-content: flex-end; gap: 8px; }
        button.secondary {
          background: #18181b; border: 1px solid #3f3f46; color: #d4d4d8;
          border-radius: 8px; padding: 6px 12px; font-size: 11px; cursor: pointer;
        }
        button.primary {
          background: #06b6d4; border: none; color: #09090b; font-weight: 700;
          border-radius: 8px; padding: 6px 14px; font-size: 11px; cursor: pointer;
        }
        button.primary:hover { background: #22d3ee; }
        button:disabled { opacity: 0.6; cursor: default; }
      </style>
      <div class="card">
        <div class="top">
          <span class="brand">${heading}</span>
          <button class="close" id="iv-close" aria-label="Dismiss">&times;</button>
        </div>
        <div class="meta">
          Site: <strong></strong><br/>
          Account: <strong class="user"></strong>
        </div>
        <div class="err" id="iv-err"></div>
        <div class="actions">
          <button class="secondary" id="iv-dismiss">Not Now</button>
          <button class="primary" id="iv-save">${btnText}</button>
        </div>
      </div>
    `;

    shadow.querySelector(".meta strong").textContent = titleLabel || location.hostname;
    shadow.querySelector(".meta .user").textContent = username || "(no username)";
    const errEl = shadow.getElementById("iv-err");

    const dismiss = () => {
      removeSaveBanner();
      void sendBgMessage({ type: "dismiss_pending_save" });
    };

    shadow.getElementById("iv-close").addEventListener("click", dismiss);
    shadow.getElementById("iv-dismiss").addEventListener("click", dismiss);
    shadow.getElementById("iv-save").addEventListener("click", async () => {
      const btn = shadow.getElementById("iv-save");
      btn.disabled = true;
      btn.textContent = "Encrypting…";
      errEl.style.display = "none";
      const res = await sendBgMessage({
        type: "confirm_pending_save",
        title: titleLabel || location.hostname,
      });
      if (res && res.ok) {
        btn.textContent = "Saved!";
        if (saveBannerTimer !== null) clearTimeout(saveBannerTimer);
        saveBannerTimer = setTimeout(removeSaveBanner, 900);
      } else {
        btn.disabled = false;
        btn.textContent = btnText;
        errEl.textContent = (res && res.message) || "Could not save login to IronVault.";
        errEl.style.display = "block";
      }
    });

    document.documentElement.appendChild(host);
    saveHostEl = host;
    saveBannerTimer = setTimeout(removeSaveBanner, 45000);
  }

  // --- Detect Newly Typed Login Submissions (Form Submit, Enter, SPA Button Click, Multi-Step) ---

  let lastCandidateKey = "";
  let lastEditedUsername = "";

  function fnv1aHash(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16);
  }

  document.addEventListener(
    "input",
    (e) => {
      const target = e.composedPath ? e.composedPath()[0] : e.target;
      if (!(target instanceof HTMLInputElement)) return;
      if (target.type === "password") {
        seenPasswordInputs.add(target);
      } else if (isUsernameInput(target) && target.value.trim()) {
        lastEditedUsername = target.value.trim();
      }
    },
    true,
  );

  function pickPasswordForCapture(inputs) {
    const filledPass = inputs.filter((el) => isPasswordInput(el) && el.value && el.value.length > 0);
    if (filledPass.length === 0) return null;
    if (filledPass.length === 1) return filledPass[0];
    // On change-password / signup forms (Current Password + New Password + Confirm New Password),
    // prefer explicit `autocomplete="new-password"` or the LAST non-empty password input.
    const newPw = filledPass.find(
      (el) => (el.getAttribute("autocomplete") || "").toLowerCase() === "new-password",
    );
    return newPw || filledPass[filledPass.length - 1];
  }

  function inspectAndReportLoginCandidate(scopeRoot) {
    const inputs = findInputs(scopeRoot || document);
    const passInput = pickPasswordForCapture(inputs);
    if (!passInput) return;

    const passIdx = inputs.indexOf(passInput);
    let userInput = null;
    for (let i = passIdx - 1; i >= 0; i--) {
      if (isUsernameInput(inputs[i]) && inputs[i].value.trim()) {
        userInput = inputs[i];
        break;
      }
    }
    if (!userInput) {
      const minIdx = scopeRoot instanceof HTMLFormElement ? 0 : Math.max(0, passIdx - 2);
      for (let i = passIdx - 1; i >= minIdx; i--) {
        if (isFallbackUsernameCandidate(inputs[i]) && inputs[i].value.trim()) {
          userInput = inputs[i];
          break;
        }
      }
    }

    const username = (userInput ? userInput.value.trim() : "") || lastEditedUsername || "";
    const password = passInput.value;
    const dedupKey = `${location.origin}|${username}|${password.length}|${fnv1aHash(password)}`;
    if (dedupKey === lastCandidateKey) return;
    lastCandidateKey = dedupKey;

    void sendBgMessage({
      type: "login_submitted_candidate",
      username,
      password,
    }).then((resp) => {
      if (resp && resp.ok && resp.prompt) {
        showSaveBanner({
          mode: resp.mode,
          titleLabel: resp.existing_title || resp.suggested_title || location.hostname,
          username,
        });
      }
    });
  }

  document.addEventListener(
    "submit",
    (e) => {
      inspectAndReportLoginCandidate(e.target instanceof HTMLFormElement ? e.target : document);
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (e) => {
      const target = e.composedPath ? e.composedPath()[0] : e.target;
      if (e.key === "Enter" && target instanceof HTMLInputElement && isPasswordInput(target)) {
        inspectAndReportLoginCandidate(target.form || document);
      }
    },
    true,
  );

  // Detect SPA logins submitted via `<button type="button" onClick={...}>` outside a `<form>`
  document.addEventListener(
    "click",
    (e) => {
      const path = e.composedPath ? e.composedPath() : [e.target];
      const btn = path.find(
        (n) =>
          n instanceof HTMLElement &&
          (n.tagName === "BUTTON" ||
            (n.tagName === "INPUT" && (n.type === "submit" || n.type === "button")) ||
            n.getAttribute("role") === "button"),
      );
      if (!btn) return;
      const label = `${btn.textContent || ""} ${btn.getAttribute("aria-label") || ""} ${btn.value || ""}`.toLowerCase();
      if (
        btn.type === "submit" ||
        /\b(sign ?in|log ?in|login|submit|continue|next|register|sign ?up|update password|save password|change password)\b/.test(
          label,
        )
      ) {
        const form = btn.closest ? btn.closest("form") : null;
        inspectAndReportLoginCandidate(form || document);
      }
    },
    true,
  );

  // Listen for commands from background / popup (with strict origin checks & multi-frame coordination)
  if (ext && ext.runtime && ext.runtime.onMessage) {
    ext.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (!msg || !msg.type) return;

      if (msg.type === "do_fill_login") {
        // Strictly enforce expected origin in every frame
        if (!msg.expectedOrigin || location.origin !== msg.expectedOrigin) {
          return;
        }
        const res = fillLoginForm(msg);
        if (res.filled > 0) {
          sendResponse({ ok: true, filled: res.filled, filled_totp: res.filled_totp });
          return;
        }
        if (window === window.top) {
          setTimeout(() => sendResponse({ ok: true, filled: 0, filled_totp: 0 }), 80);
          return true;
        }
        return;
      }

      if (msg.type === "do_fill_totp") {
        if (!msg.expectedOrigin || location.origin !== msg.expectedOrigin) {
          return;
        }
        const filled = fillTotpCode(msg.code);
        if (filled > 0) {
          sendResponse({ ok: true, filled });
          return;
        }
        if (window === window.top) {
          setTimeout(() => sendResponse({ ok: true, filled: 0 }), 80);
          return true;
        }
        return;
      }

      if (msg.type === "do_fill_card") {
        if (window === window.top && msg.expectedOrigin && location.origin !== msg.expectedOrigin) {
          sendResponse({ ok: false, error: "ORIGIN_MISMATCH", filled: 0 });
          return;
        }
        const filled = fillCardForm(msg.card || {});
        if (filled > 0) {
          sendResponse({ ok: true, filled });
          return;
        }
        if (window === window.top) {
          // Wait briefly so cross-origin payment processor iframes (Stripe/Braintree/Adyen) can respond
          setTimeout(() => sendResponse({ ok: true, filled: 0 }), 100);
          return true;
        }
        return;
      }

      if (msg.type === "do_fill_identity") {
        if (window === window.top && msg.expectedOrigin && location.origin !== msg.expectedOrigin) {
          sendResponse({ ok: false, error: "ORIGIN_MISMATCH", filled: 0 });
          return;
        }
        const filled = fillIdentityForm(msg.identity || {});
        if (filled > 0) {
          sendResponse({ ok: true, filled });
          return;
        }
        if (window === window.top) {
          setTimeout(() => sendResponse({ ok: true, filled: 0 }), 100);
          return true;
        }
        return;
      }

      if (msg.type === "show_pending_save_banner") {
        if (window === window.top) {
          showSaveBanner({
            mode: msg.mode,
            titleLabel: msg.titleLabel,
            username: msg.username,
          });
          sendResponse({ ok: true });
        }
      }
    });
  }

  // Expose testable helpers ONLY in non-extension automated DOM verification harness if needed
  window.__IRONVAULT_TEST_HOOKS__ = {
    fillLoginForm,
    fillTotpCode,
    fillCardForm,
    fillIdentityForm,
    showSaveBanner,
    inspectAndReportLoginCandidate,
  };
})();
