/**
 * IronVault Browser Extension Content Script
 * - SPA-compatible form filler (Logins, 2FA/OTP including split 6-box inputs, Cards, Identities)
 * - Detects newly submitted credentials and offers a CSS-isolated Shadow DOM Save/Update prompt
 * - Zero external network calls; never exposes vault secrets to webpage JavaScript
 */
(function () {
  if (window.__IRONVAULT_CONTENT_LOADED__) return;
  window.__IRONVAULT_CONTENT_LOADED__ = true;

  const ext = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    if (el.type === "hidden") return false;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  /**
   * Sets value on standard HTML inputs AND React/Vue/Angular controlled inputs cleanly.
   */
  function setNativeValue(el, value) {
    if (!el || value === undefined || value === null) return false;
    const strVal = String(value);
    el.focus();

    if (el.tagName === "SELECT") {
      const target = strVal.trim().toLowerCase();
      const opts = Array.from(el.options);
      const match =
        opts.find((o) => o.value.toLowerCase() === target) ||
        opts.find((o) => o.textContent.trim().toLowerCase() === target) ||
        opts.find((o) => o.value.replace(/^0+/, "") === target.replace(/^0+/, "")) ||
        opts.find((o) => target.length === 4 && o.value === target.slice(-2));
      if (match) {
        el.value = match.value;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      }
      return false;
    }

    const proto =
      el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) {
      desc.set.call(el, strVal);
    } else {
      el.value = strVal;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.dispatchEvent(new Event("blur", { bubbles: true }));
    return true;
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
      const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lbl) parts.push(lbl.textContent || "");
    }
    const parentLabel = el.closest("label");
    if (parentLabel) parts.push(parentLabel.textContent || "");
    return parts.join(" ").toLowerCase();
  }

  function findInputs(root = document) {
    return Array.from(root.querySelectorAll("input, select, textarea")).filter(isVisible);
  }

  function isUsernameInput(el) {
    if (el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel"].includes(t)) return false;
    const h = fieldHint(el);
    if (/search|otp|totp|2fa|verification|captcha|card|cvv|postal|zip/.test(h)) return false;
    return (
      t === "email" ||
      /user|email|login|account|identifier|handle|phone/.test(h)
    );
  }

  function isOtpInput(el) {
    if (el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "tel", "number"].includes(t)) return false;
    const h = fieldHint(el);
    return /one-time-code|otp|totp|2fa|mfa|authenticator|verification.?code|security.?code/.test(h);
  }

  function fillLoginForm({ username, password, totp_code }) {
    const inputs = findInputs();
    const passInput = inputs.find((el) => el.tagName === "INPUT" && el.type === "password");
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
      // Fallback: closest text/email input immediately before password
      if (!userInput) {
        for (let i = passIdx - 1; i >= 0; i--) {
          const el = scope[i];
          if (el.tagName === "INPUT" && ["text", "email", "tel"].includes((el.type || "text").toLowerCase())) {
            userInput = el;
            break;
          }
        }
      }
    } else {
      // Multi-step login page (username first, password on next screen)
      userInput = inputs.find(isUsernameInput) || null;
    }

    let filledCount = 0;
    if (userInput && username) {
      if (setNativeValue(userInput, username)) filledCount++;
    }
    if (passInput && password) {
      if (setNativeValue(passInput, password)) filledCount++;
    }
    if (totp_code) {
      const otpFilled = fillTotpCode(totp_code);
      if (otpFilled > 0) filledCount += otpFilled;
    }
    return filledCount;
  }

  function fillTotpCode(code) {
    const clean = String(code || "").replace(/\s+/g, "");
    if (!clean) return 0;
    const inputs = findInputs();

    // 1. Check for split 6-box single-character OTP inputs
    const singleCharBoxes = inputs.filter(
      (el) =>
        el.tagName === "INPUT" &&
        ["text", "tel", "number"].includes((el.type || "text").toLowerCase()) &&
        el.maxLength === 1,
    );
    if (singleCharBoxes.length >= clean.length && clean.length >= 6) {
      let filled = 0;
      for (let i = 0; i < clean.length; i++) {
        if (setNativeValue(singleCharBoxes[i], clean[i])) filled++;
      }
      return filled;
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
    const expMm = (card.expiry_month || "").padStart(2, "0");
    const expYy = (card.expiry_year || "").slice(-2);
    const expYyyy = card.expiry_year || "";

    for (const el of inputs) {
      const h = fieldHint(el);
      const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
      if ((ac === "cc-name" || /card.?holder|name.?on.?card|cc-name/.test(h)) && card.cardholder) {
        if (setNativeValue(el, card.cardholder)) filled++;
      } else if ((ac === "cc-number" || /card.?num|cc-num|credit.?card|pan/.test(h)) && card.number) {
        if (setNativeValue(el, card.number)) filled++;
      } else if ((ac === "cc-exp-month" || /exp.?month|cc-exp-month|card.?month/.test(h)) && expMm) {
        if (setNativeValue(el, expMm)) filled++;
      } else if ((ac === "cc-exp-year" || /exp.?year|cc-exp-year|card.?year/.test(h)) && expYyyy) {
        if (setNativeValue(el, expYyyy)) filled++;
      } else if ((ac === "cc-exp" || /expir|mm\s*\/\s*yy|cc-exp/.test(h)) && expMm && expYy) {
        if (setNativeValue(el, `${expMm}/${expYy}`)) filled++;
      } else if ((ac === "cc-csc" || /cvv|cvc|csc|security.?code/.test(h)) && card.cvv) {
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
      } else if ((ac === "organization" || /company|organization/.test(h)) && id.company) {
        if (setNativeValue(el, id.company)) filled++;
      } else if ((ac === "address-level2" || /\bcity\b|town/.test(h)) && id.city) {
        if (setNativeValue(el, id.city)) filled++;
      } else if ((ac === "address-level1" || /\bstate\b|province|region/.test(h)) && id.state) {
        if (setNativeValue(el, id.state)) filled++;
      } else if ((ac === "postal-code" || /postal|zip.?code|\bzip\b/.test(h)) && id.postal_code) {
        if (setNativeValue(el, id.postal_code)) filled++;
      } else if ((ac === "country-name" || ac === "country" || /\bcountry\b/.test(h)) && id.country) {
        if (setNativeValue(el, id.country)) filled++;
      } else if ((ac === "address-line2" || /address.?2|apt|suite|unit/.test(h)) && id.address2) {
        if (setNativeValue(el, id.address2)) filled++;
      } else if ((ac === "street-address" || ac === "address-line1" || /street|address/.test(h)) && id.address1) {
        if (setNativeValue(el, id.address1)) filled++;
      }
    }
    return filled;
  }

  // --- CSS-Isolated Shadow DOM Save/Update Login Prompt ---

  let saveHostEl = null;

  function removeSaveBanner() {
    if (saveHostEl) {
      saveHostEl.remove();
      saveHostEl = null;
    }
  }

  function showSaveBanner({ mode, titleLabel, username }) {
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
        }
        .top { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
        .brand { font-weight: 700; color: #22d3ee; font-size: 13px; }
        .close { background: none; border: none; color: #a1a1aa; cursor: pointer; font-size: 16px; padding: 0 4px; }
        .close:hover { color: #f4f4f5; }
        .meta { color: #a1a1aa; font-size: 11px; margin-bottom: 12px; word-break: break-all; }
        .meta strong { color: #e4e4e7; }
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
        <div class="actions">
          <button class="secondary" id="iv-dismiss">Not Now</button>
          <button class="primary" id="iv-save">${btnText}</button>
        </div>
      </div>
    `;

    shadow.querySelector(".meta strong").textContent = titleLabel || location.hostname;
    shadow.querySelector(".meta .user").textContent = username || "(no username)";

    const dismiss = () => {
      removeSaveBanner();
      if (ext && ext.runtime && ext.runtime.sendMessage) {
        ext.runtime.sendMessage({ type: "dismiss_pending_save" });
      }
    };

    shadow.getElementById("iv-close").addEventListener("click", dismiss);
    shadow.getElementById("iv-dismiss").addEventListener("click", dismiss);
    shadow.getElementById("iv-save").addEventListener("click", () => {
      const btn = shadow.getElementById("iv-save");
      btn.disabled = true;
      btn.textContent = "Encrypting…";
      if (ext && ext.runtime && ext.runtime.sendMessage) {
        ext.runtime.sendMessage(
          { type: "confirm_pending_save", title: titleLabel || location.hostname },
          (res) => {
            if (res && res.ok) {
              btn.textContent = "Saved!";
              setTimeout(removeSaveBanner, 900);
            } else {
              btn.disabled = false;
              btn.textContent = btnText;
            }
          },
        );
      }
    });

    document.documentElement.appendChild(host);
    saveHostEl = host;
    setTimeout(removeSaveBanner, 45000);
  }

  // --- Detect Newly Typed Login Submissions ---

  let lastCandidateKey = "";

  function inspectAndReportLoginCandidate(scopeRoot) {
    const inputs = findInputs(scopeRoot || document);
    const passInput = inputs.find(
      (el) => el.tagName === "INPUT" && el.type === "password" && el.value && el.value.length > 0,
    );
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
      for (let i = passIdx - 1; i >= 0; i--) {
        const el = inputs[i];
        if (
          el.tagName === "INPUT" &&
          ["text", "email", "tel"].includes((el.type || "text").toLowerCase()) &&
          el.value.trim()
        ) {
          userInput = el;
          break;
        }
      }
    }

    const username = userInput ? userInput.value.trim() : "";
    const password = passInput.value;
    const dedupKey = `${location.origin}|${username}|${password.length}`;
    if (dedupKey === lastCandidateKey) return;
    lastCandidateKey = dedupKey;

    if (ext && ext.runtime && ext.runtime.sendMessage) {
      ext.runtime.sendMessage(
        {
          type: "login_submitted_candidate",
          url: location.href,
          username,
          password,
        },
        (resp) => {
          if (resp && resp.ok && resp.prompt) {
            showSaveBanner({
              mode: resp.mode,
              titleLabel: resp.existing_title || resp.suggested_title || location.hostname,
              username,
            });
          }
        },
      );
    }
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
      if (e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "password") {
        inspectAndReportLoginCandidate(e.target.form || document);
      }
    },
    true,
  );

  // Listen for commands from background / popup
  if (ext && ext.runtime && ext.runtime.onMessage) {
    ext.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (!msg || !msg.type) return;
      if (msg.type === "do_fill_login") {
        sendResponse({ ok: true, filled: fillLoginForm(msg) });
      } else if (msg.type === "do_fill_totp") {
        sendResponse({ ok: true, filled: fillTotpCode(msg.code) });
      } else if (msg.type === "do_fill_card") {
        sendResponse({ ok: true, filled: fillCardForm(msg.card) });
      } else if (msg.type === "do_fill_identity") {
        sendResponse({ ok: true, filled: fillIdentityForm(msg.identity) });
      } else if (msg.type === "show_pending_save_banner") {
        showSaveBanner({
          mode: msg.mode,
          titleLabel: msg.titleLabel,
          username: msg.username,
        });
        sendResponse({ ok: true });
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
