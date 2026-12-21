/**
 * IronVault Browser Bridge AES-256-GCM Envelope Crypto (WebCrypto)
 * Byte-for-byte interoperable with `src-tauri/src/browser_bridge.rs`.
 */
(function (root) {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function bytesToB64(bytes) {
    let bin = "";
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    for (let i = 0; i < arr.length; i++) {
      bin += String.fromCharCode(arr[i]);
    }
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  async function importAesKey(keyB64) {
    const raw = b64ToBytes(keyB64);
    if (raw.length !== 32) {
      throw new Error("Invalid pairing key length (expected 32 bytes)");
    }
    return crypto.subtle.importKey(
      "raw",
      raw,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  function makeUuid() {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      return crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  async function encryptRequestEnvelope(keyB64, clientId, innerPayload) {
    const key = await importAesKey(keyB64);
    const requestId = makeUuid();
    const timestamp = Math.floor(Date.now() / 1000);
    const nonce = new Uint8Array(12);
    crypto.getRandomValues(nonce);

    const aad = encoder.encode(`ironvault-browser-v1|${clientId}|${requestId}|${timestamp}`);
    const plaintext = encoder.encode(JSON.stringify(innerPayload));

    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      plaintext,
    );

    return {
      requestId,
      envelope: {
        op: "encrypted",
        client_id: clientId,
        request_id: requestId,
        timestamp,
        nonce_b64: bytesToB64(nonce),
        ciphertext_b64: bytesToB64(new Uint8Array(ctBuf)),
      },
    };
  }

  async function decryptResponseEnvelope(keyB64, clientId, requestId, resp) {
    if (!resp || resp.encrypted !== true) {
      throw new Error("Refused unencrypted bridge response");
    }
    if (typeof resp.nonce_b64 !== "string" || typeof resp.ciphertext_b64 !== "string") {
      throw new Error("Malformed encrypted bridge response");
    }
    const key = await importAesKey(keyB64);
    const nonce = b64ToBytes(resp.nonce_b64);
    if (nonce.length !== 12) {
      throw new Error("Invalid AES-GCM nonce length (expected 12 bytes)");
    }
    const ct = b64ToBytes(resp.ciphertext_b64);
    const aad = encoder.encode(`ironvault-browser-resp-v1|${clientId}|${requestId}`);

    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      ct,
    );
    return JSON.parse(decoder.decode(plainBuf));
  }

  const api = {
    bytesToB64,
    b64ToBytes,
    encryptRequestEnvelope,
    decryptResponseEnvelope,
  };

  root.IronVaultCrypto = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
