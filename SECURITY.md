# Security Policy

## Overview & Offline Guarantee

**KeyAnvil** *(formerly IronVault)* is a 100% offline Windows desktop password manager built with Tauri v2 and Rust:

- **Zero Telemetry & Zero Network Access:** KeyAnvil contains no HTTP client crates, no analytics, and no external endpoints. WebView2 is locked down by a strict Content Security Policy (`connect-src ipc: http://ipc.localhost https://ipc.localhost`). You can verify this independently by disconnecting from the internet or blocking `ironvault.exe` in Windows Defender Firewall.
- **Cryptography:** Vaults are encrypted with **AES-256-GCM** using keys derived via **Argon2id** (64 MiB, 3 iterations, 4 lanes by default) and **HKDF-SHA256** subkeys. Media blobs (`.ivblob`), document attachments (`.ivatt`), and full backups (`.ivbackup`) use authenticated AES-256-GCM with metadata bound as AAD.
- **Memory Hygiene:** Sensitive keys, passwords, and decrypted buffers are wrapped in `zeroize::Zeroizing` and scrubbed on drop and on vault lock.

## Important User Responsibilities

1. **No Password Recovery:** KeyAnvil is strictly offline and zero-knowledge. If you forget your **Master Password** (or lose a configured **Keyfile**), **neither the author nor anyone else can recover your vault**.
2. **Keep Regular Backups:** Use **Settings → Create Full Encrypted Backup (`.ivbackup`)** regularly and store backups on a separate drive or offline medium.
3. **Independent Audit Status:** KeyAnvil is an independent open-source project and has **not** yet undergone a formal third-party cryptographic audit. Review the source code and test with non-critical data before relying on it for high-stakes accounts.
4. **Windows Hello Note:** Opt-in Windows Hello fast-unlock wraps an unlock key using Windows user-scoped DPAPI (`hello.bin`). Your Master Password remains the cryptographic root of trust; keep *"Require Master Password on fresh app launch"* enabled for stronger protection.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.2.x   | Yes       |
| < 1.2.0 | No        |

## Reporting a Vulnerability

If you discover a security vulnerability, cryptographic flaw, or memory/clipboard leak in KeyAnvil:

1. **Do not** open a public GitHub issue with exploit details.
2. Please report it privately via **GitHub Security Advisories** ("Security → Advisories → Report a vulnerability" on this repository).
3. Include:
   - Affected KeyAnvil version and Windows version
   - Clear reproduction steps or proof-of-concept
   - Impact assessment (if known)

I will acknowledge reports promptly and work to publish a fix and new release as quickly as possible.
