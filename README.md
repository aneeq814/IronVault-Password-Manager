# KeyAnvil Password Manager

[![CI](https://github.com/aneeq814/IronVault-Password-Manager/actions/workflows/ci.yml/badge.svg)](https://github.com/aneeq814/IronVault-Password-Manager/actions/workflows/ci.yml)
[![Website](https://img.shields.io/badge/Website-KeyAnvil_Docs-06b6d4.svg)](https://aneeq814.github.io/IronVault-Password-Manager/)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![100% Offline](https://img.shields.io/badge/Network-100%25_Offline-emerald.svg)](SECURITY.md)

A hardened, **100% offline desktop password manager for Windows** built with **Tauri v2**, **Rust**, **React 19**, **TypeScript**, and **Tailwind CSS** — combining passwords, live TOTP 2FA with offline QR scanning, an encrypted photos & videos vault, and zero-port Named Pipe browser autofill in a ~2 MB native installer.

**Guides & Docs:** [Website](https://aneeq814.github.io/IronVault-Password-Manager/) · [KeyAnvil vs. KeePassXC & Bitwarden](https://aneeq814.github.io/IronVault-Password-Manager/comparison.html) · [Security Architecture](https://aneeq814.github.io/IronVault-Password-Manager/security.html) · [Offline Migration Guide](https://aneeq814.github.io/IronVault-Password-Manager/migration-guide.html)

## Download & Install

[![Download KeyAnvil for Windows](https://img.shields.io/badge/Download-KeyAnvil_v1.2.1_(Windows_x64)-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.2.1/KeyAnvil_1.2.1_x64-setup.exe)

- **Windows 10/11 (64-bit) Installer:** [KeyAnvil_1.2.1_x64-setup.exe](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.2.1/KeyAnvil_1.2.1_x64-setup.exe) (~2.16 MB)
- **Offline Browser Extension (Chrome / Edge / Brave):** [KeyAnvil-Browser-Extension-v1.2.1.zip](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.2.1/KeyAnvil-Browser-Extension-v1.2.1.zip)
- **Offline Browser Extension (Firefox):** [KeyAnvil-Browser-Extension-Firefox-v1.2.1.zip](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.2.1/KeyAnvil-Browser-Extension-Firefox-v1.2.1.zip)
- **Checksums & Build Provenance:** [SHA256SUMS.txt](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.2.1/SHA256SUMS.txt) · [All Releases](https://github.com/aneeq814/IronVault-Password-Manager/releases/latest)

### Install via Scoop (PowerShell)
```powershell
scoop install https://raw.githubusercontent.com/aneeq814/IronVault-Password-Manager/main/packaging/scoop/keyanvil.json
```

*(WinGet manifests for `aneeq814.KeyAnvil` are also maintained in [`packaging/winget/`](packaging/winget/). Future releases also include GitHub Build Provenance Attestations verifiable via `gh attestation verify`.)*

> **Windows SmartScreen Notice:** Because this open-source installer is not yet digitally signed with a commercial Authenticode certificate, Windows may show a blue *"Windows protected your PC"* popup on first run. Verify the SHA-256 checksum above (or build directly from source below), then click **More info → Run anyway** to install.

### Quick Start
1. Install and launch **KeyAnvil**, then create your local encrypted vault with a strong **Master Password** (12+ characters).
2. Add items via **New** (Logins, Cards, Identities, Secure Notes, Recovery/SSH Keys), scan 2FA QR codes in the **Authenticator** tab, or import existing passwords in **Settings → Import**.
3. Create regular encrypted backups via **Settings → Create Full Encrypted Backup (`.ivbackup`)**.

## Screenshots

*(All screenshots below use synthetic demo data — no real accounts or personal files.)*

### Vault Dashboard & Item Inspector
![KeyAnvil Vault Dashboard](docs/screenshots/vault-dashboard.png)

### Live TOTP Authenticator & Offline QR Scanning
![KeyAnvil Live TOTP Authenticator](docs/screenshots/authenticator.png)

### Encrypted Photos & Videos Vault
![KeyAnvil Encrypted Media Vault](docs/screenshots/media-vault.png)

### Offline Health Audit, HIBP Check & Encrypted Access Log
![KeyAnvil Health Audit and Access Log](docs/screenshots/health-audit.png)

### Hardened Unlock Screen (Master Password + 2FA + Windows Hello)
![KeyAnvil Unlock Screen](docs/screenshots/unlock-screen.png)

## Key Features

### Cryptography & Authentication
- **Argon2id** key derivation (configurable memory, iterations, and parallelism; defaults to 64 MiB, 3 iterations, 4 lanes) with random 256-bit salts
- **AES-256-GCM** authenticated encryption with canonical header AAD and **HKDF-SHA256** subkey derivation
- **Zeroized in-memory secrets** (`zeroize` + `secrecy`) so key material is scrubbed on drop and never exposed in debug logs
- **Optional Keyfile** support for two-factor vault unlocking
- **Windows Hello Unlock** (opt-in Fingerprint / Face / Windows PIN via WinRT `UserConsentVerifier` + user-scoped DPAPI `hello.bin`, with configurable Master Password on fresh launch)
- **Per-Item Master Password Re-prompt**: Rust-enforced 15-second re-verification clearance that redacts secrets until verified
- **Vault TOTP (2FA)** with QR code provisioning (`otpauth://`) and single-use recovery codes
- **Rate-limiting** on failed unlock attempts

### Windows Security Hardening
- **Anti-Screen-Capture Shield** (`WDA_EXCLUDEFROMCAPTURE`) enabled by default
- **Auto-Lock Monitors**: automatically locks on KeyAnvil app-level inactivity, system-wide OS idle timeout, Windows session lock (`Win+L`), user switch, sleep/hibernate, or minimize to tray
- **Encrypted Local Security & Access Log**: records unlocks, failed unlock attempts, re-prompts, backups, and CSV shred events inside the encrypted vault
- **Auto-Clearing Clipboard**: automatically clears copied secrets after a configurable timeout (excluded from `Win+V` Clipboard History & Cloud Clipboard)
- **Strict CSP**: external network connections disabled (local Tauri IPC & encrypted media protocol only) for true offline operation
- **System Tray, Single-Instance & Global Hotkey**: enforces a single running instance (re-launching wakes and focuses the existing window without duplicate tray icons), plus quick summon via `Ctrl+Alt+Space` (configurable) or system tray

### Vault Management & Encrypted Media Vault
- **Item Types**: Logins (with URLs, built-in TOTP generator, custom fields, password history, per-window Auto-Type rules, and two-channel obfuscation), Payment Cards, **Identities** (addresses, contact info, masked National ID/CNIC, Passport, Driver's License, Tax ID/SSN), Secure Notes, and Recovery/SSH Keys — all with shared **Custom Fields**
- **Encrypted Document Attachments & In-App Preview**: attach arbitrary files (PDFs, `.pem`/`.p12` certs, IDs, up to 50 MB) to any item as AES-256-GCM `.ivatt` blobs with metadata AAD, and preview images, PDFs, and text/cert files securely in-app without writing decrypted temp files to disk
- **Live TOTP Authenticator Dashboard & Offline QR Scanning**: dedicated sidebar tab displaying synchronized 30s countdown rings, instant search, protected copy, `reprompt` masking, and 100% offline QR scanning from live screen capture, clipboard screenshots (`Win+Shift+S` / `Ctrl+V`), or image files (supporting standard `otpauth://`, dark-mode QR, and Google Authenticator `otpauth-migration://` bulk export QR codes)
- **Local Browser Extension (Chrome / Edge / Brave / Firefox — 100% Offline)**: connects directly to `keyanvil.exe` over owner-scoped Windows Native Messaging Named Pipes (zero cloud, zero open TCP ports) with 6-digit visual pairing + AES-256-GCM authenticated encryption, anti-phishing domain matching, SPA autofill for logins, 2FA/OTP (single & 6-box split), payment cards, and identities, plus a Shadow DOM Save/Update login prompt
- **Global Auto-Type (100% Offline)**: KeePass-style `Ctrl+Alt+A` hotkey capturing foreground window title, confirmation picker, per-window custom rules, optional two-channel obfuscation, modifier-release wait, and Unicode `SendInput` keystroke injection (`{USERNAME}{TAB}{PASSWORD}{TOTP}{ENTER}`)
- **Fast Keyboard Shortcuts**: `ArrowUp`/`ArrowDown` navigation and `Ctrl+Shift+U/P/T/A` protected copy & Auto-Type shortcuts
- **Encrypted Photos & Videos Vault**: dedicated media gallery with chunked **AES-256-GCM** encryption (`.ivblob` / `.ivthumb` sidecar store), zero-temp-file in-memory HTTP Range streaming for video seeking, fullscreen lightbox with zoom & video player, encrypted thumbnails, drag-and-drop import, optional delete-original-after-encrypting toggle, and folder/tag/favorite/trash support
- **Organization**: Folders, tags, favorites, instant search, and soft-delete trash
- **Password & Passphrase Generator**: customizable cryptographic random passwords and diceware-style passphrases
- **Vault Health Audit & Offline Breach Check**: identifies weak, reused, or stale credentials, plus 100% offline HIBP SHA-1 password list binary search
- **Chunked Full Encrypted Backups & Importers**: one-click chunked streaming Argon2id + AES-256-GCM `.ivbackup` v2 bundle (`personal.vault` + `media/` + `attachments/` + SHA-256 manifest) with live progress bars, staged verification & automatic `pre-restore-backup/` snapshot, plus **Chrome / Microsoft Edge CSV** (pre-import preview & duplicate resolution), Bitwarden JSON/CSV, and KeePass CSV importers with **opt-in post-import plaintext CSV shredding**

## Tech Stack

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons
- **Backend**: Rust, Tauri v2, Windows API (`windows` crate)
- **Packaging**: Windows NSIS installer

## Prerequisites

- [Node.js](https://nodejs.org/) (LTS)
- [Rust & Cargo](https://www.rust-lang.org/tools/install)
- Windows WebView2 runtime & Visual Studio C++ Build Tools (for Tauri on Windows)

## Getting Started

```bash
# Install frontend dependencies
npm install

# Run in development mode (launches Vite + Tauri desktop window)
npm run tauri dev

# Build production installer (Windows NSIS)
npm run tauri build
```

## Project Structure

```text
├── browser-extension/    # MV3 offline extension for Chrome, Edge, Brave & Firefox (Native Messaging)
├── src/                  # React + TypeScript frontend
│   ├── components/       # UI views (Unlock, Setup, Inspector, Authenticator, MediaGallery, AutoTypePicker, Reprompt, Generator, Audit, Settings)
│   ├── api.ts            # Tauri IPC wrappers
│   └── types.ts          # Shared TypeScript interfaces
├── src-tauri/            # Rust backend & Tauri v2 configuration
│   ├── src/
│   │   ├── crypto.rs     # Argon2id, HKDF, AES-256-GCM, SecretKey256
│   │   ├── auth.rs       # Vault lifecycle, keyfile, TOTP, rate limiting
│   │   ├── vault.rs      # Vault data model and operations
│   │   ├── browser_bridge.rs # Windows Named Pipe server, Native Messaging proxy, AES-GCM pairing & HKCU host installer
│   │   ├── media.rs      # Chunked AES-256-GCM encrypted photo/video store & Range streaming
│   │   ├── attachments.rs# AES-256-GCM per-item document attachments (.ivatt) with metadata AAD
│   │   ├── windows_hello.rs # WinRT UserConsentVerifier + Windows DPAPI fast-unlock
│   │   ├── autotype.rs   # Offline foreground capture, sequence parser & Win32 SendInput engine
│   │   ├── backup.rs     # Full Argon2id + AES-256-GCM .ivbackup bundler & staged safe restore
│   │   ├── windows_sec.rs# Screen shield, idle/session lock, single-instance, clipboard security
│   │   ├── generator.rs  # Password & passphrase generator
│   │   ├── totp.rs       # TOTP generation & QR provisioning
│   │   ├── qr_scan.rs    # Offline screen/clipboard/image QR scanner & Google migration decoder
│   │   ├── audit.rs      # Password health auditing & offline HIBP SHA-1 check
│   │   └── import_export.rs
│   └── tauri.conf.json
└── package.json
```

## Security & Disclaimer

- **100% Offline Verification:** KeyAnvil compiles with zero HTTP client crates and zero external network calls. You can disconnect your internet or block `keyanvil.exe` in Windows Defender Firewall and every feature continues working identically.
- **No Password Recovery:** KeyAnvil is strictly local and zero-knowledge. If you forget your Master Password (or lose a configured Keyfile), your vault cannot be recovered — always keep regular `.ivbackup` copies.
- **Audit Status:** KeyAnvil is an independent open-source project and has not undergone a formal third-party cryptographic audit. See [SECURITY.md](SECURITY.md) for security details and vulnerability reporting.

## License

Released under the [MIT License](LICENSE).

## Author

Made by **Muhammad Aneeq Khan** ([@aneeq814](https://github.com/aneeq814)).
