# IronVault Password Manager

A hardened, 100% offline desktop password manager for Windows built with **Tauri v2**, **Rust**, **React 19**, **TypeScript**, and **Tailwind CSS**.

## Download

[![Download IronVault for Windows](https://img.shields.io/badge/Download-IronVault_v1.1.0_(Windows_x64)-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.1.0/IronVault_1.1.0_x64-setup.exe)

- **Windows 10/11 (64-bit) Installer:** [IronVault_1.1.0_x64-setup.exe](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.1.0/IronVault_1.1.0_x64-setup.exe) (1.72 MB)
- **All Releases:** [GitHub Releases](https://github.com/aneeq814/IronVault-Password-Manager/releases)
- **SHA-256:** `e8d062e881e6b4428382d0512bd309715e063bc4cf48051972a295dc105b7f2a`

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
- **Auto-Lock Monitors**: automatically locks on Windows session lock (`Win+L`), user switch, sleep/hibernate, OS-level idle timeout, or minimize to tray
- **Auto-Clearing Clipboard**: automatically clears copied secrets after a configurable timeout
- **Strict CSP**: external network connections disabled (local Tauri IPC & encrypted media protocol only) for true offline operation
- **System Tray, Single-Instance & Global Hotkey**: enforces a single running instance (re-launching wakes and focuses the existing window without duplicate tray icons), plus quick summon via `Ctrl+Alt+Space` (configurable) or system tray

### Vault Management & Encrypted Media Vault
- **Item Types**: Logins (with URLs, built-in TOTP generator, custom fields, password history, and custom Auto-Type sequences), Payment Cards, **Identities** (addresses, contact info, masked National ID/CNIC, Passport, Driver's License, Tax ID/SSN), Secure Notes, and Recovery/SSH Keys
- **Encrypted Document Attachments**: attach arbitrary files (PDFs, `.pem`/`.p12` certs, IDs, up to 50 MB) to any item as AES-256-GCM `.ivatt` blobs with metadata AAD
- **Live TOTP Authenticator Dashboard**: dedicated sidebar tab displaying synchronized 30s countdown rings, instant search, protected copy, and `reprompt` masking
- **Global Auto-Type (100% Offline)**: KeePass-style `Ctrl+Alt+A` hotkey capturing foreground window title, confirmation picker, modifier-release wait, and Unicode `SendInput` keystroke injection (`{USERNAME}{TAB}{PASSWORD}{TOTP}{ENTER}`)
- **Fast Keyboard Shortcuts**: `ArrowUp`/`ArrowDown` navigation and `Ctrl+Shift+U/P/T/A` protected copy & Auto-Type shortcuts
- **Encrypted Photos & Videos Vault**: dedicated media gallery with chunked **AES-256-GCM** encryption (`.ivblob` / `.ivthumb` sidecar store), zero-temp-file in-memory HTTP Range streaming for video seeking, fullscreen lightbox with zoom & video player, encrypted thumbnails, drag-and-drop import, optional delete-original-after-encrypting toggle, and folder/tag/favorite/trash support
- **Organization**: Folders, tags, favorites, instant search, and soft-delete trash
- **Password & Passphrase Generator**: customizable cryptographic random passwords and diceware-style passphrases
- **Vault Health Audit**: identifies weak, reused, or stale credentials
- **Full Encrypted Backups & Importers**: one-click Argon2id + AES-256-GCM `.ivbackup` full bundle (`personal.vault` + `media/` + `attachments/` + SHA-256 manifest) with staged verification & automatic `pre-restore-backup/` snapshot, plus **Chrome / Microsoft Edge CSV** (pre-import preview & duplicate resolution), Bitwarden JSON/CSV, and KeePass CSV importers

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
├── src/                  # React + TypeScript frontend
│   ├── components/       # UI views (Unlock, Setup, Inspector, Authenticator, MediaGallery, AutoTypePicker, Reprompt, Generator, Audit, Settings)
│   ├── api.ts            # Tauri IPC wrappers
│   └── types.ts          # Shared TypeScript interfaces
├── src-tauri/            # Rust backend & Tauri v2 configuration
│   ├── src/
│   │   ├── crypto.rs     # Argon2id, HKDF, AES-256-GCM, SecretKey256
│   │   ├── auth.rs       # Vault lifecycle, keyfile, TOTP, rate limiting
│   │   ├── vault.rs      # Vault data model and operations
│   │   ├── media.rs      # Chunked AES-256-GCM encrypted photo/video store & Range streaming
│   │   ├── attachments.rs# AES-256-GCM per-item document attachments (.ivatt) with metadata AAD
│   │   ├── windows_hello.rs # WinRT UserConsentVerifier + Windows DPAPI fast-unlock
│   │   ├── autotype.rs   # Offline foreground capture, sequence parser & Win32 SendInput engine
│   │   ├── backup.rs     # Full Argon2id + AES-256-GCM .ivbackup bundler & staged safe restore
│   │   ├── windows_sec.rs# Screen shield, idle/session lock, single-instance, clipboard security
│   │   ├── generator.rs  # Password & passphrase generator
│   │   ├── totp.rs       # TOTP generation & QR provisioning
│   │   ├── audit.rs      # Password health auditing
│   │   └── import_export.rs
│   └── tauri.conf.json
└── package.json
```

## Author

Made by **Muhammad Aneeq Khan**.
