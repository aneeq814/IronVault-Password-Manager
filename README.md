# IronVault Password Manager

A hardened, 100% offline desktop password manager for Windows built with **Tauri v2**, **Rust**, **React 19**, **TypeScript**, and **Tailwind CSS**.

## Download

[![Download IronVault for Windows](https://img.shields.io/badge/Download-IronVault_v1.0.0_(Windows_x64)-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.0.0/IronVault_1.0.0_x64-setup.exe)

- **Windows 10/11 (64-bit) Installer:** [IronVault_1.0.0_x64-setup.exe](https://github.com/aneeq814/IronVault-Password-Manager/releases/download/v1.0.0/IronVault_1.0.0_x64-setup.exe) (1.56 MB)
- **All Releases:** [GitHub Releases](https://github.com/aneeq814/IronVault-Password-Manager/releases)
- **SHA-256:** `dc89d635f6d341b8b23ef20d6ffd32ca88380d139c54fcf2cf3c1c9c3417af34`

## Key Features

### Cryptography & Authentication
- **Argon2id** key derivation (configurable memory, iterations, and parallelism; defaults to 64 MiB, 3 iterations, 4 lanes) with random 256-bit salts
- **AES-256-GCM** authenticated encryption with canonical header AAD and **HKDF-SHA256** subkey derivation
- **Zeroized in-memory secrets** (`zeroize` + `secrecy`) so key material is scrubbed on drop and never exposed in debug logs
- **Optional Keyfile** support for two-factor vault unlocking
- **Vault TOTP (2FA)** with QR code provisioning (`otpauth://`) and single-use recovery codes
- **Rate-limiting** on failed unlock attempts

### Windows Security Hardening
- **Anti-Screen-Capture Shield** (`WDA_EXCLUDEFROMCAPTURE`) enabled by default
- **Auto-Lock Monitors**: automatically locks on Windows session lock (`Win+L`), user switch, sleep/hibernate, OS-level idle timeout, or minimize to tray
- **Auto-Clearing Clipboard**: automatically clears copied secrets after a configurable timeout
- **Strict CSP**: network connections disabled (`connect-src 'none'`) for true offline operation
- **System Tray & Global Hotkey**: summon quickly via `Ctrl+Alt+Space` (configurable) or system tray

### Vault Management
- **Item Types**: Logins (with URLs, built-in TOTP generator, custom fields, and password history), Payment Cards, Secure Notes, and Recovery Keys
- **Organization**: Folders, tags, favorites, instant search, and soft-delete trash
- **Password & Passphrase Generator**: customizable cryptographic random passwords and diceware-style passphrases
- **Vault Health Audit**: identifies weak, reused, or stale credentials
- **Import & Export**: CSV import/export and encrypted vault backup support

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
│   ├── components/       # UI views (Unlock, Setup, Inspector, Generator, Audit, Settings)
│   ├── api.ts            # Tauri IPC wrappers
│   └── types.ts          # Shared TypeScript interfaces
├── src-tauri/            # Rust backend & Tauri v2 configuration
│   ├── src/
│   │   ├── crypto.rs     # Argon2id, HKDF, AES-256-GCM, SecretKey256
│   │   ├── auth.rs       # Vault lifecycle, keyfile, TOTP, rate limiting
│   │   ├── vault.rs      # Vault data model and operations
│   │   ├── windows_sec.rs# Screen shield, idle/session lock, clipboard security
│   │   ├── generator.rs  # Password & passphrase generator
│   │   ├── totp.rs       # TOTP generation & QR provisioning
│   │   ├── audit.rs      # Password health auditing
│   │   └── import_export.rs
│   └── tauri.conf.json
└── package.json
```

## Author

Made by **Muhammad Aneeq Khan**.
