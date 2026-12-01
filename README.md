<div align="center">
  <img src="./assets/logo.png" width="128" height="128" alt="Keysmith Logo" />
  <h1>Keysmith</h1>
  <p>
    <strong>Local-First · Zero-Knowledge · Cross-Platform Password &amp; Passkey Manager</strong>
  </p>
  <p>
    Supports standalone <strong>Offline Local Vaults (<code>.keysmith</code>)</strong> with cloud-drive sync &amp; conflict merge, <strong>KeePass (<code>.kdbx</code>)</strong> selective import/export, and full <strong>Vaultwarden / Bitwarden</strong> sync — built with <strong>Rust + Tauri v2 + React 19</strong>, complete with a CLI, OpenSSH Agent, and Manifest V3 Browser Extension.
  </p>

  <p>
    <a href="https://github.com/chrisyer/Keysmith/actions/workflows/ci.yml">
      <img src="https://img.shields.io/github/actions/workflow/status/chrisyer/Keysmith/ci.yml?branch=main&logo=github&label=CI" alt="CI Status" />
    </a>
    <a href="https://github.com/chrisyer/Keysmith/actions/workflows/release.yml">
      <img src="https://img.shields.io/github/actions/workflow/status/chrisyer/Keysmith/release.yml?logo=github&label=Release" alt="Release Workflow" />
    </a>
    <a href="https://github.com/chrisyer/Keysmith/releases">
      <img src="https://img.shields.io/github/v/release/chrisyer/Keysmith?include_prereleases&logo=github&label=Version" alt="Latest Release" />
    </a>
    <a href="https://github.com/chrisyer/Keysmith/releases">
      <img src="https://img.shields.io/badge/Platform-macOS%2013%2B%20%7C%20Windows%2010%2B%20%7C%20Linux%20x64-0572EC?logo=linux" alt="Supported Platforms" />
    </a>
    <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20React%2019-DEA584?logo=rust" alt="Tech Stack" />
    <img src="https://img.shields.io/badge/Browser%20Extension-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white" alt="Chrome Manifest V3 Extension" />
    <img src="https://img.shields.io/badge/Languages-8%20Locales-16A34A" alt="8 Languages Supported" />
    <a href="./LICENSE">
      <img src="https://img.shields.io/badge/License-MPL%202.0-brightgreen" alt="License: MPL-2.0" />
    </a>
  </p>

  <p>
    <a href="https://chrisyer.github.io/Keysmith/">Website</a> •
    <a href="#features">Features</a> •
    <a href="#installation">Installation</a> •
    <a href="#browser-extension">Browser Extension</a> •
    <a href="#cli--ssh-agent">CLI &amp; SSH Agent</a> •
    <a href="#building-from-source">Build from Source</a> •
    <a href="#project-structure">Architecture</a> •
    <a href="#license">License</a>
  </p>
</div>

---

_Keysmith is an independent, local-first desktop client, CLI, and browser extension supporting both standalone **Offline Local Vaults (`.keysmith`)** and [Vaultwarden](https://github.com/dani-garcia/vaultwarden) / Bitwarden servers._

## Features

- **Dual-Mode Zero-Knowledge Storage (`crates/keysmith-core`)**:
  - **Offline Local Vaults (`.keysmith`)**: Standalone AEAD encrypted vault format (`Argon2id` + `XChaCha20-Poly1305` + optional Key File) completely isolated from cloud accounts, featuring multi-vault switching, OS `.keysmith` double-click file association, automatic cloud-drive sync (iCloud / Dropbox / OneDrive / Syncthing) with conflict-copy detection & entry-level merge, encrypted snapshots, and read-only protection for newer minor format versions.
  - **Vaultwarden / Bitwarden Cloud Sync**: Full protocol compatibility (`Argon2id` / `PBKDF2-SHA256` + `HKDF` + `AES-256-CBC-HMAC` `EncString Type 2` authenticate-then-decrypt), encrypted SQLite at-rest storage, automatic `401` token refresh, and SignalR real-time sync.
  - Minimal in-memory secret exposure (`zeroize`), offloaded crypto via `spawn_blocking`, and **OS-Level Security Integration**: auto-lock on sleep/lid-close/screen-lock, concealed/transient `NSPasteboard` clipboard protection with auto-clear countdown on macOS, screen-capture protection toggle, Touch ID / biometric unlock with configurable master-password reprompt intervals.
- **Native Desktop App (`apps/desktop`)**:
  - Translucent sidebar vibrancy, system tray bar persistence, **Quick Access** global overlay (`⌘⇧Space`), and **Large Type** floating window cleared instantly on lock.
  - Real-time **SignalR WebSocket** sync (`/notifications/hub`) and Organization / Collection support.
  - **19 Item Templates** (Login, Password, Secure Note, Credit Card, Identity, API Credential, Database, Server, SSH Key, Software License, Passkey, Bank Account, Crypto Wallet, Wi-Fi Router, Passport, Driver License, Membership, Medical Record, Document), archiving, duplicating, and multi-select batch actions.
  - Built-in **Password / Passphrase / PIN / Username Generator** with encrypted history, **Vaultwarden Send** (encrypted text & file links), one-click **Ed25519 SSH key generation**, **TOTP QR** clipboard/image scanner, encrypted attachments, private favicon cache, Watchtower audit (+ HIBP k-anonymity check), multi-vault / multi-account switching, **KeePass (`.kdbx`)** password/key-file unlock with entry-level preview & selective import plus folder-filtered `.kdbx` export, and `.1pux` / Bitwarden JSON & CSV / Chrome & Safari CSV import/export.
- **Browser Extension (`apps/browser-extension`)**:
  - Chrome / Edge / Arc / Brave / Vivaldi / Firefox Manifest V3 extension (unified release versioning with Keysmith Desktop) supporting inline autofill, TOTP clipboard copy, save/update password banner, **WebAuthn Passkey** capture & assertion (`navigator.credentials.create/get`), item detail drill-down, Chrome default password manager takeover (`chrome.privacy`), and never-prompt site exclusions across both **Local Vaults** and **Vaultwarden Cloud** accounts.
  - Zero-CLI auto-configuration: Keysmith writes Native Messaging host manifests automatically on launch and unpacks the extension to the OS application data directory.
- **Multilingual UI (Default: English)**:
  - Full live-switchable localization across both Desktop (UI + native menus) and Browser Extension: **English (default)**, **简体中文**, **繁體中文**, **日本語**, **한국어**, **Deutsch**, **Français**, and **Español** (+ System Default detection).

---

## Installation

### Windows (Windows 10 / 11 x64)

Download `Keysmith_0.2.0-alpha.10_x64-setup.exe` (NSIS) — or `.msi` on stable releases — from [GitHub Releases](https://github.com/chrisyer/Keysmith/releases/tag/v0.2.0-alpha.10) and run the installer.

On launch, Keysmith extracts the browser extension to `%APPDATA%\dev.keysmith.desktop\browser-extension` and automatically registers Native Messaging for Chrome, Edge, Brave, Chromium, and Vivaldi.

### Linux (x64 · Debian/Ubuntu, Fedora/RHEL, AppImage)

Download `.deb` (Debian/Ubuntu), `.rpm` (Fedora/RHEL/openSUSE), or `.AppImage` packages from [GitHub Releases](https://github.com/chrisyer/Keysmith/releases/tag/v0.2.0-alpha.10), or install via the one-line script below:

- **Secret Service + Polkit**: Stores unlock keys via Freedesktop Secret Service (`gnome-keyring` / `kwallet`) and verifies presence with Polkit (`dev.keysmith.desktop.unlock`, bundled in `/usr/share/polkit-1/actions/` for `.deb`/`.rpm`).
- **Wayland & X11**: Supports clipboard auto-clear (`arboard` + `wl-copy`/`xclip`), screen lock & sleep auto-lock (`logind` + Freedesktop/GNOME/Cinnamon `ScreenSaver`), XDG Autostart (`~/.config/autostart/keysmith.desktop`), Auto-Type (`wtype`/`ydotool`/`xdotool`), TOTP QR screen scanning (`grim`/`import`/`spectacle`/`gnome-screenshot`/`scrot`), and automatic Chromium Native Messaging configuration under `$XDG_CONFIG_HOME` (`~/.config`).
- **System build dependencies (building from source on Debian/Ubuntu):**
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf libdbus-1-dev libssl-dev pkg-config
  ```

### macOS (macOS 13+ Apple Silicon & Intel)

#### Option 1: One-Line Installer (Verified via `SHA256SUMS.txt`)

```bash
# Install v0.2.0-alpha.10 preview (Local Vault + KeePass .kdbx support)
curl -fsSL https://raw.githubusercontent.com/chrisyer/Keysmith/v0.2.0-alpha.10/install.sh | KEYSMITH_VERSION=0.2.0-alpha.10 sh

# Or omit KEYSMITH_VERSION to install the latest stable release (v0.1.8)
curl -fsSL https://raw.githubusercontent.com/chrisyer/Keysmith/main/install.sh | sh
```

> Inspect scripts before piping to `sh`. [`install.sh`](./install.sh) supports macOS (DMG → `/Applications`) and Linux (`AppImage` → `~/.local/bin/keysmith`), strictly requires a matching `SHA256SUMS.txt` checksum, and leaves macOS Gatekeeper approval under your control without automatic `xattr -cr`. (`KEYSMITH_VERSION=0.2.0-alpha.10` is needed for prereleases since GitHub `/releases/latest` points to the latest stable release.)

#### Option 2: Homebrew Cask (`v0.2.0-alpha.10`)

```bash
brew tap chrisyer/keysmith https://github.com/chrisyer/Keysmith.git
brew install --cask chrisyer/keysmith/keysmith

# Or track the explicit prerelease cask channel:
# brew install --cask chrisyer/keysmith/keysmith@alpha
```

To upgrade later, run `brew update && brew upgrade --cask chrisyer/keysmith/keysmith` (the `chrisyer/keysmith/` prefix is required to avoid colliding with Homebrew's unrelated official `keysmith` cask; `keysmith@alpha` also tracks prereleases explicitly).

#### Option 3: Manual `.dmg` Download

Download the matching architecture (`aarch64` or `x64`) `.dmg` from [GitHub Releases](https://github.com/chrisyer/Keysmith/releases) and drag `Keysmith.app` into `/Applications`. Because builds are ad-hoc signed without paid Apple Developer notarization, if macOS blocks first launch, allow it via **System Settings → Privacy & Security → Open Anyway** or run:

```bash
xattr -dr com.apple.quarantine /Applications/Keysmith.app
```

#### Desktop Security Options

- Toggle **Screen capture protection** (`screen_capture_protected`) in Settings to prevent external screenshots/screen recordings from capturing main or floating vault windows.
- TOTP QR screen captures write only to isolated `0700` `tmp-qr/` storage and are zero-wiped immediately after decode.

---

## Browser Extension

Keysmith uses a fixed Extension ID (`ianpdijhflnmmhbmjdhiombdghhpfkmg`) and auto-configures Native Messaging whenever the desktop app starts.

1. Launch **Keysmith** desktop and unlock your vault.
2. Open `chrome://extensions` (or `edge://extensions`, `arc://extensions`, `brave://extensions`) and enable **Developer mode**.
3. Open **Settings → Browser Extension** inside Keysmith and click **Open Extension Folder**, then click **Load unpacked** in Chrome and select that folder.
4. Click the Keysmith toolbar icon to autofill logins, cards, identities, TOTP codes, and Passkeys.

---

## CLI & SSH Agent

```bash
# Inspect status, search vault items, or generate secrets
ks status
ks list
ks generate --length 20

# Get an item (sensitive fields redacted by default; pass --reveal to print plaintext)
ks get "GitHub" --reveal

# Inject secrets into subprocess env cleanly (prefer --env-file over CLI argv ks://)
ks run --env-file .env.ks -- npm run deploy

# Start the in-memory OpenSSH Ed25519 signing agent (enable SSH Agent in Settings first; socket lives under ~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock)
ks ssh-agent

# Optional manual Native Messaging setup for custom unpacked extension IDs
ks install-nmh --chrome <EXTENSION_ID>
```

---

## Building from Source

```bash
# Run full Rust workspace tests (keysmith-core + keysmith-cli + keysmith-desktop)
cargo test --workspace

# Typecheck and build the desktop frontend
npm --prefix apps/desktop ci
npm --prefix apps/desktop run typecheck && npm --prefix apps/desktop run build

# Build release CLI binaries (target/release/ks & target/release/keysmith-ssh-agent)
cargo build --release -p keysmith-cli

# Bundle desktop application
npx --prefix apps/desktop tauri build --bundles app
```

---

## Project Structure

```text
Keysmith/
├── assets/                             # App & menu bar icons
├── crates/
│   ├── keysmith-core/                  # Zero-knowledge crypto, .keysmith local vault, .kdbx, Vaultwarden REST/SignalR, SQLite, SSH, QR
│   └── keysmith-cli/                   # ks CLI, keysmith-ssh-agent, and Native Messaging Host
└── apps/
    ├── desktop/                        # React 19 + Vite frontend & Tauri v2 native shell
    └── browser-extension/              # Chrome Manifest V3 autofill & WebAuthn Passkey extension
```

---

## License

Keysmith is licensed under the [Mozilla Public License 2.0](./LICENSE) (`MPL-2.0`).
