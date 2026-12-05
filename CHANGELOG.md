# Changelog

All notable changes to Keysmith will be documented in this file.

## [0.2.3] - 2026-12-04

### Bug Fixes
- **Windows Post-Reboot Startup Failure (NTFS ACL Inheritance)**: Preserve Object/Container inheritance flags (`OICI`) when hardening `%APPDATA%\dev.keysmith.desktop` and its subdirectories on Windows (`D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)`), preventing `SetNamedSecurityInfoW` from stripping child ACEs on `keysmith.db` and other data files.
- **Automatic Self-Healing of Existing Windows Data Permissions**: Repair and re-harden `%APPDATA%\dev.keysmith.desktop`, its subdirectories (`logs`, `biometric`, `nmh`, `browser-extension`), and core database/log/token files automatically at startup before opening SQLite, recovering existing Windows installations broken by prior releases without manual `icacls` commands.
- **Windows Startup Error Diagnostics**: Capture `.setup()` initialization failures and early startup panics into `%APPDATA%\dev.keysmith.desktop\startup-error.log` and show a native Windows error dialog (`MessageBoxW`) instead of exiting silently.
- **SQLite Busy Timeout**: Set a 5-second `busy_timeout` on `Storage::open` to tolerate transient database locks during app restarts or background sync.

### Improvements
- **Windows Single-Instance Foreground Wakeup**: Guard desktop launches on Windows with a per-session named mutex (`Local\dev.keysmith.desktop.single-instance`) and forward second-instance launches (including `.keysmith` file arguments) over the authenticated Named Pipe IPC to wake the existing window instead of spawning conflicting processes.

## [0.2.2] - 2026-12-04

### Features
- **Toggleable Sanitized Debug Logging**: Added an opt-in debug log switch (off by default, with `KEYSMITH_DEBUG` environment variable override) in Desktop Settings (**Sync & Account**) with status metadata, collapsible log tail preview, refresh, copy, open log folder, and clear controls. Logs record metadata only to a rotating file (`keysmith-debug.log`, 2 MiB max, up to 2 backups, `0700`/`0600` Unix permissions) and strictly redact authorization headers, tokens, userinfo, and sensitive URL query parameters.

### Bug Fixes
- **Expanded Network Error Diagnostics**: Surface the full sanitized `reqwest` error source chain in `CoreError::Network` instead of opaque `"error decoding response body"` errors, making reverse-proxy, TLS, or truncated-stream issues immediately diagnosable.
- **Sync Body Decode Retry & Compression Fallback**: Enable HTTP response decompression (`gzip`, `brotli`, `deflate`) and explicit connect/read/request/keep-alive timeouts on `VaultwardenClient`, and automatically retry `GET /api/sync` once with `Accept-Encoding: identity` when a non-timeout body decode error occurs.
- **Automatic Recovery from Stuck `Offline` / `Error` Sync State**: Ensure background sync checks (`check_and_sync_if_changed`) retry syncing when the client is in `Offline` or `Error` state even if the server `revision-date` has not changed, and emit updated `sync-status` events so transient warning banners clear automatically after recovery.

## [0.2.1] - 2026-12-04

### Bug Fixes
- **Bitwarden iOS Passkey Authentication (`Ctap2(Vendor(VendorError(240)))`)**: Encode Passkey `userHandle` using strict unpadded Base64URL (`A-Za-z0-9-_`) instead of standard Base64 (`+`, `/`, `=`) when creating credentials, preventing `NotB64UrlEncodedError` in Bitwarden's Rust FIDO2 SDK (`bitwarden-fido`).
- **Bitwarden FIDO2 `credentialId` & `keyValue` Compatibility**: Normalize FIDO2 `credentialId` (16-byte hyphenated UUID or `b64.<unpadded-base64url>`) and PKCS#8 `keyValue` (unpadded Base64URL) when writing Vaultwarden/Bitwarden ciphers and importing Passkeys from KeePass (`.kdbx`).
- **Per-Cipher Encryption Key (`cipher.key`) Support**: Properly unwrap and reuse Bitwarden per-cipher symmetric keys across cipher decryption, native item updates, envelope re-encoding, SSH key verification, and remote attachment downloads so Bitwarden-created items remain readable and consistently encrypted.

### Improvements
- **Automatic Vaultwarden FIDO2 Self-Healing on Sync**: Detect and idempotently repair existing Vaultwarden Login ciphers with legacy standard-Base64 `userHandle`, unprefixed `credentialId`, non-Base64URL `keyValue`, or encrypted `creationDate` during cloud sync, restoring Bitwarden iOS Passkey compatibility automatically after syncing once.
- **Release Notes Automation**: Generate GitHub Release notes and in-app updater notes (`latest.json`) from `CHANGELOG.md` (with git commit changelog fallback) instead of static installation instructions.
