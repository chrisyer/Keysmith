# Changelog

All notable changes to Keysmith will be documented in this file.

## [0.2.1] - 2026-12-04

### Bug Fixes
- **Bitwarden iOS Passkey Authentication (`Ctap2(Vendor(VendorError(240)))`)**: Encode Passkey `userHandle` using strict unpadded Base64URL (`A-Za-z0-9-_`) instead of standard Base64 (`+`, `/`, `=`) when creating credentials, preventing `NotB64UrlEncodedError` in Bitwarden's Rust FIDO2 SDK (`bitwarden-fido`).
- **Bitwarden FIDO2 `credentialId` & `keyValue` Compatibility**: Normalize FIDO2 `credentialId` (16-byte hyphenated UUID or `b64.<unpadded-base64url>`) and PKCS#8 `keyValue` (unpadded Base64URL) when writing Vaultwarden/Bitwarden ciphers and importing Passkeys from KeePass (`.kdbx`).
- **Per-Cipher Encryption Key (`cipher.key`) Support**: Properly unwrap and reuse Bitwarden per-cipher symmetric keys across cipher decryption, native item updates, envelope re-encoding, SSH key verification, and remote attachment downloads so Bitwarden-created items remain readable and consistently encrypted.

### Improvements
- **Automatic Vaultwarden FIDO2 Self-Healing on Sync**: Detect and idempotently repair existing Vaultwarden Login ciphers with legacy standard-Base64 `userHandle`, unprefixed `credentialId`, non-Base64URL `keyValue`, or encrypted `creationDate` during cloud sync, restoring Bitwarden iOS Passkey compatibility automatically after syncing once.
- **Release Notes Automation**: Generate GitHub Release notes and in-app updater notes (`latest.json`) from `CHANGELOG.md` (with git commit changelog fallback) instead of static installation instructions.
