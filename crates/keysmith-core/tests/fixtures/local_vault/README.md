# Keysmith Local Vault v1 (`KSL1` / `KSJ1`) Deterministic Test Vectors

These files are deterministic v1 test vectors generated for backward-compatibility verification of `keysmith.local.v1`:

1. **`v1_password_only.keysmith`** (`KSL1`, v1.0, gzip)
   - `VaultId`: `7f3c2d8a4e114b908c5f22a1b4c8d9e0`
   - Master password (NFC): `correct-horse-battery-staple-café` (`\u{00e9}`, also unlocks with NFD `cafe\u{0301}`)
   - Key file: none (`Flags = 0`)
   - KDF: Argon2id (`I = 1, M = 16 MiB, P = 1, V = 19, salt = 0x11 * 32`)
   - Seeds: `MasterSeed = 0x22 * 32`, `EncryptionIV = 0x33 * 16`
   - Contains 1 item (`item-vector-01`) and 1 attachment (`att-vector-01`, payload `deterministic-attachment-payload-v1`)

2. **`v1_with_keyfile.keysmith`** + **`v1_keyfile.xml`** (`KSL1`, v1.0, gzip)
   - `VaultId`: `0102030405060708090a0b0c0d0e0f10`
   - Master password: `keyfile-protected-vault-password`
   - Key file: `v1_keyfile.xml` (KeePass XML v2.0, `F = 0x55 * 32`, `Flags = 1`)
   - KDF: Argon2id (`I = 1, M = 16 MiB, P = 1, V = 19, salt = 0x11 * 32`)
   - Seeds: `MasterSeed = 0x44 * 32`, `EncryptionIV = 0x66 * 16`

3. **`v1_journal.ksj`** (`KSJ1`, v1.0, gzip)
   - `VaultId`: `7f3c2d8a4e114b908c5f22a1b4c8d9e0`
   - Master password (NFC): `correct-horse-battery-staple-café`
   - KDF: Argon2id (`I = 1, M = 16 MiB, P = 1, V = 19, salt = 0x11 * 32`)
   - Seeds: `MasterSeed = 0x77 * 32`, `EncryptionIV = 0x88 * 16`
   - Contains 1 `upsert_item` operation (`item-journal-01`)
