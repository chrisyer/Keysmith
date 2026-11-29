use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::domain::{LocalVaultErrorCode, LocalVaultKdfInfo};
use crate::error::CoreError;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Argon2id KDF `$UUID` (`ef858c72-7a2f-4d6d-9e3b-1a470c5b8290`).
pub const ARGON2ID_UUID: [u8; 16] = [
    0xef, 0x85, 0x8c, 0x72, 0x7a, 0x2f, 0x4d, 0x6d, 0x9e, 0x3b, 0x1a, 0x47, 0x0c, 0x5b, 0x82, 0x90,
];

pub const DEFAULT_KDF_ITERATIONS: u32 = 3;
pub const DEFAULT_KDF_MEMORY_MIB: u32 = 64;
pub const DEFAULT_KDF_PARALLELISM: u32 = 4;
pub const ARGON2_VERSION_19: u32 = 19;

pub const MIN_SALT_LEN: usize = 16;
pub const MAX_SALT_LEN: usize = 64;
pub const DEFAULT_SALT_LEN: usize = 32;

pub const MIN_KDF_ITERATIONS: u32 = 1;
pub const MAX_KDF_ITERATIONS: u32 = 32;
pub const MIN_KDF_MEMORY_MIB: u32 = 16;
pub const MAX_KDF_MEMORY_MIB: u32 = 1024;
pub const MIN_KDF_PARALLELISM: u32 = 1;
pub const MAX_KDF_PARALLELISM: u32 = 16;

/// Maximum total decompressed inner payload size (256 MiB) per §5.6 & §6.6.
pub const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

pub const HKDF_INFO_ENC: &[u8] = b"keysmith.local.v1.enc";
pub const HKDF_INFO_HEADER_MAC: &[u8] = b"keysmith.local.v1.header-mac";
pub const HKDF_INFO_BLOCK_MAC: &[u8] = b"keysmith.local.v1.block-mac";

const KDF_DICT_VERSION: u16 = 1;
const KDF_VAL_END: u8 = 0x00;
const KDF_VAL_UINT32: u8 = 0x04;
const KDF_VAL_UINT64: u8 = 0x08;
const KDF_VAL_BYTES: u8 = 0x42;

const MAX_KDF_DICT_BYTES: usize = 16 * 1024;
/// Upper bound buffered in memory when probing a key file for raw 32B / XML / 64-hex formats.
const KEY_FILE_PROBE_LIMIT: usize = 256 * 1024;

/// Formats a `CoreError` with a stable `LocalVaultErrorCode` prefix for cross-boundary handling.
pub fn local_vault_error(code: LocalVaultErrorCode, detail: impl std::fmt::Display) -> CoreError {
    let msg = format!("{}: {detail}", code.as_str());
    match code {
        LocalVaultErrorCode::KdbxDetected
        | LocalVaultErrorCode::UnsupportedMajorVersion
        | LocalVaultErrorCode::KdfLimitsExceeded
        | LocalVaultErrorCode::KeyFileRequired => CoreError::Validation(msg),
        LocalVaultErrorCode::InvalidCredentialsOrCorrupted
        | LocalVaultErrorCode::VaultIdMismatch => CoreError::Crypto(msg),
    }
}

/// Extracts a `LocalVaultErrorCode` prefix from a `CoreError` message if present.
pub fn extract_local_vault_error_code(err: &CoreError) -> Option<LocalVaultErrorCode> {
    let raw = match err {
        CoreError::Validation(m) | CoreError::Crypto(m) => m.as_str(),
        _ => return None,
    };
    let prefix = raw.split(':').next()?.trim();
    match prefix {
        "KdbxDetected" => Some(LocalVaultErrorCode::KdbxDetected),
        "UnsupportedMajorVersion" => Some(LocalVaultErrorCode::UnsupportedMajorVersion),
        "KdfLimitsExceeded" => Some(LocalVaultErrorCode::KdfLimitsExceeded),
        "KeyFileRequired" => Some(LocalVaultErrorCode::KeyFileRequired),
        "InvalidCredentialsOrCorrupted" => Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted),
        "VaultIdMismatch" => Some(LocalVaultErrorCode::VaultIdMismatch),
        _ => None,
    }
}

/// 32-byte transformed master key `Km` derived from Argon2id over the composite key.
/// Intentionally does NOT implement `Debug` or `Serialize`.
#[derive(Clone)]
pub struct LocalTransformedKey(Zeroizing<[u8; 32]>);

impl LocalTransformedKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != 32 {
            return Err(CoreError::Crypto(format!(
                "LocalTransformedKey 长度必须为 32 字节，实际为 {}",
                bytes.len()
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Three 32-byte working keys expanded via HKDF-SHA512 from `(MasterSeed, Km)`.
/// Intentionally does NOT implement `Debug` or `Serialize`.
pub struct LocalWorkingKeys {
    k_enc: Zeroizing<[u8; 32]>,
    k_header: Zeroizing<[u8; 32]>,
    k_block: Zeroizing<[u8; 32]>,
}

impl LocalWorkingKeys {
    pub fn k_enc(&self) -> &[u8; 32] {
        &self.k_enc
    }

    pub fn k_header(&self) -> &[u8; 32] {
        &self.k_header
    }

    pub fn k_block(&self) -> &[u8; 32] {
        &self.k_block
    }
}

/// Argon2id KDF parameters stored in the `0x05 KdfParams` outer header TLV dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalKdfParams {
    pub algorithm_uuid: [u8; 16],
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub memory_mib: u32,
    pub parallelism: u32,
    pub version: u32,
}

impl LocalKdfParams {
    /// Creates Argon2id KDF parameters with a fresh random 32-byte salt and validates bounds.
    pub fn new_random(
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    ) -> Result<Self, CoreError> {
        let mut salt = vec![0u8; DEFAULT_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let params = Self {
            algorithm_uuid: ARGON2ID_UUID,
            salt,
            iterations,
            memory_mib,
            parallelism,
            version: ARGON2_VERSION_19,
        };
        params.validate()?;
        Ok(params)
    }

    /// Creates default Argon2id KDF parameters (`I=3, M=64 MiB, P=4, V=19`) with fresh 32-byte salt.
    pub fn default_random() -> Self {
        let mut salt = vec![0u8; DEFAULT_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self {
            algorithm_uuid: ARGON2ID_UUID,
            salt,
            iterations: DEFAULT_KDF_ITERATIONS,
            memory_mib: DEFAULT_KDF_MEMORY_MIB,
            parallelism: DEFAULT_KDF_PARALLELISM,
            version: ARGON2_VERSION_19,
        }
    }

    /// Validates all §5.4 KDF parameter bounds before running Argon2id.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.algorithm_uuid != ARGON2ID_UUID {
            return Err(local_vault_error(
                LocalVaultErrorCode::KdfLimitsExceeded,
                "unsupported KDF algorithm UUID",
            ));
        }
        if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&self.salt.len()) {
            return Err(local_vault_error(
                LocalVaultErrorCode::KdfLimitsExceeded,
                format!("KDF salt length {} out of bounds (16..=64)", self.salt.len()),
            ));
        }
        if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&self.iterations) {
            return Err(local_vault_error(
                LocalVaultErrorCode::KdfLimitsExceeded,
                format!(
                    "KDF iterations {} out of bounds (1..=32)",
                    self.iterations
                ),
            ));
        }
        if !(MIN_KDF_MEMORY_MIB..=MAX_KDF_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(local_vault_error(
                LocalVaultErrorCode::KdfLimitsExceeded,
                format!(
                    "KDF memory {} MiB out of bounds (16..=1024)",
                    self.memory_mib
                ),
            ));
        }
        if !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&self.parallelism) {
            return Err(local_vault_error(
                LocalVaultErrorCode::KdfLimitsExceeded,
                format!(
                    "KDF parallelism {} out of bounds (1..=16)",
                    self.parallelism
                ),
            ));
        }
        if self.version != ARGON2_VERSION_19 {
            return Err(local_vault_error(
                LocalVaultErrorCode::KdfLimitsExceeded,
                format!("unsupported Argon2 version {} (expected 19)", self.version),
            ));
        }
        Ok(())
    }

    pub fn within_limits(&self) -> bool {
        self.validate().is_ok()
    }

    pub fn to_kdf_info(&self) -> LocalVaultKdfInfo {
        LocalVaultKdfInfo {
            algorithm: "argon2id".to_string(),
            iterations: self.iterations,
            memory_mib: self.memory_mib,
            parallelism: self.parallelism,
            within_limits: self.within_limits(),
        }
    }

    /// Encodes the KDF dictionary per §5.4 binary layout.
    pub fn encode_dict(&self) -> Result<Vec<u8>, CoreError> {
        self.validate()?;
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&KDF_DICT_VERSION.to_le_bytes());
        write_dict_entry(&mut out, KDF_VAL_BYTES, "$UUID", &self.algorithm_uuid);
        write_dict_entry(&mut out, KDF_VAL_BYTES, "S", &self.salt);
        write_dict_entry(&mut out, KDF_VAL_UINT32, "I", &self.iterations.to_le_bytes());
        write_dict_entry(&mut out, KDF_VAL_UINT32, "M", &self.memory_mib.to_le_bytes());
        write_dict_entry(&mut out, KDF_VAL_UINT32, "P", &self.parallelism.to_le_bytes());
        write_dict_entry(&mut out, KDF_VAL_UINT32, "V", &self.version.to_le_bytes());
        out.push(KDF_VAL_END);
        Ok(out)
    }

    /// Decodes the §5.4 KDF dictionary. Out-of-range numeric values are still returned so
    /// `inspect_header` can report `within_limits = false`; malformed structure or unknown
    /// `$UUID` is rejected immediately.
    pub fn decode_dict(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < 3 || bytes.len() > MAX_KDF_DICT_BYTES {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid KDF dictionary length",
            ));
        }
        let dict_version = u16::from_le_bytes([bytes[0], bytes[1]]);
        if dict_version != KDF_DICT_VERSION {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("unsupported KDF dictionary version {dict_version}"),
            ));
        }

        let mut pos = 2usize;
        let mut seen = HashSet::new();
        let mut algorithm_uuid: Option<[u8; 16]> = None;
        let mut salt: Option<Vec<u8>> = None;
        let mut iterations: Option<u32> = None;
        let mut memory_mib: Option<u32> = None;
        let mut parallelism: Option<u32> = None;
        let mut version: Option<u32> = None;
        let mut ended = false;

        while pos < bytes.len() {
            let val_type = bytes[pos];
            pos += 1;
            if val_type == KDF_VAL_END {
                ended = true;
                break;
            }
            if !matches!(val_type, KDF_VAL_UINT32 | KDF_VAL_UINT64 | KDF_VAL_BYTES) {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    format!("unknown KDF dictionary value type 0x{val_type:02x}"),
                ));
            }
            let name_len = read_u32_le(bytes, &mut pos)? as usize;
            if pos.checked_add(name_len).map_or(true, |end| end > bytes.len()) {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "truncated KDF entry name",
                ));
            }
            let name = std::str::from_utf8(&bytes[pos..pos + name_len]).map_err(|_| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "non-UTF8 KDF entry name",
                )
            })?;
            pos += name_len;

            if !seen.insert(name.to_string()) {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    format!("duplicate KDF entry '{name}'"),
                ));
            }

            let val_len = read_u32_le(bytes, &mut pos)? as usize;
            if pos.checked_add(val_len).map_or(true, |end| end > bytes.len()) {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "truncated KDF entry value",
                ));
            }
            let val = &bytes[pos..pos + val_len];
            pos += val_len;

            match name {
                "$UUID" => {
                    if val_type != KDF_VAL_BYTES || val.len() != 16 {
                        return Err(local_vault_error(
                            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                            "invalid KDF $UUID field",
                        ));
                    }
                    let mut uuid = [0u8; 16];
                    uuid.copy_from_slice(val);
                    if uuid != ARGON2ID_UUID {
                        return Err(local_vault_error(
                            LocalVaultErrorCode::KdfLimitsExceeded,
                            "unsupported KDF algorithm UUID",
                        ));
                    }
                    algorithm_uuid = Some(uuid);
                }
                "S" => {
                    if val_type != KDF_VAL_BYTES {
                        return Err(local_vault_error(
                            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                            "invalid KDF salt field type",
                        ));
                    }
                    salt = Some(val.to_vec());
                }
                "I" => iterations = Some(parse_kdf_u32(val_type, val, "I")?),
                "M" => memory_mib = Some(parse_kdf_u32(val_type, val, "M")?),
                "P" => parallelism = Some(parse_kdf_u32(val_type, val, "P")?),
                "V" => version = Some(parse_kdf_u32(val_type, val, "V")?),
                other => {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        format!("unknown KDF dictionary key '{other}'"),
                    ));
                }
            }
        }

        if !ended || pos != bytes.len() {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "malformed KDF dictionary terminator",
            ));
        }

        Ok(Self {
            algorithm_uuid: algorithm_uuid.ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "missing KDF $UUID",
                )
            })?,
            salt: salt.ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "missing KDF salt S",
                )
            })?,
            iterations: iterations.ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "missing KDF iterations I",
                )
            })?,
            memory_mib: memory_mib.ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "missing KDF memory M",
                )
            })?,
            parallelism: parallelism.ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "missing KDF parallelism P",
                )
            })?,
            version: version.ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "missing KDF version V",
                )
            })?,
        })
    }
}

fn write_dict_entry(out: &mut Vec<u8>, val_type: u8, name: &str, value: &[u8]) {
    out.push(val_type);
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Result<u32, CoreError> {
    if pos.checked_add(4).map_or(true, |end| end > bytes.len()) {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "truncated u32 in KDF dictionary",
        ));
    }
    let val = u32::from_le_bytes([
        bytes[*pos],
        bytes[*pos + 1],
        bytes[*pos + 2],
        bytes[*pos + 3],
    ]);
    *pos += 4;
    Ok(val)
}

fn parse_kdf_u32(val_type: u8, val: &[u8], key: &str) -> Result<u32, CoreError> {
    match (val_type, val.len()) {
        (KDF_VAL_UINT32, 4) => Ok(u32::from_le_bytes([val[0], val[1], val[2], val[3]])),
        (KDF_VAL_UINT64, 8) => {
            let v = u64::from_le_bytes([
                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
            ]);
            Ok(u32::try_from(v).unwrap_or(u32::MAX))
        }
        _ => Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            format!("invalid KDF field '{key}' encoding"),
        )),
    }
}

/// Normalizes `master_password` using Unicode NFC without trimming or case folding (§5.2).
pub fn normalize_master_password_nfc(master_password: &str) -> Zeroizing<String> {
    Zeroizing::new(master_password.nfc().collect())
}

/// Computes `Kp = SHA-256(UTF-8(NFC(master_password)))`.
pub fn hash_master_password(master_password: &str) -> Zeroizing<[u8; 32]> {
    let normalized = normalize_master_password_nfc(master_password);
    let digest = Sha256::digest(normalized.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// Computes composite key `C = SHA-256(Kp)` or `C = SHA-256(Kp || F)` without mixing email (§5.2).
pub fn derive_composite_key(
    master_password: &str,
    key_file: Option<&[u8; 32]>,
) -> Zeroizing<[u8; 32]> {
    let kp = hash_master_password(master_password);
    let mut hasher = Sha256::new();
    hasher.update(&*kp);
    if let Some(f) = key_file {
        hasher.update(f);
    }
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// Parses a key file in bounded streaming mode strictly following §5.3 match order:
/// 1. Exactly 32 raw bytes -> `F`
/// 2. KeePass XML v1.0 (Base64 -> 32B) or v2.0 (64-hex + `SHA-256(F)[..4] == Hash`)
/// 3. Whitespace-stripped 64 hex chars -> `F`
/// 4. Fallback `SHA-256(all bytes)` (streamed without loading large files into memory)
pub fn parse_key_file_reader<R: Read>(mut reader: R) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut hasher = Sha256::new();
    let mut probe = Zeroizing::new(Vec::<u8>::new());
    let mut buf = Zeroizing::new([0u8; 8192]);
    let mut exceeded_probe = false;

    loop {
        let n = reader
            .read(&mut *buf)
            .map_err(|e| CoreError::Storage(format!("读取密钥文件失败: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if !exceeded_probe {
            if probe.len() + n <= KEY_FILE_PROBE_LIMIT {
                probe.extend_from_slice(&buf[..n]);
            } else {
                exceeded_probe = true;
                probe.clear();
            }
        }
    }

    if exceeded_probe {
        let digest = hasher.finalize();
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&digest);
        return Ok(out);
    }

    // Rule 1: Exactly 32 bytes -> raw key
    if probe.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&probe);
        return Ok(out);
    }

    // Rule 2 & 3: UTF-8 text formats (KeePass XML v1.0/v2.0, or 64-char hex)
    if let Ok(text) = std::str::from_utf8(&probe) {
        if looks_like_keepass_xml(text) {
            return parse_keepass_xml_key_file(text);
        }
        if let Some(hex_key) = try_parse_64_hex_stripped(text) {
            return Ok(hex_key);
        }
    }

    // Rule 4: Arbitrary file -> SHA-256 of all bytes
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

pub fn parse_key_file_bytes(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    parse_key_file_reader(bytes)
}

pub fn parse_key_file_path(path: &Path) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let file = File::open(path)
        .map_err(|e| CoreError::Storage(format!("打开密钥文件失败 ({}): {e}", path.display())))?;
    parse_key_file_reader(file)
}

/// Generates a KeePass XML v2.0 key file (`Hash` attribute + 64-char hex) and returns `(xml, F)`.
pub fn generate_keepass_xml_v2_key_file() -> (Zeroizing<String>, Zeroizing<[u8; 32]>) {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    let key_hash = Sha256::digest(&*key);
    let hash_attr = encode_hex_upper(&key_hash[..4]);
    let hex_body = encode_hex_upper(&*key);
    let mut formatted = Zeroizing::new(String::with_capacity(96));
    for (idx, chunk) in hex_body.as_bytes().chunks(8).enumerate() {
        if idx > 0 {
            formatted.push(if idx == 4 { '\n' } else { ' ' });
        }
        if idx == 0 || idx == 4 {
            formatted.push_str("\t\t\t");
        }
        formatted.push_str(std::str::from_utf8(chunk).expect("hex is ASCII"));
    }
    let xml = Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n\t<Key>\n\t\t<Data Hash=\"{hash_attr}\">\n{formatted}\n\t\t</Data>\n\t</Key>\n</KeyFile>\n",
        formatted = &*formatted
    ));
    (xml, key)
}

fn looks_like_keepass_xml(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    trimmed.contains("<KeyFile") && trimmed.contains("<Key") && trimmed.contains("<Data")
}

fn parse_keepass_xml_key_file(text: &str) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let version = extract_xml_tag_text(text, "Version");
    let (data_attrs, data_inner) = extract_xml_data_element(text).ok_or_else(|| {
        local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "malformed KeePass XML key file: missing <Data> element",
        )
    })?;

    let hash_attr = extract_xml_attr(data_attrs, "Hash");
    let is_v2 = hash_attr.is_some()
        || version
            .as_deref()
            .is_some_and(|v| v.trim().starts_with("2."));

    if is_v2 {
        let expected_hash_hex = hash_attr.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "KeePass XML v2.0 key file missing Hash attribute",
            )
        })?;
        let expected_hash = decode_hex_bytes(expected_hash_hex.trim()).ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid Hash attribute hex in KeePass XML v2.0 key file",
            )
        })?;
        if expected_hash.len() != 4 {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid Hash attribute length in KeePass XML v2.0 key file",
            ));
        }

        let key = try_parse_64_hex_stripped(data_inner).ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid 64-char hex data in KeePass XML v2.0 key file",
            )
        })?;
        let actual_hash = Sha256::digest(&*key);
        if actual_hash[..4].ct_eq(&expected_hash).unwrap_u8() != 1 {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "KeePass XML v2.0 key file Hash verification failed",
            ));
        }
        Ok(key)
    } else {
        // KeePass XML v1.0: Base64-encoded 32 bytes inside <Data>
        let b64_clean: Zeroizing<String> = Zeroizing::new(
            data_inner
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect(),
        );
        let decoded = Zeroizing::new(B64.decode(b64_clean.as_bytes()).map_err(|_| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid Base64 in KeePass XML v1.0 key file",
            )
        })?);
        if decoded.len() != 32 {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!(
                    "KeePass XML v1.0 key file must decode to 32 bytes, got {}",
                    decoded.len()
                ),
            ));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&decoded);
        Ok(out)
    }
}

fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

fn extract_xml_data_element(xml: &str) -> Option<(&str, &str)> {
    let key_start = xml.find("<Key>")?;
    let after_key = &xml[key_start + "<Key>".len()..];
    let key_end = after_key.find("</Key>")?;
    let key_block = &after_key[..key_end];

    let data_pos = key_block.find("<Data")?;
    let after_data_tag = &key_block[data_pos + "<Data".len()..];
    // Require whitespace or '>' right after `<Data`
    let first_char = after_data_tag.chars().next()?;
    if !first_char.is_ascii_whitespace() && first_char != '>' {
        return None;
    }
    let gt_pos = after_data_tag.find('>')?;
    let attrs = &after_data_tag[..gt_pos];
    let body_start = &after_data_tag[gt_pos + 1..];
    let end_pos = body_start.find("</Data>")?;
    Some((attrs, &body_start[..end_pos]))
}

fn extract_xml_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attrs.trim();
    while !rest.is_empty() {
        let eq = rest.find('=')?;
        let attr_name = rest[..eq].trim();
        let after_eq = rest[eq + 1..].trim_start();
        let quote = after_eq.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let val_start = &after_eq[1..];
        let val_end = val_start.find(quote)?;
        let val = &val_start[..val_end];
        if attr_name == name {
            return Some(val);
        }
        rest = val_start[val_end + 1..].trim_start();
    }
    None
}

fn try_parse_64_hex_stripped(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let stripped: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    );
    if stripped.len() != 64 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = Zeroizing::new(decode_hex_bytes(&stripped)?);
    if bytes.len() != 32 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Some(out)
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Derives `Km = Argon2id(C, S, I, M * 1024 KiB, P, V=19, len=32)` after validating KDF bounds.
pub fn derive_local_transformed_key(
    master_password: &str,
    key_file: Option<&[u8; 32]>,
    kdf: &LocalKdfParams,
) -> Result<LocalTransformedKey, CoreError> {
    kdf.validate()?;
    let composite = derive_composite_key(master_password, key_file);
    let mem_kib = kdf
        .memory_mib
        .checked_mul(1024)
        .ok_or_else(|| local_vault_error(LocalVaultErrorCode::KdfLimitsExceeded, "M overflow"))?;
    let params = Params::new(mem_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| CoreError::Crypto(format!("Argon2 参数构造失败: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut km = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(&*composite, &kdf.salt, &mut *km)
        .map_err(|e| CoreError::Crypto(format!("Argon2id 派生失败: {e}")))?;
    Ok(LocalTransformedKey(km))
}

/// Expands `(MasterSeed, Km)` via `HKDF-SHA512` into `(Kenc, Kheader, Kblock)` (§5.5).
pub fn derive_local_working_keys(
    km: &LocalTransformedKey,
    master_seed: &[u8; 32],
) -> Result<LocalWorkingKeys, CoreError> {
    let hk = Hkdf::<Sha512>::new(Some(master_seed), km.as_bytes());
    let mut k_enc = Zeroizing::new([0u8; 32]);
    let mut k_header = Zeroizing::new([0u8; 32]);
    let mut k_block = Zeroizing::new([0u8; 32]);

    hk.expand(HKDF_INFO_ENC, &mut *k_enc)
        .map_err(|e| CoreError::Crypto(format!("HKDF-SHA512 Kenc 扩展失败: {e}")))?;
    hk.expand(HKDF_INFO_HEADER_MAC, &mut *k_header)
        .map_err(|e| CoreError::Crypto(format!("HKDF-SHA512 Kheader 扩展失败: {e}")))?;
    hk.expand(HKDF_INFO_BLOCK_MAC, &mut *k_block)
        .map_err(|e| CoreError::Crypto(format!("HKDF-SHA512 Kblock 扩展失败: {e}")))?;

    Ok(LocalWorkingKeys {
        k_enc,
        k_header,
        k_block,
    })
}

/// Compresses bytes using standard gzip.
pub fn compress_gzip(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    use std::io::Write;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| CoreError::Crypto(format!("gzip 压缩失败: {e}")))?;
    encoder
        .finish()
        .map_err(|e| CoreError::Crypto(format!("gzip 结束压缩失败: {e}")))
}

/// Streaming gzip decompression with a hard `max_bytes` bomb guard (default `256 MiB`).
pub fn decompress_gzip_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    decompress_gzip_reader_bounded(compressed, max_bytes)
}

/// Streaming gzip decompression from any `Read` with a hard `max_bytes` bomb guard.
pub fn decompress_gzip_reader_bounded<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut decoder = GzDecoder::new(reader);
    let mut out = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 32 * 1024]);
    let mut total: usize = 0;

    loop {
        let n = decoder.read(&mut *chunk).map_err(|_| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "gzip decompression failed",
            )
        })?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n).ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "decompressed payload exceeded size limit",
            )
        })?;
        if total > max_bytes {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("decompressed payload exceeded limit ({max_bytes} bytes)"),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Encrypts `plaintext` with AES-256-CBC (PKCS#7 padding).
pub fn encrypt_aes256_cbc_pkcs7(
    plaintext: &[u8],
    k_enc: &[u8; 32],
    iv: &[u8; 16],
) -> Result<Vec<u8>, CoreError> {
    let enc = Aes256CbcEnc::new_from_slices(k_enc, iv)
        .map_err(|e| CoreError::Crypto(format!("AES-256-CBC 初始化失败: {e}")))?;
    Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
}

/// Decrypts `ciphertext` with AES-256-CBC (PKCS#7 padding).
pub fn decrypt_aes256_cbc_pkcs7(
    ciphertext: &[u8],
    k_enc: &[u8; 32],
    iv: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "invalid AES-256-CBC ciphertext length",
        ));
    }
    let dec = Aes256CbcDec::new_from_slices(k_enc, iv)
        .map_err(|e| CoreError::Crypto(format!("AES-256-CBC 解密初始化失败: {e}")))?;
    let pt = dec
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "AES-256-CBC PKCS#7 padding invalid",
            )
        })?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_kdf_params() -> LocalKdfParams {
        LocalKdfParams {
            algorithm_uuid: ARGON2ID_UUID,
            salt: vec![0x11; 32],
            iterations: 1,
            memory_mib: 16,
            parallelism: 1,
            version: ARGON2_VERSION_19,
        }
    }

    #[test]
    fn nfc_vs_nfd_password_normalization_produces_identical_keys() {
        // "café" in NFC (U+00E9) vs NFD ('e' + U+0301)
        let nfc_pw = "caf\u{00e9}-p@ss";
        let nfd_pw = "cafe\u{0301}-p@ss";
        assert_ne!(nfc_pw.as_bytes(), nfd_pw.as_bytes());

        assert_eq!(&*hash_master_password(nfc_pw), &*hash_master_password(nfd_pw));
        assert_eq!(
            &*derive_composite_key(nfc_pw, None),
            &*derive_composite_key(nfd_pw, None)
        );

        let kdf = test_kdf_params();
        let km_nfc = derive_local_transformed_key(nfc_pw, None, &kdf).unwrap();
        let km_nfd = derive_local_transformed_key(nfd_pw, None, &kdf).unwrap();
        assert_eq!(km_nfc.as_bytes(), km_nfd.as_bytes());

        // No trimming and case-sensitive
        assert_ne!(
            &*hash_master_password(" pass "),
            &*hash_master_password("pass")
        );
        assert_ne!(
            &*hash_master_password("Pass"),
            &*hash_master_password("pass")
        );
    }

    #[test]
    fn composite_key_never_mixes_email_and_differs_with_key_file() {
        let c_pw_only = derive_composite_key("secret", None);
        let f = [0xABu8; 32];
        let c_with_kf = derive_composite_key("secret", Some(&f));
        assert_ne!(&*c_pw_only, &*c_with_kf);

        // Verify exact spec formula: Kp = SHA-256(UTF-8(NFC(pw))), C = SHA-256(Kp || F)
        let kp = Sha256::digest(b"secret");
        let expected_pw_only = Sha256::digest(&kp);
        assert_eq!(&*c_pw_only, expected_pw_only.as_slice());

        let mut h = Sha256::new();
        h.update(&kp);
        h.update(&f);
        assert_eq!(&*c_with_kf, h.finalize().as_slice());
    }

    #[test]
    fn key_file_parser_handles_all_5_formats_and_rejects_bad_xml() {
        // 1. Raw 32 bytes
        let raw_32 = [0x42u8; 32];
        assert_eq!(&*parse_key_file_bytes(&raw_32).unwrap(), &raw_32);

        // 2. KeePass XML v1.0 (Base64 -> 32 bytes)
        let b64 = B64.encode(raw_32);
        let xml_v1 = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>1.00</Version>\n\t</Meta>\n\t<Key>\n\t\t<Data>{b64}</Data>\n\t</Key>\n</KeyFile>\n"
        );
        assert_eq!(
            &*parse_key_file_bytes(xml_v1.as_bytes()).unwrap(),
            &raw_32
        );

        // Invalid Base64 length in XML v1.0 must be rejected (no silent fallback)
        let bad_xml_v1 = xml_v1.replace(&b64, &B64.encode([1u8; 16]));
        assert_eq!(
            extract_local_vault_error_code(&parse_key_file_bytes(bad_xml_v1.as_bytes()).unwrap_err()),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );

        // 3. KeePass XML v2.0 (generated & hash-verified)
        let (xml_v2, gen_key) = generate_keepass_xml_v2_key_file();
        assert_eq!(
            &*parse_key_file_bytes(xml_v2.as_bytes()).unwrap(),
            &*gen_key
        );

        // Tamper Hash attribute in XML v2.0 -> must be rejected
        let bad_hash_xml = xml_v2.replace("Hash=\"", "Hash=\"00000000\" data-orig=\"");
        // Actually corrupt the first hex nibble inside Hash="..." cleanly:
        let hash_idx = xml_v2.find("Hash=\"").unwrap() + 6;
        let mut tampered_v2 = xml_v2.to_string();
        let orig_ch = &tampered_v2[hash_idx..hash_idx + 1];
        let rep = if orig_ch == "0" { "1" } else { "0" };
        tampered_v2.replace_range(hash_idx..hash_idx + 1, rep);
        assert_eq!(
            extract_local_vault_error_code(&parse_key_file_bytes(tampered_v2.as_bytes()).unwrap_err()),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );
        let _ = bad_hash_xml;

        // 4. 64-char hex with whitespace/newlines
        let hex_ws = "  01234567 89abcdef\n01234567 89abcdef\r\n01234567 89abcdef 01234567 89abcdef  ";
        let expected_hex: [u8; 32] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        assert_eq!(
            &*parse_key_file_bytes(hex_ws.as_bytes()).unwrap(),
            &expected_hex
        );

        // 5. Arbitrary large file (> KEY_FILE_PROBE_LIMIT) streamed without full memory buffering
        let large_len = KEY_FILE_PROBE_LIMIT + 10_000;
        let large_data = vec![0x5Au8; large_len];
        let expected_sha: [u8; 32] = Sha256::digest(&large_data).into();
        assert_eq!(
            &*parse_key_file_reader(Cursor::new(large_data)).unwrap(),
            &expected_sha
        );
    }

    #[test]
    fn kdf_bounds_validation_and_dict_roundtrip() {
        let kdf = test_kdf_params();
        let encoded = kdf.encode_dict().unwrap();
        let decoded = LocalKdfParams::decode_dict(&encoded).unwrap();
        assert_eq!(decoded, kdf);

        // Bounds checks reject BEFORE running Argon2
        let cases = [
            LocalKdfParams { iterations: 0, ..kdf.clone() },
            LocalKdfParams { iterations: 33, ..kdf.clone() },
            LocalKdfParams { memory_mib: 15, ..kdf.clone() },
            LocalKdfParams { memory_mib: 4096, ..kdf.clone() },
            LocalKdfParams { parallelism: 0, ..kdf.clone() },
            LocalKdfParams { parallelism: 17, ..kdf.clone() },
            LocalKdfParams { salt: vec![1u8; 15], ..kdf.clone() },
            LocalKdfParams { salt: vec![1u8; 65], ..kdf.clone() },
            LocalKdfParams { version: 18, ..kdf.clone() },
            LocalKdfParams { algorithm_uuid: [0u8; 16], ..kdf.clone() },
        ];
        for bad in &cases {
            let err = derive_local_transformed_key("pw", None, bad).err().unwrap();
            assert_eq!(
                extract_local_vault_error_code(&err),
                Some(LocalVaultErrorCode::KdfLimitsExceeded)
            );
        }
    }

    #[test]
    fn hkdf_sha512_expands_distinct_working_keys() {
        let kdf = test_kdf_params();
        let km = derive_local_transformed_key("pw", None, &kdf).unwrap();
        let seed_a = [0x01u8; 32];
        let seed_b = [0x02u8; 32];
        let wk_a = derive_local_working_keys(&km, &seed_a).unwrap();
        let wk_b = derive_local_working_keys(&km, &seed_b).unwrap();

        assert_ne!(wk_a.k_enc(), wk_a.k_header());
        assert_ne!(wk_a.k_enc(), wk_a.k_block());
        assert_ne!(wk_a.k_header(), wk_a.k_block());
        assert_ne!(wk_a.k_enc(), wk_b.k_enc());
    }

    #[test]
    fn gzip_bomb_guard_aborts_above_limit() {
        // Compress 2 MiB of zeros (tiny compressed payload), decompress with 1 MiB limit -> fail!
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let compressed = compress_gzip(&zeros).unwrap();
        assert!(compressed.len() < 16 * 1024);

        let err = decompress_gzip_bounded(&compressed, 1024 * 1024).unwrap_err();
        assert_eq!(
            extract_local_vault_error_code(&err),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );
    }

    #[test]
    fn default_argon2_params_work_within_spec() {
        let kdf = LocalKdfParams::default_random();
        assert_eq!(kdf.iterations, 3);
        assert_eq!(kdf.memory_mib, 64);
        assert_eq!(kdf.parallelism, 4);
        assert_eq!(kdf.version, 19);
        assert_eq!(kdf.salt.len(), 32);
        let km = derive_local_transformed_key("default-pw", None, &kdf).unwrap();
        assert_eq!(km.as_bytes().len(), 32);
    }
}
