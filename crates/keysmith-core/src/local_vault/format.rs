use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use aes::cipher::{generic_array::GenericArray, BlockDecryptMut, KeyIvInit};
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::domain::{LocalVaultErrorCode, LocalVaultHeaderInfo};
use crate::error::CoreError;

use super::crypto::{
    compress_gzip, decompress_gzip_reader_bounded, derive_local_transformed_key,
    derive_local_working_keys, encrypt_aes256_cbc_pkcs7, local_vault_error, LocalKdfParams,
    LocalTransformedKey, MAX_DECOMPRESSED_BYTES,
};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

pub const KSVL_MAGIC: [u8; 4] = *b"KSVL";
pub const KSL1_FAMILY: [u8; 4] = *b"KSL1";
pub const KSJ1_FAMILY: [u8; 4] = *b"KSJ1";
pub const BLOCK_MAC_DOMAIN: &[u8; 4] = b"KSB1";

pub const FORMAT_MAJOR_V1: u16 = 1;
pub const FORMAT_MINOR_V1_0: u16 = 0;

/// AES-256-CBC cipher UUID (`6a2b0e8e-8c5a-4f0b-9c3d-2e714a9f10c1`).
pub const CIPHER_AES256_CBC_UUID: [u8; 16] = [
    0x6a, 0x2b, 0x0e, 0x8e, 0x8c, 0x5a, 0x4f, 0x0b, 0x9c, 0x3d, 0x2e, 0x71, 0x4a, 0x9f, 0x10, 0xc1,
];

pub const INNER_SCHEMA_KSL1: &str = "keysmith.local.inner.v1";
pub const INNER_SCHEMA_KSJ1: &str = "keysmith.local.journal.v1";

pub const BLOCK_SIZE_BYTES: usize = 1_048_576; // 1 MiB
pub const MAX_TLV_FIELD_LEN: usize = 16 * 1024; // 16 KiB
pub const MAX_OUTER_HEADER_LEN: usize = 64 * 1024; // 64 KiB
pub const MAX_INNER_HEADER_LEN: usize = 64 * 1024; // 64 KiB
pub const MAX_BODY_JSON_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
pub const MAX_SINGLE_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
pub const ATTACHMENT_WARN_TOTAL_BYTES: usize = 50 * 1024 * 1024; // 50 MiB
pub const MAX_TOTAL_ATTACHMENTS_BYTES: usize = 200 * 1024 * 1024; // 200 MiB

const SIGNATURE_LEN: usize = 12;

// KDBX signatures (KDBX 3/4, KDBX 2 pre-release, KDB 1.x)
const KDBX_SIG_V3_V4: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
const KDBX_SIG_V2: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x66, 0xFB, 0x4B, 0xB5];
const KDBX_SIG_V1: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x65, 0xFB, 0x4B, 0xB5];

// Outer TLV tags (§4.3)
const OUTER_TAG_END: u8 = 0x00;
const OUTER_TAG_CIPHER: u8 = 0x01;
const OUTER_TAG_COMPRESSION: u8 = 0x02;
const OUTER_TAG_MASTER_SEED: u8 = 0x03;
const OUTER_TAG_ENCRYPTION_IV: u8 = 0x04;
const OUTER_TAG_KDF_PARAMS: u8 = 0x05;
const OUTER_TAG_FLAGS: u8 = 0x06;
const OUTER_TAG_VAULT_ID: u8 = 0x07;

// Inner TLV tags (§6.2)
const INNER_TAG_END: u8 = 0x00;
const INNER_TAG_SCHEMA: u8 = 0x01;
const INNER_TAG_BODY_LENGTH: u8 = 0x02;

// AttachmentSection record types (§6.3)
const RECORD_TYPE_ATTACHMENT: u8 = 0x01;

const TLV_CRITICAL_BIT: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerFamily {
    Ksl1,
    Ksj1,
}

impl ContainerFamily {
    pub fn magic_bytes(self) -> [u8; 4] {
        match self {
            Self::Ksl1 => KSL1_FAMILY,
            Self::Ksj1 => KSJ1_FAMILY,
        }
    }

    pub fn inner_schema(self) -> &'static str {
        match self {
            Self::Ksl1 => INNER_SCHEMA_KSL1,
            Self::Ksj1 => INNER_SCHEMA_KSJ1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionAlgorithm {
    None = 0,
    #[default]
    Gzip = 1,
}

impl CompressionAlgorithm {
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
        }
    }

    pub fn from_u32(val: u32) -> Result<Self, CoreError> {
        match val {
            0 => Ok(Self::None),
            1 => Ok(Self::Gzip),
            other => Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("unsupported compression algorithm {other}"),
            )),
        }
    }
}

/// Parsed outer container header (`HeaderBytes` + `HeaderSHA256` + `HeaderHMAC`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterHeader {
    pub family: ContainerFamily,
    pub format_major: u16,
    pub format_minor: u16,
    pub cipher_uuid: [u8; 16],
    pub compression: CompressionAlgorithm,
    pub master_seed: [u8; 32],
    pub encryption_iv: [u8; 16],
    pub kdf_params: LocalKdfParams,
    pub requires_key_file: bool,
    pub vault_id: [u8; 16],
    pub header_bytes: Vec<u8>,
    pub header_sha256: [u8; 32],
    pub header_hmac: [u8; 32],
}

impl OuterHeader {
    pub fn vault_id_hex(&self) -> String {
        vault_id_to_hex(&self.vault_id)
    }

    pub fn to_header_info(&self) -> LocalVaultHeaderInfo {
        LocalVaultHeaderInfo {
            vault_id: self.vault_id_hex(),
            format_major: self.format_major,
            format_minor: self.format_minor,
            compression: self.compression.as_str().to_string(),
            requires_key_file: self.requires_key_file,
            kdf_params: self.kdf_params.to_kdf_info(),
        }
    }
}

/// Authentication material for opening or verifying a `KSL1` / `KSJ1` container.
pub enum LocalVaultAuth<'a> {
    Password {
        master_password: &'a str,
        key_file: Option<&'a [u8; 32]>,
    },
    TransformedKey(&'a LocalTransformedKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerHeader {
    pub schema: String,
    pub body_length: u64,
}

/// Attachment binary record stored in `AttachmentSection` (§6.3).
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentRecord {
    pub attachment_id: String,
    pub item_id: String,
    pub file_name: String,
    pub created_at_unix_ms: u64,
    pub data: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for AttachmentRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentRecord")
            .field("attachment_id", &self.attachment_id)
            .field("item_id", &self.item_id)
            .field("file_name", &self.file_name)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Unknown non-critical `AttachmentSection` record preserved verbatim across rewrites (§6.3, §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownAttachmentRecord {
    pub record_type: u8,
    pub payload: Vec<u8>,
}

/// Result of a full-verification container decode.
pub struct DecodedContainer {
    pub header: OuterHeader,
    pub inner_header: InnerHeader,
    pub body_json: Zeroizing<Vec<u8>>,
    pub attachments: Vec<AttachmentRecord>,
    pub unknown_attachment_records: Vec<UnknownAttachmentRecord>,
}

/// Result of `read_verified_working_body_only` (stops immediately after `BodyJSON`).
pub struct DecodedWorkingBody {
    pub header: OuterHeader,
    pub inner_header: InnerHeader,
    pub body_json: Zeroizing<Vec<u8>>,
}

pub struct EncodeContainerParams<'a> {
    pub family: ContainerFamily,
    pub format_minor: u16,
    pub compression: CompressionAlgorithm,
    pub requires_key_file: bool,
    pub vault_id: [u8; 16],
    pub kdf_params: &'a LocalKdfParams,
    pub transformed_key: &'a LocalTransformedKey,
    pub body_json: &'a [u8],
    pub attachments: &'a [AttachmentRecord],
    pub unknown_attachment_records: &'a [UnknownAttachmentRecord],
}

/// Formats a 16-byte `VaultId` as 32 lowercase hex characters without hyphens (§9.3).
pub fn vault_id_to_hex(vault_id: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in vault_id {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parses either a 32-char hex string or hyphenated UUID string into a 16-byte `VaultId`.
pub fn parse_vault_id_str(s: &str) -> Result<[u8; 16], CoreError> {
    let parsed = Uuid::parse_str(s.trim()).map_err(|_| {
        local_vault_error(
            LocalVaultErrorCode::VaultIdMismatch,
            format!("invalid vaultId UUID '{s}'"),
        )
    })?;
    Ok(parsed.into_bytes())
}

/// Checks whether a file prefix matches KDBX 3/4 or legacy KDB/KDBX 1/2 signatures (§4.2).
pub fn is_kdbx_magic(prefix: &[u8]) -> bool {
    if prefix.len() < 8 {
        return false;
    }
    let sig = &prefix[..8];
    sig == KDBX_SIG_V3_V4 || sig == KDBX_SIG_V2 || sig == KDBX_SIG_V1
}

/// Verifies that an inner string `vaultId` matches the 16-byte outer `VaultId`.
pub fn verify_outer_and_inner_vault_id(
    outer_vault_id: &[u8; 16],
    inner_vault_id: &str,
) -> Result<(), CoreError> {
    let parsed = parse_vault_id_str(inner_vault_id)?;
    if &parsed != outer_vault_id {
        return Err(local_vault_error(
            LocalVaultErrorCode::VaultIdMismatch,
            "inner vaultId does not match outer header VaultId",
        ));
    }
    Ok(())
}

/// Checks `"vaultId"` in `BodyJSON` (if present) against `outer_vault_id`.
pub fn verify_body_json_vault_id(
    outer_vault_id: &[u8; 16],
    body_json: &[u8],
) -> Result<(), CoreError> {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(body_json)
    {
        if let Some(val) = map.get("vaultId") {
            let s = val.as_str().ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::VaultIdMismatch,
                    "BodyJSON vaultId is not a string",
                )
            })?;
            verify_outer_and_inner_vault_id(outer_vault_id, s)?;
        }
    }
    Ok(())
}

/// Reads and parses the outer header without requiring a password (§3.2, §4.2–4.4).
pub fn inspect_header_reader<R: Read>(mut reader: R) -> Result<OuterHeader, CoreError> {
    let mut header_bytes = Vec::with_capacity(256);
    let mut sig = [0u8; SIGNATURE_LEN];

    // Read at least 8 bytes first so KDBX detection works even on short/legacy KDBX files.
    read_exact_or_corrupt(&mut reader, &mut sig[..8], "truncated file signature")?;
    if is_kdbx_magic(&sig[..8]) {
        return Err(local_vault_error(
            LocalVaultErrorCode::KdbxDetected,
            "detected KeePass KDBX container; please import instead of opening directly",
        ));
    }
    read_exact_or_corrupt(&mut reader, &mut sig[8..12], "truncated file version")?;
    header_bytes.extend_from_slice(&sig);

    if sig[0..4] != KSVL_MAGIC {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "invalid container magic (expected KSVL)",
        ));
    }

    let family = match &sig[4..8] {
        b"KSL1" => ContainerFamily::Ksl1,
        b"KSJ1" => ContainerFamily::Ksj1,
        _ => {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid container family (expected KSL1 or KSJ1)",
            ))
        }
    };

    let format_major = u16::from_le_bytes([sig[8], sig[9]]);
    let format_minor = u16::from_le_bytes([sig[10], sig[11]]);
    if format_major > FORMAT_MAJOR_V1 {
        return Err(local_vault_error(
            LocalVaultErrorCode::UnsupportedMajorVersion,
            format!("unsupported container major version {format_major}; upgrade Keysmith"),
        ));
    }
    if format_major == 0 {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "invalid container major version 0",
        ));
    }

    let mut seen_tags = HashSet::new();
    let mut cipher_uuid: Option<[u8; 16]> = None;
    let mut compression: Option<CompressionAlgorithm> = None;
    let mut master_seed: Option<[u8; 32]> = None;
    let mut encryption_iv: Option<[u8; 16]> = None;
    let mut kdf_params: Option<LocalKdfParams> = None;
    let mut flags: Option<u32> = None;
    let mut vault_id: Option<[u8; 16]> = None;

    loop {
        let mut tlv_head = [0u8; 5];
        read_exact_or_corrupt(&mut reader, &mut tlv_head, "truncated outer TLV header")?;
        if header_bytes.len() + 5 > MAX_OUTER_HEADER_LEN {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "outer header exceeded 64 KiB limit",
            ));
        }
        header_bytes.extend_from_slice(&tlv_head);

        let tag = tlv_head[0];
        let len = u32::from_le_bytes([tlv_head[1], tlv_head[2], tlv_head[3], tlv_head[4]]) as usize;
        if len > MAX_TLV_FIELD_LEN {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("outer TLV field 0x{tag:02x} length {len} exceeded 16 KiB limit"),
            ));
        }
        if header_bytes.len() + len > MAX_OUTER_HEADER_LEN {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "outer header exceeded 64 KiB limit",
            ));
        }

        let mut val = vec![0u8; len];
        if len > 0 {
            read_exact_or_corrupt(&mut reader, &mut val, "truncated outer TLV value")?;
            header_bytes.extend_from_slice(&val);
        }

        if tag == OUTER_TAG_END {
            if len != 0 {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "outer End TLV must have length 0",
                ));
            }
            break;
        }

        let is_known_tag = matches!(
            tag,
            OUTER_TAG_CIPHER
                | OUTER_TAG_COMPRESSION
                | OUTER_TAG_MASTER_SEED
                | OUTER_TAG_ENCRYPTION_IV
                | OUTER_TAG_KDF_PARAMS
                | OUTER_TAG_FLAGS
                | OUTER_TAG_VAULT_ID
        );

        if is_known_tag && !seen_tags.insert(tag) {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("duplicate outer TLV field 0x{tag:02x}"),
            ));
        }

        match tag {
            OUTER_TAG_CIPHER => {
                if val.len() != 16 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid Cipher UUID length",
                    ));
                }
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(&val);
                if uuid != CIPHER_AES256_CBC_UUID {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "unsupported cipher UUID",
                    ));
                }
                cipher_uuid = Some(uuid);
            }
            OUTER_TAG_COMPRESSION => {
                if val.len() != 4 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid Compression field length",
                    ));
                }
                let comp = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                compression = Some(CompressionAlgorithm::from_u32(comp)?);
            }
            OUTER_TAG_MASTER_SEED => {
                if val.len() != 32 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid MasterSeed length",
                    ));
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&val);
                master_seed = Some(seed);
            }
            OUTER_TAG_ENCRYPTION_IV => {
                if val.len() != 16 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid EncryptionIV length",
                    ));
                }
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&val);
                encryption_iv = Some(iv);
            }
            OUTER_TAG_KDF_PARAMS => {
                kdf_params = Some(LocalKdfParams::decode_dict(&val)?);
            }
            OUTER_TAG_FLAGS => {
                if val.len() != 4 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid Flags field length",
                    ));
                }
                let f = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                if f & !1 != 0 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        format!("unknown outer Flags bits set: 0x{f:08x}"),
                    ));
                }
                flags = Some(f);
            }
            OUTER_TAG_VAULT_ID => {
                if val.len() != 16 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid VaultId length",
                    ));
                }
                let mut id = [0u8; 16];
                id.copy_from_slice(&val);
                vault_id = Some(id);
            }
            unknown => {
                if unknown & TLV_CRITICAL_BIT != 0 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        format!("unrecognized critical outer TLV tag 0x{unknown:02x}"),
                    ));
                }
                // Non-critical unknown fields are ignored on read and dropped on rewrite (§4.3, §8).
            }
        }
    }

    let mut header_sha256 = [0u8; 32];
    let mut header_hmac = [0u8; 32];
    read_exact_or_corrupt(&mut reader, &mut header_sha256, "truncated HeaderSHA256")?;
    read_exact_or_corrupt(&mut reader, &mut header_hmac, "truncated HeaderHMAC")?;

    Ok(OuterHeader {
        family,
        format_major,
        format_minor,
        cipher_uuid: cipher_uuid.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer Cipher field",
            )
        })?,
        compression: compression.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer Compression field",
            )
        })?,
        master_seed: master_seed.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer MasterSeed field",
            )
        })?,
        encryption_iv: encryption_iv.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer EncryptionIV field",
            )
        })?,
        kdf_params: kdf_params.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer KdfParams field",
            )
        })?,
        requires_key_file: (flags.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer Flags field",
            )
        })? & 1)
            != 0,
        vault_id: vault_id.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing outer VaultId field",
            )
        })?,
        header_bytes,
        header_sha256,
        header_hmac,
    })
}

/// Passwordless header inspection from raw bytes (§3.2, §9.3).
pub fn inspect_header_bytes(bytes: &[u8]) -> Result<LocalVaultHeaderInfo, CoreError> {
    let header = inspect_header_reader(bytes)?;
    verify_header_sha256_only(&header)?;
    Ok(header.to_header_info())
}

/// Passwordless header inspection from file path (§3.2, §9.3).
pub fn inspect_header_path(path: &Path) -> Result<LocalVaultHeaderInfo, CoreError> {
    let file = File::open(path)
        .map_err(|e| CoreError::Storage(format!("打开本地库文件失败 ({}): {e}", path.display())))?;
    let header = inspect_header_reader(file)?;
    verify_header_sha256_only(&header)?;
    Ok(header.to_header_info())
}

/// Encodes a `KSL1` or `KSJ1` container with freshly generated `MasterSeed` and `EncryptionIV` (§3.3).
pub fn encode_container(params: &EncodeContainerParams<'_>) -> Result<Vec<u8>, CoreError> {
    let mut master_seed = [0u8; 32];
    let mut encryption_iv = [0u8; 16];
    OsRng.fill_bytes(&mut master_seed);
    OsRng.fill_bytes(&mut encryption_iv);
    encode_container_with_seeds(params, master_seed, encryption_iv)
}

/// Deterministic container encoder accepting explicit `(master_seed, encryption_iv)` for fixtures/tests.
pub fn encode_container_with_seeds(
    params: &EncodeContainerParams<'_>,
    master_seed: [u8; 32],
    encryption_iv: [u8; 16],
) -> Result<Vec<u8>, CoreError> {
    params.kdf_params.validate()?;
    if params.body_json.len() > MAX_BODY_JSON_BYTES {
        return Err(CoreError::Validation(format!(
            "BodyJSON 大小 {} 超过 64 MiB 上限",
            params.body_json.len()
        )));
    }
    if params.family == ContainerFamily::Ksj1
        && (!params.attachments.is_empty() || !params.unknown_attachment_records.is_empty())
    {
        return Err(CoreError::Validation(
            "KSJ1 增量日志不得包含附件区记录".to_string(),
        ));
    }

    verify_body_json_vault_id(&params.vault_id, params.body_json)?;

    let inner_payload = build_inner_payload(
        params.family,
        params.body_json,
        params.attachments,
        params.unknown_attachment_records,
    )?;

    if inner_payload.len() > MAX_DECOMPRESSED_BYTES {
        return Err(CoreError::Validation(format!(
            "内层明文大小 {} 超过 256 MiB 上限",
            inner_payload.len()
        )));
    }

    let compressed = match params.compression {
        CompressionAlgorithm::None => Zeroizing::new(inner_payload.to_vec()),
        CompressionAlgorithm::Gzip => Zeroizing::new(compress_gzip(&inner_payload)?),
    };

    let working_keys = derive_local_working_keys(params.transformed_key, &master_seed)?;
    let ciphertext =
        encrypt_aes256_cbc_pkcs7(&compressed, working_keys.k_enc(), &encryption_iv)?;

    let header_bytes = build_outer_header_bytes(
        params.family,
        params.format_minor,
        params.compression,
        master_seed,
        encryption_iv,
        params.kdf_params,
        params.requires_key_file,
        params.vault_id,
    )?;

    let header_sha256: [u8; 32] = Sha256::digest(&header_bytes).into();
    let header_hmac = compute_hmac_sha256(working_keys.k_header(), &header_bytes)?;

    let mut out = Vec::with_capacity(header_bytes.len() + 64 + ciphertext.len() + 64);
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&header_sha256);
    out.extend_from_slice(&header_hmac);

    let mut block_index: u64 = 0;
    for chunk in ciphertext.chunks(BLOCK_SIZE_BYTES) {
        let block_mac = compute_block_hmac(working_keys.k_block(), block_index, chunk)?;
        out.extend_from_slice(&block_mac);
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(chunk);
        block_index += 1;
    }

    // Mandatory Size = 0 terminator block
    let term_mac = compute_block_hmac(working_keys.k_block(), block_index, &[])?;
    out.extend_from_slice(&term_mac);
    out.extend_from_slice(&0u32.to_le_bytes());

    Ok(out)
}

/// Convenience helper for encoding a `KSL1` local vault container.
#[allow(clippy::too_many_arguments)]
pub fn encode_ksl1(
    vault_id: [u8; 16],
    format_minor: u16,
    compression: CompressionAlgorithm,
    requires_key_file: bool,
    kdf_params: &LocalKdfParams,
    transformed_key: &LocalTransformedKey,
    body_json: &[u8],
    attachments: &[AttachmentRecord],
    unknown_attachment_records: &[UnknownAttachmentRecord],
) -> Result<Vec<u8>, CoreError> {
    encode_container(&EncodeContainerParams {
        family: ContainerFamily::Ksl1,
        format_minor,
        compression,
        requires_key_file,
        vault_id,
        kdf_params,
        transformed_key,
        body_json,
        attachments,
        unknown_attachment_records,
    })
}

/// Convenience helper for encoding a `KSJ1` incremental journal container.
pub fn encode_ksj1(
    vault_id: [u8; 16],
    format_minor: u16,
    compression: CompressionAlgorithm,
    requires_key_file: bool,
    kdf_params: &LocalKdfParams,
    transformed_key: &LocalTransformedKey,
    body_json: &[u8],
) -> Result<Vec<u8>, CoreError> {
    encode_container(&EncodeContainerParams {
        family: ContainerFamily::Ksj1,
        format_minor,
        compression,
        requires_key_file,
        vault_id,
        kdf_params,
        transformed_key,
        body_json,
        attachments: &[],
        unknown_attachment_records: &[],
    })
}

/// Full-verification container reader (§5.6 steps 1–6):
/// Verifies header bounds, KDF limits, `HeaderSHA256` + constant-time `HeaderHMAC`,
/// ALL `BlockHMAC_i`s up to the mandatory `Size = 0` terminator and exact EOF BEFORE decrypting,
/// then decrypts and decompresses with the 256 MiB bomb guard.
pub fn decode_container_reader<R: Read + Seek>(
    mut reader: R,
    auth: LocalVaultAuth<'_>,
    expected_family: Option<ContainerFamily>,
    expected_vault_id: Option<&[u8; 16]>,
) -> Result<DecodedContainer, CoreError> {
    let header = inspect_header_reader(&mut reader)?;
    if let Some(exp_fam) = expected_family {
        if header.family != exp_fam {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "unexpected container family",
            ));
        }
    }
    if let Some(exp_id) = expected_vault_id {
        if &header.vault_id != exp_id {
            return Err(local_vault_error(
                LocalVaultErrorCode::VaultIdMismatch,
                "container VaultId does not match expected VaultId",
            ));
        }
    }

    let working_keys = authenticate_header(&header, auth)?;
    let blocks_start = reader
        .stream_position()
        .map_err(|e| CoreError::Storage(format!("读取文件偏移失败: {e}")))?;

    // Pass 1 (§5.6 step 3): Verify ALL blocks' MACs, 1 MiB alignment, Size=0 terminator, and EOF
    // before passing ANY bytes to AES-CBC decryption or gzip decompression.
    verify_all_blocks_mac(&mut reader, working_keys.k_block())?;

    // Pass 2 (§5.6 step 4–5): Stream-decrypt verified blocks & decompress with 256 MiB limit.
    reader
        .seek(SeekFrom::Start(blocks_start))
        .map_err(|e| CoreError::Storage(format!("重置文件偏移失败: {e}")))?;

    let chunk_reader = ChunkedDecryptReader::new(
        reader,
        *working_keys.k_enc(),
        *working_keys.k_block(),
        header.encryption_iv,
    );

    let decompressed = match header.compression {
        CompressionAlgorithm::None => read_uncompressed_bounded(chunk_reader, MAX_DECOMPRESSED_BYTES)?,
        CompressionAlgorithm::Gzip => {
            decompress_gzip_reader_bounded(chunk_reader, MAX_DECOMPRESSED_BYTES)?
        }
    };

    let (inner_header, body_json, attachments, unknown_attachment_records) =
        parse_inner_payload(header.family, &decompressed)?;

    verify_body_json_vault_id(&header.vault_id, &body_json)?;

    Ok(DecodedContainer {
        header,
        inner_header,
        body_json,
        attachments,
        unknown_attachment_records,
    })
}

pub fn decode_container_bytes(
    bytes: &[u8],
    auth: LocalVaultAuth<'_>,
    expected_family: Option<ContainerFamily>,
    expected_vault_id: Option<&[u8; 16]>,
) -> Result<DecodedContainer, CoreError> {
    decode_container_reader(
        std::io::Cursor::new(bytes),
        auth,
        expected_family,
        expected_vault_id,
    )
}

pub fn decode_ksl1_bytes(
    bytes: &[u8],
    auth: LocalVaultAuth<'_>,
) -> Result<DecodedContainer, CoreError> {
    decode_container_bytes(bytes, auth, Some(ContainerFamily::Ksl1), None)
}

pub fn decode_ksj1_bytes(
    bytes: &[u8],
    auth: LocalVaultAuth<'_>,
    expected_vault_id: &[u8; 16],
) -> Result<DecodedContainer, CoreError> {
    decode_container_bytes(
        bytes,
        auth,
        Some(ContainerFamily::Ksj1),
        Some(expected_vault_id),
    )
}

/// Early-stop body-only reader (§6.1).
///
/// **SECURITY BOUNDARY**: This helper MUST ONLY be called on an already-verified local
/// `working.keysmith` copy (or read-only local preview after prior verification).
/// Untrusted files, sync targets, conflict copies, and pre-write reads MUST use
/// `decode_container_reader` / `decode_ksl1_bytes` so every block through the `Size = 0`
/// terminator and EOF is MAC-verified.
pub fn read_verified_working_body_only<R: Read>(
    mut reader: R,
    auth: LocalVaultAuth<'_>,
) -> Result<DecodedWorkingBody, CoreError> {
    let header = inspect_header_reader(&mut reader)?;
    let working_keys = authenticate_header(&header, auth)?;

    let chunk_reader = ChunkedDecryptReader::new(
        reader,
        *working_keys.k_enc(),
        *working_keys.k_block(),
        header.encryption_iv,
    );

    let (inner_header, body_json) = match header.compression {
        CompressionAlgorithm::None => read_inner_body_only_from_stream(chunk_reader)?,
        CompressionAlgorithm::Gzip => {
            let gz = GzDecoder::new(chunk_reader);
            read_inner_body_only_from_stream(gz)?
        }
    };

    if inner_header.schema != header.family.inner_schema() {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "inner schema mismatch",
        ));
    }

    verify_body_json_vault_id(&header.vault_id, &body_json)?;

    Ok(DecodedWorkingBody {
        header,
        inner_header,
        body_json,
    })
}

fn verify_header_sha256_only(header: &OuterHeader) -> Result<(), CoreError> {
    let actual_sha: [u8; 32] = Sha256::digest(&header.header_bytes).into();
    if actual_sha.ct_eq(&header.header_sha256).unwrap_u8() != 1 {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "header SHA-256 check failed",
        ));
    }
    Ok(())
}

fn authenticate_header(
    header: &OuterHeader,
    auth: LocalVaultAuth<'_>,
) -> Result<super::crypto::LocalWorkingKeys, CoreError> {
    // Check KeyFileRequired and KDF bounds BEFORE running Argon2id (§5.2, §5.6 step 1).
    let km_owned: Option<LocalTransformedKey>;
    let km_ref: &LocalTransformedKey = match auth {
        LocalVaultAuth::Password {
            master_password,
            key_file,
        } => {
            if header.requires_key_file && key_file.is_none() {
                return Err(local_vault_error(
                    LocalVaultErrorCode::KeyFileRequired,
                    "this vault requires a key file",
                ));
            }
            header.kdf_params.validate()?;
            km_owned = Some(derive_local_transformed_key(
                master_password,
                key_file,
                &header.kdf_params,
            )?);
            km_owned.as_ref().expect("just set")
        }
        LocalVaultAuth::TransformedKey(km) => {
            header.kdf_params.validate()?;
            km
        }
    };

    let working_keys = derive_local_working_keys(km_ref, &header.master_seed)?;

    // §5.6 step 2: Verify BOTH HeaderSHA256 and HeaderHMAC in constant time with identical error.
    let actual_sha: [u8; 32] = Sha256::digest(&header.header_bytes).into();
    let actual_hmac = compute_hmac_sha256(working_keys.k_header(), &header.header_bytes)?;
    let sha_ok = actual_sha.ct_eq(&header.header_sha256);
    let hmac_ok = actual_hmac.ct_eq(&header.header_hmac);

    if (sha_ok & hmac_ok).unwrap_u8() != 1 {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "invalid master password, missing/wrong key file, or corrupted vault header",
        ));
    }

    Ok(working_keys)
}

fn build_outer_header_bytes(
    family: ContainerFamily,
    format_minor: u16,
    compression: CompressionAlgorithm,
    master_seed: [u8; 32],
    encryption_iv: [u8; 16],
    kdf_params: &LocalKdfParams,
    requires_key_file: bool,
    vault_id: [u8; 16],
) -> Result<Vec<u8>, CoreError> {
    let kdf_bytes = kdf_params.encode_dict()?;
    let flags: u32 = if requires_key_file { 1 } else { 0 };

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&KSVL_MAGIC);
    out.extend_from_slice(&family.magic_bytes());
    out.extend_from_slice(&FORMAT_MAJOR_V1.to_le_bytes());
    out.extend_from_slice(&format_minor.to_le_bytes());

    write_tlv_field(&mut out, OUTER_TAG_CIPHER, &CIPHER_AES256_CBC_UUID)?;
    write_tlv_field(
        &mut out,
        OUTER_TAG_COMPRESSION,
        &compression.as_u32().to_le_bytes(),
    )?;
    write_tlv_field(&mut out, OUTER_TAG_MASTER_SEED, &master_seed)?;
    write_tlv_field(&mut out, OUTER_TAG_ENCRYPTION_IV, &encryption_iv)?;
    write_tlv_field(&mut out, OUTER_TAG_KDF_PARAMS, &kdf_bytes)?;
    write_tlv_field(&mut out, OUTER_TAG_FLAGS, &flags.to_le_bytes())?;
    write_tlv_field(&mut out, OUTER_TAG_VAULT_ID, &vault_id)?;
    // Explicitly omit 0x08 Revision per §4.3
    write_tlv_field(&mut out, OUTER_TAG_END, &[])?;

    if out.len() > MAX_OUTER_HEADER_LEN {
        return Err(CoreError::Validation(
            "外层文件头超出 64 KiB 上限".to_string(),
        ));
    }
    Ok(out)
}

fn write_tlv_field(out: &mut Vec<u8>, tag: u8, val: &[u8]) -> Result<(), CoreError> {
    if val.len() > MAX_TLV_FIELD_LEN {
        return Err(CoreError::Validation(format!(
            "TLV 字段 0x{tag:02x} 超出 16 KiB 上限"
        )));
    }
    out.push(tag);
    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
    out.extend_from_slice(val);
    Ok(())
}

fn build_inner_payload(
    family: ContainerFamily,
    body_json: &[u8],
    attachments: &[AttachmentRecord],
    unknown_records: &[UnknownAttachmentRecord],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut inner_header = Vec::with_capacity(64);
    write_tlv_field(
        &mut inner_header,
        INNER_TAG_SCHEMA,
        family.inner_schema().as_bytes(),
    )?;
    write_tlv_field(
        &mut inner_header,
        INNER_TAG_BODY_LENGTH,
        &(body_json.len() as u64).to_le_bytes(),
    )?;
    write_tlv_field(&mut inner_header, INNER_TAG_END, &[])?;
    if inner_header.len() > MAX_INNER_HEADER_LEN {
        return Err(CoreError::Validation(
            "InnerHeader 超出 64 KiB 上限".to_string(),
        ));
    }

    let mut seen_attachment_ids = HashSet::with_capacity(attachments.len());
    let mut total_attachment_bytes: usize = 0;
    for att in attachments {
        if !seen_attachment_ids.insert(att.attachment_id.as_str()) {
            return Err(CoreError::Validation(format!(
                "附件 ID '{}' 重复",
                att.attachment_id
            )));
        }
        if att.data.len() > MAX_SINGLE_ATTACHMENT_BYTES {
            return Err(CoreError::Validation(format!(
                "附件 '{}' 大小 {} 超过 32 MiB 上限",
                att.file_name,
                att.data.len()
            )));
        }
        total_attachment_bytes = total_attachment_bytes
            .checked_add(att.data.len())
            .ok_or_else(|| CoreError::Validation("附件总大小溢出".to_string()))?;
        if total_attachment_bytes > MAX_TOTAL_ATTACHMENTS_BYTES {
            return Err(CoreError::Validation(
                "附件总量超过 200 MiB 上限".to_string(),
            ));
        }
    }

    let mut out = Zeroizing::new(Vec::with_capacity(
        inner_header.len() + body_json.len() + total_attachment_bytes,
    ));
    out.extend_from_slice(&inner_header);
    out.extend_from_slice(body_json);

    for att in attachments {
        let aid = att.attachment_id.as_bytes();
        let iid = att.item_id.as_bytes();
        let fname = att.file_name.as_bytes();
        let rec_len = 4usize
            .checked_add(aid.len())
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(iid.len()))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(fname.len()))
            .and_then(|v| v.checked_add(8 + 8))
            .and_then(|v| v.checked_add(att.data.len()))
            .ok_or_else(|| CoreError::Validation("附件记录长度溢出".to_string()))?;
        let rec_len_u32 = u32::try_from(rec_len)
            .map_err(|_| CoreError::Validation("附件记录超过 u32 长度上限".to_string()))?;

        out.push(RECORD_TYPE_ATTACHMENT);
        out.extend_from_slice(&rec_len_u32.to_le_bytes());
        out.extend_from_slice(&(aid.len() as u32).to_le_bytes());
        out.extend_from_slice(aid);
        out.extend_from_slice(&(iid.len() as u32).to_le_bytes());
        out.extend_from_slice(iid);
        out.extend_from_slice(&(fname.len() as u32).to_le_bytes());
        out.extend_from_slice(fname);
        out.extend_from_slice(&att.created_at_unix_ms.to_le_bytes());
        out.extend_from_slice(&(att.data.len() as u64).to_le_bytes());
        out.extend_from_slice(&att.data);
    }

    for unk in unknown_records {
        let len_u32 = u32::try_from(unk.payload.len())
            .map_err(|_| CoreError::Validation("未知附件记录超过 u32 长度上限".to_string()))?;
        out.push(unk.record_type);
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&unk.payload);
    }

    Ok(out)
}

fn parse_inner_header_from_reader<R: Read>(mut reader: R) -> Result<InnerHeader, CoreError> {
    let mut total_bytes: usize = 0;
    let mut seen = HashSet::new();
    let mut schema: Option<String> = None;
    let mut body_length: Option<u64> = None;

    loop {
        let mut head = [0u8; 5];
        read_exact_or_corrupt(&mut reader, &mut head, "truncated InnerHeader")?;
        total_bytes += 5;
        if total_bytes > MAX_INNER_HEADER_LEN {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "InnerHeader exceeded 64 KiB limit",
            ));
        }

        let tag = head[0];
        let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len > MAX_TLV_FIELD_LEN {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "InnerHeader TLV field exceeded 16 KiB limit",
            ));
        }
        total_bytes = total_bytes.checked_add(len).ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "InnerHeader size overflow",
            )
        })?;
        if total_bytes > MAX_INNER_HEADER_LEN {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "InnerHeader exceeded 64 KiB limit",
            ));
        }

        let mut val = vec![0u8; len];
        if len > 0 {
            read_exact_or_corrupt(&mut reader, &mut val, "truncated InnerHeader value")?;
        }

        if tag == INNER_TAG_END {
            if len != 0 {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "InnerHeader End field must have length 0",
                ));
            }
            break;
        }

        if matches!(tag, INNER_TAG_SCHEMA | INNER_TAG_BODY_LENGTH) && !seen.insert(tag) {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("duplicate InnerHeader TLV tag 0x{tag:02x}"),
            ));
        }

        match tag {
            INNER_TAG_SCHEMA => {
                let s = String::from_utf8(val).map_err(|_| {
                    local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "non-UTF8 InnerSchema",
                    )
                })?;
                schema = Some(s);
            }
            INNER_TAG_BODY_LENGTH => {
                if val.len() != 8 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "invalid InnerHeader BodyLength size",
                    ));
                }
                let bl = u64::from_le_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]);
                if bl > MAX_BODY_JSON_BYTES as u64 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        "BodyJSON length exceeded 64 MiB limit",
                    ));
                }
                body_length = Some(bl);
            }
            unknown => {
                if unknown & TLV_CRITICAL_BIT != 0 {
                    return Err(local_vault_error(
                        LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                        format!("unrecognized critical InnerHeader tag 0x{unknown:02x}"),
                    ));
                }
            }
        }
    }

    Ok(InnerHeader {
        schema: schema.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing InnerSchema",
            )
        })?,
        body_length: body_length.ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "missing BodyLength",
            )
        })?,
    })
}

fn read_inner_body_only_from_stream<R: Read>(
    mut reader: R,
) -> Result<(InnerHeader, Zeroizing<Vec<u8>>), CoreError> {
    let inner_header = parse_inner_header_from_reader(&mut reader)?;
    let body_len = usize::try_from(inner_header.body_length).map_err(|_| {
        local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "BodyLength exceeds addressable memory",
        )
    })?;
    if body_len > MAX_BODY_JSON_BYTES {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "BodyJSON length exceeded 64 MiB limit",
        ));
    }

    let mut body = Zeroizing::new(vec![0u8; body_len]);
    read_exact_or_corrupt(&mut reader, &mut body, "truncated BodyJSON in inner stream")?;
    Ok((inner_header, body))
}

fn parse_inner_payload(
    family: ContainerFamily,
    decompressed: &[u8],
) -> Result<
    (
        InnerHeader,
        Zeroizing<Vec<u8>>,
        Vec<AttachmentRecord>,
        Vec<UnknownAttachmentRecord>,
    ),
    CoreError,
> {
    let mut cursor = std::io::Cursor::new(decompressed);
    let inner_header = parse_inner_header_from_reader(&mut cursor)?;
    if inner_header.schema != family.inner_schema() {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            format!(
                "unexpected InnerSchema '{}' for {:?}",
                inner_header.schema, family
            ),
        ));
    }

    let header_end = cursor.position() as usize;
    let body_len = usize::try_from(inner_header.body_length).map_err(|_| {
        local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "BodyLength overflow",
        )
    })?;
    let body_end = header_end.checked_add(body_len).ok_or_else(|| {
        local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "BodyJSON end offset overflow",
        )
    })?;
    if body_end > decompressed.len() {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "truncated BodyJSON",
        ));
    }

    let mut body_json = Zeroizing::new(Vec::with_capacity(body_len));
    body_json.extend_from_slice(&decompressed[header_end..body_end]);

    let rest = &decompressed[body_end..];
    if family == ContainerFamily::Ksj1 {
        if !rest.is_empty() {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "KSJ1 container must not have trailing bytes after BodyJSON",
            ));
        }
        return Ok((inner_header, body_json, Vec::new(), Vec::new()));
    }

    let (attachments, unknown_records) = parse_attachment_section(rest)?;
    Ok((inner_header, body_json, attachments, unknown_records))
}

fn parse_attachment_section(
    bytes: &[u8],
) -> Result<(Vec<AttachmentRecord>, Vec<UnknownAttachmentRecord>), CoreError> {
    let mut pos = 0usize;
    let mut attachments = Vec::new();
    let mut unknown_records = Vec::new();
    let mut seen_ids = HashSet::new();

    while pos < bytes.len() {
        if pos + 5 > bytes.len() {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "truncated AttachmentSection record header",
            ));
        }
        let rec_type = bytes[pos];
        let rec_len =
            u32::from_le_bytes([bytes[pos + 1], bytes[pos + 2], bytes[pos + 3], bytes[pos + 4]])
                as usize;
        pos += 5;

        let rec_end = pos.checked_add(rec_len).ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "AttachmentSection record length overflow",
            )
        })?;
        if rec_end > bytes.len() {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "truncated AttachmentSection record payload",
            ));
        }
        let rec_slice = &bytes[pos..rec_end];
        pos = rec_end;

        if rec_type == RECORD_TYPE_ATTACHMENT {
            let mut rpos = 0usize;
            let attachment_id = read_len_prefixed_utf8(rec_slice, &mut rpos)?;
            let item_id = read_len_prefixed_utf8(rec_slice, &mut rpos)?;
            let file_name = read_len_prefixed_utf8(rec_slice, &mut rpos)?;
            let created_at_unix_ms = read_slice_u64_le(rec_slice, &mut rpos)?;
            let data_len_u64 = read_slice_u64_le(rec_slice, &mut rpos)?;
            let data_len = usize::try_from(data_len_u64).map_err(|_| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "attachment dataLen overflow",
                )
            })?;
            let data_end = rpos.checked_add(data_len).ok_or_else(|| {
                local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "attachment data offset overflow",
                )
            })?;
            if data_end != rec_slice.len() {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "attachment record length mismatch",
                ));
            }
            if !seen_ids.insert(attachment_id.clone()) {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    format!("duplicate attachmentId '{attachment_id}'"),
                ));
            }
            let mut data = Zeroizing::new(Vec::with_capacity(data_len));
            data.extend_from_slice(&rec_slice[rpos..data_end]);
            attachments.push(AttachmentRecord {
                attachment_id,
                item_id,
                file_name,
                created_at_unix_ms,
                data,
            });
        } else if rec_type & TLV_CRITICAL_BIT != 0 {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("unrecognized critical AttachmentSection recordType 0x{rec_type:02x}"),
            ));
        } else {
            unknown_records.push(UnknownAttachmentRecord {
                record_type: rec_type,
                payload: rec_slice.to_vec(),
            });
        }
    }

    Ok((attachments, unknown_records))
}

fn read_len_prefixed_utf8(slice: &[u8], pos: &mut usize) -> Result<String, CoreError> {
    if pos.checked_add(4).map_or(true, |end| end > slice.len()) {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "truncated attachment UTF-8 length",
        ));
    }
    let len =
        u32::from_le_bytes([slice[*pos], slice[*pos + 1], slice[*pos + 2], slice[*pos + 3]])
            as usize;
    *pos += 4;
    let end = pos.checked_add(len).ok_or_else(|| {
        local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "attachment UTF-8 length overflow",
        )
    })?;
    if end > slice.len() {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "truncated attachment UTF-8 field",
        ));
    }
    let s = std::str::from_utf8(&slice[*pos..end])
        .map_err(|_| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "invalid UTF-8 in attachment record",
            )
        })?
        .to_string();
    *pos = end;
    Ok(s)
}

fn read_slice_u64_le(slice: &[u8], pos: &mut usize) -> Result<u64, CoreError> {
    if pos.checked_add(8).map_or(true, |end| end > slice.len()) {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "truncated u64 in attachment record",
        ));
    }
    let v = u64::from_le_bytes([
        slice[*pos],
        slice[*pos + 1],
        slice[*pos + 2],
        slice[*pos + 3],
        slice[*pos + 4],
        slice[*pos + 5],
        slice[*pos + 6],
        slice[*pos + 7],
    ]);
    *pos += 8;
    Ok(v)
}

fn verify_all_blocks_mac<R: Read>(mut reader: R, k_block: &[u8; 32]) -> Result<(), CoreError> {
    let mut buf = vec![0u8; BLOCK_SIZE_BYTES];
    let mut block_index: u64 = 0;
    let mut saw_non_empty = false;
    let mut prev_was_full = true;

    loop {
        let mut mac_and_size = [0u8; 36];
        read_exact_or_corrupt(
            &mut reader,
            &mut mac_and_size,
            "missing block MAC or terminator",
        )?;
        let expected_mac = &mac_and_size[..32];
        let size = u32::from_le_bytes([
            mac_and_size[32],
            mac_and_size[33],
            mac_and_size[34],
            mac_and_size[35],
        ]) as usize;

        if size == 0 {
            if !saw_non_empty {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "empty ciphertext before terminator",
                ));
            }
            let actual_mac = compute_block_hmac(k_block, block_index, &[])?;
            if actual_mac.ct_eq(expected_mac).unwrap_u8() != 1 {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "terminator BlockHMAC verification failed",
                ));
            }
            let mut trailing = [0u8; 1];
            let extra = reader
                .read(&mut trailing)
                .map_err(|e| CoreError::Storage(format!("检查文件结尾失败: {e}")))?;
            if extra != 0 {
                return Err(local_vault_error(
                    LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                    "unexpected trailing bytes after terminator block",
                ));
            }
            return Ok(());
        }

        if !prev_was_full {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "non-final ciphertext block is smaller than 1 MiB",
            ));
        }
        if size > BLOCK_SIZE_BYTES || size % 16 != 0 {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("invalid ciphertext block size {size}"),
            ));
        }

        read_exact_or_corrupt(
            &mut reader,
            &mut buf[..size],
            "truncated ciphertext block payload",
        )?;
        let actual_mac = compute_block_hmac(k_block, block_index, &buf[..size])?;
        if actual_mac.ct_eq(expected_mac).unwrap_u8() != 1 {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("BlockHMAC verification failed at block {block_index}"),
            ));
        }

        saw_non_empty = true;
        prev_was_full = size == BLOCK_SIZE_BYTES;
        block_index += 1;
    }
}

struct ChunkedDecryptReader<R: Read> {
    reader: R,
    decryptor: Aes256CbcDec,
    k_block: Zeroizing<[u8; 32]>,
    block_index: u64,
    prev_was_full: bool,
    plaintext_buf: Zeroizing<Vec<u8>>,
    pos: usize,
    pending_tail: Option<Zeroizing<[u8; 16]>>,
    finished: bool,
}

impl<R: Read> ChunkedDecryptReader<R> {
    fn new(reader: R, k_enc: [u8; 32], k_block: [u8; 32], iv: [u8; 16]) -> Self {
        let decryptor = Aes256CbcDec::new_from_slices(&k_enc, &iv).expect("valid 32B key / 16B IV");
        Self {
            reader,
            decryptor,
            k_block: Zeroizing::new(k_block),
            block_index: 0,
            prev_was_full: true,
            plaintext_buf: Zeroizing::new(Vec::new()),
            pos: 0,
            pending_tail: None,
            finished: false,
        }
    }

    fn refill(&mut self) -> std::io::Result<()> {
        self.plaintext_buf.clear();
        self.pos = 0;

        if self.finished {
            return Ok(());
        }

        loop {
            let mut mac_and_size = [0u8; 36];
            if let Err(e) = read_exact_io(&mut self.reader, &mut mac_and_size) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e.to_string(),
                ));
            }
            let expected_mac = &mac_and_size[..32];
            let size = u32::from_le_bytes([
                mac_and_size[32],
                mac_and_size[33],
                mac_and_size[34],
                mac_and_size[35],
            ]) as usize;

            if size == 0 {
                let tail = self.pending_tail.take().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "InvalidCredentialsOrCorrupted: empty ciphertext before terminator",
                    )
                })?;
                let actual_mac = compute_block_hmac(&self.k_block, self.block_index, &[])
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
                if actual_mac.ct_eq(expected_mac).unwrap_u8() != 1 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "InvalidCredentialsOrCorrupted: terminator BlockHMAC failed",
                    ));
                }
                let mut trailing = [0u8; 1];
                if self.reader.read(&mut trailing)? != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "InvalidCredentialsOrCorrupted: unexpected trailing bytes after terminator",
                    ));
                }

                let unpadded_len = unpad_pkcs7_len(&tail).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "InvalidCredentialsOrCorrupted: invalid PKCS#7 padding",
                    )
                })?;
                self.plaintext_buf.extend_from_slice(&tail[..unpadded_len]);
                self.finished = true;
                return Ok(());
            }

            if !self.prev_was_full {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "InvalidCredentialsOrCorrupted: non-final block smaller than 1 MiB",
                ));
            }
            if size > BLOCK_SIZE_BYTES || size % 16 != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "InvalidCredentialsOrCorrupted: invalid block size",
                ));
            }

            let mut block = Zeroizing::new(vec![0u8; size]);
            read_exact_io(&mut self.reader, &mut block)?;
            let actual_mac = compute_block_hmac(&self.k_block, self.block_index, &block)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            if actual_mac.ct_eq(expected_mac).unwrap_u8() != 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "InvalidCredentialsOrCorrupted: BlockHMAC verification failed",
                ));
            }

            for chunk in block.chunks_exact_mut(16) {
                self.decryptor
                    .decrypt_block_mut(GenericArray::from_mut_slice(chunk));
            }

            if let Some(prev_tail) = self.pending_tail.take() {
                self.plaintext_buf.extend_from_slice(&*prev_tail);
            }
            if size > 16 {
                self.plaintext_buf.extend_from_slice(&block[..size - 16]);
            }
            let mut next_tail = Zeroizing::new([0u8; 16]);
            next_tail.copy_from_slice(&block[size - 16..size]);
            self.pending_tail = Some(next_tail);

            self.prev_was_full = size == BLOCK_SIZE_BYTES;
            self.block_index += 1;

            if !self.plaintext_buf.is_empty() {
                return Ok(());
            }
        }
    }
}

impl<R: Read> Read for ChunkedDecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.plaintext_buf.len() {
            if self.finished {
                return Ok(0);
            }
            self.refill()?;
        }
        let avail = self.plaintext_buf.len() - self.pos;
        let to_copy = avail.min(out.len());
        out[..to_copy].copy_from_slice(&self.plaintext_buf[self.pos..self.pos + to_copy]);
        self.pos += to_copy;
        Ok(to_copy)
    }
}

fn read_uncompressed_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 32 * 1024]);
    let mut total = 0usize;
    loop {
        let n = reader.read(&mut *buf).map_err(|_| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "stream decryption failed",
            )
        })?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n).ok_or_else(|| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "payload size overflow",
            )
        })?;
        if total > max_bytes {
            return Err(local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                format!("payload exceeded {max_bytes} byte limit"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn unpad_pkcs7_len(block: &[u8; 16]) -> Option<usize> {
    let pad = block[15] as usize;
    if pad == 0 || pad > 16 {
        return None;
    }
    let mut diff: u8 = 0;
    for (idx, &b) in block.iter().enumerate() {
        if idx >= 16 - pad {
            diff |= b ^ (pad as u8);
        }
    }
    if diff == 0 {
        Some(16 - pad)
    } else {
        None
    }
}

fn compute_hmac_sha256(key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], CoreError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| CoreError::Crypto(format!("HMAC 初始化失败: {e}")))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn compute_block_hmac(
    k_block: &[u8; 32],
    block_index: u64,
    ciphertext: &[u8],
) -> Result<[u8; 32], CoreError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(k_block)
        .map_err(|e| CoreError::Crypto(format!("BlockHMAC 初始化失败: {e}")))?;
    mac.update(BLOCK_MAC_DOMAIN);
    mac.update(&block_index.to_le_bytes());
    mac.update(&(ciphertext.len() as u32).to_le_bytes());
    mac.update(ciphertext);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn read_exact_or_corrupt<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    msg: &str,
) -> Result<(), CoreError> {
    reader.read_exact(buf).map_err(|_| {
        local_vault_error(LocalVaultErrorCode::InvalidCredentialsOrCorrupted, msg)
    })
}

fn read_exact_io<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<()> {
    reader.read_exact(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "InvalidCredentialsOrCorrupted: unexpected EOF in ciphertext stream",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_vault::crypto::{
        extract_local_vault_error_code, generate_keepass_xml_v2_key_file, parse_key_file_bytes,
        ARGON2ID_UUID, ARGON2_VERSION_19,
    };

    fn fast_kdf() -> LocalKdfParams {
        LocalKdfParams {
            algorithm_uuid: ARGON2ID_UUID,
            salt: vec![0x11; 32],
            iterations: 1,
            memory_mib: 16,
            parallelism: 1,
            version: ARGON2_VERSION_19,
        }
    }

    fn sample_vault_id() -> [u8; 16] {
        [
            0x7f, 0x3c, 0x2d, 0x8a, 0x4e, 0x11, 0x4b, 0x90, 0x8c, 0x5f, 0x22, 0xa1, 0xb4, 0xc8,
            0xd9, 0xe0,
        ]
    }

    fn empty_vault_json(vault_id: &[u8; 16]) -> Vec<u8> {
        let vid = vault_id_to_hex(vault_id);
        serde_json::to_vec(&serde_json::json!({
            "schema": INNER_SCHEMA_KSL1,
            "vaultId": vid,
            "name": "Empty Vault",
            "nameUpdatedAt": "2026-11-29T02:00:00.000Z",
            "createdAt": "2026-11-29T02:00:00.000Z",
            "updatedAt": "2026-11-29T02:00:00.000Z",
            "revision": 1,
            "vaults": [{
                "id": "personal",
                "name": "个人",
                "icon": "user",
                "color": "#0572EC",
                "isDefault": true,
                "travelSafe": true,
                "createdAt": "2026-11-29T02:00:00.000Z",
                "updatedAt": "2026-11-29T02:00:00.000Z"
            }],
            "items": [],
            "deletedItems": [],
            "deletedVaults": [],
            "itemHistory": [],
            "generatorHistory": [],
            "settings": {
                "autoLockMinutes": 15,
                "clipboardClearSeconds": 30,
                "trashAutoPurgeDays": 30,
                "historyKeepPerItem": 10,
                "settingsUpdatedAt": "2026-11-29T02:00:00.000Z"
            }
        }))
        .unwrap()
    }

    fn make_500_items_json(vault_id: &[u8; 16]) -> Vec<u8> {
        let items: Vec<serde_json::Value> = (0..500)
            .map(|i| {
                serde_json::json!({
                    "id": format!("item-{i:04}"),
                    "vaultId": "personal",
                    "title": format!("Account #{i}"),
                    "username": format!("user{i}@example.com"),
                    "password": format!("P@ssw0rd-{i}-secret-value!"),
                    "url": format!("https://service{i}.example.com/login"),
                    "notes": format!("Deterministic notes payload for item {i}"),
                    "tags": ["work", "sync"],
                    "updatedAt": "2026-11-29T11:50:00.000Z"
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schema": INNER_SCHEMA_KSL1,
            "vaultId": Uuid::from_bytes(*vault_id).to_string(),
            "name": "500-Item Vault",
            "revision": 42,
            "items": items
        }))
        .unwrap()
    }

    #[test]
    fn roundtrip_empty_and_500_items_with_multiblock_attachments() {
        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("pw-empty", None, &kdf).unwrap();

        // 1. Empty vault round-trip (gzip & none)
        let empty_json = empty_vault_json(&vid);
        for comp in [CompressionAlgorithm::Gzip, CompressionAlgorithm::None] {
            let encoded = encode_ksl1(vid, 0, comp, false, &kdf, &km, &empty_json, &[], &[]).unwrap();
            let info = inspect_header_bytes(&encoded).unwrap();
            assert_eq!(info.vault_id, vault_id_to_hex(&vid));
            assert_eq!(info.format_major, 1);
            assert_eq!(info.format_minor, 0);
            assert!(!info.requires_key_file);
            assert!(info.kdf_params.within_limits);

            let decoded = decode_ksl1_bytes(
                &encoded,
                LocalVaultAuth::Password {
                    master_password: "pw-empty",
                    key_file: None,
                },
            )
            .unwrap();
            assert_eq!(&*decoded.body_json, empty_json.as_slice());
            assert!(decoded.attachments.is_empty());
        }

        // 2. 500 items + multi-block (> 2 MiB incompressible) attachments
        let body_500 = make_500_items_json(&vid);
        // Pseudo-random incompressible bytes so compressed size exceeds 2 MiB (> 2 blocks of 1 MiB)
        let mut att1_data = vec![0u8; 2_300_000];
        let mut rng_state: u64 = 0x1234_5678_9abc_def0;
        for b in &mut att1_data {
            rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (rng_state >> 56) as u8;
        }
        let attachments = vec![
            AttachmentRecord {
                attachment_id: "1pux-att-alpha".to_string(),
                item_id: "item-0001".to_string(),
                file_name: "recovery-key.bin".to_string(),
                created_at_unix_ms: 1732845600123,
                data: Zeroizing::new(att1_data),
            },
            AttachmentRecord {
                attachment_id: "bw-att-beta".to_string(),
                item_id: "item-0499".to_string(),
                file_name: "证书.pem".to_string(),
                created_at_unix_ms: 1732845600999,
                data: Zeroizing::new(b"-----BEGIN CERTIFICATE-----\nMIIB...\n".to_vec()),
            },
        ];

        let encoded = encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &body_500,
            &attachments,
            &[],
        )
        .unwrap();

        let decoded = decode_ksl1_bytes(&encoded, LocalVaultAuth::TransformedKey(&km)).unwrap();
        assert_eq!(&*decoded.body_json, body_500.as_slice());
        assert_eq!(decoded.attachments.len(), 2);
        assert_eq!(decoded.attachments[0], attachments[0]);
        assert_eq!(decoded.attachments[1], attachments[1]);
    }

    #[test]
    fn wrong_password_missing_and_wrong_keyfile_fail_at_header_mac() {
        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let (_, kf) = generate_keepass_xml_v2_key_file();
        let km = derive_local_transformed_key("correct-pw", Some(&*kf), &kdf).unwrap();
        let body = empty_vault_json(&vid);
        let encoded = encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            true,
            &kdf,
            &km,
            &body,
            &[],
            &[],
        )
        .unwrap();

        // Missing key file -> KeyFileRequired before Argon2
        let err_missing = decode_ksl1_bytes(
            &encoded,
            LocalVaultAuth::Password {
                master_password: "correct-pw",
                key_file: None,
            },
        )
        .err()
        .unwrap();
        assert_eq!(
            extract_local_vault_error_code(&err_missing),
            Some(LocalVaultErrorCode::KeyFileRequired)
        );

        // Wrong password -> InvalidCredentialsOrCorrupted
        let err_pw = decode_ksl1_bytes(
            &encoded,
            LocalVaultAuth::Password {
                master_password: "wrong-pw",
                key_file: Some(&*kf),
            },
        )
        .err()
        .unwrap();
        assert_eq!(
            extract_local_vault_error_code(&err_pw),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );

        // Wrong key file -> InvalidCredentialsOrCorrupted
        let wrong_kf = [0x99u8; 32];
        let err_kf = decode_ksl1_bytes(
            &encoded,
            LocalVaultAuth::Password {
                master_password: "correct-pw",
                key_file: Some(&wrong_kf),
            },
        )
        .err()
        .unwrap();
        assert_eq!(
            extract_local_vault_error_code(&err_kf),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );
    }

    #[test]
    fn tampering_magic_version_kdf_headersha_headerhmac_and_blocks_all_rejected() {
        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("tamper-pw", None, &kdf).unwrap();
        let body = empty_vault_json(&vid);

        // Build > 2 MiB container so we have >= 3 ciphertext blocks for swap/tamper tests
        let mut att_data = vec![0u8; 2_200_000];
        let mut s: u64 = 0xfeed_face_cafe_beef;
        for b in &mut att_data {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (s >> 56) as u8;
        }
        let att = AttachmentRecord {
            attachment_id: "att-1".to_string(),
            item_id: "item-1".to_string(),
            file_name: "big.bin".to_string(),
            created_at_unix_ms: 1000,
            data: Zeroizing::new(att_data),
        };
        let encoded = encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &body,
            &[att],
            &[],
        )
        .unwrap();
        let header = inspect_header_reader(encoded.as_slice()).unwrap();
        let hdr_len = header.header_bytes.len();
        let sha_off = hdr_len;
        let hmac_off = hdr_len + 32;
        let blocks_off = hdr_len + 64;

        let assert_corrupt = |mutated: Vec<u8>, label: &str| {
            let res = decode_ksl1_bytes(&mutated, LocalVaultAuth::TransformedKey(&km));
            assert!(res.is_err(), "{label} should fail");
            assert_eq!(
                extract_local_vault_error_code(&res.err().unwrap()),
                Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted),
                "{label} unexpected error code"
            );
        };

        // 1. Flip 1 bit in Magic
        let mut m = encoded.clone();
        m[0] ^= 0x01;
        assert_corrupt(m, "magic flip");

        // 2. Major version > 1 -> UnsupportedMajorVersion
        let mut m = encoded.clone();
        m[8] = 2;
        let err_ver = decode_ksl1_bytes(&m, LocalVaultAuth::TransformedKey(&km))
            .err()
            .unwrap();
        assert_eq!(
            extract_local_vault_error_code(&err_ver),
            Some(LocalVaultErrorCode::UnsupportedMajorVersion)
        );

        // 3. Flip 1 bit inside KDF salt in header
        let mut m = encoded.clone();
        let salt_pos = m.windows(32).position(|w| w == [0x11; 32]).unwrap();
        m[salt_pos] ^= 0x01;
        assert_corrupt(m, "KDF salt flip");

        // 4. Flip 1 bit in HeaderSHA256
        let mut m = encoded.clone();
        m[sha_off + 5] ^= 0x80;
        assert_corrupt(m, "HeaderSHA256 flip");

        // 5. Flip 1 bit in HeaderHMAC
        let mut m = encoded.clone();
        m[hmac_off + 10] ^= 0x04;
        assert_corrupt(m, "HeaderHMAC flip");

        // 6. Flip 1 bit in block 0 ciphertext
        let mut m = encoded.clone();
        m[blocks_off + 36 + 100] ^= 0x01;
        assert_corrupt(m, "block 0 ciphertext flip");

        // 7. Swap block 0 and block 1 (both are 36 + 1,048,576 bytes)
        let block_total = 36 + BLOCK_SIZE_BYTES;
        let mut m = encoded.clone();
        let (b0, rest) = m[blocks_off..].split_at_mut(block_total);
        let b1 = &mut rest[..block_total];
        b0.swap_with_slice(b1);
        assert_corrupt(m, "swap block 0 and block 1");

        // 8. Truncate to half block
        let m = encoded[..blocks_off + 500_000].to_vec();
        assert_corrupt(m, "truncate half block");

        // 9. Delete Size = 0 terminator (last 36 bytes)
        let m = encoded[..encoded.len() - 36].to_vec();
        assert_corrupt(m, "missing terminator");

        // 10. Append single 0x00 trailing byte after terminator
        let mut m = encoded.clone();
        m.push(0x00);
        assert_corrupt(m, "trailing 0x00 byte");

        // 11. Non-final block < 1 MiB (even with valid BlockHMACs!)
        let wk = derive_local_working_keys(&km, &header.master_seed).unwrap();
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&header.header_bytes);
        crafted.extend_from_slice(&header.header_sha256);
        crafted.extend_from_slice(&header.header_hmac);
        let small_c0 = [0xAAu8; 16];
        let small_c1 = [0xBBu8; 16];
        crafted.extend_from_slice(&compute_block_hmac(wk.k_block(), 0, &small_c0).unwrap());
        crafted.extend_from_slice(&16u32.to_le_bytes());
        crafted.extend_from_slice(&small_c0);
        crafted.extend_from_slice(&compute_block_hmac(wk.k_block(), 1, &small_c1).unwrap());
        crafted.extend_from_slice(&16u32.to_le_bytes());
        crafted.extend_from_slice(&small_c1);
        crafted.extend_from_slice(&compute_block_hmac(wk.k_block(), 2, &[]).unwrap());
        crafted.extend_from_slice(&0u32.to_le_bytes());
        assert_corrupt(crafted, "non-final block smaller than 1 MiB");
    }

    #[test]
    fn kdf_limits_exceeded_inspected_and_rejected_before_argon2() {
        let vid = sample_vault_id();
        let master_seed = [0x22u8; 32];
        let iv = [0x33u8; 16];
        // Manually build an outer header with M = 4096, I = 1000
        let bad_kdf = LocalKdfParams {
            algorithm_uuid: ARGON2ID_UUID,
            salt: vec![0x11; 32],
            iterations: 1000,
            memory_mib: 4096,
            parallelism: 4,
            version: ARGON2_VERSION_19,
        };
        let mut kdf_dict = Vec::new();
        kdf_dict.extend_from_slice(&1u16.to_le_bytes());
        for (vt, name, val) in [
            (0x42u8, "$UUID", ARGON2ID_UUID.as_slice()),
            (0x42u8, "S", bad_kdf.salt.as_slice()),
            (0x04u8, "I", &bad_kdf.iterations.to_le_bytes()),
            (0x04u8, "M", &bad_kdf.memory_mib.to_le_bytes()),
            (0x04u8, "P", &bad_kdf.parallelism.to_le_bytes()),
            (0x04u8, "V", &bad_kdf.version.to_le_bytes()),
        ] {
            kdf_dict.push(vt);
            kdf_dict.extend_from_slice(&(name.len() as u32).to_le_bytes());
            kdf_dict.extend_from_slice(name.as_bytes());
            kdf_dict.extend_from_slice(&(val.len() as u32).to_le_bytes());
            kdf_dict.extend_from_slice(val);
        }
        kdf_dict.push(0x00);

        let mut hdr = Vec::new();
        hdr.extend_from_slice(&KSVL_MAGIC);
        hdr.extend_from_slice(&KSL1_FAMILY);
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes());
        write_tlv_field(&mut hdr, OUTER_TAG_CIPHER, &CIPHER_AES256_CBC_UUID).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_COMPRESSION, &1u32.to_le_bytes()).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_MASTER_SEED, &master_seed).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_ENCRYPTION_IV, &iv).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_KDF_PARAMS, &kdf_dict).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_FLAGS, &0u32.to_le_bytes()).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_VAULT_ID, &vid).unwrap();
        write_tlv_field(&mut hdr, OUTER_TAG_END, &[]).unwrap();

        let sha: [u8; 32] = Sha256::digest(&hdr).into();
        let mut container = hdr;
        container.extend_from_slice(&sha);
        container.extend_from_slice(&[0u8; 32]); // dummy HMAC

        let info = inspect_header_bytes(&container).unwrap();
        assert_eq!(info.kdf_params.memory_mib, 4096);
        assert_eq!(info.kdf_params.iterations, 1000);
        assert!(!info.kdf_params.within_limits);

        let start = std::time::Instant::now();
        let err = decode_ksl1_bytes(
            &container,
            LocalVaultAuth::Password {
                master_password: "any",
                key_file: None,
            },
        )
        .err()
        .unwrap();
        assert!(start.elapsed().as_millis() < 200);
        assert_eq!(
            extract_local_vault_error_code(&err),
            Some(LocalVaultErrorCode::KdfLimitsExceeded)
        );
    }

    #[test]
    fn gzip_bomb_over_256_mib_rejected_safely() {
        // Craft a valid encrypted container whose gzip payload decompresses to 256 MiB + 64 KiB
        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("bomb-pw", None, &kdf).unwrap();
        let master_seed = [0x12u8; 32];
        let iv = [0x34u8; 16];
        let wk = derive_local_working_keys(&km, &master_seed).unwrap();

        let bomb_size = MAX_DECOMPRESSED_BYTES + 64 * 1024;
        let compressed = {
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            let zeros = vec![0u8; 1024 * 1024];
            let mut written = 0usize;
            while written < bomb_size {
                let n = (bomb_size - written).min(zeros.len());
                enc.write_all(&zeros[..n]).unwrap();
                written += n;
            }
            enc.finish().unwrap()
        };

        let ciphertext = encrypt_aes256_cbc_pkcs7(&compressed, wk.k_enc(), &iv).unwrap();
        let header_bytes = build_outer_header_bytes(
            ContainerFamily::Ksl1,
            0,
            CompressionAlgorithm::Gzip,
            master_seed,
            iv,
            &kdf,
            false,
            vid,
        )
        .unwrap();
        let header_sha256: [u8; 32] = Sha256::digest(&header_bytes).into();
        let header_hmac = compute_hmac_sha256(wk.k_header(), &header_bytes).unwrap();

        let mut container = Vec::new();
        container.extend_from_slice(&header_bytes);
        container.extend_from_slice(&header_sha256);
        container.extend_from_slice(&header_hmac);
        let mut idx = 0u64;
        for chunk in ciphertext.chunks(BLOCK_SIZE_BYTES) {
            container.extend_from_slice(&compute_block_hmac(wk.k_block(), idx, chunk).unwrap());
            container.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            container.extend_from_slice(chunk);
            idx += 1;
        }
        container.extend_from_slice(&compute_block_hmac(wk.k_block(), idx, &[]).unwrap());
        container.extend_from_slice(&0u32.to_le_bytes());

        let err = decode_ksl1_bytes(&container, LocalVaultAuth::TransformedKey(&km))
            .err()
            .unwrap();
        assert_eq!(
            extract_local_vault_error_code(&err),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );
    }

    #[test]
    fn nfc_nfd_credential_change_and_keyfile_unlock_roundtrip() {
        let vid = sample_vault_id();
        let kdf1 = fast_kdf();
        let km1 = derive_local_transformed_key("caf\u{00e9}-pw", None, &kdf1).unwrap();
        let body = empty_vault_json(&vid);
        let encoded1 = encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf1,
            &km1,
            &body,
            &[],
            &[],
        )
        .unwrap();

        // Unlock with NFD form of the same password
        let decoded = decode_ksl1_bytes(
            &encoded1,
            LocalVaultAuth::Password {
                master_password: "cafe\u{0301}-pw",
                key_file: None,
            },
        )
        .unwrap();
        assert_eq!(&*decoded.body_json, body.as_slice());

        // Change credentials -> new random salt, MasterSeed, EncryptionIV
        let (_, kf2) = generate_keepass_xml_v2_key_file();
        let kdf2 = LocalKdfParams::new_random(1, 16, 1).unwrap();
        assert_ne!(kdf1.salt, kdf2.salt);
        let km2 = derive_local_transformed_key("new-pw", Some(&*kf2), &kdf2).unwrap();
        let encoded2 = encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            true,
            &kdf2,
            &km2,
            &body,
            &[],
            &[],
        )
        .unwrap();
        let h1 = inspect_header_reader(encoded1.as_slice()).unwrap();
        let h2 = inspect_header_reader(encoded2.as_slice()).unwrap();
        assert_ne!(h1.kdf_params.salt, h2.kdf_params.salt);
        assert_ne!(h1.master_seed, h2.master_seed);
        assert_ne!(h1.encryption_iv, h2.encryption_iv);

        // Old password cannot unlock new file
        assert!(decode_ksl1_bytes(
            &encoded2,
            LocalVaultAuth::Password {
                master_password: "caf\u{00e9}-pw",
                key_file: Some(&*kf2),
            }
        )
        .is_err());

        // New password + key file succeeds
        let decoded2 = decode_ksl1_bytes(
            &encoded2,
            LocalVaultAuth::Password {
                master_password: "new-pw",
                key_file: Some(&*kf2),
            },
        )
        .unwrap();
        assert_eq!(&*decoded2.body_json, body.as_slice());
    }

    #[test]
    fn vault_id_mismatch_and_ksj1_journal_checks() {
        let vid_a = sample_vault_id();
        let vid_b = [0xAAu8; 16];
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("pw", None, &kdf).unwrap();

        // 1. Mismatched BodyJSON vaultId vs outer VaultId
        let mismatched_body = empty_vault_json(&vid_b);
        let err = encode_ksl1(
            vid_a,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &mismatched_body,
            &[],
            &[],
        )
        .unwrap_err();
        assert_eq!(
            extract_local_vault_error_code(&err),
            Some(LocalVaultErrorCode::VaultIdMismatch)
        );

        // 2. KSJ1 journal round-trip and VaultIdMismatch against another vault
        let journal_json = serde_json::to_vec(&serde_json::json!({
            "schema": INNER_SCHEMA_KSJ1,
            "vaultId": Uuid::from_bytes(vid_a).to_string(),
            "createdAt": "2026-11-29T12:00:00.000Z",
            "deviceLabel": "iPhone",
            "ops": [{ "op": "upsert_item", "item": { "id": "new-1" } }]
        }))
        .unwrap();

        let ksj = encode_ksj1(
            vid_a,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &journal_json,
        )
        .unwrap();
        let decoded_ksj = decode_ksj1_bytes(&ksj, LocalVaultAuth::TransformedKey(&km), &vid_a).unwrap();
        assert_eq!(decoded_ksj.header.family, ContainerFamily::Ksj1);
        assert_eq!(&*decoded_ksj.body_json, journal_json.as_slice());

        let err_ksj_mismatch =
            decode_ksj1_bytes(&ksj, LocalVaultAuth::TransformedKey(&km), &vid_b)
                .err()
                .unwrap();
        assert_eq!(
            extract_local_vault_error_code(&err_ksj_mismatch),
            Some(LocalVaultErrorCode::VaultIdMismatch)
        );
    }

    #[test]
    fn read_verified_working_body_only_stops_before_trailing_attachment_blocks() {
        struct BoundedGuardReader<'a> {
            data: &'a [u8],
            pos: usize,
            max_allowed_read: usize,
        }
        impl<'a> Read for BoundedGuardReader<'a> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.max_allowed_read {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "read beyond block 0 into trailing attachments!",
                    ));
                }
                let avail = (self.max_allowed_read - self.pos).min(self.data.len() - self.pos);
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("pw", None, &kdf).unwrap();
        let body = empty_vault_json(&vid);

        // 2.5 MiB incompressible attachment -> spans 3 ciphertext blocks (> 2.5 MiB total)
        let mut att_data = vec![0u8; 2_500_000];
        let mut s: u64 = 0x9988_7766_5544_3322;
        for b in &mut att_data {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (s >> 56) as u8;
        }
        let att = AttachmentRecord {
            attachment_id: "att-big".to_string(),
            item_id: "item-1".to_string(),
            file_name: "big.dat".to_string(),
            created_at_unix_ms: 12345,
            data: Zeroizing::new(att_data),
        };
        let encoded = encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &body,
            &[att],
            &[],
        )
        .unwrap();
        let hdr = inspect_header_reader(encoded.as_slice()).unwrap();
        let block0_end = hdr.header_bytes.len() + 64 + 36 + BLOCK_SIZE_BYTES;
        assert!(encoded.len() > block0_end + BLOCK_SIZE_BYTES);

        // Restrict reader strictly to header + block 0! Any attempt to read block 1+ errors.
        let guard = BoundedGuardReader {
            data: &encoded,
            pos: 0,
            max_allowed_read: block0_end,
        };
        let body_only =
            read_verified_working_body_only(guard, LocalVaultAuth::TransformedKey(&km)).unwrap();
        assert_eq!(&*body_only.body_json, body.as_slice());
        assert_eq!(body_only.inner_header.schema, INNER_SCHEMA_KSL1);
    }

    #[test]
    fn kdbx_magic_detection_and_tlv_forward_compatibility() {
        for sig in [KDBX_SIG_V3_V4, KDBX_SIG_V2, KDBX_SIG_V1] {
            let mut kdbx = sig.to_vec();
            kdbx.extend_from_slice(&[0u8; 32]);
            let err_inspect = inspect_header_bytes(&kdbx).unwrap_err();
            assert_eq!(
                extract_local_vault_error_code(&err_inspect),
                Some(LocalVaultErrorCode::KdbxDetected)
            );
            let err_decode = decode_ksl1_bytes(
                &kdbx,
                LocalVaultAuth::Password {
                    master_password: "pw",
                    key_file: None,
                },
            )
            .err()
            .unwrap();
            assert_eq!(
                extract_local_vault_error_code(&err_decode),
                Some(LocalVaultErrorCode::KdbxDetected)
            );
        }

        // Verify 0x08 Revision is never emitted & critical/non-critical TLV + higher Minor rules
        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("pw", None, &kdf).unwrap();
        let body = empty_vault_json(&vid);
        let unk_rec = UnknownAttachmentRecord {
            record_type: 0x02,
            payload: b"future-record-v1.1".to_vec(),
        };
        let encoded = encode_ksl1(
            vid,
            2, // higher minor version 1.2
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &body,
            &[],
            &[unk_rec.clone()],
        )
        .unwrap();

        let decoded = decode_ksl1_bytes(&encoded, LocalVaultAuth::TransformedKey(&km)).unwrap();
        assert_eq!(decoded.header.format_minor, 2);
        assert_eq!(decoded.unknown_attachment_records, vec![unk_rec]);
        // Re-check 0x08 tag is not emitted in outer TLV tags
        assert!(encoded.len() > 20);
        // Walk outer TLV tags from offset 12 to End
        let mut pos = 12usize;
        while pos < decoded.header.header_bytes.len() {
            let tag = decoded.header.header_bytes[pos];
            let len = u32::from_le_bytes([
                decoded.header.header_bytes[pos + 1],
                decoded.header.header_bytes[pos + 2],
                decoded.header.header_bytes[pos + 3],
                decoded.header.header_bytes[pos + 4],
            ]) as usize;
            assert_ne!(tag, 0x08, "0x08 Revision must never be emitted");
            pos += 5 + len;
            if tag == 0x00 {
                break;
            }
        }
    }

    #[test]
    fn duplicate_attachment_id_and_critical_unknown_tlv_rejected() {
        let vid = sample_vault_id();
        let kdf = fast_kdf();
        let km = derive_local_transformed_key("pw", None, &kdf).unwrap();
        let body = empty_vault_json(&vid);

        // Duplicate attachmentId rejected on encode
        let dup = AttachmentRecord {
            attachment_id: "dup-1".to_string(),
            item_id: "item-1".to_string(),
            file_name: "a.txt".to_string(),
            created_at_unix_ms: 1,
            data: Zeroizing::new(b"hi".to_vec()),
        };
        assert!(encode_ksl1(
            vid,
            0,
            CompressionAlgorithm::Gzip,
            false,
            &kdf,
            &km,
            &body,
            &[dup.clone(), dup],
            &[],
        )
        .is_err());

        // Critical unknown outer TLV tag (0x89) rejected
        let mut raw = Vec::new();
        raw.extend_from_slice(&KSVL_MAGIC);
        raw.extend_from_slice(&KSL1_FAMILY);
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        write_tlv_field(&mut raw, 0x89, b"critical").unwrap();
        write_tlv_field(&mut raw, OUTER_TAG_END, &[]).unwrap();
        assert_eq!(
            extract_local_vault_error_code(&inspect_header_bytes(&raw).unwrap_err()),
            Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
        );
    }

    #[test]
    fn deterministic_v1_fixture_vectors_decode_cleanly() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("local_vault");

        let pw_only_bytes = std::fs::read(dir.join("v1_password_only.keysmith")).unwrap();
        let info1 = inspect_header_bytes(&pw_only_bytes).unwrap();
        assert_eq!(info1.vault_id, "7f3c2d8a4e114b908c5f22a1b4c8d9e0");
        assert!(!info1.requires_key_file);

        // Unlock with NFD form of password ("café")
        let dec1 = decode_ksl1_bytes(
            &pw_only_bytes,
            LocalVaultAuth::Password {
                master_password: "correct-horse-battery-staple-cafe\u{0301}",
                key_file: None,
            },
        )
        .unwrap();
        assert_eq!(dec1.attachments.len(), 1);
        assert_eq!(dec1.attachments[0].attachment_id, "att-vector-01");
        assert_eq!(&*dec1.attachments[0].data, b"deterministic-attachment-payload-v1");

        // Key-file fixture
        let kf_xml = std::fs::read(dir.join("v1_keyfile.xml")).unwrap();
        let f_key = parse_key_file_bytes(&kf_xml).unwrap();
        let kf_vault_bytes = std::fs::read(dir.join("v1_with_keyfile.keysmith")).unwrap();
        let info2 = inspect_header_bytes(&kf_vault_bytes).unwrap();
        assert_eq!(info2.vault_id, "0102030405060708090a0b0c0d0e0f10");
        assert!(info2.requires_key_file);
        let dec2 = decode_ksl1_bytes(
            &kf_vault_bytes,
            LocalVaultAuth::Password {
                master_password: "keyfile-protected-vault-password",
                key_file: Some(&*f_key),
            },
        )
        .unwrap();
        assert_eq!(dec2.header.format_major, 1);
        assert_eq!(dec2.header.format_minor, 0);

        // KSJ1 journal fixture
        let ksj_bytes = std::fs::read(dir.join("v1_journal.ksj")).unwrap();
        let expected_vid = parse_vault_id_str("7f3c2d8a4e114b908c5f22a1b4c8d9e0").unwrap();
        let dec_ksj = decode_ksj1_bytes(
            &ksj_bytes,
            LocalVaultAuth::Password {
                master_password: "correct-horse-battery-staple-caf\u{00e9}",
                key_file: None,
            },
            &expected_vid,
        )
        .unwrap();
        assert_eq!(dec_ksj.header.family, ContainerFamily::Ksj1);
        assert_eq!(dec_ksj.inner_header.schema, INNER_SCHEMA_KSJ1);
    }
}
