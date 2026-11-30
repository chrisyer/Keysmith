use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    engine::general_purpose::STANDARD as B64,
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::{Oaep, RsaPrivateKey};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CoreError;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const KDF_PBKDF2_SHA256: u8 = 0;
pub const KDF_ARGON2ID: u8 = 1;

pub const MIN_PBKDF2_ITERATIONS: u32 = 5_000;
pub const RECOMMENDED_PBKDF2_ITERATIONS: u32 = 600_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

pub const MIN_ARGON2_ITERATIONS: u32 = 2;
pub const MAX_ARGON2_ITERATIONS: u32 = 20;
pub const MIN_ARGON2_MEMORY_MIB: u32 = 15;
pub const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfConfig {
    #[serde(alias = "Kdf")]
    pub kdf: u8,
    #[serde(alias = "KdfIterations")]
    pub kdf_iterations: u32,
    #[serde(default, alias = "KdfMemory", skip_serializing_if = "Option::is_none")]
    pub kdf_memory: Option<u32>,
    #[serde(default, alias = "KdfParallelism", skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
}

impl Default for KdfConfig {
    fn default() -> Self {
        Self {
            kdf: KDF_ARGON2ID,
            kdf_iterations: 3,
            kdf_memory: Some(64),
            kdf_parallelism: Some(4),
        }
    }
}

impl KdfConfig {
    pub fn pbkdf2_default() -> Self {
        Self {
            kdf: KDF_PBKDF2_SHA256,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self.kdf {
            KDF_ARGON2ID => "Argon2id",
            _ => "PBKDF2",
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        match self.kdf {
            KDF_PBKDF2_SHA256 => {
                if self.kdf_iterations < MIN_PBKDF2_ITERATIONS
                    || self.kdf_iterations > MAX_PBKDF2_ITERATIONS
                {
                    return Err(CoreError::Validation(format!(
                        "PBKDF2 迭代次数必须位于 {MIN_PBKDF2_ITERATIONS} 到 {MAX_PBKDF2_ITERATIONS} 之间（当前为 {}）",
                        self.kdf_iterations
                    )));
                }
            }
            KDF_ARGON2ID => {
                let mem = self.kdf_memory.unwrap_or(64);
                let par = self.kdf_parallelism.unwrap_or(4);
                if self.kdf_iterations < MIN_ARGON2_ITERATIONS
                    || self.kdf_iterations > MAX_ARGON2_ITERATIONS
                    || mem < MIN_ARGON2_MEMORY_MIB
                    || mem > MAX_ARGON2_MEMORY_MIB
                    || par < MIN_ARGON2_PARALLELISM
                    || par > MAX_ARGON2_PARALLELISM
                {
                    return Err(CoreError::Validation(
                        "Argon2id KDF 参数超出安全边界（需满足 iterations 2..=20, memory 15..=1024 MiB, parallelism 1..=16）".to_string(),
                    ));
                }
            }
            other => {
                return Err(CoreError::Validation(format!("不支持的 KDF 类型: {other}")));
            }
        }
        Ok(())
    }

    pub fn validate_for_registration(&self) -> Result<(), CoreError> {
        self.validate()?;
        match self.kdf {
            KDF_PBKDF2_SHA256 => {
                if self.kdf_iterations < RECOMMENDED_PBKDF2_ITERATIONS {
                    return Err(CoreError::Validation(format!(
                        "新账户 PBKDF2 迭代次数至少为 {RECOMMENDED_PBKDF2_ITERATIONS}"
                    )));
                }
            }
            KDF_ARGON2ID => {
                let mem = self.kdf_memory.unwrap_or(64);
                if self.kdf_iterations < 3 || mem < 64 {
                    return Err(CoreError::Validation(
                        "新账户 Argon2id 参数至少需要 3 轮迭代与 64 MiB 内存".to_string(),
                    ));
                }
            }
            _ => unreachable!("validated above"),
        }
        Ok(())
    }
}

/// 32-byte Master Key derived from Master Password + normalized Email.
/// Intentionally does NOT implement Debug or Serialize.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 64-byte Stretched Master Key (32B enc_key + 32B mac_key) expanded via HKDF-SHA256.
pub struct StretchedMasterKey {
    enc_key: Zeroizing<[u8; 32]>,
    mac_key: Zeroizing<[u8; 32]>,
}

impl StretchedMasterKey {
    pub fn enc_key(&self) -> &[u8; 32] {
        &self.enc_key
    }

    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }
}

/// 64-byte User Symmetric Key (32B enc_key + 32B mac_key) used for vault cipher/folder encryption.
#[derive(Clone)]
pub struct UserSymmetricKey {
    enc_key: Zeroizing<[u8; 32]>,
    mac_key: Zeroizing<[u8; 32]>,
}

impl UserSymmetricKey {
    pub fn generate() -> Self {
        let mut enc = Zeroizing::new([0u8; 32]);
        let mut mac = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *enc);
        OsRng.fill_bytes(&mut *mac);
        Self {
            enc_key: enc,
            mac_key: mac,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != 64 {
            return Err(CoreError::Crypto(format!(
                "UserSymmetricKey 长度必须为 64 字节，实际为 {}",
                bytes.len()
            )));
        }
        let mut enc = Zeroizing::new([0u8; 32]);
        let mut mac = Zeroizing::new([0u8; 32]);
        enc.copy_from_slice(&bytes[..32]);
        mac.copy_from_slice(&bytes[32..]);
        Ok(Self {
            enc_key: enc,
            mac_key: mac,
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&*self.enc_key);
        out[32..].copy_from_slice(&*self.mac_key);
        out
    }

    pub fn enc_key(&self) -> &[u8; 32] {
        &self.enc_key
    }

    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    pub fn encrypt_string(&self, plaintext: &str) -> Result<String, CoreError> {
        encrypt_bytes(plaintext.as_bytes(), &self.enc_key, &self.mac_key)
    }

    pub fn decrypt_string(&self, enc_str: &str) -> Result<Zeroizing<String>, CoreError> {
        decrypt_string(enc_str, &self.enc_key, &self.mac_key)
    }

    pub fn decrypt_string_authenticated(&self, enc_str: &str) -> Result<Zeroizing<String>, CoreError> {
        decrypt_string_authenticated(enc_str, &self.enc_key, &self.mac_key)
    }
}

/// Normalize email per Bitwarden specification before KDF salting.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Derive 32-byte Master Key from Master Password + email + KdfConfig.
pub fn derive_master_key(
    master_password: &str,
    email: &str,
    kdf: &KdfConfig,
) -> Result<MasterKey, CoreError> {
    kdf.validate()?;
    let normalized = normalize_email(email);
    let mut out = Zeroizing::new([0u8; 32]);

    match kdf.kdf {
        KDF_PBKDF2_SHA256 => {
            pbkdf2_hmac::<Sha256>(
                master_password.as_bytes(),
                normalized.as_bytes(),
                kdf.kdf_iterations,
                &mut *out,
            );
        }
        KDF_ARGON2ID => {
            // Bitwarden Argon2id uses SHA-256(lowercase(email)) as the 32-byte salt
            let salt = Sha256::digest(normalized.as_bytes());
            let mem_kib = kdf.kdf_memory.unwrap_or(64).saturating_mul(1024);
            let params = Params::new(
                mem_kib,
                kdf.kdf_iterations,
                kdf.kdf_parallelism.unwrap_or(4),
                Some(32),
            )
            .map_err(|e| CoreError::Crypto(format!("Argon2 参数构造失败: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(master_password.as_bytes(), &salt, &mut *out)
                .map_err(|e| CoreError::Crypto(format!("Argon2id 派生失败: {e}")))?;
        }
        _ => unreachable!("validated above"),
    }

    Ok(MasterKey(out))
}

/// Derive Bitwarden MasterPasswordHash (PBKDF2-SHA256, 1 round, salt = master_password).
pub fn derive_master_password_hash(master_key: &MasterKey, master_password: &str) -> String {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(
        master_key.as_bytes(),
        master_password.as_bytes(),
        1,
        &mut *out,
    );
    B64.encode(&*out)
}

/// Expand 32B MasterKey via HKDF-SHA256::expand (no Extract) into 64B StretchedMasterKey.
pub fn stretch_master_key(master_key: &MasterKey) -> Result<StretchedMasterKey, CoreError> {
    let hk = Hkdf::<Sha256>::from_prk(master_key.as_bytes())
        .map_err(|e| CoreError::Crypto(format!("HKDF 初始化失败: {e}")))?;
    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"enc", &mut *enc_key)
        .map_err(|e| CoreError::Crypto(format!("HKDF enc 扩展失败: {e}")))?;
    hk.expand(b"mac", &mut *mac_key)
        .map_err(|e| CoreError::Crypto(format!("HKDF mac 扩展失败: {e}")))?;
    Ok(StretchedMasterKey { enc_key, mac_key })
}

/// Parsed Bitwarden EncString (supports Type 2 and legacy Type 0).
#[derive(Debug, Clone)]
pub enum EncString {
    /// `0.<iv_b64>|<ct_b64>` (AesCbc256_B64)
    AesCbc256 { iv: [u8; 16], ct: Vec<u8> },
    /// `2.<iv_b64>|<ct_b64>|<mac_b64>` (AesCbc256_HmacSha256_B64)
    AesCbc256HmacSha256 {
        iv: [u8; 16],
        ct: Vec<u8>,
        mac: [u8; 32],
    },
}

impl EncString {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let (type_str, payload) = raw
            .split_once('.')
            .ok_or_else(|| CoreError::Crypto("EncString 缺少类型前缀".to_string()))?;

        let parts: Vec<&str> = payload.split('|').collect();
        match type_str {
            "2" => {
                if parts.len() != 3 {
                    return Err(CoreError::Crypto("Type 2 EncString 段数错误".to_string()));
                }
                let iv_vec = B64
                    .decode(parts[0])
                    .map_err(|e| CoreError::Crypto(format!("IV Base64 解码失败: {e}")))?;
                let iv: [u8; 16] = iv_vec
                    .try_into()
                    .map_err(|_| CoreError::Crypto("IV 长度必须为 16 字节".to_string()))?;
                let ct = B64
                    .decode(parts[1])
                    .map_err(|e| CoreError::Crypto(format!("密文 Base64 解码失败: {e}")))?;
                let mac_vec = B64
                    .decode(parts[2])
                    .map_err(|e| CoreError::Crypto(format!("MAC Base64 解码失败: {e}")))?;
                let mac: [u8; 32] = mac_vec
                    .try_into()
                    .map_err(|_| CoreError::Crypto("MAC 长度必须为 32 字节".to_string()))?;
                Ok(Self::AesCbc256HmacSha256 { iv, ct, mac })
            }
            "0" => {
                if parts.len() != 2 {
                    return Err(CoreError::Crypto("Type 0 EncString 段数错误".to_string()));
                }
                let iv_vec = B64
                    .decode(parts[0])
                    .map_err(|e| CoreError::Crypto(format!("IV Base64 解码失败: {e}")))?;
                let iv: [u8; 16] = iv_vec
                    .try_into()
                    .map_err(|_| CoreError::Crypto("IV 长度必须为 16 字节".to_string()))?;
                let ct = B64
                    .decode(parts[1])
                    .map_err(|e| CoreError::Crypto(format!("密文 Base64 解码失败: {e}")))?;
                Ok(Self::AesCbc256 { iv, ct })
            }
            other => Err(CoreError::Crypto(format!("不支持的 EncString 类型: {other}"))),
        }
    }
}

/// Encrypt raw bytes into Bitwarden Type 2 EncString (`2.<iv>|<ct>|<mac>`).
pub fn encrypt_bytes(
    plaintext: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<String, CoreError> {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);

    let ct = Aes256CbcEnc::new_from_slices(enc_key, &iv)
        .map_err(|e| CoreError::Crypto(format!("AES-CBC 初始化失败: {e}")))?
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut hmac = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|e| CoreError::Crypto(format!("HMAC 初始化失败: {e}")))?;
    hmac.update(&iv);
    hmac.update(&ct);
    let mac = hmac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(ct),
        B64.encode(mac)
    ))
}

fn decrypt_parsed_enc_string(
    parsed: EncString,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    allow_legacy_type0: bool,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    match parsed {
        EncString::AesCbc256HmacSha256 { iv, ct, mac } => {
            let mut hmac = <HmacSha256 as Mac>::new_from_slice(mac_key)
                .map_err(|e| CoreError::Crypto(format!("HMAC 初始化失败: {e}")))?;
            hmac.update(&iv);
            hmac.update(&ct);
            let computed = hmac.finalize().into_bytes();
            if computed.as_slice().ct_eq(&mac).unwrap_u8() != 1 {
                return Err(CoreError::Crypto(
                    "密文 MAC 校验失败（密钥错误或数据已被篡改）".to_string(),
                ));
            }
            let pt = Aes256CbcDec::new_from_slices(enc_key, &iv)
                .map_err(|e| CoreError::Crypto(format!("AES-CBC 初始化失败: {e}")))?
                .decrypt_padded_vec_mut::<Pkcs7>(&ct)
                .map_err(|e| CoreError::Crypto(format!("AES-CBC 解密填充失败: {e}")))?;
            Ok(Zeroizing::new(pt))
        }
        EncString::AesCbc256 { iv, ct } => {
            if !allow_legacy_type0 {
                return Err(CoreError::Crypto(
                    "出于安全策略已拒绝未携带 HMAC 完整性校验的 Type 0 EncString".to_string(),
                ));
            }
            let pt = Aes256CbcDec::new_from_slices(enc_key, &iv)
                .map_err(|e| CoreError::Crypto(format!("AES-CBC 初始化失败: {e}")))?
                .decrypt_padded_vec_mut::<Pkcs7>(&ct)
                .map_err(|e| CoreError::Crypto(format!("AES-CBC 解密填充失败: {e}")))?;
            Ok(Zeroizing::new(pt))
        }
    }
}

/// Verify-then-decrypt Bitwarden EncString (strict Type 2 HMAC-verified only).
/// Rejects unauthenticated Type 0 EncStrings and must be used for keys and sensitive local secrets.
pub fn decrypt_bytes_authenticated(
    enc_str: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let parsed = EncString::parse(enc_str)?;
    decrypt_parsed_enc_string(parsed, enc_key, mac_key, false)
}

/// Legacy-compatible Bitwarden EncString decryption (Type 2 verify-then-decrypt, plus legacy Type 0
/// read support strictly for migrating old Bitwarden vault cipher fields).
pub fn decrypt_bytes(
    enc_str: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let parsed = EncString::parse(enc_str)?;
    decrypt_parsed_enc_string(parsed, enc_key, mac_key, true)
}

fn zeroizing_bytes_to_string(mut bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, CoreError> {
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let msg = e.utf8_error().to_string();
            let mut invalid = e.into_bytes();
            invalid.zeroize();
            Err(CoreError::Crypto(format!("解密明文 UTF-8 解析失败: {msg}")))
        }
    }
}

pub fn decrypt_string_authenticated(
    enc_str: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<String>, CoreError> {
    let bytes = decrypt_bytes_authenticated(enc_str, enc_key, mac_key)?;
    zeroizing_bytes_to_string(bytes)
}

pub fn decrypt_string(
    enc_str: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<String>, CoreError> {
    let bytes = decrypt_bytes(enc_str, enc_key, mac_key)?;
    zeroizing_bytes_to_string(bytes)
}

/// Encrypt the 64-byte UserSymmetricKey with the 64-byte StretchedMasterKey.
pub fn protect_user_symmetric_key(
    usk: &UserSymmetricKey,
    smk: &StretchedMasterKey,
) -> Result<String, CoreError> {
    let raw = usk.to_bytes();
    encrypt_bytes(&*raw, smk.enc_key(), smk.mac_key())
}

/// Decrypt the 64-byte UserSymmetricKey using StretchedMasterKey (strictly Type 2 authenticated).
pub fn unprotect_user_symmetric_key(
    protected_key_enc: &str,
    smk: &StretchedMasterKey,
) -> Result<UserSymmetricKey, CoreError> {
    let pt = decrypt_bytes_authenticated(protected_key_enc, smk.enc_key(), smk.mac_key())?;
    UserSymmetricKey::from_bytes(&pt)
}

/// Generate an RSA-2048 keypair for Bitwarden account registration (`keys.publicKey` & `keys.encryptedPrivateKey`).
pub fn generate_rsa_keypair(usk: &UserSymmetricKey) -> Result<(String, String), CoreError> {
    let mut rng = OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048)
        .map_err(|e| CoreError::Crypto(format!("RSA-2048 密钥生成失败: {e}")))?;
    let public_der = private_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| CoreError::Crypto(format!("RSA 公钥导出失败: {e}")))?;
    let private_der = private_key
        .to_pkcs8_der()
        .map_err(|e| CoreError::Crypto(format!("RSA 私钥导出失败: {e}")))?;

    let public_b64 = B64.encode(public_der.as_bytes());
    let encrypted_priv = encrypt_bytes(private_der.as_bytes(), usk.enc_key(), usk.mac_key())?;
    // `pkcs8::SecretDocument` automatically zeroizes its buffer on drop.
    drop(private_der);
    drop(private_key);
    Ok((public_b64, encrypted_priv))
}

/// Decrypt a Bitwarden RSA-OAEP EncString (`3.<b64>` / `4.<b64>` / `5.<b64>` / `6.<b64>`)
/// using a PKCS#8 DER-encoded RSA private key.
pub fn decrypt_rsa_oaep(
    enc_str: &str,
    private_key_pkcs8_der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let trimmed = enc_str.trim();
    let (type_str, payload) = trimmed
        .split_once('.')
        .ok_or_else(|| CoreError::Crypto("Invalid RSA EncString format".to_string()))?;
    let cipher_part = payload.split('|').next().unwrap_or(payload).trim();
    let ciphertext = B64
        .decode(cipher_part)
        .map_err(|e| CoreError::Crypto(format!("RSA ciphertext Base64 decode failed: {e}")))?;

    let private_key = RsaPrivateKey::from_pkcs8_der(private_key_pkcs8_der)
        .map_err(|e| CoreError::Crypto(format!("RSA private key PKCS#8 decode failed: {e}")))?;

    let plaintext = match type_str.trim() {
        "3" | "5" => private_key
            .decrypt(Oaep::new::<Sha256>(), &ciphertext)
            .map_err(|e| CoreError::Crypto(format!("RSA-OAEP-SHA256 decrypt failed: {e}")))?,
        "4" | "6" => private_key
            .decrypt(Oaep::new::<Sha1>(), &ciphertext)
            .map_err(|e| CoreError::Crypto(format!("RSA-OAEP-SHA1 decrypt failed: {e}")))?,
        other => {
            return Err(CoreError::Crypto(format!(
                "Unsupported RSA EncString cipher type: {other}"
            )))
        }
    };
    Ok(Zeroizing::new(plaintext))
}

/// Decrypt an Organization's 64-byte symmetric key using the user's encrypted RSA private key.
pub fn decrypt_org_symmetric_key(
    org_key_enc: &str,
    encrypted_private_key: &str,
    usk: &UserSymmetricKey,
) -> Result<UserSymmetricKey, CoreError> {
    let priv_der = decrypt_bytes_authenticated(encrypted_private_key, usk.enc_key(), usk.mac_key())?;
    let org_key_bytes = decrypt_rsa_oaep(org_key_enc, &priv_der)?;
    UserSymmetricKey::from_bytes(&org_key_bytes)
}

/// Generate a random 128-bit (16-byte) Bitwarden Send secret seed.
pub fn generate_send_seed() -> Zeroizing<[u8; 16]> {
    let mut seed = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(&mut *seed);
    seed
}

/// Derive a 64-byte UserSymmetricKey from a 16-byte Send seed using HKDF-SHA256
/// with salt `b"bitwarden-send"` and info `b"send"`.
pub fn derive_send_key(seed: &[u8; 16]) -> Result<UserSymmetricKey, CoreError> {
    let hk = Hkdf::<Sha256>::new(Some(b"bitwarden-send"), seed);
    let mut key64 = Zeroizing::new([0u8; 64]);
    hk.expand(b"send", &mut *key64)
        .map_err(|e| CoreError::Crypto(format!("Send HKDF 派生失败: {e}")))?;
    UserSymmetricKey::from_bytes(&*key64)
}

/// Hash a Send access password with PBKDF2-HMAC-SHA256 (100,000 rounds, salt = 16-byte Send seed).
pub fn hash_send_password(password: &str, seed: &[u8; 16]) -> String {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), seed, 100_000, &mut *out);
    B64.encode(&*out)
}

/// Encrypt binary payload into Bitwarden Type 2 EncBuffer (`[2u8] || iv(16) || mac(32) || ct`).
pub fn encrypt_send_buffer(
    plaintext: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Vec<u8>, CoreError> {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);

    let ct = Aes256CbcEnc::new_from_slices(enc_key, &iv)
        .map_err(|e| CoreError::Crypto(format!("AES-CBC 初始化失败: {e}")))?
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut hmac = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|e| CoreError::Crypto(format!("HMAC 初始化失败: {e}")))?;
    hmac.update(&iv);
    hmac.update(&ct);
    let mac = hmac.finalize().into_bytes();

    let mut out = Vec::with_capacity(1 + 16 + 32 + ct.len());
    out.push(2u8);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Build zero-knowledge Send share URL with the 16-byte seed strictly inside the URL fragment.
pub fn build_send_share_url(server_url: &str, access_id: &str, seed: &[u8; 16]) -> String {
    let base = crate::protocol::VaultwardenClient::resolve_endpoints_with_policy(server_url, true)
        .map(|ep| ep.web_vault_url)
        .unwrap_or_else(|_| server_url.trim().trim_end_matches('/').to_string());
    let frag = URL_SAFE_NO_PAD.encode(seed);
    format!("{base}/#/send/{access_id}/{frag}")
}

pub const PIN_MIN_CHARS: usize = 4;
pub const PIN_MAX_BYTES: usize = 128;
pub const PIN_MAX_FAILED_ATTEMPTS: u8 = 5;
pub const PIN_KDF_ITERATIONS: u32 = 3;
pub const PIN_KDF_MEMORY_MIB: u32 = 64;
pub const PIN_KDF_PARALLELISM: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinEnvelope {
    pub version: u8,
    pub salt_b64: String,
    pub kdf_iterations: u32,
    pub kdf_memory_mib: u32,
    pub kdf_parallelism: u32,
    pub protected_key: String,
}

pub fn validate_pin(pin: &str) -> Result<(), CoreError> {
    if pin.trim().is_empty() {
        return Err(CoreError::Validation("PIN 码不能为空或仅包含空格".to_string()));
    }
    if pin.chars().count() < PIN_MIN_CHARS {
        return Err(CoreError::Validation(format!(
            "PIN 码长度至少为 {PIN_MIN_CHARS} 位"
        )));
    }
    if pin.len() > PIN_MAX_BYTES {
        return Err(CoreError::Validation("PIN 码长度超出限制".to_string()));
    }
    Ok(())
}

fn derive_pin_enc_mac_keys(
    pin: &str,
    salt: &[u8; 16],
    iterations: u32,
    memory_mib: u32,
    parallelism: u32,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), CoreError> {
    if iterations < MIN_ARGON2_ITERATIONS
        || iterations > MAX_ARGON2_ITERATIONS
        || memory_mib < MIN_ARGON2_MEMORY_MIB
        || memory_mib > MAX_ARGON2_MEMORY_MIB
        || parallelism < MIN_ARGON2_PARALLELISM
        || parallelism > MAX_ARGON2_PARALLELISM
    {
        return Err(CoreError::Crypto("PIN KDF 参数超出安全范围".to_string()));
    }
    let params = Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
        .map_err(|e| CoreError::Crypto(format!("PIN Argon2id 参数无效: {e}")))?;
    let mut derived = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pin.as_bytes(), salt, &mut *derived)
        .map_err(|e| CoreError::Crypto(format!("PIN Argon2id 派生失败: {e}")))?;

    let hk = Hkdf::<Sha256>::from_prk(&*derived)
        .map_err(|e| CoreError::Crypto(format!("PIN HKDF 初始化失败: {e}")))?;
    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"keysmith-pin-enc", &mut *enc_key)
        .map_err(|e| CoreError::Crypto(format!("PIN HKDF enc 扩展失败: {e}")))?;
    hk.expand(b"keysmith-pin-mac", &mut *mac_key)
        .map_err(|e| CoreError::Crypto(format!("PIN HKDF mac 扩展失败: {e}")))?;
    Ok((enc_key, mac_key))
}

pub fn wrap_key_with_pin(pin: &str, key_bytes: &[u8]) -> Result<PinEnvelope, CoreError> {
    validate_pin(pin)?;
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let (enc_key, mac_key) = derive_pin_enc_mac_keys(
        pin,
        &salt,
        PIN_KDF_ITERATIONS,
        PIN_KDF_MEMORY_MIB,
        PIN_KDF_PARALLELISM,
    )?;
    let protected_key = encrypt_bytes(key_bytes, &enc_key, &mac_key)?;
    Ok(PinEnvelope {
        version: 1,
        salt_b64: B64.encode(salt),
        kdf_iterations: PIN_KDF_ITERATIONS,
        kdf_memory_mib: PIN_KDF_MEMORY_MIB,
        kdf_parallelism: PIN_KDF_PARALLELISM,
        protected_key,
    })
}

pub fn unwrap_key_with_pin(
    pin: &str,
    envelope: &PinEnvelope,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if envelope.version != 1 {
        return Err(CoreError::Crypto("不支持的 PIN 封装版本".to_string()));
    }
    let salt_vec = B64
        .decode(envelope.salt_b64.trim())
        .map_err(|_| CoreError::Crypto("PIN 盐值格式无效".to_string()))?;
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| CoreError::Crypto("PIN 盐值长度无效".to_string()))?;
    let (enc_key, mac_key) = derive_pin_enc_mac_keys(
        pin,
        &salt,
        envelope.kdf_iterations,
        envelope.kdf_memory_mib,
        envelope.kdf_parallelism,
    )?;
    decrypt_bytes_authenticated(&envelope.protected_key, &enc_key, &mac_key)
}

fn derive_local_km_pin_keys(
    km_bytes: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), CoreError> {
    let hk = Hkdf::<Sha256>::from_prk(km_bytes)
        .map_err(|e| CoreError::Crypto(format!("本地 PIN HKDF 初始化失败: {e}")))?;
    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"keysmith-local-pin-enc", &mut *enc_key)
        .map_err(|e| CoreError::Crypto(format!("本地 PIN HKDF enc 扩展失败: {e}")))?;
    hk.expand(b"keysmith-local-pin-mac", &mut *mac_key)
        .map_err(|e| CoreError::Crypto(format!("本地 PIN HKDF mac 扩展失败: {e}")))?;
    Ok((enc_key, mac_key))
}

pub fn encrypt_pin_with_local_km(pin: &str, km_bytes: &[u8; 32]) -> Result<String, CoreError> {
    validate_pin(pin)?;
    let (enc_key, mac_key) = derive_local_km_pin_keys(km_bytes)?;
    encrypt_bytes(pin.as_bytes(), &enc_key, &mac_key)
}

pub fn decrypt_pin_with_local_km(
    enc: &str,
    km_bytes: &[u8; 32],
) -> Result<Zeroizing<String>, CoreError> {
    let (enc_key, mac_key) = derive_local_km_pin_keys(km_bytes)?;
    decrypt_string_authenticated(enc, &enc_key, &mac_key)
}

/// Utility to wipe a String in-place before dropping.
pub fn zeroize_string(s: &mut String) {
    s.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_envelope_roundtrip_and_local_km_pin_encryption() {
        assert!(validate_pin("123").is_err());
        assert!(validate_pin("   ").is_err());
        assert!(validate_pin("1234").is_ok());

        let secret = vec![0x42u8; 64];
        let env = wrap_key_with_pin("2580", &secret).unwrap();
        assert_eq!(env.version, 1);
        assert_eq!(unwrap_key_with_pin("2580", &env).unwrap().as_slice(), secret.as_slice());
        assert!(unwrap_key_with_pin("0000", &env).is_err());

        let km = [9u8; 32];
        let enc_pin = encrypt_pin_with_local_km("8642", &km).unwrap();
        assert_eq!(decrypt_pin_with_local_km(&enc_pin, &km).unwrap().as_str(), "8642");
        let wrong_km = [8u8; 32];
        assert!(decrypt_pin_with_local_km(&enc_pin, &wrong_km).is_err());

        let send_url = build_send_share_url("https://api.bitwarden.eu", "acc123", &[1u8; 16]);
        assert!(send_url.starts_with("https://vault.bitwarden.eu/#/send/acc123/"));
    }
}
