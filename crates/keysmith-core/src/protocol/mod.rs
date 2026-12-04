pub mod signalr;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use reqwest::{multipart, redirect::Policy, Client, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

use crate::crypto::{normalize_email, KdfConfig};
use crate::error::CoreError;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfigSettingsDto {
    #[serde(default, alias = "DisableUserRegistration")]
    pub disable_user_registration: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfigDto {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub settings: Option<ServerConfigSettingsDto>,
    #[serde(default, alias = "DisableUserRegistration")]
    pub disable_user_registration: Option<bool>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginKdfSettingsDto {
    #[serde(alias = "KdfType")]
    pub kdf_type: u8,
    #[serde(alias = "Iterations")]
    pub iterations: u32,
    #[serde(default, alias = "Memory")]
    pub memory: Option<u32>,
    #[serde(default, alias = "Parallelism")]
    pub parallelism: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginResponse {
    #[serde(default, alias = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(default, alias = "KdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, alias = "KdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(default, alias = "KdfParallelism")]
    pub kdf_parallelism: Option<u32>,
    #[serde(default, alias = "KdfSettings")]
    pub kdf_settings: Option<PreloginKdfSettingsDto>,
    #[serde(default, alias = "Salt")]
    pub salt: Option<String>,
}

impl From<PreloginResponse> for KdfConfig {
    fn from(r: PreloginResponse) -> Self {
        if let Some(settings) = r.kdf_settings {
            Self {
                kdf: settings.kdf_type,
                kdf_iterations: settings.iterations,
                kdf_memory: settings.memory.or(r.kdf_memory),
                kdf_parallelism: settings.parallelism.or(r.kdf_parallelism),
            }
        } else {
            Self {
                kdf: r.kdf.unwrap_or(0),
                kdf_iterations: r.kdf_iterations.unwrap_or(0),
                kdf_memory: r.kdf_memory,
                kdf_parallelism: r.kdf_parallelism,
            }
        }
    }
}

pub mod two_factor_provider {
    pub const AUTHENTICATOR: u8 = 0;
    pub const EMAIL: u8 = 1;
    pub const DUO: u8 = 2;
    pub const YUBIKEY: u8 = 3;
    pub const REMEMBER: u8 = 5;
    pub const ORGANIZATION_DUO: u8 = 6;
    pub const WEBAUTHN: u8 = 7;
    /// Internal sentinel for Bitwarden New Device Login Protection (`newDeviceOtp`).
    pub const NEW_DEVICE_OTP: u8 = 250;
}

#[derive(Debug, Clone)]
pub struct TwoFactorSubmission {
    pub provider: u8,
    pub token: String,
    pub remember: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub expires_in: u64,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default, alias = "TwoFactorToken", alias = "twoFactorToken")]
    pub two_factor_token: Option<String>,
    #[serde(default, alias = "Key", alias = "key")]
    pub key: Option<String>,
    #[serde(default, alias = "PrivateKey", alias = "privateKey")]
    pub private_key: Option<String>,
    #[serde(default, alias = "Kdf", alias = "kdf")]
    pub kdf: Option<u8>,
    #[serde(default, alias = "KdfIterations", alias = "kdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, alias = "KdfMemory", alias = "kdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(default, alias = "KdfParallelism", alias = "kdfParallelism")]
    pub kdf_parallelism: Option<u32>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl TokenResponse {
    pub fn resolved_protected_key(&self) -> Option<String> {
        self.key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.extra
                    .get("UserDecryptionOptions")
                    .or_else(|| self.extra.get("userDecryptionOptions"))
                    .and_then(|udo| {
                        udo.get("MasterPasswordUnlock")
                            .or_else(|| udo.get("masterPasswordUnlock"))
                    })
                    .and_then(|mpu| {
                        mpu.get("MasterKeyEncryptedUserKey")
                            .or_else(|| mpu.get("masterKeyEncryptedUserKey"))
                    })
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterKeysRequest {
    pub public_key: String,
    pub encrypted_private_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
    pub email: String,
    pub name: String,
    pub master_password_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master_password_hint: Option<String>,
    pub user_symmetric_key: String,
    pub key: String,
    pub keys: RegisterKeysRequest,
    pub kdf: u8,
    pub kdf_iterations: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf_memory: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationDto {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDto {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Email")]
    pub email: Option<String>,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
    #[serde(default, alias = "PrivateKey")]
    pub private_key: Option<String>,
    #[serde(default, alias = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(default, alias = "KdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, alias = "KdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(default, alias = "KdfParallelism")]
    pub kdf_parallelism: Option<u32>,
    #[serde(default, alias = "Organizations", deserialize_with = "deserialize_null_default")]
    pub organizations: Vec<OrganizationDto>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDto {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Name", deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, alias = "RevisionDate")]
    pub revision_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionDto {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "OrganizationId")]
    pub organization_id: Option<String>,
    #[serde(default, alias = "Name", deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, alias = "ReadOnly", deserialize_with = "deserialize_null_default")]
    pub read_only: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherAttachmentDto {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "FileName")]
    pub file_name: Option<String>,
    #[serde(default, alias = "Size")]
    pub size: Option<Value>,
    #[serde(default, alias = "SizeName")]
    pub size_name: Option<String>,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
    #[serde(default, alias = "Url")]
    pub url: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl CipherAttachmentDto {
    pub fn size_bytes(&self) -> u64 {
        match &self.size {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherLoginUriDto {
    #[serde(default, alias = "Uri")]
    pub uri: Option<String>,
    #[serde(default, alias = "Match", rename = "match")]
    pub uri_match: Option<u8>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherFido2CredentialDto {
    #[serde(default, alias = "CredentialId")]
    pub credential_id: Option<String>,
    #[serde(default, alias = "KeyType")]
    pub key_type: Option<String>,
    #[serde(default, alias = "KeyAlgorithm")]
    pub key_algorithm: Option<String>,
    #[serde(default, alias = "KeyCurve")]
    pub key_curve: Option<String>,
    #[serde(default, alias = "KeyValue")]
    pub key_value: Option<String>,
    #[serde(default, alias = "RpId")]
    pub rp_id: Option<String>,
    #[serde(default, alias = "RpName")]
    pub rp_name: Option<String>,
    #[serde(default, alias = "Counter")]
    pub counter: Option<String>,
    #[serde(default, alias = "UserHandle")]
    pub user_handle: Option<String>,
    #[serde(default, alias = "UserName")]
    pub user_name: Option<String>,
    #[serde(default, alias = "UserDisplayName")]
    pub user_display_name: Option<String>,
    #[serde(default, alias = "Discoverable")]
    pub discoverable: Option<String>,
    #[serde(default, alias = "CreationDate")]
    pub creation_date: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherLoginDto {
    #[serde(default, alias = "Username")]
    pub username: Option<String>,
    #[serde(default, alias = "Password")]
    pub password: Option<String>,
    #[serde(default, alias = "Totp")]
    pub totp: Option<String>,
    #[serde(default, alias = "Uris", deserialize_with = "deserialize_null_default")]
    pub uris: Vec<CipherLoginUriDto>,
    #[serde(
        default,
        alias = "Fido2Credentials",
        deserialize_with = "deserialize_null_default"
    )]
    pub fido2_credentials: Vec<CipherFido2CredentialDto>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherSecureNoteDto {
    #[serde(default, alias = "Type", rename = "type", deserialize_with = "deserialize_null_default")]
    pub note_type: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherCardDto {
    #[serde(default, alias = "CardholderName")]
    pub cardholder_name: Option<String>,
    #[serde(default, alias = "Brand")]
    pub brand: Option<String>,
    #[serde(default, alias = "Number")]
    pub number: Option<String>,
    #[serde(default, alias = "ExpMonth")]
    pub exp_month: Option<String>,
    #[serde(default, alias = "ExpYear")]
    pub exp_year: Option<String>,
    #[serde(default, alias = "Code")]
    pub code: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherIdentityDto {
    #[serde(default, alias = "Title")]
    pub title: Option<String>,
    #[serde(default, alias = "FirstName")]
    pub first_name: Option<String>,
    #[serde(default, alias = "MiddleName")]
    pub middle_name: Option<String>,
    #[serde(default, alias = "LastName")]
    pub last_name: Option<String>,
    #[serde(default, alias = "Address1")]
    pub address1: Option<String>,
    #[serde(default, alias = "Address2")]
    pub address2: Option<String>,
    #[serde(default, alias = "City")]
    pub city: Option<String>,
    #[serde(default, alias = "Country")]
    pub country: Option<String>,
    #[serde(default, alias = "Company")]
    pub company: Option<String>,
    #[serde(default, alias = "Email")]
    pub email: Option<String>,
    #[serde(default, alias = "Phone")]
    pub phone: Option<String>,
    #[serde(default, alias = "Ssn")]
    pub ssn: Option<String>,
    #[serde(default, alias = "PassportNumber")]
    pub passport_number: Option<String>,
    #[serde(default, alias = "LicenseNumber")]
    pub license_number: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherSshKeyDto {
    #[serde(default, alias = "PrivateKey")]
    pub private_key: Option<String>,
    #[serde(default, alias = "PublicKey")]
    pub public_key: Option<String>,
    #[serde(default, alias = "KeyFingerprint")]
    pub key_fingerprint: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherFieldDto {
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Value")]
    pub value: Option<String>,
    #[serde(default, alias = "Type", rename = "type", deserialize_with = "deserialize_null_default")]
    pub field_type: u8,
    #[serde(default, alias = "LinkedId")]
    pub linked_id: Option<u32>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherPasswordHistoryDto {
    #[serde(default, alias = "Password")]
    pub password: Option<String>,
    #[serde(default, alias = "LastUsedDate")]
    pub last_used_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherDto {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "OrganizationId")]
    pub organization_id: Option<String>,
    #[serde(default, alias = "FolderId")]
    pub folder_id: Option<String>,
    #[serde(default, alias = "CollectionIds", deserialize_with = "deserialize_null_default")]
    pub collection_ids: Vec<String>,
    #[serde(alias = "Type", rename = "type")]
    pub cipher_type: u8,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Notes")]
    pub notes: Option<String>,
    #[serde(default, alias = "Favorite", deserialize_with = "deserialize_null_default")]
    pub favorite: bool,
    #[serde(default, alias = "Login")]
    pub login: Option<CipherLoginDto>,
    #[serde(default, alias = "SecureNote")]
    pub secure_note: Option<CipherSecureNoteDto>,
    #[serde(default, alias = "Card")]
    pub card: Option<CipherCardDto>,
    #[serde(default, alias = "Identity")]
    pub identity: Option<CipherIdentityDto>,
    #[serde(default, alias = "SshKey")]
    pub ssh_key: Option<CipherSshKeyDto>,
    #[serde(default, alias = "Fields", deserialize_with = "deserialize_null_default")]
    pub fields: Vec<CipherFieldDto>,
    #[serde(default, alias = "PasswordHistory", deserialize_with = "deserialize_null_default")]
    pub password_history: Vec<CipherPasswordHistoryDto>,
    #[serde(default, alias = "Attachments", deserialize_with = "deserialize_null_default")]
    pub attachments: Vec<CipherAttachmentDto>,
    #[serde(default, alias = "Reprompt")]
    pub reprompt: Option<u8>,
    #[serde(default, alias = "RevisionDate")]
    pub revision_date: Option<String>,
    #[serde(default, alias = "CreationDate")]
    pub creation_date: Option<String>,
    #[serde(default, alias = "DeletedDate")]
    pub deleted_date: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl CipherDto {
    /// Return the encrypted per-cipher symmetric key (`key` / `Key`) if present and non-empty.
    pub fn cipher_key_enc(&self) -> Option<&str> {
        self.extra
            .get("key")
            .or_else(|| self.extra.get("Key"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

pub(crate) fn normalize_utc_millis_iso(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return dt
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }
    trimmed.to_string()
}

pub fn is_not_found_or_missing_cipher_err(err: &CoreError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("(404)")
        || lower.contains("404 not found")
        || lower.contains("doesn't exist")
        || lower.contains("does not exist")
        || lower.contains("not found")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherCreateUpdatePayload {
    #[serde(rename = "type")]
    pub cipher_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_for: Option<String>,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub favorite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<CipherLoginDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_note: Option<CipherSecureNoteDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<CipherCardDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<CipherIdentityDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<CipherSshKeyDto>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CipherFieldDto>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<CipherPasswordHistoryDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reprompt: Option<u8>,
}

impl CipherCreateUpdatePayload {
    pub fn from_cipher(c: &CipherDto, encrypted_for: Option<&str>) -> Self {
        let resolved_encrypted_for = encrypted_for
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                c.extra
                    .get("encryptedFor")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
        Self {
            cipher_type: c.cipher_type,
            folder_id: c.folder_id.clone(),
            organization_id: c.organization_id.clone(),
            key: c.cipher_key_enc().map(str::to_string),
            encrypted_for: resolved_encrypted_for,
            name: Some(c.name.clone().unwrap_or_default()),
            notes: c.notes.clone(),
            favorite: c.favorite,
            login: c.login.clone().map(|mut l| {
                for cred in &mut l.fido2_credentials {
                    if let Some(cd) = cred.creation_date.as_deref() {
                        cred.creation_date = Some(normalize_utc_millis_iso(cd));
                    }
                }
                l
            }),
            secure_note: c.secure_note.clone(),
            card: c.card.clone(),
            identity: c.identity.clone(),
            ssh_key: c.ssh_key.clone(),
            fields: c.fields.clone(),
            password_history: c.password_history.clone(),
            reprompt: c.reprompt,
        }
    }
}

impl From<&CipherDto> for CipherCreateUpdatePayload {
    fn from(c: &CipherDto) -> Self {
        Self::from_cipher(c, None)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTextDto {
    #[serde(default, alias = "Text")]
    pub text: Option<String>,
    #[serde(default, alias = "Hidden", deserialize_with = "deserialize_null_default")]
    pub hidden: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendFileDto {
    #[serde(default, alias = "Id")]
    pub id: Option<String>,
    #[serde(default, alias = "FileName")]
    pub file_name: Option<String>,
    #[serde(default, alias = "Size")]
    pub size: Option<Value>,
    #[serde(default, alias = "SizeName")]
    pub size_name: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SendFileDto {
    pub fn size_bytes(&self) -> u64 {
        match &self.size {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendDto {
    #[serde(default, alias = "Id")]
    pub id: String,
    #[serde(default, alias = "AccessId")]
    pub access_id: String,
    #[serde(default, alias = "Type", rename = "type")]
    pub send_type: u8,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Notes")]
    pub notes: Option<String>,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
    #[serde(default, alias = "MaxAccessCount")]
    pub max_access_count: Option<u32>,
    #[serde(default, alias = "AccessCount", deserialize_with = "deserialize_null_default")]
    pub access_count: u32,
    #[serde(default, alias = "RevisionDate")]
    pub revision_date: Option<String>,
    #[serde(default, alias = "ExpirationDate")]
    pub expiration_date: Option<String>,
    #[serde(default, alias = "DeletionDate", deserialize_with = "deserialize_null_default")]
    pub deletion_date: String,
    #[serde(default, alias = "Password")]
    pub password: Option<Value>,
    #[serde(default, alias = "Disabled", deserialize_with = "deserialize_null_default")]
    pub disabled: bool,
    #[serde(default, alias = "HideEmail", deserialize_with = "deserialize_null_default")]
    pub hide_email: bool,
    #[serde(default, alias = "Text")]
    pub text: Option<SendTextDto>,
    #[serde(default, alias = "File")]
    pub file: Option<SendFileDto>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SendDto {
    pub fn has_password(&self) -> bool {
        match &self.password {
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(Value::Null) | None => false,
            Some(_) => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendCreateUpdatePayload {
    #[serde(rename = "type")]
    pub send_type: u8,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_access_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub disabled: bool,
    pub hide_email: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<SendTextDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<SendFileDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_length: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendFileV2Response {
    #[serde(default, alias = "SendResponse")]
    pub send_response: Option<SendDto>,
    #[serde(default, alias = "Url")]
    pub url: Option<String>,
    #[serde(default, alias = "FileUploadType")]
    pub file_upload_type: Option<u8>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalEquivalentDomainDto {
    #[serde(default, alias = "Type", rename = "type")]
    pub domain_type: u32,
    #[serde(default, alias = "Domains", deserialize_with = "deserialize_null_default")]
    pub domains: Vec<String>,
    #[serde(default, alias = "Excluded", deserialize_with = "deserialize_null_default")]
    pub excluded: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainsDto {
    #[serde(default, alias = "EquivalentDomains", deserialize_with = "deserialize_null_default")]
    pub equivalent_domains: Vec<Vec<String>>,
    #[serde(default, alias = "GlobalEquivalentDomains", deserialize_with = "deserialize_null_default")]
    pub global_equivalent_domains: Vec<GlobalEquivalentDomainDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDomainsRequest {
    pub excluded_global_equivalent_domains: Vec<u32>,
    pub equivalent_domains: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    #[serde(alias = "Profile")]
    pub profile: ProfileDto,
    #[serde(default, alias = "Folders", deserialize_with = "deserialize_null_default")]
    pub folders: Vec<FolderDto>,
    #[serde(default, alias = "Collections", deserialize_with = "deserialize_null_default")]
    pub collections: Vec<CollectionDto>,
    #[serde(default, alias = "Ciphers", deserialize_with = "deserialize_null_default")]
    pub ciphers: Vec<CipherDto>,
    #[serde(default, alias = "Sends", deserialize_with = "deserialize_null_default")]
    pub sends: Vec<SendDto>,
    #[serde(default, alias = "Organizations", deserialize_with = "deserialize_null_default")]
    pub organizations: Vec<OrganizationDto>,
    #[serde(default, alias = "Domains")]
    pub domains: Option<DomainsDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherSharePayload {
    pub cipher: CipherCreateUpdatePayload,
    pub collection_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherCollectionsPayload {
    pub collection_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubReleaseDto {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Returns `true` if `version` has a non-empty SemVer pre-release identifier (e.g. `0.2.0-alpha.1`).
pub fn is_prerelease_version(version: &str) -> bool {
    let stripped = version.trim().trim_start_matches(['v', 'V']);
    let without_build = stripped.split('+').next().unwrap_or(stripped);
    matches!(without_build.split_once('-'), Some((_, pre)) if !pre.trim().is_empty())
}

fn select_best_github_release(
    releases: &[GitHubReleaseDto],
    include_prereleases: bool,
) -> Option<&GitHubReleaseDto> {
    let mut best: Option<&GitHubReleaseDto> = None;
    for release in releases {
        if release.draft {
            continue;
        }
        let clean_tag = release.tag_name.trim().trim_start_matches(['v', 'V']);
        if clean_tag.is_empty() {
            continue;
        }
        if !include_prereleases && (release.prerelease || is_prerelease_version(clean_tag)) {
            continue;
        }
        let replace = match best {
            None => true,
            Some(prev) => is_newer_semver(&prev.tag_name, &release.tag_name),
        };
        if replace {
            best = Some(release);
        }
    }
    best
}

/// Compare two SemVer 2.0 strings (with optional leading `v`, `-prerelease`, and `+build`).
pub fn is_newer_semver(current: &str, latest: &str) -> bool {
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum PreId<'a> {
        Num(u64),
        Alpha(&'a str),
    }

    fn parse_semver(raw: &str) -> Option<((u64, u64, u64), Option<Vec<PreId<'_>>>)> {
        let stripped = raw.trim().trim_start_matches(['v', 'V']);
        let without_build = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre_opt) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            Some((c, _)) => (c, None),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let maj = parts.next()?.parse::<u64>().ok()?;
        let min = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let pre = pre_opt.map(|p| {
            p.split('.')
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => PreId::Num(n),
                    Err(_) => PreId::Alpha(seg),
                })
                .collect::<Vec<_>>()
        });
        Some(((maj, min, patch), pre))
    }

    fn compare_pre(a: &[PreId<'_>], b: &[PreId<'_>]) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        for (lhs, rhs) in a.iter().zip(b.iter()) {
            let ord = match (lhs, rhs) {
                (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
                (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
                (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
                (PreId::Alpha(x), PreId::Alpha(y)) => x.cmp(y),
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    }

    let (Some((c_core, c_pre)), Some((l_core, l_pre))) =
        (parse_semver(current), parse_semver(latest))
    else {
        return false;
    };

    if l_core != c_core {
        return l_core > c_core;
    }

    match (c_pre, l_pre) {
        (Some(_), None) => true,
        (None, Some(_)) | (None, None) => false,
        (Some(c), Some(l)) => compare_pre(&l, &c) == std::cmp::Ordering::Greater,
    }
}

/// Query GitHub Releases for newer application versions (including prereleases when already on one).
pub async fn check_github_latest_release(
    repo: &str,
    current_version: &str,
) -> Result<crate::domain::AppUpdateInfo, CoreError> {
    let clean_current = current_version.trim().trim_start_matches(['v', 'V']).to_string();
    let include_prereleases = is_prerelease_version(&clean_current);
    let checked_at = Some(chrono::Utc::now().to_rfc3339());
    let http = Client::builder()
        .user_agent(format!("Keysmith/{clean_current}"))
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| Client::new());

    let trimmed_repo = repo.trim();
    let url = if include_prereleases {
        format!("https://api.github.com/repos/{trimmed_repo}/releases?per_page=15")
    } else {
        format!("https://api.github.com/repos/{trimmed_repo}/releases/latest")
    };
    let resp = http
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| CoreError::Network(VaultwardenClient::format_reqwest_error(&e)))?;

    if !resp.status().is_success() {
        return Err(CoreError::Network(format!(
            "GitHub Releases returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let selected: Option<GitHubReleaseDto> = if include_prereleases {
        let list: Vec<GitHubReleaseDto> = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "Failed to parse release metadata: {}",
                VaultwardenClient::format_reqwest_error(&e)
            ))
        })?;
        select_best_github_release(&list, true).cloned()
    } else {
        let dto: GitHubReleaseDto = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "Failed to parse release metadata: {}",
                VaultwardenClient::format_reqwest_error(&e)
            ))
        })?;
        Some(dto).filter(|r| !r.draft && !r.prerelease)
    };

    let Some(dto) = selected else {
        return Ok(crate::domain::AppUpdateInfo {
            current_version: clean_current,
            latest_version: None,
            update_available: false,
            release_url: Some(format!("https://github.com/{trimmed_repo}/releases")),
            notes: None,
            checked_at,
            can_auto_install: false,
        });
    };

    let latest_clean = dto.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_semver(&clean_current, &latest_clean);
    let release_url = if dto.html_url.trim().is_empty() {
        Some(format!("https://github.com/{trimmed_repo}/releases/latest"))
    } else {
        Some(dto.html_url)
    };
    let notes = dto
        .body
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty());

    Ok(crate::domain::AppUpdateInfo {
        current_version: clean_current,
        latest_version: if latest_clean.is_empty() {
            None
        } else {
            Some(latest_clean)
        },
        update_available,
        release_url,
        notes,
        checked_at,
        can_auto_install: false,
    })
}

pub const BITWARDEN_US_URL: &str = "https://vault.bitwarden.com";
pub const BITWARDEN_EU_URL: &str = "https://vault.bitwarden.eu";
pub const BITWARDEN_ICONS_URL: &str = "https://icons.bitwarden.net";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRegion {
    BitwardenUs,
    BitwardenEu,
    SelfHosted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoints {
    pub region: ServerRegion,
    pub base_url: String,
    pub web_vault_url: String,
    pub api_url: String,
    pub identity_url: String,
    pub notifications_url: String,
    pub icons_url: String,
}

fn classify_official_bitwarden_cloud(parsed: &url::Url) -> Option<ServerRegion> {
    if parsed.scheme() != "https" {
        return None;
    }
    if !matches!(parsed.port(), None | Some(443)) {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let path = parsed.path();
    if !path.is_empty() && path != "/" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    match host.as_str() {
        "bitwarden.com"
        | "vault.bitwarden.com"
        | "api.bitwarden.com"
        | "identity.bitwarden.com"
        | "notifications.bitwarden.com" => Some(ServerRegion::BitwardenUs),
        "bitwarden.eu"
        | "vault.bitwarden.eu"
        | "api.bitwarden.eu"
        | "identity.bitwarden.eu"
        | "notifications.bitwarden.eu" => Some(ServerRegion::BitwardenEu),
        _ => None,
    }
}

const BITWARDEN_CLIENT_NAME: &str = "desktop";
const BITWARDEN_CLIENT_VERSION: &str = "2026.11.1";

fn bitwarden_desktop_device_type() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "6"
    }
    #[cfg(target_os = "windows")]
    {
        "7"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "8"
    }
}

fn bitwarden_desktop_user_agent() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        concat!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Keysmith/",
            env!("CARGO_PKG_VERSION"),
            " Chrome/131.0.0.0 Safari/537.36"
        )
    }
    #[cfg(target_os = "windows")]
    {
        concat!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Keysmith/",
            env!("CARGO_PKG_VERSION"),
            " Chrome/131.0.0.0 Safari/537.36"
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        concat!(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Keysmith/",
            env!("CARGO_PKG_VERSION"),
            " Chrome/131.0.0.0 Safari/537.36"
        )
    }
}

#[derive(Clone)]
pub struct VaultwardenClient {
    http: Client,
    allowed_insecure_origins: Arc<RwLock<HashSet<String>>>,
}

impl Default for VaultwardenClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if `host` is a local loopback address safe for plain HTTP dev/test traffic.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
            }
        };
    }
    false
}

/// Returns `true` only if `ip` is a globally routable public IP address (rejects loopback,
/// private LAN, link-local / cloud metadata 169.254.0.0/16, CGNAT, ULA, multicast, etc.).
pub fn is_public_ip(ip: IpAddr) -> bool {
    fn is_public_v4(v4: Ipv4Addr) -> bool {
        let [a, b, _, _] = v4.octets();
        if v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_broadcast()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_documentation()
        {
            return false;
        }
        if a == 0 {
            return false;
        }
        if a == 100 && (64..=127).contains(&b) {
            return false;
        }
        if a == 198 && (b == 18 || b == 19) {
            return false;
        }
        if a >= 224 {
            return false;
        }
        true
    }

    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 {
                return false;
            }
            if (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
                return false;
            }
            let _ = Ipv6Addr::LOCALHOST;
            true
        }
    }
}

/// Normalize and validate a candidate host for favicon fetching, rejecting localhost,
/// private/internal domains, invalid characters, and non-public IP literals.
pub fn validate_favicon_host(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest;
    }
    let authority = s.split('/').next()?.split('?').next()?.split('#').next()?;
    if authority.contains('@') {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next()?
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 253
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".lan")
        || clean.ends_with(".arpa")
        || clean.contains("..")
    {
        return None;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return if is_public_ip(ip) { Some(clean) } else { None };
    }
    if !clean.contains('.') {
        return None;
    }
    let valid_chars = clean
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !valid_chars || clean.starts_with('-') || clean.ends_with('-') {
        return None;
    }
    Some(clean)
}

impl VaultwardenClient {
    fn with_bw_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("Bitwarden-Client-Name", BITWARDEN_CLIENT_NAME)
            .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
            .header("Device-Type", bitwarden_desktop_device_type())
    }

    pub fn new() -> Self {
        let http = Client::builder()
            .user_agent(bitwarden_desktop_user_agent())
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(30))
            .timeout(std::time::Duration::from_secs(60))
            .pool_idle_timeout(std::time::Duration::from_secs(30))
            .tcp_keepalive(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            http,
            allowed_insecure_origins: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    fn origin_key(parsed: &url::Url) -> String {
        format!(
            "{}://{}{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or_default().to_ascii_lowercase(),
            parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
        )
    }

    pub fn allow_insecure_origin(&self, server_url: &str) {
        if let Ok(parsed) = url::Url::parse(server_url.trim()) {
            if parsed.scheme() == "http" {
                let key = Self::origin_key(&parsed);
                if let Ok(mut guard) = self.allowed_insecure_origins.write() {
                    guard.insert(key);
                }
            }
        }
    }

    pub fn is_insecure_origin_allowed(&self, server_url: &str) -> bool {
        let Ok(parsed) = url::Url::parse(server_url.trim()) else {
            return false;
        };
        if parsed.scheme() != "http" {
            return false;
        }
        let key = Self::origin_key(&parsed);
        self.allowed_insecure_origins
            .read()
            .map(|g| g.contains(&key))
            .unwrap_or(false)
    }

    /// Strict URL normalization: allows `https://` everywhere and `http://` ONLY on loopback hosts.
    pub fn normalize_base_url(server_url: &str) -> Result<String, CoreError> {
        Self::normalize_base_url_with_policy(server_url, false)
    }

    /// URL normalization allowing non-loopback `http://` only when the user explicitly opted in.
    pub fn normalize_base_url_with_policy(
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<String, CoreError> {
        let trimmed = server_url.trim().trim_end_matches('/');
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| CoreError::Validation("服务器地址格式无效".to_string()))?;
        let host = parsed
            .host_str()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| CoreError::Validation("服务器地址缺少主机名".to_string()))?;
        match parsed.scheme() {
            "https" => match classify_official_bitwarden_cloud(&parsed) {
                Some(ServerRegion::BitwardenUs) => Ok(BITWARDEN_US_URL.to_string()),
                Some(ServerRegion::BitwardenEu) => Ok(BITWARDEN_EU_URL.to_string()),
                _ => Ok(trimmed.to_string()),
            },
            "http" => {
                if is_loopback_host(host) || allow_insecure_http {
                    Ok(trimmed.to_string())
                } else {
                    Err(CoreError::Validation(
                        "出于安全策略默认仅允许 HTTPS 服务器（或本机回环地址）。如确需连接内网明文 HTTP 服务器，请勾选「允许不安全的 HTTP 连接」。"
                            .to_string(),
                    ))
                }
            }
            _ => Err(CoreError::Validation(
                "服务器地址必须以 https:// 或受信任的 http:// 开头".to_string(),
            )),
        }
    }

    pub fn resolve_endpoints_with_policy(
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<ServerEndpoints, CoreError> {
        let normalized = Self::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let parsed = url::Url::parse(&normalized)
            .map_err(|_| CoreError::Validation("服务器地址格式无效".to_string()))?;
        match classify_official_bitwarden_cloud(&parsed) {
            Some(ServerRegion::BitwardenUs) => Ok(ServerEndpoints {
                region: ServerRegion::BitwardenUs,
                base_url: BITWARDEN_US_URL.to_string(),
                web_vault_url: BITWARDEN_US_URL.to_string(),
                api_url: "https://api.bitwarden.com".to_string(),
                identity_url: "https://identity.bitwarden.com".to_string(),
                notifications_url: "https://notifications.bitwarden.com".to_string(),
                icons_url: BITWARDEN_ICONS_URL.to_string(),
            }),
            Some(ServerRegion::BitwardenEu) => Ok(ServerEndpoints {
                region: ServerRegion::BitwardenEu,
                base_url: BITWARDEN_EU_URL.to_string(),
                web_vault_url: BITWARDEN_EU_URL.to_string(),
                api_url: "https://api.bitwarden.eu".to_string(),
                identity_url: "https://identity.bitwarden.eu".to_string(),
                notifications_url: "https://notifications.bitwarden.eu".to_string(),
                icons_url: BITWARDEN_ICONS_URL.to_string(),
            }),
            _ => Ok(ServerEndpoints {
                region: ServerRegion::SelfHosted,
                web_vault_url: normalized.clone(),
                api_url: format!("{normalized}/api"),
                identity_url: format!("{normalized}/identity"),
                notifications_url: format!("{normalized}/notifications"),
                icons_url: format!("{normalized}/icons"),
                base_url: normalized,
            }),
        }
    }

    fn resolve_request_endpoints(&self, server_url: &str) -> Result<ServerEndpoints, CoreError> {
        Self::resolve_endpoints_with_policy(server_url, self.is_insecure_origin_allowed(server_url))
    }

    fn url_matches_any_origin(target_url: &str, allowed_urls: &[&str]) -> bool {
        let Ok(parsed_target) = url::Url::parse(target_url) else {
            return false;
        };
        let target_key = Self::origin_key(&parsed_target);
        allowed_urls.iter().any(|u| {
            url::Url::parse(u)
                .map(|p| Self::origin_key(&p) == target_key)
                .unwrap_or(false)
        })
    }

    fn summarize_http_error_body(body: &str) -> String {
        fn collapse_and_truncate(raw: &str, max_chars: usize) -> String {
            let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.chars().count() <= max_chars {
                collapsed
            } else {
                let mut truncated: String = collapsed.chars().take(max_chars).collect();
                truncated.push_str("...");
                truncated
            }
        }

        fn strip_html_tags(input: &str) -> String {
            let lower = input.to_ascii_lowercase();
            let slice = if let Some(b_start) = lower.find("<body") {
                &input[b_start..]
            } else {
                input
            };
            let mut out = String::with_capacity(slice.len());
            let mut in_tag = false;
            for ch in slice.chars() {
                match ch {
                    '<' => {
                        in_tag = true;
                        out.push(' ');
                    }
                    '>' => {
                        in_tag = false;
                        out.push(' ');
                    }
                    _ if !in_tag => out.push(ch),
                    _ => {}
                }
            }
            out.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
        }

        let trimmed = body.trim();
        if trimmed.is_empty() {
            return String::new();
        }

        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            let mut parts: Vec<String> = Vec::new();
            for candidate in [
                map.get("ErrorModel")
                    .or_else(|| map.get("errorModel"))
                    .and_then(|v| v.get("Message").or_else(|| v.get("message"))),
                map.get("Message"),
                map.get("message"),
                map.get("error_description"),
                map.get("error"),
            ] {
                if let Some(msg) = candidate.and_then(|v| v.as_str()).map(str::trim) {
                    if !msg.is_empty() && !parts.iter().any(|p| p == msg) {
                        parts.push(msg.to_string());
                    }
                }
            }
            if let Some(ve) = map
                .get("ErrorModel")
                .or_else(|| map.get("errorModel"))
                .and_then(|v| v.get("ValidationErrors").or_else(|| v.get("validationErrors")))
                .or_else(|| map.get("validationErrors"))
            {
                if let Some(obj) = ve.as_object() {
                    for (k, v) in obj {
                        if let Some(arr) = v.as_array() {
                            let msgs: Vec<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                            if !msgs.is_empty() {
                                parts.push(format!("{k}: {}", msgs.join(", ")));
                            }
                        } else if let Some(s) = v.as_str() {
                            parts.push(format!("{k}: {s}"));
                        }
                    }
                }
            }
            if !parts.is_empty() {
                return collapse_and_truncate(&parts.join("; "), 240);
            }
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.contains("<body") {
            let text = strip_html_tags(trimmed);
            let summarized = collapse_and_truncate(&text, 200);
            if !summarized.is_empty() {
                return summarized;
            }
        }

        collapse_and_truncate(trimmed, 240)
    }

    pub(crate) fn format_reqwest_error(err: &reqwest::Error) -> String {
        use std::error::Error as StdError;
        let mut parts: Vec<String> = Vec::new();
        let first = crate::debug_log::redact_text(&err.to_string());
        if !first.is_empty() {
            parts.push(first);
        }
        let mut cur: Option<&(dyn StdError + 'static)> = err.source();
        while let Some(src) = cur {
            let msg = crate::debug_log::redact_text(&src.to_string());
            if !msg.is_empty() && parts.last() != Some(&msg) {
                parts.push(msg);
            }
            cur = src.source();
        }
        parts.join(": ")
    }

    fn map_http_status_err(status: StatusCode, op: &str, body: &str) -> CoreError {
        if status == StatusCode::UNAUTHORIZED {
            return CoreError::Unauthorized(format!("{op} 返回 401"));
        }
        let summary = Self::summarize_http_error_body(body);
        if summary.is_empty() {
            CoreError::Network(format!("{op} ({status})"))
        } else {
            CoreError::Network(format!("{op} ({status}): {summary}"))
        }
    }

    pub async fn check_server(&self, server_url: &str) -> Result<(String, bool), CoreError> {
        self.check_server_with_policy(server_url, false).await
    }

    pub async fn check_server_with_policy(
        &self,
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<(String, bool), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let resp = Self::with_bw_headers(self.http.get(format!("{}/config", ep.api_url)))
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            return Err(CoreError::Network(format!(
                "服务器返回状态码 {}",
                resp.status()
            )));
        }
        let cfg: ServerConfigDto = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 /api/config 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })?;
        let disable_reg = cfg
            .settings
            .as_ref()
            .and_then(|s| s.disable_user_registration)
            .or(cfg.disable_user_registration)
            .unwrap_or(false);
        let fallback_name = match ep.region {
            ServerRegion::BitwardenUs => "Bitwarden Cloud (US)",
            ServerRegion::BitwardenEu => "Bitwarden Cloud (EU)",
            ServerRegion::SelfHosted => "Vaultwarden",
        };
        Ok((
            cfg.version.unwrap_or_else(|| fallback_name.to_string()),
            disable_reg,
        ))
    }

    pub async fn prelogin(&self, server_url: &str, email: &str) -> Result<KdfConfig, CoreError> {
        self.prelogin_with_policy(server_url, email, false).await
    }

    pub async fn prelogin_with_policy(
        &self,
        server_url: &str,
        email: &str,
        allow_insecure_http: bool,
    ) -> Result<KdfConfig, CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let email = normalize_email(email);
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/prelogin", ep.identity_url))
                .header("Accept", "application/json"),
        )
        .json(&serde_json::json!({ "email": email }))
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "Prelogin 失败", &text));
        }
        let body: PreloginResponse = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Prelogin 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })?;
        let cfg: KdfConfig = body.into();
        cfg.validate()?;
        Ok(cfg)
    }

    pub async fn login_password(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        device_identifier: &str,
        two_factor: Option<&TwoFactorSubmission>,
    ) -> Result<TokenResponse, CoreError> {
        self.login_password_with_policy(
            server_url,
            email,
            master_password_hash,
            device_identifier,
            two_factor,
            false,
        )
        .await
    }

    pub async fn login_password_with_policy(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        device_identifier: &str,
        two_factor: Option<&TwoFactorSubmission>,
        allow_insecure_http: bool,
    ) -> Result<TokenResponse, CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let normalized = normalize_email(email);

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".to_string()),
            ("username", normalized),
            ("password", master_password_hash.to_string()),
            ("scope", "api offline_access".to_string()),
            ("client_id", "desktop".to_string()),
            ("deviceType", bitwarden_desktop_device_type().to_string()),
            ("deviceIdentifier", device_identifier.to_string()),
            ("deviceName", "Keysmith".to_string()),
        ];

        if let Some(tf) = two_factor {
            let clean = tf.token.trim();
            if !clean.is_empty() {
                if tf.provider == two_factor_provider::NEW_DEVICE_OTP {
                    form.push(("newDeviceOtp", clean.to_string()));
                } else {
                    form.push(("twoFactorProvider", tf.provider.to_string()));
                    form.push(("twoFactorToken", clean.to_string()));
                    form.push((
                        "twoFactorRemember",
                        if tf.remember { "1" } else { "0" }.to_string(),
                    ));
                }
            }
        }

        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/connect/token", ep.identity_url))
                .header("Accept", "application/json")
                .form(&form),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;

        if !status.is_success() {
            if let Ok(json) = serde_json::from_str::<Value>(&text) {
                let err_code = json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let err_desc = json
                    .get("error_description")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let err_model_msg = json
                    .get("ErrorModel")
                    .or_else(|| json.get("errorModel"))
                    .and_then(|m| m.get("Message").or_else(|| m.get("message")))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");

                if err_code.eq_ignore_ascii_case("device_error")
                    || err_desc.to_ascii_lowercase().contains("new device")
                    || err_desc.to_ascii_lowercase().contains("new_device")
                    || err_model_msg.to_ascii_lowercase().contains("new device")
                    || err_model_msg.to_ascii_lowercase().contains("new_device")
                {
                    return Err(CoreError::two_factor_required_with_meta(
                        "新设备登录验证：Bitwarden 已向你的注册邮箱发送验证码，请输入邮件中的一次性验证码",
                        vec![two_factor_provider::NEW_DEVICE_OTP],
                        Some(serde_json::json!({ "newDeviceVerification": true })),
                    ));
                }

                let has_captcha = json
                    .get("HCaptcha_SiteKey")
                    .or_else(|| json.get("hCaptcha_SiteKey"))
                    .map(|v| {
                        !v.is_null()
                            && v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true)
                    })
                    .unwrap_or(false);
                if has_captcha {
                    return Err(CoreError::auth(
                        "Bitwarden 服务器要求完成人机验证（CAPTCHA），请稍后重试、切换网络/关闭代理，或在网页端开启两步验证后再登录",
                    ));
                }

                let providers = extract_two_factor_providers(&json);
                let meta = extract_two_factor_meta(&json);
                if !providers.is_empty() || err_desc.to_ascii_lowercase().contains("two factor") {
                    return Err(CoreError::two_factor_required_with_meta(
                        "需要双重验证（2FA），请完成验证",
                        providers,
                        meta,
                    ));
                }
                let msg = Some(err_model_msg)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        json.get("Message")
                            .or_else(|| json.get("message"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| Some(err_desc).filter(|s| !s.is_empty()))
                    .or_else(|| Some(err_code).filter(|s| !s.is_empty()))
                    .unwrap_or("邮箱或主密码错误");
                return Err(CoreError::auth(msg.to_string()));
            }
            let summary = Self::summarize_http_error_body(&text);
            let msg = if summary.is_empty() {
                format!("登录失败 ({status})")
            } else {
                format!("登录失败 ({status}): {summary}")
            };
            return Err(CoreError::auth(msg));
        }

        serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析 Token 响应失败: {e}")))
    }

    pub async fn send_email_two_factor_login(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        device_identifier: &str,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let normalized = normalize_email(email);
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/two-factor/send-email-login", ep.api_url)),
        )
        .json(&serde_json::json!({
            "email": normalized,
            "masterPasswordHash": master_password_hash,
            "deviceIdentifier": device_identifier,
        }))
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(
                status,
                "发送邮箱 2FA 验证码失败",
                &text,
            ));
        }
        Ok(())
    }

    pub async fn recover_two_factor(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        recovery_code: &str,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let normalized = normalize_email(email);
        let clean_code: String = recovery_code.chars().filter(|c| !c.is_whitespace()).collect();
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/recover-two-factor", ep.api_url)),
        )
        .json(&serde_json::json!({
            "email": normalized,
            "masterPasswordHash": master_password_hash,
            "recoveryCode": clean_code,
        }))
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let summary = Self::summarize_http_error_body(&text);
            let msg = if summary.is_empty() {
                format!("恢复码验证失败 ({status})")
            } else {
                summary
            };
            return Err(CoreError::auth(msg));
        }
        Ok(())
    }

    pub async fn refresh_token(
        &self,
        server_url: &str,
        refresh_token: &str,
    ) -> Result<TokenResponse, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", refresh_token),
        ];
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/connect/token", ep.identity_url))
                .header("Accept", "application/json")
                .form(&form),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /connect/token (refresh) request failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /connect/token (refresh) body read failed (status={status}, {}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        crate::debug_log!(
            "http",
            "POST /connect/token (refresh) -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            return Err(CoreError::auth(format!("刷新 Token 失败 ({status}): {text}")));
        }
        serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析刷新 Token 响应失败: {e}")))
    }

    pub async fn register(
        &self,
        server_url: &str,
        payload: RegisterRequest,
    ) -> Result<(), CoreError> {
        self.register_with_policy(server_url, payload, false).await
    }

    pub async fn register_with_policy(
        &self,
        server_url: &str,
        mut payload: RegisterRequest,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;

        let verify_resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/register/send-verification-email", ep.identity_url)),
        )
        .json(&serde_json::json!({
            "email": payload.email,
            "name": payload.name
        }))
        .send()
        .await;

        if let Ok(resp) = verify_resp {
            if resp.status().is_success() {
                let text = resp.text().await.unwrap_or_default();
                let trimmed = text.trim().trim_matches('"').to_string();
                if !trimmed.is_empty() && !trimmed.starts_with('{') {
                    payload.token = Some(trimmed);
                } else if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if let Some(tok) = v.as_str().or_else(|| v.get("token").and_then(|t| t.as_str())) {
                        payload.token = Some(tok.to_string());
                    }
                }
                if payload.token.is_some() {
                    let finish_resp = Self::with_bw_headers(
                        self.http
                            .post(format!("{}/accounts/register/finish", ep.identity_url)),
                    )
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
                    if finish_resp.status().is_success() {
                        return Ok(());
                    }
                    let status = finish_resp.status();
                    let err_text = finish_resp.text().await.unwrap_or_default();
                    return Err(CoreError::auth(format!("注册完成失败 ({status}): {err_text}")));
                }
            }
        }

        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/register", ep.identity_url)),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CoreError::auth(format!("注册失败 ({status}): {text}")));
        }
        Ok(())
    }

    pub async fn sync(&self, server_url: &str, access_token: &str) -> Result<SyncResponse, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let sync_url = format!("{}/sync?excludeDomains=false", ep.api_url);
        let mut force_identity = false;

        for attempt in 1..=2 {
            let started = std::time::Instant::now();
            let mut req =
                Self::with_bw_headers(self.http.get(&sync_url).bearer_auth(access_token));
            if force_identity {
                req = req.header(reqwest::header::ACCEPT_ENCODING, "identity");
            }
            crate::debug_log!(
                "http",
                "GET {} (attempt={attempt}, force_identity={force_identity})",
                crate::debug_log::sanitize_url_for_log(&sync_url)
            );

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let detail = Self::format_reqwest_error(&e);
                    let elapsed_ms = started.elapsed().as_millis();
                    crate::debug_log!(
                        "http",
                        "GET /sync request failed (attempt={attempt}, elapsed={elapsed_ms}ms): {detail}"
                    );
                    if attempt == 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                        continue;
                    }
                    return Err(CoreError::Network(detail));
                }
            };

            let status = resp.status();
            let content_encoding = resp
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let content_length = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string();

            let text = match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    let detail = Self::format_reqwest_error(&e);
                    let elapsed_ms = started.elapsed().as_millis();
                    crate::debug_log!(
                        "http",
                        "GET /sync body read failed (attempt={attempt}, status={status}, encoding={}, content_length={content_length}, elapsed={elapsed_ms}ms): {detail}",
                        if content_encoding.is_empty() { "none" } else { &content_encoding }
                    );
                    if attempt == 1 {
                        if e.is_decode() && !e.is_timeout() {
                            force_identity = true;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                        continue;
                    }
                    return Err(CoreError::Network(detail));
                }
            };

            let elapsed_ms = started.elapsed().as_millis();
            if !status.is_success() {
                crate::debug_log!(
                    "http",
                    "GET /sync -> HTTP {status} ({elapsed_ms}ms, {} bytes)",
                    text.len()
                );
                return Err(Self::map_http_status_err(status, "同步失败", &text));
            }

            match serde_json::from_str::<SyncResponse>(&text) {
                Ok(parsed) => {
                    crate::debug_log!(
                        "http",
                        "GET /sync -> {status} ({elapsed_ms}ms, {} bytes, encoding={}, ciphers={}, folders={}, collections={}, sends={})",
                        text.len(),
                        if content_encoding.is_empty() { "none" } else { &content_encoding },
                        parsed.ciphers.len(),
                        parsed.folders.len(),
                        parsed.collections.len(),
                        parsed.sends.len()
                    );
                    return Ok(parsed);
                }
                Err(e) => {
                    crate::debug_log!(
                        "http",
                        "GET /sync JSON parse error ({elapsed_ms}ms, {} bytes): {e}",
                        text.len()
                    );
                    return Err(CoreError::Network(format!("解析同步数据失败: {e}")));
                }
            }
        }

        unreachable!("sync retry loop always returns on attempt 2")
    }

    pub async fn update_equivalent_domains(
        &self,
        server_url: &str,
        access_token: &str,
        req: &UpdateDomainsRequest,
    ) -> Result<DomainsDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/settings/domains", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(req)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !status.is_success() {
            return Err(Self::map_http_status_err(
                status,
                "同步等价域名设置失败",
                &text,
            ));
        }
        serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析等价域名响应失败: {e}")))
    }

    pub async fn get_revision_date(
        &self,
        server_url: &str,
        access_token: &str,
    ) -> Result<String, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .get(format!("{}/accounts/revision-date", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "GET /accounts/revision-date failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "GET /accounts/revision-date body failed (status={status}, {}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        if !status.is_success() {
            crate::debug_log!(
                "http",
                "GET /accounts/revision-date -> HTTP {status} ({}ms)",
                started.elapsed().as_millis()
            );
            return Err(Self::map_http_status_err(status, "获取同步版本失败", &text));
        }
        let rev = text.trim().trim_matches('"').to_string();
        crate::debug_log!(
            "http",
            "GET /accounts/revision-date -> {status} ({}ms, rev={rev})",
            started.elapsed().as_millis()
        );
        Ok(rev)
    }

    pub async fn create_folder(
        &self,
        server_url: &str,
        access_token: &str,
        name_enc: &str,
    ) -> Result<FolderDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/folders", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&serde_json::json!({ "name": name_enc }))
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /folders failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "POST /folders -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建文件夹失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析文件夹响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_folder(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        name_enc: &str,
    ) -> Result<FolderDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/folders/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&serde_json::json!({ "name": name_enc }))
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /folders/{id} failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /folders/{id} -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新文件夹失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析文件夹响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_folder(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!("{}/folders/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "DELETE /folders/{id} failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "DELETE /folders/{id} -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "删除文件夹失败", &text));
        }
        Ok(())
    }

    pub async fn create_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        cipher: &CipherDto,
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let payload = CipherCreateUpdatePayload::from_cipher(cipher, Some(encrypted_for));
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/ciphers", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /ciphers (type={}) failed ({}ms): {detail}",
                cipher.cipher_type,
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "POST /ciphers (type={}) -> {status} ({}ms)",
            cipher.cipher_type,
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建条目失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析条目响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        cipher: &CipherDto,
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let payload = CipherCreateUpdatePayload::from_cipher(cipher, Some(encrypted_for));
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /ciphers/{id} (type={}) failed ({}ms): {detail}",
                cipher.cipher_type,
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /ciphers/{id} (type={}) -> {status} ({}ms)",
            cipher.cipher_type,
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新条目失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析条目响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn share_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        cipher: &CipherDto,
        collection_ids: &[String],
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let payload = CipherSharePayload {
            cipher: CipherCreateUpdatePayload::from_cipher(cipher, Some(encrypted_for)),
            collection_ids: collection_ids.to_vec(),
        };
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/share", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "共享条目至组织失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析组织条目响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_cipher_collections(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        collection_ids: &[String],
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let payload = CipherCollectionsPayload {
            collection_ids: collection_ids.to_vec(),
        };
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/collections", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新组织集合失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析集合更新响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn trash_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/delete", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /ciphers/{id}/delete failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /ciphers/{id}/delete -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "移入回收站失败", &text));
        }
        Ok(())
    }

    pub async fn restore_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/restore", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /ciphers/{id}/restore failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /ciphers/{id}/restore -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "恢复条目失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析恢复响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_cipher_permanent(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!("{}/ciphers/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "DELETE /ciphers/{id} failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "DELETE /ciphers/{id} -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "永久删除条目失败", &text));
        }
        Ok(())
    }

    pub async fn upload_attachment(
        &self,
        server_url: &str,
        access_token: &str,
        cipher_id: &str,
        file_name_enc: &str,
        key_enc: &str,
        encrypted_bytes: Vec<u8>,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let part = multipart::Part::bytes(encrypted_bytes)
            .file_name(file_name_enc.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let form = multipart::Form::new()
            .text("key", key_enc.to_string())
            .part("data", part);

        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/ciphers/{cipher_id}/attachment", ep.api_url))
                .bearer_auth(access_token),
        )
        .multipart(form)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "上传附件失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析附件响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_attachment(
        &self,
        server_url: &str,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!(
                    "{}/ciphers/{cipher_id}/attachment/{attachment_id}",
                    ep.api_url
                ))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "删除附件失败", &text));
        }
        Ok(())
    }

    pub async fn fetch_attachment_bytes(
        &self,
        server_url: &str,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
        direct_url: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let target_url = if let Some(u) = direct_url {
            if u.starts_with("http://") || u.starts_with("https://") {
                u.to_string()
            } else {
                format!("{}/{}", ep.web_vault_url, u.trim_start_matches('/'))
            }
        } else {
            let meta_resp = Self::with_bw_headers(
                self.http
                    .get(format!(
                        "{}/ciphers/{cipher_id}/attachment/{attachment_id}",
                        ep.api_url
                    ))
                    .bearer_auth(access_token),
            )
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
            let status = meta_resp.status();
            if !status.is_success() {
                let text = meta_resp.text().await.unwrap_or_default();
                return Err(Self::map_http_status_err(status, "获取附件信息失败", &text));
            }
            let att: CipherAttachmentDto = meta_resp.json().await.map_err(|e| {
                CoreError::Network(format!(
                    "解析附件元数据失败: {}",
                    Self::format_reqwest_error(&e)
                ))
            })?;
            let u = att
                .url
                .ok_or_else(|| CoreError::Network("服务端未返回附件下载地址".to_string()))?;
            if u.starts_with("http://") || u.starts_with("https://") {
                u
            } else {
                format!("{}/{}", ep.web_vault_url, u.trim_start_matches('/'))
            }
        };

        let mut req = self.http.get(&target_url);
        if Self::url_matches_any_origin(&target_url, &[&ep.api_url, &ep.web_vault_url]) {
            req = Self::with_bw_headers(req.bearer_auth(access_token));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "下载附件失败", &text));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))
    }

    pub async fn fetch_favicon_bytes(
        &self,
        url: &str,
        max_bytes: usize,
        trusted_proxy: bool,
    ) -> Option<Vec<u8>> {
        let parsed = url::Url::parse(url).ok()?;
        let mut builder = Client::builder()
            .user_agent(concat!("Keysmith/", env!("CARGO_PKG_VERSION")))
            .redirect(Policy::none())
            .timeout(std::time::Duration::from_secs(4));

        if !trusted_proxy {
            if parsed.scheme() != "https" {
                return None;
            }
            let host = parsed.host_str()?;
            let clean_host = validate_favicon_host(host)?;
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host.as_str(), port))
                .await
                .ok()?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
                return None;
            }
            builder = builder.resolve(&clean_host, addrs[0]);
        } else if !matches!(parsed.scheme(), "https" | "http") {
            return None;
        }

        let client = builder.build().ok()?;
        let resp = client.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        if let Some(len) = resp.content_length() {
            if len as usize > max_bytes {
                return None;
            }
        }
        let bytes = resp.bytes().await.ok()?;
        if bytes.is_empty() || bytes.len() > max_bytes {
            return None;
        }
        Some(bytes.to_vec())
    }

    pub async fn check_hibp_range(&self, prefix5: &str) -> Result<String, CoreError> {
        let resp = self
            .http
            .get(format!("https://api.pwnedpasswords.com/range/{prefix5}"))
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            return Err(CoreError::Network(format!(
                "HIBP 查询失败 ({})",
                resp.status()
            )));
        }
        resp.text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))
    }

    pub async fn list_sends(
        &self,
        server_url: &str,
        access_token: &str,
    ) -> Result<Vec<SendDto>, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .get(format!("{}/sends", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !status.is_success() {
            return Err(Self::map_http_status_err(status, "获取 Send 列表失败", &text));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析 Send 列表失败: {e}")))?;
        if let Some(arr) = val.get("data").or_else(|| val.get("Data")) {
            serde_json::from_value(arr.clone())
                .map_err(|e| CoreError::Network(format!("解析 Send 列表失败: {e}")))
        } else {
            serde_json::from_value(val)
                .map_err(|e| CoreError::Network(format!("解析 Send 列表失败: {e}")))
        }
    }

    pub async fn create_text_send(
        &self,
        server_url: &str,
        access_token: &str,
        payload: &SendCreateUpdatePayload,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/sends", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建 Send 失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn create_file_send(
        &self,
        server_url: &str,
        access_token: &str,
        payload: &SendCreateUpdatePayload,
        encrypted_file_name: &str,
        encrypted_file_bytes: Vec<u8>,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        // 1. Try modern /api/sends/file/v2 two-step upload flow first
        let v2_resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/sends/file/v2", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;

        let v2_status = v2_resp.status();
        if v2_status.is_success() {
            let body_text = v2_resp
                .text()
                .await
                .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
            let v2: SendFileV2Response = serde_json::from_str(&body_text)
                .map_err(|e| CoreError::Network(format!("解析 Send 文件元数据失败: {e}")))?;

            let mut send_dto = v2
                .send_response
                .or_else(|| serde_json::from_str::<SendDto>(&body_text).ok().filter(|s| !s.id.is_empty()))
                .ok_or_else(|| CoreError::Network("服务端未返回 Send 文件响应".to_string()))?;

            let upload_url = if let Some(u) = v2.url.filter(|s| !s.trim().is_empty()) {
                if u.starts_with("http://") || u.starts_with("https://") {
                    u
                } else if ep.region == ServerRegion::SelfHosted {
                    format!("{}/{}", ep.web_vault_url, u.trim_start_matches('/'))
                } else {
                    format!(
                        "{}/{}",
                        ep.api_url,
                        u.trim_start_matches('/').trim_start_matches("api/")
                    )
                }
            } else {
                let file_id = send_dto
                    .file
                    .as_ref()
                    .and_then(|f| f.id.as_deref())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("file");
                format!("{}/sends/{}/file/{file_id}", ep.api_url, send_dto.id)
            };

            let up_resp = if v2.file_upload_type == Some(1) {
                self.http
                    .put(&upload_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .body(encrypted_file_bytes)
                    .send()
                    .await
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?
            } else {
                let part = multipart::Part::bytes(encrypted_file_bytes)
                    .file_name(encrypted_file_name.to_string())
                    .mime_str("application/octet-stream")
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
                let form = multipart::Form::new().part("data", part);
                Self::with_bw_headers(self.http.post(&upload_url).bearer_auth(access_token))
                    .multipart(form)
                    .send()
                    .await
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?
            };
            let up_status = up_resp.status();
            if !up_status.is_success() {
                let text = up_resp.text().await.unwrap_or_default();
                return Err(Self::map_http_status_err(up_status, "上传 Send 文件数据失败", &text));
            }
            if let Ok(updated) = up_resp.json::<SendDto>().await {
                if !updated.id.is_empty() {
                    send_dto = updated;
                }
            }
            return Ok(send_dto);
        }

        if v2_status != StatusCode::NOT_FOUND && v2_status != StatusCode::METHOD_NOT_ALLOWED {
            let text = v2_resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(v2_status, "创建文件 Send 失败", &text));
        }

        // 2. Fallback to legacy single multipart /api/sends/file endpoint
        let model_json = serde_json::to_string(payload)
            .map_err(|e| CoreError::Internal(format!("序列化 Send payload 失败: {e}")))?;
        let part = multipart::Part::bytes(encrypted_file_bytes)
            .file_name(encrypted_file_name.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let form = multipart::Form::new()
            .text("model", model_json)
            .part("data", part);
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/sends/file", ep.api_url))
                .bearer_auth(access_token),
        )
        .multipart(form)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建文件 Send 失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析文件 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_send(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        payload: &SendCreateUpdatePayload,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/sends/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新 Send 失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn remove_send_password(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/sends/{id}/remove-password", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "移除 Send 密码失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_send(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!("{}/sends/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "删除 Send 失败", &text));
        }
        Ok(())
    }
}

fn extract_two_factor_providers(json: &Value) -> Vec<u8> {
    let arr = json
        .get("TwoFactorProviders")
        .or_else(|| json.get("twoFactorProviders"))
        .and_then(|v| v.as_array());
    let mut providers = Vec::new();
    if let Some(items) = arr {
        for item in items {
            if let Some(n) = item.as_u64() {
                providers.push(n as u8);
            } else if let Some(s) = item.as_str() {
                if let Ok(n) = s.parse::<u8>() {
                    providers.push(n);
                }
            }
        }
    }
    if providers.is_empty() {
        if let Some(obj) = json
            .get("TwoFactorProviders2")
            .or_else(|| json.get("twoFactorProviders2"))
            .and_then(|v| v.as_object())
        {
            for k in obj.keys() {
                if let Ok(n) = k.parse::<u8>() {
                    providers.push(n);
                }
            }
        }
    }
    providers
}

fn extract_two_factor_meta(json: &Value) -> Option<Value> {
    let providers2 = json
        .get("TwoFactorProviders2")
        .or_else(|| json.get("twoFactorProviders2"))
        .and_then(|v| v.as_object())?;

    let mut out = Map::new();

    if let Some(email_obj) = providers2.get("1") {
        let masked_email = email_obj
            .get("Email")
            .or_else(|| email_obj.get("email"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(email) = masked_email {
            out.insert("email".to_string(), Value::String(email.to_string()));
        }
    }

    if let Some(webauthn_val) = providers2.get("7") {
        let parsed = match webauthn_val {
            Value::String(s) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
            other => other.clone(),
        };
        if let Some(mut obj) = parsed.as_object().cloned() {
            if !obj.contains_key("challenge") {
                if let Some(pk) = obj.get("publicKey").and_then(|v| v.as_object()).cloned() {
                    obj = pk;
                }
            }
            if !obj.is_empty() {
                out.insert("webauthn".to_string(), Value::Object(obj));
            }
        }
    }

    if providers2.contains_key("2") || providers2.contains_key("6") {
        out.insert("duoAvailable".to_string(), Value::Bool(true));
    }

    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_release(tag: &str, draft: bool, prerelease: bool) -> GitHubReleaseDto {
        GitHubReleaseDto {
            tag_name: tag.to_string(),
            html_url: format!("https://github.com/example/repo/releases/tag/{tag}"),
            body: None,
            draft,
            prerelease,
        }
    }

    #[test]
    fn prerelease_version_detection_handles_v_prefix_and_build_meta() {
        assert!(is_prerelease_version("0.2.0-alpha.1"));
        assert!(is_prerelease_version("v0.2.0-beta.2+build.9"));
        assert!(!is_prerelease_version("0.2.0"));
        assert!(!is_prerelease_version("v0.1.8+20261129"));
        assert!(!is_prerelease_version("0.2.0-"));
    }

    #[test]
    fn select_best_release_supports_prerelease_and_stable_channels() {
        let releases = vec![
            mk_release("v0.3.0-draft.1", true, true),
            mk_release("v0.2.0-alpha.2", false, true),
            mk_release("v0.2.0-alpha.1", false, true),
            mk_release("v0.1.8", false, false),
        ];

        // Alpha user sees v0.2.0-alpha.2 (skips draft), and it is newer than 0.2.0-alpha.1
        let alpha_pick = select_best_github_release(&releases, true).unwrap();
        assert_eq!(alpha_pick.tag_name, "v0.2.0-alpha.2");
        assert!(is_newer_semver("0.2.0-alpha.1", &alpha_pick.tag_name));

        // Stable user skips prereleases & drafts and picks v0.1.8
        let stable_pick = select_best_github_release(&releases, false).unwrap();
        assert_eq!(stable_pick.tag_name, "v0.1.8");
        assert!(!is_newer_semver("0.2.0-alpha.1", &stable_pick.tag_name));

        // When only v0.2.0-alpha.1 and v0.1.8 are published, no update is available for v0.2.0-alpha.1
        let current_only = vec![
            mk_release("v0.2.0-alpha.1", false, true),
            mk_release("v0.1.8", false, false),
        ];
        let picked = select_best_github_release(&current_only, true).unwrap();
        assert_eq!(picked.tag_name, "v0.2.0-alpha.1");
        assert!(!is_newer_semver("0.2.0-alpha.1", &picked.tag_name));

        // Stable 0.2.0 supersedes 0.2.0-beta.1 & 0.2.0-alpha.2
        let graduated = vec![
            mk_release("v0.2.0-beta.1", false, true),
            mk_release("v0.2.0", false, false),
        ];
        let grad_pick = select_best_github_release(&graduated, true).unwrap();
        assert_eq!(grad_pick.tag_name, "v0.2.0");
        assert!(is_newer_semver("0.2.0-alpha.1", &grad_pick.tag_name));
    }

    #[test]
    fn resolve_endpoints_supports_official_bitwarden_us_eu_and_self_hosted() {
        for us_input in [
            "https://vault.bitwarden.com",
            "https://bitwarden.com/",
            "https://api.bitwarden.com",
            "https://identity.bitwarden.com",
        ] {
            let ep = VaultwardenClient::resolve_endpoints_with_policy(us_input, false).unwrap();
            assert_eq!(ep.region, ServerRegion::BitwardenUs);
            assert_eq!(ep.base_url, "https://vault.bitwarden.com");
            assert_eq!(ep.web_vault_url, "https://vault.bitwarden.com");
            assert_eq!(ep.api_url, "https://api.bitwarden.com");
            assert_eq!(ep.identity_url, "https://identity.bitwarden.com");
            assert_eq!(ep.notifications_url, "https://notifications.bitwarden.com");
            assert_eq!(ep.icons_url, "https://icons.bitwarden.net");
        }

        for eu_input in [
            "https://vault.bitwarden.eu",
            "https://bitwarden.eu/",
            "https://api.bitwarden.eu",
            "https://identity.bitwarden.eu",
        ] {
            let ep = VaultwardenClient::resolve_endpoints_with_policy(eu_input, false).unwrap();
            assert_eq!(ep.region, ServerRegion::BitwardenEu);
            assert_eq!(ep.base_url, "https://vault.bitwarden.eu");
            assert_eq!(ep.web_vault_url, "https://vault.bitwarden.eu");
            assert_eq!(ep.api_url, "https://api.bitwarden.eu");
            assert_eq!(ep.identity_url, "https://identity.bitwarden.eu");
            assert_eq!(ep.notifications_url, "https://notifications.bitwarden.eu");
            assert_eq!(ep.icons_url, "https://icons.bitwarden.net");
        }

        let sh = VaultwardenClient::resolve_endpoints_with_policy("https://vault.example.com/", false).unwrap();
        assert_eq!(sh.region, ServerRegion::SelfHosted);
        assert_eq!(sh.base_url, "https://vault.example.com");
        assert_eq!(sh.api_url, "https://vault.example.com/api");
        assert_eq!(sh.identity_url, "https://vault.example.com/identity");
        assert_eq!(sh.notifications_url, "https://vault.example.com/notifications");
        assert_eq!(sh.icons_url, "https://vault.example.com/icons");

        let sub = VaultwardenClient::resolve_endpoints_with_policy("https://example.com/bw/", false).unwrap();
        assert_eq!(sub.region, ServerRegion::SelfHosted);
        assert_eq!(sub.api_url, "https://example.com/bw/api");

        let custom_port =
            VaultwardenClient::resolve_endpoints_with_policy("https://vault.bitwarden.com:8443", false).unwrap();
        assert_eq!(custom_port.region, ServerRegion::SelfHosted);
        assert_eq!(custom_port.api_url, "https://vault.bitwarden.com:8443/api");
    }

    #[test]
    fn extract_two_factor_meta_handles_stringified_and_public_key_wrapped_webauthn() {
        let raw_stringified = serde_json::json!({
            "TwoFactorProviders2": {
                "7": r#"{"publicKey":{"challenge":"str-chal","rpId":"vault.bitwarden.com","allowCredentials":[{"type":"public-key","id":"c1"}]}}"#
            }
        });
        let meta1 = extract_two_factor_meta(&raw_stringified).unwrap();
        assert_eq!(meta1["webauthn"]["challenge"], "str-chal");
        assert_eq!(meta1["webauthn"]["rpId"], "vault.bitwarden.com");

        let raw_obj = serde_json::json!({
            "TwoFactorProviders2": {
                "7": {
                    "publicKey": {
                        "challenge": "obj-chal",
                        "rpId": "vault.bitwarden.eu"
                    }
                }
            }
        });
        let meta2 = extract_two_factor_meta(&raw_obj).unwrap();
        assert_eq!(meta2["webauthn"]["challenge"], "obj-chal");
        assert_eq!(meta2["webauthn"]["rpId"], "vault.bitwarden.eu");
    }

    #[test]
    fn token_response_resolves_user_decryption_options_key() {
        let json = serde_json::json!({
            "access_token": "tok-123",
            "token_type": "Bearer",
            "expires_in": 3600,
            "UserDecryptionOptions": {
                "HasMasterPassword": true,
                "MasterPasswordUnlock": {
                    "Kdf": { "KdfType": 0, "Iterations": 600000 },
                    "MasterKeyEncryptedUserKey": "2.fallbackKey==|mac=="
                }
            }
        });
        let parsed: TokenResponse = serde_json::from_value(json).unwrap();
        assert_eq!(
            parsed.resolved_protected_key().as_deref(),
            Some("2.fallbackKey==|mac==")
        );
    }

    #[test]
    fn prelogin_response_parses_flat_dual_and_kdf_settings_only_payloads() {
        let flat: PreloginResponse = serde_json::from_value(serde_json::json!({
            "kdf": 0,
            "kdfIterations": 1_000_000,
            "kdfMemory": null,
            "kdfParallelism": null
        }))
        .unwrap();
        let flat_cfg: KdfConfig = flat.into();
        assert_eq!(flat_cfg.kdf, 0);
        assert_eq!(flat_cfg.kdf_iterations, 1_000_000);
        assert_eq!(flat_cfg.kdf_memory, None);
        assert_eq!(flat_cfg.kdf_parallelism, None);
        assert!(flat_cfg.validate().is_ok());

        let dual: PreloginResponse = serde_json::from_value(serde_json::json!({
            "kdf": 0,
            "kdfIterations": 600_000,
            "kdfMemory": null,
            "kdfParallelism": null,
            "kdfSettings": {
                "kdfType": 0,
                "iterations": 1_000_000,
                "memory": null,
                "parallelism": null
            },
            "salt": "user@example.com"
        }))
        .unwrap();
        assert_eq!(dual.salt.as_deref(), Some("user@example.com"));
        let dual_cfg: KdfConfig = dual.into();
        assert_eq!(dual_cfg.kdf, 0);
        assert_eq!(dual_cfg.kdf_iterations, 1_000_000);
        assert!(dual_cfg.validate().is_ok());

        let settings_only_camel: PreloginResponse = serde_json::from_value(serde_json::json!({
            "kdfSettings": {
                "kdfType": 1,
                "iterations": 3,
                "memory": 64,
                "parallelism": 4
            },
            "salt": "user@example.com"
        }))
        .unwrap();
        let camel_cfg: KdfConfig = settings_only_camel.into();
        assert_eq!(camel_cfg.kdf, 1);
        assert_eq!(camel_cfg.kdf_iterations, 3);
        assert_eq!(camel_cfg.kdf_memory, Some(64));
        assert_eq!(camel_cfg.kdf_parallelism, Some(4));
        assert!(camel_cfg.validate().is_ok());

        let settings_only_pascal: PreloginResponse = serde_json::from_value(serde_json::json!({
            "KdfSettings": {
                "KdfType": 1,
                "Iterations": 6,
                "Memory": 32,
                "Parallelism": 4
            },
            "Salt": "user@example.com"
        }))
        .unwrap();
        assert_eq!(settings_only_pascal.salt.as_deref(), Some("user@example.com"));
        let pascal_cfg: KdfConfig = settings_only_pascal.into();
        assert_eq!(pascal_cfg.kdf, 1);
        assert_eq!(pascal_cfg.kdf_iterations, 6);
        assert_eq!(pascal_cfg.kdf_memory, Some(32));
        assert_eq!(pascal_cfg.kdf_parallelism, Some(4));
        assert!(pascal_cfg.validate().is_ok());
    }

    #[test]
    fn bitwarden_desktop_user_agent_matches_webview_shape() {
        let ua = bitwarden_desktop_user_agent();
        assert!(ua.contains("Mozilla/5.0"));
        assert!(ua.contains("Keysmith/"));
        assert!(ua.contains("Chrome/"));
    }

    #[tokio::test]
    async fn prelogin_and_login_send_expected_headers_without_auth_email() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0, "unexpected EOF before HTTP headers");
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }

                let body_resp = if headers_str.starts_with("POST /identity/accounts/prelogin ") {
                    r#"{"kdf":0,"kdfIterations":1000000,"kdfMemory":null,"kdfParallelism":null,"kdfSettings":{"kdfType":0,"iterations":1000000,"memory":null,"parallelism":null},"salt":"user@example.com"}"#
                } else if headers_str.starts_with("POST /identity/connect/token ") {
                    r#"{"access_token":"tok-abc","expires_in":3600,"token_type":"Bearer"}"#
                } else {
                    panic!("unexpected request: {headers_str}");
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_resp.len(),
                    body_resp
                );
                stream.write_all(resp.as_bytes()).unwrap();
                captured.push(headers_str);
            }
            captured
        });

        let client = VaultwardenClient::new();
        let cfg = client
            .prelogin_with_policy(&base_url, "user@example.com", false)
            .await
            .unwrap();
        assert_eq!(cfg.kdf_iterations, 1_000_000);

        let tok = client
            .login_password_with_policy(&base_url, "user@example.com", "hash==", "dev-id-1", None, false)
            .await
            .unwrap();
        assert_eq!(tok.access_token, "tok-abc");

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 2);

        let prelogin_hdrs = captured[0].to_ascii_lowercase();
        assert!(prelogin_hdrs.contains("accept: application/json\r\n"));
        assert!(prelogin_hdrs.contains("bitwarden-client-name: desktop\r\n"));
        assert!(prelogin_hdrs.contains(&format!(
            "bitwarden-client-version: {}\r\n",
            BITWARDEN_CLIENT_VERSION
        )));
        assert!(prelogin_hdrs.contains(&format!(
            "device-type: {}\r\n",
            bitwarden_desktop_device_type()
        )));
        assert!(prelogin_hdrs.contains(&format!(
            "user-agent: {}\r\n",
            bitwarden_desktop_user_agent().to_ascii_lowercase()
        )));

        let token_hdrs = captured[1].to_ascii_lowercase();
        assert!(token_hdrs.contains("accept: application/json\r\n"));
        assert!(!token_hdrs.contains("auth-email:"));
    }
}
