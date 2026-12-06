use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::crypto::KdfConfig;
use crate::error::CoreError;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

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
