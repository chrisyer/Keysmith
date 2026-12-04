pub mod codec;
pub mod equivalents;

pub use codec::{decrypt_cipher_key, repair_cipher_fido2_for_bitwarden};
pub use equivalents::{
    domains_are_equivalent, expand_equivalent_domains, is_domain_autofill_disabled, normalize_host,
    registrable_domain, DEFAULT_EQUIVALENT_DOMAIN_GROUPS,
};

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemCategory {
    Login,
    Password,
    SecureNote,
    CreditCard,
    Identity,
    ApiCredential,
    Database,
    Server,
    SshKey,
    SoftwareLicense,
    Passkey,
    BankAccount,
    CryptoWallet,
    WifiRouter,
    Passport,
    DriverLicense,
    Membership,
    MedicalRecord,
    Document,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    Text,
    Password,
    Email,
    Url,
    Totp,
    Date,
    MonthYear,
    Phone,
    Number,
    Address,
    Multiline,
    SshPrivateKey,
    SshPublicKey,
    KeyValue,
    Boolean,
    Linked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldPurpose {
    Username,
    Password,
    Totp,
    CardNumber,
    CardCvv,
    CardExpiry,
    Pin,
    RecoveryCodes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlMatchRule {
    Domain,
    Host,
    StartsWith,
    Exact,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemIcon {
    Domain { host: String },
    Preset { name: String, color: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemField {
    pub id: String,
    pub label: String,
    pub field_type: FieldType,
    pub value: String,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub copyable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<FieldPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSection {
    pub id: String,
    pub title: String,
    pub fields: Vec<ItemField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemUrl {
    pub id: String,
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub match_rule: UrlMatchRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistoryEntry {
    pub value: String,
    pub changed_at: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchtowerFlags {
    #[serde(default)]
    pub ignore_weak: bool,
    #[serde(default)]
    pub ignore_reused: bool,
    #[serde(default)]
    pub ignore_missing_2fa: bool,
    #[serde(default)]
    pub ignore_unsecured_url: bool,
    #[serde(default)]
    pub ignore_expiring: bool,
    #[serde(default)]
    pub ignore_passkey_available: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchtowerFlagsPatch {
    pub ignore_weak: Option<bool>,
    pub ignore_reused: Option<bool>,
    pub ignore_missing_2fa: Option<bool>,
    pub ignore_unsecured_url: Option<bool>,
    pub ignore_expiring: Option<bool>,
    pub ignore_passkey_available: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: String,
    pub user_name: String,
    pub user_display_name: String,
    pub algorithm: i32,
    pub private_key_pkcs8: String,
    pub public_key_spki: String,
    pub sign_count: u32,
    pub discoverable: bool,
    pub aaguid: String,
    pub transports: Vec<String>,
    pub backed_up: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemAttachment {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub size_name: String,
    #[serde(default)]
    pub has_local_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDownloadResult {
    pub file_name: String,
    pub mime_type: String,
    pub data_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountPasskey {
    pub id: String,
    pub passkey_user_id: String,
    pub credential_public_key: String,
    pub credential_type: String,
    pub credential_device_type: String,
    pub credential_backed_up: bool,
    pub aaguid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_icon: Option<String>,
    pub name: String,
    pub transports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    pub registered_at: i64,
    pub counter: u32,
    pub prf_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountPasskeyListResponse {
    pub rp_id: String,
    pub user_id: String,
    pub credentials: Vec<AccountPasskey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProfileResponse {
    pub rp_id: String,
    pub user_id: String,
    pub name: String,
    pub display_name: String,
}

pub const ITEM_SCHEMA_V1: &str = "keysmith.item.v1";
pub const VAULT_SCHEMA_V1: &str = "keysmith.vault.v1";
pub const DEFAULT_PERSONAL_VAULT_ID: &str = "personal";
pub const DEFAULT_QUICK_ACCESS_SHORTCUT: &str = "CommandOrControl+Shift+Space";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemPayload {
    pub schema: String,
    pub category: ItemCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<ItemIcon>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub urls: Vec<ItemUrl>,
    #[serde(default)]
    pub sections: Vec<ItemSection>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyCredential>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default)]
    pub watchtower: WatchtowerFlags,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_item_ids: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<ItemAttachment>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(flatten, default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultMetaJson {
    pub schema: String,
    pub name: String,
    pub icon: String,
    pub color: String,
    #[serde(default)]
    pub travel_safe: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub color: String,
    pub is_default: bool,
    #[serde(default)]
    pub is_organization: bool,
    #[serde(default)]
    pub travel_safe: bool,
    pub item_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionInfo {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationInfo {
    pub id: String,
    pub name: String,
    pub has_key: bool,
    pub collections: Vec<CollectionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateInfo {
    pub current_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    pub update_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(default)]
    pub can_auto_install: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchtowerIssueType {
    Weak,
    Reused,
    #[serde(rename = "missing_2fa", alias = "missing2fa")]
    Missing2fa,
    UnsecuredUrl,
    Expiring,
    Breached,
    #[serde(rename = "passkey_available", alias = "passkeyAvailable")]
    PasskeyAvailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub vault_id: String,
    pub title: String,
    pub subtitle: String,
    pub category: ItemCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<ItemIcon>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub has_passkey: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub has_password: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_provider: Option<String>,
    #[serde(default)]
    pub linked_item_count: usize,
    #[serde(default)]
    pub attachment_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    pub updated_at: String,
    pub issues: Vec<WatchtowerIssueType>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDetail {
    pub id: String,
    pub vault_id: String,
    pub title: String,
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    #[serde(flatten)]
    pub payload: ItemPayload,
}

impl ItemDetail {
    /// Convert an existing item detail into an editable draft preserving all metadata.
    pub fn to_draft(&self) -> ItemDraft {
        ItemDraft {
            id: Some(self.id.clone()),
            vault_id: self.vault_id.clone(),
            title: self.title.clone(),
            favorite: self.favorite,
            category: self.payload.category,
            subtitle: self.payload.subtitle.clone(),
            icon: self.payload.icon.clone(),
            tags: self.payload.tags.clone(),
            urls: self.payload.urls.clone(),
            sections: self.payload.sections.clone(),
            passkeys: self.payload.passkeys.clone(),
            notes: self.payload.notes.clone(),
            password_history: self.payload.password_history.clone(),
            watchtower: self.payload.watchtower,
            archived: self.payload.archived,
            reprompt: self.payload.reprompt,
            sso_provider: self.payload.sso_provider.clone(),
            linked_item_ids: self.payload.linked_item_ids.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDraft {
    #[serde(default)]
    pub id: Option<String>,
    pub vault_id: String,
    pub title: String,
    #[serde(default)]
    pub favorite: bool,
    pub category: ItemCategory,
    #[serde(default)]
    pub subtitle: Option<String>,
    #[serde(default)]
    pub icon: Option<ItemIcon>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub urls: Vec<ItemUrl>,
    #[serde(default)]
    pub sections: Vec<ItemSection>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyCredential>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default)]
    pub watchtower: WatchtowerFlags,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_item_ids: Vec<String>,
}

impl Default for ItemDraft {
    fn default() -> Self {
        Self {
            id: None,
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            title: String::new(),
            favorite: false,
            category: ItemCategory::Login,
            subtitle: None,
            icon: None,
            tags: Vec::new(),
            urls: Vec::new(),
            sections: Vec::new(),
            passkeys: Vec::new(),
            notes: String::new(),
            password_history: Vec::new(),
            watchtower: WatchtowerFlags::default(),
            archived: false,
            reprompt: false,
            sso_provider: None,
            linked_item_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortBy {
    TitleAsc,
    TitleDesc,
    UpdatedDesc,
    CreatedDesc,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemFilter {
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub category: Option<ItemCategory>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub passkey_only: Option<bool>,
    #[serde(default)]
    pub trashed: Option<bool>,
    #[serde(default)]
    pub archived: Option<bool>,
    #[serde(default)]
    pub watchtower_issue: Option<WatchtowerIssueType>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub sort_by: Option<SortBy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TagCount {
    pub tag: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemStats {
    pub total_count: usize,
    pub favorite_count: usize,
    pub passkey_count: usize,
    pub trash_count: usize,
    #[serde(default)]
    pub archived_count: usize,
    pub category_counts: HashMap<String, usize>,
    pub tag_counts: Vec<TagCount>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthStatus {
    Unauthenticated,
    Locked,
    Unlocked,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountMode {
    #[default]
    Cloud,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSyncState {
    Synced,
    Pending,
    ConflictCopiesFound,
    TargetUnavailable,
    NeedsPassword,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSessionInfo {
    pub vault_id: String,
    pub display_name: String,
    pub target_path: String,
    pub requires_key_file: bool,
    pub revision: u64,
    pub sync_state: LocalSyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_pushed_at: Option<String>,
    #[serde(default)]
    pub conflict_copy_count: usize,
    #[serde(default)]
    pub read_only_higher_minor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultKdfInfo {
    pub algorithm: String,
    pub iterations: u32,
    pub memory_mib: u32,
    pub parallelism: u32,
    pub within_limits: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultHeaderInfo {
    pub vault_id: String,
    pub format_major: u16,
    pub format_minor: u16,
    pub compression: String,
    pub requires_key_file: bool,
    pub kdf_params: LocalVaultKdfInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalVaultErrorCode {
    KdbxDetected,
    UnsupportedMajorVersion,
    KdfLimitsExceeded,
    KeyFileRequired,
    InvalidCredentialsOrCorrupted,
    VaultIdMismatch,
}

impl LocalVaultErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KdbxDetected => "KdbxDetected",
            Self::UnsupportedMajorVersion => "UnsupportedMajorVersion",
            Self::KdfLimitsExceeded => "KdfLimitsExceeded",
            Self::KeyFileRequired => "KeyFileRequired",
            Self::InvalidCredentialsOrCorrupted => "InvalidCredentialsOrCorrupted",
            Self::VaultIdMismatch => "VaultIdMismatch",
        }
    }
}

impl std::fmt::Display for LocalVaultErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultCreateInput {
    pub target_path: String,
    pub name: String,
    pub master_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate_key_file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultOpenInput {
    pub target_path: String,
    pub master_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file_bytes_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_bookmark_base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultChangeCredentialsInput {
    pub old_master_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key_file_path: Option<String>,
    pub new_master_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_key_file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncResult {
    pub merged: bool,
    pub conflict_count: usize,
    pub conflict_copies: Vec<String>,
    pub revision: u64,
    pub sync_state: LocalSyncState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultProfile {
    pub vault_id: String,
    pub display_name: String,
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_bookmark_base64: Option<String>,
    pub last_opened_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_target_sha256: Option<String>,
    #[serde(default)]
    pub pending_push: bool,
    #[serde(default)]
    pub biometric_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_lock_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard_clear_seconds: Option<u64>,
}

fn default_trash_purge_days() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionState {
    pub account_id: String,
    pub status: AuthStatus,
    #[serde(default)]
    pub mode: AccountMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<LocalSessionInfo>,
    pub email: String,
    pub display_name: String,
    pub server_url: String,
    pub biometric_enabled: bool,
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u64,
    pub last_sync_at: String,
    pub kdf_type: String,
    pub close_to_tray: bool,
    pub lock_on_sleep: bool,
    pub screen_capture_protected: bool,
    pub vibrancy_enabled: bool,
    pub favicon_enabled: bool,
    pub quick_access_shortcut: String,
    pub biometric_max_days: u32,
    pub launch_at_login: bool,
    #[serde(default)]
    pub travel_mode: bool,
    #[serde(default = "default_trash_purge_days")]
    pub trash_auto_purge_days: u32,
    #[serde(default)]
    pub ssh_biometric_confirm: bool,
    #[serde(default)]
    pub pin_enabled: bool,
    #[serde(default)]
    pub pin_unlock_available: bool,
    #[serde(default)]
    pub pin_require_master_password_on_restart: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPreferencesPatch {
    pub biometric_enabled: Option<bool>,
    pub auto_lock_minutes: Option<u32>,
    pub clipboard_clear_seconds: Option<u64>,
    pub close_to_tray: Option<bool>,
    pub lock_on_sleep: Option<bool>,
    pub screen_capture_protected: Option<bool>,
    pub vibrancy_enabled: Option<bool>,
    pub favicon_enabled: Option<bool>,
    pub quick_access_shortcut: Option<String>,
    pub biometric_max_days: Option<u32>,
    pub launch_at_login: Option<bool>,
    pub travel_mode: Option<bool>,
    pub trash_auto_purge_days: Option<u32>,
    pub ssh_biometric_confirm: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: String,
    #[serde(default)]
    pub mode: AccountMode,
    pub email: String,
    pub display_name: String,
    pub server_url: String,
    pub is_active: bool,
    pub kdf_type: String,
    pub last_sync_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorHistoryEntry {
    pub id: String,
    pub value: String,
    pub mode: String,
    pub entropy_bits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyPair {
    pub public_key: String,
    pub private_key_openssh: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshIdentity {
    pub item_id: String,
    pub title: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub imported_vaults: usize,
    pub imported_items: usize,
    pub skipped_items: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewItem {
    pub index: usize,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub category: ItemCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    pub has_totp: bool,
    pub has_passkey: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewResult {
    pub vaults: Vec<String>,
    pub items: Vec<ImportPreviewItem>,
    pub skipped_items: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub file_name: String,
    pub content: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStateKind {
    Idle,
    Syncing,
    Offline,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    pub state: SyncStateKind,
    pub pending_count: usize,
    pub last_sync_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub signalr_connected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratorMode {
    Password,
    Passphrase,
    Pin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorOptions {
    pub mode: GeneratorMode,
    pub length: usize,
    pub include_digits: bool,
    pub include_symbols: bool,
    pub exclude_ambiguous: bool,
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number_in_phrase: bool,
    pub pin_length: usize,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            mode: GeneratorMode::Password,
            length: 20,
            include_digits: true,
            include_symbols: true,
            exclude_ambiguous: true,
            word_count: 4,
            separator: "-".to_string(),
            capitalize: true,
            include_number_in_phrase: true,
            pin_length: 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordStrength {
    pub score: u8,
    pub label: String,
    pub entropy_bits: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorResult {
    pub value: String,
    pub strength: PasswordStrength,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub formatted_code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchtowerReport {
    pub score: u32,
    pub total_audited: usize,
    pub total_risk_items: usize,
    pub counts: HashMap<WatchtowerIssueType, usize>,
    pub item_ids_by_issue: HashMap<WatchtowerIssueType, Vec<String>>,
    pub item_issues: HashMap<String, Vec<WatchtowerIssueType>>,
    pub hibp_checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hibp_checked_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskedEmailProvider {
    CatchAll,
    SimpleLogin,
    AddyIo,
    Fastmail,
    DuckDuckGo,
}

impl Default for MaskedEmailProvider {
    fn default() -> Self {
        Self::CatchAll
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaskedEmailConfig {
    #[serde(default)]
    pub provider: MaskedEmailProvider,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSnapshotInfo {
    pub id: String,
    pub file_name: String,
    pub created_at: String,
    pub size_bytes: u64,
    pub item_count: usize,
    pub vault_count: usize,
}

fn default_false_val() -> bool {
    false
}

fn default_true_val() -> bool {
    true
}

fn default_snapshot_interval() -> u32 {
    1
}

fn default_snapshot_keep() -> usize {
    5
}

fn default_sync_mode() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub language: String,
    pub theme: String,
    #[serde(default)]
    pub custom_shortcuts: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_server_url: Option<String>,
    #[serde(default)]
    pub masked_email: MaskedEmailConfig,
    #[serde(default)]
    pub custom_equivalent_domains: Vec<Vec<String>>,
    #[serde(default)]
    pub synced_global_equivalent_domains: Vec<Vec<String>>,
    #[serde(default)]
    pub disabled_autofill_domains: Vec<String>,
    #[serde(default = "default_true_val")]
    pub auto_copy_totp_on_fill: bool,
    #[serde(default = "default_false_val")]
    pub ssh_agent_enabled: bool,
    #[serde(default = "default_ssh_approval_policy")]
    pub ssh_approval_policy: String,
    #[serde(default = "default_snapshot_interval")]
    pub snapshot_interval_days: u32,
    #[serde(default = "default_snapshot_keep")]
    pub snapshot_keep_count: usize,
    #[serde(default = "default_sync_mode")]
    pub sync_mode: String,
    #[serde(default = "default_false_val")]
    pub macos_login_keychain_fallback: bool,
    #[serde(default = "default_false_val")]
    pub debug_logging: bool,
}

fn default_ssh_approval_policy() -> String {
    "60s".to_string()
}

impl AppSettings {
    /// Merge user custom equivalent domain groups with active server-synced global groups.
    pub fn all_equivalent_domain_groups(&self) -> Vec<Vec<String>> {
        let mut merged = Vec::with_capacity(
            self.custom_equivalent_domains.len() + self.synced_global_equivalent_domains.len(),
        );
        for group in self
            .custom_equivalent_domains
            .iter()
            .chain(self.synced_global_equivalent_domains.iter())
        {
            if group.len() >= 2 && !merged.contains(group) {
                merged.push(group.clone());
            }
        }
        merged
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
            theme: "system".to_string(),
            custom_shortcuts: HashMap::new(),
            last_server_url: None,
            masked_email: MaskedEmailConfig::default(),
            custom_equivalent_domains: Vec::new(),
            synced_global_equivalent_domains: Vec::new(),
            disabled_autofill_domains: Vec::new(),
            auto_copy_totp_on_fill: true,
            ssh_agent_enabled: false,
            ssh_approval_policy: "60s".to_string(),
            snapshot_interval_days: 1,
            snapshot_keep_count: 5,
            sync_mode: "auto".to_string(),
            macos_login_keychain_fallback: false,
            debug_logging: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsPatch {
    pub language: Option<String>,
    pub theme: Option<String>,
    pub custom_shortcuts: Option<HashMap<String, String>>,
    pub last_server_url: Option<String>,
    pub masked_email: Option<MaskedEmailConfig>,
    pub custom_equivalent_domains: Option<Vec<Vec<String>>>,
    pub disabled_autofill_domains: Option<Vec<String>>,
    pub auto_copy_totp_on_fill: Option<bool>,
    pub ssh_agent_enabled: Option<bool>,
    pub ssh_approval_policy: Option<String>,
    pub snapshot_interval_days: Option<u32>,
    pub snapshot_keep_count: Option<usize>,
    pub sync_mode: Option<String>,
    pub macos_login_keychain_fallback: Option<bool>,
    pub debug_logging: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugLogStatus {
    pub enabled: bool,
    pub env_override: bool,
    pub log_dir: String,
    pub log_file_path: String,
    pub total_size_bytes: u64,
    pub file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentStatus {
    pub enabled: bool,
    pub biometric_confirm: bool,
    pub socket_listening: bool,
    pub socket_path: String,
    pub ssh_config_path: String,
    pub ssh_config_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_config_conflict_agent: Option<String>,
    pub loaded_key_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigFixResult {
    pub status: SshAgentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub fixed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitSshSigningStatus {
    pub git_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpg_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<String>,
    pub commit_gpgsign: bool,
    pub tag_gpgsign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_program: Option<String>,
    pub helper_program_path: String,
    pub helper_installed: bool,
    pub allowed_signers_path: String,
    pub configured_with_keysmith: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_key_title: Option<String>,
    pub available_keys: Vec<SshIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendType {
    Text,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendItem {
    pub id: String,
    pub access_id: String,
    pub send_type: SendType,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size_name: Option<String>,
    pub share_url: String,
    pub max_access_count: Option<u32>,
    pub access_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    pub revision_date: String,
    pub disabled: bool,
    pub hide_email: bool,
    pub has_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendCreateTextInput {
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub max_access_count: Option<u32>,
    #[serde(default)]
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendCreateFileInput {
    pub name: String,
    pub file_name: String,
    pub data_base64: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub max_access_count: Option<u32>,
    #[serde(default)]
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendUpdateInput {
    pub name: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub hidden: Option<bool>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub max_access_count: Option<u32>,
    #[serde(default)]
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCheckResult {
    pub ok: bool,
    pub version: String,
    #[serde(default)]
    pub disable_user_registration: bool,
}

pub fn format_size_bytes(size: u64) -> String {
    if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        format!("{:.1} KB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    }
}

pub fn derive_subtitle(item: &ItemPayload) -> String {
    if let Some(sub) = &item.subtitle {
        if !sub.trim().is_empty() {
            return sub.trim().to_string();
        }
    }

    let all_fields: Vec<&ItemField> = item.sections.iter().flat_map(|s| s.fields.iter()).collect();

    if let Some(f) = all_fields
        .iter()
        .find(|f| f.purpose == Some(FieldPurpose::Username) && !f.value.trim().is_empty())
    {
        return f.value.trim().to_string();
    }

    if item.category == ItemCategory::CreditCard {
        if let Some(f) = all_fields
            .iter()
            .find(|f| f.purpose == Some(FieldPurpose::CardNumber) && !f.value.trim().is_empty())
        {
            return mask_card_number(&f.value);
        }
    }

    if let Some(f) = all_fields
        .iter()
        .find(|f| !f.sensitive && !f.value.trim().is_empty())
    {
        return f.value.trim().to_string();
    }

    if let Some(first_url) = item.urls.first() {
        if !first_url.uri.trim().is_empty() {
            return extract_domain(&first_url.uri);
        }
    }

    String::new()
}

/// Resolve the runtime value for a Bitwarden `Linked` custom field (`linkedId`) from an `ItemPayload`.
pub fn resolve_linked_field_value(payload: &ItemPayload, linked_id: u32) -> Option<String> {
    let all_fields: Vec<&ItemField> = payload
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .filter(|f| f.field_type != FieldType::Linked)
        .collect();

    let by_purpose = |p: FieldPurpose| -> Option<String> {
        all_fields
            .iter()
            .find(|f| f.purpose == Some(p) && !f.value.is_empty())
            .map(|f| f.value.clone())
    };
    let by_match = |id_prefix: &str, labels: &[&str]| -> Option<String> {
        all_fields
            .iter()
            .find(|f| {
                if f.value.is_empty() {
                    return false;
                }
                if !id_prefix.is_empty() && f.id.starts_with(id_prefix) {
                    return true;
                }
                let lower = f.label.trim().to_ascii_lowercase();
                labels.iter().any(|pat| {
                    let p = pat.to_ascii_lowercase();
                    lower == p || lower.contains(&p)
                })
            })
            .map(|f| f.value.clone())
    };

    match linked_id {
        100 => by_purpose(FieldPurpose::Username)
            .or_else(|| by_match("f-user-", &["username", "用户名"])),
        101 => by_purpose(FieldPurpose::Password)
            .or_else(|| by_match("f-pass-", &["password", "密码"])),
        300 => by_match("f-holder-", &["cardholder", "持卡人"]),
        301 => by_purpose(FieldPurpose::CardExpiry).and_then(|exp| {
            let trimmed = exp.trim();
            if let Some((_y, m)) = trimmed.split_once('-') {
                let m = m.trim();
                (!m.is_empty()).then(|| m.to_string())
            } else if let Some((m, _y)) = trimmed.split_once('/') {
                let m = m.trim();
                (!m.is_empty()).then(|| m.to_string())
            } else {
                None
            }
        }),
        302 => by_purpose(FieldPurpose::CardExpiry).and_then(|exp| {
            let trimmed = exp.trim();
            if let Some((y, _m)) = trimmed.split_once('-') {
                let y = y.trim();
                (!y.is_empty()).then(|| y.to_string())
            } else if let Some((_m, y)) = trimmed.split_once('/') {
                let y = y.trim();
                (!y.is_empty()).then(|| y.to_string())
            } else {
                None
            }
        }),
        303 => by_purpose(FieldPurpose::CardCvv)
            .or_else(|| by_match("f-cvv-", &["cvv", "security code", "安全码"])),
        304 => by_match("f-brand-", &["brand", "卡组织"]),
        305 => by_purpose(FieldPurpose::CardNumber)
            .or_else(|| by_match("f-num-", &["card number", "number", "卡号"])),
        400 => by_match("", &["称谓", "title"]),
        401 => by_match("", &["中间名", "middle name"]),
        402 => by_match("f-ad-", &["地址", "address 1", "address1", "address"])
            .or_else(|| {
                all_fields
                    .iter()
                    .find(|f| f.field_type == FieldType::Address && !f.value.is_empty())
                    .map(|f| f.value.clone())
            }),
        403 => by_match("", &["地址2", "address 2", "address2"]),
        404 => by_match("", &["地址3", "address 3", "address3"]),
        405 => by_match("", &["城市", "city"]),
        406 => by_match("", &["省", "州", "state", "province"]),
        407 => by_match("", &["邮编", "邮政编码", "postal", "zip"]),
        408 => by_match("", &["国家", "country"]),
        409 => by_match("f-co-", &["公司", "company"]),
        410 => by_match("f-em-", &["邮箱", "email"]).or_else(|| {
            all_fields
                .iter()
                .find(|f| f.field_type == FieldType::Email && !f.value.is_empty())
                .map(|f| f.value.clone())
        }),
        411 => by_match("f-ph-", &["电话", "手机", "phone"]).or_else(|| {
            all_fields
                .iter()
                .find(|f| f.field_type == FieldType::Phone && !f.value.is_empty())
                .map(|f| f.value.clone())
        }),
        412 => by_match("f-ssn-", &["身份证", "社保", "ssn"]),
        413 => by_purpose(FieldPurpose::Username)
            .or_else(|| by_match("f-user-", &["username", "用户名"])),
        414 => by_match("f-pp-", &["护照", "passport"]),
        415 => by_match("f-lic-", &["驾照", "license"]),
        416 => by_match("f-fn-", &["first name", "名"]),
        417 => by_match("f-ln-", &["last name", "姓"]),
        418 => {
            if let Some(full) = by_match("", &["姓名", "full name"]) {
                Some(full)
            } else {
                let first = by_match("f-fn-", &["first name", "名"]).unwrap_or_default();
                let last = by_match("f-ln-", &["last name", "姓"]).unwrap_or_default();
                let combined = format!("{} {}", first.trim(), last.trim()).trim().to_string();
                (!combined.is_empty()).then_some(combined)
            }
        }
        _ => None,
    }
}

pub fn extract_domain(uri: &str) -> String {
    let candidate = if uri.contains("://") {
        uri.to_string()
    } else {
        format!("https://{uri}")
    };
    if let Ok(parsed) = url::Url::parse(&candidate) {
        if let Some(host) = parsed.host_str() {
            return host.strip_prefix("www.").unwrap_or(host).to_string();
        }
    }
    uri.to_string()
}

pub fn mask_card_number(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return "•••• ••••".to_string();
    }
    let last4 = &digits[digits.len() - 4..];
    format!("•••• •••• •••• {last4}")
}

pub fn item_to_summary(item: &ItemDetail, issues: Vec<WatchtowerIssueType>) -> ItemSummary {
    let all_fields: Vec<&ItemField> = item
        .payload
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .collect();
    let username = all_fields
        .iter()
        .find(|f| f.purpose == Some(FieldPurpose::Username) && !f.value.trim().is_empty())
        .map(|f| f.value.trim().to_string());
    let has_totp = all_fields
        .iter()
        .any(|f| f.field_type == FieldType::Totp && !f.value.trim().is_empty());
    let has_password = all_fields
        .iter()
        .any(|f| f.purpose == Some(FieldPurpose::Password) && !f.value.trim().is_empty());
    let has_passkey = !item.payload.passkeys.is_empty();

    ItemSummary {
        id: item.id.clone(),
        vault_id: item.vault_id.clone(),
        title: item.title.clone(),
        subtitle: derive_subtitle(&item.payload),
        category: item.payload.category,
        icon: item.payload.icon.clone(),
        tags: item.payload.tags.clone(),
        favorite: item.favorite,
        has_totp,
        has_passkey,
        primary_url: item.payload.urls.first().map(|u| u.uri.clone()),
        username,
        has_password,
        archived: item.payload.archived,
        reprompt: item.payload.reprompt,
        sso_provider: item.payload.sso_provider.clone(),
        linked_item_count: item.payload.linked_item_ids.len(),
        attachment_count: item.payload.attachments.len(),
        deleted_at: item.deleted_at.clone(),
        updated_at: item.payload.updated_at.clone(),
        issues,
    }
}
