use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::domain::{
    GeneratorHistoryEntry, ItemDetail, LocalVaultErrorCode, Vault, DEFAULT_PERSONAL_VAULT_ID,
};
use crate::error::CoreError;

pub const LOCAL_INNER_SCHEMA_V1: &str = "keysmith.local.inner.v1";
pub const LOCAL_JOURNAL_SCHEMA_V1: &str = "keysmith.local.journal.v1";

pub const MAX_OUTER_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_OUTER_HEADER_FIELD_BYTES: usize = 16 * 1024;
pub const MAX_DECOMPRESSED_INNER_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_BODY_JSON_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SINGLE_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;
pub const WARN_TOTAL_ATTACHMENTS_BYTES: usize = 50 * 1024 * 1024;
pub const MAX_TOTAL_ATTACHMENTS_BYTES: usize = 200 * 1024 * 1024;

pub const TOMBSTONE_RETENTION_DAYS: i64 = 180;
pub const GENERATOR_HISTORY_MAX_ENTRIES: usize = 50;

pub const DEFAULT_PERSONAL_VAULT_NAME: &str = "个人";
pub const DEFAULT_PERSONAL_VAULT_ICON: &str = "user";
pub const DEFAULT_PERSONAL_VAULT_COLOR: &str = "#0572EC";

/// Parse an RFC 3339 timestamp into UTC; unparseable timestamps map to Unix epoch 0.
pub fn parse_timestamp_utc(raw: &str) -> DateTime<Utc> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DateTime::<Utc>::UNIX_EPOCH;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

/// Format a UTC `DateTime` with millisecond precision and trailing `Z` (`...000Z`).
pub fn format_timestamp_utc_ms(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Return the current UTC timestamp formatted with millisecond precision and trailing `Z`.
pub fn now_utc_ms() -> String {
    format_timestamp_utc_ms(Utc::now())
}

/// Normalize an RFC 3339 timestamp string to UTC millisecond `Z` format (unparseable -> epoch 0).
pub fn normalize_timestamp_utc_ms(raw: &str) -> String {
    format_timestamp_utc_ms(parse_timestamp_utc(raw))
}

/// Format 16-byte `VaultId` as 32 lowercase hex characters without hyphens.
pub fn vault_id_to_hex(bytes: &[u8; 16]) -> String {
    Uuid::from_bytes(*bytes).simple().to_string()
}

/// Parse a `VaultId` string (hyphenated UUID or 32-char hex) into 16 raw bytes.
pub fn vault_id_from_str(raw: &str) -> Result<[u8; 16], CoreError> {
    let parsed = Uuid::parse_str(raw.trim()).map_err(|_| {
        CoreError::Validation(format!(
            "{}: 无效的 VaultId 格式",
            LocalVaultErrorCode::VaultIdMismatch
        ))
    })?;
    Ok(*parsed.as_bytes())
}

/// Normalize a `VaultId` string to canonical 32-char lowercase hex if valid UUID/hex.
pub fn normalize_vault_id(raw: &str) -> Result<String, CoreError> {
    let bytes = vault_id_from_str(raw)?;
    Ok(vault_id_to_hex(&bytes))
}

/// Validate that `inner_vault_id` matches `expected_vault_id`.
///
/// Accepts hyphenated UUID and 32-char hex representations of the same 16-byte UUID.
/// Returns `CoreError::Validation` prefixed with `VaultIdMismatch` on mismatch.
pub fn validate_vault_id(inner_vault_id: &str, expected_vault_id: &str) -> Result<(), CoreError> {
    let inner_trimmed = inner_vault_id.trim();
    let expected_trimmed = expected_vault_id.trim();
    if inner_trimmed.is_empty() || expected_trimmed.is_empty() {
        return Err(CoreError::Validation(format!(
            "{}: VaultId 不能为空",
            LocalVaultErrorCode::VaultIdMismatch
        )));
    }

    let matches = match (
        Uuid::parse_str(inner_trimmed),
        Uuid::parse_str(expected_trimmed),
    ) {
        (Ok(a), Ok(b)) => a == b,
        (Err(_), Err(_)) => inner_trimmed == expected_trimmed,
        _ => false,
    };

    if !matches {
        return Err(CoreError::Validation(format!(
            "{}: 文档 VaultId ({inner_trimmed}) 与预期 ({expected_trimmed}) 不一致",
            LocalVaultErrorCode::VaultIdMismatch
        )));
    }
    Ok(())
}

/// Validate that `inner_vault_id` matches the 16-byte `expected_vault_id` from outer TLV header.
pub fn validate_vault_id_bytes(
    inner_vault_id: &str,
    expected_vault_id: &[u8; 16],
) -> Result<(), CoreError> {
    let expected_hex = vault_id_to_hex(expected_vault_id);
    validate_vault_id(inner_vault_id, &expected_hex)
}

/// Validate `BodyJSON` byte size against the 64 MiB limit from §6.6.
pub fn validate_body_json_size(len: usize) -> Result<(), CoreError> {
    if len > MAX_BODY_JSON_BYTES {
        return Err(CoreError::Validation(format!(
            "BodyJSON 大小 ({len} 字节) 超过上限 {MAX_BODY_JSON_BYTES} 字节"
        )));
    }
    Ok(())
}

/// Validate decompressed inner payload size against the 256 MiB limit from §6.6.
pub fn validate_decompressed_inner_size(len: usize) -> Result<(), CoreError> {
    if len > MAX_DECOMPRESSED_INNER_BYTES {
        return Err(CoreError::Validation(format!(
            "解压后内层总大小 ({len} 字节) 超过上限 {MAX_DECOMPRESSED_INNER_BYTES} 字节"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentQuotaCheck {
    Ok,
    WarnTotalExceeds50MiB { total_bytes: usize },
}

/// Validate single attachment (<= 32 MiB) and cumulative attachment quota (warn > 50 MiB, reject > 200 MiB).
pub fn validate_new_attachment_size(
    single_bytes: usize,
    existing_total_bytes: usize,
) -> Result<AttachmentQuotaCheck, CoreError> {
    if single_bytes > MAX_SINGLE_ATTACHMENT_BYTES {
        return Err(CoreError::Validation(format!(
            "单个附件大小 ({single_bytes} 字节) 超过上限 {MAX_SINGLE_ATTACHMENT_BYTES} 字节 (32 MiB)"
        )));
    }
    let new_total = existing_total_bytes.saturating_add(single_bytes);
    if new_total > MAX_TOTAL_ATTACHMENTS_BYTES {
        return Err(CoreError::Validation(format!(
            "附件总量 ({new_total} 字节) 超过上限 {MAX_TOTAL_ATTACHMENTS_BYTES} 字节 (200 MiB)"
        )));
    }
    if new_total > WARN_TOTAL_ATTACHMENTS_BYTES {
        return Ok(AttachmentQuotaCheck::WarnTotalExceeds50MiB {
            total_bytes: new_total,
        });
    }
    Ok(AttachmentQuotaCheck::Ok)
}

/// Validate an existing attachment record against single-attachment and total limits.
pub fn validate_attachment_record(record: &LocalAttachmentRecord) -> Result<(), CoreError> {
    if record.data.len() > MAX_SINGLE_ATTACHMENT_BYTES {
        return Err(CoreError::Validation(format!(
            "附件 {} 大小 ({} 字节) 超过单附件上限 {MAX_SINGLE_ATTACHMENT_BYTES} 字节",
            record.attachment_id,
            record.data.len()
        )));
    }
    Ok(())
}

/// Validate all attachment records against individual and total capacity limits.
pub fn validate_attachment_records(records: &[LocalAttachmentRecord]) -> Result<AttachmentQuotaCheck, CoreError> {
    let mut total: usize = 0;
    for rec in records {
        validate_attachment_record(rec)?;
        total = total.saturating_add(rec.data.len());
        if total > MAX_TOTAL_ATTACHMENTS_BYTES {
            return Err(CoreError::Validation(format!(
                "附件总量 ({total} 字节) 超过上限 {MAX_TOTAL_ATTACHMENTS_BYTES} 字节 (200 MiB)"
            )));
        }
    }
    if total > WARN_TOTAL_ATTACHMENTS_BYTES {
        Ok(AttachmentQuotaCheck::WarnTotalExceeds50MiB { total_bytes: total })
    } else {
        Ok(AttachmentQuotaCheck::Ok)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultRecord {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub color: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub travel_safe: bool,
    pub created_at: String,
    pub updated_at: String,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl LocalVaultRecord {
    /// Build the default `personal` vault record.
    pub fn default_personal(now: impl Into<String>) -> Self {
        let ts = now.into();
        Self {
            id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            name: DEFAULT_PERSONAL_VAULT_NAME.to_string(),
            icon: DEFAULT_PERSONAL_VAULT_ICON.to_string(),
            color: DEFAULT_PERSONAL_VAULT_COLOR.to_string(),
            is_default: true,
            travel_safe: true,
            created_at: ts.clone(),
            updated_at: ts,
            extra: BTreeMap::new(),
        }
    }

    /// Convert into runtime `Vault` view (`is_organization = false` always).
    pub fn to_vault(&self, item_count: usize) -> Vault {
        Vault {
            id: self.id.clone(),
            name: self.name.clone(),
            icon: self.icon.clone(),
            color: self.color.clone(),
            is_default: self.is_default,
            is_organization: false,
            travel_safe: self.travel_safe,
            item_count,
        }
    }

    /// Convert from runtime `Vault` into persistent `LocalVaultRecord`.
    pub fn from_vault(
        vault: &Vault,
        created_at: impl Into<String>,
        updated_at: impl Into<String>,
    ) -> Self {
        Self {
            id: vault.id.clone(),
            name: vault.name.clone(),
            icon: vault.icon.clone(),
            color: vault.color.clone(),
            is_default: vault.is_default || vault.id == DEFAULT_PERSONAL_VAULT_ID,
            travel_safe: vault.travel_safe,
            created_at: created_at.into(),
            updated_at: updated_at.into(),
            extra: BTreeMap::new(),
        }
    }
}

impl From<&LocalVaultRecord> for Vault {
    fn from(record: &LocalVaultRecord) -> Self {
        record.to_vault(0)
    }
}

/// Compute runtime `Vault` views with derived `item_count` (excluding trashed & archived items).
pub fn compute_vaults_view(records: &[LocalVaultRecord], items: &[ItemDetail]) -> Vec<Vault> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for item in items {
        if item.deleted_at.is_none() && !item.payload.archived {
            *counts.entry(item.vault_id.as_str()).or_insert(0) += 1;
        }
    }
    records
        .iter()
        .map(|rec| {
            let count = *counts.get(rec.id.as_str()).unwrap_or(&0);
            rec.to_vault(count)
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TombstoneRecord {
    pub id: String,
    pub deleted_at: String,
}

impl TombstoneRecord {
    /// Returns `true` when the tombstone is strictly older than `TOMBSTONE_RETENTION_DAYS` (180 days).
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        let deleted = parse_timestamp_utc(&self.deleted_at);
        now.signed_duration_since(deleted) > Duration::days(TOMBSTONE_RETENTION_DAYS)
    }
}

/// Remove tombstones older than 180 days relative to `now`; returns count removed.
pub fn prune_expired_tombstones(tombstones: &mut Vec<TombstoneRecord>, now: DateTime<Utc>) -> usize {
    let before = tombstones.len();
    tombstones.retain(|t| !t.is_expired(now));
    before.saturating_sub(tombstones.len())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemHistoryReason {
    Edit,
    SyncConflict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalItemHistoryEntry {
    pub item_id: String,
    pub saved_at: String,
    pub reason: ItemHistoryReason,
    #[serde(default)]
    pub device_label: String,
    pub item: ItemDetail,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

fn default_auto_lock_minutes() -> u32 {
    15
}

fn default_clipboard_clear_seconds() -> u64 {
    30
}

fn default_trash_auto_purge_days() -> u32 {
    30
}

fn default_history_keep_per_item() -> usize {
    10
}

fn default_epoch_utc_ms() -> String {
    format_timestamp_utc_ms(DateTime::<Utc>::UNIX_EPOCH)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultSettings {
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u64,
    #[serde(default = "default_trash_auto_purge_days")]
    pub trash_auto_purge_days: u32,
    #[serde(default = "default_history_keep_per_item")]
    pub history_keep_per_item: usize,
    #[serde(default = "default_epoch_utc_ms")]
    pub settings_updated_at: String,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl Default for LocalVaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: default_auto_lock_minutes(),
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
            trash_auto_purge_days: default_trash_auto_purge_days(),
            history_keep_per_item: default_history_keep_per_item(),
            settings_updated_at: default_epoch_utc_ms(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalVaultDocument {
    pub schema: String,
    pub vault_id: String,
    pub name: String,
    pub name_updated_at: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub vaults: Vec<LocalVaultRecord>,
    #[serde(default)]
    pub items: Vec<ItemDetail>,
    #[serde(default)]
    pub deleted_items: Vec<TombstoneRecord>,
    #[serde(default)]
    pub deleted_vaults: Vec<TombstoneRecord>,
    #[serde(default)]
    pub item_history: Vec<LocalItemHistoryEntry>,
    #[serde(default)]
    pub generator_history: Vec<GeneratorHistoryEntry>,
    #[serde(default)]
    pub settings: LocalVaultSettings,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl LocalVaultDocument {
    /// Construct a new empty `LocalVaultDocument` containing the default `personal` vault.
    pub fn new(
        vault_id: impl Into<String>,
        name: impl Into<String>,
        now: impl Into<String>,
    ) -> Self {
        let now_str = now.into();
        let mut settings = LocalVaultSettings::default();
        settings.settings_updated_at = now_str.clone();
        Self {
            schema: LOCAL_INNER_SCHEMA_V1.to_string(),
            vault_id: vault_id.into(),
            name: name.into(),
            name_updated_at: now_str.clone(),
            created_at: now_str.clone(),
            updated_at: now_str.clone(),
            revision: 1,
            vaults: vec![LocalVaultRecord::default_personal(now_str)],
            items: Vec::new(),
            deleted_items: Vec::new(),
            deleted_vaults: Vec::new(),
            item_history: Vec::new(),
            generator_history: Vec::new(),
            settings,
            extra: BTreeMap::new(),
        }
    }

    /// Validate schema identifier and `VaultId` consistency against `expected_vault_id`.
    pub fn validate(&self, expected_vault_id: &str) -> Result<(), CoreError> {
        if self.schema != LOCAL_INNER_SCHEMA_V1 {
            return Err(CoreError::Validation(format!(
                "不支持的内层 schema: {}",
                self.schema
            )));
        }
        validate_vault_id(&self.vault_id, expected_vault_id)
    }

    /// Parse and validate `BodyJSON` bytes, enforcing the 64 MiB limit and optional `VaultId` check.
    pub fn from_json_bytes(
        bytes: &[u8],
        expected_vault_id: Option<&str>,
    ) -> Result<Self, CoreError> {
        validate_body_json_size(bytes.len())?;
        let doc: Self = serde_json::from_slice(bytes)
            .map_err(|e| CoreError::Validation(format!("解析本地库 BodyJSON 失败: {e}")))?;
        if doc.schema != LOCAL_INNER_SCHEMA_V1 {
            return Err(CoreError::Validation(format!(
                "不支持的内层 schema: {}",
                doc.schema
            )));
        }
        if let Some(expected) = expected_vault_id {
            validate_vault_id(&doc.vault_id, expected)?;
        }
        Ok(doc)
    }

    /// Serialize `BodyJSON` bytes and enforce the 64 MiB limit.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| CoreError::Internal(format!("序列化本地库 BodyJSON 失败: {e}")))?;
        validate_body_json_size(bytes.len())?;
        Ok(bytes)
    }

    /// Return all attachment IDs still referenced by `items` or `item_history`.
    pub fn referenced_attachment_ids(&self) -> HashSet<String> {
        let mut ids = HashSet::new();
        for item in &self.items {
            for att in &item.payload.attachments {
                ids.insert(att.id.clone());
            }
        }
        for entry in &self.item_history {
            for att in &entry.item.payload.attachments {
                ids.insert(att.id.clone());
            }
        }
        ids
    }

    /// Build runtime `Vault` view with derived `item_count` and `is_organization = false`.
    pub fn to_vaults_view(&self) -> Vec<Vault> {
        compute_vaults_view(&self.vaults, &self.items)
    }

    /// Prune expired tombstones (> 180 days) from both `deleted_items` and `deleted_vaults`.
    pub fn gc_tombstones(&mut self, now: DateTime<Utc>) -> usize {
        prune_expired_tombstones(&mut self.deleted_items, now)
            + prune_expired_tombstones(&mut self.deleted_vaults, now)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LocalJournalOp {
    UpsertItem { item: ItemDetail },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalJournalDocument {
    pub schema: String,
    pub vault_id: String,
    pub created_at: String,
    #[serde(default)]
    pub device_label: String,
    #[serde(default)]
    pub ops: Vec<LocalJournalOp>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl LocalJournalDocument {
    pub fn new(
        vault_id: impl Into<String>,
        created_at: impl Into<String>,
        device_label: impl Into<String>,
        ops: Vec<LocalJournalOp>,
    ) -> Self {
        Self {
            schema: LOCAL_JOURNAL_SCHEMA_V1.to_string(),
            vault_id: vault_id.into(),
            created_at: created_at.into(),
            device_label: device_label.into(),
            ops,
            extra: BTreeMap::new(),
        }
    }

    pub fn validate(&self, expected_vault_id: &str) -> Result<(), CoreError> {
        if self.schema != LOCAL_JOURNAL_SCHEMA_V1 {
            return Err(CoreError::Validation(format!(
                "不支持的增量日志 schema: {}",
                self.schema
            )));
        }
        validate_vault_id(&self.vault_id, expected_vault_id)
    }

    pub fn from_json_bytes(
        bytes: &[u8],
        expected_vault_id: Option<&str>,
    ) -> Result<Self, CoreError> {
        validate_body_json_size(bytes.len())?;
        let doc: Self = serde_json::from_slice(bytes)
            .map_err(|e| CoreError::Validation(format!("解析增量日志失败: {e}")))?;
        if doc.schema != LOCAL_JOURNAL_SCHEMA_V1 {
            return Err(CoreError::Validation(format!(
                "不支持的增量日志 schema: {}",
                doc.schema
            )));
        }
        if let Some(expected) = expected_vault_id {
            validate_vault_id(&doc.vault_id, expected)?;
        }
        Ok(doc)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| CoreError::Internal(format!("序列化增量日志失败: {e}")))?;
        validate_body_json_size(bytes.len())?;
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAttachmentMeta {
    pub attachment_id: String,
    pub item_id: String,
    pub file_name: String,
    pub created_at_unix_ms: u64,
    pub size: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct LocalAttachmentRecord {
    pub attachment_id: String,
    pub item_id: String,
    pub file_name: String,
    pub created_at_unix_ms: u64,
    pub data: Vec<u8>,
}

impl fmt::Debug for LocalAttachmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAttachmentRecord")
            .field("attachment_id", &self.attachment_id)
            .field("item_id", &self.item_id)
            .field("file_name", &self.file_name)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl LocalAttachmentRecord {
    pub fn meta(&self) -> LocalAttachmentMeta {
        LocalAttachmentMeta {
            attachment_id: self.attachment_id.clone(),
            item_id: self.item_id.clone(),
            file_name: self.file_name.clone(),
            created_at_unix_ms: self.created_at_unix_ms,
            size: self.data.len() as u64,
        }
    }
}

/// Retain only attachments referenced by `doc.items` or `doc.item_history`, deduplicated by `attachment_id`.
pub fn gc_unreferenced_attachments(
    doc: &LocalVaultDocument,
    attachments: Vec<LocalAttachmentRecord>,
) -> Vec<LocalAttachmentRecord> {
    let referenced = doc.referenced_attachment_ids();
    let mut seen = HashSet::new();
    let mut kept = Vec::new();
    for att in attachments {
        if referenced.contains(&att.attachment_id) && seen.insert(att.attachment_id.clone()) {
            kept.push(att);
        }
    }
    kept.sort_by(|a, b| a.attachment_id.cmp(&b.attachment_id));
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        ItemAttachment, ItemCategory, ItemPayload, WatchtowerFlags, ITEM_SCHEMA_V1,
    };
    use chrono::TimeZone;

    fn sample_item(id: &str, vault_id: &str, attachments: Vec<ItemAttachment>) -> ItemDetail {
        ItemDetail {
            id: id.to_string(),
            vault_id: vault_id.to_string(),
            title: format!("Title {id}"),
            favorite: false,
            deleted_at: None,
            payload: ItemPayload {
                schema: ITEM_SCHEMA_V1.to_string(),
                category: ItemCategory::Login,
                subtitle: None,
                icon: None,
                tags: vec!["tag1".to_string()],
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
                attachments,
                created_at: "2026-11-29T00:00:00.000Z".to_string(),
                updated_at: "2026-11-29T01:00:00.000Z".to_string(),
                extra: Default::default(),
            },
        }
    }

    #[test]
    fn timestamp_parsing_and_formatting() {
        let dt = parse_timestamp_utc("2026-11-29T19:50:00+08:00");
        assert_eq!(format_timestamp_utc_ms(dt), "2026-11-29T11:50:00.000Z");

        let epoch = parse_timestamp_utc("not-a-timestamp");
        assert_eq!(epoch, DateTime::<Utc>::UNIX_EPOCH);
        assert_eq!(format_timestamp_utc_ms(epoch), "1970-01-01T00:00:00.000Z");

        let empty_epoch = parse_timestamp_utc("   ");
        assert_eq!(empty_epoch, DateTime::<Utc>::UNIX_EPOCH);
    }

    #[test]
    fn vault_id_consistency_validation_and_mismatch() {
        let uuid_hyphen = "7f3c2d8a-4e11-4b90-8c5f-22a1b4c8d9e0";
        let uuid_hex = "7f3c2d8a4e114b908c5f22a1b4c8d9e0";
        let uuid_upper = "7F3C2D8A-4E11-4B90-8C5F-22A1B4C8D9E0";
        assert!(validate_vault_id(uuid_hyphen, uuid_hex).is_ok());
        assert!(validate_vault_id(uuid_upper, uuid_hex).is_ok());

        let bytes = vault_id_from_str(uuid_hyphen).unwrap();
        assert_eq!(vault_id_to_hex(&bytes), uuid_hex);
        assert!(validate_vault_id_bytes(uuid_hyphen, &bytes).is_ok());

        let err = validate_vault_id(uuid_hyphen, "00000000-0000-0000-0000-000000000000").unwrap_err();
        assert!(err.to_string().contains("VaultIdMismatch"));
    }

    #[test]
    fn document_roundtrip_preserves_extra_fields_and_rejects_vault_id_mismatch() {
        let mut doc = LocalVaultDocument::new(
            "7f3c2d8a4e114b908c5f22a1b4c8d9e0",
            "My Local Vault",
            "2026-11-29T02:00:00.000Z",
        );
        doc.extra.insert(
            "futureTopField".to_string(),
            Value::String("keep-me".to_string()),
        );
        doc.settings.extra.insert(
            "futureSetting".to_string(),
            Value::Bool(true),
        );
        doc.vaults[0]
            .extra
            .insert("futureVaultProp".to_string(), Value::from(42));

        let bytes = doc.to_json_bytes().unwrap();
        let parsed = LocalVaultDocument::from_json_bytes(
            &bytes,
            Some("7f3c2d8a-4e11-4b90-8c5f-22a1b4c8d9e0"),
        )
        .unwrap();
        assert_eq!(parsed, doc);

        let mismatch = LocalVaultDocument::from_json_bytes(
            &bytes,
            Some("11111111-1111-1111-1111-111111111111"),
        )
        .unwrap_err();
        assert!(mismatch.to_string().contains("VaultIdMismatch"));
    }

    #[test]
    fn local_vault_record_to_vault_sets_non_org_and_computed_item_count() {
        let now = "2026-11-29T02:00:00.000Z";
        let records = vec![
            LocalVaultRecord::default_personal(now),
            LocalVaultRecord {
                id: "work".to_string(),
                name: "Work".to_string(),
                icon: "briefcase".to_string(),
                color: "#112233".to_string(),
                is_default: false,
                travel_safe: false,
                created_at: now.to_string(),
                updated_at: now.to_string(),
                extra: BTreeMap::new(),
            },
        ];

        let mut trashed = sample_item("i-trashed", "personal", vec![]);
        trashed.deleted_at = Some(now.to_string());
        let mut archived = sample_item("i-archived", "personal", vec![]);
        archived.payload.archived = true;

        let items = vec![
            sample_item("i1", "personal", vec![]),
            sample_item("i2", "work", vec![]),
            trashed,
            archived,
        ];

        let view = compute_vaults_view(&records, &items);
        assert_eq!(view.len(), 2);
        assert_eq!(view[0].id, "personal");
        assert_eq!(view[0].item_count, 1);
        assert!(!view[0].is_organization);
        assert_eq!(view[1].id, "work");
        assert_eq!(view[1].item_count, 1);
        assert!(!view[1].is_organization);

        let roundtrip = LocalVaultRecord::from_vault(&view[1], now, now);
        assert_eq!(roundtrip.id, "work");
        assert!(!roundtrip.travel_safe);
    }

    #[test]
    fn tombstone_gc_180_days() {
        let now = Utc.with_ymd_and_hms(2026, 11, 29, 12, 0, 0).unwrap();
        let kept_179 = format_timestamp_utc_ms(now - Duration::days(179));
        let exact_180 = format_timestamp_utc_ms(now - Duration::days(180));
        let expired_181 = format_timestamp_utc_ms(now - Duration::days(181));

        let mut tombstones = vec![
            TombstoneRecord {
                id: "a".to_string(),
                deleted_at: kept_179,
            },
            TombstoneRecord {
                id: "b".to_string(),
                deleted_at: exact_180,
            },
            TombstoneRecord {
                id: "c".to_string(),
                deleted_at: expired_181,
            },
        ];

        let removed = prune_expired_tombstones(&mut tombstones, now);
        assert_eq!(removed, 1);
        let ids: Vec<&str> = tombstones.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b"]);
    }

    #[test]
    fn item_history_reason_serializes_snake_case() {
        let item = sample_item("i1", "personal", vec![]);
        let entry = LocalItemHistoryEntry {
            item_id: "i1".to_string(),
            saved_at: "2026-11-29T10:20:00.000Z".to_string(),
            reason: ItemHistoryReason::SyncConflict,
            device_label: "MacBook".to_string(),
            item,
            extra: BTreeMap::new(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"reason\":\"sync_conflict\""));
        assert!(json.contains("\"itemId\":\"i1\""));

        let edit_json = serde_json::to_string(&ItemHistoryReason::Edit).unwrap();
        assert_eq!(edit_json, "\"edit\"");
    }

    #[test]
    fn attachment_gc_keeps_items_and_history_references_only() {
        let mut doc = LocalVaultDocument::new("v1", "Test", "2026-11-29T00:00:00.000Z");
        let att_active = ItemAttachment {
            id: "att-active".to_string(),
            file_name: "a.txt".to_string(),
            size: 3,
            size_name: "3 B".to_string(),
            has_local_data: true,
        };
        let att_history = ItemAttachment {
            id: "att-hist".to_string(),
            file_name: "b.txt".to_string(),
            size: 4,
            size_name: "4 B".to_string(),
            has_local_data: true,
        };
        doc.items.push(sample_item("i1", "personal", vec![att_active]));
        doc.item_history.push(LocalItemHistoryEntry {
            item_id: "i1".to_string(),
            saved_at: "2026-11-29T00:30:00.000Z".to_string(),
            reason: ItemHistoryReason::Edit,
            device_label: "Mac".to_string(),
            item: sample_item("i1", "personal", vec![att_history]),
            extra: BTreeMap::new(),
        });

        let records = vec![
            LocalAttachmentRecord {
                attachment_id: "att-active".to_string(),
                item_id: "i1".to_string(),
                file_name: "a.txt".to_string(),
                created_at_unix_ms: 1,
                data: vec![1, 2, 3],
            },
            LocalAttachmentRecord {
                attachment_id: "att-hist".to_string(),
                item_id: "i1".to_string(),
                file_name: "b.txt".to_string(),
                created_at_unix_ms: 2,
                data: vec![1, 2, 3, 4],
            },
            LocalAttachmentRecord {
                attachment_id: "att-orphan".to_string(),
                item_id: "i9".to_string(),
                file_name: "c.txt".to_string(),
                created_at_unix_ms: 3,
                data: vec![9, 9],
            },
        ];

        let kept = gc_unreferenced_attachments(&doc, records);
        let kept_ids: Vec<&str> = kept.iter().map(|r| r.attachment_id.as_str()).collect();
        assert_eq!(kept_ids, vec!["att-active", "att-hist"]);
    }

    #[test]
    fn capacity_limits_enforced() {
        assert!(validate_body_json_size(MAX_BODY_JSON_BYTES).is_ok());
        assert!(validate_body_json_size(MAX_BODY_JSON_BYTES + 1).is_err());

        assert_eq!(
            validate_new_attachment_size(1024, 0).unwrap(),
            AttachmentQuotaCheck::Ok
        );
        assert!(validate_new_attachment_size(MAX_SINGLE_ATTACHMENT_BYTES + 1, 0).is_err());
        assert_eq!(
            validate_new_attachment_size(10 * 1024 * 1024, 45 * 1024 * 1024).unwrap(),
            AttachmentQuotaCheck::WarnTotalExceeds50MiB {
                total_bytes: 55 * 1024 * 1024
            }
        );
        assert!(validate_new_attachment_size(10 * 1024 * 1024, 195 * 1024 * 1024).is_err());
    }

    #[test]
    fn journal_document_roundtrip_and_vault_id_check() {
        let item = sample_item("j1", "personal", vec![]);
        let journal = LocalJournalDocument::new(
            "7f3c2d8a4e114b908c5f22a1b4c8d9e0",
            "2026-11-29T12:00:00.000Z",
            "Cherry iPhone",
            vec![LocalJournalOp::UpsertItem { item }],
        );
        let bytes = journal.to_json_bytes().unwrap();
        let json_str = std::str::from_utf8(&bytes).unwrap();
        assert!(json_str.contains("\"op\":\"upsert_item\""));

        let parsed = LocalJournalDocument::from_json_bytes(
            &bytes,
            Some("7f3c2d8a-4e11-4b90-8c5f-22a1b4c8d9e0"),
        )
        .unwrap();
        assert_eq!(parsed, journal);

        let mismatch = LocalJournalDocument::from_json_bytes(
            &bytes,
            Some("22222222-2222-2222-2222-222222222222"),
        )
        .unwrap_err();
        assert!(mismatch.to_string().contains("VaultIdMismatch"));
    }
}
