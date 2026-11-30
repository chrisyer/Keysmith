use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, NaiveDateTime, Utc};
use keepass::config::{
    CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig,
};
use keepass::db::{fields, GroupId, History, MemoryProtection, Times};
use keepass::{Database, DatabaseKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::domain::{
    extract_domain, FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemDraft, ItemField,
    ItemIcon, ItemSection, ItemUrl, PasskeyCredential, PasswordHistoryEntry, UrlMatchRule, Vault,
    WatchtowerFlags, DEFAULT_PERSONAL_VAULT_ID,
};
use crate::error::CoreError;
use crate::passkey::{
    decode_b64u_or_b64, decode_credential_id_bytes, encode_b64u, normalize_rp_id, COSE_ALG_EDDSA,
    COSE_ALG_ES256, KEYSMITH_AAGUID_STR,
};

use super::{new_id, ParsedImportData};

const KPEX_PASSKEY_CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
const KPEX_PASSKEY_PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const KPEX_PASSKEY_RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
const KPEX_PASSKEY_USERNAME: &str = "KPEX_PASSKEY_USERNAME";
const KPEX_PASSKEY_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const KPEX_PASSKEY_FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
const KPEX_PASSKEY_FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";
const KPEX_PASSKEY_ORIGIN: &str = "KPEX_PASSKEY_ORIGIN";
const KPEX_PASSKEY_RP_NAME: &str = "KPEX_PASSKEY_RP_NAME";
const KPEX_PASSKEY_USER_DISPLAY_NAME: &str = "KPEX_PASSKEY_USER_DISPLAY_NAME";
const KPEX_PASSKEY_SIGN_COUNT: &str = "KPEX_PASSKEY_SIGN_COUNT";

const KDBX_MAGIC: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Per-item fidelity loss details produced when exporting Keysmith items to `.kdbx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdbxLossEntry {
    pub item_id: String,
    pub item_title: String,
    pub category: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Summary report of `.kdbx` export coverage and non-representable Keysmith features.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdbxExportReport {
    pub total_items: usize,
    pub exported_items: usize,
    pub skipped_deleted_items: usize,
    pub exported_groups: usize,
    pub exported_passkeys: usize,
    pub warnings: Vec<String>,
    pub losses: Vec<KdbxLossEntry>,
}

/// Result returned by [`export_items_to_kdbx`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdbxExportResult {
    pub file_name: String,
    pub kdbx_bytes: Vec<u8>,
    pub report: KdbxExportReport,
}

/// Returns `true` if `bytes` begins with the 4-byte KeePass KDBX signature.
pub fn is_kdbx_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && bytes[..4] == KDBX_MAGIC
}

/// Parse a KeePass `.kdbx` (KDBX 3.1 / KDBX 4 / KDB) container into [`ParsedImportData`].
pub fn parse_kdbx_bytes(
    bytes: &[u8],
    master_password: Option<&str>,
    key_file_bytes: Option<&[u8]>,
) -> Result<ParsedImportData, CoreError> {
    if bytes.is_empty() {
        return Err(CoreError::Validation("KDBX 文件内容为空".to_string()));
    }

    let version = keepass::config::DatabaseVersion::parse(bytes).map_err(|e| match e {
        keepass::error::DatabaseVersionParseError::InvalidKDBXIdentifier => {
            CoreError::Validation("不是有效的 KeePass (.kdbx) 文件：文件头魔数不匹配".to_string())
        }
        keepass::error::DatabaseVersionParseError::UnexpectedEof => {
            CoreError::Validation("KDBX 文件头不完整或已截断".to_string())
        }
        other => CoreError::Validation(format!("无法识别的 KDBX 文件版本: {other}")),
    })?;

    if matches!(version, keepass::config::DatabaseVersion::KDB2(_)) {
        return Err(CoreError::Validation(
            "不支持旧版 KDBX 2.x 预发布格式，请使用 KeePass 2 / KeePassXC 升级为 KDBX 3.1 或 KDBX 4".to_string(),
        ));
    }

    if let Some(kf) = key_file_bytes {
        if kf.is_empty() {
            return Err(CoreError::Validation("密钥文件内容为空".to_string()));
        }
    }

    let clean_kf = key_file_bytes.filter(|b| !b.is_empty());
    if master_password.is_none() && clean_kf.is_none() {
        return Err(CoreError::Validation(
            "打开 .kdbx 文件需要提供主密码或密钥文件".to_string(),
        ));
    }

    let db = open_kdbx_with_credentials(bytes, master_password, clean_kf)?;

    let recycle_bin_uuid = if db.meta.recyclebin_enabled == Some(false) {
        None
    } else {
        db.meta.recyclebin_uuid.map(GroupId::from_uuid)
    };
    let templates_uuid = db.meta.entry_templates_group.map(GroupId::from_uuid);

    let mut vaults = Vec::new();
    let mut items = Vec::new();
    let mut skipped_items = 0usize;
    let mut warnings = Vec::new();

    let mut ctx = ImportWalkContext {
        recycle_bin_uuid,
        templates_uuid,
        vaults: &mut vaults,
        items: &mut items,
        skipped_items: &mut skipped_items,
        warnings: &mut warnings,
        flattened_nested_groups: false,
        autotype_skipped_count: 0,
        expiry_skipped_count: 0,
        custom_data_skipped_count: 0,
    };

    let root = db.root();
    walk_group(&root, &[], &mut ctx);

    let flattened_nested_groups = ctx.flattened_nested_groups;
    let autotype_skipped_count = ctx.autotype_skipped_count;
    let expiry_skipped_count = ctx.expiry_skipped_count;
    let custom_data_skipped_count = ctx.custom_data_skipped_count;

    if flattened_nested_groups {
        warnings.push(
            "检测到 KeePass 多级嵌套分组，已按「父分组 / 子分组」路径扁平化映射为 Keysmith 保险库"
                .to_string(),
        );
    }
    if autotype_skipped_count > 0 {
        warnings.push(format!(
            "有 {autotype_skipped_count} 个条目包含 KeePass 自动输入（Auto-Type）规则，Keysmith 导入时未迁移该配置",
        ));
    }
    if expiry_skipped_count > 0 {
        warnings.push(format!(
            "有 {expiry_skipped_count} 个条目设置了 KeePass 过期时间，Keysmith 导入时未迁移条目过期时间字段",
        ));
    }
    if custom_data_skipped_count > 0 {
        warnings.push(format!(
            "有 {custom_data_skipped_count} 个条目包含 KDBX CustomData 插件元数据，已在导入时忽略",
        ));
    }

    Ok(ParsedImportData {
        vaults,
        items,
        skipped_items,
        warnings,
    })
}

fn open_kdbx_with_credentials(
    bytes: &[u8],
    master_password: Option<&str>,
    key_file_bytes: Option<&[u8]>,
) -> Result<Database, CoreError> {
    let build_key = |pw: Option<&str>, kf: Option<&[u8]>| -> Result<DatabaseKey, CoreError> {
        let mut key = DatabaseKey::new();
        if let Some(p) = pw {
            key = key.with_password(p);
        }
        if let Some(kf_bytes) = kf {
            let mut cursor = Cursor::new(kf_bytes);
            key = key
                .with_keyfile(&mut cursor)
                .map_err(|e| CoreError::Validation(format!("读取密钥文件失败: {e}")))?;
        }
        Ok(key)
    };

    // If caller supplied empty password `Some("")` alongside a key file, try keyfile-only first
    // (common UI behavior when password input is left blank), then fall back to empty password + keyfile.
    if master_password == Some("") && key_file_bytes.is_some() {
        let kf_only = build_key(None, key_file_bytes)?;
        match Database::parse(bytes, kf_only) {
            Ok(db) => return Ok(db),
            Err(keepass::error::DatabaseOpenError::Key(
                keepass::error::DatabaseKeyError::IncorrectKey,
            )) => {
                let with_empty_pw = build_key(Some(""), key_file_bytes)?;
                return Database::parse(bytes, with_empty_pw).map_err(map_kdbx_open_error);
            }
            Err(e) => return Err(map_kdbx_open_error(e)),
        }
    }

    let key = build_key(master_password, key_file_bytes)?;
    Database::parse(bytes, key).map_err(map_kdbx_open_error)
}

fn map_kdbx_open_error(err: keepass::error::DatabaseOpenError) -> CoreError {
    use keepass::error::{DatabaseKeyError, DatabaseOpenError};
    match err {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => {
            CoreError::Crypto("KDBX 主密码或密钥文件不正确".to_string())
        }
        DatabaseOpenError::Key(e) => CoreError::Validation(format!("KDBX 密钥无效: {e}")),
        DatabaseOpenError::Cryptography(e) => {
            CoreError::Crypto(format!("KDBX 解密失败: {e}"))
        }
        DatabaseOpenError::UnsupportedVersion => {
            CoreError::Validation("不支持的 KDBX 文件版本".to_string())
        }
        DatabaseOpenError::UnexpectedEof => {
            CoreError::Validation("KDBX 文件已损坏或被截断".to_string())
        }
        other => CoreError::Validation(format!("解析 KDBX 文件失败: {other}")),
    }
}

struct ImportWalkContext<'a> {
    recycle_bin_uuid: Option<GroupId>,
    templates_uuid: Option<GroupId>,
    vaults: &'a mut Vec<String>,
    items: &'a mut Vec<(Option<String>, ItemDraft)>,
    skipped_items: &'a mut usize,
    warnings: &'a mut Vec<String>,
    flattened_nested_groups: bool,
    autotype_skipped_count: usize,
    expiry_skipped_count: usize,
    custom_data_skipped_count: usize,
}

fn count_group_entries_recursive(group: &keepass::db::GroupRef<'_>) -> usize {
    let direct = group.entries().count();
    let nested: usize = group
        .groups()
        .map(|sub| count_group_entries_recursive(&sub))
        .sum();
    direct + nested
}

fn walk_group(
    group: &keepass::db::GroupRef<'_>,
    parent_path: &[String],
    ctx: &mut ImportWalkContext<'_>,
) {
    // Skip Recycle Bin subtree cleanly
    if ctx.recycle_bin_uuid == Some(group.id()) {
        let count = count_group_entries_recursive(group);
        if count > 0 {
            *ctx.skipped_items += count;
            let bin_name = if group.name.trim().is_empty() {
                "回收站"
            } else {
                group.name.trim()
            };
            ctx.warnings.push(format!(
                "已跳过 KeePass 回收站分组「{bin_name}」中的 {count} 个已删除条目"
            ));
        }
        return;
    }

    // Skip Entry Templates subtree if configured
    if ctx.templates_uuid == Some(group.id()) {
        let count = count_group_entries_recursive(group);
        if count > 0 {
            *ctx.skipped_items += count;
            let tmpl_name = if group.name.trim().is_empty() {
                "Templates"
            } else {
                group.name.trim()
            };
            ctx.warnings.push(format!(
                "已跳过 KeePass 模板分组「{tmpl_name}」中的 {count} 个条目模板"
            ));
        }
        return;
    }

    let is_root = group.parent().is_none();
    let mut current_path = parent_path.to_vec();
    if !is_root {
        let clean_name = group.name.trim();
        if !clean_name.is_empty() {
            current_path.push(clean_name.to_string());
        }
    }

    if current_path.len() > 1 {
        ctx.flattened_nested_groups = true;
    }

    let vault_name = if current_path.is_empty() {
        None
    } else {
        Some(current_path.join(" / "))
    };

    // Only register vault if this group directly holds entries (or has non-empty name and entries exist below)
    let has_direct_entries = group.entries().next().is_some();
    if has_direct_entries {
        if let Some(ref vn) = vault_name {
            if !ctx.vaults.contains(vn) {
                ctx.vaults.push(vn.clone());
            }
        }
    }

    for entry_ref in group.entries() {
        if let Some(draft) = convert_kdbx_entry(&entry_ref, ctx) {
            ctx.items.push((vault_name.clone(), draft));
        } else {
            *ctx.skipped_items += 1;
        }
    }

    for sub in group.groups() {
        walk_group(&sub, &current_path, ctx);
    }
}

fn convert_kdbx_entry(
    entry: &keepass::db::EntryRef<'_>,
    ctx: &mut ImportWalkContext<'_>,
) -> Option<ItemDraft> {
    let raw_title = entry.get(fields::TITLE).unwrap_or("").trim().to_string();
    let username = entry.get(fields::USERNAME).unwrap_or("").to_string();
    let password = entry.get(fields::PASSWORD).unwrap_or("").to_string();
    let raw_url = entry.get(fields::URL).unwrap_or("").trim().to_string();
    let notes = entry.get(fields::NOTES).unwrap_or("").to_string();

    let mut urls = Vec::new();
    if !raw_url.is_empty() {
        urls.push(ItemUrl {
            id: new_id("u"),
            uri: raw_url.clone(),
            label: None,
            match_rule: UrlMatchRule::Domain,
        });
    }
    if let Some(ovr) = entry.override_url.as_deref().map(str::trim) {
        if !ovr.is_empty() && ovr != raw_url {
            urls.push(ItemUrl {
                id: new_id("u"),
                uri: ovr.to_string(),
                label: Some("OverrideURL".to_string()),
                match_rule: UrlMatchRule::Exact,
            });
        }
    }

    let derived_title = if !raw_title.is_empty() {
        raw_title.clone()
    } else if let Some(first_url) = urls.first() {
        let host = extract_domain(&first_url.uri);
        if host.is_empty() {
            "未命名条目".to_string()
        } else {
            host
        }
    } else if !username.trim().is_empty() {
        username.trim().to_string()
    } else {
        "未命名条目".to_string()
    };

    let mut consumed_keys: HashSet<String> = HashSet::from([
        fields::TITLE.to_string(),
        fields::USERNAME.to_string(),
        fields::PASSWORD.to_string(),
        fields::URL.to_string(),
        fields::NOTES.to_string(),
    ]);

    let totp_value = extract_kdbx_totp(entry, &derived_title, &mut consumed_keys, ctx.warnings);

    let passkeys = extract_kdbx_passkeys(
        entry,
        &derived_title,
        urls.first().map(|u| u.uri.as_str()),
        &username,
        &mut consumed_keys,
        ctx.warnings,
    );

    let mut primary_fields = Vec::new();
    if !username.is_empty() {
        primary_fields.push(ItemField {
            id: new_id("f"),
            label: "用户名".to_string(),
            field_type: FieldType::Text,
            value: username.clone(),
            sensitive: false,
            copyable: true,
            purpose: Some(FieldPurpose::Username),
            linked_id: None,
        });
    }
    if !password.is_empty() {
        primary_fields.push(ItemField {
            id: new_id("f"),
            label: "密码".to_string(),
            field_type: FieldType::Password,
            value: password.clone(),
            sensitive: true,
            copyable: true,
            purpose: Some(FieldPurpose::Password),
            linked_id: None,
        });
    }
    if let Some(totp) = totp_value {
        primary_fields.push(ItemField {
            id: new_id("f"),
            label: "一次性密码".to_string(),
            field_type: FieldType::Totp,
            value: totp,
            sensitive: true,
            copyable: true,
            purpose: Some(FieldPurpose::Totp),
            linked_id: None,
        });
    }

    let mut extra_keys: Vec<String> = entry
        .fields
        .keys()
        .filter(|k| !consumed_keys.contains(k.as_str()))
        .cloned()
        .collect();
    extra_keys.sort();

    let mut custom_fields = Vec::new();
    for key in extra_keys {
        if let Some(val) = entry.fields.get(&key) {
            let text = val.as_str().to_string();
            let sensitive = val.is_protected();
            let field_type = if sensitive {
                FieldType::Password
            } else if text.contains('\n') {
                FieldType::Multiline
            } else {
                FieldType::Text
            };
            custom_fields.push(ItemField {
                id: new_id("f"),
                label: key,
                field_type,
                value: text,
                sensitive,
                copyable: true,
                purpose: None,
                linked_id: None,
            });
        }
    }

    let has_attachments = entry.attachments().next().is_some();
    if has_attachments {
        let mut att_names: Vec<String> = entry
            .attachments_named()
            .map(|(name, _)| name.to_string())
            .collect();
        att_names.sort();
        ctx.warnings.push(format!(
            "条目「{derived_title}」包含 {} 个附件（{}），当前导入暂不支持自动导入 KDBX 二进制附件",
            att_names.len(),
            att_names.join(", ")
        ));
    }

    if entry
        .autotype
        .as_ref()
        .is_some_and(|a| a.default_sequence.is_some() || !a.associations.is_empty())
    {
        ctx.autotype_skipped_count += 1;
    }

    if entry.times.expires == Some(true) {
        ctx.expiry_skipped_count += 1;
    }

    if !entry.custom_data.is_empty() {
        ctx.custom_data_skipped_count += 1;
    }

    let password_history = extract_password_history(entry);

    let has_meaningful_content = !raw_title.is_empty()
        || !primary_fields.is_empty()
        || !custom_fields.is_empty()
        || !urls.is_empty()
        || !notes.trim().is_empty()
        || !passkeys.is_empty()
        || !password_history.is_empty();
    if !has_meaningful_content {
        return None;
    }

    let mut sections = Vec::new();
    if !primary_fields.is_empty() {
        sections.push(ItemSection {
            id: new_id("sec"),
            title: String::new(),
            fields: primary_fields,
        });
    }
    if !custom_fields.is_empty() {
        sections.push(ItemSection {
            id: new_id("sec"),
            title: "自定义字段".to_string(),
            fields: custom_fields,
        });
    }

    let tags: Vec<String> = entry
        .tags
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    let category = if !passkeys.is_empty() && password.is_empty() && username.is_empty() {
        ItemCategory::Passkey
    } else if password.is_empty()
        && username.is_empty()
        && urls.is_empty()
        && !notes.trim().is_empty()
        && sections.is_empty()
    {
        ItemCategory::SecureNote
    } else {
        ItemCategory::Login
    };

    let icon = urls
        .first()
        .map(|u| ItemIcon::Domain {
            host: extract_domain(&u.uri),
        });

    Some(ItemDraft {
        id: None,
        vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
        title: derived_title,
        favorite: false,
        category,
        subtitle: None,
        icon,
        tags,
        urls,
        sections,
        passkeys,
        notes,
        password_history,
        watchtower: WatchtowerFlags::default(),
        archived: false,
        reprompt: false,
        ..Default::default()
    })
}

fn extract_kdbx_totp(
    entry: &keepass::db::EntryRef<'_>,
    entry_title: &str,
    consumed_keys: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    if let Some(otp) = entry.get(fields::OTP).map(str::trim).filter(|s| !s.is_empty()) {
        consumed_keys.insert(fields::OTP.to_string());
        // Consume sibling KeeTray / TimeOtp keys if present so they don't duplicate
        for k in [
            "TOTP Seed",
            "TOTP Settings",
            "TimeOtp-Secret-Base32",
            "TimeOtp-Secret-Hex",
            "TimeOtp-Period",
            "TimeOtp-Length",
            "TimeOtp-Algorithm",
        ] {
            if entry.fields.contains_key(k) {
                consumed_keys.insert(k.to_string());
            }
        }
        return Some(otp.to_string());
    }

    // KeeTrayTOTP format: `TOTP Seed` + optional `TOTP Settings` (`period;digits[;algorithm]`)
    if let Some(seed_raw) = entry
        .get("TOTP Seed")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        consumed_keys.insert("TOTP Seed".to_string());
        let clean_seed: String = seed_raw.chars().filter(|c| !c.is_whitespace()).collect();
        let mut period: u64 = 30;
        let mut digits: usize = 6;
        let mut algorithm: Option<&str> = None;

        if let Some(settings) = entry
            .get("TOTP Settings")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            consumed_keys.insert("TOTP Settings".to_string());
            let parts: Vec<&str> = settings.split(';').map(str::trim).collect();
            if let Some(p_str) = parts.first().filter(|s| !s.is_empty()) {
                match p_str.parse::<u64>() {
                    Ok(p) if p > 0 => period = p,
                    _ => warnings.push(format!(
                        "条目「{entry_title}」的 TOTP Settings 周期「{p_str}」无效，已回退为 30 秒"
                    )),
                }
            }
            if let Some(d_str) = parts.get(1).filter(|s| !s.is_empty()) {
                if d_str.eq_ignore_ascii_case("S") {
                    warnings.push(format!(
                        "条目「{entry_title}」使用 Steam TOTP（TOTP Settings = {settings}），Keysmith 已导入秘钥但按标准 6 位 TOTP 处理"
                    ));
                } else {
                    match d_str.parse::<usize>() {
                        Ok(d) if d == 6 || d == 8 => digits = d,
                        _ => warnings.push(format!(
                            "条目「{entry_title}」的 TOTP Settings 位数「{d_str}」不受支持，已回退为 6 位"
                        )),
                    }
                }
            }
            if let Some(alg_str) = parts.get(2).filter(|s| !s.is_empty()) {
                match alg_str.to_ascii_uppercase().as_str() {
                    "SHA1" | "SHA-1" => algorithm = Some("SHA1"),
                    "SHA256" | "SHA-256" => algorithm = Some("SHA256"),
                    "SHA512" | "SHA-512" => algorithm = Some("SHA512"),
                    other => warnings.push(format!(
                        "条目「{entry_title}」的 TOTP 算法「{other}」不受支持，已回退为 SHA1"
                    )),
                }
            }
        }

        return Some(build_otpauth_uri(
            entry_title,
            &clean_seed,
            period,
            digits,
            algorithm,
        ));
    }

    if entry
        .get("TOTP Settings")
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        warnings.push(format!(
            "条目「{entry_title}」包含 TOTP Settings 但缺少 TOTP Seed，已保留为普通自定义字段"
        ));
    }

    // KeePass 2.x built-in `TimeOtp-*` format
    let secret_b32 = entry
        .get("TimeOtp-Secret-Base32")
        .map(|s| s.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            entry
                .get("TimeOtp-Secret-Hex")
                .and_then(|hex_str| decode_hex_bytes(hex_str))
                .map(|raw| encode_base32(&raw))
                .filter(|s| !s.is_empty())
        });

    if let Some(secret) = secret_b32 {
        for k in [
            "TimeOtp-Secret-Base32",
            "TimeOtp-Secret-Hex",
            "TimeOtp-Period",
            "TimeOtp-Length",
            "TimeOtp-Algorithm",
        ] {
            if entry.fields.contains_key(k) {
                consumed_keys.insert(k.to_string());
            }
        }

        let period = entry
            .get("TimeOtp-Period")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(30);
        let digits = entry
            .get("TimeOtp-Length")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&d| d == 6 || d == 8)
            .unwrap_or(6);
        let algorithm = entry.get("TimeOtp-Algorithm").and_then(|s| {
            match s.trim().to_ascii_uppercase().as_str() {
                "HMAC-SHA-256" | "SHA256" => Some("SHA256"),
                "HMAC-SHA-512" | "SHA512" => Some("SHA512"),
                "HMAC-SHA-1" | "SHA1" => Some("SHA1"),
                _ => None,
            }
        });

        return Some(build_otpauth_uri(
            entry_title,
            &secret,
            period,
            digits,
            algorithm,
        ));
    }

    None
}

fn build_otpauth_uri(
    label: &str,
    secret_b32: &str,
    period: u64,
    digits: usize,
    algorithm: Option<&str>,
) -> String {
    let clean_label = if label.trim().is_empty() {
        "Account"
    } else {
        label.trim()
    };
    let mut url = Url::parse("otpauth://totp/Account").expect("valid static otpauth base");
    url.set_path(&format!("/{clean_label}"));
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("secret", secret_b32);
        qp.append_pair("period", &period.to_string());
        qp.append_pair("digits", &digits.to_string());
        if let Some(alg) = algorithm {
            qp.append_pair("algorithm", alg);
        }
    }
    url.into()
}

fn extract_kdbx_passkeys(
    entry: &keepass::db::EntryRef<'_>,
    entry_title: &str,
    primary_url: Option<&str>,
    entry_username: &str,
    consumed_keys: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Vec<PasskeyCredential> {
    let has_any_kpex = entry
        .fields
        .keys()
        .any(|k| k.starts_with("KPEX_PASSKEY_"));
    if !has_any_kpex {
        return Vec::new();
    }

    let cred_id_raw = entry
        .get(KPEX_PASSKEY_CREDENTIAL_ID)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let priv_pem_raw = entry
        .get(KPEX_PASSKEY_PRIVATE_KEY_PEM)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (Some(cred_id_raw), Some(priv_pem_raw)) = (cred_id_raw, priv_pem_raw) else {
        warnings.push(format!(
            "条目「{entry_title}」包含不完整的 KPEX_PASSKEY_* 属性，已保留为普通自定义字段"
        ));
        return Vec::new();
    };

    let Ok((algorithm, private_key_pkcs8, public_key_spki)) =
        parse_passkey_private_key(priv_pem_raw)
    else {
        warnings.push(format!(
            "条目「{entry_title}」的 KPEX_PASSKEY_PRIVATE_KEY_PEM 算法不受支持或无法解析（当前支持 ES256 / Ed25519），已保留原始属性"
        ));
        return Vec::new();
    };

    let rp_raw = entry
        .get(KPEX_PASSKEY_RELYING_PARTY)
        .or_else(|| entry.get(KPEX_PASSKEY_ORIGIN))
        .or(primary_url)
        .unwrap_or("");
    let rp_id = normalize_rp_id(rp_raw);
    if rp_id.is_empty() {
        warnings.push(format!(
            "条目「{entry_title}」的 Passkey 缺少 KPEX_PASSKEY_RELYING_PARTY，RP ID 为空"
        ));
    }

    let rp_name = entry
        .get(KPEX_PASSKEY_RP_NAME)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if rp_id.is_empty() { entry_title } else { &rp_id })
        .to_string();

    let user_name = entry
        .get(KPEX_PASSKEY_USERNAME)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| entry_username.trim())
        .to_string();

    let user_display_name = entry
        .get(KPEX_PASSKEY_USER_DISPLAY_NAME)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&user_name)
        .to_string();

    let user_handle = entry
        .get(KPEX_PASSKEY_USER_HANDLE)
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let credential_id = match decode_credential_id_bytes(cred_id_raw) {
        Ok(raw_bytes) if !raw_bytes.is_empty() => encode_b64u(&raw_bytes),
        _ => cred_id_raw.to_string(),
    };

    let backed_up = entry
        .get(KPEX_PASSKEY_FLAG_BE)
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "True"))
        .unwrap_or(true);

    let sign_count = entry
        .get(KPEX_PASSKEY_SIGN_COUNT)
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0);

    let created_at = entry
        .times
        .creation
        .map(naive_utc_to_rfc3339)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let last_used_at = entry.times.last_access.map(naive_utc_to_rfc3339);

    for k in entry.fields.keys() {
        if k.starts_with("KPEX_PASSKEY_") {
            consumed_keys.insert(k.clone());
        }
    }

    vec![PasskeyCredential {
        credential_id,
        rp_id,
        rp_name,
        user_handle,
        user_name,
        user_display_name,
        algorithm,
        private_key_pkcs8,
        public_key_spki,
        sign_count,
        discoverable: true,
        aaguid: KEYSMITH_AAGUID_STR.to_string(),
        transports: vec!["internal".to_string(), "hybrid".to_string()],
        backed_up,
        created_at,
        last_used_at,
    }]
}

fn parse_passkey_private_key(encoded: &str) -> Result<(i32, String, String), CoreError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Crypto("Passkey 私钥为空".to_string()));
    }

    // Try P-256 (ES256, COSE -7) first
    let p256_secret = if trimmed.starts_with("-----BEGIN") {
        p256::SecretKey::from_pkcs8_pem(trimmed)
            .or_else(|_| p256::SecretKey::from_sec1_pem(trimmed))
            .ok()
    } else {
        decode_b64u_or_b64(trimmed).ok().and_then(|der| {
            p256::SecretKey::from_pkcs8_der(&der)
                .or_else(|_| p256::SecretKey::from_sec1_der(&der))
                .ok()
        })
    };

    if let Some(secret_key) = p256_secret {
        let pkcs8_der = secret_key
            .to_pkcs8_der()
            .map_err(|e| CoreError::Crypto(format!("导出 P-256 PKCS#8 私钥失败: {e}")))?;
        let spki_der = secret_key
            .public_key()
            .to_public_key_der()
            .map_err(|e| CoreError::Crypto(format!("导出 P-256 SPKI 公钥失败: {e}")))?;
        return Ok((
            COSE_ALG_ES256,
            encode_b64u(pkcs8_der.as_bytes()),
            encode_b64u(spki_der.as_ref()),
        ));
    }

    // Try Ed25519 (EdDSA, COSE -8)
    let der = if trimmed.starts_with("-----BEGIN") {
        let body: String = trimmed
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .collect();
        decode_b64u_or_b64(&body)?
    } else {
        decode_b64u_or_b64(trimmed)?
    };

    const ED25519_MARKER: [u8; 9] = [0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    let seed: Option<[u8; 32]> = if der.len() == 32 {
        der.as_slice().try_into().ok()
    } else if der.len() == 64 {
        der[..32].try_into().ok()
    } else if let Some(pos) = der.windows(ED25519_MARKER.len()).position(|w| w == ED25519_MARKER) {
        let start = pos + ED25519_MARKER.len();
        der.get(start..start + 32).and_then(|s| s.try_into().ok())
    } else {
        None
    };

    if let Some(seed_bytes) = seed {
        let ed_key = ed25519_dalek::SigningKey::from_bytes(&seed_bytes);
        let pub_bytes = ed_key.verifying_key().to_bytes();
        let pkcs8 = encode_ed25519_pkcs8_der(&seed_bytes);
        let spki = encode_ed25519_spki_der(&pub_bytes);
        return Ok((COSE_ALG_EDDSA, encode_b64u(&pkcs8), encode_b64u(&spki)));
    }

    Err(CoreError::Crypto(
        "无法解析 Passkey 私钥为 P-256 或 Ed25519 格式".to_string(),
    ))
}

fn encode_ed25519_pkcs8_der(seed: &[u8; 32]) -> [u8; 48] {
    const PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut out = [0u8; 48];
    out[..16].copy_from_slice(&PREFIX);
    out[16..].copy_from_slice(seed);
    out
}

fn encode_ed25519_spki_der(pub_bytes: &[u8; 32]) -> [u8; 44] {
    const PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut out = [0u8; 44];
    out[..12].copy_from_slice(&PREFIX);
    out[12..].copy_from_slice(pub_bytes);
    out
}

fn extract_password_history(entry: &keepass::db::EntryRef<'_>) -> Vec<PasswordHistoryEntry> {
    let Some(history) = &entry.history else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for hist_entry in history.get_entries() {
        let Some(pw) = hist_entry.get_password() else {
            continue;
        };
        if pw.is_empty() {
            continue;
        }
        let changed_at = hist_entry
            .times
            .last_modification
            .or(hist_entry.times.creation)
            .map(naive_utc_to_rfc3339)
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        out.push(PasswordHistoryEntry {
            value: pw.to_string(),
            changed_at,
        });
    }
    out
}

fn naive_utc_to_rfc3339(dt: NaiveDateTime) -> String {
    DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc).to_rfc3339()
}

fn rfc3339_to_naive_utc(raw: &str) -> Option<NaiveDateTime> {
    DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc).naive_utc())
}

fn decode_hex_bytes(input: &str) -> Option<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).ok()?;
        let byte = u8::from_str_radix(s, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

fn encode_base32(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// Export Keysmith vaults and items to a standard KDBX 4 container readable by KeePassXC / KeePassium,
/// returning the serialized bytes alongside a structured fidelity/loss report (§10.1).
pub fn export_items_to_kdbx(
    items: &[ItemDetail],
    vaults: &[Vault],
    master_password: &str,
    key_file_bytes: Option<&[u8]>,
) -> Result<KdbxExportResult, CoreError> {
    let config = default_export_kdbx4_config();
    export_items_to_kdbx_with_config(items, vaults, master_password, key_file_bytes, config)
}

fn default_export_kdbx4_config() -> DatabaseConfig {
    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = OuterCipherConfig::AES256;
    config.compression_config = CompressionConfig::GZip;
    config.inner_cipher_config = InnerCipherConfig::ChaCha20;
    let argon2_version = match config.kdf_config {
        KdfConfig::Argon2 { version, .. } | KdfConfig::Argon2id { version, .. } => version,
        _ => unreachable!("DatabaseConfig::default uses Argon2"),
    };
    config.kdf_config = KdfConfig::Argon2id {
        iterations: 3,
        memory: 16 * 1024 * 1024,
        parallelism: 2,
        version: argon2_version,
    };
    config
}

fn export_items_to_kdbx_with_config(
    items: &[ItemDetail],
    vaults: &[Vault],
    master_password: &str,
    key_file_bytes: Option<&[u8]>,
    config: DatabaseConfig,
) -> Result<KdbxExportResult, CoreError> {
    if let Some(kf) = key_file_bytes {
        if kf.is_empty() {
            return Err(CoreError::Validation("密钥文件内容不能为空".to_string()));
        }
    }
    let clean_kf = key_file_bytes.filter(|b| !b.is_empty());
    if master_password.is_empty() && clean_kf.is_none() {
        return Err(CoreError::Validation(
            "导出 .kdbx 文件需要设置主密码或提供密钥文件".to_string(),
        ));
    }

    let mut db_key = DatabaseKey::new();
    if !master_password.is_empty() {
        db_key = db_key.with_password(master_password);
    }
    if let Some(kf) = clean_kf {
        let mut cursor = Cursor::new(kf);
        db_key = db_key
            .with_keyfile(&mut cursor)
            .map_err(|e| CoreError::Validation(format!("读取密钥文件失败: {e}")))?;
    }

    let mut db = Database::with_config(config);
    db.meta.generator = Some("Keysmith".to_string());
    db.meta.database_name = Some("Keysmith Export".to_string());
    db.meta.memory_protection = Some(MemoryProtection::default());
    db.root_mut().name = "Root".to_string();

    let mut warnings = Vec::new();
    let mut losses = Vec::new();

    // Pre-create groups for non-default vaults
    let mut vault_id_to_group_id: HashMap<String, GroupId> = HashMap::new();
    let mut vault_metadata_losses = Vec::new();
    for v in vaults {
        if v.is_default || v.id == DEFAULT_PERSONAL_VAULT_ID {
            continue;
        }
        let clean_name = v.name.trim();
        let group_name = if clean_name.is_empty() {
            v.id.as_str()
        } else {
            clean_name
        };
        let mut root_mut = db.root_mut();
        let mut grp = root_mut.add_group();
        grp.name = group_name.to_string();
        vault_id_to_group_id.insert(v.id.clone(), grp.id());

        if v.travel_safe || !v.color.is_empty() || !v.icon.is_empty() {
            vault_metadata_losses.push(group_name.to_string());
        }
    }
    if !vault_metadata_losses.is_empty() {
        warnings.push(format!(
            "保险库图标、颜色与旅行安全标记无法映射至 KeePass 分组（涉及 {} 个分组）",
            vault_metadata_losses.len()
        ));
    }

    let mut exported_items = 0usize;
    let mut skipped_deleted_items = 0usize;
    let mut exported_passkeys = 0usize;

    for item in items {
        if item.deleted_at.is_some() {
            skipped_deleted_items += 1;
            continue;
        }

        let target_group_id = if item.vault_id == DEFAULT_PERSONAL_VAULT_ID {
            db.root().id()
        } else if let Some(&gid) = vault_id_to_group_id.get(&item.vault_id) {
            gid
        } else {
            warnings.push(format!(
                "条目「{}」所属保险库（{}）未在 vaults 列表中找到，已导出至根分组",
                item.title, item.vault_id
            ));
            db.root().id()
        };

        let mut item_loss_fields = Vec::new();
        let mut item_loss_reasons = Vec::new();

        let mut target_group = db
            .group_mut(target_group_id)
            .ok_or_else(|| CoreError::Internal("目标 KDBX 分组不存在".to_string()))?;
        let mut entry_mut = target_group.add_entry();

        entry_mut.set_unprotected(fields::TITLE, &item.title);
        entry_mut.tags = item
            .payload
            .tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();

        if !item.payload.notes.is_empty() {
            entry_mut.set_unprotected(fields::NOTES, &item.payload.notes);
        }

        if let Some(created) = rfc3339_to_naive_utc(&item.payload.created_at) {
            entry_mut.times.creation = Some(created);
        }
        if let Some(updated) = rfc3339_to_naive_utc(&item.payload.updated_at) {
            entry_mut.times.last_modification = Some(updated);
        }

        // URLs: primary -> `URL`, extra URLs -> custom fields, non-default UrlMatchRule -> loss report
        if let Some(first_url) = item.payload.urls.first() {
            entry_mut.set_unprotected(fields::URL, &first_url.uri);
        }
        if item.payload.urls.len() > 1 {
            item_loss_reasons.push("多 URL 列表被拆分为主 URL 与自定义字段".to_string());
            for (idx, extra_url) in item.payload.urls.iter().enumerate().skip(1) {
                let key = match extra_url.label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(lbl) => format!("URL {} ({lbl})", idx + 1),
                    None => format!("URL {}", idx + 1),
                };
                entry_mut.set_unprotected(key, &extra_url.uri);
                item_loss_fields.push(format!("urls[{idx}]"));
            }
        }
        let non_default_match_rules: Vec<String> = item
            .payload
            .urls
            .iter()
            .filter(|u| u.match_rule != UrlMatchRule::Domain)
            .map(|u| format!("{:?}", u.match_rule))
            .collect();
        if !non_default_match_rules.is_empty() {
            item_loss_reasons.push(format!(
                "URL 匹配规则（{}）无法用标准 KDBX URL 字段表达",
                non_default_match_rules.join(", ")
            ));
            item_loss_fields.push("urls[].matchRule".to_string());
        }

        // Sections & Fields
        let named_sections: Vec<&str> = item
            .payload
            .sections
            .iter()
            .map(|s| s.title.trim())
            .filter(|t| !t.is_empty())
            .collect();
        if item.payload.sections.len() > 1 || !named_sections.is_empty() {
            item_loss_reasons.push("多分组（sections）层级被扁平化为 KeePass 平面自定义字段".to_string());
            item_loss_fields.push("sections".to_string());
        }

        let mut used_keys: HashSet<String> = HashSet::from([
            fields::TITLE.to_string(),
            fields::NOTES.to_string(),
            fields::URL.to_string(),
        ]);
        let mut wrote_username = false;
        let mut wrote_password = false;
        let mut wrote_otp = false;
        let mut lost_field_types = Vec::new();

        for section in &item.payload.sections {
            let sec_title = section.title.trim();
            for field in &section.fields {
                if !wrote_username && field.purpose == Some(FieldPurpose::Username) {
                    wrote_username = true;
                    used_keys.insert(fields::USERNAME.to_string());
                    if !field.value.is_empty() {
                        entry_mut.set_unprotected(fields::USERNAME, &field.value);
                    }
                    continue;
                }
                if !wrote_password && field.purpose == Some(FieldPurpose::Password) {
                    wrote_password = true;
                    used_keys.insert(fields::PASSWORD.to_string());
                    if !field.value.is_empty() {
                        entry_mut.set_protected(fields::PASSWORD, &field.value);
                    }
                    continue;
                }
                if !wrote_otp
                    && (field.field_type == FieldType::Totp
                        || field.purpose == Some(FieldPurpose::Totp))
                {
                    wrote_otp = true;
                    used_keys.insert(fields::OTP.to_string());
                    if !field.value.is_empty() {
                        let otp_val = normalize_otp_for_kdbx(&item.title, &field.value);
                        entry_mut.set_protected(fields::OTP, otp_val);
                    }
                    continue;
                }

                // Track non-plain field types / purposes that KeePass cannot express natively
                let is_plain_text = matches!(
                    field.field_type,
                    FieldType::Text | FieldType::Password | FieldType::Multiline
                ) && field.purpose.is_none();
                if !is_plain_text {
                    lost_field_types.push(format!("{}: {:?}", field.label, field.field_type));
                }

                let base_key = if field.label.trim().is_empty() {
                    "Field".to_string()
                } else {
                    field.label.trim().to_string()
                };
                let candidate = if !used_keys.contains(&base_key)
                    && !base_key.starts_with("KPEX_PASSKEY_")
                {
                    base_key
                } else if !sec_title.is_empty() {
                    format!("{sec_title} - {base_key}")
                } else {
                    base_key
                };

                let mut final_key = candidate.clone();
                let mut suffix = 2usize;
                while used_keys.contains(&final_key) || final_key.starts_with("KPEX_PASSKEY_") {
                    final_key = format!("{candidate} ({suffix})");
                    suffix += 1;
                }
                used_keys.insert(final_key.clone());

                let is_sensitive = field.sensitive
                    || matches!(
                        field.field_type,
                        FieldType::Password | FieldType::Totp | FieldType::SshPrivateKey
                    );
                if is_sensitive {
                    entry_mut.set_protected(final_key, &field.value);
                } else {
                    entry_mut.set_unprotected(final_key, &field.value);
                }
            }
        }

        if !lost_field_types.is_empty() {
            item_loss_reasons.push(format!(
                "特殊字段类型/用途在 KeePass 中退化为纯文本或受保护字符串（{}）",
                lost_field_types.join(", ")
            ));
            item_loss_fields.push("sections[].fields[].fieldType".to_string());
        }

        // Category / Template fidelity check
        let native_category = matches!(item.payload.category, ItemCategory::Login)
            || (matches!(item.payload.category, ItemCategory::Passkey)
                && !item.payload.passkeys.is_empty())
            || (matches!(item.payload.category, ItemCategory::SecureNote)
                && item.payload.sections.is_empty()
                && item.payload.urls.is_empty());
        if !native_category {
            item_loss_reasons.push(format!(
                "条目模板类别「{:?}」在 KeePass 中无原生模板，已降级为通用条目与自定义字段",
                item.payload.category
            ));
            item_loss_fields.push("category".to_string());
        }

        // Passkeys -> KPEX_PASSKEY_*
        if let Some(pk) = item.payload.passkeys.first() {
            match encode_passkey_private_key_pem(pk) {
                Ok(pem) => {
                    let cred_id_b64u = match decode_credential_id_bytes(&pk.credential_id) {
                        Ok(raw) if !raw.is_empty() => encode_b64u(&raw),
                        _ => pk.credential_id.clone(),
                    };
                    let user_handle_b64u = match decode_b64u_or_b64(&pk.user_handle) {
                        Ok(raw) if !raw.is_empty() => encode_b64u(&raw),
                        _ => pk.user_handle.clone(),
                    };

                    entry_mut.set_unprotected(KPEX_PASSKEY_CREDENTIAL_ID, cred_id_b64u);
                    entry_mut.set_protected(KPEX_PASSKEY_PRIVATE_KEY_PEM, pem);
                    entry_mut.set_unprotected(KPEX_PASSKEY_RELYING_PARTY, &pk.rp_id);
                    entry_mut.set_unprotected(KPEX_PASSKEY_USERNAME, &pk.user_name);
                    entry_mut.set_unprotected(KPEX_PASSKEY_USER_HANDLE, user_handle_b64u);
                    let flag_val = if pk.backed_up { "1" } else { "0" };
                    entry_mut.set_unprotected(KPEX_PASSKEY_FLAG_BE, flag_val);
                    entry_mut.set_unprotected(KPEX_PASSKEY_FLAG_BS, flag_val);
                    exported_passkeys += 1;

                    if pk.sign_count > 0 || !pk.discoverable {
                        item_loss_reasons.push(
                            "Passkey 的 signCount / discoverable 元数据无标准 KPEX_PASSKEY_* 对应字段"
                                .to_string(),
                        );
                        item_loss_fields.push("passkeys[0].signCount".to_string());
                    }
                }
                Err(e) => {
                    warnings.push(format!(
                        "条目「{}」的 Passkey 密钥无法编码为 PKCS#8 PEM，已跳过该 Passkey：{e}",
                        item.title
                    ));
                    item_loss_reasons.push("Passkey 私钥无法编码为 PKCS#8 PEM".to_string());
                    item_loss_fields.push("passkeys[0].privateKeyPkcs8".to_string());
                }
            }

            if item.payload.passkeys.len() > 1 {
                let extra_count = item.payload.passkeys.len() - 1;
                warnings.push(format!(
                    "条目「{}」包含 {} 个 Passkey，KeePassXC KPEX_PASSKEY_* 规范仅支持每条目 1 个 Passkey，其余 {} 个未能原生导出",
                    item.title,
                    item.payload.passkeys.len(),
                    extra_count
                ));
                item_loss_reasons.push(format!(
                    "KeePass 条目仅支持 1 个 KPEX_PASSKEY_* 凭据，丢失其余 {extra_count} 个 Passkey"
                ));
                item_loss_fields.push("passkeys[1..]".to_string());
            }
        }

        // Password history
        if !item.payload.password_history.is_empty() {
            let mut history = History::default();
            for h in item.payload.password_history.iter().rev() {
                if h.value.is_empty() {
                    continue;
                }
                let mut hist_entry = (*entry_mut).clone();
                hist_entry.history = None;
                hist_entry.fields.clear();
                hist_entry.tags.clear();
                hist_entry.custom_data.clear();
                hist_entry.set_unprotected(fields::TITLE, &item.title);
                hist_entry.set_protected(fields::PASSWORD, &h.value);
                if let Some(dt) = rfc3339_to_naive_utc(&h.changed_at) {
                    hist_entry.times = Times::default();
                    hist_entry.times.last_modification = Some(dt);
                }
                history.add_entry(hist_entry);
            }
            if !history.get_entries().is_empty() {
                entry_mut.history = Some(history);
            }
        }

        // Remaining Keysmith-only metadata that KeePass cannot represent natively
        if item.favorite {
            item_loss_reasons.push("收藏（favorite）标记无 KeePass 原生字段".to_string());
            item_loss_fields.push("favorite".to_string());
        }
        if item.payload.archived {
            item_loss_reasons.push("归档（archived）状态无 KeePass 原生字段".to_string());
            item_loss_fields.push("archived".to_string());
        }
        if item.payload.reprompt {
            item_loss_reasons.push("二次主密码确认（reprompt）标志无 KeePass 原生字段".to_string());
            item_loss_fields.push("reprompt".to_string());
        }
        if item.payload.subtitle.is_some() {
            item_loss_reasons.push("副标题（subtitle）无 KeePass 原生字段".to_string());
            item_loss_fields.push("subtitle".to_string());
        }
        if item.payload.icon.is_some() {
            item_loss_reasons.push("自定义域名/预设图标无法无损映射到 KeePass 内置图标".to_string());
            item_loss_fields.push("icon".to_string());
        }
        if item.payload.sso_provider.is_some() {
            item_loss_reasons.push("SSO 登录关联（ssoProvider）无 KeePass 原生字段".to_string());
            item_loss_fields.push("ssoProvider".to_string());
        }
        if !item.payload.linked_item_ids.is_empty() {
            item_loss_reasons.push("关联条目引用（linkedItemIds）无 KeePass 原生字段".to_string());
            item_loss_fields.push("linkedItemIds".to_string());
        }
        if !item.payload.attachments.is_empty() {
            item_loss_reasons.push(format!(
                "条目元数据包含 {} 个附件，但 ItemDetail 不含二进制附件内容，未能写入 KDBX 附件区",
                item.payload.attachments.len()
            ));
            item_loss_fields.push("attachments".to_string());
        }
        if item.payload.watchtower != WatchtowerFlags::default() {
            item_loss_reasons.push("Watchtower 忽略标记无法在 KeePass 中表示".to_string());
            item_loss_fields.push("watchtower".to_string());
        }
        if !item.payload.extra.is_empty() {
            item_loss_reasons.push("扩展未知字段（extra）无法在 KeePass 中表示".to_string());
            item_loss_fields.push("extra".to_string());
        }

        if !item_loss_reasons.is_empty() {
            losses.push(KdbxLossEntry {
                item_id: item.id.clone(),
                item_title: item.title.clone(),
                category: format!("{:?}", item.payload.category),
                reason: item_loss_reasons.join("；"),
                fields: item_loss_fields,
            });
        }

        exported_items += 1;
    }

    if skipped_deleted_items > 0 {
        warnings.push(format!(
            "已跳过 {skipped_deleted_items} 个回收站中的软删除条目"
        ));
    }

    let mut kdbx_bytes = Vec::new();
    db.save(&mut kdbx_bytes, db_key)
        .map_err(|e| CoreError::Internal(format!("写入 KDBX 4 文件失败: {e}")))?;

    let stamp = Utc::now().format("%Y%m%d-%H%M").to_string();
    let exported_groups = vault_id_to_group_id.len();

    Ok(KdbxExportResult {
        file_name: format!("keysmith-export-{stamp}.kdbx"),
        kdbx_bytes,
        report: KdbxExportReport {
            total_items: items.len(),
            exported_items,
            skipped_deleted_items,
            exported_groups,
            exported_passkeys,
            warnings,
            losses,
        },
    })
}

fn normalize_otp_for_kdbx(entry_title: &str, raw_value: &str) -> String {
    let trimmed = raw_value.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        trimmed.to_string()
    } else {
        let clean_secret: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        build_otpauth_uri(entry_title, &clean_secret, 30, 6, None)
    }
}

fn encode_passkey_private_key_pem(pk: &PasskeyCredential) -> Result<String, CoreError> {
    let trimmed = pk.private_key_pkcs8.trim();
    if trimmed.starts_with("-----BEGIN") {
        return Ok(trimmed.to_string());
    }
    let der = decode_b64u_or_b64(trimmed)?;
    if der.is_empty() {
        return Err(CoreError::Crypto("Passkey 私钥为空".to_string()));
    }
    let pkcs8_der = if pk.algorithm == COSE_ALG_EDDSA && der.len() == 32 {
        let seed: [u8; 32] = der.try_into().expect("checked len == 32");
        encode_ed25519_pkcs8_der(&seed).to_vec()
    } else {
        der
    };

    let b64 = B64.encode(&pkcs8_der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----");
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ItemPayload, ITEM_SCHEMA_V1};
    use crate::importers::parse_import_payload_with_auth;
    use crate::passkey::{
        assert_passkey_credential, create_passkey_credential, PasskeyAssertParams,
        PasskeyCreateParams,
    };
    use crate::totp::compute_totp_at;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes256;
    use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    use flate2::{write::GzEncoder, Compression};
    use keepass::db::Value;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use uuid::Uuid;

    fn fast_test_kdbx4_config() -> DatabaseConfig {
        let mut cfg = default_export_kdbx4_config();
        let argon2_version = match cfg.kdf_config {
            KdfConfig::Argon2 { version, .. } | KdfConfig::Argon2id { version, .. } => version,
            _ => unreachable!(),
        };
        cfg.kdf_config = KdfConfig::Argon2id {
            iterations: 1,
            memory: 64 * 1024,
            parallelism: 1,
            version: argon2_version,
        };
        cfg
    }

    fn make_test_item(
        id: &str,
        vault_id: &str,
        title: &str,
        category: ItemCategory,
        sections: Vec<ItemSection>,
    ) -> ItemDetail {
        ItemDetail {
            id: id.to_string(),
            vault_id: vault_id.to_string(),
            title: title.to_string(),
            favorite: false,
            deleted_at: None,
            payload: ItemPayload {
                schema: ITEM_SCHEMA_V1.to_string(),
                category,
                subtitle: None,
                icon: None,
                tags: Vec::new(),
                urls: Vec::new(),
                sections,
                passkeys: Vec::new(),
                notes: String::new(),
                password_history: Vec::new(),
                watchtower: WatchtowerFlags::default(),
                archived: false,
                reprompt: false,
                sso_provider: None,
                linked_item_ids: Vec::new(),
                attachments: Vec::new(),
                created_at: "2026-01-15T10:00:00Z".to_string(),
                updated_at: "2026-02-20T12:30:00Z".to_string(),
                extra: serde_json::Map::new(),
            },
        }
    }

    fn build_kdbx3_fixture_bytes(password: &str, keyfile_xml: Option<&[u8]>, xml: &str) -> Vec<u8> {
        let master_seed = [0x11u8; 32];
        let transform_seed = [0x22u8; 32];
        let transform_rounds: u64 = 5;
        let outer_iv = [0x33u8; 16];
        let protected_stream_key = [0x44u8; 32];
        let stream_start = [0x55u8; 32];
        // AES256 outer cipher UUID: 31c1f2e6-bf71-4350-be58-05216afc5aff
        let aes_cipher_uuid: [u8; 16] = [
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ];

        let mut out = Vec::new();
        // KDBX 3.1 magic + version
        out.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a]);
        out.extend_from_slice(&0xb54bfb67u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // minor 1
        out.extend_from_slice(&3u16.to_le_bytes()); // major 3

        let mut push_hdr = |id: u8, buf: &[u8]| {
            out.push(id);
            out.extend_from_slice(&(buf.len() as u16).to_le_bytes());
            out.extend_from_slice(buf);
        };
        push_hdr(2, &aes_cipher_uuid);
        push_hdr(3, &1u32.to_le_bytes()); // GZip
        push_hdr(4, &master_seed);
        push_hdr(5, &transform_seed);
        push_hdr(6, &transform_rounds.to_le_bytes());
        push_hdr(7, &outer_iv);
        push_hdr(8, &protected_stream_key);
        push_hdr(9, &stream_start);
        push_hdr(10, &0u32.to_le_bytes()); // InnerCipher::Plain (for fixture simplicity)
        push_hdr(0, &[0x0d, 0x0a, 0x0d, 0x0a]);

        // Derive key
        let mut comp_hasher = Sha256::new();
        comp_hasher.update(Sha256::digest(password.as_bytes()));
        if let Some(kf) = keyfile_xml {
            // Bare/raw 32-byte or SHA-256 of keyfile for fixture
            if kf.len() == 32 {
                comp_hasher.update(kf);
            } else {
                comp_hasher.update(Sha256::digest(kf));
            }
        }
        let composite_key: [u8; 32] = comp_hasher.finalize().into();

        let aes_kdf = Aes256::new_from_slice(&transform_seed).unwrap();
        let mut b1 = aes::Block::clone_from_slice(&composite_key[..16]);
        let mut b2 = aes::Block::clone_from_slice(&composite_key[16..]);
        for _ in 0..transform_rounds {
            aes_kdf.encrypt_block(&mut b1);
            aes_kdf.encrypt_block(&mut b2);
        }
        let mut tr_hasher = Sha256::new();
        tr_hasher.update(b1);
        tr_hasher.update(b2);
        let transformed_key: [u8; 32] = tr_hasher.finalize().into();

        let mut mk_hasher = Sha256::new();
        mk_hasher.update(master_seed);
        mk_hasher.update(transformed_key);
        let master_key: [u8; 32] = mk_hasher.finalize().into();

        // Compress XML & frame as KDBX3 hashed blocks
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(xml.as_bytes()).unwrap();
        let compressed = gz.finish().unwrap();

        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&stream_start);
        plaintext.extend_from_slice(&0u32.to_le_bytes());
        plaintext.extend_from_slice(&Sha256::digest(&compressed));
        plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&compressed);
        // Terminal zero block
        plaintext.extend_from_slice(&1u32.to_le_bytes());
        plaintext.extend_from_slice(&[0u8; 32]);
        plaintext.extend_from_slice(&0u32.to_le_bytes());

        type Aes256CbcEnc = cbc::Encryptor<Aes256>;
        let encrypted = Aes256CbcEnc::new_from_slices(&master_key, &outer_iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(&plaintext);
        out.extend_from_slice(&encrypted);
        out
    }

    #[test]
    fn parse_kdbx31_with_nested_groups_totp_settings_history_and_recycle_bin() {
        let bin_uuid = B64.encode(Uuid::from_u128(0xdeadbeef).as_bytes());
        let root_uuid = B64.encode(Uuid::from_u128(1).as_bytes());
        let work_uuid = B64.encode(Uuid::from_u128(2).as_bytes());
        let ops_uuid = B64.encode(Uuid::from_u128(3).as_bytes());
        let e1_uuid = B64.encode(Uuid::from_u128(10).as_bytes());
        let e2_uuid = B64.encode(Uuid::from_u128(11).as_bytes());
        let deleted_uuid = B64.encode(Uuid::from_u128(12).as_bytes());

        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta>
    <Generator>KeePass</Generator>
    <DatabaseName>TestKdbx3</DatabaseName>
    <RecycleBinEnabled>True</RecycleBinEnabled>
    <RecycleBinUUID>{bin_uuid}</RecycleBinUUID>
  </Meta>
  <Root>
    <Group>
      <UUID>{root_uuid}</UUID>
      <Name>Root</Name>
      <Entry>
        <UUID>{e1_uuid}</UUID>
        <Tags>personal;banking</Tags>
        <String><Key>Title</Key><Value>Personal Bank</Value></String>
        <String><Key>UserName</Key><Value>alice</Value></String>
        <String><Key>Password</Key><Value>CurrentPass#1</Value></String>
        <String><Key>URL</Key><Value>https://bank.example.com/login</Value></String>
        <String><Key>Notes</Key><Value>Account note</Value></String>
        <String><Key>TOTP Seed</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
        <String><Key>TOTP Settings</Key><Value>30;6</Value></String>
        <String><Key>Recovery PIN</Key><Value>9876</Value></String>
        <History>
          <Entry>
            <UUID>{e1_uuid}</UUID>
            <Times><LastModificationTime>2025-11-01T08:00:00Z</LastModificationTime></Times>
            <String><Key>Title</Key><Value>Personal Bank</Value></String>
            <String><Key>Password</Key><Value>OldPass#0</Value></String>
          </Entry>
        </History>
      </Entry>
      <Group>
        <UUID>{work_uuid}</UUID>
        <Name>Work</Name>
        <Group>
          <UUID>{ops_uuid}</UUID>
          <Name>Prod Ops</Name>
          <Entry>
            <UUID>{e2_uuid}</UUID>
            <String><Key>Title</Key><Value>SSH Bastion</Value></String>
            <String><Key>UserName</Key><Value>ops</Value></String>
            <String><Key>Password</Key><Value>BastionSecret!</Value></String>
            <String><Key>otp</Key><Value>otpauth://totp/Bastion?secret=JBSWY3DPEHPK3PXP&amp;period=30&amp;digits=6</Value></String>
          </Entry>
        </Group>
      </Group>
      <Group>
        <UUID>{bin_uuid}</UUID>
        <Name>Recycle Bin</Name>
        <Entry>
          <UUID>{deleted_uuid}</UUID>
          <String><Key>Title</Key><Value>Old Deleted Account</Value></String>
          <String><Key>Password</Key><Value>trash</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
        );

        let kdbx_bytes = build_kdbx3_fixture_bytes("Master#Kdbx3", None, &xml);
        assert!(is_kdbx_bytes(&kdbx_bytes));

        // Verify wired through parse_import_payload_with_auth("kdbx", ...)
        let b64_payload = B64.encode(&kdbx_bytes);
        let parsed = parse_import_payload_with_auth(
            "kdbx",
            &b64_payload,
            true,
            Some("Master#Kdbx3"),
            None,
        )
        .expect("KDBX 3.1 import should succeed");

        assert_eq!(parsed.vaults, vec!["Work / Prod Ops".to_string()]);
        assert_eq!(parsed.items.len(), 2);
        assert_eq!(parsed.skipped_items, 1); // 1 deleted item in Recycle Bin
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("Recycle Bin") && w.contains("1")));
        assert!(parsed.warnings.iter().any(|w| w.contains("多级嵌套分组")));

        // Entry 1 at root -> None vault
        let (v1, d1) = &parsed.items[0];
        assert_eq!(*v1, None);
        assert_eq!(d1.title, "Personal Bank");
        assert_eq!(d1.tags, vec!["personal", "banking"]);
        assert_eq!(d1.notes, "Account note");
        assert_eq!(d1.urls[0].uri, "https://bank.example.com/login");
        assert_eq!(d1.password_history.len(), 1);
        assert_eq!(d1.password_history[0].value, "OldPass#0");
        assert_eq!(d1.password_history[0].changed_at, "2025-11-01T08:00:00+00:00");

        let fields1: Vec<&ItemField> = d1.sections.iter().flat_map(|s| s.fields.iter()).collect();
        let totp_field = fields1
            .iter()
            .find(|f| f.field_type == FieldType::Totp)
            .expect("TOTP Seed + TOTP Settings mapped to FieldType::Totp");
        assert_eq!(
            compute_totp_at(&totp_field.value, 1234).code,
            compute_totp_at("JBSWY3DPEHPK3PXP", 1234).code
        );
        let custom_pin = fields1
            .iter()
            .find(|f| f.label == "Recovery PIN")
            .expect("custom field mapped");
        assert_eq!(custom_pin.value, "9876");

        // Entry 2 in nested group -> "Work / Prod Ops"
        let (v2, d2) = &parsed.items[1];
        assert_eq!(v2.as_deref(), Some("Work / Prod Ops"));
        assert_eq!(d2.title, "SSH Bastion");
        assert!(d2
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == FieldType::Totp && f.value.starts_with("otpauth://")));
    }

    #[test]
    fn kdbx4_export_and_reimport_roundtrip_with_passkey_totp_history_and_loss_report() {
        let passkey_out = create_passkey_credential(&PasskeyCreateParams {
            origin: "https://github.com".to_string(),
            rp_id: "github.com".to_string(),
            rp_name: "GitHub".to_string(),
            user_id_b64u: encode_b64u(b"user-42"),
            user_name: "octocat".to_string(),
            user_display_name: "Octo Cat".to_string(),
            challenge_b64u: encode_b64u(b"challenge-123"),
            pub_key_cred_params: vec![COSE_ALG_ES256],
            discoverable: true,
            ..Default::default()
        })
        .unwrap();

        let vaults = vec![
            Vault {
                id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
                name: "Personal".to_string(),
                icon: "shield".to_string(),
                color: "#3b82f6".to_string(),
                is_default: true,
                ..Default::default()
            },
            Vault {
                id: "v-work".to_string(),
                name: "Work".to_string(),
                icon: "briefcase".to_string(),
                color: "#10b981".to_string(),
                is_default: false,
                travel_safe: true,
                ..Default::default()
            },
        ];

        let mut login_item = make_test_item(
            "it-1",
            "v-work",
            "GitHub Work",
            ItemCategory::Login,
            vec![
                ItemSection {
                    id: "s1".to_string(),
                    title: String::new(),
                    fields: vec![
                        ItemField {
                            id: "f1".to_string(),
                            label: "Username".to_string(),
                            field_type: FieldType::Text,
                            value: "octocat".to_string(),
                            sensitive: false,
                            copyable: true,
                            purpose: Some(FieldPurpose::Username),
                            linked_id: None,
                        },
                        ItemField {
                            id: "f2".to_string(),
                            label: "Password".to_string(),
                            field_type: FieldType::Password,
                            value: "NewPass#2026".to_string(),
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Password),
                            linked_id: None,
                        },
                        ItemField {
                            id: "f3".to_string(),
                            label: "2FA".to_string(),
                            field_type: FieldType::Totp,
                            value: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&period=30&digits=6".to_string(),
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Totp),
                            linked_id: None,
                        },
                    ],
                },
                ItemSection {
                    id: "s2".to_string(),
                    title: "API & Recovery".to_string(),
                    fields: vec![ItemField {
                        id: "f4".to_string(),
                        label: "PAT Token".to_string(),
                        field_type: FieldType::Password,
                        value: "ghp_secret_token".to_string(),
                        sensitive: true,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    }],
                },
            ],
        );
        login_item.favorite = true;
        login_item.payload.reprompt = true;
        login_item.payload.tags = vec!["dev".to_string(), "git".to_string()];
        login_item.payload.urls = vec![
            ItemUrl {
                id: "u1".to_string(),
                uri: "https://github.com/login".to_string(),
                label: None,
                match_rule: UrlMatchRule::Host,
            },
            ItemUrl {
                id: "u2".to_string(),
                uri: "https://gist.github.com".to_string(),
                label: Some("Gist".to_string()),
                match_rule: UrlMatchRule::Domain,
            },
        ];
        login_item.payload.passkeys = vec![passkey_out.credential.clone()];
        login_item.payload.notes = "SSH & passkey enabled".to_string();
        login_item.payload.password_history = vec![PasswordHistoryEntry {
            value: "OlderPass#2025".to_string(),
            changed_at: "2025-12-01T00:00:00Z".to_string(),
        }];

        let mut card_item = make_test_item(
            "it-2",
            DEFAULT_PERSONAL_VAULT_ID,
            "Corporate Amex",
            ItemCategory::CreditCard,
            vec![ItemSection {
                id: "cs1".to_string(),
                title: "Card Details".to_string(),
                fields: vec![ItemField {
                    id: "cf1".to_string(),
                    label: "Card Number".to_string(),
                    field_type: FieldType::Number,
                    value: "378282246310005".to_string(),
                    sensitive: true,
                    copyable: true,
                    purpose: Some(FieldPurpose::CardNumber),
                    linked_id: None,
                }],
            }],
        );
        card_item.payload.archived = true;

        let mut deleted_item = make_test_item(
            "it-del",
            DEFAULT_PERSONAL_VAULT_ID,
            "Trashed Entry",
            ItemCategory::Login,
            vec![],
        );
        deleted_item.deleted_at = Some("2026-02-01T00:00:00Z".to_string());

        let exported = export_items_to_kdbx_with_config(
            &[login_item.clone(), card_item, deleted_item],
            &vaults,
            "ExportMaster#99",
            None,
            fast_test_kdbx4_config(),
        )
        .expect("export to KDBX4 should succeed");

        assert!(exported.file_name.ends_with(".kdbx"));
        assert!(is_kdbx_bytes(&exported.kdbx_bytes));
        assert_eq!(exported.report.total_items, 3);
        assert_eq!(exported.report.exported_items, 2);
        assert_eq!(exported.report.skipped_deleted_items, 1);
        assert_eq!(exported.report.exported_groups, 1);
        assert_eq!(exported.report.exported_passkeys, 1);
        assert_eq!(exported.report.losses.len(), 2);

        let login_loss = exported
            .report
            .losses
            .iter()
            .find(|l| l.item_id == "it-1")
            .unwrap();
        assert!(login_loss.fields.contains(&"sections".to_string()));
        assert!(login_loss.fields.contains(&"urls[].matchRule".to_string()));
        assert!(login_loss.fields.contains(&"favorite".to_string()));
        assert!(login_loss.fields.contains(&"reprompt".to_string()));

        let card_loss = exported
            .report
            .losses
            .iter()
            .find(|l| l.item_id == "it-2")
            .unwrap();
        assert!(card_loss.fields.contains(&"category".to_string()));
        assert!(card_loss.fields.contains(&"archived".to_string()));

        // Re-import the exported KDBX 4 container
        let reimported = parse_kdbx_bytes(&exported.kdbx_bytes, Some("ExportMaster#99"), None)
            .expect("re-import of exported KDBX4 should succeed");
        assert_eq!(reimported.vaults, vec!["Work".to_string()]);
        assert_eq!(reimported.items.len(), 2);

        let (re_vault, re_login) = reimported
            .items
            .iter()
            .find(|(_, d)| d.title == "GitHub Work")
            .unwrap();
        assert_eq!(re_vault.as_deref(), Some("Work"));
        assert_eq!(re_login.tags, vec!["dev", "git"]);
        assert_eq!(re_login.notes, "SSH & passkey enabled");
        assert_eq!(re_login.urls[0].uri, "https://github.com/login");
        assert_eq!(re_login.password_history.len(), 1);
        assert_eq!(re_login.password_history[0].value, "OlderPass#2025");

        let re_fields: Vec<&ItemField> = re_login
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .collect();
        assert_eq!(
            re_fields
                .iter()
                .find(|f| f.purpose == Some(FieldPurpose::Username))
                .map(|f| f.value.as_str()),
            Some("octocat")
        );
        assert_eq!(
            re_fields
                .iter()
                .find(|f| f.purpose == Some(FieldPurpose::Password))
                .map(|f| f.value.as_str()),
            Some("NewPass#2026")
        );
        assert!(re_fields
            .iter()
            .any(|f| f.field_type == FieldType::Totp && f.value.contains("JBSWY3DPEHPK3PXP")));
        let pat = re_fields
            .iter()
            .find(|f| f.label == "PAT Token")
            .expect("custom protected field survived round-trip");
        assert!(pat.sensitive);
        assert_eq!(pat.value, "ghp_secret_token");

        // Verify re-imported KPEX_PASSKEY_* can actually sign a WebAuthn assertion!
        assert_eq!(re_login.passkeys.len(), 1);
        let re_pk = &re_login.passkeys[0];
        assert_eq!(re_pk.rp_id, "github.com");
        assert_eq!(re_pk.user_name, "octocat");
        let (_, assertion_json) = assert_passkey_credential(
            re_pk,
            &PasskeyAssertParams {
                origin: "https://github.com".to_string(),
                rp_id: "github.com".to_string(),
                challenge_b64u: encode_b64u(b"roundtrip-challenge"),
                ..Default::default()
            },
        )
        .expect("re-imported passkey should sign WebAuthn assertion");
        assert_eq!(assertion_json["type"], "public-key");
    }

    #[test]
    fn kdbx4_password_plus_keyfile_unlock_and_wrong_credentials_fail() {
        let xml_keyfile_v2 = br#"<?xml version="1.0" encoding="utf-8"?>
<KeyFile>
    <Meta>
        <Version>2.0</Version>
    </Meta>
    <Key>
        <Data Hash="A65F0C2D">
            36057B1C 35037FD9 62257893 C0A22403
            EE3F8FBB 504D9981 08B821CB 00D28F89
        </Data>
    </Key>
</KeyFile>"#;

        let item = make_test_item(
            "it-kf",
            DEFAULT_PERSONAL_VAULT_ID,
            "KeyFile Vault Entry",
            ItemCategory::Login,
            vec![ItemSection {
                id: "s1".to_string(),
                title: String::new(),
                fields: vec![ItemField {
                    id: "f1".to_string(),
                    label: "Password".to_string(),
                    field_type: FieldType::Password,
                    value: "TopSecret".to_string(),
                    sensitive: true,
                    copyable: true,
                    purpose: Some(FieldPurpose::Password),
                    linked_id: None,
                }],
            }],
        );

        let exported = export_items_to_kdbx_with_config(
            &[item],
            &[],
            "StrongPass#1",
            Some(xml_keyfile_v2),
            fast_test_kdbx4_config(),
        )
        .unwrap();

        // Correct password + correct keyfile -> succeeds
        let ok = parse_kdbx_bytes(
            &exported.kdbx_bytes,
            Some("StrongPass#1"),
            Some(xml_keyfile_v2),
        )
        .unwrap();
        assert_eq!(ok.items.len(), 1);
        assert_eq!(ok.items[0].1.title, "KeyFile Vault Entry");

        // Wrong password -> fails with Crypto error
        let wrong_pw = parse_kdbx_bytes(
            &exported.kdbx_bytes,
            Some("WrongPass"),
            Some(xml_keyfile_v2),
        );
        assert!(matches!(wrong_pw, Err(CoreError::Crypto(_))));

        // Missing keyfile -> fails with Crypto error
        let missing_kf = parse_kdbx_bytes(&exported.kdbx_bytes, Some("StrongPass#1"), None);
        assert!(matches!(missing_kf, Err(CoreError::Crypto(_))));

        // Wrong keyfile -> fails with Crypto error
        let wrong_kf = parse_kdbx_bytes(
            &exported.kdbx_bytes,
            Some("StrongPass#1"),
            Some(b"wrong-key-file-bytes"),
        );
        assert!(matches!(wrong_kf, Err(CoreError::Crypto(_))));
    }

    #[test]
    fn kdbx_public_export_wrapper_and_ed25519_passkey_roundtrip() {
        let ed_pk = create_passkey_credential(&PasskeyCreateParams {
            origin: "https://example.org".to_string(),
            rp_id: "example.org".to_string(),
            rp_name: "Example".to_string(),
            user_id_b64u: encode_b64u(b"ed-user"),
            user_name: "eddie".to_string(),
            user_display_name: "Eddie".to_string(),
            challenge_b64u: encode_b64u(b"chal"),
            pub_key_cred_params: vec![COSE_ALG_EDDSA],
            discoverable: true,
            ..Default::default()
        })
        .unwrap();

        let mut item = make_test_item(
            "it-ed",
            DEFAULT_PERSONAL_VAULT_ID,
            "Example Ed25519",
            ItemCategory::Passkey,
            vec![],
        );
        item.payload.passkeys = vec![ed_pk.credential];

        let res = export_items_to_kdbx(&[item], &[], "OuterPass#2026", None).unwrap();
        let parsed = parse_kdbx_bytes(&res.kdbx_bytes, Some("OuterPass#2026"), None).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(parsed.items[0].1.category, ItemCategory::Passkey);
        assert_eq!(parsed.items[0].1.passkeys.len(), 1);
        assert_eq!(parsed.items[0].1.passkeys[0].algorithm, COSE_ALG_EDDSA);

        let (_, assertion) = assert_passkey_credential(
            &parsed.items[0].1.passkeys[0],
            &PasskeyAssertParams {
                origin: "https://example.org".to_string(),
                rp_id: "example.org".to_string(),
                challenge_b64u: encode_b64u(b"verify"),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(assertion["type"], "public-key");
    }

    #[test]
    fn kdbx_invalid_bytes_and_attachments_warning() {
        let invalid = parse_kdbx_bytes(b"not a kdbx file at all", Some("pw"), None);
        assert!(matches!(invalid, Err(CoreError::Validation(_))));

        // KDBX4 DB with an attachment -> warns clearly
        let mut db = Database::with_config(fast_test_kdbx4_config());
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Entry With File");
            e.set_unprotected(fields::USERNAME, "docuser");
            e.add_attachment("recovery.txt", Value::unprotected(b"backup-codes".to_vec()));
        });
        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password("AttPass"))
            .unwrap();

        let parsed = parse_kdbx_bytes(&buf, Some("AttPass"), None).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("Entry With File") && w.contains("recovery.txt")));
    }

    #[test]
    fn kdbx_keyfile_only_unlock_timeotp_and_partial_passkey_preservation() {
        let raw_32_keyfile = [0x9au8; 32];

        let mut db = Database::with_config(fast_test_kdbx4_config());
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "TimeOtp SHA256");
            e.set_unprotected(fields::USERNAME, "totpuser");
            e.set_protected("TimeOtp-Secret-Hex", "48656c6c6f21deadbeef");
            e.set_unprotected("TimeOtp-Period", "60");
            e.set_unprotected("TimeOtp-Length", "8");
            e.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
        });
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Partial Passkey");
            e.set_unprotected(KPEX_PASSKEY_CREDENTIAL_ID, "dGVzdC1jcmVk");
            e.set_protected(KPEX_PASSKEY_PRIVATE_KEY_PEM, "not-a-valid-pem");
        });

        let mut buf = Vec::new();
        let mut kf_cursor = Cursor::new(&raw_32_keyfile);
        db.save(
            &mut buf,
            DatabaseKey::new().with_keyfile(&mut kf_cursor).unwrap(),
        )
        .unwrap();

        // Keyfile-only unlock works both with `None` and `Some("")` password
        let parsed_none = parse_kdbx_bytes(&buf, None, Some(&raw_32_keyfile)).unwrap();
        assert_eq!(parsed_none.items.len(), 2);

        let parsed_empty_pw = parse_kdbx_bytes(&buf, Some(""), Some(&raw_32_keyfile)).unwrap();
        assert_eq!(parsed_empty_pw.items.len(), 2);

        let totp_entry = &parsed_empty_pw.items[0].1;
        let totp_field = totp_entry
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .find(|f| f.field_type == FieldType::Totp)
            .expect("TimeOtp-Secret-Hex mapped to FieldType::Totp");
        assert!(totp_field.value.contains("period=60"));
        assert!(totp_field.value.contains("digits=8"));
        assert!(totp_field.value.contains("algorithm=SHA256"));
        assert_eq!(
            compute_totp_at(&totp_field.value, 1234).code,
            compute_totp_at(
                "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA256",
                1234
            )
            .code
        );

        // Partial/unparseable passkey emits warning and preserves original attributes
        assert!(parsed_empty_pw
            .warnings
            .iter()
            .any(|w| w.contains("Partial Passkey") && w.contains("KPEX_PASSKEY_PRIVATE_KEY_PEM")));
        let partial_entry = &parsed_empty_pw.items[1].1;
        assert!(partial_entry.passkeys.is_empty());
        assert!(partial_entry
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.label == KPEX_PASSKEY_CREDENTIAL_ID && f.value == "dGVzdC1jcmVk"));
    }

    #[test]
    fn kdbx_export_reports_multiple_passkeys_and_disambiguates_reserved_field_labels() {
        let pk1 = create_passkey_credential(&PasskeyCreateParams {
            origin: "https://a.example.com".to_string(),
            rp_id: "a.example.com".to_string(),
            rp_name: "A".to_string(),
            user_id_b64u: encode_b64u(b"u1"),
            user_name: "u1".to_string(),
            user_display_name: "U1".to_string(),
            challenge_b64u: encode_b64u(b"c1"),
            pub_key_cred_params: vec![COSE_ALG_ES256],
            discoverable: true,
            ..Default::default()
        })
        .unwrap();
        let pk2 = create_passkey_credential(&PasskeyCreateParams {
            origin: "https://a.example.com".to_string(),
            rp_id: "a.example.com".to_string(),
            rp_name: "A".to_string(),
            user_id_b64u: encode_b64u(b"u2"),
            user_name: "u2".to_string(),
            user_display_name: "U2".to_string(),
            challenge_b64u: encode_b64u(b"c2"),
            pub_key_cred_params: vec![COSE_ALG_ES256],
            discoverable: true,
            ..Default::default()
        })
        .unwrap();

        let mut item = make_test_item(
            "it-multi",
            DEFAULT_PERSONAL_VAULT_ID,
            "Multi Passkey & Collision",
            ItemCategory::Login,
            vec![ItemSection {
                id: "s1".to_string(),
                title: "Extra".to_string(),
                fields: vec![ItemField {
                    id: "f1".to_string(),
                    label: "Title".to_string(),
                    field_type: FieldType::Text,
                    value: "Secondary Title Value".to_string(),
                    sensitive: false,
                    copyable: true,
                    purpose: None,
                    linked_id: None,
                }],
            }],
        );
        item.payload.passkeys = vec![pk1.credential, pk2.credential];

        let exported = export_items_to_kdbx_with_config(
            &[item],
            &[],
            "Pw#123",
            None,
            fast_test_kdbx4_config(),
        )
        .unwrap();

        assert_eq!(exported.report.exported_passkeys, 1);
        assert!(exported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("仅支持每条目 1 个 Passkey")));
        let loss = &exported.report.losses[0];
        assert!(loss.fields.contains(&"passkeys[1..]".to_string()));

        let reimported = parse_kdbx_bytes(&exported.kdbx_bytes, Some("Pw#123"), None).unwrap();
        let d = &reimported.items[0].1;
        assert_eq!(d.title, "Multi Passkey & Collision");
        assert!(d
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.label == "Extra - Title" && f.value == "Secondary Title Value"));
    }
}
