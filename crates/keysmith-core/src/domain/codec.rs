use chrono::Utc;
use uuid::Uuid;

use zeroize::Zeroizing;

use crate::crypto::{
    build_send_share_url, decrypt_bytes_authenticated, derive_send_key, encrypt_bytes,
    hash_send_password, UserSymmetricKey,
};
use crate::domain::{
    extract_domain, format_size_bytes, FieldPurpose, FieldType, ItemAttachment, ItemCategory,
    ItemDetail, ItemDraft, ItemField, ItemIcon, ItemPayload, ItemSection, ItemUrl,
    PasskeyCredential, PasswordHistoryEntry, SendItem, SendType, UrlMatchRule, Vault,
    VaultMetaJson, WatchtowerFlags, DEFAULT_PERSONAL_VAULT_ID, ITEM_SCHEMA_V1, VAULT_SCHEMA_V1,
};
use crate::error::CoreError;
use crate::passkey::{
    decode_credential_id_bytes, is_bitwarden_credential_id, is_unpadded_b64u,
    normalize_bitwarden_credential_id, normalize_bitwarden_key_value,
    normalize_bitwarden_user_handle, COSE_ALG_EDDSA, COSE_ALG_ES256,
};
use crate::protocol::{
    CipherDto, CipherFido2CredentialDto, CipherFieldDto, CipherIdentityDto, CipherLoginUriDto,
    CipherPasswordHistoryDto, CipherSecureNoteDto, CipherSshKeyDto, CollectionDto, FolderDto,
    SendCreateUpdatePayload, SendDto, SendFileDto, SendTextDto,
};

fn dec_opt(usk: &UserSymmetricKey, val: Option<&str>) -> String {
    val.and_then(|s| {
        if s.trim().is_empty() {
            None
        } else {
            usk.decrypt_string(s).ok().map(|z| z.to_string())
        }
    })
    .unwrap_or_default()
}

fn dec_opt_or_plain(usk: &UserSymmetricKey, val: Option<&str>) -> String {
    let Some(s) = val else {
        return String::new();
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match usk.decrypt_string(trimmed) {
        Ok(z) => z.to_string(),
        Err(_) => trimmed.to_string(),
    }
}

fn decode_fido2_credentials(
    usk: &UserSymmetricKey,
    creds: &[CipherFido2CredentialDto],
    fallback_created_at: &str,
) -> Vec<PasskeyCredential> {
    creds
        .iter()
        .enumerate()
        .filter_map(|(idx, c)| {
            let credential_id = dec_opt_or_plain(usk, c.credential_id.as_deref());
            let rp_id = dec_opt_or_plain(usk, c.rp_id.as_deref());
            let rp_name_raw = dec_opt_or_plain(usk, c.rp_name.as_deref());
            let rp_name = if rp_name_raw.is_empty() {
                rp_id.clone()
            } else {
                rp_name_raw
            };
            let user_name = dec_opt_or_plain(usk, c.user_name.as_deref());
            let user_display_raw = dec_opt_or_plain(usk, c.user_display_name.as_deref());
            let user_display_name = if user_display_raw.is_empty() {
                user_name.clone()
            } else {
                user_display_raw
            };
            let user_handle = dec_opt_or_plain(usk, c.user_handle.as_deref());
            let counter_raw = dec_opt_or_plain(usk, c.counter.as_deref());
            let sign_count = counter_raw.trim().parse::<u32>().unwrap_or(0);
            let discoverable_raw = dec_opt_or_plain(usk, c.discoverable.as_deref());
            let discoverable = !matches!(
                discoverable_raw.trim().to_ascii_lowercase().as_str(),
                "false" | "0"
            );

            let alg_str = dec_opt_or_plain(usk, c.key_algorithm.as_deref()).to_ascii_lowercase();
            let curve_str = dec_opt_or_plain(usk, c.key_curve.as_deref()).to_ascii_lowercase();
            let algorithm = if alg_str.contains("eddsa") || curve_str.contains("ed25519") {
                -8
            } else if alg_str.contains("rs256") || alg_str.contains("rsa") {
                -257
            } else {
                -7
            };

            let created_raw = dec_opt_or_plain(usk, c.creation_date.as_deref());
            let created_at = if created_raw.is_empty() {
                fallback_created_at.to_string()
            } else {
                created_raw
            };

            let stable_id = if credential_id.is_empty() {
                format!("fido2-{idx}")
            } else {
                credential_id
            };

            if rp_id.is_empty() && rp_name.is_empty() && user_name.is_empty() {
                return None;
            }

            Some(PasskeyCredential {
                credential_id: stable_id,
                rp_id,
                rp_name,
                user_handle,
                user_name,
                user_display_name,
                algorithm,
                private_key_pkcs8: dec_opt_or_plain(usk, c.key_value.as_deref()),
                public_key_spki: String::new(),
                sign_count,
                discoverable,
                aaguid: String::new(),
                transports: vec!["internal".to_string(), "hybrid".to_string()],
                backed_up: true,
                created_at,
                last_used_at: None,
            })
        })
        .collect()
}

fn enc_opt(usk: &UserSymmetricKey, val: &str) -> Result<Option<String>, CoreError> {
    if val.is_empty() {
        Ok(None)
    } else {
        Ok(Some(usk.encrypt_string(val)?))
    }
}

fn map_bw_uri_match(m: Option<u8>) -> UrlMatchRule {
    match m {
        Some(1) => UrlMatchRule::Host,
        Some(2) => UrlMatchRule::StartsWith,
        Some(3) => UrlMatchRule::Exact,
        Some(4) => UrlMatchRule::Never,
        _ => UrlMatchRule::Domain,
    }
}

fn unmap_bw_uri_match(rule: UrlMatchRule) -> Option<u8> {
    Some(match rule {
        UrlMatchRule::Domain => 0,
        UrlMatchRule::Host => 1,
        UrlMatchRule::StartsWith => 2,
        UrlMatchRule::Exact => 3,
        UrlMatchRule::Never => 4,
    })
}

/// Decode a Vaultwarden Folder into a Keysmith Vault (supports both VaultMetaJson and plain names).
pub fn folder_to_vault(
    folder: &FolderDto,
    usk: &UserSymmetricKey,
    item_count: usize,
) -> Result<Vault, CoreError> {
    let decrypted = usk
        .decrypt_string(&folder.name)
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "未命名保险库".to_string());

    if let Ok(meta) = serde_json::from_str::<VaultMetaJson>(&decrypted) {
        if meta.schema == VAULT_SCHEMA_V1 {
            return Ok(Vault {
                id: folder.id.clone(),
                name: meta.name,
                icon: meta.icon,
                color: meta.color,
                is_default: false,
                is_organization: false,
                travel_safe: meta.travel_safe,
                item_count,
            });
        }
    }

    Ok(Vault {
        id: folder.id.clone(),
        name: if decrypted.trim().is_empty() {
            "未命名保险库".to_string()
        } else {
            decrypted
        },
        icon: "folder".to_string(),
        color: "#0572EC".to_string(),
        is_default: false,
        is_organization: false,
        travel_safe: false,
        item_count,
    })
}

/// Decode an Organization Collection into a read-friendly Vault (`is_organization = true`).
pub fn collection_to_vault(
    col: &CollectionDto,
    usk: &UserSymmetricKey,
    item_count: usize,
) -> Vault {
    let decrypted = usk
        .decrypt_string(&col.name)
        .map(|z| z.to_string())
        .unwrap_or_else(|_| col.name.clone());
    Vault {
        id: col.id.clone(),
        name: if decrypted.trim().is_empty() {
            "组织集合".to_string()
        } else {
            decrypted
        },
        icon: "building".to_string(),
        color: "#6366F1".to_string(),
        is_default: false,
        is_organization: true,
        travel_safe: false,
        item_count,
    }
}

/// Encode Vault metadata as EncString(VaultMetaJson) with explicit `travel_safe`.
pub fn encode_vault_meta(
    name: &str,
    icon: &str,
    color: &str,
    travel_safe: bool,
    usk: &UserSymmetricKey,
) -> Result<String, CoreError> {
    let meta = VaultMetaJson {
        schema: VAULT_SCHEMA_V1.to_string(),
        name: name.trim().to_string(),
        icon: icon.to_string(),
        color: color.to_string(),
        travel_safe,
    };
    let json = serde_json::to_string(&meta)
        .map_err(|e| CoreError::Internal(format!("序列化 Vault 元数据失败: {e}")))?;
    usk.encrypt_string(&json)
}

/// Encode Vault metadata as EncString(VaultMetaJson).
pub fn encode_vault_name(
    name: &str,
    icon: &str,
    color: &str,
    usk: &UserSymmetricKey,
) -> Result<String, CoreError> {
    encode_vault_meta(name, icon, color, false, usk)
}

fn decode_remote_attachments(cipher: &CipherDto, usk: &UserSymmetricKey) -> Vec<ItemAttachment> {
    cipher
        .attachments
        .iter()
        .map(|att| {
            let file_name = att
                .file_name
                .as_deref()
                .and_then(|enc| {
                    if enc.starts_with("2.") || enc.starts_with("0.") {
                        usk.decrypt_string(enc).ok().map(|z| z.to_string())
                    } else {
                        Some(enc.to_string())
                    }
                })
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("attachment-{}", att.id));
            let size = att.size_bytes();
            let size_name = att
                .size_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format_size_bytes(size));
            ItemAttachment {
                id: att.id.clone(),
                file_name,
                size,
                size_name,
                has_local_data: false,
            }
        })
        .collect()
}

fn is_recovery_codes_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    lower.contains("recovery code")
        || lower.contains("recovery key")
        || lower.contains("backup code")
        || lower.contains("seed phrase")
        || lower.contains("wiederherstellungscode")
        || lower.contains("recuperación")
        || lower.contains("récupération")
        || label.contains("恢复代码")
        || label.contains("恢复密钥")
        || label.contains("恢复码")
        || label.contains("备用码")
        || label.contains("备份码")
        || label.contains("助记词")
        || label.contains("復原碼")
        || label.contains("復原金鑰")
        || label.contains("リカバリーコード")
        || label.contains("복구 코드")
}

fn is_multiline_label(label: &str) -> bool {
    let trimmed = label.trim();
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        trimmed,
        "多行文本" | "多行文字" | "複数行テキスト" | "여러 줄 텍스트"
    ) || matches!(
        lower.as_str(),
        "multiline text" | "texte multiligne" | "texto multilínea" | "mehrzeiliger text"
    )
}

fn is_ssh_passphrase_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "密钥口令"
            | "金鑰密碼"
            | "短语密码"
            | "密码"
            | "passphrase"
            | "key passphrase"
            | "ssh passphrase"
            | "パスフレーズ"
            | "암호문"
            | "phrase secrète"
            | "frase de paso"
    )
}

fn encode_native_ssh_key_dto(
    all_fields: &[&ItemField],
    consumed: &mut [bool],
    usk: &UserSymmetricKey,
) -> Result<CipherSshKeyDto, CoreError> {
    let priv_key = take_native_field(all_fields, consumed, |f| {
        f.field_type == FieldType::SshPrivateKey
    })
    .map(|f| f.value.as_str())
    .unwrap_or("");
    let raw_pub_key = take_native_field(all_fields, consumed, |f| {
        f.field_type == FieldType::SshPublicKey
    })
    .map(|f| f.value.as_str())
    .unwrap_or("");
    let fp_field = take_native_field(all_fields, consumed, |f| {
        f.id.starts_with("f-ssh-fp-")
            || f.label == "指纹"
            || f.label == "指紋"
            || f.label.to_ascii_lowercase().contains("fingerprint")
    })
    .map(|f| f.value.trim().to_string())
    .unwrap_or_default();

    let (derived_pub, derived_fp) =
        if raw_pub_key.trim().is_empty() && !priv_key.trim().is_empty() {
            crate::ssh::ssh_public_from_private(priv_key)
                .map(|(p, f)| (Some(p), Some(f)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };

    let effective_pub = derived_pub.as_deref().unwrap_or(raw_pub_key);
    let computed_fp = if !fp_field.is_empty() {
        fp_field
    } else if let Some(fp) = derived_fp {
        fp
    } else if !effective_pub.trim().is_empty() {
        crate::ssh::ssh_fingerprint_from_public(effective_pub).unwrap_or_default()
    } else {
        String::new()
    };

    // Always emit non-null encrypted strings for all three `sshKey` fields because Bitwarden /
    // Vaultwarden servers discard or reject `sshKey` payloads containing null members.
    Ok(CipherSshKeyDto {
        private_key: Some(usk.encrypt_string(priv_key)?),
        public_key: Some(usk.encrypt_string(effective_pub)?),
        key_fingerprint: Some(usk.encrypt_string(&computed_fp)?),
        extra: Default::default(),
    })
}

fn take_native_field<'a>(
    all_fields: &[&'a ItemField],
    consumed: &mut [bool],
    predicate: impl Fn(&ItemField) -> bool,
) -> Option<&'a ItemField> {
    for (idx, field) in all_fields.iter().enumerate() {
        if !consumed[idx] && predicate(field) {
            consumed[idx] = true;
            return Some(*field);
        }
    }
    None
}

fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for tag in tags {
        let trimmed = tag.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn is_reserved_ks_meta_label(label: &str) -> bool {
    matches!(
        label,
        "_ks_sso_provider"
            | "_ks_linked_items"
            | "_ks_tags"
            | "_ks_archived"
            | "_ks_watchtower"
            | "_ks_category"
    )
}

fn encode_watchtower_meta_json(flags: WatchtowerFlags) -> Option<String> {
    if flags == WatchtowerFlags::default() {
        return None;
    }
    let mut map = serde_json::Map::new();
    if flags.ignore_weak {
        map.insert("ignoreWeak".to_string(), serde_json::Value::Bool(true));
    }
    if flags.ignore_reused {
        map.insert("ignoreReused".to_string(), serde_json::Value::Bool(true));
    }
    if flags.ignore_missing_2fa {
        map.insert(
            "ignoreMissing2fa".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if flags.ignore_unsecured_url {
        map.insert(
            "ignoreUnsecuredUrl".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if flags.ignore_expiring {
        map.insert("ignoreExpiring".to_string(), serde_json::Value::Bool(true));
    }
    if flags.ignore_passkey_available {
        map.insert(
            "ignorePasskeyAvailable".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    serde_json::to_string(&map).ok()
}

#[allow(clippy::too_many_arguments)]
fn collect_unconsumed_native_fields(
    all_fields: &[&ItemField],
    consumed: &[bool],
    clean_sso: Option<&str>,
    clean_linked: &[String],
    clean_tags: &[String],
    archived: bool,
    watchtower: WatchtowerFlags,
    category_override: Option<&str>,
    usk: &UserSymmetricKey,
) -> Result<Vec<CipherFieldDto>, CoreError> {
    let mut fields = Vec::new();
    for (idx, f) in all_fields.iter().enumerate() {
        if consumed[idx]
            || is_reserved_ks_meta_label(&f.label)
            || (f.field_type != FieldType::Linked
                && f.field_type != FieldType::Boolean
                && f.value.is_empty())
        {
            continue;
        }
        let (field_type, value, linked_id) = match f.field_type {
            FieldType::Boolean => {
                let norm = if f.value.trim().eq_ignore_ascii_case("true") {
                    "true"
                } else {
                    "false"
                };
                (2u8, enc_opt(usk, norm)?, None)
            }
            FieldType::Linked => (3u8, None, f.linked_id.or(Some(100))),
            _ => (if f.sensitive { 1 } else { 0 }, enc_opt(usk, &f.value)?, None),
        };
        fields.push(CipherFieldDto {
            name: enc_opt(usk, &f.label)?,
            value,
            field_type,
            linked_id,
            extra: Default::default(),
        });
    }
    if let Some(cat) = category_override {
        fields.push(CipherFieldDto {
            name: enc_opt(usk, "_ks_category")?,
            value: enc_opt(usk, cat)?,
            field_type: 0,
            linked_id: None,
            extra: Default::default(),
        });
    }
    if let Some(sso) = clean_sso {
        fields.push(CipherFieldDto {
            name: enc_opt(usk, "_ks_sso_provider")?,
            value: enc_opt(usk, sso)?,
            field_type: 0,
            linked_id: None,
            extra: Default::default(),
        });
    }
    if !clean_linked.is_empty() {
        fields.push(CipherFieldDto {
            name: enc_opt(usk, "_ks_linked_items")?,
            value: enc_opt(usk, &clean_linked.join(","))?,
            field_type: 0,
            linked_id: None,
            extra: Default::default(),
        });
    }
    if !clean_tags.is_empty() {
        if let Ok(tags_json) = serde_json::to_string(clean_tags) {
            fields.push(CipherFieldDto {
                name: enc_opt(usk, "_ks_tags")?,
                value: enc_opt(usk, &tags_json)?,
                field_type: 0,
                linked_id: None,
                extra: Default::default(),
            });
        }
    }
    if archived {
        fields.push(CipherFieldDto {
            name: enc_opt(usk, "_ks_archived")?,
            value: enc_opt(usk, "true")?,
            field_type: 0,
            linked_id: None,
            extra: Default::default(),
        });
    }
    if let Some(wt_json) = encode_watchtower_meta_json(watchtower) {
        fields.push(CipherFieldDto {
            name: enc_opt(usk, "_ks_watchtower")?,
            value: enc_opt(usk, &wt_json)?,
            field_type: 0,
            linked_id: None,
            extra: Default::default(),
        });
    }
    Ok(fields)
}

/// Unwrap a cipher's per-cipher symmetric key (`cipher.key` / `cipher.extra["key"]`) if present and valid.
pub fn decrypt_cipher_key(
    cipher: &CipherDto,
    base_key: &UserSymmetricKey,
) -> Option<UserSymmetricKey> {
    let key_enc = cipher.cipher_key_enc()?;
    let raw = decrypt_bytes_authenticated(key_enc, base_key.enc_key(), base_key.mac_key()).ok()?;
    UserSymmetricKey::from_bytes(&raw).ok()
}

/// Decode a Bitwarden/Vaultwarden Cipher (either `keysmith.item.v1` or native Bitwarden type 1/2/3/4).
pub fn cipher_to_item(cipher: &CipherDto, base_key: &UserSymmetricKey) -> Result<ItemDetail, CoreError> {
    let per_cipher_key = decrypt_cipher_key(cipher, base_key);
    let usk = per_cipher_key.as_ref().unwrap_or(base_key);
    let title = {
        let dec = dec_opt(usk, cipher.name.as_deref());
        if dec.trim().is_empty() {
            "未命名条目".to_string()
        } else {
            dec
        }
    };
    let vault_id = cipher
        .folder_id
        .clone()
        .or_else(|| cipher.collection_ids.first().cloned())
        .unwrap_or_else(|| DEFAULT_PERSONAL_VAULT_ID.to_string());
    let now = Utc::now().to_rfc3339();
    let created_at = cipher
        .creation_date
        .clone()
        .or_else(|| cipher.revision_date.clone())
        .unwrap_or_else(|| now.clone());
    let updated_at = cipher.revision_date.clone().unwrap_or(now);

    let notes_dec = dec_opt(usk, cipher.notes.as_deref());
    let remote_attachments = decode_remote_attachments(cipher, usk);
    let remote_passkeys = cipher
        .login
        .as_ref()
        .map(|l| decode_fido2_credentials(usk, &l.fido2_credentials, &created_at))
        .unwrap_or_default();

    let reprompt = cipher.reprompt.unwrap_or(0) == 1;

    // 1. Try decoding Keysmith Schema v1 JSON envelope from notes
    if let Ok(mut payload) = serde_json::from_str::<ItemPayload>(&notes_dec) {
        if payload.schema == ITEM_SCHEMA_V1 {
            if payload.created_at.is_empty() {
                payload.created_at = created_at;
            }
            if payload.updated_at.is_empty() {
                payload.updated_at = updated_at;
            }
            payload.reprompt = payload.reprompt || reprompt;
            // Merge remote attachments not already tracked
            for ra in remote_attachments {
                if !payload.attachments.iter().any(|a| a.id == ra.id) {
                    payload.attachments.push(ra);
                }
            }
            for rp in remote_passkeys {
                if !payload
                    .passkeys
                    .iter()
                    .any(|p| p.credential_id == rp.credential_id)
                {
                    payload.passkeys.push(rp);
                }
            }
            return Ok(ItemDetail {
                id: cipher.id.clone(),
                vault_id,
                title,
                favorite: cipher.favorite,
                deleted_at: cipher.deleted_date.clone(),
                payload,
            });
        }
    }

    // 2. Fallback: adapt standard Bitwarden/Vaultwarden ciphers (type 1/2/3/4)
    let mut sections: Vec<ItemSection> = Vec::new();
    let mut urls: Vec<ItemUrl> = Vec::new();
    let mut icon: Option<ItemIcon> = None;
    let passkeys = if cipher.cipher_type == 1 {
        remote_passkeys
    } else {
        Vec::new()
    };

    let mut native_category_override: Option<ItemCategory> = None;
    if cipher.cipher_type == 1 {
        for cf in &cipher.fields {
            if dec_opt(usk, cf.name.as_deref()).trim() == "_ks_category" {
                let raw_cat = dec_opt(usk, cf.value.as_deref());
                match raw_cat.trim().to_ascii_lowercase().as_str() {
                    "password" => native_category_override = Some(ItemCategory::Password),
                    "passkey" => native_category_override = Some(ItemCategory::Passkey),
                    _ => {}
                }
            }
        }
    }

    let category = match cipher.cipher_type {
        1 => {
            let mut primary_fields = Vec::new();
            if let Some(login) = &cipher.login {
                let username = dec_opt(usk, login.username.as_deref());
                let password = dec_opt(usk, login.password.as_deref());
                let totp = dec_opt(usk, login.totp.as_deref());

                match native_category_override {
                    Some(ItemCategory::Password) => {
                        if !username.is_empty() {
                            primary_fields.push(ItemField {
                                id: format!("f-user-{}", cipher.id),
                                label: "用户名".to_string(),
                                field_type: FieldType::Text,
                                value: username,
                                sensitive: false,
                                copyable: true,
                                purpose: Some(FieldPurpose::Username),
                                linked_id: None,
                            });
                        }
                        primary_fields.push(ItemField {
                            id: format!("f-pass-{}", cipher.id),
                            label: "密码".to_string(),
                            field_type: FieldType::Password,
                            value: password,
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Password),
                            linked_id: None,
                        });
                    }
                    Some(ItemCategory::Passkey) => {
                        if !username.is_empty() {
                            primary_fields.push(ItemField {
                                id: format!("f-user-{}", cipher.id),
                                label: "用户名".to_string(),
                                field_type: FieldType::Text,
                                value: username,
                                sensitive: false,
                                copyable: true,
                                purpose: Some(FieldPurpose::Username),
                                linked_id: None,
                            });
                        }
                        if !password.is_empty() {
                            primary_fields.push(ItemField {
                                id: format!("f-pass-{}", cipher.id),
                                label: "密码".to_string(),
                                field_type: FieldType::Password,
                                value: password,
                                sensitive: true,
                                copyable: true,
                                purpose: Some(FieldPurpose::Password),
                                linked_id: None,
                            });
                        }
                    }
                    _ => {
                        primary_fields.push(ItemField {
                            id: format!("f-user-{}", cipher.id),
                            label: "用户名".to_string(),
                            field_type: FieldType::Text,
                            value: username,
                            sensitive: false,
                            copyable: true,
                            purpose: Some(FieldPurpose::Username),
                            linked_id: None,
                        });
                        primary_fields.push(ItemField {
                            id: format!("f-pass-{}", cipher.id),
                            label: "密码".to_string(),
                            field_type: FieldType::Password,
                            value: password,
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Password),
                            linked_id: None,
                        });
                    }
                }
                if !totp.is_empty() {
                    primary_fields.push(ItemField {
                        id: format!("f-totp-{}", cipher.id),
                        label: "一次性密码".to_string(),
                        field_type: FieldType::Totp,
                        value: totp,
                        sensitive: true,
                        copyable: true,
                        purpose: Some(FieldPurpose::Totp),
                        linked_id: None,
                    });
                }

                for (idx, u) in login.uris.iter().enumerate() {
                    let uri = dec_opt(usk, u.uri.as_deref());
                    if !uri.is_empty() {
                        if icon.is_none() {
                            let host = extract_domain(&uri);
                            if !host.is_empty() {
                                icon = Some(ItemIcon::Domain { host });
                            }
                        }
                        urls.push(ItemUrl {
                            id: format!("u-{}-{idx}", cipher.id),
                            uri,
                            label: None,
                            match_rule: map_bw_uri_match(u.uri_match),
                        });
                    }
                }
            }
            sections.push(ItemSection {
                id: format!("sec-main-{}", cipher.id),
                title: String::new(),
                fields: primary_fields,
            });
            native_category_override.unwrap_or(ItemCategory::Login)
        }
        3 => {
            let mut card_fields = Vec::new();
            let mut billing_fields = Vec::new();
            if let Some(card) = &cipher.card {
                let holder = dec_opt(usk, card.cardholder_name.as_deref());
                let number = dec_opt(usk, card.number.as_deref());
                let exp_month = dec_opt(usk, card.exp_month.as_deref());
                let exp_year = dec_opt(usk, card.exp_year.as_deref());
                let code = dec_opt(usk, card.code.as_deref());
                let brand = dec_opt(usk, card.brand.as_deref());

                let expiry = match (exp_year.trim(), exp_month.trim()) {
                    ("", "") => String::new(),
                    (y, m) if !y.is_empty() && !m.is_empty() => {
                        let mm = if m.len() == 1 {
                            format!("0{m}")
                        } else {
                            m.to_string()
                        };
                        format!("{y}-{mm}")
                    }
                    (y, m) => format!("{y}{m}"),
                };

                card_fields.push(ItemField {
                    id: format!("f-holder-{}", cipher.id),
                    label: "持卡人".to_string(),
                    field_type: FieldType::Text,
                    value: holder,
                    sensitive: false,
                    copyable: true,
                    purpose: None,
                    linked_id: None,
                });
                card_fields.push(ItemField {
                    id: format!("f-num-{}", cipher.id),
                    label: "卡号".to_string(),
                    field_type: FieldType::Number,
                    value: number,
                    sensitive: true,
                    copyable: true,
                    purpose: Some(FieldPurpose::CardNumber),
                    linked_id: None,
                });
                card_fields.push(ItemField {
                    id: format!("f-exp-{}", cipher.id),
                    label: "有效期".to_string(),
                    field_type: FieldType::MonthYear,
                    value: expiry,
                    sensitive: false,
                    copyable: true,
                    purpose: Some(FieldPurpose::CardExpiry),
                    linked_id: None,
                });
                card_fields.push(ItemField {
                    id: format!("f-cvv-{}", cipher.id),
                    label: "安全码 CVV".to_string(),
                    field_type: FieldType::Password,
                    value: code,
                    sensitive: true,
                    copyable: true,
                    purpose: Some(FieldPurpose::CardCvv),
                    linked_id: None,
                });
                if !brand.is_empty() {
                    billing_fields.push(ItemField {
                        id: format!("f-brand-{}", cipher.id),
                        label: "卡组织".to_string(),
                        field_type: FieldType::Text,
                        value: brand,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
            }
            sections.push(ItemSection {
                id: format!("sec-main-{}", cipher.id),
                title: String::new(),
                fields: card_fields,
            });
            if !billing_fields.is_empty() {
                sections.push(ItemSection {
                    id: format!("sec-billing-{}", cipher.id),
                    title: "卡片信息".to_string(),
                    fields: billing_fields,
                });
            }
            ItemCategory::CreditCard
        }
        4 => {
            let mut main_fields = Vec::new();
            let mut contact_fields = Vec::new();
            let mut id_fields = Vec::new();
            if let Some(idn) = &cipher.identity {
                let first = dec_opt(usk, idn.first_name.as_deref());
                let last = dec_opt(usk, idn.last_name.as_deref());
                let company = dec_opt(usk, idn.company.as_deref());
                let email = dec_opt(usk, idn.email.as_deref());
                let phone = dec_opt(usk, idn.phone.as_deref());
                let addr = [
                    dec_opt(usk, idn.address1.as_deref()),
                    dec_opt(usk, idn.address2.as_deref()),
                    dec_opt(usk, idn.city.as_deref()),
                    dec_opt(usk, idn.country.as_deref()),
                ]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
                let ssn = dec_opt(usk, idn.ssn.as_deref());
                let passport = dec_opt(usk, idn.passport_number.as_deref());
                let license = dec_opt(usk, idn.license_number.as_deref());

                if !first.is_empty() {
                    main_fields.push(ItemField {
                        id: format!("f-fn-{}", cipher.id),
                        label: "名".to_string(),
                        field_type: FieldType::Text,
                        value: first,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !last.is_empty() {
                    main_fields.push(ItemField {
                        id: format!("f-ln-{}", cipher.id),
                        label: "姓".to_string(),
                        field_type: FieldType::Text,
                        value: last,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !company.is_empty() {
                    main_fields.push(ItemField {
                        id: format!("f-co-{}", cipher.id),
                        label: "公司".to_string(),
                        field_type: FieldType::Text,
                        value: company,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !email.is_empty() {
                    contact_fields.push(ItemField {
                        id: format!("f-em-{}", cipher.id),
                        label: "邮箱".to_string(),
                        field_type: FieldType::Email,
                        value: email,
                        sensitive: false,
                        copyable: true,
                        purpose: Some(FieldPurpose::Username),
                        linked_id: None,
                    });
                }
                if !phone.is_empty() {
                    contact_fields.push(ItemField {
                        id: format!("f-ph-{}", cipher.id),
                        label: "电话".to_string(),
                        field_type: FieldType::Phone,
                        value: phone,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !addr.is_empty() {
                    contact_fields.push(ItemField {
                        id: format!("f-ad-{}", cipher.id),
                        label: "地址".to_string(),
                        field_type: FieldType::Address,
                        value: addr,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !ssn.is_empty() {
                    id_fields.push(ItemField {
                        id: format!("f-ssn-{}", cipher.id),
                        label: "身份证/社保号".to_string(),
                        field_type: FieldType::Text,
                        value: ssn,
                        sensitive: true,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !passport.is_empty() {
                    id_fields.push(ItemField {
                        id: format!("f-pp-{}", cipher.id),
                        label: "护照号".to_string(),
                        field_type: FieldType::Text,
                        value: passport,
                        sensitive: true,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !license.is_empty() {
                    id_fields.push(ItemField {
                        id: format!("f-lic-{}", cipher.id),
                        label: "驾照号".to_string(),
                        field_type: FieldType::Text,
                        value: license,
                        sensitive: true,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
            }
            if !main_fields.is_empty() {
                sections.push(ItemSection {
                    id: format!("sec-main-{}", cipher.id),
                    title: String::new(),
                    fields: main_fields,
                });
            }
            if !contact_fields.is_empty() {
                sections.push(ItemSection {
                    id: format!("sec-contact-{}", cipher.id),
                    title: "联系方式".to_string(),
                    fields: contact_fields,
                });
            }
            if !id_fields.is_empty() {
                sections.push(ItemSection {
                    id: format!("sec-id-{}", cipher.id),
                    title: "证件号码".to_string(),
                    fields: id_fields,
                });
            }
            ItemCategory::Identity
        }
        5 => {
            let mut ssh_fields = Vec::new();
            if let Some(ssh) = &cipher.ssh_key {
                let private_key = dec_opt(usk, ssh.private_key.as_deref());
                let public_key = dec_opt(usk, ssh.public_key.as_deref());
                let mut fingerprint = dec_opt(usk, ssh.key_fingerprint.as_deref());
                if fingerprint.trim().is_empty() && !public_key.trim().is_empty() {
                    fingerprint =
                        crate::ssh::ssh_fingerprint_from_public(&public_key).unwrap_or_default();
                }
                if !public_key.is_empty() {
                    ssh_fields.push(ItemField {
                        id: format!("f-ssh-pub-{}", cipher.id),
                        label: "公钥".to_string(),
                        field_type: FieldType::SshPublicKey,
                        value: public_key,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !private_key.is_empty() {
                    ssh_fields.push(ItemField {
                        id: format!("f-ssh-priv-{}", cipher.id),
                        label: "私钥".to_string(),
                        field_type: FieldType::SshPrivateKey,
                        value: private_key,
                        sensitive: true,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
                if !fingerprint.is_empty() {
                    ssh_fields.push(ItemField {
                        id: format!("f-ssh-fp-{}", cipher.id),
                        label: "指纹".to_string(),
                        field_type: FieldType::Text,
                        value: fingerprint,
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    });
                }
            }
            sections.push(ItemSection {
                id: format!("sec-main-{}", cipher.id),
                title: String::new(),
                fields: ssh_fields,
            });
            icon = Some(ItemIcon::Preset {
                name: "terminal".to_string(),
                color: "#0F766E".to_string(),
            });
            ItemCategory::SshKey
        }
        _ => ItemCategory::SecureNote,
    };

    let mut sso_provider: Option<String> = None;
    let mut linked_item_ids: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();
    let mut archived = false;
    let mut watchtower = WatchtowerFlags::default();
    if !cipher.fields.is_empty() {
        let mut custom = Vec::new();
        for (idx, cf) in cipher.fields.iter().enumerate() {
            let label = dec_opt(usk, cf.name.as_deref());
            let value = dec_opt(usk, cf.value.as_deref());
            if label == "_ks_sso_provider" {
                let clean = value.trim().to_string();
                if !clean.is_empty() {
                    sso_provider = Some(clean);
                }
                continue;
            }
            if label == "_ks_linked_items" {
                linked_item_ids = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                continue;
            }
            if label == "_ks_tags" {
                let parsed = serde_json::from_str::<Vec<String>>(&value)
                    .unwrap_or_else(|_| value.split(',').map(str::to_string).collect());
                tags = normalize_tags(&parsed);
                continue;
            }
            if label == "_ks_archived" {
                archived = value.trim().eq_ignore_ascii_case("true");
                continue;
            }
            if label == "_ks_watchtower" {
                watchtower = serde_json::from_str::<WatchtowerFlags>(&value).unwrap_or_default();
                continue;
            }
            if label == "_ks_category" {
                continue;
            }
            let effective_label = if label.is_empty() {
                format!("字段 {}", idx + 1)
            } else {
                label
            };
            let item_field = match cf.field_type {
                2 => ItemField {
                    id: format!("f-bw-{}-{idx}", cipher.id),
                    label: effective_label,
                    field_type: FieldType::Boolean,
                    value: if value.trim().eq_ignore_ascii_case("true") {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    },
                    sensitive: false,
                    copyable: false,
                    purpose: None,
                    linked_id: None,
                },
                3 => ItemField {
                    id: format!("f-bw-{}-{idx}", cipher.id),
                    label: effective_label,
                    field_type: FieldType::Linked,
                    value: String::new(),
                    sensitive: false,
                    copyable: false,
                    purpose: None,
                    linked_id: cf.linked_id,
                },
                _ => {
                    let sensitive = cf.field_type == 1;
                    let is_recovery = is_recovery_codes_label(&effective_label);
                    let is_ssh_pass = cipher.cipher_type == 5 && is_ssh_passphrase_label(&effective_label);
                    let is_multiline = !is_ssh_pass
                        && (value.contains('\n')
                            || value.contains('\r')
                            || is_recovery
                            || is_multiline_label(&effective_label));
                    ItemField {
                        id: format!("f-bw-{}-{idx}", cipher.id),
                        label: effective_label,
                        field_type: if is_ssh_pass {
                            FieldType::Password
                        } else if is_multiline {
                            FieldType::Multiline
                        } else if sensitive {
                            FieldType::Password
                        } else {
                            FieldType::Text
                        },
                        value,
                        sensitive: sensitive || is_ssh_pass,
                        copyable: true,
                        purpose: if is_recovery {
                            Some(FieldPurpose::RecoveryCodes)
                        } else if is_ssh_pass {
                            Some(FieldPurpose::Password)
                        } else {
                            None
                        },
                        linked_id: None,
                    }
                }
            };
            let is_recovery = item_field.purpose == Some(FieldPurpose::RecoveryCodes);
            let is_ssh_pass =
                cipher.cipher_type == 5 && item_field.purpose == Some(FieldPurpose::Password);
            if (is_recovery || is_ssh_pass)
                && sections.first().is_some_and(|s| s.title.is_empty())
            {
                sections[0].fields.push(item_field);
            } else {
                custom.push(item_field);
            }
        }
        if !custom.is_empty() {
            sections.push(ItemSection {
                id: format!("sec-bw-fields-{}", cipher.id),
                title: "自定义字段".to_string(),
                fields: custom,
            });
        }
    }

    let password_history = cipher
        .password_history
        .iter()
        .filter_map(|h| {
            let pw = dec_opt(usk, h.password.as_deref());
            if pw.is_empty() {
                None
            } else {
                Some(PasswordHistoryEntry {
                    value: pw,
                    changed_at: h.last_used_date.clone().unwrap_or_else(|| updated_at.clone()),
                })
            }
        })
        .collect();

    Ok(ItemDetail {
        id: cipher.id.clone(),
        vault_id,
        title,
        favorite: cipher.favorite,
        deleted_at: cipher.deleted_date.clone(),
        payload: ItemPayload {
            schema: ITEM_SCHEMA_V1.to_string(),
            category,
            subtitle: None,
            icon,
            tags,
            urls,
            sections,
            passkeys,
            notes: notes_dec,
            password_history,
            watchtower,
            archived,
            reprompt,
            sso_provider,
            linked_item_ids,
            attachments: remote_attachments,
            created_at,
            updated_at,
            extra: serde_json::Map::new(),
        },
    })
}

fn is_keysmith_envelope_notes(notes: &str) -> bool {
    serde_json::from_str::<ItemPayload>(notes)
        .map(|p| p.schema == ITEM_SCHEMA_V1)
        .unwrap_or(false)
}

fn is_keysmith_envelope_cipher(cipher: &CipherDto, usk: &UserSymmetricKey) -> bool {
    let per_cipher_key = decrypt_cipher_key(cipher, usk);
    let eff_key = per_cipher_key.as_ref().unwrap_or(usk);
    let notes_dec = dec_opt(eff_key, cipher.notes.as_deref());
    is_keysmith_envelope_notes(&notes_dec)
}

fn target_bw_cipher_type(category: ItemCategory) -> u8 {
    match category {
        ItemCategory::Passport | ItemCategory::DriverLicense => 4,
        _ => 2,
    }
}

fn native_bw_cipher_type(category: ItemCategory) -> Option<u8> {
    match category {
        ItemCategory::Login | ItemCategory::Password | ItemCategory::Passkey => Some(1),
        ItemCategory::SecureNote => Some(2),
        ItemCategory::CreditCard => Some(3),
        ItemCategory::Identity => Some(4),
        ItemCategory::SshKey => Some(5),
        _ => None,
    }
}

fn native_category_override_tag(category: ItemCategory) -> Option<&'static str> {
    match category {
        ItemCategory::Password => Some("password"),
        ItemCategory::Passkey => Some("passkey"),
        _ => None,
    }
}

fn parse_card_expiry_year_month(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (left, right) = trimmed.split_once('/').or_else(|| trimmed.split_once('-'))?;
    let l = left.trim();
    let r = right.trim();
    if l.len() == 4 && l.bytes().all(|b| b.is_ascii_digit()) {
        let m_num = r.parse::<u32>().ok()?;
        if (1..=12).contains(&m_num) {
            return Some((l.to_string(), format!("{m_num:02}")));
        }
    }
    if (1..=2).contains(&l.len()) && (r.len() == 2 || r.len() == 4) {
        let m_num = l.parse::<u32>().ok()?;
        let y_raw = r.parse::<i32>().ok()?;
        if (1..=12).contains(&m_num) {
            let full_y = if r.len() == 2 { 2000 + y_raw } else { y_raw };
            return Some((full_y.to_string(), format!("{m_num:02}")));
        }
    }
    None
}

fn build_fido2_credentials_dto(
    usk: &UserSymmetricKey,
    passkeys: &[PasskeyCredential],
    existing: Vec<CipherFido2CredentialDto>,
) -> Result<Vec<CipherFido2CredentialDto>, CoreError> {
    struct ExistingEntry {
        eff_id: String,
        norm_id: String,
        raw_bytes: Option<Vec<u8>>,
        dto: Option<CipherFido2CredentialDto>,
    }

    let mut existing_entries: Vec<ExistingEntry> = existing
        .into_iter()
        .enumerate()
        .map(|(idx, f2)| {
            let decoded_id = dec_opt_or_plain(usk, f2.credential_id.as_deref());
            let eff_id = if decoded_id.is_empty() {
                format!("fido2-{idx}")
            } else {
                decoded_id
            };
            let norm_id = normalize_bitwarden_credential_id(&eff_id);
            let raw_bytes = decode_credential_id_bytes(&eff_id)
                .ok()
                .filter(|b| !b.is_empty());
            ExistingEntry {
                eff_id,
                norm_id,
                raw_bytes,
                dto: Some(f2),
            }
        })
        .collect();

    let mut synced_fido2 = Vec::with_capacity(passkeys.len());
    for pk in passkeys {
        let normalized_pk_creation = crate::protocol::normalize_utc_millis_iso(&pk.created_at);
        let pk_norm_id = normalize_bitwarden_credential_id(&pk.credential_id);
        let pk_raw_bytes = decode_credential_id_bytes(&pk.credential_id)
            .ok()
            .filter(|b| !b.is_empty());

        let matched = existing_entries
            .iter_mut()
            .find(|entry| {
                entry.dto.is_some()
                    && (entry.eff_id == pk.credential_id
                        || (!pk_norm_id.is_empty() && entry.norm_id == pk_norm_id)
                        || (pk_raw_bytes.is_some() && entry.raw_bytes == pk_raw_bytes))
            })
            .and_then(|entry| entry.dto.take());

        if let Some(mut prev) = matched {
            prev.counter = enc_opt(usk, &pk.sign_count.to_string())?;
            let repaired_creation = prev
                .creation_date
                .as_deref()
                .map(|s| dec_opt_or_plain(usk, Some(s)))
                .filter(|s| !s.trim().is_empty())
                .map(|s| crate::protocol::normalize_utc_millis_iso(&s))
                .unwrap_or(normalized_pk_creation);
            prev.creation_date = Some(repaired_creation);

            if let Some(raw_cid) = prev.credential_id.as_deref() {
                let dec_cid = dec_opt_or_plain(usk, Some(raw_cid));
                if !dec_cid.trim().is_empty() && !is_bitwarden_credential_id(&dec_cid) {
                    let norm_cid = normalize_bitwarden_credential_id(&dec_cid);
                    if norm_cid != dec_cid && is_bitwarden_credential_id(&norm_cid) {
                        prev.credential_id = enc_opt(usk, &norm_cid)?;
                    }
                }
            }
            if let Some(raw_uh) = prev.user_handle.as_deref() {
                let dec_uh = dec_opt_or_plain(usk, Some(raw_uh));
                if !dec_uh.trim().is_empty() && !is_unpadded_b64u(&dec_uh) {
                    let norm_uh = normalize_bitwarden_user_handle(&dec_uh);
                    if norm_uh != dec_uh && is_unpadded_b64u(&norm_uh) {
                        prev.user_handle = enc_opt(usk, &norm_uh)?;
                    }
                }
            }
            if let Some(raw_kv) = prev.key_value.as_deref() {
                let dec_kv = dec_opt_or_plain(usk, Some(raw_kv));
                if !dec_kv.trim().is_empty() && !is_unpadded_b64u(&dec_kv) {
                    let norm_kv = normalize_bitwarden_key_value(&dec_kv, pk.algorithm);
                    if norm_kv != dec_kv && is_unpadded_b64u(&norm_kv) {
                        prev.key_value = enc_opt(usk, &norm_kv)?;
                    }
                }
            }

            synced_fido2.push(prev);
        } else {
            let alg_name = match pk.algorithm {
                -8 => "EdDSA",
                -257 => "RS256",
                _ => "ECDSA",
            };
            let curve_name = match pk.algorithm {
                -8 => "Ed25519",
                -257 => "RSA",
                _ => "P-256",
            };
            let norm_cid = normalize_bitwarden_credential_id(&pk.credential_id);
            let norm_kv = normalize_bitwarden_key_value(&pk.private_key_pkcs8, pk.algorithm);
            let norm_uh = normalize_bitwarden_user_handle(&pk.user_handle);
            synced_fido2.push(CipherFido2CredentialDto {
                credential_id: enc_opt(usk, &norm_cid)?,
                key_type: enc_opt(usk, "public-key")?,
                key_algorithm: enc_opt(usk, alg_name)?,
                key_curve: enc_opt(usk, curve_name)?,
                key_value: enc_opt(usk, &norm_kv)?,
                rp_id: enc_opt(usk, &pk.rp_id)?,
                rp_name: enc_opt(usk, &pk.rp_name)?,
                counter: enc_opt(usk, &pk.sign_count.to_string())?,
                user_handle: enc_opt(usk, &norm_uh)?,
                user_name: enc_opt(usk, &pk.user_name)?,
                user_display_name: enc_opt(usk, &pk.user_display_name)?,
                discoverable: enc_opt(
                    usk,
                    if pk.discoverable { "true" } else { "false" },
                )?,
                creation_date: Some(normalized_pk_creation),
                extra: Default::default(),
            });
        }
    }
    Ok(synced_fido2)
}

fn is_enc_string(s: &str) -> bool {
    let t = s.trim();
    (t.starts_with("2.") || t.starts_with("0.")) && t.contains('|')
}

/// Normalize legacy Keysmith-encoded `fido2Credentials` fields on a Login cipher so official
/// Bitwarden clients (including Bitwarden iOS `bitwarden-fido` SDK) can parse them cleanly.
/// Returns `Ok(true)` if any field was modified.
pub fn repair_cipher_fido2_for_bitwarden(
    cipher: &mut CipherDto,
    base_key: &UserSymmetricKey,
) -> Result<bool, CoreError> {
    if cipher.cipher_type != 1
        || cipher.deleted_date.is_some()
        || cipher.extra.get("edit").and_then(|v| v.as_bool()) == Some(false)
    {
        return Ok(false);
    }

    let per_cipher_key = decrypt_cipher_key(cipher, base_key);
    if cipher.cipher_key_enc().is_some() && per_cipher_key.is_none() {
        return Ok(false);
    }
    let eff_key = per_cipher_key.as_ref().unwrap_or(base_key);

    let Some(login) = cipher.login.as_mut() else {
        return Ok(false);
    };

    let mut changed = false;
    for cred in &mut login.fido2_credentials {
        if let Some(raw) = cred.user_handle.as_deref() {
            if is_enc_string(raw) {
                if let Ok(plain) = eff_key.decrypt_string(raw) {
                    if !plain.trim().is_empty() && !is_unpadded_b64u(&plain) {
                        let fixed = normalize_bitwarden_user_handle(&plain);
                        if fixed != plain.as_str() && is_unpadded_b64u(&fixed) {
                            cred.user_handle = Some(eff_key.encrypt_string(&fixed)?);
                            changed = true;
                        }
                    }
                }
            }
        }

        if let Some(raw) = cred.credential_id.as_deref() {
            if is_enc_string(raw) {
                if let Ok(plain) = eff_key.decrypt_string(raw) {
                    if !plain.trim().is_empty() && !is_bitwarden_credential_id(&plain) {
                        let fixed = normalize_bitwarden_credential_id(&plain);
                        if fixed != plain.as_str() && is_bitwarden_credential_id(&fixed) {
                            cred.credential_id = Some(eff_key.encrypt_string(&fixed)?);
                            changed = true;
                        }
                    }
                }
            }
        }

        if let Some(raw) = cred.key_value.as_deref() {
            if is_enc_string(raw) {
                if let Ok(plain) = eff_key.decrypt_string(raw) {
                    if !plain.trim().is_empty() && !is_unpadded_b64u(&plain) {
                        let alg_str = dec_opt_or_plain(eff_key, cred.key_algorithm.as_deref())
                            .to_ascii_lowercase();
                        let curve_str = dec_opt_or_plain(eff_key, cred.key_curve.as_deref())
                            .to_ascii_lowercase();
                        let alg = if alg_str.contains("eddsa") || curve_str.contains("ed25519") {
                            COSE_ALG_EDDSA
                        } else {
                            COSE_ALG_ES256
                        };
                        let fixed = normalize_bitwarden_key_value(&plain, alg);
                        if fixed != plain.as_str() && is_unpadded_b64u(&fixed) {
                            cred.key_value = Some(eff_key.encrypt_string(&fixed)?);
                            changed = true;
                        }
                    }
                }
            }
        }

        if let Some(raw) = cred.creation_date.as_deref() {
            if is_enc_string(raw) {
                if let Ok(plain) = eff_key.decrypt_string(raw) {
                    if !plain.trim().is_empty() {
                        cred.creation_date = Some(crate::protocol::normalize_utc_millis_iso(&plain));
                        changed = true;
                    }
                }
            }
        }
    }

    Ok(changed)
}

struct PreparedItemContext {
    title: String,
    now: String,
    created_at: String,
    folder_id: Option<String>,
    clean_sso: Option<String>,
    clean_linked: Vec<String>,
    payload: ItemPayload,
    item: ItemDetail,
}

fn prepare_item_context(
    id: &str,
    draft: &ItemDraft,
    prev_item: Option<&ItemDetail>,
) -> PreparedItemContext {
    let now = Utc::now().to_rfc3339();
    let title = if draft.title.trim().is_empty() {
        "未命名条目".to_string()
    } else {
        draft.title.trim().to_string()
    };

    let mut next_history = draft.password_history.clone();
    if let Some(prev) = prev_item {
        let prev_passwords: Vec<(&str, &str)> = prev
            .payload
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .filter(|f| f.purpose == Some(FieldPurpose::Password) && !f.value.trim().is_empty())
            .map(|f| (f.id.as_str(), f.value.as_str()))
            .collect();

        for (fid, old_val) in prev_passwords {
            let new_val = draft
                .sections
                .iter()
                .flat_map(|s| s.fields.iter())
                .find(|f| f.id == fid)
                .map(|f| f.value.as_str());
            if let Some(nv) = new_val {
                if !nv.trim().is_empty()
                    && nv != old_val
                    && !next_history.iter().any(|h| h.value == old_val)
                {
                    next_history.insert(
                        0,
                        PasswordHistoryEntry {
                            value: old_val.to_string(),
                            changed_at: now.clone(),
                        },
                    );
                }
            }
        }
    }
    next_history.truncate(20);

    let created_at = prev_item
        .map(|p| p.payload.created_at.clone())
        .unwrap_or_else(|| now.clone());

    let attachments = prev_item
        .map(|p| p.payload.attachments.clone())
        .unwrap_or_default();

    let folder_id = if draft.vault_id == DEFAULT_PERSONAL_VAULT_ID || draft.vault_id.trim().is_empty()
    {
        None
    } else {
        Some(draft.vault_id.clone())
    };

    let clean_sso = draft
        .sso_provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let clean_linked: Vec<String> = draft
        .linked_item_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != id)
        .collect();

    let payload = ItemPayload {
        schema: ITEM_SCHEMA_V1.to_string(),
        category: draft.category,
        subtitle: draft.subtitle.clone(),
        icon: draft.icon.clone(),
        tags: draft.tags.clone(),
        urls: draft.urls.clone(),
        sections: draft.sections.clone(),
        passkeys: draft.passkeys.clone(),
        notes: draft.notes.clone(),
        password_history: next_history,
        watchtower: draft.watchtower,
        archived: draft.archived,
        reprompt: draft.reprompt,
        sso_provider: clean_sso.clone(),
        linked_item_ids: clean_linked.clone(),
        attachments,
        created_at: created_at.clone(),
        updated_at: now.clone(),
        extra: prev_item
            .map(|p| p.payload.extra.clone())
            .unwrap_or_default(),
    };

    let item = ItemDetail {
        id: id.to_string(),
        vault_id: folder_id
            .clone()
            .unwrap_or_else(|| DEFAULT_PERSONAL_VAULT_ID.to_string()),
        title: title.clone(),
        favorite: draft.favorite,
        deleted_at: prev_item.and_then(|p| p.deleted_at.clone()),
        payload: payload.clone(),
    };

    PreparedItemContext {
        title,
        now,
        created_at,
        folder_id,
        clean_sso,
        clean_linked,
        payload,
        item,
    }
}

fn encode_keysmith_envelope_from_context(
    id: &str,
    draft: &ItemDraft,
    prev_cipher: Option<&CipherDto>,
    usk: &UserSymmetricKey,
    ctx: PreparedItemContext,
) -> Result<(CipherDto, ItemDetail), CoreError> {
    let payload_json = serde_json::to_string(&ctx.payload)
        .map_err(|e| CoreError::Internal(format!("序列化 ItemPayload 失败: {e}")))?;

    let bw_type = target_bw_cipher_type(draft.category);
    let mut cipher = prev_cipher.cloned().unwrap_or_else(|| CipherDto {
        id: id.to_string(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        cipher_type: bw_type,
        name: None,
        notes: None,
        favorite: false,
        login: None,
        secure_note: None,
        card: None,
        identity: None,
        ssh_key: None,
        fields: Vec::new(),
        password_history: Vec::new(),
        attachments: Vec::new(),
        reprompt: Some(0),
        revision_date: None,
        creation_date: Some(ctx.created_at),
        deleted_date: None,
        extra: Default::default(),
    });

    let per_cipher_key = prev_cipher.and_then(|p| decrypt_cipher_key(p, usk));
    let eff_key = per_cipher_key.as_ref().unwrap_or(usk);

    cipher.id = id.to_string();
    cipher.folder_id = ctx.folder_id;
    cipher.cipher_type = bw_type;
    cipher.favorite = draft.favorite;
    cipher.reprompt = Some(if draft.reprompt { 1 } else { 0 });
    cipher.name = Some(eff_key.encrypt_string(&ctx.title)?);
    cipher.notes = Some(eff_key.encrypt_string(&payload_json)?);
    if bw_type == 4 {
        cipher.secure_note = None;
        cipher.identity = Some(CipherIdentityDto::default());
    } else {
        cipher.secure_note = Some(CipherSecureNoteDto { note_type: 0 });
        cipher.identity = None;
    }
    cipher.login = None;
    cipher.card = None;
    cipher.ssh_key = None;
    cipher.fields.clear();
    cipher.revision_date = Some(ctx.now);

    Ok((cipher, ctx.item))
}

/// Encode an `ItemDraft` unconditionally into a Keysmith Schema v1 envelope cipher (`type = 2` / `4`).
/// Used as a compatibility fallback when a remote Bitwarden/Vaultwarden server rejects or strips native `sshKey`.
pub fn draft_to_keysmith_envelope_cipher(
    id: &str,
    draft: &ItemDraft,
    prev_cipher: Option<&CipherDto>,
    prev_item: Option<&ItemDetail>,
    usk: &UserSymmetricKey,
) -> Result<(CipherDto, ItemDetail), CoreError> {
    let ctx = prepare_item_context(id, draft, prev_item);
    encode_keysmith_envelope_from_context(id, draft, prev_cipher, usk, ctx)
}

fn encode_native_cipher_from_context(
    id: &str,
    bw_type: u8,
    draft: &ItemDraft,
    prev_cipher: Option<&CipherDto>,
    base_usk: &UserSymmetricKey,
    ctx: PreparedItemContext,
) -> Result<(CipherDto, ItemDetail), CoreError> {
    let per_cipher_key = prev_cipher.and_then(|p| decrypt_cipher_key(p, base_usk));
    let eff_key = per_cipher_key.as_ref().unwrap_or(base_usk);

    let mut next = prev_cipher.cloned().unwrap_or_else(|| CipherDto {
        id: id.to_string(),
        organization_id: None,
        folder_id: None,
        collection_ids: Vec::new(),
        cipher_type: bw_type,
        name: None,
        notes: None,
        favorite: false,
        login: None,
        secure_note: None,
        card: None,
        identity: None,
        ssh_key: None,
        fields: Vec::new(),
        password_history: Vec::new(),
        attachments: Vec::new(),
        reprompt: Some(0),
        revision_date: None,
        creation_date: Some(ctx.created_at.clone()),
        deleted_date: None,
        extra: Default::default(),
    });

    next.id = id.to_string();
    next.folder_id = ctx.folder_id;
    next.cipher_type = bw_type;
    next.favorite = draft.favorite;
    next.reprompt = Some(if draft.reprompt { 1 } else { 0 });
    next.name = Some(eff_key.encrypt_string(&ctx.title)?);
    next.notes = enc_opt(eff_key, &draft.notes)?;
    next.revision_date = Some(ctx.now);
    if next.creation_date.is_none() {
        next.creation_date = Some(ctx.created_at);
    }

    let all_fields: Vec<&ItemField> = draft
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .collect();
    let mut consumed = vec![false; all_fields.len()];

    let prev_login = next.login.take();
    let prev_card = next.card.take();
    let prev_identity = next.identity.take();
    next.secure_note = None;
    next.ssh_key = None;

    match bw_type {
        1 => {
            let mut login = prev_login.unwrap_or_default();
            let username = take_native_field(&all_fields, &mut consumed, |f| {
                f.purpose == Some(FieldPurpose::Username)
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            let password = take_native_field(&all_fields, &mut consumed, |f| {
                f.purpose == Some(FieldPurpose::Password)
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            let totp = take_native_field(&all_fields, &mut consumed, |f| {
                f.field_type == FieldType::Totp || f.purpose == Some(FieldPurpose::Totp)
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");

            login.username = enc_opt(eff_key, username)?;
            login.password = enc_opt(eff_key, password)?;
            login.totp = enc_opt(eff_key, totp)?;
            login.uris = draft
                .urls
                .iter()
                .filter(|u| !u.uri.trim().is_empty())
                .map(|u| {
                    Ok(CipherLoginUriDto {
                        uri: Some(eff_key.encrypt_string(&u.uri)?),
                        uri_match: unmap_bw_uri_match(u.match_rule),
                        extra: Default::default(),
                    })
                })
                .collect::<Result<Vec<_>, CoreError>>()?;
            let prev_f2 = std::mem::take(&mut login.fido2_credentials);
            login.fido2_credentials =
                build_fido2_credentials_dto(eff_key, &draft.passkeys, prev_f2)?;
            next.login = Some(login);
        }
        2 => {
            next.secure_note = Some(CipherSecureNoteDto { note_type: 0 });
        }
        3 => {
            let mut card = prev_card.unwrap_or_default();
            let holder = take_native_field(&all_fields, &mut consumed, |f| {
                let lower = f.label.to_ascii_lowercase();
                f.id.starts_with("f-holder-")
                    || f.label.contains("持卡人")
                    || lower.contains("cardholder")
                    || f.label.contains("カード名義人")
                    || f.label.contains("카드 소유자")
                    || lower.contains("titulaire")
                    || lower.contains("karteninhaber")
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            card.cardholder_name = enc_opt(eff_key, holder)?;

            let number = take_native_field(&all_fields, &mut consumed, |f| {
                f.purpose == Some(FieldPurpose::CardNumber)
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            card.number = enc_opt(eff_key, number)?;

            let code = take_native_field(&all_fields, &mut consumed, |f| {
                f.purpose == Some(FieldPurpose::CardCvv)
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            card.code = enc_opt(eff_key, code)?;

            if let Some(f) = take_native_field(&all_fields, &mut consumed, |f| {
                f.purpose == Some(FieldPurpose::CardExpiry)
            }) {
                if let Some((y, m)) = parse_card_expiry_year_month(&f.value) {
                    card.exp_year = enc_opt(eff_key, &y)?;
                    card.exp_month = enc_opt(eff_key, &m)?;
                } else {
                    card.exp_year = None;
                    card.exp_month = None;
                }
            } else {
                card.exp_year = None;
                card.exp_month = None;
            }

            let brand = take_native_field(&all_fields, &mut consumed, |f| {
                let lower = f.label.to_ascii_lowercase();
                f.id.starts_with("f-brand-")
                    || f.label == "卡组织"
                    || f.label == "卡类型"
                    || f.label == "卡片類型"
                    || f.label == "カード種類"
                    || f.label == "카드 종류"
                    || lower.contains("brand")
                    || lower == "card type"
                    || lower == "type de carte"
                    || lower == "kartentyp"
                    || lower == "tipo de tarjeta"
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            card.brand = enc_opt(eff_key, brand)?;
            next.card = Some(card);
        }
        4 => {
            let mut identity = prev_identity.unwrap_or_default();
            let first = take_native_field(&all_fields, &mut consumed, |f| {
                let lower = f.label.to_ascii_lowercase();
                f.id.starts_with("f-fn-")
                    || f.label == "名"
                    || f.label == "이름"
                    || lower.contains("first name")
                    || lower == "prénom"
                    || lower == "vorname"
                    || lower == "nombre"
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.first_name = enc_opt(eff_key, first)?;

            let last = take_native_field(&all_fields, &mut consumed, |f| {
                let lower = f.label.to_ascii_lowercase();
                f.id.starts_with("f-ln-")
                    || f.label == "姓"
                    || f.label == "성"
                    || lower.contains("last name")
                    || lower == "nom"
                    || lower == "nachname"
                    || lower == "apellidos"
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.last_name = enc_opt(eff_key, last)?;

            let company = take_native_field(&all_fields, &mut consumed, |f| {
                let lower = f.label.to_ascii_lowercase();
                f.id.starts_with("f-co-")
                    || f.label.contains("公司")
                    || f.label.contains("会社")
                    || f.label.contains("회사")
                    || lower.contains("company")
                    || lower.contains("entreprise")
                    || lower.contains("firma")
                    || lower.contains("empresa")
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.company = enc_opt(eff_key, company)?;

            let email = take_native_field(&all_fields, &mut consumed, |f| {
                f.id.starts_with("f-em-") || f.field_type == FieldType::Email
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.email = enc_opt(eff_key, email)?;

            let phone = take_native_field(&all_fields, &mut consumed, |f| {
                f.id.starts_with("f-ph-") || f.field_type == FieldType::Phone
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.phone = enc_opt(eff_key, phone)?;

            let prev_addr = [
                dec_opt(eff_key, identity.address1.as_deref()),
                dec_opt(eff_key, identity.address2.as_deref()),
                dec_opt(eff_key, identity.city.as_deref()),
                dec_opt(eff_key, identity.country.as_deref()),
            ]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
            if let Some(f) = take_native_field(&all_fields, &mut consumed, |f| {
                f.id.starts_with("f-ad-") || f.field_type == FieldType::Address
            }) {
                if f.value != prev_addr {
                    identity.address1 = enc_opt(eff_key, &f.value)?;
                    identity.address2 = None;
                    identity.city = None;
                    identity.country = None;
                }
            } else {
                identity.address1 = None;
                identity.address2 = None;
                identity.city = None;
                identity.country = None;
            }

            let ssn = take_native_field(&all_fields, &mut consumed, |f| {
                let lower = f.label.to_ascii_lowercase();
                f.id.starts_with("f-ssn-")
                    || f.label.contains("身份证")
                    || f.label.contains("身分證")
                    || f.label.contains("社保")
                    || f.label.contains("マイナンバー")
                    || f.label.contains("주민등록번호")
                    || lower.contains("ssn")
                    || lower.contains("sécurité sociale")
                    || lower.contains("ausweisnummer")
                    || lower.contains("documento nacional")
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.ssn = enc_opt(eff_key, ssn)?;

            let passport = take_native_field(&all_fields, &mut consumed, |f| {
                f.id.starts_with("f-pp-")
                    || f.label == "护照号"
                    || f.label.to_ascii_lowercase().contains("passport")
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.passport_number = enc_opt(eff_key, passport)?;

            let license = take_native_field(&all_fields, &mut consumed, |f| {
                f.id.starts_with("f-lic-")
                    || f.label == "驾照号"
                    || f.label.to_ascii_lowercase().contains("license")
            })
            .map(|f| f.value.as_str())
            .unwrap_or("");
            identity.license_number = enc_opt(eff_key, license)?;
            next.identity = Some(identity);
        }
        5 => {
            next.ssh_key = Some(encode_native_ssh_key_dto(&all_fields, &mut consumed, eff_key)?);
        }
        _ => {}
    }

    let clean_tags = normalize_tags(&draft.tags);
    let category_override = if bw_type == 1 {
        native_category_override_tag(draft.category)
    } else {
        None
    };

    next.fields = collect_unconsumed_native_fields(
        &all_fields,
        &consumed,
        ctx.clean_sso.as_deref(),
        &ctx.clean_linked,
        &clean_tags,
        draft.archived,
        draft.watchtower,
        category_override,
        eff_key,
    )?;

    next.password_history = ctx
        .payload
        .password_history
        .iter()
        .map(|h| {
            Ok(CipherPasswordHistoryDto {
                password: Some(eff_key.encrypt_string(&h.value)?),
                last_used_date: Some(h.changed_at.clone()),
            })
        })
        .collect::<Result<Vec<_>, CoreError>>()?;

    let canonical_item = cipher_to_item(&next, base_usk)?;
    Ok((next, canonical_item))
}

/// Encode an `ItemDraft` into a `CipherDto` for local storage and Vaultwarden upload.
pub fn draft_to_cipher(
    id: &str,
    draft: &ItemDraft,
    prev_cipher: Option<&CipherDto>,
    prev_item: Option<&ItemDetail>,
    usk: &UserSymmetricKey,
) -> Result<(CipherDto, ItemDetail), CoreError> {
    let ctx = prepare_item_context(id, draft, prev_item);

    let native_target_type = if is_keysmith_envelope_notes(&draft.notes) {
        None
    } else if let Some(prev) = prev_cipher {
        if !is_keysmith_envelope_cipher(prev, usk) {
            Some(prev.cipher_type)
        } else if draft.category == ItemCategory::SshKey {
            None
        } else {
            native_bw_cipher_type(draft.category)
        }
    } else {
        native_bw_cipher_type(draft.category)
    };

    if let Some(bw_type) = native_target_type {
        return encode_native_cipher_from_context(id, bw_type, draft, prev_cipher, usk, ctx);
    }

    encode_keysmith_envelope_from_context(id, draft, prev_cipher, usk, ctx)
}

pub fn new_uuid() -> String {
    Uuid::new_v4().to_string()
}

pub fn decode_send_dto(
    dto: &SendDto,
    usk: &UserSymmetricKey,
    server_url: &str,
) -> Result<(SendItem, Zeroizing<[u8; 16]>), CoreError> {
    let key_enc = dto
        .key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CoreError::Crypto("Send 缺少密钥字段".to_string()))?;
    let key_raw = decrypt_bytes_authenticated(key_enc, usk.enc_key(), usk.mac_key())?;
    let seed_arr: [u8; 16] = (*key_raw)
        .clone()
        .try_into()
        .map_err(|_| CoreError::Crypto("Send 密钥长度必须为 16 字节".to_string()))?;
    let seed = Zeroizing::new(seed_arr);
    let send_key = derive_send_key(&seed)?;

    let name = {
        let dec = dec_opt(&send_key, dto.name.as_deref());
        if dec.trim().is_empty() {
            let fallback = dec_opt(usk, dto.name.as_deref());
            if fallback.trim().is_empty() {
                "未命名 Send".to_string()
            } else {
                fallback
            }
        } else {
            dec
        }
    };

    let notes = dto
        .notes
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|enc| {
            usk.decrypt_string(enc)
                .or_else(|_| send_key.decrypt_string(enc))
                .ok()
                .map(|z| z.to_string())
        });

    let send_type = if dto.send_type == 1 {
        SendType::File
    } else {
        SendType::Text
    };

    let (text, hidden) = if send_type == SendType::Text {
        let t = dto
            .text
            .as_ref()
            .and_then(|tx| tx.text.as_deref())
            .map(|enc| send_key.decrypt_string(enc).map(|z| z.to_string()).unwrap_or_default());
        let h = dto.text.as_ref().map(|tx| tx.hidden).unwrap_or(false);
        (t, h)
    } else {
        (None, false)
    };

    let (file_name, file_size, file_size_name) = if send_type == SendType::File {
        if let Some(f) = &dto.file {
            let fname = f
                .file_name
                .as_deref()
                .map(|enc| dec_opt_or_plain(&send_key, Some(enc)))
                .filter(|s| !s.is_empty());
            let sz = f.size_bytes();
            let sz_name = f
                .size_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format_size_bytes(sz));
            (fname, Some(sz), Some(sz_name))
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    let revision_date = dto
        .revision_date
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let share_url = if dto.access_id.trim().is_empty() {
        String::new()
    } else {
        build_send_share_url(server_url, &dto.access_id, &seed)
    };

    let item = SendItem {
        id: dto.id.clone(),
        access_id: dto.access_id.clone(),
        send_type,
        name,
        notes,
        text,
        hidden,
        file_name,
        file_size,
        file_size_name,
        share_url,
        max_access_count: dto.max_access_count,
        access_count: dto.access_count,
        expiration_date: dto.expiration_date.clone(),
        deletion_date: dto.deletion_date.clone(),
        revision_date,
        disabled: dto.disabled,
        hide_email: dto.hide_email,
        has_password: dto.has_password(),
    };

    Ok((item, seed))
}

#[allow(clippy::too_many_arguments)]
pub fn encode_send_payload(
    send_type: SendType,
    name: &str,
    notes: Option<&str>,
    text: Option<(&str, bool)>,
    file: Option<(&str, u64)>,
    max_access_count: Option<u32>,
    expiration_date: Option<&str>,
    deletion_date: &str,
    password: Option<&str>,
    disabled: bool,
    hide_email: bool,
    seed: &[u8; 16],
    usk: &UserSymmetricKey,
) -> Result<SendCreateUpdatePayload, CoreError> {
    let send_key = derive_send_key(seed)?;
    let key_enc = encrypt_bytes(seed, usk.enc_key(), usk.mac_key())?;
    let name_enc = send_key.encrypt_string(name.trim())?;
    let notes_enc = match notes.map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => Some(usk.encrypt_string(n)?),
        None => None,
    };
    let password_hash = password
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|pw| hash_send_password(pw, seed));

    let (text_dto, file_dto, file_length, type_code) = match send_type {
        SendType::Text => {
            let (raw_text, hidden) = text.unwrap_or(("", false));
            let text_enc = send_key.encrypt_string(raw_text)?;
            (
                Some(SendTextDto {
                    text: Some(text_enc),
                    hidden,
                    extra: Default::default(),
                }),
                None,
                None,
                0u8,
            )
        }
        SendType::File => {
            let (fname, size) = file.unwrap_or(("file.bin", 0));
            let fname_enc = send_key.encrypt_string(fname)?;
            (
                None,
                Some(SendFileDto {
                    id: None,
                    file_name: Some(fname_enc),
                    size: None,
                    size_name: None,
                    extra: Default::default(),
                }),
                Some(size),
                1u8,
            )
        }
    };

    Ok(SendCreateUpdatePayload {
        send_type: type_code,
        name: name_enc,
        notes: notes_enc,
        key: key_enc,
        max_access_count,
        expiration_date: expiration_date
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        deletion_date: deletion_date.trim().to_string(),
        password: password_hash,
        disabled,
        hide_email,
        text: text_dto,
        file: file_dto,
        file_length,
    })
}
