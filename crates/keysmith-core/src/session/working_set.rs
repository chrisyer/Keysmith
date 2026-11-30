use std::collections::{HashMap, HashSet};

use zeroize::Zeroize;

use crate::domain::{
    item_to_summary, FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemFilter, ItemStats,
    ItemSummary, SortBy, SshIdentity, TagCount, Vault, WatchtowerReport,
};
use crate::error::CoreError;
use crate::search::score_search_query;
use crate::ssh::ssh_fingerprint_from_public;
use crate::totp::compute_totp;
use crate::watchtower::run_watchtower_audit;

/// Shared decrypted in-memory working set for both Cloud and Local modes.
/// All sensitive item material is zeroized on drop.
pub(crate) struct WorkingSet {
    pub items: HashMap<String, ItemDetail>,
    pub vaults: Vec<Vault>,
    pub hibp_breached: Option<HashSet<String>>,
    pub hibp_checked_at: Option<String>,
}

impl Default for WorkingSet {
    fn default() -> Self {
        Self {
            items: HashMap::new(),
            vaults: Vec::new(),
            hibp_breached: None,
            hibp_checked_at: None,
        }
    }
}

impl Drop for WorkingSet {
    fn drop(&mut self) {
        for item in self.items.values_mut() {
            item.title.zeroize();
            item.payload.notes.zeroize();
            for sec in &mut item.payload.sections {
                for field in &mut sec.fields {
                    field.value.zeroize();
                }
            }
            for hist in &mut item.payload.password_history {
                hist.value.zeroize();
            }
            for pk in &mut item.payload.passkeys {
                pk.private_key_pkcs8.zeroize();
            }
        }
        self.items.clear();
        self.vaults.clear();
        self.hibp_breached.take();
        self.hibp_checked_at.take();
    }
}

impl WorkingSet {
    pub fn recompute_vault_counts(&mut self) {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for item in self.items.values() {
            if item.deleted_at.is_none() && !item.payload.archived {
                *counts.entry(item.vault_id.clone()).or_insert(0) += 1;
            }
        }
        for v in &mut self.vaults {
            v.item_count = *counts.get(&v.id).unwrap_or(&0);
        }
    }

    pub fn list_vaults(&self) -> Vec<Vault> {
        self.vaults.clone()
    }

    pub fn list_items(&self, filter: &ItemFilter) -> Vec<ItemSummary> {
        let all_items: Vec<ItemDetail> = self.items.values().cloned().collect();
        let report = run_watchtower_audit(
            &all_items,
            self.hibp_breached.as_ref(),
            self.hibp_checked_at.clone(),
        );

        let want_trashed = filter.trashed.unwrap_or(false);
        let want_archived = filter.archived.unwrap_or(false);
        let trimmed_query = filter.query.as_deref().map(str::trim).unwrap_or("");
        let mut filtered: Vec<(&ItemDetail, u32)> = all_items
            .iter()
            .filter_map(|item| {
                let is_trashed = item.deleted_at.is_some();
                if want_trashed {
                    if !is_trashed {
                        return None;
                    }
                } else {
                    if is_trashed {
                        return None;
                    }
                    if item.payload.archived != want_archived {
                        return None;
                    }
                }

                if let Some(vid) = &filter.vault_id {
                    if !vid.is_empty() && &item.vault_id != vid {
                        return None;
                    }
                }
                if let Some(cat) = filter.category {
                    if item.payload.category != cat {
                        return None;
                    }
                }
                if filter.favorite == Some(true) && !item.favorite {
                    return None;
                }
                if filter.passkey_only == Some(true)
                    && item.payload.passkeys.is_empty()
                    && item.payload.category != ItemCategory::Passkey
                {
                    return None;
                }
                if let Some(tag) = &filter.tag {
                    if !tag.is_empty() && !item.payload.tags.iter().any(|t| t == tag) {
                        return None;
                    }
                }
                if let Some(issue) = filter.watchtower_issue {
                    let has_issue = report
                        .item_issues
                        .get(&item.id)
                        .map(|list| list.contains(&issue))
                        .unwrap_or(false);
                    if !has_issue {
                        return None;
                    }
                }
                let score = if trimmed_query.is_empty() {
                    0
                } else {
                    score_search_query(item, &self.vaults, trimmed_query)?
                };
                Some((item, score))
            })
            .collect();

        let sort_by = filter.sort_by.unwrap_or(SortBy::TitleAsc);
        filtered.sort_by(|(a, score_a), (b, score_b)| {
            if !trimmed_query.is_empty() && score_a != score_b {
                return score_b.cmp(score_a);
            }
            match sort_by {
                SortBy::TitleDesc => b.title.to_lowercase().cmp(&a.title.to_lowercase()),
                SortBy::UpdatedDesc => b.payload.updated_at.cmp(&a.payload.updated_at),
                SortBy::CreatedDesc => b.payload.created_at.cmp(&a.payload.created_at),
                SortBy::TitleAsc => a.title.to_lowercase().cmp(&b.title.to_lowercase()),
            }
        });

        filtered
            .into_iter()
            .map(|(item, _)| {
                let issues = report
                    .item_issues
                    .get(&item.id)
                    .cloned()
                    .unwrap_or_default();
                item_to_summary(item, issues)
            })
            .collect()
    }

    pub fn get_all_stats(&self) -> ItemStats {
        let mut total_count = 0usize;
        let mut favorite_count = 0usize;
        let mut passkey_count = 0usize;
        let mut trash_count = 0usize;
        let mut archived_count = 0usize;
        let mut category_counts: HashMap<String, usize> = HashMap::new();
        let mut tag_map: HashMap<String, usize> = HashMap::new();

        for item in self.items.values() {
            if item.deleted_at.is_some() {
                trash_count += 1;
                continue;
            }
            if item.payload.archived {
                archived_count += 1;
                continue;
            }
            total_count += 1;
            if item.favorite {
                favorite_count += 1;
            }
            if !item.payload.passkeys.is_empty() || item.payload.category == ItemCategory::Passkey {
                passkey_count += 1;
            }
            if let Ok(serde_json::Value::String(cat_key)) =
                serde_json::to_value(item.payload.category)
            {
                *category_counts.entry(cat_key).or_insert(0) += 1;
            }
            for tag in &item.payload.tags {
                *tag_map.entry(tag.clone()).or_insert(0) += 1;
            }
        }

        let mut tag_counts: Vec<TagCount> = tag_map
            .into_iter()
            .map(|(tag, count)| TagCount { tag, count })
            .collect();
        tag_counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tag.cmp(&b.tag)));

        ItemStats {
            total_count,
            favorite_count,
            passkey_count,
            trash_count,
            archived_count,
            category_counts,
            tag_counts,
        }
    }

    pub fn get_item(&self, id: &str) -> Option<ItemDetail> {
        self.items.get(id).cloned()
    }

    pub fn list_ssh_identities(&self) -> Vec<SshIdentity> {
        let mut identities = Vec::new();
        for item in self.items.values() {
            if item.deleted_at.is_some() || item.payload.archived {
                continue;
            }
            if item.payload.category != ItemCategory::SshKey {
                continue;
            }
            let all_fields: Vec<_> = item
                .payload
                .sections
                .iter()
                .flat_map(|s| s.fields.iter())
                .collect();
            let pub_key = all_fields
                .iter()
                .find(|f| f.field_type == FieldType::SshPublicKey && !f.value.trim().is_empty())
                .map(|f| f.value.trim().to_string());
            if let Some(pk) = pub_key {
                let fp = ssh_fingerprint_from_public(&pk).unwrap_or_default();
                identities.push(SshIdentity {
                    item_id: item.id.clone(),
                    title: item.title.clone(),
                    public_key: pk,
                    fingerprint_sha256: fp,
                });
            }
        }
        identities
    }

    pub fn resolve_secret_reference(&self, reference: &str) -> Result<(ItemDetail, String), CoreError> {
        let trimmed = reference.trim();
        let rest = trimmed
            .strip_prefix("ks://")
            .ok_or_else(|| CoreError::Validation(format!("无效的密钥引用格式 (需以 ks:// 开头): {trimmed}")))?;
        let segments: Vec<String> = rest
            .split('/')
            .filter(|s| !s.is_empty())
            .map(percent_decode_segment)
            .collect();
        if segments.len() < 2 || segments.len() > 3 {
            return Err(CoreError::Validation(format!(
                "无效的密钥引用路径 (支持 ks://<vault>/<item>/<field> 或 ks://<item>/<field>): {trimmed}"
            )));
        }

        let (vault_filter, item_query, field_query) = if segments.len() == 3 {
            (Some(segments[0].as_str()), segments[1].as_str(), segments[2].as_str())
        } else {
            (None, segments[0].as_str(), segments[1].as_str())
        };

        let target_vault_id = if let Some(vf) = vault_filter {
            let vf_lower = vf.to_lowercase();
            let matched = self
                .vaults
                .iter()
                .find(|v| {
                    v.id == vf
                        || v.name.to_lowercase() == vf_lower
                        || (v.is_default && matches!(vf_lower.as_str(), "personal" | "default" | "个人"))
                })
                .ok_or_else(|| CoreError::NotFound(format!("未找到保险库: {vf}")))?;
            Some(matched.id.clone())
        } else {
            None
        };

        let item_lower = item_query.to_lowercase();
        let item = self
            .items
            .values()
            .filter(|it| it.deleted_at.is_none() && !it.payload.archived)
            .filter(|it| {
                target_vault_id
                    .as_ref()
                    .map(|vid| &it.vault_id == vid)
                    .unwrap_or(true)
            })
            .find(|it| it.id == item_query || it.title.to_lowercase() == item_lower)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("未找到匹配的凭据条目: {item_query}")))?;

        let fq = field_query.trim();
        let fq_lower = fq.to_lowercase();
        let all_fields: Vec<_> = item
            .payload
            .sections
            .iter()
            .flat_map(|sec| sec.fields.iter().map(move |f| (sec.title.as_str(), f)))
            .collect();

        let value = match fq_lower.as_str() {
            "username" | "user" | "用户名" => all_fields
                .iter()
                .find(|(_, f)| f.purpose == Some(FieldPurpose::Username))
                .or_else(|| {
                    all_fields
                        .iter()
                        .find(|(_, f)| f.label.to_lowercase() == "username" || f.label == "用户名")
                })
                .map(|(_, f)| f.value.clone()),
            "password" | "pass" | "密码" => all_fields
                .iter()
                .find(|(_, f)| f.purpose == Some(FieldPurpose::Password))
                .or_else(|| {
                    all_fields
                        .iter()
                        .find(|(_, f)| f.field_type == FieldType::Password)
                })
                .map(|(_, f)| f.value.clone()),
            "totp" | "otp" | "2fa" => {
                let raw_secret = all_fields
                    .iter()
                    .find(|(_, f)| {
                        f.field_type == FieldType::Totp || f.purpose == Some(FieldPurpose::Totp)
                    })
                    .map(|(_, f)| f.value.as_str())
                    .ok_or_else(|| CoreError::NotFound(format!("条目 '{}' 未配置 TOTP", item.title)))?;
                Some(compute_totp(raw_secret)?.code)
            }
            "totp_secret" | "totpsecret" => all_fields
                .iter()
                .find(|(_, f)| {
                    f.field_type == FieldType::Totp || f.purpose == Some(FieldPurpose::Totp)
                })
                .map(|(_, f)| f.value.clone()),
            "notes" | "note" | "备注" => Some(item.payload.notes.clone()),
            "url" | "uri" | "网址" => item.payload.urls.first().map(|u| u.uri.clone()),
            "public_key" | "publickey" | "公钥" => all_fields
                .iter()
                .find(|(_, f)| f.field_type == FieldType::SshPublicKey)
                .map(|(_, f)| f.value.clone()),
            "private_key" | "privatekey" | "私钥" => all_fields
                .iter()
                .find(|(_, f)| f.field_type == FieldType::SshPrivateKey)
                .map(|(_, f)| f.value.clone()),
            _ => all_fields
                .iter()
                .find(|(sec_title, f)| {
                    f.id == fq
                        || f.label.to_lowercase() == fq_lower
                        || (!sec_title.is_empty()
                            && format!("{}.{}", sec_title.to_lowercase(), f.label.to_lowercase())
                                == fq_lower)
                })
                .and_then(|(_, f)| {
                    if f.field_type == FieldType::Linked {
                        f.linked_id
                            .and_then(|lid| crate::domain::resolve_linked_field_value(&item.payload, lid))
                    } else {
                        Some(f.value.clone())
                    }
                }),
        }
        .ok_or_else(|| {
            CoreError::NotFound(format!(
                "条目 '{}' 中未找到字段 '{field_query}'",
                item.title
            ))
        })?;

        Ok((item, value))
    }

    pub fn watchtower_audit(&self, items: &[ItemDetail]) -> WatchtowerReport {
        run_watchtower_audit(
            items,
            self.hibp_breached.as_ref(),
            self.hibp_checked_at.clone(),
        )
    }
}

fn percent_decode_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(h), Ok(l)) = (
                std::str::from_utf8(&bytes[i + 1..i + 2]),
                std::str::from_utf8(&bytes[i + 2..i + 3]),
            ) {
                if let (Ok(hi), Ok(lo)) = (u8::from_str_radix(h, 16), u8::from_str_radix(l, 16)) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}
