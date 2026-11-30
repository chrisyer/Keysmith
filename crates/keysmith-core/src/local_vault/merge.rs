use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::domain::{GeneratorHistoryEntry, ItemDetail, DEFAULT_PERSONAL_VAULT_ID};
use crate::error::CoreError;

use super::schema::{
    format_timestamp_utc_ms, gc_unreferenced_attachments, normalize_timestamp_utc_ms,
    parse_timestamp_utc, prune_expired_tombstones, validate_vault_id, ItemHistoryReason,
    LocalAttachmentRecord, LocalItemHistoryEntry, LocalJournalDocument, LocalJournalOp,
    LocalVaultDocument, LocalVaultRecord, LocalVaultSettings, TombstoneRecord,
    GENERATOR_HISTORY_MAX_ENTRIES, LOCAL_JOURNAL_SCHEMA_V1,
};

#[derive(Debug, Clone, Default)]
pub struct MergeOptions {
    pub local_device_label: Option<String>,
    pub remote_device_label: Option<String>,
    pub now: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeConflictKind {
    ConcurrentEdit,
    BothCreatedSameId,
    TwoWayConcurrentEdit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeConflict {
    pub item_id: String,
    pub item_title: String,
    pub kind: MergeConflictKind,
    pub winner_updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loser_updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loser_device_label: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeNoticeKind {
    SoftDeleteOverriddenByEdit,
    HardDeleteOverriddenByEdit,
    VaultDeletedReassignedToPersonal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeNotice {
    pub kind: MergeNoticeKind,
    pub entity_id: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MergeOutcome {
    pub document: LocalVaultDocument,
    pub attachments: Vec<LocalAttachmentRecord>,
    pub conflicts: Vec<MergeConflict>,
    pub notices: Vec<MergeNotice>,
    pub conflict_count: usize,
    pub changed_from_local: bool,
}

// --- Canonical comparison & SHA-256 helpers ---

fn canonicalize_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

fn canonical_item_value(
    item: &ItemDetail,
    ignore_updated_at: bool,
    ignore_deleted_at: bool,
) -> Value {
    let mut normalized = item.clone();
    normalized.payload.tags.sort();
    normalized.payload.linked_item_ids.sort();
    normalized
        .payload
        .attachments
        .sort_by(|a, b| a.id.cmp(&b.id));
    normalized.payload.created_at = normalize_timestamp_utc_ms(&normalized.payload.created_at);
    if ignore_updated_at {
        normalized.payload.updated_at.clear();
    } else {
        normalized.payload.updated_at = normalize_timestamp_utc_ms(&normalized.payload.updated_at);
    }
    if ignore_deleted_at {
        normalized.deleted_at = None;
    } else if let Some(ref ts) = normalized.deleted_at {
        normalized.deleted_at = Some(normalize_timestamp_utc_ms(ts));
    }
    canonicalize_value(serde_json::to_value(normalized).unwrap_or(Value::Null))
}

fn canonical_vault_value(vault: &LocalVaultRecord, ignore_updated_at: bool) -> Value {
    let mut normalized = vault.clone();
    normalized.created_at = normalize_timestamp_utc_ms(&normalized.created_at);
    if ignore_updated_at {
        normalized.updated_at.clear();
    } else {
        normalized.updated_at = normalize_timestamp_utc_ms(&normalized.updated_at);
    }
    canonicalize_value(serde_json::to_value(normalized).unwrap_or(Value::Null))
}

pub fn sha256_canonical_json<T: Serialize>(value: &T) -> [u8; 32] {
    let v = canonicalize_value(serde_json::to_value(value).unwrap_or(Value::Null));
    let bytes = serde_json::to_vec(&v).unwrap_or_default();
    Sha256::digest(&bytes).into()
}

pub fn sha256_canonical_item(item: &ItemDetail) -> [u8; 32] {
    let v = canonical_item_value(item, false, false);
    let bytes = serde_json::to_vec(&v).unwrap_or_default();
    Sha256::digest(&bytes).into()
}

/// Semantic equality for `ItemDetail`: ignores benign `updatedAt` drift, normalizes
/// timestamps, sorts unordered `tags` / `linkedItemIds` / `attachments`, and canonicalizes map keys.
pub fn items_semantically_equal(a: &ItemDetail, b: &ItemDetail) -> bool {
    canonical_item_value(a, true, false) == canonical_item_value(b, true, false)
}

/// Semantic equality ignoring both `updatedAt` and `deletedAt` (used to detect soft-delete-only changes).
fn item_content_equal_ignoring_deleted_at(a: &ItemDetail, b: &ItemDetail) -> bool {
    canonical_item_value(a, true, true) == canonical_item_value(b, true, true)
}

/// Semantic equality for `LocalVaultRecord`, ignoring benign `updatedAt` drift.
pub fn vaults_semantically_equal(a: &LocalVaultRecord, b: &LocalVaultRecord) -> bool {
    canonical_vault_value(a, true) == canonical_vault_value(b, true)
}

fn documents_semantically_equal(a: &LocalVaultDocument, b: &LocalVaultDocument) -> bool {
    let a_val = canonicalize_value(serde_json::to_value(a).unwrap_or(Value::Null));
    let b_val = canonicalize_value(serde_json::to_value(b).unwrap_or(Value::Null));
    a_val == b_val
}

/// Deterministic total ordering between two candidate versions:
/// 1. Newer `timestamp` wins.
/// 2. Higher `device_label` wins.
/// 3. Higher canonical `sha256` wins.
fn compare_candidates(
    ts_a: DateTime<Utc>,
    label_a: &str,
    hash_a: &[u8; 32],
    ts_b: DateTime<Utc>,
    label_b: &str,
    hash_b: &[u8; 32],
) -> Ordering {
    ts_a.cmp(&ts_b)
        .then_with(|| label_a.cmp(label_b))
        .then_with(|| hash_a.cmp(hash_b))
}

fn resolve_item_device_label(
    doc: &LocalVaultDocument,
    item_id: &str,
    explicit: Option<&str>,
) -> String {
    if let Some(label) = explicit {
        return label.to_string();
    }
    doc.item_history
        .iter()
        .filter(|e| e.item_id == item_id && !e.device_label.is_empty())
        .max_by(|a, b| {
            parse_timestamp_utc(&a.saved_at)
                .cmp(&parse_timestamp_utc(&b.saved_at))
                .then_with(|| a.device_label.cmp(&b.device_label))
        })
        .map(|e| e.device_label.clone())
        .unwrap_or_default()
}

fn index_items(items: &[ItemDetail]) -> BTreeMap<String, ItemDetail> {
    let mut map: BTreeMap<String, ItemDetail> = BTreeMap::new();
    for item in items {
        map.entry(item.id.clone())
            .and_modify(|existing| {
                let ord = compare_candidates(
                    parse_timestamp_utc(&item.payload.updated_at),
                    "",
                    &sha256_canonical_item(item),
                    parse_timestamp_utc(&existing.payload.updated_at),
                    "",
                    &sha256_canonical_item(existing),
                );
                if ord == Ordering::Greater {
                    *existing = item.clone();
                }
            })
            .or_insert_with(|| item.clone());
    }
    map
}

fn index_vaults(vaults: &[LocalVaultRecord]) -> BTreeMap<String, LocalVaultRecord> {
    let mut map: BTreeMap<String, LocalVaultRecord> = BTreeMap::new();
    for v in vaults {
        map.entry(v.id.clone())
            .and_modify(|existing| {
                let ord = compare_candidates(
                    parse_timestamp_utc(&v.updated_at),
                    "",
                    &sha256_canonical_json(v),
                    parse_timestamp_utc(&existing.updated_at),
                    "",
                    &sha256_canonical_json(existing),
                );
                if ord == Ordering::Greater {
                    *existing = v.clone();
                }
            })
            .or_insert_with(|| v.clone());
    }
    map
}

fn index_tombstones(tombstones: &[TombstoneRecord]) -> BTreeMap<String, TombstoneRecord> {
    let mut map: BTreeMap<String, TombstoneRecord> = BTreeMap::new();
    for t in tombstones {
        map.entry(t.id.clone())
            .and_modify(|existing| {
                if parse_timestamp_utc(&t.deleted_at) > parse_timestamp_utc(&existing.deleted_at) {
                    *existing = t.clone();
                }
            })
            .or_insert_with(|| t.clone());
    }
    map
}

fn choose_deterministic_item<'a>(
    l: &'a ItemDetail,
    r: &'a ItemDetail,
    l_label: &str,
    r_label: &str,
) -> (&'a ItemDetail, &'a ItemDetail, String, String) {
    let ord = compare_candidates(
        parse_timestamp_utc(&l.payload.updated_at),
        l_label,
        &sha256_canonical_item(l),
        parse_timestamp_utc(&r.payload.updated_at),
        r_label,
        &sha256_canonical_item(r),
    );
    if ord == Ordering::Less {
        (r, l, r_label.to_string(), l_label.to_string())
    } else {
        (l, r, l_label.to_string(), r_label.to_string())
    }
}

fn choose_deterministic_vault<'a>(
    l: &'a LocalVaultRecord,
    r: &'a LocalVaultRecord,
    l_label: &str,
    r_label: &str,
) -> &'a LocalVaultRecord {
    let ord = compare_candidates(
        parse_timestamp_utc(&l.updated_at),
        l_label,
        &sha256_canonical_json(l),
        parse_timestamp_utc(&r.updated_at),
        r_label,
        &sha256_canonical_json(r),
    );
    if ord == Ordering::Less {
        r
    } else {
        l
    }
}

fn make_sync_conflict_history(
    loser: &ItemDetail,
    loser_device_label: String,
    fallback_ts: &str,
) -> LocalItemHistoryEntry {
    let parsed_loser = parse_timestamp_utc(&loser.payload.updated_at);
    let saved_at = if parsed_loser != DateTime::<Utc>::UNIX_EPOCH {
        format_timestamp_utc_ms(parsed_loser)
    } else {
        normalize_timestamp_utc_ms(fallback_ts)
    };
    LocalItemHistoryEntry {
        item_id: loser.id.clone(),
        saved_at,
        reason: ItemHistoryReason::SyncConflict,
        device_label: loser_device_label,
        item: loser.clone(),
        extra: BTreeMap::new(),
    }
}

fn record_concurrent_item_conflict(
    winner: &ItemDetail,
    loser: &ItemDetail,
    loser_label: String,
    kind: MergeConflictKind,
    fallback_ts: &str,
    new_history: &mut Vec<LocalItemHistoryEntry>,
    conflicts: &mut Vec<MergeConflict>,
) {
    new_history.push(make_sync_conflict_history(
        loser,
        loser_label.clone(),
        fallback_ts,
    ));
    conflicts.push(MergeConflict {
        item_id: winner.id.clone(),
        item_title: winner.title.clone(),
        kind,
        winner_updated_at: normalize_timestamp_utc_ms(&winner.payload.updated_at),
        loser_updated_at: Some(normalize_timestamp_utc_ms(&loser.payload.updated_at)),
        loser_device_label: if loser_label.is_empty() {
            None
        } else {
            Some(loser_label)
        },
        message: format!("条目「{}」存在并发修改，已保留较新版本并将另一版本存入历史", winner.title),
    });
}

/// Merge a three-way scalar field with per-timestamp tie-breaking.
fn three_way_field<T: Clone + PartialEq + Serialize>(
    b: &T,
    l: &T,
    r: &T,
    l_ts: DateTime<Utc>,
    r_ts: DateTime<Utc>,
    l_label: &str,
    r_label: &str,
) -> T {
    let ch_l = l != b;
    let ch_r = r != b;
    match (ch_l, ch_r) {
        (false, false) => b.clone(),
        (true, false) => l.clone(),
        (false, true) => r.clone(),
        (true, true) => {
            if l == r {
                l.clone()
            } else {
                let ord = compare_candidates(
                    l_ts,
                    l_label,
                    &sha256_canonical_json(l),
                    r_ts,
                    r_label,
                    &sha256_canonical_json(r),
                );
                if ord == Ordering::Less {
                    r.clone()
                } else {
                    l.clone()
                }
            }
        }
    }
}

fn merge_extra_maps_3way(
    b: &BTreeMap<String, Value>,
    l: &BTreeMap<String, Value>,
    r: &BTreeMap<String, Value>,
    l_ts: DateTime<Utc>,
    r_ts: DateTime<Utc>,
    l_label: &str,
    r_label: &str,
) -> BTreeMap<String, Value> {
    let mut keys = BTreeSet::new();
    keys.extend(b.keys().cloned());
    keys.extend(l.keys().cloned());
    keys.extend(r.keys().cloned());

    let mut out = BTreeMap::new();
    for k in keys {
        let bv = b.get(&k).cloned();
        let lv = l.get(&k).cloned();
        let rv = r.get(&k).cloned();
        if let Some(val) = three_way_field(&bv, &lv, &rv, l_ts, r_ts, l_label, r_label) {
            out.insert(k, val);
        }
    }
    out
}

fn merge_extra_maps_2way(
    l: &BTreeMap<String, Value>,
    r: &BTreeMap<String, Value>,
    l_ts: DateTime<Utc>,
    r_ts: DateTime<Utc>,
    l_label: &str,
    r_label: &str,
) -> BTreeMap<String, Value> {
    let mut keys = BTreeSet::new();
    keys.extend(l.keys().cloned());
    keys.extend(r.keys().cloned());

    let mut out = BTreeMap::new();
    for k in keys {
        match (l.get(&k), r.get(&k)) {
            (Some(lv), None) => {
                out.insert(k, lv.clone());
            }
            (None, Some(rv)) => {
                out.insert(k, rv.clone());
            }
            (Some(lv), Some(rv)) => {
                if lv == rv {
                    out.insert(k, lv.clone());
                } else {
                    let ord = compare_candidates(
                        l_ts,
                        l_label,
                        &sha256_canonical_json(lv),
                        r_ts,
                        r_label,
                        &sha256_canonical_json(rv),
                    );
                    out.insert(
                        k,
                        if ord == Ordering::Less {
                            rv.clone()
                        } else {
                            lv.clone()
                        },
                    );
                }
            }
            (None, None) => {}
        }
    }
    out
}

fn merge_settings_3way(
    b: &LocalVaultSettings,
    l: &LocalVaultSettings,
    r: &LocalVaultSettings,
    l_label: &str,
    r_label: &str,
) -> LocalVaultSettings {
    let l_ts = parse_timestamp_utc(&l.settings_updated_at);
    let r_ts = parse_timestamp_utc(&r.settings_updated_at);
    let b_ts = parse_timestamp_utc(&b.settings_updated_at);
    let merged_ts = b_ts.max(l_ts).max(r_ts);

    LocalVaultSettings {
        auto_lock_minutes: three_way_field(
            &b.auto_lock_minutes,
            &l.auto_lock_minutes,
            &r.auto_lock_minutes,
            l_ts,
            r_ts,
            l_label,
            r_label,
        ),
        clipboard_clear_seconds: three_way_field(
            &b.clipboard_clear_seconds,
            &l.clipboard_clear_seconds,
            &r.clipboard_clear_seconds,
            l_ts,
            r_ts,
            l_label,
            r_label,
        ),
        trash_auto_purge_days: three_way_field(
            &b.trash_auto_purge_days,
            &l.trash_auto_purge_days,
            &r.trash_auto_purge_days,
            l_ts,
            r_ts,
            l_label,
            r_label,
        ),
        history_keep_per_item: three_way_field(
            &b.history_keep_per_item,
            &l.history_keep_per_item,
            &r.history_keep_per_item,
            l_ts,
            r_ts,
            l_label,
            r_label,
        ),
        settings_updated_at: format_timestamp_utc_ms(merged_ts),
        extra: merge_extra_maps_3way(&b.extra, &l.extra, &r.extra, l_ts, r_ts, l_label, r_label),
    }
}

fn merge_settings_2way(
    l: &LocalVaultSettings,
    r: &LocalVaultSettings,
    l_label: &str,
    r_label: &str,
) -> LocalVaultSettings {
    let l_ts = parse_timestamp_utc(&l.settings_updated_at);
    let r_ts = parse_timestamp_utc(&r.settings_updated_at);
    let ord = compare_candidates(
        l_ts,
        l_label,
        &sha256_canonical_json(l),
        r_ts,
        r_label,
        &sha256_canonical_json(r),
    );
    let (winner, _loser) = if ord == Ordering::Less {
        (r, l)
    } else {
        (l, r)
    };
    let mut out = winner.clone();
    out.settings_updated_at = format_timestamp_utc_ms(l_ts.max(r_ts));
    out.extra = merge_extra_maps_2way(&l.extra, &r.extra, l_ts, r_ts, l_label, r_label);
    out
}

/// Deduplicate `itemHistory` by `(itemId, savedAt, sha256(item))` and enforce separate per-item
/// caps of `keep_per_item` for `Edit` and `keep_per_item` for `SyncConflict`.
pub fn merge_and_bound_item_history(
    lists: &[&[LocalItemHistoryEntry]],
    keep_per_item: usize,
) -> Vec<LocalItemHistoryEntry> {
    let mut dedup: BTreeMap<(String, String, [u8; 32]), LocalItemHistoryEntry> = BTreeMap::new();
    for list in lists {
        for entry in *list {
            let norm_saved_at = normalize_timestamp_utc_ms(&entry.saved_at);
            let hash = sha256_canonical_item(&entry.item);
            let key = (entry.item_id.clone(), norm_saved_at.clone(), hash);
            dedup
                .entry(key)
                .and_modify(|existing| {
                    // Prefer SyncConflict over Edit or non-empty device_label deterministically.
                    if (entry.reason, &entry.device_label) > (existing.reason, &existing.device_label)
                    {
                        *existing = entry.clone();
                        existing.saved_at = norm_saved_at.clone();
                    }
                })
                .or_insert_with(|| {
                    let mut cloned = entry.clone();
                    cloned.saved_at = norm_saved_at;
                    cloned
                });
        }
    }

    // Group by (item_id, reason) so Edit and SyncConflict are bounded independently.
    let mut grouped: BTreeMap<(String, ItemHistoryReason), Vec<(DateTime<Utc>, [u8; 32], LocalItemHistoryEntry)>> =
        BTreeMap::new();
    for ((item_id, _saved_at, hash), entry) in dedup {
        let dt = parse_timestamp_utc(&entry.saved_at);
        grouped
            .entry((item_id, entry.reason))
            .or_default()
            .push((dt, hash, entry));
    }

    let mut result = Vec::new();
    for ((_item_id, _reason), mut entries) in grouped {
        entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        entries.truncate(keep_per_item);
        result.extend(entries.into_iter().map(|(_, _, e)| e));
    }

    result.sort_by(|a, b| {
        a.item_id
            .cmp(&b.item_id)
            .then_with(|| parse_timestamp_utc(&b.saved_at).cmp(&parse_timestamp_utc(&a.saved_at)))
            .then_with(|| a.reason.cmp(&b.reason))
            .then_with(|| sha256_canonical_item(&a.item).cmp(&sha256_canonical_item(&b.item)))
    });
    result
}

fn merge_generator_history(
    local: &[GeneratorHistoryEntry],
    remote: &[GeneratorHistoryEntry],
) -> Vec<GeneratorHistoryEntry> {
    let mut by_id: BTreeMap<String, GeneratorHistoryEntry> = BTreeMap::new();
    for entry in local.iter().chain(remote.iter()) {
        by_id
            .entry(entry.id.clone())
            .and_modify(|existing| {
                let ord = compare_candidates(
                    parse_timestamp_utc(&entry.created_at),
                    "",
                    &sha256_canonical_json(entry),
                    parse_timestamp_utc(&existing.created_at),
                    "",
                    &sha256_canonical_json(existing),
                );
                if ord == Ordering::Greater {
                    *existing = entry.clone();
                }
            })
            .or_insert_with(|| entry.clone());
    }

    let mut out: Vec<GeneratorHistoryEntry> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        parse_timestamp_utc(&b.created_at)
            .cmp(&parse_timestamp_utc(&a.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });
    out.truncate(GENERATOR_HISTORY_MAX_ENTRIES);
    out
}

fn merge_attachments(
    doc: &LocalVaultDocument,
    local_attachments: &[LocalAttachmentRecord],
    remote_attachments: &[LocalAttachmentRecord],
) -> Vec<LocalAttachmentRecord> {
    let mut by_id: BTreeMap<String, LocalAttachmentRecord> = BTreeMap::new();
    for att in local_attachments.iter().chain(remote_attachments.iter()) {
        by_id
            .entry(att.attachment_id.clone())
            .and_modify(|existing| {
                let att_hash: [u8; 32] = Sha256::digest(&att.data).into();
                let ex_hash: [u8; 32] = Sha256::digest(&existing.data).into();
                if (att.created_at_unix_ms, att_hash) > (existing.created_at_unix_ms, ex_hash) {
                    *existing = att.clone();
                }
            })
            .or_insert_with(|| att.clone());
    }
    let merged_all: Vec<LocalAttachmentRecord> = by_id.into_values().collect();
    gc_unreferenced_attachments(doc, merged_all)
}

fn ensure_personal_vault(
    vaults: &mut BTreeMap<String, LocalVaultRecord>,
    b: &BTreeMap<String, LocalVaultRecord>,
    l: &BTreeMap<String, LocalVaultRecord>,
    r: &BTreeMap<String, LocalVaultRecord>,
    fallback_ts: &str,
) {
    if !vaults.contains_key(DEFAULT_PERSONAL_VAULT_ID) {
        if let Some(v) = l
            .get(DEFAULT_PERSONAL_VAULT_ID)
            .or_else(|| r.get(DEFAULT_PERSONAL_VAULT_ID))
            .or_else(|| b.get(DEFAULT_PERSONAL_VAULT_ID))
        {
            vaults.insert(DEFAULT_PERSONAL_VAULT_ID.to_string(), v.clone());
        } else {
            vaults.insert(
                DEFAULT_PERSONAL_VAULT_ID.to_string(),
                LocalVaultRecord::default_personal(fallback_ts),
            );
        }
    }
}

fn reassign_orphaned_item_vaults(
    items: &mut [ItemDetail],
    vaults: &BTreeMap<String, LocalVaultRecord>,
    notices: &mut Vec<MergeNotice>,
) {
    for item in items.iter_mut() {
        if !vaults.contains_key(&item.vault_id) {
            let old_vault = item.vault_id.clone();
            item.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
            notices.push(MergeNotice {
                kind: MergeNoticeKind::VaultDeletedReassignedToPersonal,
                entity_id: item.id.clone(),
                message: format!(
                    "条目「{}」原属分组 ({}) 已被删除，已自动归入「个人」",
                    item.title, old_vault
                ),
            });
        }
    }
}

fn earliest_valid_timestamp(timestamps: &[&str], fallback: DateTime<Utc>) -> String {
    let mut best: Option<DateTime<Utc>> = None;
    for raw in timestamps {
        let dt = parse_timestamp_utc(raw);
        if dt != DateTime::<Utc>::UNIX_EPOCH {
            best = Some(match best {
                Some(cur) => cur.min(dt),
                None => dt,
            });
        }
    }
    format_timestamp_utc_ms(best.unwrap_or(fallback))
}

fn finalize_tombstones(
    merged_map: BTreeMap<String, TombstoneRecord>,
    surviving_ids: &BTreeSet<String>,
    reference_now: DateTime<Utc>,
) -> Vec<TombstoneRecord> {
    let mut list: Vec<TombstoneRecord> = merged_map
        .into_values()
        .filter(|t| !surviving_ids.contains(&t.id))
        .map(|mut t| {
            t.deleted_at = normalize_timestamp_utc_ms(&t.deleted_at);
            t
        })
        .collect();
    prune_expired_tombstones(&mut list, reference_now);
    list.sort_by(|a, b| a.id.cmp(&b.id));
    list
}

fn sorted_vaults_vec(map: BTreeMap<String, LocalVaultRecord>) -> Vec<LocalVaultRecord> {
    let mut list: Vec<LocalVaultRecord> = map.into_values().collect();
    list.sort_by(|a, b| {
        (a.id != DEFAULT_PERSONAL_VAULT_ID)
            .cmp(&(b.id != DEFAULT_PERSONAL_VAULT_ID))
            .then_with(|| a.id.cmp(&b.id))
    });
    list
}

/// Deterministic three-way merge with default options (§7.1–§7.4).
pub fn three_way_merge(
    base: &LocalVaultDocument,
    local: &LocalVaultDocument,
    remote: &LocalVaultDocument,
    local_attachments: &[LocalAttachmentRecord],
    remote_attachments: &[LocalAttachmentRecord],
) -> MergeOutcome {
    three_way_merge_with_options(
        base,
        local,
        remote,
        local_attachments,
        remote_attachments,
        &MergeOptions::default(),
    )
}

/// Deterministic three-way merge with explicit device labels and reference time.
pub fn three_way_merge_with_options(
    base: &LocalVaultDocument,
    local: &LocalVaultDocument,
    remote: &LocalVaultDocument,
    local_attachments: &[LocalAttachmentRecord],
    remote_attachments: &[LocalAttachmentRecord],
    options: &MergeOptions,
) -> MergeOutcome {
    let l_doc_ts = parse_timestamp_utc(&local.updated_at);
    let r_doc_ts = parse_timestamp_utc(&remote.updated_at);
    let max_doc_ts = l_doc_ts.max(r_doc_ts).max(parse_timestamp_utc(&base.updated_at));
    let reference_now = options.now.unwrap_or(max_doc_ts);
    let fallback_ts = format_timestamp_utc_ms(reference_now);

    let l_doc_label = options.local_device_label.as_deref().unwrap_or("");
    let r_doc_label = options.remote_device_label.as_deref().unwrap_or("");

    let mut conflicts = Vec::new();
    let mut notices = Vec::new();
    let mut new_conflict_history = Vec::new();

    // --- 1. Items 3-way merge (§7.2) ---
    let b_items = index_items(&base.items);
    let l_items = index_items(&local.items);
    let r_items = index_items(&remote.items);

    let mut all_item_ids = BTreeSet::new();
    all_item_ids.extend(b_items.keys().cloned());
    all_item_ids.extend(l_items.keys().cloned());
    all_item_ids.extend(r_items.keys().cloned());

    let mut item_tombstones = index_tombstones(&local.deleted_items);
    for t in &remote.deleted_items {
        item_tombstones
            .entry(t.id.clone())
            .and_modify(|existing| {
                if parse_timestamp_utc(&t.deleted_at) > parse_timestamp_utc(&existing.deleted_at) {
                    *existing = t.clone();
                }
            })
            .or_insert_with(|| t.clone());
    }

    let mut merged_items: Vec<ItemDetail> = Vec::new();
    for id in all_item_ids {
        match (b_items.get(&id), l_items.get(&id), r_items.get(&id)) {
            (Some(b), Some(l), Some(r)) => {
                let ch_l = !items_semantically_equal(l, b);
                let ch_r = !items_semantically_equal(r, b);
                match (ch_l, ch_r) {
                    (false, false) => {
                        merged_items.push(b.clone());
                    }
                    (true, false) => {
                        merged_items.push(l.clone());
                    }
                    (false, true) => {
                        merged_items.push(r.clone());
                    }
                    (true, true) => {
                        let l_label = resolve_item_device_label(
                            local,
                            &id,
                            options.local_device_label.as_deref(),
                        );
                        let r_label = resolve_item_device_label(
                            remote,
                            &id,
                            options.remote_device_label.as_deref(),
                        );
                        if items_semantically_equal(l, r) {
                            let (winner, _, _, _) =
                                choose_deterministic_item(l, r, &l_label, &r_label);
                            merged_items.push(winner.clone());
                        } else {
                            let l_only_soft_delete = b.deleted_at.is_none()
                                && l.deleted_at.is_some()
                                && item_content_equal_ignoring_deleted_at(l, b);
                            let r_only_soft_delete = b.deleted_at.is_none()
                                && r.deleted_at.is_some()
                                && item_content_equal_ignoring_deleted_at(r, b);
                            let l_substantive_edit = !item_content_equal_ignoring_deleted_at(l, b);
                            let r_substantive_edit = !item_content_equal_ignoring_deleted_at(r, b);

                            if l_only_soft_delete && r_substantive_edit {
                                let mut winner = r.clone();
                                winner.deleted_at = None;
                                notices.push(MergeNotice {
                                    kind: MergeNoticeKind::SoftDeleteOverriddenByEdit,
                                    entity_id: id.clone(),
                                    message: format!(
                                        "条目「{}」在一方被移入回收站而另一方有实质编辑，已保留编辑内容并恢复有效状态",
                                        winner.title
                                    ),
                                });
                                merged_items.push(winner);
                            } else if r_only_soft_delete && l_substantive_edit {
                                let mut winner = l.clone();
                                winner.deleted_at = None;
                                notices.push(MergeNotice {
                                    kind: MergeNoticeKind::SoftDeleteOverriddenByEdit,
                                    entity_id: id.clone(),
                                    message: format!(
                                        "条目「{}」在一方被移入回收站而另一方有实质编辑，已保留编辑内容并恢复有效状态",
                                        winner.title
                                    ),
                                });
                                merged_items.push(winner);
                            } else if l_only_soft_delete && r_only_soft_delete {
                                // Both devices only trashed the identical item; pick newer timestamp deterministically.
                                let (winner, _, _, _) =
                                    choose_deterministic_item(l, r, &l_label, &r_label);
                                merged_items.push(winner.clone());
                            } else {
                                let (winner, loser, _w_label, loser_label) =
                                    choose_deterministic_item(l, r, &l_label, &r_label);
                                record_concurrent_item_conflict(
                                    winner,
                                    loser,
                                    loser_label,
                                    MergeConflictKind::ConcurrentEdit,
                                    &fallback_ts,
                                    &mut new_conflict_history,
                                    &mut conflicts,
                                );
                                merged_items.push(winner.clone());
                            }
                        }
                    }
                }
            }
            (Some(b), None, Some(r)) => {
                if !items_semantically_equal(r, b) {
                    notices.push(MergeNotice {
                        kind: MergeNoticeKind::HardDeleteOverriddenByEdit,
                        entity_id: id.clone(),
                        message: format!(
                            "条目「{}」在一方被永久删除而另一方已修改，已保留修改版本",
                            r.title
                        ),
                    });
                    merged_items.push(r.clone());
                } else {
                    item_tombstones
                        .entry(id.clone())
                        .or_insert_with(|| TombstoneRecord {
                            id: id.clone(),
                            deleted_at: fallback_ts.clone(),
                        });
                }
            }
            (Some(b), Some(l), None) => {
                if !items_semantically_equal(l, b) {
                    notices.push(MergeNotice {
                        kind: MergeNoticeKind::HardDeleteOverriddenByEdit,
                        entity_id: id.clone(),
                        message: format!(
                            "条目「{}」在一方被永久删除而另一方已修改，已保留修改版本",
                            l.title
                        ),
                    });
                    merged_items.push(l.clone());
                } else {
                    item_tombstones
                        .entry(id.clone())
                        .or_insert_with(|| TombstoneRecord {
                            id: id.clone(),
                            deleted_at: fallback_ts.clone(),
                        });
                }
            }
            (Some(_), None, None) => {
                item_tombstones
                    .entry(id.clone())
                    .or_insert_with(|| TombstoneRecord {
                        id: id.clone(),
                        deleted_at: fallback_ts.clone(),
                    });
            }
            (None, Some(l), None) => {
                merged_items.push(l.clone());
            }
            (None, None, Some(r)) => {
                merged_items.push(r.clone());
            }
            (None, Some(l), Some(r)) => {
                let l_label =
                    resolve_item_device_label(local, &id, options.local_device_label.as_deref());
                let r_label =
                    resolve_item_device_label(remote, &id, options.remote_device_label.as_deref());
                if items_semantically_equal(l, r) {
                    let (winner, _, _, _) = choose_deterministic_item(l, r, &l_label, &r_label);
                    merged_items.push(winner.clone());
                } else {
                    let (winner, loser, _w_label, loser_label) =
                        choose_deterministic_item(l, r, &l_label, &r_label);
                    record_concurrent_item_conflict(
                        winner,
                        loser,
                        loser_label,
                        MergeConflictKind::BothCreatedSameId,
                        &fallback_ts,
                        &mut new_conflict_history,
                        &mut conflicts,
                    );
                    merged_items.push(winner.clone());
                }
            }
            (None, None, None) => {}
        }
    }

    // --- 2. Vaults 3-way merge (§7.3) ---
    let b_vaults = index_vaults(&base.vaults);
    let l_vaults = index_vaults(&local.vaults);
    let r_vaults = index_vaults(&remote.vaults);

    let mut all_vault_ids = BTreeSet::new();
    all_vault_ids.extend(b_vaults.keys().cloned());
    all_vault_ids.extend(l_vaults.keys().cloned());
    all_vault_ids.extend(r_vaults.keys().cloned());

    let mut vault_tombstones = index_tombstones(&local.deleted_vaults);
    for t in &remote.deleted_vaults {
        vault_tombstones
            .entry(t.id.clone())
            .and_modify(|existing| {
                if parse_timestamp_utc(&t.deleted_at) > parse_timestamp_utc(&existing.deleted_at) {
                    *existing = t.clone();
                }
            })
            .or_insert_with(|| t.clone());
    }

    let mut merged_vaults_map: BTreeMap<String, LocalVaultRecord> = BTreeMap::new();
    for vid in all_vault_ids {
        let is_personal = vid == DEFAULT_PERSONAL_VAULT_ID;
        match (b_vaults.get(&vid), l_vaults.get(&vid), r_vaults.get(&vid)) {
            (Some(b), Some(l), Some(r)) => {
                let ch_l = !vaults_semantically_equal(l, b);
                let ch_r = !vaults_semantically_equal(r, b);
                let chosen = match (ch_l, ch_r) {
                    (false, false) => b,
                    (true, false) => l,
                    (false, true) => r,
                    (true, true) => choose_deterministic_vault(l, r, l_doc_label, r_doc_label),
                };
                merged_vaults_map.insert(vid, chosen.clone());
            }
            (Some(b), None, Some(r)) => {
                if is_personal || !vaults_semantically_equal(r, b) {
                    merged_vaults_map.insert(vid, r.clone());
                } else {
                    vault_tombstones
                        .entry(vid.clone())
                        .or_insert_with(|| TombstoneRecord {
                            id: vid,
                            deleted_at: fallback_ts.clone(),
                        });
                }
            }
            (Some(b), Some(l), None) => {
                if is_personal || !vaults_semantically_equal(l, b) {
                    merged_vaults_map.insert(vid, l.clone());
                } else {
                    vault_tombstones
                        .entry(vid.clone())
                        .or_insert_with(|| TombstoneRecord {
                            id: vid,
                            deleted_at: fallback_ts.clone(),
                        });
                }
            }
            (Some(b), None, None) => {
                if is_personal {
                    merged_vaults_map.insert(vid, b.clone());
                } else {
                    vault_tombstones
                        .entry(vid.clone())
                        .or_insert_with(|| TombstoneRecord {
                            id: vid,
                            deleted_at: fallback_ts.clone(),
                        });
                }
            }
            (None, Some(l), None) => {
                merged_vaults_map.insert(vid, l.clone());
            }
            (None, None, Some(r)) => {
                merged_vaults_map.insert(vid, r.clone());
            }
            (None, Some(l), Some(r)) => {
                let chosen = choose_deterministic_vault(l, r, l_doc_label, r_doc_label);
                merged_vaults_map.insert(vid, chosen.clone());
            }
            (None, None, None) => {}
        }
    }
    ensure_personal_vault(
        &mut merged_vaults_map,
        &b_vaults,
        &l_vaults,
        &r_vaults,
        &fallback_ts,
    );
    reassign_orphaned_item_vaults(&mut merged_items, &merged_vaults_map, &mut notices);

    // --- 3. Name & Settings 3-way merge (§7.3) ---
    let l_name_ts = parse_timestamp_utc(&local.name_updated_at);
    let r_name_ts = parse_timestamp_utc(&remote.name_updated_at);
    let b_name_ts = parse_timestamp_utc(&base.name_updated_at);
    let merged_name = three_way_field(
        &base.name,
        &local.name,
        &remote.name,
        l_name_ts,
        r_name_ts,
        l_doc_label,
        r_doc_label,
    );
    let merged_name_updated_at = format_timestamp_utc_ms(b_name_ts.max(l_name_ts).max(r_name_ts));

    let merged_settings = merge_settings_3way(
        &base.settings,
        &local.settings,
        &remote.settings,
        l_doc_label,
        r_doc_label,
    );

    // --- 4. History, Generator History, Tombstones, Attachments (§7.4) ---
    let merged_item_history = merge_and_bound_item_history(
        &[
            &local.item_history,
            &remote.item_history,
            &new_conflict_history,
        ],
        merged_settings.history_keep_per_item,
    );
    let merged_generator_history =
        merge_generator_history(&local.generator_history, &remote.generator_history);

    merged_items.sort_by(|a, b| a.id.cmp(&b.id));
    let surviving_item_ids: BTreeSet<String> = merged_items.iter().map(|i| i.id.clone()).collect();
    let surviving_vault_ids: BTreeSet<String> = merged_vaults_map.keys().cloned().collect();

    let deleted_items = finalize_tombstones(item_tombstones, &surviving_item_ids, reference_now);
    let deleted_vaults = finalize_tombstones(vault_tombstones, &surviving_vault_ids, reference_now);

    let merged_extra = merge_extra_maps_3way(
        &base.extra,
        &local.extra,
        &remote.extra,
        l_doc_ts,
        r_doc_ts,
        l_doc_label,
        r_doc_label,
    );

    let mut document = LocalVaultDocument {
        schema: local.schema.clone(),
        vault_id: local.vault_id.clone(),
        name: merged_name,
        name_updated_at: merged_name_updated_at,
        created_at: earliest_valid_timestamp(
            &[&base.created_at, &local.created_at, &remote.created_at],
            reference_now,
        ),
        updated_at: format_timestamp_utc_ms(max_doc_ts),
        revision: local.revision.max(remote.revision),
        vaults: sorted_vaults_vec(merged_vaults_map),
        items: merged_items,
        deleted_items,
        deleted_vaults,
        item_history: merged_item_history,
        generator_history: merged_generator_history,
        settings: merged_settings,
        extra: merged_extra,
    };

    let changed_from_local = !documents_semantically_equal(&document, local);
    let changed_from_remote = !documents_semantically_equal(&document, remote);
    if changed_from_local || changed_from_remote {
        document.revision = local.revision.max(remote.revision).saturating_add(1);
        document.updated_at = format_timestamp_utc_ms(reference_now);
    }

    let attachments = merge_attachments(&document, local_attachments, remote_attachments);
    let conflict_count = conflicts.len();

    MergeOutcome {
        document,
        attachments,
        conflicts,
        notices,
        conflict_count,
        changed_from_local,
    }
}

/// Deterministic two-way merge without a common base (§7.5).
pub fn two_way_merge(
    local: &LocalVaultDocument,
    remote: &LocalVaultDocument,
    local_attachments: &[LocalAttachmentRecord],
    remote_attachments: &[LocalAttachmentRecord],
) -> MergeOutcome {
    two_way_merge_with_options(
        local,
        remote,
        local_attachments,
        remote_attachments,
        &MergeOptions::default(),
    )
}

/// Deterministic two-way merge with explicit device labels and reference time.
pub fn two_way_merge_with_options(
    local: &LocalVaultDocument,
    remote: &LocalVaultDocument,
    local_attachments: &[LocalAttachmentRecord],
    remote_attachments: &[LocalAttachmentRecord],
    options: &MergeOptions,
) -> MergeOutcome {
    let l_doc_ts = parse_timestamp_utc(&local.updated_at);
    let r_doc_ts = parse_timestamp_utc(&remote.updated_at);
    let max_doc_ts = l_doc_ts.max(r_doc_ts);
    let reference_now = options.now.unwrap_or(max_doc_ts);
    let fallback_ts = format_timestamp_utc_ms(reference_now);

    let l_doc_label = options.local_device_label.as_deref().unwrap_or("");
    let r_doc_label = options.remote_device_label.as_deref().unwrap_or("");

    let mut conflicts = Vec::new();
    let mut notices = Vec::new();
    let mut new_conflict_history = Vec::new();

    // --- 1. Items 2-way merge (§7.5) ---
    let l_items = index_items(&local.items);
    let r_items = index_items(&remote.items);
    let l_item_tombs = index_tombstones(&local.deleted_items);
    let r_item_tombs = index_tombstones(&remote.deleted_items);

    let mut all_item_ids = BTreeSet::new();
    all_item_ids.extend(l_items.keys().cloned());
    all_item_ids.extend(r_items.keys().cloned());

    let mut merged_items = Vec::new();
    for id in all_item_ids {
        match (l_items.get(&id), r_items.get(&id)) {
            (Some(l), None) => {
                // Keep unless remote has a tombstone with deletedAt >= item.updatedAt
                let suppressed_by_tombstone = r_item_tombs.get(&id).is_some_and(|t| {
                    parse_timestamp_utc(&t.deleted_at) >= parse_timestamp_utc(&l.payload.updated_at)
                });
                if !suppressed_by_tombstone {
                    merged_items.push(l.clone());
                }
            }
            (None, Some(r)) => {
                let suppressed_by_tombstone = l_item_tombs.get(&id).is_some_and(|t| {
                    parse_timestamp_utc(&t.deleted_at) >= parse_timestamp_utc(&r.payload.updated_at)
                });
                if !suppressed_by_tombstone {
                    merged_items.push(r.clone());
                }
            }
            (Some(l), Some(r)) => {
                let l_label =
                    resolve_item_device_label(local, &id, options.local_device_label.as_deref());
                let r_label =
                    resolve_item_device_label(remote, &id, options.remote_device_label.as_deref());
                if items_semantically_equal(l, r) {
                    let (winner, _, _, _) = choose_deterministic_item(l, r, &l_label, &r_label);
                    merged_items.push(winner.clone());
                } else {
                    let (winner, loser, _w_label, loser_label) =
                        choose_deterministic_item(l, r, &l_label, &r_label);
                    record_concurrent_item_conflict(
                        winner,
                        loser,
                        loser_label,
                        MergeConflictKind::TwoWayConcurrentEdit,
                        &fallback_ts,
                        &mut new_conflict_history,
                        &mut conflicts,
                    );
                    merged_items.push(winner.clone());
                }
            }
            (None, None) => {}
        }
    }

    // --- 2. Vaults 2-way merge ---
    let l_vaults = index_vaults(&local.vaults);
    let r_vaults = index_vaults(&remote.vaults);
    let l_vault_tombs = index_tombstones(&local.deleted_vaults);
    let r_vault_tombs = index_tombstones(&remote.deleted_vaults);

    let mut all_vault_ids = BTreeSet::new();
    all_vault_ids.extend(l_vaults.keys().cloned());
    all_vault_ids.extend(r_vaults.keys().cloned());

    let mut merged_vaults_map: BTreeMap<String, LocalVaultRecord> = BTreeMap::new();
    for vid in all_vault_ids {
        let is_personal = vid == DEFAULT_PERSONAL_VAULT_ID;
        match (l_vaults.get(&vid), r_vaults.get(&vid)) {
            (Some(l), None) => {
                let suppressed = !is_personal
                    && r_vault_tombs.get(&vid).is_some_and(|t| {
                        parse_timestamp_utc(&t.deleted_at) >= parse_timestamp_utc(&l.updated_at)
                    });
                if !suppressed {
                    merged_vaults_map.insert(vid, l.clone());
                }
            }
            (None, Some(r)) => {
                let suppressed = !is_personal
                    && l_vault_tombs.get(&vid).is_some_and(|t| {
                        parse_timestamp_utc(&t.deleted_at) >= parse_timestamp_utc(&r.updated_at)
                    });
                if !suppressed {
                    merged_vaults_map.insert(vid, r.clone());
                }
            }
            (Some(l), Some(r)) => {
                let chosen = choose_deterministic_vault(l, r, l_doc_label, r_doc_label);
                merged_vaults_map.insert(vid, chosen.clone());
            }
            (None, None) => {}
        }
    }
    ensure_personal_vault(
        &mut merged_vaults_map,
        &BTreeMap::new(),
        &l_vaults,
        &r_vaults,
        &fallback_ts,
    );
    reassign_orphaned_item_vaults(&mut merged_items, &merged_vaults_map, &mut notices);

    // --- 3. Name & Settings 2-way merge ---
    let l_name_ts = parse_timestamp_utc(&local.name_updated_at);
    let r_name_ts = parse_timestamp_utc(&remote.name_updated_at);
    let name_ord = compare_candidates(
        l_name_ts,
        l_doc_label,
        &sha256_canonical_json(&local.name),
        r_name_ts,
        r_doc_label,
        &sha256_canonical_json(&remote.name),
    );
    let merged_name = if name_ord == Ordering::Less {
        remote.name.clone()
    } else {
        local.name.clone()
    };
    let merged_name_updated_at = format_timestamp_utc_ms(l_name_ts.max(r_name_ts));

    let merged_settings =
        merge_settings_2way(&local.settings, &remote.settings, l_doc_label, r_doc_label);

    // --- 4. History, Generator History, Tombstones, Attachments ---
    let merged_item_history = merge_and_bound_item_history(
        &[
            &local.item_history,
            &remote.item_history,
            &new_conflict_history,
        ],
        merged_settings.history_keep_per_item,
    );
    let merged_generator_history =
        merge_generator_history(&local.generator_history, &remote.generator_history);

    let mut union_item_tombs = l_item_tombs;
    for (k, t) in r_item_tombs {
        union_item_tombs
            .entry(k)
            .and_modify(|existing| {
                if parse_timestamp_utc(&t.deleted_at) > parse_timestamp_utc(&existing.deleted_at) {
                    *existing = t.clone();
                }
            })
            .or_insert(t);
    }

    let mut union_vault_tombs = l_vault_tombs;
    for (k, t) in r_vault_tombs {
        union_vault_tombs
            .entry(k)
            .and_modify(|existing| {
                if parse_timestamp_utc(&t.deleted_at) > parse_timestamp_utc(&existing.deleted_at) {
                    *existing = t.clone();
                }
            })
            .or_insert(t);
    }

    merged_items.sort_by(|a, b| a.id.cmp(&b.id));
    let surviving_item_ids: BTreeSet<String> = merged_items.iter().map(|i| i.id.clone()).collect();
    let surviving_vault_ids: BTreeSet<String> = merged_vaults_map.keys().cloned().collect();

    let deleted_items = finalize_tombstones(union_item_tombs, &surviving_item_ids, reference_now);
    let deleted_vaults =
        finalize_tombstones(union_vault_tombs, &surviving_vault_ids, reference_now);

    let merged_extra = merge_extra_maps_2way(
        &local.extra,
        &remote.extra,
        l_doc_ts,
        r_doc_ts,
        l_doc_label,
        r_doc_label,
    );

    let mut document = LocalVaultDocument {
        schema: local.schema.clone(),
        vault_id: local.vault_id.clone(),
        name: merged_name,
        name_updated_at: merged_name_updated_at,
        created_at: earliest_valid_timestamp(&[&local.created_at, &remote.created_at], reference_now),
        updated_at: format_timestamp_utc_ms(max_doc_ts),
        revision: local.revision.max(remote.revision),
        vaults: sorted_vaults_vec(merged_vaults_map),
        items: merged_items,
        deleted_items,
        deleted_vaults,
        item_history: merged_item_history,
        generator_history: merged_generator_history,
        settings: merged_settings,
        extra: merged_extra,
    };

    let changed_from_local = !documents_semantically_equal(&document, local);
    let changed_from_remote = !documents_semantically_equal(&document, remote);
    if changed_from_local || changed_from_remote {
        document.revision = local.revision.max(remote.revision).saturating_add(1);
        document.updated_at = format_timestamp_utc_ms(reference_now);
    }

    let attachments = merge_attachments(&document, local_attachments, remote_attachments);
    let conflict_count = conflicts.len();

    MergeOutcome {
        document,
        attachments,
        conflicts,
        notices,
        conflict_count,
        changed_from_local,
    }
}

/// Apply one `LocalJournalDocument` (`KSJ1`) onto `doc` after validating `schema` and `VaultId`.
pub fn apply_journal_ops(
    doc: &mut LocalVaultDocument,
    journal: &LocalJournalDocument,
) -> Result<usize, CoreError> {
    if journal.schema != LOCAL_JOURNAL_SCHEMA_V1 {
        return Err(CoreError::Validation(format!(
            "不支持的增量日志 schema: {}",
            journal.schema
        )));
    }
    validate_vault_id(&journal.vault_id, &doc.vault_id)?;

    let valid_vault_ids: BTreeSet<String> = doc.vaults.iter().map(|v| v.id.clone()).collect();
    let mut applied = 0usize;
    let mut latest_ts = parse_timestamp_utc(&doc.updated_at);

    for op in &journal.ops {
        match op {
            LocalJournalOp::UpsertItem { item } => {
                let mut next_item = item.clone();
                if !valid_vault_ids.contains(&next_item.vault_id) {
                    next_item.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
                }

                doc.deleted_items.retain(|t| t.id != next_item.id);
                if let Some(pos) = doc.items.iter().position(|existing| existing.id == next_item.id) {
                    let existing = &doc.items[pos];
                    if !items_semantically_equal(existing, &next_item) {
                        doc.item_history.push(LocalItemHistoryEntry {
                            item_id: existing.id.clone(),
                            saved_at: normalize_timestamp_utc_ms(&existing.payload.updated_at),
                            reason: ItemHistoryReason::Edit,
                            device_label: journal.device_label.clone(),
                            item: existing.clone(),
                            extra: BTreeMap::new(),
                        });
                    }
                    doc.items[pos] = next_item.clone();
                } else {
                    doc.items.push(next_item.clone());
                }

                latest_ts = latest_ts
                    .max(parse_timestamp_utc(&next_item.payload.updated_at))
                    .max(parse_timestamp_utc(&journal.created_at));
                applied += 1;
            }
        }
    }

    if applied > 0 {
        doc.revision = doc.revision.saturating_add(1);
        doc.updated_at = format_timestamp_utc_ms(latest_ts);
        doc.item_history = merge_and_bound_item_history(
            &[&doc.item_history],
            doc.settings.history_keep_per_item,
        );
        doc.items.sort_by(|a, b| a.id.cmp(&b.id));
    }

    Ok(applied)
}

/// Apply multiple `LocalJournalDocument` files in chronological `createdAt` order.
pub fn apply_journals_in_order(
    doc: &mut LocalVaultDocument,
    journals: &[LocalJournalDocument],
) -> Result<usize, CoreError> {
    let mut ordered: Vec<&LocalJournalDocument> = journals.iter().collect();
    ordered.sort_by(|a, b| {
        parse_timestamp_utc(&a.created_at)
            .cmp(&parse_timestamp_utc(&b.created_at))
            .then_with(|| a.device_label.cmp(&b.device_label))
    });

    let mut total = 0usize;
    for j in ordered {
        total += apply_journal_ops(doc, j)?;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        FieldPurpose, FieldType, ItemAttachment, ItemCategory, ItemField, ItemPayload,
        ItemSection, WatchtowerFlags, ITEM_SCHEMA_V1,
    };
    use crate::local_vault::schema::LocalVaultRecord;

    const VAULT_UUID: &str = "7f3c2d8a4e114b908c5f22a1b4c8d9e0";

    fn make_item(id: &str, title: &str, password: &str, updated_at: &str) -> ItemDetail {
        ItemDetail {
            id: id.to_string(),
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            title: title.to_string(),
            favorite: false,
            deleted_at: None,
            payload: ItemPayload {
                schema: ITEM_SCHEMA_V1.to_string(),
                category: ItemCategory::Login,
                subtitle: None,
                icon: None,
                tags: vec!["alpha".to_string(), "beta".to_string()],
                urls: Vec::new(),
                sections: vec![ItemSection {
                    id: "sec-1".to_string(),
                    title: "Credentials".to_string(),
                    fields: vec![ItemField {
                        id: "f-pw".to_string(),
                        label: "Password".to_string(),
                        field_type: FieldType::Password,
                        value: password.to_string(),
                        sensitive: true,
                        copyable: true,
                        purpose: Some(FieldPurpose::Password),
                        linked_id: None,
                    }],
                }],
                passkeys: Vec::new(),
                notes: "initial notes".to_string(),
                password_history: Vec::new(),
                watchtower: WatchtowerFlags::default(),
                archived: false,
                reprompt: false,
                sso_provider: None,
                linked_item_ids: Vec::new(),
                attachments: Vec::new(),
                created_at: "2026-11-29T01:00:00.000Z".to_string(),
                updated_at: updated_at.to_string(),
                extra: Default::default(),
            },
        }
    }

    fn base_doc(items: Vec<ItemDetail>) -> LocalVaultDocument {
        let mut doc = LocalVaultDocument::new(VAULT_UUID, "Vault", "2026-11-29T01:00:00.000Z");
        doc.items = items;
        doc
    }

    fn att(id: &str, item_id: &str, data: &[u8]) -> LocalAttachmentRecord {
        LocalAttachmentRecord {
            attachment_id: id.to_string(),
            item_id: item_id.to_string(),
            file_name: format!("{id}.bin"),
            created_at_unix_ms: 1700000000000,
            data: data.to_vec(),
        }
    }

    // --- §7.2 Exhaustive 13-Row Matrix Tests ---

    #[test]
    fn row1_unchanged_in_both_keeps_item_without_conflict() {
        let b_item = make_item("i1", "GitHub", "pw1", "2026-11-29T01:00:00.000Z");
        let base = base_doc(vec![b_item.clone()]);
        let local = base.clone();
        let remote = base.clone();

        let out = three_way_merge(&base, &local, &remote, &[], &[]);
        assert_eq!(out.conflict_count, 0);
        assert!(out.notices.is_empty());
        assert_eq!(out.document.items, vec![b_item]);
        assert!(!out.changed_from_local);
    }

    #[test]
    fn row2_and_row3_one_side_changed_uses_changed_side() {
        let b_item = make_item("i1", "GitHub", "pw1", "2026-11-29T01:00:00.000Z");
        let edited = make_item("i1", "GitHub", "pw2", "2026-11-29T02:00:00.000Z");

        let base = base_doc(vec![b_item.clone()]);
        let local_changed = base_doc(vec![edited.clone()]);
        let remote_unchanged = base.clone();

        // Row 2: only L changed
        let out_l = three_way_merge(&base, &local_changed, &remote_unchanged, &[], &[]);
        assert_eq!(out_l.conflict_count, 0);
        assert_eq!(out_l.document.items, vec![edited.clone()]);

        // Row 3: only R changed
        let out_r = three_way_merge(&base, &remote_unchanged, &local_changed, &[], &[]);
        assert_eq!(out_r.conflict_count, 0);
        assert_eq!(out_r.document.items, vec![edited]);
    }

    #[test]
    fn row4_both_changed_identically_or_benign_drift_no_conflict() {
        let b_item = make_item("i1", "GitHub", "pw1", "2026-11-29T01:00:00.000Z");
        let l_item = make_item("i1", "GitHub", "pw2", "2026-11-29T02:00:00.000Z");
        let mut r_item = make_item("i1", "GitHub", "pw2", "2026-11-29T02:05:00+00:00");
        r_item.payload.tags = vec!["beta".to_string(), "alpha".to_string()]; // reordered tags!

        let base = base_doc(vec![b_item]);
        let local = base_doc(vec![l_item]);
        let remote = base_doc(vec![r_item]);

        let out = three_way_merge(&base, &local, &remote, &[], &[]);
        assert_eq!(out.conflict_count, 0);
        assert!(out.document.item_history.is_empty());
        assert_eq!(out.document.items.len(), 1);
    }

    #[test]
    fn benign_updated_at_drift_vs_real_edit_does_not_conflict() {
        let b_item = make_item("i1", "GitHub", "pw1", "2026-11-29T01:00:00.000Z");
        // Local only bumped updatedAt & reordered tags (semantically unchanged!)
        let mut l_item = b_item.clone();
        l_item.payload.updated_at = "2026-11-29T05:00:00.000Z".to_string();
        l_item.payload.tags = vec!["beta".to_string(), "alpha".to_string()];
        // Remote actually changed password with an earlier timestamp
        let r_item = make_item("i1", "GitHub", "pw-real-edit", "2026-11-29T02:00:00.000Z");

        let out = three_way_merge(
            &base_doc(vec![b_item]),
            &base_doc(vec![l_item]),
            &base_doc(vec![r_item.clone()]),
            &[],
            &[],
        );
        assert_eq!(out.conflict_count, 0);
        assert_eq!(out.document.items[0].payload.sections[0].fields[0].value, "pw-real-edit");
    }

    #[test]
    fn row5_soft_delete_vs_substantive_edit_keeps_edit_active_with_notice() {
        let b_item = make_item("i1", "Bank", "pw1", "2026-11-29T01:00:00.000Z");
        let mut l_trashed = b_item.clone();
        l_trashed.deleted_at = Some("2026-11-29T03:00:00.000Z".to_string());
        l_trashed.payload.updated_at = "2026-11-29T03:00:00.000Z".to_string();

        let r_edited = make_item("i1", "Bank Updated", "pw2", "2026-11-29T02:00:00.000Z");

        // Case A: L soft-deletes, R edits
        let out_a = three_way_merge(
            &base_doc(vec![b_item.clone()]),
            &base_doc(vec![l_trashed.clone()]),
            &base_doc(vec![r_edited.clone()]),
            &[],
            &[],
        );
        assert_eq!(out_a.conflict_count, 0);
        assert_eq!(out_a.notices.len(), 1);
        assert_eq!(
            out_a.notices[0].kind,
            MergeNoticeKind::SoftDeleteOverriddenByEdit
        );
        assert_eq!(out_a.document.items.len(), 1);
        assert_eq!(out_a.document.items[0].title, "Bank Updated");
        assert_eq!(out_a.document.items[0].deleted_at, None);

        // Case B: R soft-deletes, L edits (symmetric)
        let out_b = three_way_merge(
            &base_doc(vec![b_item]),
            &base_doc(vec![r_edited]),
            &base_doc(vec![l_trashed]),
            &[],
            &[],
        );
        assert_eq!(out_b.conflict_count, 0);
        assert_eq!(out_b.notices.len(), 1);
        assert_eq!(
            out_b.notices[0].kind,
            MergeNoticeKind::SoftDeleteOverriddenByEdit
        );
        assert_eq!(out_b.document.items[0].title, "Bank Updated");
        assert_eq!(out_b.document.items[0].deleted_at, None);
    }

    #[test]
    fn row6_concurrent_edits_winner_by_timestamp_and_loser_in_sync_conflict_history() {
        let b_item = make_item("i1", "Mail", "pw0", "2026-11-29T01:00:00.000Z");
        let l_item = make_item("i1", "Mail Local", "pwL", "2026-11-29T02:00:00.000Z");
        let r_item = make_item("i1", "Mail Remote", "pwR", "2026-11-29T03:00:00.000Z");

        let opts = MergeOptions {
            local_device_label: Some("MacBook".to_string()),
            remote_device_label: Some("iPhone".to_string()),
            now: None,
        };
        let out = three_way_merge_with_options(
            &base_doc(vec![b_item]),
            &base_doc(vec![l_item.clone()]),
            &base_doc(vec![r_item.clone()]),
            &[],
            &[],
            &opts,
        );
        assert_eq!(out.conflict_count, 1);
        assert_eq!(out.conflicts[0].kind, MergeConflictKind::ConcurrentEdit);
        assert_eq!(out.document.items, vec![r_item]);
        assert_eq!(out.document.item_history.len(), 1);
        assert_eq!(out.document.item_history[0].reason, ItemHistoryReason::SyncConflict);
        assert_eq!(out.document.item_history[0].device_label, "MacBook");
        assert_eq!(out.document.item_history[0].item, l_item);
    }

    #[test]
    fn rows7_to_11_hard_delete_rules() {
        let b_item = make_item("z1", "ToDelete", "pw0", "2026-11-29T01:00:00.000Z");
        let edited = make_item("z1", "KeptByEdit", "pw2", "2026-11-29T02:00:00.000Z");

        let base = base_doc(vec![b_item.clone()]);
        let empty = base_doc(vec![]);
        let unchanged = base.clone();
        let changed = base_doc(vec![edited.clone()]);

        // Row 7: L hard-deleted, R unchanged -> deleted + tombstone
        let r7 = three_way_merge(&base, &empty, &unchanged, &[], &[]);
        assert!(r7.document.items.is_empty());
        assert_eq!(r7.document.deleted_items.len(), 1);
        assert_eq!(r7.document.deleted_items[0].id, "z1");

        // Row 8: L hard-deleted, R edited -> R kept + notice
        let r8 = three_way_merge(&base, &empty, &changed, &[], &[]);
        assert_eq!(r8.document.items, vec![edited.clone()]);
        assert!(r8.document.deleted_items.is_empty());
        assert_eq!(r8.notices[0].kind, MergeNoticeKind::HardDeleteOverriddenByEdit);

        // Row 9: R hard-deleted, L unchanged -> deleted + tombstone
        let r9 = three_way_merge(&base, &unchanged, &empty, &[], &[]);
        assert!(r9.document.items.is_empty());
        assert_eq!(r9.document.deleted_items.len(), 1);

        // Row 10: R hard-deleted, L edited -> L kept + notice
        let r10 = three_way_merge(&base, &changed, &empty, &[], &[]);
        assert_eq!(r10.document.items, vec![edited]);
        assert!(r10.document.deleted_items.is_empty());
        assert_eq!(r10.notices[0].kind, MergeNoticeKind::HardDeleteOverriddenByEdit);

        // Row 11: both hard-deleted -> deleted + tombstone
        let r11 = three_way_merge(&base, &empty, &empty, &[], &[]);
        assert!(r11.document.items.is_empty());
        assert_eq!(r11.document.deleted_items.len(), 1);
    }

    #[test]
    fn rows12_and_13_created_in_one_or_both_sides() {
        let item_x = make_item("x", "X", "px", "2026-11-29T01:00:00.000Z");
        let item_y = make_item("y", "Y", "py", "2026-11-29T02:00:00.000Z");

        // Row 12: A modifies X, B creates Y
        let base = base_doc(vec![item_x.clone()]);
        let x_mod = make_item("x", "X mod", "px2", "2026-11-29T02:00:00.000Z");
        let local = base_doc(vec![x_mod.clone()]);
        let remote = base_doc(vec![item_x, item_y.clone()]);

        let out12 = three_way_merge(&base, &local, &remote, &[], &[]);
        assert_eq!(out12.conflict_count, 0);
        assert_eq!(out12.document.items, vec![x_mod, item_y]);

        // Row 13: Both created same ID with different content -> conflict
        let c_l = make_item("same", "FromL", "p1", "2026-11-29T02:00:00.000Z");
        let c_r = make_item("same", "FromR", "p2", "2026-11-29T02:05:00.000Z");
        let out13 = three_way_merge(
            &base_doc(vec![]),
            &base_doc(vec![c_l.clone()]),
            &base_doc(vec![c_r.clone()]),
            &[],
            &[],
        );
        assert_eq!(out13.conflict_count, 1);
        assert_eq!(out13.conflicts[0].kind, MergeConflictKind::BothCreatedSameId);
        assert_eq!(out13.document.items, vec![c_r]);
        assert_eq!(out13.document.item_history[0].item, c_l);
    }

    #[test]
    fn vault_deleted_on_one_side_reassigns_new_item_on_other_side_to_personal() {
        let work_vault = LocalVaultRecord {
            id: "work".to_string(),
            name: "Work".to_string(),
            icon: "briefcase".to_string(),
            color: "#112233".to_string(),
            is_default: false,
            travel_safe: true,
            created_at: "2026-11-29T00:00:00.000Z".to_string(),
            updated_at: "2026-11-29T00:00:00.000Z".to_string(),
            extra: BTreeMap::new(),
        };

        let mut base = base_doc(vec![]);
        base.vaults.push(work_vault);

        // Local deleted vault `work`
        let mut local = base.clone();
        local.vaults.retain(|v| v.id != "work");

        // Remote added an item inside `work`
        let mut remote = base.clone();
        let mut item_in_work = make_item("i-work", "Work Login", "pw", "2026-11-29T02:00:00.000Z");
        item_in_work.vault_id = "work".to_string();
        remote.items.push(item_in_work);

        let out = three_way_merge(&base, &local, &remote, &[], &[]);
        assert_eq!(out.document.vaults.len(), 1);
        assert_eq!(out.document.vaults[0].id, "personal");
        assert_eq!(out.document.items.len(), 1);
        assert_eq!(out.document.items[0].vault_id, "personal");
        assert!(out
            .notices
            .iter()
            .any(|n| n.kind == MergeNoticeKind::VaultDeletedReassignedToPersonal));
    }

    #[test]
    fn personal_vault_can_never_be_deleted() {
        let base = base_doc(vec![]);
        let mut local = base.clone();
        local.vaults.clear();
        let remote = base.clone();

        let out = three_way_merge(&base, &local, &remote, &[], &[]);
        assert!(out.document.vaults.iter().any(|v| v.id == "personal"));
    }

    #[test]
    fn clock_skew_one_hour_invariance_for_non_conflicting_edits() {
        let b_item_x = make_item("x", "X", "px0", "2026-11-29T10:00:00.000Z");
        let b_item_y = make_item("y", "Y", "py0", "2026-11-29T10:00:00.000Z");

        // Device A's clock is 1 hour behind! It edits X at 09:30.
        let l_item_x = make_item("x", "X edited", "px1", "2026-11-29T09:30:00.000Z");
        // Device B's clock is normal (11:00). It edits Y and leaves X untouched.
        let r_item_y = make_item("y", "Y edited", "py1", "2026-11-29T11:00:00.000Z");

        let base = base_doc(vec![b_item_x.clone(), b_item_y.clone()]);
        let local = base_doc(vec![l_item_x.clone(), b_item_y]);
        let remote = base_doc(vec![b_item_x, r_item_y.clone()]);

        let out = three_way_merge(&base, &local, &remote, &[], &[]);
        assert_eq!(out.conflict_count, 0);
        assert_eq!(out.document.items, vec![l_item_x, r_item_y]);
    }

    #[test]
    fn merge_is_deterministic_regardless_of_input_order_and_side_swapping() {
        let b1 = make_item("i1", "One", "p1", "2026-11-29T01:00:00.000Z");
        let b2 = make_item("i2", "Two", "p2", "2026-11-29T01:00:00.000Z");
        let base = base_doc(vec![b1.clone(), b2.clone()]);

        // Concurrent edits on i1 with EXACT SAME timestamp and NO device label -> tie-breaker SHA-256!
        let l1 = make_item("i1", "One A", "pA", "2026-11-29T02:00:00.000Z");
        let r1 = make_item("i1", "One B", "pB", "2026-11-29T02:00:00.000Z");
        let l3 = make_item("i3", "Three", "p3", "2026-11-29T02:00:00.000Z");
        let r4 = make_item("i4", "Four", "p4", "2026-11-29T02:00:00.000Z");

        let mut doc_l = base_doc(vec![b2.clone(), l1.clone(), l3.clone()]);
        doc_l.revision = 5;
        let mut doc_r = base_doc(vec![r4.clone(), r1.clone(), b2]);
        doc_r.revision = 6;

        let out_lr = three_way_merge(&base, &doc_l, &doc_r, &[], &[]);
        let out_rl = three_way_merge(&base, &doc_r, &doc_l, &[], &[]);

        assert_eq!(out_lr.document, out_rl.document);
        assert_eq!(out_lr.conflict_count, 1);
        assert_eq!(out_rl.conflict_count, 1);
    }

    #[test]
    fn history_keeps_edit_and_sync_conflict_bounded_separately() {
        let mut doc_l = base_doc(vec![]);
        doc_l.settings.history_keep_per_item = 2;

        let item = make_item("i1", "Base", "pw", "2026-11-29T01:00:00.000Z");
        for idx in 1..=4 {
            let mut h_item = item.clone();
            h_item.title = format!("Edit {idx}");
            doc_l.item_history.push(LocalItemHistoryEntry {
                item_id: "i1".to_string(),
                saved_at: format!("2026-11-29T0{idx}:00:00.000Z"),
                reason: ItemHistoryReason::Edit,
                device_label: "Mac".to_string(),
                item: h_item,
                extra: BTreeMap::new(),
            });
        }
        for idx in 1..=3 {
            let mut h_item = item.clone();
            h_item.title = format!("Conflict {idx}");
            doc_l.item_history.push(LocalItemHistoryEntry {
                item_id: "i1".to_string(),
                saved_at: format!("2026-11-29T1{idx}:00:00.000Z"),
                reason: ItemHistoryReason::SyncConflict,
                device_label: "iPhone".to_string(),
                item: h_item,
                extra: BTreeMap::new(),
            });
        }

        // Duplicate entry with same (item_id, saved_at, sha256) should deduplicate
        let mut doc_r = doc_l.clone();
        doc_r.item_history = vec![doc_l.item_history[0].clone()];

        let out = three_way_merge(&base_doc(vec![]), &doc_l, &doc_r, &[], &[]);
        let edits: Vec<_> = out
            .document
            .item_history
            .iter()
            .filter(|e| e.reason == ItemHistoryReason::Edit)
            .collect();
        let conflicts: Vec<_> = out
            .document
            .item_history
            .iter()
            .filter(|e| e.reason == ItemHistoryReason::SyncConflict)
            .collect();
        assert_eq!(edits.len(), 2);
        assert_eq!(conflicts.len(), 2);
        // Kept the 2 newest of each
        assert_eq!(edits[0].item.title, "Edit 4");
        assert_eq!(edits[1].item.title, "Edit 3");
        assert_eq!(conflicts[0].item.title, "Conflict 3");
        assert_eq!(conflicts[1].item.title, "Conflict 2");
    }

    #[test]
    fn per_field_settings_and_name_three_way_merge() {
        let mut base = base_doc(vec![]);
        base.name = "Old Name".to_string();
        base.name_updated_at = "2026-11-29T01:00:00.000Z".to_string();
        base.settings.auto_lock_minutes = 15;
        base.settings.clipboard_clear_seconds = 30;
        base.settings.settings_updated_at = "2026-11-29T01:00:00.000Z".to_string();

        // Local changes auto_lock_minutes & vault name
        let mut local = base.clone();
        local.name = "Local Name".to_string();
        local.name_updated_at = "2026-11-29T02:00:00.000Z".to_string();
        local.settings.auto_lock_minutes = 5;
        local.settings.settings_updated_at = "2026-11-29T02:00:00.000Z".to_string();

        // Remote changes clipboard_clear_seconds only
        let mut remote = base.clone();
        remote.settings.clipboard_clear_seconds = 60;
        remote.settings.settings_updated_at = "2026-11-29T03:00:00.000Z".to_string();

        let out = three_way_merge(&base, &local, &remote, &[], &[]);
        assert_eq!(out.document.name, "Local Name");
        assert_eq!(out.document.settings.auto_lock_minutes, 5);
        assert_eq!(out.document.settings.clipboard_clear_seconds, 60);
    }

    #[test]
    fn attachment_union_and_gc_during_merge() {
        let att_a = ItemAttachment {
            id: "a1".to_string(),
            file_name: "a.bin".to_string(),
            size: 2,
            size_name: "2 B".to_string(),
            has_local_data: true,
        };
        let att_b = ItemAttachment {
            id: "a2".to_string(),
            file_name: "b.bin".to_string(),
            size: 3,
            size_name: "3 B".to_string(),
            has_local_data: true,
        };
        let mut i1 = make_item("i1", "One", "p1", "2026-11-29T01:00:00.000Z");
        i1.payload.attachments = vec![att_a];
        let mut i2 = make_item("i2", "Two", "p2", "2026-11-29T01:00:00.000Z");
        i2.payload.attachments = vec![att_b];

        let base = base_doc(vec![]);
        let local = base_doc(vec![i1]);
        let remote = base_doc(vec![i2]);

        let out = three_way_merge(
            &base,
            &local,
            &remote,
            &[att("a1", "i1", b"hi"), att("orphan", "i9", b"dead")],
            &[att("a2", "i2", b"hey")],
        );
        let kept_ids: Vec<&str> = out
            .attachments
            .iter()
            .map(|a| a.attachment_id.as_str())
            .collect();
        assert_eq!(kept_ids, vec!["a1", "a2"]);
    }

    #[test]
    fn two_way_merge_tombstone_suppression_and_expired_tombstone_resurrection() {
        // Active item updated at T = 02:00
        let stale_item = make_item("old", "Old Item", "p", "2026-11-29T02:00:00.000Z");
        let newer_item = make_item("newer", "Newer Item", "p", "2026-11-29T05:00:00.000Z");
        let resurrected_item = make_item("res", "Resurrected", "p", "2025-01-01T00:00:00.000Z");

        let local = base_doc(vec![
            stale_item.clone(),
            newer_item.clone(),
            resurrected_item.clone(),
        ]);

        let mut remote = base_doc(vec![]);
        // Remote deleted "old" AFTER its updated_at -> stays deleted
        remote.deleted_items.push(TombstoneRecord {
            id: "old".to_string(),
            deleted_at: "2026-11-29T03:00:00.000Z".to_string(),
        });
        // Remote deleted "newer" BEFORE its updated_at -> item wins
        remote.deleted_items.push(TombstoneRecord {
            id: "newer".to_string(),
            deleted_at: "2026-11-29T04:00:00.000Z".to_string(),
        });
        // Remote's tombstone for "res" was already purged after >180 days (not present) -> resurrects!

        let out = two_way_merge(&local, &remote, &[], &[]);
        let ids: Vec<&str> = out.document.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["newer", "res"]);
        let tomb_ids: Vec<&str> = out
            .document
            .deleted_items
            .iter()
            .map(|t| t.id.as_str())
            .collect();
        assert_eq!(tomb_ids, vec!["old"]);
    }

    #[test]
    fn two_way_merge_concurrent_edit_produces_sync_conflict() {
        let l_item = make_item("i1", "Title L", "pL", "2026-11-29T02:00:00.000Z");
        let r_item = make_item("i1", "Title R", "pR", "2026-11-29T03:00:00.000Z");
        let out = two_way_merge(&base_doc(vec![l_item.clone()]), &base_doc(vec![r_item.clone()]), &[], &[]);
        assert_eq!(out.conflict_count, 1);
        assert_eq!(out.conflicts[0].kind, MergeConflictKind::TwoWayConcurrentEdit);
        assert_eq!(out.document.items, vec![r_item]);
        assert_eq!(out.document.item_history.len(), 1);
        assert_eq!(out.document.item_history[0].reason, ItemHistoryReason::SyncConflict);
        assert_eq!(out.document.item_history[0].item, l_item);
    }

    #[test]
    fn apply_journal_ops_updates_doc_and_rejects_vault_id_mismatch() {
        let existing = make_item("j1", "Old", "pw1", "2026-11-29T01:00:00.000Z");
        let mut doc = base_doc(vec![existing]);
        let updated = make_item("j1", "New From AutoFill", "pw2", "2026-11-29T12:00:00.000Z");
        let created = make_item("j2", "Created From AutoFill", "pw3", "2026-11-29T12:01:00.000Z");

        let journal = LocalJournalDocument::new(
            VAULT_UUID,
            "2026-11-29T12:01:00.000Z",
            "Cherry iPhone",
            vec![
                LocalJournalOp::UpsertItem { item: updated.clone() },
                LocalJournalOp::UpsertItem { item: created.clone() },
            ],
        );

        let count = apply_journal_ops(&mut doc, &journal).unwrap();
        assert_eq!(count, 2);
        assert_eq!(doc.items.len(), 2);
        assert_eq!(doc.item_history.len(), 1);
        assert_eq!(doc.item_history[0].reason, ItemHistoryReason::Edit);
        assert_eq!(doc.item_history[0].device_label, "Cherry iPhone");

        let bad_journal = LocalJournalDocument::new(
            "00000000000000000000000000000000",
            "2026-11-29T12:02:00.000Z",
            "Bad",
            vec![],
        );
        let err = apply_journal_ops(&mut doc, &bad_journal).unwrap_err();
        assert!(err.to_string().contains("VaultIdMismatch"));
    }

    #[test]
    fn device_label_tie_breaker_and_generator_history_union_cap() {
        let b_item = make_item("i1", "Item", "p0", "2026-11-29T01:00:00.000Z");
        let l_item = make_item("i1", "Item L", "pL", "2026-11-29T02:00:00.000Z");
        let r_item = make_item("i1", "Item R", "pR", "2026-11-29T02:00:00.000Z");

        let mut local = base_doc(vec![l_item.clone()]);
        let mut remote = base_doc(vec![r_item.clone()]);
        for idx in 0..35 {
            local.generator_history.push(GeneratorHistoryEntry {
                id: format!("g-{idx:02}"),
                value: format!("val-{idx}"),
                mode: "password".to_string(),
                entropy_bits: 80,
                source: None,
                created_at: format!("2026-11-29T01:{:02}:00.000Z", idx % 60),
            });
        }
        for idx in 25..60 {
            remote.generator_history.push(GeneratorHistoryEntry {
                id: format!("g-{idx:02}"),
                value: format!("val-{idx}"),
                mode: "password".to_string(),
                entropy_bits: 80,
                source: None,
                created_at: format!("2026-11-29T02:{:02}:00.000Z", idx % 60),
            });
        }

        let opts = MergeOptions {
            local_device_label: Some("Device-A".to_string()),
            remote_device_label: Some("Device-B".to_string()),
            now: None,
        };
        let out = three_way_merge_with_options(
            &base_doc(vec![b_item]),
            &local,
            &remote,
            &[],
            &[],
            &opts,
        );
        // "Device-B" > "Device-A" on exact timestamp tie
        assert_eq!(out.document.items, vec![r_item]);
        assert_eq!(out.document.item_history[0].device_label, "Device-A");
        // Union of 60 unique entries capped at GENERATOR_HISTORY_MAX_ENTRIES (50), newest first
        assert_eq!(
            out.document.generator_history.len(),
            GENERATOR_HISTORY_MAX_ENTRIES
        );
        assert_eq!(out.document.generator_history[0].id, "g-59");
    }

    #[test]
    fn apply_journals_in_chronological_order() {
        let mut doc = base_doc(vec![]);
        let j_late = LocalJournalDocument::new(
            VAULT_UUID,
            "2026-11-29T12:05:00.000Z",
            "iPhone",
            vec![LocalJournalOp::UpsertItem {
                item: make_item("j1", "Later Title", "pw2", "2026-11-29T12:05:00.000Z"),
            }],
        );
        let j_early = LocalJournalDocument::new(
            VAULT_UUID,
            "2026-11-29T12:01:00.000Z",
            "iPhone",
            vec![LocalJournalOp::UpsertItem {
                item: make_item("j1", "Earlier Title", "pw1", "2026-11-29T12:01:00.000Z"),
            }],
        );

        // Pass out-of-order slice
        let total = apply_journals_in_order(&mut doc, &[j_late, j_early]).unwrap();
        assert_eq!(total, 2);
        assert_eq!(doc.items[0].title, "Later Title");
        assert_eq!(doc.item_history.len(), 1);
        assert_eq!(doc.item_history[0].item.title, "Earlier Title");
    }
}
