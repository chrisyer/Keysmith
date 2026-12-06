use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use zeroize::Zeroizing;

use crate::domain::{
    LocalSessionInfo, LocalSyncResult, LocalSyncState, LocalVaultErrorCode, LocalVaultHeaderInfo,
};
use crate::error::CoreError;
use crate::local_vault::crypto::{
    derive_local_transformed_key, local_vault_error, parse_key_file_bytes, LocalTransformedKey,
};
use crate::local_vault::format::{
    decode_ksj1_bytes, decode_ksl1_bytes, encode_ksl1, inspect_header_bytes, inspect_header_path,
    inspect_header_reader, read_verified_working_body_only, AttachmentRecord, ContainerFamily,
    DecodedContainer, LocalVaultAuth, OuterHeader, UnknownAttachmentRecord, FORMAT_MINOR_V1_0,
};
use crate::local_vault::io::{
    list_journal_entries, scan_conflict_copies, sha256_bytes, working_path, LocalFileCoordinator,
};
use crate::local_vault::merge::{
    apply_journal_ops, three_way_merge_with_options, two_way_merge_with_options, MergeOptions,
    MergeOutcome,
};
use crate::local_vault::schema::{
    gc_unreferenced_attachments, validate_vault_id, LocalAttachmentRecord, LocalJournalDocument,
    LocalVaultDocument,
};
use crate::storage::Storage;
use crate::traits::BiometricKeyStore;

/// Maximum attempts for pre-rename target SHA-256 verification (§3.4).
pub const MAX_HASH_RACE_RETRIES: usize = 3;

/// Key prefix in `BiometricKeyStore` for local vaults (`local:<vaultIdHex>`, 32-byte `Km`).
pub const LOCAL_BIOMETRIC_KEY_PREFIX: &str = "local:";

/// Build the biometric keychain key name for a local vault (§5.7).
pub fn biometric_key_name(vault_id_hex: &str) -> String {
    format!("{LOCAL_BIOMETRIC_KEY_PREFIX}{vault_id_hex}")
}

#[derive(Clone)]
pub struct LocalVaultBundle {
    pub vault_id: [u8; 16],
    pub vault_id_hex: String,
    pub outer_header: OuterHeader,
    pub km: LocalTransformedKey,
    pub document: LocalVaultDocument,
    pub attachments: Vec<LocalAttachmentRecord>,
    pub unknown_attachments: Vec<UnknownAttachmentRecord>,
    pub target_path: PathBuf,
    pub last_target_sha256: Option<String>,
    pub pending_push: bool,
    pub conflict_copies: Vec<PathBuf>,
    pub sync_state: LocalSyncState,
    pub last_pushed_at: Option<String>,
    pub needs_password: bool,
    pub journal_warnings: Vec<String>,
}

impl std::fmt::Debug for LocalVaultBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVaultBundle")
            .field("vault_id_hex", &self.vault_id_hex)
            .field("target_path", &self.target_path)
            .field("sync_state", &self.sync_state)
            .field("pending_push", &self.pending_push)
            .field("needs_password", &self.needs_password)
            .finish_non_exhaustive()
    }
}

impl LocalVaultBundle {
    pub fn to_session_info(&self) -> LocalSessionInfo {
        LocalSessionInfo {
            vault_id: self.vault_id_hex.clone(),
            display_name: self.document.name.clone(),
            target_path: self.target_path.to_string_lossy().to_string(),
            requires_key_file: self.outer_header.requires_key_file,
            revision: self.document.revision,
            sync_state: self.sync_state,
            last_pushed_at: self.last_pushed_at.clone(),
            conflict_copy_count: self.conflict_copies.len(),
            read_only_higher_minor: false,
        }
    }
}

pub struct SyncCycleOutcome {
    pub sync_result: LocalSyncResult,
    pub document_replaced: bool,
    pub document: Option<LocalVaultDocument>,
    pub attachments: Option<Vec<LocalAttachmentRecord>>,
    pub unknown_attachments: Option<Vec<UnknownAttachmentRecord>>,
    pub outer_header: Option<OuterHeader>,
    pub new_km: Option<LocalTransformedKey>,
    pub last_target_sha256: Option<String>,
    pub pending_push: bool,
    pub conflict_copies: Vec<PathBuf>,
    pub last_pushed_at: Option<String>,
    pub needs_password: bool,
    pub journal_warnings: Vec<String>,
}

impl std::fmt::Debug for SyncCycleOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncCycleOutcome")
            .field("sync_result", &self.sync_result)
            .field("document_replaced", &self.document_replaced)
            .field("pending_push", &self.pending_push)
            .field("needs_password", &self.needs_password)
            .finish_non_exhaustive()
    }
}

pub struct LocalSyncContext<'a> {
    pub app_data_dir: &'a Path,
    pub storage: &'a Storage,
    pub coordinator: &'a dyn LocalFileCoordinator,
    pub biometric: &'a dyn BiometricKeyStore,
    pub device_label: &'a str,
}

pub(crate) fn to_schema_attachments(records: &[AttachmentRecord]) -> Vec<LocalAttachmentRecord> {
    records
        .iter()
        .map(|r| LocalAttachmentRecord {
            attachment_id: r.attachment_id.clone(),
            item_id: r.item_id.clone(),
            file_name: r.file_name.clone(),
            created_at_unix_ms: r.created_at_unix_ms,
            data: r.data.to_vec(),
        })
        .collect()
}

pub(crate) fn to_format_attachments(records: &[LocalAttachmentRecord]) -> Vec<AttachmentRecord> {
    records
        .iter()
        .map(|r| AttachmentRecord {
            attachment_id: r.attachment_id.clone(),
            item_id: r.item_id.clone(),
            file_name: r.file_name.clone(),
            created_at_unix_ms: r.created_at_unix_ms,
            data: Zeroizing::new(r.data.clone()),
        })
        .collect()
}

/// Resolve key file bytes from either a file path or a base64 payload (§5.3).
pub fn resolve_key_file(
    key_file_path: Option<&str>,
    key_file_bytes_base64: Option<&str>,
    coordinator: &dyn LocalFileCoordinator,
) -> Result<Option<Zeroizing<[u8; 32]>>, CoreError> {
    if let Some(raw_path) = key_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = coordinator.read_coordinated(Path::new(raw_path))?;
        return parse_key_file_bytes(&bytes).map(Some);
    }
    if let Some(raw_b64) = key_file_bytes_base64
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let stripped = raw_b64
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or(raw_b64);
        let decoded = Zeroizing::new(
            B64.decode(stripped)
                .map_err(|e| CoreError::Validation(format!("密钥文件 Base64 解码失败: {e}")))?,
        );
        return parse_key_file_bytes(&decoded).map(Some);
    }
    Ok(None)
}

/// Encode a `LocalVaultDocument` + attachments into `KSL1` container bytes.
pub fn encode_local_vault_bytes(
    vault_id: [u8; 16],
    outer_header: &OuterHeader,
    km: &LocalTransformedKey,
    doc: &LocalVaultDocument,
    attachments: &[LocalAttachmentRecord],
    unknown_attachments: &[UnknownAttachmentRecord],
) -> Result<Vec<u8>, CoreError> {
    let body_json = Zeroizing::new(doc.to_json_bytes()?);
    let kept_atts = gc_unreferenced_attachments(doc, attachments.to_vec());
    let fmt_atts = to_format_attachments(&kept_atts);
    encode_ksl1(
        vault_id,
        outer_header.format_minor.max(FORMAT_MINOR_V1_0),
        outer_header.compression,
        outer_header.requires_key_file,
        &outer_header.kdf_params,
        km,
        &body_json,
        &fmt_atts,
        unknown_attachments,
    )
}

/// Passwordless header inspection using coordinated read or direct header read (§3.2).
pub fn inspect_local_vault_header(
    path: &Path,
    coordinator: &dyn LocalFileCoordinator,
) -> Result<LocalVaultHeaderInfo, CoreError> {
    // Prefer fast header-only read on normal local paths, falling back to coordinator on failure
    // or when custom coordinators are injected. Wait: if file is small or coordinated, try fast path
    // if file exists directly; otherwise use coordinator.
    match inspect_header_path(path) {
        Ok(info) => Ok(info),
        Err(err) => {
            if matches!(err, CoreError::Storage(_)) {
                let bytes = coordinator.read_coordinated(path)?;
                inspect_header_bytes(&bytes)
            } else {
                Err(err)
            }
        }
    }
}

/// Derive `Km` from an `OuterHeader` + user credentials, checking KDF limits & keyfile requirement BEFORE Argon2.
pub(super) fn derive_km_for_header(
    header: &OuterHeader,
    master_password: &str,
    key_file: Option<&[u8; 32]>,
) -> Result<LocalTransformedKey, CoreError> {
    if !header.kdf_params.within_limits() {
        return Err(local_vault_error(
            LocalVaultErrorCode::KdfLimitsExceeded,
            format!(
                "KDF parameters exceed safety bounds (I={}, M={} MiB, P={})",
                header.kdf_params.iterations,
                header.kdf_params.memory_mib,
                header.kdf_params.parallelism
            ),
        ));
    }
    if header.requires_key_file && key_file.is_none() {
        return Err(local_vault_error(
            LocalVaultErrorCode::KeyFileRequired,
            "this vault requires a key file",
        ));
    }
    derive_local_transformed_key(master_password, key_file, &header.kdf_params)
}

pub(super) fn decode_document_from_container(
    decoded: DecodedContainer,
) -> Result<
    (
        OuterHeader,
        LocalVaultDocument,
        Vec<LocalAttachmentRecord>,
        Vec<UnknownAttachmentRecord>,
    ),
    CoreError,
> {
    let vault_id_hex = decoded.header.vault_id_hex();
    let doc = LocalVaultDocument::from_json_bytes(&decoded.body_json, Some(&vault_id_hex))?;
    let atts = to_schema_attachments(&decoded.attachments);
    Ok((decoded.header, doc, atts, decoded.unknown_attachment_records))
}

/// Compute effective `LocalSyncState` from flags and conflict copies.
pub fn compute_sync_state(
    needs_password: bool,
    target_unavailable: bool,
    pending_push: bool,
    conflict_copies: &[PathBuf],
) -> LocalSyncState {
    if needs_password {
        LocalSyncState::NeedsPassword
    } else if target_unavailable {
        LocalSyncState::TargetUnavailable
    } else if !conflict_copies.is_empty() {
        LocalSyncState::ConflictCopiesFound
    } else if pending_push {
        LocalSyncState::Pending
    } else {
        LocalSyncState::Synced
    }
}

/// Scan `target_path`'s parent directory for conflict copies sharing the same `VaultId` (§3.5).
pub fn scan_target_conflict_copies(
    target_path: &Path,
    expected_vault_id: [u8; 16],
    coordinator: &dyn LocalFileCoordinator,
) -> Vec<PathBuf> {
    scan_conflict_copies(target_path, expected_vault_id, coordinator, |bytes| {
        inspect_header_reader(bytes)
            .ok()
            .filter(|h| h.family == ContainerFamily::Ksl1)
            .map(|h| h.vault_id)
    })
    .unwrap_or_default()
}

/// Read-only preview of `working.keysmith` stopping immediately after `BodyJSON` (§6.1).
/// Security boundary: ONLY call on an already-verified local `working.keysmith`.
pub fn read_working_body_preview(
    app_data_dir: &Path,
    vault_id_hex: &str,
    km: &LocalTransformedKey,
    coordinator: &dyn LocalFileCoordinator,
) -> Result<LocalVaultDocument, CoreError> {
    let w_path = working_path(app_data_dir, vault_id_hex)?;
    let bytes = coordinator.read_coordinated(&w_path)?;
    let decoded = read_verified_working_body_only(
        std::io::Cursor::new(&bytes),
        LocalVaultAuth::TransformedKey(km),
    )?;
    validate_vault_id(&decoded.header.vault_id_hex(), vault_id_hex)?;
    LocalVaultDocument::from_json_bytes(&decoded.body_json, Some(vault_id_hex))
}

/// Step 1 of §3.7: Apply all pending `journal/*.ksj` entries onto `doc` using current local `Km`,
/// write updated `working.keysmith` atomically, and delete applied `.ksj` files only after persistence.
/// Corrupted or mismatched `.ksj` files are preserved and reported in `warnings`.
pub fn apply_pending_journals_to_doc(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    outer_header: &OuterHeader,
    km: &LocalTransformedKey,
    doc: &mut LocalVaultDocument,
    attachments: &[LocalAttachmentRecord],
    unknown_attachments: &[UnknownAttachmentRecord],
) -> Result<(usize, Vec<String>, Option<Vec<u8>>), CoreError> {
    let j_paths = list_journal_entries(ctx.app_data_dir, vault_id_hex)?;
    if j_paths.is_empty() {
        return Ok((0, Vec::new(), None));
    }

    let mut applied_paths = Vec::new();
    let mut warnings = Vec::new();
    let mut ops_applied = 0usize;

    for jpath in j_paths {
        let raw = match ctx.coordinator.read_coordinated(&jpath) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("读取增量日志失败 ({}): {e}", jpath.display()));
                continue;
            }
        };
        let decoded = match decode_ksj1_bytes(&raw, LocalVaultAuth::TransformedKey(km), &vault_id) {
            Ok(d) => d,
            Err(e) => {
                warnings.push(format!("校验增量日志失败 ({}): {e}", jpath.display()));
                continue;
            }
        };
        let journal = match LocalJournalDocument::from_json_bytes(&decoded.body_json, Some(vault_id_hex)) {
            Ok(j) => j,
            Err(e) => {
                warnings.push(format!("解析增量日志失败 ({}): {e}", jpath.display()));
                continue;
            }
        };
        match apply_journal_ops(doc, &journal) {
            Ok(count) => {
                ops_applied += count;
                applied_paths.push(jpath);
            }
            Err(e) => {
                warnings.push(format!("应用增量日志失败 ({}): {e}", jpath.display()));
            }
        }
    }

    if applied_paths.is_empty() {
        return Ok((0, warnings, None));
    }

    let updated_working_bytes = encode_local_vault_bytes(
        vault_id,
        outer_header,
        km,
        doc,
        attachments,
        unknown_attachments,
    )?;
    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    ctx.coordinator
        .write_atomic_coordinated(&w_path, &updated_working_bytes)?;

    for jpath in applied_paths {
        let _ = std::fs::remove_file(jpath);
    }

    Ok((ops_applied, warnings, Some(updated_working_bytes)))
}

pub(super) fn merge_against_base(
    base_bytes_opt: Option<&[u8]>,
    km: &LocalTransformedKey,
    local_doc: &LocalVaultDocument,
    local_atts: &[LocalAttachmentRecord],
    remote_doc: &LocalVaultDocument,
    remote_atts: &[LocalAttachmentRecord],
    opts: &MergeOptions,
) -> MergeOutcome {
    if let Some(base_bytes) = base_bytes_opt {
        if let Ok(base_decoded) = decode_ksl1_bytes(base_bytes, LocalVaultAuth::TransformedKey(km))
        {
            if let Ok((_, base_doc, _base_atts, _)) = decode_document_from_container(base_decoded) {
                return three_way_merge_with_options(
                    &base_doc,
                    local_doc,
                    remote_doc,
                    local_atts,
                    remote_atts,
                    opts,
                );
            }
        }
    }
    two_way_merge_with_options(local_doc, remote_doc, local_atts, remote_atts, opts)
}

pub(super) fn push_unchanged_target(
    ctx: &LocalSyncContext<'_>,
    target_path: &Path,
    base_path: &Path,
    expected_sha: &str,
    bytes: &[u8],
) -> Result<String, CoreError> {
    let pre_sha = sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?);
    if pre_sha != expected_sha {
        return Err(CoreError::Internal(
            "target hash changed before pass-through push".to_string(),
        ));
    }
    ctx.coordinator.write_atomic_coordinated(target_path, bytes)?;
    let post_sha = sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?);
    let expected_written = sha256_bytes(bytes);
    if post_sha != expected_written {
        return Err(CoreError::Storage(
            "写入同步目标后回读校验哈希不一致".to_string(),
        ));
    }
    ctx.coordinator.write_atomic_coordinated(base_path, bytes)?;
    Ok(post_sha)
}

pub(super) fn push_bytes_with_hash_race_retry<F>(
    ctx: &LocalSyncContext<'_>,
    target_path: &Path,
    initial_target_sha: &str,
    initial_bytes: &[u8],
    initial_doc: LocalVaultDocument,
    initial_atts: Vec<LocalAttachmentRecord>,
    mut re_merge: F,
) -> Result<(String, Vec<u8>, LocalVaultDocument, Vec<LocalAttachmentRecord>), CoreError>
where
    F: FnMut() -> Result<
        (String, Vec<u8>, LocalVaultDocument, Vec<LocalAttachmentRecord>),
        CoreError,
    >,
{
    let mut expected_sha = initial_target_sha.to_string();
    let mut candidate_bytes = initial_bytes.to_vec();
    let mut candidate_doc = initial_doc;
    let mut candidate_atts = initial_atts;

    for attempt in 0..MAX_HASH_RACE_RETRIES {
        let cur_sha = sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?);
        if cur_sha != expected_sha {
            if attempt + 1 >= MAX_HASH_RACE_RETRIES {
                return Err(CoreError::Storage(
                    "同步目标在写入期间被连续修改，已保留本地工作副本并中止覆盖".to_string(),
                ));
            }
            let (fresh_sha, fresh_bytes, fresh_doc, fresh_atts) = re_merge()?;
            expected_sha = fresh_sha;
            candidate_bytes = fresh_bytes;
            candidate_doc = fresh_doc;
            candidate_atts = fresh_atts;
            continue;
        }

        ctx.coordinator
            .write_atomic_coordinated(target_path, &candidate_bytes)?;
        let written_sha = sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?);
        let wanted_sha = sha256_bytes(&candidate_bytes);
        if written_sha != wanted_sha {
            if attempt + 1 >= MAX_HASH_RACE_RETRIES {
                return Err(CoreError::Storage(
                    "写入同步目标后回读校验哈希不一致".to_string(),
                ));
            }
            let (fresh_sha, fresh_bytes, fresh_doc, fresh_atts) = re_merge()?;
            expected_sha = fresh_sha;
            candidate_bytes = fresh_bytes;
            candidate_doc = fresh_doc;
            candidate_atts = fresh_atts;
            continue;
        }

        return Ok((written_sha, candidate_bytes, candidate_doc, candidate_atts));
    }

    Err(CoreError::Storage(
        "同步目标写入重试次数已耗尽".to_string(),
    ))
}
