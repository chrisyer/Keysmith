use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::domain::{
    LocalSessionInfo, LocalSyncResult, LocalSyncState, LocalVaultChangeCredentialsInput,
    LocalVaultCreateInput, LocalVaultHeaderInfo, LocalVaultOpenInput, LocalVaultProfile,
};
use crate::error::CoreError;
use crate::traits::BiometricKeyStore;

use super::crypto::{
    derive_local_transformed_key, generate_keepass_xml_v2_key_file, local_vault_error,
    parse_key_file_bytes, LocalKdfParams, LocalTransformedKey, DEFAULT_KDF_ITERATIONS,
    DEFAULT_KDF_MEMORY_MIB, DEFAULT_KDF_PARALLELISM,
};
use super::format::{
    decode_ksj1_bytes, decode_ksl1_bytes, encode_ksl1, inspect_header_bytes, inspect_header_path,
    inspect_header_reader, read_verified_working_body_only, vault_id_to_hex, AttachmentRecord,
    CompressionAlgorithm, ContainerFamily, DecodedContainer, LocalVaultAuth, OuterHeader,
    UnknownAttachmentRecord, FORMAT_MINOR_V1_0,
};
use super::io::{
    atomic_write_bytes, base_path, cleanup_stale_tmp_files, cleanup_working_dir_tmp_files,
    ensure_working_vault_dirs, list_journal_entries, save_local_snapshot, scan_conflict_copies,
    sha256_bytes, working_path, LocalFileCoordinator,
};
use super::merge::{
    apply_journal_ops, three_way_merge_with_options, two_way_merge_with_options, MergeOptions,
    MergeOutcome,
};
use super::schema::{
    gc_unreferenced_attachments, now_utc_ms, validate_vault_id, LocalAttachmentRecord,
    LocalJournalDocument, LocalVaultDocument,
};
use crate::domain::LocalVaultErrorCode;
use crate::storage::Storage;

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
fn derive_km_for_header(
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

fn decode_document_from_container(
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

/// Create a brand-new local `.keysmith` vault at `input.target_path` (§3.1, §9.2).
pub fn create_local_vault(
    ctx: &LocalSyncContext<'_>,
    input: &LocalVaultCreateInput,
) -> Result<LocalVaultBundle, CoreError> {
    let target_str = input.target_path.trim();
    if target_str.is_empty() {
        return Err(CoreError::Validation("同步目标路径不能为空".to_string()));
    }
    let target_path = PathBuf::from(target_str);
    if target_path.exists() {
        return Err(CoreError::Validation(format!(
            "目标文件已存在，请选择其他路径或直接打开: {}",
            target_path.display()
        )));
    }
    let vault_name = input.name.trim();
    if vault_name.is_empty() {
        return Err(CoreError::Validation("本地库名称不能为空".to_string()));
    }
    if input.master_password.is_empty() {
        return Err(CoreError::Validation("主密码不能为空".to_string()));
    }

    let has_existing_kf = input
        .key_file_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();
    let has_gen_kf = input
        .generate_key_file_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();
    if has_existing_kf && has_gen_kf {
        return Err(CoreError::Validation(
            "不能同时指定已有密钥文件与生成新密钥文件".to_string(),
        ));
    }

    let key_file_bytes: Option<Zeroizing<[u8; 32]>> = if let Some(gen_path) = input
        .generate_key_file_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (xml, kf_bytes) = generate_keepass_xml_v2_key_file();
        atomic_write_bytes(Path::new(gen_path), xml.as_bytes())?;
        Some(kf_bytes)
    } else {
        resolve_key_file(input.key_file_path.as_deref(), None, ctx.coordinator)?
    };

    let requires_key_file = key_file_bytes.is_some();
    let kdf_params = LocalKdfParams::new_random(
        input.kdf_iterations.unwrap_or(DEFAULT_KDF_ITERATIONS),
        input.kdf_memory_mib.unwrap_or(DEFAULT_KDF_MEMORY_MIB),
        input.kdf_parallelism.unwrap_or(DEFAULT_KDF_PARALLELISM),
    )?;
    kdf_params.validate()?;

    let mut vault_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut vault_id);
    let vault_id_hex = vault_id_to_hex(&vault_id);
    let now = now_utc_ms();

    let document = LocalVaultDocument::new(vault_id_hex.clone(), vault_name.to_string(), now.clone());
    let km = derive_local_transformed_key(
        &input.master_password,
        key_file_bytes.as_ref().map(|z| &**z),
        &kdf_params,
    )?;

    let body_json = Zeroizing::new(document.to_json_bytes()?);
    let ksl1_bytes = encode_ksl1(
        vault_id,
        FORMAT_MINOR_V1_0,
        CompressionAlgorithm::Gzip,
        requires_key_file,
        &kdf_params,
        &km,
        &body_json,
        &[],
        &[],
    )?;
    let outer_header = inspect_header_reader(ksl1_bytes.as_slice())?;
    let target_sha = sha256_bytes(&ksl1_bytes);

    let _ = cleanup_stale_tmp_files(&target_path);
    ensure_working_vault_dirs(ctx.app_data_dir, &vault_id_hex)?;
    let w_path = working_path(ctx.app_data_dir, &vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, &vault_id_hex)?;

    ctx.coordinator
        .write_atomic_coordinated(&target_path, &ksl1_bytes)?;
    ctx.coordinator.write_atomic_coordinated(&w_path, &ksl1_bytes)?;
    ctx.coordinator.write_atomic_coordinated(&b_path, &ksl1_bytes)?;

    let profile = LocalVaultProfile {
        vault_id: vault_id_hex.clone(),
        display_name: vault_name.to_string(),
        target_path: target_path.to_string_lossy().to_string(),
        target_bookmark_base64: None,
        last_opened_at: now.clone(),
        last_target_sha256: Some(target_sha.clone()),
        pending_push: false,
        biometric_enabled: false,
        auto_lock_minutes: Some(document.settings.auto_lock_minutes),
        clipboard_clear_seconds: Some(document.settings.clipboard_clear_seconds),
    };
    ctx.storage.upsert_local_vault_profile(&profile)?;

    Ok(LocalVaultBundle {
        vault_id,
        vault_id_hex,
        outer_header,
        km,
        document,
        attachments: Vec::new(),
        unknown_attachments: Vec::new(),
        target_path,
        last_target_sha256: Some(target_sha),
        pending_push: false,
        conflict_copies: Vec::new(),
        sync_state: LocalSyncState::Synced,
        last_pushed_at: Some(now),
        needs_password: false,
        journal_warnings: Vec::new(),
    })
}

/// Open an existing local `.keysmith` vault by password (+ optional key file) (§3.2, §3.7).
pub fn open_local_vault(
    ctx: &LocalSyncContext<'_>,
    input: &LocalVaultOpenInput,
) -> Result<LocalVaultBundle, CoreError> {
    let target_str = input.target_path.trim();
    if target_str.is_empty() {
        return Err(CoreError::Validation("文件路径不能为空".to_string()));
    }
    let target_path = PathBuf::from(target_str);
    let _ = cleanup_stale_tmp_files(&target_path);

    let key_file = resolve_key_file(
        input.key_file_path.as_deref(),
        input.key_file_bytes_base64.as_deref(),
        ctx.coordinator,
    )?;

    // Read target completely via coordinator (handle-less read)
    let target_bytes = ctx.coordinator.read_coordinated(&target_path)?;
    let target_header = inspect_header_reader(target_bytes.as_slice())?;
    if target_header.family != ContainerFamily::Ksl1 {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "not a KSL1 local vault container",
        ));
    }

    let km = derive_km_for_header(
        &target_header,
        &input.master_password,
        key_file.as_ref().map(|z| &**z),
    )?;
    let target_decoded = decode_ksl1_bytes(&target_bytes, LocalVaultAuth::TransformedKey(&km))?;
    let (outer_header, mut doc, mut atts, mut unknown_atts) =
        decode_document_from_container(target_decoded)?;

    let vault_id = outer_header.vault_id;
    let vault_id_hex = vault_id_to_hex(&vault_id);
    let mut last_target_sha256 = sha256_bytes(&target_bytes);
    let mut pending_push = false;
    let mut last_pushed_at: Option<String> = None;
    let mut journal_warnings = Vec::new();

    ensure_working_vault_dirs(ctx.app_data_dir, &vault_id_hex)?;
    let _ = cleanup_working_dir_tmp_files(ctx.app_data_dir, &vault_id_hex);
    let w_path = working_path(ctx.app_data_dir, &vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, &vault_id_hex)?;
    let existing_profile = ctx.storage.get_local_vault_profile(&vault_id_hex)?;

    if w_path.exists() {
        let working_bytes = ctx.coordinator.read_coordinated(&w_path)?;
        match decode_ksl1_bytes(&working_bytes, LocalVaultAuth::TransformedKey(&km)) {
            Ok(w_decoded) => {
                let (w_header, mut w_doc, w_atts, w_unknown) =
                    decode_document_from_container(w_decoded)?;
                let (applied_ops, j_warns, _) = apply_pending_journals_to_doc(
                    ctx,
                    vault_id,
                    &vault_id_hex,
                    &w_header,
                    &km,
                    &mut w_doc,
                    &w_atts,
                    &w_unknown,
                )?;
                journal_warnings.extend(j_warns);

                let base_bytes_opt = if b_path.exists() {
                    ctx.coordinator.read_coordinated(&b_path).ok()
                } else {
                    None
                };
                let working_dirty = existing_profile
                    .as_ref()
                    .map(|p| p.pending_push)
                    .unwrap_or(false)
                    || applied_ops > 0
                    || base_bytes_opt
                        .as_ref()
                        .map(|bb| sha256_bytes(bb) != sha256_bytes(&working_bytes))
                        .unwrap_or(false);

                if working_dirty {
                    let _ = save_local_snapshot(ctx.app_data_dir, &vault_id_hex, &working_bytes);
                    let opts = MergeOptions {
                        local_device_label: Some(ctx.device_label.to_string()),
                        remote_device_label: None,
                        now: Some(Utc::now()),
                    };
                    let outcome = merge_against_base(
                        base_bytes_opt.as_deref(),
                        &km,
                        &w_doc,
                        &w_atts,
                        &doc,
                        &atts,
                        &opts,
                    );
                    doc = outcome.document;
                    atts = outcome.attachments;
                    for u in w_unknown {
                        if !unknown_atts.iter().any(|x| x == &u) {
                            unknown_atts.push(u);
                        }
                    }

                    let merged_bytes = encode_local_vault_bytes(
                        vault_id,
                        &outer_header,
                        &km,
                        &doc,
                        &atts,
                        &unknown_atts,
                    )?;
                    match push_bytes_with_hash_race_retry(
                        ctx,
                        &target_path,
                        &last_target_sha256,
                        &merged_bytes,
                        doc.clone(),
                        atts.clone(),
                        || {
                            let fresh_target_bytes = ctx.coordinator.read_coordinated(&target_path)?;
                            let fresh_sha = sha256_bytes(&fresh_target_bytes);
                            let fresh_decoded = decode_ksl1_bytes(
                                &fresh_target_bytes,
                                LocalVaultAuth::TransformedKey(&km),
                            )?;
                            let (fh, fdoc, fatts, funknown) =
                                decode_document_from_container(fresh_decoded)?;
                            let o = merge_against_base(
                                base_bytes_opt.as_deref(),
                                &km,
                                &w_doc,
                                &w_atts,
                                &fdoc,
                                &fatts,
                                &opts,
                            );
                            let bytes = encode_local_vault_bytes(
                                vault_id,
                                &fh,
                                &km,
                                &o.document,
                                &o.attachments,
                                &funknown,
                            )?;
                            Ok((fresh_sha, bytes, o.document, o.attachments))
                        },
                    ) {
                        Ok((new_sha, final_bytes, final_doc, final_atts)) => {
                            doc = final_doc;
                            atts = final_atts;
                            last_target_sha256 = new_sha;
                            last_pushed_at = Some(now_utc_ms());
                            ctx.coordinator.write_atomic_coordinated(&w_path, &final_bytes)?;
                            ctx.coordinator.write_atomic_coordinated(&b_path, &final_bytes)?;
                        }
                        Err(_) => {
                            pending_push = true;
                            ctx.coordinator
                                .write_atomic_coordinated(&w_path, &merged_bytes)?;
                        }
                    }
                } else {
                    ctx.coordinator.write_atomic_coordinated(&w_path, &target_bytes)?;
                    ctx.coordinator.write_atomic_coordinated(&b_path, &target_bytes)?;
                }
            }
            Err(_) => {
                // Working copy was encrypted under a different Km (e.g., remote password changed).
                // Preserve a recovery snapshot before replacing working/base with target.
                let _ = save_local_snapshot(ctx.app_data_dir, &vault_id_hex, &working_bytes);
                ctx.coordinator.write_atomic_coordinated(&w_path, &target_bytes)?;
                ctx.coordinator.write_atomic_coordinated(&b_path, &target_bytes)?;
            }
        }
    } else {
        ctx.coordinator.write_atomic_coordinated(&w_path, &target_bytes)?;
        ctx.coordinator.write_atomic_coordinated(&b_path, &target_bytes)?;
        // Apply any orphan journals matching this vault_id + km
        let (applied_ops, j_warns, maybe_bytes) = apply_pending_journals_to_doc(
            ctx,
            vault_id,
            &vault_id_hex,
            &outer_header,
            &km,
            &mut doc,
            &atts,
            &unknown_atts,
        )?;
        journal_warnings.extend(j_warns);
        if applied_ops > 0 {
            pending_push = true;
            if let Some(updated_bytes) = maybe_bytes {
                let _ = updated_bytes;
            }
        }
    }

    let conflict_copies = scan_target_conflict_copies(&target_path, vault_id, ctx.coordinator);
    let sync_state = compute_sync_state(false, false, pending_push, &conflict_copies);

    let now = now_utc_ms();
    let profile = LocalVaultProfile {
        vault_id: vault_id_hex.clone(),
        display_name: doc.name.clone(),
        target_path: target_path.to_string_lossy().to_string(),
        target_bookmark_base64: input
            .target_bookmark_base64
            .clone()
            .or_else(|| existing_profile.as_ref().and_then(|p| p.target_bookmark_base64.clone())),
        last_opened_at: now,
        last_target_sha256: Some(last_target_sha256.clone()),
        pending_push,
        biometric_enabled: existing_profile
            .as_ref()
            .map(|p| p.biometric_enabled)
            .unwrap_or(false),
        auto_lock_minutes: existing_profile
            .as_ref()
            .and_then(|p| p.auto_lock_minutes)
            .or(Some(doc.settings.auto_lock_minutes)),
        clipboard_clear_seconds: existing_profile
            .as_ref()
            .and_then(|p| p.clipboard_clear_seconds)
            .or(Some(doc.settings.clipboard_clear_seconds)),
    };
    ctx.storage.upsert_local_vault_profile(&profile)?;

    Ok(LocalVaultBundle {
        vault_id,
        vault_id_hex,
        outer_header,
        km,
        document: doc,
        attachments: atts,
        unknown_attachments: unknown_atts,
        target_path,
        last_target_sha256: Some(last_target_sha256),
        pending_push,
        conflict_copies,
        sync_state,
        last_pushed_at,
        needs_password: false,
        journal_warnings,
    })
}

/// Unlock a local vault using cached 32-byte `Km` from biometric keychain (§5.7, §3.7, §7.6).
pub fn unlock_local_vault_with_km(
    ctx: &LocalSyncContext<'_>,
    vault_id_hex: &str,
    km: LocalTransformedKey,
) -> Result<LocalVaultBundle, CoreError> {
    let profile = ctx
        .storage
        .get_local_vault_profile(vault_id_hex)?
        .ok_or_else(|| CoreError::NotFound(format!("未找到本地库配置: {vault_id_hex}")))?;
    let target_path = PathBuf::from(&profile.target_path);
    let _ = cleanup_stale_tmp_files(&target_path);
    let _ = cleanup_working_dir_tmp_files(ctx.app_data_dir, vault_id_hex);
    ensure_working_vault_dirs(ctx.app_data_dir, vault_id_hex)?;

    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, vault_id_hex)?;

    let working_bytes = if w_path.exists() {
        ctx.coordinator.read_coordinated(&w_path)?
    } else {
        ctx.coordinator.read_coordinated(&target_path)?
    };

    let decoded_working =
        decode_ksl1_bytes(&working_bytes, LocalVaultAuth::TransformedKey(&km)).map_err(|_| {
            local_vault_error(
                LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                "主密码或密钥文件可能已在其他设备上修改，请输入主密码",
            )
        })?;
    let (mut outer_header, mut doc, mut atts, mut unknown_atts) =
        decode_document_from_container(decoded_working)?;
    let vault_id = outer_header.vault_id;
    validate_vault_id(&vault_id_to_hex(&vault_id), vault_id_hex)?;

    // §3.7 Step 1: Apply all pending KSJ1 journals BEFORE checking/merging target.
    let (applied_ops, journal_warnings, maybe_updated_bytes) = apply_pending_journals_to_doc(
        ctx,
        vault_id,
        vault_id_hex,
        &outer_header,
        &km,
        &mut doc,
        &atts,
        &unknown_atts,
    )?;

    let mut current_working_bytes = maybe_updated_bytes.unwrap_or(working_bytes);
    let mut pending_push = profile.pending_push || applied_ops > 0;
    let mut last_target_sha256 = profile.last_target_sha256.clone();
    let mut target_unavailable = false;
    let mut needs_password = false;
    let mut last_pushed_at: Option<String> = None;

    if applied_ops > 0 {
        let _ = ctx
            .storage
            .update_local_vault_sync_state(vault_id_hex, None, true);
    }

    // §3.7 Step 2: Now inspect & sync with target if accessible.
    match ctx.coordinator.read_coordinated(&target_path) {
        Ok(target_bytes) => {
            let target_sha = sha256_bytes(&target_bytes);
            if last_target_sha256.as_deref() == Some(target_sha.as_str()) {
                if pending_push {
                    if push_unchanged_target(
                        ctx,
                        &target_path,
                        &b_path,
                        &target_sha,
                        &current_working_bytes,
                    )
                    .is_ok()
                    {
                        last_target_sha256 = Some(target_sha.clone());
                        pending_push = false;
                        last_pushed_at = Some(now_utc_ms());
                    }
                }
            } else {
                // Target changed externally
                match decode_ksl1_bytes(&target_bytes, LocalVaultAuth::TransformedKey(&km)) {
                    Ok(t_decoded) => {
                        let (t_header, t_doc, t_atts, t_unknown) =
                            decode_document_from_container(t_decoded)?;
                        if pending_push {
                            let _ = save_local_snapshot(
                                ctx.app_data_dir,
                                vault_id_hex,
                                &current_working_bytes,
                            );
                            let base_bytes_opt = if b_path.exists() {
                                ctx.coordinator.read_coordinated(&b_path).ok()
                            } else {
                                None
                            };
                            let opts = MergeOptions {
                                local_device_label: Some(ctx.device_label.to_string()),
                                remote_device_label: None,
                                now: Some(Utc::now()),
                            };
                            let outcome = merge_against_base(
                                base_bytes_opt.as_deref(),
                                &km,
                                &doc,
                                &atts,
                                &t_doc,
                                &t_atts,
                                &opts,
                            );
                            doc = outcome.document;
                            atts = outcome.attachments;
                            for u in t_unknown {
                                if !unknown_atts.iter().any(|x| x == &u) {
                                    unknown_atts.push(u);
                                }
                            }
                            if t_header.format_minor > outer_header.format_minor {
                                outer_header.format_minor = t_header.format_minor;
                            }
                            let merged_bytes = encode_local_vault_bytes(
                                vault_id,
                                &outer_header,
                                &km,
                                &doc,
                                &atts,
                                &unknown_atts,
                            )?;
                            if let Ok((new_sha, final_bytes, final_doc, final_atts)) =
                                push_bytes_with_hash_race_retry(
                                    ctx,
                                    &target_path,
                                    &target_sha,
                                    &merged_bytes,
                                    doc.clone(),
                                    atts.clone(),
                                    || {
                                        let ft_bytes =
                                            ctx.coordinator.read_coordinated(&target_path)?;
                                        let f_sha = sha256_bytes(&ft_bytes);
                                        let fd = decode_ksl1_bytes(
                                            &ft_bytes,
                                            LocalVaultAuth::TransformedKey(&km),
                                        )?;
                                        let (fh, fdoc, fatts, funknown) =
                                            decode_document_from_container(fd)?;
                                        let o = merge_against_base(
                                            base_bytes_opt.as_deref(),
                                            &km,
                                            &doc,
                                            &atts,
                                            &fdoc,
                                            &fatts,
                                            &opts,
                                        );
                                        let bytes = encode_local_vault_bytes(
                                            vault_id,
                                            &fh,
                                            &km,
                                            &o.document,
                                            &o.attachments,
                                            &funknown,
                                        )?;
                                        Ok((f_sha, bytes, o.document, o.attachments))
                                    },
                                )
                            {
                                doc = final_doc;
                                atts = final_atts;
                                current_working_bytes = final_bytes;
                                last_target_sha256 = Some(new_sha);
                                pending_push = false;
                                last_pushed_at = Some(now_utc_ms());
                                ctx.coordinator
                                    .write_atomic_coordinated(&w_path, &current_working_bytes)?;
                                ctx.coordinator
                                    .write_atomic_coordinated(&b_path, &current_working_bytes)?;
                            }
                        } else {
                            // Pull target directly
                            outer_header = t_header;
                            doc = t_doc;
                            atts = t_atts;
                            unknown_atts = t_unknown;
                            last_target_sha256 = Some(target_sha);
                            ctx.coordinator
                                .write_atomic_coordinated(&w_path, &target_bytes)?;
                            ctx.coordinator
                                .write_atomic_coordinated(&b_path, &target_bytes)?;
                        }
                    }
                    Err(e) => {
                        if super::crypto::extract_local_vault_error_code(&e)
                            == Some(LocalVaultErrorCode::VaultIdMismatch)
                        {
                            return Err(e);
                        }
                        // §7.6 Remote master password changed -> NeedsPassword, do NOT overwrite target
                        needs_password = true;
                    }
                }
            }
        }
        Err(_) => {
            target_unavailable = true;
        }
    }

    let conflict_copies = if target_unavailable {
        Vec::new()
    } else {
        scan_target_conflict_copies(&target_path, vault_id, ctx.coordinator)
    };
    let sync_state =
        compute_sync_state(needs_password, target_unavailable, pending_push, &conflict_copies);

    let mut updated_profile = profile;
    updated_profile.display_name = doc.name.clone();
    updated_profile.last_opened_at = now_utc_ms();
    updated_profile.last_target_sha256 = last_target_sha256.clone();
    updated_profile.pending_push = pending_push;
    ctx.storage.upsert_local_vault_profile(&updated_profile)?;

    Ok(LocalVaultBundle {
        vault_id,
        vault_id_hex: vault_id_hex.to_string(),
        outer_header,
        km,
        document: doc,
        attachments: atts,
        unknown_attachments: unknown_atts,
        target_path,
        last_target_sha256,
        pending_push,
        conflict_copies,
        sync_state,
        last_pushed_at,
        needs_password,
        journal_warnings,
    })
}

/// Persist the current in-memory local vault to `working.keysmith` atomically and mark `pending_push = true` (§3.3).
pub fn persist_working_copy(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    outer_header: &OuterHeader,
    km: &LocalTransformedKey,
    doc: &LocalVaultDocument,
    attachments: &[LocalAttachmentRecord],
    unknown_attachments: &[UnknownAttachmentRecord],
) -> Result<Vec<u8>, CoreError> {
    ensure_working_vault_dirs(ctx.app_data_dir, vault_id_hex)?;
    let bytes = encode_local_vault_bytes(
        vault_id,
        outer_header,
        km,
        doc,
        attachments,
        unknown_attachments,
    )?;
    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    ctx.coordinator.write_atomic_coordinated(&w_path, &bytes)?;
    ctx.storage
        .update_local_vault_sync_state(vault_id_hex, None, true)?;
    Ok(bytes)
}

/// Execute a full sync cycle (journal-first, push/pull/3-way merge, hash-race retry, conflict-copy scan) (§3.3–3.7, §7.6).
#[allow(clippy::too_many_arguments)]
pub fn sync_local_vault_now(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    outer_header: &OuterHeader,
    km: &LocalTransformedKey,
    local_doc: &LocalVaultDocument,
    local_atts: &[LocalAttachmentRecord],
    local_unknown_atts: &[UnknownAttachmentRecord],
    target_path: &Path,
    last_target_sha256: Option<&str>,
    mut pending_push: bool,
    biometric_enabled: bool,
    remote_credentials: Option<(&str, Option<&[u8; 32]>)>,
) -> Result<SyncCycleOutcome, CoreError> {
    ensure_working_vault_dirs(ctx.app_data_dir, vault_id_hex)?;
    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, vault_id_hex)?;

    let mut working_doc = local_doc.clone();
    let working_atts = local_atts.to_vec();
    let mut working_unknown = local_unknown_atts.to_vec();

    // §3.7 Step 1: Always apply any pending KSJ1 journals with current Km FIRST.
    let (applied_ops, journal_warnings, maybe_updated_bytes) = apply_pending_journals_to_doc(
        ctx,
        vault_id,
        vault_id_hex,
        outer_header,
        km,
        &mut working_doc,
        &working_atts,
        &working_unknown,
    )?;
    if applied_ops > 0 {
        pending_push = true;
        let _ = ctx
            .storage
            .update_local_vault_sync_state(vault_id_hex, None, true);
    }

    // §7.6: Remote master password changed -> user provided new remote credentials
    if let Some((remote_pw, remote_kf)) = remote_credentials {
        return resolve_needs_password_sync(
            ctx,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            &working_doc,
            &working_atts,
            &working_unknown,
            target_path,
            biometric_enabled,
            remote_pw,
            remote_kf,
            journal_warnings,
        );
    }

    // Read target via coordinator
    let target_bytes = match ctx.coordinator.read_coordinated(target_path) {
        Ok(b) => b,
        Err(_) => {
            let sync_state = compute_sync_state(false, true, pending_push, &[]);
            return Ok(SyncCycleOutcome {
                sync_result: LocalSyncResult {
                    merged: false,
                    conflict_count: 0,
                    conflict_copies: Vec::new(),
                    revision: working_doc.revision,
                    sync_state,
                },
                document_replaced: applied_ops > 0,
                document: if applied_ops > 0 {
                    Some(working_doc)
                } else {
                    None
                },
                attachments: None,
                unknown_attachments: None,
                outer_header: None,
                new_km: None,
                last_target_sha256: last_target_sha256.map(str::to_string),
                pending_push,
                conflict_copies: Vec::new(),
                last_pushed_at: None,
                needs_password: false,
                journal_warnings,
            });
        }
    };

    let current_target_sha = sha256_bytes(&target_bytes);

    // Case A: Target unchanged since last sync
    if last_target_sha256 == Some(current_target_sha.as_str()) {
        if !pending_push {
            let conflict_copies = scan_target_conflict_copies(target_path, vault_id, ctx.coordinator);
            let sync_state = compute_sync_state(false, false, false, &conflict_copies);
            return Ok(SyncCycleOutcome {
                sync_result: LocalSyncResult {
                    merged: false,
                    conflict_count: 0,
                    conflict_copies: conflict_copies
                        .iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect(),
                    revision: working_doc.revision,
                    sync_state,
                },
                document_replaced: applied_ops > 0,
                document: if applied_ops > 0 {
                    Some(working_doc)
                } else {
                    None
                },
                attachments: None,
                unknown_attachments: None,
                outer_header: None,
                new_km: None,
                last_target_sha256: Some(current_target_sha),
                pending_push: false,
                conflict_copies,
                last_pushed_at: None,
                needs_password: false,
                journal_warnings,
            });
        }

        // §3.3 Ciphertext pass-through optimization: reuse already-encrypted working.keysmith bytes
        let working_bytes = match maybe_updated_bytes {
            Some(b) => b,
            None => {
                if w_path.exists() {
                    ctx.coordinator.read_coordinated(&w_path)?
                } else {
                    encode_local_vault_bytes(
                        vault_id,
                        outer_header,
                        km,
                        &working_doc,
                        &working_atts,
                        &working_unknown,
                    )?
                }
            }
        };

        // Check hash right before writing; if target didn't race, write directly!
        let pre_write_sha = sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?);
        if pre_write_sha == current_target_sha {
            match push_unchanged_target(ctx, target_path, &b_path, &current_target_sha, &working_bytes)
            {
                Ok(written_sha) => {
                    let now = now_utc_ms();
                    ctx.storage.update_local_vault_sync_state(
                        vault_id_hex,
                        Some(&written_sha),
                        false,
                    )?;
                    let conflict_copies =
                        scan_target_conflict_copies(target_path, vault_id, ctx.coordinator);
                    let sync_state = compute_sync_state(false, false, false, &conflict_copies);
                    return Ok(SyncCycleOutcome {
                        sync_result: LocalSyncResult {
                            merged: false,
                            conflict_count: 0,
                            conflict_copies: conflict_copies
                                .iter()
                                .map(|p| p.to_string_lossy().to_string())
                                .collect(),
                            revision: working_doc.revision,
                            sync_state,
                        },
                        document_replaced: applied_ops > 0,
                        document: if applied_ops > 0 {
                            Some(working_doc)
                        } else {
                            None
                        },
                        attachments: None,
                        unknown_attachments: None,
                        outer_header: None,
                        new_km: None,
                        last_target_sha256: Some(written_sha),
                        pending_push: false,
                        conflict_copies,
                        last_pushed_at: Some(now),
                        needs_password: false,
                        journal_warnings,
                    });
                }
                Err(CoreError::Storage(_)) => {
                    let sync_state = compute_sync_state(false, true, true, &[]);
                    return Ok(SyncCycleOutcome {
                        sync_result: LocalSyncResult {
                            merged: false,
                            conflict_count: 0,
                            conflict_copies: Vec::new(),
                            revision: working_doc.revision,
                            sync_state,
                        },
                        document_replaced: applied_ops > 0,
                        document: if applied_ops > 0 {
                            Some(working_doc)
                        } else {
                            None
                        },
                        attachments: None,
                        unknown_attachments: None,
                        outer_header: None,
                        new_km: None,
                        last_target_sha256: Some(current_target_sha),
                        pending_push: true,
                        conflict_copies: Vec::new(),
                        last_pushed_at: None,
                        needs_password: false,
                        journal_warnings,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        // Target raced between initial read and pre-write check; fall through to Case B merge!
    }

    // Case B: Target changed on disk (read fresh bytes in case we fell through from race)
    let target_bytes = ctx.coordinator.read_coordinated(target_path)?;
    let target_sha = sha256_bytes(&target_bytes);
    let target_header = inspect_header_reader(target_bytes.as_slice())?;
    if target_header.vault_id != vault_id {
        return Err(local_vault_error(
            LocalVaultErrorCode::VaultIdMismatch,
            "sync target VaultId does not match current vault",
        ));
    }

    let target_decoded = match decode_ksl1_bytes(&target_bytes, LocalVaultAuth::TransformedKey(km)) {
        Ok(d) => d,
        Err(e) => {
            if super::crypto::extract_local_vault_error_code(&e)
                == Some(LocalVaultErrorCode::VaultIdMismatch)
            {
                return Err(e);
            }
            // §7.6 Remote master password changed -> NeedsPassword, do NOT overwrite target
            let conflict_copies = scan_target_conflict_copies(target_path, vault_id, ctx.coordinator);
            let sync_state = compute_sync_state(true, false, pending_push, &conflict_copies);
            return Ok(SyncCycleOutcome {
                sync_result: LocalSyncResult {
                    merged: false,
                    conflict_count: 0,
                    conflict_copies: conflict_copies
                        .iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect(),
                    revision: working_doc.revision,
                    sync_state,
                },
                document_replaced: applied_ops > 0,
                document: if applied_ops > 0 {
                    Some(working_doc)
                } else {
                    None
                },
                attachments: None,
                unknown_attachments: None,
                outer_header: None,
                new_km: None,
                last_target_sha256: last_target_sha256.map(str::to_string),
                pending_push,
                conflict_copies,
                last_pushed_at: None,
                needs_password: true,
                journal_warnings,
            });
        }
    };

    let (t_header, t_doc, t_atts, t_unknown) = decode_document_from_container(target_decoded)?;

    // If local has no pending edits, simply pull target cleanly
    if !pending_push {
        ctx.coordinator
            .write_atomic_coordinated(&w_path, &target_bytes)?;
        ctx.coordinator
            .write_atomic_coordinated(&b_path, &target_bytes)?;
        ctx.storage
            .update_local_vault_sync_state(vault_id_hex, Some(&target_sha), false)?;
        let conflict_copies = scan_target_conflict_copies(target_path, vault_id, ctx.coordinator);
        let sync_state = compute_sync_state(false, false, false, &conflict_copies);
        return Ok(SyncCycleOutcome {
            sync_result: LocalSyncResult {
                merged: true,
                conflict_count: 0,
                conflict_copies: conflict_copies
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect(),
                revision: t_doc.revision,
                sync_state,
            },
            document_replaced: true,
            document: Some(t_doc),
            attachments: Some(t_atts),
            unknown_attachments: Some(t_unknown),
            outer_header: Some(t_header),
            new_km: None,
            last_target_sha256: Some(target_sha),
            pending_push: false,
            conflict_copies,
            last_pushed_at: None,
            needs_password: false,
            journal_warnings,
        });
    }

    // Both local and target changed: snapshot working copy, then 3-way merge & push with hash-race retry
    if let Ok(wb) = ctx.coordinator.read_coordinated(&w_path) {
        let _ = save_local_snapshot(ctx.app_data_dir, vault_id_hex, &wb);
    }

    let base_bytes_opt = if b_path.exists() {
        ctx.coordinator.read_coordinated(&b_path).ok()
    } else {
        None
    };

    let mut next_outer = outer_header.clone();
    if t_header.format_minor > next_outer.format_minor {
        next_outer.format_minor = t_header.format_minor;
    }
    for u in t_unknown {
        if !working_unknown.iter().any(|x| x == &u) {
            working_unknown.push(u);
        }
    }

    let opts = MergeOptions {
        local_device_label: Some(ctx.device_label.to_string()),
        remote_device_label: None,
        now: Some(Utc::now()),
    };

    let initial_outcome = merge_against_base(
        base_bytes_opt.as_deref(),
        km,
        &working_doc,
        &working_atts,
        &t_doc,
        &t_atts,
        &opts,
    );
    let initial_conflicts = initial_outcome.conflict_count;
    let initial_bytes = encode_local_vault_bytes(
        vault_id,
        &next_outer,
        km,
        &initial_outcome.document,
        &initial_outcome.attachments,
        &working_unknown,
    )?;

    let mut last_conflict_count = initial_conflicts;
    let (written_sha, final_bytes, final_doc, final_atts) = push_bytes_with_hash_race_retry(
        ctx,
        target_path,
        &target_sha,
        &initial_bytes,
        initial_outcome.document,
        initial_outcome.attachments,
        || {
            let ft_bytes = ctx.coordinator.read_coordinated(target_path)?;
            let f_sha = sha256_bytes(&ft_bytes);
            let fd = decode_ksl1_bytes(&ft_bytes, LocalVaultAuth::TransformedKey(km))?;
            let (fh, fdoc, fatts, funknown) = decode_document_from_container(fd)?;
            let mut merged_outer = next_outer.clone();
            if fh.format_minor > merged_outer.format_minor {
                merged_outer.format_minor = fh.format_minor;
            }
            let mut merged_unknown = working_unknown.clone();
            for u in funknown {
                if !merged_unknown.iter().any(|x| x == &u) {
                    merged_unknown.push(u);
                }
            }
            let o = merge_against_base(
                base_bytes_opt.as_deref(),
                km,
                &working_doc,
                &working_atts,
                &fdoc,
                &fatts,
                &opts,
            );
            last_conflict_count = o.conflict_count;
            let bytes = encode_local_vault_bytes(
                vault_id,
                &merged_outer,
                km,
                &o.document,
                &o.attachments,
                &merged_unknown,
            )?;
            Ok((f_sha, bytes, o.document, o.attachments))
        },
    )?;

    ctx.coordinator
        .write_atomic_coordinated(&w_path, &final_bytes)?;
    ctx.coordinator
        .write_atomic_coordinated(&b_path, &final_bytes)?;
    let now = now_utc_ms();
    ctx.storage
        .update_local_vault_sync_state(vault_id_hex, Some(&written_sha), false)?;

    let conflict_copies = scan_target_conflict_copies(target_path, vault_id, ctx.coordinator);
    let sync_state = compute_sync_state(false, false, false, &conflict_copies);

    Ok(SyncCycleOutcome {
        sync_result: LocalSyncResult {
            merged: true,
            conflict_count: last_conflict_count,
            conflict_copies: conflict_copies
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect(),
            revision: final_doc.revision,
            sync_state,
        },
        document_replaced: true,
        document: Some(final_doc),
        attachments: Some(final_atts),
        unknown_attachments: Some(working_unknown),
        outer_header: Some(next_outer),
        new_km: None,
        last_target_sha256: Some(written_sha),
        pending_push: false,
        conflict_copies,
        last_pushed_at: Some(now),
        needs_password: false,
        journal_warnings,
    })
}

/// §7.6 Crash-safe resolution when remote master password changed:
/// 1. Working + journals + Base are decrypted with old `Km` (already done in memory).
/// 2. Target is decrypted with new remote password (+ optional keyfile) yielding `Km'` + new KDF params.
/// 3. Three-way merge in memory.
/// 4. Re-encrypt with `Km'` and write strictly in order: `target -> working -> base -> biometric keychain`.
#[allow(clippy::too_many_arguments)]
fn resolve_needs_password_sync(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    _old_outer_header: &OuterHeader,
    old_km: &LocalTransformedKey,
    working_doc: &LocalVaultDocument,
    working_atts: &[LocalAttachmentRecord],
    working_unknown: &[UnknownAttachmentRecord],
    target_path: &Path,
    biometric_enabled: bool,
    remote_password: &str,
    remote_key_file: Option<&[u8; 32]>,
    journal_warnings: Vec<String>,
) -> Result<SyncCycleOutcome, CoreError> {
    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, vault_id_hex)?;

    let target_bytes = ctx.coordinator.read_coordinated(target_path)?;
    let target_sha = sha256_bytes(&target_bytes);
    let target_header = inspect_header_reader(target_bytes.as_slice())?;
    if target_header.vault_id != vault_id {
        return Err(local_vault_error(
            LocalVaultErrorCode::VaultIdMismatch,
            "sync target VaultId does not match current vault",
        ));
    }

    let new_km = derive_km_for_header(&target_header, remote_password, remote_key_file)?;
    let target_decoded =
        decode_ksl1_bytes(&target_bytes, LocalVaultAuth::TransformedKey(&new_km))?;
    let (t_header, t_doc, t_atts, t_unknown) = decode_document_from_container(target_decoded)?;

    if let Ok(wb) = ctx.coordinator.read_coordinated(&w_path) {
        let _ = save_local_snapshot(ctx.app_data_dir, vault_id_hex, &wb);
    }

    let base_bytes_opt = if b_path.exists() {
        ctx.coordinator.read_coordinated(&b_path).ok()
    } else {
        None
    };

    let mut merged_unknown = working_unknown.to_vec();
    for u in t_unknown {
        if !merged_unknown.iter().any(|x| x == &u) {
            merged_unknown.push(u);
        }
    }

    let opts = MergeOptions {
        local_device_label: Some(ctx.device_label.to_string()),
        remote_device_label: None,
        now: Some(Utc::now()),
    };

    let initial_outcome = merge_against_base(
        base_bytes_opt.as_deref(),
        old_km,
        working_doc,
        working_atts,
        &t_doc,
        &t_atts,
        &opts,
    );
    let mut conflict_count = initial_outcome.conflict_count;
    let initial_bytes = encode_local_vault_bytes(
        vault_id,
        &t_header,
        &new_km,
        &initial_outcome.document,
        &initial_outcome.attachments,
        &merged_unknown,
    )?;

    // Write order (§7.6): target (with hash-race check) -> working -> base -> biometric keychain
    let (written_sha, final_bytes, final_doc, final_atts) = push_bytes_with_hash_race_retry(
        ctx,
        target_path,
        &target_sha,
        &initial_bytes,
        initial_outcome.document,
        initial_outcome.attachments,
        || {
            let ft_bytes = ctx.coordinator.read_coordinated(target_path)?;
            let f_sha = sha256_bytes(&ft_bytes);
            let fd = decode_ksl1_bytes(&ft_bytes, LocalVaultAuth::TransformedKey(&new_km))?;
            let (fh, fdoc, fatts, funknown) = decode_document_from_container(fd)?;
            let mut next_unknown = merged_unknown.clone();
            for u in funknown {
                if !next_unknown.iter().any(|x| x == &u) {
                    next_unknown.push(u);
                }
            }
            let o = merge_against_base(
                base_bytes_opt.as_deref(),
                old_km,
                working_doc,
                working_atts,
                &fdoc,
                &fatts,
                &opts,
            );
            conflict_count = o.conflict_count;
            let bytes = encode_local_vault_bytes(
                vault_id,
                &fh,
                &new_km,
                &o.document,
                &o.attachments,
                &next_unknown,
            )?;
            Ok((f_sha, bytes, o.document, o.attachments))
        },
    )?;

    ctx.coordinator
        .write_atomic_coordinated(&w_path, &final_bytes)?;
    ctx.coordinator
        .write_atomic_coordinated(&b_path, &final_bytes)?;
    if biometric_enabled && ctx.biometric.is_available() {
        let _ = ctx
            .biometric
            .save_unlock_key(&biometric_key_name(vault_id_hex), new_km.as_bytes());
    }

    let now = now_utc_ms();
    ctx.storage
        .update_local_vault_sync_state(vault_id_hex, Some(&written_sha), false)?;
    let conflict_copies = scan_target_conflict_copies(target_path, vault_id, ctx.coordinator);
    let sync_state = compute_sync_state(false, false, false, &conflict_copies);

    Ok(SyncCycleOutcome {
        sync_result: LocalSyncResult {
            merged: true,
            conflict_count,
            conflict_copies: conflict_copies
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect(),
            revision: final_doc.revision,
            sync_state,
        },
        document_replaced: true,
        document: Some(final_doc),
        attachments: Some(final_atts),
        unknown_attachments: Some(merged_unknown),
        outer_header: Some(t_header),
        new_km: Some(new_km),
        last_target_sha256: Some(written_sha),
        pending_push: false,
        conflict_copies,
        last_pushed_at: Some(now),
        needs_password: false,
        journal_warnings,
    })
}

/// Merge conflict copy files into the current working document using `two_way_merge` and move merged copies to trash (§3.5, §7.5).
#[allow(clippy::too_many_arguments)]
pub fn merge_conflict_copies(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    outer_header: &OuterHeader,
    km: &LocalTransformedKey,
    doc: &mut LocalVaultDocument,
    atts: &mut Vec<LocalAttachmentRecord>,
    unknown_atts: &mut Vec<UnknownAttachmentRecord>,
    conflict_paths: &[PathBuf],
    override_credentials: Option<(&str, Option<&[u8; 32]>)>,
) -> Result<(usize, Vec<PathBuf>), CoreError> {
    if conflict_paths.is_empty() {
        return Ok((0, Vec::new()));
    }

    ensure_working_vault_dirs(ctx.app_data_dir, vault_id_hex)?;
    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    if let Ok(wb) = ctx.coordinator.read_coordinated(&w_path) {
        let _ = save_local_snapshot(ctx.app_data_dir, vault_id_hex, &wb);
    }

    let opts = MergeOptions {
        local_device_label: Some(ctx.device_label.to_string()),
        remote_device_label: None,
        now: Some(Utc::now()),
    };

    let mut total_conflicts = 0usize;
    let mut trashed = Vec::new();

    for path in conflict_paths {
        let copy_bytes = ctx.coordinator.read_coordinated(path)?;
        let copy_header = inspect_header_reader(copy_bytes.as_slice())?;
        if copy_header.vault_id != vault_id {
            return Err(local_vault_error(
                LocalVaultErrorCode::VaultIdMismatch,
                format!(
                    "conflict copy VaultId mismatch: {}",
                    path.display()
                ),
            ));
        }

        let copy_decoded =
            match decode_ksl1_bytes(&copy_bytes, LocalVaultAuth::TransformedKey(km)) {
                Ok(d) => d,
                Err(_) => {
                    if let Some((pw, kf)) = override_credentials {
                        let copy_km = derive_km_for_header(&copy_header, pw, kf)?;
                        decode_ksl1_bytes(&copy_bytes, LocalVaultAuth::TransformedKey(&copy_km))?
                    } else {
                        return Err(local_vault_error(
                            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
                            format!(
                                "无法用当前凭据解密冲突副本，请提供该副本的主密码或密钥文件: {}",
                                path.display()
                            ),
                        ));
                    }
                }
            };

        let (_, c_doc, c_atts, c_unknown) = decode_document_from_container(copy_decoded)?;
        let outcome = two_way_merge_with_options(doc, &c_doc, atts, &c_atts, &opts);
        *doc = outcome.document;
        *atts = outcome.attachments;
        total_conflicts += outcome.conflict_count;
        for u in c_unknown {
            if !unknown_atts.iter().any(|x| x == &u) {
                unknown_atts.push(u);
            }
        }

        ctx.coordinator.move_to_trash(path)?;
        trashed.push(path.clone());
    }

    persist_working_copy(
        ctx,
        vault_id,
        vault_id_hex,
        outer_header,
        km,
        doc,
        atts,
        unknown_atts,
    )?;

    Ok((total_conflicts, trashed))
}

/// Change master password, key file, and/or KDF parameters with mandatory salt rotation (§5.4, §5.7, §7.6).
#[allow(clippy::too_many_arguments)]
pub fn change_local_vault_credentials(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    current_outer_header: &OuterHeader,
    current_km: &LocalTransformedKey,
    doc: &LocalVaultDocument,
    atts: &[LocalAttachmentRecord],
    unknown_atts: &[UnknownAttachmentRecord],
    target_path: &Path,
    last_target_sha256: Option<&str>,
    biometric_enabled: bool,
    input: &LocalVaultChangeCredentialsInput,
) -> Result<(OuterHeader, LocalTransformedKey, String), CoreError> {
    if input.new_master_password.is_empty() {
        return Err(CoreError::Validation("新主密码不能为空".to_string()));
    }

    let old_kf = resolve_key_file(input.old_key_file_path.as_deref(), None, ctx.coordinator)?;
    let verified_old_km = derive_km_for_header(
        current_outer_header,
        &input.old_master_password,
        old_kf.as_ref().map(|z| &**z),
    )?;
    if !bool::from(verified_old_km.as_bytes().ct_eq(current_km.as_bytes())) {
        return Err(local_vault_error(
            LocalVaultErrorCode::InvalidCredentialsOrCorrupted,
            "旧主密码或旧密钥文件验证失败",
        ));
    }

    let new_kf = resolve_key_file(input.new_key_file_path.as_deref(), None, ctx.coordinator)?;
    let new_requires_kf = new_kf.is_some();

    // §5.4: Mandatory fresh random salt when changing password, keyfile, or KDF params
    let new_kdf = LocalKdfParams::new_random(
        input
            .kdf_iterations
            .unwrap_or(current_outer_header.kdf_params.iterations),
        input
            .kdf_memory_mib
            .unwrap_or(current_outer_header.kdf_params.memory_mib),
        input
            .kdf_parallelism
            .unwrap_or(current_outer_header.kdf_params.parallelism),
    )?;
    new_kdf.validate()?;

    let new_km = derive_local_transformed_key(
        &input.new_master_password,
        new_kf.as_ref().map(|z| &**z),
        &new_kdf,
    )?;

    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, vault_id_hex)?;
    if let Ok(wb) = ctx.coordinator.read_coordinated(&w_path) {
        let _ = save_local_snapshot(ctx.app_data_dir, vault_id_hex, &wb);
    }

    let mut next_header = current_outer_header.clone();
    next_header.kdf_params = new_kdf;
    next_header.requires_key_file = new_requires_kf;

    let new_bytes = encode_local_vault_bytes(
        vault_id,
        &next_header,
        &new_km,
        doc,
        atts,
        unknown_atts,
    )?;

    // §7.6 Write order: target -> working -> base -> biometric keychain
    let new_sha = if target_path.exists() {
        let cur_target_bytes = ctx.coordinator.read_coordinated(target_path)?;
        let cur_sha = sha256_bytes(&cur_target_bytes);
        if let Some(expected_sha) = last_target_sha256 {
            if cur_sha != expected_sha {
                return Err(CoreError::Storage(
                    "同步目标在改密期间已发生变化，请先同步后再修改凭据".to_string(),
                ));
            }
        }
        ctx.coordinator
            .write_atomic_coordinated(target_path, &new_bytes)?;
        let verify_sha = sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?);
        let expected_written_sha = sha256_bytes(&new_bytes);
        if verify_sha != expected_written_sha {
            return Err(CoreError::Storage(
                "改密写入目标后哈希校验不一致".to_string(),
            ));
        }
        verify_sha
    } else {
        ctx.coordinator
            .write_atomic_coordinated(target_path, &new_bytes)?;
        sha256_bytes(&ctx.coordinator.read_coordinated(target_path)?)
    };

    ctx.coordinator.write_atomic_coordinated(&w_path, &new_bytes)?;
    ctx.coordinator.write_atomic_coordinated(&b_path, &new_bytes)?;

    if biometric_enabled && ctx.biometric.is_available() {
        let _ = ctx
            .biometric
            .save_unlock_key(&biometric_key_name(vault_id_hex), new_km.as_bytes());
    }

    ctx.storage
        .update_local_vault_sync_state(vault_id_hex, Some(&new_sha), false)?;

    let parsed_header = inspect_header_reader(new_bytes.as_slice())?;
    Ok((parsed_header, new_km, new_sha))
}

/// Move / Save-As the sync target to a new path (§9.2).
pub fn set_local_vault_target(
    ctx: &LocalSyncContext<'_>,
    vault_id: [u8; 16],
    vault_id_hex: &str,
    outer_header: &OuterHeader,
    km: &LocalTransformedKey,
    doc: &LocalVaultDocument,
    atts: &[LocalAttachmentRecord],
    unknown_atts: &[UnknownAttachmentRecord],
    new_target_path: &Path,
) -> Result<String, CoreError> {
    if new_target_path.as_os_str().is_empty() {
        return Err(CoreError::Validation("新的同步目标路径不能为空".to_string()));
    }
    let _ = cleanup_stale_tmp_files(new_target_path);
    ensure_working_vault_dirs(ctx.app_data_dir, vault_id_hex)?;
    let w_path = working_path(ctx.app_data_dir, vault_id_hex)?;
    let b_path = base_path(ctx.app_data_dir, vault_id_hex)?;

    let bytes = encode_local_vault_bytes(vault_id, outer_header, km, doc, atts, unknown_atts)?;
    ctx.coordinator
        .write_atomic_coordinated(new_target_path, &bytes)?;
    let verified_sha = sha256_bytes(&ctx.coordinator.read_coordinated(new_target_path)?);
    if verified_sha != sha256_bytes(&bytes) {
        return Err(CoreError::Storage(
            "更换同步目标后哈希校验不一致".to_string(),
        ));
    }

    ctx.coordinator.write_atomic_coordinated(&w_path, &bytes)?;
    ctx.coordinator.write_atomic_coordinated(&b_path, &bytes)?;

    if let Some(mut profile) = ctx.storage.get_local_vault_profile(vault_id_hex)? {
        profile.target_path = new_target_path.to_string_lossy().to_string();
        profile.last_target_sha256 = Some(verified_sha.clone());
        profile.pending_push = false;
        ctx.storage.upsert_local_vault_profile(&profile)?;
    }

    Ok(verified_sha)
}

fn merge_against_base(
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

fn push_unchanged_target(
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

fn push_bytes_with_hash_race_retry<F>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemField, ItemPayload, ItemSection,
        WatchtowerFlags, DEFAULT_PERSONAL_VAULT_ID, ITEM_SCHEMA_V1,
    };
    use crate::local_vault::crypto::{
        DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_MIB, DEFAULT_KDF_PARALLELISM,
    };
    use crate::local_vault::format::encode_ksj1;
    use crate::local_vault::io::{
        list_local_snapshots, write_journal_entry, StdFileCoordinator,
    };
    use crate::local_vault::schema::{
        ItemHistoryReason, LocalJournalDocument, LocalJournalOp,
    };
    use crate::traits::NoopBiometricKeyStore;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "keysmith-sync-test-{prefix}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MemoryBiometricStore {
        available: bool,
        keys: Mutex<HashMap<String, Vec<u8>>>,
    }
    impl MemoryBiometricStore {
        fn new() -> Self {
            Self {
                available: true,
                keys: Mutex::new(HashMap::new()),
            }
        }
        fn get_raw(&self, key: &str) -> Option<Vec<u8>> {
            self.keys.lock().unwrap().get(key).cloned()
        }
    }
    impl BiometricKeyStore for MemoryBiometricStore {
        fn is_available(&self) -> bool {
            self.available
        }
        fn save_unlock_key(&self, account_id: &str, key: &[u8]) -> Result<(), CoreError> {
            self.keys
                .lock()
                .unwrap()
                .insert(account_id.to_string(), key.to_vec());
            Ok(())
        }
        fn load_unlock_key(
            &self,
            account_id: &str,
            _reason: &str,
        ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
            self.keys
                .lock()
                .unwrap()
                .get(account_id)
                .cloned()
                .map(Zeroizing::new)
                .ok_or_else(|| CoreError::Biometric("not found".to_string()))
        }
        fn delete_unlock_key(&self, account_id: &str) -> Result<(), CoreError> {
            self.keys.lock().unwrap().remove(account_id);
            Ok(())
        }
        fn verify_user(&self, _reason: &str) -> Result<(), CoreError> {
            Ok(())
        }
    }

    fn make_item(id: &str, title: &str, pw: &str, updated_at: &str) -> ItemDetail {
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
                tags: Vec::new(),
                urls: Vec::new(),
                sections: vec![ItemSection {
                    id: "sec-1".to_string(),
                    title: "Credentials".to_string(),
                    fields: vec![ItemField {
                        id: "f-pw".to_string(),
                        label: "Password".to_string(),
                        field_type: FieldType::Password,
                        value: pw.to_string(),
                        sensitive: true,
                        copyable: true,
                        purpose: Some(FieldPurpose::Password),
                        linked_id: None,
                    }],
                }],
                passkeys: Vec::new(),
                notes: String::new(),
                password_history: Vec::new(),
                watchtower: WatchtowerFlags::default(),
                archived: false,
                reprompt: false,
                sso_provider: None,
                linked_item_ids: Vec::new(),
                attachments: Vec::new(),
                created_at: "2026-11-29T00:00:00.000Z".to_string(),
                updated_at: updated_at.to_string(),
                extra: serde_json::Map::new(),
            },
        }
    }

    fn fast_create_input(target_path: &Path, name: &str, pw: &str) -> LocalVaultCreateInput {
        LocalVaultCreateInput {
            target_path: target_path.to_string_lossy().to_string(),
            name: name.to_string(),
            master_password: pw.to_string(),
            key_file_path: None,
            generate_key_file_path: None,
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        }
    }

    #[test]
    fn create_open_and_handleless_file_operations() {
        let dir = TempDirGuard::new("create-open");
        let app_dir = dir.path().join("app");
        let target = dir.path().join("sync").join("my.keysmith");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        let storage = Storage::open_in_memory().unwrap();
        let coord = StdFileCoordinator;
        let bio = NoopBiometricKeyStore;
        let ctx = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &coord,
            biometric: &bio,
            device_label: "TestMac",
        };

        let bundle =
            create_local_vault(&ctx, &fast_create_input(&target, "My Vault", "café-pass")).unwrap();
        assert_eq!(bundle.sync_state, LocalSyncState::Synced);
        assert!(target.exists());
        assert!(working_path(&app_dir, &bundle.vault_id_hex).unwrap().exists());
        assert!(base_path(&app_dir, &bundle.vault_id_hex).unwrap().exists());

        // Handle-less check: target can be renamed/moved externally right after create/open
        let moved_target = dir.path().join("sync").join("renamed.keysmith");
        std::fs::rename(&target, &moved_target).unwrap();
        std::fs::rename(&moved_target, &target).unwrap();

        // NFD password variant opens NFC-created vault
        let opened = open_local_vault(
            &ctx,
            &LocalVaultOpenInput {
                target_path: target.to_string_lossy().to_string(),
                master_password: "cafe\u{0301}-pass".to_string(),
                key_file_path: None,
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            },
        )
        .unwrap();
        assert_eq!(opened.vault_id_hex, bundle.vault_id_hex);
        assert_eq!(opened.document.name, "My Vault");
    }

    #[test]
    fn inspect_header_detects_kdbx_and_open_rejects_kdf_limits_before_argon2() {
        let dir = TempDirGuard::new("kdbx-kdf");
        let app_dir = dir.path().join("app");
        let kdbx_path = dir.path().join("legacy.kdbx");
        std::fs::write(&kdbx_path, b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5rest").unwrap();

        let coord = StdFileCoordinator;
        let err = inspect_local_vault_header(&kdbx_path, &coord).unwrap_err();
        assert_eq!(
            super::super::crypto::extract_local_vault_error_code(&err),
            Some(LocalVaultErrorCode::KdbxDetected)
        );

        let storage = Storage::open_in_memory().unwrap();
        let bio = NoopBiometricKeyStore;
        let ctx = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &coord,
            biometric: &bio,
            device_label: "TestMac",
        };
        let err_open = open_local_vault(
            &ctx,
            &LocalVaultOpenInput {
                target_path: kdbx_path.to_string_lossy().to_string(),
                master_password: "pw".to_string(),
                key_file_path: None,
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            },
        )
        .unwrap_err();
        assert_eq!(
            super::super::crypto::extract_local_vault_error_code(&err_open),
            Some(LocalVaultErrorCode::KdbxDetected)
        );

        // Craft container with M = 4096 MiB (exceeds MAX_KDF_MEMORY_MIB=1024) in outer header
        let target = dir.path().join("overlimit.keysmith");
        let mut bundle =
            create_local_vault(&ctx, &fast_create_input(&target, "Over", "pw")).unwrap();
        bundle.outer_header.kdf_params.memory_mib = 4096;
        let mut bad_kdf_params = bundle.outer_header.kdf_params.clone();
        // Manually build container bytes with excessive KDF params by encoding valid then patching outer KDF TLV
        let valid_bytes = std::fs::read(&target).unwrap();
        let patched_bytes = patch_outer_kdf_memory(&valid_bytes, 4096);
        let bad_path = dir.path().join("bad_kdf.keysmith");
        std::fs::write(&bad_path, &patched_bytes).unwrap();
        bad_kdf_params.memory_mib = 4096;

        let info = inspect_local_vault_header(&bad_path, &coord).unwrap();
        assert!(!info.kdf_params.within_limits);
        assert_eq!(info.kdf_params.memory_mib, 4096);

        let start = std::time::Instant::now();
        let open_res = open_local_vault(
            &ctx,
            &LocalVaultOpenInput {
                target_path: bad_path.to_string_lossy().to_string(),
                master_password: "pw".to_string(),
                key_file_path: None,
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            },
        );
        assert!(start.elapsed().as_secs() < 2);
        assert_eq!(
            super::super::crypto::extract_local_vault_error_code(&open_res.unwrap_err()),
            Some(LocalVaultErrorCode::KdfLimitsExceeded)
        );
    }

    fn patch_outer_kdf_memory(raw: &[u8], new_mem_mib: u32) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        // Find KdfParams tag 0x05 and replace its "M" uint32 value, then recompute HeaderSHA256
        let mut out = raw.to_vec();
        let mut pos = 12usize;
        let header_end;
        loop {
            let tag = out[pos];
            let len = u32::from_le_bytes(out[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if tag == 0x00 {
                header_end = pos + 5;
                break;
            }
            if tag == 0x05 {
                let dict = &mut out[pos + 5..pos + 5 + len];
                // Find key "M" (uint32le nameLen=1, "M", uint32le valLen=4)
                let mut dpos = 2; // dictVersion
                while dpos < dict.len() && dict[dpos] != 0x00 {
                    let vtype = dict[dpos];
                    dpos += 1;
                    let nlen =
                        u32::from_le_bytes(dict[dpos..dpos + 4].try_into().unwrap()) as usize;
                    dpos += 4;
                    let name = &dict[dpos..dpos + nlen];
                    dpos += nlen;
                    let vlen =
                        u32::from_le_bytes(dict[dpos..dpos + 4].try_into().unwrap()) as usize;
                    dpos += 4;
                    if vtype == 0x04 && name == b"M" && vlen == 4 {
                        dict[dpos..dpos + 4].copy_from_slice(&new_mem_mib.to_le_bytes());
                        break;
                    }
                    dpos += vlen;
                }
            }
            pos += 5 + len;
        }
        let sha: [u8; 32] = Sha256::digest(&out[..header_end]).into();
        out[header_end..header_end + 32].copy_from_slice(&sha);
        out
    }

    #[test]
    fn sync_passthrough_target_unavailable_and_three_way_merge() {
        let dir = TempDirGuard::new("sync-3way");
        let app_a = dir.path().join("app-a");
        let app_b = dir.path().join("app-b");
        let sync_dir = dir.path().join("cloud-sync");
        std::fs::create_dir_all(&sync_dir).unwrap();
        let target = sync_dir.join("shared.keysmith");

        let storage_a = Storage::open_in_memory().unwrap();
        let storage_b = Storage::open_in_memory().unwrap();
        let coord = StdFileCoordinator;
        let bio = NoopBiometricKeyStore;
        let ctx_a = LocalSyncContext {
            app_data_dir: &app_a,
            storage: &storage_a,
            coordinator: &coord,
            biometric: &bio,
            device_label: "Device-A",
        };
        let ctx_b = LocalSyncContext {
            app_data_dir: &app_b,
            storage: &storage_b,
            coordinator: &coord,
            biometric: &bio,
            device_label: "Device-B",
        };

        // Device A creates vault
        let mut b_a =
            create_local_vault(&ctx_a, &fast_create_input(&target, "Team", "pw-123")).unwrap();

        // Device B opens vault
        let mut b_b = open_local_vault(
            &ctx_b,
            &LocalVaultOpenInput {
                target_path: target.to_string_lossy().to_string(),
                master_password: "pw-123".to_string(),
                key_file_path: None,
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            },
        )
        .unwrap();

        // Device A adds item 1 and pushes via pass-through optimization (working == target == base)
        b_a.document.items.push(make_item(
            "item-1",
            "GitHub",
            "pass-a",
            "2026-11-29T10:00:00.000Z",
        ));
        b_a.document.revision += 1;
        let w_bytes_a = persist_working_copy(
            &ctx_a,
            b_a.vault_id,
            &b_a.vault_id_hex,
            &b_a.outer_header,
            &b_a.km,
            &b_a.document,
            &b_a.attachments,
            &b_a.unknown_attachments,
        )
        .unwrap();
        let res_a = sync_local_vault_now(
            &ctx_a,
            b_a.vault_id,
            &b_a.vault_id_hex,
            &b_a.outer_header,
            &b_a.km,
            &b_a.document,
            &b_a.attachments,
            &b_a.unknown_attachments,
            &target,
            b_a.last_target_sha256.as_deref(),
            true,
            false,
            None,
        )
        .unwrap();
        assert!(!res_a.pending_push);
        assert_eq!(res_a.sync_result.sync_state, LocalSyncState::Synced);
        assert_eq!(
            sha256_bytes(&std::fs::read(&target).unwrap()),
            sha256_bytes(&w_bytes_a)
        );
        assert_eq!(
            sha256_bytes(&std::fs::read(base_path(&app_a, &b_a.vault_id_hex).unwrap()).unwrap()),
            sha256_bytes(&w_bytes_a)
        );

        // Device B adds item 2 while target was temporarily unavailable
        let hidden_target = sync_dir.join("shared.keysmith.tmp_away");
        std::fs::rename(&target, &hidden_target).unwrap();

        b_b.document.items.push(make_item(
            "item-2",
            "GitLab",
            "pass-b",
            "2026-11-29T10:05:00.000Z",
        ));
        b_b.document.revision += 1;
        persist_working_copy(
            &ctx_b,
            b_b.vault_id,
            &b_b.vault_id_hex,
            &b_b.outer_header,
            &b_b.km,
            &b_b.document,
            &b_b.attachments,
            &b_b.unknown_attachments,
        )
        .unwrap();
        let offline_res = sync_local_vault_now(
            &ctx_b,
            b_b.vault_id,
            &b_b.vault_id_hex,
            &b_b.outer_header,
            &b_b.km,
            &b_b.document,
            &b_b.attachments,
            &b_b.unknown_attachments,
            &target,
            b_b.last_target_sha256.as_deref(),
            true,
            false,
            None,
        )
        .unwrap();
        assert!(offline_res.pending_push);
        assert_eq!(
            offline_res.sync_result.sync_state,
            LocalSyncState::TargetUnavailable
        );

        // Target comes back online; Device B syncs -> 3-way merge combines item-1 and item-2
        std::fs::rename(&hidden_target, &target).unwrap();
        let merge_res = sync_local_vault_now(
            &ctx_b,
            b_b.vault_id,
            &b_b.vault_id_hex,
            &b_b.outer_header,
            &b_b.km,
            &b_b.document,
            &b_b.attachments,
            &b_b.unknown_attachments,
            &target,
            b_b.last_target_sha256.as_deref(),
            true,
            false,
            None,
        )
        .unwrap();
        assert!(merge_res.sync_result.merged);
        assert!(!merge_res.pending_push);
        assert_eq!(merge_res.sync_result.sync_state, LocalSyncState::Synced);
        let merged_doc = merge_res.document.unwrap();
        assert_eq!(merged_doc.items.len(), 2);
        assert!(!list_local_snapshots(&app_b, &b_b.vault_id_hex)
            .unwrap()
            .is_empty());
    }

    /// Coordinator wrapper that injects a concurrent target write right before `write_atomic_coordinated`
    /// up to `inject_count` times to test §3.4 hash-race detection and 3x retry bound.
    struct RaceInjectingCoordinator {
        inner: StdFileCoordinator,
        target_path: PathBuf,
        injected_bytes: Mutex<Vec<Vec<u8>>>,
    }
    impl LocalFileCoordinator for RaceInjectingCoordinator {
        fn read_coordinated(&self, path: &Path) -> Result<Vec<u8>, CoreError> {
            self.inner.read_coordinated(path)
        }
        fn write_atomic_coordinated(&self, path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
            if path == self.target_path {
                let mut queue = self.injected_bytes.lock().unwrap();
                if !queue.is_empty() {
                    let next_remote = queue.remove(0);
                    // Simulate another device dropping a new target right before our rename
                    self.inner
                        .write_atomic_coordinated(&self.target_path, &next_remote)?;
                    // Keep our write failing hash check if caller didn't pre-check (wait:
                    // our pre-check runs right BEFORE write_atomic_coordinated! Wait - to test
                    // the window BETWEEN pre-check and write_atomic_coordinated, we inject right
                    // BEFORE write_atomic_coordinated replaces the file OR fail post-read if race happened!)
                    // Actually, let's simulate post-write replacement by letting write succeed and then
                    // immediately overwriting target with next_remote so the post-write read-back sees next_remote!
                    self.inner
                        .write_atomic_coordinated(&self.target_path, &next_remote)?;
                    return Ok(());
                }
            }
            self.inner.write_atomic_coordinated(path, bytes)
        }
        fn move_to_trash(&self, path: &Path) -> Result<(), CoreError> {
            self.inner.move_to_trash(path)
        }
    }

    #[test]
    fn sync_hash_race_retries_and_aborts_after_three_attempts() {
        let dir = TempDirGuard::new("hash-race");
        let app_dir = dir.path().join("app");
        let target = dir.path().join("race.keysmith");

        let storage = Storage::open_in_memory().unwrap();
        let std_coord = StdFileCoordinator;
        let bio = NoopBiometricKeyStore;
        let ctx_init = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &std_coord,
            biometric: &bio,
            device_label: "Local",
        };
        let mut bundle =
            create_local_vault(&ctx_init, &fast_create_input(&target, "Race", "pw")).unwrap();

        // Prepare a remote update bytes (version R1 and R2)
        let mut doc_r1 = bundle.document.clone();
        doc_r1.items.push(make_item(
            "r1",
            "Remote1",
            "r1",
            "2026-11-29T11:00:00.000Z",
        ));
        let r1_bytes = encode_local_vault_bytes(
            bundle.vault_id,
            &bundle.outer_header,
            &bundle.km,
            &doc_r1,
            &[],
            &[],
        )
        .unwrap();

        let mut doc_r2 = doc_r1.clone();
        doc_r2.items.push(make_item(
            "r2",
            "Remote2",
            "r2",
            "2026-11-29T11:01:00.000Z",
        ));
        let r2_bytes = encode_local_vault_bytes(
            bundle.vault_id,
            &bundle.outer_header,
            &bundle.km,
            &doc_r2,
            &[],
            &[],
        )
        .unwrap();

        // Initial target has r1_bytes (remote changed once)
        std_coord.write_atomic_coordinated(&target, &r1_bytes).unwrap();

        // Local edits item l1
        bundle.document.items.push(make_item(
            "l1",
            "Local1",
            "l1",
            "2026-11-29T11:02:00.000Z",
        ));
        persist_working_copy(
            &ctx_init,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &[],
            &[],
        )
        .unwrap();

        // Test 1: 1 race injected (r2 lands during write 1) -> retry 2 succeeds and preserves r1 + r2 + l1!
        let race_coord = RaceInjectingCoordinator {
            inner: StdFileCoordinator,
            target_path: target.clone(),
            injected_bytes: Mutex::new(vec![r2_bytes.clone()]),
        };
        let ctx_race = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &race_coord,
            biometric: &bio,
            device_label: "Local",
        };
        let res = sync_local_vault_now(
            &ctx_race,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &[],
            &[],
            &target,
            bundle.last_target_sha256.as_deref(),
            true,
            false,
            None,
        )
        .unwrap();
        let merged = res.document.unwrap();
        assert_eq!(merged.items.len(), 3);

        // Test 2: 4 consecutive races (> MAX_HASH_RACE_RETRIES=3) -> aborts safely without overwriting r2
        let race_coord_exhaust = RaceInjectingCoordinator {
            inner: StdFileCoordinator,
            target_path: target.clone(),
            injected_bytes: Mutex::new(vec![
                r2_bytes.clone(),
                r2_bytes.clone(),
                r2_bytes.clone(),
                r2_bytes.clone(),
            ]),
        };
        let ctx_exhaust = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &race_coord_exhaust,
            biometric: &bio,
            device_label: "Local",
        };
        let err = sync_local_vault_now(
            &ctx_exhaust,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &[],
            &[],
            &target,
            Some("stale-sha"),
            true,
            false,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Storage(_)));
        // Verify r2_bytes is untouched on target
        assert_eq!(
            sha256_bytes(&std::fs::read(&target).unwrap()),
            sha256_bytes(&r2_bytes)
        );
    }

    #[test]
    fn remote_password_change_journals_first_needs_password_and_crash_safe_recovery() {
        let dir = TempDirGuard::new("remote-pw-journal");
        let app_dir = dir.path().join("app");
        let target = dir.path().join("vault.keysmith");

        let storage = Storage::open_in_memory().unwrap();
        let coord = StdFileCoordinator;
        let bio = MemoryBiometricStore::new();
        let ctx = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &coord,
            biometric: &bio,
            device_label: "iPhone",
        };

        let mut bundle =
            create_local_vault(&ctx, &fast_create_input(&target, "Vault", "old-pass")).unwrap();
        // Enable biometric with old Km
        let mut prof = storage
            .get_local_vault_profile(&bundle.vault_id_hex)
            .unwrap()
            .unwrap();
        prof.biometric_enabled = true;
        storage.upsert_local_vault_profile(&prof).unwrap();
        bio.save_unlock_key(&biometric_key_name(&bundle.vault_id_hex), bundle.km.as_bytes())
            .unwrap();

        // Simulate remote device editing an item AND changing master password to "new-pass"
        let new_kdf = LocalKdfParams::new_random(1, 16, 1).unwrap();
        let new_km = derive_local_transformed_key("new-pass", None, &new_kdf).unwrap();
        let mut remote_doc = bundle.document.clone();
        remote_doc.items.push(make_item(
            "remote-item",
            "RemoteItem",
            "rpw",
            "2026-11-29T12:00:00.000Z",
        ));
        let mut remote_header = bundle.outer_header.clone();
        remote_header.kdf_params = new_kdf;
        let remote_bytes = encode_local_vault_bytes(
            bundle.vault_id,
            &remote_header,
            &new_km,
            &remote_doc,
            &[],
            &[],
        )
        .unwrap();
        coord.write_atomic_coordinated(&target, &remote_bytes).unwrap();
        let remote_sha_before = sha256_bytes(&remote_bytes);

        // Meanwhile iOS AutoFill extension writes a KSJ1 journal encrypted with OLD Km
        let j_item = make_item(
            "journal-item",
            "JournalItem",
            "jpw",
            "2026-11-29T12:05:00.000Z",
        );
        let j_doc = LocalJournalDocument::new(
            bundle.vault_id_hex.clone(),
            "2026-11-29T12:05:00.000Z",
            "iPhone Extension",
            vec![LocalJournalOp::UpsertItem {
                item: j_item.clone(),
            }],
        );
        let ksj1_bytes = encode_ksj1(
            bundle.vault_id,
            FORMAT_MINOR_V1_0,
            CompressionAlgorithm::Gzip,
            false,
            &bundle.outer_header.kdf_params,
            &bundle.km,
            &j_doc.to_json_bytes().unwrap(),
        )
        .unwrap();
        let j_path = write_journal_entry(&app_dir, &bundle.vault_id_hex, 1764417900000, &ksj1_bytes)
            .unwrap();
        assert!(j_path.exists());

        // Also drop a corrupted journal file to verify corrupted journals are preserved with warning
        let bad_j_path =
            write_journal_entry(&app_dir, &bundle.vault_id_hex, 1764417901000, b"corrupt-ksj")
                .unwrap();

        // §3.7 Unlock with old Km via biometric:
        // Step 1 MUST apply valid KSJ1 journal to working.keysmith FIRST,
        // Step 2 MUST detect NeedsPassword on target WITHOUT overwriting target!
        let unlocked = unlock_local_vault_with_km(&ctx, &bundle.vault_id_hex, bundle.km.clone()).unwrap();
        assert!(unlocked.needs_password);
        assert_eq!(unlocked.sync_state, LocalSyncState::NeedsPassword);
        assert!(unlocked
            .document
            .items
            .iter()
            .any(|it| it.id == "journal-item"));
        assert!(!j_path.exists(), "applied journal should be deleted");
        assert!(bad_j_path.exists(), "corrupted journal must be preserved");
        assert!(!unlocked.journal_warnings.is_empty());
        // Target was NOT overwritten
        assert_eq!(
            sha256_bytes(&std::fs::read(&target).unwrap()),
            remote_sha_before
        );

        // Now user enters the new remote password -> merges journal-item + remote-item,
        // writes target -> working -> base, and updates biometric keychain to new_km!
        let resolved = sync_local_vault_now(
            &ctx,
            unlocked.vault_id,
            &unlocked.vault_id_hex,
            &unlocked.outer_header,
            &unlocked.km,
            &unlocked.document,
            &unlocked.attachments,
            &unlocked.unknown_attachments,
            &target,
            unlocked.last_target_sha256.as_deref(),
            unlocked.pending_push,
            true,
            Some(("new-pass", None)),
        )
        .unwrap();
        assert!(!resolved.needs_password);
        assert_eq!(resolved.sync_result.sync_state, LocalSyncState::Synced);
        let merged_doc = resolved.document.unwrap();
        assert!(merged_doc.items.iter().any(|it| it.id == "journal-item"));
        assert!(merged_doc.items.iter().any(|it| it.id == "remote-item"));

        // Verify biometric keychain now holds new_km (32 bytes) and opens target/working/base
        let cached_km_bytes = bio
            .get_raw(&biometric_key_name(&bundle.vault_id_hex))
            .unwrap();
        assert_eq!(cached_km_bytes.len(), 32);
        let cached_km = LocalTransformedKey::from_bytes(&cached_km_bytes).unwrap();
        let decoded_target = decode_ksl1_bytes(
            &std::fs::read(&target).unwrap(),
            LocalVaultAuth::TransformedKey(&cached_km),
        )
        .unwrap();
        assert_eq!(decoded_target.header.vault_id, bundle.vault_id);

        // Clean up unused mut warning
        bundle.document = merged_doc;
    }

    #[test]
    fn conflict_copy_detection_two_way_merge_and_credential_change() {
        let dir = TempDirGuard::new("conflict-creds");
        let app_dir = dir.path().join("app");
        let sync_dir = dir.path().join("drive");
        std::fs::create_dir_all(&sync_dir).unwrap();
        let target = sync_dir.join("vault.keysmith");

        let storage = Storage::open_in_memory().unwrap();
        let coord = StdFileCoordinator;
        let bio = MemoryBiometricStore::new();
        let ctx = LocalSyncContext {
            app_data_dir: &app_dir,
            storage: &storage,
            coordinator: &coord,
            biometric: &bio,
            device_label: "MacBook",
        };

        let mut bundle =
            create_local_vault(&ctx, &fast_create_input(&target, "Personal", "pw1")).unwrap();
        bio.save_unlock_key(&biometric_key_name(&bundle.vault_id_hex), bundle.km.as_bytes())
            .unwrap();

        // Create a Dropbox/OneDrive style conflict copy with same VaultId and concurrent edit on item-c
        bundle.document.items.push(make_item(
            "item-c",
            "Email",
            "local-pw",
            "2026-11-29T10:00:00.000Z",
        ));
        persist_working_copy(
            &ctx,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &[],
            &[],
        )
        .unwrap();
        let sync1 = sync_local_vault_now(
            &ctx,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &[],
            &[],
            &target,
            bundle.last_target_sha256.as_deref(),
            true,
            true,
            None,
        )
        .unwrap();
        bundle.last_target_sha256 = sync1.last_target_sha256;

        let mut copy_doc = bundle.document.clone();
        copy_doc.items[0] = make_item(
            "item-c",
            "Email",
            "conflict-pw",
            "2026-11-29T10:05:00.000Z",
        );
        copy_doc.items.push(make_item(
            "item-d",
            "Bank",
            "bank-pw",
            "2026-11-29T10:05:00.000Z",
        ));
        let copy_path = sync_dir.join("vault (Mac-2 conflicted copy).keysmith");
        let copy_bytes = encode_local_vault_bytes(
            bundle.vault_id,
            &bundle.outer_header,
            &bundle.km,
            &copy_doc,
            &[],
            &[],
        )
        .unwrap();
        coord.write_atomic_coordinated(&copy_path, &copy_bytes).unwrap();

        // sync_now detects the conflict copy
        let detect_res = sync_local_vault_now(
            &ctx,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &[],
            &[],
            &target,
            bundle.last_target_sha256.as_deref(),
            false,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            detect_res.sync_result.sync_state,
            LocalSyncState::ConflictCopiesFound
        );
        assert_eq!(detect_res.conflict_copies, vec![copy_path.clone()]);

        // Merge conflict copy -> moves copy to trash, records sync_conflict history, includes item-d
        let mut atts = Vec::new();
        let mut unknown = Vec::new();
        let (conflicts, trashed) = merge_conflict_copies(
            &ctx,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &mut bundle.document,
            &mut atts,
            &mut unknown,
            &[copy_path.clone()],
            None,
        )
        .unwrap();
        assert_eq!(conflicts, 1);
        assert_eq!(trashed, vec![copy_path.clone()]);
        assert!(!copy_path.exists());
        assert!(bundle.document.items.iter().any(|it| it.id == "item-d"));
        assert!(bundle
            .document
            .item_history
            .iter()
            .any(|h| h.item_id == "item-c" && h.reason == ItemHistoryReason::SyncConflict));

        // Push merged result
        let push_res = sync_local_vault_now(
            &ctx,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &atts,
            &unknown,
            &target,
            bundle.last_target_sha256.as_deref(),
            true,
            true,
            None,
        )
        .unwrap();
        assert_eq!(push_res.sync_result.sync_state, LocalSyncState::Synced);
        bundle.last_target_sha256 = push_res.last_target_sha256;

        // Change credentials with new password + new key file -> rotates salt and updates biometric Km
        let kf_path = dir.path().join("new.keyx");
        let (xml, _) = generate_keepass_xml_v2_key_file();
        atomic_write_bytes(&kf_path, xml.as_bytes()).unwrap();

        let (new_hdr, new_km, _new_sha) = change_local_vault_credentials(
            &ctx,
            bundle.vault_id,
            &bundle.vault_id_hex,
            &bundle.outer_header,
            &bundle.km,
            &bundle.document,
            &atts,
            &unknown,
            &target,
            bundle.last_target_sha256.as_deref(),
            true,
            &LocalVaultChangeCredentialsInput {
                old_master_password: "pw1".to_string(),
                old_key_file_path: None,
                new_master_password: "pw2".to_string(),
                new_key_file_path: Some(kf_path.to_string_lossy().to_string()),
                kdf_iterations: Some(DEFAULT_KDF_ITERATIONS.min(1)),
                kdf_memory_mib: Some(DEFAULT_KDF_MEMORY_MIB.min(16)),
                kdf_parallelism: Some(DEFAULT_KDF_PARALLELISM.min(1)),
            },
        )
        .unwrap();
        assert_ne!(new_hdr.kdf_params.salt, bundle.outer_header.kdf_params.salt);
        assert!(new_hdr.requires_key_file);
        assert_eq!(
            bio.get_raw(&biometric_key_name(&bundle.vault_id_hex)).unwrap(),
            new_km.as_bytes()
        );

        // Old password fails to open target
        assert!(open_local_vault(
            &ctx,
            &LocalVaultOpenInput {
                target_path: target.to_string_lossy().to_string(),
                master_password: "pw1".to_string(),
                key_file_path: None,
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            }
        )
        .is_err());

        // New password + keyfile opens target cleanly
        let reopened = open_local_vault(
            &ctx,
            &LocalVaultOpenInput {
                target_path: target.to_string_lossy().to_string(),
                master_password: "pw2".to_string(),
                key_file_path: Some(kf_path.to_string_lossy().to_string()),
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            },
        )
        .unwrap();
        assert_eq!(reopened.document.items.len(), 2);
    }
}

