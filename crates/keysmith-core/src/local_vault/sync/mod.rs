mod helpers;
mod lifecycle;
#[cfg(test)]
mod tests;

pub use helpers::{
    apply_pending_journals_to_doc, biometric_key_name, compute_sync_state,
    encode_local_vault_bytes, inspect_local_vault_header, read_working_body_preview,
    resolve_key_file, scan_target_conflict_copies, LocalSyncContext, LocalVaultBundle,
    SyncCycleOutcome, LOCAL_BIOMETRIC_KEY_PREFIX, MAX_HASH_RACE_RETRIES,
};
pub(crate) use helpers::{to_format_attachments, to_schema_attachments};
pub use lifecycle::{create_local_vault, open_local_vault, unlock_local_vault_with_km};

use std::path::{Path, PathBuf};

use chrono::Utc;
use subtle::ConstantTimeEq;

use crate::domain::{LocalSyncResult, LocalVaultChangeCredentialsInput, LocalVaultErrorCode};
use crate::error::CoreError;
use crate::local_vault::crypto::{
    derive_local_transformed_key, local_vault_error, LocalKdfParams, LocalTransformedKey,
};
use crate::local_vault::format::{
    decode_ksl1_bytes, inspect_header_reader, LocalVaultAuth, OuterHeader, UnknownAttachmentRecord,
};
use crate::local_vault::io::{
    base_path, cleanup_stale_tmp_files, ensure_working_vault_dirs, save_local_snapshot,
    sha256_bytes, working_path,
};
use crate::local_vault::merge::{two_way_merge_with_options, MergeOptions};
use crate::local_vault::schema::{now_utc_ms, LocalAttachmentRecord, LocalVaultDocument};

use helpers::{
    decode_document_from_container, derive_km_for_header, merge_against_base,
    push_bytes_with_hash_race_retry, push_unchanged_target,
};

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
