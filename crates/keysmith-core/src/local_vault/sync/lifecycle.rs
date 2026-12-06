use std::path::{Path, PathBuf};

use chrono::Utc;
use zeroize::Zeroizing;

use crate::domain::{
    LocalSyncState, LocalVaultCreateInput, LocalVaultErrorCode, LocalVaultOpenInput,
    LocalVaultProfile,
};
use crate::error::CoreError;
use crate::local_vault::crypto::{
    derive_local_transformed_key, generate_keepass_xml_v2_key_file, local_vault_error,
    LocalKdfParams, LocalTransformedKey, DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_MIB,
    DEFAULT_KDF_PARALLELISM,
};
use crate::local_vault::format::{
    decode_ksl1_bytes, encode_ksl1, inspect_header_reader, vault_id_to_hex, CompressionAlgorithm,
    ContainerFamily, LocalVaultAuth, FORMAT_MINOR_V1_0,
};
use crate::local_vault::io::{
    atomic_write_bytes, base_path, cleanup_stale_tmp_files, cleanup_working_dir_tmp_files,
    ensure_working_vault_dirs, save_local_snapshot, sha256_bytes, working_path,
};
use crate::local_vault::merge::MergeOptions;
use crate::local_vault::schema::{now_utc_ms, validate_vault_id, LocalVaultDocument};

use super::helpers::{
    apply_pending_journals_to_doc, compute_sync_state, decode_document_from_container,
    derive_km_for_header, encode_local_vault_bytes, merge_against_base,
    push_bytes_with_hash_race_retry, push_unchanged_target, resolve_key_file,
    scan_target_conflict_copies, LocalSyncContext, LocalVaultBundle,
};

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
                        if crate::local_vault::crypto::extract_local_vault_error_code(&e)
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
