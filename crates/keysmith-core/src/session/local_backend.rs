use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use tokio::sync::Mutex as AsyncMutex;

use crate::crypto::UserSymmetricKey;
use crate::domain::codec::new_uuid;
use crate::domain::{
    format_size_bytes, AccountMode, AttachmentDownloadResult, AuthStatus, ExportResult,
    FieldPurpose, GeneratorHistoryEntry, ImportSummary, ItemAttachment, ItemDetail, ItemDraft,
    ItemPayload, LocalSnapshotInfo, LocalSyncResult, LocalSyncState,
    LocalVaultChangeCredentialsInput, LocalVaultCreateInput, LocalVaultErrorCode,
    LocalVaultHeaderInfo, LocalVaultOpenInput, LocalVaultProfile, PasswordHistoryEntry,
    SessionPreferencesPatch, SessionState, SyncStateKind, SyncStatus, Vault,
    DEFAULT_PERSONAL_VAULT_ID, DEFAULT_QUICK_ACCESS_SHORTCUT, ITEM_SCHEMA_V1,
};
use crate::error::CoreError;
use crate::importers::emergency_kit::{generate_local_emergency_kit_pdf, LocalEmergencyKitInput};
use crate::importers::{build_export_content_with_options, parse_import_payload_with_options};
use crate::local_vault::crypto::{
    derive_local_transformed_key, local_vault_error, parse_key_file_bytes, LocalTransformedKey,
};
use crate::local_vault::format::{
    decode_ksl1_bytes, inspect_header_reader, LocalVaultAuth,
};
use crate::local_vault::io::{
    list_local_snapshots, parse_local_snapshot_timestamp_ms, save_local_snapshot_with_max,
    validate_local_snapshot_id, working_path, working_vault_dir, LocalFileCoordinator,
};
use crate::local_vault::merge::merge_and_bound_item_history;
use crate::local_vault::schema::{
    gc_unreferenced_attachments, now_utc_ms, validate_new_attachment_size, ItemHistoryReason,
    LocalAttachmentRecord, LocalItemHistoryEntry, LocalVaultDocument, LocalVaultRecord,
    TombstoneRecord, GENERATOR_HISTORY_MAX_ENTRIES,
};
use crate::local_vault::sync::{
    apply_pending_journals_to_doc, biometric_key_name, change_local_vault_credentials,
    compute_sync_state, create_local_vault, inspect_local_vault_header, merge_conflict_copies,
    open_local_vault, persist_working_copy, resolve_key_file, set_local_vault_target,
    sync_local_vault_now, unlock_local_vault_with_km, LocalSyncContext, LocalVaultBundle,
};
use crate::protocol::{validate_favicon_host, VaultwardenClient};
use crate::storage::Storage;
use crate::traits::BiometricKeyStore;

use super::backend::{
    rehydrate_ephemeral_pin_after_unlock, BackendState, CoreState, LocalSessionPrefs, LocalState,
    PinVaultKey, UnlockedMemory,
};
use super::localized_biometric_reason;
use super::working_set::WorkingSet;

pub(crate) fn build_local_session_state(
    guard: &CoreState,
    biometric_available: bool,
) -> SessionState {
    let status = if guard.unlocked.is_some() {
        AuthStatus::Unlocked
    } else if guard.local_info.is_some() {
        AuthStatus::Locked
    } else {
        AuthStatus::Unauthenticated
    };
    let local = guard.local_info.clone();
    let prefs = &guard.local_prefs;
    SessionState {
        account_id: local
            .as_ref()
            .map(|l| l.vault_id.clone())
            .unwrap_or_default(),
        status,
        mode: AccountMode::Local,
        local: local.clone(),
        email: String::new(),
        display_name: local
            .as_ref()
            .map(|l| l.display_name.clone())
            .unwrap_or_default(),
        server_url: String::new(),
        biometric_enabled: prefs.biometric_enabled && biometric_available,
        auto_lock_minutes: prefs.auto_lock_minutes,
        clipboard_clear_seconds: prefs.clipboard_clear_seconds,
        last_sync_at: local
            .as_ref()
            .and_then(|l| l.last_pushed_at.clone())
            .unwrap_or_default(),
        kdf_type: prefs.kdf_label.clone(),
        close_to_tray: prefs.close_to_tray,
        lock_on_sleep: prefs.lock_on_sleep,
        screen_capture_protected: prefs.screen_capture_protected,
        vibrancy_enabled: prefs.vibrancy_enabled,
        favicon_enabled: prefs.favicon_enabled,
        quick_access_shortcut: prefs.quick_access_shortcut.clone(),
        biometric_max_days: prefs.biometric_max_days,
        launch_at_login: prefs.launch_at_login,
        travel_mode: prefs.travel_mode,
        trash_auto_purge_days: prefs.trash_auto_purge_days,
        ssh_biometric_confirm: prefs.ssh_biometric_confirm,
        pin_enabled: guard.pin_status.enabled,
        pin_unlock_available: guard.pin_status.unlock_available,
        pin_require_master_password_on_restart: guard.pin_status.require_master_password_on_restart,
    }
}

pub(crate) fn rebuild_working_set(
    doc: &LocalVaultDocument,
    travel_mode: bool,
    prev_hibp_breached: Option<HashSet<String>>,
    prev_hibp_checked_at: Option<String>,
) -> WorkingSet {
    let all_vaults = doc.to_vaults_view();
    let (vaults, items) = if travel_mode {
        let safe_ids: HashSet<String> = all_vaults
            .iter()
            .filter(|v| v.travel_safe)
            .map(|v| v.id.clone())
            .collect();
        let filtered_vaults: Vec<Vault> = all_vaults
            .into_iter()
            .filter(|v| v.travel_safe)
            .collect();
        let filtered_items = doc
            .items
            .iter()
            .filter(|it| safe_ids.contains(&it.vault_id))
            .map(|it| (it.id.clone(), it.clone()))
            .collect();
        (filtered_vaults, filtered_items)
    } else {
        let all_items = doc
            .items
            .iter()
            .map(|it| (it.id.clone(), it.clone()))
            .collect();
        (all_vaults, all_items)
    };

    let mut working = WorkingSet {
        items,
        vaults,
        hibp_breached: prev_hibp_breached,
        hibp_checked_at: prev_hibp_checked_at,
    };
    working.recompute_vault_counts();
    working
}

fn default_device_label() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Keysmith Desktop".to_string())
}

fn draft_to_item_detail(
    id: &str,
    draft: &ItemDraft,
    prev_item: Option<&ItemDetail>,
    now: &str,
) -> ItemDetail {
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
                            changed_at: now.to_string(),
                        },
                    );
                }
            }
        }
    }
    next_history.truncate(20);

    let created_at = prev_item
        .map(|p| p.payload.created_at.clone())
        .unwrap_or_else(|| now.to_string());
    let attachments = prev_item
        .map(|p| p.payload.attachments.clone())
        .unwrap_or_default();
    let deleted_at = prev_item.and_then(|p| p.deleted_at.clone());
    let extra = prev_item
        .map(|p| p.payload.extra.clone())
        .unwrap_or_default();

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

    let vault_id = if draft.vault_id.trim().is_empty() {
        DEFAULT_PERSONAL_VAULT_ID.to_string()
    } else {
        draft.vault_id.clone()
    };

    ItemDetail {
        id: id.to_string(),
        vault_id,
        title,
        favorite: draft.favorite,
        deleted_at,
        payload: ItemPayload {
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
            sso_provider: clean_sso,
            linked_item_ids: clean_linked,
            attachments,
            created_at,
            updated_at: now.to_string(),
            extra,
        },
    }
}

fn guess_mime_from_filename(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") || lower.ends_with(".pem") || lower.ends_with(".pub") {
        "text/plain"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
    .to_string()
}

fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        Some("image/x-icon")
    } else {
        None
    }
}

fn kdf_label_from_values(iterations: u32, memory_mib: u32, parallelism: u32) -> String {
    format!("Argon2id (I={iterations}, M={memory_mib} MiB, P={parallelism})")
}

fn kdf_label_from_header(header: &crate::local_vault::format::OuterHeader) -> String {
    kdf_label_from_values(
        header.kdf_params.iterations,
        header.kdf_params.memory_mib,
        header.kdf_params.parallelism,
    )
}

fn load_local_session_prefs(
    raw: &std::collections::HashMap<String, String>,
    vault_id_hex: &str,
    profile: Option<&LocalVaultProfile>,
    default_auto_lock_minutes: u32,
    default_clipboard_clear_seconds: u64,
    default_trash_auto_purge_days: u32,
    kdf_label: String,
) -> LocalSessionPrefs {
    let bool_pref = |key: &str, default: bool| -> bool {
        raw.get(key).map(|v| v == "true").unwrap_or(default)
    };

    let travel_mode = bool_pref(&format!("local_travel_mode:{vault_id_hex}"), false);
    // §2.5: Favicon fetching defaults to OFF in local mode unless explicitly opted in.
    let favicon_enabled = bool_pref(&format!("local_favicon_enabled:{vault_id_hex}"), false);

    let auto_lock_minutes = profile
        .and_then(|p| p.auto_lock_minutes)
        .unwrap_or(default_auto_lock_minutes);
    let clipboard_clear_seconds = profile
        .and_then(|p| p.clipboard_clear_seconds)
        .unwrap_or(default_clipboard_clear_seconds);
    let biometric_enabled = profile.map(|p| p.biometric_enabled).unwrap_or(false);

    let quick_access_shortcut = raw
        .get("local_pref_quick_access_shortcut")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_QUICK_ACCESS_SHORTCUT.to_string());
    let biometric_max_days = raw
        .get("local_pref_biometric_max_days")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(7);

    LocalSessionPrefs {
        biometric_enabled,
        auto_lock_minutes,
        clipboard_clear_seconds,
        close_to_tray: bool_pref("local_pref_close_to_tray", true),
        lock_on_sleep: bool_pref("local_pref_lock_on_sleep", true),
        screen_capture_protected: bool_pref("local_pref_screen_capture_protected", false),
        vibrancy_enabled: bool_pref("local_pref_vibrancy_enabled", true),
        favicon_enabled,
        quick_access_shortcut,
        biometric_max_days,
        launch_at_login: bool_pref("local_pref_launch_at_login", false),
        travel_mode,
        trash_auto_purge_days: default_trash_auto_purge_days,
        ssh_biometric_confirm: bool_pref("local_pref_ssh_biometric_confirm", false),
        kdf_label,
    }
}

pub(crate) fn build_locked_local_state_for_profile(
    storage: &Storage,
    app_data_dir: &Path,
    coordinator: &dyn LocalFileCoordinator,
    profile: &LocalVaultProfile,
) -> Result<(crate::domain::LocalSessionInfo, LocalSessionPrefs, SyncStatus), CoreError> {
    let target_inspect = inspect_local_vault_header(Path::new(&profile.target_path), coordinator);
    let target_unavailable = target_inspect.is_err();
    let header_opt = match target_inspect {
        Ok(h) => Some(h),
        Err(_) => working_path(app_data_dir, &profile.vault_id)
            .ok()
            .and_then(|wp| inspect_local_vault_header(&wp, coordinator).ok()),
    };

    let requires_key_file = header_opt
        .as_ref()
        .map(|h| h.requires_key_file)
        .unwrap_or(false);
    let kdf_label = header_opt
        .as_ref()
        .map(|h| {
            kdf_label_from_values(
                h.kdf_params.iterations,
                h.kdf_params.memory_mib,
                h.kdf_params.parallelism,
            )
        })
        .unwrap_or_else(|| "Argon2id".to_string());

    let sync_state = compute_sync_state(false, target_unavailable, profile.pending_push, &[]);
    let info = crate::domain::LocalSessionInfo {
        vault_id: profile.vault_id.clone(),
        display_name: profile.display_name.clone(),
        target_path: profile.target_path.clone(),
        requires_key_file,
        revision: 0,
        sync_state,
        last_pushed_at: None,
        conflict_copy_count: 0,
        read_only_higher_minor: false,
    };

    let raw = storage.get_all_app_settings().unwrap_or_default();
    let prefs = load_local_session_prefs(
        &raw,
        &profile.vault_id,
        Some(profile),
        15,
        30,
        30,
        kdf_label,
    );

    let sync_status = SyncStatus {
        state: if target_unavailable {
            SyncStateKind::Offline
        } else {
            SyncStateKind::Idle
        },
        pending_count: if profile.pending_push { 1 } else { 0 },
        last_sync_at: String::new(),
        message: None,
        signalr_connected: false,
    };

    Ok((info, prefs, sync_status))
}

#[derive(Clone)]
pub(crate) struct LocalBackend {
    pub(crate) storage: Storage,
    pub(crate) client: VaultwardenClient,
    pub(crate) biometric: Arc<dyn BiometricKeyStore>,
    pub(crate) state: Arc<RwLock<CoreState>>,
    pub(crate) sync_lock: Arc<AsyncMutex<()>>,
}

impl LocalBackend {
    fn read_state(&self) -> Result<std::sync::RwLockReadGuard<'_, CoreState>, CoreError> {
        self.state
            .read()
            .map_err(|_| CoreError::Internal("核心状态读锁损坏".to_string()))
    }

    fn write_state(&self) -> Result<std::sync::RwLockWriteGuard<'_, CoreState>, CoreError> {
        self.state
            .write()
            .map_err(|_| CoreError::Internal("核心状态写锁损坏".to_string()))
    }

    fn load_local_prefs(
        &self,
        bundle: &LocalVaultBundle,
    ) -> Result<LocalSessionPrefs, CoreError> {
        let raw = self.storage.get_all_app_settings().unwrap_or_default();
        let profile = self
            .storage
            .get_local_vault_profile(&bundle.vault_id_hex)?;

        Ok(load_local_session_prefs(
            &raw,
            &bundle.vault_id_hex,
            profile.as_ref(),
            bundle.document.settings.auto_lock_minutes,
            bundle.document.settings.clipboard_clear_seconds,
            bundle.document.settings.trash_auto_purge_days,
            kdf_label_from_header(&bundle.outer_header),
        ))
    }

    fn activate_bundle(&self, bundle: LocalVaultBundle) -> Result<SessionState, CoreError> {
        let prefs = self.load_local_prefs(&bundle)?;
        let info = bundle.to_session_info();
        let vault_id_hex = bundle.vault_id_hex.clone();
        let working = rebuild_working_set(&bundle.document, prefs.travel_mode, None, None);

        let sync_state_kind = match bundle.sync_state {
            LocalSyncState::TargetUnavailable => SyncStateKind::Offline,
            _ => SyncStateKind::Idle,
        };
        let sync_status = SyncStatus {
            state: sync_state_kind,
            pending_count: if bundle.pending_push { 1 } else { 0 },
            last_sync_at: bundle.last_pushed_at.clone().unwrap_or_default(),
            message: if !bundle.journal_warnings.is_empty() {
                Some(bundle.journal_warnings.join("; "))
            } else {
                None
            },
            signalr_connected: false,
        };

        let local_state = LocalState {
            info: info.clone(),
            vault_id_bytes: bundle.vault_id,
            km: bundle.km,
            outer_header: bundle.outer_header,
            document: bundle.document,
            attachments: bundle.attachments,
            unknown_attachments: bundle.unknown_attachments,
            target_path: bundle.target_path,
            last_target_sha256: bundle.last_target_sha256,
            pending_push: bundle.pending_push,
            pending_conflict_copies: bundle.conflict_copies,
            needs_password: bundle.needs_password,
            device_label: default_device_label(),
        };

        let _ = self.storage.set_app_setting("last_active_mode", "local");
        let _ = self
            .storage
            .set_app_setting("last_active_local_vault_id", &vault_id_hex);

        let mut guard = self.write_state()?;
        guard.mode = AccountMode::Local;
        guard.account = None;
        guard.local_info = Some(info);
        guard.local_prefs = prefs;
        guard.unlocked = Some(UnlockedMemory {
            working,
            backend: BackendState::Local(local_state),
        });
        guard.sync_status = sync_status;
        guard.last_activity = Instant::now();
        guard.last_server_revision = None;
        guard.refresh_pin_status(&self.storage);

        Ok(build_local_session_state(
            &guard,
            self.biometric.is_available(),
        ))
    }

    fn save_and_refresh_after_mutation(
        &self,
        mut mutate: impl FnMut(&mut LocalState) -> Result<(), CoreError>,
    ) -> Result<(), CoreError> {
        let (
            app_data_dir,
            coord,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            doc,
            atts,
            unknown_atts,
            travel_mode,
        ) = {
            let mut guard = self.write_state()?;
            let app_data_dir = guard.local_app_data_dir.clone();
            let coord = Arc::clone(&guard.local_coordinator);
            let travel_mode = guard.local_prefs.travel_mode;

            let unlocked = guard
                .unlocked
                .as_mut()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local_mut()?;
            mutate(local)?;

            local.document.revision = local.document.revision.saturating_add(1);
            local.document.updated_at = now_utc_ms();
            local.attachments =
                gc_unreferenced_attachments(&local.document, std::mem::take(&mut local.attachments));
            local.pending_push = true;
            local.info.revision = local.document.revision;
            local.info.display_name = local.document.name.clone();
            local.info.sync_state = compute_sync_state(
                local.needs_password,
                false,
                true,
                &local.pending_conflict_copies,
            );

            let prev_hibp_breached = unlocked.working.hibp_breached.take();
            let prev_hibp_checked_at = unlocked.working.hibp_checked_at.take();
            unlocked.working = rebuild_working_set(
                &local.document,
                travel_mode,
                prev_hibp_breached,
                prev_hibp_checked_at,
            );

            let info_clone = local.info.clone();
            let vault_id = local.vault_id_bytes;
            let vault_id_hex = local.info.vault_id.clone();
            let outer_header = local.outer_header.clone();
            let km = local.km.clone();
            let doc = local.document.clone();
            let atts = local.attachments.clone();
            let unknown_atts = local.unknown_attachments.clone();

            guard.local_info = Some(info_clone);
            guard.sync_status.pending_count = 1;
            guard.last_activity = Instant::now();

            (
                app_data_dir,
                coord,
                vault_id,
                vault_id_hex,
                outer_header,
                km,
                doc,
                atts,
                unknown_atts,
                travel_mode,
            )
        };
        let _ = travel_mode;

        let ctx = LocalSyncContext {
            app_data_dir: &app_data_dir,
            storage: &self.storage,
            coordinator: coord.as_ref(),
            biometric: self.biometric.as_ref(),
            device_label: &default_device_label(),
        };
        persist_working_copy(
            &ctx,
            vault_id,
            &vault_id_hex,
            &outer_header,
            &km,
            &doc,
            &atts,
            &unknown_atts,
        )?;
        Ok(())
    }

    // --- §9.2 Local Vault Commands ---

    pub fn inspect_header(&self, path: &str) -> Result<LocalVaultHeaderInfo, CoreError> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("文件路径不能为空".to_string()));
        }
        let coord = {
            let guard = self.read_state()?;
            Arc::clone(&guard.local_coordinator)
        };
        inspect_local_vault_header(Path::new(trimmed), coord.as_ref())
    }

    async fn finalize_bundle_activation(&self, bundle: LocalVaultBundle) -> Result<SessionState, CoreError> {
        let scope_key = format!("local:{}", bundle.vault_id_hex);
        let km = bundle.km.clone();
        let _state = self.activate_bundle(bundle)?;
        rehydrate_ephemeral_pin_after_unlock(
            &self.storage,
            &self.state,
            &scope_key,
            PinVaultKey::Local(km),
        )
        .await;
        self.maybe_create_scheduled_snapshot();
        let guard = self.read_state()?;
        Ok(build_local_session_state(
            &guard,
            self.biometric.is_available(),
        ))
    }

    pub async fn create(&self, input: LocalVaultCreateInput) -> Result<SessionState, CoreError> {
        let _lock = self.sync_lock.lock().await;
        let (app_data_dir, coord) = {
            let guard = self.read_state()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
            )
        };
        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let bundle = tokio::task::spawn_blocking(move || {
            let dev = default_device_label();
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric.as_ref(),
                device_label: &dev,
            };
            create_local_vault(&ctx, &input)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("创建本地库任务失败: {e}")))??;

        self.finalize_bundle_activation(bundle).await
    }

    pub async fn open(&self, input: LocalVaultOpenInput) -> Result<SessionState, CoreError> {
        let _lock = self.sync_lock.lock().await;
        let (app_data_dir, coord) = {
            let guard = self.read_state()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
            )
        };
        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let bundle = tokio::task::spawn_blocking(move || {
            let dev = default_device_label();
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric.as_ref(),
                device_label: &dev,
            };
            open_local_vault(&ctx, &input)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("打开本地库任务失败: {e}")))??;

        self.finalize_bundle_activation(bundle).await
    }

    pub async fn session_unlock_password(
        &self,
        master_password: &str,
    ) -> Result<SessionState, CoreError> {
        let local_info = {
            let guard = self.read_state()?;
            guard
                .local_info
                .clone()
                .ok_or_else(|| CoreError::InvalidState("没有活跃的本地库会话".to_string()))?
        };
        if local_info.requires_key_file {
            return Err(local_vault_error(
                LocalVaultErrorCode::KeyFileRequired,
                "此本地库需要密钥文件，请通过打开本地库提供密钥文件",
            ));
        }
        self.open(LocalVaultOpenInput {
            target_path: local_info.target_path,
            master_password: master_password.to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
    }

    pub async fn unlock_biometric(
        &self,
        vault_id: Option<&str>,
        custom_reason: Option<&str>,
    ) -> Result<SessionState, CoreError> {
        if !self.biometric.is_available() {
            return Err(CoreError::Biometric("当前设备不支持生物识别解锁".to_string()));
        }

        let target_vault_id = if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty()) {
            vid.to_ascii_lowercase()
        } else {
            let from_state = {
                let guard = self.read_state()?;
                guard.local_info.as_ref().map(|l| l.vault_id.clone())
            };
            match from_state {
                Some(v) => v,
                None => self
                    .storage
                    .list_local_vault_profiles()?
                    .into_iter()
                    .find(|p| p.biometric_enabled)
                    .map(|p| p.vault_id)
                    .ok_or_else(|| {
                        CoreError::InvalidState("未找到启用生物识别的本地库".to_string())
                    })?,
            }
        };

        let profile = self
            .storage
            .get_local_vault_profile(&target_vault_id)?
            .ok_or_else(|| CoreError::NotFound(format!("未找到本地库配置: {target_vault_id}")))?;
        if !profile.biometric_enabled {
            return Err(CoreError::InvalidState(
                "该本地库尚未启用生物识别解锁".to_string(),
            ));
        }

        let prompt_lang = self
            .storage
            .get_all_app_settings()
            .ok()
            .and_then(|m| m.get("language").cloned())
            .unwrap_or_else(|| "en".to_string());
        let reason = custom_reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| localized_biometric_reason(&prompt_lang, "unlock"))
            .to_string();

        let biometric = Arc::clone(&self.biometric);
        let key_name = biometric_key_name(&target_vault_id);
        let km_bytes = tokio::task::spawn_blocking(move || biometric.load_unlock_key(&key_name, &reason))
            .await
            .map_err(|e| CoreError::Internal(format!("生物识别解锁任务失败: {e}")))??;
        let km = LocalTransformedKey::from_bytes(&km_bytes)?;
        self.unlock_with_km(target_vault_id, km).await
    }

    pub(crate) async fn unlock_with_km(
        &self,
        target_vault_id: String,
        km: LocalTransformedKey,
    ) -> Result<SessionState, CoreError> {
        let normalized_id = target_vault_id.trim().to_ascii_lowercase();
        let _lock = self.sync_lock.lock().await;
        let (app_data_dir, coord) = {
            let guard = self.read_state()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
            )
        };
        let storage = self.storage.clone();
        let biometric_c = Arc::clone(&self.biometric);
        let id_for_task = normalized_id.clone();
        let bundle = tokio::task::spawn_blocking(move || {
            let dev = default_device_label();
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric_c.as_ref(),
                device_label: &dev,
            };
            unlock_local_vault_with_km(&ctx, &id_for_task, km)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("解锁本地库失败: {e}")))??;

        self.finalize_bundle_activation(bundle).await
    }

    pub async fn change_credentials(
        &self,
        input: LocalVaultChangeCredentialsInput,
    ) -> Result<SessionState, CoreError> {
        let _lock = self.sync_lock.lock().await;
        let (
            app_data_dir,
            coord,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            doc,
            atts,
            unknown_atts,
            target_path,
            last_target_sha256,
            biometric_enabled,
        ) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.vault_id_bytes,
                local.info.vault_id.clone(),
                local.outer_header.clone(),
                local.km.clone(),
                local.document.clone(),
                local.attachments.clone(),
                local.unknown_attachments.clone(),
                local.target_path.clone(),
                local.last_target_sha256.clone(),
                guard.local_prefs.biometric_enabled,
            )
        };

        let pin_scope = format!("local:{}", vault_id_hex.trim().to_ascii_lowercase());
        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let (new_header, new_km, new_sha) = tokio::task::spawn_blocking(move || {
            let dev = default_device_label();
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric.as_ref(),
                device_label: &dev,
            };
            change_local_vault_credentials(
                &ctx,
                vault_id,
                &vault_id_hex,
                &outer_header,
                &km,
                &doc,
                &atts,
                &unknown_atts,
                &target_path,
                last_target_sha256.as_deref(),
                biometric_enabled,
                &input,
            )
        })
        .await
        .map_err(|e| CoreError::Internal(format!("修改凭据任务失败: {e}")))??;

        let _ = self.storage.delete_pin_unlock_record(&pin_scope);

        let mut guard = self.write_state()?;
        guard.ephemeral_pins.remove(&pin_scope);
        let kdf_label = kdf_label_from_header(&new_header);
        guard.local_prefs.kdf_label = kdf_label;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(local) = unlocked.backend.local_mut() {
                local.info.requires_key_file = new_header.requires_key_file;
                local.info.sync_state = LocalSyncState::Synced;
                local.info.last_pushed_at = Some(now_utc_ms());
                local.outer_header = new_header;
                local.km = new_km;
                local.last_target_sha256 = Some(new_sha);
                local.pending_push = false;
                local.needs_password = false;
                guard.local_info = Some(local.info.clone());
            }
        }
        guard.sync_status.pending_count = 0;
        guard.sync_status.state = SyncStateKind::Idle;
        guard.refresh_pin_status(&self.storage);
        Ok(build_local_session_state(
            &guard,
            self.biometric.is_available(),
        ))
    }

    pub async fn sync_now(
        &self,
        remote_password: Option<String>,
        remote_key_file_path: Option<String>,
        remote_key_file_bytes_base64: Option<String>,
    ) -> Result<LocalSyncResult, CoreError> {
        let result = {
            let _lock = self.sync_lock.lock().await;
            self.sync_now_locked(
                remote_password,
                remote_key_file_path,
                remote_key_file_bytes_base64,
            )
            .await?
        };
        self.maybe_create_scheduled_snapshot();
        Ok(result)
    }

    async fn sync_now_locked(
        &self,
        remote_password: Option<String>,
        remote_key_file_path: Option<String>,
        remote_key_file_bytes_base64: Option<String>,
    ) -> Result<LocalSyncResult, CoreError> {
        let (
            app_data_dir,
            coord,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            doc,
            atts,
            unknown_atts,
            target_path,
            last_target_sha256,
            pending_push,
            biometric_enabled,
            device_label,
        ) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.vault_id_bytes,
                local.info.vault_id.clone(),
                local.outer_header.clone(),
                local.km.clone(),
                local.document.clone(),
                local.attachments.clone(),
                local.unknown_attachments.clone(),
                local.target_path.clone(),
                local.last_target_sha256.clone(),
                local.pending_push,
                guard.local_prefs.biometric_enabled,
                local.device_label.clone(),
            )
        };

        let pin_scope = format!("local:{}", vault_id_hex.trim().to_ascii_lowercase());
        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let outcome = tokio::task::spawn_blocking(move || {
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric.as_ref(),
                device_label: &device_label,
            };
            let kf_opt = resolve_key_file(
                remote_key_file_path.as_deref(),
                remote_key_file_bytes_base64.as_deref(),
                coord.as_ref(),
            )?;
            let remote_creds = remote_password
                .as_deref()
                .filter(|pw| !pw.is_empty())
                .map(|pw| (pw, kf_opt.as_ref().map(|z| &**z)));

            sync_local_vault_now(
                &ctx,
                vault_id,
                &vault_id_hex,
                &outer_header,
                &km,
                &doc,
                &atts,
                &unknown_atts,
                &target_path,
                last_target_sha256.as_deref(),
                pending_push,
                biometric_enabled,
                remote_creds,
            )
        })
        .await
        .map_err(|e| CoreError::Internal(format!("本地同步任务失败: {e}")))??;

        let km_rotated = outcome.new_km.is_some();
        if km_rotated {
            let _ = self.storage.delete_pin_unlock_record(&pin_scope);
        }

        let result = outcome.sync_result.clone();
        let mut guard = self.write_state()?;
        if km_rotated {
            guard.ephemeral_pins.remove(&pin_scope);
            guard.refresh_pin_status(&self.storage);
        }
        let travel_mode = guard.local_prefs.travel_mode;
        if let Some(ref oh) = outcome.outer_header {
            guard.local_prefs.kdf_label = kdf_label_from_header(oh);
        }
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(local) = unlocked.backend.local_mut() {
                if let Some(oh) = outcome.outer_header {
                    local.info.requires_key_file = oh.requires_key_file;
                    local.outer_header = oh;
                }
                if let Some(new_km) = outcome.new_km {
                    local.km = new_km;
                }
                if let Some(new_doc) = outcome.document {
                    local.document = new_doc;
                    let prev_hibp = unlocked.working.hibp_breached.take();
                    let prev_at = unlocked.working.hibp_checked_at.take();
                    unlocked.working = rebuild_working_set(
                        &local.document,
                        travel_mode,
                        prev_hibp,
                        prev_at,
                    );
                }
                if let Some(new_atts) = outcome.attachments {
                    local.attachments = new_atts;
                }
                if let Some(new_unknown) = outcome.unknown_attachments {
                    local.unknown_attachments = new_unknown;
                }
                local.last_target_sha256 = outcome.last_target_sha256;
                local.pending_push = outcome.pending_push;
                local.pending_conflict_copies = outcome.conflict_copies;
                local.needs_password = outcome.needs_password;
                local.info.display_name = local.document.name.clone();
                local.info.revision = local.document.revision;
                local.info.sync_state = result.sync_state;
                local.info.conflict_copy_count = result.conflict_copies.len();
                if let Some(pushed_at) = outcome.last_pushed_at.clone() {
                    local.info.last_pushed_at = Some(pushed_at);
                }
                guard.local_info = Some(local.info.clone());
            }
        }
        guard.sync_status.pending_count = if outcome.pending_push { 1 } else { 0 };
        guard.sync_status.state = match result.sync_state {
            LocalSyncState::TargetUnavailable => SyncStateKind::Offline,
            _ => SyncStateKind::Idle,
        };
        if let Some(ts) = outcome.last_pushed_at {
            guard.sync_status.last_sync_at = ts;
        }
        if !outcome.journal_warnings.is_empty() {
            guard.sync_status.message = Some(outcome.journal_warnings.join("; "));
        } else {
            guard.sync_status.message = None;
        }
        Ok(result)
    }

    pub async fn merge_conflict_copies(
        &self,
        paths: Vec<String>,
        conflict_password: Option<String>,
        conflict_key_file_path: Option<String>,
        conflict_key_file_bytes_base64: Option<String>,
    ) -> Result<LocalSyncResult, CoreError> {
        let _lock = self.sync_lock.lock().await;
        let (
            app_data_dir,
            coord,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            mut doc,
            mut atts,
            mut unknown_atts,
            device_label,
        ) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.vault_id_bytes,
                local.info.vault_id.clone(),
                local.outer_header.clone(),
                local.km.clone(),
                local.document.clone(),
                local.attachments.clone(),
                local.unknown_attachments.clone(),
                local.device_label.clone(),
            )
        };

        let path_bufs: Vec<PathBuf> = paths
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .collect();

        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let (conflict_count, merged_doc, merged_atts, merged_unknown, trashed_paths) =
            tokio::task::spawn_blocking(move || {
                let ctx = LocalSyncContext {
                    app_data_dir: &app_data_dir,
                    storage: &storage,
                    coordinator: coord.as_ref(),
                    biometric: biometric.as_ref(),
                    device_label: &device_label,
                };
                let kf_opt = resolve_key_file(
                    conflict_key_file_path.as_deref(),
                    conflict_key_file_bytes_base64.as_deref(),
                    coord.as_ref(),
                )?;
                let creds = conflict_password
                    .as_deref()
                    .filter(|pw| !pw.is_empty())
                    .map(|pw| (pw, kf_opt.as_ref().map(|z| &**z)));
                let (cc, trashed) = merge_conflict_copies(
                    &ctx,
                    vault_id,
                    &vault_id_hex,
                    &outer_header,
                    &km,
                    &mut doc,
                    &mut atts,
                    &mut unknown_atts,
                    &path_bufs,
                    creds,
                )?;
                Ok::<_, CoreError>((cc, doc, atts, unknown_atts, trashed))
            })
            .await
            .map_err(|e| CoreError::Internal(format!("合并冲突副本失败: {e}")))??;

        {
            let mut guard = self.write_state()?;
            let travel_mode = guard.local_prefs.travel_mode;
            let mut next_local_info = None;
            if let Some(unlocked) = &mut guard.unlocked {
                if let Ok(local) = unlocked.backend.local_mut() {
                    local.document = merged_doc;
                    local.attachments = merged_atts;
                    local.unknown_attachments = merged_unknown;
                    local.pending_push = true;
                    local
                        .pending_conflict_copies
                        .retain(|p| !trashed_paths.contains(p));
                    local.info.revision = local.document.revision;
                    local.info.conflict_copy_count = local.pending_conflict_copies.len();
                    next_local_info = Some(local.info.clone());

                    let prev_hibp = unlocked.working.hibp_breached.take();
                    let prev_at = unlocked.working.hibp_checked_at.take();
                    unlocked.working = rebuild_working_set(
                        &local.document,
                        travel_mode,
                        prev_hibp,
                        prev_at,
                    );
                }
            }
            if let Some(info) = next_local_info {
                guard.local_info = Some(info);
            }
        }

        let mut sync_res = self.sync_now_locked(None, None, None).await?;
        sync_res.merged = true;
        sync_res.conflict_count = sync_res.conflict_count.saturating_add(conflict_count);
        Ok(sync_res)
    }

    pub async fn set_target(&self, path: &str) -> Result<SessionState, CoreError> {
        let _lock = self.sync_lock.lock().await;
        let new_path = PathBuf::from(path.trim());
        let (
            app_data_dir,
            coord,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            doc,
            atts,
            unknown_atts,
            device_label,
        ) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.vault_id_bytes,
                local.info.vault_id.clone(),
                local.outer_header.clone(),
                local.km.clone(),
                local.document.clone(),
                local.attachments.clone(),
                local.unknown_attachments.clone(),
                local.device_label.clone(),
            )
        };

        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let new_path_c = new_path.clone();
        let verified_sha = tokio::task::spawn_blocking(move || {
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric.as_ref(),
                device_label: &device_label,
            };
            set_local_vault_target(
                &ctx,
                vault_id,
                &vault_id_hex,
                &outer_header,
                &km,
                &doc,
                &atts,
                &unknown_atts,
                &new_path_c,
            )
        })
        .await
        .map_err(|e| CoreError::Internal(format!("更换同步目标任务失败: {e}")))??;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(local) = unlocked.backend.local_mut() {
                local.target_path = new_path.clone();
                local.last_target_sha256 = Some(verified_sha);
                local.pending_push = false;
                local.needs_password = false;
                local.info.target_path = new_path.to_string_lossy().to_string();
                local.info.sync_state = LocalSyncState::Synced;
                local.info.last_pushed_at = Some(now_utc_ms());
                guard.local_info = Some(local.info.clone());
            }
        }
        guard.sync_status.pending_count = 0;
        guard.sync_status.state = SyncStateKind::Idle;
        Ok(build_local_session_state(
            &guard,
            self.biometric.is_available(),
        ))
    }

    pub async fn apply_journal(&self) -> Result<LocalSyncResult, CoreError> {
        let _lock = self.sync_lock.lock().await;
        let (
            app_data_dir,
            coord,
            vault_id,
            vault_id_hex,
            outer_header,
            km,
            mut doc,
            atts,
            unknown_atts,
            device_label,
        ) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.vault_id_bytes,
                local.info.vault_id.clone(),
                local.outer_header.clone(),
                local.km.clone(),
                local.document.clone(),
                local.attachments.clone(),
                local.unknown_attachments.clone(),
                local.device_label.clone(),
            )
        };

        let storage = self.storage.clone();
        let biometric = Arc::clone(&self.biometric);
        let (applied, warnings, updated_doc) = tokio::task::spawn_blocking(move || {
            let ctx = LocalSyncContext {
                app_data_dir: &app_data_dir,
                storage: &storage,
                coordinator: coord.as_ref(),
                biometric: biometric.as_ref(),
                device_label: &device_label,
            };
            let (applied, warnings, _) = apply_pending_journals_to_doc(
                &ctx,
                vault_id,
                &vault_id_hex,
                &outer_header,
                &km,
                &mut doc,
                &atts,
                &unknown_atts,
            )?;
            if applied > 0 {
                let _ = storage.update_local_vault_sync_state(&vault_id_hex, None, true);
            }
            Ok::<_, CoreError>((applied, warnings, doc))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("应用增量日志失败: {e}")))??;

        let mut guard = self.write_state()?;
        let travel_mode = guard.local_prefs.travel_mode;
        let mut next_local_info = None;
        let result = if let Some(unlocked) = &mut guard.unlocked {
            let local = unlocked.backend.local_mut()?;
            if applied > 0 {
                local.document = updated_doc;
                local.pending_push = true;
                local.info.revision = local.document.revision;
                local.info.sync_state = compute_sync_state(
                    local.needs_password,
                    false,
                    true,
                    &local.pending_conflict_copies,
                );
                let prev_hibp = unlocked.working.hibp_breached.take();
                let prev_at = unlocked.working.hibp_checked_at.take();
                unlocked.working =
                    rebuild_working_set(&local.document, travel_mode, prev_hibp, prev_at);
                next_local_info = Some(local.info.clone());
            }
            LocalSyncResult {
                merged: applied > 0,
                conflict_count: 0,
                conflict_copies: local
                    .pending_conflict_copies
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect(),
                revision: local.document.revision,
                sync_state: local.info.sync_state,
            }
        } else {
            return Err(CoreError::InvalidState("保险库已锁定".to_string()));
        };
        if let Some(info) = next_local_info {
            guard.local_info = Some(info);
            guard.sync_status.pending_count = 1;
        }
        if !warnings.is_empty() {
            guard.sync_status.message = Some(warnings.join("; "));
        }

        Ok(result)
    }

    pub fn list_profiles(&self) -> Result<Vec<LocalVaultProfile>, CoreError> {
        self.storage.list_local_vault_profiles()
    }

    pub fn switch_profile(&self, vault_id: &str) -> Result<SessionState, CoreError> {
        let normalized = vault_id.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(CoreError::Validation("vaultId 不能为空".to_string()));
        }
        let profile = self
            .storage
            .get_local_vault_profile(&normalized)?
            .ok_or_else(|| CoreError::NotFound(format!("未找到本地库配置: {normalized}")))?;

        let (app_data_dir, coordinator) = {
            let guard = self.read_state()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
            )
        };
        let (info, prefs, sync_status) = build_locked_local_state_for_profile(
            &self.storage,
            &app_data_dir,
            coordinator.as_ref(),
            &profile,
        )?;

        let _ = self.storage.set_app_setting("last_active_mode", "local");
        let _ = self
            .storage
            .set_app_setting("last_active_local_vault_id", &normalized);

        let mut guard = self.write_state()?;
        guard.unlocked = None;
        guard.mode = AccountMode::Local;
        guard.account = None;
        guard.local_info = Some(info);
        guard.local_prefs = prefs;
        guard.sync_status = sync_status;
        guard.last_activity = Instant::now();
        guard.last_server_revision = None;
        guard.refresh_pin_status(&self.storage);

        Ok(build_local_session_state(
            &guard,
            self.biometric.is_available(),
        ))
    }

    pub fn remove_profile(&self, vault_id: &str) -> Result<(), CoreError> {
        let normalized = vault_id.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(CoreError::Validation("vaultId 不能为空".to_string()));
        }

        let _ = self
            .biometric
            .delete_unlock_key(&biometric_key_name(&normalized));
        self.storage.delete_local_vault_profile(&normalized)?;
        if let Ok(settings) = self.storage.get_all_app_settings() {
            if settings
                .get("last_active_local_vault_id")
                .map(|v| v == &normalized)
                .unwrap_or(false)
            {
                let _ = self
                    .storage
                    .delete_app_setting("last_active_local_vault_id");
            }
        }

        let fallback_account = self.storage.load_primary_account().ok().flatten();

        let app_data_dir = {
            let mut guard = self.write_state()?;
            let dir = guard.local_app_data_dir.clone();
            guard.ephemeral_pins.remove(&format!("local:{normalized}"));
            if guard.mode == AccountMode::Local
                && guard
                    .local_info
                    .as_ref()
                    .map(|l| l.vault_id == normalized)
                    .unwrap_or(false)
            {
                guard.unlocked = None;
                guard.local_info = None;
                guard.local_prefs = LocalSessionPrefs::default();
                guard.mode = AccountMode::Cloud;
                guard.account = fallback_account.clone();
                if let Some(ref acc) = fallback_account {
                    let pending = self.storage.count_pending_dirty(&acc.id).unwrap_or(0);
                    guard.last_server_revision = self
                        .storage
                        .get_all_app_settings()
                        .ok()
                        .and_then(|m| m.get(&format!("server_revision:{}", acc.id)).cloned())
                        .filter(|s| !s.trim().is_empty());
                    guard.sync_status = SyncStatus {
                        state: SyncStateKind::Idle,
                        pending_count: pending,
                        last_sync_at: acc.last_sync_at.clone().unwrap_or_default(),
                        message: None,
                        signalr_connected: false,
                    };
                    let _ = self.storage.set_app_setting("last_active_mode", "cloud");
                } else {
                    guard.last_server_revision = None;
                    guard.sync_status = SyncStatus {
                        state: SyncStateKind::Idle,
                        pending_count: 0,
                        last_sync_at: String::new(),
                        message: None,
                        signalr_connected: false,
                    };
                    let _ = self.storage.delete_app_setting("last_active_mode");
                }
                guard.refresh_pin_status(&self.storage);
            }
            dir
        };

        // §9.2: Remove local working dir & local recovery snapshots ONLY — NEVER delete sync target!
        if let Ok(wdir) = working_vault_dir(&app_data_dir, &normalized) {
            let _ = std::fs::remove_dir_all(wdir);
        }
        if let Ok(sdir) = crate::local_vault::io::snapshot_dir(&app_data_dir, &normalized) {
            let _ = std::fs::remove_dir_all(sdir);
        }
        Ok(())
    }

    pub fn export_emergency_kit(&self) -> Result<ExportResult, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("导出应急卡前请先解锁本地库".to_string()))?;
        let local = unlocked.backend.local()?;
        let now = Utc::now();
        let pdf_bytes = generate_local_emergency_kit_pdf(&LocalEmergencyKitInput {
            vault_name: local.document.name.clone(),
            vault_id: local.info.vault_id.clone(),
            created_at: local.document.created_at.clone(),
            target_path: local.info.target_path.clone(),
            requires_key_file: local.info.requires_key_file,
            kdf_label: guard.local_prefs.kdf_label.clone(),
            generated_at: now.format("%Y-%m-%d %H:%M UTC").to_string(),
        });
        Ok(ExportResult {
            file_name: format!("keysmith-local-emergency-kit-{}.pdf", now.format("%Y%m%d")),
            content: B64.encode(pdf_bytes),
        })
    }

    pub fn get_item_history(&self, item_id: &str) -> Result<Vec<LocalItemHistoryEntry>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let local = unlocked.backend.local()?;
        let mut entries: Vec<LocalItemHistoryEntry> = local
            .document
            .item_history
            .iter()
            .filter(|e| e.item_id == item_id)
            .cloned()
            .collect();
        entries.sort_by(|a, b| b.saved_at.cmp(&a.saved_at));
        Ok(entries)
    }

    pub fn list_conflict_copies(&self) -> Result<Vec<String>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let local = unlocked.backend.local()?;
        Ok(local
            .pending_conflict_copies
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect())
    }

    // --- Preferences ---

    pub fn session_update_preferences(
        &self,
        patch: SessionPreferencesPatch,
    ) -> Result<SessionState, CoreError> {
        let mut doc_settings_changed = false;

        {
            let mut guard = self.write_state()?;
            let vault_id_hex = guard
                .local_info
                .as_ref()
                .map(|l| l.vault_id.clone())
                .ok_or_else(|| CoreError::InvalidState("没有活跃的本地库会话".to_string()))?;

            if let Some(bio) = patch.biometric_enabled {
                if bio {
                    if !self.biometric.is_available() {
                        return Err(CoreError::Biometric(
                            "当前设备不支持系统生物识别解锁".to_string(),
                        ));
                    }
                    let unlocked = guard.unlocked.as_ref().ok_or_else(|| {
                        CoreError::InvalidState("开启生物识别解锁前请先解锁本地库".to_string())
                    })?;
                    let local = unlocked.backend.local()?;
                    let lang = self
                        .storage
                        .get_all_app_settings()
                        .ok()
                        .and_then(|m| m.get("language").cloned())
                        .unwrap_or_else(|| "en".to_string());
                    let reason = localized_biometric_reason(&lang, "unlock");
                    self.biometric.verify_user(reason)?;
                    self.biometric
                        .save_unlock_key(&biometric_key_name(&vault_id_hex), local.km.as_bytes())?;
                    guard.local_prefs.biometric_enabled = true;
                } else {
                    guard.local_prefs.biometric_enabled = false;
                    let _ = self
                        .biometric
                        .delete_unlock_key(&biometric_key_name(&vault_id_hex));
                }
                if let Some(mut prof) = self.storage.get_local_vault_profile(&vault_id_hex)? {
                    prof.biometric_enabled = guard.local_prefs.biometric_enabled;
                    self.storage.upsert_local_vault_profile(&prof)?;
                }
            }

            if let Some(mins) = patch.auto_lock_minutes {
                guard.local_prefs.auto_lock_minutes = mins;
                if let Some(mut prof) = self.storage.get_local_vault_profile(&vault_id_hex)? {
                    prof.auto_lock_minutes = Some(mins);
                    self.storage.upsert_local_vault_profile(&prof)?;
                }
                if let Some(unlocked) = &mut guard.unlocked {
                    if let Ok(local) = unlocked.backend.local_mut() {
                        local.document.settings.auto_lock_minutes = mins;
                        local.document.settings.settings_updated_at = now_utc_ms();
                        doc_settings_changed = true;
                    }
                }
            }
            if let Some(secs) = patch.clipboard_clear_seconds {
                guard.local_prefs.clipboard_clear_seconds = secs;
                if let Some(mut prof) = self.storage.get_local_vault_profile(&vault_id_hex)? {
                    prof.clipboard_clear_seconds = Some(secs);
                    self.storage.upsert_local_vault_profile(&prof)?;
                }
                if let Some(unlocked) = &mut guard.unlocked {
                    if let Ok(local) = unlocked.backend.local_mut() {
                        local.document.settings.clipboard_clear_seconds = secs;
                        local.document.settings.settings_updated_at = now_utc_ms();
                        doc_settings_changed = true;
                    }
                }
            }
            if let Some(days) = patch.trash_auto_purge_days {
                guard.local_prefs.trash_auto_purge_days = days;
                if let Some(unlocked) = &mut guard.unlocked {
                    if let Ok(local) = unlocked.backend.local_mut() {
                        local.document.settings.trash_auto_purge_days = days;
                        local.document.settings.settings_updated_at = now_utc_ms();
                        doc_settings_changed = true;
                    }
                }
            }
            if let Some(v) = patch.close_to_tray {
                guard.local_prefs.close_to_tray = v;
                self.storage.set_app_setting(
                    "local_pref_close_to_tray",
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(v) = patch.lock_on_sleep {
                guard.local_prefs.lock_on_sleep = v;
                self.storage.set_app_setting(
                    "local_pref_lock_on_sleep",
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(v) = patch.screen_capture_protected {
                guard.local_prefs.screen_capture_protected = v;
                self.storage.set_app_setting(
                    "local_pref_screen_capture_protected",
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(v) = patch.vibrancy_enabled {
                guard.local_prefs.vibrancy_enabled = v;
                self.storage.set_app_setting(
                    "local_pref_vibrancy_enabled",
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(v) = patch.favicon_enabled {
                guard.local_prefs.favicon_enabled = v;
                self.storage.set_app_setting(
                    &format!("local_favicon_enabled:{vault_id_hex}"),
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(shortcut) = patch.quick_access_shortcut {
                if !shortcut.trim().is_empty() {
                    let clean = shortcut.trim().to_string();
                    self.storage
                        .set_app_setting("local_pref_quick_access_shortcut", &clean)?;
                    guard.local_prefs.quick_access_shortcut = clean;
                }
            }
            if let Some(days) = patch.biometric_max_days {
                guard.local_prefs.biometric_max_days = days;
                self.storage
                    .set_app_setting("local_pref_biometric_max_days", &days.to_string())?;
            }
            if let Some(v) = patch.launch_at_login {
                guard.local_prefs.launch_at_login = v;
                self.storage.set_app_setting(
                    "local_pref_launch_at_login",
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(v) = patch.ssh_biometric_confirm {
                guard.local_prefs.ssh_biometric_confirm = v;
                self.storage.set_app_setting(
                    "local_pref_ssh_biometric_confirm",
                    if v { "true" } else { "false" },
                )?;
            }

            // §2.2.4: Travel mode in Local mode is strictly a view filter on WorkingSet!
            // `LocalVaultDocument` retains ALL vaults & items unchanged.
            if let Some(next_travel) = patch.travel_mode {
                if next_travel != guard.local_prefs.travel_mode {
                    if guard.unlocked.is_none() {
                        return Err(CoreError::InvalidState(
                            "切换旅行模式前请先解锁保险库".to_string(),
                        ));
                    }
                    guard.local_prefs.travel_mode = next_travel;
                    self.storage.set_app_setting(
                        &format!("local_travel_mode:{vault_id_hex}"),
                        if next_travel { "true" } else { "false" },
                    )?;
                    if let Some(unlocked) = &mut guard.unlocked {
                        let prev_hibp = unlocked.working.hibp_breached.take();
                        let prev_at = unlocked.working.hibp_checked_at.take();
                        let doc_ref = &unlocked.backend.local()?.document;
                        unlocked.working =
                            rebuild_working_set(doc_ref, next_travel, prev_hibp, prev_at);
                    }
                }
            }

            guard.last_activity = Instant::now();
        }

        if doc_settings_changed {
            self.save_and_refresh_after_mutation(|_| Ok(()))?;
        }

        let guard = self.read_state()?;
        Ok(build_local_session_state(
            &guard,
            self.biometric.is_available(),
        ))
    }

    // --- Vault CRUD ---

    pub fn vault_create(
        &self,
        name: &str,
        color: Option<&str>,
        icon: Option<&str>,
    ) -> Result<Vault, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("保险库名称不能为空".to_string()));
        }
        let color_str = color.unwrap_or("#0572EC").to_string();
        let icon_str = icon.unwrap_or("folder").to_string();
        let now = now_utc_ms();
        let id = new_uuid();

        let rec = LocalVaultRecord {
            id: id.clone(),
            name: trimmed.to_string(),
            icon: icon_str,
            color: color_str,
            is_default: false,
            travel_safe: false,
            created_at: now.clone(),
            updated_at: now,
            extra: Default::default(),
        };
        let view = rec.to_vault(0);

        self.save_and_refresh_after_mutation(move |local| {
            local.document.vaults.push(rec.clone());
            Ok(())
        })?;
        Ok(view)
    }

    pub fn vault_rename(&self, id: &str, name: &str) -> Result<Vault, CoreError> {
        if id == DEFAULT_PERSONAL_VAULT_ID {
            return Err(CoreError::Validation("默认保险库不支持重命名".to_string()));
        }
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("保险库名称不能为空".to_string()));
        }
        let mut updated_view: Option<Vault> = None;
        self.save_and_refresh_after_mutation(|local| {
            let count = local
                .document
                .items
                .iter()
                .filter(|it| it.vault_id == id && it.deleted_at.is_none() && !it.payload.archived)
                .count();
            let v = local
                .document
                .vaults
                .iter_mut()
                .find(|v| v.id == id)
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            v.name = trimmed.to_string();
            v.updated_at = now_utc_ms();
            updated_view = Some(v.to_vault(count));
            Ok(())
        })?;
        updated_view.ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))
    }

    pub fn vault_set_travel_safe(&self, id: &str, travel_safe: bool) -> Result<Vault, CoreError> {
        let mut updated_view: Option<Vault> = None;
        self.save_and_refresh_after_mutation(|local| {
            let count = local
                .document
                .items
                .iter()
                .filter(|it| it.vault_id == id && it.deleted_at.is_none() && !it.payload.archived)
                .count();
            let v = local
                .document
                .vaults
                .iter_mut()
                .find(|v| v.id == id)
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            v.travel_safe = travel_safe;
            v.updated_at = now_utc_ms();
            updated_view = Some(v.to_vault(count));
            Ok(())
        })?;
        updated_view.ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))
    }

    pub fn vault_delete(&self, id: &str) -> Result<(), CoreError> {
        if id == DEFAULT_PERSONAL_VAULT_ID {
            return Err(CoreError::Validation("默认保险库不可删除".to_string()));
        }
        self.save_and_refresh_after_mutation(|local| {
            let idx = local
                .document
                .vaults
                .iter()
                .position(|v| v.id == id)
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            local.document.vaults.remove(idx);
            let now = now_utc_ms();
            for it in &mut local.document.items {
                if it.vault_id == id {
                    it.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
                    it.payload.updated_at = now.clone();
                }
            }
            if !local
                .document
                .deleted_vaults
                .iter()
                .any(|t| t.id == id)
            {
                local.document.deleted_vaults.push(TombstoneRecord {
                    id: id.to_string(),
                    deleted_at: now,
                });
            }
            Ok(())
        })
    }

    // --- Item CRUD ---

    pub fn item_create(&self, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let id = new_uuid();
        let now = now_utc_ms();
        let mut created_item: Option<ItemDetail> = None;

        self.save_and_refresh_after_mutation(|local| {
            let mut eff_draft = draft.clone();
            if !local
                .document
                .vaults
                .iter()
                .any(|v| v.id == eff_draft.vault_id)
            {
                eff_draft.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
            }
            let item = draft_to_item_detail(&id, &eff_draft, None, &now);
            local.document.deleted_items.retain(|t| t.id != id);
            local.document.items.push(item.clone());
            created_item = Some(item);
            Ok(())
        })?;

        created_item.ok_or_else(|| CoreError::Internal("创建条目失败".to_string()))
    }

    pub fn item_update(&self, id: &str, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let now = now_utc_ms();
        let mut updated_item: Option<ItemDetail> = None;

        self.save_and_refresh_after_mutation(|local| {
            let idx = local
                .document
                .items
                .iter()
                .position(|it| it.id == id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            let prev = local.document.items[idx].clone();
            let next = draft_to_item_detail(id, &draft, Some(&prev), &now);
            local.document.items[idx] = next.clone();

            let entry = LocalItemHistoryEntry {
                item_id: id.to_string(),
                saved_at: now.clone(),
                reason: ItemHistoryReason::Edit,
                device_label: local.device_label.clone(),
                item: prev,
                extra: Default::default(),
            };
            let keep = local.document.settings.history_keep_per_item.max(1);
            let added = [entry];
            local.document.item_history = merge_and_bound_item_history(
                &[&local.document.item_history, &added],
                keep,
            );
            updated_item = Some(next);
            Ok(())
        })?;

        updated_item.ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))
    }

    pub fn item_duplicate(&self, id: &str) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.id = None;
        draft.title = format!("{} (副本)", draft.title);
        draft.archived = false;
        draft.passkeys.clear();
        self.item_create(draft)
    }

    pub fn item_set_archived(&self, id: &str, archived: bool) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.archived = archived;
        self.item_update(id, draft)
    }

    pub fn item_move_vault(
        &self,
        ids: &[String],
        target_vault_id: &str,
    ) -> Result<usize, CoreError> {
        let drafts: Vec<(String, ItemDraft)> = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            if !unlocked
                .working
                .vaults
                .iter()
                .any(|v| v.id == target_vault_id)
            {
                return Err(CoreError::NotFound("目标保险库不存在".to_string()));
            }
            ids.iter()
                .filter_map(|id| {
                    unlocked.working.items.get(id).map(|it| {
                        let mut d = it.to_draft();
                        d.vault_id = target_vault_id.to_string();
                        (id.clone(), d)
                    })
                })
                .collect()
        };

        let mut count = 0;
        for (id, draft) in drafts {
            self.item_update(&id, draft)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn item_batch_trash(&self, ids: &[String]) -> Result<usize, CoreError> {
        let mut count = 0;
        for id in ids {
            if self.item_trash(id).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn item_batch_add_tag(&self, ids: &[String], tag: &str) -> Result<usize, CoreError> {
        let clean_tag = tag.trim();
        if clean_tag.is_empty() {
            return Err(CoreError::Validation("标签不能为空".to_string()));
        }
        let drafts: Vec<(String, ItemDraft)> = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            ids.iter()
                .filter_map(|id| {
                    unlocked.working.items.get(id).map(|it| {
                        let mut d = it.to_draft();
                        if !d.tags.iter().any(|t| t == clean_tag) {
                            d.tags.push(clean_tag.to_string());
                        }
                        (id.clone(), d)
                    })
                })
                .collect()
        };
        let mut count = 0;
        for (id, draft) in drafts {
            self.item_update(&id, draft)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn item_update_watchtower_flags(
        &self,
        id: &str,
        patch: crate::domain::WatchtowerFlagsPatch,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        if let Some(v) = patch.ignore_weak {
            draft.watchtower.ignore_weak = v;
        }
        if let Some(v) = patch.ignore_reused {
            draft.watchtower.ignore_reused = v;
        }
        if let Some(v) = patch.ignore_missing_2fa {
            draft.watchtower.ignore_missing_2fa = v;
        }
        if let Some(v) = patch.ignore_unsecured_url {
            draft.watchtower.ignore_unsecured_url = v;
        }
        if let Some(v) = patch.ignore_expiring {
            draft.watchtower.ignore_expiring = v;
        }
        if let Some(v) = patch.ignore_passkey_available {
            draft.watchtower.ignore_passkey_available = v;
        }
        self.item_update(id, draft)
    }

    pub fn item_toggle_favorite(&self, id: &str, favorite: bool) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.favorite = favorite;
        self.item_update(id, draft)
    }

    pub fn item_trash(&self, id: &str) -> Result<(), CoreError> {
        let now = now_utc_ms();
        self.save_and_refresh_after_mutation(|local| {
            let it = local
                .document
                .items
                .iter_mut()
                .find(|it| it.id == id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            it.deleted_at = Some(now.clone());
            it.payload.updated_at = now.clone();
            Ok(())
        })
    }

    pub fn item_restore(&self, id: &str) -> Result<(), CoreError> {
        let now = now_utc_ms();
        self.save_and_refresh_after_mutation(|local| {
            let it = local
                .document
                .items
                .iter_mut()
                .find(|it| it.id == id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            it.deleted_at = None;
            it.payload.updated_at = now.clone();
            Ok(())
        })
    }

    pub fn item_delete_permanent(&self, id: &str) -> Result<(), CoreError> {
        let now = now_utc_ms();
        self.save_and_refresh_after_mutation(|local| {
            let idx = local
                .document
                .items
                .iter()
                .position(|it| it.id == id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            local.document.items.remove(idx);
            if let Some(t) = local.document.deleted_items.iter_mut().find(|t| t.id == id) {
                t.deleted_at = now.clone();
            } else {
                local.document.deleted_items.push(TombstoneRecord {
                    id: id.to_string(),
                    deleted_at: now.clone(),
                });
            }
            Ok(())
        })
    }

    pub fn item_empty_trash(&self) -> Result<usize, CoreError> {
        let now = now_utc_ms();
        let mut purged = 0usize;
        self.save_and_refresh_after_mutation(|local| {
            let trashed_ids: Vec<String> = local
                .document
                .items
                .iter()
                .filter(|it| it.deleted_at.is_some())
                .map(|it| it.id.clone())
                .collect();
            purged = trashed_ids.len();
            local.document.items.retain(|it| it.deleted_at.is_none());
            for id in trashed_ids {
                if let Some(t) = local.document.deleted_items.iter_mut().find(|t| t.id == id) {
                    t.deleted_at = now.clone();
                } else {
                    local.document.deleted_items.push(TombstoneRecord {
                        id,
                        deleted_at: now.clone(),
                    });
                }
            }
            Ok(())
        })?;
        Ok(purged)
    }

    pub fn purge_expired_trash(&self) -> Result<usize, CoreError> {
        let (days, has_expired) = {
            let guard = self.read_state()?;
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(0);
            };
            let local = unlocked.backend.local()?;
            let days = local.document.settings.trash_auto_purge_days;
            if days == 0 {
                return Ok(0);
            }
            let cutoff = Utc::now() - Duration::days(days as i64);
            let any = local.document.items.iter().any(|it| {
                it.deleted_at
                    .as_deref()
                    .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                    .map(|dt| dt.with_timezone(&Utc) <= cutoff)
                    .unwrap_or(false)
            });
            (days, any)
        };
        if !has_expired {
            return Ok(0);
        }

        let cutoff = Utc::now() - Duration::days(days as i64);
        let now = now_utc_ms();
        let mut purged = 0usize;
        self.save_and_refresh_after_mutation(|local| {
            let mut expired_ids = Vec::new();
            for it in &local.document.items {
                if let Some(dt) = it
                    .deleted_at
                    .as_deref()
                    .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                {
                    if dt.with_timezone(&Utc) <= cutoff {
                        expired_ids.push(it.id.clone());
                    }
                }
            }
            purged = expired_ids.len();
            let exp_set: HashSet<String> = expired_ids.iter().cloned().collect();
            local.document.items.retain(|it| !exp_set.contains(&it.id));
            for id in expired_ids {
                if let Some(t) = local.document.deleted_items.iter_mut().find(|t| t.id == id) {
                    t.deleted_at = now.clone();
                } else {
                    local.document.deleted_items.push(TombstoneRecord {
                        id,
                        deleted_at: now.clone(),
                    });
                }
            }
            Ok(())
        })?;
        Ok(purged)
    }

    // --- Generator History (stored in LocalVaultDocument, zeroized on lock) ---

    pub fn generator_history_list(&self) -> Result<Vec<GeneratorHistoryEntry>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let local = unlocked.backend.local()?;
        Ok(local.document.generator_history.clone())
    }

    pub fn generator_history_record(
        &self,
        value: &str,
        mode: &str,
        entropy_bits: u32,
        source: Option<&str>,
    ) -> Result<GeneratorHistoryEntry, CoreError> {
        if value.is_empty() {
            return Err(CoreError::Validation("生成密码内容不能为空".to_string()));
        }
        let entry = GeneratorHistoryEntry {
            id: new_uuid(),
            value: value.to_string(),
            mode: mode.to_string(),
            entropy_bits,
            source: source.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            created_at: now_utc_ms(),
        };
        let entry_c = entry.clone();
        self.save_and_refresh_after_mutation(move |local| {
            local.document.generator_history.insert(0, entry_c.clone());
            local
                .document
                .generator_history
                .truncate(GENERATOR_HISTORY_MAX_ENTRIES);
            Ok(())
        })?;
        Ok(entry)
    }

    pub fn generator_history_clear(&self) -> Result<(), CoreError> {
        self.save_and_refresh_after_mutation(|local| {
            local.document.generator_history.clear();
            Ok(())
        })
    }

    // --- Attachments ---

    pub fn attachment_upload(
        &self,
        item_id: &str,
        file_name: &str,
        data_base64: &str,
    ) -> Result<ItemAttachment, CoreError> {
        let raw_b64 = data_base64
            .trim()
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| data_base64.trim());
        let raw_bytes = B64
            .decode(raw_b64)
            .map_err(|e| CoreError::Validation(format!("附件 Base64 解码失败: {e}")))?;
        self.attachment_upload_bytes(item_id, file_name, &raw_bytes)
    }

    pub fn attachment_upload_bytes(
        &self,
        item_id: &str,
        file_name: &str,
        raw_bytes: &[u8],
    ) -> Result<ItemAttachment, CoreError> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() {
            return Err(CoreError::Validation("附件文件名不能为空".to_string()));
        }
        let size = raw_bytes.len() as u64;
        let att_id = new_uuid();
        let meta = ItemAttachment {
            id: att_id.clone(),
            file_name: clean_name.to_string(),
            size,
            size_name: format_size_bytes(size),
            has_local_data: true,
        };
        let created_ms = Utc::now().timestamp_millis().max(0) as u64;
        let record = LocalAttachmentRecord {
            attachment_id: att_id,
            item_id: item_id.to_string(),
            file_name: clean_name.to_string(),
            created_at_unix_ms: created_ms,
            data: raw_bytes.to_vec(),
        };
        let now = now_utc_ms();

        self.save_and_refresh_after_mutation(|local| {
            let existing_total: usize = local.attachments.iter().map(|a| a.data.len()).sum();
            validate_new_attachment_size(raw_bytes.len(), existing_total)?;
            let it = local
                .document
                .items
                .iter_mut()
                .find(|it| it.id == item_id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            it.payload.attachments.push(meta.clone());
            it.payload.updated_at = now.clone();
            local.attachments.push(record.clone());
            Ok(())
        })?;
        Ok(meta)
    }

    pub fn attachment_download(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<AttachmentDownloadResult, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let local = unlocked.backend.local()?;
        let rec = local
            .attachments
            .iter()
            .find(|a| a.attachment_id == attachment_id && a.item_id == item_id)
            .ok_or_else(|| CoreError::NotFound("附件不存在".to_string()))?;
        Ok(AttachmentDownloadResult {
            file_name: rec.file_name.clone(),
            mime_type: guess_mime_from_filename(&rec.file_name),
            data_base64: B64.encode(&rec.data),
        })
    }

    pub fn attachment_delete(&self, item_id: &str, attachment_id: &str) -> Result<(), CoreError> {
        let now = now_utc_ms();
        self.save_and_refresh_after_mutation(|local| {
            let it = local
                .document
                .items
                .iter_mut()
                .find(|it| it.id == item_id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            it.payload.attachments.retain(|a| a.id != attachment_id);
            it.payload.updated_at = now.clone();
            Ok(())
        })
    }

    // --- Favicon (§2.5: OFF by default in local mode unless opted in) ---

    pub async fn favicon_fetch(&self, host: &str) -> Result<Option<String>, CoreError> {
        let Some(clean_host) = validate_favicon_host(host) else {
            return Ok(None);
        };
        let enabled = {
            let guard = self.read_state()?;
            guard.local_prefs.favicon_enabled
        };
        if !enabled {
            return Ok(None);
        }

        if let Some((data_uri, fetched_at)) = self.storage.get_favicon_cache(&clean_host)? {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&fetched_at) {
                if Utc::now().signed_duration_since(dt.with_timezone(&Utc)) < Duration::days(7) {
                    return Ok(Some(data_uri));
                }
            }
        }

        let url = format!("https://{clean_host}/favicon.ico");
        if let Some(bytes) = self.client.fetch_favicon_bytes(&url, 64 * 1024, false).await {
            if let Some(mime) = detect_image_mime(&bytes) {
                let data_uri = format!("data:{mime};base64,{}", B64.encode(&bytes));
                let _ = self.storage.upsert_favicon_cache(
                    &clean_host,
                    &data_uri,
                    &Utc::now().to_rfc3339(),
                );
                return Ok(Some(data_uri));
            }
        }
        Ok(None)
    }

    // --- Importers & Exporters ---

    pub fn vault_import_with_options(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        target_vault_id: Option<&str>,
        import_passphrase: Option<&str>,
        import_key_file_bytes: Option<&[u8]>,
        selected_indices: Option<&[usize]>,
    ) -> Result<ImportSummary, CoreError> {
        {
            let guard = self.read_state()?;
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("保险库已锁定，请先解锁".to_string()));
            }
        }

        let parsed = parse_import_payload_with_options(
            format,
            data,
            is_base64,
            import_passphrase,
            import_key_file_bytes,
            None,
        )?;

        let (selected_items, referenced_vaults): (Vec<(Option<String>, ItemDraft)>, Option<HashSet<String>>) =
            if let Some(indices) = selected_indices {
                if indices.is_empty() {
                    return Err(CoreError::Validation("请至少选择一个要导入的条目".to_string()));
                }
                let index_set: HashSet<usize> = indices.iter().copied().collect();
                let filtered: Vec<(Option<String>, ItemDraft)> = parsed
                    .items
                    .into_iter()
                    .enumerate()
                    .filter(|(idx, _)| index_set.contains(idx))
                    .map(|(_, entry)| entry)
                    .collect();
                if filtered.is_empty() {
                    return Err(CoreError::Validation(
                        "所选条目无效，请重新解析文件".to_string(),
                    ));
                }
                let refs: HashSet<String> = filtered
                    .iter()
                    .filter_map(|(v, _)| v.as_ref().map(|s| s.to_lowercase()))
                    .collect();
                (filtered, Some(refs))
            } else {
                (parsed.items, None)
            };

        let mut vault_name_to_id: std::collections::HashMap<String, String> = {
            let guard = self.read_state()?;
            let local = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?
                .backend
                .local()?;
            local
                .document
                .vaults
                .iter()
                .map(|v| (v.name.to_lowercase(), v.id.clone()))
                .collect()
        };

        let mut imported_vaults = 0usize;
        if target_vault_id.is_none() {
            for vname in parsed.vaults {
                let key = vname.to_lowercase();
                if let Some(ref refs) = referenced_vaults {
                    if !refs.contains(&key) {
                        continue;
                    }
                }
                if !vault_name_to_id.contains_key(&key) {
                    if let Ok(created) = self.vault_create(&vname, None, None) {
                        vault_name_to_id.insert(key, created.id);
                        imported_vaults += 1;
                    }
                }
            }
        }

        let mut imported_items = 0usize;
        let mut skipped_items = parsed.skipped_items;
        let mut warnings = parsed.warnings;

        for (opt_vname, mut draft) in selected_items {
            draft.vault_id = if let Some(tid) = target_vault_id {
                tid.to_string()
            } else if let Some(vn) = opt_vname {
                vault_name_to_id
                    .get(&vn.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| DEFAULT_PERSONAL_VAULT_ID.to_string())
            } else {
                DEFAULT_PERSONAL_VAULT_ID.to_string()
            };

            match self.item_create(draft) {
                Ok(_) => imported_items += 1,
                Err(e) => {
                    skipped_items += 1;
                    warnings.push(e.to_string());
                }
            }
        }

        Ok(ImportSummary {
            imported_vaults,
            imported_items,
            skipped_items,
            warnings,
        })
    }

    pub async fn vault_export_with_options(
        &self,
        format: &str,
        master_password: &str,
        export_passphrase: Option<&str>,
        vault_ids: Option<Vec<String>>,
        verify_key_file_bytes: Option<Vec<u8>>,
        export_key_file_bytes: Option<Vec<u8>>,
    ) -> Result<ExportResult, CoreError> {
        if master_password.is_empty() {
            return Err(CoreError::Validation(
                "导出前需要输入主密码验证身份".to_string(),
            ));
        }

        let (outer_header, km, vaults, items, doc_name, local_attachments) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                local.outer_header.clone(),
                local.km.clone(),
                local.document.to_vaults_view(),
                local.document.items.clone(),
                local.document.name.clone(),
                local.attachments.clone(),
            )
        };

        let pw_owned = master_password.to_string();
        let fmt = format.to_string();
        let normalized_fmt = fmt.trim().to_ascii_lowercase();
        let is_kdbx = normalized_fmt == "kdbx";
        let is_keysmith = normalized_fmt == "keysmith" || normalized_fmt == "keysmith_vault";
        let pass_owned = if is_kdbx {
            match export_passphrase.filter(|s| !s.is_empty()) {
                Some(p) => Some(p.to_string()),
                None if export_key_file_bytes.as_deref().is_some_and(|b| !b.is_empty()) => None,
                None => Some(master_password.to_string()),
            }
        } else if is_keysmith {
            Some(
                export_passphrase
                    .filter(|s| !s.is_empty())
                    .unwrap_or(master_password)
                    .to_string(),
            )
        } else {
            export_passphrase
                .map(|s| s.to_string())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some(master_password.to_string()))
        };

        let (file_name, content) = tokio::task::spawn_blocking(move || {
            let verify_kf_hash = if outer_header.requires_key_file {
                let raw_kf = verify_key_file_bytes
                    .as_deref()
                    .filter(|b| !b.is_empty())
                    .ok_or_else(|| {
                        local_vault_error(
                            LocalVaultErrorCode::KeyFileRequired,
                            "该本地库启用了密钥文件保护，验证身份时需要提供当前密钥文件",
                        )
                    })?;
                Some(parse_key_file_bytes(raw_kf)?)
            } else {
                None
            };
            let derived = derive_local_transformed_key(
                &pw_owned,
                verify_kf_hash.as_deref(),
                &outer_header.kdf_params,
            )?;
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                derived.as_bytes().as_slice(),
                km.as_bytes().as_slice(),
            )) {
                return Err(CoreError::auth("主密码或密钥文件校验失败，无法导出"));
            }
            if is_keysmith {
                let (filtered_vaults, filtered_items) = if let Some(ref ids) = vault_ids {
                    let selected_set: HashSet<&str> = ids
                        .iter()
                        .map(String::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if selected_set.is_empty() {
                        return Err(CoreError::Validation(
                            "请至少选择一个要导出的文件夹/保险库".to_string(),
                        ));
                    }
                    let fv: Vec<Vault> = vaults
                        .iter()
                        .filter(|v| selected_set.contains(v.id.as_str()))
                        .cloned()
                        .collect();
                    if fv.is_empty() {
                        return Err(CoreError::Validation(
                            "未找到所选的文件夹/保险库".to_string(),
                        ));
                    }
                    let fi: Vec<ItemDetail> = items
                        .iter()
                        .filter(|i| i.deleted_at.is_none() && selected_set.contains(i.vault_id.as_str()))
                        .cloned()
                        .collect();
                    (fv, fi)
                } else {
                    (vaults, items)
                };
                let (fname, bytes) = crate::importers::export_items_to_keysmith_vault(
                    &filtered_items,
                    &filtered_vaults,
                    pass_owned.as_deref().unwrap_or(pw_owned.as_str()),
                    export_key_file_bytes.as_deref(),
                    Some(&doc_name),
                    &local_attachments,
                )?;
                return Ok((fname, B64.encode(bytes)));
            }
            let dummy_usk = UserSymmetricKey::generate();
            build_export_content_with_options(
                &fmt,
                &vaults,
                &items,
                &dummy_usk,
                pass_owned.as_deref(),
                export_key_file_bytes.as_deref(),
                vault_ids.as_deref(),
            )
        })
        .await
        .map_err(|e| CoreError::Internal(format!("导出任务执行失败: {e}")))??;

        Ok(ExportResult { file_name, content })
    }

    // --- Local Recovery Snapshots ---

    fn read_snapshot_settings(&self) -> (u32, usize) {
        let raw = self.storage.get_all_app_settings().unwrap_or_default();
        let interval_days = raw
            .get("snapshot_interval_days")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1);
        let keep_count = raw
            .get("snapshot_keep_count")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(5)
            .clamp(1, 50);
        (interval_days, keep_count)
    }

    fn snapshot_created_at(path: &Path, file_name: &str, meta: Option<&std::fs::Metadata>) -> String {
        if let Some(ms) = parse_local_snapshot_timestamp_ms(file_name) {
            if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ms) {
                return dt.to_rfc3339();
            }
        }
        if let Some(modified) = meta.and_then(|m| m.modified().ok()) {
            let dt: DateTime<Utc> = modified.into();
            return dt.to_rfc3339();
        }
        let _ = path;
        String::new()
    }

    pub fn snapshot_list(&self) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
        let (app_data_dir, coord, vault_id_hex, km_opt) = {
            let guard = self.read_state()?;
            let local = guard
                .local_info
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("没有活跃的本地库".to_string()))?;
            let km = guard
                .unlocked
                .as_ref()
                .and_then(|u| u.backend.local().ok().map(|l| l.km.clone()));
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.vault_id.clone(),
                km,
            )
        };
        let paths = list_local_snapshots(&app_data_dir, &vault_id_hex)?;
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("snapshot.keysmith")
                .to_string();
            let meta = std::fs::metadata(&p).ok();
            let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let created_at = Self::snapshot_created_at(&p, &name, meta.as_ref());
            let (item_count, vault_count) = km_opt
                .as_ref()
                .and_then(|km| {
                    let bytes = coord.read_coordinated(&p).ok()?;
                    let decoded =
                        decode_ksl1_bytes(&bytes, LocalVaultAuth::TransformedKey(km)).ok()?;
                    let doc =
                        LocalVaultDocument::from_json_bytes(&decoded.body_json, Some(&vault_id_hex))
                            .ok()?;
                    let active_items = doc.items.iter().filter(|i| i.deleted_at.is_none()).count();
                    Some((active_items, doc.vaults.len()))
                })
                .unwrap_or((0, 0));
            out.push(LocalSnapshotInfo {
                id: name.clone(),
                file_name: name,
                created_at,
                size_bytes,
                item_count,
                vault_count,
            });
        }
        Ok(out)
    }

    pub fn snapshot_create(&self) -> Result<LocalSnapshotInfo, CoreError> {
        let (_, keep_count) = self.read_snapshot_settings();
        let (app_data_dir, vault_id_bytes, vault_id_hex, outer_header, km, doc, atts, unknown_atts) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                local.vault_id_bytes,
                local.info.vault_id.clone(),
                local.outer_header.clone(),
                local.km.clone(),
                local.document.clone(),
                local.attachments.clone(),
                local.unknown_attachments.clone(),
            )
        };
        let bytes = crate::local_vault::sync::encode_local_vault_bytes(
            vault_id_bytes,
            &outer_header,
            &km,
            &doc,
            &atts,
            &unknown_atts,
        )?;
        let path = save_local_snapshot_with_max(&app_data_dir, &vault_id_hex, &bytes, keep_count)?;
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot.keysmith")
            .to_string();
        let meta = std::fs::metadata(&path).ok();
        let created_at = Self::snapshot_created_at(&path, &file_name, meta.as_ref());
        let item_count = doc.items.iter().filter(|i| i.deleted_at.is_none()).count();
        Ok(LocalSnapshotInfo {
            id: file_name.clone(),
            file_name,
            created_at: if created_at.is_empty() {
                Utc::now().to_rfc3339()
            } else {
                created_at
            },
            size_bytes: bytes.len() as u64,
            item_count,
            vault_count: doc.vaults.len(),
        })
    }

    pub fn snapshot_restore(&self, snapshot_id: &str) -> Result<ImportSummary, CoreError> {
        let safe_id = validate_local_snapshot_id(snapshot_id)?;
        let (app_data_dir, coord, vault_id_hex, km) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let local = unlocked.backend.local()?;
            (
                guard.local_app_data_dir.clone(),
                Arc::clone(&guard.local_coordinator),
                local.info.vault_id.clone(),
                local.km.clone(),
            )
        };
        let sdir = crate::local_vault::io::snapshot_dir(&app_data_dir, &vault_id_hex)?;
        let path = sdir.join(safe_id);
        let bytes = coord.read_coordinated(&path)?;
        let decoded = decode_ksl1_bytes(&bytes, LocalVaultAuth::TransformedKey(&km))?;
        let header = inspect_header_reader(bytes.as_slice())?;
        let doc = LocalVaultDocument::from_json_bytes(&decoded.body_json, Some(&header.vault_id_hex()))?;
        let atts = crate::local_vault::sync::to_schema_attachments(&decoded.attachments);
        let imported_items = doc.items.iter().filter(|i| i.deleted_at.is_none()).count();
        let imported_vaults = doc.vaults.len();

        self.save_and_refresh_after_mutation(move |local| {
            local.document = doc.clone();
            local.attachments = atts.clone();
            local.unknown_attachments = decoded.unknown_attachment_records.clone();
            Ok(())
        })?;

        Ok(ImportSummary {
            imported_vaults,
            imported_items,
            skipped_items: 0,
            warnings: Vec::new(),
        })
    }

    pub fn snapshot_delete(&self, snapshot_id: &str) -> Result<(), CoreError> {
        let safe_id = validate_local_snapshot_id(snapshot_id)?;
        let (app_data_dir, vault_id_hex) = {
            let guard = self.read_state()?;
            let local = guard
                .local_info
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("没有活跃的本地库".to_string()))?;
            (guard.local_app_data_dir.clone(), local.vault_id.clone())
        };
        let sdir = crate::local_vault::io::snapshot_dir(&app_data_dir, &vault_id_hex)?;
        let target = sdir.join(safe_id);
        if target.exists() {
            std::fs::remove_file(&target)
                .map_err(|e| CoreError::Storage(format!("删除本地快照失败: {e}")))?;
        }
        Ok(())
    }

    pub fn maybe_create_scheduled_snapshot(&self) {
        let (interval_days, _) = self.read_snapshot_settings();
        if interval_days == 0 {
            return;
        }
        let should_create = {
            let Ok(guard) = self.read_state() else {
                return;
            };
            if guard.mode != AccountMode::Local || guard.local_prefs.travel_mode {
                return;
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return;
            };
            let Ok(local) = unlocked.backend.local() else {
                return;
            };
            if local.document.items.iter().all(|i| i.deleted_at.is_some()) {
                return;
            }
            let Ok(paths) =
                list_local_snapshots(&guard.local_app_data_dir, &local.info.vault_id)
            else {
                return;
            };
            match paths.first() {
                None => true,
                Some(latest_path) => {
                    let name = latest_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let meta = std::fs::metadata(latest_path).ok();
                    let created_at = Self::snapshot_created_at(latest_path, name, meta.as_ref());
                    DateTime::parse_from_rfc3339(&created_at)
                        .map(|dt| {
                            Utc::now().signed_duration_since(dt.with_timezone(&Utc))
                                >= Duration::days(interval_days as i64)
                        })
                        .unwrap_or(true)
                }
            }
        };
        if should_create {
            let _ = self.snapshot_create();
        }
    }
}
