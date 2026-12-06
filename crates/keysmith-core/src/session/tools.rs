use std::path::PathBuf;

use crate::domain::{
    AccountMode, AccountProfileResponse, AppSettings, AppSettingsPatch, AttachmentDownloadResult,
    DebugLogStatus, ExportResult, GeneratorHistoryEntry, GeneratorOptions, GeneratorResult,
    ImportPreviewResult, ImportSummary, ItemAttachment, ItemDetail, LocalSnapshotInfo,
    LocalSyncResult, LocalVaultChangeCredentialsInput, LocalVaultCreateInput,
    LocalVaultHeaderInfo, LocalVaultOpenInput, LocalVaultProfile, OrganizationInfo,
    SendCreateFileInput, SendCreateTextInput, SendItem, SendUpdateInput, SessionState,
    SshIdentity, SshKeyPair, TotpCode, WatchtowerReport,
};
use crate::error::CoreError;
use crate::generator::{generate_masked_email, generate_secret};
use crate::local_vault::schema::LocalItemHistoryEntry;
use crate::ssh::{ssh_generate_ed25519, ssh_sign_ed25519, ssh_sign_openssh, SshSignatureOutput};
use crate::storage::{Storage, StoredAccount};
use crate::totp::{compute_totp, parse_totp_qr_image};
use crate::watchtower::check_hibp_breached_sha1_hashes;

use super::cloud_backend::load_app_settings;
use super::prompt_format::{
    resolve_import_inputs, resolve_raw_key_file_bytes, VaultExportOptions,
};
use super::AppCore;

impl AppCore {
    // --- TOTP / QR / Generator / History / SSH / Watchtower / Clipboard ---

    pub fn totp_compute(&self, secret_or_uri: &str) -> Result<TotpCode, CoreError> {
        compute_totp(secret_or_uri)
    }

    pub fn totp_parse_qr_image(&self, image_base64: &str) -> Result<String, CoreError> {
        parse_totp_qr_image(image_base64)
    }

    pub fn generator_generate(&self, options: GeneratorOptions) -> GeneratorResult {
        generate_secret(&options)
    }

    pub async fn generator_generate_masked_email(
        &self,
        domain_hint: Option<&str>,
    ) -> Result<String, CoreError> {
        let settings = self.app_settings_get()?;
        let alias = generate_masked_email(&settings.masked_email, domain_hint).await?;
        let _ = self.generator_history_record(&alias, "masked_email", 64, domain_hint);
        Ok(alias)
    }

    pub fn generator_history_list(&self) -> Result<Vec<GeneratorHistoryEntry>, CoreError> {
        if self.is_local_mode() {
            return self.local.generator_history_list();
        }
        self.cloud.generator_history_list()
    }

    pub fn generator_history_record(
        &self,
        value: &str,
        mode: &str,
        entropy_bits: u32,
        source: Option<&str>,
    ) -> Result<GeneratorHistoryEntry, CoreError> {
        if self.is_local_mode() {
            return self
                .local
                .generator_history_record(value, mode, entropy_bits, source);
        }
        self.cloud
            .generator_history_record(value, mode, entropy_bits, source)
    }

    pub fn generator_history_clear(&self) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.generator_history_clear();
        }
        self.cloud.generator_history_clear()
    }

    // --- Attachments ---

    pub async fn attachment_upload(
        &self,
        item_id: &str,
        file_name: &str,
        data_base64: &str,
    ) -> Result<ItemAttachment, CoreError> {
        if self.is_local_mode() {
            return self
                .local
                .attachment_upload(item_id, file_name, data_base64);
        }
        self.cloud
            .attachment_upload(item_id, file_name, data_base64)
            .await
    }

    pub async fn attachment_download(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<AttachmentDownloadResult, CoreError> {
        if self.is_local_mode() {
            return self.local.attachment_download(item_id, attachment_id);
        }
        self.cloud
            .attachment_download(item_id, attachment_id)
            .await
    }

    pub async fn attachment_delete(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.attachment_delete(item_id, attachment_id);
        }
        self.cloud.attachment_delete(item_id, attachment_id).await
    }

    // --- SSH Keys ---

    pub fn ssh_generate_ed25519(&self, comment: Option<&str>) -> Result<SshKeyPair, CoreError> {
        ssh_generate_ed25519(comment)
    }

    pub fn ssh_sign_ed25519(
        &self,
        private_key_openssh: &str,
        data: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        ssh_sign_ed25519(private_key_openssh, data)
    }

    pub fn ssh_sign_openssh(
        &self,
        private_key_openssh: &str,
        data: &[u8],
        flags: u32,
    ) -> Result<SshSignatureOutput, CoreError> {
        ssh_sign_openssh(private_key_openssh, data, flags)
    }

    pub fn ssh_list_identities(&self) -> Result<Vec<SshIdentity>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.working.list_ssh_identities())
    }

    // --- Favicon ---

    pub async fn favicon_fetch(&self, host: &str) -> Result<Option<String>, CoreError> {
        if self.is_local_mode() {
            return self.local.favicon_fetch(host).await;
        }
        self.cloud.favicon_fetch(host).await
    }

    // --- Importers & Exporters ---

    pub async fn vault_import(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        target_vault_id: Option<&str>,
    ) -> Result<ImportSummary, CoreError> {
        self.vault_import_with_passphrase(format, data, is_base64, target_vault_id, None)
            .await
    }

    pub async fn vault_import_with_passphrase(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        target_vault_id: Option<&str>,
        import_passphrase: Option<&str>,
    ) -> Result<ImportSummary, CoreError> {
        self.vault_import_with_options(
            format,
            data,
            is_base64,
            target_vault_id,
            import_passphrase,
            None,
            None,
            None,
            None,
        )
        .await
    }

    pub fn vault_import_preview(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        import_passphrase: Option<&str>,
        import_key_file_path: Option<&str>,
        import_key_file_bytes_base64: Option<&str>,
        source_file_path: Option<&str>,
    ) -> Result<ImportPreviewResult, CoreError> {
        let (eff_data, eff_is_base64, kf_bytes) = resolve_import_inputs(
            format,
            data,
            is_base64,
            import_key_file_path,
            import_key_file_bytes_base64,
            source_file_path,
        )?;
        let cloud_usk = self
            .read_state()
            .ok()
            .and_then(|guard| {
                guard
                    .unlocked
                    .as_ref()
                    .and_then(|u| u.backend.cloud().ok())
                    .map(|c| c.usk.clone())
            });
        let parsed = crate::importers::parse_import_payload_with_options(
            format,
            &eff_data,
            eff_is_base64,
            import_passphrase,
            kf_bytes.as_deref(),
            cloud_usk.as_ref(),
        )?;
        Ok(crate::importers::build_import_preview(&parsed))
    }

    pub async fn vault_import_with_options(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        target_vault_id: Option<&str>,
        import_passphrase: Option<&str>,
        import_key_file_path: Option<&str>,
        import_key_file_bytes_base64: Option<&str>,
        source_file_path: Option<&str>,
        selected_indices: Option<&[usize]>,
    ) -> Result<ImportSummary, CoreError> {
        let (eff_data, eff_is_base64, kf_bytes) = resolve_import_inputs(
            format,
            data,
            is_base64,
            import_key_file_path,
            import_key_file_bytes_base64,
            source_file_path,
        )?;
        if self.is_local_mode() {
            return self.local.vault_import_with_options(
                format,
                &eff_data,
                eff_is_base64,
                target_vault_id,
                import_passphrase,
                kf_bytes.as_deref(),
                selected_indices,
            );
        }
        self.cloud
            .vault_import_with_options(
                format,
                &eff_data,
                eff_is_base64,
                target_vault_id,
                import_passphrase,
                kf_bytes.as_deref(),
                selected_indices,
            )
            .await
    }

    pub fn vault_export_emergency_kit(&self) -> Result<ExportResult, CoreError> {
        if self.is_local_mode() {
            return self.local.export_emergency_kit();
        }
        self.cloud.vault_export_emergency_kit()
    }

    // --- Local Encrypted Snapshots ---

    pub fn snapshot_list(&self) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
        if self.is_local_mode() {
            return self.local.snapshot_list();
        }
        self.cloud.snapshot_list()
    }

    pub fn snapshot_create(&self) -> Result<LocalSnapshotInfo, CoreError> {
        if self.is_local_mode() {
            return self.local.snapshot_create();
        }
        self.cloud.snapshot_create()
    }

    pub async fn snapshot_restore(&self, snapshot_id: &str) -> Result<ImportSummary, CoreError> {
        if self.is_local_mode() {
            return self.local.snapshot_restore(snapshot_id);
        }
        self.cloud.snapshot_restore(snapshot_id).await
    }

    pub fn snapshot_delete(&self, snapshot_id: &str) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.snapshot_delete(snapshot_id);
        }
        self.cloud.snapshot_delete(snapshot_id)
    }

    pub fn maybe_create_scheduled_snapshot(&self) {
        if self.is_local_mode() {
            self.local.maybe_create_scheduled_snapshot();
            return;
        }
        self.cloud.maybe_create_scheduled_snapshot()
    }

    // --- Developer Secret Reference (`ks://...`) ---

    pub fn resolve_secret_reference(&self, reference: &str) -> Result<(ItemDetail, String), CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁 Keysmith".to_string()))?;
        unlocked.working.resolve_secret_reference(reference)
    }

    pub async fn vault_export(
        &self,
        format: &str,
        master_password: &str,
        export_passphrase: Option<&str>,
    ) -> Result<ExportResult, CoreError> {
        self.vault_export_with_options(
            format,
            master_password,
            export_passphrase,
            VaultExportOptions::default(),
        )
        .await
    }

    pub async fn vault_export_with_options(
        &self,
        format: &str,
        master_password: &str,
        export_passphrase: Option<&str>,
        options: VaultExportOptions,
    ) -> Result<ExportResult, CoreError> {
        let verify_kf_bytes = resolve_raw_key_file_bytes(
            options.verify_key_file_path.as_deref(),
            options.verify_key_file_bytes_base64.as_deref(),
            "身份验证密钥文件",
        )?;
        let export_kf_bytes = resolve_raw_key_file_bytes(
            options.export_key_file_path.as_deref(),
            options.export_key_file_bytes_base64.as_deref(),
            "导出密钥文件",
        )?;
        if self.is_local_mode() {
            return self
                .local
                .vault_export_with_options(
                    format,
                    master_password,
                    export_passphrase,
                    options.vault_ids,
                    verify_kf_bytes,
                    export_kf_bytes,
                )
                .await;
        }
        self.cloud
            .vault_export_with_options(
                format,
                master_password,
                export_passphrase,
                options.vault_ids,
                export_kf_bytes,
            )
            .await
    }

    // --- Watchtower / Clipboard ---

    pub async fn watchtower_scan(&self, check_hibp: bool) -> Result<WatchtowerReport, CoreError> {
        let items: Vec<ItemDetail> = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.working.items.values().cloned().collect()
        };

        if check_hibp {
            let breached = check_hibp_breached_sha1_hashes(&self.client, &items).await?;
            let now = chrono::Utc::now().to_rfc3339();
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                unlocked.working.hibp_breached = Some(breached);
                unlocked.working.hibp_checked_at = Some(now);
                return Ok(unlocked.working.watchtower_audit(&items));
            }
        }

        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.working.watchtower_audit(&items))
    }

    pub fn clipboard_copy_secret(
        &self,
        text: &str,
        label: &str,
        is_sensitive: bool,
    ) -> Result<(), CoreError> {
        let clear_after = {
            let guard = self.read_state()?;
            if guard.mode == AccountMode::Local {
                guard.local_prefs.clipboard_clear_seconds
            } else {
                guard
                    .account
                    .as_ref()
                    .map(|a| a.clipboard_clear_seconds)
                    .unwrap_or(30)
            }
        };
        self.clipboard
            .copy_secret(text, label, is_sensitive, clear_after)
    }

    pub fn clipboard_clear_now(&self) -> Result<(), CoreError> {
        self.clipboard.clear_now()
    }

    // --- Account Profile (Category C: Cloud-only) ---

    pub fn account_update_profile(
        &self,
        display_name: &str,
    ) -> Result<AccountProfileResponse, CoreError> {
        self.require_cloud()?;
        self.cloud.account_update_profile(display_name)
    }

    // --- Vaultwarden Sends (Category C: Cloud-only) ---

    pub async fn send_list(&self) -> Result<Vec<SendItem>, CoreError> {
        self.require_cloud()?;
        self.cloud.send_list().await
    }

    pub async fn send_create_text(&self, input: SendCreateTextInput) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        self.cloud.send_create_text(input).await
    }

    pub async fn send_create_file(&self, input: SendCreateFileInput) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        self.cloud.send_create_file(input).await
    }

    pub async fn send_update(&self, id: &str, input: SendUpdateInput) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        self.cloud.send_update(id, input).await
    }

    pub async fn send_remove_password(&self, id: &str) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        self.cloud.send_remove_password(id).await
    }

    pub async fn send_delete(&self, id: &str) -> Result<(), CoreError> {
        self.require_cloud()?;
        self.cloud.send_delete(id).await
    }

    // --- Organizations & Collections (Category C: Cloud-only) ---

    pub fn organization_list(&self) -> Result<Vec<OrganizationInfo>, CoreError> {
        self.require_cloud()?;
        self.cloud.organization_list()
    }

    pub async fn item_share_to_organization(
        &self,
        item_id: &str,
        organization_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<ItemDetail, CoreError> {
        self.require_cloud()?;
        self.cloud
            .item_share_to_organization(item_id, organization_id, collection_ids)
            .await
    }

    // --- App Settings & Storage Maintenance ---

    pub fn app_settings_get(&self) -> Result<AppSettings, CoreError> {
        load_app_settings(&self.storage, &self.state)
    }

    pub async fn push_equivalent_domains(&self, groups: Vec<Vec<String>>) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return Ok(());
        }
        self.cloud.push_equivalent_domains(groups).await
    }

    pub fn app_settings_update(&self, patch: AppSettingsPatch) -> Result<AppSettings, CoreError> {
        if let Some(lang) = patch.language {
            if matches!(
                lang.as_str(),
                "system" | "en" | "zh-CN" | "zh-TW" | "ja" | "ko" | "de" | "fr" | "es"
            ) {
                self.storage.set_app_setting("language", &lang)?;
            }
        }
        if let Some(theme) = patch.theme {
            if matches!(theme.as_str(), "system" | "light" | "dark") {
                self.storage.set_app_setting("theme", &theme)?;
            }
        }
        if let Some(shortcuts) = patch.custom_shortcuts {
            let json = serde_json::to_string(&shortcuts)
                .map_err(|e| CoreError::Internal(format!("序列化快捷键配置失败: {e}")))?;
            self.storage.set_app_setting("custom_shortcuts", &json)?;
        }
        if let Some(url) = patch.last_server_url {
            self.storage
                .set_app_setting("last_server_url", url.trim())?;
        }
        if let Some(mut me) = patch.masked_email {
            if !me.api_key.trim().is_empty() && !me.api_key.starts_with("2.") {
                if let Ok(guard) = self.read_state() {
                    if let Some(unlocked) = guard.unlocked.as_ref() {
                        if let Ok(cloud) = unlocked.backend.cloud() {
                            me.api_key = cloud.usk.encrypt_string(me.api_key.trim())?;
                        }
                    }
                }
            }
            let json = serde_json::to_string(&me)
                .map_err(|e| CoreError::Internal(format!("序列化随机邮箱配置失败: {e}")))?;
            self.storage.set_app_setting("masked_email", &json)?;
        }
        if let Some(groups) = patch.custom_equivalent_domains {
            let cleaned: Vec<Vec<String>> = groups
                .into_iter()
                .map(|g| {
                    g.into_iter()
                        .map(|d| crate::domain::normalize_host(&d))
                        .filter(|d| !d.is_empty())
                        .collect::<Vec<_>>()
                })
                .filter(|g| g.len() >= 2)
                .collect();
            let json = serde_json::to_string(&cleaned)
                .map_err(|e| CoreError::Internal(format!("序列化等价域名失败: {e}")))?;
            self.storage
                .set_app_setting("custom_equivalent_domains", &json)?;
        }
        if let Some(disabled) = patch.disabled_autofill_domains {
            let cleaned: Vec<String> = disabled
                .into_iter()
                .map(|d| crate::domain::normalize_host(&d))
                .filter(|d| !d.is_empty())
                .collect();
            let json = serde_json::to_string(&cleaned)
                .map_err(|e| CoreError::Internal(format!("序列化禁用站点列表失败: {e}")))?;
            self.storage
                .set_app_setting("disabled_autofill_domains", &json)?;
        }
        if let Some(v) = patch.auto_copy_totp_on_fill {
            self.storage
                .set_app_setting("auto_copy_totp_on_fill", if v { "true" } else { "false" })?;
        }
        if let Some(v) = patch.ssh_agent_enabled {
            self.storage
                .set_app_setting("ssh_agent_enabled", if v { "true" } else { "false" })?;
        }
        if let Some(policy) = patch.ssh_approval_policy {
            if matches!(policy.as_str(), "always" | "60s" | "until_lock") {
                self.storage.set_app_setting("ssh_approval_policy", &policy)?;
            }
        }
        if let Some(days) = patch.snapshot_interval_days {
            self.storage
                .set_app_setting("snapshot_interval_days", &days.to_string())?;
        }
        if let Some(keep) = patch.snapshot_keep_count {
            self.storage
                .set_app_setting("snapshot_keep_count", &keep.clamp(1, 50).to_string())?;
        }
        if let Some(mode) = patch.sync_mode {
            if matches!(mode.as_str(), "auto" | "manual") {
                self.storage.set_app_setting("sync_mode", &mode)?;
            }
        }
        if let Some(enabled) = patch.macos_login_keychain_fallback {
            self.storage.set_app_setting(
                "macos_login_keychain_fallback",
                if enabled { "true" } else { "false" },
            )?;
            self.biometric.set_legacy_keychain_fallback(enabled);
            if enabled {
                if let Ok(guard) = self.read_state() {
                    if let (Some(acc), Some(unlocked)) =
                        (guard.account.as_ref(), guard.unlocked.as_ref())
                    {
                        if let Ok(cloud) = unlocked.backend.cloud() {
                            if acc.biometric_enabled && self.biometric.is_available() {
                                let _ = self
                                    .biometric
                                    .save_unlock_key(&acc.id, &*cloud.usk.to_bytes());
                            }
                        }
                    }
                }
            } else {
                if let Ok(accounts) = self.storage.list_accounts() {
                    for acc in accounts {
                        let _ = self.biometric.delete_legacy_unlock_key(&acc.id);
                    }
                }
                let mut updated_acc: Option<StoredAccount> = None;
                {
                    let mut guard = self.write_state()?;
                    if let (Some(acc), Some(unlocked)) =
                        (guard.account.clone(), guard.unlocked.as_ref())
                    {
                        if let Ok(cloud) = unlocked.backend.cloud() {
                            if acc.biometric_enabled {
                                if !self.biometric.is_available()
                                    || self
                                        .biometric
                                        .save_unlock_key(&acc.id, &*cloud.usk.to_bytes())
                                        .is_err()
                                {
                                    let mut disabled = acc;
                                    disabled.biometric_enabled = false;
                                    updated_acc = Some(disabled.clone());
                                    guard.account = Some(disabled);
                                }
                            }
                        }
                    }
                }
                if let Some(acc) = updated_acc {
                    self.storage.upsert_account(&acc)?;
                }
            }
        }
        if let Some(enabled) = patch.debug_logging {
            self.storage.set_app_setting(
                "debug_logging",
                if enabled { "true" } else { "false" },
            )?;
            if let Some(dir) = self.storage.db_dir() {
                let logs_dir = dir.join("logs");
                if !enabled && crate::debug_log::is_enabled() {
                    crate::debug_log::write_line_to_dir(
                        &logs_dir,
                        "core",
                        "debug logging disabled via settings",
                        crate::debug_log::MAX_LOG_FILE_BYTES,
                    );
                }
                crate::debug_log::configure(logs_dir.clone(), enabled);
                if enabled {
                    crate::debug_log::write_line_to_dir(
                        &logs_dir,
                        "core",
                        "debug logging enabled via settings",
                        crate::debug_log::MAX_LOG_FILE_BYTES,
                    );
                }
            } else {
                crate::debug_log::set_enabled(enabled);
            }
        }
        self.app_settings_get()
    }

    pub fn debug_log_dir(&self) -> Result<PathBuf, CoreError> {
        if let Some(dir) = self.storage.db_dir() {
            return Ok(dir.join("logs"));
        }
        let default_db = Storage::default_db_path()?;
        let base = default_db
            .parent()
            .ok_or_else(|| CoreError::Storage("无法解析调试日志目录".to_string()))?;
        Ok(base.join("logs"))
    }

    pub fn debug_log_status(&self) -> Result<DebugLogStatus, CoreError> {
        let dir = self.debug_log_dir()?;
        let setting_enabled = self
            .app_settings_get()
            .map(|s| s.debug_logging)
            .unwrap_or(false);
        Ok(crate::debug_log::inspect_status(&dir, setting_enabled))
    }

    pub fn debug_log_read_tail(&self, max_bytes: Option<usize>) -> Result<String, CoreError> {
        let dir = self.debug_log_dir()?;
        let clamped = max_bytes.unwrap_or(64 * 1024).clamp(1024, 512 * 1024);
        crate::debug_log::read_tail(&dir, clamped)
    }

    pub fn debug_log_clear(&self) -> Result<DebugLogStatus, CoreError> {
        let dir = self.debug_log_dir()?;
        crate::debug_log::clear_logs(&dir)?;
        self.debug_log_status()
    }

    pub fn checkpoint_storage(&self) -> Result<(), CoreError> {
        self.storage.wal_checkpoint()
    }

    // --- Local Vault (§9.2) ---

    pub fn local_vault_inspect_header(
        &self,
        path: &str,
    ) -> Result<LocalVaultHeaderInfo, CoreError> {
        self.local.inspect_header(path)
    }

    pub async fn local_vault_create(
        &self,
        input: LocalVaultCreateInput,
    ) -> Result<SessionState, CoreError> {
        self.local.create(input).await
    }

    pub async fn local_vault_open(
        &self,
        input: LocalVaultOpenInput,
    ) -> Result<SessionState, CoreError> {
        self.local.open(input).await
    }

    pub async fn local_vault_unlock_biometric(
        &self,
        vault_id: Option<&str>,
        custom_reason: Option<&str>,
    ) -> Result<SessionState, CoreError> {
        self.local.unlock_biometric(vault_id, custom_reason).await
    }

    pub async fn local_vault_change_credentials(
        &self,
        input: LocalVaultChangeCredentialsInput,
    ) -> Result<SessionState, CoreError> {
        self.local.change_credentials(input).await
    }

    pub async fn local_vault_sync_now(
        &self,
        remote_password: Option<String>,
        remote_key_file_path: Option<String>,
        remote_key_file_bytes_base64: Option<String>,
    ) -> Result<LocalSyncResult, CoreError> {
        self.local
            .sync_now(
                remote_password,
                remote_key_file_path,
                remote_key_file_bytes_base64,
            )
            .await
    }

    pub async fn local_vault_merge_conflict_copies(
        &self,
        paths: Vec<String>,
        conflict_password: Option<String>,
        conflict_key_file_path: Option<String>,
        conflict_key_file_bytes_base64: Option<String>,
    ) -> Result<LocalSyncResult, CoreError> {
        self.local
            .merge_conflict_copies(
                paths,
                conflict_password,
                conflict_key_file_path,
                conflict_key_file_bytes_base64,
            )
            .await
    }

    pub async fn local_vault_set_target(&self, path: &str) -> Result<SessionState, CoreError> {
        self.local.set_target(path).await
    }

    pub async fn local_vault_apply_journal(&self) -> Result<LocalSyncResult, CoreError> {
        self.local.apply_journal().await
    }

    pub fn local_vault_list_profiles(&self) -> Result<Vec<LocalVaultProfile>, CoreError> {
        self.local.list_profiles()
    }

    pub fn local_vault_switch(&self, vault_id: &str) -> Result<SessionState, CoreError> {
        self.local.switch_profile(vault_id)
    }

    pub fn local_vault_remove_profile(&self, vault_id: &str) -> Result<(), CoreError> {
        self.local.remove_profile(vault_id)
    }

    pub fn local_vault_export_emergency_kit(&self) -> Result<ExportResult, CoreError> {
        self.local.export_emergency_kit()
    }

    pub fn local_vault_get_item_history(
        &self,
        item_id: &str,
    ) -> Result<Vec<LocalItemHistoryEntry>, CoreError> {
        self.local.get_item_history(item_id)
    }

    pub fn local_vault_list_conflict_copies(&self) -> Result<Vec<String>, CoreError> {
        self.local.list_conflict_copies()
    }
}
