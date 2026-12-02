use super::*;

impl CloudBackend {
    // --- Auth & Server ---

    pub async fn auth_check_server_with_policy(
        &self,
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<ServerCheckResult, CoreError> {
        let (version, disable_user_registration) = self
            .client
            .check_server_with_policy(server_url, allow_insecure_http)
            .await?;
        Ok(ServerCheckResult {
            ok: true,
            version,
            disable_user_registration,
        })
    }

    pub async fn auth_prelogin_with_policy(
        &self,
        server_url: &str,
        email: &str,
        allow_insecure_http: bool,
    ) -> Result<KdfConfig, CoreError> {
        if email.trim().is_empty() {
            return Err(CoreError::Validation("请输入邮箱地址".to_string()));
        }
        let cfg = self
            .client
            .prelogin_with_policy(server_url, email, allow_insecure_http)
            .await?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub async fn auth_login_with_policy(
        &self,
        server_url: &str,
        email: &str,
        master_password: &str,
        two_factor_code: Option<&str>,
        allow_insecure_http: bool,
    ) -> Result<SessionState, CoreError> {
        self.auth_login_full(
            server_url,
            email,
            master_password,
            two_factor_code,
            None,
            false,
            allow_insecure_http,
        )
        .await
    }

    pub async fn auth_login_full(
        &self,
        server_url: &str,
        email: &str,
        master_password: &str,
        two_factor_code: Option<&str>,
        two_factor_provider: Option<u8>,
        two_factor_remember: bool,
        allow_insecure_http: bool,
    ) -> Result<SessionState, CoreError> {
        let normalized_email = normalize_email(email);
        if normalized_email.is_empty() || master_password.is_empty() {
            return Err(CoreError::Validation("请输入邮箱与主密码".to_string()));
        }
        let clean_url =
            VaultwardenClient::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let device_id = self.storage.get_or_create_device_identifier()?;

        let kdf = self
            .client
            .prelogin_with_policy(&clean_url, &normalized_email, allow_insecure_http)
            .await?;
        kdf.validate()?;

        let pw_owned = master_password.to_string();
        let email_owned = normalized_email.clone();
        let (mph, smk) = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            let mph = derive_master_password_hash(&mk, &pw_owned);
            let smk = stretch_master_key(&mk)?;
            Ok::<_, CoreError>((mph, smk))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("KDF 后台任务失败: {e}")))??;

        let trimmed_code = two_factor_code.map(str::trim).filter(|s| !s.is_empty());
        let (submission, used_remembered_token) = if let Some(code) = trimmed_code {
            (
                Some(TwoFactorSubmission {
                    provider: two_factor_provider.unwrap_or(two_factor_provider::AUTHENTICATOR),
                    token: code.to_string(),
                    remember: two_factor_remember,
                }),
                false,
            )
        } else if let Some(saved_tok) = self
            .storage
            .get_two_factor_token(&clean_url, &normalized_email)?
        {
            (
                Some(TwoFactorSubmission {
                    provider: two_factor_provider::REMEMBER,
                    token: saved_tok,
                    remember: false,
                }),
                true,
            )
        } else {
            (None, false)
        };

        let token = match self
            .client
            .login_password_with_policy(
                &clean_url,
                &normalized_email,
                &mph,
                &device_id,
                submission.as_ref(),
                allow_insecure_http,
            )
            .await
        {
            Ok(t) => t,
            Err(err) => {
                if used_remembered_token
                    && matches!(err, CoreError::Auth { two_factor_required: true, .. })
                {
                    let _ = self
                        .storage
                        .delete_two_factor_token(&clean_url, &normalized_email);
                }
                return Err(err);
            }
        };

        if let Some(ref tf_tok) = token.two_factor_token {
            let trimmed_tf = tf_tok.trim();
            if !trimmed_tf.is_empty() {
                let _ = self.storage.upsert_two_factor_token(
                    &clean_url,
                    &normalized_email,
                    trimmed_tf,
                );
            }
        }

        if allow_insecure_http && clean_url.starts_with("http://") {
            self.client.allow_insecure_origin(&clean_url);
        }

        let sync_resp = self.client.sync(&clean_url, &token.access_token).await?;

        let protected_key = token
            .resolved_protected_key()
            .or_else(|| sync_resp.profile.key.clone())
            .ok_or_else(|| CoreError::Crypto("服务端未返回受保护的对称密钥".to_string()))?;

        let now = Utc::now().to_rfc3339();
        let display_name = sync_resp
            .profile
            .name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                normalized_email
                    .split('@')
                    .next()
                    .unwrap_or("Keysmith User")
                    .to_string()
            });

        let mut account = StoredAccount::default_prefs(
            sync_resp.profile.id.clone(),
            clean_url,
            normalized_email,
            display_name,
            kdf.kdf,
            kdf.kdf_iterations,
            kdf.kdf_memory,
            kdf.kdf_parallelism,
            protected_key.clone(),
            device_id,
        );
        account.encrypted_private_key =
            token.private_key.or_else(|| sync_resp.profile.private_key.clone());
        account.last_sync_at = Some(now.clone());
        // Require explicit opt-in inside Settings before enabling biometric unlock
        account.biometric_enabled = false;
        account.last_master_password_unlock_at = Some(now.clone());

        let plain_access = token.access_token;
        let plain_refresh = token.refresh_token;
        let storage = self.storage.clone();
        let mut account_clone = account.clone();
        let plain_access_for_rev = plain_access.clone();
        let folders = sync_resp.folders;
        let collections = sync_resp.collections;
        let ciphers = sync_resp.ciphers;
        let sends = sync_resp.sends;
        let synced_domains = sync_resp.domains;
        let orgs: Vec<OrganizationDto> = if !sync_resp.organizations.is_empty() {
            sync_resp.organizations
        } else {
            sync_resp.profile.organizations
        };

        let (account_persisted, unlocked) = tokio::task::spawn_blocking(move || {
            let usk = unprotect_user_symmetric_key(&protected_key, &smk)?;
            // Encrypt session tokens BEFORE writing anything to SQLite
            account_clone.access_token =
                encrypt_session_token_opt(&usk, Some(&plain_access))?;
            account_clone.refresh_token =
                encrypt_session_token_opt(&usk, plain_refresh.as_deref())?;
            storage.clear_account_data(&account_clone.id, true)?;
            storage.upsert_account(&account_clone)?;
            storage.replace_synced_organizations(&account_clone.id, &orgs)?;
            storage.replace_synced_vaults_clean(&account_clone.id, &folders, &collections)?;
            storage.replace_synced_ciphers_clean(&account_clone.id, &ciphers)?;
            storage.replace_synced_sends(&account_clone.id, &sends)?;
            Self::persist_synced_domains(&storage, &account_clone.id, synced_domains.as_ref())?;
            let unlocked = Self::load_unlocked_from_storage_sync(
                &storage,
                &account_clone.id,
                &account_clone.server_url,
                usk,
            )?;
            Ok::<_, CoreError>((account_clone, unlocked))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("登录后解密同步失败: {e}")))??;

        account = account_persisted;
        if allow_insecure_http && account.server_url.starts_with("http://") {
            let _ = self
                .storage
                .set_app_setting(&format!("allow_insecure_http:{}", account.id), "true");
        } else {
            let _ = self
                .storage
                .delete_app_setting(&format!("allow_insecure_http:{}", account.id));
        }
        let _ = self
            .storage
            .set_app_setting("last_server_url", &account.server_url);
        let _ = self.storage.set_app_setting("last_active_mode", "cloud");

        let initial_rev = self
            .client
            .get_revision_date(&account.server_url, &plain_access_for_rev)
            .await
            .ok();
        let stored_rev = self.persist_server_revision(&account.id, initial_rev);

        let mut guard = self.write_state()?;
        guard.mode = AccountMode::Cloud;
        guard.local_info = None;
        guard.local_prefs = LocalSessionPrefs::default();
        guard.account = Some(account);
        guard.unlocked = Some(unlocked);
        guard.last_activity = Instant::now();
        guard.last_server_revision = stored_rev;
        guard.sync_status = SyncStatus {
            state: SyncStateKind::Idle,
            pending_count: 0,
            last_sync_at: now,
            message: None,
            signalr_connected: false,
        };
        guard.refresh_pin_status(&self.storage);
        Ok(build_session_state(&guard, self.biometric.is_available()))
    }

    pub async fn auth_register_with_policy(
        &self,
        server_url: &str,
        email: &str,
        name: &str,
        master_password: &str,
        kdf_config: Option<KdfConfig>,
        allow_insecure_http: bool,
    ) -> Result<SessionState, CoreError> {
        let normalized_email = normalize_email(email);
        if normalized_email.is_empty()
            || master_password.chars().count() < 12
            || !has_sufficient_master_password_complexity(master_password)
        {
            return Err(CoreError::Validation(
                "请填写有效邮箱与至少 12 位主密码（需包含大小写字母/数字/符号中的至少两类）"
                    .to_string(),
            ));
        }
        let clean_url =
            VaultwardenClient::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let kdf = kdf_config.unwrap_or_default();
        kdf.validate_for_registration()?;

        let display_name = if name.trim().is_empty() {
            normalized_email
                .split('@')
                .next()
                .unwrap_or("Keysmith User")
                .to_string()
        } else {
            name.trim().to_string()
        };

        let pw_owned = master_password.to_string();
        let email_owned = normalized_email.clone();
        let name_owned = display_name.clone();

        let req = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            let mph = derive_master_password_hash(&mk, &pw_owned);
            let smk = stretch_master_key(&mk)?;
            let usk = UserSymmetricKey::generate();
            let protected_key = protect_user_symmetric_key(&usk, &smk)?;
            let (public_key, encrypted_private_key) = generate_rsa_keypair(&usk)?;

            Ok::<_, CoreError>(RegisterRequest {
                email: email_owned,
                name: name_owned,
                master_password_hash: mph,
                master_password_hint: None,
                user_symmetric_key: protected_key.clone(),
                key: protected_key,
                keys: RegisterKeysRequest {
                    public_key,
                    encrypted_private_key,
                },
                kdf: kdf.kdf,
                kdf_iterations: kdf.kdf_iterations,
                kdf_memory: kdf.kdf_memory,
                kdf_parallelism: kdf.kdf_parallelism,
                token: None,
            })
        })
        .await
        .map_err(|e| CoreError::Internal(format!("注册密钥生成失败: {e}")))??;

        self.client
            .register_with_policy(&clean_url, req, allow_insecure_http)
            .await?;

        self.auth_login_with_policy(
            &clean_url,
            &normalized_email,
            master_password,
            None,
            allow_insecure_http,
        )
        .await
    }

    pub async fn auth_send_email_two_factor(
        &self,
        server_url: &str,
        email: &str,
        master_password: &str,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let normalized_email = normalize_email(email);
        if normalized_email.is_empty() || master_password.is_empty() {
            return Err(CoreError::Validation("请输入邮箱与主密码".to_string()));
        }
        let clean_url =
            VaultwardenClient::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let device_id = self.storage.get_or_create_device_identifier()?;
        let kdf = self
            .client
            .prelogin_with_policy(&clean_url, &normalized_email, allow_insecure_http)
            .await?;
        kdf.validate()?;

        let pw_owned = master_password.to_string();
        let email_owned = normalized_email.clone();
        let mph = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            Ok::<_, CoreError>(derive_master_password_hash(&mk, &pw_owned))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("KDF 后台任务失败: {e}")))??;

        self.client
            .send_email_two_factor_login(
                &clean_url,
                &normalized_email,
                &mph,
                &device_id,
                allow_insecure_http,
            )
            .await
    }

    pub async fn auth_recover_two_factor(
        &self,
        server_url: &str,
        email: &str,
        master_password: &str,
        recovery_code: &str,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let normalized_email = normalize_email(email);
        if normalized_email.is_empty() || master_password.is_empty() {
            return Err(CoreError::Validation("请输入邮箱与主密码".to_string()));
        }
        if recovery_code.trim().is_empty() {
            return Err(CoreError::Validation("请输入双重验证恢复码".to_string()));
        }
        let clean_url =
            VaultwardenClient::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let kdf = self
            .client
            .prelogin_with_policy(&clean_url, &normalized_email, allow_insecure_http)
            .await?;
        kdf.validate()?;

        let pw_owned = master_password.to_string();
        let email_owned = normalized_email.clone();
        let mph = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            Ok::<_, CoreError>(derive_master_password_hash(&mk, &pw_owned))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("KDF 后台任务失败: {e}")))??;

        self.client
            .recover_two_factor(
                &clean_url,
                &normalized_email,
                &mph,
                recovery_code,
                allow_insecure_http,
            )
            .await?;
        let _ = self
            .storage
            .delete_two_factor_token(&clean_url, &normalized_email);
        Ok(())
    }

    pub fn auth_two_factor_device_status(&self) -> Result<bool, CoreError> {
        let guard = self.read_state()?;
        if guard.mode != AccountMode::Cloud {
            return Ok(false);
        }
        let Some(acc) = guard.account.as_ref() else {
            return Ok(false);
        };
        self.storage
            .has_two_factor_token(&acc.server_url, &acc.email)
    }

    pub fn auth_forget_two_factor_device(&self) -> Result<(), CoreError> {
        let (server_url, email) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录云端账户".to_string()))?;
            (acc.server_url.clone(), acc.email.clone())
        };
        self.storage.delete_two_factor_token(&server_url, &email)
    }

    fn purge_cloud_account_storage(
        &self,
        id: &str,
        server_url: &str,
        email: &str,
        clear_local_cache: bool,
    ) -> Result<(), CoreError> {
        let _ = self.biometric.delete_unlock_key(id);
        let _ = self
            .storage
            .delete_app_setting(&format!("server_revision:{id}"));
        let _ = self
            .storage
            .delete_app_setting(&format!("allow_insecure_http:{id}"));
        let _ = self
            .storage
            .delete_app_setting(&format!("server_equivalent_domains:{id}"));
        let _ = self
            .storage
            .delete_app_setting(&format!("server_global_equivalent_domains:{id}"));
        if clear_local_cache {
            let _ = self.storage.delete_two_factor_token(server_url, email);
        }
        self.storage.clear_account_data(id, clear_local_cache)?;
        if let Ok(mut guard) = self.write_state() {
            guard.ephemeral_pins.remove(&format!("cloud:{id}"));
            guard.refresh_pin_status(&self.storage);
        }
        Ok(())
    }

    fn activate_next_cloud_account_or_clear_mode(&self) -> Result<(), CoreError> {
        // If another account remains saved locally, switch to it in Locked state
        if let Some(next_acc) = self.storage.load_primary_account()? {
            let next_active = self.storage.set_active_account(&next_acc.id)?;
            let _ = self.storage.set_app_setting("last_active_mode", "cloud");
            self.sync_insecure_origin_policy(&next_active.id, &next_active.server_url);
            let pending = self.storage.count_pending_dirty(&next_active.id)?;
            let next_rev = self
                .storage
                .get_all_app_settings()
                .ok()
                .and_then(|m| m.get(&format!("server_revision:{}", next_active.id)).cloned())
                .filter(|s| !s.trim().is_empty());
            let mut guard = self.write_state()?;
            guard.sync_status.last_sync_at = next_active.last_sync_at.clone().unwrap_or_default();
            guard.sync_status.pending_count = pending;
            guard.last_server_revision = next_rev;
            guard.account = Some(next_active);
            guard.refresh_pin_status(&self.storage);
        } else {
            let _ = self.storage.delete_app_setting("last_active_mode");
        }
        Ok(())
    }

    pub async fn auth_logout(&self, clear_local_cache: bool) -> Result<(), CoreError> {
        self.require_cloud()?;
        let account_info = {
            let mut guard = self.write_state()?;
            guard.require_cloud()?;
            let info = guard
                .account
                .as_ref()
                .map(|a| (a.id.clone(), a.server_url.clone(), a.email.clone()));
            guard.unlocked = None;
            guard.account = None;
            guard.local_info = None;
            guard.mode = AccountMode::Cloud;
            guard.last_server_revision = None;
            guard.sync_status = SyncStatus {
                state: SyncStateKind::Idle,
                pending_count: 0,
                last_sync_at: String::new(),
                message: None,
                signalr_connected: false,
            };
            info
        };

        if let Some((id, server_url, email)) = account_info {
            self.purge_cloud_account_storage(&id, &server_url, &email, clear_local_cache)?;
        }

        self.activate_next_cloud_account_or_clear_mode()?;
        Ok(())
    }

    // --- Multi-account ---

    pub fn account_list(&self) -> Result<Vec<AccountSummary>, CoreError> {
        let accounts = self.storage.list_accounts()?;
        Ok(accounts
            .into_iter()
            .map(|a| AccountSummary {
                id: a.id,
                mode: AccountMode::Cloud,
                email: a.email.clone(),
                display_name: if a.display_name.is_empty() {
                    a.email
                        .split('@')
                        .next()
                        .unwrap_or("Keysmith User")
                        .to_string()
                } else {
                    a.display_name
                },
                server_url: a.server_url,
                is_active: a.is_active,
                kdf_type: KdfConfig {
                    kdf: a.kdf_type,
                    kdf_iterations: a.kdf_iterations,
                    kdf_memory: a.kdf_memory,
                    kdf_parallelism: a.kdf_parallelism,
                }
                .label()
                .to_string(),
                last_sync_at: a.last_sync_at.unwrap_or_default(),
            })
            .collect())
    }

    pub fn account_switch(&self, account_id: &str) -> Result<SessionState, CoreError> {
        let target = self.storage.set_active_account(account_id)?;
        let _ = self.storage.set_app_setting("last_active_mode", "cloud");
        self.sync_insecure_origin_policy(&target.id, &target.server_url);
        let pending = self.storage.count_pending_dirty(&target.id)?;
        let next_rev = self
            .storage
            .get_all_app_settings()
            .ok()
            .and_then(|m| m.get(&format!("server_revision:{}", target.id)).cloned())
            .filter(|s| !s.trim().is_empty());
        let mut guard = self.write_state()?;
        // Lock & zeroize current account's unlocked memory
        guard.unlocked = None;
        guard.mode = AccountMode::Cloud;
        guard.local_info = None;
        guard.local_prefs = LocalSessionPrefs::default();
        guard.account = Some(target.clone());
        guard.last_activity = Instant::now();
        guard.last_server_revision = next_rev;
        guard.sync_status = SyncStatus {
            state: SyncStateKind::Idle,
            pending_count: pending,
            last_sync_at: target.last_sync_at.unwrap_or_default(),
            message: None,
            signalr_connected: false,
        };
        guard.refresh_pin_status(&self.storage);
        Ok(build_session_state(&guard, self.biometric.is_available()))
    }

    pub fn account_remove(
        &self,
        account_id: &str,
        clear_local_cache: bool,
    ) -> Result<SessionState, CoreError> {
        let trimmed = account_id.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("accountId 不能为空".to_string()));
        }
        let target = self
            .storage
            .load_account_by_id(trimmed)?
            .ok_or_else(|| CoreError::NotFound("目标账户不存在".to_string()))?;

        let is_active_cloud = {
            let mut guard = self.write_state()?;
            let active = guard.mode == AccountMode::Cloud
                && guard.account.as_ref().map(|a| a.id.as_str()) == Some(target.id.as_str());
            if active {
                guard.unlocked = None;
                guard.account = None;
                guard.local_info = None;
                guard.mode = AccountMode::Cloud;
                guard.last_server_revision = None;
                guard.sync_status = SyncStatus {
                    state: SyncStateKind::Idle,
                    pending_count: 0,
                    last_sync_at: String::new(),
                    message: None,
                    signalr_connected: false,
                };
            }
            active
        };

        self.purge_cloud_account_storage(
            &target.id,
            &target.server_url,
            &target.email,
            clear_local_cache,
        )?;

        if is_active_cloud {
            self.activate_next_cloud_account_or_clear_mode()?;
        }

        let guard = self.read_state()?;
        if guard.mode == AccountMode::Local {
            Ok(crate::session::local_backend::build_local_session_state(
                &guard,
                self.biometric.is_available(),
            ))
        } else {
            Ok(build_session_state(&guard, self.biometric.is_available()))
        }
    }

    // --- Session & Lock State Machine ---

    pub fn session_update_preferences(
        &self,
        patch: SessionPreferencesPatch,
    ) -> Result<SessionState, CoreError> {
        let mut guard = self.write_state()?;
        guard.require_cloud()?;
        let mut account = guard
            .account
            .clone()
            .ok_or_else(|| CoreError::InvalidState("请先登录账户".to_string()))?;

        if let Some(bio) = patch.biometric_enabled {
            if bio {
                if !self.biometric.is_available() {
                    return Err(CoreError::Biometric(
                        "当前设备不支持系统生物识别解锁".to_string(),
                    ));
                }
                let unlocked = guard.unlocked.as_ref().ok_or_else(|| {
                    CoreError::InvalidState("开启生物识别解锁前请先使用主密码解锁".to_string())
                })?;
                let cloud = unlocked.backend.cloud()?;
                let lang = self
                    .storage
                    .get_all_app_settings()
                    .ok()
                    .and_then(|m| m.get("language").cloned())
                    .unwrap_or_else(|| "en".to_string());
                let reason = localized_biometric_reason(&lang, "unlock");
                self.biometric.verify_user(reason)?;
                self.biometric
                    .save_unlock_key(&account.id, &*cloud.usk.to_bytes())?;
                account.biometric_enabled = true;
            } else {
                account.biometric_enabled = false;
                let _ = self.biometric.delete_unlock_key(&account.id);
            }
        }
        if let Some(mins) = patch.auto_lock_minutes {
            account.auto_lock_minutes = mins;
        }
        if let Some(secs) = patch.clipboard_clear_seconds {
            account.clipboard_clear_seconds = secs;
        }
        if let Some(v) = patch.close_to_tray {
            account.close_to_tray = v;
        }
        if let Some(v) = patch.lock_on_sleep {
            account.lock_on_sleep = v;
        }
        if let Some(v) = patch.screen_capture_protected {
            account.screen_capture_protected = v;
        }
        if let Some(v) = patch.vibrancy_enabled {
            account.vibrancy_enabled = v;
        }
        if let Some(v) = patch.favicon_enabled {
            account.favicon_enabled = v;
        }
        if let Some(shortcut) = patch.quick_access_shortcut {
            if !shortcut.trim().is_empty() {
                account.quick_access_shortcut = shortcut.trim().to_string();
            }
        }
        if let Some(days) = patch.biometric_max_days {
            account.biometric_max_days = days;
        }
        if let Some(v) = patch.launch_at_login {
            account.launch_at_login = v;
        }
        if let Some(days) = patch.trash_auto_purge_days {
            account.trash_auto_purge_days = days;
        }
        if let Some(v) = patch.ssh_biometric_confirm {
            account.ssh_biometric_confirm = v;
        }

        let prev_travel = account.travel_mode;
        if let Some(next_travel) = patch.travel_mode {
            if next_travel != prev_travel {
                let unlocked = guard.unlocked.as_mut().ok_or_else(|| {
                    CoreError::InvalidState("切换旅行模式前请先解锁保险库".to_string())
                })?;
                let stash_key = format!("travel_stash:{}", account.id);
                if next_travel {
                    // Entering Travel Mode: stash non-safe vaults & ciphers encrypted locally, then purge from SQLite & memory
                    let safe_ids: HashSet<String> = unlocked
                        .working
                        .vaults
                        .iter()
                        .filter(|v| v.travel_safe)
                        .map(|v| v.id.clone())
                        .collect();
                    let all_vaults = self.storage.list_vaults(&account.id)?;
                    let all_ciphers = self.storage.list_ciphers(&account.id)?;
                    let mut stash = TravelStashBundle::default();

                    for sv in all_vaults {
                        if !safe_ids.contains(&sv.id) {
                            self.storage.delete_vault_row(&sv.id)?;
                            stash.vaults.push(TravelStashVault {
                                id: sv.id,
                                account_id: sv.account_id,
                                name_enc: sv.name_enc,
                                revision_date: sv.revision_date,
                                dirty_op: sv.dirty_op,
                                is_organization: sv.is_organization,
                                organization_id: sv.organization_id,
                            });
                        }
                    }

                    for sc in all_ciphers {
                        let vid = unlocked
                            .working
                            .items
                            .get(&sc.id)
                            .map(|it| it.vault_id.as_str())
                            .or(sc.folder_id.as_deref())
                            .unwrap_or(DEFAULT_PERSONAL_VAULT_ID);
                        if !safe_ids.contains(vid) {
                            self.storage.delete_cipher_row(&sc.id)?;
                            stash.ciphers.push(TravelStashCipher {
                                raw_json: sc.raw_json,
                                dirty_op: sc.dirty_op,
                            });
                        }
                    }

                    let stash_json = serde_json::to_string(&stash)
                        .map_err(|e| CoreError::Internal(format!("序列化旅行暂存数据失败: {e}")))?;
                    let stash_enc = unlocked.backend.cloud()?.usk.encrypt_string(&stash_json)?;
                    self.storage.set_app_setting(&stash_key, &stash_enc)?;

                    unlocked.working.vaults.retain(|v| v.travel_safe);
                    unlocked
                        .working
                        .items
                        .retain(|_, it| safe_ids.contains(&it.vault_id));
                    let remaining_ids: HashSet<String> =
                        unlocked.working.items.keys().cloned().collect();
                    unlocked
                        .backend
                        .cloud_mut()?
                        .ciphers
                        .retain(|id, _| remaining_ids.contains(id));
                    unlocked.working.recompute_vault_counts();
                } else {
                    // Leaving Travel Mode: restore encrypted stash back into SQLite and reload unlocked memory
                    let usk = unlocked.backend.cloud()?.usk.clone();
                    account.travel_mode = false;
                    self.storage.upsert_account(&account)?;
                    let raw_settings = self.storage.get_all_app_settings().unwrap_or_default();
                    if let Some(stash_enc) = raw_settings.get(&stash_key) {
                        if let Ok(dec) = usk.decrypt_string_authenticated(stash_enc) {
                            if let Ok(stash) = serde_json::from_str::<TravelStashBundle>(&dec) {
                                for sv in stash.vaults {
                                    let _ = self.storage.upsert_vault(&StoredVault {
                                        id: sv.id,
                                        account_id: sv.account_id,
                                        name_enc: sv.name_enc,
                                        revision_date: sv.revision_date,
                                        dirty_op: sv.dirty_op,
                                        is_organization: sv.is_organization,
                                        organization_id: sv.organization_id,
                                    });
                                }
                                for sc in stash.ciphers {
                                    if let Ok(dto) = serde_json::from_str::<CipherDto>(&sc.raw_json)
                                    {
                                        let _ = self.storage.upsert_cipher(
                                            &account.id,
                                            &dto,
                                            sc.dirty_op.as_deref(),
                                        );
                                    }
                                }
                            }
                        }
                        let _ = self.storage.delete_app_setting(&stash_key);
                    }
                    let reloaded = Self::load_unlocked_from_storage_sync(
                        &self.storage,
                        &account.id,
                        &account.server_url,
                        usk,
                    )?;
                    *unlocked = reloaded;
                }
                account.travel_mode = next_travel;
            }
        }

        self.storage.upsert_account(&account)?;
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        guard.account = Some(account);
        guard.last_activity = Instant::now();
        Ok(build_session_state(&guard, self.biometric.is_available()))
    }

    pub async fn session_unlock_password(
        &self,
        master_password: &str,
    ) -> Result<SessionState, CoreError> {
        self.require_cloud()?;
        if master_password.is_empty() {
            return Err(CoreError::Validation("请输入主密码".to_string()));
        }

        let mut account = {
            let guard = self.read_state()?;
            guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("本地无已保存账户，请先登录".to_string()))?
        };

        let kdf = KdfConfig {
            kdf: account.kdf_type,
            kdf_iterations: account.kdf_iterations,
            kdf_memory: account.kdf_memory,
            kdf_parallelism: account.kdf_parallelism,
        };
        let pw_owned = master_password.to_string();
        let email_owned = account.email.clone();
        let protected_key = account.protected_symmetric_key.clone();
        let account_id = account.id.clone();
        let server_url = account.server_url.clone();
        let storage = self.storage.clone();

        let (usk, unlocked) = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            let smk = stretch_master_key(&mk)?;
            let usk = unprotect_user_symmetric_key(&protected_key, &smk)
                .map_err(|_| CoreError::auth("主密码校验失败，请重试"))?;
            let unlocked = Self::load_unlocked_from_storage_sync(
                &storage,
                &account_id,
                &server_url,
                usk.clone(),
            )?;
            Ok::<_, CoreError>((usk, unlocked))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("解锁任务执行失败: {e}")))??;

        let now = Utc::now().to_rfc3339();
        let reloaded_acc = self
            .storage
            .load_account_by_id(&account.id)?
            .unwrap_or(account);
        account = reloaded_acc;
        account.last_master_password_unlock_at = Some(now);
        self.storage.upsert_account(&account)?;
        self.sync_insecure_origin_policy(&account.id, &account.server_url);

        if account.biometric_enabled && self.biometric.is_available() {
            let _ = self.biometric.save_unlock_key(&account.id, &*usk.to_bytes());
        }

        let scope_key = format!("cloud:{}", account.id);
        let state = {
            let mut guard = self.write_state()?;
            guard.account = Some(account);
            guard.unlocked = Some(unlocked);
            guard.last_activity = Instant::now();
            guard.refresh_pin_status(&self.storage);
            build_session_state(&guard, self.biometric.is_available())
        };
        rehydrate_ephemeral_pin_after_unlock(
            &self.storage,
            &self.state,
            &scope_key,
            PinVaultKey::Cloud(usk),
        )
        .await;
        let _ = self.purge_expired_trash().await;
        self.maybe_create_scheduled_snapshot();
        // Return freshly read state after purge_expired_trash
        let _ = state;
        let guard = self.read_state()?;
        Ok(build_session_state(&guard, self.biometric.is_available()))
    }

    pub(crate) async fn unlock_with_usk(
        &self,
        account: StoredAccount,
        usk: UserSymmetricKey,
    ) -> Result<SessionState, CoreError> {
        let storage = self.storage.clone();
        let account_id = account.id.clone();
        let server_url = account.server_url.clone();
        let usk_for_load = usk.clone();
        let unlocked = tokio::task::spawn_blocking(move || {
            Self::load_unlocked_from_storage_sync(&storage, &account_id, &server_url, usk_for_load)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("Unlock task failed: {e}")))??;

        let reloaded_acc = self
            .storage
            .load_account_by_id(&account.id)?
            .unwrap_or(account);
        self.sync_insecure_origin_policy(&reloaded_acc.id, &reloaded_acc.server_url);
        let scope_key = format!("cloud:{}", reloaded_acc.id);

        {
            let mut guard = self.write_state()?;
            guard.account = Some(reloaded_acc);
            guard.unlocked = Some(unlocked);
            guard.last_activity = Instant::now();
            guard.refresh_pin_status(&self.storage);
        }
        rehydrate_ephemeral_pin_after_unlock(
            &self.storage,
            &self.state,
            &scope_key,
            PinVaultKey::Cloud(usk),
        )
        .await;
        let _ = self.purge_expired_trash().await;
        self.maybe_create_scheduled_snapshot();
        let guard = self.read_state()?;
        Ok(build_session_state(&guard, self.biometric.is_available()))
    }

    pub async fn session_unlock_biometric_with_reason(
        &self,
        custom_reason: Option<&str>,
    ) -> Result<SessionState, CoreError> {
        self.require_cloud()?;
        let account = {
            let guard = self.read_state()?;
            guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("本地无已保存账户，请先登录".to_string()))?
        };

        if !account.biometric_enabled {
            return Err(CoreError::Biometric(
                "未开启生物识别解锁，请使用主密码".to_string(),
            ));
        }

        if account.biometric_max_days > 0 {
            let expired = match &account.last_master_password_unlock_at {
                None => true,
                Some(ts) => match DateTime::parse_from_rfc3339(ts) {
                    Ok(dt) => {
                        let elapsed = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
                        elapsed > Duration::days(account.biometric_max_days as i64)
                    }
                    Err(_) => true,
                },
            };
            if expired {
                return Err(CoreError::Biometric(
                    "已超过生物识别免密期限，请使用主密码重新验证".to_string(),
                ));
            }
        }

        let biometric = Arc::clone(&self.biometric);
        let account_id = account.id.clone();
        let prompt_lang = self
            .app_settings_get()
            .map(|s| s.language)
            .unwrap_or_else(|_| "en".to_string());
        let prompt_reason = match custom_reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => r.to_string(),
            None => localized_biometric_reason(&prompt_lang, "unlock").to_string(),
        };

        let usk = tokio::task::spawn_blocking(move || {
            let key_bytes = biometric.load_unlock_key(&account_id, &prompt_reason)?;
            UserSymmetricKey::from_bytes(&key_bytes)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("Biometric unlock task failed: {e}")))??;

        self.unlock_with_usk(account, usk).await
    }


    // --- Account Profile (Cloud-only) ---

    fn account_user_handle(account_id: &str) -> String {
        URL_SAFE_NO_PAD.encode(account_id.as_bytes())
    }

    pub fn account_update_profile(
        &self,
        display_name: &str,
    ) -> Result<AccountProfileResponse, CoreError> {
        let mut guard = self.write_state()?;
        guard.require_cloud()?;
        let mut acc = guard
            .account
            .clone()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let trimmed = display_name.trim();
        if !trimmed.is_empty() {
            acc.display_name = trimmed.to_string();
        }
        self.storage.upsert_account(&acc)?;
        guard.account = Some(acc.clone());
        Ok(AccountProfileResponse {
            rp_id: KEYSMITH_ACCOUNT_RP_ID.to_string(),
            user_id: Self::account_user_handle(&acc.id),
            name: acc.email,
            display_name: acc.display_name,
        })
    }

}
