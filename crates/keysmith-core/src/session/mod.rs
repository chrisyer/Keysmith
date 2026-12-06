mod backend;
mod cloud_backend;
mod local_backend;
mod prompt_format;
#[cfg(test)]
mod tests;
mod tools;
mod working_set;

pub use prompt_format::{
    format_ssh_approval_reason, format_ssh_unlock_reason, localized_biometric_reason,
    VaultExportOptions,
};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use tokio::sync::Mutex as AsyncMutex;

use crate::crypto::{
    unwrap_key_with_pin, validate_pin, wrap_key_with_pin, KdfConfig, PinEnvelope,
    UserSymmetricKey, PIN_MAX_FAILED_ATTEMPTS,
};
use crate::domain::{
    AccountMode, AccountSummary, ItemDetail, ItemDraft, ItemFilter, ItemStats, ItemSummary,
    ServerCheckResult, SessionPreferencesPatch, SessionState, SyncStateKind, SyncStatus, Vault,
    WatchtowerFlagsPatch,
};
use crate::error::CoreError;
use crate::local_vault::crypto::LocalTransformedKey;
use crate::local_vault::io::{LocalFileCoordinator, StdFileCoordinator};
use crate::protocol::VaultwardenClient;
use crate::storage::{Storage, StoredAccount, StoredPinUnlockRecord};
use crate::traits::{BiometricKeyStore, ClipboardManager};

use backend::{CoreState, EphemeralPinEntry, LocalSessionPrefs, PinSessionStatus, PinVaultKey};
use cloud_backend::{build_session_state, default_unauthenticated_session_state, CloudBackend};
use local_backend::{
    build_local_session_state, build_locked_local_state_for_profile, LocalBackend,
};

/// Primary zero-knowledge engine facade exposed to desktop/mobile/CLI shells.
pub struct AppCore {
    storage: Storage,
    client: VaultwardenClient,
    biometric: Arc<dyn BiometricKeyStore>,
    clipboard: Arc<dyn ClipboardManager>,
    state: Arc<RwLock<CoreState>>,
    cloud: CloudBackend,
    local: LocalBackend,
}

impl AppCore {
    pub fn new(
        biometric: Arc<dyn BiometricKeyStore>,
        clipboard: Arc<dyn ClipboardManager>,
    ) -> Result<Self, CoreError> {
        let storage = Storage::open_default()?;
        Self::with_storage(storage, biometric, clipboard)
    }

    pub fn with_data_dir(
        app_data_dir: impl AsRef<std::path::Path>,
        biometric: Arc<dyn BiometricKeyStore>,
        clipboard: Arc<dyn ClipboardManager>,
    ) -> Result<Self, CoreError> {
        let storage = Storage::open(&app_data_dir.as_ref().join("keysmith.db"))?;
        Self::with_storage(storage, biometric, clipboard)
    }

    pub fn with_storage(
        storage: Storage,
        biometric: Arc<dyn BiometricKeyStore>,
        clipboard: Arc<dyn ClipboardManager>,
    ) -> Result<Self, CoreError> {
        let account = storage.load_primary_account()?;
        let pending_count = match &account {
            Some(acc) => storage.count_pending_dirty(&acc.id)?,
            None => 0,
        };
        let last_sync_at = account
            .as_ref()
            .and_then(|a| a.last_sync_at.clone())
            .unwrap_or_default();
        let last_server_revision = account.as_ref().and_then(|acc| {
            storage
                .get_all_app_settings()
                .ok()
                .and_then(|m| m.get(&format!("server_revision:{}", acc.id)).cloned())
                .filter(|s| !s.trim().is_empty())
        });

        let all_settings = storage.get_all_app_settings().unwrap_or_default();
        let macos_legacy_fallback = all_settings
            .get("macos_login_keychain_fallback")
            .map(|s| s == "true")
            .unwrap_or(false);
        biometric.set_legacy_keychain_fallback(macos_legacy_fallback);

        let debug_logging = all_settings
            .get("debug_logging")
            .map(|s| s == "true")
            .unwrap_or(false);
        if let Some(dir) = storage.db_dir() {
            crate::debug_log::configure(dir.join("logs"), debug_logging);
        }

        let client = VaultwardenClient::new();
        if let Some(ref acc) = account {
            let allow_http = all_settings
                .get(&format!("allow_insecure_http:{}", acc.id))
                .map(|v| v == "true")
                .unwrap_or(false);
            if allow_http {
                client.allow_insecure_origin(&acc.server_url);
            }
        }

        let local_app_data_dir = storage.db_dir().unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "keysmith-local-mem-{}",
                crate::domain::codec::new_uuid()
            ))
        });
        let local_coordinator: Arc<dyn LocalFileCoordinator> = Arc::new(StdFileCoordinator);

        let last_active_mode = all_settings.get("last_active_mode").map(String::as_str);
        let last_active_local_id = all_settings
            .get("last_active_local_vault_id")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let restore_local_profile = if last_active_mode == Some("local") {
            last_active_local_id
                .as_deref()
                .and_then(|vid| storage.get_local_vault_profile(vid).ok().flatten())
        } else if account.is_none() {
            storage
                .list_local_vault_profiles()
                .ok()
                .and_then(|mut list| list.drain(..).next())
        } else {
            None
        };

        let mut core_state = if let Some(prof) = restore_local_profile {
            let (linfo, lprefs, lsync) = build_locked_local_state_for_profile(
                &storage,
                &local_app_data_dir,
                local_coordinator.as_ref(),
                &prof,
            )?;
            CoreState {
                mode: AccountMode::Local,
                account: None,
                local_info: Some(linfo),
                local_prefs: lprefs,
                local_app_data_dir,
                local_coordinator,
                unlocked: None,
                sync_status: lsync,
                last_activity: Instant::now(),
                last_server_revision: None,
                ephemeral_pins: HashMap::new(),
                pin_status: PinSessionStatus::default(),
            }
        } else {
            CoreState {
                mode: AccountMode::Cloud,
                account,
                local_info: None,
                local_prefs: LocalSessionPrefs::default(),
                local_app_data_dir,
                local_coordinator,
                unlocked: None,
                sync_status: SyncStatus {
                    state: SyncStateKind::Idle,
                    pending_count,
                    last_sync_at,
                    message: None,
                    signalr_connected: false,
                },
                last_activity: Instant::now(),
                last_server_revision,
                ephemeral_pins: HashMap::new(),
                pin_status: PinSessionStatus::default(),
            }
        };
        core_state.refresh_pin_status(&storage);
        crate::debug_log!(
            "core",
            "AppCore initialized (version={}, mode={:?})",
            env!("CARGO_PKG_VERSION"),
            core_state.mode
        );

        let state = Arc::new(RwLock::new(core_state));
        let sync_lock = Arc::new(AsyncMutex::new(()));
        let local_sync_lock = Arc::new(AsyncMutex::new(()));
        let cloud = CloudBackend {
            storage: storage.clone(),
            client: client.clone(),
            biometric: Arc::clone(&biometric),
            state: Arc::clone(&state),
            sync_lock,
        };
        let local = LocalBackend {
            storage: storage.clone(),
            client: client.clone(),
            biometric: Arc::clone(&biometric),
            state: Arc::clone(&state),
            sync_lock: local_sync_lock,
        };

        Ok(Self {
            storage,
            client,
            biometric,
            clipboard,
            state,
            cloud,
            local,
        })
    }

    pub fn set_local_file_coordinator(&self, coordinator: Arc<dyn LocalFileCoordinator>) {
        if let Ok(mut guard) = self.write_state() {
            guard.local_coordinator = coordinator;
        }
    }

    pub fn set_local_app_data_dir(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.write_state() {
            guard.local_app_data_dir = dir;
        }
    }

    fn is_local_mode(&self) -> bool {
        self.read_state()
            .map(|g| g.mode == AccountMode::Local)
            .unwrap_or(false)
    }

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

    fn require_cloud(&self) -> Result<(), CoreError> {
        self.read_state()?.require_cloud()
    }

    // --- SignalR & Token Helpers (Category C) ---

    pub fn signalr_credentials(&self) -> Option<(String, String)> {
        self.signalr_credentials_with_policy()
            .map(|(url, tok, _)| (url, tok))
    }

    pub fn signalr_credentials_with_policy(&self) -> Option<(String, String, bool)> {
        self.cloud.signalr_credentials_with_policy()
    }

    pub fn set_signalr_connected(&self, connected: bool) {
        if let Ok(mut guard) = self.write_state() {
            guard.sync_status.signalr_connected = connected;
        }
    }

    pub fn is_auto_sync_enabled(&self) -> bool {
        if self.is_local_mode() {
            return self
                .app_settings_get()
                .map(|s| s.sync_mode != "manual")
                .unwrap_or(true);
        }
        self.cloud.is_auto_sync_enabled()
    }

    pub async fn refresh_access_token(&self) -> Result<bool, CoreError> {
        self.require_cloud()?;
        self.cloud.refresh_access_token().await
    }

    // --- Auth & Server (transitions into Cloud mode; works from Local mode too) ---

    pub async fn auth_check_server(&self, server_url: &str) -> Result<ServerCheckResult, CoreError> {
        self.auth_check_server_with_policy(server_url, false).await
    }

    pub async fn auth_check_server_with_policy(
        &self,
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<ServerCheckResult, CoreError> {
        self.cloud
            .auth_check_server_with_policy(server_url, allow_insecure_http)
            .await
    }

    pub async fn auth_prelogin(&self, server_url: &str, email: &str) -> Result<KdfConfig, CoreError> {
        self.auth_prelogin_with_policy(server_url, email, false).await
    }

    pub async fn auth_prelogin_with_policy(
        &self,
        server_url: &str,
        email: &str,
        allow_insecure_http: bool,
    ) -> Result<KdfConfig, CoreError> {
        self.cloud
            .auth_prelogin_with_policy(server_url, email, allow_insecure_http)
            .await
    }

    pub async fn auth_login(
        &self,
        server_url: &str,
        email: &str,
        master_password: &str,
        two_factor_code: Option<&str>,
    ) -> Result<SessionState, CoreError> {
        self.auth_login_with_policy(server_url, email, master_password, two_factor_code, false)
            .await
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
        self.cloud
            .auth_login_full(
                server_url,
                email,
                master_password,
                two_factor_code,
                two_factor_provider,
                two_factor_remember,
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
        self.cloud
            .auth_send_email_two_factor(server_url, email, master_password, allow_insecure_http)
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
        self.cloud
            .auth_recover_two_factor(
                server_url,
                email,
                master_password,
                recovery_code,
                allow_insecure_http,
            )
            .await
    }

    pub fn auth_two_factor_device_status(&self) -> Result<bool, CoreError> {
        self.cloud.auth_two_factor_device_status()
    }

    pub fn auth_forget_two_factor_device(&self) -> Result<(), CoreError> {
        self.cloud.auth_forget_two_factor_device()
    }

    pub async fn auth_register(
        &self,
        server_url: &str,
        email: &str,
        name: &str,
        master_password: &str,
        kdf_config: Option<KdfConfig>,
    ) -> Result<SessionState, CoreError> {
        self.auth_register_with_policy(server_url, email, name, master_password, kdf_config, false)
            .await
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
        self.cloud
            .auth_register_with_policy(
                server_url,
                email,
                name,
                master_password,
                kdf_config,
                allow_insecure_http,
            )
            .await
    }

    pub async fn auth_logout(&self, clear_local_cache: bool) -> Result<(), CoreError> {
        self.require_cloud()?;
        self.cloud.auth_logout(clear_local_cache).await
    }

    // --- Multi-account ---

    pub fn account_list(&self) -> Result<Vec<AccountSummary>, CoreError> {
        let mut accounts = self.cloud.account_list()?;
        if self.is_local_mode() {
            for acc in &mut accounts {
                acc.is_active = false;
            }
        }
        Ok(accounts)
    }

    pub fn account_switch(&self, account_id: &str) -> Result<SessionState, CoreError> {
        self.cloud.account_switch(account_id)
    }

    pub fn account_remove(
        &self,
        account_id: &str,
        clear_local_cache: bool,
    ) -> Result<SessionState, CoreError> {
        self.cloud.account_remove(account_id, clear_local_cache)
    }

    // --- Session & Lock State Machine ---

    pub fn session_get_state(&self) -> SessionState {
        match self.read_state() {
            Ok(guard) => {
                if guard.mode == AccountMode::Local {
                    build_local_session_state(&guard, self.biometric.is_available())
                } else {
                    build_session_state(&guard, self.biometric.is_available())
                }
            }
            Err(_) => default_unauthenticated_session_state(),
        }
    }

    pub fn session_update_preferences(
        &self,
        patch: SessionPreferencesPatch,
    ) -> Result<SessionState, CoreError> {
        if self.is_local_mode() {
            return self.local.session_update_preferences(patch);
        }
        self.cloud.session_update_preferences(patch)
    }

    pub async fn session_unlock_password(
        &self,
        master_password: &str,
    ) -> Result<SessionState, CoreError> {
        if self.is_local_mode() {
            return self.local.session_unlock_password(master_password).await;
        }
        self.cloud.session_unlock_password(master_password).await
    }

    pub async fn session_unlock_biometric(&self) -> Result<SessionState, CoreError> {
        self.session_unlock_biometric_with_reason(None).await
    }

    pub async fn session_unlock_biometric_with_reason(
        &self,
        custom_reason: Option<&str>,
    ) -> Result<SessionState, CoreError> {
        if self.is_local_mode() {
            return self.local.unlock_biometric(None, custom_reason).await;
        }
        self.cloud
            .session_unlock_biometric_with_reason(custom_reason)
            .await
    }

    /// Exports the unlocked session master key bytes (`UserSymmetricKey` or
    /// `LocalTransformedKey`) along with the active mode and scope identifier
    /// so headless CLI sessions can wrap them under a user-held `KS_SESSION`
    /// token.
    pub fn cli_export_session_key(
        &self,
    ) -> Result<(AccountMode, String, zeroize::Zeroizing<Vec<u8>>), CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("当前保险库已锁定，请先解锁".to_string()))?;
        match &unlocked.backend {
            backend::BackendState::Cloud(c) => {
                let account = guard
                    .account
                    .as_ref()
                    .ok_or_else(|| CoreError::InvalidState("当前无活跃云端账户".to_string()))?;
                Ok((
                    AccountMode::Cloud,
                    account.id.clone(),
                    zeroize::Zeroizing::new(c.usk.to_bytes().to_vec()),
                ))
            }
            backend::BackendState::Local(l) => Ok((
                AccountMode::Local,
                l.info.vault_id.clone(),
                zeroize::Zeroizing::new(l.km.as_bytes().to_vec()),
            )),
        }
    }

    /// Re-hydrates an unlocked session from raw key bytes unwrapped by the CLI
    /// session envelope (`cli-session.json` + `KS_SESSION`).
    pub async fn cli_unlock_with_session_key(
        &self,
        mode: AccountMode,
        scope_id: &str,
        key_bytes: &[u8],
    ) -> Result<SessionState, CoreError> {
        match mode {
            AccountMode::Cloud => {
                let account = self.storage.set_active_account(scope_id)?;
                let _ = self.storage.set_app_setting("last_active_mode", "cloud");
                {
                    let mut guard = self.write_state()?;
                    guard.mode = AccountMode::Cloud;
                }
                let usk = UserSymmetricKey::from_bytes(key_bytes)?;
                self.cloud.unlock_with_usk(account, usk).await
            }
            AccountMode::Local => {
                let km = LocalTransformedKey::from_bytes(key_bytes)?;
                self.local
                    .unlock_with_km(scope_id.trim().to_ascii_lowercase(), km)
                    .await
            }
        }
    }

    pub async fn session_enable_pin(
        &self,
        pin: &str,
        require_master_password_on_restart: bool,
    ) -> Result<SessionState, CoreError> {
        validate_pin(pin)?;
        let (scope_key, vault_key) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先解锁保险库后再设置 PIN 码".to_string()))?;
            let scope_key = guard
                .active_pin_scope_key()
                .ok_or_else(|| CoreError::InvalidState("当前没有活跃的账户或本地库".to_string()))?;
            let vault_key = match &unlocked.backend {
                backend::BackendState::Cloud(c) => PinVaultKey::Cloud(c.usk.clone()),
                backend::BackendState::Local(l) => PinVaultKey::Local(l.km.clone()),
            };
            (scope_key, vault_key)
        };

        let pin_owned = zeroize::Zeroizing::new(pin.to_string());
        let (envelope, vault_encrypted_pin) = tokio::task::spawn_blocking(move || {
            let raw_key = vault_key.raw_bytes();
            let envelope = wrap_key_with_pin(&pin_owned, &raw_key)?;
            let enc_pin = if require_master_password_on_restart {
                Some(vault_key.encrypt_pin(&pin_owned)?)
            } else {
                None
            };
            Ok::<_, CoreError>((envelope, enc_pin))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("设置 PIN 码任务失败: {e}")))??;

        let persistent_envelope_json = if require_master_password_on_restart {
            None
        } else {
            Some(
                serde_json::to_string(&envelope)
                    .map_err(|e| CoreError::Internal(format!("序列化 PIN 封装失败: {e}")))?,
            )
        };

        let record = StoredPinUnlockRecord {
            scope_key: scope_key.clone(),
            require_master_password_on_restart,
            persistent_envelope_json,
            vault_encrypted_pin,
            failed_attempts: 0,
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        self.storage.upsert_pin_unlock_record(&record)?;

        {
            let mut guard = self.write_state()?;
            if guard.active_pin_scope_key().as_deref() != Some(scope_key.as_str()) {
                return Err(CoreError::InvalidState("会话已切换，请重试".to_string()));
            }
            if require_master_password_on_restart {
                guard.ephemeral_pins.insert(
                    scope_key,
                    EphemeralPinEntry {
                        envelope,
                        failed_attempts: 0,
                    },
                );
            } else {
                guard.ephemeral_pins.remove(&scope_key);
            }
            guard.refresh_pin_status(&self.storage);
        }

        Ok(self.session_get_state())
    }

    pub fn session_disable_pin(&self) -> Result<SessionState, CoreError> {
        let mut guard = self.write_state()?;
        if guard.unlocked.is_none() {
            return Err(CoreError::InvalidState("请先解锁保险库后再停用 PIN 码".to_string()));
        }
        let scope_key = guard
            .active_pin_scope_key()
            .ok_or_else(|| CoreError::InvalidState("当前没有活跃的账户或本地库".to_string()))?;
        self.storage.delete_pin_unlock_record(&scope_key)?;
        guard.ephemeral_pins.remove(&scope_key);
        guard.refresh_pin_status(&self.storage);
        Ok(if guard.mode == AccountMode::Local {
            build_local_session_state(&guard, self.biometric.is_available())
        } else {
            build_session_state(&guard, self.biometric.is_available())
        })
    }

    pub async fn session_unlock_pin(&self, pin: &str) -> Result<SessionState, CoreError> {
        if pin.is_empty() {
            return Err(CoreError::Validation("请输入 PIN 码".to_string()));
        }

        enum UnlockTarget {
            Cloud(StoredAccount),
            Local(String),
        }

        let (scope_key, target, ephemeral_entry) = {
            let guard = self.read_state()?;
            let scope_key = guard
                .active_pin_scope_key()
                .ok_or_else(|| CoreError::InvalidState("当前没有可解锁的账户或本地库".to_string()))?;
            let target = match guard.mode {
                AccountMode::Cloud => {
                    let acc = guard
                        .account
                        .clone()
                        .ok_or_else(|| CoreError::InvalidState("本地无已保存账户，请先登录".to_string()))?;
                    UnlockTarget::Cloud(acc)
                }
                AccountMode::Local => {
                    let info = guard
                        .local_info
                        .as_ref()
                        .ok_or_else(|| CoreError::InvalidState("没有活跃的本地库会话".to_string()))?;
                    UnlockTarget::Local(info.vault_id.clone())
                }
            };
            let ephem = guard.ephemeral_pins.get(&scope_key).cloned();
            (scope_key, target, ephem)
        };

        let record = self
            .storage
            .get_pin_unlock_record(&scope_key)?
            .ok_or_else(|| CoreError::auth("未启用 PIN 解锁"))?;

        let (envelope, prior_attempts, is_ephemeral) = if record.require_master_password_on_restart {
            let entry = ephemeral_entry.ok_or_else(|| {
                CoreError::auth("应用重启后需先使用主密码解锁一次")
            })?;
            (entry.envelope, entry.failed_attempts, true)
        } else {
            let raw_json = record
                .persistent_envelope_json
                .as_deref()
                .ok_or_else(|| CoreError::auth("PIN 凭据不可用，请使用主密码解锁"))?;
            let env: PinEnvelope = serde_json::from_str(raw_json)
                .map_err(|_| CoreError::auth("PIN 凭据已损坏，请使用主密码解锁"))?;
            (env, record.failed_attempts, false)
        };

        let pin_owned = zeroize::Zeroizing::new(pin.to_string());
        let unwrap_res = tokio::task::spawn_blocking(move || unwrap_key_with_pin(&pin_owned, &envelope))
            .await
            .map_err(|e| CoreError::Internal(format!("PIN 解锁任务失败: {e}")))?;

        let raw_key = match unwrap_res {
            Ok(bytes) => bytes,
            Err(_) => {
                let next_attempts = prior_attempts.saturating_add(1);
                if next_attempts >= PIN_MAX_FAILED_ATTEMPTS {
                    let _ = self.storage.delete_pin_unlock_record(&scope_key);
                    if let Ok(mut guard) = self.write_state() {
                        guard.ephemeral_pins.remove(&scope_key);
                        guard.refresh_pin_status(&self.storage);
                    }
                    return Err(CoreError::auth(
                        "PIN 错误次数过多（已达 5 次上限），已自动停用 PIN 解锁，请使用主密码解锁",
                    ));
                }
                let _ = self.storage.set_pin_failed_attempts(&scope_key, next_attempts);
                if is_ephemeral {
                    if let Ok(mut guard) = self.write_state() {
                        if let Some(entry) = guard.ephemeral_pins.get_mut(&scope_key) {
                            entry.failed_attempts = next_attempts;
                        }
                        guard.refresh_pin_status(&self.storage);
                    }
                }
                let remaining = PIN_MAX_FAILED_ATTEMPTS - next_attempts;
                return Err(CoreError::auth(format!("PIN 不正确（剩余 {remaining} 次机会）")));
            }
        };

        let _ = self.storage.set_pin_failed_attempts(&scope_key, 0);
        if is_ephemeral {
            if let Ok(mut guard) = self.write_state() {
                if let Some(entry) = guard.ephemeral_pins.get_mut(&scope_key) {
                    entry.failed_attempts = 0;
                }
            }
        }

        match target {
            UnlockTarget::Cloud(acc) => {
                let usk = UserSymmetricKey::from_bytes(&raw_key)?;
                self.cloud.unlock_with_usk(acc, usk).await
            }
            UnlockTarget::Local(vault_id) => {
                let km = LocalTransformedKey::from_bytes(&raw_key)?;
                self.local.unlock_with_km(vault_id, km).await
            }
        }
    }

    /// Verify biometric / OS user presence unconditionally (fail-closed) when unlocked.
    /// Does NOT require `biometric_enabled` (unlock-via-biometric) to be on.
    pub async fn session_verify_user_presence(
        &self,
        custom_reason: Option<&str>,
    ) -> Result<(), CoreError> {
        {
            let guard = self.read_state()?;
            if guard.mode == AccountMode::Cloud && guard.account.is_none() {
                return Err(CoreError::InvalidState("No active account".to_string()));
            }
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("Vault is locked".to_string()));
            }
        }

        if !self.biometric.is_available() {
            return Err(CoreError::Biometric(
                "Biometric / OS user-presence verification is unavailable".to_string(),
            ));
        }

        let prompt_lang = self
            .app_settings_get()
            .map(|s| s.language)
            .unwrap_or_else(|_| "en".to_string());
        let reason = custom_reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| localized_biometric_reason(&prompt_lang, "reprompt"))
            .to_string();

        let biometric = Arc::clone(&self.biometric);
        tokio::task::spawn_blocking(move || biometric.verify_user(&reason))
            .await
            .map_err(|e| CoreError::Internal(format!("User verification task failed: {e}")))?
    }

    pub async fn session_verify_biometric_reprompt(
        &self,
        custom_reason: Option<&str>,
    ) -> Result<(), CoreError> {
        let account_enabled = {
            let guard = self.read_state()?;
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("Vault is locked".to_string()));
            }
            if guard.mode == AccountMode::Local {
                guard.local_prefs.biometric_enabled
            } else {
                let acc = guard
                    .account
                    .as_ref()
                    .ok_or_else(|| CoreError::InvalidState("No active account".to_string()))?;
                acc.biometric_enabled
            }
        };

        if !account_enabled || !self.biometric.is_available() {
            return Err(CoreError::Biometric(
                "Biometric verification is unavailable".to_string(),
            ));
        }

        let prompt_lang = self
            .app_settings_get()
            .map(|s| s.language)
            .unwrap_or_else(|_| "en".to_string());
        let reason = custom_reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| localized_biometric_reason(&prompt_lang, "reprompt"))
            .to_string();

        let biometric = Arc::clone(&self.biometric);
        tokio::task::spawn_blocking(move || biometric.verify_user(&reason))
            .await
            .map_err(|e| CoreError::Internal(format!("Biometric verification task failed: {e}")))?
    }

    pub fn session_lock(&self, _reason: &str) -> Result<(), CoreError> {
        let mut guard = self.write_state()?;
        if guard.account.is_some() || guard.local_info.is_some() {
            guard.unlocked = None;
        }
        Ok(())
    }

    pub fn session_touch_activity(&self) {
        if let Ok(mut guard) = self.write_state() {
            guard.last_activity = Instant::now();
        }
    }

    pub fn check_auto_lock(&self) -> Result<bool, CoreError> {
        let mut guard = self.write_state()?;
        if guard.unlocked.is_none() {
            return Ok(false);
        }
        let mins = if guard.mode == AccountMode::Local {
            guard.local_prefs.auto_lock_minutes
        } else {
            guard
                .account
                .as_ref()
                .map(|a| a.auto_lock_minutes)
                .unwrap_or(15)
        };
        if mins == 0 {
            return Ok(false);
        }
        if guard.last_activity.elapsed().as_secs() >= (mins as u64) * 60 {
            guard.unlocked = None;
            return Ok(true);
        }
        Ok(false)
    }

    // --- Vaults ---

    pub fn vault_list(&self) -> Result<Vec<Vault>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.working.list_vaults())
    }

    pub async fn vault_create(
        &self,
        name: &str,
        color: Option<&str>,
        icon: Option<&str>,
    ) -> Result<Vault, CoreError> {
        if self.is_local_mode() {
            return self.local.vault_create(name, color, icon);
        }
        self.cloud.vault_create(name, color, icon).await
    }

    pub async fn vault_rename(&self, id: &str, name: &str) -> Result<Vault, CoreError> {
        if self.is_local_mode() {
            return self.local.vault_rename(id, name);
        }
        self.cloud.vault_rename(id, name).await
    }

    pub async fn vault_set_travel_safe(&self, id: &str, travel_safe: bool) -> Result<Vault, CoreError> {
        if self.is_local_mode() {
            return self.local.vault_set_travel_safe(id, travel_safe);
        }
        self.cloud.vault_set_travel_safe(id, travel_safe).await
    }

    pub async fn vault_delete(&self, id: &str) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.vault_delete(id);
        }
        self.cloud.vault_delete(id).await
    }

    // --- Items ---

    pub fn item_list(&self, filter: ItemFilter) -> Result<Vec<ItemSummary>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.working.list_items(&filter))
    }

    pub fn item_get_all_stats(&self) -> Result<ItemStats, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.working.get_all_stats())
    }

    pub fn item_get(&self, id: &str) -> Result<Option<ItemDetail>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.working.get_item(id))
    }

    pub async fn item_create(&self, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        if self.is_local_mode() {
            return self.local.item_create(draft);
        }
        self.cloud.item_create(draft).await
    }

    pub async fn item_update(&self, id: &str, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        if self.is_local_mode() {
            return self.local.item_update(id, draft);
        }
        self.cloud.item_update(id, draft).await
    }

    pub async fn item_duplicate(&self, id: &str) -> Result<ItemDetail, CoreError> {
        if self.is_local_mode() {
            return self.local.item_duplicate(id);
        }
        self.cloud.item_duplicate(id).await
    }

    pub async fn item_set_archived(
        &self,
        id: &str,
        archived: bool,
    ) -> Result<ItemDetail, CoreError> {
        if self.is_local_mode() {
            return self.local.item_set_archived(id, archived);
        }
        self.cloud.item_set_archived(id, archived).await
    }

    pub async fn item_move_vault(
        &self,
        ids: &[String],
        target_vault_id: &str,
    ) -> Result<usize, CoreError> {
        if self.is_local_mode() {
            return self.local.item_move_vault(ids, target_vault_id);
        }
        self.cloud.item_move_vault(ids, target_vault_id).await
    }

    pub async fn item_batch_trash(&self, ids: &[String]) -> Result<usize, CoreError> {
        if self.is_local_mode() {
            return self.local.item_batch_trash(ids);
        }
        self.cloud.item_batch_trash(ids).await
    }

    pub async fn item_batch_add_tag(&self, ids: &[String], tag: &str) -> Result<usize, CoreError> {
        if self.is_local_mode() {
            return self.local.item_batch_add_tag(ids, tag);
        }
        self.cloud.item_batch_add_tag(ids, tag).await
    }

    pub async fn item_update_watchtower_flags(
        &self,
        id: &str,
        patch: WatchtowerFlagsPatch,
    ) -> Result<ItemDetail, CoreError> {
        if self.is_local_mode() {
            return self.local.item_update_watchtower_flags(id, patch);
        }
        self.cloud.item_update_watchtower_flags(id, patch).await
    }

    pub async fn item_toggle_favorite(
        &self,
        id: &str,
        favorite: bool,
    ) -> Result<ItemDetail, CoreError> {
        if self.is_local_mode() {
            return self.local.item_toggle_favorite(id, favorite);
        }
        self.cloud.item_toggle_favorite(id, favorite).await
    }

    pub async fn item_trash(&self, id: &str) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.item_trash(id);
        }
        self.cloud.item_trash(id).await
    }

    pub async fn item_restore(&self, id: &str) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.item_restore(id);
        }
        self.cloud.item_restore(id).await
    }

    pub async fn item_delete_permanent(&self, id: &str) -> Result<(), CoreError> {
        if self.is_local_mode() {
            return self.local.item_delete_permanent(id);
        }
        self.cloud.item_delete_permanent(id).await
    }

    pub async fn item_empty_trash(&self) -> Result<usize, CoreError> {
        if self.is_local_mode() {
            return self.local.item_empty_trash();
        }
        self.cloud.item_empty_trash().await
    }

    pub async fn purge_expired_trash(&self) -> Result<usize, CoreError> {
        if self.is_local_mode() {
            return self.local.purge_expired_trash();
        }
        self.cloud.purge_expired_trash().await
    }

    // --- Sync (Category C: Cloud-only for sync_now & check_and_sync_if_changed) ---

    pub fn sync_get_status(&self) -> SyncStatus {
        match self.read_state() {
            Ok(g) => g.sync_status.clone(),
            Err(_) => SyncStatus {
                state: SyncStateKind::Error,
                pending_count: 0,
                last_sync_at: String::new(),
                message: Some("状态读取失败".to_string()),
                signalr_connected: false,
            },
        }
    }

    pub async fn sync_now(&self) -> Result<SyncStatus, CoreError> {
        self.require_cloud()?;
        self.cloud.sync_now().await
    }

    pub async fn check_and_sync_if_changed(
        &self,
        sync_if_revision_unknown: bool,
    ) -> Result<bool, CoreError> {
        self.require_cloud()?;
        self.cloud
            .check_and_sync_if_changed(sync_if_revision_unknown)
            .await
    }
}
