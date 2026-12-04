mod backend;
mod cloud_backend;
mod local_backend;
mod working_set;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use tokio::sync::Mutex as AsyncMutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

use crate::crypto::{
    unwrap_key_with_pin, validate_pin, wrap_key_with_pin, KdfConfig, PinEnvelope,
    UserSymmetricKey, PIN_MAX_FAILED_ATTEMPTS,
};
use crate::domain::{
    AccountMode, AccountProfileResponse, AccountSummary, AppSettings, AppSettingsPatch,
    AttachmentDownloadResult, DebugLogStatus, ExportResult, GeneratorHistoryEntry, GeneratorOptions,
    GeneratorResult, ImportPreviewResult, ImportSummary, ItemAttachment, ItemDetail, ItemDraft,
    ItemFilter, ItemStats, ItemSummary, LocalSnapshotInfo, LocalSyncResult,
    LocalVaultChangeCredentialsInput, LocalVaultCreateInput, LocalVaultHeaderInfo,
    LocalVaultOpenInput, LocalVaultProfile, OrganizationInfo, SendCreateFileInput,
    SendCreateTextInput, SendItem, SendUpdateInput, ServerCheckResult, SessionPreferencesPatch,
    SessionState, SshIdentity, SshKeyPair, SyncStateKind, SyncStatus, TotpCode, Vault,
    WatchtowerFlagsPatch, WatchtowerReport,
};
use crate::error::CoreError;
use crate::generator::{generate_masked_email, generate_secret};
use crate::local_vault::crypto::LocalTransformedKey;
use crate::local_vault::io::{LocalFileCoordinator, StdFileCoordinator};
use crate::local_vault::schema::LocalItemHistoryEntry;
use crate::protocol::VaultwardenClient;
use crate::ssh::{ssh_generate_ed25519, ssh_sign_ed25519, ssh_sign_openssh, SshSignatureOutput};
use crate::storage::{Storage, StoredAccount, StoredPinUnlockRecord};
use crate::totp::{compute_totp, parse_totp_qr_image};
use crate::traits::{BiometricKeyStore, ClipboardManager};
use crate::watchtower::check_hibp_breached_sha1_hashes;

use backend::{CoreState, EphemeralPinEntry, LocalSessionPrefs, PinSessionStatus, PinVaultKey};
use cloud_backend::{build_session_state, default_unauthenticated_session_state, load_app_settings, CloudBackend};
use local_backend::{
    build_local_session_state, build_locked_local_state_for_profile, LocalBackend,
};

pub fn localized_biometric_reason(lang: &str, kind: &str) -> &'static str {
    let norm = lang.trim();
    if kind == "ssh" {
        return match norm {
            "zh-CN" | "zh" => "验证身份以批准 SSH 密钥签名请求",
            "zh-TW" | "zh-HK" => "驗證身分以核准 SSH 金鑰簽章請求",
            "ja" => "SSH 鍵による署名リクエストを承認するため認証してください",
            "ko" => "SSH 키 서명 요청을 승인하려면 인증하세요",
            "de" => "Authentifizieren Sie sich, um die SSH-Signaturanfrage zu bestätigen",
            "fr" => "Authentifiez-vous pour approuver la signature SSH",
            "es" => "Autentíquese para aprobar la solicitud de firma SSH",
            _ => "Authenticate to approve SSH key signature request",
        };
    }
    if kind == "reprompt" {
        return match norm {
            "zh-CN" | "zh" => "验证身份以访问受主密码重验证保护的条目",
            "zh-TW" | "zh-HK" => "驗證身分以存取受主密碼重驗證保護的項目",
            "ja" => "マスターパスワード再確認項目へアクセスするため認証してください",
            "ko" => "마스터 비밀번호 재확인 보호 항목에 접근하려면 인증하세요",
            "de" => "Authentifizieren Sie sich für diesen geschützten Eintrag",
            "fr" => "Authentifiez-vous pour accéder à cet élément protégé",
            "es" => "Autentíquese para acceder a este elemento protegido",
            _ => "Authenticate to access this protected Keysmith item",
        };
    }
    match norm {
        "zh-CN" | "zh" => "解锁 Keysmith 保险库",
        "zh-TW" | "zh-HK" => "解鎖 Keysmith 保險庫",
        "ja" => "Keysmith 保管庫のロックを解除",
        "ko" => "Keysmith 금고 잠금 해제",
        "de" => "Keysmith-Tresor entsperren",
        "fr" => "Déverrouiller le coffre Keysmith",
        "es" => "Desbloquear el almacén de Keysmith",
        _ => "Unlock Keysmith Vault",
    }
}

fn sanitize_prompt_segment(raw: &str, max_chars: usize) -> String {
    let normalized = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let collapsed = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

pub fn format_ssh_approval_reason(
    lang: &str,
    key_title: &str,
    fingerprint: &str,
    client_process: Option<&str>,
) -> String {
    let norm = lang.trim();
    let (header, key_lbl, fp_lbl, proc_lbl) = match norm {
        "zh-CN" | "zh" => ("批准 SSH 密钥签名请求", "密钥：", "指纹：", "来源："),
        "zh-TW" | "zh-HK" => ("核准 SSH 金鑰簽章請求", "金鑰：", "指紋：", "來源："),
        "ja" => ("SSH 鍵署名リクエストを承認", "鍵: ", "指紋: ", "プロセス: "),
        "ko" => ("SSH 키 서명 요청 승인", "키: ", "지문: ", "프로세스: "),
        "de" => ("SSH-Signaturanfrage bestätigen", "Schlüssel: ", "Fingerabdruck: ", "Prozess: "),
        "fr" => ("approuver la demande de signature SSH", "Clé : ", "Empreinte : ", "Processus : "),
        "es" => ("aprobar la solicitud de firma SSH", "Clave: ", "Huella: ", "Proceso: "),
        _ => ("approve SSH signing request", "Key: ", "Fingerprint: ", "Process: "),
    };

    let clean_title = sanitize_prompt_segment(key_title, 48);
    let clean_fp = sanitize_prompt_segment(fingerprint, 64);
    let clean_proc = client_process
        .map(|p| sanitize_prompt_segment(p, 56))
        .filter(|p| !p.is_empty());

    let mut lines = vec![header.to_string()];
    if !clean_title.is_empty() {
        lines.push(format!("{key_lbl}{clean_title}"));
    }
    if !clean_fp.is_empty() {
        lines.push(format!("{fp_lbl}{clean_fp}"));
    }
    if let Some(proc) = clean_proc {
        lines.push(format!("{proc_lbl}{proc}"));
    }
    lines.join("\n")
}

pub fn format_ssh_unlock_reason(lang: &str, client_process: Option<&str>) -> String {
    let norm = lang.trim();
    let (header, proc_lbl) = match norm {
        "zh-CN" | "zh" => ("解锁 Keysmith 保险库以响应 SSH 请求", "来源："),
        "zh-TW" | "zh-HK" => ("解鎖 Keysmith 保險庫以回應 SSH 請求", "來源："),
        "ja" => ("SSH リクエストのため Keysmith 保管庫をロック解除", "プロセス: "),
        "ko" => ("SSH 요청 처리를 위해 Keysmith 금고 잠금 해제", "프로세스: "),
        "de" => ("Keysmith-Tresor für SSH-Anfrage entsperren", "Prozess: "),
        "fr" => ("déverrouiller le coffre Keysmith pour la requête SSH", "Processus : "),
        "es" => ("desbloquear el almacén de Keysmith para la solicitud SSH", "Proceso: "),
        _ => ("unlock Keysmith Vault for SSH request", "Process: "),
    };
    let clean_proc = client_process
        .map(|p| sanitize_prompt_segment(p, 56))
        .filter(|p| !p.is_empty());
    match clean_proc {
        Some(proc) => format!("{header}\n{proc_lbl}{proc}"),
        None => header.to_string(),
    }
}

const MAX_IMPORT_KEY_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_IMPORT_KDBX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct VaultExportOptions {
    pub vault_ids: Option<Vec<String>>,
    pub verify_key_file_path: Option<String>,
    pub verify_key_file_bytes_base64: Option<String>,
    pub export_key_file_path: Option<String>,
    pub export_key_file_bytes_base64: Option<String>,
}

fn resolve_raw_key_file_bytes(
    key_file_path: Option<&str>,
    key_file_bytes_base64: Option<&str>,
    label: &str,
) -> Result<Option<Vec<u8>>, CoreError> {
    if let Some(b64) = key_file_bytes_base64
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let clean = b64
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or(b64);
        let decoded = B64
            .decode(clean)
            .map_err(|e| CoreError::Validation(format!("{label} Base64 解码失败: {e}")))?;
        if decoded.len() as u64 > MAX_IMPORT_KEY_FILE_BYTES {
            return Err(CoreError::Validation(format!(
                "{label}超过 10 MiB 大小限制"
            )));
        }
        return Ok(Some(decoded));
    }

    if let Some(path_str) = key_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let path = std::path::Path::new(path_str);
        let meta = std::fs::metadata(path)
            .map_err(|e| CoreError::Validation(format!("无法读取{label} ({}): {e}", path.display())))?;
        if meta.len() > MAX_IMPORT_KEY_FILE_BYTES {
            return Err(CoreError::Validation(format!(
                "{label}超过 10 MiB 大小限制"
            )));
        }
        let bytes = std::fs::read(path)
            .map_err(|e| CoreError::Validation(format!("读取{label}失败 ({}): {e}", path.display())))?;
        return Ok(Some(bytes));
    }

    Ok(None)
}

fn resolve_import_inputs(
    format: &str,
    data: &str,
    is_base64: bool,
    import_key_file_path: Option<&str>,
    import_key_file_bytes_base64: Option<&str>,
    source_file_path: Option<&str>,
) -> Result<(String, bool, Option<Vec<u8>>), CoreError> {
    let kf_bytes = resolve_raw_key_file_bytes(
        import_key_file_path,
        import_key_file_bytes_base64,
        "导入密钥文件",
    )?;

    if let Some(src_str) = source_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        if !format.trim().eq_ignore_ascii_case("kdbx") {
            return Err(CoreError::Validation(
                "仅 KeePass (.kdbx) 导入支持按本地源路径直接读取".to_string(),
            ));
        }
        if data.trim().is_empty() {
            let src_path = std::path::Path::new(src_str);
            let meta = std::fs::metadata(src_path).map_err(|e| {
                CoreError::Validation(format!("无法访问 .kdbx 文件 ({}): {e}", src_path.display()))
            })?;
            if meta.len() > MAX_IMPORT_KDBX_SOURCE_BYTES {
                return Err(CoreError::Validation(
                    ".kdbx 文件超过 64 MiB 导入限制".to_string(),
                ));
            }
            let bytes = std::fs::read(src_path).map_err(|e| {
                CoreError::Validation(format!("读取 .kdbx 文件失败 ({}): {e}", src_path.display()))
            })?;
            if !crate::importers::is_kdbx_bytes(&bytes) {
                return Err(CoreError::Validation(
                    "目标文件不是有效的 KeePass (.kdbx) 数据库（魔数不匹配）".to_string(),
                ));
            }
            return Ok((B64.encode(&bytes), true, kf_bytes));
        }
    }

    Ok((data.to_string(), is_base64, kf_bytes))
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemField, ItemPayload, ItemSection,
        LocalSessionInfo, LocalSyncState, LocalVaultChangeCredentialsInput, LocalVaultCreateInput,
        LocalVaultErrorCode, LocalVaultHeaderInfo, LocalVaultKdfInfo, LocalVaultOpenInput,
        LocalVaultProfile, LocalSyncResult, SendCreateFileInput, SendCreateTextInput,
        SendUpdateInput, WatchtowerFlags, DEFAULT_PERSONAL_VAULT_ID, ITEM_SCHEMA_V1,
    };
    use crate::traits::{NoopBiometricKeyStore, NoopClipboardManager};
    use backend::{BackendState, LocalState, UnlockedMemory};
    use working_set::WorkingSet;

    fn make_local_mode_core() -> AppCore {
        let storage = Storage::open_in_memory().unwrap();
        let core = AppCore::with_storage(
            storage,
            Arc::new(NoopBiometricKeyStore),
            Arc::new(NoopClipboardManager),
        )
        .unwrap();

        let local_info = LocalSessionInfo {
            vault_id: "7f3c2d8a4e114b908c5f22a1b4c8d9e0".to_string(),
            display_name: "Personal Local Vault".to_string(),
            target_path: "/tmp/personal.keysmith".to_string(),
            requires_key_file: false,
            revision: 3,
            sync_state: LocalSyncState::Synced,
            last_pushed_at: Some("2026-11-29T12:00:00.000Z".to_string()),
            conflict_copy_count: 0,
            read_only_higher_minor: false,
        };

        let mut working = WorkingSet::default();
        working.vaults.push(Vault {
            id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            name: "个人".to_string(),
            icon: "user".to_string(),
            color: "#0572EC".to_string(),
            is_default: true,
            is_organization: false,
            travel_safe: true,
            item_count: 1,
        });
        working.items.insert(
            "item-1".to_string(),
            ItemDetail {
                id: "item-1".to_string(),
                vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
                title: "GitHub".to_string(),
                favorite: true,
                deleted_at: None,
                payload: ItemPayload {
                    schema: ITEM_SCHEMA_V1.to_string(),
                    category: ItemCategory::Login,
                    subtitle: None,
                    icon: None,
                    tags: vec!["dev".to_string()],
                    urls: Vec::new(),
                    sections: vec![ItemSection {
                        id: "sec-1".to_string(),
                        title: "Credentials".to_string(),
                        fields: vec![ItemField {
                            id: "f-1".to_string(),
                            label: "Password".to_string(),
                            field_type: FieldType::Password,
                            value: "s3cr3t!".to_string(),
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
                    updated_at: "2026-11-29T00:00:00.000Z".to_string(),
                    extra: serde_json::Map::new(),
                },
            },
        );

        let mut guard = core.write_state().unwrap();
        guard.mode = AccountMode::Local;
        guard.local_info = Some(local_info.clone());
        let dummy_doc = crate::local_vault::schema::LocalVaultDocument::new(
            local_info.vault_id.clone(),
            local_info.display_name.clone(),
            "2026-11-29T00:00:00.000Z",
        );
        let dummy_kdf = crate::local_vault::crypto::LocalKdfParams::new_random(1, 16, 1).unwrap();
        let dummy_km = crate::local_vault::crypto::LocalTransformedKey::from_bytes(&[7u8; 32]).unwrap();
        let dummy_vault_id =
            crate::local_vault::format::parse_vault_id_str(&local_info.vault_id).unwrap();
        let dummy_bytes = crate::local_vault::format::encode_ksl1(
            dummy_vault_id,
            crate::local_vault::format::FORMAT_MINOR_V1_0,
            crate::local_vault::format::CompressionAlgorithm::Gzip,
            false,
            &dummy_kdf,
            &dummy_km,
            &dummy_doc.to_json_bytes().unwrap(),
            &[],
            &[],
        )
        .unwrap();
        let dummy_header =
            crate::local_vault::format::inspect_header_reader(dummy_bytes.as_slice()).unwrap();
        guard.unlocked = Some(UnlockedMemory {
            working,
            backend: BackendState::Local(LocalState {
                info: local_info,
                vault_id_bytes: dummy_vault_id,
                km: dummy_km,
                outer_header: dummy_header,
                document: dummy_doc,
                attachments: Vec::new(),
                unknown_attachments: Vec::new(),
                target_path: std::path::PathBuf::from("/tmp/personal.keysmith"),
                last_target_sha256: None,
                pending_push: false,
                pending_conflict_copies: Vec::new(),
                needs_password: false,
                device_label: "Test".to_string(),
            }),
        });
        drop(guard);
        core
    }

    #[tokio::test]
    async fn require_cloud_guards_reject_cloud_only_operations_in_local_mode() {
        let core = make_local_mode_core();

        // Category A read-only queries work via WorkingSet in Local mode
        let session = core.session_get_state();
        assert_eq!(session.mode, AccountMode::Local);
        assert_eq!(
            session.local.as_ref().map(|l| l.vault_id.as_str()),
            Some("7f3c2d8a4e114b908c5f22a1b4c8d9e0")
        );
        assert_eq!(core.vault_list().unwrap().len(), 1);
        assert_eq!(core.item_list(ItemFilter::default()).unwrap().len(), 1);
        assert_eq!(core.item_get("item-1").unwrap().unwrap().title, "GitHub");
        assert_eq!(core.item_get_all_stats().unwrap().total_count, 1);
        assert_eq!(
            core.resolve_secret_reference("ks://GitHub/password")
                .unwrap()
                .1,
            "s3cr3t!"
        );
        assert!(core.signalr_credentials_with_policy().is_none());

        // Category C cloud-only operations (acting on an active cloud session) fail with InvalidState("本地库不支持该操作")
        let checks: Vec<Result<(), CoreError>> = vec![
            core.auth_logout(false).await,
            core.refresh_access_token().await.map(|_| ()),
            core.sync_now().await.map(|_| ()),
            core.check_and_sync_if_changed(false).await.map(|_| ()),
            core.send_list().await.map(|_| ()),
            core.send_create_text(SendCreateTextInput {
                name: "n".to_string(),
                text: "t".to_string(),
                hidden: false,
                notes: None,
                max_access_count: None,
                expiration_date: None,
                deletion_date: "2026-12-01T00:00:00Z".to_string(),
                password: None,
                disabled: false,
                hide_email: false,
            })
            .await
            .map(|_| ()),
            core.send_create_file(SendCreateFileInput {
                name: "n".to_string(),
                file_name: "a.txt".to_string(),
                data_base64: "YQ==".to_string(),
                notes: None,
                max_access_count: None,
                expiration_date: None,
                deletion_date: "2026-12-01T00:00:00Z".to_string(),
                password: None,
                disabled: false,
                hide_email: false,
            })
            .await
            .map(|_| ()),
            core.send_update(
                "s1",
                SendUpdateInput {
                    name: "n".to_string(),
                    text: None,
                    hidden: None,
                    notes: None,
                    max_access_count: None,
                    expiration_date: None,
                    deletion_date: "2026-12-01T00:00:00Z".to_string(),
                    password: None,
                    disabled: false,
                    hide_email: false,
                },
            )
            .await
            .map(|_| ()),
            core.send_remove_password("s1").await.map(|_| ()),
            core.send_delete("s1").await,
            core.organization_list().map(|_| ()),
            core.item_share_to_organization("item-1", "org-1", vec!["col-1".to_string()])
                .await
                .map(|_| ()),
            core.account_update_profile("Name").map(|_| ()),
        ];

        for res in checks {
            match res {
                Err(CoreError::InvalidState(msg)) => {
                    assert!(msg.contains("本地库不支持该操作"), "unexpected msg: {msg}");
                }
                other => panic!("expected InvalidState for local mode, got {other:?}"),
            }
        }
    }

    #[test]
    fn frozen_local_vault_dtos_and_item_payload_extra_roundtrip() {
        // ItemPayload.extra preserves unknown fields without altering normal serialization
        let raw_json = r#"{
            "schema": "keysmith.item.v1",
            "category": "login",
            "tags": ["work"],
            "urls": [],
            "sections": [],
            "passkeys": [],
            "notes": "hello",
            "passwordHistory": [],
            "watchtower": {
                "ignoreWeak": false,
                "ignoreReused": false,
                "ignoreMissing2fa": false,
                "ignoreUnsecuredUrl": false
            },
            "createdAt": "2026-11-29T00:00:00.000Z",
            "updatedAt": "2026-11-29T00:00:00.000Z",
            "futureField": {"nested": 42},
            "futureFlag": true
        }"#;
        let payload: ItemPayload = serde_json::from_str(raw_json).unwrap();
        assert_eq!(payload.extra.get("futureFlag"), Some(&serde_json::json!(true)));
        assert_eq!(
            payload.extra.get("futureField"),
            Some(&serde_json::json!({"nested": 42}))
        );
        let re_encoded = serde_json::to_value(&payload).unwrap();
        assert_eq!(re_encoded["futureFlag"], serde_json::json!(true));
        assert_eq!(re_encoded["futureField"]["nested"], serde_json::json!(42));

        // AccountMode defaults to Cloud for backward compatibility
        let legacy_account_json = r#"{
            "id": "acc-1",
            "email": "u@example.com",
            "displayName": "User",
            "serverUrl": "https://vault.example.com",
            "isActive": true,
            "kdfType": "Argon2id",
            "lastSyncAt": ""
        }"#;
        let acct: AccountSummary = serde_json::from_str(legacy_account_json).unwrap();
        assert_eq!(acct.mode, AccountMode::Cloud);

        // §9.3 contract serialization checks
        assert_eq!(
            serde_json::to_value(LocalSyncState::ConflictCopiesFound).unwrap(),
            serde_json::json!("conflict_copies_found")
        );
        assert_eq!(
            serde_json::to_value(LocalVaultErrorCode::InvalidCredentialsOrCorrupted).unwrap(),
            serde_json::json!("InvalidCredentialsOrCorrupted")
        );

        let header = LocalVaultHeaderInfo {
            vault_id: "0123456789abcdef0123456789abcdef".to_string(),
            format_major: 1,
            format_minor: 0,
            compression: "gzip".to_string(),
            requires_key_file: true,
            kdf_params: LocalVaultKdfInfo {
                algorithm: "argon2id".to_string(),
                iterations: 3,
                memory_mib: 64,
                parallelism: 4,
                within_limits: true,
            },
        };
        let header_val = serde_json::to_value(&header).unwrap();
        assert_eq!(header_val["formatMajor"], 1);
        assert_eq!(header_val["kdfParams"]["memoryMib"], 64);
        assert_eq!(header_val["kdfParams"]["withinLimits"], true);

        let _create = LocalVaultCreateInput {
            target_path: "/tmp/v.keysmith".to_string(),
            name: "Vault".to_string(),
            master_password: "pw".to_string(),
            key_file_path: None,
            generate_key_file_path: None,
            kdf_iterations: Some(3),
            kdf_memory_mib: Some(64),
            kdf_parallelism: Some(4),
        };
        let _open = LocalVaultOpenInput {
            target_path: "/tmp/v.keysmith".to_string(),
            master_password: "pw".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        };
        let _chg = LocalVaultChangeCredentialsInput {
            old_master_password: "old".to_string(),
            old_key_file_path: None,
            new_master_password: "new".to_string(),
            new_key_file_path: None,
            kdf_iterations: None,
            kdf_memory_mib: None,
            kdf_parallelism: None,
        };
        let _sync_res = LocalSyncResult {
            merged: true,
            conflict_count: 1,
            conflict_copies: vec!["copy.keysmith".to_string()],
            revision: 5,
            sync_state: LocalSyncState::ConflictCopiesFound,
        };
        let _prof = LocalVaultProfile {
            vault_id: "0123456789abcdef0123456789abcdef".to_string(),
            display_name: "Vault".to_string(),
            target_path: "/tmp/v.keysmith".to_string(),
            target_bookmark_base64: None,
            last_opened_at: "2026-11-29T12:00:00.000Z".to_string(),
            last_target_sha256: None,
            pending_push: false,
            biometric_enabled: false,
            auto_lock_minutes: None,
            clipboard_clear_seconds: None,
        };
    }

    struct MemBiometricStore {
        keys: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }
    impl MemBiometricStore {
        fn new() -> Self {
            Self {
                keys: std::sync::Mutex::new(std::collections::HashMap::new()),
            }
        }
    }
    impl BiometricKeyStore for MemBiometricStore {
        fn is_available(&self) -> bool {
            true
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
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
            self.keys
                .lock()
                .unwrap()
                .get(account_id)
                .cloned()
                .map(zeroize::Zeroizing::new)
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

    #[tokio::test]
    async fn local_vault_app_core_crud_travel_mode_biometric_attachments_and_sync() {
        let dir = std::env::temp_dir().join(format!(
            "keysmith-appcore-local-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let app_dir = dir.join("app_data");
        std::fs::create_dir_all(&app_dir).unwrap();
        let target = dir.join("vaults").join("primary.keysmith");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();

        let bio = Arc::new(MemBiometricStore::new());
        let storage = Storage::open(&app_dir.join("keysmith.db")).unwrap();
        let core = AppCore::with_storage(
            storage,
            Arc::clone(&bio) as Arc<dyn BiometricKeyStore>,
            Arc::new(NoopClipboardManager),
        )
        .unwrap();

        // 1. Create local vault
        let session = core
            .local_vault_create(LocalVaultCreateInput {
                target_path: target.to_string_lossy().to_string(),
                name: "Local Primary".to_string(),
                master_password: "local-master-password".to_string(),
                key_file_path: None,
                generate_key_file_path: None,
                kdf_iterations: Some(1),
                kdf_memory_mib: Some(16),
                kdf_parallelism: Some(1),
            })
            .await
            .unwrap();
        assert_eq!(session.mode, AccountMode::Local);
        assert_eq!(session.status, crate::domain::AuthStatus::Unlocked);
        assert!(!session.favicon_enabled);
        let vault_id_hex = session.local.as_ref().unwrap().vault_id.clone();

        // §2.5 Favicon fetching is OFF by default in local mode
        assert_eq!(core.favicon_fetch("github.com").await.unwrap(), None);

        // 2. Category B: Create a second vault (not travel-safe) and items in both vaults
        let secret_vault = core
            .vault_create("Private Vault", Some("#111111"), Some("lock"))
            .await
            .unwrap();
        assert!(!secret_vault.travel_safe);

        let safe_item = core
            .item_create(ItemDraft {
                vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
                title: "Public Travel Item".to_string(),
                category: ItemCategory::Login,
                ..Default::default()
            })
            .await
            .unwrap();
        let hidden_item = core
            .item_create(ItemDraft {
                vault_id: secret_vault.id.clone(),
                title: "Hidden Secret Item".to_string(),
                category: ItemCategory::Login,
                ..Default::default()
            })
            .await
            .unwrap();

        // Attachment upload/download & generator history
        let att = core
            .attachment_upload(&safe_item.id, "note.txt", &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"hello attachment"))
            .await
            .unwrap();
        let dl = core.attachment_download(&safe_item.id, &att.id).await.unwrap();
        assert_eq!(dl.file_name, "note.txt");
        core.generator_history_record("GenPass!123", "password", 72, Some("test"))
            .unwrap();
        assert_eq!(core.generator_history_list().unwrap().len(), 1);

        // Emergency Kit PDF works in local mode
        let kit = core.vault_export_emergency_kit().unwrap();
        assert!(kit.file_name.ends_with(".pdf"));
        let kit_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &kit.content).unwrap();
        assert!(kit_bytes.starts_with(b"%PDF-1.4"));

        // 3. §2.2.4 Travel mode acts strictly as a view filter; saving in travel mode preserves hidden items on disk!
        let travel_session = core
            .session_update_preferences(crate::domain::SessionPreferencesPatch {
                travel_mode: Some(true),
                biometric_enabled: Some(true),
                ..Default::default()
            })
            .unwrap();
        assert!(travel_session.travel_mode);
        assert!(travel_session.biometric_enabled);
        assert_eq!(core.vault_list().unwrap().len(), 1);
        assert_eq!(core.item_list(ItemFilter::default()).unwrap().len(), 1);
        assert!(core.item_get(&hidden_item.id).unwrap().is_none());

        // Edit the visible item while travel mode is ON and sync to target
        let mut edit_draft = safe_item.to_draft();
        edit_draft.title = "Updated Travel Item".to_string();
        core.item_update(&safe_item.id, edit_draft).await.unwrap();
        assert_eq!(
            core.local_vault_get_item_history(&safe_item.id)
                .unwrap()
                .len(),
            1
        );
        let sync_res = core.local_vault_sync_now(None, None, None).await.unwrap();
        assert_eq!(sync_res.sync_state, LocalSyncState::Synced);

        // Verify biometric key stored under local:<vaultIdHex> is 32 bytes (not 64!)
        let stored_bio_key = bio
            .keys
            .lock()
            .unwrap()
            .get(&format!("local:{vault_id_hex}"))
            .cloned()
            .unwrap();
        assert_eq!(stored_bio_key.len(), 32);

        // Turn travel mode off -> hidden item is still there!
        core.session_update_preferences(crate::domain::SessionPreferencesPatch {
            travel_mode: Some(false),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(core.vault_list().unwrap().len(), 2);
        assert!(core.item_get(&hidden_item.id).unwrap().is_some());

        // 4. Lock & unlock via biometric (32B Km) -> hidden item intact from disk!
        core.session_lock("manual").unwrap();
        assert_eq!(
            core.session_get_state().status,
            crate::domain::AuthStatus::Locked
        );
        let bio_unlocked = core
            .local_vault_unlock_biometric(Some(&vault_id_hex), None)
            .await
            .unwrap();
        assert_eq!(bio_unlocked.status, crate::domain::AuthStatus::Unlocked);
        assert!(core.item_get(&hidden_item.id).unwrap().is_some());

        // 5. Inspect header & remove profile (keeps target file intact!)
        let hdr = core
            .local_vault_inspect_header(&target.to_string_lossy())
            .unwrap();
        assert_eq!(hdr.vault_id, vault_id_hex);
        assert_eq!(core.local_vault_list_profiles().unwrap().len(), 1);
        core.local_vault_remove_profile(&vault_id_hex).unwrap();
        assert!(core.local_vault_list_profiles().unwrap().is_empty());
        assert!(target.exists(), "removing profile must never delete sync target");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_mode_allows_cloud_auth_and_transitions_to_cloud_on_login() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk = crate::crypto::derive_master_key("CloudPass123!", "u@example.com", &kdf).unwrap();
        let smk = crate::crypto::stretch_master_key(&mk).unwrap();
        let usk = crate::crypto::UserSymmetricKey::generate();
        let protected = crate::crypto::protect_user_symmetric_key(&usk, &smk).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let protected_clone = protected.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();

                let (status, body) = if req.starts_with("GET /api/config") {
                    (
                        "200 OK",
                        r#"{"version":"2025.1.0","settings":{"disableUserRegistration":false}}"#
                            .to_string(),
                    )
                } else if req.starts_with("POST /identity/accounts/prelogin") {
                    (
                        "200 OK",
                        r#"{"kdf":0,"kdfIterations":5000,"kdfMemory":null,"kdfParallelism":null}"#
                            .to_string(),
                    )
                } else if req.starts_with("POST /identity/connect/token") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "access_token": "tok-access",
                            "expires_in": 3600,
                            "token_type": "Bearer",
                            "refresh_token": "tok-refresh",
                            "Key": protected_clone
                        })
                        .to_string(),
                    )
                } else if req.starts_with("GET /api/sync") {
                    (
                        "200 OK",
                        r#"{"profile":{"id":"cloud-acc-1","email":"u@example.com","name":"Cloud User"},"folders":[],"collections":[],"ciphers":[],"organizations":[],"sends":[]}"#
                            .to_string(),
                    )
                } else if req.starts_with("GET /api/accounts/revision-date") {
                    ("200 OK", "1700000000000".to_string())
                } else {
                    ("404 Not Found", "{}".to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let core = make_local_mode_core();
        assert_eq!(core.session_get_state().mode, AccountMode::Local);

        // 1. Stateless server probe & prelogin succeed while in Local mode without altering local session
        let check = core.auth_check_server(&base_url).await.unwrap();
        assert!(check.ok);
        assert_eq!(check.version, "2025.1.0");
        let prelogin = core.auth_prelogin(&base_url, "u@example.com").await.unwrap();
        assert_eq!(prelogin.kdf_iterations, 5_000);
        assert_eq!(core.session_get_state().mode, AccountMode::Local);

        // 2. Failed login (e.g. validation error before network) preserves active Local mode
        let bad_login = core.auth_login(&base_url, "", "CloudPass123!", None).await;
        assert!(bad_login.is_err());
        assert_eq!(core.session_get_state().mode, AccountMode::Local);
        assert!(core.session_get_state().local.is_some());

        // 3. Successful Cloud login from Local mode transitions cleanly to AccountMode::Cloud
        let cloud_session = core
            .auth_login(&base_url, "u@example.com", "CloudPass123!", None)
            .await
            .unwrap();
        assert_eq!(cloud_session.mode, AccountMode::Cloud);
        assert_eq!(cloud_session.status, crate::domain::AuthStatus::Unlocked);
        assert!(cloud_session.local.is_none());
        assert_eq!(cloud_session.email, "u@example.com");
        assert_eq!(cloud_session.account_id, "cloud-acc-1");

        drop(server_task);
    }

    #[tokio::test]
    async fn local_vault_switch_and_startup_restore_and_kdbx_source_import() {
        let dir = std::env::temp_dir().join(format!("ks-switch-test-{}", crate::domain::codec::new_uuid()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.sqlite");
        let path_a = dir.join("vault_a.keysmith");
        let path_b = dir.join("vault_b.keysmith");
        let key_b = dir.join("vault_b.key.xml");

        let bio = Arc::new(MemBiometricStore::new());
        let storage = Storage::open(&db_path).unwrap();
        let core = AppCore::with_storage(
            storage,
            Arc::clone(&bio) as Arc<dyn BiometricKeyStore>,
            Arc::new(NoopClipboardManager),
        )
        .unwrap();

        // Create two local vaults: A (password-only) and B (password + generated key file + biometric)
        let ses_a = core
            .local_vault_create(LocalVaultCreateInput {
                target_path: path_a.to_string_lossy().to_string(),
                name: "Vault Alpha".to_string(),
                master_password: "AlphaPassword123!".to_string(),
                key_file_path: None,
                generate_key_file_path: None,
                kdf_iterations: Some(1),
                kdf_memory_mib: Some(16),
                kdf_parallelism: Some(1),
            })
            .await
            .unwrap();
        let id_a = ses_a.local.as_ref().unwrap().vault_id.clone();

        let ses_b = core
            .local_vault_create(LocalVaultCreateInput {
                target_path: path_b.to_string_lossy().to_string(),
                name: "Vault Beta".to_string(),
                master_password: "BetaPassword123!".to_string(),
                key_file_path: None,
                generate_key_file_path: Some(key_b.to_string_lossy().to_string()),
                kdf_iterations: Some(1),
                kdf_memory_mib: Some(16),
                kdf_parallelism: Some(1),
            })
            .await
            .unwrap();
        let id_b = ses_b.local.as_ref().unwrap().vault_id.clone();
        core.session_update_preferences(crate::domain::SessionPreferencesPatch {
            biometric_enabled: Some(true),
            ..Default::default()
        })
        .unwrap();

        // Save a Cloud account to test Local <-> Cloud switching
        let kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk = crate::crypto::derive_master_key("CloudPass123!", "c@example.com", &kdf).unwrap();
        let smk = crate::crypto::stretch_master_key(&mk).unwrap();
        let usk = crate::crypto::UserSymmetricKey::generate();
        let protected = crate::crypto::protect_user_symmetric_key(&usk, &smk).unwrap();
        core.storage
            .upsert_account(&crate::storage::StoredAccount::default_prefs(
                "cloud-1".to_string(),
                "https://vault.example.com".to_string(),
                "c@example.com".to_string(),
                "Cloud One".to_string(),
                0,
                5_000,
                None,
                None,
                protected,
                "dev-1".to_string(),
            ))
            .unwrap();

        // 1. Switch from B to A -> enters Locked local state for A cleanly
        let switched_a = core.local_vault_switch(&id_a).unwrap();
        assert_eq!(switched_a.mode, AccountMode::Local);
        assert_eq!(switched_a.status, crate::domain::AuthStatus::Locked);
        assert_eq!(switched_a.local.as_ref().unwrap().vault_id, id_a);
        assert!(!switched_a.local.as_ref().unwrap().requires_key_file);
        assert!(!switched_a.biometric_enabled);
        assert!(core.vault_list().is_err(), "unlocked memory must be zeroized on switch");

        // 2. Switch to Cloud account -> enters Locked Cloud mode
        let switched_cloud = core.account_switch("cloud-1").unwrap();
        assert_eq!(switched_cloud.mode, AccountMode::Cloud);
        assert_eq!(switched_cloud.status, crate::domain::AuthStatus::Locked);
        assert!(switched_cloud.local.is_none());
        assert_eq!(switched_cloud.account_id, "cloud-1");

        // 3. Switch back to B -> restores B metadata, requires_key_file=true, biometric=true
        let switched_b = core.local_vault_switch(&id_b).unwrap();
        assert_eq!(switched_b.mode, AccountMode::Local);
        assert_eq!(switched_b.status, crate::domain::AuthStatus::Locked);
        assert_eq!(switched_b.local.as_ref().unwrap().vault_id, id_b);
        assert!(switched_b.local.as_ref().unwrap().requires_key_file);
        assert!(switched_b.biometric_enabled);

        // 4. Re-opening AppCore on same DB restores last active local vault (B) in Locked state
        drop(core);
        let storage2 = Storage::open(&db_path).unwrap();
        let core2 = AppCore::with_storage(
            storage2,
            Arc::clone(&bio) as Arc<dyn BiometricKeyStore>,
            Arc::new(NoopClipboardManager),
        )
        .unwrap();
        let restored = core2.session_get_state();
        assert_eq!(restored.mode, AccountMode::Local);
        assert_eq!(restored.status, crate::domain::AuthStatus::Locked);
        assert_eq!(restored.local.as_ref().unwrap().vault_id, id_b);
        assert!(restored.local.as_ref().unwrap().requires_key_file);

        // Unlock B via biometric and test vault_import_with_options (KDBX source_file_path + key file)
        core2
            .local_vault_unlock_biometric(Some(&id_b), None)
            .await
            .unwrap();

        let kdbx_path = dir.join("source.kdbx");
        let kdbx_kf_path = dir.join("source.key.xml");
        let kdbx_kf_bytes = b"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"01234567\">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Data></Key></KeyFile>";
        std::fs::write(&kdbx_kf_path, kdbx_kf_bytes).unwrap();
        let sample_vault = Vault {
            id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            name: "Personal".to_string(),
            icon: "user".to_string(),
            color: "#0572EC".to_string(),
            is_default: true,
            is_organization: false,
            travel_safe: true,
            item_count: 1,
        };
        let sample_item = ItemDetail {
            id: "kdbx-1".to_string(),
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            title: "Imported KDBX Entry".to_string(),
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
                    id: "s1".to_string(),
                    title: "Creds".to_string(),
                    fields: vec![ItemField {
                        id: "u1".to_string(),
                        label: "Username".to_string(),
                        field_type: FieldType::Text,
                        value: "alice@example.com".to_string(),
                        sensitive: false,
                        copyable: true,
                        purpose: Some(FieldPurpose::Username),
                        linked_id: None,
                    }],
                }],
                passkeys: Vec::new(),
                notes: "from kdbx".to_string(),
                password_history: Vec::new(),
                watchtower: WatchtowerFlags::default(),
                archived: false,
                reprompt: false,
                sso_provider: None,
                linked_item_ids: Vec::new(),
                attachments: Vec::new(),
                created_at: "2026-11-29T00:00:00Z".to_string(),
                updated_at: "2026-11-29T00:00:00Z".to_string(),
                extra: Default::default(),
            },
        };
        let exported = crate::importers::export_items_to_kdbx(
            &[sample_item],
            &[sample_vault],
            "KdbxSourcePass1!",
            Some(kdbx_kf_bytes),
        )
        .unwrap();
        std::fs::write(&kdbx_path, &exported.kdbx_bytes).unwrap();

        // Reject non-KDBX formats when using source_file_path
        let bad_fmt = core2
            .vault_import_with_options(
                "bitwarden_json",
                "",
                false,
                None,
                None,
                None,
                None,
                Some(&kdbx_path.to_string_lossy()),
                None,
            )
            .await;
        assert!(bad_fmt.is_err());

        // Reject non-KDBX magic bytes on source_file_path
        let fake_kdbx = dir.join("fake.kdbx");
        std::fs::write(&fake_kdbx, b"not-a-kdbx-file").unwrap();
        let bad_magic = core2
            .vault_import_with_options(
                "kdbx",
                "",
                true,
                None,
                Some("KdbxSourcePass1!"),
                Some(&kdbx_kf_path.to_string_lossy()),
                None,
                Some(&fake_kdbx.to_string_lossy()),
                None,
            )
            .await;
        assert!(bad_magic.is_err());

        // Valid KDBX import via source_file_path + key file path
        let summary = core2
            .vault_import_with_options(
                "kdbx",
                "",
                true,
                None,
                Some("KdbxSourcePass1!"),
                Some(&kdbx_kf_path.to_string_lossy()),
                None,
                Some(&kdbx_path.to_string_lossy()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(summary.imported_items, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kdbx_preview_selective_import_keyfile_only_and_folder_filtered_export() {
        let dir = std::env::temp_dir().join(format!("ks-kdbx-sel-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.sqlite");
        let bio = Arc::new(MemBiometricStore::new());
        let storage = Storage::open(&db_path).unwrap();
        let core = AppCore::with_storage(
            storage,
            Arc::clone(&bio) as Arc<dyn BiometricKeyStore>,
            Arc::new(NoopClipboardManager),
        )
        .unwrap();

        let vault_key_path = dir.join("vault.key.xml");
        let kdbx_kf_path = dir.join("kdbx.key.xml");
        let kdbx_kf_bytes = b"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"01234567\">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Data></Key></KeyFile>";
        std::fs::write(&kdbx_kf_path, kdbx_kf_bytes).unwrap();

        // Build multi-folder KDBX protected ONLY by keyfile (empty password)
        let v_work = Vault {
            id: "v-work".to_string(),
            name: "Work".to_string(),
            icon: "briefcase".to_string(),
            color: "#0572EC".to_string(),
            is_default: false,
            is_organization: false,
            travel_safe: false,
            item_count: 2,
        };
        let v_finance = Vault {
            id: "v-finance".to_string(),
            name: "Finance".to_string(),
            icon: "wallet".to_string(),
            color: "#16A34A".to_string(),
            is_default: false,
            is_organization: false,
            travel_safe: false,
            item_count: 1,
        };
        let make_item = |id: &str, vault_id: &str, title: &str, user: &str| ItemDetail {
            id: id.to_string(),
            vault_id: vault_id.to_string(),
            title: title.to_string(),
            favorite: false,
            deleted_at: None,
            payload: ItemPayload {
                schema: ITEM_SCHEMA_V1.to_string(),
                category: ItemCategory::Login,
                subtitle: None,
                icon: None,
                tags: Vec::new(),
                urls: vec![crate::domain::ItemUrl {
                    id: "u1".to_string(),
                    uri: "https://example.com".to_string(),
                    label: None,
                    match_rule: crate::domain::UrlMatchRule::Domain,
                }],
                sections: vec![ItemSection {
                    id: "s1".to_string(),
                    title: "Creds".to_string(),
                    fields: vec![
                        ItemField {
                            id: "f-u".to_string(),
                            label: "Username".to_string(),
                            field_type: FieldType::Text,
                            value: user.to_string(),
                            sensitive: false,
                            copyable: true,
                            purpose: Some(FieldPurpose::Username),
                            linked_id: None,
                        },
                        ItemField {
                            id: "f-p".to_string(),
                            label: "Password".to_string(),
                            field_type: FieldType::Password,
                            value: "SuperSecret#99".to_string(),
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Password),
                            linked_id: None,
                        },
                    ],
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
                created_at: "2026-11-29T00:00:00Z".to_string(),
                updated_at: "2026-11-29T00:00:00Z".to_string(),
                extra: Default::default(),
            },
        };
        let kdbx_keyonly_path = dir.join("keyonly.kdbx");
        let exported_keyonly = crate::importers::export_items_to_kdbx(
            &[
                make_item("i1", "v-work", "Work Git", "dev@work.io"),
                make_item("i2", "v-work", "Work Jira", "pm@work.io"),
                make_item("i3", "v-finance", "Bank Portal", "alice@bank.com"),
            ],
            &[v_work, v_finance],
            "",
            Some(kdbx_kf_bytes),
        )
        .unwrap();
        std::fs::write(&kdbx_keyonly_path, &exported_keyonly.kdbx_bytes).unwrap();

        // 1. Preview works even BEFORE any vault is created/unlocked, with keyfile-only
        let preview = core
            .vault_import_preview(
                "kdbx",
                "",
                true,
                None,
                Some(&kdbx_kf_path.to_string_lossy()),
                None,
                Some(&kdbx_keyonly_path.to_string_lossy()),
            )
            .unwrap();
        assert_eq!(preview.items.len(), 3);
        assert_eq!(preview.vaults, vec!["Work".to_string(), "Finance".to_string()]);
        let work_git_idx = preview
            .items
            .iter()
            .find(|i| i.title == "Work Git")
            .unwrap()
            .index;

        // 2. Create a local vault WITH its own generated XML keyfile
        core.local_vault_create(LocalVaultCreateInput {
            target_path: dir.join("local.keysmith").to_string_lossy().to_string(),
            name: "Primary Local".to_string(),
            master_password: "LocalMasterPass#2026!".to_string(),
            key_file_path: None,
            generate_key_file_path: Some(vault_key_path.to_string_lossy().to_string()),
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();

        // 3. Reject empty selected_indices
        assert!(core
            .vault_import_with_options(
                "kdbx",
                "",
                true,
                None,
                None,
                Some(&kdbx_kf_path.to_string_lossy()),
                None,
                Some(&kdbx_keyonly_path.to_string_lossy()),
                Some(&[]),
            )
            .await
            .is_err());

        // 4. Import ONLY "Work Git"; "Finance" group must NOT be auto-created
        let imported = core
            .vault_import_with_options(
                "kdbx",
                "",
                true,
                None,
                None,
                Some(&kdbx_kf_path.to_string_lossy()),
                None,
                Some(&kdbx_keyonly_path.to_string_lossy()),
                Some(&[work_git_idx]),
            )
            .await
            .unwrap();
        assert_eq!(imported.imported_items, 1);
        assert_eq!(imported.imported_vaults, 1);

        let vaults = core.vault_list().unwrap();
        let work_vault = vaults.iter().find(|v| v.name == "Work").unwrap().clone();
        assert!(vaults.iter().all(|v| v.name != "Finance"));

        // Add another item into Other so we can verify folder-filtered KDBX export
        let other_vault = core.vault_create("Other", None, None).await.unwrap();
        let all_items = core.item_list(ItemFilter::default()).unwrap();
        assert_eq!(all_items.len(), 1);
        let mut personal_draft = core.item_get(&all_items[0].id).unwrap().unwrap().to_draft();
        personal_draft.id = None;
        personal_draft.title = "Other Item".to_string();
        personal_draft.vault_id = other_vault.id.clone();
        core.item_create(personal_draft).await.unwrap();

        // 5. Folder-filtered KDBX export with verify_key_file_path + export_key_file_path (keyfile-only KDBX)
        let export_kf_path = dir.join("out.key.xml");
        std::fs::write(&export_kf_path, kdbx_kf_bytes).unwrap();
        let exp = core
            .vault_export_with_options(
                "kdbx",
                "LocalMasterPass#2026!",
                None,
                VaultExportOptions {
                    vault_ids: Some(vec![work_vault.id.clone()]),
                    verify_key_file_path: Some(vault_key_path.to_string_lossy().to_string()),
                    verify_key_file_bytes_base64: None,
                    export_key_file_path: Some(export_kf_path.to_string_lossy().to_string()),
                    export_key_file_bytes_base64: None,
                },
            )
            .await
            .unwrap();
        let exp_bytes = B64.decode(&exp.content).unwrap();
        let re_parsed =
            crate::importers::parse_kdbx_bytes(&exp_bytes, None, Some(kdbx_kf_bytes)).unwrap();
        assert_eq!(re_parsed.items.len(), 1);
        assert_eq!(re_parsed.items[0].1.title, "Work Git");
        assert_eq!(re_parsed.vaults, vec!["Work".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
