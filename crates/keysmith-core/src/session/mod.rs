use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use base64::{
    engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use chrono::{DateTime, Duration, Utc};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    decrypt_bytes_authenticated, decrypt_org_symmetric_key, derive_master_key,
    derive_master_password_hash, derive_send_key, encrypt_bytes, encrypt_send_buffer,
    generate_rsa_keypair, generate_send_seed, normalize_email, protect_user_symmetric_key,
    stretch_master_key, unprotect_user_symmetric_key, KdfConfig, UserSymmetricKey,
};
use crate::domain::codec::{
    cipher_to_item, collection_to_vault, decode_send_dto, draft_to_cipher, encode_send_payload,
    encode_vault_meta, encode_vault_name, folder_to_vault, new_uuid,
};
use crate::domain::{
    format_size_bytes, item_to_summary, AccountProfileResponse, AccountSummary, AppSettings,
    AppSettingsPatch, AttachmentDownloadResult, AuthStatus, CollectionInfo, ExportResult,
    FieldPurpose, FieldType, GeneratorHistoryEntry, GeneratorOptions, GeneratorResult,
    ImportSummary, ItemAttachment, ItemCategory, ItemDetail, ItemDraft, ItemFilter, ItemStats,
    ItemSummary, LocalSnapshotInfo, MaskedEmailConfig, OrganizationInfo, SendCreateFileInput,
    SendCreateTextInput, SendItem, SendType, SendUpdateInput, ServerCheckResult,
    SessionPreferencesPatch, SessionState, SortBy, SshIdentity, SshKeyPair, SyncStateKind,
    SyncStatus, TagCount, TotpCode, Vault, WatchtowerFlagsPatch, WatchtowerReport,
    DEFAULT_PERSONAL_VAULT_ID, DEFAULT_QUICK_ACCESS_SHORTCUT,
};
use crate::error::CoreError;
use crate::generator::{generate_masked_email, generate_secret};
use crate::importers::{
    build_export_content, decrypt_and_parse_keysmith_bundle, generate_emergency_kit_pdf,
    parse_import_payload_with_auth, EmergencyKitInput,
};
use crate::protocol::{
    validate_favicon_host, CipherDto, CollectionDto, FolderDto, OrganizationDto,
    RegisterKeysRequest, RegisterRequest, SendDto, SendFileDto, VaultwardenClient,
};
use crate::search::score_search_query;
use crate::ssh::{
    ssh_fingerprint_from_public, ssh_generate_ed25519, ssh_sign_ed25519, ssh_sign_openssh,
    SshSignatureOutput,
};
use crate::storage::{
    new_device_identifier, Storage, StoredAccount, StoredCipher, StoredGeneratorHistory,
    StoredLocalAttachment, StoredSnapshot, StoredVault,
};
use crate::totp::{compute_totp, parse_totp_qr_image};
use crate::traits::{BiometricKeyStore, ClipboardManager};
use crate::watchtower::{check_hibp_breached_sha1_hashes, run_watchtower_audit};

const KEYSMITH_ACCOUNT_RP_ID: &str = "keysmith.local";

fn has_sufficient_master_password_complexity(pw: &str) -> bool {
    let has_lower = pw.chars().any(|c| c.is_lowercase());
    let has_upper = pw.chars().any(|c| c.is_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_other = pw
        .chars()
        .any(|c| !c.is_lowercase() && !c.is_uppercase() && !c.is_ascii_digit());
    let classes = u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_other);
    classes >= 2
}

fn encrypt_session_token_opt(
    usk: &UserSymmetricKey,
    token: Option<&str>,
) -> Result<Option<String>, CoreError> {
    match token.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) if raw.starts_with("2.") && raw.contains('|') => Ok(Some(raw.to_string())),
        Some(raw) => Ok(Some(usk.encrypt_string(raw)?)),
        None => Ok(None),
    }
}

/// Decrypt an account token stored in SQLite (`2.<iv>|<ct>|<mac>`).
/// If a legacy plaintext JWT is found (migration from <= v0.1.4), returns its plaintext in memory
/// along with the newly Type-2 encrypted ciphertext so unlock immediately upgrades SQLite on disk.
fn decrypt_or_migrate_session_token(
    usk: &UserSymmetricKey,
    stored: Option<&str>,
) -> (Option<Zeroizing<String>>, bool, Option<String>) {
    let Some(raw) = stored.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, false, None);
    };
    if raw.starts_with("2.") {
        match usk.decrypt_string_authenticated(raw) {
            Ok(plain) => (Some(plain), false, Some(raw.to_string())),
            Err(_) => (None, false, None),
        }
    } else if raw.starts_with("0.") {
        // Reject unauthenticated Type 0 token ciphertext
        (None, true, None)
    } else {
        // Legacy plaintext token: upgrade to Type 2 EncString
        let encrypted = usk.encrypt_string(raw).ok();
        (Some(Zeroizing::new(raw.to_string())), true, encrypted)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TravelStashVault {
    id: String,
    account_id: String,
    name_enc: String,
    revision_date: String,
    dirty_op: Option<String>,
    is_organization: bool,
    organization_id: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TravelStashCipher {
    raw_json: String,
    dirty_op: Option<String>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct TravelStashBundle {
    vaults: Vec<TravelStashVault>,
    ciphers: Vec<TravelStashCipher>,
}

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

struct UnlockedMemory {
    usk: UserSymmetricKey,
    access_token: Option<Zeroizing<String>>,
    refresh_token: Option<Zeroizing<String>>,
    org_keys: HashMap<String, UserSymmetricKey>,
    ciphers: HashMap<String, CipherDto>,
    items: HashMap<String, ItemDetail>,
    vaults: Vec<Vault>,
    organizations: Vec<OrganizationInfo>,
    sends: HashMap<String, SendItem>,
    send_dtos: HashMap<String, SendDto>,
    send_seeds: HashMap<String, Zeroizing<[u8; 16]>>,
    hibp_breached: Option<HashSet<String>>,
    hibp_checked_at: Option<String>,
}

impl Drop for UnlockedMemory {
    fn drop(&mut self) {
        self.access_token.take();
        self.refresh_token.take();
        for item in self.items.values_mut() {
            item.title.zeroize();
            item.payload.notes.zeroize();
            for sec in &mut item.payload.sections {
                for field in &mut sec.fields {
                    field.value.zeroize();
                }
            }
            for hist in &mut item.payload.password_history {
                hist.value.zeroize();
            }
            for pk in &mut item.payload.passkeys {
                pk.private_key_pkcs8.zeroize();
            }
        }
        for send in self.sends.values_mut() {
            send.name.zeroize();
            if let Some(ref mut t) = send.text {
                t.zeroize();
            }
            if let Some(ref mut n) = send.notes {
                n.zeroize();
            }
            send.share_url.zeroize();
        }
        self.items.clear();
        self.ciphers.clear();
        self.org_keys.clear();
        self.vaults.clear();
        self.organizations.clear();
        self.sends.clear();
        self.send_dtos.clear();
        self.send_seeds.clear();
    }
}

struct CoreState {
    account: Option<StoredAccount>,
    unlocked: Option<UnlockedMemory>,
    sync_status: SyncStatus,
    last_activity: Instant,
    last_server_revision: Option<String>,
}

/// Primary zero-knowledge engine facade exposed to desktop/mobile/CLI shells.
pub struct AppCore {
    storage: Storage,
    client: VaultwardenClient,
    biometric: Arc<dyn BiometricKeyStore>,
    clipboard: Arc<dyn ClipboardManager>,
    state: RwLock<CoreState>,
    sync_lock: AsyncMutex<()>,
    defer_remote_sync: AtomicBool,
}

impl AppCore {
    pub fn new(
        biometric: Arc<dyn BiometricKeyStore>,
        clipboard: Arc<dyn ClipboardManager>,
    ) -> Result<Self, CoreError> {
        let storage = Storage::open_default()?;
        Self::with_storage(storage, biometric, clipboard)
    }

    pub fn with_storage(
        storage: Storage,
        biometric: Arc<dyn BiometricKeyStore>,
        clipboard: Arc<dyn ClipboardManager>,
    ) -> Result<Self, CoreError> {
        Self::with_storage_and_client_info(storage, biometric, clipboard, None)
    }

    pub fn with_storage_and_client_info(
        storage: Storage,
        biometric: Arc<dyn BiometricKeyStore>,
        clipboard: Arc<dyn ClipboardManager>,
        user_agent: Option<String>,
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

        let client = VaultwardenClient::with_user_agent(user_agent.as_deref());
        if let Some(ref acc) = account {
            let allow_http = all_settings
                .get(&format!("allow_insecure_http:{}", acc.id))
                .map(|v| v == "true")
                .unwrap_or(false);
            if allow_http {
                client.allow_insecure_origin(&acc.server_url);
            }
        }

        Ok(Self {
            storage,
            client,
            biometric,
            clipboard,
            state: RwLock::new(CoreState {
                account,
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
            }),
            sync_lock: AsyncMutex::new(()),
            defer_remote_sync: AtomicBool::new(false),
        })
    }

    /// When enabled (e.g., in iOS AutoFill extension), mutations persist encrypted to local SQLite
    /// with a `pending_op` without waiting for network round-trips.
    pub fn set_defer_remote_sync(&self, defer: bool) {
        self.defer_remote_sync.store(defer, Ordering::Relaxed);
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

    fn build_session_state(guard: &CoreState, biometric_available: bool) -> SessionState {
        let status = match (&guard.account, &guard.unlocked) {
            (None, _) => AuthStatus::Unauthenticated,
            (Some(_), None) => AuthStatus::Locked,
            (Some(_), Some(_)) => AuthStatus::Unlocked,
        };
        match &guard.account {
            Some(acc) => SessionState {
                account_id: acc.id.clone(),
                status,
                email: acc.email.clone(),
                display_name: if acc.display_name.is_empty() {
                    acc.email
                        .split('@')
                        .next()
                        .unwrap_or("Keysmith User")
                        .to_string()
                } else {
                    acc.display_name.clone()
                },
                server_url: acc.server_url.clone(),
                biometric_enabled: acc.biometric_enabled && biometric_available,
                auto_lock_minutes: acc.auto_lock_minutes,
                auto_lock_seconds: acc.auto_lock_seconds,
                clipboard_clear_seconds: acc.clipboard_clear_seconds,
                last_sync_at: acc.last_sync_at.clone().unwrap_or_default(),
                kdf_type: KdfConfig {
                    kdf: acc.kdf_type,
                    kdf_iterations: acc.kdf_iterations,
                    kdf_memory: acc.kdf_memory,
                    kdf_parallelism: acc.kdf_parallelism,
                }
                .label()
                .to_string(),
                close_to_tray: acc.close_to_tray,
                lock_on_sleep: acc.lock_on_sleep,
                screen_capture_protected: acc.screen_capture_protected,
                vibrancy_enabled: acc.vibrancy_enabled,
                favicon_enabled: acc.favicon_enabled,
                quick_access_shortcut: acc.quick_access_shortcut.clone(),
                biometric_max_days: acc.biometric_max_days,
                launch_at_login: acc.launch_at_login,
                travel_mode: acc.travel_mode,
                trash_auto_purge_days: acc.trash_auto_purge_days,
                ssh_biometric_confirm: acc.ssh_biometric_confirm,
            },
            None => SessionState {
                account_id: String::new(),
                status: AuthStatus::Unauthenticated,
                email: String::new(),
                display_name: String::new(),
                server_url: String::new(),
                biometric_enabled: false,
                auto_lock_minutes: 15,
                auto_lock_seconds: None,
                clipboard_clear_seconds: 30,
                last_sync_at: String::new(),
                kdf_type: "Argon2id".to_string(),
                close_to_tray: true,
                lock_on_sleep: true,
                screen_capture_protected: false,
                vibrancy_enabled: true,
                favicon_enabled: true,
                quick_access_shortcut: DEFAULT_QUICK_ACCESS_SHORTCUT.to_string(),
                biometric_max_days: 7,
                launch_at_login: false,
                travel_mode: false,
                trash_auto_purge_days: 30,
                ssh_biometric_confirm: false,
            },
        }
    }

    fn load_unlocked_from_storage_sync(
        storage: &Storage,
        account_id: &str,
        server_url: &str,
        usk: UserSymmetricKey,
    ) -> Result<UnlockedMemory, CoreError> {
        let stored_vaults = storage.list_vaults(account_id)?;
        let stored_ciphers = storage.list_ciphers(account_id)?;
        let stored_sends = storage.list_sends(account_id)?;
        let stored_orgs = storage.list_organizations(account_id)?;
        let raw_settings = storage.get_all_app_settings().unwrap_or_default();
        let acc_record = storage.load_account_by_id(account_id)?;
        let travel_mode = acc_record.as_ref().map(|a| a.travel_mode).unwrap_or(false);
        let enc_priv_opt = acc_record.as_ref().and_then(|a| a.encrypted_private_key.clone());
        let (access_token, access_migrated, new_enc_access) = decrypt_or_migrate_session_token(
            &usk,
            acc_record.as_ref().and_then(|a| a.access_token.as_deref()),
        );
        let (refresh_token, refresh_migrated, new_enc_refresh) = decrypt_or_migrate_session_token(
            &usk,
            acc_record.as_ref().and_then(|a| a.refresh_token.as_deref()),
        );
        if access_migrated || refresh_migrated {
            if let Some(mut upgraded) = acc_record.clone() {
                if access_migrated {
                    upgraded.access_token = new_enc_access;
                }
                if refresh_migrated {
                    upgraded.refresh_token = new_enc_refresh;
                }
                let _ = storage.upsert_account(&upgraded);
            }
        }
        let personal_travel_safe = raw_settings
            .get(&format!("personal_travel_safe:{account_id}"))
            .map(|v| v != "false")
            .unwrap_or(true);

        let mut org_keys: HashMap<String, UserSymmetricKey> = HashMap::new();
        if let Some(enc_priv) = enc_priv_opt.as_deref() {
            for org in &stored_orgs {
                if let Some(key_enc) = org.key_enc.as_deref().filter(|s| !s.trim().is_empty()) {
                    if let Ok(org_usk) = decrypt_org_symmetric_key(key_enc, enc_priv, &usk) {
                        org_keys.insert(org.id.clone(), org_usk);
                    }
                }
            }
        }

        let mut ciphers = HashMap::new();
        let mut items = HashMap::new();
        let mut counts_by_vault: HashMap<String, usize> = HashMap::new();

        for sc in stored_ciphers {
            if sc.dirty_op.as_deref() == Some("delete") {
                continue;
            }
            let dto: CipherDto = serde_json::from_str(&sc.raw_json)
                .map_err(|e| CoreError::Storage(format!("解析本地密文 JSON 失败: {e}")))?;
            let eff_usk = dto
                .organization_id
                .as_ref()
                .and_then(|oid| org_keys.get(oid))
                .unwrap_or(&usk);
            let item = cipher_to_item(&dto, eff_usk)?;
            if item.deleted_at.is_none() && !item.payload.archived {
                *counts_by_vault.entry(item.vault_id.clone()).or_insert(0) += 1;
            }
            ciphers.insert(dto.id.clone(), dto);
            items.insert(item.id.clone(), item);
        }

        let mut vaults = vec![Vault {
            id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            name: "个人".to_string(),
            icon: "user".to_string(),
            color: "#0572EC".to_string(),
            is_default: true,
            is_organization: false,
            travel_safe: personal_travel_safe,
            item_count: *counts_by_vault.get(DEFAULT_PERSONAL_VAULT_ID).unwrap_or(&0),
        }];

        let mut collections_by_org: HashMap<String, Vec<CollectionInfo>> = HashMap::new();
        for sv in stored_vaults {
            if sv.dirty_op.as_deref() == Some("delete") {
                continue;
            }
            let count = *counts_by_vault.get(&sv.id).unwrap_or(&0);
            if sv.is_organization {
                let eff_usk = sv
                    .organization_id
                    .as_ref()
                    .and_then(|oid| org_keys.get(oid))
                    .unwrap_or(&usk);
                let col = CollectionDto {
                    id: sv.id.clone(),
                    organization_id: sv.organization_id.clone(),
                    name: sv.name_enc,
                    read_only: false,
                    extra: Default::default(),
                };
                let mut vault = collection_to_vault(&col, eff_usk, count);
                vault.travel_safe = raw_settings
                    .get(&format!("vault_travel_safe:{account_id}:{}", sv.id))
                    .map(|v| v == "true")
                    .unwrap_or(false);
                if let Some(oid) = sv.organization_id.clone() {
                    collections_by_org.entry(oid.clone()).or_default().push(CollectionInfo {
                        id: col.id.clone(),
                        organization_id: oid,
                        name: vault.name.clone(),
                        read_only: false,
                    });
                }
                vaults.push(vault);
            } else {
                let dto = FolderDto {
                    id: sv.id.clone(),
                    name: sv.name_enc,
                    revision_date: Some(sv.revision_date),
                };
                let mut vault = folder_to_vault(&dto, &usk, count)?;
                if let Some(override_val) =
                    raw_settings.get(&format!("vault_travel_safe:{account_id}:{}", sv.id))
                {
                    vault.travel_safe = override_val == "true";
                }
                vaults.push(vault);
            }
        }

        if travel_mode {
            let safe_ids: HashSet<String> = vaults
                .iter()
                .filter(|v| v.travel_safe)
                .map(|v| v.id.clone())
                .collect();
            vaults.retain(|v| v.travel_safe);
            items.retain(|_, it| safe_ids.contains(&it.vault_id));
            ciphers.retain(|id, _| items.contains_key(id));
        }

        let organizations: Vec<OrganizationInfo> = stored_orgs
            .into_iter()
            .map(|o| OrganizationInfo {
                has_key: org_keys.contains_key(&o.id),
                collections: collections_by_org.remove(&o.id).unwrap_or_default(),
                id: o.id.clone(),
                name: if o.name.trim().is_empty() {
                    o.id
                } else {
                    o.name
                },
            })
            .collect();

        let mut sends = HashMap::new();
        let mut send_dtos = HashMap::new();
        let mut send_seeds = HashMap::new();
        for ss in stored_sends {
            if let Ok(dto) = serde_json::from_str::<SendDto>(&ss.raw_json) {
                if let Ok((item, seed)) = decode_send_dto(&dto, &usk, server_url) {
                    send_dtos.insert(dto.id.clone(), dto);
                    send_seeds.insert(item.id.clone(), seed);
                    sends.insert(item.id.clone(), item);
                }
            }
        }

        Ok(UnlockedMemory {
            usk,
            access_token,
            refresh_token,
            org_keys,
            ciphers,
            items,
            vaults,
            organizations,
            sends,
            send_dtos,
            send_seeds,
            hibp_breached: None,
            hibp_checked_at: None,
        })
    }

    fn recompute_vault_counts(unlocked: &mut UnlockedMemory) {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for item in unlocked.items.values() {
            if item.deleted_at.is_none() && !item.payload.archived {
                *counts.entry(item.vault_id.clone()).or_insert(0) += 1;
            }
        }
        for v in &mut unlocked.vaults {
            v.item_count = *counts.get(&v.id).unwrap_or(&0);
        }
    }

    fn sync_insecure_origin_policy(&self, account_id: &str, server_url: &str) {
        let allow_http = self
            .storage
            .get_all_app_settings()
            .ok()
            .and_then(|m| m.get(&format!("allow_insecure_http:{account_id}")).cloned())
            .map(|v| v == "true")
            .unwrap_or(false);
        if allow_http {
            self.client.allow_insecure_origin(server_url);
        }
    }

    fn has_online_session(&self) -> bool {
        self.read_state()
            .ok()
            .and_then(|g| {
                g.unlocked
                    .as_ref()
                    .and_then(|u| u.access_token.as_deref())
                    .map(|t| !t.trim().is_empty())
            })
            .unwrap_or(false)
    }

    /// Execute an authenticated Vaultwarden request; on HTTP 401 automatically refresh the token,
    /// persist encrypted tokens, update `CoreState`, and retry once.
    async fn with_fresh_token<T, F, Fut>(
        &self,
        account: &mut StoredAccount,
        op: F,
    ) -> Result<T, CoreError>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<T, CoreError>>,
    {
        let (token, refresh_tok, usk) = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::Unauthorized("保险库已锁定，无法访问会话令牌".to_string()))?;
            let tok = unlocked
                .access_token
                .as_ref()
                .map(|z| z.to_string())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| CoreError::Unauthorized("缺少访问令牌".to_string()))?;
            let rt = unlocked.refresh_token.as_ref().map(|z| z.to_string());
            (tok, rt, unlocked.usk.clone())
        };

        match op(token).await {
            Ok(val) => Ok(val),
            Err(CoreError::Unauthorized(msg)) => {
                let Some(rt) = refresh_tok.filter(|s| !s.trim().is_empty()) else {
                    return Err(CoreError::Unauthorized(msg));
                };
                let refreshed = self
                    .client
                    .refresh_token(&account.server_url, &rt)
                    .await?;
                let next_access_plain = refreshed.access_token.clone();
                let next_refresh_plain = refreshed.refresh_token.clone().unwrap_or(rt);

                account.access_token =
                    encrypt_session_token_opt(&usk, Some(&next_access_plain))?;
                account.refresh_token =
                    encrypt_session_token_opt(&usk, Some(&next_refresh_plain))?;
                self.storage.upsert_account(account)?;
                if let Ok(mut guard) = self.write_state() {
                    if let Some(cur) = &mut guard.account {
                        if cur.id == account.id {
                            cur.access_token = account.access_token.clone();
                            cur.refresh_token = account.refresh_token.clone();
                        }
                    }
                    if let Some(unlocked) = &mut guard.unlocked {
                        unlocked.access_token = Some(Zeroizing::new(next_access_plain));
                        unlocked.refresh_token = Some(Zeroizing::new(next_refresh_plain));
                    }
                }
                op(refreshed.access_token).await
            }
            Err(e) => Err(e),
        }
    }

    pub fn signalr_credentials(&self) -> Option<(String, String)> {
        self.signalr_credentials_with_policy()
            .map(|(url, tok, _)| (url, tok))
    }

    pub fn signalr_credentials_with_policy(&self) -> Option<(String, String, bool)> {
        let guard = self.read_state().ok()?;
        let acc = guard.account.as_ref()?;
        let unlocked = guard.unlocked.as_ref()?;
        let token = unlocked.access_token.as_ref()?.to_string();
        if token.trim().is_empty() {
            return None;
        }
        let allow_http = self.client.is_insecure_origin_allowed(&acc.server_url);
        Some((acc.server_url.clone(), token, allow_http))
    }

    pub fn set_signalr_connected(&self, connected: bool) {
        if let Ok(mut guard) = self.write_state() {
            guard.sync_status.signalr_connected = connected;
        }
    }

    pub fn is_auto_sync_enabled(&self) -> bool {
        self.app_settings_get()
            .map(|s| s.sync_mode != "manual")
            .unwrap_or(true)
    }

    fn persist_server_revision(&self, account_id: &str, rev: Option<String>) -> Option<String> {
        let clean = rev
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref val) = clean {
            let _ = self
                .storage
                .set_app_setting(&format!("server_revision:{account_id}"), val);
        }
        clean
    }

    fn mark_remote_mutation_synced(&self, account: &mut StoredAccount, guard: &mut CoreState) {
        let now = Utc::now().to_rfc3339();
        account.last_sync_at = Some(now.clone());
        let _ = self.storage.upsert_account(account);
        if let Some(cur) = &mut guard.account {
            if cur.id == account.id {
                cur.last_sync_at = Some(now.clone());
            }
        }
        guard.sync_status.last_sync_at = now;
        guard.sync_status.state = SyncStateKind::Idle;
        guard.sync_status.message = None;
    }

    pub async fn refresh_access_token(&self) -> Result<bool, CoreError> {
        let (mut account, rt, usk) = {
            let guard = self.read_state()?;
            let Some(acc) = guard.account.clone() else {
                return Ok(false);
            };
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(false);
            };
            let Some(rt) = unlocked
                .refresh_token
                .as_ref()
                .map(|z| z.to_string())
                .filter(|s| !s.trim().is_empty())
            else {
                return Ok(false);
            };
            (acc, rt, unlocked.usk.clone())
        };
        let refreshed = self
            .client
            .refresh_token(&account.server_url, &rt)
            .await?;
        let next_access_plain = refreshed.access_token;
        let next_refresh_plain = refreshed.refresh_token.unwrap_or(rt);

        account.access_token = encrypt_session_token_opt(&usk, Some(&next_access_plain))?;
        account.refresh_token = encrypt_session_token_opt(&usk, Some(&next_refresh_plain))?;
        self.storage.upsert_account(&account)?;
        let mut guard = self.write_state()?;
        if let Some(cur) = &mut guard.account {
            if cur.id == account.id {
                cur.access_token = account.access_token.clone();
                cur.refresh_token = account.refresh_token.clone();
            }
        }
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.access_token = Some(Zeroizing::new(next_access_plain));
            unlocked.refresh_token = Some(Zeroizing::new(next_refresh_plain));
        }
        Ok(true)
    }

    // --- Auth & Server ---

    pub async fn auth_check_server(&self, server_url: &str) -> Result<ServerCheckResult, CoreError> {
        self.auth_check_server_with_policy(server_url, false).await
    }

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

    pub async fn auth_prelogin(&self, server_url: &str, email: &str) -> Result<KdfConfig, CoreError> {
        self.auth_prelogin_with_policy(server_url, email, false).await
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
        self.auth_login_with_2fa(
            server_url,
            email,
            master_password,
            Some(0),
            two_factor_code,
            false,
            allow_insecure_http,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn auth_login_with_2fa(
        &self,
        server_url: &str,
        email: &str,
        master_password: &str,
        two_factor_provider: Option<u8>,
        two_factor_token: Option<&str>,
        two_factor_remember: bool,
        allow_insecure_http: bool,
    ) -> Result<SessionState, CoreError> {
        let normalized_email = normalize_email(email);
        if normalized_email.is_empty() || master_password.is_empty() {
            return Err(CoreError::Validation("请输入邮箱与主密码".to_string()));
        }
        let clean_url =
            VaultwardenClient::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let device_id = new_device_identifier();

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

        let token = self
            .client
            .login_password_with_2fa(
                &clean_url,
                &normalized_email,
                &mph,
                &device_id,
                two_factor_provider,
                two_factor_token,
                two_factor_remember,
                allow_insecure_http,
            )
            .await?;

        if allow_insecure_http && clean_url.starts_with("http://") {
            self.client.allow_insecure_origin(&clean_url);
        }

        let sync_resp = self.client.sync(&clean_url, &token.access_token).await?;

        let protected_key = token
            .key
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

        let initial_rev = self
            .client
            .get_revision_date(&account.server_url, &plain_access_for_rev)
            .await
            .ok();
        let stored_rev = self.persist_server_revision(&account.id, initial_rev);

        let mut guard = self.write_state()?;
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
        Ok(Self::build_session_state(&guard, self.biometric.is_available()))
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
        self.auth_register_with_hint(
            server_url,
            email,
            name,
            master_password,
            None,
            kdf_config,
            allow_insecure_http,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn auth_register_with_hint(
        &self,
        server_url: &str,
        email: &str,
        name: &str,
        master_password: &str,
        hint: Option<&str>,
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
        let hint_owned = hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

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
                master_password_hint: hint_owned,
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

    pub async fn auth_logout(&self, clear_local_cache: bool) -> Result<(), CoreError> {
        let account_id = {
            let mut guard = self.write_state()?;
            let id = guard.account.as_ref().map(|a| a.id.clone());
            guard.unlocked = None;
            guard.account = None;
            guard.last_server_revision = None;
            guard.sync_status = SyncStatus {
                state: SyncStateKind::Idle,
                pending_count: 0,
                last_sync_at: String::new(),
                message: None,
                signalr_connected: false,
            };
            id
        };

        if let Some(id) = account_id {
            let _ = self.biometric.delete_unlock_key(&id);
            let _ = self.storage.delete_app_setting(&format!("server_revision:{id}"));
            let _ = self.storage.delete_app_setting(&format!("allow_insecure_http:{id}"));
            self.storage.clear_account_data(&id, clear_local_cache)?;
        }

        // If another account remains saved locally, switch to it in Locked state
        if let Some(next_acc) = self.storage.load_primary_account()? {
            let next_active = self.storage.set_active_account(&next_acc.id)?;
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
        }
        Ok(())
    }

    // --- Multi-account ---

    pub fn account_list(&self) -> Result<Vec<AccountSummary>, CoreError> {
        let accounts = self.storage.list_accounts()?;
        Ok(accounts
            .into_iter()
            .map(|a| AccountSummary {
                id: a.id,
                email: a.email.clone(),
                display_name: if a.display_name.is_empty() {
                    a.email.split('@').next().unwrap_or("Keysmith User").to_string()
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
        Ok(Self::build_session_state(&guard, self.biometric.is_available()))
    }

    // --- Session & Lock State Machine ---

    pub fn session_get_state(&self) -> SessionState {
        match self.read_state() {
            Ok(guard) => Self::build_session_state(&guard, self.biometric.is_available()),
            Err(_) => SessionState {
                account_id: String::new(),
                status: AuthStatus::Unauthenticated,
                email: String::new(),
                display_name: String::new(),
                server_url: String::new(),
                biometric_enabled: false,
                auto_lock_minutes: 15,
                auto_lock_seconds: None,
                clipboard_clear_seconds: 30,
                last_sync_at: String::new(),
                kdf_type: "Argon2id".to_string(),
                close_to_tray: true,
                lock_on_sleep: true,
                screen_capture_protected: false,
                vibrancy_enabled: true,
                favicon_enabled: true,
                quick_access_shortcut: DEFAULT_QUICK_ACCESS_SHORTCUT.to_string(),
                biometric_max_days: 7,
                launch_at_login: false,
                travel_mode: false,
                trash_auto_purge_days: 30,
                ssh_biometric_confirm: false,
            },
        }
    }

    pub fn session_update_preferences(
        &self,
        patch: SessionPreferencesPatch,
    ) -> Result<SessionState, CoreError> {
        let mut guard = self.write_state()?;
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
                let lang = self
                    .app_settings_get()
                    .map(|s| s.language)
                    .unwrap_or_else(|_| "en".to_string());
                let reason = localized_biometric_reason(&lang, "unlock");
                self.biometric.verify_user(reason)?;
                self.biometric
                    .save_unlock_key(&account.id, &*unlocked.usk.to_bytes())?;
                account.biometric_enabled = true;
            } else {
                account.biometric_enabled = false;
                let _ = self.biometric.delete_unlock_key(&account.id);
            }
        }
        if let Some(mins) = patch.auto_lock_minutes {
            account.auto_lock_minutes = mins;
        }
        if let Some(secs) = patch.auto_lock_seconds {
            account.auto_lock_seconds = Some(secs);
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
                    let stash_enc = unlocked.usk.encrypt_string(&stash_json)?;
                    self.storage.set_app_setting(&stash_key, &stash_enc)?;

                    unlocked.vaults.retain(|v| v.travel_safe);
                    unlocked.items.retain(|_, it| safe_ids.contains(&it.vault_id));
                    unlocked
                        .ciphers
                        .retain(|id, _| unlocked.items.contains_key(id));
                    Self::recompute_vault_counts(unlocked);
                } else {
                    // Leaving Travel Mode: restore encrypted stash back into SQLite and reload unlocked memory
                    let usk = unlocked.usk.clone();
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
        Ok(Self::build_session_state(&guard, self.biometric.is_available()))
    }

    pub async fn session_unlock_password(
        &self,
        master_password: &str,
    ) -> Result<SessionState, CoreError> {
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

        {
            let mut guard = self.write_state()?;
            guard.account = Some(account);
            guard.unlocked = Some(unlocked);
            guard.last_activity = Instant::now();
        }
        let _ = self.purge_expired_trash().await;
        self.maybe_create_scheduled_snapshot();
        Ok(self.session_get_state())
    }

    pub async fn session_unlock_biometric(&self) -> Result<SessionState, CoreError> {
        self.session_unlock_biometric_with_reason(None).await
    }

    pub async fn session_unlock_biometric_with_reason(
        &self,
        custom_reason: Option<&str>,
    ) -> Result<SessionState, CoreError> {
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
        let storage = self.storage.clone();
        let account_id = account.id.clone();
        let server_url = account.server_url.clone();
        let prompt_lang = self
            .app_settings_get()
            .map(|s| s.language)
            .unwrap_or_else(|_| "en".to_string());
        let prompt_reason = match custom_reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => r.to_string(),
            None => localized_biometric_reason(&prompt_lang, "unlock").to_string(),
        };

        let unlocked = tokio::task::spawn_blocking(move || {
            let key_bytes = biometric.load_unlock_key(&account_id, &prompt_reason)?;
            let usk = UserSymmetricKey::from_bytes(&key_bytes)?;
            Self::load_unlocked_from_storage_sync(&storage, &account_id, &server_url, usk)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("Biometric unlock task failed: {e}")))??;

        let reloaded_acc = self
            .storage
            .load_account_by_id(&account.id)?
            .unwrap_or(account);
        self.sync_insecure_origin_policy(&reloaded_acc.id, &reloaded_acc.server_url);

        {
            let mut guard = self.write_state()?;
            guard.account = Some(reloaded_acc);
            guard.unlocked = Some(unlocked);
            guard.last_activity = Instant::now();
        }
        let _ = self.purge_expired_trash().await;
        self.maybe_create_scheduled_snapshot();
        Ok(self.session_get_state())
    }

    /// Verify biometric / OS user presence unconditionally (fail-closed) when unlocked.
    /// Does NOT require `biometric_enabled` (unlock-via-biometric) to be on.
    pub async fn session_verify_user_presence(
        &self,
        custom_reason: Option<&str>,
    ) -> Result<(), CoreError> {
        {
            let guard = self.read_state()?;
            if guard.account.is_none() {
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
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("No active account".to_string()))?;
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("Vault is locked".to_string()));
            }
            acc.biometric_enabled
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
        if guard.account.is_some() {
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
        let threshold_secs: u64 = match guard.account.as_ref() {
            Some(acc) => match acc.auto_lock_seconds {
                Some(s) if s <= 0 => return Ok(false),
                Some(s) => s as u64,
                None => {
                    if acc.auto_lock_minutes == 0 {
                        return Ok(false);
                    }
                    (acc.auto_lock_minutes as u64) * 60
                }
            },
            None => 15 * 60,
        };
        if guard.last_activity.elapsed().as_secs() >= threshold_secs {
            guard.unlocked = None;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(test)]
    pub fn force_last_activity_elapsed_for_test(&self, secs_ago: u64) {
        if let Ok(mut guard) = self.write_state() {
            guard.last_activity = Instant::now() - std::time::Duration::from_secs(secs_ago);
        }
    }

    // --- Vaults ---

    pub fn vault_list(&self) -> Result<Vec<Vault>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.vaults.clone())
    }

    pub async fn vault_create(
        &self,
        name: &str,
        color: Option<&str>,
        icon: Option<&str>,
    ) -> Result<Vault, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("保险库名称不能为空".to_string()));
        }
        let color_str = color.unwrap_or("#0572EC");
        let icon_str = icon.unwrap_or("folder");

        let (mut account, name_enc) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let enc = encode_vault_name(trimmed, icon_str, color_str, &unlocked.usk)?;
            (acc, enc)
        };

        let mut id = new_uuid();
        let mut revision_date = Utc::now().to_rfc3339();
        let mut dirty_op = Some("create".to_string());
        let mut synced_remotely = false;

        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let name_enc_clone = name_enc.clone();
            if let Err(e) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let name_enc = name_enc_clone.clone();
                    async move { client.create_folder(&server_url, &tok, &name_enc).await }
                })
                .await
                .map(|remote| {
                    id = remote.id;
                    if let Some(rev) = remote.revision_date {
                        revision_date = rev;
                    }
                    dirty_op = None;
                    synced_remotely = true;
                })
            {
                eprintln!("[keysmith sync] immediate vault_create push failed: {e}");
            }
        }

        self.storage.upsert_vault(&StoredVault {
            id: id.clone(),
            account_id: account.id.clone(),
            name_enc,
            revision_date,
            dirty_op,
            is_organization: false,
            organization_id: None,
        })?;

        let vault = Vault {
            id,
            name: trimmed.to_string(),
            icon: icon_str.to_string(),
            color: color_str.to_string(),
            is_default: false,
            is_organization: false,
            travel_safe: false,
            item_count: 0,
        };

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.vaults.push(vault.clone());
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(vault)
    }

    pub async fn vault_rename(&self, id: &str, name: &str) -> Result<Vault, CoreError> {
        if id == DEFAULT_PERSONAL_VAULT_ID {
            return Err(CoreError::Validation("默认保险库不支持重命名".to_string()));
        }
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("保险库名称不能为空".to_string()));
        }

        let (mut account, mut target, name_enc) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let found = unlocked
                .vaults
                .iter()
                .find(|v| v.id == id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            if found.is_organization {
                return Err(CoreError::Validation("组织集合不支持客户端重命名".to_string()));
            }
            let enc = encode_vault_meta(
                trimmed,
                &found.icon,
                &found.color,
                found.travel_safe,
                &unlocked.usk,
            )?;
            (acc, found, enc)
        };

        target.name = trimmed.to_string();
        let mut revision_date = Utc::now().to_rfc3339();
        let mut dirty_op = Some("update".to_string());
        let mut synced_remotely = false;

        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            let name_enc_clone = name_enc.clone();
            if let Err(e) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    let name_enc = name_enc_clone.clone();
                    async move { client.update_folder(&server_url, &tok, &id, &name_enc).await }
                })
                .await
                .map(|remote| {
                    if let Some(rev) = remote.revision_date {
                        revision_date = rev;
                    }
                    dirty_op = None;
                    synced_remotely = true;
                })
            {
                eprintln!("[keysmith sync] immediate vault_rename push failed: {e}");
            }
        }

        self.storage.upsert_vault(&StoredVault {
            id: id.to_string(),
            account_id: account.id.clone(),
            name_enc,
            revision_date,
            dirty_op,
            is_organization: false,
            organization_id: None,
        })?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Some(v) = unlocked.vaults.iter_mut().find(|v| v.id == id) {
                v.name = target.name.clone();
                target = v.clone();
            }
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(target)
    }

    pub async fn vault_set_travel_safe(&self, id: &str, travel_safe: bool) -> Result<Vault, CoreError> {
        let (mut account, mut target, name_enc_opt) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let found = unlocked
                .vaults
                .iter()
                .find(|v| v.id == id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            let enc = if !found.is_default && !found.is_organization {
                Some(encode_vault_meta(
                    &found.name,
                    &found.icon,
                    &found.color,
                    travel_safe,
                    &unlocked.usk,
                )?)
            } else {
                None
            };
            (acc, found, enc)
        };

        target.travel_safe = travel_safe;
        let mut synced_remotely = false;

        if id == DEFAULT_PERSONAL_VAULT_ID {
            self.storage.set_app_setting(
                &format!("personal_travel_safe:{}", account.id),
                if travel_safe { "true" } else { "false" },
            )?;
        } else {
            self.storage.set_app_setting(
                &format!("vault_travel_safe:{}:{}", account.id, id),
                if travel_safe { "true" } else { "false" },
            )?;
            if let Some(name_enc) = name_enc_opt {
                let mut revision_date = Utc::now().to_rfc3339();
                let mut dirty_op = Some("update".to_string());
                if self.is_auto_sync_enabled() && self.has_online_session() {
                    let client = self.client.clone();
                    let server_url = account.server_url.clone();
                    let id_owned = id.to_string();
                    let name_enc_clone = name_enc.clone();
                    if let Err(e) = self
                        .with_fresh_token(&mut account, move |tok| {
                            let client = client.clone();
                            let server_url = server_url.clone();
                            let id = id_owned.clone();
                            let name_enc = name_enc_clone.clone();
                            async move {
                                client.update_folder(&server_url, &tok, &id, &name_enc).await
                            }
                        })
                        .await
                        .map(|remote| {
                            if let Some(rev) = remote.revision_date {
                                revision_date = rev;
                            }
                            dirty_op = None;
                            synced_remotely = true;
                        })
                    {
                        eprintln!("[keysmith sync] immediate vault_set_travel_safe push failed: {e}");
                    }
                }
                self.storage.upsert_vault(&StoredVault {
                    id: id.to_string(),
                    account_id: account.id.clone(),
                    name_enc,
                    revision_date,
                    dirty_op,
                    is_organization: false,
                    organization_id: None,
                })?;
            }
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Some(v) = unlocked.vaults.iter_mut().find(|v| v.id == id) {
                v.travel_safe = travel_safe;
                target = v.clone();
            }
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(target)
    }

    pub async fn vault_delete(&self, id: &str) -> Result<(), CoreError> {
        if id == DEFAULT_PERSONAL_VAULT_ID {
            return Err(CoreError::Validation("默认保险库不可删除".to_string()));
        }

        let (mut account, affected_ciphers) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let found = unlocked
                .vaults
                .iter()
                .find(|v| v.id == id)
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            if found.is_organization {
                return Err(CoreError::Validation("组织集合不可在此删除".to_string()));
            }
            let affected: Vec<CipherDto> = unlocked
                .ciphers
                .values()
                .filter(|c| c.folder_id.as_deref() == Some(id))
                .cloned()
                .collect();
            (acc, affected)
        };

        let mut deleted_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.delete_folder(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(()) => {
                    deleted_remotely = true;
                }
                Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                    deleted_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate vault_delete push failed: {e}");
                }
            }
        }

        let cipher_dirty = if deleted_remotely { None } else { Some("update") };
        for mut c in affected_ciphers {
            c.folder_id = None;
            let _ = self.storage.upsert_cipher(&account.id, &c, cipher_dirty);
        }

        if deleted_remotely {
            self.storage.delete_vault_row(id)?;
        } else {
            self.storage.upsert_vault(&StoredVault {
                id: id.to_string(),
                account_id: account.id.clone(),
                name_enc: String::new(),
                revision_date: Utc::now().to_rfc3339(),
                dirty_op: Some("delete".to_string()),
                is_organization: false,
                organization_id: None,
            })?;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.vaults.retain(|v| v.id != id);
            for item in unlocked.items.values_mut() {
                if item.vault_id == id {
                    item.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
                }
            }
            for c in unlocked.ciphers.values_mut() {
                if c.folder_id.as_deref() == Some(id) {
                    c.folder_id = None;
                }
            }
            Self::recompute_vault_counts(unlocked);
        }
        if deleted_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    // --- Items ---

    pub fn item_list(&self, filter: ItemFilter) -> Result<Vec<ItemSummary>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;

        let all_items: Vec<ItemDetail> = unlocked.items.values().cloned().collect();
        let report = run_watchtower_audit(
            &all_items,
            unlocked.hibp_breached.as_ref(),
            unlocked.hibp_checked_at.clone(),
        );

        let want_trashed = filter.trashed.unwrap_or(false);
        let want_archived = filter.archived.unwrap_or(false);
        let trimmed_query = filter.query.as_deref().map(str::trim).unwrap_or("");
        let mut filtered: Vec<(&ItemDetail, u32)> = all_items
            .iter()
            .filter_map(|item| {
                let is_trashed = item.deleted_at.is_some();
                if want_trashed {
                    if !is_trashed {
                        return None;
                    }
                } else {
                    if is_trashed {
                        return None;
                    }
                    if item.payload.archived != want_archived {
                        return None;
                    }
                }

                if let Some(vid) = &filter.vault_id {
                    if !vid.is_empty() && &item.vault_id != vid {
                        return None;
                    }
                }
                if let Some(cat) = filter.category {
                    if item.payload.category != cat {
                        return None;
                    }
                }
                if filter.favorite == Some(true) && !item.favorite {
                    return None;
                }
                if filter.passkey_only == Some(true)
                    && item.payload.passkeys.is_empty()
                    && item.payload.category != ItemCategory::Passkey
                {
                    return None;
                }
                if let Some(tag) = &filter.tag {
                    if !tag.is_empty() && !item.payload.tags.iter().any(|t| t == tag) {
                        return None;
                    }
                }
                if let Some(issue) = filter.watchtower_issue {
                    let has_issue = report
                        .item_issues
                        .get(&item.id)
                        .map(|list| list.contains(&issue))
                        .unwrap_or(false);
                    if !has_issue {
                        return None;
                    }
                }
                let score = if trimmed_query.is_empty() {
                    0
                } else {
                    score_search_query(item, &unlocked.vaults, trimmed_query)?
                };
                Some((item, score))
            })
            .collect();

        let sort_by = filter.sort_by.unwrap_or(SortBy::TitleAsc);
        filtered.sort_by(|(a, score_a), (b, score_b)| {
            if !trimmed_query.is_empty() && score_a != score_b {
                return score_b.cmp(score_a);
            }
            match sort_by {
                SortBy::TitleDesc => b.title.to_lowercase().cmp(&a.title.to_lowercase()),
                SortBy::UpdatedDesc => b.payload.updated_at.cmp(&a.payload.updated_at),
                SortBy::CreatedDesc => b.payload.created_at.cmp(&a.payload.created_at),
                SortBy::TitleAsc => a.title.to_lowercase().cmp(&b.title.to_lowercase()),
            }
        });

        Ok(filtered
            .into_iter()
            .map(|(item, _)| {
                let issues = report
                    .item_issues
                    .get(&item.id)
                    .cloned()
                    .unwrap_or_default();
                item_to_summary(item, issues)
            })
            .collect())
    }

    pub fn item_get_all_stats(&self) -> Result<ItemStats, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;

        let mut total_count = 0usize;
        let mut favorite_count = 0usize;
        let mut passkey_count = 0usize;
        let mut trash_count = 0usize;
        let mut archived_count = 0usize;
        let mut category_counts: HashMap<String, usize> = HashMap::new();
        let mut tag_map: HashMap<String, usize> = HashMap::new();

        for item in unlocked.items.values() {
            if item.deleted_at.is_some() {
                trash_count += 1;
                continue;
            }
            if item.payload.archived {
                archived_count += 1;
                continue;
            }
            total_count += 1;
            if item.favorite {
                favorite_count += 1;
            }
            if !item.payload.passkeys.is_empty() || item.payload.category == ItemCategory::Passkey {
                passkey_count += 1;
            }
            if let Ok(serde_json::Value::String(cat_key)) =
                serde_json::to_value(item.payload.category)
            {
                *category_counts.entry(cat_key).or_insert(0) += 1;
            }
            for tag in &item.payload.tags {
                *tag_map.entry(tag.clone()).or_insert(0) += 1;
            }
        }

        let mut tag_counts: Vec<TagCount> = tag_map
            .into_iter()
            .map(|(tag, count)| TagCount { tag, count })
            .collect();
        tag_counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tag.cmp(&b.tag)));

        Ok(ItemStats {
            total_count,
            favorite_count,
            passkey_count,
            trash_count,
            archived_count,
            category_counts,
            tag_counts,
        })
    }

    pub fn item_get(&self, id: &str) -> Result<Option<ItemDetail>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(unlocked.items.get(id).cloned())
    }

    fn item_to_draft(item: &ItemDetail) -> ItemDraft {
        item.to_draft()
    }

    fn preserve_local_fido2_if_stripped(local: &CipherDto, remote: &mut CipherDto) {
        let Some(local_creds) = local
            .login
            .as_ref()
            .map(|l| &l.fido2_credentials)
            .filter(|v| !v.is_empty())
        else {
            return;
        };
        let remote_empty = remote
            .login
            .as_ref()
            .map(|l| l.fido2_credentials.is_empty())
            .unwrap_or(true);
        if remote_empty {
            eprintln!(
                "[keysmith] warning: remote cipher {} omitted fido2Credentials; preserving {} local credential(s)",
                remote.id,
                local_creds.len()
            );
            let mut login = remote.login.take().unwrap_or_default();
            login.fido2_credentials = local_creds.clone();
            remote.login = Some(login);
        }
    }

    pub async fn item_create(&self, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let local_id = new_uuid();
        let (mut account, mut cipher, mut item) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let (c, it) = draft_to_cipher(&local_id, &draft, None, None, &unlocked.usk)?;
            (acc, c, it)
        };

        let mut dirty_op = Some("create");
        let mut synced_remotely = false;
        if !self.defer_remote_sync.load(Ordering::Relaxed)
            && self.is_auto_sync_enabled()
            && self.has_online_session()
        {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cipher_clone = cipher.clone();
            let encrypted_for = account.id.clone();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cipher = cipher_clone.clone();
                    let encrypted_for = encrypted_for.clone();
                    async move {
                        client
                            .create_cipher(&server_url, &tok, &cipher, &encrypted_for)
                            .await
                    }
                })
                .await
            {
                Ok(mut remote) => {
                    Self::preserve_local_fido2_if_stripped(&cipher, &mut remote);
                    item.id = remote.id.clone();
                    cipher = remote;
                    dirty_op = None;
                    synced_remotely = true;
                }
                Err(err) => {
                    eprintln!("[keysmith] remote create_cipher failed, queued offline create: {err}");
                }
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.ciphers.insert(cipher.id.clone(), cipher);
            unlocked.items.insert(item.id.clone(), item.clone());
            Self::recompute_vault_counts(unlocked);
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(item)
    }

    pub async fn item_update(&self, id: &str, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let (mut account, mut cipher, item, was_offline_create, prev_revision_date) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let prev_item = unlocked
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            let prev_cipher = unlocked.ciphers.get(id);
            let prev_rev = prev_cipher.and_then(|c| c.revision_date.clone());
            let eff_usk = prev_cipher
                .and_then(|c| c.organization_id.as_ref())
                .and_then(|oid| unlocked.org_keys.get(oid))
                .unwrap_or(&unlocked.usk);
            let (c, it) = draft_to_cipher(id, &draft, prev_cipher, Some(prev_item), eff_usk)?;

            let pending_create = self
                .storage
                .list_ciphers(&acc.id)?
                .into_iter()
                .find(|sc| sc.id == id)
                .and_then(|sc| sc.dirty_op)
                .as_deref()
                == Some("create");

            (acc, c, it, pending_create, prev_rev)
        };

        let mut dirty_op = Some(if was_offline_create { "create" } else { "update" });
        let mut synced_remotely = false;
        if !self.defer_remote_sync.load(Ordering::Relaxed)
            && self.is_auto_sync_enabled()
            && self.has_online_session()
        {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            let cipher_clone = cipher.clone();
            let encrypted_for = account.id.clone();
            let res = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    let cipher = cipher_clone.clone();
                    let encrypted_for = encrypted_for.clone();
                    async move {
                        if was_offline_create {
                            client
                                .create_cipher(&server_url, &tok, &cipher, &encrypted_for)
                                .await
                        } else {
                            client
                                .update_cipher(&server_url, &tok, &id, &cipher, &encrypted_for)
                                .await
                        }
                    }
                })
                .await;
            match res {
                Ok(mut remote) => {
                    Self::preserve_local_fido2_if_stripped(&cipher, &mut remote);
                    cipher = remote;
                    dirty_op = None;
                    synced_remotely = true;
                }
                Err(err) => {
                    eprintln!("[keysmith] remote update_cipher failed, queued offline update: {err}");
                }
            }
        }

        // Preserve base server revision_date when queuing an offline update so sync_now detects true conflicts accurately
        if dirty_op == Some("update") {
            if let Some(prev_rev) = prev_revision_date {
                cipher.revision_date = Some(prev_rev);
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.ciphers.insert(cipher.id.clone(), cipher);
            unlocked.items.insert(item.id.clone(), item.clone());
            Self::recompute_vault_counts(unlocked);
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(item)
    }

    pub async fn item_duplicate(&self, id: &str) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            Self::item_to_draft(item)
        };
        draft.id = None;
        draft.title = format!("{} (副本)", draft.title);
        draft.archived = false;
        draft.passkeys.clear(); // Passkey private keys should not be accidentally cloned
        self.item_create(draft).await
    }

    pub async fn item_set_archived(
        &self,
        id: &str,
        archived: bool,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            Self::item_to_draft(item)
        };
        draft.archived = archived;
        self.item_update(id, draft).await
    }

    pub async fn item_move_vault(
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
            if !unlocked.vaults.iter().any(|v| v.id == target_vault_id) {
                return Err(CoreError::NotFound("目标保险库不存在".to_string()));
            }
            ids.iter()
                .filter_map(|id| {
                    unlocked.items.get(id).map(|it| {
                        let mut d = Self::item_to_draft(it);
                        d.vault_id = target_vault_id.to_string();
                        (id.clone(), d)
                    })
                })
                .collect()
        };

        let mut count = 0;
        for (id, draft) in drafts {
            self.item_update(&id, draft).await?;
            count += 1;
        }
        Ok(count)
    }

    pub async fn item_batch_trash(&self, ids: &[String]) -> Result<usize, CoreError> {
        let mut count = 0;
        for id in ids {
            if self.item_trash(id).await.is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn item_batch_add_tag(&self, ids: &[String], tag: &str) -> Result<usize, CoreError> {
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
                    unlocked.items.get(id).map(|it| {
                        let mut d = Self::item_to_draft(it);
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
            self.item_update(&id, draft).await?;
            count += 1;
        }
        Ok(count)
    }

    pub async fn item_update_watchtower_flags(
        &self,
        id: &str,
        patch: WatchtowerFlagsPatch,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            Self::item_to_draft(item)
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
        self.item_update(id, draft).await
    }

    pub async fn item_toggle_favorite(
        &self,
        id: &str,
        favorite: bool,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            Self::item_to_draft(item)
        };
        draft.favorite = favorite;
        self.item_update(id, draft).await
    }

    pub async fn item_trash(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, mut cipher) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let c = unlocked
                .ciphers
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, c)
        };

        let now = Utc::now().to_rfc3339();
        cipher.deleted_date = Some(now.clone());

        let mut dirty_op = Some("trash");
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.trash_cipher(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(()) => {
                    dirty_op = None;
                    synced_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate item_trash push failed: {e}");
                }
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.ciphers.insert(id.to_string(), cipher);
            if let Some(it) = unlocked.items.get_mut(id) {
                it.deleted_at = Some(now);
            }
            Self::recompute_vault_counts(unlocked);
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    pub async fn item_restore(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, mut cipher) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let c = unlocked
                .ciphers
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, c)
        };

        cipher.deleted_date = None;

        let mut dirty_op = Some("restore");
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.restore_cipher(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(remote) => {
                    cipher = remote;
                    dirty_op = None;
                    synced_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate item_restore push failed: {e}");
                }
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.ciphers.insert(id.to_string(), cipher);
            if let Some(it) = unlocked.items.get_mut(id) {
                it.deleted_at = None;
            }
            Self::recompute_vault_counts(unlocked);
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    pub async fn item_delete_permanent(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, cipher_opt) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            (acc, unlocked.ciphers.get(id).cloned())
        };

        let was_offline_create = self
            .storage
            .list_ciphers(&account.id)?
            .into_iter()
            .find(|sc| sc.id == id)
            .and_then(|sc| sc.dirty_op)
            .as_deref()
            == Some("create");

        let online = self.has_online_session();
        let mut deleted_remotely = false;
        if !was_offline_create && self.is_auto_sync_enabled() && online {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.delete_cipher_permanent(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(()) => {
                    deleted_remotely = true;
                }
                Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                    deleted_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate item_delete_permanent push failed: {e}");
                }
            }
        }

        if deleted_remotely || was_offline_create || !online {
            self.storage.delete_cipher_row(id)?;
        } else if let Some(c) = cipher_opt {
            self.storage.upsert_cipher(&account.id, &c, Some("delete"))?;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.ciphers.remove(id);
            unlocked.items.remove(id);
            Self::recompute_vault_counts(unlocked);
        }
        if deleted_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    pub async fn item_empty_trash(&self) -> Result<usize, CoreError> {
        let (mut account, trashed) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let list: Vec<(String, Option<CipherDto>)> = unlocked
                .items
                .values()
                .filter(|it| it.deleted_at.is_some())
                .map(|it| (it.id.clone(), unlocked.ciphers.get(&it.id).cloned()))
                .collect();
            (acc, list)
        };

        let offline_created_ids: HashSet<String> = self
            .storage
            .list_ciphers(&account.id)?
            .into_iter()
            .filter(|sc| sc.dirty_op.as_deref() == Some("create"))
            .map(|sc| sc.id)
            .collect();
        let online = self.has_online_session();
        let should_push = self.is_auto_sync_enabled() && online;

        let mut purged = 0usize;
        let mut any_synced_remotely = false;
        let mut removed_ids: Vec<String> = Vec::new();
        for (id, cipher_opt) in trashed {
            let was_offline = offline_created_ids.contains(&id);
            let mut deleted_remotely = false;
            if should_push && !was_offline {
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let id_owned = id.clone();
                if self
                    .with_fresh_token(&mut account, move |tok| {
                        let client = client.clone();
                        let server_url = server_url.clone();
                        let id = id_owned.clone();
                        async move { client.delete_cipher_permanent(&server_url, &tok, &id).await }
                    })
                    .await
                    .is_ok()
                {
                    deleted_remotely = true;
                    any_synced_remotely = true;
                }
            }
            if deleted_remotely || was_offline || !online {
                self.storage.delete_cipher_row(&id)?;
            } else if let Some(c) = cipher_opt {
                self.storage.upsert_cipher(&account.id, &c, Some("delete"))?;
            }
            removed_ids.push(id);
            purged += 1;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            for id in removed_ids {
                unlocked.ciphers.remove(&id);
                unlocked.items.remove(&id);
            }
            Self::recompute_vault_counts(unlocked);
        }
        if any_synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(purged)
    }

    pub async fn purge_expired_trash(&self) -> Result<usize, CoreError> {
        let (mut account, expired) = {
            let guard = self.read_state()?;
            let Some(acc) = guard.account.clone() else {
                return Ok(0);
            };
            if acc.trash_auto_purge_days == 0 {
                return Ok(0);
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(0);
            };
            let cutoff = Utc::now() - Duration::days(acc.trash_auto_purge_days as i64);
            let list: Vec<(String, Option<CipherDto>)> = unlocked
                .items
                .values()
                .filter(|it| {
                    it.deleted_at
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc) <= cutoff)
                        .unwrap_or(false)
                })
                .map(|it| (it.id.clone(), unlocked.ciphers.get(&it.id).cloned()))
                .collect();
            (acc, list)
        };

        if expired.is_empty() {
            return Ok(0);
        }

        let online = self.has_online_session();
        let should_push = self.is_auto_sync_enabled() && online;
        let mut purged = 0usize;
        let mut any_synced_remotely = false;
        let mut removed_ids = Vec::with_capacity(expired.len());
        for (id, cipher_opt) in expired {
            let mut deleted_remotely = false;
            if should_push {
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let id_owned = id.clone();
                if self
                    .with_fresh_token(&mut account, move |tok| {
                        let client = client.clone();
                        let server_url = server_url.clone();
                        let id = id_owned.clone();
                        async move { client.delete_cipher_permanent(&server_url, &tok, &id).await }
                    })
                    .await
                    .is_ok()
                {
                    deleted_remotely = true;
                    any_synced_remotely = true;
                }
            }
            if deleted_remotely || !online {
                self.storage.delete_cipher_row(&id)?;
            } else if let Some(c) = cipher_opt {
                self.storage.upsert_cipher(&account.id, &c, Some("delete"))?;
            }
            removed_ids.push(id);
            purged += 1;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            for id in removed_ids {
                unlocked.ciphers.remove(&id);
                unlocked.items.remove(&id);
            }
            Self::recompute_vault_counts(unlocked);
        }
        if any_synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(purged)
    }

    // --- Sync ---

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

    async fn push_create_folder_and_remap(
        &self,
        account: &mut StoredAccount,
        sv: &StoredVault,
        folder_id_remap: &mut HashMap<String, String>,
        remote_folder_ids: &mut HashSet<String>,
    ) -> Result<(), CoreError> {
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let name_enc = sv.name_enc.clone();
        let remote = self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let name_enc = name_enc.clone();
                async move { client.create_folder(&server_url, &tok, &name_enc).await }
            })
            .await?;
        folder_id_remap.insert(sv.id.clone(), remote.id.clone());
        remote_folder_ids.insert(remote.id.clone());
        self.storage.delete_vault_row(&sv.id)?;
        self.storage.upsert_vault(&StoredVault {
            id: remote.id,
            account_id: account.id.clone(),
            name_enc: remote.name,
            revision_date: remote.revision_date.unwrap_or_default(),
            dirty_op: None,
            is_organization: false,
            organization_id: None,
        })?;
        Ok(())
    }

    async fn push_recreate_cipher(
        &self,
        account: &mut StoredAccount,
        old_id: &str,
        dto: &CipherDto,
        encrypted_for: &str,
    ) -> Result<(), CoreError> {
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let dto_clone = dto.clone();
        let encrypted_for_owned = encrypted_for.to_string();
        let mut remote = self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let dto = dto_clone.clone();
                let encrypted_for = encrypted_for_owned.clone();
                async move {
                    client
                        .create_cipher(&server_url, &tok, &dto, &encrypted_for)
                        .await
                }
            })
            .await?;
        Self::preserve_local_fido2_if_stripped(dto, &mut remote);
        self.storage.delete_cipher_row(old_id)?;
        self.storage.upsert_cipher(&account.id, &remote, None)?;
        Ok(())
    }

    fn summarize_push_errors(errors: &[String]) -> String {
        let mut order: Vec<String> = Vec::new();
        let mut counts: HashMap<String, usize> = HashMap::new();
        for err in errors {
            let trimmed = err.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(cnt) = counts.get_mut(trimmed) {
                *cnt += 1;
            } else {
                order.push(trimmed.to_string());
                counts.insert(trimmed.to_string(), 1);
            }
        }
        order
            .into_iter()
            .map(|msg| {
                let n = counts.get(&msg).copied().unwrap_or(1);
                if n > 1 {
                    format!("{msg}（共 {n} 项）")
                } else {
                    msg
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub async fn sync_now(&self) -> Result<SyncStatus, CoreError> {
        let _sync_guard = self.sync_lock.lock().await;

        let (mut account, usk_opt) = {
            let mut guard = self.write_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            guard.sync_status.state = SyncStateKind::Syncing;
            guard.sync_status.message = None;
            (acc, guard.unlocked.as_ref().map(|u| u.usk.clone()))
        };

        match self.sync_now_inner(&mut account, usk_opt).await {
            Ok(status) => Ok(status),
            Err(err) => {
                let pending_count = self
                    .storage
                    .count_pending_dirty(&account.id)
                    .unwrap_or(0);
                if let Ok(mut guard) = self.write_state() {
                    guard.sync_status.state = SyncStateKind::Error;
                    guard.sync_status.pending_count = pending_count;
                    guard.sync_status.message = Some(err.to_string());
                }
                Err(err)
            }
        }
    }

    async fn sync_now_inner(
        &self,
        account: &mut StoredAccount,
        usk_opt: Option<UserSymmetricKey>,
    ) -> Result<SyncStatus, CoreError> {
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let mut sync_resp = match self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                async move { client.sync(&server_url, &tok).await }
            })
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                let pending_count = self
                    .storage
                    .count_pending_dirty(&account.id)
                    .unwrap_or(0);
                let mut guard = self.write_state()?;
                guard.sync_status.state = SyncStateKind::Offline;
                guard.sync_status.pending_count = pending_count;
                guard.sync_status.message = Some(e.to_string());
                return Ok(guard.sync_status.clone());
            }
        };

        let mut remote_folder_ids: HashSet<String> =
            sync_resp.folders.iter().map(|f| f.id.clone()).collect();
        let remote_org_ids: HashSet<String> = sync_resp
            .organizations
            .iter()
            .chain(sync_resp.profile.organizations.iter())
            .map(|o| o.id.clone())
            .collect();
        let encrypted_for = if !sync_resp.profile.id.trim().is_empty() {
            sync_resp.profile.id.clone()
        } else {
            account.id.clone()
        };
        let mut actually_pushed = false;
        let mut push_errors: Vec<String> = Vec::new();

        // 1. Push dirty vaults
        let dirty_vaults: Vec<StoredVault> = self
            .storage
            .list_vaults(&account.id)?
            .into_iter()
            .filter(|v| v.dirty_op.is_some())
            .collect();

        let mut folder_id_remap: HashMap<String, String> = HashMap::new();
        for sv in dirty_vaults {
            match sv.dirty_op.as_deref() {
                Some("create") => {
                    match self
                        .push_create_folder_and_remap(
                            account,
                            &sv,
                            &mut folder_id_remap,
                            &mut remote_folder_ids,
                        )
                        .await
                    {
                        Ok(()) => actually_pushed = true,
                        Err(e) => {
                            eprintln!("[keysmith sync] folder create {} failed: {e}", sv.id);
                            push_errors.push(format!("文件夹创建失败: {e}"));
                        }
                    }
                }
                Some("update") => {
                    if !remote_folder_ids.contains(&sv.id) {
                        match self
                            .push_create_folder_and_remap(
                                account,
                                &sv,
                                &mut folder_id_remap,
                                &mut remote_folder_ids,
                            )
                            .await
                        {
                            Ok(()) => actually_pushed = true,
                            Err(e) => {
                                eprintln!(
                                    "[keysmith sync] folder recreate {} failed: {e}",
                                    sv.id
                                );
                                push_errors.push(format!("文件夹同步失败: {e}"));
                            }
                        }
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = sv.id.clone();
                        let name_enc = sv.name_enc.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                let name_enc = name_enc.clone();
                                async move {
                                    client.update_folder(&server_url, &tok, &id, &name_enc).await
                                }
                            })
                            .await
                        {
                            Ok(remote) => {
                                self.storage.upsert_vault(&StoredVault {
                                    id: remote.id,
                                    account_id: account.id.clone(),
                                    name_enc: remote.name,
                                    revision_date: remote.revision_date.unwrap_or_default(),
                                    dirty_op: None,
                                    is_organization: false,
                                    organization_id: None,
                                })?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                match self
                                    .push_create_folder_and_remap(
                                        account,
                                        &sv,
                                        &mut folder_id_remap,
                                        &mut remote_folder_ids,
                                    )
                                    .await
                                {
                                    Ok(()) => actually_pushed = true,
                                    Err(e2) => {
                                        eprintln!(
                                            "[keysmith sync] folder recreate after 404 {} failed: {e2}",
                                            sv.id
                                        );
                                        push_errors.push(format!("文件夹同步失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("[keysmith sync] folder update {} failed: {e}", sv.id);
                                push_errors.push(format!("文件夹更新失败: {e}"));
                            }
                        }
                    }
                }
                Some("delete") => {
                    if !remote_folder_ids.contains(&sv.id) {
                        self.storage.delete_vault_row(&sv.id)?;
                        actually_pushed = true;
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = sv.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move { client.delete_folder(&server_url, &tok, &id).await }
                            })
                            .await
                        {
                            Ok(()) => {
                                self.storage.delete_vault_row(&sv.id)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                self.storage.delete_vault_row(&sv.id)?;
                                actually_pushed = true;
                            }
                            Err(e) => {
                                eprintln!("[keysmith sync] folder delete {} failed: {e}", sv.id);
                                push_errors.push(format!("文件夹删除失败: {e}"));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Push dirty ciphers with conflict copy preservation and stale-ID healing
        let remote_by_id: HashMap<String, CipherDto> = sync_resp
            .ciphers
            .iter()
            .cloned()
            .map(|c| (c.id.clone(), c))
            .collect();

        let dirty_ciphers: Vec<StoredCipher> = self
            .storage
            .list_ciphers(&account.id)?
            .into_iter()
            .filter(|c| c.dirty_op.is_some())
            .collect();

        for sc in dirty_ciphers {
            let Ok(mut dto) = serde_json::from_str::<CipherDto>(&sc.raw_json) else {
                continue;
            };
            if let Some(old_fid) = dto.folder_id.clone() {
                if let Some(new_fid) = folder_id_remap.get(&old_fid) {
                    dto.folder_id = Some(new_fid.clone());
                } else if !remote_folder_ids.contains(&old_fid) {
                    dto.folder_id = None;
                }
            }
            if let Some(org_id) = dto.organization_id.as_deref() {
                if !remote_org_ids.contains(org_id) {
                    dto.organization_id = None;
                }
            }

            match sc.dirty_op.as_deref() {
                Some("create") => {
                    match self
                        .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                        .await
                    {
                        Ok(()) => actually_pushed = true,
                        Err(e) => {
                            eprintln!("[keysmith sync] cipher create {} failed: {e}", sc.id);
                            push_errors.push(format!("条目创建失败: {e}"));
                        }
                    }
                }
                Some("update") => {
                    let Some(remote_orig) = remote_by_id.get(&dto.id) else {
                        match self
                            .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                            .await
                        {
                            Ok(()) => actually_pushed = true,
                            Err(e) => {
                                eprintln!(
                                    "[keysmith sync] cipher recreate missing remote {} failed: {e}",
                                    sc.id
                                );
                                push_errors.push(format!("条目同步失败: {e}"));
                            }
                        }
                        continue;
                    };

                    let has_conflict = remote_orig
                        .revision_date
                        .as_deref()
                        .map(|remote_rev| {
                            remote_rev != sc.revision_date && !sc.revision_date.is_empty()
                        })
                        .unwrap_or(false);

                    if has_conflict {
                        if let Some(usk) = &usk_opt {
                            let orig_title = dto
                                .name
                                .as_deref()
                                .and_then(|n| usk.decrypt_string(n).ok())
                                .map(|z| z.to_string())
                                .unwrap_or_else(|| "未命名条目".to_string());
                            let stamp = Utc::now().format("%Y-%m-%d %H:%M").to_string();
                            let copy_title = format!("{orig_title} (冲突副本 {stamp})");
                            dto.id = new_uuid();
                            dto.name = Some(usk.encrypt_string(&copy_title)?);
                            dto.organization_id = None;
                            let client = self.client.clone();
                            let server_url = account.server_url.clone();
                            let dto_clone = dto.clone();
                            let encrypted_for_owned = encrypted_for.clone();
                            match self
                                .with_fresh_token(account, move |tok| {
                                    let client = client.clone();
                                    let server_url = server_url.clone();
                                    let dto = dto_clone.clone();
                                    let encrypted_for = encrypted_for_owned.clone();
                                    async move {
                                        client
                                            .create_cipher(&server_url, &tok, &dto, &encrypted_for)
                                            .await
                                    }
                                })
                                .await
                            {
                                Ok(mut copy_remote) => {
                                    Self::preserve_local_fido2_if_stripped(&dto, &mut copy_remote);
                                    self.storage.upsert_cipher(
                                        &account.id,
                                        &copy_remote,
                                        None,
                                    )?;
                                    self.storage.upsert_cipher(
                                        &account.id,
                                        remote_orig,
                                        None,
                                    )?;
                                    actually_pushed = true;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[keysmith sync] conflict copy create {} failed: {e}",
                                        sc.id
                                    );
                                    push_errors.push(format!("冲突副本保存失败: {e}"));
                                }
                            }
                        } else {
                            push_errors.push("存在同步冲突，请先解锁保险库".to_string());
                        }
                    } else {
                        dto.organization_id = remote_orig.organization_id.clone();
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let dto_clone = dto.clone();
                        let encrypted_for_owned = encrypted_for.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let dto = dto_clone.clone();
                                let encrypted_for = encrypted_for_owned.clone();
                                async move {
                                    client
                                        .update_cipher(
                                            &server_url,
                                            &tok,
                                            &dto.id,
                                            &dto,
                                            &encrypted_for,
                                        )
                                        .await
                                }
                            })
                            .await
                        {
                            Ok(mut remote) => {
                                Self::preserve_local_fido2_if_stripped(&dto, &mut remote);
                                self.storage.upsert_cipher(&account.id, &remote, None)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                match self
                                    .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                                    .await
                                {
                                    Ok(()) => actually_pushed = true,
                                    Err(e2) => {
                                        eprintln!(
                                            "[keysmith sync] cipher recreate after 404 {} failed: {e2}",
                                            sc.id
                                        );
                                        push_errors.push(format!("条目同步失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[keysmith sync] cipher update {} failed: {e}",
                                    dto.id
                                );
                                push_errors.push(format!("条目更新失败: {e}"));
                            }
                        }
                    }
                }
                Some("trash") => {
                    if !remote_by_id.contains_key(&dto.id) {
                        self.storage.delete_cipher_row(&sc.id)?;
                        actually_pushed = true;
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = dto.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move { client.trash_cipher(&server_url, &tok, &id).await }
                            })
                            .await
                        {
                            Ok(()) => {
                                self.storage.upsert_cipher(&account.id, &dto, None)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                self.storage.delete_cipher_row(&sc.id)?;
                                actually_pushed = true;
                            }
                            Err(e) => {
                                eprintln!("[keysmith sync] cipher trash {} failed: {e}", dto.id);
                                push_errors.push(format!("移入废纸篓失败: {e}"));
                            }
                        }
                    }
                }
                Some("restore") => {
                    if !remote_by_id.contains_key(&dto.id) {
                        dto.deleted_date = None;
                        match self
                            .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                            .await
                        {
                            Ok(()) => actually_pushed = true,
                            Err(e) => {
                                eprintln!(
                                    "[keysmith sync] cipher restore-recreate {} failed: {e}",
                                    sc.id
                                );
                                push_errors.push(format!("条目恢复失败: {e}"));
                            }
                        }
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = dto.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move { client.restore_cipher(&server_url, &tok, &id).await }
                            })
                            .await
                        {
                            Ok(remote) => {
                                self.storage.upsert_cipher(&account.id, &remote, None)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                dto.deleted_date = None;
                                match self
                                    .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                                    .await
                                {
                                    Ok(()) => actually_pushed = true,
                                    Err(e2) => {
                                        eprintln!(
                                            "[keysmith sync] cipher restore after 404 {} failed: {e2}",
                                            sc.id
                                        );
                                        push_errors.push(format!("条目恢复失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[keysmith sync] cipher restore {} failed: {e}",
                                    dto.id
                                );
                                push_errors.push(format!("条目恢复失败: {e}"));
                            }
                        }
                    }
                }
                Some("delete") => {
                    if !remote_by_id.contains_key(&dto.id) {
                        self.storage.delete_cipher_row(&sc.id)?;
                        actually_pushed = true;
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = dto.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move {
                                    client
                                        .delete_cipher_permanent(&server_url, &tok, &id)
                                        .await
                                }
                            })
                            .await
                        {
                            Ok(()) => {
                                self.storage.delete_cipher_row(&dto.id)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                self.storage.delete_cipher_row(&dto.id)?;
                                actually_pushed = true;
                            }
                            Err(e) => {
                                eprintln!("[keysmith sync] cipher delete {} failed: {e}", dto.id);
                                push_errors.push(format!("彻底删除失败: {e}"));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if actually_pushed {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            if let Ok(fresh) = self
                .with_fresh_token(account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    async move { client.sync(&server_url, &tok).await }
                })
                .await
            {
                sync_resp = fresh;
            }
        }

        let now = Utc::now().to_rfc3339();
        account.last_sync_at = Some(now.clone());

        let storage = self.storage.clone();
        let account_clone = account.clone();
        let folders = sync_resp.folders;
        let collections = sync_resp.collections;
        let ciphers = sync_resp.ciphers;
        let sends = sync_resp.sends;
        let orgs: Vec<OrganizationDto> = if !sync_resp.organizations.is_empty() {
            sync_resp.organizations
        } else {
            sync_resp.profile.organizations
        };

        let (pending_count, refreshed_unlocked) = tokio::task::spawn_blocking(move || {
            let mut eff_folders = folders;
            let mut eff_collections = collections;
            let mut eff_ciphers = ciphers;

            if account_clone.travel_mode {
                let raw_settings = storage.get_all_app_settings().unwrap_or_default();
                let personal_safe = raw_settings
                    .get(&format!("personal_travel_safe:{}", account_clone.id))
                    .map(|v| v != "false")
                    .unwrap_or(true);
                let mut safe_ids = HashSet::new();
                if personal_safe {
                    safe_ids.insert(DEFAULT_PERSONAL_VAULT_ID.to_string());
                }
                eff_folders.retain(|f| {
                    let setting_override = raw_settings
                        .get(&format!("vault_travel_safe:{}:{}", account_clone.id, f.id))
                        .map(|v| v == "true");
                    let meta_safe = usk_opt
                        .as_ref()
                        .and_then(|u| folder_to_vault(f, u, 0).ok())
                        .map(|v| v.travel_safe)
                        .unwrap_or(false);
                    let is_safe = setting_override.unwrap_or(meta_safe);
                    if is_safe {
                        safe_ids.insert(f.id.clone());
                    }
                    is_safe
                });
                eff_collections.retain(|c| {
                    let is_safe = raw_settings
                        .get(&format!("vault_travel_safe:{}:{}", account_clone.id, c.id))
                        .map(|v| v == "true")
                        .unwrap_or(false);
                    if is_safe {
                        safe_ids.insert(c.id.clone());
                    }
                    is_safe
                });
                eff_ciphers.retain(|c| {
                    let vid = c
                        .folder_id
                        .as_deref()
                        .or_else(|| c.collection_ids.first().map(String::as_str))
                        .unwrap_or(DEFAULT_PERSONAL_VAULT_ID);
                    safe_ids.contains(vid)
                });
            }

            storage.replace_synced_organizations(&account_clone.id, &orgs)?;
            storage.replace_synced_vaults_clean(
                &account_clone.id,
                &eff_folders,
                &eff_collections,
            )?;
            storage.replace_synced_ciphers_clean(&account_clone.id, &eff_ciphers)?;
            storage.replace_synced_sends(&account_clone.id, &sends)?;
            storage.upsert_account(&account_clone)?;
            let pending = storage.count_pending_dirty(&account_clone.id)?;
            let unlocked = match usk_opt {
                Some(usk) => Some(Self::load_unlocked_from_storage_sync(
                    &storage,
                    &account_clone.id,
                    &account_clone.server_url,
                    usk,
                )?),
                None => None,
            };
            Ok::<_, CoreError>((pending, unlocked))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("同步落盘与解密失败: {e}")))??;

        let client_rev = self.client.clone();
        let server_url_rev = account.server_url.clone();
        let latest_rev = self
            .with_fresh_token(account, move |tok| {
                let client = client_rev.clone();
                let server_url = server_url_rev.clone();
                async move { client.get_revision_date(&server_url, &tok).await }
            })
            .await
            .ok();
        let stored_rev = self.persist_server_revision(&account.id, latest_rev);

        let (final_state, final_message) = if pending_count > 0 && !push_errors.is_empty() {
            let summary = Self::summarize_push_errors(&push_errors);
            (
                SyncStateKind::Error,
                if summary.is_empty() {
                    None
                } else {
                    Some(summary)
                },
            )
        } else {
            (SyncStateKind::Idle, None)
        };

        let out_status = {
            let mut guard = self.write_state()?;
            let signalr_connected = guard.sync_status.signalr_connected;
            guard.account = Some(account.clone());
            if let Some(u) = refreshed_unlocked {
                guard.unlocked = Some(u);
            }
            if stored_rev.is_some() {
                guard.last_server_revision = stored_rev;
            }
            guard.sync_status = SyncStatus {
                state: final_state,
                pending_count,
                last_sync_at: now,
                message: final_message,
                signalr_connected,
            };
            guard.sync_status.clone()
        };
        let _ = self.purge_expired_trash().await;
        self.maybe_create_scheduled_snapshot();
        Ok(out_status)
    }

    pub async fn check_and_sync_if_changed(
        &self,
        sync_if_revision_unknown: bool,
    ) -> Result<bool, CoreError> {
        let (mut account, prev_rev) = {
            let guard = self.read_state()?;
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(false);
            };
            let Some(acc) = guard.account.clone() else {
                return Ok(false);
            };
            if unlocked
                .access_token
                .as_deref()
                .map(|t| t.trim().is_empty())
                .unwrap_or(true)
            {
                return Ok(false);
            }
            let rev = guard.last_server_revision.clone();
            (acc, rev)
        };

        let pending_count = self.storage.count_pending_dirty(&account.id)?;
        if pending_count > 0 {
            let st = self.sync_now().await?;
            return Ok(st.state == SyncStateKind::Idle && st.pending_count == 0);
        }

        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let remote_rev = self
            .with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                async move { client.get_revision_date(&server_url, &tok).await }
            })
            .await?;

        let prev_rev = prev_rev.or_else(|| {
            self.storage
                .get_all_app_settings()
                .ok()
                .and_then(|m| m.get(&format!("server_revision:{}", account.id)).cloned())
                .filter(|s| !s.trim().is_empty())
        });

        let changed = match prev_rev {
            Some(ref p) => !remote_rev.is_empty() && p != &remote_rev,
            None => sync_if_revision_unknown,
        };

        if changed {
            let st = self.sync_now().await?;
            if st.state == SyncStateKind::Idle && !remote_rev.is_empty() {
                let stored_rev = self.persist_server_revision(&account.id, Some(remote_rev));
                if let Ok(mut guard) = self.write_state() {
                    if guard.last_server_revision.is_none() {
                        guard.last_server_revision = stored_rev;
                    }
                }
                return Ok(true);
            }
            return Ok(false);
        }

        if prev_rev.is_none() && !remote_rev.is_empty() {
            let stored_rev = self.persist_server_revision(&account.id, Some(remote_rev));
            if let Ok(mut guard) = self.write_state() {
                guard.last_server_revision = stored_rev;
            }
        }
        Ok(false)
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
        let guard = self.read_state()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;

        let rows = self.storage.list_generator_history(&acc.id)?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let value = unlocked
                .usk
                .decrypt_string(&row.value_enc)
                .map(|z| z.to_string())?;
            let source = match row.source_enc {
                Some(enc) => Some(unlocked.usk.decrypt_string(&enc).map(|z| z.to_string())?),
                None => None,
            };
            entries.push(GeneratorHistoryEntry {
                id: row.id,
                value,
                mode: row.mode,
                entropy_bits: row.entropy_bits,
                source,
                created_at: row.created_at,
            });
        }
        Ok(entries)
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
        let guard = self.read_state()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;

        let id = new_uuid();
        let created_at = Utc::now().to_rfc3339();
        let value_enc = unlocked.usk.encrypt_string(value)?;
        let source_clean = source.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let source_enc = match &source_clean {
            Some(s) => Some(unlocked.usk.encrypt_string(s)?),
            None => None,
        };

        self.storage.insert_generator_history(&StoredGeneratorHistory {
            id: id.clone(),
            account_id: acc.id.clone(),
            value_enc,
            mode: mode.to_string(),
            entropy_bits,
            source_enc,
            created_at: created_at.clone(),
        })?;

        Ok(GeneratorHistoryEntry {
            id,
            value: value.to_string(),
            mode: mode.to_string(),
            entropy_bits,
            source: source_clean,
            created_at,
        })
    }

    pub fn generator_history_clear(&self) -> Result<(), CoreError> {
        let guard = self.read_state()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        if guard.unlocked.is_none() {
            return Err(CoreError::InvalidState("保险库已锁定，请先解锁".to_string()));
        }
        self.storage.clear_generator_history(&acc.id)
    }

    // --- Attachments ---

    pub async fn attachment_upload(
        &self,
        item_id: &str,
        file_name: &str,
        data_base64: &str,
    ) -> Result<ItemAttachment, CoreError> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() {
            return Err(CoreError::Validation("附件文件名不能为空".to_string()));
        }
        let raw_b64 = data_base64
            .trim()
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| data_base64.trim());
        let raw_bytes = B64
            .decode(raw_b64)
            .map_err(|e| CoreError::Validation(format!("附件 Base64 解码失败: {e}")))?;

        let (mut account, usk, item) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .items
                .get(item_id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, unlocked.usk.clone(), item)
        };

        let size = raw_bytes.len() as u64;
        let file_name_enc = usk.encrypt_string(clean_name)?;

        // Attempt remote Vaultwarden attachment upload when online
        let mut uploaded_att: Option<ItemAttachment> = None;
        if self.has_online_session() {
            let att_key = UserSymmetricKey::generate();
            let att_key_enc = encrypt_bytes(&*att_key.to_bytes(), usk.enc_key(), usk.mac_key())?;
            let enc_data_str = encrypt_bytes(&raw_bytes, att_key.enc_key(), att_key.mac_key())?;
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cid = item_id.to_string();
            let fname_enc_c = file_name_enc.clone();
            if let Ok(remote_cipher) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cid = cid.clone();
                    let fname_enc = fname_enc_c.clone();
                    let att_key_enc = att_key_enc.clone();
                    let bytes = enc_data_str.as_bytes().to_vec();
                    async move {
                        client
                            .upload_attachment(&server_url, &tok, &cid, &fname_enc, &att_key_enc, bytes)
                            .await
                    }
                })
                .await
            {
                if let Some(last) = remote_cipher.attachments.last() {
                    uploaded_att = Some(ItemAttachment {
                        id: last.id.clone(),
                        file_name: clean_name.to_string(),
                        size,
                        size_name: format_size_bytes(size),
                        has_local_data: false,
                    });
                }
                self.storage.upsert_cipher(&account.id, &remote_cipher, None)?;
                let mut guard = self.write_state()?;
                if let Some(unlocked) = &mut guard.unlocked {
                    unlocked
                        .ciphers
                        .insert(remote_cipher.id.clone(), remote_cipher);
                }
            }
        }

        let att = if let Some(remote) = uploaded_att {
            remote
        } else {
            let att_id = new_uuid();
            let data_enc = encrypt_bytes(&raw_bytes, usk.enc_key(), usk.mac_key())?;
            self.storage.upsert_local_attachment(&StoredLocalAttachment {
                id: att_id.clone(),
                account_id: account.id.clone(),
                cipher_id: item_id.to_string(),
                file_name_enc,
                data_enc,
                size,
                created_at: Utc::now().to_rfc3339(),
            })?;
            ItemAttachment {
                id: att_id,
                file_name: clean_name.to_string(),
                size,
                size_name: format_size_bytes(size),
                has_local_data: true,
            }
        };

        // Persist attachment reference in ItemPayload & update in-memory item
        let mut next_item = item;
        next_item.payload.attachments.push(att.clone());
        let draft = Self::item_to_draft(&next_item);
        {
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                if let Some(it) = unlocked.items.get_mut(item_id) {
                    it.payload.attachments = next_item.payload.attachments.clone();
                }
            }
        }
        let _ = self.item_update(item_id, draft).await;

        Ok(att)
    }

    pub async fn attachment_download(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<AttachmentDownloadResult, CoreError> {
        let (mut account, usk, att_meta, remote_dto) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .items
                .get(item_id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            let meta = item
                .payload
                .attachments
                .iter()
                .find(|a| a.id == attachment_id)
                .cloned();
            let r_dto = unlocked
                .ciphers
                .get(item_id)
                .and_then(|c| c.attachments.iter().find(|a| a.id == attachment_id))
                .cloned();
            (acc, unlocked.usk.clone(), meta, r_dto)
        };

        if let Some(local) = self.storage.get_local_attachment(&account.id, attachment_id)? {
            let file_name = usk.decrypt_string_authenticated(&local.file_name_enc)?.to_string();
            let pt = decrypt_bytes_authenticated(&local.data_enc, usk.enc_key(), usk.mac_key())?;
            return Ok(AttachmentDownloadResult {
                mime_type: guess_mime_from_filename(&file_name),
                file_name,
                data_base64: B64.encode(&*pt),
            });
        }

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cid = item_id.to_string();
            let aid = attachment_id.to_string();
            let direct_url = remote_dto.as_ref().and_then(|d| d.url.clone());

            let bytes = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cid = cid.clone();
                    let aid = aid.clone();
                    let direct_url = direct_url.clone();
                    async move {
                        client
                            .fetch_attachment_bytes(&server_url, &tok, &cid, &aid, direct_url.as_deref())
                            .await
                    }
                })
                .await?;

            let dec_bytes = if let Some(key_enc) = remote_dto.as_ref().and_then(|d| d.key.as_deref())
            {
                let att_key_bytes =
                    decrypt_bytes_authenticated(key_enc, usk.enc_key(), usk.mac_key())?;
                let att_key = UserSymmetricKey::from_bytes(&att_key_bytes)?;
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    if text.starts_with("2.") {
                        decrypt_bytes_authenticated(text, att_key.enc_key(), att_key.mac_key())?
                            .to_vec()
                    } else if text.starts_with("0.") {
                        return Err(CoreError::Crypto(
                            "拒绝解密未携带 MAC 校验的 Type 0 附件内容".to_string(),
                        ));
                    } else {
                        bytes
                    }
                } else {
                    bytes
                }
            } else {
                bytes
            };

            let file_name = att_meta
                .map(|m| m.file_name)
                .unwrap_or_else(|| format!("attachment-{attachment_id}"));
            return Ok(AttachmentDownloadResult {
                mime_type: guess_mime_from_filename(&file_name),
                file_name,
                data_base64: B64.encode(&dec_bytes),
            });
        }

        Err(CoreError::NotFound("附件不存在或离线不可用".to_string()))
    }

    pub async fn attachment_delete(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(), CoreError> {
        let mut account = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("保险库已锁定".to_string()));
            }
            acc
        };

        self.storage
            .delete_local_attachment(&account.id, attachment_id)?;

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cid = item_id.to_string();
            let aid = attachment_id.to_string();
            let _ = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cid = cid.clone();
                    let aid = aid.clone();
                    async move {
                        client
                            .delete_attachment(&server_url, &tok, &cid, &aid)
                            .await
                    }
                })
                .await;
        }

        let maybe_draft = {
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                if let Some(c) = unlocked.ciphers.get_mut(item_id) {
                    c.attachments.retain(|a| a.id != attachment_id);
                }
                if let Some(it) = unlocked.items.get_mut(item_id) {
                    it.payload.attachments.retain(|a| a.id != attachment_id);
                    Some(Self::item_to_draft(it))
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(draft) = maybe_draft {
            let _ = self.item_update(item_id, draft).await;
        }
        Ok(())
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

        let mut identities = Vec::new();
        for item in unlocked.items.values() {
            if item.deleted_at.is_some() || item.payload.archived {
                continue;
            }
            if item.payload.category != ItemCategory::SshKey {
                continue;
            }
            let all_fields: Vec<_> = item
                .payload
                .sections
                .iter()
                .flat_map(|s| s.fields.iter())
                .collect();
            let pub_key = all_fields
                .iter()
                .find(|f| f.field_type == FieldType::SshPublicKey && !f.value.trim().is_empty())
                .map(|f| f.value.trim().to_string());
            if let Some(pk) = pub_key {
                let fp = ssh_fingerprint_from_public(&pk).unwrap_or_default();
                identities.push(SshIdentity {
                    item_id: item.id.clone(),
                    title: item.title.clone(),
                    public_key: pk,
                    fingerprint_sha256: fp,
                });
            }
        }
        Ok(identities)
    }

    // --- Favicon ---

    pub async fn favicon_fetch(&self, host: &str) -> Result<Option<String>, CoreError> {
        let Some(clean_host) = validate_favicon_host(host) else {
            return Ok(None);
        };

        let (favicon_enabled, server_url) = {
            let guard = self.read_state()?;
            match &guard.account {
                Some(acc) => (acc.favicon_enabled, Some(acc.server_url.clone())),
                None => (true, None),
            }
        };

        if !favicon_enabled {
            return Ok(None);
        }

        if let Some((data_uri, fetched_at)) = self.storage.get_favicon_cache(&clean_host)? {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&fetched_at) {
                if Utc::now().signed_duration_since(dt.with_timezone(&Utc)) < Duration::days(7) {
                    return Ok(Some(data_uri));
                }
            }
        }

        let target = if let Some(base) = server_url {
            let allow_http = self.client.is_insecure_origin_allowed(&base);
            if let Ok(norm) = VaultwardenClient::normalize_base_url_with_policy(&base, allow_http)
            {
                Some((format!("{norm}/icons/{clean_host}/icon.png"), true))
            } else {
                None
            }
        } else {
            Some((format!("https://{clean_host}/favicon.ico"), false))
        };

        if let Some((url, trusted_proxy)) = target {
            if let Some(bytes) = self
                .client
                .fetch_favicon_bytes(&url, 64 * 1024, trusted_proxy)
                .await
            {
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
        }

        Ok(None)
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
        let usk = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.usk.clone()
        };

        let parsed =
            parse_import_payload_with_auth(format, data, is_base64, import_passphrase, Some(&usk))?;
        let mut vault_name_to_id: HashMap<String, String> = {
            let guard = self.read_state()?;
            guard
                .unlocked
                .as_ref()
                .map(|u| {
                    u.vaults
                        .iter()
                        .map(|v| (v.name.to_lowercase(), v.id.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };

        let mut imported_vaults = 0usize;
        if target_vault_id.is_none() {
            for vname in parsed.vaults {
                let key = vname.to_lowercase();
                if !vault_name_to_id.contains_key(&key) {
                    if let Ok(created) = self.vault_create(&vname, None, None).await {
                        vault_name_to_id.insert(key, created.id);
                        imported_vaults += 1;
                    }
                }
            }
        }

        let mut imported_items = 0usize;
        let mut skipped_items = parsed.skipped_items;
        let mut warnings = parsed.warnings;

        for (opt_vname, mut draft) in parsed.items {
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

            match self.item_create(draft).await {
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

    pub fn vault_export_emergency_kit(&self) -> Result<ExportResult, CoreError> {
        let guard = self.read_state()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let kdf_label = KdfConfig {
            kdf: acc.kdf_type,
            kdf_iterations: acc.kdf_iterations,
            kdf_memory: acc.kdf_memory,
            kdf_parallelism: acc.kdf_parallelism,
        }
        .label()
        .to_string();
        let display_name = if acc.display_name.trim().is_empty() {
            acc.email
                .split('@')
                .next()
                .unwrap_or("Keysmith User")
                .to_string()
        } else {
            acc.display_name.clone()
        };
        let now = Utc::now();
        let pdf_bytes = generate_emergency_kit_pdf(&EmergencyKitInput {
            email: acc.email.clone(),
            display_name,
            server_url: acc.server_url.clone(),
            kdf_label,
            account_id: acc.id.clone(),
            generated_at: now.format("%Y-%m-%d %H:%M UTC").to_string(),
        });
        Ok(ExportResult {
            file_name: format!("keysmith-emergency-kit-{}.pdf", now.format("%Y%m%d")),
            content: B64.encode(pdf_bytes),
        })
    }

    // --- Local Encrypted Snapshots ---

    pub fn snapshot_list(&self) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
        let guard = self.read_state()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let rows = self.storage.list_snapshots(&acc.id)?;
        Ok(rows
            .into_iter()
            .map(|r| LocalSnapshotInfo {
                id: r.id,
                file_name: r.file_name,
                created_at: r.created_at,
                size_bytes: r.payload_enc.len() as u64,
                item_count: r.item_count,
                vault_count: r.vault_count,
            })
            .collect())
    }

    pub fn snapshot_create(&self) -> Result<LocalSnapshotInfo, CoreError> {
        let keep_count = self
            .app_settings_get()
            .map(|s| s.snapshot_keep_count)
            .unwrap_or(5)
            .clamp(1, 50);
        let (account_id, vaults, items, usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let items: Vec<ItemDetail> = unlocked
                .items
                .values()
                .filter(|i| i.deleted_at.is_none())
                .cloned()
                .collect();
            (
                acc.id.clone(),
                unlocked.vaults.clone(),
                items,
                unlocked.usk.clone(),
            )
        };

        let (_, payload_enc) =
            build_export_content("keysmith_encrypted_json", &vaults, &items, &usk, None)?;
        let now = Utc::now();
        let id = new_uuid();
        let short_acc = &account_id[..account_id.len().min(8)];
        let file_name = format!(
            "snapshot-{short_acc}-{}-{}.json",
            now.format("%Y%m%d-%H%M%S"),
            &id[..6]
        );
        let created_at = now.to_rfc3339();
        let size_bytes = payload_enc.len() as u64;
        let item_count = items.len();
        let vault_count = vaults.len();

        let snap = StoredSnapshot {
            id: id.clone(),
            account_id,
            file_name: file_name.clone(),
            created_at: created_at.clone(),
            item_count,
            vault_count,
            payload_enc,
        };
        self.storage.insert_snapshot(&snap, keep_count)?;

        Ok(LocalSnapshotInfo {
            id,
            file_name,
            created_at,
            size_bytes,
            item_count,
            vault_count,
        })
    }

    pub async fn snapshot_restore(&self, snapshot_id: &str) -> Result<ImportSummary, CoreError> {
        let (account_id, usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            (acc.id.clone(), unlocked.usk.clone())
        };

        let snap = self
            .storage
            .get_snapshot(&account_id, snapshot_id)?
            .ok_or_else(|| CoreError::NotFound("指定的本地快照不存在".to_string()))?;

        let bundle = decrypt_and_parse_keysmith_bundle(&snap.payload_enc, None, Some(&usk))?;

        let mut vault_id_remap: HashMap<String, String> = HashMap::new();
        vault_id_remap.insert(
            DEFAULT_PERSONAL_VAULT_ID.to_string(),
            DEFAULT_PERSONAL_VAULT_ID.to_string(),
        );
        let existing_vaults = self.vault_list()?;
        let mut imported_vaults = 0usize;

        for sv in &bundle.vaults {
            if sv.is_default || sv.id == DEFAULT_PERSONAL_VAULT_ID {
                continue;
            }
            if let Some(found) = existing_vaults
                .iter()
                .find(|ev| ev.id == sv.id || ev.name.eq_ignore_ascii_case(&sv.name))
            {
                vault_id_remap.insert(sv.id.clone(), found.id.clone());
            } else if let Ok(created) = self
                .vault_create(&sv.name, Some(&sv.color), Some(&sv.icon))
                .await
            {
                if sv.travel_safe {
                    let _ = self.vault_set_travel_safe(&created.id, true).await;
                }
                vault_id_remap.insert(sv.id.clone(), created.id);
                imported_vaults += 1;
            }
        }

        let existing_ids: HashSet<String> = {
            let guard = self.read_state()?;
            guard
                .unlocked
                .as_ref()
                .map(|u| u.items.keys().cloned().collect())
                .unwrap_or_default()
        };

        let mut imported_items = 0usize;
        let mut skipped_items = 0usize;
        let mut warnings = Vec::new();

        for detail in bundle.items {
            let mapped_vault = vault_id_remap
                .get(&detail.vault_id)
                .cloned()
                .unwrap_or_else(|| DEFAULT_PERSONAL_VAULT_ID.to_string());
            let mut draft = detail.to_draft();
            draft.vault_id = mapped_vault;

            let res = if existing_ids.contains(&detail.id) {
                if detail.deleted_at.is_none() {
                    let _ = self.item_restore(&detail.id).await;
                }
                self.item_update(&detail.id, draft).await
            } else {
                draft.id = None;
                self.item_create(draft).await
            };
            match res {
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

    pub fn snapshot_delete(&self, snapshot_id: &str) -> Result<(), CoreError> {
        let guard = self.read_state()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        self.storage.delete_snapshot(&acc.id, snapshot_id)
    }

    pub fn maybe_create_scheduled_snapshot(&self) {
        let Ok(settings) = self.app_settings_get() else {
            return;
        };
        if settings.snapshot_interval_days == 0 {
            return;
        }
        let should_create = {
            let Ok(guard) = self.read_state() else {
                return;
            };
            let Some(acc) = guard.account.as_ref() else {
                return;
            };
            if acc.travel_mode {
                return;
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return;
            };
            if unlocked.items.values().all(|i| i.deleted_at.is_some()) {
                return;
            }
            let Ok(existing) = self.storage.list_snapshots(&acc.id) else {
                return;
            };
            match existing.first() {
                None => true,
                Some(latest) => DateTime::parse_from_rfc3339(&latest.created_at)
                    .map(|dt| {
                        Utc::now().signed_duration_since(dt.with_timezone(&Utc))
                            >= Duration::days(settings.snapshot_interval_days as i64)
                    })
                    .unwrap_or(true),
            }
        };
        if should_create {
            let _ = self.snapshot_create();
        }
    }

    // --- Developer Secret Reference (`ks://...`) ---

    pub fn resolve_secret_reference(&self, reference: &str) -> Result<(ItemDetail, String), CoreError> {
        let trimmed = reference.trim();
        let rest = trimmed
            .strip_prefix("ks://")
            .ok_or_else(|| CoreError::Validation(format!("无效的密钥引用格式 (需以 ks:// 开头): {trimmed}")))?;
        let segments: Vec<String> = rest
            .split('/')
            .filter(|s| !s.is_empty())
            .map(percent_decode_segment)
            .collect();
        if segments.len() < 2 || segments.len() > 3 {
            return Err(CoreError::Validation(format!(
                "无效的密钥引用路径 (支持 ks://<vault>/<item>/<field> 或 ks://<item>/<field>): {trimmed}"
            )));
        }

        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁 Keysmith".to_string()))?;

        let (vault_filter, item_query, field_query) = if segments.len() == 3 {
            (Some(segments[0].as_str()), segments[1].as_str(), segments[2].as_str())
        } else {
            (None, segments[0].as_str(), segments[1].as_str())
        };

        let target_vault_id = if let Some(vf) = vault_filter {
            let vf_lower = vf.to_lowercase();
            let matched = unlocked
                .vaults
                .iter()
                .find(|v| {
                    v.id == vf
                        || v.name.to_lowercase() == vf_lower
                        || (v.is_default && matches!(vf_lower.as_str(), "personal" | "default" | "个人"))
                })
                .ok_or_else(|| CoreError::NotFound(format!("未找到保险库: {vf}")))?;
            Some(matched.id.clone())
        } else {
            None
        };

        let item_lower = item_query.to_lowercase();
        let item = unlocked
            .items
            .values()
            .filter(|it| it.deleted_at.is_none() && !it.payload.archived)
            .filter(|it| {
                target_vault_id
                    .as_ref()
                    .map(|vid| &it.vault_id == vid)
                    .unwrap_or(true)
            })
            .find(|it| it.id == item_query || it.title.to_lowercase() == item_lower)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("未找到匹配的凭据条目: {item_query}")))?;

        let fq = field_query.trim();
        let fq_lower = fq.to_lowercase();
        let all_fields: Vec<_> = item
            .payload
            .sections
            .iter()
            .flat_map(|sec| sec.fields.iter().map(move |f| (sec.title.as_str(), f)))
            .collect();

        let value = match fq_lower.as_str() {
            "username" | "user" | "用户名" => all_fields
                .iter()
                .find(|(_, f)| f.purpose == Some(FieldPurpose::Username))
                .or_else(|| {
                    all_fields
                        .iter()
                        .find(|(_, f)| f.label.to_lowercase() == "username" || f.label == "用户名")
                })
                .map(|(_, f)| f.value.clone()),
            "password" | "pass" | "密码" => all_fields
                .iter()
                .find(|(_, f)| f.purpose == Some(FieldPurpose::Password))
                .or_else(|| {
                    all_fields
                        .iter()
                        .find(|(_, f)| f.field_type == FieldType::Password)
                })
                .map(|(_, f)| f.value.clone()),
            "totp" | "otp" | "2fa" => {
                let raw_secret = all_fields
                    .iter()
                    .find(|(_, f)| {
                        f.field_type == FieldType::Totp || f.purpose == Some(FieldPurpose::Totp)
                    })
                    .map(|(_, f)| f.value.as_str())
                    .ok_or_else(|| CoreError::NotFound(format!("条目 '{}' 未配置 TOTP", item.title)))?;
                Some(compute_totp(raw_secret)?.code)
            }
            "totp_secret" | "totpsecret" => all_fields
                .iter()
                .find(|(_, f)| {
                    f.field_type == FieldType::Totp || f.purpose == Some(FieldPurpose::Totp)
                })
                .map(|(_, f)| f.value.clone()),
            "notes" | "note" | "备注" => Some(item.payload.notes.clone()),
            "url" | "uri" | "网址" => item.payload.urls.first().map(|u| u.uri.clone()),
            "public_key" | "publickey" | "公钥" => all_fields
                .iter()
                .find(|(_, f)| f.field_type == FieldType::SshPublicKey)
                .map(|(_, f)| f.value.clone()),
            "private_key" | "privatekey" | "私钥" => all_fields
                .iter()
                .find(|(_, f)| f.field_type == FieldType::SshPrivateKey)
                .map(|(_, f)| f.value.clone()),
            _ => all_fields
                .iter()
                .find(|(sec_title, f)| {
                    f.id == fq
                        || f.label.to_lowercase() == fq_lower
                        || (!sec_title.is_empty()
                            && format!("{}.{}", sec_title.to_lowercase(), f.label.to_lowercase())
                                == fq_lower)
                })
                .map(|(_, f)| f.value.clone()),
        }
        .ok_or_else(|| {
            CoreError::NotFound(format!(
                "条目 '{}' 中未找到字段 '{field_query}'",
                item.title
            ))
        })?;

        Ok((item, value))
    }

    pub async fn vault_export(
        &self,
        format: &str,
        master_password: &str,
        export_passphrase: Option<&str>,
    ) -> Result<ExportResult, CoreError> {
        if master_password.is_empty() {
            return Err(CoreError::Validation("导出前需要输入主密码验证身份".to_string()));
        }

        let (account, vaults, items, usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let items: Vec<ItemDetail> = unlocked.items.values().cloned().collect();
            (acc, unlocked.vaults.clone(), items, unlocked.usk.clone())
        };

        // Verify master password before allowing export
        let kdf = KdfConfig {
            kdf: account.kdf_type,
            kdf_iterations: account.kdf_iterations,
            kdf_memory: account.kdf_memory,
            kdf_parallelism: account.kdf_parallelism,
        };
        let pw_owned = master_password.to_string();
        let email_owned = account.email.clone();
        let protected = account.protected_symmetric_key.clone();
        let fmt = format.to_string();
        let pass_owned = export_passphrase.map(|s| s.to_string());

        let (file_name, content) = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            let smk = stretch_master_key(&mk)?;
            unprotect_user_symmetric_key(&protected, &smk)
                .map_err(|_| CoreError::auth("主密码校验失败，无法导出"))?;
            build_export_content(&fmt, &vaults, &items, &usk, pass_owned.as_deref())
        })
        .await
        .map_err(|e| CoreError::Internal(format!("导出任务执行失败: {e}")))??;

        Ok(ExportResult { file_name, content })
    }

    // --- Watchtower / Clipboard ---

    pub async fn watchtower_scan(&self, check_hibp: bool) -> Result<WatchtowerReport, CoreError> {
        let items: Vec<ItemDetail> = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.items.values().cloned().collect()
        };

        if check_hibp {
            let breached = check_hibp_breached_sha1_hashes(&self.client, &items).await?;
            let now = Utc::now().to_rfc3339();
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                unlocked.hibp_breached = Some(breached);
                unlocked.hibp_checked_at = Some(now);
                return Ok(run_watchtower_audit(
                    &items,
                    unlocked.hibp_breached.as_ref(),
                    unlocked.hibp_checked_at.clone(),
                ));
            }
        }

        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        Ok(run_watchtower_audit(
            &items,
            unlocked.hibp_breached.as_ref(),
            unlocked.hibp_checked_at.clone(),
        ))
    }

    pub fn clipboard_copy_secret(
        &self,
        text: &str,
        label: &str,
        is_sensitive: bool,
    ) -> Result<(), CoreError> {
        self.clipboard_copy_secret_with_timeout(text, label, is_sensitive, None)
    }

    pub fn clipboard_copy_secret_with_timeout(
        &self,
        text: &str,
        label: &str,
        is_sensitive: bool,
        clear_after_secs: Option<u64>,
    ) -> Result<(), CoreError> {
        let clear_after = match clear_after_secs {
            Some(s) => s,
            None => {
                let guard = self.read_state()?;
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

    // --- Account Profile ---

    fn account_user_handle(account_id: &str) -> String {
        URL_SAFE_NO_PAD.encode(account_id.as_bytes())
    }

    pub fn account_update_profile(
        &self,
        display_name: &str,
    ) -> Result<AccountProfileResponse, CoreError> {
        let mut guard = self.write_state()?;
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

    // --- Vaultwarden Sends ---

    pub async fn send_list(&self) -> Result<Vec<SendItem>, CoreError> {
        let (mut account, usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            (acc, unlocked.usk.clone())
        };

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            if let Ok(remote_sends) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    async move { client.list_sends(&server_url, &tok).await }
                })
                .await
            {
                self.storage.replace_synced_sends(&account.id, &remote_sends)?;
                let mut sends = HashMap::new();
                let mut send_dtos = HashMap::new();
                let mut send_seeds = HashMap::new();
                for dto in remote_sends {
                    if let Ok((item, seed)) = decode_send_dto(&dto, &usk, &account.server_url) {
                        send_dtos.insert(dto.id.clone(), dto);
                        send_seeds.insert(item.id.clone(), seed);
                        sends.insert(item.id.clone(), item);
                    }
                }
                let mut guard = self.write_state()?;
                if let Some(unlocked) = &mut guard.unlocked {
                    unlocked.sends = sends;
                    unlocked.send_dtos = send_dtos;
                    unlocked.send_seeds = send_seeds;
                }
            }
        }

        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let mut out: Vec<SendItem> = unlocked.sends.values().cloned().collect();
        out.sort_by(|a, b| b.revision_date.cmp(&a.revision_date));
        Ok(out)
    }

    pub async fn send_create_text(&self, input: SendCreateTextInput) -> Result<SendItem, CoreError> {
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }
        if input.text.is_empty() {
            return Err(CoreError::Validation("Send 文本内容不能为空".to_string()));
        }

        let (mut account, usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            (acc, unlocked.usk.clone())
        };

        let seed = generate_send_seed();
        let payload = encode_send_payload(
            SendType::Text,
            &input.name,
            input.notes.as_deref(),
            Some((&input.text, input.hidden)),
            None,
            input.max_access_count,
            input.expiration_date.as_deref(),
            &input.deletion_date,
            input.password.as_deref(),
            input.disabled,
            input.hide_email,
            &seed,
            &usk,
        )?;

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let p_clone = payload.clone();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let p = p_clone.clone();
                async move { client.create_text_send(&server_url, &tok, &p).await }
            })
            .await?
        } else {
            let now = Utc::now().to_rfc3339();
            let local_id = new_uuid();
            let access_id = URL_SAFE_NO_PAD.encode(&seed[..8]);
            SendDto {
                id: local_id,
                access_id,
                send_type: 0,
                name: Some(payload.name),
                notes: payload.notes,
                key: Some(payload.key),
                max_access_count: payload.max_access_count,
                access_count: 0,
                revision_date: Some(now),
                expiration_date: payload.expiration_date,
                deletion_date: payload.deletion_date,
                password: payload.password.map(serde_json::Value::String),
                disabled: payload.disabled,
                hide_email: payload.hide_email,
                text: payload.text,
                file: None,
                extra: Default::default(),
            }
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.send_dtos.insert(dto.id.clone(), dto);
            unlocked.send_seeds.insert(item.id.clone(), decoded_seed);
            unlocked.sends.insert(item.id.clone(), item.clone());
        }
        Ok(item)
    }

    pub async fn send_create_file(&self, input: SendCreateFileInput) -> Result<SendItem, CoreError> {
        const MAX_SEND_FILE_BYTES: usize = 10 * 1024 * 1024;
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }
        let clean_file_name = input.file_name.trim();
        if clean_file_name.is_empty() {
            return Err(CoreError::Validation("文件名不能为空".to_string()));
        }
        let raw_b64 = input
            .data_base64
            .trim()
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| input.data_base64.trim());
        let raw_bytes = B64
            .decode(raw_b64)
            .map_err(|e| CoreError::Validation(format!("文件 Base64 解码失败: {e}")))?;
        if raw_bytes.len() > MAX_SEND_FILE_BYTES {
            return Err(CoreError::Validation(
                "文件大小超过客户端上限 (10 MB)".to_string(),
            ));
        }

        let (mut account, usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            (acc, unlocked.usk.clone())
        };

        let seed = generate_send_seed();
        let send_key = derive_send_key(&seed)?;
        let enc_bytes = encrypt_send_buffer(&raw_bytes, send_key.enc_key(), send_key.mac_key())?;
        let enc_size = enc_bytes.len() as u64;

        let payload = encode_send_payload(
            SendType::File,
            &input.name,
            input.notes.as_deref(),
            None,
            Some((clean_file_name, enc_size)),
            input.max_access_count,
            input.expiration_date.as_deref(),
            &input.deletion_date,
            input.password.as_deref(),
            input.disabled,
            input.hide_email,
            &seed,
            &usk,
        )?;
        let enc_file_name = payload
            .file
            .as_ref()
            .and_then(|f| f.file_name.clone())
            .unwrap_or_else(|| clean_file_name.to_string());

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let p_clone = payload.clone();
            let fname_clone = enc_file_name.clone();
            let bytes_clone = enc_bytes.clone();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let p = p_clone.clone();
                let fname = fname_clone.clone();
                let bytes = bytes_clone.clone();
                async move {
                    client
                        .create_file_send(&server_url, &tok, &p, &fname, bytes)
                        .await
                }
            })
            .await?
        } else {
            let now = Utc::now().to_rfc3339();
            let local_id = new_uuid();
            let access_id = URL_SAFE_NO_PAD.encode(&seed[..8]);
            SendDto {
                id: local_id,
                access_id,
                send_type: 1,
                name: Some(payload.name),
                notes: payload.notes,
                key: Some(payload.key),
                max_access_count: payload.max_access_count,
                access_count: 0,
                revision_date: Some(now),
                expiration_date: payload.expiration_date,
                deletion_date: payload.deletion_date,
                password: payload.password.map(serde_json::Value::String),
                disabled: payload.disabled,
                hide_email: payload.hide_email,
                text: None,
                file: Some(SendFileDto {
                    id: Some(new_uuid()),
                    file_name: Some(enc_file_name),
                    size: Some(serde_json::Value::from(raw_bytes.len() as u64)),
                    size_name: Some(format_size_bytes(raw_bytes.len() as u64)),
                    extra: Default::default(),
                }),
                extra: Default::default(),
            }
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.send_dtos.insert(dto.id.clone(), dto);
            unlocked.send_seeds.insert(item.id.clone(), decoded_seed);
            unlocked.sends.insert(item.id.clone(), item.clone());
        }
        Ok(item)
    }

    pub async fn send_update(&self, id: &str, input: SendUpdateInput) -> Result<SendItem, CoreError> {
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }

        let (mut account, usk, existing_item, existing_dto, seed) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let existing = unlocked
                .sends
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("Send 不存在".to_string()))?;
            let dto = unlocked.send_dtos.get(id).cloned();
            let seed = unlocked
                .send_seeds
                .get(id)
                .cloned()
                .unwrap_or_else(generate_send_seed);
            (acc, unlocked.usk.clone(), existing, dto, seed)
        };

        let effective_text = match existing_item.send_type {
            SendType::Text => Some((
                input
                    .text
                    .as_deref()
                    .or(existing_item.text.as_deref())
                    .unwrap_or(""),
                input.hidden.unwrap_or(existing_item.hidden),
            )),
            SendType::File => None,
        };
        let effective_file = match existing_item.send_type {
            SendType::File => Some((
                existing_item.file_name.as_deref().unwrap_or("file.bin"),
                existing_item.file_size.unwrap_or(0),
            )),
            SendType::Text => None,
        };

        let mut payload = encode_send_payload(
            existing_item.send_type,
            &input.name,
            input.notes.as_deref(),
            effective_text.map(|(t, h)| (t, h)),
            effective_file,
            input.max_access_count,
            input.expiration_date.as_deref(),
            &input.deletion_date,
            input.password.as_deref(),
            input.disabled,
            input.hide_email,
            &seed,
            &usk,
        )?;
        payload.file_length = None;

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            let p_clone = payload.clone();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = id_owned.clone();
                let p = p_clone.clone();
                async move { client.update_send(&server_url, &tok, &id, &p).await }
            })
            .await?
        } else {
            let mut next = existing_dto.unwrap_or_default();
            next.id = existing_item.id.clone();
            next.access_id = existing_item.access_id.clone();
            next.name = Some(payload.name);
            next.notes = payload.notes;
            next.key = Some(payload.key);
            next.max_access_count = payload.max_access_count;
            next.expiration_date = payload.expiration_date;
            next.deletion_date = payload.deletion_date;
            next.revision_date = Some(Utc::now().to_rfc3339());
            if let Some(pw) = payload.password {
                next.password = Some(serde_json::Value::String(pw));
            }
            next.disabled = payload.disabled;
            next.hide_email = payload.hide_email;
            if payload.text.is_some() {
                next.text = payload.text;
            }
            next
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.send_dtos.insert(dto.id.clone(), dto);
            unlocked.send_seeds.insert(item.id.clone(), decoded_seed);
            unlocked.sends.insert(item.id.clone(), item.clone());
        }
        Ok(item)
    }

    pub async fn send_remove_password(&self, id: &str) -> Result<SendItem, CoreError> {
        let (mut account, usk, existing_dto) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let dto = unlocked
                .send_dtos
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("Send 不存在".to_string()))?;
            (acc, unlocked.usk.clone(), dto)
        };

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = id_owned.clone();
                async move { client.remove_send_password(&server_url, &tok, &id).await }
            })
            .await?
        } else {
            let mut next = existing_dto;
            next.password = None;
            next.revision_date = Some(Utc::now().to_rfc3339());
            next
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.send_dtos.insert(dto.id.clone(), dto);
            unlocked.send_seeds.insert(item.id.clone(), decoded_seed);
            unlocked.sends.insert(item.id.clone(), item.clone());
        }
        Ok(item)
    }

    pub async fn send_delete(&self, id: &str) -> Result<(), CoreError> {
        let mut account = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("保险库已锁定".to_string()));
            }
            acc
        };

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = id_owned.clone();
                async move { client.delete_send(&server_url, &tok, &id).await }
            })
            .await?;
        }

        self.storage.delete_send_row(id)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.sends.remove(id);
            unlocked.send_dtos.remove(id);
            unlocked.send_seeds.remove(id);
        }
        Ok(())
    }

    // --- Organizations & Collections ---

    pub fn organization_list(&self) -> Result<Vec<OrganizationInfo>, CoreError> {
        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("Vault is locked".to_string()))?;
        Ok(unlocked.organizations.clone())
    }

    pub async fn item_share_to_organization(
        &self,
        item_id: &str,
        organization_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<ItemDetail, CoreError> {
        let org_id = organization_id.trim().to_string();
        if org_id.is_empty() || collection_ids.is_empty() {
            return Err(CoreError::Validation(
                "Organization ID and at least one collection are required".to_string(),
            ));
        }

        let (mut account, mut org_cipher, org_usk) = {
            let guard = self.read_state()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("No active account".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("Vault is locked".to_string()))?;
            let item = unlocked
                .items
                .get(item_id)
                .ok_or_else(|| CoreError::NotFound("Item not found".to_string()))?;
            let org_usk = unlocked
                .org_keys
                .get(&org_id)
                .cloned()
                .ok_or_else(|| {
                    CoreError::Crypto(
                        "Missing decrypted organization symmetric key; re-sync or log in again"
                            .to_string(),
                    )
                })?;
            let draft = Self::item_to_draft(item);
            let (mut c, _) = draft_to_cipher(&item.id, &draft, None, Some(item), &org_usk)?;
            c.organization_id = Some(org_id.clone());
            c.folder_id = None;
            c.collection_ids = collection_ids.clone();
            (acc, c, org_usk)
        };

        if !self.has_online_session() {
            return Err(CoreError::InvalidState(
                "Sharing to an organization requires server connectivity".to_string(),
            ));
        }

        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let item_id_owned = item_id.to_string();
        let cipher_clone = org_cipher.clone();
        let col_ids_clone = collection_ids.clone();
        let encrypted_for = account.id.clone();

        org_cipher = self
            .with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = item_id_owned.clone();
                let c = cipher_clone.clone();
                let cols = col_ids_clone.clone();
                let encrypted_for = encrypted_for.clone();
                async move {
                    client
                        .share_cipher(&server_url, &tok, &id, &c, &cols, &encrypted_for)
                        .await
                }
            })
            .await?;

        self.storage.upsert_cipher(&account.id, &org_cipher, None)?;
        let updated_item = cipher_to_item(&org_cipher, &org_usk)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.ciphers.insert(org_cipher.id.clone(), org_cipher);
            unlocked
                .items
                .insert(updated_item.id.clone(), updated_item.clone());
            Self::recompute_vault_counts(unlocked);
        }
        self.mark_remote_mutation_synced(&mut account, &mut guard);
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(updated_item)
    }

    // --- App Settings & Storage Maintenance ---

    pub fn app_settings_get(&self) -> Result<AppSettings, CoreError> {
        let raw = self.storage.get_all_app_settings()?;
        let language = raw
            .get("language")
            .cloned()
            .filter(|v| {
                matches!(
                    v.as_str(),
                    "system" | "en" | "zh-CN" | "zh-TW" | "ja" | "ko" | "de" | "fr" | "es"
                )
            })
            .unwrap_or_else(|| "en".to_string());
        let theme = raw
            .get("theme")
            .cloned()
            .filter(|v| matches!(v.as_str(), "system" | "light" | "dark"))
            .unwrap_or_else(|| "system".to_string());
        let custom_shortcuts = raw
            .get("custom_shortcuts")
            .and_then(|s| serde_json::from_str::<HashMap<String, String>>(s).ok())
            .unwrap_or_default();
        let last_server_url = raw
            .get("last_server_url")
            .cloned()
            .filter(|s| !s.trim().is_empty());

        let mut masked_email = raw
            .get("masked_email")
            .and_then(|s| serde_json::from_str::<MaskedEmailConfig>(s).ok())
            .unwrap_or_default();
        if masked_email.api_key.starts_with("2.") {
            let dec = self
                .read_state()
                .ok()
                .and_then(|g| {
                    g.unlocked
                        .as_ref()
                        .and_then(|u| u.usk.decrypt_string_authenticated(&masked_email.api_key).ok())
                        .map(|z| z.to_string())
                })
                .unwrap_or_default();
            masked_email.api_key = dec;
        }

        let custom_equivalent_domains = raw
            .get("custom_equivalent_domains")
            .and_then(|s| serde_json::from_str::<Vec<Vec<String>>>(s).ok())
            .unwrap_or_default();
        let disabled_autofill_domains = raw
            .get("disabled_autofill_domains")
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
            .unwrap_or_default();
        let auto_copy_totp_on_fill = raw
            .get("auto_copy_totp_on_fill")
            .map(|s| s != "false")
            .unwrap_or(true);
        let ssh_agent_enabled = raw
            .get("ssh_agent_enabled")
            .map(|s| s == "true")
            .unwrap_or(false);
        let ssh_approval_policy = raw
            .get("ssh_approval_policy")
            .cloned()
            .filter(|v| matches!(v.as_str(), "always" | "60s" | "until_lock"))
            .unwrap_or_else(|| "60s".to_string());
        let snapshot_interval_days = raw
            .get("snapshot_interval_days")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1);
        let snapshot_keep_count = raw
            .get("snapshot_keep_count")
            .and_then(|s| s.parse::<usize>().ok())
            .map(|n| n.clamp(1, 50))
            .unwrap_or(5);
        let sync_mode = raw
            .get("sync_mode")
            .cloned()
            .filter(|v| matches!(v.as_str(), "auto" | "manual"))
            .unwrap_or_else(|| "auto".to_string());
        let macos_login_keychain_fallback = raw
            .get("macos_login_keychain_fallback")
            .map(|s| s == "true")
            .unwrap_or(false);

        Ok(AppSettings {
            language,
            theme,
            custom_shortcuts,
            last_server_url,
            masked_email,
            custom_equivalent_domains,
            disabled_autofill_domains,
            auto_copy_totp_on_fill,
            ssh_agent_enabled,
            ssh_approval_policy,
            snapshot_interval_days,
            snapshot_keep_count,
            sync_mode,
            macos_login_keychain_fallback,
        })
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
                        me.api_key = unlocked.usk.encrypt_string(me.api_key.trim())?;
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
                        if acc.biometric_enabled && self.biometric.is_available() {
                            let _ = self
                                .biometric
                                .save_unlock_key(&acc.id, &*unlocked.usk.to_bytes());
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
                        if acc.biometric_enabled {
                            if !self.biometric.is_available()
                                || self
                                    .biometric
                                    .save_unlock_key(&acc.id, &*unlocked.usk.to_bytes())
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
                if let Some(acc) = updated_acc {
                    self.storage.upsert_account(&acc)?;
                }
            }
        }
        self.app_settings_get()
    }

    pub fn checkpoint_storage(&self) -> Result<(), CoreError> {
        self.storage.wal_checkpoint()
    }
}

#[cfg(test)]
mod auto_lock_tests {
    use super::*;
    use crate::traits::{NoopBiometricKeyStore, NoopClipboardManager};

    async fn setup_unlocked_core(auto_lock_minutes: u32, auto_lock_seconds: Option<i32>) -> AppCore {
        let storage = Storage::open_in_memory().unwrap();
        let kdf = KdfConfig {
            kdf: 0,
            kdf_iterations: 5_000,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        let mk = derive_master_key("LockPass#2026!", "autolock@example.com", &kdf).unwrap();
        let smk = stretch_master_key(&mk).unwrap();
        let usk = UserSymmetricKey::generate();
        let mut acc = StoredAccount::default_prefs(
            "acc-autolock".to_string(),
            "https://vault.example.com".to_string(),
            "autolock@example.com".to_string(),
            "autolock".to_string(),
            kdf.kdf,
            kdf.kdf_iterations,
            kdf.kdf_memory,
            kdf.kdf_parallelism,
            protect_user_symmetric_key(&usk, &smk).unwrap(),
            "dev-autolock".to_string(),
        );
        acc.auto_lock_minutes = auto_lock_minutes;
        acc.auto_lock_seconds = auto_lock_seconds;
        storage.upsert_account(&acc).unwrap();

        let core = AppCore::with_storage_and_client_info(
            storage,
            Arc::new(NoopBiometricKeyStore),
            Arc::new(NoopClipboardManager),
            Some("Keysmith/0.1.4 (iOS; SwiftUI)".to_string()),
        )
        .unwrap();
        core.session_unlock_password("LockPass#2026!").await.unwrap();
        core
    }

    #[tokio::test]
    async fn sub_minute_auto_lock_15s_30s_never_and_fallback() {
        // 15 seconds exact threshold
        let core_15 = setup_unlocked_core(15, Some(15)).await;
        assert_eq!(core_15.session_get_state().auto_lock_seconds, Some(15));
        core_15.force_last_activity_elapsed_for_test(14);
        assert!(!core_15.check_auto_lock().unwrap());
        core_15.force_last_activity_elapsed_for_test(15);
        assert!(core_15.check_auto_lock().unwrap());
        assert_eq!(core_15.session_get_state().status, AuthStatus::Locked);

        // 30 seconds via session_update_preferences + persistence reload
        let core_30 = setup_unlocked_core(15, None).await;
        let updated = core_30
            .session_update_preferences(SessionPreferencesPatch {
                auto_lock_seconds: Some(30),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(updated.auto_lock_seconds, Some(30));
        core_30.force_last_activity_elapsed_for_test(29);
        assert!(!core_30.check_auto_lock().unwrap());
        core_30.force_last_activity_elapsed_for_test(30);
        assert!(core_30.check_auto_lock().unwrap());

        // -1 means Never, even after a very long elapsed time
        let core_never = setup_unlocked_core(1, Some(-1)).await;
        core_never.force_last_activity_elapsed_for_test(86_400);
        assert!(!core_never.check_auto_lock().unwrap());
        assert_eq!(core_never.session_get_state().status, AuthStatus::Unlocked);

        // Fallback to auto_lock_minutes * 60 when auto_lock_seconds is None
        let core_fallback = setup_unlocked_core(2, None).await;
        core_fallback.force_last_activity_elapsed_for_test(119);
        assert!(!core_fallback.check_auto_lock().unwrap());
        core_fallback.force_last_activity_elapsed_for_test(120);
        assert!(core_fallback.check_auto_lock().unwrap());

        // Preserve auto_lock_minutes == 0 meaning Never when auto_lock_seconds is None
        let core_min_zero = setup_unlocked_core(0, None).await;
        core_min_zero.force_last_activity_elapsed_for_test(86_400);
        assert!(!core_min_zero.check_auto_lock().unwrap());
    }
}

fn percent_decode_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(h), Ok(l)) = (
                std::str::from_utf8(&bytes[i + 1..i + 2]),
                std::str::from_utf8(&bytes[i + 2..i + 3]),
            ) {
                if let (Ok(hi), Ok(lo)) = (u8::from_str_radix(h, 16), u8::from_str_radix(l, 16)) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        Some("image/x-icon")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml") {
        Some("image/svg+xml")
    } else {
        None
    }
}

fn guess_mime_from_filename(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png".to_string()
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg".to_string()
    } else if lower.ends_with(".gif") {
        "image/gif".to_string()
    } else if lower.ends_with(".webp") {
        "image/webp".to_string()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_string()
    } else if lower.ends_with(".pdf") {
        "application/pdf".to_string()
    } else if lower.ends_with(".md") || lower.ends_with(".markdown") {
        "text/markdown".to_string()
    } else if lower.ends_with(".csv") {
        "text/csv".to_string()
    } else if lower.ends_with(".json") {
        "application/json".to_string()
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        "text/yaml".to_string()
    } else if lower.ends_with(".txt")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".pub")
        || lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower.ends_with(".env")
        || lower.ends_with(".toml")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".log")
        || lower.ends_with(".xml")
    {
        "text/plain".to_string()
    } else {
        "application/octet-stream".to_string()
    }
}
