use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use base64::{
    engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use chrono::{DateTime, Duration, Utc};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::crypto::{
    decrypt_bytes_authenticated, decrypt_org_symmetric_key, derive_master_key,
    derive_master_password_hash, derive_send_key, encrypt_bytes, encrypt_send_buffer,
    generate_rsa_keypair, generate_send_seed, normalize_email, protect_user_symmetric_key,
    stretch_master_key, unprotect_user_symmetric_key, KdfConfig, UserSymmetricKey,
};
use crate::domain::codec::{
    cipher_to_item, collection_to_vault, decode_send_dto, draft_to_cipher,
    draft_to_keysmith_envelope_cipher, encode_send_payload, encode_vault_meta, encode_vault_name,
    folder_to_vault, new_uuid,
};
use crate::domain::{
    format_size_bytes, AccountMode, AccountProfileResponse, AccountSummary, AppSettings,
    AuthStatus, CollectionInfo, ExportResult, GeneratorHistoryEntry, ImportSummary,
    ItemAttachment, ItemDetail, ItemDraft, LocalSnapshotInfo, MaskedEmailConfig,
    OrganizationInfo, SendCreateFileInput, SendCreateTextInput, SendItem, SendType,
    SendUpdateInput, ServerCheckResult, SessionPreferencesPatch, SessionState, SyncStateKind,
    SyncStatus, Vault, WatchtowerFlagsPatch, DEFAULT_PERSONAL_VAULT_ID,
    DEFAULT_QUICK_ACCESS_SHORTCUT,
};
use crate::error::CoreError;
use crate::importers::{
    build_export_content, build_export_content_with_options, decrypt_and_parse_keysmith_bundle,
    generate_emergency_kit_pdf, parse_import_payload_with_options, EmergencyKitInput,
};
use crate::protocol::{
    two_factor_provider, validate_favicon_host, CipherDto, CollectionDto, DomainsDto, FolderDto,
    GlobalEquivalentDomainDto, OrganizationDto, RegisterKeysRequest, RegisterRequest, SendDto,
    SendFileDto, TwoFactorSubmission, UpdateDomainsRequest, VaultwardenClient,
};
use crate::storage::{
    Storage, StoredAccount, StoredCipher, StoredGeneratorHistory, StoredLocalAttachment,
    StoredSnapshot, StoredVault,
};
use crate::traits::BiometricKeyStore;

use super::backend::{
    rehydrate_ephemeral_pin_after_unlock, BackendState, BoxFuture, CloudState, CoreState, ItemOp,
    LocalSessionPrefs, PinVaultKey, UnlockedMemory, VaultBackend,
};
use super::localized_biometric_reason;
use super::working_set::WorkingSet;

const KEYSMITH_ACCOUNT_RP_ID: &str = "keysmith.local";

fn has_sufficient_master_password_complexity(pw: &str) -> bool {
    let has_lower = pw.chars().any(|c| c.is_lowercase());
    let has_upper = pw.chars().any(|c| c.is_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_other = pw
        .chars()
        .any(|c| !c.is_lowercase() && !c.is_uppercase() && !c.is_ascii_digit());
    let classes =
        u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_other);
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

pub(crate) fn build_session_state(guard: &CoreState, biometric_available: bool) -> SessionState {
    if guard.mode == AccountMode::Local {
        if let Some(local) = &guard.local_info {
            let status = if guard.unlocked.is_some() {
                AuthStatus::Unlocked
            } else {
                AuthStatus::Locked
            };
            return SessionState {
                account_id: local.vault_id.clone(),
                status,
                mode: AccountMode::Local,
                local: Some(local.clone()),
                email: String::new(),
                display_name: local.display_name.clone(),
                server_url: String::new(),
                biometric_enabled: false,
                auto_lock_minutes: 15,
                clipboard_clear_seconds: 30,
                last_sync_at: local.last_pushed_at.clone().unwrap_or_default(),
                kdf_type: "Argon2id".to_string(),
                close_to_tray: true,
                lock_on_sleep: true,
                screen_capture_protected: false,
                vibrancy_enabled: true,
                favicon_enabled: false,
                quick_access_shortcut: DEFAULT_QUICK_ACCESS_SHORTCUT.to_string(),
                biometric_max_days: 7,
                launch_at_login: false,
                travel_mode: false,
                trash_auto_purge_days: 30,
                ssh_biometric_confirm: false,
                pin_enabled: guard.pin_status.enabled,
                pin_unlock_available: guard.pin_status.unlock_available,
                pin_require_master_password_on_restart: guard.pin_status.require_master_password_on_restart,
            };
        }
    }

    let status = match (&guard.account, &guard.unlocked) {
        (None, _) => AuthStatus::Unauthenticated,
        (Some(_), None) => AuthStatus::Locked,
        (Some(_), Some(_)) => AuthStatus::Unlocked,
    };
    match &guard.account {
        Some(acc) => SessionState {
            account_id: acc.id.clone(),
            status,
            mode: AccountMode::Cloud,
            local: None,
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
            pin_enabled: guard.pin_status.enabled,
            pin_unlock_available: guard.pin_status.unlock_available,
            pin_require_master_password_on_restart: guard.pin_status.require_master_password_on_restart,
        },
        None => default_unauthenticated_session_state(),
    }
}

pub(crate) fn default_unauthenticated_session_state() -> SessionState {
    SessionState {
        account_id: String::new(),
        status: AuthStatus::Unauthenticated,
        mode: AccountMode::Cloud,
        local: None,
        email: String::new(),
        display_name: String::new(),
        server_url: String::new(),
        biometric_enabled: false,
        auto_lock_minutes: 15,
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
        pin_enabled: false,
        pin_unlock_available: false,
        pin_require_master_password_on_restart: true,
    }
}

pub(crate) fn load_app_settings(
    storage: &Storage,
    state: &RwLock<CoreState>,
) -> Result<AppSettings, CoreError> {
    let raw = storage.get_all_app_settings()?;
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
    let state_guard = state.try_read().ok();
    if masked_email.api_key.starts_with("2.") {
        let dec = state_guard
            .as_ref()
            .and_then(|g| {
                g.unlocked
                    .as_ref()
                    .and_then(|u| u.backend.cloud().ok())
                    .and_then(|c| c.usk.decrypt_string_authenticated(&masked_email.api_key).ok())
                    .map(|z| z.to_string())
            })
            .unwrap_or_default();
        masked_email.api_key = dec;
    }

    let custom_equivalent_domains = raw
        .get("custom_equivalent_domains")
        .and_then(|s| serde_json::from_str::<Vec<Vec<String>>>(s).ok())
        .unwrap_or_default();
    let active_cloud_id = match state_guard.as_ref() {
        Some(g) if g.mode == AccountMode::Cloud => g.account.as_ref().map(|a| a.id.clone()),
        Some(_) => None,
        None if raw.get("last_active_mode").map(String::as_str) != Some("local") => storage
            .load_primary_account()
            .ok()
            .flatten()
            .map(|a| a.id),
        None => None,
    };
    let synced_global_equivalent_domains = active_cloud_id
        .as_deref()
        .and_then(|id| raw.get(&format!("server_global_equivalent_domains:{id}")))
        .and_then(|s| serde_json::from_str::<Vec<GlobalEquivalentDomainDto>>(s).ok())
        .map(|globals| {
            globals
                .into_iter()
                .filter(|g| !g.excluded)
                .map(|g| {
                    g.domains
                        .into_iter()
                        .map(|d| crate::domain::normalize_host(&d))
                        .filter(|d| !d.is_empty())
                        .collect::<Vec<_>>()
                })
                .filter(|g| g.len() >= 2)
                .collect::<Vec<_>>()
        })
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
        synced_global_equivalent_domains,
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

/// Vaultwarden + SQLite + Send + Organization cloud backend implementation.
#[derive(Clone)]
pub(crate) struct CloudBackend {
    pub(crate) storage: Storage,
    pub(crate) client: VaultwardenClient,
    pub(crate) biometric: Arc<dyn BiometricKeyStore>,
    pub(crate) state: Arc<RwLock<CoreState>>,
    pub(crate) sync_lock: Arc<AsyncMutex<()>>,
}

impl CloudBackend {
    fn normalize_domain_groups(groups: &[Vec<String>]) -> Vec<Vec<String>> {
        groups
            .iter()
            .map(|g| {
                let mut seen = HashSet::new();
                g.iter()
                    .map(|d| crate::domain::normalize_host(d))
                    .filter(|d| !d.is_empty() && seen.insert(d.clone()))
                    .collect::<Vec<_>>()
            })
            .filter(|g| g.len() >= 2)
            .collect()
    }

    fn persist_synced_domains(
        storage: &Storage,
        account_id: &str,
        domains: Option<&DomainsDto>,
    ) -> Result<(), CoreError> {
        let Some(d) = domains else {
            return Ok(());
        };
        let raw_settings = storage.get_all_app_settings().unwrap_or_default();
        let server_custom_key = format!("server_equivalent_domains:{account_id}");
        let server_global_key = format!("server_global_equivalent_domains:{account_id}");
        let had_server_custom = raw_settings.contains_key(&server_custom_key);

        let cleaned_custom = Self::normalize_domain_groups(&d.equivalent_domains);
        let custom_json = serde_json::to_string(&cleaned_custom)
            .map_err(|e| CoreError::Internal(format!("序列化服务器等价域名失败: {e}")))?;
        storage.set_app_setting(&server_custom_key, &custom_json)?;

        if !cleaned_custom.is_empty() || had_server_custom {
            storage.set_app_setting("custom_equivalent_domains", &custom_json)?;
        }

        let global_json = serde_json::to_string(&d.global_equivalent_domains)
            .map_err(|e| CoreError::Internal(format!("序列化全局等价域名失败: {e}")))?;
        storage.set_app_setting(&server_global_key, &global_json)?;
        Ok(())
    }

    pub async fn push_equivalent_domains(&self, groups: Vec<Vec<String>>) -> Result<(), CoreError> {
        let mut account = {
            let guard = self.read_state()?;
            if guard.mode != AccountMode::Cloud || guard.unlocked.is_none() {
                return Ok(());
            }
            match guard.account.clone() {
                Some(acc) => acc,
                None => return Ok(()),
            }
        };

        let cleaned = Self::normalize_domain_groups(&groups);
        let excluded_global_equivalent_domains: Vec<u32> = self
            .storage
            .get_all_app_settings()
            .ok()
            .and_then(|m| {
                m.get(&format!("server_global_equivalent_domains:{}", account.id))
                    .cloned()
            })
            .and_then(|s| serde_json::from_str::<Vec<GlobalEquivalentDomainDto>>(&s).ok())
            .map(|globals| {
                globals
                    .into_iter()
                    .filter(|g| g.excluded)
                    .map(|g| g.domain_type)
                    .collect()
            })
            .unwrap_or_default();

        let req = UpdateDomainsRequest {
            excluded_global_equivalent_domains,
            equivalent_domains: cleaned,
        };
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let updated = self
            .with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let req = req.clone();
                async move {
                    client
                        .update_equivalent_domains(&server_url, &tok, &req)
                        .await
                }
            })
            .await?;
        Self::persist_synced_domains(&self.storage, &account.id, Some(&updated))?;
        Ok(())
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

    fn app_settings_get(&self) -> Result<AppSettings, CoreError> {
        load_app_settings(&self.storage, &self.state)
    }

    pub(crate) fn load_unlocked_from_storage_sync(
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
                    collections_by_org
                        .entry(oid.clone())
                        .or_default()
                        .push(CollectionInfo {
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
            working: WorkingSet {
                items,
                vaults,
                hibp_breached: None,
                hibp_checked_at: None,
            },
            backend: BackendState::Cloud(CloudState {
                usk,
                access_token,
                refresh_token,
                org_keys,
                ciphers,
                organizations,
                sends,
                send_dtos,
                send_seeds,
            }),
        })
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
                    .and_then(|u| u.backend.cloud().ok())
                    .and_then(|c| c.access_token.as_deref())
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
            guard.require_cloud()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::Unauthorized("保险库已锁定，无法访问会话令牌".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let tok = cloud
                .access_token
                .as_ref()
                .map(|z| z.to_string())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| CoreError::Unauthorized("缺少访问令牌".to_string()))?;
            let rt = cloud.refresh_token.as_ref().map(|z| z.to_string());
            (tok, rt, cloud.usk.clone())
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
                        if let Ok(cloud) = unlocked.backend.cloud_mut() {
                            cloud.access_token = Some(Zeroizing::new(next_access_plain));
                            cloud.refresh_token = Some(Zeroizing::new(next_refresh_plain));
                        }
                    }
                }
                op(refreshed.access_token).await
            }
            Err(e) => Err(e),
        }
    }

    pub fn signalr_credentials_with_policy(&self) -> Option<(String, String, bool)> {
        let guard = self.read_state().ok()?;
        if guard.mode == AccountMode::Local {
            return None;
        }
        let acc = guard.account.as_ref()?;
        let unlocked = guard.unlocked.as_ref()?;
        let cloud = unlocked.backend.cloud().ok()?;
        let token = cloud.access_token.as_ref()?.to_string();
        if token.trim().is_empty() {
            return None;
        }
        let allow_http = self.client.is_insecure_origin_allowed(&acc.server_url);
        Some((acc.server_url.clone(), token, allow_http))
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
        self.require_cloud()?;
        let (mut account, rt, usk) = {
            let guard = self.read_state()?;
            let Some(acc) = guard.account.clone() else {
                return Ok(false);
            };
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(false);
            };
            let cloud = unlocked.backend.cloud()?;
            let Some(rt) = cloud
                .refresh_token
                .as_ref()
                .map(|z| z.to_string())
                .filter(|s| !s.trim().is_empty())
            else {
                return Ok(false);
            };
            (acc, rt, cloud.usk.clone())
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.access_token = Some(Zeroizing::new(next_access_plain));
                cloud.refresh_token = Some(Zeroizing::new(next_refresh_plain));
            }
        }
        Ok(true)
    }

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
            Ok(super::local_backend::build_local_session_state(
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

    // --- Vaults ---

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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let enc = encode_vault_name(trimmed, icon_str, color_str, &cloud.usk)?;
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
            unlocked.working.vaults.push(vault.clone());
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let found = unlocked
                .working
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
                &cloud.usk,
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
            if let Some(v) = unlocked.working.vaults.iter_mut().find(|v| v.id == id) {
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

    pub async fn vault_set_travel_safe(
        &self,
        id: &str,
        travel_safe: bool,
    ) -> Result<Vault, CoreError> {
        let (mut account, mut target, name_enc_opt) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let found = unlocked
                .working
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
                    &cloud.usk,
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
                        eprintln!(
                            "[keysmith sync] immediate vault_set_travel_safe push failed: {e}"
                        );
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
            if let Some(v) = unlocked.working.vaults.iter_mut().find(|v| v.id == id) {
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let found = unlocked
                .working
                .vaults
                .iter()
                .find(|v| v.id == id)
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            if found.is_organization {
                return Err(CoreError::Validation("组织集合不可在此删除".to_string()));
            }
            let affected: Vec<CipherDto> = cloud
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
            unlocked.working.vaults.retain(|v| v.id != id);
            for item in unlocked.working.items.values_mut() {
                if item.vault_id == id {
                    item.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
                }
            }
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                for c in cloud.ciphers.values_mut() {
                    if c.folder_id.as_deref() == Some(id) {
                        c.folder_id = None;
                    }
                }
            }
            unlocked.working.recompute_vault_counts();
        }
        if deleted_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    // --- Items ---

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

    fn server_stripped_ssh_key(
        local: &CipherDto,
        remote: &CipherDto,
        usk: &UserSymmetricKey,
    ) -> bool {
        if local.cipher_type != 5 {
            return false;
        }
        let has_non_empty = |s: Option<&str>| {
            s.and_then(|enc| {
                if enc.trim().is_empty() {
                    None
                } else {
                    usk.decrypt_string(enc).ok()
                }
            })
            .is_some_and(|plain| !plain.trim().is_empty())
        };
        let local_had_material = local
            .ssh_key
            .as_ref()
            .is_some_and(|s| has_non_empty(s.private_key.as_deref()) || has_non_empty(s.public_key.as_deref()));
        if !local_had_material {
            return false;
        }
        let remote_has_material = remote
            .ssh_key
            .as_ref()
            .is_some_and(|s| has_non_empty(s.private_key.as_deref()) || has_non_empty(s.public_key.as_deref()));
        !remote_has_material
    }

    fn is_unsupported_cipher_type_err(err: &CoreError) -> bool {
        let lower = err.to_string().to_ascii_lowercase();
        !lower.contains("(401")
            && !lower.contains("(403")
            && !lower.contains("(404")
            && (lower.contains("(400")
                || lower.contains("(422")
                || lower.contains("invalid cipher type")
                || lower.contains("unsupported cipher"))
    }

    fn item_detail_to_draft(item: &ItemDetail) -> ItemDraft {
        ItemDraft {
            id: Some(item.id.clone()),
            vault_id: item.vault_id.clone(),
            title: item.title.clone(),
            favorite: item.favorite,
            category: item.payload.category,
            subtitle: item.payload.subtitle.clone(),
            icon: item.payload.icon.clone(),
            tags: item.payload.tags.clone(),
            urls: item.payload.urls.clone(),
            sections: item.payload.sections.clone(),
            passkeys: item.payload.passkeys.clone(),
            notes: item.payload.notes.clone(),
            password_history: item.payload.password_history.clone(),
            watchtower: item.payload.watchtower,
            archived: item.payload.archived,
            reprompt: item.payload.reprompt,
            sso_provider: item.payload.sso_provider.clone(),
            linked_item_ids: item.payload.linked_item_ids.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_remote_mutation_with_ssh_fallback(
        &self,
        account: &mut StoredAccount,
        draft: &ItemDraft,
        prev_item: Option<&ItemDetail>,
        local_cipher: CipherDto,
        local_item: ItemDetail,
        remote_result: Result<CipherDto, CoreError>,
        usk: &UserSymmetricKey,
        encrypted_for: &str,
        is_create: bool,
    ) -> Result<(CipherDto, ItemDetail, Option<&'static str>, bool), CoreError> {
        let default_dirty = if is_create { "create" } else { "update" };
        match remote_result {
            Ok(mut remote) => {
                Self::preserve_local_fido2_if_stripped(&local_cipher, &mut remote);
                if Self::server_stripped_ssh_key(&local_cipher, &remote, usk) {
                    eprintln!(
                        "[keysmith] warning: remote server stripped sshKey on cipher_type=5 ({}); falling back to Keysmith v1 envelope",
                        remote.id
                    );
                    let (env_cipher, env_item) = draft_to_keysmith_envelope_cipher(
                        &remote.id,
                        draft,
                        Some(&remote),
                        prev_item,
                        usk,
                    )?;
                    let client = self.client.clone();
                    let server_url = account.server_url.clone();
                    let remote_id = remote.id.clone();
                    let env_clone = env_cipher.clone();
                    let enc_for_owned = encrypted_for.to_string();
                    match self
                        .with_fresh_token(account, move |tok| {
                            let client = client.clone();
                            let server_url = server_url.clone();
                            let remote_id = remote_id.clone();
                            let env_cipher = env_clone.clone();
                            let enc_for = enc_for_owned.clone();
                            async move {
                                client
                                    .update_cipher(&server_url, &tok, &remote_id, &env_cipher, &enc_for)
                                    .await
                            }
                        })
                        .await
                    {
                        Ok(updated_remote) => {
                            let item = cipher_to_item(&updated_remote, usk).unwrap_or(env_item);
                            return Ok((updated_remote, item, None, true));
                        }
                        Err(err) => {
                            eprintln!(
                                "[keysmith] warning: sshKey fallback update failed, keeping local envelope pending sync: {err}"
                            );
                            return Ok((env_cipher, env_item, Some("update"), false));
                        }
                    }
                }
                let mut item = local_item;
                match cipher_to_item(&remote, usk) {
                    Ok(decoded) => item = decoded,
                    Err(_) => item.id = remote.id.clone(),
                }
                Ok((remote, item, None, true))
            }
            Err(err)
                if local_cipher.cipher_type == 5 && Self::is_unsupported_cipher_type_err(&err) =>
            {
                eprintln!(
                    "[keysmith] warning: remote rejected cipher_type=5 ({err}); retrying with Keysmith v1 envelope"
                );
                let prev_c = if is_create { None } else { Some(&local_cipher) };
                let (env_cipher, env_item) = draft_to_keysmith_envelope_cipher(
                    &local_cipher.id,
                    draft,
                    prev_c,
                    prev_item,
                    usk,
                )?;
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let env_clone = env_cipher.clone();
                let enc_for_owned = encrypted_for.to_string();
                let target_id = env_cipher.id.clone();
                let retry_res = self
                    .with_fresh_token(account, move |tok| {
                        let client = client.clone();
                        let server_url = server_url.clone();
                        let env_cipher = env_clone.clone();
                        let target_id = target_id.clone();
                        let enc_for = enc_for_owned.clone();
                        async move {
                            if is_create {
                                client
                                    .create_cipher(&server_url, &tok, &env_cipher, &enc_for)
                                    .await
                            } else {
                                client
                                    .update_cipher(&server_url, &tok, &target_id, &env_cipher, &enc_for)
                                    .await
                            }
                        }
                    })
                    .await;
                match retry_res {
                    Ok(updated_remote) => {
                        let item = cipher_to_item(&updated_remote, usk).unwrap_or(env_item);
                        Ok((updated_remote, item, None, true))
                    }
                    Err(e2) => {
                        eprintln!(
                            "[keysmith] warning: Keysmith v1 envelope fallback failed, queued offline {default_dirty}: {e2}"
                        );
                        Ok((env_cipher, env_item, Some(default_dirty), false))
                    }
                }
            }
            Err(err) => {
                eprintln!(
                    "[keysmith] remote {}_cipher failed, queued offline {default_dirty}: {err}",
                    if is_create { "create" } else { "update" }
                );
                Ok((local_cipher, local_item, Some(default_dirty), false))
            }
        }
    }

    pub async fn item_create(&self, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let local_id = new_uuid();
        let (mut account, mut cipher, mut item, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let (c, it) = draft_to_cipher(&local_id, &draft, None, None, &cloud.usk)?;
            (acc, c, it, cloud.usk.clone())
        };

        let mut dirty_op = Some("create");
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cipher_clone = cipher.clone();
            let encrypted_for = account.id.clone();
            let res = self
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
                .await;
            let encrypted_for = account.id.clone();
            let (next_c, next_it, next_dirty, next_synced) = self
                .resolve_remote_mutation_with_ssh_fallback(
                    &mut account,
                    &draft,
                    None,
                    cipher,
                    item,
                    res,
                    &usk,
                    &encrypted_for,
                    true,
                )
                .await?;
            cipher = next_c;
            item = next_it;
            dirty_op = next_dirty;
            synced_remotely = next_synced;
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(cipher.id.clone(), cipher);
            }
            unlocked.working.items.insert(item.id.clone(), item.clone());
            unlocked.working.recompute_vault_counts();
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(item)
    }

    pub async fn item_update(&self, id: &str, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let (mut account, mut cipher, mut item, prev_item, was_offline_create, prev_revision_date, eff_usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let prev_item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?
                .clone();
            let prev_cipher = cloud.ciphers.get(id);
            let prev_rev = prev_cipher.and_then(|c| c.revision_date.clone());
            let eff_usk = prev_cipher
                .and_then(|c| c.organization_id.as_ref())
                .and_then(|oid| cloud.org_keys.get(oid))
                .unwrap_or(&cloud.usk);
            let (c, it) = draft_to_cipher(id, &draft, prev_cipher, Some(&prev_item), eff_usk)?;

            let pending_create = self
                .storage
                .list_ciphers(&acc.id)?
                .into_iter()
                .find(|sc| sc.id == id)
                .and_then(|sc| sc.dirty_op)
                .as_deref()
                == Some("create");

            (acc, c, it, prev_item, pending_create, prev_rev, eff_usk.clone())
        };

        let mut dirty_op = Some(if was_offline_create { "create" } else { "update" });
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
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
            let encrypted_for = account.id.clone();
            let (next_c, next_it, next_dirty, next_synced) = self
                .resolve_remote_mutation_with_ssh_fallback(
                    &mut account,
                    &draft,
                    Some(&prev_item),
                    cipher,
                    item,
                    res,
                    &eff_usk,
                    &encrypted_for,
                    was_offline_create,
                )
                .await?;
            cipher = next_c;
            item = next_it;
            dirty_op = next_dirty;
            synced_remotely = next_synced;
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(cipher.id.clone(), cipher);
            }
            unlocked.working.items.insert(item.id.clone(), item.clone());
            unlocked.working.recompute_vault_counts();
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
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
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
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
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
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.favorite = favorite;
        self.item_update(id, draft).await
    }

    pub async fn item_trash(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, mut cipher) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let c = cloud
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(id.to_string(), cipher);
            }
            if let Some(it) = unlocked.working.items.get_mut(id) {
                it.deleted_at = Some(now);
            }
            unlocked.working.recompute_vault_counts();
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let c = cloud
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(id.to_string(), cipher);
            }
            if let Some(it) = unlocked.working.items.get_mut(id) {
                it.deleted_at = None;
            }
            unlocked.working.recompute_vault_counts();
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            (acc, cloud.ciphers.get(id).cloned())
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
            self.storage
                .upsert_cipher(&account.id, &c, Some("delete"))?;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.remove(id);
            }
            unlocked.working.items.remove(id);
            unlocked.working.recompute_vault_counts();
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let list: Vec<(String, Option<CipherDto>)> = unlocked
                .working
                .items
                .values()
                .filter(|it| it.deleted_at.is_some())
                .map(|it| (it.id.clone(), cloud.ciphers.get(&it.id).cloned()))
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
                self.storage
                    .upsert_cipher(&account.id, &c, Some("delete"))?;
            }
            removed_ids.push(id);
            purged += 1;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            for id in removed_ids {
                if let Ok(cloud) = unlocked.backend.cloud_mut() {
                    cloud.ciphers.remove(&id);
                }
                unlocked.working.items.remove(&id);
            }
            unlocked.working.recompute_vault_counts();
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
            if guard.mode == AccountMode::Local {
                return Ok(0);
            }
            let Some(acc) = guard.account.clone() else {
                return Ok(0);
            };
            if acc.trash_auto_purge_days == 0 {
                return Ok(0);
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(0);
            };
            let Ok(cloud) = unlocked.backend.cloud() else {
                return Ok(0);
            };
            let cutoff = Utc::now() - Duration::days(acc.trash_auto_purge_days as i64);
            let list: Vec<(String, Option<CipherDto>)> = unlocked
                .working
                .items
                .values()
                .filter(|it| {
                    it.deleted_at
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc) <= cutoff)
                        .unwrap_or(false)
                })
                .map(|it| (it.id.clone(), cloud.ciphers.get(&it.id).cloned()))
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
                self.storage
                    .upsert_cipher(&account.id, &c, Some("delete"))?;
            }
            removed_ids.push(id);
            purged += 1;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            for id in removed_ids {
                if let Ok(cloud) = unlocked.backend.cloud_mut() {
                    cloud.ciphers.remove(&id);
                }
                unlocked.working.items.remove(&id);
            }
            unlocked.working.recompute_vault_counts();
        }
        if any_synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(purged)
    }

    // --- Sync ---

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

    async fn ensure_remote_ssh_or_envelope(
        &self,
        account: &mut StoredAccount,
        local_dto: &CipherDto,
        remote: CipherDto,
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let usk_opt = self.read_state().ok().and_then(|g| {
            let unlocked = g.unlocked.as_ref()?;
            let cloud = unlocked.backend.cloud().ok()?;
            Some(
                local_dto
                    .organization_id
                    .as_ref()
                    .and_then(|oid| cloud.org_keys.get(oid))
                    .unwrap_or(&cloud.usk)
                    .clone(),
            )
        });
        let Some(usk) = usk_opt else {
            return Ok(remote);
        };
        if !Self::server_stripped_ssh_key(local_dto, &remote, &usk) {
            return Ok(remote);
        }
        eprintln!(
            "[keysmith sync] remote stripped sshKey on cipher_type=5 ({}); falling back to Keysmith v1 envelope",
            remote.id
        );
        let decoded = cipher_to_item(local_dto, &usk)?;
        let draft = Self::item_detail_to_draft(&decoded);
        let (env_cipher, _) =
            draft_to_keysmith_envelope_cipher(&remote.id, &draft, Some(&remote), Some(&decoded), &usk)?;
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let remote_id = remote.id.clone();
        let env_clone = env_cipher.clone();
        let enc_for_owned = encrypted_for.to_string();
        let updated_remote = self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let remote_id = remote_id.clone();
                let env_cipher = env_clone.clone();
                let enc_for = enc_for_owned.clone();
                async move {
                    client
                        .update_cipher(&server_url, &tok, &remote_id, &env_cipher, &enc_for)
                        .await
                }
            })
            .await?;
        Ok(updated_remote)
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
        let remote_res = self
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
            .await;

        let mut remote = match remote_res {
            Ok(r) => r,
            Err(e) if dto.cipher_type == 5 && Self::is_unsupported_cipher_type_err(&e) => {
                let usk_opt = self.read_state().ok().and_then(|g| {
                    g.unlocked
                        .as_ref()
                        .and_then(|u| u.backend.cloud().ok())
                        .map(|c| c.usk.clone())
                });
                let Some(usk) = usk_opt else {
                    return Err(e);
                };
                let decoded = cipher_to_item(dto, &usk)?;
                let draft = Self::item_detail_to_draft(&decoded);
                let (env_cipher, _) =
                    draft_to_keysmith_envelope_cipher(&dto.id, &draft, None, Some(&decoded), &usk)?;
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let enc_for_owned = encrypted_for.to_string();
                self.with_fresh_token(account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let env_cipher = env_cipher.clone();
                    let enc_for = enc_for_owned.clone();
                    async move {
                        client
                            .create_cipher(&server_url, &tok, &env_cipher, &enc_for)
                            .await
                    }
                })
                .await?
            }
            Err(e) => return Err(e),
        };
        Self::preserve_local_fido2_if_stripped(dto, &mut remote);
        let remote = self
            .ensure_remote_ssh_or_envelope(account, dto, remote, encrypted_for)
            .await?;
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
        self.require_cloud()?;
        let _sync_guard = self.sync_lock.lock().await;

        let (mut account, usk_opt) = {
            let mut guard = self.write_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            guard.sync_status.state = SyncStateKind::Syncing;
            guard.sync_status.message = None;
            let usk_opt = guard
                .unlocked
                .as_ref()
                .and_then(|u| u.backend.cloud().ok())
                .map(|c| c.usk.clone());
            (acc, usk_opt)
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
                                match self
                                    .ensure_remote_ssh_or_envelope(
                                        account,
                                        &dto,
                                        remote,
                                        &encrypted_for,
                                    )
                                    .await
                                {
                                    Ok(final_remote) => {
                                        self.storage.upsert_cipher(&account.id, &final_remote, None)?;
                                        actually_pushed = true;
                                    }
                                    Err(e2) => {
                                        push_errors.push(format!("SSH 密钥回退同步失败: {e2}"));
                                    }
                                }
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
        let synced_domains = sync_resp.domains;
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
            Self::persist_synced_domains(&storage, &account_clone.id, synced_domains.as_ref())?;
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
        self.require_cloud()?;
        let (mut account, prev_rev) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(false);
            };
            let Some(acc) = guard.account.clone() else {
                return Ok(false);
            };
            let Ok(cloud) = unlocked.backend.cloud() else {
                return Ok(false);
            };
            if cloud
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

    // --- Generator History ---

    pub fn generator_history_list(&self) -> Result<Vec<GeneratorHistoryEntry>, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let cloud = unlocked.backend.cloud()?;

        let rows = self.storage.list_generator_history(&acc.id)?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let value = cloud
                .usk
                .decrypt_string(&row.value_enc)
                .map(|z| z.to_string())?;
            let source = match row.source_enc {
                Some(enc) => Some(cloud.usk.decrypt_string(&enc).map(|z| z.to_string())?),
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
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let cloud = unlocked.backend.cloud()?;

        let id = new_uuid();
        let created_at = Utc::now().to_rfc3339();
        let value_enc = cloud.usk.encrypt_string(value)?;
        let source_clean = source.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let source_enc = match &source_clean {
            Some(s) => Some(cloud.usk.encrypt_string(s)?),
            None => None,
        };

        self.storage
            .insert_generator_history(&StoredGeneratorHistory {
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
        guard.require_cloud()?;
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
        let raw_b64 = data_base64
            .trim()
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| data_base64.trim());
        let raw_bytes = B64
            .decode(raw_b64)
            .map_err(|e| CoreError::Validation(format!("附件 Base64 解码失败: {e}")))?;
        self.attachment_upload_bytes(item_id, file_name, &raw_bytes)
            .await
    }

    pub(crate) async fn attachment_upload_bytes(
        &self,
        item_id: &str,
        file_name: &str,
        raw_bytes: &[u8],
    ) -> Result<ItemAttachment, CoreError> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() {
            return Err(CoreError::Validation("附件文件名不能为空".to_string()));
        }

        let (mut account, usk, item) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let item = unlocked
                .working
                .items
                .get(item_id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, cloud.usk.clone(), item)
        };

        let size = raw_bytes.len() as u64;
        let file_name_enc = usk.encrypt_string(clean_name)?;

        // Attempt remote Vaultwarden attachment upload when online
        let mut uploaded_att: Option<ItemAttachment> = None;
        if self.has_online_session() {
            let att_key = UserSymmetricKey::generate();
            let att_key_enc = encrypt_bytes(&*att_key.to_bytes(), usk.enc_key(), usk.mac_key())?;
            let enc_data_str = encrypt_bytes(raw_bytes, att_key.enc_key(), att_key.mac_key())?;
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
                            .upload_attachment(
                                &server_url,
                                &tok,
                                &cid,
                                &fname_enc,
                                &att_key_enc,
                                bytes,
                            )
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
                self.storage
                    .upsert_cipher(&account.id, &remote_cipher, None)?;
                let mut guard = self.write_state()?;
                if let Some(unlocked) = &mut guard.unlocked {
                    if let Ok(cloud) = unlocked.backend.cloud_mut() {
                        cloud
                            .ciphers
                            .insert(remote_cipher.id.clone(), remote_cipher);
                    }
                }
            }
        }

        let att = if let Some(remote) = uploaded_att {
            remote
        } else {
            let att_id = new_uuid();
            let data_enc = encrypt_bytes(raw_bytes, usk.enc_key(), usk.mac_key())?;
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
        let draft = next_item.to_draft();
        {
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                if let Some(it) = unlocked.working.items.get_mut(item_id) {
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
    ) -> Result<crate::domain::AttachmentDownloadResult, CoreError> {
        let (mut account, usk, att_meta, remote_dto) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let item = unlocked
                .working
                .items
                .get(item_id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            let meta = item
                .payload
                .attachments
                .iter()
                .find(|a| a.id == attachment_id)
                .cloned();
            let r_dto = cloud
                .ciphers
                .get(item_id)
                .and_then(|c| c.attachments.iter().find(|a| a.id == attachment_id))
                .cloned();
            (acc, cloud.usk.clone(), meta, r_dto)
        };

        if let Some(local) = self
            .storage
            .get_local_attachment(&account.id, attachment_id)?
        {
            let file_name = usk
                .decrypt_string_authenticated(&local.file_name_enc)?
                .to_string();
            let pt = decrypt_bytes_authenticated(&local.data_enc, usk.enc_key(), usk.mac_key())?;
            return Ok(crate::domain::AttachmentDownloadResult {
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
                            .fetch_attachment_bytes(
                                &server_url,
                                &tok,
                                &cid,
                                &aid,
                                direct_url.as_deref(),
                            )
                            .await
                    }
                })
                .await?;

            let dec_bytes =
                if let Some(key_enc) = remote_dto.as_ref().and_then(|d| d.key.as_deref()) {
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
            return Ok(crate::domain::AttachmentDownloadResult {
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
            guard.require_cloud()?;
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
                if let Ok(cloud) = unlocked.backend.cloud_mut() {
                    if let Some(c) = cloud.ciphers.get_mut(item_id) {
                        c.attachments.retain(|a| a.id != attachment_id);
                    }
                }
                if let Some(it) = unlocked.working.items.get_mut(item_id) {
                    it.payload.attachments.retain(|a| a.id != attachment_id);
                    Some(it.to_draft())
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

    // --- Favicon ---

    pub async fn favicon_fetch(&self, host: &str) -> Result<Option<String>, CoreError> {
        let Some(clean_host) = validate_favicon_host(host) else {
            return Ok(None);
        };

        let (favicon_enabled, server_url) = {
            let guard = self.read_state()?;
            if guard.mode == AccountMode::Local {
                return Ok(None);
            }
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
            if let Ok(ep) = VaultwardenClient::resolve_endpoints_with_policy(&base, allow_http) {
                Some((format!("{}/{clean_host}/icon.png", ep.icons_url), true))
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

    pub async fn vault_import_with_options(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        target_vault_id: Option<&str>,
        import_passphrase: Option<&str>,
        import_key_file_bytes: Option<&[u8]>,
        selected_indices: Option<&[usize]>,
    ) -> Result<ImportSummary, CoreError> {
        let usk = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.backend.cloud()?.usk.clone()
        };

        let parsed = parse_import_payload_with_options(
            format,
            data,
            is_base64,
            import_passphrase,
            import_key_file_bytes,
            Some(&usk),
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

        let mut vault_name_to_id: HashMap<String, String> = {
            let guard = self.read_state()?;
            guard
                .unlocked
                .as_ref()
                .map(|u| {
                    u.working
                        .vaults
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
                if let Some(ref refs) = referenced_vaults {
                    if !refs.contains(&key) {
                        continue;
                    }
                }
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
        guard.require_cloud()?;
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

    pub async fn vault_export_with_options(
        &self,
        format: &str,
        master_password: &str,
        export_passphrase: Option<&str>,
        vault_ids: Option<Vec<String>>,
        export_key_file_bytes: Option<Vec<u8>>,
    ) -> Result<ExportResult, CoreError> {
        if master_password.is_empty() {
            return Err(CoreError::Validation(
                "导出前需要输入主密码验证身份".to_string(),
            ));
        }

        let (account, vaults, items, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let items: Vec<ItemDetail> = unlocked.working.items.values().cloned().collect();
            (acc, unlocked.working.vaults.clone(), items, cloud.usk.clone())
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
            let normalized_fmt = fmt.trim().to_ascii_lowercase();
            let effective_pass = if normalized_fmt == "kdbx" {
                match pass_owned.as_deref().filter(|s| !s.is_empty()) {
                    Some(p) => Some(p),
                    None if export_key_file_bytes.as_deref().is_some_and(|b| !b.is_empty()) => None,
                    None => Some(pw_owned.as_str()),
                }
            } else if normalized_fmt == "keysmith" || normalized_fmt == "keysmith_vault" {
                Some(
                    pass_owned
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(pw_owned.as_str()),
                )
            } else {
                pass_owned.as_deref()
            };
            build_export_content_with_options(
                &fmt,
                &vaults,
                &items,
                &usk,
                effective_pass,
                export_key_file_bytes.as_deref(),
                vault_ids.as_deref(),
            )
        })
        .await
        .map_err(|e| CoreError::Internal(format!("导出任务执行失败: {e}")))??;

        Ok(ExportResult { file_name, content })
    }

    // --- Local Encrypted Snapshots ---

    pub fn snapshot_list(&self) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let items: Vec<ItemDetail> = unlocked
                .working
                .items
                .values()
                .filter(|i| i.deleted_at.is_none())
                .cloned()
                .collect();
            (
                acc.id.clone(),
                unlocked.working.vaults.clone(),
                items,
                cloud.usk.clone(),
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            (acc.id.clone(), unlocked.backend.cloud()?.usk.clone())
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
        let existing_vaults = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.working.list_vaults()
        };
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
                .map(|u| u.working.items.keys().cloned().collect())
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
        guard.require_cloud()?;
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
            if guard.mode == AccountMode::Local {
                return;
            }
            let Some(acc) = guard.account.as_ref() else {
                return;
            };
            if acc.travel_mode {
                return;
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return;
            };
            if unlocked
                .working
                .items
                .values()
                .all(|i| i.deleted_at.is_some())
            {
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

    // --- Vaultwarden Sends (Cloud-only) ---

    pub async fn send_list(&self) -> Result<Vec<SendItem>, CoreError> {
        self.require_cloud()?;
        let (mut account, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            (acc, unlocked.backend.cloud()?.usk.clone())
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
                self.storage
                    .replace_synced_sends(&account.id, &remote_sends)?;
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
                    if let Ok(cloud) = unlocked.backend.cloud_mut() {
                        cloud.sends = sends;
                        cloud.send_dtos = send_dtos;
                        cloud.send_seeds = send_seeds;
                    }
                }
            }
        }

        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let cloud = unlocked.backend.cloud()?;
        let mut out: Vec<SendItem> = cloud.sends.values().cloned().collect();
        out.sort_by(|a, b| b.revision_date.cmp(&a.revision_date));
        Ok(out)
    }

    pub async fn send_create_text(
        &self,
        input: SendCreateTextInput,
    ) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }
        if input.text.is_empty() {
            return Err(CoreError::Validation("Send 文本内容不能为空".to_string()));
        }

        let (mut account, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            (acc, unlocked.backend.cloud()?.usk.clone())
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_create_file(
        &self,
        input: SendCreateFileInput,
    ) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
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
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            (acc, unlocked.backend.cloud()?.usk.clone())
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_update(
        &self,
        id: &str,
        input: SendUpdateInput,
    ) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }

        let (mut account, usk, existing_item, existing_dto, seed) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let existing = cloud
                .sends
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("Send 不存在".to_string()))?;
            let dto = cloud.send_dtos.get(id).cloned();
            let seed = cloud
                .send_seeds
                .get(id)
                .cloned()
                .unwrap_or_else(generate_send_seed);
            (acc, cloud.usk.clone(), existing, dto, seed)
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_remove_password(&self, id: &str) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        let (mut account, usk, existing_dto) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let dto = cloud
                .send_dtos
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("Send 不存在".to_string()))?;
            (acc, cloud.usk.clone(), dto)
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_delete(&self, id: &str) -> Result<(), CoreError> {
        self.require_cloud()?;
        let mut account = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.sends.remove(id);
                cloud.send_dtos.remove(id);
                cloud.send_seeds.remove(id);
            }
        }
        Ok(())
    }

    // --- Organizations & Collections (Cloud-only) ---

    pub fn organization_list(&self) -> Result<Vec<OrganizationInfo>, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("Vault is locked".to_string()))?;
        Ok(unlocked.backend.cloud()?.organizations.clone())
    }

    pub async fn item_share_to_organization(
        &self,
        item_id: &str,
        organization_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<ItemDetail, CoreError> {
        self.require_cloud()?;
        let org_id = organization_id.trim().to_string();
        if org_id.is_empty() || collection_ids.is_empty() {
            return Err(CoreError::Validation(
                "Organization ID and at least one collection are required".to_string(),
            ));
        }

        let (mut account, mut org_cipher, org_usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("No active account".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("Vault is locked".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let item = unlocked
                .working
                .items
                .get(item_id)
                .ok_or_else(|| CoreError::NotFound("Item not found".to_string()))?;
            let org_usk = cloud
                .org_keys
                .get(&org_id)
                .cloned()
                .ok_or_else(|| {
                    CoreError::Crypto(
                        "Missing decrypted organization symmetric key; re-sync or log in again"
                            .to_string(),
                    )
                })?;
            let draft = item.to_draft();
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
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(org_cipher.id.clone(), org_cipher);
            }
            unlocked
                .working
                .items
                .insert(updated_item.id.clone(), updated_item.clone());
            unlocked.working.recompute_vault_counts();
        }
        self.mark_remote_mutation_synced(&mut account, &mut guard);
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(updated_item)
    }
}

impl VaultBackend for CloudBackend {
    fn put_item<'a>(
        &'a self,
        item: &'a ItemDetail,
        op: ItemOp,
    ) -> BoxFuture<'a, Result<ItemDetail, CoreError>> {
        Box::pin(async move {
            match op {
                ItemOp::Create => {
                    let mut draft = item.to_draft();
                    draft.id = None;
                    self.item_create(draft).await
                }
                ItemOp::Update => self.item_update(&item.id, item.to_draft()).await,
                ItemOp::Trash => {
                    self.item_trash(&item.id).await?;
                    Ok(item.clone())
                }
                ItemOp::Restore => {
                    self.item_restore(&item.id).await?;
                    Ok(item.clone())
                }
            }
        })
    }

    fn remove_item<'a>(&'a self, id: &'a str, hard: bool) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if hard {
                self.item_delete_permanent(id).await
            } else {
                self.item_trash(id).await
            }
        })
    }

    fn put_vault<'a>(&'a self, vault: &'a Vault) -> BoxFuture<'a, Result<Vault, CoreError>> {
        Box::pin(async move {
            let exists = {
                let guard = self.read_state()?;
                guard
                    .unlocked
                    .as_ref()
                    .map(|u| u.working.vaults.iter().any(|v| v.id == vault.id))
                    .unwrap_or(false)
            };
            if exists {
                self.vault_rename(&vault.id, &vault.name).await
            } else {
                self.vault_create(&vault.name, Some(&vault.color), Some(&vault.icon))
                    .await
            }
        })
    }

    fn remove_vault<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { self.vault_delete(id).await })
    }

    fn put_attachment<'a>(
        &'a self,
        item_id: &'a str,
        name: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<ItemAttachment, CoreError>> {
        Box::pin(async move { self.attachment_upload_bytes(item_id, name, data).await })
    }

    fn read_attachment<'a>(
        &'a self,
        item_id: &'a str,
        attachment_id: &'a str,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, CoreError>> {
        Box::pin(async move {
            let res = self.attachment_download(item_id, attachment_id).await?;
            let bytes = B64
                .decode(res.data_base64)
                .map_err(|e| CoreError::Internal(format!("附件 Base64 解码失败: {e}")))?;
            Ok(Zeroizing::new(bytes))
        })
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            self.sync_now().await?;
            Ok(())
        })
    }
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
