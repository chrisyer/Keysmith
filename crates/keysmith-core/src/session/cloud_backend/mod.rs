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
    cipher_to_item, collection_to_vault, decode_send_dto, decrypt_cipher_key, draft_to_cipher,
    draft_to_keysmith_envelope_cipher, encode_send_payload, encode_vault_meta, encode_vault_name,
    folder_to_vault, new_uuid, repair_cipher_fido2_for_bitwarden,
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


mod auth;
mod sends;
mod sync;
mod transfer;
mod vaults_items;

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
    let debug_logging = raw
        .get("debug_logging")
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
        debug_logging,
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
