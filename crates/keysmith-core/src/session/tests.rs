use super::*;
use crate::domain::{
    FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemField, ItemPayload, ItemSection,
    LocalSessionInfo, LocalSyncState, LocalVaultChangeCredentialsInput, LocalVaultCreateInput,
    LocalVaultErrorCode, LocalVaultHeaderInfo, LocalVaultKdfInfo, LocalVaultOpenInput,
    LocalVaultProfile, LocalSyncResult, SendCreateFileInput, SendCreateTextInput,
    SendUpdateInput, WatchtowerFlags, DEFAULT_PERSONAL_VAULT_ID, ITEM_SCHEMA_V1,
};
use crate::traits::{NoopBiometricKeyStore, NoopClipboardManager};
use super::backend::{BackendState, LocalState, UnlockedMemory};
use super::working_set::WorkingSet;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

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
