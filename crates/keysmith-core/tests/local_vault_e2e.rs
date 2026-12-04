use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use keysmith_core::domain::{
    AuthStatus, FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemDraft, ItemField,
    ItemFilter, ItemSection, ItemUrl, LocalSyncState, LocalVaultChangeCredentialsInput,
    LocalVaultCreateInput, LocalVaultErrorCode, LocalVaultOpenInput, SendCreateFileInput,
    SendCreateTextInput, SendUpdateInput, SessionPreferencesPatch, UrlMatchRule,
    WatchtowerFlags, WatchtowerIssueType, DEFAULT_PERSONAL_VAULT_ID,
};
use keysmith_core::importers::{export_items_to_kdbx, is_kdbx_bytes, parse_kdbx_bytes};
use keysmith_core::local_vault::crypto::{
    extract_local_vault_error_code, parse_key_file_bytes, LocalKdfParams, LocalTransformedKey,
};
use keysmith_core::local_vault::format::{
    decode_ksj1_bytes, decode_ksl1_bytes, encode_ksj1, encode_ksl1, inspect_header_bytes,
    parse_vault_id_str, read_verified_working_body_only, CompressionAlgorithm, LocalVaultAuth,
    FORMAT_MINOR_V1_0,
};
use keysmith_core::local_vault::io::{
    base_path, working_path, write_journal_entry, LocalFileCoordinator, StdFileCoordinator,
};
use keysmith_core::local_vault::schema::{
    now_utc_ms, ItemHistoryReason, LocalJournalDocument, LocalJournalOp, LocalVaultDocument,
};
use keysmith_core::local_vault::sync::biometric_key_name;
use keysmith_core::passkey::{
    assert_passkey_credential, create_passkey_credential, decode_b64u_or_b64, encode_b64u,
    PasskeyAssertParams, PasskeyCreateParams,
};
use keysmith_core::storage::Storage;
use keysmith_core::traits::{BiometricKeyStore, NoopClipboardManager};
use keysmith_core::{AppCore, CoreError};
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use sha2::{Digest, Sha256};
use ssh_key::PublicKey as SshPublicKey;
use zeroize::Zeroizing;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "keysmith-lv-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct MockBiometricStore {
    available: bool,
    keys: Mutex<HashMap<String, Vec<u8>>>,
}

impl MockBiometricStore {
    fn new(available: bool) -> Self {
        Self {
            available,
            keys: Mutex::new(HashMap::new()),
        }
    }

    fn stored_key(&self, key_name: &str) -> Option<Vec<u8>> {
        self.keys.lock().unwrap().get(key_name).cloned()
    }
}

impl BiometricKeyStore for MockBiometricStore {
    fn is_available(&self) -> bool {
        self.available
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
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.keys
            .lock()
            .unwrap()
            .get(account_id)
            .cloned()
            .map(Zeroizing::new)
            .ok_or_else(|| CoreError::Biometric(format!("missing key: {account_id}")))
    }

    fn delete_unlock_key(&self, account_id: &str) -> Result<(), CoreError> {
        self.keys.lock().unwrap().remove(account_id);
        Ok(())
    }

    fn verify_user(&self, _reason: &str) -> Result<(), CoreError> {
        if self.available {
            Ok(())
        } else {
            Err(CoreError::Biometric("biometric unavailable".to_string()))
        }
    }
}

/// Test-scoped coordinator simulating cloud-sync folder availability and isolated trash cleanup.
struct TestSyncCoordinator {
    sync_dir: PathBuf,
    trash_dir: PathBuf,
    target_unavailable: AtomicBool,
    trashed_paths: Mutex<Vec<PathBuf>>,
}

impl TestSyncCoordinator {
    fn new(sync_dir: PathBuf, trash_dir: PathBuf) -> Self {
        fs::create_dir_all(&trash_dir).unwrap();
        Self {
            sync_dir,
            trash_dir,
            target_unavailable: AtomicBool::new(false),
            trashed_paths: Mutex::new(Vec::new()),
        }
    }

    fn set_target_unavailable(&self, unavailable: bool) {
        self.target_unavailable.store(unavailable, Ordering::SeqCst);
    }

    fn trashed_paths(&self) -> Vec<PathBuf> {
        self.trashed_paths.lock().unwrap().clone()
    }

    fn is_sync_target_path(&self, path: &Path) -> bool {
        path.starts_with(&self.sync_dir)
    }
}

impl LocalFileCoordinator for TestSyncCoordinator {
    fn read_coordinated(&self, path: &Path) -> Result<Vec<u8>, CoreError> {
        if self.target_unavailable.load(Ordering::SeqCst) && self.is_sync_target_path(path) {
            return Err(CoreError::Storage(format!(
                "simulated cloud drive offline for {}",
                path.display()
            )));
        }
        StdFileCoordinator.read_coordinated(path)
    }

    fn write_atomic_coordinated(&self, path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
        if self.target_unavailable.load(Ordering::SeqCst) && self.is_sync_target_path(path) {
            return Err(CoreError::Storage(format!(
                "simulated cloud drive offline write for {}",
                path.display()
            )));
        }
        StdFileCoordinator.write_atomic_coordinated(path, bytes)
    }

    fn move_to_trash(&self, path: &Path) -> Result<(), CoreError> {
        if !path.exists() {
            return Ok(());
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("trashed.keysmith");
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dest = self.trash_dir.join(format!("{seq}-{name}"));
        fs::rename(path, &dest).or_else(|_| {
            fs::copy(path, &dest)?;
            fs::remove_file(path)
        }).map_err(|e| CoreError::Storage(format!("test trash move failed: {e}")))?;
        self.trashed_paths.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }
}

struct DeviceNode {
    _root: TempDir,
    app_data_dir: PathBuf,
    biometric: Arc<MockBiometricStore>,
    coordinator: Arc<TestSyncCoordinator>,
    core: AppCore,
}

impl DeviceNode {
    fn new(label: &str, sync_dir: &Path, biometric_available: bool) -> Self {
        let root = TempDir::new(label);
        let app_data_dir = root.path.join("app_data");
        let trash_dir = root.path.join("trash");
        fs::create_dir_all(&app_data_dir).unwrap();
        let db_path = app_data_dir.join("keysmith.db");
        let storage = Storage::open(&db_path).unwrap();
        let biometric = Arc::new(MockBiometricStore::new(biometric_available));
        let coordinator = Arc::new(TestSyncCoordinator::new(
            sync_dir.to_path_buf(),
            trash_dir,
        ));
        let core = AppCore::with_storage(
            storage,
            Arc::clone(&biometric) as Arc<dyn BiometricKeyStore>,
            Arc::new(NoopClipboardManager),
        )
        .unwrap();
        core.set_local_app_data_dir(app_data_dir.clone());
        core.set_local_file_coordinator(Arc::clone(&coordinator) as Arc<dyn LocalFileCoordinator>);
        Self {
            _root: root,
            app_data_dir,
            biometric,
            coordinator,
            core,
        }
    }
}

fn fast_create_input(target_path: &Path, name: &str, master_password: &str) -> LocalVaultCreateInput {
    LocalVaultCreateInput {
        target_path: target_path.to_string_lossy().to_string(),
        name: name.to_string(),
        master_password: master_password.to_string(),
        key_file_path: None,
        generate_key_file_path: None,
        kdf_iterations: Some(1),
        kdf_memory_mib: Some(16),
        kdf_parallelism: Some(1),
    }
}

fn make_login_draft(
    vault_id: &str,
    title: &str,
    username: &str,
    password: &str,
    url: &str,
    notes: &str,
) -> ItemDraft {
    ItemDraft {
        id: None,
        vault_id: vault_id.to_string(),
        title: title.to_string(),
        favorite: false,
        category: ItemCategory::Login,
        subtitle: Some(username.to_string()),
        icon: None,
        tags: vec!["e2e".to_string()],
        urls: vec![ItemUrl {
            id: "url-1".to_string(),
            uri: url.to_string(),
            label: None,
            match_rule: UrlMatchRule::Domain,
        }],
        sections: vec![ItemSection {
            id: "sec-creds".to_string(),
            title: "Credentials".to_string(),
            fields: vec![
                ItemField {
                    id: "f-user".to_string(),
                    label: "Username".to_string(),
                    field_type: FieldType::Text,
                    value: username.to_string(),
                    sensitive: false,
                    copyable: true,
                    purpose: Some(FieldPurpose::Username),
                    linked_id: None,
                },
                ItemField {
                    id: "f-pw".to_string(),
                    label: "Password".to_string(),
                    field_type: FieldType::Password,
                    value: password.to_string(),
                    sensitive: true,
                    copyable: true,
                    purpose: Some(FieldPurpose::Password),
                    linked_id: None,
                },
            ],
        }],
        passkeys: Vec::new(),
        notes: notes.to_string(),
        password_history: Vec::new(),
        watchtower: WatchtowerFlags::default(),
        archived: false,
        reprompt: false,
        sso_provider: None,
        linked_item_ids: Vec::new(),
    }
}

fn extract_password(item: &ItemDetail) -> Option<String> {
    item.payload
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.purpose == Some(FieldPurpose::Password))
        .map(|f| f.value.clone())
}

fn set_password_on_draft(draft: &mut ItemDraft, new_pw: &str) {
    for sec in &mut draft.sections {
        for f in &mut sec.fields {
            if f.purpose == Some(FieldPurpose::Password) {
                f.value = new_pw.to_string();
            }
        }
    }
}

#[tokio::test]
async fn e2e_two_device_alternating_offline_and_concurrent_conflict_sync() {
    let sync_root = TempDir::new("shared-sync-1");
    let shared_file = sync_root.path.join("shared.keysmith");

    let dev_a = DeviceNode::new("dev-a", sync_root.path.as_path(), false);
    let dev_b = DeviceNode::new("dev-b", sync_root.path.as_path(), false);

    // 1. Device A creates shared local vault and populates initial items
    let st_a = dev_a
        .core
        .local_vault_create(fast_create_input(&shared_file, "Shared E2E Vault", "SharedPass#2026"))
        .await
        .unwrap();
    assert_eq!(st_a.status, AuthStatus::Unlocked);
    assert_eq!(st_a.local.as_ref().unwrap().sync_state, LocalSyncState::Synced);

    let item_x = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "GitHub",
            "alice@example.com",
            "InitPass#1",
            "https://github.com",
            "initial note",
        ))
        .await
        .unwrap();
    let item_w = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "AWS",
            "ops",
            "AwsPass#1",
            "https://aws.amazon.com",
            "aws note",
        ))
        .await
        .unwrap();
    let sync_a1 = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_a1.sync_state, LocalSyncState::Synced);

    // 2. Device B opens the same shared .keysmith file into its own app_data directory
    let st_b = dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: shared_file.to_string_lossy().to_string(),
            master_password: "SharedPass#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    assert_eq!(st_b.status, AuthStatus::Unlocked);
    assert_eq!(
        st_b.local.as_ref().unwrap().vault_id,
        st_a.local.as_ref().unwrap().vault_id
    );
    assert_eq!(dev_b.core.item_list(ItemFilter::default()).unwrap().len(), 2);

    // 3. Alternating edits: Device B adds item Y and edits X's notes, then pushes
    let item_y = dev_b
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "Linear",
            "alice@example.com",
            "LinearPass#1",
            "https://linear.app",
            "added on B",
        ))
        .await
        .unwrap();
    let mut x_draft_b = dev_b.core.item_get(&item_x.id).unwrap().unwrap().to_draft();
    x_draft_b.notes = "edited by B alternating".to_string();
    dev_b.core.item_update(&item_x.id, x_draft_b).await.unwrap();
    let sync_b1 = dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_b1.sync_state, LocalSyncState::Synced);

    // Device A pulls alternating edits from B
    let sync_a2 = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_a2.sync_state, LocalSyncState::Synced);
    assert!(dev_a.core.item_get(&item_y.id).unwrap().is_some());
    assert_eq!(
        dev_a.core.item_get(&item_x.id).unwrap().unwrap().payload.notes,
        "edited by B alternating"
    );

    // 4. Offline edits on Device A while Device B pushes to shared target
    dev_a.coordinator.set_target_unavailable(true);
    let item_z = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "Offline Note Secret",
            "offline",
            "OfflineZ#1",
            "https://offline.local",
            "created offline on A",
        ))
        .await
        .unwrap();
    let offline_sync = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(offline_sync.sync_state, LocalSyncState::TargetUnavailable);

    // While A is offline, Device B updates item W and pushes
    let mut w_draft_b = dev_b.core.item_get(&item_w.id).unwrap().unwrap().to_draft();
    set_password_on_draft(&mut w_draft_b, "AwsPass#UpdatedOnB");
    dev_b.core.item_update(&item_w.id, w_draft_b).await.unwrap();
    let sync_b2 = dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_b2.sync_state, LocalSyncState::Synced);

    // A comes back online and syncs: both Z (from offline A) and updated W (from B) converge
    dev_a.coordinator.set_target_unavailable(false);
    let sync_a3 = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_a3.sync_state, LocalSyncState::Synced);
    assert_eq!(sync_a3.conflict_count, 0);
    assert!(dev_a.core.item_get(&item_z.id).unwrap().is_some());
    assert_eq!(
        extract_password(&dev_a.core.item_get(&item_w.id).unwrap().unwrap()).as_deref(),
        Some("AwsPass#UpdatedOnB")
    );

    // B pulls to sync Z as well before concurrent conflict test
    let sync_b3 = dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_b3.sync_state, LocalSyncState::Synced);
    assert!(dev_b.core.item_get(&item_z.id).unwrap().is_some());

    // 5. Concurrent edits on the SAME item (item_x): A pushes first, B edits later and merges
    let mut x_draft_a = dev_a.core.item_get(&item_x.id).unwrap().unwrap().to_draft();
    set_password_on_draft(&mut x_draft_a, "PassFromDeviceA#Concurrent");
    x_draft_a.notes = "A concurrent note".to_string();
    dev_a.core.item_update(&item_x.id, x_draft_a).await.unwrap();
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();

    // Ensure strictly newer updated_at on Device B
    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut x_draft_b2 = dev_b.core.item_get(&item_x.id).unwrap().unwrap().to_draft();
    set_password_on_draft(&mut x_draft_b2, "PassFromDeviceB#Concurrent");
    x_draft_b2.notes = "B concurrent note".to_string();
    dev_b.core.item_update(&item_x.id, x_draft_b2).await.unwrap();

    let conflict_sync_b = dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(conflict_sync_b.sync_state, LocalSyncState::Synced);
    assert!(conflict_sync_b.conflict_count >= 1);

    let x_on_b = dev_b.core.item_get(&item_x.id).unwrap().unwrap();
    assert_eq!(extract_password(&x_on_b).as_deref(), Some("PassFromDeviceB#Concurrent"));
    assert_eq!(x_on_b.payload.notes, "B concurrent note");

    let hist_b = dev_b.core.local_vault_get_item_history(&item_x.id).unwrap();
    assert!(
        hist_b.iter().any(|h| {
            h.reason == ItemHistoryReason::SyncConflict
                && extract_password(&h.item).as_deref() == Some("PassFromDeviceA#Concurrent")
                && h.item.payload.notes == "A concurrent note"
        }),
        "Device B must preserve losing Device A fields in sync_conflict history: {hist_b:?}"
    );

    // Device A pulls and observes the same winner + sync_conflict history with zero field loss
    let sync_a4 = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_a4.sync_state, LocalSyncState::Synced);
    let x_on_a = dev_a.core.item_get(&item_x.id).unwrap().unwrap();
    assert_eq!(extract_password(&x_on_a).as_deref(), Some("PassFromDeviceB#Concurrent"));
    let hist_a = dev_a.core.local_vault_get_item_history(&item_x.id).unwrap();
    assert!(
        hist_a.iter().any(|h| {
            h.reason == ItemHistoryReason::SyncConflict
                && extract_password(&h.item).as_deref() == Some("PassFromDeviceA#Concurrent")
                && h.item.payload.notes == "A concurrent note"
        }),
        "Device A must also have sync_conflict history preserving A's concurrent edit"
    );
}

#[tokio::test]
async fn e2e_two_device_soft_delete_vs_edit_and_hard_delete_tombstones() {
    let sync_root = TempDir::new("shared-sync-deletes");
    let shared_file = sync_root.path.join("shared.keysmith");

    let dev_a = DeviceNode::new("del-a", sync_root.path.as_path(), false);
    let dev_b = DeviceNode::new("del-b", sync_root.path.as_path(), false);

    dev_a
        .core
        .local_vault_create(fast_create_input(&shared_file, "Delete Semantics", "DelPass#2026"))
        .await
        .unwrap();

    let item_soft_vs_edit = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "SoftVsEdit",
            "user1",
            "SoftOld#1",
            "https://soft.example.com",
            "",
        ))
        .await
        .unwrap();
    let item_hard_clean = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "HardDeleteClean",
            "user2",
            "HardClean#1",
            "https://hard-clean.example.com",
            "",
        ))
        .await
        .unwrap();
    let item_hard_vs_edit = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "HardVsEdit",
            "user3",
            "HardVsEditOld#1",
            "https://hard-edit.example.com",
            "",
        ))
        .await
        .unwrap();
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();

    dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: shared_file.to_string_lossy().to_string(),
            master_password: "DelPass#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();

    // Case 1: A soft-deletes `item_soft_vs_edit` & hard-deletes `item_hard_clean` and `item_hard_vs_edit`, then pushes
    dev_a.core.item_trash(&item_soft_vs_edit.id).await.unwrap();
    dev_a.core.item_delete_permanent(&item_hard_clean.id).await.unwrap();
    dev_a.core.item_delete_permanent(&item_hard_vs_edit.id).await.unwrap();
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();

    // Concurrently on B (before syncing): B edits `item_soft_vs_edit` and `item_hard_vs_edit`, leaves `item_hard_clean` untouched
    let mut soft_draft = dev_b
        .core
        .item_get(&item_soft_vs_edit.id)
        .unwrap()
        .unwrap()
        .to_draft();
    set_password_on_draft(&mut soft_draft, "SoftEditedOnB#2");
    dev_b.core.item_update(&item_soft_vs_edit.id, soft_draft).await.unwrap();

    let mut hard_edit_draft = dev_b
        .core
        .item_get(&item_hard_vs_edit.id)
        .unwrap()
        .unwrap()
        .to_draft();
    set_password_on_draft(&mut hard_edit_draft, "HardEditedOnB#2");
    dev_b.core.item_update(&item_hard_vs_edit.id, hard_edit_draft).await.unwrap();

    let sync_b = dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_b.sync_state, LocalSyncState::Synced);

    // Verify tombstone suppression for untouched hard-deleted item
    assert!(
        dev_b.core.item_get(&item_hard_clean.id).unwrap().is_none(),
        "untouched hard-deleted item must stay deleted via tombstone"
    );

    // Verify edit wins over soft-delete (untrashed & updated password)
    let soft_winner = dev_b.core.item_get(&item_soft_vs_edit.id).unwrap().unwrap();
    assert!(soft_winner.deleted_at.is_none());
    assert_eq!(
        extract_password(&soft_winner).as_deref(),
        Some("SoftEditedOnB#2")
    );

    // Verify edit wins over hard-delete (no silent data loss)
    let hard_winner = dev_b.core.item_get(&item_hard_vs_edit.id).unwrap().unwrap();
    assert_eq!(
        extract_password(&hard_winner).as_deref(),
        Some("HardEditedOnB#2")
    );

    // Device A syncs and converges to the exact same state
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert!(dev_a.core.item_get(&item_hard_clean.id).unwrap().is_none());
    assert!(dev_a.core.item_get(&item_soft_vs_edit.id).unwrap().unwrap().deleted_at.is_none());
    assert_eq!(
        extract_password(&dev_a.core.item_get(&item_hard_vs_edit.id).unwrap().unwrap()).as_deref(),
        Some("HardEditedOnB#2")
    );
}

#[tokio::test]
async fn e2e_two_device_remote_password_change_needs_password_and_recovery() {
    let sync_root = TempDir::new("shared-sync-pw");
    let shared_file = sync_root.path.join("shared.keysmith");

    let dev_a = DeviceNode::new("pw-a", sync_root.path.as_path(), false);
    let dev_b = DeviceNode::new("pw-b", sync_root.path.as_path(), false);

    dev_a
        .core
        .local_vault_create(fast_create_input(&shared_file, "Password Rotation", "OldMaster#2026"))
        .await
        .unwrap();
    let item_base = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "BaseAccount",
            "base",
            "BasePass#1",
            "https://base.example.com",
            "",
        ))
        .await
        .unwrap();
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();

    dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: shared_file.to_string_lossy().to_string(),
            master_password: "OldMaster#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();

    // B creates a pending local edit BEFORE discovering A rotated the master password
    let pending_on_b = dev_b
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "PendingOnB",
            "b-user",
            "PendingB#1",
            "https://pending-b.example.com",
            "must not be lost during needs_password",
        ))
        .await
        .unwrap();

    // A rotates master password remotely and pushes
    let chg = dev_a
        .core
        .local_vault_change_credentials(LocalVaultChangeCredentialsInput {
            old_master_password: "OldMaster#2026".to_string(),
            old_key_file_path: None,
            new_master_password: "NewRemote#2026!".to_string(),
            new_key_file_path: None,
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(chg.local.as_ref().unwrap().sync_state, LocalSyncState::Synced);

    // Old password must no longer decrypt the remote file
    let old_open = decode_ksl1_bytes(
        &fs::read(&shared_file).unwrap(),
        LocalVaultAuth::Password {
            master_password: "OldMaster#2026",
            key_file: None,
        },
    );
    assert_eq!(
        old_open.err().and_then(|e| extract_local_vault_error_code(&e)),
        Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
    );

    // B syncs without remote password -> enters NeedsPassword and does NOT overwrite shared_file
    let res_needs_pw = dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(res_needs_pw.sync_state, LocalSyncState::NeedsPassword);
    assert!(!res_needs_pw.merged);
    assert!(dev_b.core.item_get(&pending_on_b.id).unwrap().is_some());

    // Wrong password attempt fails cleanly without losing pending_on_b
    let wrong_res = dev_b
        .core
        .local_vault_sync_now(Some("WrongRemotePw".to_string()), None, None)
        .await;
    assert!(wrong_res.is_err());
    assert!(dev_b.core.item_get(&pending_on_b.id).unwrap().is_some());

    // Correct new password recovers, merges B's pending edit, and re-encrypts working/base/target
    let recovered = dev_b
        .core
        .local_vault_sync_now(Some("NewRemote#2026!".to_string()), None, None)
        .await
        .unwrap();
    assert_eq!(recovered.sync_state, LocalSyncState::Synced);
    assert!(recovered.merged);
    assert!(dev_b.core.item_get(&item_base.id).unwrap().is_some());
    assert!(dev_b.core.item_get(&pending_on_b.id).unwrap().is_some());

    // A syncs and receives B's pending item
    let sync_a = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_a.sync_state, LocalSyncState::Synced);
    assert!(dev_a.core.item_get(&pending_on_b.id).unwrap().is_some());
}

#[tokio::test]
async fn e2e_cloud_drive_conflict_copy_detection_merge_and_trash_cleanup() {
    let sync_root = TempDir::new("conflict-copy");
    let primary_path = sync_root.path.join("vault.keysmith");
    let conflict_copy_path = sync_root.path.join("vault 2.keysmith");
    let unrelated_path = sync_root.path.join("other-vault.keysmith");

    let dev_a = DeviceNode::new("cc-a", sync_root.path.as_path(), false);
    let dev_b = DeviceNode::new("cc-b", sync_root.path.as_path(), false);

    // Create primary vault and an unrelated vault in the same directory
    let st_a = dev_a
        .core
        .local_vault_create(fast_create_input(&primary_path, "Primary Vault", "CopyPass#1"))
        .await
        .unwrap();
    let item_a1 = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "SharedItem",
            "user",
            "Original#1",
            "https://shared.test",
            "",
        ))
        .await
        .unwrap();
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();

    // Unrelated vault with different VaultId in the same folder
    let unrelated_dev = DeviceNode::new("unrelated", sync_root.path.as_path(), false);
    unrelated_dev
        .core
        .local_vault_create(fast_create_input(&unrelated_path, "Other Vault", "OtherPass#1"))
        .await
        .unwrap();

    // Device B opens primary, makes offline edits, and writes a cloud conflict copy `vault 2.keysmith`
    dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: primary_path.to_string_lossy().to_string(),
            master_password: "CopyPass#1".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    let conflict_item = dev_b
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "FromConflictCopy",
            "cf-user",
            "ConflictPw#2",
            "https://conflict.test",
            "",
        ))
        .await
        .unwrap();

    // Copy B's working.keysmith as cloud-drive conflict copy `vault 2.keysmith`
    let vault_id_hex = st_a.local.as_ref().unwrap().vault_id.clone();
    let b_working = working_path(&dev_b.app_data_dir, &vault_id_hex).unwrap();
    fs::copy(&b_working, &conflict_copy_path).unwrap();

    // Also add an item on A so primary has something new too
    let item_a2 = dev_a
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "PrimaryOnly",
            "p-user",
            "PrimaryPw#2",
            "https://primary.test",
            "",
        ))
        .await
        .unwrap();

    let sync_res = dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();
    assert_eq!(sync_res.sync_state, LocalSyncState::ConflictCopiesFound);
    assert_eq!(sync_res.conflict_copies.len(), 1);
    assert_eq!(
        PathBuf::from(&sync_res.conflict_copies[0]),
        conflict_copy_path
    );
    assert_eq!(
        dev_a.core.local_vault_list_conflict_copies().unwrap(),
        sync_res.conflict_copies
    );

    // Merge conflict copies and verify cleanup
    let merge_res = dev_a
        .core
        .local_vault_merge_conflict_copies(sync_res.conflict_copies.clone(), None, None, None)
        .await
        .unwrap();
    assert_eq!(merge_res.sync_state, LocalSyncState::Synced);
    assert!(merge_res.merged);
    assert!(merge_res.conflict_copies.is_empty());
    assert!(dev_a.core.local_vault_list_conflict_copies().unwrap().is_empty());

    // Conflict copy was moved out of sync folder to trash; unrelated vault untouched
    assert!(!conflict_copy_path.exists());
    assert!(unrelated_path.exists());
    assert_eq!(
        dev_a.coordinator.trashed_paths(),
        vec![conflict_copy_path.clone()]
    );

    // All items from primary and conflict copy exist
    assert!(dev_a.core.item_get(&item_a1.id).unwrap().is_some());
    assert!(dev_a.core.item_get(&item_a2.id).unwrap().is_some());
    assert!(dev_a.core.item_get(&conflict_item.id).unwrap().is_some());
}

#[tokio::test]
async fn e2e_biometric_km_unlock_across_remote_master_seed_rotation_and_password_change() {
    let sync_root = TempDir::new("bio-sync");
    let shared_file = sync_root.path.join("bio.keysmith");

    let dev_a = DeviceNode::new("bio-a", sync_root.path.as_path(), true);
    let dev_b = DeviceNode::new("bio-b", sync_root.path.as_path(), false);

    let st_a = dev_a
        .core
        .local_vault_create(fast_create_input(&shared_file, "Bio Vault", "BioPass#2026"))
        .await
        .unwrap();
    let vault_id_hex = st_a.local.as_ref().unwrap().vault_id.clone();

    // Enable biometric unlock on Device A -> stores 32-byte Km (not 64B) under local:<vault_id>
    let bio_prefs = dev_a
        .core
        .session_update_preferences(SessionPreferencesPatch {
            biometric_enabled: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert!(bio_prefs.biometric_enabled);
    let key_name = biometric_key_name(&vault_id_hex);
    let stored_km = dev_a.biometric.stored_key(&key_name).unwrap();
    assert_eq!(stored_km.len(), 32, "Local biometric store must hold 32-byte Km");

    // Capture original MasterSeed from shared_file
    let bytes_before = fs::read(&shared_file).unwrap();
    let header_before =
        keysmith_core::local_vault::format::inspect_header_reader(bytes_before.as_slice()).unwrap();

    // Device B opens, creates an item, and pushes -> rotates MasterSeed + EncryptionIV
    dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: shared_file.to_string_lossy().to_string(),
            master_password: "BioPass#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    let remote_item = dev_b
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "FromDeviceB",
            "bob",
            "BobSecret#1",
            "https://bob.example.com",
            "",
        ))
        .await
        .unwrap();
    dev_b.core.local_vault_sync_now(None, None, None).await.unwrap();

    let bytes_after = fs::read(&shared_file).unwrap();
    let header_after =
        keysmith_core::local_vault::format::inspect_header_reader(bytes_after.as_slice()).unwrap();
    assert_ne!(
        header_before.master_seed, header_after.master_seed,
        "remote write must rotate MasterSeed"
    );

    // Device A locks and unlocks via biometric (cached 32-byte Km still decrypts new MasterSeed!)
    dev_a.core.session_lock("test").unwrap();
    assert_eq!(dev_a.core.session_get_state().status, AuthStatus::Locked);

    let unlocked_bio = dev_a.core.session_unlock_biometric().await.unwrap();
    assert_eq!(unlocked_bio.status, AuthStatus::Unlocked);
    assert_eq!(
        unlocked_bio.local.as_ref().unwrap().sync_state,
        LocalSyncState::Synced
    );
    assert!(dev_a.core.item_get(&remote_item.id).unwrap().is_some());

    // Now Device B changes the master password remotely
    dev_b
        .core
        .local_vault_change_credentials(LocalVaultChangeCredentialsInput {
            old_master_password: "BioPass#2026".to_string(),
            old_key_file_path: None,
            new_master_password: "BioRotated#2026!".to_string(),
            new_key_file_path: None,
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();

    // Device A locks, unlocks biometrically (working.keysmith opens with old Km, flags NeedsPassword)
    dev_a.core.session_lock("test2").unwrap();
    let unlocked_needs_pw = dev_a
        .core
        .local_vault_unlock_biometric(Some(&vault_id_hex), Some("Unlock local vault"))
        .await
        .unwrap();
    assert_eq!(unlocked_needs_pw.status, AuthStatus::Unlocked);
    assert_eq!(
        unlocked_needs_pw.local.as_ref().unwrap().sync_state,
        LocalSyncState::NeedsPassword
    );

    // A resolves remote password change and verifies biometric Km' in MockBiometricStore was updated!
    let synced_after_pw = dev_a
        .core
        .local_vault_sync_now(Some("BioRotated#2026!".to_string()), None, None)
        .await
        .unwrap();
    assert_eq!(synced_after_pw.sync_state, LocalSyncState::Synced);
    let updated_km = dev_a.biometric.stored_key(&key_name).unwrap();
    assert_eq!(updated_km.len(), 32);
    assert_ne!(updated_km, stored_km, "biometric Km must be updated to new Km'");
}

#[tokio::test]
async fn e2e_app_core_local_mode_isolation_passkey_ssh_watchtower_travel_mode_and_emergency_kit() {
    let sync_root = TempDir::new("features-e2e");
    let target_file = sync_root.path.join("features.keysmith");

    let dev = DeviceNode::new("features", sync_root.path.as_path(), false);
    let state = dev
        .core
        .local_vault_create(fast_create_input(&target_file, "Feature Vault", "FeatPass#2026"))
        .await
        .unwrap();
    let vault_id_hex = state.local.as_ref().unwrap().vault_id.clone();

    // 1. Isolation: active-session Cloud-only methods must cleanly return InvalidState
    let cloud_only_results: Vec<Result<(), CoreError>> = vec![
        dev.core.auth_logout(false).await,
        dev.core.refresh_access_token().await.map(|_| ()),
        dev.core.sync_now().await.map(|_| ()),
        dev.core.check_and_sync_if_changed(false).await.map(|_| ()),
        dev.core.send_list().await.map(|_| ()),
        dev.core
            .send_create_text(SendCreateTextInput {
                name: "s".to_string(),
                text: "t".to_string(),
                hidden: false,
                notes: None,
                max_access_count: None,
                expiration_date: None,
                deletion_date: "2026-12-31T00:00:00Z".to_string(),
                password: None,
                disabled: false,
                hide_email: false,
            })
            .await
            .map(|_| ()),
        dev.core
            .send_create_file(SendCreateFileInput {
                name: "f".to_string(),
                file_name: "a.txt".to_string(),
                data_base64: "YQ==".to_string(),
                notes: None,
                max_access_count: None,
                expiration_date: None,
                deletion_date: "2026-12-31T00:00:00Z".to_string(),
                password: None,
                disabled: false,
                hide_email: false,
            })
            .await
            .map(|_| ()),
        dev.core
            .send_update(
                "s1",
                SendUpdateInput {
                    name: "s".to_string(),
                    text: None,
                    hidden: None,
                    notes: None,
                    max_access_count: None,
                    expiration_date: None,
                    deletion_date: "2026-12-31T00:00:00Z".to_string(),
                    password: None,
                    disabled: false,
                    hide_email: false,
                },
            )
            .await
            .map(|_| ()),
        dev.core.send_remove_password("s1").await.map(|_| ()),
        dev.core.send_delete("s1").await,
        dev.core.organization_list().map(|_| ()),
        dev.core
            .item_share_to_organization("i1", "org1", vec!["c1".to_string()])
            .await
            .map(|_| ()),
        dev.core.account_update_profile("Name").map(|_| ()),
    ];
    for res in cloud_only_results {
        assert!(
            matches!(res, Err(CoreError::InvalidState(_))),
            "expected InvalidState in local mode, got {res:?}"
        );
    }

    // Privacy default: favicon_enabled == false and favicon_fetch returns Ok(None)
    assert!(!dev.core.session_get_state().favicon_enabled);
    assert_eq!(dev.core.favicon_fetch("github.com").await.unwrap(), None);

    // 2. Passkey creation, persistence in .keysmith, and assertion verification
    let pk_out = create_passkey_credential(&PasskeyCreateParams {
        origin: "https://login.example.com".to_string(),
        rp_id: "example.com".to_string(),
        rp_name: "Example".to_string(),
        user_id_b64u: encode_b64u(b"uid-99"),
        user_name: "local@example.com".to_string(),
        user_display_name: "Local User".to_string(),
        challenge_b64u: encode_b64u(b"chal-create"),
        pub_key_cred_params: vec![-7],
        discoverable: true,
        cross_origin: false,
        ..Default::default()
    })
    .unwrap();

    let mut pk_draft = make_login_draft(
        DEFAULT_PERSONAL_VAULT_ID,
        "Example Passkey",
        "local@example.com",
        "StrongUniquePass#999!",
        "https://login.example.com",
        "",
    );
    pk_draft.passkeys = vec![pk_out.credential.clone()];
    let pk_item = dev.core.item_create(pk_draft).await.unwrap();

    // 3. SSH Ed25519 key generation, storage, listing, and signing
    let kp = dev.core.ssh_generate_ed25519(Some("local-e2e")).unwrap();
    let ssh_item = dev
        .core
        .item_create(ItemDraft {
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            title: "Local SSH Key".to_string(),
            category: ItemCategory::SshKey,
            sections: vec![ItemSection {
                id: "s-ssh".to_string(),
                title: "SSH".to_string(),
                fields: vec![
                    ItemField {
                        id: "f-pub".to_string(),
                        label: "Public Key".to_string(),
                        field_type: FieldType::SshPublicKey,
                        value: kp.public_key.clone(),
                        sensitive: false,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    },
                    ItemField {
                        id: "f-priv".to_string(),
                        label: "Private Key".to_string(),
                        field_type: FieldType::SshPrivateKey,
                        value: kp.private_key_openssh.clone(),
                        sensitive: true,
                        copyable: true,
                        purpose: None,
                        linked_id: None,
                    },
                ],
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let ssh_ids = dev.core.ssh_list_identities().unwrap();
    assert_eq!(ssh_ids.len(), 1);
    assert_eq!(ssh_ids[0].item_id, ssh_item.id);
    assert_eq!(ssh_ids[0].fingerprint_sha256, kp.fingerprint_sha256);

    let ssh_msg = b"local-vault-git-commit";
    let raw_sig = dev.core.ssh_sign_ed25519(&kp.private_key_openssh, ssh_msg).unwrap();
    let parsed_pub = SshPublicKey::from_openssh(&kp.public_key).unwrap();
    let vk = VerifyingKey::from_bytes(&parsed_pub.key_data().ed25519().unwrap().0).unwrap();
    vk.verify(ssh_msg, &Signature::from_slice(&raw_sig).unwrap()).unwrap();
    let openssh_sig = dev.core.ssh_sign_openssh(&kp.private_key_openssh, ssh_msg, 0).unwrap();
    assert_eq!(openssh_sig.algorithm, "ssh-ed25519");

    // 4. Watchtower audit in local mode (weak + reused + http URL)
    let _w1 = dev
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "Weak Site 1",
            "u1",
            "123456",
            "http://insecure.example.com",
            "",
        ))
        .await
        .unwrap();
    let _w2 = dev
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "Weak Site 2",
            "u2",
            "123456",
            "https://secure.example.com",
            "",
        ))
        .await
        .unwrap();
    let wt = dev.core.watchtower_scan(false).await.unwrap();
    assert!(wt.counts.get(&WatchtowerIssueType::Weak).copied().unwrap_or(0) >= 2);
    assert!(wt.counts.get(&WatchtowerIssueType::Reused).copied().unwrap_or(0) >= 2);
    assert!(wt.counts.get(&WatchtowerIssueType::UnsecuredUrl).copied().unwrap_or(0) >= 1);

    // 5. Attachment upload + download + Snapshot create/restore
    let att_meta = dev
        .core
        .attachment_upload(&pk_item.id, "recovery.txt", &B64.encode(b"secret-recovery-bytes"))
        .await
        .unwrap();
    let snap = dev.core.snapshot_create().unwrap();
    assert!(!dev.core.snapshot_list().unwrap().is_empty());

    // 6. TravelMode: view-only filter that MUST preserve hidden vaults/items across save & sync!
    let secret_vault = dev.core.vault_create("Private Travel Hidden", None, None).await.unwrap();
    assert!(!secret_vault.travel_safe);
    let hidden_item = dev
        .core
        .item_create(make_login_draft(
            &secret_vault.id,
            "Border Secret",
            "secret-user",
            "TopSecret#Travel",
            "https://secret.example.com",
            "",
        ))
        .await
        .unwrap();

    // Enable travel mode
    let tm_on = dev
        .core
        .session_update_preferences(SessionPreferencesPatch {
            travel_mode: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert!(tm_on.travel_mode);
    assert!(dev.core.item_get(&hidden_item.id).unwrap().is_none());
    assert!(dev.core.vault_list().unwrap().iter().all(|v| v.id != secret_vault.id));

    // Mutate & push WHILE travel_mode is ON
    let safe_during_travel = dev
        .core
        .item_create(make_login_draft(
            DEFAULT_PERSONAL_VAULT_ID,
            "Safe Travel Item",
            "safe",
            "SafeTravel#1",
            "https://safe.example.com",
            "",
        ))
        .await
        .unwrap();
    dev.core.local_vault_sync_now(None, None, None).await.unwrap();

    // Disable travel mode & verify hidden item is still intact
    let tm_off = dev
        .core
        .session_update_preferences(SessionPreferencesPatch {
            travel_mode: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert!(!tm_off.travel_mode);
    assert!(dev.core.item_get(&hidden_item.id).unwrap().is_some());

    // Reopen target file on a fresh AppCore to prove disk persistence of hidden item, attachment, & passkey
    let dev2 = DeviceNode::new("features-verify", sync_root.path.as_path(), false);
    dev2.core
        .local_vault_open(LocalVaultOpenInput {
            target_path: target_file.to_string_lossy().to_string(),
            master_password: "FeatPass#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    assert!(dev2.core.item_get(&hidden_item.id).unwrap().is_some());
    assert!(dev2.core.item_get(&safe_during_travel.id).unwrap().is_some());
    let att_dl = dev2.core.attachment_download(&pk_item.id, &att_meta.id).await.unwrap();
    assert_eq!(B64.decode(&att_dl.data_base64).unwrap(), b"secret-recovery-bytes");

    let persisted_pk = &dev2.core.item_get(&pk_item.id).unwrap().unwrap().payload.passkeys[0];
    let (_cnt, assert_json) = assert_passkey_credential(
        persisted_pk,
        &PasskeyAssertParams {
            origin: "https://login.example.com".to_string(),
            rp_id: "example.com".to_string(),
            challenge_b64u: encode_b64u(b"chal-assert"),
            ..Default::default()
        },
    )
    .unwrap();
    // Verify ECDSA P-256 signature from persisted passkey
    let spki = decode_b64u_or_b64(&persisted_pk.public_key_spki).unwrap();
    let p256_vk = P256VerifyingKey::from_public_key_der(&spki).unwrap();
    let auth_data = decode_b64u_or_b64(assert_json["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    let client_data = decode_b64u_or_b64(assert_json["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let sig_bytes = decode_b64u_or_b64(assert_json["response"]["signature"].as_str().unwrap()).unwrap();
    let mut signed = auth_data;
    signed.extend_from_slice(&Sha256::digest(&client_data));
    p256_vk.verify(&signed, &DerSignature::from_bytes(&sig_bytes).unwrap()).unwrap();

    // 7. LocalEmergencyKit PDF generation
    let kit = dev.core.local_vault_export_emergency_kit().unwrap();
    assert!(kit.file_name.ends_with(".pdf"));
    let pdf_bytes = B64.decode(&kit.content).unwrap();
    assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
    let pdf_text = String::from_utf8_lossy(&pdf_bytes);
    assert!(pdf_text.contains("KEYSMITH LOCAL VAULT EMERGENCY KIT"));
    assert!(pdf_text.contains(&vault_id_hex));
    assert!(pdf_text.contains("%%EOF"));

    // 8. KSJ1 journal replay via local_vault_apply_journal
    let vault_id_bytes = parse_vault_id_str(&vault_id_hex).unwrap();
    let kdf = LocalKdfParams::new_random(1, 16, 1).unwrap();
    let target_hdr =
        keysmith_core::local_vault::format::inspect_header_reader(fs::read(&target_file).unwrap().as_slice())
            .unwrap();
    let km = keysmith_core::local_vault::crypto::derive_local_transformed_key(
        "FeatPass#2026",
        None,
        &target_hdr.kdf_params,
    )
    .unwrap();
    let _ = kdf;
    let journal_item_draft = make_login_draft(
        DEFAULT_PERSONAL_VAULT_ID,
        "AutoFillJournalItem",
        "autofill@example.com",
        "JournalSecret#1",
        "https://autofill.example.com",
        "created by extension",
    );
    let journal_item = ItemDetail {
        id: "journal-item-1".to_string(),
        vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
        title: journal_item_draft.title,
        favorite: false,
        deleted_at: None,
        payload: keysmith_core::domain::ItemPayload {
            schema: keysmith_core::domain::ITEM_SCHEMA_V1.to_string(),
            category: ItemCategory::Login,
            subtitle: journal_item_draft.subtitle,
            icon: None,
            tags: journal_item_draft.tags,
            urls: journal_item_draft.urls,
            sections: journal_item_draft.sections,
            passkeys: Vec::new(),
            notes: journal_item_draft.notes,
            password_history: Vec::new(),
            watchtower: WatchtowerFlags::default(),
            archived: false,
            reprompt: false,
            sso_provider: None,
            linked_item_ids: Vec::new(),
            attachments: Vec::new(),
            created_at: now_utc_ms(),
            updated_at: now_utc_ms(),
            extra: serde_json::Map::new(),
        },
    };
    let j_doc = LocalJournalDocument::new(
        vault_id_hex.clone(),
        now_utc_ms(),
        "iOS AutoFill",
        vec![LocalJournalOp::UpsertItem { item: journal_item }],
    );
    let ksj1_bytes = encode_ksj1(
        vault_id_bytes,
        FORMAT_MINOR_V1_0,
        CompressionAlgorithm::Gzip,
        false,
        &target_hdr.kdf_params,
        &km,
        &j_doc.to_json_bytes().unwrap(),
    )
    .unwrap();
    write_journal_entry(&dev.app_data_dir, &vault_id_hex, 1_700_000_000_000, &ksj1_bytes).unwrap();
    let j_res = dev.core.local_vault_apply_journal().await.unwrap();
    assert!(j_res.merged);
    assert!(dev.core.item_get("journal-item-1").unwrap().is_some());

    // 9. Snapshot restore removes later item (`safe_during_travel`) & restores snapshot state
    let restore_sum = dev.core.snapshot_restore(&snap.id).await.unwrap();
    assert!(restore_sum.imported_items >= 1);
    assert!(dev.core.item_get(&safe_during_travel.id).unwrap().is_none());

    // 10. Remove profile cleans working dir but NEVER deletes target sync file
    let w_dir_working = working_path(&dev.app_data_dir, &vault_id_hex).unwrap();
    let w_dir_base = base_path(&dev.app_data_dir, &vault_id_hex).unwrap();
    assert!(w_dir_working.exists() && w_dir_base.exists());
    dev.core.local_vault_remove_profile(&vault_id_hex).unwrap();
    assert!(!w_dir_working.exists());
    assert!(
        target_file.exists(),
        "remove_profile must NEVER delete sync target .keysmith"
    );
}

#[tokio::test]
async fn e2e_kdbx_import_to_keysmith_to_kdbx_export_roundtrip() {
    let sync_root = TempDir::new("kdbx-roundtrip");
    let keysmith_path = sync_root.path.join("migrated.keysmith");

    // 1. Build a source KDBX4 file with Passkey, TOTP, custom fields, and secondary group
    let pk = create_passkey_credential(&PasskeyCreateParams {
        origin: "https://github.com".to_string(),
        rp_id: "github.com".to_string(),
        rp_name: "GitHub".to_string(),
        user_id_b64u: encode_b64u(b"gh-1"),
        user_name: "octocat".to_string(),
        user_display_name: "Octocat".to_string(),
        challenge_b64u: encode_b64u(b"kdbx-chal"),
        pub_key_cred_params: vec![-7],
        discoverable: true,
        ..Default::default()
    })
    .unwrap();

    let src_vault = keysmith_core::domain::Vault {
        id: "work-vault".to_string(),
        name: "Work".to_string(),
        icon: "briefcase".to_string(),
        color: "#0572EC".to_string(),
        is_default: false,
        is_organization: false,
        travel_safe: true,
        item_count: 1,
    };
    let mut src_item = make_login_draft(
        "work-vault",
        "GitHub Work",
        "octocat",
        "KdbxSourcePw#2026!",
        "https://github.com/login",
        "migrated from KeePass",
    );
    src_item.passkeys = vec![pk.credential];
    src_item.sections[0].fields.push(ItemField {
        id: "f-totp".to_string(),
        label: "TOTP".to_string(),
        field_type: FieldType::Totp,
        value: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".to_string(),
        sensitive: true,
        copyable: true,
        purpose: Some(FieldPurpose::Totp),
        linked_id: None,
    });

    let now = now_utc_ms();
    let detail = ItemDetail {
        id: "src-item-1".to_string(),
        vault_id: src_item.vault_id.clone(),
        title: src_item.title.clone(),
        favorite: false,
        deleted_at: None,
        payload: keysmith_core::domain::ItemPayload {
            schema: keysmith_core::domain::ITEM_SCHEMA_V1.to_string(),
            category: src_item.category,
            subtitle: src_item.subtitle.clone(),
            icon: None,
            tags: src_item.tags.clone(),
            urls: src_item.urls.clone(),
            sections: src_item.sections.clone(),
            passkeys: src_item.passkeys.clone(),
            notes: src_item.notes.clone(),
            password_history: Vec::new(),
            watchtower: WatchtowerFlags::default(),
            archived: false,
            reprompt: false,
            sso_provider: None,
            linked_item_ids: Vec::new(),
            attachments: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
            extra: serde_json::Map::new(),
        },
    };

    let kdbx_in = export_items_to_kdbx(&[detail], &[src_vault], "KdbxIn#2026", None).unwrap();
    assert!(is_kdbx_bytes(&kdbx_in.kdbx_bytes));

    // Confirm inspecting a .kdbx file as local vault returns KdbxDetected
    let kdbx_file_on_disk = sync_root.path.join("legacy.kdbx");
    fs::write(&kdbx_file_on_disk, &kdbx_in.kdbx_bytes).unwrap();
    let dev_a = DeviceNode::new("kdbx-a", sync_root.path.as_path(), false);
    let inspect_kdbx = dev_a
        .core
        .local_vault_inspect_header(&kdbx_file_on_disk.to_string_lossy());
    assert_eq!(
        inspect_kdbx.err().and_then(|e| extract_local_vault_error_code(&e)),
        Some(LocalVaultErrorCode::KdbxDetected)
    );

    // 2. Create local .keysmith vault & import .kdbx -> sync to .keysmith
    dev_a
        .core
        .local_vault_create(fast_create_input(&keysmith_path, "Migrated Local", "KeysmithPw#2026"))
        .await
        .unwrap();
    let imp_sum = dev_a
        .core
        .vault_import_with_passphrase(
            "kdbx",
            &B64.encode(&kdbx_in.kdbx_bytes),
            true,
            None,
            Some("KdbxIn#2026"),
        )
        .await
        .unwrap();
    assert_eq!(imp_sum.imported_items, 1);
    dev_a.core.local_vault_sync_now(None, None, None).await.unwrap();

    // 3. Reopen .keysmith on Device B and export back to .kdbx
    let dev_b = DeviceNode::new("kdbx-b", sync_root.path.as_path(), false);
    dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: keysmith_path.to_string_lossy().to_string(),
            master_password: "KeysmithPw#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    let exported = dev_b
        .core
        .vault_export("kdbx", "KeysmithPw#2026", Some("KdbxOut#2026"))
        .await
        .unwrap();
    assert!(exported.file_name.ends_with(".kdbx"));
    let exported_kdbx_bytes = B64.decode(&exported.content).unwrap();
    assert!(is_kdbx_bytes(&exported_kdbx_bytes));
    assert_eq!(
        inspect_header_bytes(&exported_kdbx_bytes)
            .err()
            .and_then(|e| extract_local_vault_error_code(&e)),
        Some(LocalVaultErrorCode::KdbxDetected)
    );

    // 4. Re-parse exported .kdbx and assert full round-trip fidelity
    let reparsed = parse_kdbx_bytes(&exported_kdbx_bytes, Some("KdbxOut#2026"), None).unwrap();
    assert_eq!(reparsed.items.len(), 1);
    let (_, d) = &reparsed.items[0];
    assert_eq!(d.title, "GitHub Work");
    assert_eq!(d.passkeys.len(), 1);
    assert_eq!(d.passkeys[0].rp_id, "github.com");
    let pw = d
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.purpose == Some(FieldPurpose::Password))
        .map(|f| f.value.as_str());
    assert_eq!(pw, Some("KdbxSourcePw#2026!"));
    let has_totp = d
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .any(|f| f.field_type == FieldType::Totp && f.value.contains("JBSWY3DPEHPK3PXP"));
    assert!(has_totp, "TOTP secret must survive KDBX -> .keysmith -> KDBX");
}

#[test]
fn e2e_fuzz_corpus_smoke_malformed_and_mutated_v1_inputs() {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("local_vault");
    let v1_pw = fs::read(fixture_dir.join("v1_password_only.keysmith")).unwrap();
    let v1_kf_vault = fs::read(fixture_dir.join("v1_with_keyfile.keysmith")).unwrap();
    let v1_kf_xml = fs::read(fixture_dir.join("v1_keyfile.xml")).unwrap();
    let v1_journal = fs::read(fixture_dir.join("v1_journal.ksj")).unwrap();

    // Baseline: checked-in v1 fixtures decode cleanly
    let info = inspect_header_bytes(&v1_pw).unwrap();
    assert_eq!(info.format_major, 1);
    let kf_bytes = parse_key_file_bytes(&v1_kf_xml).unwrap();
    let decoded_kf = decode_ksl1_bytes(
        &v1_kf_vault,
        LocalVaultAuth::Password {
            master_password: "keyfile-protected-vault-password",
            key_file: Some(&*kf_bytes),
        },
    )
    .unwrap();
    assert_eq!(decoded_kf.header.format_major, 1);

    let vid_bytes = parse_vault_id_str(&info.vault_id).unwrap();
    let decoded_pw = decode_ksl1_bytes(
        &v1_pw,
        LocalVaultAuth::Password {
            master_password: "correct-horse-battery-staple-café",
            key_file: None,
        },
    )
    .unwrap();
    assert_eq!(decoded_pw.attachments.len(), 1);
    let _ = decode_ksj1_bytes(
        &v1_journal,
        LocalVaultAuth::Password {
            master_password: "correct-horse-battery-staple-café",
            key_file: None,
        },
        &vid_bytes,
    )
    .unwrap();

    // Craft targeted malformed/boundary corpus seeds
    let dummy_km = LocalTransformedKey::from_bytes(&[0x42u8; 32]).unwrap();
    let mut seeds: Vec<Vec<u8>> = vec![
        vec![],
        b"KSVL".to_vec(),
        b"KSVLKSL1\x01\x00\x00\x00".to_vec(),
        b"KSVLKSJ1\x02\x00\x00\x00".to_vec(),
        vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00],
        b"<?xml version=\"1.0\"?><KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"00000000\">BAD</Data></Key></KeyFile>".to_vec(),
        vec![0x01, 0x00, 0x42, 0xff, 0xff, 0xff, 0x7f],
        v1_pw.clone(),
        v1_journal.clone(),
        v1_kf_xml.clone(),
    ];

    // Add valid KSL1/KSJ1 containers with compression=None to seed inner parser paths
    let kdf = LocalKdfParams::new_random(1, 16, 1).unwrap();
    let mut doc = LocalVaultDocument::new(info.vault_id.clone(), "FuzzSeed", now_utc_ms());
    doc.revision = 1;
    let body_bytes = doc.to_json_bytes().unwrap();
    let raw_ksl1 = encode_ksl1(
        vid_bytes,
        FORMAT_MINOR_V1_0,
        CompressionAlgorithm::None,
        false,
        &kdf,
        &dummy_km,
        &body_bytes,
        &[],
        &[],
    )
    .unwrap();
    seeds.push(raw_ksl1.clone());
    seeds.push(kdf.encode_dict().unwrap());

    // Deterministic xorshift64 mutations over all seeds (no panics allowed)
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for seed_idx in 0..240 {
        let base = &seeds[seed_idx % seeds.len()];
        let mut mutated = base.clone();
        if !mutated.is_empty() {
            let flips = ((next_u64() % 4) + 1) as usize;
            for _ in 0..flips {
                let pos = (next_u64() as usize) % mutated.len();
                let mask = (next_u64() & 0xff) as u8 | 1;
                mutated[pos] ^= mask;
            }
            if seed_idx % 5 == 0 && mutated.len() > 4 {
                let new_len = (next_u64() as usize) % mutated.len();
                mutated.truncate(new_len);
            } else if seed_idx % 7 == 0 {
                mutated.push((next_u64() & 0xff) as u8);
            }
        }

        let _ = inspect_header_bytes(&mutated);
        let _ = LocalKdfParams::decode_dict(&mutated);
        let _ = parse_key_file_bytes(&mutated);
        let _ = decode_ksl1_bytes(&mutated, LocalVaultAuth::TransformedKey(&dummy_km));
        let _ = read_verified_working_body_only(
            mutated.as_slice(),
            LocalVaultAuth::TransformedKey(&dummy_km),
        );
        let _ = decode_ksj1_bytes(
            &mutated,
            LocalVaultAuth::TransformedKey(&dummy_km),
            &vid_bytes,
        );
        let _ = LocalVaultDocument::from_json_bytes(&mutated, Some(&info.vault_id));
        let _ = LocalJournalDocument::from_json_bytes(&mutated, Some(&info.vault_id));
    }

    // Confirm trailing byte after Size=0 terminator in raw_ksl1 is always rejected
    let mut with_trailing = raw_ksl1;
    with_trailing.push(0x00);
    assert_eq!(
        decode_ksl1_bytes(&with_trailing, LocalVaultAuth::TransformedKey(&dummy_km))
            .err()
            .and_then(|e| extract_local_vault_error_code(&e)),
        Some(LocalVaultErrorCode::InvalidCredentialsOrCorrupted)
    );
}

#[tokio::test]
async fn e2e_local_snapshots_scheduled_metadata_keep_count_and_path_traversal_guard() {
    use keysmith_core::domain::AppSettingsPatch;
    use keysmith_core::local_vault::io::snapshot_dir;

    let sync_root = TempDir::new("local-snapshots-e2e");
    let target_file = sync_root.path.join("snaps.keysmith");

    let dev = DeviceNode::new("snaps", sync_root.path.as_path(), false);
    let state = dev
        .core
        .local_vault_create(fast_create_input(
            &target_file,
            "Snapshot Vault",
            "SnapPass#2026",
        ))
        .await
        .unwrap();
    let vault_id_hex = state.local.as_ref().unwrap().vault_id.clone();

    // Empty vault should NOT create a scheduled snapshot
    dev.core.maybe_create_scheduled_snapshot();
    assert!(dev.core.snapshot_list().unwrap().is_empty());

    // Create one real item
    dev.core
        .item_create(ItemDraft {
            id: None,
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            title: "SSH Root".to_string(),
            favorite: false,
            category: ItemCategory::Login,
            subtitle: None,
            icon: None,
            tags: vec![],
            urls: vec![],
            sections: vec![],
            passkeys: vec![],
            notes: String::new(),
            password_history: vec![],
            watchtower: WatchtowerFlags::default(),
            archived: false,
            reprompt: false,
            ..Default::default()
        })
        .await
        .unwrap();

    // Interval 0 disables scheduled snapshot
    dev.core
        .app_settings_update(AppSettingsPatch {
            language: None,
            theme: None,
            custom_shortcuts: None,
            last_server_url: None,
            masked_email: None,
            custom_equivalent_domains: None,
            disabled_autofill_domains: None,
            auto_copy_totp_on_fill: None,
            ssh_agent_enabled: None,
            ssh_approval_policy: None,
            snapshot_interval_days: Some(0),
            snapshot_keep_count: Some(5),
            macos_login_keychain_fallback: None,
            debug_logging: None,
            sync_mode: None,
        })
        .unwrap();
    dev.core.maybe_create_scheduled_snapshot();
    assert!(dev.core.snapshot_list().unwrap().is_empty());

    // Re-enable interval = 1 day -> creates first scheduled snapshot automatically
    dev.core
        .app_settings_update(AppSettingsPatch {
            language: None,
            theme: None,
            custom_shortcuts: None,
            last_server_url: None,
            masked_email: None,
            custom_equivalent_domains: None,
            disabled_autofill_domains: None,
            auto_copy_totp_on_fill: None,
            ssh_agent_enabled: None,
            ssh_approval_policy: None,
            snapshot_interval_days: Some(1),
            snapshot_keep_count: Some(5),
            macos_login_keychain_fallback: None,
            debug_logging: None,
            sync_mode: None,
        })
        .unwrap();
    dev.core.maybe_create_scheduled_snapshot();
    let snaps = dev.core.snapshot_list().unwrap();
    assert_eq!(snaps.len(), 1);
    assert!(
        chrono::DateTime::parse_from_rfc3339(&snaps[0].created_at).is_ok(),
        "created_at must be valid RFC3339, got {:?}",
        snaps[0].created_at
    );
    assert_eq!(snaps[0].item_count, 1);
    assert_eq!(snaps[0].vault_count, 1);

    // Calling again immediately does NOT create a duplicate
    dev.core.maybe_create_scheduled_snapshot();
    assert_eq!(dev.core.snapshot_list().unwrap().len(), 1);

    // Creating 5 more snapshots honors keep_count = 5 (capped at 5, not 3)
    for _ in 0..5 {
        dev.core.snapshot_create().unwrap();
    }
    assert_eq!(dev.core.snapshot_list().unwrap().len(), 5);

    // Path traversal IDs must be rejected by both restore and delete
    let outside_secret = sync_root.path.join("outside-keep.keysmith");
    fs::write(&outside_secret, b"do-not-delete").unwrap();
    let sdir = snapshot_dir(&dev.app_data_dir, &vault_id_hex).unwrap();
    assert!(sdir.exists());

    for bad_id in [
        "../outside-keep.keysmith",
        "../../outside-keep.keysmith",
        "/etc/passwd",
        "sub/dir.keysmith",
        "..",
        "",
        ".hidden.keysmith",
        "not-keysmith.txt",
    ] {
        assert!(
            matches!(dev.core.snapshot_restore(bad_id).await, Err(CoreError::Validation(_))),
            "restore should reject bad snapshot id: {bad_id:?}"
        );
        assert!(
            matches!(dev.core.snapshot_delete(bad_id), Err(CoreError::Validation(_))),
            "delete should reject bad snapshot id: {bad_id:?}"
        );
    }
    assert!(outside_secret.exists(), "outside file must never be touched");
}

#[tokio::test]
async fn local_vault_pin_unlock_keyfile_restart_lockout_and_credential_reset() {
    let sync_root = TempDir::new("local-pin-sync");
    let target_file = sync_root.path.join("LocalPinVault.keysmith");
    let key_file = sync_root.path.join("LocalPinVault.key.xml");
    let dev = DeviceNode::new("local-pin-dev", sync_root.path.as_path(), false);

    let created = dev
        .core
        .local_vault_create(LocalVaultCreateInput {
            target_path: target_file.to_string_lossy().to_string(),
            name: "Local PIN Vault".to_string(),
            master_password: "LocalPinMaster#2026".to_string(),
            key_file_path: None,
            generate_key_file_path: Some(key_file.to_string_lossy().to_string()),
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(created.status, AuthStatus::Unlocked);
    assert!(created.local.as_ref().unwrap().requires_key_file);

    // Enable ephemeral PIN for key-file-protected local vault
    let pin_on = dev.core.session_enable_pin("4321", true).await.unwrap();
    assert!(pin_on.pin_enabled);
    assert!(pin_on.pin_unlock_available);

    dev.core.session_lock("manual").unwrap();
    let unlocked_pin = dev.core.session_unlock_pin("4321").await.unwrap();
    assert_eq!(unlocked_pin.status, AuthStatus::Unlocked);

    // Simulated restart sharing the same app_data_dir SQLite DB
    let restarted_storage = Storage::open(&dev.app_data_dir.join("keysmith.db")).unwrap();
    let restarted_core = AppCore::with_storage(
        restarted_storage,
        Arc::clone(&dev.biometric) as Arc<dyn BiometricKeyStore>,
        Arc::new(NoopClipboardManager),
    )
    .unwrap();
    restarted_core.set_local_app_data_dir(dev.app_data_dir.clone());
    restarted_core.set_local_file_coordinator(Arc::clone(&dev.coordinator) as Arc<dyn LocalFileCoordinator>);
    let st_restarted = restarted_core.session_get_state();
    assert_eq!(st_restarted.status, AuthStatus::Locked);
    assert!(st_restarted.pin_enabled);
    assert!(!st_restarted.pin_unlock_available);
    assert!(restarted_core.session_unlock_pin("4321").await.is_err());

    // Open with master password + keyfile rehydrates the ephemeral PIN
    let st_opened = restarted_core
        .local_vault_open(LocalVaultOpenInput {
            target_path: target_file.to_string_lossy().to_string(),
            master_password: "LocalPinMaster#2026".to_string(),
            key_file_path: Some(key_file.to_string_lossy().to_string()),
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    assert!(st_opened.pin_enabled);
    assert!(st_opened.pin_unlock_available);

    restarted_core.session_lock("idle").unwrap();
    assert_eq!(
        restarted_core.session_unlock_pin("4321").await.unwrap().status,
        AuthStatus::Unlocked
    );

    // Changing local credentials rotates Km and clears existing PIN record
    let rotated = restarted_core
        .local_vault_change_credentials(LocalVaultChangeCredentialsInput {
            old_master_password: "LocalPinMaster#2026".to_string(),
            old_key_file_path: Some(key_file.to_string_lossy().to_string()),
            new_master_password: "LocalPinMasterNew#2026".to_string(),
            new_key_file_path: None,
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();
    assert!(!rotated.pin_enabled);
    assert!(!rotated.pin_unlock_available);

    // Re-enable persistent PIN and verify 5-attempt lockout on local vault
    restarted_core.session_enable_pin("7788", false).await.unwrap();
    restarted_core.session_lock("manual").unwrap();
    for _ in 0..4 {
        assert!(restarted_core.session_unlock_pin("1111").await.is_err());
        assert!(restarted_core.session_get_state().pin_enabled);
    }
    assert!(restarted_core.session_unlock_pin("1111").await.is_err());
    assert!(!restarted_core.session_get_state().pin_enabled);
    assert_eq!(
        restarted_core
            .session_unlock_password("LocalPinMasterNew#2026")
            .await
            .unwrap()
            .status,
        AuthStatus::Unlocked
    );
}

#[tokio::test]
async fn e2e_local_vault_export_to_keysmith_file_preserves_subvaults_attachments_and_opens_cleanly() {
    let sync_root = TempDir::new("local-export-ks-src");
    let target_file = sync_root.path.join("SourceVault.keysmith");
    let dev_a = DeviceNode::new("local-export-a", sync_root.path.as_path(), false);

    dev_a
        .core
        .local_vault_create(LocalVaultCreateInput {
            target_path: target_file.to_string_lossy().to_string(),
            name: "Source Engineering Vault".to_string(),
            master_password: "SrcMaster#2026".to_string(),
            key_file_path: None,
            generate_key_file_path: None,
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();

    let sub_vault = dev_a
        .core
        .vault_create("Infra", Some("#0D9488"), None)
        .await
        .unwrap();
    let created_item = dev_a
        .core
        .item_create(ItemDraft {
            id: None,
            vault_id: sub_vault.id.clone(),
            title: "Bastion Recovery".to_string(),
            favorite: true,
            category: ItemCategory::Login,
            subtitle: None,
            icon: None,
            tags: vec!["ops".to_string()],
            urls: vec![],
            sections: vec![ItemSection {
                id: "sec-main".to_string(),
                title: String::new(),
                fields: vec![ItemField {
                    id: "f-rec".to_string(),
                    label: "恢复代码".to_string(),
                    field_type: FieldType::Multiline,
                    value: "LINE-1\nLINE-2".to_string(),
                    sensitive: true,
                    copyable: true,
                    purpose: Some(FieldPurpose::RecoveryCodes),
                    linked_id: None,
                }],
            }],
            passkeys: vec![],
            notes: "SSH bastion notes".to_string(),
            password_history: vec![],
            watchtower: WatchtowerFlags::default(),
            archived: false,
            reprompt: false,
            ..Default::default()
        })
        .await
        .unwrap();
    let att_payload = b"bastion-cert-pem-payload";
    dev_a
        .core
        .attachment_upload(&created_item.id, "bastion.pem", &B64.encode(att_payload))
        .await
        .unwrap();

    let exported = dev_a
        .core
        .vault_export_with_options(
            "keysmith",
            "SrcMaster#2026",
            Some("ExportedLocal#2026"),
            Default::default(),
        )
        .await
        .unwrap();
    assert!(exported.file_name.ends_with(".keysmith"));
    let exported_bytes = B64.decode(&exported.content).unwrap();

    let import_root = TempDir::new("local-export-ks-dst");
    let exported_path = import_root.path.join(&exported.file_name);
    fs::write(&exported_path, &exported_bytes).unwrap();

    let dev_b = DeviceNode::new("local-export-b", import_root.path.as_path(), false);
    let opened = dev_b
        .core
        .local_vault_open(LocalVaultOpenInput {
            target_path: exported_path.to_string_lossy().to_string(),
            master_password: "ExportedLocal#2026".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        })
        .await
        .unwrap();
    assert_eq!(opened.status, AuthStatus::Unlocked);
    assert_eq!(
        opened.local.as_ref().unwrap().display_name,
        "Source Engineering Vault"
    );

    let vaults_b = dev_b.core.vault_list().unwrap();
    assert!(vaults_b.iter().any(|v| v.name == "Infra"));

    let item_b = dev_b.core.item_get(&created_item.id).unwrap().unwrap();
    assert_eq!(item_b.title, "Bastion Recovery");
    assert_eq!(item_b.payload.attachments.len(), 1);
    let dl = dev_b
        .core
        .attachment_download(&item_b.id, &item_b.payload.attachments[0].id)
        .await
        .unwrap();
    assert_eq!(B64.decode(&dl.data_base64).unwrap(), att_payload);
}
