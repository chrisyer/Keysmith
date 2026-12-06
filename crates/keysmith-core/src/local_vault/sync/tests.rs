use super::*;
use crate::domain::{
    FieldPurpose, FieldType, ItemCategory, ItemDetail, ItemField, ItemPayload, ItemSection,
    LocalSyncState, LocalVaultCreateInput, LocalVaultOpenInput, WatchtowerFlags,
    DEFAULT_PERSONAL_VAULT_ID, ITEM_SCHEMA_V1,
};
use crate::local_vault::crypto::{
    generate_keepass_xml_v2_key_file, LocalKdfParams, DEFAULT_KDF_ITERATIONS,
    DEFAULT_KDF_MEMORY_MIB, DEFAULT_KDF_PARALLELISM,
};
use crate::local_vault::format::{encode_ksj1, CompressionAlgorithm, FORMAT_MINOR_V1_0};
use crate::local_vault::io::{
    atomic_write_bytes, list_local_snapshots, write_journal_entry, LocalFileCoordinator,
    StdFileCoordinator,
};
use crate::local_vault::schema::{
    ItemHistoryReason, LocalJournalDocument, LocalJournalOp,
};
use crate::storage::Storage;
use crate::traits::{BiometricKeyStore, NoopBiometricKeyStore};
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "keysmith-sync-test-{prefix}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct MemoryBiometricStore {
    available: bool,
    keys: Mutex<HashMap<String, Vec<u8>>>,
}
impl MemoryBiometricStore {
    fn new() -> Self {
        Self {
            available: true,
            keys: Mutex::new(HashMap::new()),
        }
    }
    fn get_raw(&self, key: &str) -> Option<Vec<u8>> {
        self.keys.lock().unwrap().get(key).cloned()
    }
}
impl BiometricKeyStore for MemoryBiometricStore {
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

fn make_item(id: &str, title: &str, pw: &str, updated_at: &str) -> ItemDetail {
    ItemDetail {
        id: id.to_string(),
        vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
        title: title.to_string(),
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
                id: "sec-1".to_string(),
                title: "Credentials".to_string(),
                fields: vec![ItemField {
                    id: "f-pw".to_string(),
                    label: "Password".to_string(),
                    field_type: FieldType::Password,
                    value: pw.to_string(),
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
            updated_at: updated_at.to_string(),
            extra: serde_json::Map::new(),
        },
    }
}

fn fast_create_input(target_path: &Path, name: &str, pw: &str) -> LocalVaultCreateInput {
    LocalVaultCreateInput {
        target_path: target_path.to_string_lossy().to_string(),
        name: name.to_string(),
        master_password: pw.to_string(),
        key_file_path: None,
        generate_key_file_path: None,
        kdf_iterations: Some(1),
        kdf_memory_mib: Some(16),
        kdf_parallelism: Some(1),
    }
}

#[test]
fn create_open_and_handleless_file_operations() {
    let dir = TempDirGuard::new("create-open");
    let app_dir = dir.path().join("app");
    let target = dir.path().join("sync").join("my.keysmith");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();

    let storage = Storage::open_in_memory().unwrap();
    let coord = StdFileCoordinator;
    let bio = NoopBiometricKeyStore;
    let ctx = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &coord,
        biometric: &bio,
        device_label: "TestMac",
    };

    let bundle =
        create_local_vault(&ctx, &fast_create_input(&target, "My Vault", "café-pass")).unwrap();
    assert_eq!(bundle.sync_state, LocalSyncState::Synced);
    assert!(target.exists());
    assert!(working_path(&app_dir, &bundle.vault_id_hex).unwrap().exists());
    assert!(base_path(&app_dir, &bundle.vault_id_hex).unwrap().exists());

    // Handle-less check: target can be renamed/moved externally right after create/open
    let moved_target = dir.path().join("sync").join("renamed.keysmith");
    std::fs::rename(&target, &moved_target).unwrap();
    std::fs::rename(&moved_target, &target).unwrap();

    // NFD password variant opens NFC-created vault
    let opened = open_local_vault(
        &ctx,
        &LocalVaultOpenInput {
            target_path: target.to_string_lossy().to_string(),
            master_password: "cafe\u{0301}-pass".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        },
    )
    .unwrap();
    assert_eq!(opened.vault_id_hex, bundle.vault_id_hex);
    assert_eq!(opened.document.name, "My Vault");
}

#[test]
fn inspect_header_detects_kdbx_and_open_rejects_kdf_limits_before_argon2() {
    let dir = TempDirGuard::new("kdbx-kdf");
    let app_dir = dir.path().join("app");
    let kdbx_path = dir.path().join("legacy.kdbx");
    std::fs::write(&kdbx_path, b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5rest").unwrap();

    let coord = StdFileCoordinator;
    let err = inspect_local_vault_header(&kdbx_path, &coord).unwrap_err();
    assert_eq!(
        super::super::crypto::extract_local_vault_error_code(&err),
        Some(LocalVaultErrorCode::KdbxDetected)
    );

    let storage = Storage::open_in_memory().unwrap();
    let bio = NoopBiometricKeyStore;
    let ctx = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &coord,
        biometric: &bio,
        device_label: "TestMac",
    };
    let err_open = open_local_vault(
        &ctx,
        &LocalVaultOpenInput {
            target_path: kdbx_path.to_string_lossy().to_string(),
            master_password: "pw".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        },
    )
    .unwrap_err();
    assert_eq!(
        super::super::crypto::extract_local_vault_error_code(&err_open),
        Some(LocalVaultErrorCode::KdbxDetected)
    );

    // Craft container with M = 4096 MiB (exceeds MAX_KDF_MEMORY_MIB=1024) in outer header
    let target = dir.path().join("overlimit.keysmith");
    let mut bundle =
        create_local_vault(&ctx, &fast_create_input(&target, "Over", "pw")).unwrap();
    bundle.outer_header.kdf_params.memory_mib = 4096;
    let mut bad_kdf_params = bundle.outer_header.kdf_params.clone();
    // Manually build container bytes with excessive KDF params by encoding valid then patching outer KDF TLV
    let valid_bytes = std::fs::read(&target).unwrap();
    let patched_bytes = patch_outer_kdf_memory(&valid_bytes, 4096);
    let bad_path = dir.path().join("bad_kdf.keysmith");
    std::fs::write(&bad_path, &patched_bytes).unwrap();
    bad_kdf_params.memory_mib = 4096;

    let info = inspect_local_vault_header(&bad_path, &coord).unwrap();
    assert!(!info.kdf_params.within_limits);
    assert_eq!(info.kdf_params.memory_mib, 4096);

    let start = std::time::Instant::now();
    let open_res = open_local_vault(
        &ctx,
        &LocalVaultOpenInput {
            target_path: bad_path.to_string_lossy().to_string(),
            master_password: "pw".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        },
    );
    assert!(start.elapsed().as_secs() < 2);
    assert_eq!(
        super::super::crypto::extract_local_vault_error_code(&open_res.unwrap_err()),
        Some(LocalVaultErrorCode::KdfLimitsExceeded)
    );
}

fn patch_outer_kdf_memory(raw: &[u8], new_mem_mib: u32) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    // Find KdfParams tag 0x05 and replace its "M" uint32 value, then recompute HeaderSHA256
    let mut out = raw.to_vec();
    let mut pos = 12usize;
    let header_end;
    loop {
        let tag = out[pos];
        let len = u32::from_le_bytes(out[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if tag == 0x00 {
            header_end = pos + 5;
            break;
        }
        if tag == 0x05 {
            let dict = &mut out[pos + 5..pos + 5 + len];
            // Find key "M" (uint32le nameLen=1, "M", uint32le valLen=4)
            let mut dpos = 2; // dictVersion
            while dpos < dict.len() && dict[dpos] != 0x00 {
                let vtype = dict[dpos];
                dpos += 1;
                let nlen =
                    u32::from_le_bytes(dict[dpos..dpos + 4].try_into().unwrap()) as usize;
                dpos += 4;
                let name = &dict[dpos..dpos + nlen];
                dpos += nlen;
                let vlen =
                    u32::from_le_bytes(dict[dpos..dpos + 4].try_into().unwrap()) as usize;
                dpos += 4;
                if vtype == 0x04 && name == b"M" && vlen == 4 {
                    dict[dpos..dpos + 4].copy_from_slice(&new_mem_mib.to_le_bytes());
                    break;
                }
                dpos += vlen;
            }
        }
        pos += 5 + len;
    }
    let sha: [u8; 32] = Sha256::digest(&out[..header_end]).into();
    out[header_end..header_end + 32].copy_from_slice(&sha);
    out
}

#[test]
fn sync_passthrough_target_unavailable_and_three_way_merge() {
    let dir = TempDirGuard::new("sync-3way");
    let app_a = dir.path().join("app-a");
    let app_b = dir.path().join("app-b");
    let sync_dir = dir.path().join("cloud-sync");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let target = sync_dir.join("shared.keysmith");

    let storage_a = Storage::open_in_memory().unwrap();
    let storage_b = Storage::open_in_memory().unwrap();
    let coord = StdFileCoordinator;
    let bio = NoopBiometricKeyStore;
    let ctx_a = LocalSyncContext {
        app_data_dir: &app_a,
        storage: &storage_a,
        coordinator: &coord,
        biometric: &bio,
        device_label: "Device-A",
    };
    let ctx_b = LocalSyncContext {
        app_data_dir: &app_b,
        storage: &storage_b,
        coordinator: &coord,
        biometric: &bio,
        device_label: "Device-B",
    };

    // Device A creates vault
    let mut b_a =
        create_local_vault(&ctx_a, &fast_create_input(&target, "Team", "pw-123")).unwrap();

    // Device B opens vault
    let mut b_b = open_local_vault(
        &ctx_b,
        &LocalVaultOpenInput {
            target_path: target.to_string_lossy().to_string(),
            master_password: "pw-123".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        },
    )
    .unwrap();

    // Device A adds item 1 and pushes via pass-through optimization (working == target == base)
    b_a.document.items.push(make_item(
        "item-1",
        "GitHub",
        "pass-a",
        "2026-11-29T10:00:00.000Z",
    ));
    b_a.document.revision += 1;
    let w_bytes_a = persist_working_copy(
        &ctx_a,
        b_a.vault_id,
        &b_a.vault_id_hex,
        &b_a.outer_header,
        &b_a.km,
        &b_a.document,
        &b_a.attachments,
        &b_a.unknown_attachments,
    )
    .unwrap();
    let res_a = sync_local_vault_now(
        &ctx_a,
        b_a.vault_id,
        &b_a.vault_id_hex,
        &b_a.outer_header,
        &b_a.km,
        &b_a.document,
        &b_a.attachments,
        &b_a.unknown_attachments,
        &target,
        b_a.last_target_sha256.as_deref(),
        true,
        false,
        None,
    )
    .unwrap();
    assert!(!res_a.pending_push);
    assert_eq!(res_a.sync_result.sync_state, LocalSyncState::Synced);
    assert_eq!(
        sha256_bytes(&std::fs::read(&target).unwrap()),
        sha256_bytes(&w_bytes_a)
    );
    assert_eq!(
        sha256_bytes(&std::fs::read(base_path(&app_a, &b_a.vault_id_hex).unwrap()).unwrap()),
        sha256_bytes(&w_bytes_a)
    );

    // Device B adds item 2 while target was temporarily unavailable
    let hidden_target = sync_dir.join("shared.keysmith.tmp_away");
    std::fs::rename(&target, &hidden_target).unwrap();

    b_b.document.items.push(make_item(
        "item-2",
        "GitLab",
        "pass-b",
        "2026-11-29T10:05:00.000Z",
    ));
    b_b.document.revision += 1;
    persist_working_copy(
        &ctx_b,
        b_b.vault_id,
        &b_b.vault_id_hex,
        &b_b.outer_header,
        &b_b.km,
        &b_b.document,
        &b_b.attachments,
        &b_b.unknown_attachments,
    )
    .unwrap();
    let offline_res = sync_local_vault_now(
        &ctx_b,
        b_b.vault_id,
        &b_b.vault_id_hex,
        &b_b.outer_header,
        &b_b.km,
        &b_b.document,
        &b_b.attachments,
        &b_b.unknown_attachments,
        &target,
        b_b.last_target_sha256.as_deref(),
        true,
        false,
        None,
    )
    .unwrap();
    assert!(offline_res.pending_push);
    assert_eq!(
        offline_res.sync_result.sync_state,
        LocalSyncState::TargetUnavailable
    );

    // Target comes back online; Device B syncs -> 3-way merge combines item-1 and item-2
    std::fs::rename(&hidden_target, &target).unwrap();
    let merge_res = sync_local_vault_now(
        &ctx_b,
        b_b.vault_id,
        &b_b.vault_id_hex,
        &b_b.outer_header,
        &b_b.km,
        &b_b.document,
        &b_b.attachments,
        &b_b.unknown_attachments,
        &target,
        b_b.last_target_sha256.as_deref(),
        true,
        false,
        None,
    )
    .unwrap();
    assert!(merge_res.sync_result.merged);
    assert!(!merge_res.pending_push);
    assert_eq!(merge_res.sync_result.sync_state, LocalSyncState::Synced);
    let merged_doc = merge_res.document.unwrap();
    assert_eq!(merged_doc.items.len(), 2);
    assert!(!list_local_snapshots(&app_b, &b_b.vault_id_hex)
        .unwrap()
        .is_empty());
}

/// Coordinator wrapper that injects a concurrent target write right before `write_atomic_coordinated`
/// up to `inject_count` times to test §3.4 hash-race detection and 3x retry bound.
struct RaceInjectingCoordinator {
    inner: StdFileCoordinator,
    target_path: PathBuf,
    injected_bytes: Mutex<Vec<Vec<u8>>>,
}
impl LocalFileCoordinator for RaceInjectingCoordinator {
    fn read_coordinated(&self, path: &Path) -> Result<Vec<u8>, CoreError> {
        self.inner.read_coordinated(path)
    }
    fn write_atomic_coordinated(&self, path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
        if path == self.target_path {
            let mut queue = self.injected_bytes.lock().unwrap();
            if !queue.is_empty() {
                let next_remote = queue.remove(0);
                // Simulate another device dropping a new target right before our rename
                self.inner
                    .write_atomic_coordinated(&self.target_path, &next_remote)?;
                // Keep our write failing hash check if caller didn't pre-check (wait:
                // our pre-check runs right BEFORE write_atomic_coordinated! Wait - to test
                // the window BETWEEN pre-check and write_atomic_coordinated, we inject right
                // BEFORE write_atomic_coordinated replaces the file OR fail post-read if race happened!)
                // Actually, let's simulate post-write replacement by letting write succeed and then
                // immediately overwriting target with next_remote so the post-write read-back sees next_remote!
                self.inner
                    .write_atomic_coordinated(&self.target_path, &next_remote)?;
                return Ok(());
            }
        }
        self.inner.write_atomic_coordinated(path, bytes)
    }
    fn move_to_trash(&self, path: &Path) -> Result<(), CoreError> {
        self.inner.move_to_trash(path)
    }
}

#[test]
fn sync_hash_race_retries_and_aborts_after_three_attempts() {
    let dir = TempDirGuard::new("hash-race");
    let app_dir = dir.path().join("app");
    let target = dir.path().join("race.keysmith");

    let storage = Storage::open_in_memory().unwrap();
    let std_coord = StdFileCoordinator;
    let bio = NoopBiometricKeyStore;
    let ctx_init = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &std_coord,
        biometric: &bio,
        device_label: "Local",
    };
    let mut bundle =
        create_local_vault(&ctx_init, &fast_create_input(&target, "Race", "pw")).unwrap();

    // Prepare a remote update bytes (version R1 and R2)
    let mut doc_r1 = bundle.document.clone();
    doc_r1.items.push(make_item(
        "r1",
        "Remote1",
        "r1",
        "2026-11-29T11:00:00.000Z",
    ));
    let r1_bytes = encode_local_vault_bytes(
        bundle.vault_id,
        &bundle.outer_header,
        &bundle.km,
        &doc_r1,
        &[],
        &[],
    )
    .unwrap();

    let mut doc_r2 = doc_r1.clone();
    doc_r2.items.push(make_item(
        "r2",
        "Remote2",
        "r2",
        "2026-11-29T11:01:00.000Z",
    ));
    let r2_bytes = encode_local_vault_bytes(
        bundle.vault_id,
        &bundle.outer_header,
        &bundle.km,
        &doc_r2,
        &[],
        &[],
    )
    .unwrap();

    // Initial target has r1_bytes (remote changed once)
    std_coord.write_atomic_coordinated(&target, &r1_bytes).unwrap();

    // Local edits item l1
    bundle.document.items.push(make_item(
        "l1",
        "Local1",
        "l1",
        "2026-11-29T11:02:00.000Z",
    ));
    persist_working_copy(
        &ctx_init,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &[],
        &[],
    )
    .unwrap();

    // Test 1: 1 race injected (r2 lands during write 1) -> retry 2 succeeds and preserves r1 + r2 + l1!
    let race_coord = RaceInjectingCoordinator {
        inner: StdFileCoordinator,
        target_path: target.clone(),
        injected_bytes: Mutex::new(vec![r2_bytes.clone()]),
    };
    let ctx_race = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &race_coord,
        biometric: &bio,
        device_label: "Local",
    };
    let res = sync_local_vault_now(
        &ctx_race,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &[],
        &[],
        &target,
        bundle.last_target_sha256.as_deref(),
        true,
        false,
        None,
    )
    .unwrap();
    let merged = res.document.unwrap();
    assert_eq!(merged.items.len(), 3);

    // Test 2: 4 consecutive races (> MAX_HASH_RACE_RETRIES=3) -> aborts safely without overwriting r2
    let race_coord_exhaust = RaceInjectingCoordinator {
        inner: StdFileCoordinator,
        target_path: target.clone(),
        injected_bytes: Mutex::new(vec![
            r2_bytes.clone(),
            r2_bytes.clone(),
            r2_bytes.clone(),
            r2_bytes.clone(),
        ]),
    };
    let ctx_exhaust = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &race_coord_exhaust,
        biometric: &bio,
        device_label: "Local",
    };
    let err = sync_local_vault_now(
        &ctx_exhaust,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &[],
        &[],
        &target,
        Some("stale-sha"),
        true,
        false,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Storage(_)));
    // Verify r2_bytes is untouched on target
    assert_eq!(
        sha256_bytes(&std::fs::read(&target).unwrap()),
        sha256_bytes(&r2_bytes)
    );
}

#[test]
fn remote_password_change_journals_first_needs_password_and_crash_safe_recovery() {
    let dir = TempDirGuard::new("remote-pw-journal");
    let app_dir = dir.path().join("app");
    let target = dir.path().join("vault.keysmith");

    let storage = Storage::open_in_memory().unwrap();
    let coord = StdFileCoordinator;
    let bio = MemoryBiometricStore::new();
    let ctx = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &coord,
        biometric: &bio,
        device_label: "iPhone",
    };

    let mut bundle =
        create_local_vault(&ctx, &fast_create_input(&target, "Vault", "old-pass")).unwrap();
    // Enable biometric with old Km
    let mut prof = storage
        .get_local_vault_profile(&bundle.vault_id_hex)
        .unwrap()
        .unwrap();
    prof.biometric_enabled = true;
    storage.upsert_local_vault_profile(&prof).unwrap();
    bio.save_unlock_key(&biometric_key_name(&bundle.vault_id_hex), bundle.km.as_bytes())
        .unwrap();

    // Simulate remote device editing an item AND changing master password to "new-pass"
    let new_kdf = LocalKdfParams::new_random(1, 16, 1).unwrap();
    let new_km = derive_local_transformed_key("new-pass", None, &new_kdf).unwrap();
    let mut remote_doc = bundle.document.clone();
    remote_doc.items.push(make_item(
        "remote-item",
        "RemoteItem",
        "rpw",
        "2026-11-29T12:00:00.000Z",
    ));
    let mut remote_header = bundle.outer_header.clone();
    remote_header.kdf_params = new_kdf;
    let remote_bytes = encode_local_vault_bytes(
        bundle.vault_id,
        &remote_header,
        &new_km,
        &remote_doc,
        &[],
        &[],
    )
    .unwrap();
    coord.write_atomic_coordinated(&target, &remote_bytes).unwrap();
    let remote_sha_before = sha256_bytes(&remote_bytes);

    // Meanwhile iOS AutoFill extension writes a KSJ1 journal encrypted with OLD Km
    let j_item = make_item(
        "journal-item",
        "JournalItem",
        "jpw",
        "2026-11-29T12:05:00.000Z",
    );
    let j_doc = LocalJournalDocument::new(
        bundle.vault_id_hex.clone(),
        "2026-11-29T12:05:00.000Z",
        "iPhone Extension",
        vec![LocalJournalOp::UpsertItem {
            item: j_item.clone(),
        }],
    );
    let ksj1_bytes = encode_ksj1(
        bundle.vault_id,
        FORMAT_MINOR_V1_0,
        CompressionAlgorithm::Gzip,
        false,
        &bundle.outer_header.kdf_params,
        &bundle.km,
        &j_doc.to_json_bytes().unwrap(),
    )
    .unwrap();
    let j_path = write_journal_entry(&app_dir, &bundle.vault_id_hex, 1764417900000, &ksj1_bytes)
        .unwrap();
    assert!(j_path.exists());

    // Also drop a corrupted journal file to verify corrupted journals are preserved with warning
    let bad_j_path =
        write_journal_entry(&app_dir, &bundle.vault_id_hex, 1764417901000, b"corrupt-ksj")
            .unwrap();

    // §3.7 Unlock with old Km via biometric:
    // Step 1 MUST apply valid KSJ1 journal to working.keysmith FIRST,
    // Step 2 MUST detect NeedsPassword on target WITHOUT overwriting target!
    let unlocked = unlock_local_vault_with_km(&ctx, &bundle.vault_id_hex, bundle.km.clone()).unwrap();
    assert!(unlocked.needs_password);
    assert_eq!(unlocked.sync_state, LocalSyncState::NeedsPassword);
    assert!(unlocked
        .document
        .items
        .iter()
        .any(|it| it.id == "journal-item"));
    assert!(!j_path.exists(), "applied journal should be deleted");
    assert!(bad_j_path.exists(), "corrupted journal must be preserved");
    assert!(!unlocked.journal_warnings.is_empty());
    // Target was NOT overwritten
    assert_eq!(
        sha256_bytes(&std::fs::read(&target).unwrap()),
        remote_sha_before
    );

    // Now user enters the new remote password -> merges journal-item + remote-item,
    // writes target -> working -> base, and updates biometric keychain to new_km!
    let resolved = sync_local_vault_now(
        &ctx,
        unlocked.vault_id,
        &unlocked.vault_id_hex,
        &unlocked.outer_header,
        &unlocked.km,
        &unlocked.document,
        &unlocked.attachments,
        &unlocked.unknown_attachments,
        &target,
        unlocked.last_target_sha256.as_deref(),
        unlocked.pending_push,
        true,
        Some(("new-pass", None)),
    )
    .unwrap();
    assert!(!resolved.needs_password);
    assert_eq!(resolved.sync_result.sync_state, LocalSyncState::Synced);
    let merged_doc = resolved.document.unwrap();
    assert!(merged_doc.items.iter().any(|it| it.id == "journal-item"));
    assert!(merged_doc.items.iter().any(|it| it.id == "remote-item"));

    // Verify biometric keychain now holds new_km (32 bytes) and opens target/working/base
    let cached_km_bytes = bio
        .get_raw(&biometric_key_name(&bundle.vault_id_hex))
        .unwrap();
    assert_eq!(cached_km_bytes.len(), 32);
    let cached_km = LocalTransformedKey::from_bytes(&cached_km_bytes).unwrap();
    let decoded_target = decode_ksl1_bytes(
        &std::fs::read(&target).unwrap(),
        LocalVaultAuth::TransformedKey(&cached_km),
    )
    .unwrap();
    assert_eq!(decoded_target.header.vault_id, bundle.vault_id);

    // Clean up unused mut warning
    bundle.document = merged_doc;
}

#[test]
fn conflict_copy_detection_two_way_merge_and_credential_change() {
    let dir = TempDirGuard::new("conflict-creds");
    let app_dir = dir.path().join("app");
    let sync_dir = dir.path().join("drive");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let target = sync_dir.join("vault.keysmith");

    let storage = Storage::open_in_memory().unwrap();
    let coord = StdFileCoordinator;
    let bio = MemoryBiometricStore::new();
    let ctx = LocalSyncContext {
        app_data_dir: &app_dir,
        storage: &storage,
        coordinator: &coord,
        biometric: &bio,
        device_label: "MacBook",
    };

    let mut bundle =
        create_local_vault(&ctx, &fast_create_input(&target, "Personal", "pw1")).unwrap();
    bio.save_unlock_key(&biometric_key_name(&bundle.vault_id_hex), bundle.km.as_bytes())
        .unwrap();

    // Create a Dropbox/OneDrive style conflict copy with same VaultId and concurrent edit on item-c
    bundle.document.items.push(make_item(
        "item-c",
        "Email",
        "local-pw",
        "2026-11-29T10:00:00.000Z",
    ));
    persist_working_copy(
        &ctx,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &[],
        &[],
    )
    .unwrap();
    let sync1 = sync_local_vault_now(
        &ctx,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &[],
        &[],
        &target,
        bundle.last_target_sha256.as_deref(),
        true,
        true,
        None,
    )
    .unwrap();
    bundle.last_target_sha256 = sync1.last_target_sha256;

    let mut copy_doc = bundle.document.clone();
    copy_doc.items[0] = make_item(
        "item-c",
        "Email",
        "conflict-pw",
        "2026-11-29T10:05:00.000Z",
    );
    copy_doc.items.push(make_item(
        "item-d",
        "Bank",
        "bank-pw",
        "2026-11-29T10:05:00.000Z",
    ));
    let copy_path = sync_dir.join("vault (Mac-2 conflicted copy).keysmith");
    let copy_bytes = encode_local_vault_bytes(
        bundle.vault_id,
        &bundle.outer_header,
        &bundle.km,
        &copy_doc,
        &[],
        &[],
    )
    .unwrap();
    coord.write_atomic_coordinated(&copy_path, &copy_bytes).unwrap();

    // sync_now detects the conflict copy
    let detect_res = sync_local_vault_now(
        &ctx,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &[],
        &[],
        &target,
        bundle.last_target_sha256.as_deref(),
        false,
        true,
        None,
    )
    .unwrap();
    assert_eq!(
        detect_res.sync_result.sync_state,
        LocalSyncState::ConflictCopiesFound
    );
    assert_eq!(detect_res.conflict_copies, vec![copy_path.clone()]);

    // Merge conflict copy -> moves copy to trash, records sync_conflict history, includes item-d
    let mut atts = Vec::new();
    let mut unknown = Vec::new();
    let (conflicts, trashed) = merge_conflict_copies(
        &ctx,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &mut bundle.document,
        &mut atts,
        &mut unknown,
        &[copy_path.clone()],
        None,
    )
    .unwrap();
    assert_eq!(conflicts, 1);
    assert_eq!(trashed, vec![copy_path.clone()]);
    assert!(!copy_path.exists());
    assert!(bundle.document.items.iter().any(|it| it.id == "item-d"));
    assert!(bundle
        .document
        .item_history
        .iter()
        .any(|h| h.item_id == "item-c" && h.reason == ItemHistoryReason::SyncConflict));

    // Push merged result
    let push_res = sync_local_vault_now(
        &ctx,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &atts,
        &unknown,
        &target,
        bundle.last_target_sha256.as_deref(),
        true,
        true,
        None,
    )
    .unwrap();
    assert_eq!(push_res.sync_result.sync_state, LocalSyncState::Synced);
    bundle.last_target_sha256 = push_res.last_target_sha256;

    // Change credentials with new password + new key file -> rotates salt and updates biometric Km
    let kf_path = dir.path().join("new.keyx");
    let (xml, _) = generate_keepass_xml_v2_key_file();
    atomic_write_bytes(&kf_path, xml.as_bytes()).unwrap();

    let (new_hdr, new_km, _new_sha) = change_local_vault_credentials(
        &ctx,
        bundle.vault_id,
        &bundle.vault_id_hex,
        &bundle.outer_header,
        &bundle.km,
        &bundle.document,
        &atts,
        &unknown,
        &target,
        bundle.last_target_sha256.as_deref(),
        true,
        &LocalVaultChangeCredentialsInput {
            old_master_password: "pw1".to_string(),
            old_key_file_path: None,
            new_master_password: "pw2".to_string(),
            new_key_file_path: Some(kf_path.to_string_lossy().to_string()),
            kdf_iterations: Some(DEFAULT_KDF_ITERATIONS.min(1)),
            kdf_memory_mib: Some(DEFAULT_KDF_MEMORY_MIB.min(16)),
            kdf_parallelism: Some(DEFAULT_KDF_PARALLELISM.min(1)),
        },
    )
    .unwrap();
    assert_ne!(new_hdr.kdf_params.salt, bundle.outer_header.kdf_params.salt);
    assert!(new_hdr.requires_key_file);
    assert_eq!(
        bio.get_raw(&biometric_key_name(&bundle.vault_id_hex)).unwrap(),
        new_km.as_bytes()
    );

    // Old password fails to open target
    assert!(open_local_vault(
        &ctx,
        &LocalVaultOpenInput {
            target_path: target.to_string_lossy().to_string(),
            master_password: "pw1".to_string(),
            key_file_path: None,
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        }
    )
    .is_err());

    // New password + keyfile opens target cleanly
    let reopened = open_local_vault(
        &ctx,
        &LocalVaultOpenInput {
            target_path: target.to_string_lossy().to_string(),
            master_password: "pw2".to_string(),
            key_file_path: Some(kf_path.to_string_lossy().to_string()),
            key_file_bytes_base64: None,
            target_bookmark_base64: None,
        },
    )
    .unwrap();
    assert_eq!(reopened.document.items.len(), 2);
}
