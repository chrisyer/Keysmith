use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::UserSymmetricKey;
use crate::domain::{
    AccountMode, ItemAttachment, ItemDetail, LocalSessionInfo, OrganizationInfo, SendItem,
    SyncStatus, Vault, DEFAULT_QUICK_ACCESS_SHORTCUT,
};
use crate::error::CoreError;
use crate::local_vault::crypto::LocalTransformedKey;
use crate::local_vault::format::{OuterHeader, UnknownAttachmentRecord};
use crate::local_vault::io::LocalFileCoordinator;
use crate::local_vault::schema::{LocalAttachmentRecord, LocalVaultDocument};
use crate::protocol::{CipherDto, SendDto};
use crate::storage::StoredAccount;

use super::working_set::WorkingSet;

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Write-path operation kind for `VaultBackend::put_item`.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItemOp {
    Create,
    Update,
    Trash,
    Restore,
}

/// Write-path persistence abstraction shared by Cloud and Local vault backends.
#[allow(dead_code)]
pub(crate) trait VaultBackend: Send + Sync {
    fn put_item<'a>(
        &'a self,
        item: &'a ItemDetail,
        op: ItemOp,
    ) -> BoxFuture<'a, Result<ItemDetail, CoreError>>;

    fn remove_item<'a>(&'a self, id: &'a str, hard: bool) -> BoxFuture<'a, Result<(), CoreError>>;

    fn put_vault<'a>(&'a self, vault: &'a Vault) -> BoxFuture<'a, Result<Vault, CoreError>>;

    fn remove_vault<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), CoreError>>;

    fn put_attachment<'a>(
        &'a self,
        item_id: &'a str,
        name: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<ItemAttachment, CoreError>>;

    fn read_attachment<'a>(
        &'a self,
        item_id: &'a str,
        attachment_id: &'a str,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, CoreError>>;

    fn flush<'a>(&'a self) -> BoxFuture<'a, Result<(), CoreError>>;
}

/// Cloud-only unlocked state (Vaultwarden tokens, cipher envelopes, org keys, Sends).
pub(crate) struct CloudState {
    pub usk: UserSymmetricKey,
    pub access_token: Option<Zeroizing<String>>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub org_keys: HashMap<String, UserSymmetricKey>,
    pub ciphers: HashMap<String, CipherDto>,
    pub organizations: Vec<OrganizationInfo>,
    pub sends: HashMap<String, SendItem>,
    pub send_dtos: HashMap<String, SendDto>,
    pub send_seeds: HashMap<String, Zeroizing<[u8; 16]>>,
}

impl Drop for CloudState {
    fn drop(&mut self) {
        self.access_token.take();
        self.refresh_token.take();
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
        self.ciphers.clear();
        self.org_keys.clear();
        self.organizations.clear();
        self.sends.clear();
        self.send_dtos.clear();
        self.send_seeds.clear();
    }
}

/// Machine-local desktop/shell preferences cached for local vault sessions.
#[derive(Debug, Clone)]
pub(crate) struct LocalSessionPrefs {
    pub biometric_enabled: bool,
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u64,
    pub close_to_tray: bool,
    pub lock_on_sleep: bool,
    pub screen_capture_protected: bool,
    pub vibrancy_enabled: bool,
    pub favicon_enabled: bool,
    pub quick_access_shortcut: String,
    pub biometric_max_days: u32,
    pub launch_at_login: bool,
    pub travel_mode: bool,
    pub trash_auto_purge_days: u32,
    pub ssh_biometric_confirm: bool,
    pub kdf_label: String,
}

impl Default for LocalSessionPrefs {
    fn default() -> Self {
        Self {
            biometric_enabled: false,
            auto_lock_minutes: 15,
            clipboard_clear_seconds: 30,
            close_to_tray: true,
            lock_on_sleep: true,
            screen_capture_protected: false,
            vibrancy_enabled: true,
            favicon_enabled: false, // §2.5: Disabled by default in local mode
            quick_access_shortcut: DEFAULT_QUICK_ACCESS_SHORTCUT.to_string(),
            biometric_max_days: 7,
            launch_at_login: false,
            travel_mode: false,
            trash_auto_purge_days: 30,
            ssh_biometric_confirm: false,
            kdf_label: "Argon2id".to_string(),
        }
    }
}

/// Unlocked in-memory state for a `keysmith.local.v1` / `KSL1` local vault.
pub(crate) struct LocalState {
    pub info: LocalSessionInfo,
    pub vault_id_bytes: [u8; 16],
    pub km: LocalTransformedKey,
    pub outer_header: OuterHeader,
    pub document: LocalVaultDocument,
    pub attachments: Vec<LocalAttachmentRecord>,
    pub unknown_attachments: Vec<UnknownAttachmentRecord>,
    pub target_path: PathBuf,
    pub last_target_sha256: Option<String>,
    pub pending_push: bool,
    pub pending_conflict_copies: Vec<PathBuf>,
    pub needs_password: bool,
    pub device_label: String,
}

fn zeroize_item(item: &mut ItemDetail) {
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

impl Drop for LocalState {
    fn drop(&mut self) {
        for item in &mut self.document.items {
            zeroize_item(item);
        }
        self.document.items.clear();
        for entry in &mut self.document.item_history {
            zeroize_item(&mut entry.item);
        }
        self.document.item_history.clear();
        for gen in &mut self.document.generator_history {
            gen.value.zeroize();
        }
        self.document.generator_history.clear();
        for att in &mut self.attachments {
            att.data.zeroize();
        }
        self.attachments.clear();
    }
}

pub(crate) enum BackendState {
    Cloud(CloudState),
    Local(LocalState),
}

impl BackendState {
    pub fn cloud(&self) -> Result<&CloudState, CoreError> {
        match self {
            Self::Cloud(c) => Ok(c),
            Self::Local(_) => Err(CoreError::InvalidState(
                "本地库不支持该操作".to_string(),
            )),
        }
    }

    pub fn cloud_mut(&mut self) -> Result<&mut CloudState, CoreError> {
        match self {
            Self::Cloud(c) => Ok(c),
            Self::Local(_) => Err(CoreError::InvalidState(
                "本地库不支持该操作".to_string(),
            )),
        }
    }

    pub fn local(&self) -> Result<&LocalState, CoreError> {
        match self {
            Self::Local(l) => Ok(l),
            Self::Cloud(_) => Err(CoreError::InvalidState(
                "当前不是本地库会话".to_string(),
            )),
        }
    }

    pub fn local_mut(&mut self) -> Result<&mut LocalState, CoreError> {
        match self {
            Self::Local(l) => Ok(l),
            Self::Cloud(_) => Err(CoreError::InvalidState(
                "当前不是本地库会话".to_string(),
            )),
        }
    }
}

pub(crate) struct UnlockedMemory {
    pub working: WorkingSet,
    pub backend: BackendState,
}

pub(crate) struct CoreState {
    pub mode: AccountMode,
    pub account: Option<StoredAccount>,
    pub local_info: Option<LocalSessionInfo>,
    pub local_prefs: LocalSessionPrefs,
    pub local_app_data_dir: PathBuf,
    pub local_coordinator: Arc<dyn LocalFileCoordinator>,
    pub unlocked: Option<UnlockedMemory>,
    pub sync_status: SyncStatus,
    pub last_activity: Instant,
    pub last_server_revision: Option<String>,
}

impl CoreState {
    pub fn require_cloud(&self) -> Result<(), CoreError> {
        if self.mode == AccountMode::Local {
            return Err(CoreError::InvalidState(
                "本地库不支持该操作".to_string(),
            ));
        }
        Ok(())
    }
}
