use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::UserSymmetricKey;
use crate::domain::{
    AccountMode, ItemAttachment, ItemDetail, LocalSessionInfo, OrganizationInfo, SendItem,
    SyncStatus, Vault,
};
use crate::error::CoreError;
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

/// Local-vault unlocked state placeholder (expanded in Wave 1/2 by `local_vault/`).
#[allow(dead_code)]
pub(crate) struct LocalState {
    pub info: LocalSessionInfo,
}

pub(crate) enum BackendState {
    Cloud(CloudState),
    #[allow(dead_code)]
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
}

pub(crate) struct UnlockedMemory {
    pub working: WorkingSet,
    pub backend: BackendState,
}

pub(crate) struct CoreState {
    pub mode: AccountMode,
    pub account: Option<StoredAccount>,
    pub local_info: Option<LocalSessionInfo>,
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
