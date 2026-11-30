use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use keysmith_core::crypto::UserSymmetricKey;
use keysmith_core::domain::{
    resolve_linked_field_value, AccountMode, FieldPurpose, FieldType, GeneratorMode,
    GeneratorOptions, ItemCategory, ItemDetail, ItemFilter, LocalVaultOpenInput, SessionState,
};
use keysmith_core::session::AppCore;
use keysmith_core::traits::{NoopBiometricKeyStore, NoopClipboardManager};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::inject::write_restricted_file;
use crate::socket_client::{default_app_data_dir, default_socket_path, SocketClient};

pub const CLI_SESSION_FILE_NAME: &str = "cli-session.json";
const CLI_SESSION_ENV_VAR: &str = "KS_SESSION";
const CLI_DATA_DIR_ENV_VAR: &str = "KS_DATA_DIR";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliSessionEnvelope {
    version: u8,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliSessionPayload {
    pub mode: AccountMode,
    pub scope_id: String,
    pub key_base64: String,
}

pub fn session_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CLI_SESSION_FILE_NAME)
}

pub fn resolve_data_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os(CLI_DATA_DIR_ENV_VAR) {
        if !env_dir.is_empty() {
            return Ok(PathBuf::from(env_dir));
        }
    }
    default_app_data_dir()
}

pub fn resolve_session_token(explicit: Option<&str>) -> Option<Zeroizing<String>> {
    if let Some(tok) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(Zeroizing::new(tok.to_string()));
    }
    std::env::var(CLI_SESSION_ENV_VAR)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
}

pub fn save_cli_session(
    data_dir: &Path,
    mode: AccountMode,
    scope_id: &str,
    key_bytes: &[u8],
) -> Result<Zeroizing<String>> {
    let session_key = UserSymmetricKey::generate();
    let payload = CliSessionPayload {
        mode,
        scope_id: scope_id.to_string(),
        key_base64: B64.encode(key_bytes),
    };
    let plaintext = Zeroizing::new(serde_json::to_string(&payload)?);
    let ciphertext = session_key
        .encrypt_string(&plaintext)
        .map_err(|e| anyhow!("Failed to encrypt CLI session envelope: {e}"))?;
    let envelope = CliSessionEnvelope {
        version: 1,
        ciphertext,
    };
    let envelope_json = serde_json::to_string_pretty(&envelope)?;
    write_restricted_file(&session_file_path(data_dir), &envelope_json)?;
    Ok(Zeroizing::new(B64.encode(&*session_key.to_bytes())))
}

pub fn load_cli_session(data_dir: &Path, session_token: &str) -> Result<CliSessionPayload> {
    let token_bytes = Zeroizing::new(
        B64.decode(session_token.trim())
            .context("Invalid KS_SESSION token encoding")?,
    );
    let session_key = UserSymmetricKey::from_bytes(&token_bytes)
        .map_err(|e| anyhow!("Invalid KS_SESSION token: {e}"))?;

    let path = session_file_path(data_dir);
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "No active CLI session at {} (run `ks unlock` or `ks login` first)",
            path.display()
        )
    })?;
    let envelope: CliSessionEnvelope =
        serde_json::from_str(&raw).context("Corrupted CLI session file")?;
    if envelope.version != 1 {
        return Err(anyhow!(
            "Unsupported CLI session format version: {}",
            envelope.version
        ));
    }

    let decrypted = session_key
        .decrypt_string_authenticated(&envelope.ciphertext)
        .map_err(|_| anyhow!("CLI session verification failed (wrong or expired KS_SESSION token)"))?;
    let payload: CliSessionPayload =
        serde_json::from_str(&decrypted).context("Invalid decrypted CLI session payload")?;
    Ok(payload)
}

pub fn clear_cli_session(data_dir: &Path) -> Result<()> {
    let path = session_file_path(data_dir);
    if path.exists() {
        std::fs::remove_file(&path)
            .with_context(|| format!("Failed to remove CLI session file {}", path.display()))?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct StandaloneOptions {
    pub standalone: bool,
    pub data_dir: Option<PathBuf>,
    pub session_token: Option<Zeroizing<String>>,
    pub vault_path: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub socket_path: Option<PathBuf>,
}

pub struct StandaloneClient {
    data_dir: PathBuf,
    session_token: Option<Zeroizing<String>>,
    vault_path: Option<PathBuf>,
    key_file: Option<PathBuf>,
}

impl StandaloneClient {
    pub fn new(
        data_dir: PathBuf,
        session_token: Option<Zeroizing<String>>,
        vault_path: Option<PathBuf>,
        key_file: Option<PathBuf>,
    ) -> Self {
        Self {
            data_dir,
            session_token,
            vault_path,
            key_file,
        }
    }

    pub fn from_options(opts: &StandaloneOptions) -> Result<Self> {
        let data_dir = resolve_data_dir(opts.data_dir.as_deref())?;
        let session_token = opts
            .session_token
            .clone()
            .or_else(|| resolve_session_token(None));
        Ok(Self::new(
            data_dir,
            session_token,
            opts.vault_path.clone(),
            opts.key_file.clone(),
        ))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn open_core(&self) -> Result<AppCore> {
        AppCore::with_data_dir(
            &self.data_dir,
            Arc::new(NoopBiometricKeyStore),
            Arc::new(NoopClipboardManager),
        )
        .map_err(|e| anyhow!("{e}"))
    }

    async fn open_unlocked_core(&self) -> Result<AppCore> {
        let core = self.open_core()?;
        let token = self
            .session_token
            .as_deref()
            .map(String::as_str)
            .ok_or_else(|| {
                anyhow!(
                    "Missing CLI session token (set {CLI_SESSION_ENV_VAR} or pass --session after running `ks unlock`)"
                )
            })?;
        let payload = load_cli_session(&self.data_dir, token)?;
        let raw_key = Zeroizing::new(
            B64.decode(payload.key_base64.trim())
                .context("Corrupted key bytes inside CLI session payload")?,
        );
        core.cli_unlock_with_session_key(payload.mode, &payload.scope_id, &raw_key)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        Ok(core)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn login(
        &self,
        server_url: &str,
        email: &str,
        password: &str,
        two_factor_code: Option<&str>,
        two_factor_provider: Option<u8>,
        two_factor_remember: bool,
        allow_insecure_http: bool,
    ) -> Result<(SessionState, Zeroizing<String>)> {
        let core = self.open_core()?;
        let state = core
            .auth_login_full(
                server_url,
                email,
                password,
                two_factor_code,
                two_factor_provider,
                two_factor_remember,
                allow_insecure_http,
            )
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let (mode, scope_id, key_bytes) = core
            .cli_export_session_key()
            .map_err(|e| anyhow!("{e}"))?;
        let token = save_cli_session(&self.data_dir, mode, &scope_id, &key_bytes)?;
        Ok((state, token))
    }

    pub async fn unlock(
        &self,
        password: &str,
        account_or_vault: Option<&str>,
    ) -> Result<(SessionState, Zeroizing<String>)> {
        let core = self.open_core()?;
        let state = if let Some(ref vault_path) = self.vault_path {
            core.local_vault_open(LocalVaultOpenInput {
                target_path: vault_path.to_string_lossy().to_string(),
                master_password: password.to_string(),
                key_file_path: self
                    .key_file
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                key_file_bytes_base64: None,
                target_bookmark_base64: None,
            })
            .await
            .map_err(|e| anyhow!("{e}"))?
        } else {
            if let Some(target_id) = account_or_vault.map(str::trim).filter(|s| !s.is_empty()) {
                let is_local = core
                    .local_vault_list_profiles()
                    .unwrap_or_default()
                    .into_iter()
                    .any(|p| p.vault_id.eq_ignore_ascii_case(target_id));
                if is_local {
                    core.local_vault_switch(target_id)
                        .map_err(|e| anyhow!("{e}"))?;
                } else {
                    core.account_switch(target_id)
                        .map_err(|e| anyhow!("{e}"))?;
                }
            }
            core.session_unlock_password(password)
                .await
                .map_err(|e| anyhow!("{e}"))?
        };

        let (mode, scope_id, key_bytes) = core
            .cli_export_session_key()
            .map_err(|e| anyhow!("{e}"))?;
        let token = save_cli_session(&self.data_dir, mode, &scope_id, &key_bytes)?;
        Ok((state, token))
    }

    pub fn lock(&self) -> Result<()> {
        clear_cli_session(&self.data_dir)
    }

    pub async fn logout(&self, clear_local_cache: bool) -> Result<()> {
        clear_cli_session(&self.data_dir)?;
        let core = self.open_core()?;
        core.auth_logout(clear_local_cache)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    pub async fn sync(&self) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let state = core.session_get_state();
        if state.mode == AccountMode::Local {
            let res = core
                .local_vault_sync_now(None, None, None)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            Ok(serde_json::to_value(res)?)
        } else {
            let res = core.sync_now().await.map_err(|e| anyhow!("{e}"))?;
            Ok(serde_json::to_value(res)?)
        }
    }

    pub fn accounts(&self) -> Result<Value> {
        let core = self.open_core()?;
        let cloud_accounts = core.account_list().map_err(|e| anyhow!("{e}"))?;
        let local_vaults = core
            .local_vault_list_profiles()
            .map_err(|e| anyhow!("{e}"))?;
        Ok(json!({
            "cloudAccounts": cloud_accounts,
            "localVaults": local_vaults,
        }))
    }

    pub async fn status(&self) -> Result<Value> {
        let state = if self.session_token.is_some() && session_file_path(&self.data_dir).exists() {
            match self.open_unlocked_core().await {
                Ok(core) => core.session_get_state(),
                Err(err) => {
                    return Err(err);
                }
            }
        } else {
            let core = self.open_core()?;
            core.session_get_state()
        };
        let mut val = serde_json::to_value(&state)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("standalone".to_string(), Value::Bool(true));
            obj.insert(
                "sessionFileExists".to_string(),
                Value::Bool(session_file_path(&self.data_dir).exists()),
            );
        }
        Ok(val)
    }

    pub async fn list(&self, query: Option<&str>) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let items = core
            .item_list(ItemFilter {
                query: query.map(str::to_string),
                trashed: Some(false),
                archived: Some(false),
                ..Default::default()
            })
            .map_err(|e| anyhow!("{e}"))?;
        Ok(serde_json::to_value(items)?)
    }

    pub async fn get_with_reveal(
        &self,
        id_or_title: &str,
        field: Option<&str>,
        reveal: bool,
    ) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let item = find_item_by_id_or_title(&core, id_or_title)?;

        if let Some(field_name) = field.map(str::trim).filter(|s| !s.is_empty()) {
            let target_lower = field_name.to_lowercase();
            if target_lower == "notes" {
                return Ok(json!({
                    "id": item.id,
                    "title": item.title,
                    "field": field_name,
                    "value": item.payload.notes,
                }));
            }
            if target_lower == "title" {
                return Ok(json!({
                    "id": item.id,
                    "title": item.title,
                    "field": field_name,
                    "value": item.title,
                }));
            }

            for sec in &item.payload.sections {
                for f in &sec.fields {
                    let purpose_match = f
                        .purpose
                        .and_then(|p| serde_json::to_value(p).ok())
                        .and_then(|v| v.as_str().map(str::to_string))
                        .map(|p| p.eq_ignore_ascii_case(&target_lower))
                        .unwrap_or(false);
                    let type_match = serde_json::to_value(f.field_type)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .map(|t| t.eq_ignore_ascii_case(&target_lower))
                        .unwrap_or(false);
                    let label_match = f.label.to_lowercase() == target_lower;
                    if purpose_match || type_match || label_match {
                        let is_linked_sensitive = f.field_type == FieldType::Linked
                            && matches!(f.linked_id, Some(101 | 303 | 305 | 412 | 414 | 415));
                        let redacted = !reveal
                            && (f.sensitive
                                || is_linked_sensitive
                                || matches!(
                                    f.field_type,
                                    FieldType::Password
                                        | FieldType::Totp
                                        | FieldType::SshPrivateKey
                                ));
                        let value = if redacted {
                            "[REDACTED]".to_string()
                        } else if f.field_type == FieldType::Linked {
                            f.linked_id
                                .and_then(|lid| resolve_linked_field_value(&item.payload, lid))
                                .unwrap_or_default()
                        } else {
                            f.value.clone()
                        };
                        return Ok(json!({
                            "id": item.id,
                            "title": item.title,
                            "field": field_name,
                            "value": value,
                            "redacted": redacted,
                        }));
                    }
                }
            }
            return Err(anyhow!(
                "Field \"{field_name}\" not found in item \"{}\"",
                item.title
            ));
        }

        let mut resolved_item = item.clone();
        for sec in &mut resolved_item.payload.sections {
            for f in &mut sec.fields {
                if f.field_type == FieldType::Linked {
                    if let Some(lid) = f.linked_id {
                        if let Some(resolved) = resolve_linked_field_value(&item.payload, lid) {
                            f.value = resolved;
                        }
                        if matches!(lid, 101 | 303 | 305 | 412 | 414 | 415) {
                            f.sensitive = true;
                        }
                    }
                }
            }
        }
        let (username, password, totp) = extract_credentials(&resolved_item);
        let mut val = serde_json::to_value(&resolved_item)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("hasTotp".to_string(), Value::Bool(totp.is_some()));
            if let Some(ref sso) = item.payload.sso_provider {
                obj.insert("ssoProvider".to_string(), Value::String(sso.clone()));
            }
            if let Some(u) = username {
                obj.insert("username".to_string(), Value::String(u));
            }
            if let Some(p) = password {
                obj.insert("password".to_string(), Value::String(p));
            }
            if let Some(t) = totp {
                obj.insert("totp".to_string(), Value::String(t));
            }
        }
        sanitize_cli_item_value(&mut val, reveal);
        Ok(val)
    }

    pub async fn totp(&self, id_or_title: &str) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let item = find_item_by_id_or_title(&core, id_or_title)?;
        let (_, _, totp_opt) = extract_credentials(&item);
        let secret = totp_opt
            .ok_or_else(|| anyhow!("TOTP is not configured on item \"{}\"", item.title))?;
        let code = core.totp_compute(&secret).map_err(|e| anyhow!("{e}"))?;
        Ok(serde_json::to_value(code)?)
    }

    pub async fn generate(&self, length: Option<u32>, passphrase: bool) -> Result<Value> {
        let core = self.open_core()?;
        let mut opts = GeneratorOptions::default();
        if passphrase {
            opts.mode = GeneratorMode::Passphrase;
        }
        if let Some(len) = length {
            let len_usize = (len as usize).clamp(4, 128);
            if passphrase {
                opts.word_count = len_usize.clamp(3, 12);
            } else {
                opts.length = len_usize;
            }
        }
        let res = core.generator_generate(opts);
        Ok(serde_json::to_value(res)?)
    }

    pub async fn resolve_secret_ref(&self, reference: &str) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let (_, val) = core
            .resolve_secret_reference(reference)
            .map_err(|e| anyhow!("{e}"))?;
        Ok(json!({
            "reference": reference,
            "value": val,
        }))
    }

    pub async fn ssh_list_keys(&self) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let identities = core.ssh_list_identities().map_err(|e| anyhow!("{e}"))?;
        let keys: Vec<Value> = identities
            .into_iter()
            .map(|ident| {
                json!({
                    "id": ident.item_id,
                    "title": ident.title,
                    "publicKey": ident.public_key,
                    "fingerprintSha256": ident.fingerprint_sha256,
                })
            })
            .collect();
        Ok(json!({ "keys": keys }))
    }

    pub async fn ssh_sign_ed25519_with_client(
        &self,
        public_key_blob_b64: &str,
        data_b64: &str,
        flags: u32,
        _client_process: Option<&str>,
    ) -> Result<Value> {
        let core = self.open_unlocked_core().await?;
        let target_blob = public_key_blob_b64.trim();
        let raw_data = B64
            .decode(data_b64.trim())
            .context("Failed to decode base64 data")?;

        let ssh_items = core
            .item_list(ItemFilter {
                category: Some(ItemCategory::SshKey),
                trashed: Some(false),
                archived: Some(false),
                ..Default::default()
            })
            .map_err(|e| anyhow!("{e}"))?;

        for sum in ssh_items {
            let Ok(Some(item)) = core.item_get(&sum.id) else {
                continue;
            };
            let fields: Vec<_> = item
                .payload
                .sections
                .iter()
                .flat_map(|s| s.fields.iter())
                .collect();
            let matched = fields.iter().any(|f| {
                f.field_type == FieldType::SshPublicKey
                    && f.value
                        .split_whitespace()
                        .nth(1)
                        .map(|blob| blob == target_blob)
                        .unwrap_or(false)
            });
            if !matched {
                continue;
            }
            let priv_key = fields
                .iter()
                .find(|f| f.field_type == FieldType::SshPrivateKey && !f.value.trim().is_empty())
                .map(|f| f.value.clone())
                .ok_or_else(|| {
                    anyhow!(
                        "SSH key \"{}\" is missing private key material",
                        item.title
                    )
                })?;

            let out = core
                .ssh_sign_openssh(&priv_key, &raw_data, flags)
                .map_err(|e| anyhow!("{e}"))?;
            return Ok(json!({
                "signature": B64.encode(&out.raw_signature),
                "signatureBlob": B64.encode(&out.signature_blob),
                "algorithm": out.algorithm,
            }));
        }

        Err(anyhow!("No matching SSH private key found in unlocked vault"))
    }
}

pub enum CliClient {
    Daemon(SocketClient),
    Standalone(StandaloneClient),
}

impl CliClient {
    pub async fn resolve(opts: &StandaloneOptions) -> Result<Self> {
        let session_token = opts
            .session_token
            .clone()
            .or_else(|| resolve_session_token(None));
        let force_standalone = opts.standalone
            || opts.vault_path.is_some()
            || opts.key_file.is_some()
            || opts.data_dir.is_some()
            || std::env::var_os(CLI_DATA_DIR_ENV_VAR).is_some()
            || session_token.is_some();

        if force_standalone {
            return Ok(Self::Standalone(StandaloneClient::from_options(opts)?));
        }

        if let Some(ref sock_path) = opts.socket_path {
            return Ok(Self::Daemon(SocketClient::new(sock_path.clone())));
        }

        let daemon_client = SocketClient::from_default_path()?;
        if is_daemon_socket_available().await {
            return Ok(Self::Daemon(daemon_client));
        }

        let data_dir = resolve_data_dir(None)?;
        if session_file_path(&data_dir).exists() || data_dir.join("keysmith.db").exists() {
            return Ok(Self::Standalone(StandaloneClient::from_options(opts)?));
        }

        Ok(Self::Daemon(daemon_client))
    }

    pub async fn status(&self) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.status().await,
            Self::Standalone(c) => c.status().await,
        }
    }

    pub async fn list(&self, query: Option<&str>) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.list(query).await,
            Self::Standalone(c) => c.list(query).await,
        }
    }

    pub async fn get_with_reveal(
        &self,
        id_or_title: &str,
        field: Option<&str>,
        reveal: bool,
    ) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.get_with_reveal(id_or_title, field, reveal).await,
            Self::Standalone(c) => c.get_with_reveal(id_or_title, field, reveal).await,
        }
    }

    pub async fn totp(&self, id_or_title: &str) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.totp(id_or_title).await,
            Self::Standalone(c) => c.totp(id_or_title).await,
        }
    }

    pub async fn generate(&self, length: Option<u32>, passphrase: bool) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.generate(length, passphrase).await,
            Self::Standalone(c) => c.generate(length, passphrase).await,
        }
    }

    pub async fn resolve_secret_ref(&self, reference: &str) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.resolve_secret_ref(reference).await,
            Self::Standalone(c) => c.resolve_secret_ref(reference).await,
        }
    }

    pub async fn ssh_list_keys(&self) -> Result<Value> {
        match self {
            Self::Daemon(c) => c.ssh_list_keys().await,
            Self::Standalone(c) => c.ssh_list_keys().await,
        }
    }

    pub async fn ssh_sign_ed25519_with_client(
        &self,
        public_key_blob_b64: &str,
        data_b64: &str,
        flags: u32,
        client_process: Option<&str>,
    ) -> Result<Value> {
        match self {
            Self::Daemon(c) => {
                c.ssh_sign_ed25519_with_client(
                    public_key_blob_b64,
                    data_b64,
                    flags,
                    client_process,
                )
                .await
            }
            Self::Standalone(c) => {
                c.ssh_sign_ed25519_with_client(
                    public_key_blob_b64,
                    data_b64,
                    flags,
                    client_process,
                )
                .await
            }
        }
    }
}

async fn is_daemon_socket_available() -> bool {
    let Ok(sock_path) = default_socket_path() else {
        return false;
    };
    #[cfg(unix)]
    {
        sock_path.exists() && tokio::net::UnixStream::connect(&sock_path).await.is_ok()
    }
    #[cfg(windows)]
    {
        let _ = sock_path;
        true
    }
}

fn find_item_by_id_or_title(core: &AppCore, id_or_title: &str) -> Result<ItemDetail> {
    let needle = id_or_title.trim();
    if needle.is_empty() {
        return Err(anyhow!("Missing item ID or title"));
    }
    if let Some(exact) = core.item_get(needle).map_err(|e| anyhow!("{e}"))? {
        return Ok(exact);
    }

    let list = core
        .item_list(ItemFilter {
            trashed: Some(false),
            ..Default::default()
        })
        .map_err(|e| anyhow!("{e}"))?;

    let needle_lower = needle.to_lowercase();
    let matched = list
        .iter()
        .find(|s| s.title.to_lowercase() == needle_lower)
        .or_else(|| {
            list.iter()
                .find(|s| s.title.to_lowercase().contains(&needle_lower))
        })
        .ok_or_else(|| anyhow!("Matching item not found: {needle}"))?;

    core.item_get(&matched.id)
        .map_err(|e| anyhow!("{e}"))?
        .ok_or_else(|| anyhow!("Item not found"))
}

fn extract_credentials(item: &ItemDetail) -> (Option<String>, Option<String>, Option<String>) {
    let mut username = None;
    let mut password = None;
    let mut totp = None;
    for sec in &item.payload.sections {
        for f in &sec.fields {
            if f.value.trim().is_empty() {
                continue;
            }
            if username.is_none()
                && (f.purpose == Some(FieldPurpose::Username) || f.field_type == FieldType::Email)
            {
                username = Some(f.value.clone());
            }
            if password.is_none()
                && (f.purpose == Some(FieldPurpose::Password)
                    || f.field_type == FieldType::Password)
            {
                password = Some(f.value.clone());
            }
            if totp.is_none()
                && (f.purpose == Some(FieldPurpose::Totp) || f.field_type == FieldType::Totp)
            {
                totp = Some(f.value.clone());
            }
        }
    }
    (username, password, totp)
}

fn sanitize_cli_item_value(val: &mut Value, reveal_cli: bool) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    let redact_all_sensitive = !reveal_cli;
    if redact_all_sensitive {
        if obj.get("password").and_then(|v| v.as_str()).is_some() {
            obj.insert(
                "password".to_string(),
                Value::String("[REDACTED]".to_string()),
            );
        }
        if obj.get("totp").and_then(|v| v.as_str()).is_some() {
            obj.insert("totp".to_string(), Value::String("[REDACTED]".to_string()));
        }
        obj.insert("redacted".to_string(), Value::Bool(true));
    }

    if let Some(payload) = obj.get_mut("payload").and_then(|v| v.as_object_mut()) {
        if let Some(passkeys) = payload.get_mut("passkeys").and_then(|v| v.as_array_mut()) {
            for pk in passkeys {
                if let Some(pk_obj) = pk.as_object_mut() {
                    pk_obj.remove("privateKeyPkcs8");
                }
            }
        }
        if let Some(history) = payload
            .get_mut("passwordHistory")
            .and_then(|v| v.as_array_mut())
        {
            for entry in history {
                if let Some(e_obj) = entry.as_object_mut() {
                    if e_obj.get("password").and_then(|v| v.as_str()).is_some() {
                        e_obj.insert(
                            "password".to_string(),
                            Value::String("[REDACTED]".to_string()),
                        );
                    }
                }
            }
        }
        if let Some(sections) = payload.get_mut("sections").and_then(|v| v.as_array_mut()) {
            for sec in sections {
                let Some(fields) = sec.get_mut("fields").and_then(|v| v.as_array_mut()) else {
                    continue;
                };
                for f in fields {
                    let Some(f_obj) = f.as_object_mut() else {
                        continue;
                    };
                    let ftype = f_obj.get("fieldType").and_then(|v| v.as_str()).unwrap_or("");
                    let is_ssh_priv = ftype == "SshPrivateKey";
                    let is_sensitive_field = f_obj
                        .get("sensitive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                        || matches!(ftype, "Password" | "Totp" | "SshPrivateKey");
                    if is_ssh_priv || (redact_all_sensitive && is_sensitive_field) {
                        f_obj.insert(
                            "value".to_string(),
                            Value::String("[REDACTED]".to_string()),
                        );
                    }
                }
            }
        }
    }
}
