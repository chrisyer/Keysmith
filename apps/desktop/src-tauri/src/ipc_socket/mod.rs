use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use base64::{
    engine::general_purpose::STANDARD as B64,
    engine::general_purpose::STANDARD_NO_PAD as B64_NO_PAD, Engine as _,
};
use keysmith_core::domain::codec::new_uuid;
use keysmith_core::domain::{
    domains_are_equivalent, extract_domain, is_domain_autofill_disabled, mask_card_number,
    AuthStatus, FieldPurpose, FieldType, GeneratorMode, GeneratorOptions, ItemCategory, ItemDetail,
    ItemDraft, ItemField, ItemFilter, ItemIcon, ItemSection, ItemUrl, UrlMatchRule,
    WatchtowerFlags, DEFAULT_PERSONAL_VAULT_ID,
};
use keysmith_core::passkey::{
    assert_passkey_credential, create_passkey_credential, normalize_rp_id, now_rfc3339,
    passkey_matches_credential_list, rp_id_matches_origin_ext, PasskeyAssertParams,
    PasskeyCreateParams,
};
use keysmith_core::session::{format_ssh_approval_reason, format_ssh_unlock_reason};
use keysmith_core::ssh::ssh_fingerprint_from_public;
use keysmith_core::AppCore;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(windows)]
use tokio::net::windows::named_pipe::ServerOptions;
use url::Url;
use zeroize::Zeroizing;

use crate::commands::{
    apply_window_preferences, emit_data_changed, emit_session_state, emit_sync_status_and_poke,
    poke_signalr, show_main_window, AppState,
};
use crate::events::{
    UiFocusItemPayload, UiOpenLocalVaultPayload, EVENT_UI_FOCUS_ITEM, EVENT_UI_OPEN_LOCAL_VAULT,
};

pub const APP_SUPPORT_DIR_NAME: &str = "dev.keysmith.desktop";
const SOCKET_FILE_NAME: &str = "keysmith.sock";
pub const NMH_TOKEN_FILE_NAME: &str = "ipc-nmh.token";
const CLI_TOKEN_FILE_NAME: &str = "ipc-cli.token";
#[cfg(windows)]
const WINDOWS_PIPE_NAME: &str = r"\\.\pipe\dev.keysmith.desktop";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientRole {
    BrowserExtension,
    Cli,
}

#[derive(Clone)]
struct IpcAuthTokens {
    nmh: Zeroizing<String>,
    cli: Zeroizing<String>,
}

static IPC_AUTH_TOKENS: OnceLock<RwLock<Option<IpcAuthTokens>>> = OnceLock::new();
static LAST_IPC_BIOMETRIC_ATTEMPT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

fn ipc_tokens_slot() -> &'static RwLock<Option<IpcAuthTokens>> {
    IPC_AUTH_TOKENS.get_or_init(|| RwLock::new(None))
}

fn generate_hex_token_256() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    Zeroizing::new(out)
}

fn write_ipc_token_file(dir: &Path, name: &str, token: &str) -> Result<(), String> {
    let path = dir.join(name);
    std::fs::write(&path, token.as_bytes())
        .map_err(|e| format!("Failed to write IPC token {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to chmod IPC token {}: {e}", path.display()))?;
    }
    #[cfg(windows)]
    {
        crate::windows_native::harden_path_current_user_only(&path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn init_ipc_tokens(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Failed to create IPC data dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to chmod IPC data dir {}: {e}", dir.display()))?;
    }
    #[cfg(windows)]
    {
        crate::windows_native::harden_path_current_user_only(dir).map_err(|e| e.to_string())?;
    }
    let tokens = IpcAuthTokens {
        nmh: generate_hex_token_256(),
        cli: generate_hex_token_256(),
    };
    write_ipc_token_file(dir, NMH_TOKEN_FILE_NAME, &tokens.nmh)?;
    write_ipc_token_file(dir, CLI_TOKEN_FILE_NAME, &tokens.cli)?;
    let mut guard = ipc_tokens_slot().write().unwrap_or_else(|e| e.into_inner());
    *guard = Some(tokens);
    Ok(())
}

pub fn cleanup_ipc_tokens() {
    if let Some(dir) = resolve_app_data_dir() {
        let _ = std::fs::remove_file(dir.join(NMH_TOKEN_FILE_NAME));
        let _ = std::fs::remove_file(dir.join(CLI_TOKEN_FILE_NAME));
    }
    if let Ok(mut guard) = ipc_tokens_slot().write() {
        *guard = None;
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn authenticate_ipc_token(provided: Option<&str>) -> Option<ClientRole> {
    let raw = provided?.trim();
    if raw.is_empty() {
        return None;
    }
    let guard = ipc_tokens_slot().read().ok()?;
    let tokens = guard.as_ref()?;
    if ct_eq_str(raw, &tokens.nmh) {
        Some(ClientRole::BrowserExtension)
    } else if ct_eq_str(raw, &tokens.cli) {
        Some(ClientRole::Cli)
    } else {
        None
    }
}

fn is_method_allowed(role: ClientRole, method: &str) -> bool {
    match role {
        ClientRole::BrowserExtension => matches!(
            method,
            "status"
                | "list"
                | "search"
                | "get"
                | "item_get"
                | "totp"
                | "item_update_quick"
                | "item_trash"
                | "generate"
                | "generate_masked_email"
                | "clipboard_copy"
                | "url_match"
                | "cards_and_identities"
                | "check_login_save"
                | "save_or_update_login"
                | "check_sso_save"
                | "save_sso_login"
                | "passkey_list_for_rp"
                | "passkey_create"
                | "passkey_assert"
                | "passkey_match"
                | "open_desktop"
                | "unlock_biometric"
                | "focus_item"
        ),
        ClientRole::Cli => matches!(
            method,
            "status"
                | "list"
                | "search"
                | "get"
                | "item_get"
                | "totp"
                | "generate"
                | "resolve_secret_ref"
                | "ssh_list_keys"
                | "ssh_sign_ed25519"
                | "open_desktop"
        ),
    }
}

#[derive(Debug, Deserialize)]
struct RpcRequest {
    id: u64,
    method: String,
    #[serde(default, rename = "authToken")]
    auth_token: Option<String>,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn resolve_app_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        return Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_SUPPORT_DIR_NAME),
        );
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join("AppData").join("Roaming"))
            })?;
        return Some(appdata.join(APP_SUPPORT_DIR_NAME));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))?;
        Some(base.join(APP_SUPPORT_DIR_NAME))
    }
}

pub fn resolve_socket_path() -> Option<PathBuf> {
    if let Some(override_path) = std::env::var_os("KEYSMITH_SOCKET") {
        if !override_path.is_empty() {
            return Some(PathBuf::from(override_path));
        }
    }
    #[cfg(windows)]
    {
        return Some(PathBuf::from(WINDOWS_PIPE_NAME));
    }
    #[cfg(not(windows))]
    {
        Some(resolve_app_data_dir()?.join(SOCKET_FILE_NAME))
    }
}

pub fn spawn_ipc_socket_server(app: AppHandle, core: Arc<AppCore>) {
    let Some(sock_path) = resolve_socket_path() else {
        eprintln!("[keysmith] cannot resolve IPC endpoint path");
        return;
    };

    if let Some(data_dir) = resolve_app_data_dir() {
        if let Err(err) = init_ipc_tokens(&data_dir) {
            eprintln!("[keysmith] failed to initialize IPC auth tokens: {err}");
        }
    }

    #[cfg(unix)]
    {
        if let Some(dir) = resolve_app_data_dir() {
            let ssh_sock = dir.join("ssh-agent.sock");
            let app_ssh = app.clone();
            let core_ssh = Arc::clone(&core);
            tauri::async_runtime::spawn(async move {
                spawn_embedded_ssh_agent(app_ssh, ssh_sock, core_ssh).await;
            });
        }
    }

    #[cfg(unix)]
    tauri::async_runtime::spawn(async move {
        if let Some(parent) = sock_path.parent() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                eprintln!("[keysmith] failed to create IPC socket dir: {err}");
                return;
            }
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        if sock_path.exists() {
            let _ = std::fs::remove_file(&sock_path);
        }

        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(err) => {
                eprintln!(
                    "[keysmith] failed to bind IPC socket {}: {err}",
                    sock_path.display()
                );
                return;
            }
        };

        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
        }

        let expected_uid = unsafe { libc::geteuid() };
        while let Ok((stream, _)) = listener.accept().await {
            let peer_uid_ok = stream
                .peer_cred()
                .map(|c| c.uid() == expected_uid)
                .unwrap_or(false);
            if !peer_uid_ok {
                eprintln!("[security] rejected keysmith.sock connection from foreign peer UID");
                continue;
            }
            let peer_process = stream
                .peer_cred()
                .ok()
                .and_then(|c| c.pid())
                .and_then(|p| u32::try_from(p).ok())
                .and_then(resolve_peer_process_label);
            let a = app.clone();
            let c = Arc::clone(&core);
            tokio::spawn(handle_connection(stream, a, c, peer_process));
        }
    });

    #[cfg(windows)]
    tauri::async_runtime::spawn(async move {
        let pipe_name = sock_path.to_string_lossy().to_string();
        let create_pipe_instance = |first: bool| -> Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(first);
            opts.reject_remote_clients(true);
            crate::windows_native::with_current_user_security_attributes(|sa| unsafe {
                opts.create_with_security_attributes_raw(&pipe_name, sa)
            })?
            .map_err(|e| e.to_string())
        };
        let mut server = match create_pipe_instance(true) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("[keysmith] failed to create Windows named pipe {pipe_name}: {err}");
                return;
            }
        };

        loop {
            if let Err(err) = server.connect().await {
                eprintln!("[keysmith] named pipe accept error: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                continue;
            }
            let connected = server;
            let a = app.clone();
            let c = Arc::clone(&core);
            tokio::spawn(handle_connection(connected, a, c, None));

            server = match create_pipe_instance(false) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[keysmith] failed to create next pipe instance: {err}");
                    break;
                }
            };
        }
    });
}

#[cfg(any(windows, target_os = "linux"))]
pub fn notify_existing_instance(open_path: Option<&str>) -> bool {
    use std::io::{BufRead, BufReader, Write};

    let Some(data_dir) = resolve_app_data_dir() else {
        return false;
    };
    let Some(endpoint_path) = resolve_socket_path() else {
        return false;
    };
    let token_path = data_dir.join(CLI_TOKEN_FILE_NAME);

    for attempt in 0..15 {
        let token = std::fs::read_to_string(&token_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(auth_token) = token {
            #[cfg(windows)]
            let stream_res = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&endpoint_path);
            #[cfg(target_os = "linux")]
            let stream_res = std::os::unix::net::UnixStream::connect(&endpoint_path);

            if let Ok(mut stream) = stream_res {
                let params = match open_path {
                    Some(p) if !p.trim().is_empty() => json!({ "path": p }),
                    _ => json!({}),
                };
                let req = json!({
                    "id": 1,
                    "method": "open_desktop",
                    "authToken": auth_token,
                    "params": params,
                });
                if let Ok(mut payload) = serde_json::to_vec(&req) {
                    payload.push(b'\n');
                    if stream.write_all(&payload).is_ok() && stream.flush().is_ok() {
                        let mut reader = BufReader::new(stream);
                        let mut reply = String::new();
                        if matches!(reader.read_line(&mut reply), Ok(n) if n > 0) {
                            return true;
                        }
                    }
                }
            }
        }

        if attempt < 14 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    false
}

async fn handle_connection<S>(
    stream: S,
    app: AppHandle,
    core: Arc<AppCore>,
    peer_process: Option<String>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => {
                let id = req.id;
                match authenticate_ipc_token(req.auth_token.as_deref()) {
                    Some(role) if is_method_allowed(role, &req.method) => {
                        match dispatch_rpc(
                            &app,
                            &core,
                            role,
                            &req.method,
                            &req.params,
                            peer_process.as_deref(),
                        )
                        .await
                        {
                            Ok(val) => RpcResponse {
                                id,
                                ok: true,
                                result: Some(val),
                                error: None,
                            },
                            Err(err) => RpcResponse {
                                id,
                                ok: false,
                                result: None,
                                error: Some(err),
                            },
                        }
                    }
                    Some(_) => RpcResponse {
                        id,
                        ok: false,
                        result: None,
                        error: Some(format!(
                            "Forbidden RPC method '{}' for this IPC client role",
                            req.method
                        )),
                    },
                    None => RpcResponse {
                        id,
                        ok: false,
                        result: None,
                        error: Some(
                            "Unauthorized IPC client: missing or invalid authToken".to_string(),
                        ),
                    },
                }
            }
            Err(err) => RpcResponse {
                id: 0,
                ok: false,
                result: None,
                error: Some(format!("Invalid JSON request: {err}")),
            },
        };

        if let Ok(mut out) = serde_json::to_vec(&resp) {
            out.push(b'\n');
            if writer.write_all(&out).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    }
}

async fn dispatch_rpc(
    app: &AppHandle,
    core: &Arc<AppCore>,
    role: ClientRole,
    method: &str,
    params: &Value,
    peer_process: Option<&str>,
) -> Result<Value, String> {
    if !matches!(
        method,
        "status" | "open_desktop" | "unlock_biometric" | "ssh_list_keys"
    ) && core.session_get_state().status == AuthStatus::Unlocked
    {
        core.session_touch_activity();
    }
    match method {
        "status" => {
            let state = core.session_get_state();
            let mut val = serde_json::to_value(state).map_err(|e| e.to_string())?;
            let settings = core.app_settings_get().unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("language".to_string(), Value::String(settings.language));
                obj.insert(
                    "autoCopyTotp".to_string(),
                    Value::Bool(settings.auto_copy_totp_on_fill),
                );
                obj.insert(
                    "disabledAutofillDomains".to_string(),
                    serde_json::to_value(settings.disabled_autofill_domains)
                        .unwrap_or(Value::Array(Vec::new())),
                );
            }
            Ok(val)
        }
        "list" | "search" => {
            let query = params
                .get("query")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let items = core
                .item_list(ItemFilter {
                    query,
                    trashed: Some(false),
                    archived: Some(false),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?;
            serde_json::to_value(items).map_err(|e| e.to_string())
        }
        "get" | "item_get" => rpc_get(core, role, params).await,
        "totp" => rpc_totp(core, params).await,
        "item_update_quick" => rpc_item_update_quick(app, core, params).await,
        "item_trash" => rpc_item_trash(app, core, params).await,
        "generate" => rpc_generate(core, params),
        "generate_masked_email" => rpc_generate_masked_email(core, params).await,
        "resolve_secret_ref" => rpc_resolve_secret_ref(core, params).await,
        "clipboard_copy" => rpc_clipboard_copy(core, params),
        "url_match" => rpc_url_match(core, params),
        "cards_and_identities" => rpc_cards_and_identities(core),
        "check_login_save" => rpc_check_login_save(core, params),
        "save_or_update_login" => rpc_save_or_update_login(app, core, params).await,
        "check_sso_save" => rpc_check_sso_save(core, params),
        "save_sso_login" => rpc_save_sso_login(app, core, params).await,
        "passkey_list_for_rp" => rpc_passkey_list_for_rp(core, params),
        "passkey_create" => rpc_passkey_create(app, core, params).await,
        "passkey_assert" => rpc_passkey_assert(app, core, params).await,
        "open_desktop" => {
            if let Some(raw_path) = params
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && s.to_ascii_lowercase().ends_with(".keysmith")
                        && std::path::Path::new(s).is_file()
                })
            {
                let path_str = raw_path.to_string();
                if let Some(st) = app.try_state::<AppState>() {
                    if let Ok(mut guard) = st.pending_open_path.lock() {
                        *guard = Some(path_str.clone());
                    }
                }
                show_main_window(app);
                let _ = app.emit(
                    EVENT_UI_OPEN_LOCAL_VAULT,
                    UiOpenLocalVaultPayload { path: path_str },
                );
            } else {
                show_main_window(app);
            }
            Ok(json!({ "opened": true }))
        }
        "unlock_biometric" => {
            let st = core.session_get_state();
            if st.status == AuthStatus::Unlocked {
                return Ok(json!({ "unlocked": true, "status": "Unlocked" }));
            }
            if st.status != AuthStatus::Locked {
                return Err("Please sign in to Keysmith first".to_string());
            }
            if !st.biometric_enabled {
                return Err("Biometric unlock is not enabled".to_string());
            }
            {
                let mut guard = LAST_IPC_BIOMETRIC_ATTEMPT
                    .get_or_init(|| Mutex::new(None))
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(prev) = *guard {
                    if prev.elapsed() < Duration::from_secs(5) {
                        return Err("Biometric unlock requested too frequently; please try again shortly".to_string());
                    }
                }
                *guard = Some(Instant::now());
            }
            let session = core
                .session_unlock_biometric()
                .await
                .map_err(|e| e.to_string())?;
            emit_session_state(app, &session, "biometric");
            apply_window_preferences(app, &session);
            if let Some(state) = app.try_state::<AppState>() {
                poke_signalr(&state);
            }
            Ok(json!({ "unlocked": true, "status": "Unlocked" }))
        }
        "focus_item" => {
            let item_id = params
                .get("itemId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing itemId parameter".to_string())?
                .to_string();
            if let Some(win) = app.get_webview_window("quick-access") {
                let _ = win.hide();
            }
            show_main_window(app);
            let _ = app.emit_to(
                "main",
                EVENT_UI_FOCUS_ITEM,
                UiFocusItemPayload { item_id },
            );
            Ok(json!({ "focused": true }))
        }
        "ssh_list_keys" => {
            if !core
                .app_settings_get()
                .map(|s| s.ssh_agent_enabled)
                .unwrap_or(false)
            {
                return Ok(json!({ "keys": [] }));
            }
            let identities = core.ssh_list_identities().map_err(|e| e.to_string())?;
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
        "ssh_sign_ed25519" => rpc_ssh_sign_ed25519(app, core, params, peer_process).await,
        "passkey_match" => rpc_passkey_match(core, params),
        other => Err(format!("Unsupported RPC method: {other}")),
    }
}

fn require_unlocked(core: &AppCore) -> Result<(), String> {
    let state = core.session_get_state();
    match state.status {
        AuthStatus::Unlocked => Ok(()),
        AuthStatus::Locked => Err("Keysmith vault is locked; please unlock first".to_string()),
        AuthStatus::Unauthenticated => Err("Please sign in to Keysmith first".to_string()),
    }
}


mod autofill_rpc;
mod passkey_rpc;
mod ssh;
mod vault_rpc;

use autofill_rpc::{
    rpc_cards_and_identities, rpc_check_login_save, rpc_check_sso_save, rpc_save_or_update_login,
    rpc_save_sso_login, rpc_url_match,
};
use passkey_rpc::{
    rpc_passkey_assert, rpc_passkey_create, rpc_passkey_list_for_rp, rpc_passkey_match,
};
use ssh::rpc_ssh_sign_ed25519;
#[cfg(unix)]
use ssh::{resolve_peer_process_label, spawn_embedded_ssh_agent};
use vault_rpc::{
    rpc_clipboard_copy, rpc_generate, rpc_generate_masked_email, rpc_get, rpc_item_trash,
    rpc_item_update_quick, rpc_resolve_secret_ref, rpc_totp,
};

pub use ssh::clear_ssh_approval_cache;

#[cfg(test)]
mod tests;
