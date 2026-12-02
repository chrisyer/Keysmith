use super::*;


static SSH_BIO_APPROVAL_CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
static SSH_UNLOCK_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
static SSH_RECENT_UNLOCK_AT: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();
static SSH_LAST_UNLOCK_FAILURE_AT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

fn ssh_approval_cache() -> &'static Mutex<HashMap<String, Instant>> {
    SSH_BIO_APPROVAL_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn clear_ssh_approval_cache() {
    if let Ok(mut map) = ssh_approval_cache().lock() {
        map.clear();
    }
    if let Some(slot) = SSH_RECENT_UNLOCK_AT.get() {
        if let Ok(mut guard) = slot.lock() {
            *guard = None;
        }
    }
}

#[cfg(unix)]
pub(super) fn format_peer_process_label(
    pid: u32,
    proc_name: Option<&str>,
    parent_name: Option<&str>,
) -> Option<String> {
    let clean_proc = proc_name.map(str::trim).filter(|s| !s.is_empty());
    let clean_parent = parent_name.map(str::trim).filter(|p| {
        !p.is_empty()
            && !matches!(*p, "launchd" | "systemd" | "init")
            && clean_proc.map(|c| c != *p).unwrap_or(true)
    });
    match (clean_parent, clean_proc) {
        (Some(parent), Some(proc_n)) => Some(format!("{parent} → {proc_n} (PID {pid})")),
        (None, Some(proc_n)) => Some(format!("{proc_n} (PID {pid})")),
        _ => Some(format!("PID {pid}")),
    }
}

#[cfg(unix)]
pub(super) fn resolve_peer_process_label(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn proc_pidpath(
                pid: libc::c_int,
                buffer: *mut libc::c_void,
                buffersize: u32,
            ) -> libc::c_int;
        }
        fn macos_proc_name(target_pid: u32) -> Option<String> {
            let mut buf = [0u8; 4096];
            let ret = unsafe {
                proc_pidpath(
                    target_pid as libc::c_int,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len() as u32,
                )
            };
            if ret <= 0 {
                return None;
            }
            let len = usize::try_from(ret).ok()?.min(buf.len());
            let path_str = std::str::from_utf8(&buf[..len]).ok()?;
            Path::new(path_str)
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        }
        fn macos_parent_pid(target_pid: u32) -> Option<u32> {
            let out = std::process::Command::new("/bin/ps")
                .args(["-o", "ppid=", "-p", &target_pid.to_string()])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()
        }
        let proc_name = macos_proc_name(pid);
        let parent_name = macos_parent_pid(pid)
            .filter(|&ppid| ppid > 1)
            .and_then(macos_proc_name);
        return format_peer_process_label(pid, proc_name.as_deref(), parent_name.as_deref());
    }
    #[cfg(target_os = "linux")]
    {
        let proc_name = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
            .or_else(|| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| s.trim().to_string())
            });
        let parent_pid = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| {
                status.lines().find_map(|line| {
                    line.strip_prefix("PPid:")
                        .and_then(|rest| rest.trim().parse::<u32>().ok())
                })
            });
        let parent_name = parent_pid
            .filter(|&ppid| ppid > 1)
            .and_then(|ppid| {
                std::fs::read_to_string(format!("/proc/{ppid}/comm"))
                    .ok()
                    .map(|s| s.trim().to_string())
            });
        return format_peer_process_label(pid, proc_name.as_deref(), parent_name.as_deref());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Some(format!("PID {pid}"))
    }
}

async fn try_biometric_unlock_for_ssh(
    app: &AppHandle,
    core: &Arc<AppCore>,
    client_process: Option<&str>,
) -> Result<bool, String> {
    let initial = core.session_get_state();
    if initial.status == AuthStatus::Unlocked {
        return Ok(false);
    }
    if initial.status != AuthStatus::Locked || !initial.biometric_enabled {
        return Err("Keysmith vault is locked; please unlock first".to_string());
    }

    let _unlock_guard = SSH_UNLOCK_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;

    let current = core.session_get_state();
    if current.status == AuthStatus::Unlocked {
        return Ok(false);
    }
    if current.status != AuthStatus::Locked || !current.biometric_enabled {
        return Err("Keysmith vault is locked; please unlock first".to_string());
    }

    {
        let failure_slot = SSH_LAST_UNLOCK_FAILURE_AT.get_or_init(|| Mutex::new(None));
        let guard = failure_slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = *guard {
            if prev.elapsed() < Duration::from_secs(5) {
                return Err(
                    "Biometric unlock recently cancelled; please retry shortly".to_string(),
                );
            }
        }
    }

    let lang_raw = core
        .app_settings_get()
        .map(|s| s.language)
        .unwrap_or_default();
    let lang = crate::resolve_menu_locale(&lang_raw);
    let unlock_reason = format_ssh_unlock_reason(lang, client_process);

    match core
        .session_unlock_biometric_with_reason(Some(&unlock_reason))
        .await
    {
        Ok(unlocked) => {
            emit_session_state(app, &unlocked, "biometric");
            apply_window_preferences(app, &unlocked);
            if let Some(st) = app.try_state::<AppState>() {
                poke_signalr(&st);
            }
            let recent_slot = SSH_RECENT_UNLOCK_AT.get_or_init(|| Mutex::new(None));
            if let Ok(mut guard) = recent_slot.lock() {
                *guard = Some((unlocked.account_id.clone(), Instant::now()));
            }
            Ok(true)
        }
        Err(err) => {
            let failure_slot = SSH_LAST_UNLOCK_FAILURE_AT.get_or_init(|| Mutex::new(None));
            if let Ok(mut guard) = failure_slot.lock() {
                *guard = Some(Instant::now());
            }
            Err(err.to_string())
        }
    }
}

pub(super) async fn rpc_ssh_sign_ed25519(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
    peer_process: Option<&str>,
) -> Result<Value, String> {
    if !core
        .app_settings_get()
        .map(|s| s.ssh_agent_enabled)
        .unwrap_or(false)
    {
        return Err("Keysmith SSH Agent is disabled in Settings".to_string());
    }
    let param_client_process = params
        .get("clientProcess")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let effective_client_process = param_client_process.or(peer_process);

    let mut session = core.session_get_state();
    if session.status == AuthStatus::Locked {
        try_biometric_unlock_for_ssh(app, core, effective_client_process).await?;
        session = core.session_get_state();
    }
    if session.status != AuthStatus::Unlocked {
        return Err("Keysmith vault is locked; please unlock first".to_string());
    }
    let target_blob = params
        .get("publicKeyBlob")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing publicKeyBlob parameter".to_string())?;
    let data_b64 = params
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing data parameter".to_string())?;
    let flags = params
        .get("flags")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let raw_data = B64
        .decode(data_b64.trim())
        .map_err(|e| format!("Failed to decode base64 data: {e}"))?;

    let ssh_items = core
        .item_list(ItemFilter {
            category: Some(ItemCategory::SshKey),
            trashed: Some(false),
            archived: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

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
        let matched_pub_key = fields
            .iter()
            .filter(|f| f.field_type == FieldType::SshPublicKey)
            .find(|f| {
                f.value
                    .split_whitespace()
                    .nth(1)
                    .map(|blob| blob == target_blob)
                    .unwrap_or(false)
            })
            .map(|f| f.value.as_str());
        let Some(matched_pub_key) = matched_pub_key else {
            continue;
        };
        let priv_key = fields
            .iter()
            .find(|f| f.field_type == FieldType::SshPrivateKey && !f.value.trim().is_empty())
            .map(|f| f.value.clone())
            .ok_or_else(|| format!("SSH key \"{}\" is missing private key material", item.title))?;

        let settings = core.app_settings_get().unwrap_or_default();
        let approval_policy = settings.ssh_approval_policy.as_str();
        let needs_confirm = session.ssh_biometric_confirm || item.payload.reprompt;
        if needs_confirm {
            let cache_key = format!("{}:{target_blob}", session.account_id);
            let unlocked_just_now = SSH_RECENT_UNLOCK_AT
                .get()
                .and_then(|slot| slot.lock().ok())
                .and_then(|guard| {
                    guard.as_ref().and_then(|(acc_id, ts)| {
                        if acc_id == &session.account_id && ts.elapsed() < Duration::from_secs(15) {
                            Some(())
                        } else {
                            None
                        }
                    })
                })
                .is_some();
            let cached_valid = unlocked_just_now
                || match approval_policy {
                    "always" => false,
                    "until_lock" => ssh_approval_cache()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&cache_key),
                    _ => {
                        let mut map = ssh_approval_cache()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        map.retain(|_, ts| ts.elapsed() < Duration::from_secs(60));
                        map.contains_key(&cache_key)
                    }
                };
            if !cached_valid {
                let fingerprint = ssh_fingerprint_from_public(matched_pub_key).unwrap_or_else(|| {
                    B64.decode(target_blob)
                        .map(|b| format!("SHA256:{}", B64_NO_PAD.encode(Sha256::digest(&b))))
                        .unwrap_or_default()
                });
                let lang = crate::resolve_menu_locale(&settings.language);
                let reason = format_ssh_approval_reason(
                    lang,
                    &item.title,
                    &fingerprint,
                    effective_client_process,
                );
                core.session_verify_user_presence(Some(&reason))
                    .await
                    .map_err(|e| e.to_string())?;
                if approval_policy != "always" {
                    if let Ok(mut map) = ssh_approval_cache().lock() {
                        map.insert(cache_key, Instant::now());
                    }
                }
            }
        }

        core.session_touch_activity();
        let out = core
            .ssh_sign_openssh(&priv_key, &raw_data, flags)
            .map_err(|e| e.to_string())?;
        return Ok(json!({
            "signature": B64.encode(&out.raw_signature),
            "signatureBlob": B64.encode(&out.signature_blob),
            "algorithm": out.algorithm,
        }));
    }

    Err("No matching SSH private key found in unlocked vault".to_string())
}

#[cfg(unix)]
pub(super) async fn spawn_embedded_ssh_agent(app: AppHandle, sock_path: PathBuf, core: Arc<AppCore>) {
    if let Some(parent) = sock_path.parent() {
        let _ = std::fs::create_dir_all(parent);
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    let Ok(listener) = UnixListener::bind(&sock_path) else {
        return;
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
            eprintln!("[security] rejected ssh-agent.sock connection from foreign peer UID");
            continue;
        }
        let a = app.clone();
        let c = Arc::clone(&core);
        tokio::spawn(handle_ssh_agent_client(stream, a, c));
    }
}

#[cfg(unix)]
fn ssh_write_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(unix)]
fn ssh_read_string<'a>(slice: &mut &'a [u8]) -> Option<&'a [u8]> {
    if slice.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    *slice = &slice[4..];
    if slice.len() < len {
        return None;
    }
    let (head, tail) = slice.split_at(len);
    *slice = tail;
    Some(head)
}

#[cfg(unix)]
async fn handle_ssh_agent_client(
    mut stream: tokio::net::UnixStream,
    app: AppHandle,
    core: Arc<AppCore>,
) {
    const SSH_AGENT_FAILURE: u8 = 5;
    const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
    const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
    const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
    const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

    let peer_process = stream
        .peer_cred()
        .ok()
        .and_then(|c| c.pid())
        .and_then(|p| u32::try_from(p).ok())
        .and_then(resolve_peer_process_label);

    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > 256 * 1024 {
            break;
        }
        let mut body = vec![0u8; frame_len];
        if stream.read_exact(&mut body).await.is_err() {
            break;
        }
        let msg_type = body[0];
        let mut payload = &body[1..];

        let reply: Vec<u8> = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let agent_enabled = core
                    .app_settings_get()
                    .map(|s| s.ssh_agent_enabled)
                    .unwrap_or(false);
                if !agent_enabled {
                    let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out
                } else {
                    if core.session_get_state().status == AuthStatus::Locked {
                        let _ = try_biometric_unlock_for_ssh(
                            &app,
                            &core,
                            peer_process.as_deref(),
                        )
                        .await;
                    }
                    if core.session_get_state().status == AuthStatus::Unlocked {
                        core.session_touch_activity();
                    }
                    match core.ssh_list_identities() {
                        Ok(idents) => {
                            let mut entries: Vec<(Vec<u8>, String)> = Vec::new();
                            for ident in idents {
                                if let Some(b64_part) = ident.public_key.split_whitespace().nth(1) {
                                    if let Ok(blob) = B64.decode(b64_part) {
                                        entries.push((blob, ident.title));
                                    }
                                }
                            }
                            let mut out = Vec::new();
                            out.push(SSH_AGENT_IDENTITIES_ANSWER);
                            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
                            for (blob, comment) in entries {
                                ssh_write_string(&mut out, &blob);
                                ssh_write_string(&mut out, comment.as_bytes());
                            }
                            out
                        }
                        Err(_) => {
                            let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
                            out.extend_from_slice(&0u32.to_be_bytes());
                            out
                        }
                    }
                }
            }
            SSH_AGENTC_SIGN_REQUEST => {
                match (ssh_read_string(&mut payload), ssh_read_string(&mut payload)) {
                    (Some(key_blob), Some(data)) if !key_blob.is_empty() => {
                        let flags = if payload.len() >= 4 {
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        } else {
                            0
                        };
                        let req_params = json!({
                            "publicKeyBlob": B64.encode(key_blob),
                            "data": B64.encode(data),
                            "flags": flags,
                            "clientProcess": peer_process.as_deref(),
                        });
                        match rpc_ssh_sign_ed25519(
                            &app,
                            &core,
                            &req_params,
                            peer_process.as_deref(),
                        )
                        .await
                        {
                            Ok(val) => {
                                if let Some(blob_b64) =
                                    val.get("signatureBlob").and_then(|v| v.as_str())
                                {
                                    if let Ok(sig_blob) = B64.decode(blob_b64) {
                                        let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                                        ssh_write_string(&mut out, &sig_blob);
                                        out
                                    } else {
                                        vec![SSH_AGENT_FAILURE]
                                    }
                                } else if let Some(sig_b64) =
                                    val.get("signature").and_then(|v| v.as_str())
                                {
                                    if let Ok(raw_sig) = B64.decode(sig_b64) {
                                        let mut sig_blob = Vec::with_capacity(19 + raw_sig.len());
                                        ssh_write_string(&mut sig_blob, b"ssh-ed25519");
                                        ssh_write_string(&mut sig_blob, &raw_sig);
                                        let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                                        ssh_write_string(&mut out, &sig_blob);
                                        out
                                    } else {
                                        vec![SSH_AGENT_FAILURE]
                                    }
                                } else {
                                    vec![SSH_AGENT_FAILURE]
                                }
                            }
                            Err(_) => vec![SSH_AGENT_FAILURE],
                        }
                    }
                    _ => vec![SSH_AGENT_FAILURE],
                }
            }
            _ => vec![SSH_AGENT_FAILURE],
        };

        let mut frame = Vec::with_capacity(4 + reply.len());
        frame.extend_from_slice(&(reply.len() as u32).to_be_bytes());
        frame.extend_from_slice(&reply);
        if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
            break;
        }
    }
}
