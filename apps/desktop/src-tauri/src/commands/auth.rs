use super::*;

// --- Auth & Server ---

#[tauri::command]
pub async fn auth_check_server(
    state: State<'_, AppState>,
    server_url: String,
    allow_insecure_http: Option<bool>,
) -> Result<ServerCheckResult, CoreError> {
    state
        .core
        .auth_check_server_with_policy(&server_url, allow_insecure_http.unwrap_or(false))
        .await
}

#[tauri::command]
pub async fn auth_prelogin(
    state: State<'_, AppState>,
    server_url: String,
    email: String,
    allow_insecure_http: Option<bool>,
) -> Result<KdfConfig, CoreError> {
    state
        .core
        .auth_prelogin_with_policy(&server_url, &email, allow_insecure_http.unwrap_or(false))
        .await
}

#[tauri::command]
pub async fn auth_login(
    app: AppHandle,
    state: State<'_, AppState>,
    server_url: String,
    email: String,
    master_password: String,
    two_factor_code: Option<String>,
    two_factor_provider: Option<u8>,
    two_factor_remember: Option<bool>,
    allow_insecure_http: Option<bool>,
) -> Result<SessionState, CoreError> {
    let session = state
        .core
        .auth_login_full(
            &server_url,
            &email,
            &master_password,
            two_factor_code.as_deref(),
            two_factor_provider,
            two_factor_remember.unwrap_or(false),
            allow_insecure_http.unwrap_or(false),
        )
        .await?;
    emit_session_state(&app, &session, "login");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    apply_window_preferences(&app, &session);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn auth_send_email_two_factor(
    state: State<'_, AppState>,
    server_url: String,
    email: String,
    master_password: String,
    allow_insecure_http: Option<bool>,
) -> Result<(), CoreError> {
    state
        .core
        .auth_send_email_two_factor(
            &server_url,
            &email,
            &master_password,
            allow_insecure_http.unwrap_or(false),
        )
        .await
}

#[tauri::command]
pub async fn auth_recover_two_factor(
    state: State<'_, AppState>,
    server_url: String,
    email: String,
    master_password: String,
    recovery_code: String,
    allow_insecure_http: Option<bool>,
) -> Result<(), CoreError> {
    state
        .core
        .auth_recover_two_factor(
            &server_url,
            &email,
            &master_password,
            &recovery_code,
            allow_insecure_http.unwrap_or(false),
        )
        .await
}

#[tauri::command]
pub async fn auth_two_factor_device_status(state: State<'_, AppState>) -> Result<bool, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.auth_two_factor_device_status()).await?
}

#[tauri::command]
pub async fn auth_forget_two_factor_device(state: State<'_, AppState>) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.auth_forget_two_factor_device()).await?
}

pub(crate) fn build_webauthn_connector_url_with_callback(
    server_url: &str,
    challenge_json: &str,
    header_text: &str,
    btn_text: &str,
    btn_return_text: &str,
    allow_insecure_http: bool,
    callback_uri: &str,
) -> Result<String, CoreError> {
    let ep = VaultwardenClient::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
    let trimmed_challenge = challenge_json.trim();
    if trimmed_challenge.is_empty() {
        return Err(CoreError::Validation("缺少 WebAuthn 验证参数".to_string()));
    }
    let mut parsed_challenge: serde_json::Value = serde_json::from_str(trimmed_challenge)
        .map_err(|e| CoreError::Validation(format!("无效的 WebAuthn JSON 参数: {e}")))?;
    if !parsed_challenge.is_object() {
        return Err(CoreError::Validation("WebAuthn 参数格式无效".to_string()));
    }
    if parsed_challenge.get("challenge").is_none() {
        if let Some(pk) = parsed_challenge.get("publicKey").filter(|v| v.is_object()).cloned() {
            parsed_challenge = pk;
        }
    }
    if let Some(obj) = parsed_challenge.as_object_mut() {
        if obj
            .get("allowCredentials")
            .map(|v| v.is_null())
            .unwrap_or(true)
        {
            obj.insert(
                "allowCredentials".to_string(),
                serde_json::Value::Array(Vec::new()),
            );
        }
    }
    let normalized_challenge = parsed_challenge.to_string();

    let payload = serde_json::json!({
        "data": normalized_challenge,
        "headerText": header_text,
        "btnText": btn_text,
        "btnReturnText": btn_return_text,
        "mobile": true,
        "callbackUri": callback_uri,
    });
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let encoded_b64 = B64.encode(payload.to_string().as_bytes());
    let mut connector_url =
        Url::parse(&format!("{}/webauthn-mobile-connector.html", ep.web_vault_url))
            .map_err(|e| CoreError::Validation(format!("无效的服务器 URL: {e}")))?;
    connector_url
        .query_pairs_mut()
        .append_pair("v", "2")
        .append_pair("data", &encoded_b64);
    Ok(connector_url.to_string())
}

pub(crate) fn build_webauthn_connector_url(
    server_url: &str,
    challenge_json: &str,
    header_text: &str,
    btn_text: &str,
    btn_return_text: &str,
    allow_insecure_http: bool,
) -> Result<String, CoreError> {
    build_webauthn_connector_url_with_callback(
        server_url,
        challenge_json,
        header_text,
        btn_text,
        btn_return_text,
        allow_insecure_http,
        "keysmith://webauthn-callback",
    )
}

pub(crate) fn parse_webauthn_callback_url(url: &Url) -> Option<Result<String, String>> {
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "keysmith" && scheme != "bitwarden" {
        return None;
    }
    let host_matches = url
        .host_str()
        .map(|h| h.eq_ignore_ascii_case("webauthn-callback"))
        .unwrap_or(false);
    let path_matches = url
        .path()
        .trim_end_matches('/')
        .eq_ignore_ascii_case("/webauthn-callback");
    if !host_matches && !path_matches {
        return None;
    }
    for (k, v) in url.query_pairs() {
        if k == "data" && !v.trim().is_empty() {
            return Some(Ok(v.into_owned()));
        }
        if k == "error" && !v.trim().is_empty() {
            return Some(Err(v.into_owned()));
        }
    }
    Some(Err("WebAuthn 验证未返回凭据".to_string()))
}

pub fn emit_webauthn_callback_from_url(app: &AppHandle, url: &Url) -> bool {
    let Some(res) = parse_webauthn_callback_url(url) else {
        return false;
    };
    let payload = match res {
        Ok(token) => AuthWebauthnCallbackPayload {
            token: Some(token),
            error: None,
            cancelled: false,
        },
        Err(err) => AuthWebauthnCallbackPayload {
            token: None,
            error: Some(err),
            cancelled: false,
        },
    };
    let _ = app.emit_to("main", EVENT_AUTH_WEBAUTHN_CALLBACK, payload);
    if let Some(win) = app.get_webview_window("webauthn-2fa") {
        let _ = win.destroy();
    }
    show_main_window(app);
    true
}

#[tauri::command]
pub async fn auth_open_webauthn_window(
    app: AppHandle,
    server_url: String,
    challenge_json: String,
    header_text: String,
    btn_text: String,
    btn_return_text: String,
    allow_insecure_http: Option<bool>,
) -> Result<(), CoreError> {
    let url_str = build_webauthn_connector_url(
        &server_url,
        &challenge_json,
        &header_text,
        &btn_text,
        &btn_return_text,
        allow_insecure_http.unwrap_or(false),
    )?;
    let parsed_url = Url::parse(&url_str)
        .map_err(|e| CoreError::Validation(format!("构造 WebAuthn 连接页地址失败: {e}")))?;

    if let Some(existing) = app.get_webview_window("webauthn-2fa") {
        let _ = existing.destroy();
    }

    let completed = Arc::new(AtomicBool::new(false));
    let nav_completed = Arc::clone(&completed);
    let nav_app = app.clone();

    let win = WebviewWindowBuilder::new(&app, "webauthn-2fa", WebviewUrl::External(parsed_url))
        .title("Keysmith WebAuthn")
        .inner_size(520.0, 620.0)
        .resizable(true)
        .center()
        .on_navigation(move |url| {
            if let Some(res) = parse_webauthn_callback_url(url) {
                if !nav_completed.swap(true, Ordering::SeqCst) {
                    let payload = match res {
                        Ok(token) => AuthWebauthnCallbackPayload {
                            token: Some(token),
                            error: None,
                            cancelled: false,
                        },
                        Err(err) => AuthWebauthnCallbackPayload {
                            token: None,
                            error: Some(err),
                            cancelled: false,
                        },
                    };
                    let _ = nav_app.emit_to("main", EVENT_AUTH_WEBAUTHN_CALLBACK, payload);
                    let app_close = nav_app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Some(w) = app_close.get_webview_window("webauthn-2fa") {
                            let _ = w.destroy();
                        }
                        show_main_window(&app_close);
                    });
                }
                return false;
            }
            true
        })
        .build()
        .map_err(|e| CoreError::Internal(format!("打开 WebAuthn 验证窗口失败: {e}")))?;

    let evt_completed = completed;
    let evt_app = app.clone();
    win.on_window_event(move |event| {
        if let WindowEvent::Destroyed = event {
            if !evt_completed.swap(true, Ordering::SeqCst) {
                let _ = evt_app.emit_to(
                    "main",
                    EVENT_AUTH_WEBAUTHN_CALLBACK,
                    AuthWebauthnCallbackPayload {
                        token: None,
                        error: None,
                        cancelled: true,
                    },
                );
                show_main_window(&evt_app);
            }
        }
    });

    activate_app_foreground(&app);
    let _ = win.show();
    let _ = win.set_focus();
    Ok(())
}

#[tauri::command]
pub async fn auth_open_webauthn_external(
    app: AppHandle,
    server_url: String,
    challenge_json: String,
    header_text: String,
    btn_text: String,
    btn_return_text: String,
    allow_insecure_http: Option<bool>,
) -> Result<(), CoreError> {
    #[cfg(target_os = "macos")]
    {
        let url_str = build_webauthn_connector_url_with_callback(
            &server_url,
            &challenge_json,
            &header_text,
            &btn_text,
            &btn_return_text,
            allow_insecure_http.unwrap_or(false),
            "bitwarden://webauthn-callback",
        )?;
        if crate::macos::start_webauthn_auth_session(app.clone(), &url_str, "bitwarden")? {
            return Ok(());
        }
        app.opener()
            .open_url(&url_str, None::<&str>)
            .map_err(|e| CoreError::Internal(format!("无法拉起系统浏览器进行 WebAuthn 验证: {e}")))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let url_str = build_webauthn_connector_url(
            &server_url,
            &challenge_json,
            &header_text,
            &btn_text,
            &btn_return_text,
            allow_insecure_http.unwrap_or(false),
        )?;
        app.opener()
            .open_url(&url_str, None::<&str>)
            .map_err(|e| CoreError::Internal(format!("无法拉起系统浏览器进行 WebAuthn 验证: {e}")))
    }
}

#[tauri::command]
pub async fn auth_register(
    app: AppHandle,
    state: State<'_, AppState>,
    server_url: String,
    email: String,
    name: String,
    master_password: String,
    kdf_config: Option<KdfConfig>,
    allow_insecure_http: Option<bool>,
) -> Result<SessionState, CoreError> {
    let session = state
        .core
        .auth_register_with_policy(
            &server_url,
            &email,
            &name,
            &master_password,
            kdf_config,
            allow_insecure_http.unwrap_or(false),
        )
        .await?;
    emit_session_state(&app, &session, "register");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    apply_window_preferences(&app, &session);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn auth_logout(
    app: AppHandle,
    state: State<'_, AppState>,
    clear_local_cache: Option<bool>,
) -> Result<(), CoreError> {
    crate::ipc_socket::clear_ssh_approval_cache();
    destroy_floating_windows_and_wipe(&app);
    state
        .core
        .auth_logout(clear_local_cache.unwrap_or(false))
        .await?;
    let next_state = state.core.session_get_state();
    poke_signalr(&state);
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    emit_session_state(&app, &next_state, "logout");
    Ok(())
}

// --- Multi-account ---

#[tauri::command]
pub async fn account_list(state: State<'_, AppState>) -> Result<Vec<AccountSummaryDto>, CoreError> {
    let core = Arc::clone(&state.core);
    let accounts = run_blocking(move || core.account_list()).await??;
    Ok(accounts
        .into_iter()
        .map(|a| AccountSummaryDto {
            account_id: a.id.clone(),
            id: a.id,
            mode: a.mode,
            email: a.email,
            display_name: a.display_name,
            server_url: a.server_url,
            is_active: a.is_active,
            kdf_type: a.kdf_type,
            last_sync_at: a.last_sync_at,
        })
        .collect())
}

#[tauri::command]
pub async fn account_switch(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
) -> Result<SessionState, CoreError> {
    crate::ipc_socket::clear_ssh_approval_cache();
    destroy_floating_windows_and_wipe(&app);
    let core = Arc::clone(&state.core);
    let session = run_blocking(move || core.account_switch(&account_id)).await??;
    emit_session_state(&app, &session, "account_switch");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    apply_window_preferences(&app, &session);
    let _ = update_global_shortcut(&app, &session.quick_access_shortcut);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn account_remove(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: String,
    clear_local_cache: Option<bool>,
) -> Result<SessionState, CoreError> {
    let before = state.core.session_get_state();
    let removing_active =
        before.mode == AccountMode::Cloud && before.account_id == account_id.trim();
    if removing_active {
        crate::ipc_socket::clear_ssh_approval_cache();
        destroy_floating_windows_and_wipe(&app);
    }
    let core = Arc::clone(&state.core);
    let clear_cache = clear_local_cache.unwrap_or(true);
    let session = run_blocking(move || core.account_remove(&account_id, clear_cache)).await??;
    if removing_active {
        emit_session_state(&app, &session, "account_remove");
        let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
        apply_window_preferences(&app, &session);
        let _ = update_global_shortcut(&app, &session.quick_access_shortcut);
        poke_signalr(&state);
    }
    Ok(session)
}

// --- Session ---

#[tauri::command]
pub async fn session_get_state(state: State<'_, AppState>) -> Result<SessionState, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.session_get_state()).await
}

#[tauri::command]
pub async fn session_update_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: SessionPreferencesPatch,
) -> Result<SessionState, CoreError> {
    let prev_state = state.core.session_get_state();
    let prev_shortcut = prev_state.quick_access_shortcut;
    let prev_launch = prev_state.launch_at_login;
    let shortcut_changed = patch.quick_access_shortcut.clone();
    let launch_changed = patch.launch_at_login;
    let travel_changed = patch.travel_mode;

    if let Some(ref next_shortcut) = shortcut_changed {
        if let Err(err) = update_global_shortcut(&app, next_shortcut) {
            let _ = update_global_shortcut(&app, &prev_shortcut);
            return Err(err);
        }
    }

    if let Some(enabled) = launch_changed {
        if let Err(err) = run_blocking(move || set_launch_at_login(enabled)).await? {
            if shortcut_changed.is_some() {
                let _ = update_global_shortcut(&app, &prev_shortcut);
            }
            return Err(err);
        }
    }

    let core = Arc::clone(&state.core);
    let session = match run_blocking(move || core.session_update_preferences(patch)).await? {
        Ok(s) => s,
        Err(err) => {
            if shortcut_changed.is_some() {
                let _ = update_global_shortcut(&app, &prev_shortcut);
            }
            if launch_changed.is_some() {
                let _ = run_blocking(move || set_launch_at_login(prev_launch)).await;
            }
            return Err(err);
        }
    };
    if let Some(travel_enabled) = travel_changed {
        emit_data_changed(&app, true, Vec::new(), Vec::new());
        let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
        if !travel_enabled {
            let app_c = app.clone();
            let core_c = Arc::clone(&state.core);
            tauri::async_runtime::spawn(async move {
                if core_c.sync_now().await.is_ok() {
                    emit_data_changed(&app_c, true, Vec::new(), Vec::new());
                    let _ = app_c.emit(EVENT_SYNC_STATUS, core_c.sync_get_status());
                }
            });
        }
    }
    apply_window_preferences(&app, &session);
    Ok(session)
}

#[tauri::command]
pub async fn session_unlock_password(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
) -> Result<SessionState, CoreError> {
    let session = state.core.session_unlock_password(&master_password).await?;
    emit_session_state(&app, &session, "password");
    apply_window_preferences(&app, &session);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn session_unlock_biometric(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SessionState, CoreError> {
    let session = state.core.session_unlock_biometric().await?;
    emit_session_state(&app, &session, "biometric");
    apply_window_preferences(&app, &session);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn session_enable_pin(
    app: AppHandle,
    state: State<'_, AppState>,
    pin: String,
    require_master_password_on_restart: bool,
) -> Result<SessionState, CoreError> {
    let session = state
        .core
        .session_enable_pin(&pin, require_master_password_on_restart)
        .await?;
    emit_session_state(&app, &session, "pin_updated");
    Ok(session)
}

#[tauri::command]
pub async fn session_disable_pin(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SessionState, CoreError> {
    let core = Arc::clone(&state.core);
    let session = run_blocking(move || core.session_disable_pin()).await??;
    emit_session_state(&app, &session, "pin_updated");
    Ok(session)
}

#[tauri::command]
pub async fn session_unlock_pin(
    app: AppHandle,
    state: State<'_, AppState>,
    pin: String,
) -> Result<SessionState, CoreError> {
    let session = state.core.session_unlock_pin(&pin).await?;
    emit_session_state(&app, &session, "pin");
    apply_window_preferences(&app, &session);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn session_lock(
    app: AppHandle,
    state: State<'_, AppState>,
    reason: Option<String>,
) -> Result<(), CoreError> {
    crate::ipc_socket::clear_ssh_approval_cache();
    destroy_floating_windows_and_wipe(&app);
    let r = reason.unwrap_or_else(|| "manual".to_string());
    let core = Arc::clone(&state.core);
    let r_clone = r.clone();
    run_blocking(move || core.session_lock(&r_clone)).await??;
    poke_signalr(&state);
    let _ = app.emit(
        EVENT_SESSION_STATE_CHANGED,
        SessionStateChangedPayload {
            status: "Locked".to_string(),
            reason: Some(r),
        },
    );
    Ok(())
}

#[tauri::command]
pub async fn session_touch_activity(state: State<'_, AppState>) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.session_touch_activity()).await
}


// --- Account Profile ---

#[tauri::command]
pub async fn account_update_profile(
    state: State<'_, AppState>,
    display_name: String,
) -> Result<AccountProfileResponse, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.account_update_profile(&display_name)).await?
}

