use super::*;

#[tauri::command]
pub async fn autofill_auto_type(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    mode: Option<String>,
    submit: Option<bool>,
) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    let item = run_blocking(move || core.item_get(&item_id))
        .await??
        .ok_or_else(|| CoreError::NotFound("未找到目标凭据条目".to_string()))?;

    let all_fields: Vec<_> = item
        .payload
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .collect();
    let username = all_fields
        .iter()
        .find(|f| {
            (f.purpose == Some(FieldPurpose::Username) || f.field_type == FieldType::Email)
                && !f.value.trim().is_empty()
        })
        .map(|f| f.value.clone());
    let password = all_fields
        .iter()
        .find(|f| {
            (f.purpose == Some(FieldPurpose::Password) || f.field_type == FieldType::Password)
                && !f.value.is_empty()
        })
        .map(|f| f.value.clone());
    let totp = all_fields
        .iter()
        .find(|f| {
            (f.purpose == Some(FieldPurpose::Totp) || f.field_type == FieldType::Totp)
                && !f.value.trim().is_empty()
        })
        .and_then(|f| state.core.totp_compute(&f.value).ok())
        .map(|c| c.code);

    let mode_norm = mode
        .as_deref()
        .unwrap_or("credentials")
        .trim()
        .to_ascii_lowercase();
    let mut steps = Vec::new();
    match mode_norm.as_str() {
        "username" => {
            let u = username.ok_or_else(|| CoreError::Validation("该条目没有可键入的用户名".to_string()))?;
            steps.push(AutoTypeStep::Text(u));
        }
        "password" => {
            let p = password.ok_or_else(|| CoreError::Validation("该条目没有可键入的密码".to_string()))?;
            steps.push(AutoTypeStep::Text(p));
        }
        "totp" => {
            let t = totp.ok_or_else(|| CoreError::Validation("该条目未配置动态验证码 (2FA)".to_string()))?;
            steps.push(AutoTypeStep::Text(t));
        }
        _ => match (username, password) {
            (Some(u), Some(p)) => {
                steps.push(AutoTypeStep::Text(u));
                steps.push(AutoTypeStep::Tab);
                steps.push(AutoTypeStep::Text(p));
            }
            (None, Some(p)) => {
                steps.push(AutoTypeStep::Text(p));
            }
            (Some(u), None) => {
                steps.push(AutoTypeStep::Text(u));
            }
            (None, None) => {
                return Err(CoreError::Validation(
                    "该条目没有可自动键入的用户名或密码".to_string(),
                ));
            }
        },
    }
    if submit.unwrap_or(true) {
        steps.push(AutoTypeStep::Enter);
    }

    if let Some(win) = app.get_webview_window("quick-access") {
        let _ = win.hide();
    }
    state.core.session_touch_activity();

    run_blocking(move || auto_type_sequence(&steps)).await?
}


#[tauri::command]
pub async fn clipboard_copy_secret(
    state: State<'_, AppState>,
    text: String,
    label: String,
    is_sensitive: bool,
) -> Result<(), CoreError> {
    state.core.session_touch_activity();
    let core = Arc::clone(&state.core);
    run_blocking(move || core.clipboard_copy_secret(&text, &label, is_sensitive)).await?
}

#[tauri::command]
pub async fn clipboard_clear_now(state: State<'_, AppState>) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.clipboard_clear_now()).await?
}

#[tauri::command]
pub async fn clipboard_read_image_base64() -> Result<Option<String>, CoreError> {
    run_blocking(macos_read_image_b64).await
}


// --- Window, System & Update Commands ---

#[tauri::command]
pub async fn window_main_ready(
    app: AppHandle,
    state: State<'_, AppState>,
    window: WebviewWindow,
) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    let session = run_blocking(move || core.session_get_state()).await?;
    apply_window_preferences(&app, &session);
    set_main_window_compact(&app, session.status == AuthStatus::Locked);
    let start_hidden = state
        .start_hidden_in_background
        .swap(false, Ordering::SeqCst);
    state
        .main_window_initial_show_done
        .store(true, Ordering::SeqCst);
    if start_hidden {
        set_app_dock_visible(&app, false);
        return Ok(());
    }
    set_app_dock_visible(&app, true);
    let _ = window.show();
    let _ = window.set_focus();
    Ok(())
}

#[tauri::command]
pub async fn window_set_compact_lock(app: AppHandle, compact: bool) -> Result<(), CoreError> {
    set_main_window_compact(&app, compact);
    Ok(())
}

#[tauri::command]
pub async fn window_open_large_type(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
    value: String,
) -> Result<(), CoreError> {
    {
        let mut guard = state
            .large_type_payload
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((mut old_l, mut old_v)) = guard.take() {
            old_l.zeroize();
            old_v.zeroize();
        }
        *guard = Some((Zeroizing::new(label.clone()), Zeroizing::new(value.clone())));
    }

    let payload = LargeTypePayload { label, value };

    if let Some(win) = app.get_webview_window("large-type") {
        configure_floating_rounded_window(&win);
        activate_app_foreground(&app);
        let _ = win.show();
        let _ = win.set_focus();
        let _ = app.emit_to("large-type", EVENT_LARGE_TYPE_UPDATED, payload);
        return Ok(());
    }

    let session = state.core.session_get_state();
    let win = WebviewWindowBuilder::new(
        &app,
        "large-type",
        WebviewUrl::App("index.html?window=large-type".into()),
    )
    .title("Keysmith Large Type")
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .visible_on_all_workspaces(true)
    .inner_size(760.0, 340.0)
    .resizable(true)
    .center()
    .build()
    .map_err(|e| CoreError::Internal(format!("创建 Large Type 窗口失败: {e}")))?;

    configure_floating_rounded_window(&win);
    set_window_screen_capture_protection(&win, session.screen_capture_protected);

    let app_handle = app.clone();
    win.on_window_event(move |event| {
        if let WindowEvent::Destroyed = event {
            if let Some(st) = app_handle.try_state::<AppState>() {
                wipe_large_type_payload(&st);
            }
        }
    });

    activate_app_foreground(&app);
    let _ = win.show();
    let _ = win.set_focus();
    let _ = app.emit_to("large-type", EVENT_LARGE_TYPE_UPDATED, payload);
    Ok(())
}

#[tauri::command]
pub async fn window_close_large_type(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    wipe_large_type_payload(&state);
    if let Some(win) = app.get_webview_window("large-type") {
        let _ = win.close();
    }
    Ok(())
}

#[tauri::command]
pub async fn window_set_large_type_pin(
    app: AppHandle,
    state: State<'_, AppState>,
    pinned: bool,
) -> Result<(), CoreError> {
    state.large_type_pinned.store(pinned, Ordering::SeqCst);
    if let Some(win) = app.get_webview_window("large-type") {
        win.set_always_on_top(pinned)
            .map_err(|e| CoreError::Internal(format!("设置窗口置顶失败: {e}")))?;
    }
    Ok(())
}

#[tauri::command]
pub async fn large_type_get_payload(
    state: State<'_, AppState>,
) -> Result<Option<LargeTypePayload>, CoreError> {
    let guard = state
        .large_type_payload
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Ok(guard.as_ref().map(|(label, value)| LargeTypePayload {
        label: label.to_string(),
        value: value.to_string(),
    }))
}

#[tauri::command]
pub async fn window_toggle_quick_access(app: AppHandle) -> Result<(), CoreError> {
    toggle_quick_access_window(&app)
}

#[tauri::command]
pub async fn window_open_generator(app: AppHandle) -> Result<(), CoreError> {
    show_generator_window(&app)
}

#[tauri::command]
pub async fn window_toggle_generator(app: AppHandle) -> Result<(), CoreError> {
    toggle_generator_window(&app)
}

#[tauri::command]
pub async fn window_close_generator(app: AppHandle) -> Result<(), CoreError> {
    if let Some(win) = app.get_webview_window("generator") {
        let _ = win.close();
    }
    Ok(())
}

#[tauri::command]
pub async fn window_hide_quick_access(app: AppHandle) -> Result<(), CoreError> {
    if let Some(win) = app.get_webview_window("quick-access") {
        let _ = win.hide();
    }
    Ok(())
}

#[tauri::command]
pub async fn window_focus_main_item(
    app: AppHandle,
    item_id: String,
) -> Result<(), CoreError> {
    if let Some(win) = app.get_webview_window("quick-access") {
        let _ = win.hide();
    }
    show_main_window(&app);
    let _ = app.emit_to(
        "main",
        EVENT_UI_FOCUS_ITEM,
        UiFocusItemPayload { item_id },
    );
    Ok(())
}

#[tauri::command]
pub async fn system_open_url(app: AppHandle, url: String) -> Result<(), CoreError> {
    let parsed = Url::parse(url.trim())
        .map_err(|e| CoreError::Validation(format!("无效 URL: {e}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(CoreError::Validation(format!(
                "出于安全限制，仅允许打开 http/https 链接，拒绝协议: {other}"
            )))
        }
    }
    app.opener()
        .open_url(parsed.as_str(), None::<&str>)
        .map_err(|e| CoreError::Internal(format!("打开外部链接失败: {e}")))
}

#[tauri::command]
pub async fn browser_integration_status(
    app: AppHandle,
) -> Result<crate::nmh::BrowserIntegrationStatus, CoreError> {
    let res_dir = app.path().resource_dir().ok();
    run_blocking(move || crate::nmh::auto_install_nmh_for_detected_browsers(res_dir.as_deref(), &[])).await
}

#[tauri::command]
pub async fn browser_integration_configure(
    app: AppHandle,
    extra_extension_id: Option<String>,
) -> Result<crate::nmh::BrowserIntegrationStatus, CoreError> {
    let res_dir = app.path().resource_dir().ok();
    let extras: Vec<String> = extra_extension_id
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    run_blocking(move || {
        crate::nmh::auto_install_nmh_for_detected_browsers(res_dir.as_deref(), &extras)
    })
    .await
}

#[tauri::command]
pub async fn browser_open_extension_folder(app: AppHandle) -> Result<String, CoreError> {
    let res_dir = app.path().resource_dir().ok();
    let dir = run_blocking(move || crate::nmh::sync_bundled_extension_dir(res_dir.as_deref()))
        .await?
        .ok_or_else(|| CoreError::NotFound("未找到浏览器扩展目录".to_string()))?;
    let path_str = dir.to_string_lossy().to_string();
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(&path_str);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer");
        c.arg(&path_str);
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(&path_str);
        c
    };
    cmd.spawn()
        .map_err(|e| CoreError::Internal(format!("无法打开扩展目录: {e}")))?;
    Ok(path_str)
}


#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformCapabilities {
    pub os: &'static str,
    pub has_tray_host: bool,
    pub supports_vibrancy: bool,
    pub polkit_policy_installed: bool,
    pub custom_window_chrome: bool,
}

#[tauri::command]
pub async fn platform_get_capabilities() -> PlatformCapabilities {
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };

    #[cfg(target_os = "linux")]
    let has_tray_host = crate::linux_native::has_tray_watcher();
    #[cfg(not(target_os = "linux"))]
    let has_tray_host = true;

    #[cfg(target_os = "linux")]
    let polkit_policy_installed = crate::linux_native::is_polkit_policy_installed();
    #[cfg(not(target_os = "linux"))]
    let polkit_policy_installed = true;

    PlatformCapabilities {
        os,
        has_tray_host,
        supports_vibrancy: cfg!(target_os = "macos"),
        polkit_policy_installed,
        custom_window_chrome: !cfg!(target_os = "macos"),
    }
}

#[tauri::command]
pub fn app_quit(app: AppHandle, state: State<'_, AppState>) {
    let _ = state.core.checkpoint_storage();
    app.exit(0);
}

fn resolve_updater_pubkey(app: &AppHandle) -> Option<String> {
    option_env!("KEYSMITH_UPDATER_PUBKEY")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("KEYSMITH_UPDATER_PUBKEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            app.config()
                .plugins
                .0
                .get("updater")
                .and_then(|v| v.get("pubkey"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

fn resolve_updater_endpoint(version: Option<&str>) -> Result<Url, CoreError> {
    let raw = match version.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => {
            let clean = v.trim_start_matches(['v', 'V']);
            format!("https://github.com/chrisyer/Keysmith/releases/download/v{clean}/latest.json")
        }
        None => {
            "https://github.com/chrisyer/Keysmith/releases/latest/download/latest.json".to_string()
        }
    };
    Url::parse(&raw).map_err(|e| CoreError::Internal(format!("更新地址无效: {e}")))
}

#[tauri::command]
pub async fn app_check_update_info(app: AppHandle) -> Result<AppUpdateInfo, CoreError> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    match check_github_latest_release("chrisyer/Keysmith", &current).await {
        Ok(mut info) => {
            if info.update_available {
                if let Some(pubkey) = resolve_updater_pubkey(&app) {
                    if let Ok(endpoint) = resolve_updater_endpoint(info.latest_version.as_deref()) {
                        #[cfg(desktop)]
                        {
                            use tauri_plugin_updater::UpdaterExt;
                            if let Ok(builder) =
                                app.updater_builder().pubkey(pubkey).endpoints(vec![endpoint])
                            {
                                if let Ok(updater) = builder.build() {
                                    if let Ok(Some(_)) = updater.check().await {
                                        info.can_auto_install = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(info)
        }
        Err(err) => Ok(AppUpdateInfo {
            current_version: current.clone(),
            latest_version: Some(current),
            update_available: false,
            release_url: Some("https://github.com/chrisyer/Keysmith/releases/latest".to_string()),
            notes: Some(err.to_string()),
            checked_at: Some(keysmith_core::passkey::now_rfc3339()),
            can_auto_install: false,
        }),
    }
}

#[tauri::command]
pub async fn app_install_update(
    app: AppHandle,
    version: Option<String>,
) -> Result<(), CoreError> {
    #[cfg(not(desktop))]
    {
        let _ = (app, version);
        return Err(CoreError::Validation("当前平台不支持应用内自动更新".to_string()));
    }
    #[cfg(desktop)]
    {
        use tauri_plugin_updater::UpdaterExt;
        let pubkey = resolve_updater_pubkey(&app).ok_or_else(|| {
            CoreError::Validation(
                "当前构建未配置自动更新签名公钥，请前往 GitHub Releases 手动下载更新".to_string(),
            )
        })?;
        let endpoint = resolve_updater_endpoint(version.as_deref())?;
        let updater = app
            .updater_builder()
            .pubkey(pubkey)
            .endpoints(vec![endpoint])
            .map_err(|e| CoreError::Network(format!("初始化更新器失败: {e}")))?
            .build()
            .map_err(|e| CoreError::Network(format!("构建更新器失败: {e}")))?;

        let Some(update) = updater
            .check()
            .await
            .map_err(|e| CoreError::Network(format!("检查更新包失败: {e}")))?
        else {
            return Err(CoreError::NotFound(
                "未找到适用于当前系统的已签名更新包，请前往 Releases 页面下载".to_string(),
            ));
        };

        let _ = app.emit(
            EVENT_UPDATER_PROGRESS,
            UpdaterProgressPayload {
                stage: "downloading".to_string(),
                downloaded: 0,
                total: None,
                percent: Some(0),
                message: None,
            },
        );

        let app_dl = app.clone();
        let mut downloaded_bytes: u64 = 0;
        let app_fin = app.clone();
        update
            .download_and_install(
                move |chunk_len, content_len| {
                    downloaded_bytes = downloaded_bytes.saturating_add(chunk_len as u64);
                    let percent = content_len.and_then(|total| {
                        if total > 0 {
                            Some(((downloaded_bytes.saturating_mul(100) / total).min(100)) as u8)
                        } else {
                            None
                        }
                    });
                    let _ = app_dl.emit(
                        EVENT_UPDATER_PROGRESS,
                        UpdaterProgressPayload {
                            stage: "downloading".to_string(),
                            downloaded: downloaded_bytes,
                            total: content_len,
                            percent,
                            message: None,
                        },
                    );
                },
                move || {
                    let _ = app_fin.emit(
                        EVENT_UPDATER_PROGRESS,
                        UpdaterProgressPayload {
                            stage: "installing".to_string(),
                            downloaded: 0,
                            total: None,
                            percent: Some(100),
                            message: None,
                        },
                    );
                },
            )
            .await
            .map_err(|e| CoreError::Network(format!("下载或安装更新失败: {e}")))?;

        let _ = app.emit(
            EVENT_UPDATER_PROGRESS,
            UpdaterProgressPayload {
                stage: "relaunching".to_string(),
                downloaded: 0,
                total: None,
                percent: Some(100),
                message: None,
            },
        );
        #[cfg(target_os = "windows")]
        crate::windows_native::release_single_instance_mutex();
        #[cfg(target_os = "linux")]
        crate::linux_native::release_single_instance_lock();
        app.restart();
    }
}

#[tauri::command]
pub async fn app_settings_get(state: State<'_, AppState>) -> Result<AppSettings, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.app_settings_get()).await?
}

#[tauri::command]
pub async fn app_settings_update(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: AppSettingsPatch,
) -> Result<AppSettings, CoreError> {
    let lang_changed = patch.language.is_some();
    let theme_changed = patch.theme.is_some();
    let sync_mode_changed = patch.sync_mode.is_some();
    let macos_fallback_changed = patch.macos_login_keychain_fallback.is_some();
    let equiv_domains_to_push = patch.custom_equivalent_domains.clone();
    let clear_ssh_cache = patch.ssh_approval_policy.as_deref() == Some("always");
    let core = Arc::clone(&state.core);
    let mut updated = run_blocking(move || core.app_settings_update(patch)).await??;
    if let Some(groups) = equiv_domains_to_push {
        if state.core.push_equivalent_domains(groups).await.is_ok() {
            if let Ok(refreshed) = state.core.app_settings_get() {
                updated = refreshed;
            }
        }
    }
    if clear_ssh_cache {
        crate::ipc_socket::clear_ssh_approval_cache();
    }
    if lang_changed {
        let _ = crate::refresh_localized_menus(&app, &updated.language);
    }
    if theme_changed {
        apply_window_theme(&app, &updated.theme);
        let session = state.core.session_get_state();
        if session.vibrancy_enabled {
            if let Some(main_win) = app.get_webview_window("main") {
                apply_window_vibrancy(&main_win, true);
            }
        }
    }
    if sync_mode_changed {
        poke_signalr(&state);
        let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    }
    if macos_fallback_changed {
        emit_session_state(&app, &state.core.session_get_state(), "settings");
    }
    let _ = app.emit(EVENT_UI_SETTINGS_CHANGED, &updated);
    Ok(updated)
}

fn open_dir_in_file_manager(dir: &std::path::Path) -> Result<String, CoreError> {
    let path_str = dir.to_string_lossy().to_string();
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(&path_str);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer");
        c.arg(&path_str);
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(&path_str);
        c
    };
    cmd.spawn()
        .map_err(|e| CoreError::Internal(format!("无法打开日志目录: {e}")))?;
    Ok(path_str)
}

#[tauri::command]
pub async fn debug_log_get_status(
    state: State<'_, AppState>,
) -> Result<DebugLogStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.debug_log_status()).await?
}

#[tauri::command]
pub async fn debug_log_read_tail(
    state: State<'_, AppState>,
    max_bytes: Option<usize>,
) -> Result<String, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.debug_log_read_tail(max_bytes)).await?
}

#[tauri::command]
pub async fn debug_log_clear(
    state: State<'_, AppState>,
) -> Result<DebugLogStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.debug_log_clear()).await?
}

#[tauri::command]
pub async fn debug_log_open_folder(
    state: State<'_, AppState>,
) -> Result<String, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        let dir = core.debug_log_dir()?;
        std::fs::create_dir_all(&dir)
            .map_err(|e| CoreError::Storage(format!("创建日志目录失败: {e}")))?;
        keysmith_core::storage::harden_dir_permissions(&dir);
        open_dir_in_file_manager(&dir)
    })
    .await?
}
