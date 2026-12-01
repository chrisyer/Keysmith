use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use keysmith_core::crypto::KdfConfig;
use keysmith_core::domain::{
    AccountMode, AccountProfileResponse, AppSettings, AppSettingsPatch, AppUpdateInfo,
    AttachmentDownloadResult, AuthStatus, ExportResult, FieldPurpose, FieldType,
    GeneratorHistoryEntry, GeneratorOptions, GeneratorResult, GitSshSigningStatus,
    ImportPreviewResult, ImportSummary, ItemAttachment, ItemDetail, ItemDraft, ItemFilter,
    ItemStats, ItemSummary, LocalSnapshotInfo, LocalSyncResult, LocalVaultChangeCredentialsInput,
    LocalVaultCreateInput, LocalVaultHeaderInfo, LocalVaultOpenInput, LocalVaultProfile,
    OrganizationInfo, SendCreateFileInput, SendCreateTextInput, SendItem, SendUpdateInput,
    ServerCheckResult, SessionPreferencesPatch, SessionState, SshAgentStatus, SshConfigFixResult,
    SshKeyPair, SyncStateKind, SyncStatus, TotpCode, Vault, WatchtowerFlagsPatch, WatchtowerReport,
};
use keysmith_core::error::CoreError;
use keysmith_core::local_vault::schema::LocalItemHistoryEntry;
use keysmith_core::protocol::{check_github_latest_release, VaultwardenClient};
use keysmith_core::session::VaultExportOptions;
use keysmith_core::AppCore;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_global_shortcut::GlobalShortcutExt;
use tauri_plugin_opener::OpenerExt;
use tokio::sync::watch;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::events::{
    AuthWebauthnCallbackPayload, LargeTypePayload, SessionStateChangedPayload,
    SyncDataChangedPayload, UiFocusItemPayload, UpdaterProgressPayload,
    EVENT_AUTH_WEBAUTHN_CALLBACK, EVENT_LARGE_TYPE_UPDATED, EVENT_SESSION_STATE_CHANGED,
    EVENT_SYNC_DATA_CHANGED, EVENT_SYNC_STATUS, EVENT_UI_FOCUS_ITEM, EVENT_UI_SETTINGS_CHANGED,
    EVENT_UI_WINDOW_SHOWN, EVENT_UPDATER_PROGRESS,
};
use crate::macos::{
    activate_app_foreground, apply_window_vibrancy, auto_type_sequence,
    clipboard_read_image_png_base64 as macos_read_image_b64, configure_floating_rounded_window,
    record_frontmost_external_app, set_launch_at_login, set_window_screen_capture_protection,
    AutoTypeStep,
};

pub struct AppState {
    pub core: Arc<AppCore>,
    pub large_type_payload: Mutex<Option<(Zeroizing<String>, Zeroizing<String>)>>,
    pub large_type_pinned: AtomicBool,
    pub quick_access_pinned: AtomicBool,
    pub quick_access_last_shown_ms: AtomicU64,
    pub signalr_poke: watch::Sender<u64>,
    pub sync_poke: watch::Sender<u64>,
    pub saved_main_logical_size: Mutex<Option<(f64, f64)>>,
    pub main_window_compact: AtomicBool,
    pub pending_open_path: Mutex<Option<String>>,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummaryDto {
    pub id: String,
    pub account_id: String,
    pub mode: AccountMode,
    pub email: String,
    pub display_name: String,
    pub server_url: String,
    pub is_active: bool,
    pub kdf_type: String,
    pub last_sync_at: String,
}

pub fn set_main_window_compact(app: &AppHandle, compact: bool) {
    let (Some(win), Some(state)) = (app.get_webview_window("main"), app.try_state::<AppState>()) else {
        return;
    };
    if compact {
        if !state.main_window_compact.swap(true, Ordering::SeqCst) {
            if let (Ok(phys), Ok(scale)) = (win.inner_size(), win.scale_factor()) {
                let scale = if scale > 0.0 { scale } else { 1.0 };
                let logical_w = (phys.width as f64) / scale;
                let logical_h = (phys.height as f64) / scale;
                if logical_w >= 900.0 && logical_h >= 580.0 {
                    if let Ok(mut guard) = state.saved_main_logical_size.lock() {
                        *guard = Some((logical_w, logical_h));
                    }
                }
            }
            let _ = win.set_min_size(Some(tauri::LogicalSize::new(370.0_f64, 440.0_f64)));
            let _ = win.set_size(tauri::LogicalSize::new(400.0_f64, 480.0_f64));
            let _ = win.center();
        }
    } else if state.main_window_compact.swap(false, Ordering::SeqCst) {
        let (w, h) = state
            .saved_main_logical_size
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or((1240.0, 800.0));
        let _ = win.set_min_size(Some(tauri::LogicalSize::new(920.0_f64, 600.0_f64)));
        let _ = win.set_size(tauri::LogicalSize::new(w, h));
        let _ = win.center();
    }
}

pub fn emit_session_state(app: &AppHandle, state: &SessionState, reason: &str) {
    let status = serde_json::to_value(state.status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "Unauthenticated".to_string());
    let _ = app.emit(
        EVENT_SESSION_STATE_CHANGED,
        SessionStateChangedPayload {
            status,
            reason: Some(reason.to_string()),
        },
    );
}

pub fn emit_data_changed(
    app: &AppHandle,
    vault_changed: bool,
    updated_item_ids: Vec<String>,
    deleted_item_ids: Vec<String>,
) {
    let _ = app.emit(
        EVENT_SYNC_DATA_CHANGED,
        SyncDataChangedPayload {
            vault_changed,
            updated_item_ids,
            deleted_item_ids,
        },
    );
}

pub fn bump_sync_poke(sender: &watch::Sender<u64>) {
    let next = sender.borrow().wrapping_add(1);
    let _ = sender.send(next);
}

pub fn poke_sync(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        bump_sync_poke(&state.sync_poke);
    }
}

pub fn poke_signalr_only(state: &AppState) {
    let next = state.signalr_poke.borrow().wrapping_add(1);
    let _ = state.signalr_poke.send(next);
}

pub fn poke_signalr(state: &AppState) {
    poke_signalr_only(state);
    bump_sync_poke(&state.sync_poke);
}

pub fn emit_sync_status_and_poke(app: &AppHandle, core: &AppCore) {
    let status = core.sync_get_status();
    let pending = status.pending_count;
    let _ = app.emit(EVENT_SYNC_STATUS, status);
    if pending > 0 && core.is_auto_sync_enabled() {
        poke_sync(app);
    }
}

pub fn wipe_large_type_payload(state: &AppState) {
    let mut guard = state
        .large_type_payload
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some((mut label, mut value)) = guard.take() {
        label.zeroize();
        value.zeroize();
    }
    state.large_type_pinned.store(false, Ordering::SeqCst);
}

pub fn destroy_floating_windows_and_wipe(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        wipe_large_type_payload(&state);
        state.quick_access_pinned.store(false, Ordering::SeqCst);
    }
    for label in ["large-type", "quick-access"] {
        if let Some(win) = app.get_webview_window(label) {
            let _ = win.destroy();
        }
    }
}

pub fn show_main_window(app: &AppHandle) {
    activate_app_foreground(app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = app.emit_to("main", EVENT_UI_WINDOW_SHOWN, ());
    }
}

pub fn apply_window_theme(app: &AppHandle, theme: &str) {
    let target = match theme.trim().to_ascii_lowercase().as_str() {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        _ => None,
    };
    for label in ["main", "large-type", "quick-access", "generator"] {
        if let Some(win) = app.get_webview_window(label) {
            let _ = win.set_theme(target);
        }
    }
}

pub fn apply_window_preferences(app: &AppHandle, session: &SessionState) {
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok(settings) = state.core.app_settings_get() {
            apply_window_theme(app, &settings.theme);
        }
    }
    if let Some(main_win) = app.get_webview_window("main") {
        set_window_screen_capture_protection(&main_win, session.screen_capture_protected);
        apply_window_vibrancy(&main_win, session.vibrancy_enabled);
    }
    for label in ["large-type", "quick-access", "generator"] {
        if let Some(win) = app.get_webview_window(label) {
            set_window_screen_capture_protection(&win, session.screen_capture_protected);
        }
    }
}

pub fn update_global_shortcut(app: &AppHandle, shortcut: &str) -> Result<(), CoreError> {
    let trimmed = shortcut.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let _ = app.global_shortcut().unregister_all();
    app.global_shortcut()
        .register(trimmed)
        .map_err(|err| CoreError::Validation(format!("全局快捷键注册失败 ({trimmed}): {err}")))
}

pub fn show_quick_access_window(app: &AppHandle) -> Result<(), CoreError> {
    record_frontmost_external_app();
    let Some(state) = app.try_state::<AppState>() else {
        return Ok(());
    };
    let session = state.core.session_get_state();
    if session.status != AuthStatus::Unlocked {
        if session.status == AuthStatus::Locked && session.biometric_enabled {
            let app_c = app.clone();
            let core = Arc::clone(&state.core);
            tauri::async_runtime::spawn(async move {
                match core.session_unlock_biometric().await {
                    Ok(unlocked) => {
                        emit_session_state(&app_c, &unlocked, "biometric");
                        apply_window_preferences(&app_c, &unlocked);
                        if let Some(st) = app_c.try_state::<AppState>() {
                            poke_signalr(&st);
                        }
                        let _ = show_quick_access_window(&app_c);
                    }
                    Err(_) => {
                        set_main_window_compact(&app_c, true);
                        show_main_window(&app_c);
                    }
                }
            });
            return Ok(());
        }
        set_main_window_compact(app, session.status == AuthStatus::Locked);
        show_main_window(app);
        return Ok(());
    }

    state.core.session_touch_activity();
    state
        .quick_access_last_shown_ms
        .store(now_epoch_ms(), Ordering::SeqCst);

    if let Some(win) = app.get_webview_window("quick-access") {
        configure_floating_rounded_window(&win);
        activate_app_foreground(app);
        let _ = win.center();
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }

    let win = WebviewWindowBuilder::new(
        app,
        "quick-access",
        WebviewUrl::App("index.html?window=quick-access".into()),
    )
    .title("Keysmith Quick Access")
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .visible_on_all_workspaces(true)
    .inner_size(840.0, 560.0)
    .min_inner_size(700.0, 460.0)
    .resizable(true)
    .center()
    .build()
    .map_err(|e| CoreError::Internal(format!("创建 Quick Access 窗口失败: {e}")))?;

    configure_floating_rounded_window(&win);
    set_window_screen_capture_protection(&win, session.screen_capture_protected);

    let app_handle = app.clone();
    win.on_window_event(move |event| {
        if let WindowEvent::Focused(false) = event {
            if let Some(st) = app_handle.try_state::<AppState>() {
                // Ignore transient blur caused by dismissing macOS tray NSMenu or focusing window
                let shown_at = st.quick_access_last_shown_ms.load(Ordering::SeqCst);
                if now_epoch_ms().saturating_sub(shown_at) < 450 {
                    return;
                }
                if !st.quick_access_pinned.load(Ordering::SeqCst) {
                    if let Some(w) = app_handle.get_webview_window("quick-access") {
                        let _ = w.hide();
                    }
                }
            }
        }
    });

    activate_app_foreground(app);
    let _ = win.show();
    let _ = win.set_focus();
    Ok(())
}

pub fn toggle_quick_access_window(app: &AppHandle) -> Result<(), CoreError> {
    if let Some(win) = app.get_webview_window("quick-access") {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
            return Ok(());
        }
    }
    show_quick_access_window(app)
}

pub fn show_generator_window(app: &AppHandle) -> Result<(), CoreError> {
    let Some(state) = app.try_state::<AppState>() else {
        return Ok(());
    };
    let session = state.core.session_get_state();

    if let Some(win) = app.get_webview_window("generator") {
        configure_floating_rounded_window(&win);
        set_window_screen_capture_protection(&win, session.screen_capture_protected);
        activate_app_foreground(app);
        let _ = win.center();
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }

    let win = WebviewWindowBuilder::new(
        app,
        "generator",
        WebviewUrl::App("index.html?window=generator".into()),
    )
    .title("Keysmith Generator")
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .visible_on_all_workspaces(true)
    .inner_size(430.0, 560.0)
    .min_inner_size(380.0, 480.0)
    .resizable(true)
    .center()
    .build()
    .map_err(|e| CoreError::Internal(format!("创建密码生成器窗口失败: {e}")))?;

    configure_floating_rounded_window(&win);
    set_window_screen_capture_protection(&win, session.screen_capture_protected);
    activate_app_foreground(app);
    let _ = win.show();
    let _ = win.set_focus();
    Ok(())
}

pub fn toggle_generator_window(app: &AppHandle) -> Result<(), CoreError> {
    if let Some(win) = app.get_webview_window("generator") {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
            return Ok(());
        }
    }
    show_generator_window(app)
}

async fn run_blocking<F, T>(f: F) -> Result<T, CoreError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| CoreError::Internal(format!("后台任务执行失败: {e}")))
}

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
    let prev_shortcut = state.core.session_get_state().quick_access_shortcut;
    let shortcut_changed = patch.quick_access_shortcut.clone();
    let launch_changed = patch.launch_at_login;
    let travel_changed = patch.travel_mode;

    if let Some(ref next_shortcut) = shortcut_changed {
        if let Err(err) = update_global_shortcut(&app, next_shortcut) {
            let _ = update_global_shortcut(&app, &prev_shortcut);
            return Err(err);
        }
    }

    let core = Arc::clone(&state.core);
    let session = run_blocking(move || core.session_update_preferences(patch)).await??;

    if let Some(enabled) = launch_changed {
        let _ = set_launch_at_login(enabled);
    }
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

// --- Vaults & Importers/Exporters ---

#[tauri::command]
pub async fn vault_list(state: State<'_, AppState>) -> Result<Vec<Vault>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.vault_list()).await?
}

#[tauri::command]
pub async fn vault_create(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    color: Option<String>,
    icon: Option<String>,
) -> Result<Vault, CoreError> {
    let vault = state
        .core
        .vault_create(&name, color.as_deref(), icon.as_deref())
        .await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(vault)
}

#[tauri::command]
pub async fn vault_rename(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    name: String,
) -> Result<Vault, CoreError> {
    let vault = state.core.vault_rename(&id, &name).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(vault)
}

#[tauri::command]
pub async fn vault_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.vault_delete(&id).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn vault_set_travel_safe(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    travel_safe: bool,
) -> Result<Vault, CoreError> {
    let vault = state.core.vault_set_travel_safe(&id, travel_safe).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(vault)
}

#[tauri::command]
pub async fn vault_import_preview(
    state: State<'_, AppState>,
    format: String,
    data: String,
    is_base64: bool,
    import_passphrase: Option<String>,
    import_key_file_path: Option<String>,
    import_key_file_bytes_base64: Option<String>,
    source_file_path: Option<String>,
) -> Result<ImportPreviewResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        core.vault_import_preview(
            &format,
            &data,
            is_base64,
            import_passphrase.as_deref(),
            import_key_file_path.as_deref(),
            import_key_file_bytes_base64.as_deref(),
            source_file_path.as_deref(),
        )
    })
    .await?
}

#[tauri::command]
pub async fn vault_import(
    app: AppHandle,
    state: State<'_, AppState>,
    format: String,
    data: String,
    is_base64: bool,
    target_vault_id: Option<String>,
    import_passphrase: Option<String>,
    import_key_file_path: Option<String>,
    import_key_file_bytes_base64: Option<String>,
    source_file_path: Option<String>,
    selected_indices: Option<Vec<usize>>,
) -> Result<ImportSummary, CoreError> {
    let summary = state
        .core
        .vault_import_with_options(
            &format,
            &data,
            is_base64,
            target_vault_id.as_deref(),
            import_passphrase.as_deref(),
            import_key_file_path.as_deref(),
            import_key_file_bytes_base64.as_deref(),
            source_file_path.as_deref(),
            selected_indices.as_deref(),
        )
        .await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(summary)
}

#[tauri::command]
pub async fn vault_export(
    state: State<'_, AppState>,
    format: String,
    master_password: String,
    export_passphrase: Option<String>,
    vault_ids: Option<Vec<String>>,
    verify_key_file_path: Option<String>,
    verify_key_file_bytes_base64: Option<String>,
    export_key_file_path: Option<String>,
    export_key_file_bytes_base64: Option<String>,
) -> Result<ExportResult, CoreError> {
    state
        .core
        .vault_export_with_options(
            &format,
            &master_password,
            export_passphrase.as_deref(),
            VaultExportOptions {
                vault_ids,
                verify_key_file_path,
                verify_key_file_bytes_base64,
                export_key_file_path,
                export_key_file_bytes_base64,
            },
        )
        .await
}

#[tauri::command]
pub async fn vault_export_emergency_kit(
    state: State<'_, AppState>,
) -> Result<ExportResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.vault_export_emergency_kit()).await?
}

#[tauri::command]
pub async fn snapshot_list(
    state: State<'_, AppState>,
) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.snapshot_list()).await?
}

#[tauri::command]
pub async fn snapshot_create(state: State<'_, AppState>) -> Result<LocalSnapshotInfo, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.snapshot_create()).await?
}

#[tauri::command]
pub async fn snapshot_restore(
    app: AppHandle,
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<ImportSummary, CoreError> {
    let summary = state.core.snapshot_restore(&snapshot_id).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(summary)
}

#[tauri::command]
pub async fn snapshot_delete(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.snapshot_delete(&snapshot_id)).await?
}

// --- Items & Batch Ops ---

#[tauri::command]
pub async fn item_list(
    state: State<'_, AppState>,
    filter: Option<ItemFilter>,
) -> Result<Vec<ItemSummary>, CoreError> {
    let core = Arc::clone(&state.core);
    let f = filter.unwrap_or_default();
    run_blocking(move || core.item_list(f)).await?
}

#[tauri::command]
pub async fn item_get_all_stats(state: State<'_, AppState>) -> Result<ItemStats, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.item_get_all_stats()).await?
}

#[tauri::command]
pub async fn item_get(
    state: State<'_, AppState>,
    id: String,
) -> Result<Option<ItemDetail>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.item_get(&id)).await?
}

#[tauri::command]
pub async fn item_create(
    app: AppHandle,
    state: State<'_, AppState>,
    draft: ItemDraft,
) -> Result<ItemDetail, CoreError> {
    let created = state.core.item_create(draft).await?;
    emit_data_changed(&app, true, vec![created.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(created)
}

#[tauri::command]
pub async fn item_update(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    draft: ItemDraft,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_update(&id, draft).await?;
    emit_data_changed(&app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_update_watchtower_flags(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    flags: WatchtowerFlagsPatch,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_update_watchtower_flags(&id, flags).await?;
    emit_data_changed(&app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_toggle_favorite(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    favorite: bool,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_toggle_favorite(&id, favorite).await?;
    emit_data_changed(&app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_duplicate(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ItemDetail, CoreError> {
    let created = state.core.item_duplicate(&id).await?;
    emit_data_changed(&app, true, vec![created.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(created)
}

#[tauri::command]
pub async fn item_set_archived(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    archived: bool,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_set_archived(&id, archived).await?;
    emit_data_changed(&app, true, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_move_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    target_vault_id: String,
) -> Result<usize, CoreError> {
    let count = state.core.item_move_vault(&ids, &target_vault_id).await?;
    emit_data_changed(&app, true, ids, Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

#[tauri::command]
pub async fn item_batch_trash(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<usize, CoreError> {
    let count = state.core.item_batch_trash(&ids).await?;
    emit_data_changed(&app, true, Vec::new(), ids);
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

#[tauri::command]
pub async fn item_batch_add_tag(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    tag: String,
) -> Result<usize, CoreError> {
    let count = state.core.item_batch_add_tag(&ids, &tag).await?;
    emit_data_changed(&app, false, ids, Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

#[tauri::command]
pub async fn item_trash(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.item_trash(&id).await?;
    emit_data_changed(&app, true, Vec::new(), vec![id]);
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn item_restore(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.item_restore(&id).await?;
    emit_data_changed(&app, true, vec![id], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn item_delete_permanent(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.item_delete_permanent(&id).await?;
    emit_data_changed(&app, true, Vec::new(), vec![id]);
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn item_empty_trash(app: AppHandle, state: State<'_, AppState>) -> Result<usize, CoreError> {
    let count = state.core.item_empty_trash().await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

// --- Vaultwarden Sends ---

#[tauri::command]
pub async fn send_list(state: State<'_, AppState>) -> Result<Vec<SendItem>, CoreError> {
    state.core.send_list().await
}

#[tauri::command]
pub async fn send_create_text(
    state: State<'_, AppState>,
    input: SendCreateTextInput,
) -> Result<SendItem, CoreError> {
    state.core.send_create_text(input).await
}

#[tauri::command]
pub async fn send_create_file(
    state: State<'_, AppState>,
    input: SendCreateFileInput,
) -> Result<SendItem, CoreError> {
    state.core.send_create_file(input).await
}

#[tauri::command]
pub async fn send_update(
    state: State<'_, AppState>,
    id: String,
    input: SendUpdateInput,
) -> Result<SendItem, CoreError> {
    state.core.send_update(&id, input).await
}

#[tauri::command]
pub async fn send_remove_password(
    state: State<'_, AppState>,
    id: String,
) -> Result<SendItem, CoreError> {
    state.core.send_remove_password(&id).await
}

#[tauri::command]
pub async fn send_delete(state: State<'_, AppState>, id: String) -> Result<(), CoreError> {
    state.core.send_delete(&id).await
}

// --- Attachments ---

#[tauri::command]
pub async fn attachment_upload(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    file_name: String,
    data_base64: String,
) -> Result<ItemAttachment, CoreError> {
    let att = state
        .core
        .attachment_upload(&item_id, &file_name, &data_base64)
        .await?;
    emit_data_changed(&app, false, vec![item_id], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(att)
}

#[tauri::command]
pub async fn attachment_download(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<AttachmentDownloadResult, CoreError> {
    state
        .core
        .attachment_download(&item_id, &attachment_id)
        .await
}

#[tauri::command]
pub async fn attachment_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<(), CoreError> {
    state
        .core
        .attachment_delete(&item_id, &attachment_id)
        .await?;
    emit_data_changed(&app, false, vec![item_id], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

// --- Sync ---

#[tauri::command]
pub async fn sync_get_status(state: State<'_, AppState>) -> Result<SyncStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.sync_get_status()).await
}

#[tauri::command]
pub async fn sync_now(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncStatus, CoreError> {
    let mut syncing = state.core.sync_get_status();
    syncing.state = SyncStateKind::Syncing;
    let _ = app.emit(EVENT_SYNC_STATUS, syncing);

    match state.core.sync_now().await {
        Ok(status) => {
            let _ = app.emit(EVENT_SYNC_STATUS, status.clone());
            emit_data_changed(&app, true, Vec::new(), Vec::new());
            if let Ok(settings) = state.core.app_settings_get() {
                let _ = app.emit(EVENT_UI_SETTINGS_CHANGED, &settings);
            }
            poke_signalr_only(&state);
            Ok(status)
        }
        Err(err) => {
            let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
            Err(err)
        }
    }
}

// --- TOTP / Generator / Watchtower / SSH / Favicon / Clipboard ---

#[tauri::command]
pub async fn totp_compute(
    state: State<'_, AppState>,
    secret_or_uri: String,
) -> Result<TotpCode, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.totp_compute(&secret_or_uri)).await?
}

#[tauri::command]
pub async fn totp_parse_qr_image(
    state: State<'_, AppState>,
    image_base64: String,
) -> Result<String, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.totp_parse_qr_image(&image_base64)).await?
}

#[tauri::command]
pub async fn totp_scan_screen_qr() -> Result<Option<String>, CoreError> {
    run_blocking(crate::macos::scan_screen_totp_qr).await?
}

#[tauri::command]
pub async fn generator_generate(
    state: State<'_, AppState>,
    options: GeneratorOptions,
) -> Result<GeneratorResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_generate(options)).await
}

#[tauri::command]
pub async fn generator_generate_masked_email(
    state: State<'_, AppState>,
    domain_hint: Option<String>,
) -> Result<String, CoreError> {
    state
        .core
        .generator_generate_masked_email(domain_hint.as_deref())
        .await
}

#[tauri::command]
pub async fn generator_history_list(
    state: State<'_, AppState>,
) -> Result<Vec<GeneratorHistoryEntry>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_history_list()).await?
}

#[tauri::command]
pub async fn generator_history_record(
    state: State<'_, AppState>,
    value: String,
    mode: String,
    entropy_bits: u32,
    source: Option<String>,
) -> Result<GeneratorHistoryEntry, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_history_record(&value, &mode, entropy_bits, source.as_deref()))
        .await?
}

#[tauri::command]
pub async fn generator_history_clear(state: State<'_, AppState>) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_history_clear()).await?
}

#[tauri::command]
pub async fn watchtower_scan(
    state: State<'_, AppState>,
    check_hibp: Option<bool>,
) -> Result<WatchtowerReport, CoreError> {
    state
        .core
        .watchtower_scan(check_hibp.unwrap_or(false))
        .await
}

#[tauri::command]
pub async fn ssh_generate_ed25519(
    state: State<'_, AppState>,
    comment: Option<String>,
) -> Result<SshKeyPair, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.ssh_generate_ed25519(comment.as_deref())).await?
}

#[tauri::command]
pub async fn ssh_agent_socket_path() -> Result<String, CoreError> {
    let dir = crate::ipc_socket::resolve_app_data_dir()
        .ok_or_else(|| CoreError::Internal("无法解析应用数据目录".to_string()))?;
    Ok(format_portable_home_path(&dir.join("ssh-agent.sock")))
}

const SSH_CONFIG_BEGIN_MARKER: &str = "# --- Keysmith SSH Agent BEGIN ---";
const SSH_CONFIG_END_MARKER: &str = "# --- Keysmith SSH Agent END ---";

fn resolve_user_home_dir() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE").map(std::path::PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME").map(std::path::PathBuf::from)
    }
}

fn format_portable_home_path(path: &std::path::Path) -> String {
    if let Some(home) = resolve_user_home_dir() {
        if let Ok(rel) = path.strip_prefix(&home) {
            let rel_slash = rel.to_string_lossy().replace('\\', "/");
            return format!("~/{rel_slash}");
        }
    }
    path.to_string_lossy().to_string()
}

pub(crate) fn is_ssh_config_configured(content: &str, socket_display_path: &str) -> bool {
    if content.contains(SSH_CONFIG_BEGIN_MARKER) {
        return true;
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.to_ascii_lowercase().starts_with("identityagent")
            && (trimmed.contains("dev.keysmith.desktop/ssh-agent.sock")
                || (!socket_display_path.is_empty() && trimmed.contains(socket_display_path)))
        {
            return true;
        }
    }
    false
}

pub(crate) fn update_ssh_config_managed_block(
    existing: &str,
    socket_display_path: &str,
    enable: bool,
) -> String {
    let mut kept_lines: Vec<&str> = Vec::new();
    let mut in_managed = false;
    for line in existing.lines() {
        if line.trim() == SSH_CONFIG_BEGIN_MARKER {
            in_managed = true;
            continue;
        }
        if in_managed {
            if line.trim() == SSH_CONFIG_END_MARKER {
                in_managed = false;
            }
            continue;
        }
        kept_lines.push(line);
    }

    while kept_lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        kept_lines.pop();
    }

    let mut out = kept_lines.join("\n");
    if enable {
        let escaped = socket_display_path.replace('"', "\\\"");
        let block = format!(
            "{SSH_CONFIG_BEGIN_MARKER}\nHost *\n  IdentityAgent \"{escaped}\"\n{SSH_CONFIG_END_MARKER}"
        );
        if out.is_empty() {
            out = format!("{block}\n");
        } else {
            out = format!("{out}\n\n{block}\n");
        }
    } else if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn parse_ssh_scope_directive(trimmed: &str) -> Option<bool> {
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("host") {
        let is_directive =
            rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('=');
        if is_directive {
            let patterns =
                trimmed[4..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            return Some(patterns.split_whitespace().any(|p| p == "*"));
        }
    }
    if let Some(rest) = lower.strip_prefix("match") {
        let is_directive =
            rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('=');
        if is_directive {
            let criteria =
                trimmed[5..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            return Some(criteria.trim().eq_ignore_ascii_case("all"));
        }
    }
    None
}

fn parse_identity_agent_value(trimmed: &str) -> Option<String> {
    let lower = trimmed.to_ascii_lowercase();
    let rest = lower.strip_prefix("identityagent")?;
    let is_directive =
        rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('=');
    if !is_directive {
        return None;
    }
    let raw_val = trimmed["identityagent".len()..]
        .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
        .trim();
    let val = raw_val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw_val)
        .trim();
    Some(val.to_string())
}

fn is_keysmith_agent_val(val: &str, socket_display_path: &str) -> bool {
    val.contains("dev.keysmith.desktop/ssh-agent.sock")
        || (!socket_display_path.is_empty() && val == socket_display_path)
}

pub(crate) fn detect_conflicting_identity_agent(
    content: &str,
    socket_display_path: &str,
) -> Option<String> {
    let mut in_global_scope = true;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed == SSH_CONFIG_BEGIN_MARKER {
            return None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(global) = parse_ssh_scope_directive(trimmed) {
            in_global_scope = global;
            continue;
        }
        if let Some(val) = parse_identity_agent_value(trimmed) {
            if is_keysmith_agent_val(&val, socket_display_path) {
                return None;
            }
            if in_global_scope && !val.is_empty() && !val.eq_ignore_ascii_case("none") {
                return Some(val);
            }
        }
    }
    None
}

pub(crate) fn fix_conflicting_ssh_config_content(
    existing: &str,
    socket_display_path: &str,
) -> (String, usize) {
    let mut in_managed = false;
    let mut in_global_scope = true;
    let mut fixed_count = 0usize;
    let mut rewritten_lines: Vec<String> = Vec::new();

    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if trimmed == SSH_CONFIG_BEGIN_MARKER {
            in_managed = true;
            rewritten_lines.push(raw_line.to_string());
            continue;
        }
        if in_managed {
            rewritten_lines.push(raw_line.to_string());
            if trimmed == SSH_CONFIG_END_MARKER {
                in_managed = false;
            }
            continue;
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(global) = parse_ssh_scope_directive(trimmed) {
                in_global_scope = global;
            } else if in_global_scope {
                if let Some(val) = parse_identity_agent_value(trimmed) {
                    if !val.is_empty()
                        && !val.eq_ignore_ascii_case("none")
                        && !is_keysmith_agent_val(&val, socket_display_path)
                    {
                        let indent_len = raw_line.len() - raw_line.trim_start().len();
                        let indent = &raw_line[..indent_len];
                        rewritten_lines.push(format!("{indent}# [Keysmith backup] {trimmed}"));
                        fixed_count += 1;
                        continue;
                    }
                }
            }
        }
        rewritten_lines.push(raw_line.to_string());
    }

    let rewritten = rewritten_lines.join("\n");
    let updated = update_ssh_config_managed_block(&rewritten, socket_display_path, true);
    (updated, fixed_count)
}

fn compute_ssh_agent_status(core: &AppCore) -> Result<SshAgentStatus, CoreError> {
    let settings = core.app_settings_get().unwrap_or_default();
    let session = core.session_get_state();
    let app_dir = crate::ipc_socket::resolve_app_data_dir()
        .ok_or_else(|| CoreError::Internal("无法解析应用数据目录".to_string()))?;
    let raw_sock_path = app_dir.join("ssh-agent.sock");
    let socket_path = format_portable_home_path(&raw_sock_path);

    let home = resolve_user_home_dir()
        .ok_or_else(|| CoreError::Internal("无法解析用户主目录".to_string()))?;
    let ssh_config_file = home.join(".ssh").join("config");
    let ssh_config_path = format_portable_home_path(&ssh_config_file);
    let existing_cfg = std::fs::read_to_string(&ssh_config_file).unwrap_or_default();
    let ssh_config_configured = is_ssh_config_configured(&existing_cfg, &socket_path);
    let ssh_config_conflict_agent =
        detect_conflicting_identity_agent(&existing_cfg, &socket_path);

    let enabled = settings.ssh_agent_enabled;
    let socket_listening = cfg!(unix) && enabled && raw_sock_path.exists();
    let loaded_key_count = if enabled && session.status == AuthStatus::Unlocked {
        core.ssh_list_identities().map(|v| v.len()).unwrap_or(0)
    } else {
        0
    };

    Ok(SshAgentStatus {
        enabled,
        biometric_confirm: session.ssh_biometric_confirm,
        socket_listening,
        socket_path,
        ssh_config_path,
        ssh_config_configured,
        ssh_config_conflict_agent,
        loaded_key_count,
    })
}

#[tauri::command]
pub async fn ssh_agent_get_status(state: State<'_, AppState>) -> Result<SshAgentStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || compute_ssh_agent_status(&core)).await?
}

#[tauri::command]
pub async fn ssh_agent_configure_ssh_config(
    state: State<'_, AppState>,
    enable: bool,
) -> Result<SshAgentStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        let app_dir = crate::ipc_socket::resolve_app_data_dir()
            .ok_or_else(|| CoreError::Internal("无法解析应用数据目录".to_string()))?;
        let socket_display = format_portable_home_path(&app_dir.join("ssh-agent.sock"));
        let home = resolve_user_home_dir()
            .ok_or_else(|| CoreError::Internal("无法解析用户主目录".to_string()))?;
        let ssh_dir = home.join(".ssh");
        let existed_dir = ssh_dir.exists();
        std::fs::create_dir_all(&ssh_dir)
            .map_err(|e| CoreError::Storage(format!("创建 ~/.ssh 目录失败: {e}")))?;
        #[cfg(unix)]
        if !existed_dir {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700));
        }

        let cfg_file = ssh_dir.join("config");
        let existing = std::fs::read_to_string(&cfg_file).unwrap_or_default();
        let updated = update_ssh_config_managed_block(&existing, &socket_display, enable);
        std::fs::write(&cfg_file, updated.as_bytes())
            .map_err(|e| CoreError::Storage(format!("写入 ~/.ssh/config 失败: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600));
        }
        compute_ssh_agent_status(&core)
    })
    .await?
}

fn format_ssh_backup_timestamp() -> String {
    let ts = keysmith_core::passkey::now_rfc3339();
    let digits: String = ts.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 14 {
        format!("{}-{}", &digits[..8], &digits[8..14])
    } else {
        now_epoch_ms().to_string()
    }
}

#[tauri::command]
pub async fn ssh_agent_fix_ssh_config_conflict(
    state: State<'_, AppState>,
) -> Result<SshConfigFixResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        let app_dir = crate::ipc_socket::resolve_app_data_dir()
            .ok_or_else(|| CoreError::Internal("无法解析应用数据目录".to_string()))?;
        let socket_display = format_portable_home_path(&app_dir.join("ssh-agent.sock"));
        let home = resolve_user_home_dir()
            .ok_or_else(|| CoreError::Internal("无法解析用户主目录".to_string()))?;
        let ssh_dir = home.join(".ssh");
        let existed_dir = ssh_dir.exists();
        std::fs::create_dir_all(&ssh_dir)
            .map_err(|e| CoreError::Storage(format!("创建 ~/.ssh 目录失败: {e}")))?;
        #[cfg(unix)]
        if !existed_dir {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700));
        }

        let cfg_file = ssh_dir.join("config");
        let existing = std::fs::read_to_string(&cfg_file).unwrap_or_default();

        let backup_path = if cfg_file.exists() && !existing.is_empty() {
            let stamp = format_ssh_backup_timestamp();
            let mut candidate = ssh_dir.join(format!("config.keysmith-backup-{stamp}"));
            let mut suffix = 1usize;
            while candidate.exists() {
                candidate = ssh_dir.join(format!("config.keysmith-backup-{stamp}-{suffix}"));
                suffix += 1;
            }
            std::fs::write(&candidate, existing.as_bytes())
                .map_err(|e| CoreError::Storage(format!("备份 ~/.ssh/config 失败: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &candidate,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
            Some(format_portable_home_path(&candidate))
        } else {
            None
        };

        let (updated, fixed_count) =
            fix_conflicting_ssh_config_content(&existing, &socket_display);
        std::fs::write(&cfg_file, updated.as_bytes())
            .map_err(|e| CoreError::Storage(format!("写入 ~/.ssh/config 失败: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600));
        }

        let status = compute_ssh_agent_status(&core)?;
        Ok(SshConfigFixResult {
            status,
            backup_path,
            fixed_count,
        })
    })
    .await?
}

pub(crate) fn normalize_git_signing_key_blob(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_prefix = trimmed.strip_prefix("key::").unwrap_or(trimmed).trim();
    without_prefix
        .split_whitespace()
        .nth(1)
        .filter(|b| !b.is_empty())
        .map(str::to_string)
}

pub(crate) fn build_git_ssh_sign_wrapper_script(abs_socket_path: &str) -> String {
    let escaped = abs_socket_path.replace('\'', "'\\''");
    format!(
        "#!/bin/sh\n# Managed by Keysmith - forwards Git SSH commit signing to Keysmith SSH Agent\nexport SSH_AUTH_SOCK='{escaped}'\nif command -v ssh-keygen >/dev/null 2>&1; then\n  exec ssh-keygen \"$@\"\nfi\nexec /usr/bin/ssh-keygen \"$@\"\n"
    )
}

pub(crate) fn upsert_allowed_signer_entry(
    existing: &str,
    email: &str,
    public_key: &str,
) -> String {
    let clean_email = email.trim();
    if clean_email.is_empty() {
        return existing.to_string();
    }
    let mut parts = public_key.split_whitespace();
    let (Some(algo), Some(blob)) = (parts.next(), parts.next()) else {
        return existing.to_string();
    };
    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(principals) = cols.next() else {
            continue;
        };
        let has_email = principals
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case(clean_email));
        let line_tokens: Vec<&str> = cols.collect();
        let has_blob = line_tokens.iter().any(|t| *t == blob);
        if has_email && has_blob {
            return existing.to_string();
        }
    }

    let entry = format!("{clean_email} {algo} {blob}\n");
    if existing.trim().is_empty() {
        entry
    } else if existing.ends_with('\n') {
        format!("{existing}{entry}")
    } else {
        format!("{existing}\n{entry}")
    }
}

fn run_git_cmd(args: &[&str]) -> Result<Option<String>, CoreError> {
    let out = match std::process::Command::new("git").args(args).output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CoreError::Validation(
                "未在系统中检测到 git 命令，请先安装 Git 或 Xcode Command Line Tools".to_string(),
            ));
        }
        Err(e) => {
            return Err(CoreError::Internal(format!("执行 git 命令失败: {e}")));
        }
    };
    if out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(Some(stdout));
    }
    let code = out.status.code().unwrap_or(-1);
    let is_get = args.contains(&"--get");
    let is_unset = args.contains(&"--unset") || args.contains(&"--unset-all");
    if (is_get && code == 1) || (is_unset && code == 5) {
        return Ok(None);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(CoreError::Internal(if stderr.is_empty() {
        format!("git {} 执行失败 (exit {code})", args.join(" "))
    } else {
        format!("git {} 失败: {stderr}", args.join(" "))
    }))
}

fn is_git_installed() -> bool {
    std::process::Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn compute_git_ssh_signing_status(core: &AppCore) -> Result<GitSshSigningStatus, CoreError> {
    let home = resolve_user_home_dir()
        .ok_or_else(|| CoreError::Internal("无法解析用户主目录".to_string()))?;
    let ssh_dir = home.join(".ssh");
    let helper_file = ssh_dir.join("keysmith-git-ssh-sign");
    let helper_program_path = if cfg!(unix) {
        format_portable_home_path(&helper_file)
    } else {
        "ssh-keygen".to_string()
    };
    #[cfg(unix)]
    let helper_installed = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&helper_file)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    };
    #[cfg(not(unix))]
    let helper_installed = true;

    let allowed_signers_path = format_portable_home_path(&ssh_dir.join("allowed_signers"));
    let git_available = is_git_installed();

    let (gpg_format, signing_key, commit_gpgsign, tag_gpgsign, ssh_program) = if git_available {
        let fmt = run_git_cmd(&["config", "--global", "--get", "gpg.format"])
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        let sk = run_git_cmd(&["config", "--global", "--get", "user.signingkey"])
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        let commit_sign = run_git_cmd(&["config", "--global", "--get", "commit.gpgsign"])
            .ok()
            .flatten()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"))
            .unwrap_or(false);
        let tag_sign = run_git_cmd(&["config", "--global", "--get", "tag.gpgsign"])
            .ok()
            .flatten()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"))
            .unwrap_or(false);
        let prog = run_git_cmd(&["config", "--global", "--get", "gpg.ssh.program"])
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        (fmt, sk, commit_sign, tag_sign, prog)
    } else {
        (None, None, false, false, None)
    };

    let session = core.session_get_state();
    let available_keys = if session.status == AuthStatus::Unlocked {
        core.ssh_list_identities().unwrap_or_default()
    } else {
        Vec::new()
    };

    let signing_blob = signing_key
        .as_deref()
        .and_then(normalize_git_signing_key_blob);
    let matched = signing_blob.as_ref().and_then(|target_blob| {
        available_keys.iter().find(|ident| {
            normalize_git_signing_key_blob(&ident.public_key)
                .as_ref()
                .map(|b| b == target_blob)
                .unwrap_or(false)
        })
    });
    let matched_key_id = matched.map(|m| m.item_id.clone());
    let matched_key_title = matched.map(|m| m.title.clone());

    let configured_with_keysmith = gpg_format
        .as_deref()
        .map(|f| f.eq_ignore_ascii_case("ssh"))
        .unwrap_or(false)
        && commit_gpgsign
        && signing_key.is_some()
        && (matched_key_id.is_some()
            || ssh_program
                .as_deref()
                .map(|p| p.contains("keysmith-git-ssh-sign"))
                .unwrap_or(false));

    Ok(GitSshSigningStatus {
        git_available,
        gpg_format,
        signing_key,
        commit_gpgsign,
        tag_gpgsign,
        ssh_program,
        helper_program_path,
        helper_installed,
        allowed_signers_path,
        configured_with_keysmith,
        matched_key_id,
        matched_key_title,
        available_keys,
    })
}

#[tauri::command]
pub async fn ssh_git_get_signing_status(
    state: State<'_, AppState>,
) -> Result<GitSshSigningStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || compute_git_ssh_signing_status(&core)).await?
}

#[tauri::command]
pub async fn ssh_git_configure_signing(
    state: State<'_, AppState>,
    public_key: String,
    sign_tags: Option<bool>,
) -> Result<GitSshSigningStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        let trimmed_pk = public_key.trim();
        if keysmith_core::ssh::ssh_fingerprint_from_public(trimmed_pk).is_none() {
            return Err(CoreError::Validation(
                "无效的 OpenSSH 公钥格式，请检查私钥条目是否包含完整公钥".to_string(),
            ));
        }
        if !is_git_installed() {
            return Err(CoreError::Validation(
                "未在系统中检测到 git 命令，请先安装 Git 或 Xcode Command Line Tools".to_string(),
            ));
        }

        let app_dir = crate::ipc_socket::resolve_app_data_dir()
            .ok_or_else(|| CoreError::Internal("无法解析应用数据目录".to_string()))?;
        let abs_sock_path = app_dir.join("ssh-agent.sock");
        let home = resolve_user_home_dir()
            .ok_or_else(|| CoreError::Internal("无法解析用户主目录".to_string()))?;
        let ssh_dir = home.join(".ssh");
        let existed_dir = ssh_dir.exists();
        std::fs::create_dir_all(&ssh_dir)
            .map_err(|e| CoreError::Storage(format!("创建 ~/.ssh 目录失败: {e}")))?;
        #[cfg(unix)]
        if !existed_dir {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let helper_file = ssh_dir.join("keysmith-git-ssh-sign");
            let script = build_git_ssh_sign_wrapper_script(&abs_sock_path.to_string_lossy());
            std::fs::write(&helper_file, script.as_bytes())
                .map_err(|e| CoreError::Storage(format!("写入 Git SSH 签名桥接脚本失败: {e}")))?;
            std::fs::set_permissions(&helper_file, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| CoreError::Storage(format!("设置桥接脚本权限失败: {e}")))?;

            let helper_str = helper_file.to_string_lossy().to_string();
            run_git_cmd(&["config", "--global", "gpg.ssh.program", &helper_str])?;
        }

        let signing_key_val = if trimmed_pk.starts_with("key::") {
            trimmed_pk.to_string()
        } else {
            format!("key::{trimmed_pk}")
        };
        run_git_cmd(&["config", "--global", "gpg.format", "ssh"])?;
        run_git_cmd(&["config", "--global", "user.signingkey", &signing_key_val])?;
        run_git_cmd(&["config", "--global", "commit.gpgsign", "true"])?;

        match sign_tags {
            Some(true) => {
                run_git_cmd(&["config", "--global", "tag.gpgsign", "true"])?;
            }
            Some(false) => {
                run_git_cmd(&["config", "--global", "--unset-all", "tag.gpgsign"])?;
            }
            None => {}
        }

        if let Some(git_email) = run_git_cmd(&["config", "--global", "--get", "user.email"])
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
        {
            let allowed_file = ssh_dir.join("allowed_signers");
            let existing_allowed = std::fs::read_to_string(&allowed_file).unwrap_or_default();
            let next_allowed = upsert_allowed_signer_entry(&existing_allowed, &git_email, trimmed_pk);
            if next_allowed != existing_allowed || !allowed_file.exists() {
                std::fs::write(&allowed_file, next_allowed.as_bytes()).map_err(|e| {
                    CoreError::Storage(format!("写入 ~/.ssh/allowed_signers 失败: {e}"))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &allowed_file,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
            let current_allowed_cfg =
                run_git_cmd(&["config", "--global", "--get", "gpg.ssh.allowedSignersFile"])
                    .ok()
                    .flatten()
                    .filter(|s| !s.is_empty());
            if current_allowed_cfg.is_none() {
                let allowed_str = allowed_file.to_string_lossy().to_string();
                let _ = run_git_cmd(&[
                    "config",
                    "--global",
                    "gpg.ssh.allowedSignersFile",
                    &allowed_str,
                ]);
            }
        }

        compute_git_ssh_signing_status(&core)
    })
    .await?
}

#[tauri::command]
pub async fn ssh_git_clear_signing(
    state: State<'_, AppState>,
) -> Result<GitSshSigningStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        if !is_git_installed() {
            return Err(CoreError::Validation(
                "未在系统中检测到 git 命令".to_string(),
            ));
        }
        run_git_cmd(&["config", "--global", "--unset-all", "commit.gpgsign"])?;
        run_git_cmd(&["config", "--global", "--unset-all", "tag.gpgsign"])?;

        if let Some(fmt) = run_git_cmd(&["config", "--global", "--get", "gpg.format"])? {
            if fmt.trim().eq_ignore_ascii_case("ssh") {
                run_git_cmd(&["config", "--global", "--unset-all", "gpg.format"])?;
            }
        }
        if let Some(sk) = run_git_cmd(&["config", "--global", "--get", "user.signingkey"])? {
            let trimmed_sk = sk.trim();
            let is_keysmith_key = trimmed_sk.starts_with("key::")
                || normalize_git_signing_key_blob(trimmed_sk)
                    .map(|blob| {
                        core.ssh_list_identities()
                            .unwrap_or_default()
                            .iter()
                            .any(|ident| {
                                normalize_git_signing_key_blob(&ident.public_key)
                                    .as_deref()
                                    == Some(blob.as_str())
                            })
                    })
                    .unwrap_or(false);
            if is_keysmith_key {
                run_git_cmd(&["config", "--global", "--unset-all", "user.signingkey"])?;
            }
        }
        if let Some(prog) = run_git_cmd(&["config", "--global", "--get", "gpg.ssh.program"])? {
            if prog.contains("keysmith-git-ssh-sign") {
                run_git_cmd(&["config", "--global", "--unset-all", "gpg.ssh.program"])?;
            }
        }

        if let Some(home) = resolve_user_home_dir() {
            let helper_file = home.join(".ssh").join("keysmith-git-ssh-sign");
            if helper_file.exists() {
                let _ = std::fs::remove_file(&helper_file);
            }
        }

        compute_git_ssh_signing_status(&core)
    })
    .await?
}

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
pub async fn favicon_fetch(
    state: State<'_, AppState>,
    host: String,
) -> Result<Option<String>, CoreError> {
    state.core.favicon_fetch(&host).await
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

// --- Account Profile ---

#[tauri::command]
pub async fn account_update_profile(
    state: State<'_, AppState>,
    display_name: String,
) -> Result<AccountProfileResponse, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.account_update_profile(&display_name)).await?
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

#[tauri::command]
pub async fn organization_list(state: State<'_, AppState>) -> Result<Vec<OrganizationInfo>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.organization_list()).await?
}

#[tauri::command]
pub async fn item_share_to_organization(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    organization_id: String,
    collection_ids: Vec<String>,
) -> Result<ItemDetail, CoreError> {
    let updated = state
        .core
        .item_share_to_organization(&item_id, &organization_id, collection_ids)
        .await?;
    emit_data_changed(&app, true, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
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

// --- Local Vault (§9.2 & UI helpers) ---

#[tauri::command]
pub async fn local_vault_inspect_header(
    state: State<'_, AppState>,
    path: String,
) -> Result<LocalVaultHeaderInfo, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.local_vault_inspect_header(&path)).await?
}

#[tauri::command]
pub async fn local_vault_create(
    app: AppHandle,
    state: State<'_, AppState>,
    input: LocalVaultCreateInput,
) -> Result<SessionState, CoreError> {
    crate::ipc_socket::clear_ssh_approval_cache();
    destroy_floating_windows_and_wipe(&app);
    let session = state.core.local_vault_create(input).await?;
    emit_session_state(&app, &session, "local_create");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    apply_window_preferences(&app, &session);
    let _ = update_global_shortcut(&app, &session.quick_access_shortcut);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn local_vault_open(
    app: AppHandle,
    state: State<'_, AppState>,
    input: LocalVaultOpenInput,
) -> Result<SessionState, CoreError> {
    crate::ipc_socket::clear_ssh_approval_cache();
    destroy_floating_windows_and_wipe(&app);
    let session = state.core.local_vault_open(input).await?;
    emit_session_state(&app, &session, "local_open");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    apply_window_preferences(&app, &session);
    let _ = update_global_shortcut(&app, &session.quick_access_shortcut);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn local_vault_unlock_biometric(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: Option<String>,
    custom_reason: Option<String>,
) -> Result<SessionState, CoreError> {
    let session = state
        .core
        .local_vault_unlock_biometric(vault_id.as_deref(), custom_reason.as_deref())
        .await?;
    emit_session_state(&app, &session, "biometric");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    apply_window_preferences(&app, &session);
    let _ = update_global_shortcut(&app, &session.quick_access_shortcut);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn local_vault_change_credentials(
    app: AppHandle,
    state: State<'_, AppState>,
    input: LocalVaultChangeCredentialsInput,
) -> Result<SessionState, CoreError> {
    let session = state.core.local_vault_change_credentials(input).await?;
    emit_session_state(&app, &session, "local_change_credentials");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    Ok(session)
}

#[tauri::command]
pub async fn local_vault_sync_now(
    app: AppHandle,
    state: State<'_, AppState>,
    remote_password: Option<String>,
    remote_key_file_path: Option<String>,
    remote_key_file_bytes_base64: Option<String>,
) -> Result<LocalSyncResult, CoreError> {
    let result = state
        .core
        .local_vault_sync_now(
            remote_password,
            remote_key_file_path,
            remote_key_file_bytes_base64,
        )
        .await?;
    if result.merged {
        emit_data_changed(&app, true, Vec::new(), Vec::new());
    }
    emit_session_state(&app, &state.core.session_get_state(), "local_sync");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    Ok(result)
}

#[tauri::command]
pub async fn local_vault_merge_conflict_copies(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
    conflict_password: Option<String>,
    conflict_key_file_path: Option<String>,
    conflict_key_file_bytes_base64: Option<String>,
) -> Result<LocalSyncResult, CoreError> {
    let result = state
        .core
        .local_vault_merge_conflict_copies(
            paths,
            conflict_password,
            conflict_key_file_path,
            conflict_key_file_bytes_base64,
        )
        .await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_session_state(&app, &state.core.session_get_state(), "local_merge_conflicts");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    Ok(result)
}

#[tauri::command]
pub async fn local_vault_set_target(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<SessionState, CoreError> {
    let session = state.core.local_vault_set_target(&path).await?;
    emit_session_state(&app, &session, "local_set_target");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    Ok(session)
}

#[tauri::command]
pub async fn local_vault_apply_journal(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<LocalSyncResult, CoreError> {
    let result = state.core.local_vault_apply_journal().await?;
    if result.merged {
        emit_data_changed(&app, true, Vec::new(), Vec::new());
    }
    emit_session_state(&app, &state.core.session_get_state(), "local_apply_journal");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    Ok(result)
}

#[tauri::command]
pub async fn local_vault_list_profiles(
    state: State<'_, AppState>,
) -> Result<Vec<LocalVaultProfile>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.local_vault_list_profiles()).await?
}

#[tauri::command]
pub async fn local_vault_switch(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<SessionState, CoreError> {
    crate::ipc_socket::clear_ssh_approval_cache();
    destroy_floating_windows_and_wipe(&app);
    let core = Arc::clone(&state.core);
    let session = run_blocking(move || core.local_vault_switch(&vault_id)).await??;
    emit_session_state(&app, &session, "local_switch");
    let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
    apply_window_preferences(&app, &session);
    let _ = update_global_shortcut(&app, &session.quick_access_shortcut);
    poke_signalr(&state);
    Ok(session)
}

#[tauri::command]
pub async fn local_vault_remove_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<(), CoreError> {
    let before = state.core.session_get_state();
    let normalized_id = vault_id.trim().to_ascii_lowercase();
    let removing_active = before.mode == AccountMode::Local
        && before
            .local
            .as_ref()
            .map(|l| l.vault_id.eq_ignore_ascii_case(&normalized_id))
            .unwrap_or(false);
    if removing_active {
        crate::ipc_socket::clear_ssh_approval_cache();
        destroy_floating_windows_and_wipe(&app);
    }
    let core = Arc::clone(&state.core);
    run_blocking(move || core.local_vault_remove_profile(&vault_id)).await??;
    if removing_active {
        let next_state = state.core.session_get_state();
        emit_session_state(&app, &next_state, "local_remove_profile");
        let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
        apply_window_preferences(&app, &next_state);
        let _ = update_global_shortcut(&app, &next_state.quick_access_shortcut);
        poke_signalr(&state);
    }
    Ok(())
}

#[tauri::command]
pub async fn local_vault_export_emergency_kit(
    state: State<'_, AppState>,
) -> Result<ExportResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.local_vault_export_emergency_kit()).await?
}

#[tauri::command]
pub async fn local_vault_get_item_history(
    state: State<'_, AppState>,
    item_id: String,
) -> Result<Vec<LocalItemHistoryEntry>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.local_vault_get_item_history(&item_id)).await?
}

#[tauri::command]
pub async fn local_vault_list_conflict_copies(
    state: State<'_, AppState>,
) -> Result<Vec<String>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.local_vault_list_conflict_copies()).await?
}

#[tauri::command]
pub async fn local_vault_take_pending_open_path(
    state: State<'_, AppState>,
) -> Result<Option<String>, CoreError> {
    let guard = state
        .pending_open_path
        .lock()
        .map_err(|_| CoreError::Internal("pending_open_path 锁损坏".to_string()))?;
    let mut guard = guard;
    Ok(guard.take())
}

#[tauri::command]
pub async fn local_vault_pick_file(
    title: Option<String>,
    extensions: Option<Vec<String>>,
) -> Result<Option<String>, CoreError> {
    run_blocking(move || pick_native_file(title.as_deref(), extensions.as_deref())).await?
}

#[tauri::command]
pub async fn local_vault_save_file(
    title: Option<String>,
    default_name: Option<String>,
    extensions: Option<Vec<String>>,
) -> Result<Option<String>, CoreError> {
    run_blocking(move || {
        save_native_file(
            title.as_deref(),
            default_name.as_deref(),
            extensions.as_deref(),
        )
    })
    .await?
}

pub(crate) fn write_export_file_bytes(
    path: &str,
    content: &str,
    is_base64: bool,
) -> Result<String, CoreError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Validation("导出保存路径不能为空".to_string()));
    }
    let bytes = if is_base64 {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let compact: String = content.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        B64.decode(compact)
            .map_err(|e| CoreError::Validation(format!("无效的 Base64 导出内容: {e}")))?
    } else {
        content.as_bytes().to_vec()
    };
    keysmith_core::local_vault::io::atomic_write_bytes(std::path::Path::new(trimmed), &bytes)?;
    Ok(trimmed.to_string())
}

#[tauri::command]
pub async fn save_export_file(
    path: String,
    content: String,
    is_base64: bool,
) -> Result<String, CoreError> {
    run_blocking(move || write_export_file_bytes(&path, &content, is_base64)).await?
}

fn resolve_default_downloads_dir() -> Result<std::path::PathBuf, CoreError> {
    if let Some(xdg) = std::env::var_os("XDG_DOWNLOAD_DIR") {
        let p = std::path::PathBuf::from(xdg);
        if p.is_absolute() {
            let _ = std::fs::create_dir_all(&p);
            return Ok(p);
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .ok_or_else(|| CoreError::Storage("无法确定用户下载目录".to_string()))?;
    let downloads = home.join("Downloads");
    if std::fs::create_dir_all(&downloads).is_ok() {
        Ok(downloads)
    } else {
        Ok(home)
    }
}

fn sanitize_export_filename(raw: &str) -> String {
    let candidate = std::path::Path::new(raw.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    let cleaned: String = candidate
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | '\0' | ':') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "keysmith-export".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn write_export_file_to_downloads_in_dir(
    dir: &std::path::Path,
    file_name: &str,
    content: &str,
    is_base64: bool,
) -> Result<String, CoreError> {
    let clean_name = sanitize_export_filename(file_name);
    let _ = std::fs::create_dir_all(dir);
    let parsed_path = std::path::Path::new(&clean_name);
    let stem = parsed_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("keysmith-export");
    let ext = parsed_path.extension().and_then(|s| s.to_str());

    let mut target = dir.join(&clean_name);
    let mut suffix = 1usize;
    while target.exists() && suffix < 10_000 {
        let next_name = match ext {
            Some(e) => format!("{stem}-{suffix}.{e}"),
            None => format!("{stem}-{suffix}"),
        };
        target = dir.join(next_name);
        suffix += 1;
    }

    let target_str = target.to_string_lossy().to_string();
    write_export_file_bytes(&target_str, content, is_base64)
}

#[tauri::command]
pub async fn save_export_file_to_downloads(
    file_name: String,
    content: String,
    is_base64: bool,
) -> Result<String, CoreError> {
    run_blocking(move || {
        let dir = resolve_default_downloads_dir()?;
        write_export_file_to_downloads_in_dir(&dir, &file_name, &content, is_base64)
    })
    .await?
}

fn pick_native_file(
    title: Option<&str>,
    extensions: Option<&[String]>,
) -> Result<Option<String>, CoreError> {
    #[cfg(target_os = "macos")]
    {
        let prompt = title.unwrap_or("Select File").replace('"', "\\\"");
        let type_clause = match extensions {
            Some(exts) if !exts.is_empty() => {
                let normalized: Vec<String> = exts
                    .iter()
                    .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|e| !e.is_empty())
                    .collect();
                let should_omit = normalized.is_empty()
                    || normalized.iter().any(|e| {
                        matches!(
                            e.as_str(),
                            "*" | "*.*" | "keysmith" | "kdbx" | "key" | "keyx" | "1pux"
                        )
                    });
                if should_omit {
                    String::new()
                } else {
                    let items: Vec<String> = normalized
                        .into_iter()
                        .map(|e| format!("\"{}\"", e.replace('"', "")))
                        .collect();
                    format!(" of type {{{}}}", items.join(", "))
                }
            }
            _ => String::new(),
        };
        let script = format!(
            "POSIX path of (choose file with prompt \"{prompt}\"{type_clause})"
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| CoreError::Internal(format!("打开文件选择对话框失败: {e}")))?;
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("-128") || err.contains("User canceled") {
            return Ok(None);
        }
        return Err(CoreError::Internal(format!(
            "文件选择对话框出错: {}",
            err.trim()
        )));
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let filter = build_windows_dialog_filter(extensions);
        let title_str = title.unwrap_or("Select File").replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = '{title_str}'; $d.Filter = '{filter}'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.FileName }}"
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| CoreError::Internal(format!("打开文件选择对话框失败: {e}")))?;
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if path.is_empty() { None } else { Some(path) });
    }
    #[cfg(target_os = "linux")]
    {
        let title_str = title.unwrap_or("Select File");
        for (cmd, args) in [
            ("zenity", vec!["--file-selection".to_string(), format!("--title={title_str}")]),
            ("kdialog", vec!["--getopenfilename".to_string(), ".".to_string(), "--title".to_string(), title_str.to_string()]),
            ("yad", vec!["--file".to_string(), format!("--title={title_str}")]),
            ("qarma", vec!["--file-selection".to_string(), format!("--title={title_str}")]),
        ] {
            if let Ok(out) = std::process::Command::new(cmd).args(&args).output() {
                if out.status.success() {
                    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok(if path.is_empty() { None } else { Some(path) });
                }
                return Ok(None);
            }
        }
        let _ = extensions;
        Err(CoreError::Validation(
            "NO_NATIVE_FILE_DIALOG: 未检测到系统文件选择器 (zenity / kdialog / yad)，请直接输入路径".to_string(),
        ))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (title, extensions);
        Ok(None)
    }
}

fn save_native_file(
    title: Option<&str>,
    default_name: Option<&str>,
    extensions: Option<&[String]>,
) -> Result<Option<String>, CoreError> {
    #[cfg(target_os = "macos")]
    {
        let prompt = title.unwrap_or("Save File").replace('"', "\\\"");
        let default_clause = match default_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => format!(" default name \"{}\"", name.replace('"', "")),
            None => String::new(),
        };
        let script = format!(
            "POSIX path of (choose file name with prompt \"{prompt}\"{default_clause})"
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| CoreError::Internal(format!("打开保存文件对话框失败: {e}")))?;
        if out.status.success() {
            let mut path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if let Some(ext) = extensions.and_then(|e| e.first()) {
                let clean_ext = ext.trim_start_matches('.');
                if !clean_ext.is_empty() && !path.is_empty() && !path.ends_with(&format!(".{clean_ext}")) {
                    path.push('.');
                    path.push_str(clean_ext);
                }
            }
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("-128") || err.contains("User canceled") {
            return Ok(None);
        }
        return Err(CoreError::Internal(format!(
            "保存文件对话框出错: {}",
            err.trim()
        )));
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let filter = build_windows_dialog_filter(extensions);
        let title_str = title.unwrap_or("Save File").replace('\'', "''");
        let name_str = default_name.unwrap_or("vault.keysmith").replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.SaveFileDialog; $d.Title = '{title_str}'; $d.FileName = '{name_str}'; $d.Filter = '{filter}'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.FileName }}"
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| CoreError::Internal(format!("打开保存文件对话框失败: {e}")))?;
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if path.is_empty() { None } else { Some(path) });
    }
    #[cfg(target_os = "linux")]
    {
        let append_ext = |path: &mut String| {
            if let Some(ext) = extensions.and_then(|e| e.first()) {
                let clean_ext = ext.trim_start_matches('.');
                if !clean_ext.is_empty()
                    && !path.is_empty()
                    && !path
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{}", clean_ext.to_ascii_lowercase()))
                {
                    path.push('.');
                    path.push_str(clean_ext);
                }
            }
        };
        let title_str = title.unwrap_or("Save File");
        let filename_arg = default_name.unwrap_or("vault.keysmith");
        for (cmd, args) in [
            (
                "zenity",
                vec![
                    "--file-selection".to_string(),
                    "--save".to_string(),
                    format!("--title={title_str}"),
                    format!("--filename={filename_arg}"),
                ],
            ),
            (
                "kdialog",
                vec![
                    "--getsavefilename".to_string(),
                    filename_arg.to_string(),
                    "--title".to_string(),
                    title_str.to_string(),
                ],
            ),
            (
                "yad",
                vec![
                    "--file".to_string(),
                    "--save".to_string(),
                    format!("--title={title_str}"),
                    format!("--filename={filename_arg}"),
                ],
            ),
            (
                "qarma",
                vec![
                    "--file-selection".to_string(),
                    "--save".to_string(),
                    format!("--title={title_str}"),
                    format!("--filename={filename_arg}"),
                ],
            ),
        ] {
            if let Ok(out) = std::process::Command::new(cmd).args(&args).output() {
                if out.status.success() {
                    let mut path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    append_ext(&mut path);
                    return Ok(if path.is_empty() { None } else { Some(path) });
                }
                return Ok(None);
            }
        }
        Err(CoreError::NotFound(
            "NO_NATIVE_FILE_DIALOG: 未检测到系统保存文件选择器 (zenity / kdialog / yad)".to_string(),
        ))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (title, default_name, extensions);
        Ok(None)
    }
}

#[cfg(target_os = "windows")]
fn build_windows_dialog_filter(extensions: Option<&[String]>) -> String {
    match extensions {
        Some(exts) if !exts.is_empty() => {
            let patterns: Vec<String> = exts
                .iter()
                .map(|e| format!("*.{}", e.trim_start_matches('.')))
                .collect();
            let joined = patterns.join(";");
            format!("Supported Files ({joined})|{joined}|All Files (*.*)|*.*")
        }
        _ => "All Files (*.*)|*.*".to_string(),
    }
}

#[cfg(test)]
mod ssh_config_tests {
    use super::*;

    #[test]
    fn managed_ssh_config_preserves_user_hosts_and_toggles_idempotently() {
        let sock = "~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock";
        let user_cfg = "Host prod-bastion\n  HostName 10.0.0.5\n  User ubuntu\n";

        assert!(!is_ssh_config_configured(user_cfg, sock));

        let enabled_once = update_ssh_config_managed_block(user_cfg, sock, true);
        assert!(is_ssh_config_configured(&enabled_once, sock));
        assert!(enabled_once.starts_with("Host prod-bastion\n  HostName 10.0.0.5\n  User ubuntu\n"));
        assert!(enabled_once.contains("IdentityAgent \"~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock\""));

        // Applying a second time is strictly idempotent
        let enabled_twice = update_ssh_config_managed_block(&enabled_once, sock, true);
        assert_eq!(enabled_once, enabled_twice);

        // Removing restores original user rules cleanly without leaving marker debris
        let removed = update_ssh_config_managed_block(&enabled_twice, sock, false);
        assert!(!is_ssh_config_configured(&removed, sock));
        assert_eq!(removed, user_cfg);
    }

    #[test]
    fn detects_conflicting_global_identity_agent_before_keysmith() {
        let sock = "~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock";
        let one_pw_first = format!(
            "Host *\n  IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"\n\n{SSH_CONFIG_BEGIN_MARKER}\nHost *\n  IdentityAgent \"{sock}\"\n{SSH_CONFIG_END_MARKER}\n"
        );
        assert_eq!(
            detect_conflicting_identity_agent(&one_pw_first, sock).as_deref(),
            Some("~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")
        );

        let host_specific_before = format!(
            "Host jumpbox\n  IdentityAgent \"/tmp/custom.sock\"\n\n{SSH_CONFIG_BEGIN_MARKER}\nHost *\n  IdentityAgent \"{sock}\"\n{SSH_CONFIG_END_MARKER}\n"
        );
        assert_eq!(detect_conflicting_identity_agent(&host_specific_before, sock), None);

        let keysmith_first = format!(
            "{SSH_CONFIG_BEGIN_MARKER}\nHost *\n  IdentityAgent \"{sock}\"\n{SSH_CONFIG_END_MARKER}\n\nHost *\n  IdentityAgent \"~/other.sock\"\n"
        );
        assert_eq!(detect_conflicting_identity_agent(&keysmith_first, sock), None);
    }

    #[test]
    fn fixes_conflicting_global_identity_agents_while_preserving_host_overrides() {
        let sock = "~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock";
        let messy = format!(
            "Host *\n  IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"\n\nHost bastion\n  IdentityAgent \"/tmp/bastion.sock\"\n\n{SSH_CONFIG_BEGIN_MARKER}\nHost *\n  IdentityAgent \"{sock}\"\n{SSH_CONFIG_END_MARKER}\n\nHost *\n  IdentityAgent \"~/other-agent.sock\"\n"
        );
        let (fixed_once, count_once) = fix_conflicting_ssh_config_content(&messy, sock);
        assert_eq!(count_once, 2);
        assert_eq!(detect_conflicting_identity_agent(&fixed_once, sock), None);
        assert!(is_ssh_config_configured(&fixed_once, sock));
        assert!(fixed_once.contains("  # [Keysmith backup] IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\""));
        assert!(fixed_once.contains("Host bastion\n  IdentityAgent \"/tmp/bastion.sock\""));
        assert!(fixed_once.contains("  # [Keysmith backup] IdentityAgent \"~/other-agent.sock\""));

        let (fixed_twice, count_twice) = fix_conflicting_ssh_config_content(&fixed_once, sock);
        assert_eq!(count_twice, 0);
        assert_eq!(fixed_once, fixed_twice);
    }

    #[test]
    fn git_ssh_signing_helpers_normalize_escape_and_dedup() {
        assert_eq!(
            normalize_git_signing_key_blob("key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK123 dev@mac").as_deref(),
            Some("AAAAC3NzaC1lZDI1NTE5AAAAIK123")
        );
        assert_eq!(
            normalize_git_signing_key_blob("ssh-rsa AAAAB3NzaC1yc2EAAAA comment").as_deref(),
            Some("AAAAB3NzaC1yc2EAAAA")
        );
        assert_eq!(normalize_git_signing_key_blob("   "), None);

        let script = build_git_ssh_sign_wrapper_script("/Users/o'malley/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock");
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("export SSH_AUTH_SOCK='/Users/o'\\''malley/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock'"));
        assert!(script.contains("exec ssh-keygen \"$@\""));

        let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK123 dev@mac";
        let once = upsert_allowed_signer_entry("", "alice@example.com", pubkey);
        assert_eq!(once, "alice@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK123\n");
        let twice = upsert_allowed_signer_entry(&once, "ALICE@example.com", pubkey);
        assert_eq!(twice, once);
    }

    #[test]
    fn write_export_file_bytes_handles_text_base64_and_validation() {
        let dir = std::env::temp_dir().join(format!(
            "keysmith-export-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let txt_path = dir.join("nested").join("export.json");
        let written_txt = write_export_file_bytes(
            txt_path.to_str().unwrap(),
            "{\"ok\":true}",
            false,
        )
        .unwrap();
        assert_eq!(written_txt, txt_path.to_str().unwrap());
        assert_eq!(std::fs::read(&txt_path).unwrap(), b"{\"ok\":true}");

        let bin_path = dir.join("vault.kdbx");
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let encoded = B64.encode(b"\x03\xd9\xa2\x9aKDBX_TEST");
        write_export_file_bytes(bin_path.to_str().unwrap(), &encoded, true).unwrap();
        assert_eq!(std::fs::read(&bin_path).unwrap(), b"\x03\xd9\xa2\x9aKDBX_TEST");

        assert!(write_export_file_bytes("   ", "abc", false).is_err());
        assert!(write_export_file_bytes(bin_path.to_str().unwrap(), "%%%bad%%%", true).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn webauthn_connector_url_and_callback_parser_handle_bitwarden_protocol() {
        let connector = build_webauthn_connector_url(
            "https://vault.example.com/",
            r#"{"challenge":"abc-123","rpId":"vault.example.com","allowCredentials":[]}"#,
            "Security Key",
            "Authenticate",
            "Return to Keysmith",
            false,
        )
        .unwrap();
        let parsed = Url::parse(&connector).unwrap();
        assert_eq!(parsed.scheme(), "https");
        assert_eq!(parsed.host_str(), Some("vault.example.com"));
        assert_eq!(parsed.path(), "/webauthn-mobile-connector.html");
        let params: std::collections::HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params.get("v").map(String::as_str), Some("2"));
        let raw_b64 = params.get("data").unwrap();
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let decoded: serde_json::Value =
            serde_json::from_slice(&B64.decode(raw_b64).unwrap()).unwrap();
        assert_eq!(decoded["mobile"], true);
        assert_eq!(decoded["callbackUri"], "keysmith://webauthn-callback");
        assert_eq!(decoded["btnText"], "Authenticate");
        assert_eq!(decoded["btnReturnText"], "Return to Keysmith");

        // Both keysmith:// and bitwarden:// callback URIs parse cleanly
        let ok_ks = Url::parse(
            "keysmith://webauthn-callback?data=%7B%22id%22%3A%22cred1%22%7D",
        )
        .unwrap();
        assert_eq!(
            parse_webauthn_callback_url(&ok_ks),
            Some(Ok(r#"{"id":"cred1"}"#.to_string()))
        );

        let ok_bw = Url::parse(
            "bitwarden://webauthn-callback?data=%7B%22id%22%3A%22cred2%22%7D",
        )
        .unwrap();
        assert_eq!(
            parse_webauthn_callback_url(&ok_bw),
            Some(Ok(r#"{"id":"cred2"}"#.to_string()))
        );

        let err_cb = Url::parse("keysmith://webauthn-callback?error=User%20cancelled").unwrap();
        assert_eq!(
            parse_webauthn_callback_url(&err_cb),
            Some(Err("User cancelled".to_string()))
        );

        let unrelated = Url::parse("https://vault.example.com/webauthn-mobile-connector.html").unwrap();
        assert_eq!(parse_webauthn_callback_url(&unrelated), None);

        // Official Bitwarden Cloud domains normalize to vault.bitwarden.{com,eu} for WebAuthn
        let bw_us = build_webauthn_connector_url(
            "https://bitwarden.com",
            r#"{"challenge":"us"}"#,
            "Key",
            "Auth",
            "Back",
            false,
        )
        .unwrap();
        assert!(bw_us.starts_with("https://vault.bitwarden.com/webauthn-mobile-connector.html?"));

        let bw_eu = build_webauthn_connector_url(
            "https://api.bitwarden.eu",
            r#"{"challenge":"eu"}"#,
            "Key",
            "Auth",
            "Back",
            false,
        )
        .unwrap();
        assert!(bw_eu.starts_with("https://vault.bitwarden.eu/webauthn-mobile-connector.html?"));

        // Unwraps publicKey wrapper and defaults missing allowCredentials to []
        let wrapped = build_webauthn_connector_url(
            "https://vault.bitwarden.com",
            r#"{"publicKey":{"challenge":"wrapped-chal","rpId":"vault.bitwarden.com"}}"#,
            "Key",
            "Auth",
            "Back",
            false,
        )
        .unwrap();
        let wrapped_url = Url::parse(&wrapped).unwrap();
        let wrapped_b64 = wrapped_url
            .query_pairs()
            .find(|(k, _)| k == "data")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let wrapped_payload: serde_json::Value =
            serde_json::from_slice(&B64.decode(wrapped_b64).unwrap()).unwrap();
        let inner: serde_json::Value =
            serde_json::from_str(wrapped_payload["data"].as_str().unwrap()).unwrap();
        assert_eq!(inner["challenge"], "wrapped-chal");
        assert_eq!(inner["rpId"], "vault.bitwarden.com");
        assert_eq!(inner["allowCredentials"], serde_json::json!([]));

        let bw_cb = build_webauthn_connector_url_with_callback(
            "https://vault.bitwarden.com",
            r#"{"challenge":"bw-cb","rpId":"vault.bitwarden.com","allowCredentials":[]}"#,
            "Security Key",
            "Authenticate",
            "Return to Keysmith",
            false,
            "bitwarden://webauthn-callback",
        )
        .unwrap();
        let bw_cb_url = Url::parse(&bw_cb).unwrap();
        let bw_cb_b64 = bw_cb_url
            .query_pairs()
            .find(|(k, _)| k == "data")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let bw_cb_payload: serde_json::Value =
            serde_json::from_slice(&B64.decode(bw_cb_b64).unwrap()).unwrap();
        assert_eq!(bw_cb_payload["callbackUri"], "bitwarden://webauthn-callback");
    }

    #[test]
    fn write_export_file_to_downloads_sanitizes_and_avoids_collisions() {
        let dir = std::env::temp_dir().join(format!("keysmith_dl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let p1 = write_export_file_to_downloads_in_dir(&dir, "../../kit.pdf", "hello", false).unwrap();
        assert_eq!(std::path::Path::new(&p1).file_name().unwrap(), "kit.pdf");
        assert_eq!(std::fs::read_to_string(&p1).unwrap(), "hello");

        let p2 = write_export_file_to_downloads_in_dir(&dir, "kit.pdf", "world", false).unwrap();
        assert_eq!(std::path::Path::new(&p2).file_name().unwrap(), "kit-1.pdf");
        assert_eq!(std::fs::read_to_string(&p2).unwrap(), "world");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
