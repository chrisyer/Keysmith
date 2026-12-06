use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use keysmith_core::crypto::KdfConfig;
use keysmith_core::domain::{
    AccountMode, AccountProfileResponse, AppSettings, AppSettingsPatch, AppUpdateInfo,
    AttachmentDownloadResult, AuthStatus, DebugLogStatus, ExportResult, FieldPurpose, FieldType,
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
    record_frontmost_external_app, set_app_dock_visible, set_launch_at_login,
    set_window_screen_capture_protection, AutoTypeStep,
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
    pub main_window_initial_show_done: AtomicBool,
    pub start_hidden_in_background: AtomicBool,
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
    if let Some(st) = app.try_state::<AppState>() {
        st.start_hidden_in_background.store(false, Ordering::SeqCst);
        st.main_window_initial_show_done
            .store(true, Ordering::SeqCst);
    }
    set_app_dock_visible(app, true);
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


pub mod auth;
pub mod local_vault;
pub mod ssh;
pub mod system;
pub mod vault;

pub use auth::*;
pub use local_vault::*;
pub use ssh::*;
pub use system::*;
pub use vault::*;

#[cfg(test)]
mod ssh_config_tests;
