use super::*;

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
    #[cfg(not(target_os = "windows"))]
    if let Some(xdg) = std::env::var_os("XDG_DOWNLOAD_DIR") {
        let p = std::path::PathBuf::from(xdg);
        if p.is_absolute() {
            let _ = std::fs::create_dir_all(&p);
            return Ok(p);
        }
    }
    #[cfg(target_os = "windows")]
    let home_opt = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(target_os = "windows"))]
    let home_opt = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let home = home_opt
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
        let ps = build_windows_open_dialog_ps(title, extensions);
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| CoreError::Internal(format!("打开文件选择对话框失败: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(CoreError::Internal(format!("文件选择对话框出错: {err}")));
        }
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
        let ps = build_windows_save_dialog_ps(title, default_name, extensions);
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| CoreError::Internal(format!("打开保存文件对话框失败: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(CoreError::Internal(format!("保存文件对话框出错: {err}")));
        }
        let mut path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !path.is_empty() {
            if let Some(ext) = first_windows_default_extension(extensions) {
                if !path
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", ext.to_ascii_lowercase()))
                {
                    path.push('.');
                    path.push_str(&ext);
                }
            }
        }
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

#[cfg(any(target_os = "windows", test))]
pub(crate) fn escape_powershell_single_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\0' => {}
            '\r' | '\n' => out.push(' '),
            '\'' => out.push_str("''"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn sanitize_windows_extension(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '*'))
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn first_windows_default_extension(extensions: Option<&[String]>) -> Option<String> {
    extensions
        .into_iter()
        .flat_map(|exts| exts.iter())
        .filter_map(|e| sanitize_windows_extension(e))
        .find(|e| !e.contains('*'))
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn build_windows_dialog_filter(extensions: Option<&[String]>) -> String {
    let patterns: Vec<String> = extensions
        .into_iter()
        .flat_map(|exts| exts.iter())
        .filter_map(|e| sanitize_windows_extension(e))
        .map(|e| if e == "*" { "*.*".to_string() } else { format!("*.{e}") })
        .collect();
    let raw = if patterns.is_empty() {
        "All Files (*.*)|*.*".to_string()
    } else {
        let joined = patterns.join(";");
        format!("Supported Files ({joined})|{joined}|All Files (*.*)|*.*")
    };
    escape_powershell_single_quoted(&raw)
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn build_windows_open_dialog_ps(
    title: Option<&str>,
    extensions: Option<&[String]>,
) -> String {
    let filter = build_windows_dialog_filter(extensions);
    let title_str = escape_powershell_single_quoted(title.unwrap_or("Select File"));
    format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         $OutputEncoding = [System.Text.Encoding]::UTF8; \
         Add-Type -AssemblyName System.Windows.Forms; \
         $owner = New-Object System.Windows.Forms.Form; \
         $owner.ShowInTaskbar = $false; \
         $owner.TopMost = $true; \
         $d = New-Object System.Windows.Forms.OpenFileDialog; \
         $d.Title = '{title_str}'; \
         $d.Filter = '{filter}'; \
         try {{ if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.FileName) }} }} finally {{ $owner.Dispose() }}"
    )
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn build_windows_save_dialog_ps(
    title: Option<&str>,
    default_name: Option<&str>,
    extensions: Option<&[String]>,
) -> String {
    let filter = build_windows_dialog_filter(extensions);
    let title_str = escape_powershell_single_quoted(title.unwrap_or("Save File"));
    let name_str = escape_powershell_single_quoted(default_name.unwrap_or("vault.keysmith"));
    let default_ext_stmt = match first_windows_default_extension(extensions) {
        Some(ext) => format!("$d.DefaultExt = '{}'; ", escape_powershell_single_quoted(&ext)),
        None => String::new(),
    };
    format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         $OutputEncoding = [System.Text.Encoding]::UTF8; \
         Add-Type -AssemblyName System.Windows.Forms; \
         $owner = New-Object System.Windows.Forms.Form; \
         $owner.ShowInTaskbar = $false; \
         $owner.TopMost = $true; \
         $d = New-Object System.Windows.Forms.SaveFileDialog; \
         $d.Title = '{title_str}'; \
         $d.FileName = '{name_str}'; \
         $d.Filter = '{filter}'; \
         $d.AddExtension = $true; \
         {default_ext_stmt}\
         try {{ if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($d.FileName) }} }} finally {{ $owner.Dispose() }}"
    )
}

