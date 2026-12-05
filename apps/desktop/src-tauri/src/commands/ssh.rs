use super::*;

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

pub(crate) const SSH_CONFIG_BEGIN_MARKER: &str = "# --- Keysmith SSH Agent BEGIN ---";
pub(crate) const SSH_CONFIG_END_MARKER: &str = "# --- Keysmith SSH Agent END ---";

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
    #[cfg(target_os = "windows")]
    if enable {
        return Err(CoreError::Validation(
            "Windows 平台暂不支持配置 Unix Domain Socket 形式的内置 SSH Agent，请使用系统 OpenSSH Agent 或在 macOS/Linux 上启用此功能".to_string(),
        ));
    }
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
    #[cfg(target_os = "windows")]
    {
        let _ = state;
        return Err(CoreError::Validation(
            "Windows 平台暂不支持配置 Unix Domain Socket 形式的内置 SSH Agent，请使用系统 OpenSSH Agent 或在 macOS/Linux 上启用此功能".to_string(),
        ));
    }
    #[cfg(not(target_os = "windows"))]
    {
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

