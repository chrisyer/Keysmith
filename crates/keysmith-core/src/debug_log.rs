use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use chrono::{SecondsFormat, Utc};

use crate::domain::DebugLogStatus;
use crate::error::CoreError;
use crate::storage::{harden_dir_permissions, harden_file_permissions};

pub const LOG_FILE_NAME: &str = "keysmith-debug.log";
pub const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_BACKUP_FILES: usize = 2;
const MAX_LINE_CHARS: usize = 2048;

static DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);
static ENV_FORCE_ENABLED: OnceLock<bool> = OnceLock::new();
static LOG_WRITER: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

#[macro_export]
macro_rules! debug_log {
    ($module:expr, $($arg:tt)*) => {
        if $crate::debug_log::is_enabled() {
            $crate::debug_log::log($module, format!($($arg)*));
        }
    };
}

fn writer_state() -> &'static Mutex<Option<PathBuf>> {
    LOG_WRITER.get_or_init(|| Mutex::new(None))
}

pub fn env_override_enabled() -> bool {
    *ENV_FORCE_ENABLED.get_or_init(|| {
        std::env::var("KEYSMITH_DEBUG")
            .ok()
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(false)
    })
}

pub fn is_enabled() -> bool {
    DEBUG_ENABLED.load(Ordering::Relaxed) || env_override_enabled()
}

pub fn set_enabled(enabled: bool) {
    DEBUG_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn configure(log_dir: PathBuf, enabled: bool) {
    if let Ok(mut guard) = writer_state().lock() {
        *guard = Some(log_dir);
    }
    DEBUG_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn log_file_path(log_dir: &Path) -> PathBuf {
    log_dir.join(LOG_FILE_NAME)
}

fn backup_file_path(log_dir: &Path, index: usize) -> PathBuf {
    log_dir.join(format!("{LOG_FILE_NAME}.{index}"))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_token_delimiter(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '&' | ')' | ']' | '}' | '"' | '\'' | ',' | ';')
}

fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .get(..needle.len())
        .map(|prefix| prefix.eq_ignore_ascii_case(needle))
        .unwrap_or(false)
}

fn redact_bearer_and_auth_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < input.len() {
        let rest = &input[i..];

        // Redact HTTP Authorization header values (e.g. "Authorization: Bearer ..." or "Authorization: Basic ...")
        if starts_with_ignore_ascii_case(rest, "authorization:")
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            out.push_str(&rest[.."authorization:".len()]);
            i += "authorization:".len();
            while i < input.len() {
                let ch = input[i..].chars().next().unwrap_or('\0');
                if ch == ' ' || ch == '\t' {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            let after_ws = &input[i..];
            for scheme in ["bearer ", "basic ", "token "] {
                if starts_with_ignore_ascii_case(after_ws, scheme) {
                    out.push_str(&after_ws[..scheme.len()]);
                    i += scheme.len();
                    while i < input.len() {
                        let ch = input[i..].chars().next().unwrap_or('\0');
                        if ch == ' ' || ch == '\t' {
                            out.push(ch);
                            i += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    break;
                }
            }
            let val_start = i;
            while i < input.len() {
                let ch = input[i..].chars().next().unwrap_or('\0');
                if is_token_delimiter(ch) {
                    break;
                }
                i += ch.len_utf8();
            }
            if i > val_start {
                out.push_str("[REDACTED]");
            }
            continue;
        }

        // Redact Bearer tokens in headers or logs
        if starts_with_ignore_ascii_case(rest, "bearer ")
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            out.push_str(&rest[.."bearer ".len()]);
            i += "bearer ".len();
            while i < input.len() {
                let ch = input[i..].chars().next().unwrap_or('\0');
                if ch == ' ' || ch == '\t' {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            let tok_start = i;
            while i < input.len() {
                let ch = input[i..].chars().next().unwrap_or('\0');
                if is_token_delimiter(ch) {
                    break;
                }
                i += ch.len_utf8();
            }
            if i > tok_start {
                out.push_str("[REDACTED]");
            }
            continue;
        }

        let ch = rest.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_sensitive_params(input: &str) -> String {
    const ALWAYS_REDACT_KEYS: &[&str] = &[
        "access_token=",
        "refresh_token=",
        "client_secret=",
        "password=",
        "secret=",
        "token=",
    ];
    const QUERY_ONLY_REDACT_KEYS: &[&str] = &["code=", "key=", "id="];

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < input.len() {
        let rest = &input[i..];
        let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
        let non_ident_boundary = prev.map(|b| !is_ident_byte(b)).unwrap_or(true);
        let query_boundary = matches!(prev, Some(b'?') | Some(b'&'));

        let matched = ALWAYS_REDACT_KEYS
            .iter()
            .find(|k| non_ident_boundary && starts_with_ignore_ascii_case(rest, k))
            .copied()
            .or_else(|| {
                QUERY_ONLY_REDACT_KEYS
                    .iter()
                    .find(|k| query_boundary && starts_with_ignore_ascii_case(rest, k))
                    .copied()
            });

        if let Some(key_eq) = matched {
            out.push_str(&rest[..key_eq.len()]);
            i += key_eq.len();
            while i < input.len() {
                let ch = input[i..].chars().next().unwrap_or('\0');
                if is_token_delimiter(ch) {
                    break;
                }
                i += ch.len_utf8();
            }
            out.push_str("[REDACTED]");
            continue;
        }

        let ch = rest.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub fn redact_text(raw: &str) -> String {
    let normalized: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let step1 = redact_bearer_and_auth_headers(&normalized);
    let step2 = redact_sensitive_params(&step1);
    let count = step2.chars().count();
    if count <= MAX_LINE_CHARS {
        step2
    } else {
        let mut truncated: String = step2.chars().take(MAX_LINE_CHARS).collect();
        truncated.push_str("...");
        truncated
    }
}

fn is_sensitive_query_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "access_token"
            | "refresh_token"
            | "token"
            | "password"
            | "secret"
            | "client_secret"
            | "code"
            | "key"
            | "id"
    )
}

pub fn sanitize_url_for_log(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return redact_text(trimmed);
    };
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_fragment(None);

    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if pairs.is_empty() {
        parsed.set_query(None);
        return redact_text(parsed.as_str());
    }

    parsed.set_query(None);
    let sanitized_query = pairs
        .into_iter()
        .map(|(k, v)| {
            let k_enc: String = url::form_urlencoded::byte_serialize(k.as_bytes()).collect();
            if is_sensitive_query_key(&k) {
                format!("{k_enc}=[REDACTED]")
            } else {
                let v_enc: String = url::form_urlencoded::byte_serialize(v.as_bytes()).collect();
                format!("{k_enc}={v_enc}")
            }
        })
        .collect::<Vec<_>>()
        .join("&");

    redact_text(&format!("{}?{}", parsed.as_str(), sanitized_query))
}

pub fn write_line_to_dir(log_dir: &Path, module: &str, message: &str, max_bytes: u64) {
    if fs::create_dir_all(log_dir).is_err() {
        return;
    }
    harden_dir_permissions(log_dir);

    let log_path = log_file_path(log_dir);
    if max_bytes > 0 {
        if let Ok(meta) = fs::metadata(&log_path) {
            if meta.len() >= max_bytes {
                let oldest = backup_file_path(log_dir, MAX_BACKUP_FILES);
                let _ = fs::remove_file(oldest);
                for idx in (1..MAX_BACKUP_FILES).rev() {
                    let src = backup_file_path(log_dir, idx);
                    let dst = backup_file_path(log_dir, idx + 1);
                    if src.exists() {
                        let _ = fs::rename(&src, &dst);
                    }
                }
                if MAX_BACKUP_FILES >= 1 {
                    let _ = fs::rename(&log_path, backup_file_path(log_dir, 1));
                } else {
                    let _ = fs::remove_file(&log_path);
                }
            }
        }
    }

    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let clean_mod = redact_text(module.trim());
    let clean_msg = redact_text(message);
    let line = format!("{ts} [{clean_mod}] {clean_msg}\n");

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
    harden_file_permissions(&log_path);
}

pub fn log(module: &str, message: impl AsRef<str>) {
    if !is_enabled() {
        return;
    }
    let sanitized = redact_text(message.as_ref());
    let clean_mod = redact_text(module.trim());
    eprintln!("[keysmith:{clean_mod}] {sanitized}");

    if let Ok(guard) = writer_state().lock() {
        if let Some(dir) = guard.as_ref() {
            write_line_to_dir(dir, &clean_mod, &sanitized, MAX_LOG_FILE_BYTES);
        }
    }
}

pub fn inspect_status(log_dir: &Path, setting_enabled: bool) -> DebugLogStatus {
    let mut total_size_bytes = 0u64;
    let mut file_count = 0usize;

    let mut candidates = Vec::with_capacity(1 + MAX_BACKUP_FILES);
    candidates.push(log_file_path(log_dir));
    for idx in 1..=MAX_BACKUP_FILES {
        candidates.push(backup_file_path(log_dir, idx));
    }

    for path in candidates {
        if let Ok(meta) = fs::metadata(&path) {
            if meta.is_file() {
                file_count += 1;
                total_size_bytes = total_size_bytes.saturating_add(meta.len());
            }
        }
    }

    let env_override = env_override_enabled();
    DebugLogStatus {
        enabled: setting_enabled || env_override,
        env_override,
        log_dir: log_dir.to_string_lossy().to_string(),
        log_file_path: log_file_path(log_dir).to_string_lossy().to_string(),
        total_size_bytes,
        file_count,
    }
}

pub fn read_tail(log_dir: &Path, max_bytes: usize) -> Result<String, CoreError> {
    let log_path = log_file_path(log_dir);
    let mut file = match fs::File::open(&log_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(CoreError::Storage(format!("读取调试日志失败: {e}"))),
    };

    if max_bytes == 0 {
        return Ok(String::new());
    }

    let file_len = file
        .metadata()
        .map_err(|e| CoreError::Storage(format!("读取调试日志属性失败: {e}")))?
        .len();

    let truncated = file_len > max_bytes as u64;
    if truncated {
        file.seek(SeekFrom::Start(file_len - max_bytes as u64))
            .map_err(|e| CoreError::Storage(format!("定位调试日志偏移失败: {e}")))?;
    }

    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| CoreError::Storage(format!("读取调试日志内容失败: {e}")))?;

    let lossy = String::from_utf8_lossy(&buf);
    if truncated {
        if let Some(pos) = lossy.find('\n') {
            return Ok(lossy[pos + 1..].to_string());
        }
    }
    Ok(lossy.into_owned())
}

pub fn clear_logs(log_dir: &Path) -> Result<(), CoreError> {
    let mut candidates = Vec::with_capacity(1 + MAX_BACKUP_FILES);
    candidates.push(log_file_path(log_dir));
    for idx in 1..=MAX_BACKUP_FILES {
        candidates.push(backup_file_path(log_dir, idx));
    }

    for path in candidates {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CoreError::Storage(format!("清理调试日志失败: {e}")));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "keysmith-debug-log-test-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn redact_text_strips_controls_bearer_headers_query_secrets_and_truncates() {
        let raw = "GET https://vault.example.com/hub?id=conn-secret-1&access_token=at123&excludeDomains=false failed\nAuthorization: Bearer super.jwt.token\tpassword=MySecret!123";
        let clean = redact_text(raw);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\t'));
        assert!(!clean.contains("conn-secret-1"));
        assert!(!clean.contains("at123"));
        assert!(!clean.contains("super.jwt.token"));
        assert!(!clean.contains("MySecret!123"));
        assert!(clean.contains("id=[REDACTED]"));
        assert!(clean.contains("access_token=[REDACTED]"));
        assert!(clean.contains("excludeDomains=false"));
        assert!(clean.contains("Bearer [REDACTED]"));
        assert!(clean.contains("password=[REDACTED]"));

        // Preserves safe key suffixes like cipher_id= and status codes
        let safe = redact_text("update cipher_id=abc-123 status=200");
        assert!(safe.contains("cipher_id=abc-123"));
        assert!(safe.contains("status=200"));

        // Truncates overly long lines cleanly
        let long = "x".repeat(MAX_LINE_CHARS + 200);
        let cut = redact_text(&long);
        assert!(cut.ends_with("..."));
        assert_eq!(cut.chars().count(), MAX_LINE_CHARS + 3);
    }

    #[test]
    fn sanitize_url_strips_userinfo_fragment_and_sensitive_query_params() {
        let raw = "https://alice:hunter2@vault.example.com/notifications/hub?id=connTok99&excludeDomains=false&token=tok99#access_token=frag";
        let sanitized = sanitize_url_for_log(raw);
        assert!(!sanitized.contains("alice"));
        assert!(!sanitized.contains("hunter2"));
        assert!(!sanitized.contains("connTok99"));
        assert!(!sanitized.contains("tok99"));
        assert!(!sanitized.contains("frag"));
        assert!(sanitized.contains("id=[REDACTED]"));
        assert!(sanitized.contains("token=[REDACTED]"));
        assert!(sanitized.contains("excludeDomains=false"));
    }

    #[test]
    fn write_rotates_inspects_reads_tail_and_clears_isolated_dir() {
        let dir = temp_log_dir("rotate");

        // Write lines until rotation triggers across backups (.1 and .2)
        for i in 0..18 {
            write_line_to_dir(&dir, "sync", &format!("event-{i:02} payload=ok"), 120);
        }

        let status = inspect_status(&dir, true);
        assert!(status.file_count >= 2 && status.file_count <= 3);
        assert!(status.total_size_bytes > 0);
        assert!(log_file_path(&dir).exists());
        assert!(backup_file_path(&dir, 1).exists());
        assert!(!backup_file_path(&dir, MAX_BACKUP_FILES + 1).exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(log_file_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let tail = read_tail(&dir, 80).unwrap();
        assert!(!tail.is_empty());
        assert!(tail.ends_with('\n'));
        // First returned line should start at a timestamp line boundary, not mid-word
        for line in tail.lines() {
            assert!(line.contains("[sync]"), "truncated mid-line: {line}");
        }

        clear_logs(&dir).unwrap();
        let after_clear = inspect_status(&dir, false);
        assert_eq!(after_clear.file_count, 0);
        assert_eq!(after_clear.total_size_bytes, 0);
        assert_eq!(read_tail(&dir, 1024).unwrap(), "");

        let _ = fs::remove_dir_all(&dir);
    }
}
