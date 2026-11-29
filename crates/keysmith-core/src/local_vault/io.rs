use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::storage::{harden_dir_permissions, harden_file_permissions};

/// Maximum number of local encrypted `KSL1` recovery snapshots retained per vault.
pub const MAX_LOCAL_SNAPSHOTS: usize = 3;

/// Retry backoff delays (ms) when Windows file-sync clients hold transient sharing locks.
pub const WINDOWS_SHARING_RETRY_DELAYS_MS: [u64; 3] = [50, 150, 400];

const WORKING_VAULTS_DIR_NAME: &str = "local-vaults";
const SNAPSHOTS_DIR_NAME: &str = "snapshots";
const SNAPSHOT_DIR_PREFIX: &str = "local-";
const WORKING_FILE_NAME: &str = "working.keysmith";
const BASE_FILE_NAME: &str = "base.keysmith";
const JOURNAL_DIR_NAME: &str = "journal";
const SHA256_READ_BUF_SIZE: usize = 64 * 1024;
const TMP_CREATE_MAX_ATTEMPTS: usize = 8;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Platform-agnostic file coordination abstraction for local vault target files.
///
/// Desktop hosts default to [`StdFileCoordinator`], while macOS/iOS hosts can inject an
/// `NSFileCoordinator` / Security-Scoped Bookmark implementation via `keysmith-ffi`.
pub trait LocalFileCoordinator: Send + Sync {
    /// Read all bytes from `path` with platform file coordination.
    fn read_coordinated(&self, path: &Path) -> Result<Vec<u8>, CoreError>;

    /// Atomically write `bytes` to `path` with platform file coordination.
    fn write_atomic_coordinated(&self, path: &Path, bytes: &[u8]) -> Result<(), CoreError>;

    /// Safely move `path` to the OS trash (or remove as a last-resort fallback).
    fn move_to_trash(&self, path: &Path) -> Result<(), CoreError>;
}

/// Default [`LocalFileCoordinator`] backed by standard filesystem operations.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdFileCoordinator;

impl LocalFileCoordinator for StdFileCoordinator {
    fn read_coordinated(&self, path: &Path) -> Result<Vec<u8>, CoreError> {
        fs::read(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::NotFound(format!("文件不存在: {}", path.display()))
            } else {
                CoreError::Storage(format!("读取文件失败 ({}): {e}", path.display()))
            }
        })
    }

    fn write_atomic_coordinated(&self, path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
        atomic_write_bytes(path, bytes)
    }

    fn move_to_trash(&self, path: &Path) -> Result<(), CoreError> {
        move_to_trash_impl(path)
    }
}

/// Atomically write `bytes` to `path` using `.{filename}.{rand8}.tmp`, `0600` permissions,
/// `sync_all()`, atomic `rename()` (with Windows sharing-violation backoff), and Unix
/// parent-directory `fsync`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| CoreError::Validation(format!("无效的目标文件路径: {}", path.display())))?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| {
            CoreError::Storage(format!("创建目标目录失败 ({}): {e}", parent.display()))
        })?;
    }

    let (tmp_path, mut tmp_file) = create_unique_tmp_file(parent, file_name)?;

    let write_res = (|| -> Result<(), std::io::Error> {
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Storage(format!(
            "写入临时文件失败 ({}): {e}",
            tmp_path.display()
        )));
    }

    if let Err(e) = rename_with_sharing_backoff(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Storage(format!(
            "原子替换文件失败 ({} -> {}): {e}",
            tmp_path.display(),
            path.display()
        )));
    }

    fsync_parent_dir(parent)?;
    Ok(())
}

fn create_unique_tmp_file(parent: &Path, file_name: &str) -> Result<(PathBuf, File), CoreError> {
    for _ in 0..TMP_CREATE_MAX_ATTEMPTS {
        let suffix = random_hex_4bytes();
        let tmp_name = format!(".{file_name}.{suffix}.tmp");
        let tmp_path = parent.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&tmp_path) {
            Ok(file) => {
                harden_file_permissions(&tmp_path);
                return Ok((tmp_path, file));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(CoreError::Storage(format!(
                    "创建临时文件失败 ({}): {e}",
                    tmp_path.display()
                )));
            }
        }
    }

    Err(CoreError::Storage(format!(
        "无法在目录 {} 创建唯一临时文件",
        parent.display()
    )))
}

fn rename_with_sharing_backoff(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    #[cfg(windows)]
    {
        retry_with_backoff(&WINDOWS_SHARING_RETRY_DELAYS_MS, || fs::rename(src, dst), is_windows_sharing_error)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

#[cfg(any(windows, test))]
fn is_windows_sharing_error(err: &std::io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

#[cfg(any(windows, test))]
fn retry_with_backoff<T, F>(
    delays_ms: &[u64],
    mut op: F,
    should_retry: impl Fn(&std::io::Error) -> bool,
) -> Result<T, std::io::Error>
where
    F: FnMut() -> Result<T, std::io::Error>,
{
    let mut attempt = 0;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) if attempt < delays_ms.len() && should_retry(&err) => {
                std::thread::sleep(std::time::Duration::from_millis(delays_ms[attempt]));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn fsync_parent_dir(parent: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        let dir = File::open(parent).map_err(|e| {
            CoreError::Storage(format!("打开父目录失败 ({}): {e}", parent.display()))
        })?;
        if let Err(e) = dir.sync_all() {
            if e.kind() != std::io::ErrorKind::InvalidInput
                && e.kind() != std::io::ErrorKind::Unsupported
            {
                return Err(CoreError::Storage(format!(
                    "同步目录元数据失败 ({}): {e}",
                    parent.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

/// Remove orphaned `.{filename}.*.tmp` files in `target_path`'s parent directory.
pub fn cleanup_stale_tmp_files(target_path: &Path) -> Result<usize, CoreError> {
    let Some(file_name) = target_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(0);
    };
    if file_name.is_empty() {
        return Ok(0);
    }
    let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(0);
    };
    let prefix = format!(".{file_name}.");
    cleanup_tmp_files_in_dir(parent, Some(&prefix))
}

/// Remove orphaned `.{filename}.*.tmp` files in `working_vault_dir`, `journal_dir`, and `snapshot_dir`.
pub fn cleanup_working_dir_tmp_files(
    app_data_dir: &Path,
    vault_id_hex: &str,
) -> Result<usize, CoreError> {
    let vault_dir = working_vault_dir(app_data_dir, vault_id_hex)?;
    let j_dir = journal_dir(app_data_dir, vault_id_hex)?;
    let s_dir = snapshot_dir(app_data_dir, vault_id_hex)?;

    let mut removed = 0usize;
    removed += cleanup_tmp_files_in_dir(&vault_dir, None)?;
    removed += cleanup_tmp_files_in_dir(&j_dir, None)?;
    removed += cleanup_tmp_files_in_dir(&s_dir, None)?;
    Ok(removed)
}

fn cleanup_tmp_files_in_dir(dir: &Path, prefix_filter: Option<&str>) -> Result<usize, CoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(CoreError::Storage(format!(
                "扫描临时文件目录失败 ({}): {e}",
                dir.display()
            )))
        }
    };

    let mut removed = 0usize;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let matches = match prefix_filter {
            Some(prefix) => {
                name.starts_with(prefix)
                    && name.ends_with(".tmp")
                    && name.len() > prefix.len() + ".tmp".len()
            }
            None => name.starts_with('.') && name.ends_with(".tmp") && name.len() > 5,
        };
        if matches {
            match fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(CoreError::Storage(format!(
                        "清理临时文件失败 ({}): {e}",
                        entry.path().display()
                    )));
                }
            }
        }
    }
    Ok(removed)
}

/// Compute lowercase hexadecimal SHA-256 of an in-memory byte slice.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    encode_hex(&sha256_digest(bytes))
}

/// Compute raw 32-byte SHA-256 digest of an in-memory byte slice.
pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Stream-compute lowercase hexadecimal SHA-256 of a file on disk.
pub fn sha256_file(path: &Path) -> Result<String, CoreError> {
    Ok(encode_hex(&sha256_file_digest(path)?))
}

/// Stream-compute raw 32-byte SHA-256 digest of a file on disk.
pub fn sha256_file_digest(path: &Path) -> Result<[u8; 32], CoreError> {
    let mut file = File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CoreError::NotFound(format!("文件不存在: {}", path.display()))
        } else {
            CoreError::Storage(format!("打开文件计算哈希失败 ({}): {e}", path.display()))
        }
    })?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; SHA256_READ_BUF_SIZE];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            CoreError::Storage(format!("读取文件计算哈希失败 ({}): {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn validate_vault_id_hex(vault_id_hex: &str) -> Result<&str, CoreError> {
    if vault_id_hex.is_empty()
        || vault_id_hex.len() > 128
        || !vault_id_hex
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::Validation(format!(
            "非法的 VaultId 标识: {vault_id_hex}"
        )));
    }
    Ok(vault_id_hex)
}

/// Directory containing local working copy and baseline for `vault_id_hex`:
/// `{app_data_dir}/local-vaults/{vault_id_hex}`.
pub fn working_vault_dir(app_data_dir: &Path, vault_id_hex: &str) -> Result<PathBuf, CoreError> {
    let id = validate_vault_id_hex(vault_id_hex)?;
    Ok(app_data_dir.join(WORKING_VAULTS_DIR_NAME).join(id))
}

/// Path to the local working copy (`working.keysmith`).
pub fn working_path(app_data_dir: &Path, vault_id_hex: &str) -> Result<PathBuf, CoreError> {
    Ok(working_vault_dir(app_data_dir, vault_id_hex)?.join(WORKING_FILE_NAME))
}

/// Path to the local common-ancestor baseline (`base.keysmith`).
pub fn base_path(app_data_dir: &Path, vault_id_hex: &str) -> Result<PathBuf, CoreError> {
    Ok(working_vault_dir(app_data_dir, vault_id_hex)?.join(BASE_FILE_NAME))
}

/// Path to the incremental journal directory (`local-vaults/{vault_id_hex}/journal`).
pub fn journal_dir(app_data_dir: &Path, vault_id_hex: &str) -> Result<PathBuf, CoreError> {
    Ok(working_vault_dir(app_data_dir, vault_id_hex)?.join(JOURNAL_DIR_NAME))
}

/// Path to the local encrypted recovery snapshot directory (`snapshots/local-{vault_id_hex}`).
pub fn snapshot_dir(app_data_dir: &Path, vault_id_hex: &str) -> Result<PathBuf, CoreError> {
    let id = validate_vault_id_hex(vault_id_hex)?;
    Ok(app_data_dir
        .join(SNAPSHOTS_DIR_NAME)
        .join(format!("{SNAPSHOT_DIR_PREFIX}{id}")))
}

/// Ensure private working, journal, and snapshot directories exist with `0700` permissions on Unix.
pub fn ensure_working_vault_dirs(
    app_data_dir: &Path,
    vault_id_hex: &str,
) -> Result<PathBuf, CoreError> {
    let working_dir = working_vault_dir(app_data_dir, vault_id_hex)?;
    let j_dir = journal_dir(app_data_dir, vault_id_hex)?;
    let s_dir = snapshot_dir(app_data_dir, vault_id_hex)?;

    ensure_private_dir(app_data_dir)?;
    ensure_private_dir(&app_data_dir.join(WORKING_VAULTS_DIR_NAME))?;
    ensure_private_dir(&working_dir)?;
    ensure_private_dir(&j_dir)?;
    ensure_private_dir(&app_data_dir.join(SNAPSHOTS_DIR_NAME))?;
    ensure_private_dir(&s_dir)?;
    Ok(working_dir)
}

fn ensure_private_dir(dir: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(dir)
        .map_err(|e| CoreError::Storage(format!("创建应用私有目录失败 ({}): {e}", dir.display())))?;
    harden_dir_permissions(dir);
    Ok(())
}

/// Save an encrypted `KSL1` recovery snapshot into `snapshot_dir`, rotating old snapshots
/// so at most [`MAX_LOCAL_SNAPSHOTS`] (3) remain. Never writes `.bak` into the sync folder.
pub fn save_local_snapshot(
    app_data_dir: &Path,
    vault_id_hex: &str,
    encrypted_ksl1_bytes: &[u8],
) -> Result<PathBuf, CoreError> {
    save_local_snapshot_with_max(
        app_data_dir,
        vault_id_hex,
        encrypted_ksl1_bytes,
        MAX_LOCAL_SNAPSHOTS,
    )
}

/// Save an encrypted `KSL1` recovery snapshot keeping at most `max_keep` recent snapshots.
pub fn save_local_snapshot_with_max(
    app_data_dir: &Path,
    vault_id_hex: &str,
    encrypted_ksl1_bytes: &[u8],
    max_keep: usize,
) -> Result<PathBuf, CoreError> {
    let dir = snapshot_dir(app_data_dir, vault_id_hex)?;
    ensure_private_dir(&app_data_dir.join(SNAPSHOTS_DIR_NAME))?;
    ensure_private_dir(&dir)?;

    let ts_ms = current_unix_ms();
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_suffix = random_hex_4bytes();
    let file_name = format!("snapshot-{ts_ms:013}-{seq:06}-{rand_suffix}.keysmith");
    let snap_path = dir.join(file_name);

    atomic_write_bytes(&snap_path, encrypted_ksl1_bytes)?;
    prune_snapshots_in_dir(&dir, max_keep)?;
    Ok(snap_path)
}

/// Validate a local recovery snapshot identifier (`snapshot-...keysmith`) to prevent path traversal.
pub fn validate_local_snapshot_id(snapshot_id: &str) -> Result<&str, CoreError> {
    let trimmed = snapshot_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('.')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(CoreError::Validation("无效的本地快照 ID".to_string()));
    }
    let path = Path::new(trimmed);
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(_)), None)
            if has_extension_ignore_ascii_case(path, "keysmith") =>
        {
            Ok(trimmed)
        }
        _ => Err(CoreError::Validation("无效的本地快照 ID".to_string())),
    }
}

/// Extract epoch milliseconds from a `snapshot-{ts_ms}-...` filename when present.
pub fn parse_local_snapshot_timestamp_ms(file_name: &str) -> Option<i64> {
    let rest = file_name.strip_prefix("snapshot-")?;
    let ts_part = rest.split('-').next()?;
    let ms = ts_part.parse::<i64>().ok()?;
    if ms > 0 {
        Some(ms)
    } else {
        None
    }
}

/// List existing encrypted `KSL1` snapshots in `snapshot_dir`, ordered newest-first.
pub fn list_local_snapshots(
    app_data_dir: &Path,
    vault_id_hex: &str,
) -> Result<Vec<PathBuf>, CoreError> {
    let dir = snapshot_dir(app_data_dir, vault_id_hex)?;
    list_snapshots_in_dir(&dir)
}

fn list_snapshots_in_dir(dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CoreError::Storage(format!(
                "读取本地恢复快照目录失败 ({}): {e}",
                dir.display()
            )))
        }
    };

    let mut files = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if has_extension_ignore_ascii_case(&path, "keysmith") {
            files.push(path);
        }
    }

    files.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    Ok(files)
}

fn prune_snapshots_in_dir(dir: &Path, max_keep: usize) -> Result<(), CoreError> {
    let keep = max_keep.max(1);
    let snapshots = list_snapshots_in_dir(dir)?;
    for stale in snapshots.into_iter().skip(keep) {
        match fs::remove_file(&stale) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CoreError::Storage(format!(
                    "清理旧恢复快照失败 ({}): {e}",
                    stale.display()
                )));
            }
        }
    }
    Ok(())
}

/// Scan `target_path`'s parent directory for sibling `*.keysmith` files whose `VaultId`
/// (extracted via `inspect_vault_id`) matches `expected_vault_id`, excluding `target_path` itself.
pub fn scan_conflict_copies<F>(
    target_path: &Path,
    expected_vault_id: [u8; 16],
    coordinator: &dyn LocalFileCoordinator,
    inspect_vault_id: F,
) -> Result<Vec<PathBuf>, CoreError>
where
    F: Fn(&[u8]) -> Option<[u8; 16]>,
{
    let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(Vec::new());
    };

    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CoreError::Storage(format!(
                "扫描冲突副本目录失败 ({}): {e}",
                parent.display()
            )))
        }
    };

    let target_canonical = fs::canonicalize(target_path).ok();
    let mut matches = Vec::new();

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let candidate = entry.path();
        let Some(name) = candidate.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !has_extension_ignore_ascii_case(&candidate, "keysmith") {
            continue;
        }
        if is_same_file(&candidate, target_path, target_canonical.as_deref()) {
            continue;
        }

        let bytes = match coordinator.read_coordinated(&candidate) {
            Ok(bytes) => bytes,
            Err(CoreError::NotFound(_)) => continue,
            Err(e) => return Err(e),
        };

        if inspect_vault_id(&bytes) == Some(expected_vault_id) {
            matches.push(candidate);
        }
    }

    matches.sort();
    Ok(matches)
}

fn is_same_file(candidate: &Path, target: &Path, target_canonical: Option<&Path>) -> bool {
    if candidate == target {
        return true;
    }
    if let (Some(tc), Ok(cc)) = (target_canonical, fs::canonicalize(candidate)) {
        return cc == tc;
    }
    false
}

/// Build a `{createdAtUnixMs}-{rand}.ksj` path inside `journal_dir(app_data_dir, vault_id_hex)`.
pub fn journal_entry_path(
    app_data_dir: &Path,
    vault_id_hex: &str,
    created_at_unix_ms: u64,
) -> Result<PathBuf, CoreError> {
    let dir = journal_dir(app_data_dir, vault_id_hex)?;
    let rand_suffix = random_hex_4bytes();
    Ok(dir.join(format!("{created_at_unix_ms}-{rand_suffix}.ksj")))
}

/// Ensure `journal_dir` exists (`0700`) and atomically write a `KSJ1` journal entry (`0600`).
pub fn write_journal_entry(
    app_data_dir: &Path,
    vault_id_hex: &str,
    created_at_unix_ms: u64,
    bytes: &[u8],
) -> Result<PathBuf, CoreError> {
    let dir = journal_dir(app_data_dir, vault_id_hex)?;
    ensure_private_dir(&app_data_dir.join(WORKING_VAULTS_DIR_NAME))?;
    ensure_private_dir(&working_vault_dir(app_data_dir, vault_id_hex)?)?;
    ensure_private_dir(&dir)?;

    let path = journal_entry_path(app_data_dir, vault_id_hex, created_at_unix_ms)?;
    atomic_write_bytes(&path, bytes)?;
    Ok(path)
}

/// List `journal/*.ksj` files in chronological order (`createdAtUnixMs` ascending, then filename).
pub fn list_journal_entries(
    app_data_dir: &Path,
    vault_id_hex: &str,
) -> Result<Vec<PathBuf>, CoreError> {
    let dir = journal_dir(app_data_dir, vault_id_hex)?;
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CoreError::Storage(format!(
                "读取增量日志目录失败 ({}): {e}",
                dir.display()
            )))
        }
    };

    let mut parsed: Vec<(u64, String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !has_extension_ignore_ascii_case(&path, "ksj") {
            continue;
        }
        let ts = parse_journal_timestamp(name);
        parsed.push((ts, name.to_string(), path));
    }

    parsed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(parsed.into_iter().map(|(_, _, p)| p).collect())
}

fn parse_journal_timestamp(file_name: &str) -> u64 {
    file_name
        .split('-')
        .next()
        .and_then(|prefix| prefix.parse::<u64>().ok())
        .unwrap_or(u64::MAX)
}

fn has_extension_ignore_ascii_case(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(expected))
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_hex_4bytes() -> String {
    let mut buf = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut buf);
    encode_hex(&buf)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn move_to_trash_impl(path: &Path) -> Result<(), CoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CoreError::Storage(format!(
                "检查待移除文件失败 ({}): {e}",
                path.display()
            )))
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        let trash_dir = PathBuf::from(home).join(".Trash");
        if trash_dir.is_dir() && move_file_into_dir(path, &trash_dir).is_ok() {
            return Ok(());
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(trash_root) = linux_trash_root() {
        let files_dir = trash_root.join("files");
        if fs::create_dir_all(&files_dir).is_ok() {
            if let Ok(dest) = move_file_into_dir(path, &files_dir) {
                let info_dir = trash_root.join("info");
                if fs::create_dir_all(&info_dir).is_ok() {
                    if let Some(name) = dest.file_name().and_then(|n| n.to_str()) {
                        let info_path = info_dir.join(format!("{name}.trashinfo"));
                        let info = format!(
                            "[Trash Info]\nPath={}\nDeletionDate=1970-01-01T00:00:00\n",
                            path.display()
                        );
                        let _ = fs::write(info_path, info);
                    }
                }
                return Ok(());
            }
        }
    }

    // Fallback when OS trash directory is unavailable (e.g., Windows without Win32 shell host
    // injection or sandboxed headless environment): remove the already-merged conflict file.
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CoreError::Storage(format!(
            "移除文件失败 ({}): {e}",
            path.display()
        ))),
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_trash_root() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg).join("Trash"));
    }
    std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("share").join("Trash"))
}

#[cfg(any(unix, test))]
fn move_file_into_dir(src: &Path, trash_dir: &Path) -> Result<PathBuf, std::io::Error> {
    let dest = unique_dest_in_dir(src, trash_dir)?;
    match fs::rename(src, &dest) {
        Ok(()) => Ok(dest),
        Err(_) => {
            fs::copy(src, &dest)?;
            harden_file_permissions(&dest);
            fs::remove_file(src)?;
            Ok(dest)
        }
    }
}

#[cfg(any(unix, test))]
fn unique_dest_in_dir(src: &Path, dest_dir: &Path) -> Result<PathBuf, std::io::Error> {
    let file_name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing file name"))?;

    let direct = dest_dir.join(file_name);
    if !direct.exists() {
        return Ok(direct);
    }

    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    let ext = src.extension().and_then(|e| e.to_str());
    let ts_ms = current_unix_ms();

    for _ in 0..TMP_CREATE_MAX_ATTEMPTS {
        let rand_suffix = random_hex_4bytes();
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem}-{ts_ms}-{rand_suffix}.{e}"),
            _ => format!("{file_name}-{ts_ms}-{rand_suffix}"),
        };
        let candidate = dest_dir.join(candidate_name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate unique trash filename",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "keysmith-io-test-{}-{}-{}",
                label,
                std::process::id(),
                random_hex_4bytes()
            ));
            fs::create_dir_all(&p).unwrap();
            Self { path: p }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_fake_ksl1(vault_id: [u8; 16], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + 16 + body.len());
        out.extend_from_slice(b"KSVLKSL1");
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&vault_id);
        out.extend_from_slice(body);
        out
    }

    fn parse_fake_vault_id(bytes: &[u8]) -> Option<[u8; 16]> {
        if bytes.len() < 28 || &bytes[0..8] != b"KSVLKSL1" {
            return None;
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&bytes[12..28]);
        Some(id)
    }

    #[test]
    fn atomic_write_writes_file_sets_0600_and_leaves_no_tmp() {
        let dir = TempDir::new("atomic-write");
        let target = dir.path.join("vault.keysmith");

        atomic_write_bytes(&target, b"first-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first-version");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Overwrite atomically
        atomic_write_bytes(&target, b"second-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second-version");

        // No leftover .tmp files
        let entries: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["vault.keysmith".to_string()]);
    }

    #[test]
    fn windows_sharing_backoff_retries_three_times() {
        let attempts = AtomicUsize::new(0);
        let res = retry_with_backoff(
            &[1, 1, 1],
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 4 {
                    Err(std::io::Error::from_raw_os_error(32))
                } else {
                    Ok("ok")
                }
            },
            is_windows_sharing_error,
        );
        assert_eq!(res.unwrap(), "ok");
        assert_eq!(attempts.load(Ordering::SeqCst), 4);

        // Exceeding 3 retries fails on 4th attempt
        let fail_attempts = AtomicUsize::new(0);
        let fail_res: Result<(), _> = retry_with_backoff(
            &[1, 1, 1],
            || {
                fail_attempts.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "locked",
                ))
            },
            is_windows_sharing_error,
        );
        assert!(fail_res.is_err());
        assert_eq!(fail_attempts.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn cleanup_stale_tmp_only_removes_matching_target_tmp_files() {
        let dir = TempDir::new("cleanup-tmp");
        let target = dir.path.join("vault.keysmith");
        fs::write(&target, b"live").unwrap();
        fs::write(dir.path.join(".vault.keysmith.deadbeef.tmp"), b"orphan1").unwrap();
        fs::write(dir.path.join(".vault.keysmith.12345678.tmp"), b"orphan2").unwrap();
        // Unrelated temp file in same sync dir must NOT be touched
        fs::write(dir.path.join(".other.txt.abcd1234.tmp"), b"keep").unwrap();
        fs::write(dir.path.join("vault-PC.keysmith"), b"sibling").unwrap();

        let removed = cleanup_stale_tmp_files(&target).unwrap();
        assert_eq!(removed, 2);
        assert!(target.exists());
        assert!(dir.path.join(".other.txt.abcd1234.tmp").exists());
        assert!(dir.path.join("vault-PC.keysmith").exists());
        assert!(!dir.path.join(".vault.keysmith.deadbeef.tmp").exists());
        assert!(!dir.path.join(".vault.keysmith.12345678.tmp").exists());

        // Also verify working-dir tmp cleanup
        let app_data = dir.path.join("app_data");
        let vid = "7f3c2d8a4e114b908c5f22a1b4c8d9e0";
        let w_dir = ensure_working_vault_dirs(&app_data, vid).unwrap();
        fs::write(w_dir.join(".working.keysmith.aaaaaaaa.tmp"), b"stale").unwrap();
        fs::write(w_dir.join(".base.keysmith.bbbbbbbb.tmp"), b"stale").unwrap();
        fs::write(w_dir.join("working.keysmith"), b"keep").unwrap();
        let j_dir = journal_dir(&app_data, vid).unwrap();
        fs::write(j_dir.join(".1000-aa.ksj.cccccccc.tmp"), b"stale").unwrap();

        let working_removed = cleanup_working_dir_tmp_files(&app_data, vid).unwrap();
        assert_eq!(working_removed, 3);
        assert!(w_dir.join("working.keysmith").exists());
    }

    #[test]
    fn sha256_bytes_and_file_match() {
        let dir = TempDir::new("sha256");
        let file_path = dir.path.join("payload.bin");
        let data = vec![0x5au8; 200_000]; // larger than 64 KiB read buffer
        fs::write(&file_path, &data).unwrap();

        let expected = sha256_bytes(&data);
        let actual = sha256_file(&file_path).unwrap();
        assert_eq!(expected.len(), 64);
        assert_eq!(actual, expected);
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn working_copy_layout_and_snapshot_rotation_keeps_at_most_three() {
        let dir = TempDir::new("snapshots");
        let app_data = dir.path.join("app_data");
        let sync_dir = dir.path.join("cloud_sync");
        fs::create_dir_all(&sync_dir).unwrap();
        let vid = "7f3c2d8a4e114b908c5f22a1b4c8d9e0";

        assert_eq!(
            working_path(&app_data, vid).unwrap(),
            app_data.join("local-vaults").join(vid).join("working.keysmith")
        );
        assert_eq!(
            base_path(&app_data, vid).unwrap(),
            app_data.join("local-vaults").join(vid).join("base.keysmith")
        );
        assert_eq!(
            journal_dir(&app_data, vid).unwrap(),
            app_data.join("local-vaults").join(vid).join("journal")
        );
        assert_eq!(
            snapshot_dir(&app_data, vid).unwrap(),
            app_data.join("snapshots").join(format!("local-{vid}"))
        );

        let mut created = Vec::new();
        for i in 0..5 {
            let bytes = make_fake_ksl1([0x11; 16], format!("snap-{i}").as_bytes());
            created.push(save_local_snapshot(&app_data, vid, &bytes).unwrap());
        }

        let listed = list_local_snapshots(&app_data, vid).unwrap();
        assert_eq!(listed.len(), 3);
        // Newest 3 kept in newest-first order
        assert_eq!(listed[0], created[4]);
        assert_eq!(listed[1], created[3]);
        assert_eq!(listed[2], created[2]);
        assert!(!created[0].exists());
        assert!(!created[1].exists());

        // Never wrote anything into sync_dir (no .bak!)
        assert_eq!(fs::read_dir(&sync_dir).unwrap().count(), 0);

        // Reject path traversal
        assert!(working_vault_dir(&app_data, "../escape").is_err());
        assert!(snapshot_dir(&app_data, "a/b").is_err());
    }

    #[test]
    fn conflict_copy_scanner_detects_onedrive_icloud_dropbox_names_and_ignores_others() {
        let dir = TempDir::new("conflict-scan");
        let vid_a = [0xAAu8; 16];
        let vid_b = [0xBBu8; 16];

        let target = dir.path.join("vault.keysmith");
        fs::write(&target, make_fake_ksl1(vid_a, b"primary")).unwrap();

        // Matching conflict copies across cloud providers
        let onedrive = dir.path.join("vault-PC.keysmith");
        let icloud = dir.path.join("vault 2.keysmith");
        let dropbox = dir.path.join("vault (conflicted copy).keysmith");
        fs::write(&onedrive, make_fake_ksl1(vid_a, b"od")).unwrap();
        fs::write(&icloud, make_fake_ksl1(vid_a, b"ic")).unwrap();
        fs::write(&dropbox, make_fake_ksl1(vid_a, b"db")).unwrap();

        // Non-matching files that must be ignored
        let other_vault = dir.path.join("work.keysmith");
        let not_ksl1 = dir.path.join("random.keysmith");
        let wrong_ext = dir.path.join("vault-backup.bak");
        let dotfile_tmp = dir.path.join(".vault.keysmith.12345678.tmp");
        fs::write(&other_vault, make_fake_ksl1(vid_b, b"other")).unwrap();
        fs::write(&not_ksl1, b"not-a-ksl1-file").unwrap();
        fs::write(&wrong_ext, make_fake_ksl1(vid_a, b"bak")).unwrap();
        fs::write(&dotfile_tmp, make_fake_ksl1(vid_a, b"tmp")).unwrap();

        let coord = StdFileCoordinator;
        let found = scan_conflict_copies(&target, vid_a, &coord, parse_fake_vault_id).unwrap();

        let mut expected = vec![dropbox, icloud, onedrive];
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn journal_helpers_build_and_sort_chronologically() {
        let dir = TempDir::new("journal");
        let app_data = dir.path.join("app_data");
        let vid = "7f3c2d8a4e114b908c5f22a1b4c8d9e0";

        let p3 = write_journal_entry(&app_data, vid, 2000, b"op3").unwrap();
        let p1 = write_journal_entry(&app_data, vid, 900, b"op1").unwrap();
        let p2 = write_journal_entry(&app_data, vid, 1000, b"op2").unwrap();

        // Unrelated/temp files in journal dir should be ignored
        let j_dir = journal_dir(&app_data, vid).unwrap();
        fs::write(j_dir.join(".900-aaaa.ksj.12345678.tmp"), b"tmp").unwrap();
        fs::write(j_dir.join("notes.txt"), b"txt").unwrap();

        let listed = list_journal_entries(&app_data, vid).unwrap();
        assert_eq!(listed, vec![p1, p2, p3]);
    }

    #[test]
    fn move_file_into_dir_handles_name_collisions() {
        let dir = TempDir::new("trash-collision");
        let trash_dir = dir.path.join("trash");
        fs::create_dir_all(&trash_dir).unwrap();

        // Pre-existing file with same name in trash
        fs::write(trash_dir.join("vault-PC.keysmith"), b"old").unwrap();

        let src = dir.path.join("vault-PC.keysmith");
        fs::write(&src, b"new-conflict").unwrap();

        let moved = move_file_into_dir(&src, &trash_dir).unwrap();
        assert!(!src.exists());
        assert!(moved.exists());
        assert_eq!(fs::read(&moved).unwrap(), b"new-conflict");
        assert_eq!(fs::read(trash_dir.join("vault-PC.keysmith")).unwrap(), b"old");
    }

    #[test]
    fn std_file_coordinator_read_write_and_missing_trash() {
        let dir = TempDir::new("std-coord");
        let coord = StdFileCoordinator;
        let path = dir.path.join("vault.keysmith");

        assert!(matches!(
            coord.read_coordinated(&path),
            Err(CoreError::NotFound(_))
        ));

        coord.write_atomic_coordinated(&path, b"coordinated-data").unwrap();
        assert_eq!(coord.read_coordinated(&path).unwrap(), b"coordinated-data");

        // Moving a non-existent path to trash is a no-op
        coord.move_to_trash(&dir.path.join("does-not-exist.keysmith")).unwrap();
    }
}
