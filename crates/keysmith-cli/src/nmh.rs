use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde_json::json;

use crate::socket_client::{RpcRequest, RpcResponse, SocketClient, APP_SUPPORT_DIR_NAME};

pub const NMH_HOST_NAME: &str = APP_SUPPORT_DIR_NAME;
pub const DEFAULT_EXTENSION_ID: &str = "ianpdijhflnmmhbmjdhiombdghhpfkmg";
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "keysmith@keysmith.dev";
const MAX_INCOMING_NMH_BYTES: usize = 16 * 1024 * 1024;
const MAX_OUTGOING_NMH_BYTES: usize = 1024 * 1024;

pub fn is_nmh_invocation_args<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let json_name = format!("{NMH_HOST_NAME}.json").to_ascii_lowercase();
    let ff_json_name = format!("{NMH_HOST_NAME}.firefox.json").to_ascii_lowercase();
    for raw in args {
        let arg = raw.as_ref().trim();
        if arg.is_empty() {
            continue;
        }
        if arg.starts_with("chrome-extension://")
            || arg.starts_with("moz-extension://")
            || arg.eq_ignore_ascii_case(DEFAULT_FIREFOX_EXTENSION_ID)
        {
            return true;
        }
        let low = arg.to_ascii_lowercase();
        if low.ends_with(&json_name) || low.ends_with(&ff_json_name) {
            return true;
        }
    }
    false
}

/// Reads a single 4-byte native-endian length-prefixed JSON message from `reader`.
/// Returns `Ok(None)` on clean EOF before the 4-byte header.
pub fn read_nmh_message<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("Failed to read Native Messaging length prefix"),
    }

    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 {
        return Err(anyhow!("Native Messaging frame length cannot be 0"));
    }
    if len > MAX_INCOMING_NMH_BYTES {
        return Err(anyhow!(
            "Native Messaging frame exceeds maximum size: {len} bytes"
        ));
    }

    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .context("Failed to read Native Messaging payload")?;
    Ok(Some(payload))
}

/// Writes a 4-byte native-endian length-prefixed JSON message to `writer` and flushes.
pub fn write_nmh_message<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_OUTGOING_NMH_BYTES {
        return Err(anyhow!(
            "Outgoing Native Messaging payload exceeds 1 MiB Chrome limit ({} bytes)",
            payload.len()
        ));
    }
    let len_bytes = (payload.len() as u32).to_ne_bytes();
    writer
        .write_all(&len_bytes)
        .context("Failed to write Native Messaging length prefix")?;
    writer
        .write_all(payload)
        .context("Failed to write Native Messaging payload")?;
    writer
        .flush()
        .context("Failed to flush Native Messaging stdout")?;
    Ok(())
}

/// Runs the Chrome Native Messaging Host stdio loop, bridging to `keysmith.sock`.
pub async fn run_nmh() -> Result<()> {
    let client = SocketClient::from_nmh_default_path()?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);

    // Blocking stdin reader thread so stdio doesn't stall the tokio runtime
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut locked = stdin.lock();
        while let Ok(Some(msg)) = read_nmh_message(&mut locked) {
            if tx.blocking_send(msg).is_err() {
                break;
            }
        }
    });

    let stdout = std::io::stdout();
    while let Some(raw_bytes) = rx.recv().await {
        let resp = match serde_json::from_slice::<RpcRequest>(&raw_bytes) {
            Ok(req) => match client.send_raw_request(&req).await {
                Ok(rpc_resp) => rpc_resp,
                Err(err) => RpcResponse {
                    id: req.id,
                    ok: false,
                    result: None,
                    error: Some(err.to_string()),
                },
            },
            Err(err) => RpcResponse {
                id: 0,
                ok: false,
                result: None,
                error: Some(format!("Invalid JSON request: {err}")),
            },
        };

        let out_bytes = serde_json::to_vec(&resp).context("Failed to serialize NMH response")?;
        let mut locked_out = stdout.lock();
        write_nmh_message(&mut locked_out, &out_bytes)?;
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget {
    Chrome,
    Edge,
    Arc,
    Brave,
    Firefox,
}

impl BrowserTarget {
    pub fn label(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Edge => "Microsoft Edge",
            Self::Arc => "Arc",
            Self::Brave => "Brave",
            Self::Firefox => "Firefox",
        }
    }

    pub fn windows_registry_key(self) -> &'static str {
        match self {
            Self::Chrome => r"HKCU\Software\Google\Chrome\NativeMessagingHosts\dev.keysmith.desktop",
            Self::Edge => r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\dev.keysmith.desktop",
            Self::Arc => r"HKCU\Software\TheBrowserCompany\Arc\NativeMessagingHosts\dev.keysmith.desktop",
            Self::Brave => r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\dev.keysmith.desktop",
            Self::Firefox => r"HKCU\Software\Mozilla\NativeMessagingHosts\dev.keysmith.desktop",
        }
    }

    pub fn linux_manifest_dir(self, config_dir: &Path) -> PathBuf {
        match self {
            Self::Chrome => config_dir
                .join("google-chrome")
                .join("NativeMessagingHosts"),
            Self::Edge => config_dir
                .join("microsoft-edge")
                .join("NativeMessagingHosts"),
            Self::Arc => config_dir
                .join("chromium")
                .join("NativeMessagingHosts"),
            Self::Brave => config_dir
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("NativeMessagingHosts"),
            Self::Firefox => config_dir.join("mozilla").join("native-messaging-hosts"),
        }
    }

    pub fn manifest_dir(self, home: &Path) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            if self == Self::Firefox {
                return home.join(".mozilla").join("native-messaging-hosts");
            }
            let config_dir = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            self.linux_manifest_dir(&config_dir)
        }
        #[cfg(target_os = "macos")]
        {
            let app_support = home.join("Library").join("Application Support");
            match self {
                Self::Chrome => app_support
                    .join("Google")
                    .join("Chrome")
                    .join("NativeMessagingHosts"),
                Self::Edge => app_support
                    .join("Microsoft Edge")
                    .join("NativeMessagingHosts"),
                Self::Arc => app_support
                    .join("Arc")
                    .join("User Data")
                    .join("NativeMessagingHosts"),
                Self::Brave => app_support
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("NativeMessagingHosts"),
                Self::Firefox => app_support
                    .join("Mozilla")
                    .join("NativeMessagingHosts"),
            }
        }
        #[cfg(target_os = "windows")]
        {
            let _ = self;
            crate::socket_client::default_app_data_dir()
                .unwrap_or_else(|_| {
                    home.join("AppData")
                        .join("Roaming")
                        .join(APP_SUPPORT_DIR_NAME)
                })
                .join("nmh")
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = self;
            home.to_path_buf()
        }
    }
}

pub fn normalize_host_binary_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

pub fn build_nmh_manifest_json(host_binary_path: &Path, extension_id: &str) -> serde_json::Value {
    json!({
        "name": NMH_HOST_NAME,
        "description": "Keysmith Desktop Native Messaging Host",
        "path": normalize_host_binary_path(host_binary_path),
        "type": "stdio",
        "allowed_origins": [
            format!("chrome-extension://{extension_id}/")
        ]
    })
}

pub fn build_firefox_nmh_manifest_json(
    host_binary_path: &Path,
    extension_id: &str,
) -> serde_json::Value {
    json!({
        "name": NMH_HOST_NAME,
        "description": "Keysmith Desktop Native Messaging Host",
        "path": normalize_host_binary_path(host_binary_path),
        "type": "stdio",
        "allowed_extensions": [extension_id]
    })
}

fn is_valid_firefox_extension_id(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && (trimmed.contains('@')
            || (trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() > 2))
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '{' | '}'))
}

pub fn install_nmh_manifests(
    home: &Path,
    host_binary_path: &Path,
    extension_id: &str,
    targets: &[BrowserTarget],
) -> Result<Vec<PathBuf>> {
    let trimmed = extension_id.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '{' | '}'))
    {
        return Err(anyhow!(
            "Invalid browser extension id: '{extension_id}'"
        ));
    }

    let selected = if targets.is_empty() {
        vec![BrowserTarget::Chrome]
    } else {
        targets.to_vec()
    };

    let mut written = Vec::with_capacity(selected.len());
    for target in selected {
        let dir = target.manifest_dir(home);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("Failed to create {}", dir.display()))?;

        let (file_name, manifest) = if target == BrowserTarget::Firefox {
            let ff_ext = if is_valid_firefox_extension_id(trimmed) {
                trimmed
            } else if trimmed == DEFAULT_EXTENSION_ID {
                DEFAULT_FIREFOX_EXTENSION_ID
            } else {
                return Err(anyhow!(
                    "Invalid Firefox extension id: '{extension_id}' (expected e.g. {DEFAULT_FIREFOX_EXTENSION_ID})"
                ));
            };
            let fname = if cfg!(windows) {
                format!("{NMH_HOST_NAME}.firefox.json")
            } else {
                format!("{NMH_HOST_NAME}.json")
            };
            (fname, build_firefox_nmh_manifest_json(host_binary_path, ff_ext))
        } else {
            if !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(anyhow!(
                    "Invalid Chromium browser extension id: '{extension_id}'"
                ));
            }
            (
                format!("{NMH_HOST_NAME}.json"),
                build_nmh_manifest_json(host_binary_path, trimmed),
            )
        };

        let formatted = serde_json::to_vec_pretty(&manifest)?;
        let file_path = dir.join(file_name);
        std::fs::write(&file_path, &formatted)
            .with_context(|| format!("Failed to write {}", file_path.display()))?;

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let file_str = normalize_host_binary_path(&file_path);
            let status = std::process::Command::new("reg")
                .args([
                    "add",
                    target.windows_registry_key(),
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &file_str,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .with_context(|| format!("Failed to register {}", target.windows_registry_key()))?;
            if !status.success() {
                return Err(anyhow!(
                    "reg add failed for {} (exit {:?})",
                    target.windows_registry_key(),
                    status.code()
                ));
            }
        }

        written.push(file_path);
    }

    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn nmh_four_byte_native_endian_framing_roundtrip() {
        let msg = br#"{"id":1,"method":"status","params":{}}"#;
        let mut buf = Vec::new();
        write_nmh_message(&mut buf, msg).unwrap();

        assert_eq!(&buf[..4], &(msg.len() as u32).to_ne_bytes());
        assert_eq!(&buf[4..], msg);

        let mut cursor = Cursor::new(buf);
        let decoded = read_nmh_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);

        // Clean EOF returns None
        assert!(read_nmh_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn nmh_rejects_oversized_or_zero_frames() {
        let mut zero = Cursor::new(0u32.to_ne_bytes().to_vec());
        assert!(read_nmh_message(&mut zero).is_err());

        let oversized_len = ((MAX_INCOMING_NMH_BYTES + 1) as u32).to_ne_bytes();
        let mut oversized = Cursor::new(oversized_len.to_vec());
        assert!(read_nmh_message(&mut oversized).is_err());
    }

    #[test]
    fn is_nmh_invocation_args_handles_chromium_and_firefox_patterns() {
        assert!(is_nmh_invocation_args(["chrome-extension://ianpdijhflnmmhbmjdhiombdghhpfkmg/"]));
        assert!(is_nmh_invocation_args(["--parent-window=1234", "chrome-extension://id/"]));
        assert!(is_nmh_invocation_args([
            r"C:\Users\alice\AppData\Roaming\dev.keysmith.desktop\nmh\dev.keysmith.desktop.firefox.json",
            "keysmith@keysmith.dev",
        ]));
        assert!(!is_nmh_invocation_args(["status"]));
        assert!(!is_nmh_invocation_args(["--help"]));
    }

    #[test]
    fn normalize_host_binary_path_and_registry_keys_work() {
        assert_eq!(
            normalize_host_binary_path(Path::new(r"\\?\C:\Program Files\Keysmith\ks.exe")),
            r"C:\Program Files\Keysmith\ks.exe"
        );
        assert_eq!(
            BrowserTarget::Firefox.windows_registry_key(),
            r"HKCU\Software\Mozilla\NativeMessagingHosts\dev.keysmith.desktop"
        );
        assert_eq!(
            BrowserTarget::Chrome.windows_registry_key(),
            r"HKCU\Software\Google\Chrome\NativeMessagingHosts\dev.keysmith.desktop"
        );
    }

    #[test]
    fn install_nmh_writes_valid_manifests_for_selected_browsers_including_firefox() {
        let temp_home = std::env::temp_dir().join(format!("ks_nmh_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_home);
        std::fs::create_dir_all(&temp_home).unwrap();

        let bin = PathBuf::from("/usr/local/bin/ks");
        let paths = install_nmh_manifests(
            &temp_home,
            &bin,
            DEFAULT_EXTENSION_ID,
            &[
                BrowserTarget::Chrome,
                BrowserTarget::Edge,
                BrowserTarget::Arc,
                BrowserTarget::Firefox,
            ],
        )
        .unwrap();

        assert_eq!(paths.len(), 4);
        for (idx, path) in paths.iter().enumerate() {
            assert!(path.exists());
            let parsed: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(parsed["name"], "dev.keysmith.desktop");
            assert_eq!(parsed["path"], "/usr/local/bin/ks");
            assert_eq!(parsed["type"], "stdio");
            if idx == 3 {
                assert_eq!(parsed["allowed_extensions"][0], DEFAULT_FIREFOX_EXTENSION_ID);
            } else {
                assert_eq!(
                    parsed["allowed_origins"][0],
                    format!("chrome-extension://{DEFAULT_EXTENSION_ID}/")
                );
            }
        }

        let custom_ext_id = "abcdefghijklmnopabcdefghijklmnop";
        let custom_paths = install_nmh_manifests(
            &temp_home,
            &bin,
            custom_ext_id,
            &[BrowserTarget::Chrome],
        )
        .unwrap();
        let custom_parsed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&custom_paths[0]).unwrap()).unwrap();
        assert_eq!(
            custom_parsed["allowed_origins"][0],
            format!("chrome-extension://{custom_ext_id}/")
        );

        let _ = std::fs::remove_dir_all(&temp_home);
    }
}
