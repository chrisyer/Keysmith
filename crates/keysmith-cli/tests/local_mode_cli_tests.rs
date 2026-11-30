use keysmith_cli::nmh::{read_nmh_message, write_nmh_message};
use keysmith_cli::ssh_agent::{
    decode_ssh_string, encode_agent_frame, format_ed25519_signature_blob, read_agent_frame,
    write_agent_frame, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENT_IDENTITIES_ANSWER,
};
use serde_json::json;

#[cfg(unix)]
mod unix_local_daemon_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use keysmith_cli::inject::{
        extract_ks_references, render_template, resolve_all_references, resolve_reference_string,
        run_with_secret_env, write_restricted_file,
    };
    use keysmith_cli::socket_client::{RpcRequest, RpcResponse, SocketClient};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "keysmith-cli-local-e2e-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    async fn spawn_local_mode_mock_daemon(
        sock_path: PathBuf,
        expected_token: String,
    ) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tok = expected_token.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let req: RpcRequest = serde_json::from_str(&line).unwrap();
                        let resp = if req.auth_token.as_deref() != Some(tok.as_str()) {
                            RpcResponse {
                                id: req.id,
                                ok: false,
                                result: None,
                                error: Some("unauthorized IPC token".to_string()),
                            }
                        } else {
                            match req.method.as_str() {
                                "status" => RpcResponse {
                                    id: req.id,
                                    ok: true,
                                    result: Some(json!({
                                        "status": "Unlocked",
                                        "mode": "local",
                                        "displayName": "Personal Local Vault",
                                        "vaultId": "7f3c2d8a4e114b908c5f22a1b4c8d9e0",
                                        "syncState": "synced"
                                    })),
                                    error: None,
                                },
                                "list" => RpcResponse {
                                    id: req.id,
                                    ok: true,
                                    result: Some(json!([
                                        {
                                            "id": "local-item-1",
                                            "title": "Local GitHub",
                                            "category": "login",
                                            "username": "alice"
                                        }
                                    ])),
                                    error: None,
                                },
                                "get" => {
                                    let reveal = req
                                        .params
                                        .get("reveal")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false);
                                    RpcResponse {
                                        id: req.id,
                                        ok: true,
                                        result: Some(json!({
                                            "value": if reveal { "local-secret-pw" } else { "••••••••" }
                                        })),
                                        error: None,
                                    }
                                }
                                "resolve_secret_ref" => {
                                    let reference = req
                                        .params
                                        .get("reference")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    if reference == "ks://Personal/LocalGitHub/password" {
                                        RpcResponse {
                                            id: req.id,
                                            ok: true,
                                            result: Some(json!({ "value": "local-secret-pw" })),
                                            error: None,
                                        }
                                    } else {
                                        RpcResponse {
                                            id: req.id,
                                            ok: false,
                                            result: None,
                                            error: Some("reference not found".to_string()),
                                        }
                                    }
                                }
                                "totp" => RpcResponse {
                                    id: req.id,
                                    ok: true,
                                    result: Some(json!({ "code": "654321", "remainingSeconds": 25 })),
                                    error: None,
                                },
                                "ssh_list_keys" => RpcResponse {
                                    id: req.id,
                                    ok: true,
                                    result: Some(json!({
                                        "keys": [
                                            {
                                                "itemId": "ssh-1",
                                                "title": "Local Ed25519",
                                                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey local@test",
                                                "fingerprintSha256": "SHA256:mockfp"
                                            }
                                        ]
                                    })),
                                    error: None,
                                },
                                "passkey_match" => RpcResponse {
                                    id: req.id,
                                    ok: true,
                                    result: Some(json!({
                                        "matched": true,
                                        "rpId": "github.com"
                                    })),
                                    error: None,
                                },
                                other => RpcResponse {
                                    id: req.id,
                                    ok: false,
                                    result: None,
                                    error: Some(format!("unsupported method: {other}")),
                                },
                            }
                        };
                        let mut out = serde_json::to_vec(&resp).unwrap();
                        out.push(b'\n');
                        let _ = writer.write_all(&out).await;
                        let _ = writer.flush().await;
                    }
                });
            }
        })
    }

    #[tokio::test]
    async fn cli_socket_inject_and_secret_env_work_with_local_mode_daemon() {
        let dir = TempDir::new("daemon");
        let sock_path = dir.path.join("keysmith.sock");
        let token_path = dir.path.join("ipc-cli.token");
        std::fs::write(&token_path, "test-local-cli-token\n").unwrap();

        let server =
            spawn_local_mode_mock_daemon(sock_path.clone(), "test-local-cli-token".into()).await;
        let client = SocketClient::new(sock_path).with_token_path(token_path);

        let st = client.status().await.unwrap();
        assert_eq!(st["status"], "Unlocked");
        assert_eq!(st["mode"], "local");
        assert_eq!(st["syncState"], "synced");

        let items = client.list(None).await.unwrap();
        assert_eq!(items[0]["title"], "Local GitHub");

        let redacted = client
            .get_with_reveal("Local GitHub", Some("password"), false)
            .await
            .unwrap();
        assert_eq!(redacted["value"], "••••••••");

        let revealed = client
            .get_with_reveal("Local GitHub", Some("password"), true)
            .await
            .unwrap();
        assert_eq!(revealed["value"], "local-secret-pw");

        assert_eq!(client.totp("Local GitHub").await.unwrap()["code"], "654321");
        assert_eq!(
            client.ssh_list_keys().await.unwrap()["keys"][0]["title"],
            "Local Ed25519"
        );
        assert_eq!(
            client
                .passkey_match(json!({ "action": "get", "rpId": "github.com" }))
                .await
                .unwrap()["matched"],
            true
        );

        // Reference resolution & restricted template injection
        let resolved_single =
            resolve_reference_string(&client, "ks://Personal/LocalGitHub/password")
                .await
                .unwrap();
        assert_eq!(resolved_single, "local-secret-pw");

        let tpl = "API_TOKEN=ks://Personal/LocalGitHub/password\n";
        let refs = extract_ks_references(tpl);
        assert_eq!(refs, vec!["ks://Personal/LocalGitHub/password"]);
        let resolved_map = resolve_all_references(&client, &refs).await.unwrap();
        let rendered = render_template(tpl, &resolved_map).unwrap();
        assert_eq!(rendered, "API_TOKEN=local-secret-pw\n");

        let out_file = dir.path.join("rendered.env");
        write_restricted_file(&out_file, &rendered).unwrap();
        assert_eq!(std::fs::read_to_string(&out_file).unwrap(), rendered);
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Subprocess secret env injection (`ks run`)
        let env_file = dir.path.join("local.env");
        std::fs::write(&env_file, "LOCAL_SECRET=ks://Personal/LocalGitHub/password\n").unwrap();
        let exit_code = run_with_secret_env(
            &client,
            Some(&env_file),
            false,
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test \"$LOCAL_SECRET\" = 'local-secret-pw'".to_string(),
            ],
        )
        .await
        .unwrap();
        assert_eq!(exit_code, 0);

        server.abort();
    }
}

#[tokio::test]
async fn cli_nmh_and_ssh_agent_wire_framing_roundtrip() {
    // 1. NMH framing round-trip
    let req_bytes = serde_json::to_vec(&json!({
        "id": 7,
        "method": "status",
        "params": {}
    }))
    .unwrap();
    let mut pipe = Vec::new();
    write_nmh_message(&mut pipe, &req_bytes).unwrap();
    let mut cursor = std::io::Cursor::new(pipe);
    let read_back = read_nmh_message(&mut cursor).unwrap().unwrap();
    assert_eq!(read_back, req_bytes);
    assert!(read_nmh_message(&mut cursor).unwrap().is_none());

    // 2. SSH Agent frame & Ed25519 signature blob formatting
    let frame = encode_agent_frame(SSH_AGENTC_REQUEST_IDENTITIES, &[]);
    let mut frame_cursor = std::io::Cursor::new(frame);
    let (msg_type, payload) = read_agent_frame(&mut frame_cursor).await.unwrap().unwrap();
    assert_eq!(msg_type, SSH_AGENTC_REQUEST_IDENTITIES);
    assert!(payload.is_empty());

    let mut out_buf = Vec::new();
    write_agent_frame(&mut out_buf, SSH_AGENT_IDENTITIES_ANSWER, &[0, 0, 0, 0])
        .await
        .unwrap();
    let mut out_cursor = std::io::Cursor::new(out_buf);
    let (ans_type, ans_payload) = read_agent_frame(&mut out_cursor).await.unwrap().unwrap();
    assert_eq!(ans_type, SSH_AGENT_IDENTITIES_ANSWER);
    assert_eq!(ans_payload, vec![0, 0, 0, 0]);

    let raw_sig = [0xABu8; 64];
    let wrapped = format_ed25519_signature_blob(&raw_sig).unwrap();
    let mut slice = wrapped.as_slice();
    assert_eq!(decode_ssh_string(&mut slice).unwrap(), b"ssh-ed25519");
    assert_eq!(decode_ssh_string(&mut slice).unwrap(), &raw_sig);
    assert!(slice.is_empty());
}

#[tokio::test]
async fn standalone_headless_cli_binary_e2e_workflow() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    use keysmith_cli::standalone::session_file_path;
    use keysmith_core::domain::{
        FieldPurpose, FieldType, ItemCategory, ItemDraft, ItemField, ItemSection,
        LocalVaultCreateInput, DEFAULT_PERSONAL_VAULT_ID,
    };
    use keysmith_core::traits::{NoopBiometricKeyStore, NoopClipboardManager};
    use keysmith_core::AppCore;

    let temp_dir = std::env::temp_dir().join(format!(
        "keysmith-cli-standalone-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let vault_path = temp_dir.join("standalone-cli.keysmith");

    // 1. Seed a real `.keysmith` vault + item with linked custom field in temp data dir
    {
        let core = AppCore::with_data_dir(
            &temp_dir,
            Arc::new(NoopBiometricKeyStore),
            Arc::new(NoopClipboardManager),
        )
        .unwrap();
        core.local_vault_create(LocalVaultCreateInput {
            target_path: vault_path.to_string_lossy().to_string(),
            name: "StandaloneVault".to_string(),
            master_password: "CliStandalone#2026".to_string(),
            key_file_path: None,
            generate_key_file_path: None,
            kdf_iterations: Some(1),
            kdf_memory_mib: Some(16),
            kdf_parallelism: Some(1),
        })
        .await
        .unwrap();

        core.item_create(ItemDraft {
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            category: ItemCategory::Login,
            title: "ProdDB".to_string(),
            sections: vec![ItemSection {
                id: "sec-1".to_string(),
                title: "Credentials".to_string(),
                fields: vec![
                    ItemField {
                        id: "f-user".to_string(),
                        label: "Username".to_string(),
                        value: "db_admin".to_string(),
                        field_type: FieldType::Text,
                        purpose: Some(FieldPurpose::Username),
                        sensitive: false,
                        copyable: true,
                        linked_id: None,
                    },
                    ItemField {
                        id: "f-pass".to_string(),
                        label: "Password".to_string(),
                        value: "StandaloneSecret!99".to_string(),
                        field_type: FieldType::Password,
                        purpose: Some(FieldPurpose::Password),
                        sensitive: true,
                        copyable: true,
                        linked_id: None,
                    },
                    ItemField {
                        id: "f-linked".to_string(),
                        label: "LinkedUsername".to_string(),
                        value: String::new(),
                        field_type: FieldType::Linked,
                        purpose: None,
                        sensitive: false,
                        copyable: true,
                        linked_id: Some(100),
                    },
                ],
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    }

    let ks_bin = env!("CARGO_BIN_EXE_ks");
    let data_dir_str = temp_dir.to_string_lossy().to_string();
    let vault_path_str = vault_path.to_string_lossy().to_string();

    // 2. Unlock headlessly via `--password-stdin --raw`
    let mut unlock_child = Command::new(ks_bin)
        .args([
            "--standalone",
            "--data-dir",
            &data_dir_str,
            "--vault",
            &vault_path_str,
            "unlock",
            "--password-stdin",
            "--raw",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    unlock_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"CliStandalone#2026\n")
        .unwrap();
    let unlock_out = unlock_child.wait_with_output().unwrap();
    assert!(
        unlock_out.status.success(),
        "unlock failed: {}",
        String::from_utf8_lossy(&unlock_out.stderr)
    );
    let session_token = String::from_utf8(unlock_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(!session_token.is_empty());

    let ses_file = session_file_path(&temp_dir);
    assert!(ses_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ses_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 3. `ks status --json`
    let status_out = Command::new(ks_bin)
        .args(["--standalone", "--data-dir", &data_dir_str, "status", "--json"])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["status"], "Unlocked");
    assert_eq!(status_json["standalone"], true);

    // 4. `ks list --json`
    let list_out = Command::new(ks_bin)
        .args(["--standalone", "--data-dir", &data_dir_str, "list", "--json"])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json[0]["title"], "ProdDB");

    // 5. `ks get` redacted vs `--reveal` + Linked field resolution
    let redacted_out = Command::new(ks_bin)
        .args([
            "--standalone",
            "--data-dir",
            &data_dir_str,
            "get",
            "ProdDB",
            "--field",
            "password",
        ])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(redacted_out.status.success());
    assert_eq!(
        String::from_utf8(redacted_out.stdout).unwrap().trim(),
        "[REDACTED]"
    );

    let revealed_out = Command::new(ks_bin)
        .args([
            "--standalone",
            "--data-dir",
            &data_dir_str,
            "get",
            "ProdDB",
            "--field",
            "password",
            "--reveal",
        ])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(revealed_out.status.success());
    assert_eq!(
        String::from_utf8(revealed_out.stdout).unwrap().trim(),
        "StandaloneSecret!99"
    );

    let linked_out = Command::new(ks_bin)
        .args([
            "--standalone",
            "--data-dir",
            &data_dir_str,
            "get",
            "ProdDB",
            "--field",
            "LinkedUsername",
        ])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(linked_out.status.success());
    assert_eq!(
        String::from_utf8(linked_out.stdout).unwrap().trim(),
        "db_admin"
    );

    // 6. `ks read` & `ks inject`
    let read_out = Command::new(ks_bin)
        .args([
            "--standalone",
            "--data-dir",
            &data_dir_str,
            "read",
            "-n",
            "ks://Personal/ProdDB/password",
        ])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(read_out.status.success());
    assert_eq!(
        String::from_utf8(read_out.stdout).unwrap(),
        "StandaloneSecret!99"
    );

    let tpl_path = temp_dir.join("tpl.env");
    let rendered_path = temp_dir.join("out.env");
    std::fs::write(&tpl_path, "DB_PASS={{ ks://Personal/ProdDB/password }}\n").unwrap();
    let inject_out = Command::new(ks_bin)
        .args([
            "--standalone",
            "--data-dir",
            &data_dir_str,
            "inject",
            "-i",
            &tpl_path.to_string_lossy(),
            "-o",
            &rendered_path.to_string_lossy(),
        ])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(inject_out.status.success());
    assert_eq!(
        std::fs::read_to_string(&rendered_path).unwrap(),
        "DB_PASS=StandaloneSecret!99\n"
    );

    // 7. Wrong KS_SESSION token must fail authentication
    let bad_out = Command::new(ks_bin)
        .args(["--standalone", "--data-dir", &data_dir_str, "list"])
        .env("KS_SESSION", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
        .output()
        .unwrap();
    assert!(!bad_out.status.success());

    // 8. `ks lock` removes cli-session.json and transitions status back to Locked
    let lock_out = Command::new(ks_bin)
        .args(["--standalone", "--data-dir", &data_dir_str, "lock"])
        .output()
        .unwrap();
    assert!(lock_out.status.success());
    assert!(!ses_file.exists());

    let locked_status = Command::new(ks_bin)
        .args(["--standalone", "--data-dir", &data_dir_str, "status", "--json"])
        .env("KS_SESSION", &session_token)
        .output()
        .unwrap();
    assert!(locked_status.status.success());
    let locked_json: serde_json::Value = serde_json::from_slice(&locked_status.stdout).unwrap();
    assert_eq!(locked_json["status"], "Locked");

    let _ = std::fs::remove_dir_all(&temp_dir);
}
