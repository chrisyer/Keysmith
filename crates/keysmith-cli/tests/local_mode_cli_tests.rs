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
