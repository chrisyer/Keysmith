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

    #[test]
    fn windows_file_dialog_ps_sets_utf8_escapes_quotes_and_sets_default_ext() {
        let open_ps = build_windows_open_dialog_ps(
            Some("打开 '中文' 保险库"),
            Some(&["keysmith".to_string(), ".kdbx".to_string()]),
        );
        assert!(open_ps.contains("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8"));
        assert!(open_ps.contains("$OutputEncoding = [System.Text.Encoding]::UTF8"));
        assert!(open_ps.contains("$owner.TopMost = $true"));
        assert!(open_ps.contains("$d.Title = '打开 ''中文'' 保险库'"));
        assert!(open_ps.contains("*.keysmith;*.kdbx"));
        assert!(open_ps.contains("[Console]::Out.Write($d.FileName)"));

        let save_ps = build_windows_save_dialog_ps(
            Some("保存测试"),
            Some("我的'密码库.keysmith"),
            Some(&["keysmith".to_string()]),
        );
        assert!(save_ps.contains("$d.FileName = '我的''密码库.keysmith'"));
        assert!(save_ps.contains("$d.AddExtension = $true"));
        assert!(save_ps.contains("$d.DefaultExt = 'keysmith'"));
        assert_eq!(escape_powershell_single_quoted("a\0'b\nc\rd"), "a''b c d");
    }

    #[test]
    fn macos_launch_agent_xml_escaping_handles_special_chars() {
        assert_eq!(
            crate::macos::escape_xml_text("/Applications/Key & <Smith>'s \"App\".app"),
            "/Applications/Key &amp; &lt;Smith&gt;&apos;s &quot;App&quot;.app"
        );
    }
