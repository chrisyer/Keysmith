use super::passkey_rpc::{passkey_eligible_for_get_request, validate_passkey_origin_and_tab};
#[cfg(unix)]
use super::ssh::format_peer_process_label;
use super::vault_rpc::sanitize_rpc_item_value;
use super::*;


    #[test]
    fn ipc_token_auth_and_role_allowlist_work() {
        let dir =
            std::env::temp_dir().join(format!("keysmith_ipc_tok_test_{}", new_uuid()));
        init_ipc_tokens(&dir).expect("init_ipc_tokens");

        let nmh_tok = std::fs::read_to_string(dir.join(NMH_TOKEN_FILE_NAME)).expect("read nmh");
        let cli_tok = std::fs::read_to_string(dir.join(CLI_TOKEN_FILE_NAME)).expect("read cli");
        assert_eq!(nmh_tok.len(), 64);
        assert_eq!(cli_tok.len(), 64);
        assert_ne!(nmh_tok, cli_tok);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let nmh_mode = std::fs::metadata(dir.join(NMH_TOKEN_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(nmh_mode, 0o600);
        }

        assert_eq!(authenticate_ipc_token(None), None);
        assert_eq!(authenticate_ipc_token(Some("")), None);
        assert_eq!(authenticate_ipc_token(Some("wrong-token")), None);
        assert_eq!(
            authenticate_ipc_token(Some(&nmh_tok)),
            Some(ClientRole::BrowserExtension)
        );
        assert_eq!(
            authenticate_ipc_token(Some(&cli_tok)),
            Some(ClientRole::Cli)
        );

        assert!(is_method_allowed(ClientRole::BrowserExtension, "passkey_assert"));
        assert!(is_method_allowed(ClientRole::BrowserExtension, "unlock_biometric"));
        assert!(!is_method_allowed(ClientRole::BrowserExtension, "ssh_sign_ed25519"));
        assert!(!is_method_allowed(ClientRole::BrowserExtension, "resolve_secret_ref"));

        assert!(is_method_allowed(ClientRole::Cli, "ssh_sign_ed25519"));
        assert!(is_method_allowed(ClientRole::Cli, "resolve_secret_ref"));
        assert!(!is_method_allowed(ClientRole::Cli, "passkey_assert"));
        assert!(!is_method_allowed(ClientRole::Cli, "unlock_biometric"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_passkey_origin_and_tab_enforces_non_cross_origin() {
        assert!(validate_passkey_origin_and_tab(
            "https://app.example.com",
            "https://app.example.com/login",
            false
        )
        .is_ok());
        assert!(validate_passkey_origin_and_tab(
            "https://evil.example.com",
            "https://bank.example.com/login",
            false
        )
        .is_err());
        assert!(validate_passkey_origin_and_tab(
            "https://idp.example.com",
            "https://shop.example.com/checkout",
            true
        )
        .is_ok());
        assert!(validate_passkey_origin_and_tab("javascript:alert(1)", "", false).is_err());
    }

    #[test]
    fn sanitize_rpc_item_value_redacts_secrets_per_role() {
        let sample = json!({
            "id": "item-1",
            "username": "alice",
            "password": "super-secret-password",
            "totp": "JBSWY3DPEHPK3PXP",
            "payload": {
                "passkeys": [{
                    "credentialId": "cred-1",
                    "rpId": "example.com",
                    "privateKeyPkcs8": "SECRET_PKCS8_KEY"
                }],
                "passwordHistory": [{
                    "password": "old-password",
                    "lastUsedDate": "2026-01-01T00:00:00Z"
                }],
                "sections": [{
                    "id": "sec-1",
                    "title": "Main",
                    "fields": [
                        { "fieldType": "Password", "sensitive": true, "value": "super-secret-password" },
                        { "fieldType": "SshPrivateKey", "sensitive": true, "value": "-----BEGIN OPENSSH PRIVATE KEY-----" },
                        { "fieldType": "Text", "sensitive": false, "value": "alice" }
                    ]
                }]
            }
        });

        // BrowserExtension keeps login password for autofill but never sees passkey privateKeyPkcs8, SSH private key, or passwordHistory
        let mut ext_val = sample.clone();
        sanitize_rpc_item_value(&mut ext_val, ClientRole::BrowserExtension, false);
        assert_eq!(ext_val["password"], "super-secret-password");
        assert!(ext_val["payload"]["passkeys"][0].get("privateKeyPkcs8").is_none());
        assert_eq!(ext_val["payload"]["passwordHistory"][0]["password"], "[REDACTED]");
        assert_eq!(ext_val["payload"]["sections"][0]["fields"][1]["value"], "[REDACTED]");

        // CLI defaults to redacted sensitive fields unless reveal=true
        let mut cli_redacted = sample.clone();
        sanitize_rpc_item_value(&mut cli_redacted, ClientRole::Cli, false);
        assert_eq!(cli_redacted["redacted"], true);
        assert_eq!(cli_redacted["password"], "[REDACTED]");
        assert_eq!(cli_redacted["totp"], "[REDACTED]");
        assert_eq!(cli_redacted["payload"]["sections"][0]["fields"][0]["value"], "[REDACTED]");
        assert_eq!(cli_redacted["payload"]["sections"][0]["fields"][2]["value"], "alice");
        assert!(cli_redacted["payload"]["passkeys"][0].get("privateKeyPkcs8").is_none());

        // CLI with reveal=true exposes secrets while still never exposing raw passkey private keys
        let mut cli_revealed = sample;
        sanitize_rpc_item_value(&mut cli_revealed, ClientRole::Cli, true);
        assert_eq!(cli_revealed["password"], "super-secret-password");
        assert_eq!(cli_revealed["payload"]["sections"][0]["fields"][0]["value"], "super-secret-password");
        assert!(cli_revealed["payload"]["passkeys"][0].get("privateKeyPkcs8").is_none());
    }

    #[test]
    fn passkey_discoverable_filter_respects_allow_credentials() {
        let make_pk = |cred_id: &str, discoverable: bool| keysmith_core::domain::PasskeyCredential {
            credential_id: cred_id.to_string(),
            rp_id: "bitwarden.com".to_string(),
            rp_name: "Bitwarden".to_string(),
            user_handle: "dXNlci0x".to_string(),
            user_name: "user@example.com".to_string(),
            user_display_name: "User".to_string(),
            algorithm: -7,
            private_key_pkcs8: "dummy".to_string(),
            public_key_spki: "dummy".to_string(),
            sign_count: 0,
            discoverable,
            aaguid: "00000000-0000-0000-0000-000000000000".to_string(),
            transports: vec!["internal".to_string()],
            backed_up: true,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            last_used_at: None,
        };

        let non_discoverable = make_pk("2XkRMA59T1-fIlMFjLB_-Q", false);
        let discoverable = make_pk("3YkRMA59T1-fIlMFjLB_-Q", true);

        // Passwordless / empty allowCredentials must only surface discoverable passkeys
        assert!(!passkey_eligible_for_get_request(&non_discoverable, &[]));
        assert!(passkey_eligible_for_get_request(&discoverable, &[]));

        // Explicit allowCredentials (e.g. 2FA WebAuthn) allows matching non-discoverable keys
        let allow_non_discoverable = vec!["2XkRMA59T1-fIlMFjLB_-Q".to_string()];
        assert!(passkey_eligible_for_get_request(
            &non_discoverable,
            &allow_non_discoverable
        ));
        assert!(!passkey_eligible_for_get_request(
            &discoverable,
            &allow_non_discoverable
        ));
    }

    #[cfg(unix)]
    #[test]
    fn peer_process_label_formats_parent_and_child_cleanly() {
        assert_eq!(
            format_peer_process_label(1234, Some("ssh"), Some("git")).as_deref(),
            Some("git → ssh (PID 1234)")
        );
        assert_eq!(
            format_peer_process_label(55, Some("ssh"), Some("launchd")).as_deref(),
            Some("ssh (PID 55)")
        );
        assert_eq!(
            format_peer_process_label(77, Some("ssh"), Some("ssh")).as_deref(),
            Some("ssh (PID 77)")
        );
        assert_eq!(
            format_peer_process_label(99, None, None).as_deref(),
            Some("PID 99")
        );
    }

    #[test]
    fn local_vault_browser_ipc_rpc_roundtrip() {
        use keysmith_core::domain::{AccountMode, LocalVaultCreateInput, PasskeyCredential};
        use keysmith_core::storage::Storage;
        use keysmith_core::{NoopBiometricKeyStore, NoopClipboardManager};

        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let root = std::env::temp_dir().join(format!("keysmith_ipc_local_test_{}", new_uuid()));
            let app_data_dir = root.join("app_data");
            std::fs::create_dir_all(&app_data_dir).unwrap();
            let vault_file = root.join("test-local.keysmith");

            let storage = Storage::open(&app_data_dir.join("keysmith.db")).unwrap();
            let core = AppCore::with_storage(
                storage,
                Arc::new(NoopBiometricKeyStore),
                Arc::new(NoopClipboardManager),
            )
            .unwrap();
            core.set_local_app_data_dir(app_data_dir);

            let created_session = core
                .local_vault_create(LocalVaultCreateInput {
                    target_path: vault_file.to_string_lossy().to_string(),
                    name: "Local IPC Vault".to_string(),
                    master_password: "correct horse battery staple".to_string(),
                    key_file_path: None,
                    generate_key_file_path: None,
                    kdf_iterations: Some(1),
                    kdf_memory_mib: Some(16),
                    kdf_parallelism: Some(1),
                })
                .await
                .expect("local_vault_create");
            assert_eq!(created_session.mode, AccountMode::Local);
            assert_eq!(created_session.status, AuthStatus::Unlocked);
            assert!(vault_file.exists());

            let draft = ItemDraft {
                id: None,
                vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
                title: "GitHub".to_string(),
                favorite: false,
                category: ItemCategory::Login,
                subtitle: None,
                icon: None,
                tags: Vec::new(),
                urls: vec![ItemUrl {
                    id: format!("u-{}", new_uuid()),
                    uri: "https://github.com/login".to_string(),
                    label: None,
                    match_rule: UrlMatchRule::Domain,
                }],
                sections: vec![ItemSection {
                    id: format!("sec-{}", new_uuid()),
                    title: "Credentials".to_string(),
                    fields: vec![
                        ItemField {
                            id: format!("f-user-{}", new_uuid()),
                            label: "Username".to_string(),
                            field_type: FieldType::Text,
                            value: "alice".to_string(),
                            sensitive: false,
                            copyable: true,
                            purpose: Some(FieldPurpose::Username),
                            linked_id: None,
                        },
                        ItemField {
                            id: format!("f-pass-{}", new_uuid()),
                            label: "Password".to_string(),
                            field_type: FieldType::Password,
                            value: "hunter2-local-pass".to_string(),
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Password),
                            linked_id: None,
                        },
                        ItemField {
                            id: format!("f-totp-{}", new_uuid()),
                            label: "TOTP".to_string(),
                            field_type: FieldType::Totp,
                            value: "JBSWY3DPEHPK3PXP".to_string(),
                            sensitive: true,
                            copyable: true,
                            purpose: Some(FieldPurpose::Totp),
                            linked_id: None,
                        },
                    ],
                }],
                passkeys: vec![PasskeyCredential {
                    credential_id: "cred-local-gh-1".to_string(),
                    rp_id: "github.com".to_string(),
                    rp_name: "GitHub".to_string(),
                    user_handle: "dXNlci1hbGljZQ".to_string(),
                    user_name: "alice".to_string(),
                    user_display_name: "Alice".to_string(),
                    algorithm: -7,
                    private_key_pkcs8: "dummy-pkcs8".to_string(),
                    public_key_spki: "dummy-spki".to_string(),
                    sign_count: 1,
                    discoverable: true,
                    aaguid: "00000000-0000-0000-0000-000000000000".to_string(),
                    transports: vec!["internal".to_string()],
                    backed_up: true,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    last_used_at: None,
                }],
                notes: String::new(),
                password_history: Vec::new(),
                watchtower: WatchtowerFlags::default(),
                archived: false,
                reprompt: false,
                ..Default::default()
            };

            let saved = core.item_create(draft).await.expect("item_create in local vault");

            // 1. url_match returns local-mode credentials & auto-computed TOTP
            let matched = rpc_url_match(&core, &json!({ "url": "https://github.com/login" }))
                .expect("rpc_url_match");
            let arr = matched.as_array().expect("url_match array");
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["id"], saved.id);
            assert_eq!(arr[0]["username"], "alice");
            assert_eq!(arr[0]["password"], "hunter2-local-pass");
            assert_eq!(arr[0]["totp"].as_str().map(str::len), Some(6));

            // 2. check_login_save detects existing login update in local vault
            let save_check = rpc_check_login_save(
                &core,
                &json!({
                    "url": "https://github.com/login",
                    "username": "alice",
                    "password": "updated-local-pass",
                }),
            )
            .expect("rpc_check_login_save");
            assert_eq!(save_check["shouldPrompt"], true);
            assert_eq!(save_check["mode"], "update");
            assert_eq!(save_check["itemId"], saved.id);

            // 3. passkey_list_for_rp & passkey_match surface local-vault passkeys
            let pk_list = rpc_passkey_list_for_rp(
                &core,
                &json!({ "rpId": "github.com", "origin": "https://github.com" }),
            )
            .expect("rpc_passkey_list_for_rp");
            assert_eq!(pk_list["passkeys"].as_array().map(Vec::len), Some(1));
            assert_eq!(pk_list["passkeys"][0]["credentialId"], "cred-local-gh-1");

            let pk_match =
                rpc_passkey_match(&core, &json!({ "rpId": "github.com" })).expect("rpc_passkey_match");
            assert_eq!(pk_match["matchedCount"], 1);

            // 4. cards_and_identities & totp work cleanly
            let cards = rpc_cards_and_identities(&core).expect("rpc_cards_and_identities");
            assert!(cards["cards"].is_array());
            assert!(cards["identities"].is_array());

            let totp_res = rpc_totp(&core, &json!({ "itemId": saved.id }))
                .await
                .expect("rpc_totp");
            assert_eq!(totp_res["code"].as_str().map(str::len), Some(6));

            // 5. local_vault_sync_now flushes pending mutation to .keysmith target file
            core.local_vault_sync_now(None, None, None)
                .await
                .expect("local_vault_sync_now");
            assert_eq!(core.sync_get_status().pending_count, 0);

            // 6. locking local vault blocks unlocked-only RPC access
            core.session_lock("manual").expect("session_lock");
            assert!(require_unlocked(&core).is_err());

            let _ = std::fs::remove_dir_all(&root);
        });
    }
