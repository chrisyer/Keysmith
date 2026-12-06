use super::*;
use super::client::extract_two_factor_meta;
use super::endpoints::{
    bitwarden_desktop_device_type, bitwarden_desktop_user_agent, BITWARDEN_CLIENT_VERSION,
};
use super::release::{select_best_github_release, GitHubReleaseDto};
use crate::crypto::KdfConfig;

fn mk_release(tag: &str, draft: bool, prerelease: bool) -> GitHubReleaseDto {
    GitHubReleaseDto {
        tag_name: tag.to_string(),
        html_url: format!("https://github.com/example/repo/releases/tag/{tag}"),
        body: None,
        draft,
        prerelease,
    }
}

#[test]
fn prerelease_version_detection_handles_v_prefix_and_build_meta() {
    assert!(is_prerelease_version("0.2.0-alpha.1"));
    assert!(is_prerelease_version("v0.2.0-beta.2+build.9"));
    assert!(!is_prerelease_version("0.2.0"));
    assert!(!is_prerelease_version("v0.1.8+20261129"));
    assert!(!is_prerelease_version("0.2.0-"));
}

#[test]
fn select_best_release_supports_prerelease_and_stable_channels() {
    let releases = vec![
        mk_release("v0.3.0-draft.1", true, true),
        mk_release("v0.2.0-alpha.2", false, true),
        mk_release("v0.2.0-alpha.1", false, true),
        mk_release("v0.1.8", false, false),
    ];

    // Alpha user sees v0.2.0-alpha.2 (skips draft), and it is newer than 0.2.0-alpha.1
    let alpha_pick = select_best_github_release(&releases, true).unwrap();
    assert_eq!(alpha_pick.tag_name, "v0.2.0-alpha.2");
    assert!(is_newer_semver("0.2.0-alpha.1", &alpha_pick.tag_name));

    // Stable user skips prereleases & drafts and picks v0.1.8
    let stable_pick = select_best_github_release(&releases, false).unwrap();
    assert_eq!(stable_pick.tag_name, "v0.1.8");
    assert!(!is_newer_semver("0.2.0-alpha.1", &stable_pick.tag_name));

    // When only v0.2.0-alpha.1 and v0.1.8 are published, no update is available for v0.2.0-alpha.1
    let current_only = vec![
        mk_release("v0.2.0-alpha.1", false, true),
        mk_release("v0.1.8", false, false),
    ];
    let picked = select_best_github_release(&current_only, true).unwrap();
    assert_eq!(picked.tag_name, "v0.2.0-alpha.1");
    assert!(!is_newer_semver("0.2.0-alpha.1", &picked.tag_name));

    // Stable 0.2.0 supersedes 0.2.0-beta.1 & 0.2.0-alpha.2
    let graduated = vec![
        mk_release("v0.2.0-beta.1", false, true),
        mk_release("v0.2.0", false, false),
    ];
    let grad_pick = select_best_github_release(&graduated, true).unwrap();
    assert_eq!(grad_pick.tag_name, "v0.2.0");
    assert!(is_newer_semver("0.2.0-alpha.1", &grad_pick.tag_name));
}

#[test]
fn resolve_endpoints_supports_official_bitwarden_us_eu_and_self_hosted() {
    for us_input in [
        "https://vault.bitwarden.com",
        "https://bitwarden.com/",
        "https://api.bitwarden.com",
        "https://identity.bitwarden.com",
    ] {
        let ep = VaultwardenClient::resolve_endpoints_with_policy(us_input, false).unwrap();
        assert_eq!(ep.region, ServerRegion::BitwardenUs);
        assert_eq!(ep.base_url, "https://vault.bitwarden.com");
        assert_eq!(ep.web_vault_url, "https://vault.bitwarden.com");
        assert_eq!(ep.api_url, "https://api.bitwarden.com");
        assert_eq!(ep.identity_url, "https://identity.bitwarden.com");
        assert_eq!(ep.notifications_url, "https://notifications.bitwarden.com");
        assert_eq!(ep.icons_url, "https://icons.bitwarden.net");
    }

    for eu_input in [
        "https://vault.bitwarden.eu",
        "https://bitwarden.eu/",
        "https://api.bitwarden.eu",
        "https://identity.bitwarden.eu",
    ] {
        let ep = VaultwardenClient::resolve_endpoints_with_policy(eu_input, false).unwrap();
        assert_eq!(ep.region, ServerRegion::BitwardenEu);
        assert_eq!(ep.base_url, "https://vault.bitwarden.eu");
        assert_eq!(ep.web_vault_url, "https://vault.bitwarden.eu");
        assert_eq!(ep.api_url, "https://api.bitwarden.eu");
        assert_eq!(ep.identity_url, "https://identity.bitwarden.eu");
        assert_eq!(ep.notifications_url, "https://notifications.bitwarden.eu");
        assert_eq!(ep.icons_url, "https://icons.bitwarden.net");
    }

    let sh = VaultwardenClient::resolve_endpoints_with_policy("https://vault.example.com/", false).unwrap();
    assert_eq!(sh.region, ServerRegion::SelfHosted);
    assert_eq!(sh.base_url, "https://vault.example.com");
    assert_eq!(sh.api_url, "https://vault.example.com/api");
    assert_eq!(sh.identity_url, "https://vault.example.com/identity");
    assert_eq!(sh.notifications_url, "https://vault.example.com/notifications");
    assert_eq!(sh.icons_url, "https://vault.example.com/icons");

    let sub = VaultwardenClient::resolve_endpoints_with_policy("https://example.com/bw/", false).unwrap();
    assert_eq!(sub.region, ServerRegion::SelfHosted);
    assert_eq!(sub.api_url, "https://example.com/bw/api");

    let custom_port =
        VaultwardenClient::resolve_endpoints_with_policy("https://vault.bitwarden.com:8443", false).unwrap();
    assert_eq!(custom_port.region, ServerRegion::SelfHosted);
    assert_eq!(custom_port.api_url, "https://vault.bitwarden.com:8443/api");
}

#[test]
fn extract_two_factor_meta_handles_stringified_and_public_key_wrapped_webauthn() {
    let raw_stringified = serde_json::json!({
        "TwoFactorProviders2": {
            "7": r#"{"publicKey":{"challenge":"str-chal","rpId":"vault.bitwarden.com","allowCredentials":[{"type":"public-key","id":"c1"}]}}"#
        }
    });
    let meta1 = extract_two_factor_meta(&raw_stringified).unwrap();
    assert_eq!(meta1["webauthn"]["challenge"], "str-chal");
    assert_eq!(meta1["webauthn"]["rpId"], "vault.bitwarden.com");

    let raw_obj = serde_json::json!({
        "TwoFactorProviders2": {
            "7": {
                "publicKey": {
                    "challenge": "obj-chal",
                    "rpId": "vault.bitwarden.eu"
                }
            }
        }
    });
    let meta2 = extract_two_factor_meta(&raw_obj).unwrap();
    assert_eq!(meta2["webauthn"]["challenge"], "obj-chal");
    assert_eq!(meta2["webauthn"]["rpId"], "vault.bitwarden.eu");
}

#[test]
fn token_response_resolves_user_decryption_options_key() {
    let json = serde_json::json!({
        "access_token": "tok-123",
        "token_type": "Bearer",
        "expires_in": 3600,
        "UserDecryptionOptions": {
            "HasMasterPassword": true,
            "MasterPasswordUnlock": {
                "Kdf": { "KdfType": 0, "Iterations": 600000 },
                "MasterKeyEncryptedUserKey": "2.fallbackKey==|mac=="
            }
        }
    });
    let parsed: TokenResponse = serde_json::from_value(json).unwrap();
    assert_eq!(
        parsed.resolved_protected_key().as_deref(),
        Some("2.fallbackKey==|mac==")
    );
}

#[test]
fn prelogin_response_parses_flat_dual_and_kdf_settings_only_payloads() {
    let flat: PreloginResponse = serde_json::from_value(serde_json::json!({
        "kdf": 0,
        "kdfIterations": 1_000_000,
        "kdfMemory": null,
        "kdfParallelism": null
    }))
    .unwrap();
    let flat_cfg: KdfConfig = flat.into();
    assert_eq!(flat_cfg.kdf, 0);
    assert_eq!(flat_cfg.kdf_iterations, 1_000_000);
    assert_eq!(flat_cfg.kdf_memory, None);
    assert_eq!(flat_cfg.kdf_parallelism, None);
    assert!(flat_cfg.validate().is_ok());

    let dual: PreloginResponse = serde_json::from_value(serde_json::json!({
        "kdf": 0,
        "kdfIterations": 600_000,
        "kdfMemory": null,
        "kdfParallelism": null,
        "kdfSettings": {
            "kdfType": 0,
            "iterations": 1_000_000,
            "memory": null,
            "parallelism": null
        },
        "salt": "user@example.com"
    }))
    .unwrap();
    assert_eq!(dual.salt.as_deref(), Some("user@example.com"));
    let dual_cfg: KdfConfig = dual.into();
    assert_eq!(dual_cfg.kdf, 0);
    assert_eq!(dual_cfg.kdf_iterations, 1_000_000);
    assert!(dual_cfg.validate().is_ok());

    let settings_only_camel: PreloginResponse = serde_json::from_value(serde_json::json!({
        "kdfSettings": {
            "kdfType": 1,
            "iterations": 3,
            "memory": 64,
            "parallelism": 4
        },
        "salt": "user@example.com"
    }))
    .unwrap();
    let camel_cfg: KdfConfig = settings_only_camel.into();
    assert_eq!(camel_cfg.kdf, 1);
    assert_eq!(camel_cfg.kdf_iterations, 3);
    assert_eq!(camel_cfg.kdf_memory, Some(64));
    assert_eq!(camel_cfg.kdf_parallelism, Some(4));
    assert!(camel_cfg.validate().is_ok());

    let settings_only_pascal: PreloginResponse = serde_json::from_value(serde_json::json!({
        "KdfSettings": {
            "KdfType": 1,
            "Iterations": 6,
            "Memory": 32,
            "Parallelism": 4
        },
        "Salt": "user@example.com"
    }))
    .unwrap();
    assert_eq!(settings_only_pascal.salt.as_deref(), Some("user@example.com"));
    let pascal_cfg: KdfConfig = settings_only_pascal.into();
    assert_eq!(pascal_cfg.kdf, 1);
    assert_eq!(pascal_cfg.kdf_iterations, 6);
    assert_eq!(pascal_cfg.kdf_memory, Some(32));
    assert_eq!(pascal_cfg.kdf_parallelism, Some(4));
    assert!(pascal_cfg.validate().is_ok());
}

#[test]
fn bitwarden_desktop_user_agent_matches_webview_shape() {
    let ua = bitwarden_desktop_user_agent();
    assert!(ua.contains("Mozilla/5.0"));
    assert!(ua.contains("Keysmith/"));
    assert!(ua.contains("Chrome/"));
}

#[tokio::test]
async fn prelogin_and_login_send_expected_headers_without_auth_email() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let handle = std::thread::spawn(move || {
        let mut captured = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "unexpected EOF before HTTP headers");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let content_len: usize = headers_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }

            let body_resp = if headers_str.starts_with("POST /identity/accounts/prelogin ") {
                r#"{"kdf":0,"kdfIterations":1000000,"kdfMemory":null,"kdfParallelism":null,"kdfSettings":{"kdfType":0,"iterations":1000000,"memory":null,"parallelism":null},"salt":"user@example.com"}"#
            } else if headers_str.starts_with("POST /identity/connect/token ") {
                r#"{"access_token":"tok-abc","expires_in":3600,"token_type":"Bearer"}"#
            } else {
                panic!("unexpected request: {headers_str}");
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_resp.len(),
                body_resp
            );
            stream.write_all(resp.as_bytes()).unwrap();
            captured.push(headers_str);
        }
        captured
    });

    let client = VaultwardenClient::new();
    let cfg = client
        .prelogin_with_policy(&base_url, "user@example.com", false)
        .await
        .unwrap();
    assert_eq!(cfg.kdf_iterations, 1_000_000);

    let tok = client
        .login_password_with_policy(&base_url, "user@example.com", "hash==", "dev-id-1", None, false)
        .await
        .unwrap();
    assert_eq!(tok.access_token, "tok-abc");

    let captured = handle.join().unwrap();
    assert_eq!(captured.len(), 2);

    let prelogin_hdrs = captured[0].to_ascii_lowercase();
    assert!(prelogin_hdrs.contains("accept: application/json\r\n"));
    assert!(prelogin_hdrs.contains("bitwarden-client-name: desktop\r\n"));
    assert!(prelogin_hdrs.contains(&format!(
        "bitwarden-client-version: {}\r\n",
        BITWARDEN_CLIENT_VERSION
    )));
    assert!(prelogin_hdrs.contains(&format!(
        "device-type: {}\r\n",
        bitwarden_desktop_device_type()
    )));
    assert!(prelogin_hdrs.contains(&format!(
        "user-agent: {}\r\n",
        bitwarden_desktop_user_agent().to_ascii_lowercase()
    )));

    let token_hdrs = captured[1].to_ascii_lowercase();
    assert!(token_hdrs.contains("accept: application/json\r\n"));
    assert!(!token_hdrs.contains("auth-email:"));
}
