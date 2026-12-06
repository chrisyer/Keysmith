use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use reqwest::{multipart, redirect::Policy, Client, StatusCode};
use serde_json::{Map, Value};

use crate::crypto::{normalize_email, KdfConfig};
use crate::error::CoreError;

use super::dto::*;
use super::endpoints::*;

#[derive(Clone)]
pub struct VaultwardenClient {
    http: Client,
    allowed_insecure_origins: Arc<RwLock<HashSet<String>>>,
}

impl Default for VaultwardenClient {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultwardenClient {
    fn with_bw_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("Bitwarden-Client-Name", BITWARDEN_CLIENT_NAME)
            .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
            .header("Device-Type", bitwarden_desktop_device_type())
    }

    pub fn new() -> Self {
        let http = Client::builder()
            .user_agent(bitwarden_desktop_user_agent())
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(30))
            .timeout(std::time::Duration::from_secs(60))
            .pool_idle_timeout(std::time::Duration::from_secs(30))
            .tcp_keepalive(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            http,
            allowed_insecure_origins: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    fn origin_key(parsed: &url::Url) -> String {
        format!(
            "{}://{}{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or_default().to_ascii_lowercase(),
            parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
        )
    }

    pub fn allow_insecure_origin(&self, server_url: &str) {
        if let Ok(parsed) = url::Url::parse(server_url.trim()) {
            if parsed.scheme() == "http" {
                let key = Self::origin_key(&parsed);
                if let Ok(mut guard) = self.allowed_insecure_origins.write() {
                    guard.insert(key);
                }
            }
        }
    }

    pub fn is_insecure_origin_allowed(&self, server_url: &str) -> bool {
        let Ok(parsed) = url::Url::parse(server_url.trim()) else {
            return false;
        };
        if parsed.scheme() != "http" {
            return false;
        }
        let key = Self::origin_key(&parsed);
        self.allowed_insecure_origins
            .read()
            .map(|g| g.contains(&key))
            .unwrap_or(false)
    }

    /// Strict URL normalization: allows `https://` everywhere and `http://` ONLY on loopback hosts.
    pub fn normalize_base_url(server_url: &str) -> Result<String, CoreError> {
        Self::normalize_base_url_with_policy(server_url, false)
    }

    /// URL normalization allowing non-loopback `http://` only when the user explicitly opted in.
    pub fn normalize_base_url_with_policy(
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<String, CoreError> {
        let trimmed = server_url.trim().trim_end_matches('/');
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| CoreError::Validation("服务器地址格式无效".to_string()))?;
        let host = parsed
            .host_str()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| CoreError::Validation("服务器地址缺少主机名".to_string()))?;
        match parsed.scheme() {
            "https" => match classify_official_bitwarden_cloud(&parsed) {
                Some(ServerRegion::BitwardenUs) => Ok(BITWARDEN_US_URL.to_string()),
                Some(ServerRegion::BitwardenEu) => Ok(BITWARDEN_EU_URL.to_string()),
                _ => Ok(trimmed.to_string()),
            },
            "http" => {
                if is_loopback_host(host) || allow_insecure_http {
                    Ok(trimmed.to_string())
                } else {
                    Err(CoreError::Validation(
                        "出于安全策略默认仅允许 HTTPS 服务器（或本机回环地址）。如确需连接内网明文 HTTP 服务器，请勾选「允许不安全的 HTTP 连接」。"
                            .to_string(),
                    ))
                }
            }
            _ => Err(CoreError::Validation(
                "服务器地址必须以 https:// 或受信任的 http:// 开头".to_string(),
            )),
        }
    }

    pub fn resolve_endpoints_with_policy(
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<ServerEndpoints, CoreError> {
        let normalized = Self::normalize_base_url_with_policy(server_url, allow_insecure_http)?;
        let parsed = url::Url::parse(&normalized)
            .map_err(|_| CoreError::Validation("服务器地址格式无效".to_string()))?;
        match classify_official_bitwarden_cloud(&parsed) {
            Some(ServerRegion::BitwardenUs) => Ok(ServerEndpoints {
                region: ServerRegion::BitwardenUs,
                base_url: BITWARDEN_US_URL.to_string(),
                web_vault_url: BITWARDEN_US_URL.to_string(),
                api_url: "https://api.bitwarden.com".to_string(),
                identity_url: "https://identity.bitwarden.com".to_string(),
                notifications_url: "https://notifications.bitwarden.com".to_string(),
                icons_url: BITWARDEN_ICONS_URL.to_string(),
            }),
            Some(ServerRegion::BitwardenEu) => Ok(ServerEndpoints {
                region: ServerRegion::BitwardenEu,
                base_url: BITWARDEN_EU_URL.to_string(),
                web_vault_url: BITWARDEN_EU_URL.to_string(),
                api_url: "https://api.bitwarden.eu".to_string(),
                identity_url: "https://identity.bitwarden.eu".to_string(),
                notifications_url: "https://notifications.bitwarden.eu".to_string(),
                icons_url: BITWARDEN_ICONS_URL.to_string(),
            }),
            _ => Ok(ServerEndpoints {
                region: ServerRegion::SelfHosted,
                web_vault_url: normalized.clone(),
                api_url: format!("{normalized}/api"),
                identity_url: format!("{normalized}/identity"),
                notifications_url: format!("{normalized}/notifications"),
                icons_url: format!("{normalized}/icons"),
                base_url: normalized,
            }),
        }
    }

    fn resolve_request_endpoints(&self, server_url: &str) -> Result<ServerEndpoints, CoreError> {
        Self::resolve_endpoints_with_policy(server_url, self.is_insecure_origin_allowed(server_url))
    }

    fn url_matches_any_origin(target_url: &str, allowed_urls: &[&str]) -> bool {
        let Ok(parsed_target) = url::Url::parse(target_url) else {
            return false;
        };
        let target_key = Self::origin_key(&parsed_target);
        allowed_urls.iter().any(|u| {
            url::Url::parse(u)
                .map(|p| Self::origin_key(&p) == target_key)
                .unwrap_or(false)
        })
    }

    fn summarize_http_error_body(body: &str) -> String {
        fn collapse_and_truncate(raw: &str, max_chars: usize) -> String {
            let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.chars().count() <= max_chars {
                collapsed
            } else {
                let mut truncated: String = collapsed.chars().take(max_chars).collect();
                truncated.push_str("...");
                truncated
            }
        }

        fn strip_html_tags(input: &str) -> String {
            let lower = input.to_ascii_lowercase();
            let slice = if let Some(b_start) = lower.find("<body") {
                &input[b_start..]
            } else {
                input
            };
            let mut out = String::with_capacity(slice.len());
            let mut in_tag = false;
            for ch in slice.chars() {
                match ch {
                    '<' => {
                        in_tag = true;
                        out.push(' ');
                    }
                    '>' => {
                        in_tag = false;
                        out.push(' ');
                    }
                    _ if !in_tag => out.push(ch),
                    _ => {}
                }
            }
            out.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
        }

        let trimmed = body.trim();
        if trimmed.is_empty() {
            return String::new();
        }

        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            let mut parts: Vec<String> = Vec::new();
            for candidate in [
                map.get("ErrorModel")
                    .or_else(|| map.get("errorModel"))
                    .and_then(|v| v.get("Message").or_else(|| v.get("message"))),
                map.get("Message"),
                map.get("message"),
                map.get("error_description"),
                map.get("error"),
            ] {
                if let Some(msg) = candidate.and_then(|v| v.as_str()).map(str::trim) {
                    if !msg.is_empty() && !parts.iter().any(|p| p == msg) {
                        parts.push(msg.to_string());
                    }
                }
            }
            if let Some(ve) = map
                .get("ErrorModel")
                .or_else(|| map.get("errorModel"))
                .and_then(|v| v.get("ValidationErrors").or_else(|| v.get("validationErrors")))
                .or_else(|| map.get("validationErrors"))
            {
                if let Some(obj) = ve.as_object() {
                    for (k, v) in obj {
                        if let Some(arr) = v.as_array() {
                            let msgs: Vec<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                            if !msgs.is_empty() {
                                parts.push(format!("{k}: {}", msgs.join(", ")));
                            }
                        } else if let Some(s) = v.as_str() {
                            parts.push(format!("{k}: {s}"));
                        }
                    }
                }
            }
            if !parts.is_empty() {
                return collapse_and_truncate(&parts.join("; "), 240);
            }
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.contains("<body") {
            let text = strip_html_tags(trimmed);
            let summarized = collapse_and_truncate(&text, 200);
            if !summarized.is_empty() {
                return summarized;
            }
        }

        collapse_and_truncate(trimmed, 240)
    }

    pub(crate) fn format_reqwest_error(err: &reqwest::Error) -> String {
        use std::error::Error as StdError;
        let mut parts: Vec<String> = Vec::new();
        let first = crate::debug_log::redact_text(&err.to_string());
        if !first.is_empty() {
            parts.push(first);
        }
        let mut cur: Option<&(dyn StdError + 'static)> = err.source();
        while let Some(src) = cur {
            let msg = crate::debug_log::redact_text(&src.to_string());
            if !msg.is_empty() && parts.last() != Some(&msg) {
                parts.push(msg);
            }
            cur = src.source();
        }
        parts.join(": ")
    }

    fn map_http_status_err(status: StatusCode, op: &str, body: &str) -> CoreError {
        if status == StatusCode::UNAUTHORIZED {
            return CoreError::Unauthorized(format!("{op} 返回 401"));
        }
        let summary = Self::summarize_http_error_body(body);
        if summary.is_empty() {
            CoreError::Network(format!("{op} ({status})"))
        } else {
            CoreError::Network(format!("{op} ({status}): {summary}"))
        }
    }

    pub async fn check_server(&self, server_url: &str) -> Result<(String, bool), CoreError> {
        self.check_server_with_policy(server_url, false).await
    }

    pub async fn check_server_with_policy(
        &self,
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<(String, bool), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let resp = Self::with_bw_headers(self.http.get(format!("{}/config", ep.api_url)))
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            return Err(CoreError::Network(format!(
                "服务器返回状态码 {}",
                resp.status()
            )));
        }
        let cfg: ServerConfigDto = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 /api/config 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })?;
        let disable_reg = cfg
            .settings
            .as_ref()
            .and_then(|s| s.disable_user_registration)
            .or(cfg.disable_user_registration)
            .unwrap_or(false);
        let fallback_name = match ep.region {
            ServerRegion::BitwardenUs => "Bitwarden Cloud (US)",
            ServerRegion::BitwardenEu => "Bitwarden Cloud (EU)",
            ServerRegion::SelfHosted => "Vaultwarden",
        };
        Ok((
            cfg.version.unwrap_or_else(|| fallback_name.to_string()),
            disable_reg,
        ))
    }

    pub async fn prelogin(&self, server_url: &str, email: &str) -> Result<KdfConfig, CoreError> {
        self.prelogin_with_policy(server_url, email, false).await
    }

    pub async fn prelogin_with_policy(
        &self,
        server_url: &str,
        email: &str,
        allow_insecure_http: bool,
    ) -> Result<KdfConfig, CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let email = normalize_email(email);
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/prelogin", ep.identity_url))
                .header("Accept", "application/json"),
        )
        .json(&serde_json::json!({ "email": email }))
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "Prelogin 失败", &text));
        }
        let body: PreloginResponse = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Prelogin 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })?;
        let cfg: KdfConfig = body.into();
        cfg.validate()?;
        Ok(cfg)
    }

    pub async fn login_password(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        device_identifier: &str,
        two_factor: Option<&TwoFactorSubmission>,
    ) -> Result<TokenResponse, CoreError> {
        self.login_password_with_policy(
            server_url,
            email,
            master_password_hash,
            device_identifier,
            two_factor,
            false,
        )
        .await
    }

    pub async fn login_password_with_policy(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        device_identifier: &str,
        two_factor: Option<&TwoFactorSubmission>,
        allow_insecure_http: bool,
    ) -> Result<TokenResponse, CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let normalized = normalize_email(email);

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".to_string()),
            ("username", normalized),
            ("password", master_password_hash.to_string()),
            ("scope", "api offline_access".to_string()),
            ("client_id", "desktop".to_string()),
            ("deviceType", bitwarden_desktop_device_type().to_string()),
            ("deviceIdentifier", device_identifier.to_string()),
            ("deviceName", "Keysmith".to_string()),
        ];

        if let Some(tf) = two_factor {
            let clean = tf.token.trim();
            if !clean.is_empty() {
                if tf.provider == two_factor_provider::NEW_DEVICE_OTP {
                    form.push(("newDeviceOtp", clean.to_string()));
                } else {
                    form.push(("twoFactorProvider", tf.provider.to_string()));
                    form.push(("twoFactorToken", clean.to_string()));
                    form.push((
                        "twoFactorRemember",
                        if tf.remember { "1" } else { "0" }.to_string(),
                    ));
                }
            }
        }

        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/connect/token", ep.identity_url))
                .header("Accept", "application/json")
                .form(&form),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;

        if !status.is_success() {
            if let Ok(json) = serde_json::from_str::<Value>(&text) {
                let err_code = json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let err_desc = json
                    .get("error_description")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let err_model_msg = json
                    .get("ErrorModel")
                    .or_else(|| json.get("errorModel"))
                    .and_then(|m| m.get("Message").or_else(|| m.get("message")))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");

                if err_code.eq_ignore_ascii_case("device_error")
                    || err_desc.to_ascii_lowercase().contains("new device")
                    || err_desc.to_ascii_lowercase().contains("new_device")
                    || err_model_msg.to_ascii_lowercase().contains("new device")
                    || err_model_msg.to_ascii_lowercase().contains("new_device")
                {
                    return Err(CoreError::two_factor_required_with_meta(
                        "新设备登录验证：Bitwarden 已向你的注册邮箱发送验证码，请输入邮件中的一次性验证码",
                        vec![two_factor_provider::NEW_DEVICE_OTP],
                        Some(serde_json::json!({ "newDeviceVerification": true })),
                    ));
                }

                let has_captcha = json
                    .get("HCaptcha_SiteKey")
                    .or_else(|| json.get("hCaptcha_SiteKey"))
                    .map(|v| {
                        !v.is_null()
                            && v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true)
                    })
                    .unwrap_or(false);
                if has_captcha {
                    return Err(CoreError::auth(
                        "Bitwarden 服务器要求完成人机验证（CAPTCHA），请稍后重试、切换网络/关闭代理，或在网页端开启两步验证后再登录",
                    ));
                }

                let providers = extract_two_factor_providers(&json);
                let meta = extract_two_factor_meta(&json);
                if !providers.is_empty() || err_desc.to_ascii_lowercase().contains("two factor") {
                    return Err(CoreError::two_factor_required_with_meta(
                        "需要双重验证（2FA），请完成验证",
                        providers,
                        meta,
                    ));
                }
                let msg = Some(err_model_msg)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        json.get("Message")
                            .or_else(|| json.get("message"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| Some(err_desc).filter(|s| !s.is_empty()))
                    .or_else(|| Some(err_code).filter(|s| !s.is_empty()))
                    .unwrap_or("邮箱或主密码错误");
                return Err(CoreError::auth(msg.to_string()));
            }
            let summary = Self::summarize_http_error_body(&text);
            let msg = if summary.is_empty() {
                format!("登录失败 ({status})")
            } else {
                format!("登录失败 ({status}): {summary}")
            };
            return Err(CoreError::auth(msg));
        }

        serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析 Token 响应失败: {e}")))
    }

    pub async fn send_email_two_factor_login(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        device_identifier: &str,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let normalized = normalize_email(email);
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/two-factor/send-email-login", ep.api_url)),
        )
        .json(&serde_json::json!({
            "email": normalized,
            "masterPasswordHash": master_password_hash,
            "deviceIdentifier": device_identifier,
        }))
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(
                status,
                "发送邮箱 2FA 验证码失败",
                &text,
            ));
        }
        Ok(())
    }

    pub async fn recover_two_factor(
        &self,
        server_url: &str,
        email: &str,
        master_password_hash: &str,
        recovery_code: &str,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;
        let normalized = normalize_email(email);
        let clean_code: String = recovery_code.chars().filter(|c| !c.is_whitespace()).collect();
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/recover-two-factor", ep.api_url)),
        )
        .json(&serde_json::json!({
            "email": normalized,
            "masterPasswordHash": master_password_hash,
            "recoveryCode": clean_code,
        }))
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let summary = Self::summarize_http_error_body(&text);
            let msg = if summary.is_empty() {
                format!("恢复码验证失败 ({status})")
            } else {
                summary
            };
            return Err(CoreError::auth(msg));
        }
        Ok(())
    }

    pub async fn refresh_token(
        &self,
        server_url: &str,
        refresh_token: &str,
    ) -> Result<TokenResponse, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", refresh_token),
        ];
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/connect/token", ep.identity_url))
                .header("Accept", "application/json")
                .form(&form),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /connect/token (refresh) request failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /connect/token (refresh) body read failed (status={status}, {}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        crate::debug_log!(
            "http",
            "POST /connect/token (refresh) -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            return Err(CoreError::auth(format!("刷新 Token 失败 ({status}): {text}")));
        }
        serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析刷新 Token 响应失败: {e}")))
    }

    pub async fn register(
        &self,
        server_url: &str,
        payload: RegisterRequest,
    ) -> Result<(), CoreError> {
        self.register_with_policy(server_url, payload, false).await
    }

    pub async fn register_with_policy(
        &self,
        server_url: &str,
        mut payload: RegisterRequest,
        allow_insecure_http: bool,
    ) -> Result<(), CoreError> {
        let ep = Self::resolve_endpoints_with_policy(server_url, allow_insecure_http)?;

        let verify_resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/register/send-verification-email", ep.identity_url)),
        )
        .json(&serde_json::json!({
            "email": payload.email,
            "name": payload.name
        }))
        .send()
        .await;

        if let Ok(resp) = verify_resp {
            if resp.status().is_success() {
                let text = resp.text().await.unwrap_or_default();
                let trimmed = text.trim().trim_matches('"').to_string();
                if !trimmed.is_empty() && !trimmed.starts_with('{') {
                    payload.token = Some(trimmed);
                } else if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if let Some(tok) = v.as_str().or_else(|| v.get("token").and_then(|t| t.as_str())) {
                        payload.token = Some(tok.to_string());
                    }
                }
                if payload.token.is_some() {
                    let finish_resp = Self::with_bw_headers(
                        self.http
                            .post(format!("{}/accounts/register/finish", ep.identity_url)),
                    )
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
                    if finish_resp.status().is_success() {
                        return Ok(());
                    }
                    let status = finish_resp.status();
                    let err_text = finish_resp.text().await.unwrap_or_default();
                    return Err(CoreError::auth(format!("注册完成失败 ({status}): {err_text}")));
                }
            }
        }

        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/accounts/register", ep.identity_url)),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CoreError::auth(format!("注册失败 ({status}): {text}")));
        }
        Ok(())
    }

    pub async fn sync(&self, server_url: &str, access_token: &str) -> Result<SyncResponse, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let sync_url = format!("{}/sync?excludeDomains=false", ep.api_url);
        let mut force_identity = false;

        for attempt in 1..=2 {
            let started = std::time::Instant::now();
            let mut req =
                Self::with_bw_headers(self.http.get(&sync_url).bearer_auth(access_token));
            if force_identity {
                req = req.header(reqwest::header::ACCEPT_ENCODING, "identity");
            }
            crate::debug_log!(
                "http",
                "GET {} (attempt={attempt}, force_identity={force_identity})",
                crate::debug_log::sanitize_url_for_log(&sync_url)
            );

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let detail = Self::format_reqwest_error(&e);
                    let elapsed_ms = started.elapsed().as_millis();
                    crate::debug_log!(
                        "http",
                        "GET /sync request failed (attempt={attempt}, elapsed={elapsed_ms}ms): {detail}"
                    );
                    if attempt == 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                        continue;
                    }
                    return Err(CoreError::Network(detail));
                }
            };

            let status = resp.status();
            let content_encoding = resp
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let content_length = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string();

            let text = match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    let detail = Self::format_reqwest_error(&e);
                    let elapsed_ms = started.elapsed().as_millis();
                    crate::debug_log!(
                        "http",
                        "GET /sync body read failed (attempt={attempt}, status={status}, encoding={}, content_length={content_length}, elapsed={elapsed_ms}ms): {detail}",
                        if content_encoding.is_empty() { "none" } else { &content_encoding }
                    );
                    if attempt == 1 {
                        if e.is_decode() && !e.is_timeout() {
                            force_identity = true;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                        continue;
                    }
                    return Err(CoreError::Network(detail));
                }
            };

            let elapsed_ms = started.elapsed().as_millis();
            if !status.is_success() {
                crate::debug_log!(
                    "http",
                    "GET /sync -> HTTP {status} ({elapsed_ms}ms, {} bytes)",
                    text.len()
                );
                return Err(Self::map_http_status_err(status, "同步失败", &text));
            }

            match serde_json::from_str::<SyncResponse>(&text) {
                Ok(parsed) => {
                    crate::debug_log!(
                        "http",
                        "GET /sync -> {status} ({elapsed_ms}ms, {} bytes, encoding={}, ciphers={}, folders={}, collections={}, sends={})",
                        text.len(),
                        if content_encoding.is_empty() { "none" } else { &content_encoding },
                        parsed.ciphers.len(),
                        parsed.folders.len(),
                        parsed.collections.len(),
                        parsed.sends.len()
                    );
                    return Ok(parsed);
                }
                Err(e) => {
                    crate::debug_log!(
                        "http",
                        "GET /sync JSON parse error ({elapsed_ms}ms, {} bytes): {e}",
                        text.len()
                    );
                    return Err(CoreError::Network(format!("解析同步数据失败: {e}")));
                }
            }
        }

        unreachable!("sync retry loop always returns on attempt 2")
    }

    pub async fn update_equivalent_domains(
        &self,
        server_url: &str,
        access_token: &str,
        req: &UpdateDomainsRequest,
    ) -> Result<DomainsDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/settings/domains", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(req)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !status.is_success() {
            return Err(Self::map_http_status_err(
                status,
                "同步等价域名设置失败",
                &text,
            ));
        }
        serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析等价域名响应失败: {e}")))
    }

    pub async fn get_revision_date(
        &self,
        server_url: &str,
        access_token: &str,
    ) -> Result<String, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .get(format!("{}/accounts/revision-date", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "GET /accounts/revision-date failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "GET /accounts/revision-date body failed (status={status}, {}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        if !status.is_success() {
            crate::debug_log!(
                "http",
                "GET /accounts/revision-date -> HTTP {status} ({}ms)",
                started.elapsed().as_millis()
            );
            return Err(Self::map_http_status_err(status, "获取同步版本失败", &text));
        }
        let rev = text.trim().trim_matches('"').to_string();
        crate::debug_log!(
            "http",
            "GET /accounts/revision-date -> {status} ({}ms, rev={rev})",
            started.elapsed().as_millis()
        );
        Ok(rev)
    }

    pub async fn create_folder(
        &self,
        server_url: &str,
        access_token: &str,
        name_enc: &str,
    ) -> Result<FolderDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/folders", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&serde_json::json!({ "name": name_enc }))
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /folders failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "POST /folders -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建文件夹失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析文件夹响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_folder(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        name_enc: &str,
    ) -> Result<FolderDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/folders/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&serde_json::json!({ "name": name_enc }))
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /folders/{id} failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /folders/{id} -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新文件夹失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析文件夹响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_folder(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!("{}/folders/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "DELETE /folders/{id} failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "DELETE /folders/{id} -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "删除文件夹失败", &text));
        }
        Ok(())
    }

    pub async fn create_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        cipher: &CipherDto,
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let payload = CipherCreateUpdatePayload::from_cipher(cipher, Some(encrypted_for));
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/ciphers", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "POST /ciphers (type={}) failed ({}ms): {detail}",
                cipher.cipher_type,
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "POST /ciphers (type={}) -> {status} ({}ms)",
            cipher.cipher_type,
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建条目失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析条目响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        cipher: &CipherDto,
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let payload = CipherCreateUpdatePayload::from_cipher(cipher, Some(encrypted_for));
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /ciphers/{id} (type={}) failed ({}ms): {detail}",
                cipher.cipher_type,
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /ciphers/{id} (type={}) -> {status} ({}ms)",
            cipher.cipher_type,
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新条目失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析条目响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn share_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        cipher: &CipherDto,
        collection_ids: &[String],
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let payload = CipherSharePayload {
            cipher: CipherCreateUpdatePayload::from_cipher(cipher, Some(encrypted_for)),
            collection_ids: collection_ids.to_vec(),
        };
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/share", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "共享条目至组织失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析组织条目响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_cipher_collections(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        collection_ids: &[String],
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let payload = CipherCollectionsPayload {
            collection_ids: collection_ids.to_vec(),
        };
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/collections", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新组织集合失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析集合更新响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn trash_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/delete", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /ciphers/{id}/delete failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /ciphers/{id}/delete -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "移入回收站失败", &text));
        }
        Ok(())
    }

    pub async fn restore_cipher(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/ciphers/{id}/restore", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "PUT /ciphers/{id}/restore failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "PUT /ciphers/{id}/restore -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "恢复条目失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析恢复响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_cipher_permanent(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let started = std::time::Instant::now();
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!("{}/ciphers/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| {
            let detail = Self::format_reqwest_error(&e);
            crate::debug_log!(
                "http",
                "DELETE /ciphers/{id} failed ({}ms): {detail}",
                started.elapsed().as_millis()
            );
            CoreError::Network(detail)
        })?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "DELETE /ciphers/{id} -> {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "永久删除条目失败", &text));
        }
        Ok(())
    }

    pub async fn upload_attachment(
        &self,
        server_url: &str,
        access_token: &str,
        cipher_id: &str,
        file_name_enc: &str,
        key_enc: &str,
        encrypted_bytes: Vec<u8>,
    ) -> Result<CipherDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let part = multipart::Part::bytes(encrypted_bytes)
            .file_name(file_name_enc.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let form = multipart::Form::new()
            .text("key", key_enc.to_string())
            .part("data", part);

        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/ciphers/{cipher_id}/attachment", ep.api_url))
                .bearer_auth(access_token),
        )
        .multipart(form)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "上传附件失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析附件响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_attachment(
        &self,
        server_url: &str,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!(
                    "{}/ciphers/{cipher_id}/attachment/{attachment_id}",
                    ep.api_url
                ))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "删除附件失败", &text));
        }
        Ok(())
    }

    pub async fn fetch_attachment_bytes(
        &self,
        server_url: &str,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
        direct_url: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let target_url = if let Some(u) = direct_url {
            if u.starts_with("http://") || u.starts_with("https://") {
                u.to_string()
            } else {
                format!("{}/{}", ep.web_vault_url, u.trim_start_matches('/'))
            }
        } else {
            let meta_resp = Self::with_bw_headers(
                self.http
                    .get(format!(
                        "{}/ciphers/{cipher_id}/attachment/{attachment_id}",
                        ep.api_url
                    ))
                    .bearer_auth(access_token),
            )
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
            let status = meta_resp.status();
            if !status.is_success() {
                let text = meta_resp.text().await.unwrap_or_default();
                return Err(Self::map_http_status_err(status, "获取附件信息失败", &text));
            }
            let att: CipherAttachmentDto = meta_resp.json().await.map_err(|e| {
                CoreError::Network(format!(
                    "解析附件元数据失败: {}",
                    Self::format_reqwest_error(&e)
                ))
            })?;
            let u = att
                .url
                .ok_or_else(|| CoreError::Network("服务端未返回附件下载地址".to_string()))?;
            if u.starts_with("http://") || u.starts_with("https://") {
                u
            } else {
                format!("{}/{}", ep.web_vault_url, u.trim_start_matches('/'))
            }
        };

        let mut req = self.http.get(&target_url);
        if Self::url_matches_any_origin(&target_url, &[&ep.api_url, &ep.web_vault_url]) {
            req = Self::with_bw_headers(req.bearer_auth(access_token));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "下载附件失败", &text));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))
    }

    pub async fn fetch_favicon_bytes(
        &self,
        url: &str,
        max_bytes: usize,
        trusted_proxy: bool,
    ) -> Option<Vec<u8>> {
        let parsed = url::Url::parse(url).ok()?;
        let mut builder = Client::builder()
            .user_agent(concat!("Keysmith/", env!("CARGO_PKG_VERSION")))
            .redirect(Policy::none())
            .timeout(std::time::Duration::from_secs(4));

        if !trusted_proxy {
            if parsed.scheme() != "https" {
                return None;
            }
            let host = parsed.host_str()?;
            let clean_host = validate_favicon_host(host)?;
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host.as_str(), port))
                .await
                .ok()?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
                return None;
            }
            builder = builder.resolve(&clean_host, addrs[0]);
        } else if !matches!(parsed.scheme(), "https" | "http") {
            return None;
        }

        let client = builder.build().ok()?;
        let resp = client.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        if let Some(len) = resp.content_length() {
            if len as usize > max_bytes {
                return None;
            }
        }
        let bytes = resp.bytes().await.ok()?;
        if bytes.is_empty() || bytes.len() > max_bytes {
            return None;
        }
        Some(bytes.to_vec())
    }

    pub async fn check_hibp_range(&self, prefix5: &str) -> Result<String, CoreError> {
        let resp = self
            .http
            .get(format!("https://api.pwnedpasswords.com/range/{prefix5}"))
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !resp.status().is_success() {
            return Err(CoreError::Network(format!(
                "HIBP 查询失败 ({})",
                resp.status()
            )));
        }
        resp.text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))
    }

    pub async fn list_sends(
        &self,
        server_url: &str,
        access_token: &str,
    ) -> Result<Vec<SendDto>, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .get(format!("{}/sends", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        if !status.is_success() {
            return Err(Self::map_http_status_err(status, "获取 Send 列表失败", &text));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| CoreError::Network(format!("解析 Send 列表失败: {e}")))?;
        if let Some(arr) = val.get("data").or_else(|| val.get("Data")) {
            serde_json::from_value(arr.clone())
                .map_err(|e| CoreError::Network(format!("解析 Send 列表失败: {e}")))
        } else {
            serde_json::from_value(val)
                .map_err(|e| CoreError::Network(format!("解析 Send 列表失败: {e}")))
        }
    }

    pub async fn create_text_send(
        &self,
        server_url: &str,
        access_token: &str,
        payload: &SendCreateUpdatePayload,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/sends", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建 Send 失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn create_file_send(
        &self,
        server_url: &str,
        access_token: &str,
        payload: &SendCreateUpdatePayload,
        encrypted_file_name: &str,
        encrypted_file_bytes: Vec<u8>,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        // 1. Try modern /api/sends/file/v2 two-step upload flow first
        let v2_resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/sends/file/v2", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;

        let v2_status = v2_resp.status();
        if v2_status.is_success() {
            let body_text = v2_resp
                .text()
                .await
                .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
            let v2: SendFileV2Response = serde_json::from_str(&body_text)
                .map_err(|e| CoreError::Network(format!("解析 Send 文件元数据失败: {e}")))?;

            let mut send_dto = v2
                .send_response
                .or_else(|| serde_json::from_str::<SendDto>(&body_text).ok().filter(|s| !s.id.is_empty()))
                .ok_or_else(|| CoreError::Network("服务端未返回 Send 文件响应".to_string()))?;

            let upload_url = if let Some(u) = v2.url.filter(|s| !s.trim().is_empty()) {
                if u.starts_with("http://") || u.starts_with("https://") {
                    u
                } else if ep.region == ServerRegion::SelfHosted {
                    format!("{}/{}", ep.web_vault_url, u.trim_start_matches('/'))
                } else {
                    format!(
                        "{}/{}",
                        ep.api_url,
                        u.trim_start_matches('/').trim_start_matches("api/")
                    )
                }
            } else {
                let file_id = send_dto
                    .file
                    .as_ref()
                    .and_then(|f| f.id.as_deref())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("file");
                format!("{}/sends/{}/file/{file_id}", ep.api_url, send_dto.id)
            };

            let up_resp = if v2.file_upload_type == Some(1) {
                self.http
                    .put(&upload_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .body(encrypted_file_bytes)
                    .send()
                    .await
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?
            } else {
                let part = multipart::Part::bytes(encrypted_file_bytes)
                    .file_name(encrypted_file_name.to_string())
                    .mime_str("application/octet-stream")
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
                let form = multipart::Form::new().part("data", part);
                Self::with_bw_headers(self.http.post(&upload_url).bearer_auth(access_token))
                    .multipart(form)
                    .send()
                    .await
                    .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?
            };
            let up_status = up_resp.status();
            if !up_status.is_success() {
                let text = up_resp.text().await.unwrap_or_default();
                return Err(Self::map_http_status_err(up_status, "上传 Send 文件数据失败", &text));
            }
            if let Ok(updated) = up_resp.json::<SendDto>().await {
                if !updated.id.is_empty() {
                    send_dto = updated;
                }
            }
            return Ok(send_dto);
        }

        if v2_status != StatusCode::NOT_FOUND && v2_status != StatusCode::METHOD_NOT_ALLOWED {
            let text = v2_resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(v2_status, "创建文件 Send 失败", &text));
        }

        // 2. Fallback to legacy single multipart /api/sends/file endpoint
        let model_json = serde_json::to_string(payload)
            .map_err(|e| CoreError::Internal(format!("序列化 Send payload 失败: {e}")))?;
        let part = multipart::Part::bytes(encrypted_file_bytes)
            .file_name(encrypted_file_name.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let form = multipart::Form::new()
            .text("model", model_json)
            .part("data", part);
        let resp = Self::with_bw_headers(
            self.http
                .post(format!("{}/sends/file", ep.api_url))
                .bearer_auth(access_token),
        )
        .multipart(form)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "创建文件 Send 失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析文件 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn update_send(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
        payload: &SendCreateUpdatePayload,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/sends/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .json(payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "更新 Send 失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn remove_send_password(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<SendDto, CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .put(format!("{}/sends/{id}/remove-password", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "移除 Send 密码失败", &text));
        }
        resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "解析 Send 响应失败: {}",
                Self::format_reqwest_error(&e)
            ))
        })
    }

    pub async fn delete_send(
        &self,
        server_url: &str,
        access_token: &str,
        id: &str,
    ) -> Result<(), CoreError> {
        let ep = self.resolve_request_endpoints(server_url)?;
        let resp = Self::with_bw_headers(
            self.http
                .delete(format!("{}/sends/{id}", ep.api_url))
                .bearer_auth(access_token),
        )
        .send()
        .await
        .map_err(|e| CoreError::Network(Self::format_reqwest_error(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::map_http_status_err(status, "删除 Send 失败", &text));
        }
        Ok(())
    }
}

pub(super) fn extract_two_factor_providers(json: &Value) -> Vec<u8> {
    let arr = json
        .get("TwoFactorProviders")
        .or_else(|| json.get("twoFactorProviders"))
        .and_then(|v| v.as_array());
    let mut providers = Vec::new();
    if let Some(items) = arr {
        for item in items {
            if let Some(n) = item.as_u64() {
                providers.push(n as u8);
            } else if let Some(s) = item.as_str() {
                if let Ok(n) = s.parse::<u8>() {
                    providers.push(n);
                }
            }
        }
    }
    if providers.is_empty() {
        if let Some(obj) = json
            .get("TwoFactorProviders2")
            .or_else(|| json.get("twoFactorProviders2"))
            .and_then(|v| v.as_object())
        {
            for k in obj.keys() {
                if let Ok(n) = k.parse::<u8>() {
                    providers.push(n);
                }
            }
        }
    }
    providers
}

pub(super) fn extract_two_factor_meta(json: &Value) -> Option<Value> {
    let providers2 = json
        .get("TwoFactorProviders2")
        .or_else(|| json.get("twoFactorProviders2"))
        .and_then(|v| v.as_object())?;

    let mut out = Map::new();

    if let Some(email_obj) = providers2.get("1") {
        let masked_email = email_obj
            .get("Email")
            .or_else(|| email_obj.get("email"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(email) = masked_email {
            out.insert("email".to_string(), Value::String(email.to_string()));
        }
    }

    if let Some(webauthn_val) = providers2.get("7") {
        let parsed = match webauthn_val {
            Value::String(s) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
            other => other.clone(),
        };
        if let Some(mut obj) = parsed.as_object().cloned() {
            if !obj.contains_key("challenge") {
                if let Some(pk) = obj.get("publicKey").and_then(|v| v.as_object()).cloned() {
                    obj = pk;
                }
            }
            if !obj.is_empty() {
                out.insert("webauthn".to_string(), Value::Object(obj));
            }
        }
    }

    if providers2.contains_key("2") || providers2.contains_key("6") {
        out.insert("duoAvailable".to_string(), Value::Bool(true));
    }

    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}
