use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const BITWARDEN_US_URL: &str = "https://vault.bitwarden.com";
pub const BITWARDEN_EU_URL: &str = "https://vault.bitwarden.eu";
pub const BITWARDEN_ICONS_URL: &str = "https://icons.bitwarden.net";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRegion {
    BitwardenUs,
    BitwardenEu,
    SelfHosted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoints {
    pub region: ServerRegion,
    pub base_url: String,
    pub web_vault_url: String,
    pub api_url: String,
    pub identity_url: String,
    pub notifications_url: String,
    pub icons_url: String,
}

pub(super) fn classify_official_bitwarden_cloud(parsed: &url::Url) -> Option<ServerRegion> {
    if parsed.scheme() != "https" {
        return None;
    }
    if !matches!(parsed.port(), None | Some(443)) {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let path = parsed.path();
    if !path.is_empty() && path != "/" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    match host.as_str() {
        "bitwarden.com"
        | "vault.bitwarden.com"
        | "api.bitwarden.com"
        | "identity.bitwarden.com"
        | "notifications.bitwarden.com" => Some(ServerRegion::BitwardenUs),
        "bitwarden.eu"
        | "vault.bitwarden.eu"
        | "api.bitwarden.eu"
        | "identity.bitwarden.eu"
        | "notifications.bitwarden.eu" => Some(ServerRegion::BitwardenEu),
        _ => None,
    }
}

pub(super) const BITWARDEN_CLIENT_NAME: &str = "desktop";
pub(super) const BITWARDEN_CLIENT_VERSION: &str = "2026.11.1";

pub(super) fn bitwarden_desktop_device_type() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "6"
    }
    #[cfg(target_os = "windows")]
    {
        "7"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "8"
    }
}

pub(super) fn bitwarden_desktop_user_agent() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        concat!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Keysmith/",
            env!("CARGO_PKG_VERSION"),
            " Chrome/131.0.0.0 Safari/537.36"
        )
    }
    #[cfg(target_os = "windows")]
    {
        concat!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Keysmith/",
            env!("CARGO_PKG_VERSION"),
            " Chrome/131.0.0.0 Safari/537.36"
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        concat!(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Keysmith/",
            env!("CARGO_PKG_VERSION"),
            " Chrome/131.0.0.0 Safari/537.36"
        )
    }
}

/// Returns `true` if `host` is a local loopback address safe for plain HTTP dev/test traffic.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
            }
        };
    }
    false
}

/// Returns `true` only if `ip` is a globally routable public IP address (rejects loopback,
/// private LAN, link-local / cloud metadata 169.254.0.0/16, CGNAT, ULA, multicast, etc.).
pub fn is_public_ip(ip: IpAddr) -> bool {
    fn is_public_v4(v4: Ipv4Addr) -> bool {
        let [a, b, _, _] = v4.octets();
        if v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_broadcast()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_documentation()
        {
            return false;
        }
        if a == 0 {
            return false;
        }
        if a == 100 && (64..=127).contains(&b) {
            return false;
        }
        if a == 198 && (b == 18 || b == 19) {
            return false;
        }
        if a >= 224 {
            return false;
        }
        true
    }

    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 {
                return false;
            }
            if (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
                return false;
            }
            let _ = Ipv6Addr::LOCALHOST;
            true
        }
    }
}

/// Normalize and validate a candidate host for favicon fetching, rejecting localhost,
/// private/internal domains, invalid characters, and non-public IP literals.
pub fn validate_favicon_host(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest;
    }
    let authority = s.split('/').next()?.split('?').next()?.split('#').next()?;
    if authority.contains('@') {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next()?
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 253
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".lan")
        || clean.ends_with(".arpa")
        || clean.contains("..")
    {
        return None;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return if is_public_ip(ip) { Some(clean) } else { None };
    }
    if !clean.contains('.') {
        return None;
    }
    let valid_chars = clean
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !valid_chars || clean.starts_with('-') || clean.ends_with('-') {
        return None;
    }
    Some(clean)
}
