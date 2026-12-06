pub mod signalr;

mod client;
mod dto;
mod endpoints;
mod release;
#[cfg(test)]
mod tests;

pub use client::VaultwardenClient;
pub use dto::*;
pub use endpoints::{
    is_loopback_host, is_public_ip, validate_favicon_host, ServerEndpoints, ServerRegion,
    BITWARDEN_EU_URL, BITWARDEN_ICONS_URL, BITWARDEN_US_URL,
};
pub use release::{check_github_latest_release, is_newer_semver, is_prerelease_version};
