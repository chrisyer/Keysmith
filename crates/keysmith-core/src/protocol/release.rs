use reqwest::Client;
use serde::Deserialize;

use crate::error::CoreError;

use super::client::VaultwardenClient;

#[derive(Debug, Clone, Deserialize)]
pub(super) struct GitHubReleaseDto {
    #[serde(default)]
    pub(super) tag_name: String,
    #[serde(default)]
    pub(super) html_url: String,
    #[serde(default)]
    pub(super) body: Option<String>,
    #[serde(default)]
    pub(super) draft: bool,
    #[serde(default)]
    pub(super) prerelease: bool,
}

/// Returns `true` if `version` has a non-empty SemVer pre-release identifier (e.g. `0.2.0-alpha.1`).
pub fn is_prerelease_version(version: &str) -> bool {
    let stripped = version.trim().trim_start_matches(['v', 'V']);
    let without_build = stripped.split('+').next().unwrap_or(stripped);
    matches!(without_build.split_once('-'), Some((_, pre)) if !pre.trim().is_empty())
}

pub(super) fn select_best_github_release(
    releases: &[GitHubReleaseDto],
    include_prereleases: bool,
) -> Option<&GitHubReleaseDto> {
    let mut best: Option<&GitHubReleaseDto> = None;
    for release in releases {
        if release.draft {
            continue;
        }
        let clean_tag = release.tag_name.trim().trim_start_matches(['v', 'V']);
        if clean_tag.is_empty() {
            continue;
        }
        if !include_prereleases && (release.prerelease || is_prerelease_version(clean_tag)) {
            continue;
        }
        let replace = match best {
            None => true,
            Some(prev) => is_newer_semver(&prev.tag_name, &release.tag_name),
        };
        if replace {
            best = Some(release);
        }
    }
    best
}

/// Compare two SemVer 2.0 strings (with optional leading `v`, `-prerelease`, and `+build`).
pub fn is_newer_semver(current: &str, latest: &str) -> bool {
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum PreId<'a> {
        Num(u64),
        Alpha(&'a str),
    }

    fn parse_semver(raw: &str) -> Option<((u64, u64, u64), Option<Vec<PreId<'_>>>)> {
        let stripped = raw.trim().trim_start_matches(['v', 'V']);
        let without_build = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre_opt) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            Some((c, _)) => (c, None),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let maj = parts.next()?.parse::<u64>().ok()?;
        let min = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let pre = pre_opt.map(|p| {
            p.split('.')
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => PreId::Num(n),
                    Err(_) => PreId::Alpha(seg),
                })
                .collect::<Vec<_>>()
        });
        Some(((maj, min, patch), pre))
    }

    fn compare_pre(a: &[PreId<'_>], b: &[PreId<'_>]) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        for (lhs, rhs) in a.iter().zip(b.iter()) {
            let ord = match (lhs, rhs) {
                (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
                (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
                (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
                (PreId::Alpha(x), PreId::Alpha(y)) => x.cmp(y),
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    }

    let (Some((c_core, c_pre)), Some((l_core, l_pre))) =
        (parse_semver(current), parse_semver(latest))
    else {
        return false;
    };

    if l_core != c_core {
        return l_core > c_core;
    }

    match (c_pre, l_pre) {
        (Some(_), None) => true,
        (None, Some(_)) | (None, None) => false,
        (Some(c), Some(l)) => compare_pre(&l, &c) == std::cmp::Ordering::Greater,
    }
}

/// Query GitHub Releases for newer application versions (including prereleases when already on one).
pub async fn check_github_latest_release(
    repo: &str,
    current_version: &str,
) -> Result<crate::domain::AppUpdateInfo, CoreError> {
    let clean_current = current_version.trim().trim_start_matches(['v', 'V']).to_string();
    let include_prereleases = is_prerelease_version(&clean_current);
    let checked_at = Some(chrono::Utc::now().to_rfc3339());
    let http = Client::builder()
        .user_agent(format!("Keysmith/{clean_current}"))
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| Client::new());

    let trimmed_repo = repo.trim();
    let url = if include_prereleases {
        format!("https://api.github.com/repos/{trimmed_repo}/releases?per_page=15")
    } else {
        format!("https://api.github.com/repos/{trimmed_repo}/releases/latest")
    };
    let resp = http
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| CoreError::Network(VaultwardenClient::format_reqwest_error(&e)))?;

    if !resp.status().is_success() {
        return Err(CoreError::Network(format!(
            "GitHub Releases returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let selected: Option<GitHubReleaseDto> = if include_prereleases {
        let list: Vec<GitHubReleaseDto> = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "Failed to parse release metadata: {}",
                VaultwardenClient::format_reqwest_error(&e)
            ))
        })?;
        select_best_github_release(&list, true).cloned()
    } else {
        let dto: GitHubReleaseDto = resp.json().await.map_err(|e| {
            CoreError::Network(format!(
                "Failed to parse release metadata: {}",
                VaultwardenClient::format_reqwest_error(&e)
            ))
        })?;
        Some(dto).filter(|r| !r.draft && !r.prerelease)
    };

    let Some(dto) = selected else {
        return Ok(crate::domain::AppUpdateInfo {
            current_version: clean_current,
            latest_version: None,
            update_available: false,
            release_url: Some(format!("https://github.com/{trimmed_repo}/releases")),
            notes: None,
            checked_at,
            can_auto_install: false,
        });
    };

    let latest_clean = dto.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_semver(&clean_current, &latest_clean);
    let release_url = if dto.html_url.trim().is_empty() {
        Some(format!("https://github.com/{trimmed_repo}/releases/latest"))
    } else {
        Some(dto.html_url)
    };
    let notes = dto
        .body
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty());

    Ok(crate::domain::AppUpdateInfo {
        current_version: clean_current,
        latest_version: if latest_clean.is_empty() {
            None
        } else {
            Some(latest_clean)
        },
        update_available,
        release_url,
        notes,
        checked_at,
        can_auto_install: false,
    })
}
