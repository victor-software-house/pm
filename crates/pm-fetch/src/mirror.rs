//! URL mirror rules from `pm.toml` and env vars (`PM_MIRROR_URL`,
//! `PM_NO_MIRROR`).

use std::collections::BTreeMap;
use std::env;

/// Controls whether URL mirror rewrites apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MirrorMode {
    /// Apply prefix and `PM_MIRROR_URL` rewrites.
    #[default]
    Enabled,
    /// Bypass all mirror rewrites (`PM_NO_MIRROR=1`).
    Disabled,
}

/// Mirror rules applied to HTTP URLs.
///
/// Mirrors change only the download URL.
/// Hash and signer checks still run on the pinned origin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MirrorConfig {
    prefixes: BTreeMap<String, String>,
    env_mirror_url: Option<String>,
    mode: MirrorMode,
}

impl MirrorConfig {
    /// Builds a [`MirrorConfig`] from explicit rules and a [`MirrorMode`].
    #[must_use]
    pub fn new(
        prefixes: BTreeMap<String, String>,
        env_mirror_url: Option<String>,
        mode: MirrorMode,
    ) -> Self {
        let cleaned_env = env_mirror_url
            .map(|raw| raw.trim().trim_end_matches('/').to_owned())
            .filter(|val| !val.is_empty());
        Self {
            prefixes,
            env_mirror_url: cleaned_env,
            mode,
        }
    }

    /// Builds a [`MirrorConfig`] from `[settings.mirrors]` and env vars.
    #[must_use]
    pub fn from_env(prefixes: BTreeMap<String, String>) -> Self {
        let mode = if env::var("PM_NO_MIRROR").is_ok_and(|val| is_truthy_env(&val)) {
            MirrorMode::Disabled
        } else {
            MirrorMode::Enabled
        };
        let env_mirror_url = env::var("PM_MIRROR_URL").ok();
        Self::new(prefixes, env_mirror_url, mode)
    }

    /// Rewrites `url` with the longest matching prefix or `PM_MIRROR_URL`.
    #[must_use]
    pub fn rewrite(&self, url: &str) -> String {
        if self.mode == MirrorMode::Disabled {
            return url.to_owned();
        }

        let longest = self
            .prefixes
            .iter()
            .filter(|(prefix, _)| !prefix.is_empty() && url.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len());

        if let Some((prefix, target)) = longest {
            let suffix = &url[prefix.len()..];
            let trimmed_target = target.trim_end_matches('/');
            if suffix.is_empty() {
                return trimmed_target.to_owned();
            }
            if suffix.starts_with('/') {
                return format!("{trimmed_target}{suffix}");
            }
            return format!("{trimmed_target}/{suffix}");
        }

        if let Some(base) = &self.env_mirror_url
            && let Some(stripped) = strip_http_scheme(url)
        {
            return format!("{base}/{stripped}");
        }

        url.to_owned()
    }
}

fn is_truthy_env(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("0")
        && !trimmed.eq_ignore_ascii_case("false")
}

fn strip_http_scheme(url: &str) -> Option<&str> {
    url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
}
