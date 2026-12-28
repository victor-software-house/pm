//! URL mirror and replacement rules from `pm.toml` and env vars
//! (`PM_MIRROR_URL`, `PM_URL_REPLACEMENTS`, `PM_NO_MIRROR`).

use std::{collections::BTreeMap, env};

use bok::EnumStr;
use regex_lite::Regex;

const REGEX_PREFIX: &str = "regex:";

/// Controls whether URL mirror rewrites apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum MirrorMode {
    /// Apply regex, prefix, and `PM_MIRROR_URL` rewrites.
    #[default]
    Enabled,
    /// Bypass all mirror rewrites (`PM_NO_MIRROR=1`).
    Disabled,
}

#[derive(Debug, Clone)]
struct RegexRule {
    pattern: Regex,
    replacement: String,
}

/// Mirror and URL replacement rules applied to HTTP and registry URLs.
///
/// Rewrites change only the transport URL.
/// Hash and signer checks still run on the pinned origin.
#[derive(Debug, Clone, Default)]
pub struct MirrorConfig {
    regex_rules: Vec<RegexRule>,
    prefixes: BTreeMap<String, String>,
    env_mirror_url: Option<String>,
    mode: MirrorMode,
}

impl MirrorConfig {
    /// Builds a [`MirrorConfig`] from literal prefix rules and a
    /// [`MirrorMode`].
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
            regex_rules: Vec::new(),
            prefixes,
            env_mirror_url: cleaned_env,
            mode,
        }
    }

    /// Builds a [`MirrorConfig`] combining literal prefixes, `regex:<pattern>`
    /// replacements, and `env_mirror_url`.
    ///
    /// Invalid regex entries are skipped rather than panicking; callers that
    /// parse manifests validate them up front via `Manifest::validate`.
    #[must_use]
    pub fn with_replacements(
        mirrors: BTreeMap<String, String>,
        url_replacements: &BTreeMap<String, String>,
        env_mirror_url: Option<String>,
        mode: MirrorMode,
    ) -> Self {
        let mut prefixes = mirrors;
        let mut regex_rules = Vec::new();
        for (key, replacement) in url_replacements {
            if let Some(raw_pattern) = key.strip_prefix(REGEX_PREFIX) {
                if !raw_pattern.trim().is_empty()
                    && let Ok(pattern) = Regex::new(raw_pattern)
                {
                    regex_rules.push(RegexRule {
                        pattern,
                        replacement: replacement.clone(),
                    });
                }
            } else if !key.is_empty() {
                prefixes.insert(key.clone(), replacement.clone());
            }
        }
        let cleaned_env = env_mirror_url
            .map(|raw| raw.trim().trim_end_matches('/').to_owned())
            .filter(|val| !val.is_empty());
        Self {
            regex_rules,
            prefixes,
            env_mirror_url: cleaned_env,
            mode,
        }
    }

    /// Builds a [`MirrorConfig`] from `[settings.mirrors]` and env vars.
    #[must_use]
    pub fn from_env(prefixes: &BTreeMap<String, String>) -> Self {
        Self::from_settings_and_env(prefixes, &BTreeMap::new())
    }

    /// Builds a [`MirrorConfig`] from `[settings.mirrors]`,
    /// `[settings.url_replacements]`, and env vars (`PM_NO_MIRROR`,
    /// `PM_MIRROR_URL`, `PM_URL_REPLACEMENTS`).
    #[must_use]
    pub fn from_settings_and_env(
        mirrors: &BTreeMap<String, String>,
        manifest_replacements: &BTreeMap<String, String>,
    ) -> Self {
        let mode = if env::var("PM_NO_MIRROR").is_ok_and(|val| is_truthy_env(&val)) {
            MirrorMode::Disabled
        } else {
            MirrorMode::Enabled
        };
        let mut merged = manifest_replacements.clone();
        if let Ok(raw_json) = env::var("PM_URL_REPLACEMENTS")
            && let Ok(env_map) = serde_json::from_str::<BTreeMap<String, String>>(&raw_json)
        {
            for (key, value) in env_map {
                merged.insert(key, value);
            }
        }
        let env_mirror_url = env::var("PM_MIRROR_URL").ok();
        Self::with_replacements(mirrors.clone(), &merged, env_mirror_url, mode)
    }

    /// Rewrites `url` by precedence: first matching `regex:` rule, longest
    /// matching literal prefix, then `PM_MIRROR_URL`.
    #[must_use]
    pub fn rewrite(&self, url: &str) -> String {
        if self.mode == MirrorMode::Disabled {
            return url.to_owned();
        }

        self.rewrite_regex(url)
            .or_else(|| self.rewrite_prefix(url))
            .or_else(|| {
                let base = self.env_mirror_url.as_deref()?;
                let stripped = strip_http_scheme(url)?;
                Some(format!("{base}/{stripped}"))
            })
            .unwrap_or_else(|| url.to_owned())
    }

    fn rewrite_regex(&self, url: &str) -> Option<String> {
        self.regex_rules.iter().find_map(|rule| {
            rule.pattern.is_match(url).then(|| {
                rule.pattern
                    .replace(url, rule.replacement.as_str())
                    .into_owned()
            })
        })
    }

    fn rewrite_prefix(&self, url: &str) -> Option<String> {
        let (prefix, target) = self
            .prefixes
            .iter()
            .filter(|(prefix, _)| !prefix.is_empty() && url.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())?;
        let suffix = url.strip_prefix(prefix.as_str())?;
        let trimmed_target = target.trim_end_matches('/');
        Some(match suffix {
            "" => trimmed_target.to_owned(),
            rest if rest.starts_with('/') => format!("{trimmed_target}{rest}"),
            rest => format!("{trimmed_target}/{rest}"),
        })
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
