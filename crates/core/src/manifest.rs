//! `pm.toml` schema, parser, checks, and TOML output.

use std::collections::BTreeMap;

use bok::{Builder, EnumStr, With};
#[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
use ctl_input::Input;
#[cfg(feature = "json")]
use ctl_input::JSON;
#[cfg(feature = "toml")]
use ctl_input::TOML;
#[cfg(feature = "yaml")]
use ctl_input::YAML;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    error::CoreError,
    projection::{ProjectionRegistry, ProjectionSpec, normalize_safe_rel_path},
    source::{PackageSource, is_valid_git_commit_sha},
};

/// Where symlink roots live on disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
#[bok(rename_all = "kebab-case", serde)]
pub enum LayoutMode {
    /// Under `$XDG_STATE_HOME/pm/env/<manifest-hash>/`.
    #[default]
    State,
    /// Under `<project-root>/.pm/`.
    Local,
}

/// Top-level `[settings]` table in `pm.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, With)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Symlink root mode (`state` default or `local`).
    #[serde(default)]
    pub layout: LayoutMode,
    /// Upstream prefix to mirror prefix map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[bok(iter, into)]
    pub mirrors: BTreeMap<String, String>,
    /// Literal prefix or `regex:<pattern>` URL replacement rules.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[bok(iter, into)]
    pub url_replacements: BTreeMap<String, String>,
}

/// One package entry under `[packages.<key>]` in `pm.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Builder, With)]
#[serde(deny_unknown_fields)]
#[bok(builder(except(strip_prefix)), with(except(strip_prefix)))]
pub struct PackageSpec {
    /// Origin URI (`packslip:...`, `oci:...`, or `git:...`).
    pub source: String,
    /// Release version for `packslip:` sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Git commit SHA (or ref when unlocked) for `git:` sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    /// Target projection name.
    pub projection: String,
    /// Relative mount path under `<root>/<projection.dir>/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
    /// Resource name (for example `skill/kiban`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Subpath inside the store tree to link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    /// Strip one shared top folder on extract (default `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<bool>,
    /// Optional keyless `packslip` signer fingerprint pin (`ps1_<26 base32>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Optional minisign public key pin for `sigstore-key` `packslip` bundles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
}

impl PackageSpec {
    /// Overrides the optional `strip_prefix` setting (`Some(false)` keeps the
    /// top-level folder).
    #[must_use]
    pub const fn with_strip_prefix(mut self, strip_prefix: Option<bool>) -> Self {
        self.strip_prefix = strip_prefix;
        self
    }

    /// Returns whether archive extraction strips one shared top folder.
    #[must_use]
    pub fn should_strip_prefix(&self) -> bool {
        self.strip_prefix.unwrap_or(true)
    }

    /// Returns the effective mount path for this package key.
    #[must_use]
    pub fn effective_mount<'a>(&'a self, key: &'a str) -> &'a str {
        self.mount.as_deref().unwrap_or(key)
    }

    /// Returns the declared version/revision pin string used for comparison.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidSource`] if `self.source` cannot be parsed.
    pub fn parsed_source(&self, key: &str) -> Result<PackageSource, CoreError> {
        PackageSource::parse(key, &self.source)
    }
}

/// Parsed and validated `pm.toml` manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Global manifest settings.
    #[serde(default)]
    pub settings: Settings,
    /// Optional repository-defined projections merged over built-in presets.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub projections: BTreeMap<String, ProjectionSpec>,
    /// Declared packages keyed by package name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packages: BTreeMap<String, PackageSpec>,
}

impl Manifest {
    /// Parses and validates `pm.toml` text with strict `deny_unknown_fields`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when TOML syntax fails, unknown keys are present,
    /// any projection/source/mount/subpath/pin is invalid, or two packages
    /// collide on `(projection, mount)`.
    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let manifest: Self = toml::from_str(input).map_err(CoreError::ManifestParse)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Parses and validates TOML manifest text with `ctl-input` line spans.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ManifestInput`] on TOML syntax or schema errors, or
    /// another [`CoreError`] variant on domain validation failure.
    #[cfg(feature = "toml")]
    pub fn parse_toml(input: &str) -> Result<Self, CoreError> {
        let doc = Input::new_with_format("pm.toml", input, &TOML);
        let manifest: Self = doc.parse().map_err(|err| CoreError::ManifestInput {
            format: "toml",
            detail: err.to_string(),
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Parses and validates YAML manifest text with `ctl-input` line spans.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ManifestInput`] on YAML syntax or schema errors, or
    /// another [`CoreError`] variant on domain validation failure.
    #[cfg(feature = "yaml")]
    pub fn parse_yaml(input: &str) -> Result<Self, CoreError> {
        let doc = Input::new_with_format("pm.yaml", input, &YAML);
        let manifest: Self = doc.parse().map_err(|err| CoreError::ManifestInput {
            format: "yaml",
            detail: err.to_string(),
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Parses and validates JSON manifest text with `ctl-input` line spans.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ManifestInput`] on JSON syntax or schema errors, or
    /// another [`CoreError`] variant on domain validation failure.
    #[cfg(feature = "json")]
    pub fn parse_json(input: &str) -> Result<Self, CoreError> {
        let doc = Input::new_with_format("pm.json", input, &JSON);
        let manifest: Self = doc.parse().map_err(|err| CoreError::ManifestInput {
            format: "json",
            detail: err.to_string(),
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Builds the effective [`ProjectionRegistry`] (built-ins + manifest
    /// entries).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if any `[projections.<name>]` entry is invalid or
    /// collides with an existing projection directory.
    pub fn projection_registry(&self) -> Result<ProjectionRegistry, CoreError> {
        let mut registry = ProjectionRegistry::with_builtins();
        for (name, spec) in &self.projections {
            registry.register(name, spec)?;
        }
        Ok(registry)
    }

    /// Validates all settings, projections, packages, and mount uniqueness.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] on the first invariant violation found.
    pub fn validate(&self) -> Result<(), CoreError> {
        for (from, to) in &self.settings.mirrors {
            if from.trim().is_empty() || to.trim().is_empty() {
                return Err(CoreError::InvalidMirror {
                    from: from.clone(),
                    to: to.clone(),
                    reason: "mirror prefix and target must not be empty".to_owned(),
                });
            }
        }
        for (pattern, replacement) in &self.settings.url_replacements {
            if pattern.trim().is_empty() {
                return Err(CoreError::InvalidMirror {
                    from: pattern.clone(),
                    to: replacement.clone(),
                    reason: "url_replacements key must not be empty".to_owned(),
                });
            }
            if let Some(raw_regex) = pattern.strip_prefix("regex:") {
                if raw_regex.trim().is_empty() {
                    return Err(CoreError::InvalidMirror {
                        from: pattern.clone(),
                        to: replacement.clone(),
                        reason: "regex url_replacements pattern must not be empty".to_owned(),
                    });
                }
                Regex::new(raw_regex).map_err(|err| CoreError::InvalidMirror {
                    from: pattern.clone(),
                    to: replacement.clone(),
                    reason: format!("invalid url_replacements regex: {err}"),
                })?;
            }
        }

        let registry = self.projection_registry()?;
        let mut claimed_mounts: BTreeMap<(String, String), String> = BTreeMap::new();

        for (key, spec) in &self.packages {
            validate_package_entry(&registry, &mut claimed_mounts, key, spec)?;
        }

        Ok(())
    }

    /// Serializes this manifest into deterministic sorted TOML.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::TomlEncode`] if serialization fails.
    pub fn to_toml_string(&self) -> Result<String, CoreError> {
        toml::to_string_pretty(self).map_err(CoreError::TomlEncode)
    }
}

/// Checks whether `rev` satisfies strict `--locked` pinning for a `git:`
/// source.
#[must_use]
pub fn is_locked_git_rev(rev: Option<&str>) -> bool {
    rev.is_some_and(is_valid_git_commit_sha)
}

fn validate_package_key(key: &str) -> Result<(), CoreError> {
    let valid = !key.is_empty()
        && key
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || key == "." || key == ".." {
        return Err(CoreError::InvalidPackageKey {
            key: key.to_owned(),
            reason: "key must match [A-Za-z0-9][A-Za-z0-9._-]*".to_owned(),
        });
    }
    Ok(())
}

fn validate_package_entry(
    registry: &ProjectionRegistry,
    claimed_mounts: &mut BTreeMap<(String, String), String>,
    key: &str,
    spec: &PackageSpec,
) -> Result<(), CoreError> {
    validate_package_key(key)?;
    let _ = registry
        .get(&spec.projection)
        .ok_or_else(|| CoreError::UnknownProjection {
            package: key.to_owned(),
            projection: spec.projection.clone(),
        })?;

    let source = PackageSource::parse(key, &spec.source)?;
    validate_package_pin(key, &source, spec)?;

    let raw_mount = spec.effective_mount(key);
    let normalized_mount =
        normalize_safe_rel_path(raw_mount).map_err(|reason| CoreError::InvalidRelativePath {
            package: key.to_owned(),
            field: "mount",
            path: raw_mount.to_owned(),
            reason: reason.to_owned(),
        })?;

    if let Some(subpath) = &spec.subpath {
        normalize_safe_rel_path(subpath).map_err(|reason| CoreError::InvalidRelativePath {
            package: key.to_owned(),
            field: "subpath",
            path: subpath.clone(),
            reason: reason.to_owned(),
        })?;
    }

    if let Some(resource) = &spec.resource
        && (resource.trim().is_empty() || resource.contains(".."))
    {
        return Err(CoreError::InvalidPin {
            package: key.to_owned(),
            reason: format!("invalid resource selector '{resource}'"),
        });
    }

    let mount_key = (spec.projection.clone(), normalized_mount.clone());
    claimed_mounts
        .insert(mount_key, key.to_owned())
        .map_or(Ok(()), |first| {
            Err(CoreError::MountConflict {
                projection: spec.projection.clone(),
                mount: normalized_mount,
                first,
                second: key.to_owned(),
            })
        })
}

/// Sentinel version string requesting upstream latest release resolution.
pub const LATEST_VERSION: &str = "latest";

/// Returns `true` when a `packslip:` `version` field is floating (omitted or
/// `"latest"`).
#[must_use]
pub fn is_floating_packslip_version(version: Option<&str>) -> bool {
    version.is_none_or(|value| value.trim().eq_ignore_ascii_case(LATEST_VERSION))
}

fn validate_packslip_pin(key: &str, spec: &PackageSpec) -> Result<(), CoreError> {
    let empty_version = spec.version.as_deref().is_some_and(|v| v.trim().is_empty());
    let bad_fp = spec
        .fingerprint
        .as_deref()
        .is_some_and(|fp| !is_valid_packslip_fingerprint(fp));
    let empty_pk = spec
        .pubkey
        .as_deref()
        .is_some_and(|pk| pk.trim().is_empty());
    let reason = match (
        empty_version,
        spec.rev.is_some(),
        spec.fingerprint.is_some() && spec.pubkey.is_some(),
        bad_fp,
        empty_pk,
    ) {
        (true, _, _, _, _) => Some("packslip 'version' must not be empty"),
        (false, true, _, _, _) => Some("packslip source does not accept 'rev'"),
        (false, false, true, _, _) => {
            Some("packslip source accepts either 'fingerprint' or 'pubkey', not both")
        }
        (false, false, false, true, _) => {
            Some("packslip 'fingerprint' must be 'ps1_<26 lowercase base32 chars>'")
        }
        (false, false, false, false, true) => Some("packslip 'pubkey' must not be empty"),
        (false, false, false, false, false) => None,
    };
    if let Some(reason) = reason {
        return Err(CoreError::InvalidPin {
            package: key.to_owned(),
            reason: reason.to_owned(),
        });
    }
    Ok(())
}

fn validate_package_pin(
    key: &str,
    source: &PackageSource,
    spec: &PackageSpec,
) -> Result<(), CoreError> {
    let has_sig = spec.fingerprint.is_some() || spec.pubkey.is_some();
    match source {
        PackageSource::Packslip { project: _ } => validate_packslip_pin(key, spec),
        PackageSource::Oci {
            reference: _,
            digest: _,
        } => match (spec.rev.is_some(), has_sig) {
            (true, _) => Err(CoreError::InvalidPin {
                package: key.to_owned(),
                reason: "oci source pins via '@sha256:<digest>' in 'source', not 'rev'".to_owned(),
            }),
            (false, true) => Err(CoreError::InvalidPin {
                package: key.to_owned(),
                reason: "oci source does not accept 'fingerprint' or 'pubkey'".to_owned(),
            }),
            (false, false) => Ok(()),
        },
        PackageSource::Git { url: _ } => {
            let empty_rev = spec.rev.as_deref().is_some_and(|r| r.trim().is_empty());
            match (empty_rev, has_sig) {
                (true, _) => Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "git 'rev' must not be empty".to_owned(),
                }),
                (false, true) => Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "git source does not accept 'fingerprint' or 'pubkey'".to_owned(),
                }),
                (false, false) => Ok(()),
            }
        }
    }
}

fn is_valid_packslip_fingerprint(value: &str) -> bool {
    value.strip_prefix("ps1_").is_some_and(|rest| {
        rest.len() == 26 && rest.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    })
}
