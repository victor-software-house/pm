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

use crate::error::CoreError;
use crate::projection::{ProjectionRegistry, ProjectionSpec, normalize_safe_rel_path};
use crate::source::{PackageSource, is_valid_git_commit_sha};

/// Where symlink roots live on disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, EnumStr)]
#[serde(rename_all = "kebab-case")]
#[bok(copy)]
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
    #[bok(iter_into)]
    pub mirrors: BTreeMap<String, String>,
    /// Literal prefix or `regex:<pattern>` URL replacement rules.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[bok(iter_into)]
    pub url_replacements: BTreeMap<String, String>,
}

/// One package entry under `[packages.<key>]` in `pm.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Builder, With)]
#[serde(deny_unknown_fields)]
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
    #[bok(default, with = |strip: Option<bool>| strip)]
    pub strip_prefix: Option<bool>,
    /// Optional keyless `packslip` signer fingerprint pin (`ps1_<26 base32>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Optional minisign public key pin for `sigstore-key` `packslip` bundles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
}

impl PackageSpec {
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
            validate_package_key(key)?;
            if registry.get(&spec.projection).is_none() {
                return Err(CoreError::UnknownProjection {
                    package: key.clone(),
                    projection: spec.projection.clone(),
                });
            }

            let source = PackageSource::parse(key, &spec.source)?;
            validate_package_pin(key, &source, spec)?;

            let raw_mount = spec.effective_mount(key);
            let normalized_mount = normalize_safe_rel_path(raw_mount).map_err(|reason| {
                CoreError::InvalidRelativePath {
                    package: key.clone(),
                    field: "mount",
                    path: raw_mount.to_owned(),
                    reason: reason.to_owned(),
                }
            })?;

            if let Some(subpath) = &spec.subpath {
                normalize_safe_rel_path(subpath).map_err(|reason| {
                    CoreError::InvalidRelativePath {
                        package: key.clone(),
                        field: "subpath",
                        path: subpath.clone(),
                        reason: reason.to_owned(),
                    }
                })?;
            }

            if let Some(resource) = &spec.resource
                && (resource.trim().is_empty() || resource.contains(".."))
            {
                return Err(CoreError::InvalidPin {
                    package: key.clone(),
                    reason: format!("invalid resource selector '{resource}'"),
                });
            }

            let mount_key = (spec.projection.clone(), normalized_mount.clone());
            if let Some(first) = claimed_mounts.insert(mount_key, key.clone()) {
                return Err(CoreError::MountConflict {
                    projection: spec.projection.clone(),
                    mount: normalized_mount,
                    first,
                    second: key.clone(),
                });
            }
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

fn validate_package_pin(
    key: &str,
    source: &PackageSource,
    spec: &PackageSpec,
) -> Result<(), CoreError> {
    match source {
        PackageSource::Packslip { project: _ } => {
            let version = spec.version.as_deref().map_or_default(str::trim);
            if version.is_empty() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "packslip source requires a non-empty 'version'".to_owned(),
                });
            }
            if spec.rev.is_some() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "packslip source does not accept 'rev'".to_owned(),
                });
            }
            if spec.fingerprint.is_some() && spec.pubkey.is_some() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "packslip source accepts either 'fingerprint' or 'pubkey', not both"
                        .to_owned(),
                });
            }
            if let Some(fp) = &spec.fingerprint
                && !is_valid_packslip_fingerprint(fp)
            {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "packslip 'fingerprint' must be 'ps1_<26 lowercase base32 chars>'"
                        .to_owned(),
                });
            }
            if let Some(pk) = &spec.pubkey
                && pk.trim().is_empty()
            {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "packslip 'pubkey' must not be empty".to_owned(),
                });
            }
        }
        PackageSource::Oci {
            reference: _,
            digest: _,
        } => {
            if spec.rev.is_some() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "oci source pins via '@sha256:<digest>' in 'source', not 'rev'"
                        .to_owned(),
                });
            }
            if spec.fingerprint.is_some() || spec.pubkey.is_some() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "oci source does not accept 'fingerprint' or 'pubkey'".to_owned(),
                });
            }
        }
        PackageSource::Git { url: _ } => {
            let rev = spec.rev.as_deref().map_or_default(str::trim);
            if rev.is_empty() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "git source requires a non-empty 'rev'".to_owned(),
                });
            }
            if spec.fingerprint.is_some() || spec.pubkey.is_some() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "git source does not accept 'fingerprint' or 'pubkey'".to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn is_valid_packslip_fingerprint(value: &str) -> bool {
    value.strip_prefix("ps1_").is_some_and(|rest| {
        rest.len() == 26 && rest.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    })
}
