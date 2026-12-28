//! Comment-preserving `pm.toml` edits using `toml_edit`.

use std::{collections::BTreeMap, fs, path::Path};

use bok::{Builder, With};
use pm_core::Manifest;
use pm_store::write_atomic_file;
use toml_edit::{DocumentMut, Item, Table, value};

use crate::error::SdkError;

/// Specification for adding or replacing a package in `pm.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Builder, With)]
#[bok(builder(except(strip_prefix)), with(except(strip_prefix)))]
pub struct AddPackageSpec {
    /// Upstream source (`packslip:...`, `oci:...`, or `git:...`).
    pub source: String,
    /// Target projection name (preset or `[projections.<name>]`).
    pub projection: String,
    /// Explicit manifest key under `[packages.<name>]`.
    pub name: Option<String>,
    /// Pinned release version (for `packslip:` sources).
    pub version: Option<String>,
    /// Git commit SHA or ref (for `git:` sources).
    pub rev: Option<String>,
    /// Mount path under `<root>/<projection.dir>/`.
    pub mount: Option<String>,
    /// Explicit resource identity inside a `packslip:` bundle.
    pub resource: Option<String>,
    /// Subpath inside the extracted store tree.
    pub subpath: Option<String>,
    /// Keyless signer fingerprint pre-pin (`ps1_...`).
    pub fingerprint: Option<String>,
    /// Minisign public key pre-pin for `sigstore-key` bundles.
    pub pubkey: Option<String>,
    /// Override `strip_prefix` (`Some(false)` keeps the top-level folder).
    pub strip_prefix: Option<bool>,
}

impl AddPackageSpec {
    /// Overrides the optional `strip_prefix` setting (`Some(false)` keeps the
    /// top-level folder).
    #[must_use]
    pub const fn with_strip_prefix(mut self, strip_prefix: Option<bool>) -> Self {
        self.strip_prefix = strip_prefix;
        self
    }
}

/// Infers a `[packages.<key>]` name from explicit fields or the source URI.
#[must_use]
pub fn resolve_package_key(spec: &AddPackageSpec) -> String {
    if let Some(name) = &spec.name {
        return name.trim().to_owned();
    }
    if let Some(mount) = &spec.mount {
        let cleaned = mount.trim().trim_matches('/');
        if !cleaned.is_empty() {
            return cleaned.replace('/', "-");
        }
    }

    let without_scheme = spec
        .source
        .split_once(':')
        .map_or(spec.source.as_str(), |(_, rest)| rest);
    let without_digest = without_scheme
        .split_once('@')
        .map_or(without_scheme, |(before, _)| before);
    let trimmed = without_digest.trim_end_matches('/');
    let last_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let stripped = last_segment.strip_suffix(".git").unwrap_or(last_segment);
    let sanitized: String = stripped
        .chars()
        .map(
            |ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' { ch } else { '-' }
            },
        )
        .collect();
    let trimmed_key = sanitized.trim_matches('-');
    if trimmed_key.is_empty() {
        "package".to_owned()
    } else {
        trimmed_key.to_owned()
    }
}

/// Validated in-memory `pm.toml` edit staged until workspace sync succeeds.
#[derive(Debug, Clone)]
pub struct StagedManifest {
    /// Parsed and validated manifest after the edit.
    pub manifest: Manifest,
    /// Comment-preserving rendered TOML text.
    pub rendered: String,
}

/// Stages adding or updating `[packages.<key>]` in `manifest_path`, preserving
/// comments.
///
/// Validates the edited TOML with [`Manifest::parse`] without writing disk.
///
/// # Errors
///
/// Returns [`SdkError::Usage`] if `key` or the resulting manifest is invalid,
/// or [`SdkError::Runtime`] if reading an existing file fails.
pub fn stage_add_package(
    manifest_path: &Path,
    key: &str,
    spec: &AddPackageSpec,
) -> Result<StagedManifest, SdkError> {
    if key.is_empty() || key.contains('.') || key.contains('/') {
        return Err(SdkError::usage(format!("invalid package key '{key}'")));
    }

    let original = if manifest_path.exists() {
        fs::read_to_string(manifest_path).map_err(|err| {
            SdkError::runtime(format!("failed to read {}: {err}", manifest_path.display()))
        })?
    } else {
        String::new()
    };

    let mut doc: DocumentMut = original.parse().map_err(|err| {
        SdkError::usage(format!(
            "failed to parse {}: {err}",
            manifest_path.display()
        ))
    })?;

    if !doc.contains_key("packages") {
        let mut packages_table = Table::new();
        packages_table.set_implicit(true);
        doc.insert("packages", Item::Table(packages_table));
    }

    let packages_item = doc
        .get_mut("packages")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| SdkError::usage("pm.toml key 'packages' is not a table"))?;

    let mut pkg_table = Table::new();
    pkg_table.insert("source", value(spec.source.as_str()));
    if let Some(version) = &spec.version {
        pkg_table.insert("version", value(version.as_str()));
    }
    if let Some(rev) = &spec.rev {
        pkg_table.insert("rev", value(rev.as_str()));
    }
    pkg_table.insert("projection", value(spec.projection.as_str()));
    if let Some(mount) = &spec.mount {
        pkg_table.insert("mount", value(mount.as_str()));
    }
    if let Some(resource) = &spec.resource {
        pkg_table.insert("resource", value(resource.as_str()));
    }
    if let Some(subpath) = &spec.subpath {
        pkg_table.insert("subpath", value(subpath.as_str()));
    }
    if let Some(strip) = spec.strip_prefix {
        pkg_table.insert("strip_prefix", value(strip));
    }
    if let Some(fingerprint) = &spec.fingerprint {
        pkg_table.insert("fingerprint", value(fingerprint.as_str()));
    }
    if let Some(pubkey) = &spec.pubkey {
        pkg_table.insert("pubkey", value(pubkey.as_str()));
    }

    packages_item.insert(key, Item::Table(pkg_table));

    let rendered = doc.to_string();
    let validated = Manifest::parse(&rendered)
        .map_err(|err| SdkError::usage(format!("updated manifest is invalid: {err}")))?;

    Ok(StagedManifest {
        manifest: validated,
        rendered,
    })
}

/// Stages removing `[packages.<key>]` from `manifest_path`, preserving
/// comments.
///
/// Validates the edited TOML with [`Manifest::parse`] without writing disk.
///
/// # Errors
///
/// Returns [`SdkError::Usage`] if the file cannot be read or parsed, if `key`
/// is missing, or if the resulting manifest fails validation.
pub fn stage_remove_package(manifest_path: &Path, key: &str) -> Result<StagedManifest, SdkError> {
    let original = fs::read_to_string(manifest_path).map_err(|err| {
        SdkError::usage(format!("failed to read {}: {err}", manifest_path.display()))
    })?;

    let mut doc: DocumentMut = original.parse().map_err(|err| {
        SdkError::usage(format!(
            "failed to parse {}: {err}",
            manifest_path.display()
        ))
    })?;

    let packages = doc
        .get_mut("packages")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| SdkError::usage(format!("package '{key}' not found in pm.toml")))?;

    if packages.remove(key).is_none() {
        return Err(SdkError::usage(format!(
            "package '{key}' not found in {}",
            manifest_path.display()
        )));
    }

    let rendered = doc.to_string();
    let validated = Manifest::parse(&rendered)
        .map_err(|err| SdkError::usage(format!("updated manifest is invalid: {err}")))?;

    Ok(StagedManifest {
        manifest: validated,
        rendered,
    })
}

/// Stages updating `[packages.<key>].version` entries while preserving
/// comments.
///
/// Validates the edited TOML with [`Manifest::parse`] without writing disk.
///
/// # Errors
///
/// Returns [`SdkError::Usage`] if the file cannot be read or parsed, any named
/// package is missing, or the resulting manifest fails validation.
pub fn stage_update_versions(
    manifest_path: &Path,
    versions: &BTreeMap<String, String>,
) -> Result<StagedManifest, SdkError> {
    let original = fs::read_to_string(manifest_path).map_err(|err| {
        SdkError::usage(format!("failed to read {}: {err}", manifest_path.display()))
    })?;

    let mut doc: DocumentMut = original.parse().map_err(|err| {
        SdkError::usage(format!(
            "failed to parse {}: {err}",
            manifest_path.display()
        ))
    })?;

    let packages = doc
        .get_mut("packages")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| SdkError::usage("pm.toml key 'packages' is not a table"))?;

    for (key, new_version) in versions {
        let pkg = packages
            .get_mut(key)
            .and_then(Item::as_table_like_mut)
            .ok_or_else(|| SdkError::usage(format!("package '{key}' not found in pm.toml")))?;
        pkg.insert("version", value(new_version.as_str()));
    }

    let rendered = doc.to_string();
    let validated = Manifest::parse(&rendered)
        .map_err(|err| SdkError::usage(format!("updated manifest is invalid: {err}")))?;

    Ok(StagedManifest {
        manifest: validated,
        rendered,
    })
}

/// Atomically writes UTF-8 text to `path`.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] if the file write or atomic rename fails.
pub fn write_text_atomic(path: &Path, content: &str) -> Result<(), SdkError> {
    write_atomic_file(path, content.as_bytes())
        .map_err(|err| SdkError::runtime(format!("failed to write {}: {err}", path.display())))
}

#[cfg(test)]
mod tests;
