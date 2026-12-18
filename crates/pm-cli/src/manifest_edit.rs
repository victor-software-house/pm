//! Comment-preserving `pm.toml` edits using `toml_edit`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use pm_core::Manifest;
use toml_edit::{DocumentMut, Item, Table, value};

use crate::cli::AddArgs;
use crate::context::{runtime_error, usage_error};

/// Infers a `[packages.<key>]` name from explicit flags or the source URL.
#[must_use]
pub(crate) fn resolve_package_key(args: &AddArgs) -> String {
    if let Some(name) = &args.name {
        return name.trim().to_owned();
    }
    if let Some(mount) = &args.mount {
        let cleaned = mount.trim().trim_matches('/');
        if !cleaned.is_empty() {
            return cleaned.replace('/', "-");
        }
    }

    let without_scheme = args
        .source
        .split_once(':')
        .map_or(args.source.as_str(), |(_, rest)| rest);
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
#[derive(Debug)]
pub(crate) struct StagedManifest {
    pub(crate) manifest: Manifest,
    pub(crate) rendered: String,
}

/// Stages adding or updating `[packages.<key>]` in `manifest_path`, preserving
/// comments.
///
/// Validates the edited TOML with [`Manifest::parse`] without writing disk.
pub(crate) fn stage_add_package(
    manifest_path: &Path,
    key: &str,
    args: &AddArgs,
) -> Result<StagedManifest> {
    if key.is_empty() || key.contains('.') || key.contains('/') {
        return Err(usage_error(format!("invalid package key '{key}'")));
    }

    let original = if manifest_path.exists() {
        fs::read_to_string(manifest_path).map_err(|err| {
            runtime_error(format!("failed to read {}: {err}", manifest_path.display()))
        })?
    } else {
        String::new()
    };

    let mut doc: DocumentMut = original.parse().map_err(|err| {
        usage_error(format!(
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
        .ok_or_else(|| usage_error("pm.toml key 'packages' is not a table"))?;

    let mut pkg_table = Table::new();
    pkg_table.insert("source", value(args.source.as_str()));
    if let Some(version) = &args.version {
        pkg_table.insert("version", value(version.as_str()));
    }
    if let Some(rev) = &args.rev {
        pkg_table.insert("rev", value(rev.as_str()));
    }
    pkg_table.insert("projection", value(args.projection.as_str()));
    if let Some(mount) = &args.mount {
        pkg_table.insert("mount", value(mount.as_str()));
    }
    if let Some(resource) = &args.resource {
        pkg_table.insert("resource", value(resource.as_str()));
    }
    if let Some(subpath) = &args.subpath {
        pkg_table.insert("subpath", value(subpath.as_str()));
    }
    if args.no_strip_prefix {
        pkg_table.insert("strip_prefix", value(false));
    }
    if let Some(fingerprint) = &args.fingerprint {
        pkg_table.insert("fingerprint", value(fingerprint.as_str()));
    }
    if let Some(pubkey) = &args.pubkey {
        pkg_table.insert("pubkey", value(pubkey.as_str()));
    }

    packages_item.insert(key, Item::Table(pkg_table));

    let rendered = doc.to_string();
    let validated = Manifest::parse(&rendered)
        .map_err(|err| usage_error(format!("updated manifest is invalid: {err}")))?;

    Ok(StagedManifest {
        manifest: validated,
        rendered,
    })
}

/// Stages removing `[packages.<key>]` from `manifest_path`, preserving
/// comments.
///
/// Validates the edited TOML with [`Manifest::parse`] without writing disk.
pub(crate) fn stage_remove_package(manifest_path: &Path, key: &str) -> Result<StagedManifest> {
    let original = fs::read_to_string(manifest_path)
        .map_err(|err| usage_error(format!("failed to read {}: {err}", manifest_path.display())))?;

    let mut doc: DocumentMut = original.parse().map_err(|err| {
        usage_error(format!(
            "failed to parse {}: {err}",
            manifest_path.display()
        ))
    })?;

    let packages = doc
        .get_mut("packages")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| usage_error(format!("package '{key}' not found in pm.toml")))?;

    if packages.remove(key).is_none() {
        return Err(usage_error(format!(
            "package '{key}' not found in {}",
            manifest_path.display()
        )));
    }

    let rendered = doc.to_string();
    let validated = Manifest::parse(&rendered)
        .map_err(|err| usage_error(format!("updated manifest is invalid: {err}")))?;

    Ok(StagedManifest {
        manifest: validated,
        rendered,
    })
}

/// Stages updating `[packages.<key>].version` entries while preserving
/// comments.
///
/// Validates the edited TOML with [`Manifest::parse`] without writing disk.
pub(crate) fn stage_update_versions(
    manifest_path: &Path,
    versions: &BTreeMap<String, String>,
) -> Result<StagedManifest> {
    let original = fs::read_to_string(manifest_path)
        .map_err(|err| usage_error(format!("failed to read {}: {err}", manifest_path.display())))?;

    let mut doc: DocumentMut = original.parse().map_err(|err| {
        usage_error(format!(
            "failed to parse {}: {err}",
            manifest_path.display()
        ))
    })?;

    let packages = doc
        .get_mut("packages")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| usage_error("pm.toml key 'packages' is not a table"))?;

    for (key, new_version) in versions {
        let pkg = packages
            .get_mut(key)
            .and_then(Item::as_table_like_mut)
            .ok_or_else(|| usage_error(format!("package '{key}' not found in pm.toml")))?;
        pkg.insert("version", value(new_version.as_str()));
    }

    let rendered = doc.to_string();
    let validated = Manifest::parse(&rendered)
        .map_err(|err| usage_error(format!("updated manifest is invalid: {err}")))?;

    Ok(StagedManifest {
        manifest: validated,
        rendered,
    })
}

pub(crate) fn write_text_atomic(path: &Path, content: &str) -> Result<()> {
    pm_store::write_atomic_file(path, content.as_bytes())
        .map_err(|err| runtime_error(format!("failed to write {}: {err}", path.display())))
}

#[cfg(test)]
mod tests;
