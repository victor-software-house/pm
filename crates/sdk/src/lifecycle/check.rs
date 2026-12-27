//! Read-only sync check helpers for symlink roots and store trees.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pm_core::Manifest;
use pm_store::resolve_root_path;

use crate::context::{PlacementChoice, ProjectContext, load_lockfile, load_manifest};
use crate::error::SdkError;
use crate::lifecycle::SyncCheckOutcome;
use crate::workspace::inspect_active_mounts;

/// Checks lockfile, store trees, and symlink roots without writing disk or
/// using the network.
///
/// # Errors
///
/// Returns [`SdkError`] if the manifest cannot be read or root paths cannot be
/// resolved.
pub fn check_workspace(
    ctx: &ProjectContext,
    placement_choice: PlacementChoice,
) -> Result<SyncCheckOutcome, SdkError> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let placement = ctx.placement(&manifest, placement_choice);
    let root_dir = resolve_root_path(&ctx.paths, &placement)
        .map_err(|err| SdkError::runtime(format!("failed to resolve root path: {err}")))?;

    let mut issues = Vec::new();
    let lockfile = if ctx.lock_path.exists() {
        match load_lockfile(&ctx.lock_path) {
            Ok(lock) => Some(lock),
            Err(err) => {
                issues.push(err.to_string());
                None
            }
        }
    } else {
        issues.push(format!("missing lockfile at {}", ctx.lock_path.display()));
        None
    };

    if let Some(lock) = &lockfile {
        if let Err(drifts) = lock.verify_matches_manifest(&manifest) {
            for drift in drifts {
                issues.push(format!("lockfile drift: {drift}"));
            }
        }
        for (key, entry) in &lock.packages {
            if !ctx.paths.tree_path(&entry.tree_blake3).exists() {
                issues.push(format!(
                    "package '{key}' is missing store tree {}",
                    entry.tree_blake3
                ));
            }
        }
    }

    match fs::symlink_metadata(&root_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            check_root_links(ctx, &manifest, placement_choice, &root_dir, &mut issues)?;
        }
        Ok(_) => issues.push(format!(
            "root path {} is not a pm-managed symlink",
            root_dir.display()
        )),
        Err(err) => issues.push(format!(
            "missing symlink root {}: {err}",
            root_dir.display()
        )),
    }

    Ok(SyncCheckOutcome { root_dir, issues })
}

fn check_root_links(
    ctx: &ProjectContext,
    manifest: &Manifest,
    placement_choice: PlacementChoice,
    root_dir: &Path,
    issues: &mut Vec<String>,
) -> Result<(), SdkError> {
    let (_, mounts, _) = inspect_active_mounts(ctx, manifest, placement_choice)?;
    let mut expected_by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for mount in &mounts {
        if mount.tree_blake3.is_empty() {
            continue;
        }
        expected_by_dir
            .entry(mount.projection.dir.clone())
            .or_default()
            .push(mount.mount.clone());

        let link_path = root_dir.join(&mount.projection.dir).join(&mount.mount);
        let expected_base = ctx.paths.tree_path(&mount.tree_blake3);
        let expected_target = mount
            .subpath
            .as_deref()
            .map_or_else(|| expected_base.clone(), |sub| expected_base.join(sub));

        check_single_link(&link_path, &expected_target, &mount.mount, issues);
    }

    for (proj_dir, expected_mounts) in expected_by_dir {
        let dir_path = root_dir.join(&proj_dir);
        if dir_path.is_dir() {
            scan_extra_links(&dir_path, &dir_path, &expected_mounts, &proj_dir, issues);
        }
    }

    Ok(())
}

fn check_single_link(
    link_path: &Path,
    expected_target: &Path,
    mount: &str,
    issues: &mut Vec<String>,
) {
    let meta = match fs::symlink_metadata(link_path) {
        Ok(meta) => meta,
        Err(err) => {
            issues.push(format!(
                "missing mount link '{}' at {}: {err}",
                mount,
                link_path.display()
            ));
            return;
        }
    };
    if !meta.file_type().is_symlink() {
        issues.push(format!(
            "mount '{}' at {} is not a symlink",
            mount,
            link_path.display()
        ));
        return;
    }
    let actual = match fs::canonicalize(link_path) {
        Ok(path) => path,
        Err(err) => {
            issues.push(format!(
                "broken mount link '{}' at {}: {err}",
                mount,
                link_path.display()
            ));
            return;
        }
    };
    let Ok(expected) = fs::canonicalize(expected_target) else {
        return;
    };
    if actual != expected {
        issues.push(format!(
            "mount '{}' points to {}, expected {}",
            mount,
            actual.display(),
            expected.display()
        ));
    }
}

fn scan_extra_links(
    base: &Path,
    dir: &Path,
    expected_mounts: &[String],
    proj_dir: &str,
    issues: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(rel) = path.strip_prefix(base) {
                let rel_text = rel.to_string_lossy().replace('\\', "/");
                if !expected_mounts.iter().any(|item| item == &rel_text) {
                    issues.push(format!("stale symlink '{proj_dir}/{rel_text}' in root"));
                }
            }
        } else if meta.is_dir() {
            scan_extra_links(base, &path, expected_mounts, proj_dir, issues);
        }
    }
}
