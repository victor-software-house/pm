//! Handlers for `pm init`, `pm sync --check`, `pm outdated`, and `pm update`.

use std::collections::BTreeMap;
use std::path::Path;
use std::{env, fs};

use anyhow::Result;
use indoc::formatdoc;
use pm_core::{Lockfile, Manifest, PackageSource, ResolvedPackage};
use pm_fetch::{
    FetchContext, FetchOptions, LatestVersion, LogPolicy, MirrorConfig, OciCredentials,
    OciTransport, PinPolicy, TrustRootSource, TufMode, is_newer_semver,
};
use pm_store::resolve_root_path;

use super::{LiveBackend, commit_manifest_change, sync_report};
use crate::cli::{InitArgs, OutdatedArgs, SyncArgs, UpdateArgs};
use crate::context::{
    LockMode, OfflineMode, PlacementChoice, ProfileTarget, ProjectContext, discover_store_paths,
    load_lockfile, load_manifest, load_optional_lockfile, runtime_error, usage_error,
};
use crate::manifest_edit::{StagedManifest, stage_update_versions, write_text_atomic};
use crate::presentation::{
    InitReport, OutdatedReport, OutdatedRow, SyncCheckReport, UpdateReport, UpdateRow,
};
use crate::workspace::{WorkspaceBackend, inspect_active_mounts, sync_workspace};

/// Creates a starter `pm.toml` manifest.
pub(crate) fn run_init(target: ProfileTarget, args: &InitArgs) -> Result<InitReport> {
    let paths = discover_store_paths()?;
    let (manifest_path, sibling_path) = match target {
        ProfileTarget::Global => (paths.global_manifest_path(), None),
        ProfileTarget::Project(Some(explicit)) => (explicit, None),
        ProfileTarget::Project(None) => {
            let cwd = env::current_dir()
                .map_err(|err| runtime_error(format!("failed to read working directory: {err}")))?;
            if args.config_dir {
                (
                    cwd.join(".config").join("pm.toml"),
                    Some(cwd.join("pm.toml")),
                )
            } else {
                (
                    cwd.join("pm.toml"),
                    Some(cwd.join(".config").join("pm.toml")),
                )
            }
        }
    };

    if !args.force {
        if manifest_path.exists() {
            return Err(usage_error(format!(
                "manifest already exists at {}; pass --force to overwrite",
                manifest_path.display()
            )));
        }
        if let Some(sibling) = sibling_path
            && sibling.exists()
        {
            return Err(usage_error(format!(
                "manifest already exists at {}; remove it or pass --force",
                sibling.display()
            )));
        }
    }

    let layout = if args.local { "local" } else { "state" };
    let content = formatdoc! {r#"
        # pm package manifest.
        [settings]
        layout = "{layout}"

        [packages]
    "#};
    let _validated = Manifest::parse(&content)
        .map_err(|err| runtime_error(format!("generated starter manifest is invalid: {err}")))?;
    write_text_atomic(&manifest_path, &content)?;

    Ok(InitReport {
        manifest_path: manifest_path.display().to_string(),
        layout: layout.to_owned(),
        created: true,
    })
}

/// Checks lockfile, store trees, and symlink roots without writing disk or
/// using the network.
pub(crate) fn run_sync_check(ctx: &ProjectContext, args: &SyncArgs) -> Result<SyncCheckReport> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let placement_choice = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let placement = ctx.placement(&manifest, placement_choice);
    let root_dir = resolve_root_path(&ctx.paths, &placement)
        .map_err(|err| runtime_error(format!("failed to resolve root path: {err}")))?;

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

    Ok(SyncCheckReport {
        ok: issues.is_empty(),
        root_dir: root_dir.display().to_string(),
        issues,
    })
}

fn check_root_links(
    ctx: &ProjectContext,
    manifest: &Manifest,
    placement_choice: PlacementChoice,
    root_dir: &Path,
    issues: &mut Vec<String>,
) -> Result<()> {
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

/// Checks upstream versions or commit refs for selected packages.
pub(crate) fn run_outdated(ctx: &ProjectContext, args: &OutdatedArgs) -> Result<OutdatedReport> {
    if OfflineMode::from_env() == OfflineMode::Offline {
        return Err(runtime_error("pm outdated requires network access"));
    }
    let manifest = load_manifest(&ctx.manifest_path)?;
    let selected = select_packages(&manifest, &args.packages)?;
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    let backend = LiveBackend::new(ctx);
    let results = check_upstream_versions(ctx, &manifest, lockfile.as_ref(), &selected, &backend)?;

    let mut outdated_count: usize = 0;
    let packages = results
        .into_iter()
        .map(|item| {
            let status = if item.is_pinned {
                "pinned"
            } else if item.is_outdated {
                outdated_count = outdated_count.saturating_add(1);
                "outdated"
            } else {
                "up-to-date"
            };
            OutdatedRow {
                package: item.key,
                current: item.current,
                latest: item.latest,
                status: status.to_owned(),
            }
        })
        .collect();

    Ok(OutdatedReport {
        outdated_count,
        check: args.check,
        packages,
    })
}

/// Updates selected packages to newer upstream versions or commits.
pub(crate) fn run_update(ctx: &ProjectContext, args: &UpdateArgs) -> Result<UpdateReport> {
    let offline = OfflineMode::from_env();
    if offline == OfflineMode::Offline {
        return Err(runtime_error("pm update requires network access"));
    }
    let manifest = load_manifest(&ctx.manifest_path)?;
    let selected = select_packages(&manifest, &args.packages)?;
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    let backend = LiveBackend::new(ctx);
    let results = check_upstream_versions(ctx, &manifest, lockfile.as_ref(), &selected, &backend)?;

    let mut version_updates: BTreeMap<String, String> = BTreeMap::new();
    let mut git_ref_changed = false;
    let mut rows = Vec::with_capacity(results.len());

    for item in results {
        let status = if item.is_pinned {
            "pinned"
        } else if item.is_outdated {
            match item.source_scheme {
                SourceScheme::Packslip => {
                    version_updates.insert(item.key.clone(), item.latest.clone());
                }
                SourceScheme::Git => {
                    git_ref_changed = true;
                }
                SourceScheme::Oci => {}
            }
            if args.dry_run.dry_run { "would-update" } else { "updated" }
        } else {
            "up-to-date"
        };
        rows.push(UpdateRow {
            package: item.key,
            from: item.current,
            to: item.latest,
            status: status.to_owned(),
        });
    }

    let updated_count = rows
        .iter()
        .filter(|row| row.status == "updated" || row.status == "would-update")
        .count();

    if args.dry_run.dry_run || (version_updates.is_empty() && !git_ref_changed) {
        return Ok(UpdateReport {
            dry_run: args.dry_run.dry_run,
            updated_count,
            packages: rows,
        });
    }

    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };

    if version_updates.is_empty() {
        let sync_manifest = pin_unselected_packages(&manifest, lockfile.as_ref(), &selected);
        let outcome = sync_workspace(
            ctx,
            &sync_manifest,
            LockMode::Unlocked,
            offline,
            placement,
            &backend,
        )?;
        let _ = sync_report(&outcome);
    } else {
        let staged = stage_update_versions(&ctx.manifest_path, &version_updates)?;
        let sync_staged = StagedManifest {
            manifest: pin_unselected_packages(&staged.manifest, lockfile.as_ref(), &selected),
            rendered: staged.rendered,
        };
        let _ = commit_manifest_change(ctx, &sync_staged, placement)?;
    }

    Ok(UpdateReport {
        dry_run: false,
        updated_count,
        packages: rows,
    })
}

#[derive(Debug, Clone, Copy)]
enum SourceScheme {
    Packslip,
    Git,
    Oci,
}

struct UpstreamCheck {
    key: String,
    source_scheme: SourceScheme,
    current: String,
    latest: String,
    is_pinned: bool,
    is_outdated: bool,
}

fn pin_unselected_packages(
    manifest: &Manifest,
    lockfile: Option<&Lockfile>,
    selected: &[String],
) -> Manifest {
    let Some(lock) = lockfile else {
        return manifest.clone();
    };
    let mut pinned = manifest.clone();
    for (key, spec) in &mut pinned.packages {
        if selected.iter().any(|item| item == key) {
            continue;
        }
        let Some(locked) = lock.packages.get(key) else {
            continue;
        };
        if spec.source.starts_with("git:") {
            spec.rev = Some(locked.version.clone());
        } else if spec.source.starts_with("oci:") {
            spec.source.clone_from(&locked.source);
        } else if spec.version.is_none() {
            spec.version = Some(locked.version.clone());
        }
    }
    pinned
}

fn select_packages(manifest: &Manifest, requested: &[String]) -> Result<Vec<String>> {
    if requested.is_empty() {
        return Ok(manifest.packages.keys().cloned().collect());
    }
    for name in requested {
        if !manifest.packages.contains_key(name) {
            return Err(usage_error(format!(
                "package '{name}' not found in pm.toml"
            )));
        }
    }
    Ok(requested.to_vec())
}

fn check_upstream_versions(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lockfile: Option<&pm_core::Lockfile>,
    selected: &[String],
    backend: &dyn WorkspaceBackend,
) -> Result<Vec<UpstreamCheck>> {
    let projections = manifest
        .projection_registry()
        .map_err(|err| usage_error(err.to_string()))?;
    let mirror = MirrorConfig::from_settings_and_env(
        &manifest.settings.mirrors,
        &manifest.settings.url_replacements,
    );
    let tuf_cache = ctx.tuf_cache_path();
    let options = FetchOptions {
        mirror: &mirror,
        pin_policy: PinPolicy::AllowResolve,
        log_policy: LogPolicy::RequireLog,
        trust_root: TrustRootSource::TufCached {
            cache_path: &tuf_cache,
            mode: TufMode::Online,
        },
        oci_transport: OciTransport::HttpsOnly,
        oci_credentials: OciCredentials::DockerConfig,
    };
    let transport = backend.transport()?;
    let fetch_ctx = FetchContext {
        transport,
        store: backend.store(),
        options: &options,
    };

    let mut out = Vec::with_capacity(selected.len());
    for key in selected {
        let spec = manifest
            .packages
            .get(key)
            .ok_or_else(|| usage_error(format!("package '{key}' not found in pm.toml")))?;
        let source = spec
            .parsed_source(key)
            .map_err(|err| usage_error(err.to_string()))?;
        let projection = projections.get(&spec.projection).cloned().ok_or_else(|| {
            usage_error(format!(
                "package '{key}' references unknown projection '{}'",
                spec.projection
            ))
        })?;
        let source_scheme = match &source {
            PackageSource::Packslip { project: _ } => SourceScheme::Packslip,
            PackageSource::Git { url: _ } => SourceScheme::Git,
            PackageSource::Oci {
                reference: _,
                digest: _,
            } => SourceScheme::Oci,
        };
        let resolved = ResolvedPackage {
            key: key.clone(),
            raw_source: source.as_canonical_string(),
            source,
            version: spec.version.clone(),
            rev: spec.rev.clone(),
            projection,
            mount: spec.effective_mount(key).to_owned(),
            resource: spec.resource.clone(),
            subpath: spec.subpath.clone(),
            strip_prefix: spec.strip_prefix,
            fingerprint: spec.fingerprint.clone(),
            pubkey: spec.pubkey.clone(),
            dependencies: Vec::new(),
            requested_by: Vec::new(),
        };
        let prev_lock = lockfile.and_then(|lock| lock.packages.get(key));
        let current = prev_lock
            .map(|entry| entry.version.clone())
            .or_else(|| spec.version.clone())
            .or_else(|| spec.rev.clone())
            .unwrap_or_else(|| "-".to_owned());

        let result = backend
            .fetcher()
            .latest(&resolved, prev_lock, &fetch_ctx)
            .map_err(|err| runtime_error(format!("failed to check latest for '{key}': {err}")))?;
        let (latest, is_pinned, is_outdated) = match result {
            LatestVersion::Pinned => (current.clone(), true, false),
            LatestVersion::Resolved(latest_ver) => {
                let outdated = match source_scheme {
                    SourceScheme::Packslip => is_newer_semver(&latest_ver, &current),
                    SourceScheme::Git => latest_ver != current,
                    SourceScheme::Oci => false,
                };
                (latest_ver, false, outdated)
            }
        };
        out.push(UpstreamCheck {
            key: key.clone(),
            source_scheme,
            current,
            latest,
            is_pinned,
            is_outdated,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
