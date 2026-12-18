//! Lock, sync, and mount flow over traits.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use pm_core::{
    CoreError, LockedPackage, Lockfile, Manifest, PackageSource, Projection, ProjectionRegistry,
    ResolvedPackage, resolve_graph,
};
use pm_fetch::{
    FetchContext, FetchOptions, HttpTransport, LogPolicy, MirrorConfig, OciCredentials,
    OciTransport, PinPolicy, SourceFetcher, TrustRootSource, TufMode,
};
use pm_store::{
    CommitOutcome, MaterializedRoot, ProjectionMount, StorePaths, TreeStore, materialize_root,
    resolve_root_path,
};

use crate::context::{
    LockMode, OfflineMode, PlacementChoice, ProjectContext, load_lockfile, load_optional_lockfile,
    runtime_error, usage_error,
};
use crate::manifest_edit::write_text_atomic;

/// Trait hooks used by lock and sync runs.
pub(crate) trait WorkspaceBackend {
    /// Store backend.
    fn store(&self) -> &dyn TreeStore;
    /// Source fetch backend.
    fn fetcher(&self) -> &dyn SourceFetcher;
    /// Sync HTTP client built on first use.
    fn transport(&self) -> Result<&dyn HttpTransport>;
}

/// Result of locking and writing `pm.lock`.
#[derive(Debug, Clone)]
pub(crate) struct LockOutcome {
    pub(crate) lockfile: Lockfile,
    pub(crate) projections: ProjectionRegistry,
    pub(crate) fetched_count: usize,
}

/// Result of syncing store trees and writing link roots.
#[derive(Debug, Clone)]
pub(crate) struct SyncOutcome {
    pub(crate) lockfile: Lockfile,
    pub(crate) root: MaterializedRoot,
    pub(crate) fetched_count: usize,
}

/// Resolves `manifest`, fetches trees, and writes `pm.lock`.
pub(crate) fn lock_workspace(
    ctx: &ProjectContext,
    manifest: &Manifest,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<LockOutcome> {
    if offline == OfflineMode::Offline {
        return Err(runtime_error(
            "pm lock requires network access unless using pm sync --locked --offline",
        ));
    }

    let previous_lock = load_optional_lockfile(&ctx.lock_path)?;
    let transport = backend.transport()?;
    let store = backend.store();
    let fetcher = backend.fetcher();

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
    let fetch_ctx = FetchContext {
        transport,
        store,
        options: &options,
    };

    let mut locked_entries: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut fetched_count: usize = 0;
    let mut fetch_failure: Option<anyhow::Error> = None;

    let graph_result = resolve_graph(manifest, |pkg| {
        let prev = previous_lock
            .as_ref()
            .and_then(|lock| lock.packages.get(&pkg.key));
        match fetcher.fetch(pkg, prev, &fetch_ctx) {
            Ok(outcome) => {
                match outcome.stored.outcome {
                    CommitOutcome::Created => {
                        fetched_count = fetched_count.saturating_add(1);
                    }
                    CommitOutcome::Reused => {}
                }
                let nested = read_nested_manifest(&outcome.stored.path, &outcome.locked)?;
                locked_entries.insert(pkg.key.clone(), outcome.locked);
                Ok(nested)
            }
            Err(err) => {
                fetch_failure = Some(runtime_error(err.to_string()));
                Err(CoreError::InvalidSource {
                    package: pkg.key.clone(),
                    source_spec: pkg.raw_source.clone(),
                    reason: err.to_string(),
                })
            }
        }
    });

    if let Some(err) = fetch_failure {
        return Err(err);
    }
    let graph = graph_result.map_err(|err| usage_error(err.to_string()))?;

    let mut lockfile = Lockfile::new();
    for (key, pkg) in &graph.packages {
        if let Some(mut entry) = locked_entries.remove(key) {
            entry.dependencies.clone_from(&pkg.dependencies);
            entry.dependencies.sort();
            entry.dependencies.dedup();
            lockfile.packages.insert(key.clone(), entry);
        }
    }

    lockfile
        .validate()
        .map_err(|err| runtime_error(format!("generated lockfile failed validation: {err}")))?;
    let toml_text = lockfile
        .to_toml_string()
        .map_err(|err| runtime_error(format!("failed to encode pm.lock: {err}")))?;
    write_text_atomic(&ctx.lock_path, &toml_text)?;

    Ok(LockOutcome {
        lockfile,
        projections: graph.projections,
        fetched_count,
    })
}

/// Fills store trees and swaps the link root.
pub(crate) fn sync_workspace(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lock_mode: LockMode,
    offline: OfflineMode,
    placement_choice: PlacementChoice,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome> {
    let (lockfile, projections, fetched_count) = match (lock_mode, offline) {
        (LockMode::Locked, _) | (LockMode::Unlocked, OfflineMode::Offline) => {
            sync_from_existing_lock(ctx, manifest, offline, backend)?
        }
        (LockMode::Unlocked, OfflineMode::Online) => {
            let locked = lock_workspace(ctx, manifest, offline, backend)?;
            (locked.lockfile, locked.projections, locked.fetched_count)
        }
    };

    let mounts = build_projection_mounts(&lockfile, &projections)?;
    let placement = ctx.placement(manifest, placement_choice);
    let root = materialize_root(&ctx.paths, &placement, &mounts)
        .map_err(|err| runtime_error(format!("failed to materialize symlink root: {err}")))?;

    Ok(SyncOutcome {
        lockfile,
        root,
        fetched_count,
    })
}

fn sync_from_existing_lock(
    ctx: &ProjectContext,
    manifest: &Manifest,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<(Lockfile, ProjectionRegistry, usize)> {
    let lockfile = load_lockfile(&ctx.lock_path)?;
    if let Err(drifts) = lockfile.verify_matches_manifest(manifest) {
        let details = drifts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(runtime_error(format!(
            "pm.lock does not match pm.toml: {details}"
        )));
    }

    let store = backend.store();
    let mut fetched_count: usize = 0;
    let missing_keys: Vec<String> = lockfile
        .packages
        .iter()
        .filter(|(_, entry)| !store.contains(&entry.tree_blake3))
        .map(|(key, _)| key.clone())
        .collect();

    if !missing_keys.is_empty() {
        if offline == OfflineMode::Offline {
            let list = missing_keys.join(", ");
            return Err(runtime_error(format!(
                "offline sync cannot fetch missing store trees for packages: {list}"
            )));
        }
        fetched_count =
            hydrate_missing_locked_trees(ctx, manifest, &lockfile, &missing_keys, backend)?;
    }

    let projections = collect_projections_from_store(&ctx.paths, manifest, &lockfile)?;
    Ok((lockfile, projections, fetched_count))
}

fn hydrate_missing_locked_trees(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lockfile: &Lockfile,
    missing_keys: &[String],
    backend: &dyn WorkspaceBackend,
) -> Result<usize> {
    let transport = backend.transport()?;
    let store = backend.store();
    let fetcher = backend.fetcher();
    let mirror = MirrorConfig::from_settings_and_env(
        &manifest.settings.mirrors,
        &manifest.settings.url_replacements,
    );
    let tuf_cache = ctx.tuf_cache_path();
    let options = FetchOptions {
        mirror: &mirror,
        pin_policy: PinPolicy::Locked,
        log_policy: LogPolicy::RequireLog,
        trust_root: TrustRootSource::TufCached {
            cache_path: &tuf_cache,
            mode: TufMode::Online,
        },
        oci_transport: OciTransport::HttpsOnly,
        oci_credentials: OciCredentials::DockerConfig,
    };
    let fetch_ctx = FetchContext {
        transport,
        store,
        options: &options,
    };
    let projections = manifest
        .projection_registry()
        .map_err(|err| usage_error(err.to_string()))?;

    let mut count: usize = 0;
    for key in missing_keys {
        let locked = lockfile
            .packages
            .get(key)
            .ok_or_else(|| runtime_error(format!("package '{key}' missing from pm.lock")))?;
        let pkg = resolved_package_from_lock(key, locked, manifest, &projections)?;
        let outcome = fetcher
            .fetch(&pkg, Some(locked), &fetch_ctx)
            .map_err(|err| runtime_error(format!("failed to fetch '{key}': {err}")))?;
        if outcome.stored.tree_blake3 != locked.tree_blake3 {
            return Err(runtime_error(format!(
                "package '{key}' hash mismatch: pm.lock expects {}, fetched {}",
                locked.tree_blake3, outcome.stored.tree_blake3
            )));
        }
        match outcome.stored.outcome {
            CommitOutcome::Created => {
                count = count.saturating_add(1);
            }
            CommitOutcome::Reused => {}
        }
    }
    Ok(count)
}

fn resolved_package_from_lock(
    key: &str,
    locked: &LockedPackage,
    manifest: &Manifest,
    projections: &ProjectionRegistry,
) -> Result<ResolvedPackage> {
    let source =
        PackageSource::parse(key, &locked.source).map_err(|err| runtime_error(err.to_string()))?;
    let projection = projections
        .get(&locked.projection)
        .cloned()
        .ok_or_else(|| {
            usage_error(format!(
                "package '{key}' references unknown projection '{}'",
                locked.projection
            ))
        })?;
    let spec = manifest.packages.get(key);
    let (version, rev) = match &source {
        PackageSource::Packslip { project: _ } => (Some(locked.version.clone()), None),
        PackageSource::Git { url: _ } => (None, Some(locked.version.clone())),
        PackageSource::Oci {
            reference: _,
            digest: _,
        } => (None, None),
    };
    Ok(ResolvedPackage {
        key: key.to_owned(),
        raw_source: source.as_canonical_string(),
        source,
        version,
        rev,
        projection,
        mount: locked.mount.clone(),
        resource: locked.resource.clone(),
        subpath: locked.subpath.clone(),
        strip_prefix: locked.strip_prefix,
        fingerprint: spec.and_then(|item| item.fingerprint.clone()),
        pubkey: spec.and_then(|item| item.pubkey.clone()),
        dependencies: locked.dependencies.clone(),
        requested_by: Vec::new(),
    })
}

/// Lists active mounts and the root path without writing disk.
pub(crate) fn inspect_active_mounts(
    ctx: &ProjectContext,
    manifest: &Manifest,
    placement_choice: PlacementChoice,
) -> Result<(PathBuf, Vec<ProjectionMount>, ProjectionRegistry)> {
    let placement = ctx.placement(manifest, placement_choice);
    let root_dir = resolve_root_path(&ctx.paths, &placement)
        .map_err(|err| runtime_error(format!("failed to resolve root path: {err}")))?;
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    if let Some(lock) = lockfile {
        let projections = collect_projections_from_store(&ctx.paths, manifest, &lock)?;
        let mounts = build_projection_mounts(&lock, &projections)?;
        return Ok((root_dir, mounts, projections));
    }

    let projections = manifest
        .projection_registry()
        .map_err(|err| usage_error(err.to_string()))?;
    let mut mounts = Vec::new();
    for (key, spec) in &manifest.packages {
        let proj = projections.get(&spec.projection).cloned().ok_or_else(|| {
            usage_error(format!(
                "package '{key}' references unknown projection '{}'",
                spec.projection
            ))
        })?;
        mounts.push(ProjectionMount {
            projection: proj,
            mount: spec.effective_mount(key).to_owned(),
            tree_blake3: String::new(),
            subpath: spec.subpath.clone(),
        });
    }
    Ok((root_dir, mounts, projections))
}

fn collect_projections_from_store(
    paths: &StorePaths,
    manifest: &Manifest,
    lockfile: &Lockfile,
) -> Result<ProjectionRegistry> {
    let mut registry = manifest
        .projection_registry()
        .map_err(|err| usage_error(err.to_string()))?;

    for entry in lockfile.packages.values() {
        let tree_root = paths.tree_path(&entry.tree_blake3);
        if let Ok(Some(nested)) = read_nested_manifest(&tree_root, entry) {
            let nested_reg = nested
                .projection_registry()
                .map_err(|err| usage_error(err.to_string()))?;
            for (_, proj) in nested_reg.iter() {
                registry
                    .merge_checked(proj)
                    .map_err(|err| usage_error(err.to_string()))?;
            }
        }
    }
    Ok(registry)
}

fn build_projection_mounts(
    lockfile: &Lockfile,
    projections: &ProjectionRegistry,
) -> Result<Vec<ProjectionMount>> {
    let mut mounts = Vec::with_capacity(lockfile.packages.len());
    for (key, entry) in &lockfile.packages {
        let projection: &Projection = projections.get(&entry.projection).ok_or_else(|| {
            usage_error(format!(
                "locked package '{key}' references unknown projection '{}'",
                entry.projection
            ))
        })?;
        mounts.push(ProjectionMount {
            projection: projection.clone(),
            mount: entry.mount.clone(),
            tree_blake3: entry.tree_blake3.clone(),
            subpath: entry.effective_subpath(),
        });
    }
    Ok(mounts)
}

fn read_nested_manifest(
    tree_path: &Path,
    locked: &LockedPackage,
) -> Result<Option<Manifest>, CoreError> {
    let base = locked
        .effective_subpath()
        .map_or_else(|| tree_path.to_path_buf(), |sub| tree_path.join(sub));
    let manifest_file = base.join("pm.toml");
    if !manifest_file.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&manifest_file).map_err(|err| CoreError::InvalidSource {
        package: locked.mount.clone(),
        source_spec: locked.source.clone(),
        reason: format!("failed to read nested {}: {err}", manifest_file.display()),
    })?;
    let parsed = Manifest::parse(&raw)?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests;
