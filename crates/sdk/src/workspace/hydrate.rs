//! Tree fetch, mount build, and nested manifest helpers.

use std::fs;
use std::path::Path;

use pm_core::{
    CoreError, LockedPackage, Lockfile, Manifest, PackageSource, Projection, ProjectionRegistry,
    ResolvedPackage,
};
#[cfg(feature = "tuf-root")]
use pm_fetch::TufMode;
use pm_fetch::{FetchContext, FetchOptions, MirrorConfig, PinPolicy};
#[cfg(feature = "packslip")]
use pm_fetch::{LogPolicy, TrustRootSource};
#[cfg(feature = "oci")]
use pm_fetch::{OciCredentials, OciTransport};
use pm_store::{CommitOutcome, ProjectionMount, StorePaths};

use crate::context::{OfflineMode, ProjectContext, load_lockfile};
use crate::error::SdkError;
use crate::workspace::WorkspaceBackend;

pub(super) fn sync_from_existing_lock(
    ctx: &ProjectContext,
    manifest: &Manifest,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<(Lockfile, ProjectionRegistry, usize), SdkError> {
    let lockfile = load_lockfile(&ctx.lock_path)?;
    if let Err(drifts) = lockfile.verify_matches_manifest(manifest) {
        let details = drifts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(SdkError::runtime(format!(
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
            return Err(SdkError::runtime(format!(
                "offline sync cannot fetch missing store trees for packages: {list}"
            )));
        }
        fetched_count =
            hydrate_missing_locked_trees(ctx, manifest, &lockfile, &missing_keys, backend)?;
    }

    let projections = collect_projections_from_store(&ctx.paths, manifest, &lockfile)?;
    Ok((lockfile, projections, fetched_count))
}

pub(crate) fn build_fetch_options<'a>(
    mirror: &'a MirrorConfig,
    pin_policy: PinPolicy,
    tuf_cache: &'a Path,
) -> FetchOptions<'a> {
    let _ = tuf_cache;
    FetchOptions {
        mirror,
        pin_policy,
        #[cfg(feature = "packslip")]
        log_policy: LogPolicy::RequireLog,
        #[cfg(feature = "tuf-root")]
        trust_root: TrustRootSource::TufCached {
            cache_path: tuf_cache,
            mode: TufMode::Online,
        },
        #[cfg(all(feature = "packslip", not(feature = "tuf-root")))]
        trust_root: TrustRootSource::Embedded,
        #[cfg(feature = "oci")]
        oci_transport: OciTransport::HttpsOnly,
        #[cfg(feature = "oci")]
        oci_credentials: OciCredentials::DockerConfig,
    }
}

fn hydrate_missing_locked_trees(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lockfile: &Lockfile,
    missing_keys: &[String],
    backend: &dyn WorkspaceBackend,
) -> Result<usize, SdkError> {
    let transport = backend.transport()?;
    let store = backend.store();
    let fetcher = backend.fetcher();
    let mirror = MirrorConfig::from_settings_and_env(
        &manifest.settings.mirrors,
        &manifest.settings.url_replacements,
    );
    let tuf_cache = ctx.tuf_cache_path();
    let options = build_fetch_options(&mirror, PinPolicy::Locked, &tuf_cache);
    let fetch_ctx = FetchContext {
        transport,
        store,
        options: &options,
    };
    let projections = manifest
        .projection_registry()
        .map_err(|err| SdkError::usage(err.to_string()))?;

    let mut count: usize = 0;
    for key in missing_keys {
        let locked = lockfile
            .packages
            .get(key)
            .ok_or_else(|| SdkError::runtime(format!("package '{key}' missing from pm.lock")))?;
        let pkg = resolved_package_from_lock(key, locked, manifest, &projections)?;
        let outcome = fetcher
            .fetch(&pkg, Some(locked), &fetch_ctx)
            .map_err(|err| SdkError::runtime(format!("failed to fetch '{key}': {err}")))?;
        if outcome.stored.tree_blake3 != locked.tree_blake3 {
            return Err(SdkError::runtime(format!(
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

pub(super) fn resolved_package_from_lock(
    key: &str,
    locked: &LockedPackage,
    manifest: &Manifest,
    projections: &ProjectionRegistry,
) -> Result<ResolvedPackage, SdkError> {
    let source = PackageSource::parse(key, &locked.source)
        .map_err(|err| SdkError::runtime(err.to_string()))?;
    let projection = projections
        .get(&locked.projection)
        .cloned()
        .ok_or_else(|| {
            SdkError::usage(format!(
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

pub(super) fn collect_projections_from_store(
    paths: &StorePaths,
    manifest: &Manifest,
    lockfile: &Lockfile,
) -> Result<ProjectionRegistry, SdkError> {
    let mut registry = manifest
        .projection_registry()
        .map_err(|err| SdkError::usage(err.to_string()))?;

    for entry in lockfile.packages.values() {
        let tree_root = paths.tree_path(&entry.tree_blake3);
        if let Ok(Some(nested)) = read_nested_manifest(&tree_root, entry) {
            let nested_reg = nested
                .projection_registry()
                .map_err(|err| SdkError::usage(err.to_string()))?;
            for (_, proj) in nested_reg.iter() {
                registry
                    .merge_checked(proj)
                    .map_err(|err| SdkError::usage(err.to_string()))?;
            }
        }
    }
    Ok(registry)
}

pub(super) fn build_projection_mounts(
    lockfile: &Lockfile,
    projections: &ProjectionRegistry,
) -> Result<Vec<ProjectionMount>, SdkError> {
    let mut mounts = Vec::with_capacity(lockfile.packages.len());
    for (key, entry) in &lockfile.packages {
        let projection: &Projection = projections.get(&entry.projection).ok_or_else(|| {
            SdkError::usage(format!(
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

pub(super) fn read_nested_manifest(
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
