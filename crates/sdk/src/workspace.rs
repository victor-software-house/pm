//! Workspace lock, sync, inspection, listing, path lookup, and verification.

pub(crate) mod hydrate;
#[cfg(test)]
mod tests;

#[cfg(feature = "http")]
use std::cell::OnceCell;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use bok::{Builder, EnumStr};
use pm_core::{
    CoreError, LockedPackage, Lockfile, Manifest, PackageSource, ProjectionRegistry,
    ResolvedPackage, is_floating_packslip_version, is_valid_git_commit_sha, resolve_graph,
};
use pm_fetch::{FetchContext, HttpTransport, MirrorConfig, PinPolicy, SourceFetcher};
#[cfg(feature = "http")]
use pm_fetch::{FetchEngine, ReqwestTransport};
#[cfg(feature = "http")]
use pm_store::FsStore;
use pm_store::{
    CommitOutcome, MaterializedRoot, ProjectionMount, TreeStore, materialize_root,
    resolve_root_path, verify_tree,
};
use serde::Serialize;

use self::hydrate::{
    build_fetch_options, build_projection_mounts, collect_projections_from_store,
    read_nested_manifest, sync_from_existing_lock,
};
use crate::{
    context::{
        LockMode, OfflineMode, PlacementChoice, ProjectContext, load_lockfile, load_manifest,
        load_optional_lockfile,
    },
    edit::write_text_atomic,
    error::SdkError,
};

/// Trait hooks used by lock, sync, and upstream version checks.
pub trait WorkspaceBackend {
    /// Store backend.
    fn store(&self) -> &dyn TreeStore;
    /// Source fetch backend.
    fn fetcher(&self) -> &dyn SourceFetcher;
    /// Sync HTTP client built on first use.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Runtime`] when the HTTP client fails to initialize.
    fn transport(&self) -> Result<&dyn HttpTransport, SdkError>;
}

/// Default live [`WorkspaceBackend`] backed by [`FsStore`], [`FetchEngine`],
/// and a lazily initialized [`ReqwestTransport`].
#[cfg(feature = "http")]
#[derive(Debug)]
pub struct LiveBackend {
    store: FsStore,
    fetcher: FetchEngine,
    transport: OnceCell<ReqwestTransport>,
}

#[cfg(feature = "http")]
impl LiveBackend {
    /// Creates a live backend targeting `ctx.paths`.
    #[must_use]
    pub fn new(ctx: &ProjectContext) -> Self {
        Self {
            store: FsStore::new(ctx.paths.clone()),
            fetcher: FetchEngine,
            transport: OnceCell::new(),
        }
    }
}

#[cfg(feature = "http")]
impl WorkspaceBackend for LiveBackend {
    fn store(&self) -> &dyn TreeStore {
        &self.store
    }

    fn fetcher(&self) -> &dyn SourceFetcher {
        &self.fetcher
    }

    fn transport(&self) -> Result<&dyn HttpTransport, SdkError> {
        if let Some(client) = self.transport.get() {
            let transport: &dyn HttpTransport = client;
            return Ok(transport);
        }
        let built = ReqwestTransport::from_env()
            .map_err(|err| SdkError::runtime(format!("failed to initialize HTTP client: {err}")))?;
        let _ = self.transport.set(built);
        let client = self
            .transport
            .get()
            .ok_or_else(|| SdkError::runtime("HTTP client failed to initialize"))?;
        let transport: &dyn HttpTransport = client;
        Ok(transport)
    }
}

/// Result of locking and writing `pm.lock`.
#[derive(Debug, Clone)]
pub struct LockOutcome {
    /// Resolved and checked lockfile.
    pub lockfile: Lockfile,
    /// Effective projection registry (built-ins + manifest + nested).
    pub projections: ProjectionRegistry,
    /// Count of fetched store trees.
    pub fetched_count: usize,
}

/// Result of syncing store trees and writing link roots.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    /// Active lockfile for the synced links.
    pub lockfile: Lockfile,
    /// Materialized symlink root details.
    pub root: MaterializedRoot,
    /// Count of fetched store trees.
    pub fetched_count: usize,
}

/// Store presence status for one listed package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(rename_all = "kebab-case", serialize)]
pub enum StorePresence {
    /// Tree exists in the local store.
    Present,
    /// Locked tree is missing from the local store.
    Missing,
    /// Package is declared in `pm.toml` with no `pm.lock`.
    Unlocked,
}

/// One package row produced by [`list_packages`].
#[derive(Debug, Clone, PartialEq, Eq, Builder, Serialize)]
pub struct ListEntry {
    /// Package key.
    pub package: String,
    /// Projection name.
    pub projection: String,
    /// Normalized mount path.
    pub mount: String,
    /// Locked or declared version or revision.
    pub version: String,
    /// Store presence state.
    pub store: StorePresence,
    /// Locked `tree_blake3` hash, or empty when unlocked.
    pub tree_blake3: String,
}

/// Result of listing declared or locked packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListOutcome {
    /// `true` when rows came from `pm.lock`, `false` when read from `pm.toml`.
    pub locked: bool,
    /// Ordered package rows.
    pub packages: Vec<ListEntry>,
}

/// One verification result produced by [`verify_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyEntry {
    /// Package key.
    pub package: String,
    /// Expected `tree_blake3` hash.
    pub tree_blake3: String,
    /// Whether re-hashing matched `tree_blake3`.
    pub ok: bool,
    /// Short verification status or mismatch message.
    pub detail: String,
}

/// Result of re-hashing every locked store tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyOutcome {
    /// Count of verified packages.
    pub verified_count: usize,
    /// Count of failed or missing packages.
    pub failed_count: usize,
    /// Per-package verification entries.
    pub packages: Vec<VerifyEntry>,
}

/// Target selector for [`resolve_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathQuery<'a> {
    /// Active symlink root directory.
    Root,
    /// Directory for a named projection.
    Projection(&'a str),
    /// Mounted path for a named package or mount.
    Package(&'a str),
}

/// Controls which packages keep their prior lockfile pin during unlocked
/// resolution.
#[derive(Debug, Clone, Copy)]
pub(crate) enum LockRefreshPolicy<'a> {
    /// Re-resolve every package from the manifest.
    RefreshAll,
    /// Preserve existing lockfile pins only for packages in the set; every
    /// other package resolves fresh.
    Preserve(&'a BTreeSet<String>),
}

pub(crate) fn apply_locked_pin<'a>(
    pkg: &'a ResolvedPackage,
    locked: &LockedPackage,
) -> Cow<'a, ResolvedPackage> {
    match &pkg.source {
        PackageSource::Git { url: _ } => {
            let explicit_other_sha = pkg
                .rev
                .as_deref()
                .map(str::trim)
                .is_some_and(|rev| is_valid_git_commit_sha(rev) && rev != locked.version);
            if locked.source == pkg.raw_source && !explicit_other_sha {
                let mut pinned = pkg.clone();
                pinned.rev = Some(locked.version.clone());
                Cow::Owned(pinned)
            } else {
                Cow::Borrowed(pkg)
            }
        }
        PackageSource::Oci {
            reference,
            digest: None,
        } => match PackageSource::parse(&pkg.key, &locked.source) {
            Ok(PackageSource::Oci {
                reference: locked_ref,
                digest: Some(locked_digest),
            }) if locked_ref == *reference => {
                let source = PackageSource::Oci {
                    reference: locked_ref,
                    digest: Some(locked_digest),
                };
                let mut pinned = pkg.clone();
                pinned.raw_source = source.as_canonical_string();
                pinned.source = source;
                Cow::Owned(pinned)
            }
            Ok(_) | Err(_) => Cow::Borrowed(pkg),
        },
        PackageSource::Packslip { project: _ }
            if locked.source == pkg.raw_source
                && is_floating_packslip_version(pkg.version.as_deref()) =>
        {
            let mut pinned = pkg.clone();
            pinned.version = Some(locked.version.clone());
            Cow::Owned(pinned)
        }
        PackageSource::Oci {
            reference: _,
            digest: Some(_),
        }
        | PackageSource::Packslip { project: _ } => Cow::Borrowed(pkg),
    }
}

fn resolve_fetch_target<'a>(
    pkg: &'a ResolvedPackage,
    prev: Option<&LockedPackage>,
    refresh_policy: LockRefreshPolicy<'_>,
) -> Cow<'a, ResolvedPackage> {
    match refresh_policy {
        LockRefreshPolicy::RefreshAll => Cow::Borrowed(pkg),
        LockRefreshPolicy::Preserve(preserve) => match prev {
            Some(locked) if preserve.contains(&pkg.key) => apply_locked_pin(pkg, locked),
            Some(_) | None => Cow::Borrowed(pkg),
        },
    }
}

/// Resolves `manifest`, fetches trees, and writes `pm.lock`.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] when called offline, when fetching or writing
/// fails, or [`SdkError::Usage`] if manifest graph resolution fails.
pub fn lock_workspace(
    ctx: &ProjectContext,
    manifest: &Manifest,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<LockOutcome, SdkError> {
    lock_workspace_with_policy(
        ctx,
        manifest,
        offline,
        LockRefreshPolicy::RefreshAll,
        backend,
    )
}

pub(crate) fn lock_workspace_with_policy(
    ctx: &ProjectContext,
    manifest: &Manifest,
    offline: OfflineMode,
    refresh_policy: LockRefreshPolicy<'_>,
    backend: &dyn WorkspaceBackend,
) -> Result<LockOutcome, SdkError> {
    if offline == OfflineMode::Offline {
        return Err(SdkError::runtime(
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
    let options = build_fetch_options(&mirror, PinPolicy::AllowResolve, &tuf_cache);
    let fetch_ctx = FetchContext {
        transport,
        store,
        options: &options,
    };

    let mut locked_entries: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut fetched_count: usize = 0;
    let mut fetch_failure: Option<SdkError> = None;

    let graph_result = resolve_graph(manifest, |pkg| {
        let prev = previous_lock
            .as_ref()
            .and_then(|lock| lock.packages.get(&pkg.key));
        let fetch_pkg = resolve_fetch_target(pkg, prev, refresh_policy);
        match fetcher.fetch(fetch_pkg.as_ref(), prev, &fetch_ctx) {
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
                let reason = err.to_string();
                fetch_failure = Some(SdkError::Fetch(err));
                Err(CoreError::InvalidSource {
                    package: pkg.key.clone(),
                    source_spec: pkg.raw_source.clone(),
                    reason,
                })
            }
        }
    });

    if let Some(err) = fetch_failure {
        return Err(err);
    }
    let graph = graph_result?;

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
        .map_err(|err| SdkError::runtime(format!("generated lockfile failed validation: {err}")))?;
    let toml_text = lockfile
        .to_toml_string()
        .map_err(|err| SdkError::runtime(format!("failed to encode pm.lock: {err}")))?;
    write_text_atomic(&ctx.lock_path, &toml_text)?;

    Ok(LockOutcome {
        lockfile,
        projections: graph.projections,
        fetched_count,
    })
}

/// Fills store trees and atomically swaps the symlink root.
///
/// # Errors
///
/// Returns [`SdkError`] if lock verification, fetching, or root
/// materialization fails.
pub fn sync_workspace(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lock_mode: LockMode,
    offline: OfflineMode,
    placement_choice: PlacementChoice,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome, SdkError> {
    sync_workspace_with_policy(
        ctx,
        manifest,
        lock_mode,
        offline,
        placement_choice,
        LockRefreshPolicy::RefreshAll,
        backend,
    )
}

pub(crate) fn sync_workspace_with_policy(
    ctx: &ProjectContext,
    manifest: &Manifest,
    lock_mode: LockMode,
    offline: OfflineMode,
    placement_choice: PlacementChoice,
    refresh_policy: LockRefreshPolicy<'_>,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome, SdkError> {
    let (lockfile, projections, fetched_count) = match (lock_mode, offline) {
        (LockMode::Locked, _) | (LockMode::Unlocked, OfflineMode::Offline) => {
            sync_from_existing_lock(ctx, manifest, offline, backend)?
        }
        (LockMode::Unlocked, OfflineMode::Online) => {
            let locked =
                lock_workspace_with_policy(ctx, manifest, offline, refresh_policy, backend)?;
            (locked.lockfile, locked.projections, locked.fetched_count)
        }
    };

    let mounts = build_projection_mounts(&lockfile, &projections)?;
    let placement = ctx.placement(manifest, placement_choice);
    let root = materialize_root(&ctx.paths, &placement, &mounts)?;

    Ok(SyncOutcome {
        lockfile,
        root,
        fetched_count,
    })
}

/// Lists active mounts and the root path without writing disk.
///
/// # Errors
///
/// Returns [`SdkError`] if resolving paths, loading an existing lockfile, or
/// building the projection registry fails.
pub fn inspect_active_mounts(
    ctx: &ProjectContext,
    manifest: &Manifest,
    placement_choice: PlacementChoice,
) -> Result<(PathBuf, Vec<ProjectionMount>, ProjectionRegistry), SdkError> {
    let placement = ctx.placement(manifest, placement_choice);
    let root_dir = resolve_root_path(&ctx.paths, &placement)?;
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    if let Some(lock) = lockfile {
        let projections = collect_projections_from_store(&ctx.paths, manifest, &lock)?;
        let mounts = build_projection_mounts(&lock, &projections)?;
        return Ok((root_dir, mounts, projections));
    }

    let projections = manifest.projection_registry()?;
    let mut mounts = Vec::new();
    for (key, spec) in &manifest.packages {
        let proj = projections.get(&spec.projection).cloned().ok_or_else(|| {
            SdkError::usage(format!(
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

/// Resolves the root, projection directory, or mounted package path.
///
/// # Errors
///
/// Returns [`SdkError::Usage`] if a requested projection or package is unknown,
/// or [`SdkError::Runtime`] if reading workspace files fails.
pub fn resolve_path(
    ctx: &ProjectContext,
    placement: PlacementChoice,
    query: PathQuery<'_>,
) -> Result<PathBuf, SdkError> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let (root_dir, mounts, projections) = inspect_active_mounts(ctx, &manifest, placement)?;

    match query {
        PathQuery::Root => Ok(root_dir),
        PathQuery::Projection(proj_name) => {
            let proj = projections
                .get(proj_name)
                .ok_or_else(|| SdkError::usage(format!("unknown projection '{proj_name}'")))?;
            Ok(root_dir.join(&proj.dir))
        }
        PathQuery::Package(pkg_name) => {
            let lockfile = load_optional_lockfile(&ctx.lock_path)?;
            if let Some(entry) = lockfile
                .as_ref()
                .and_then(|lock| lock.packages.get(pkg_name))
            {
                let proj = projections.get(&entry.projection).ok_or_else(|| {
                    SdkError::usage(format!("unknown projection '{}'", entry.projection))
                })?;
                Ok(root_dir.join(&proj.dir).join(&entry.mount))
            } else if let Some(spec) = manifest.packages.get(pkg_name) {
                let proj = projections.get(&spec.projection).ok_or_else(|| {
                    SdkError::usage(format!("unknown projection '{}'", spec.projection))
                })?;
                Ok(root_dir
                    .join(&proj.dir)
                    .join(spec.effective_mount(pkg_name)))
            } else if let Some(found) = mounts.iter().find(|item| item.mount == pkg_name) {
                Ok(root_dir.join(&found.projection.dir).join(&found.mount))
            } else {
                Err(SdkError::usage(format!("package '{pkg_name}' not found")))
            }
        }
    }
}

/// Lists locked packages when `pm.lock` exists, or declared packages from
/// `pm.toml` otherwise.
///
/// # Errors
///
/// Returns [`SdkError`] if reading the lockfile or manifest fails.
pub fn list_packages(ctx: &ProjectContext) -> Result<ListOutcome, SdkError> {
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    if let Some(lock) = lockfile {
        let rows = lock
            .packages
            .iter()
            .map(|(key, entry)| {
                let present = ctx.paths.tree_path(&entry.tree_blake3).exists();
                ListEntry::builder()
                    .package(key.clone())
                    .projection(entry.projection.clone())
                    .mount(entry.mount.clone())
                    .version(entry.version.clone())
                    .store(if present { StorePresence::Present } else { StorePresence::Missing })
                    .tree_blake3(entry.tree_blake3.clone())
                    .build()
            })
            .collect();
        return Ok(ListOutcome {
            locked: true,
            packages: rows,
        });
    }

    let manifest = load_manifest(&ctx.manifest_path)?;
    let rows = manifest
        .packages
        .iter()
        .map(|(key, spec)| {
            ListEntry::builder()
                .package(key.clone())
                .projection(spec.projection.clone())
                .mount(spec.effective_mount(key).to_owned())
                .version(
                    spec.version
                        .clone()
                        .or_else(|| spec.rev.clone())
                        .unwrap_or_else(|| "-".to_owned()),
                )
                .store(StorePresence::Unlocked)
                .tree_blake3(String::new())
                .build()
        })
        .collect();
    Ok(ListOutcome {
        locked: false,
        packages: rows,
    })
}

/// Re-hashes every stored tree referenced by `pm.lock`.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] if `pm.lock` cannot be read or parsed.
pub fn verify_workspace(ctx: &ProjectContext) -> Result<VerifyOutcome, SdkError> {
    let lockfile = load_lockfile(&ctx.lock_path)?;
    let mut rows = Vec::with_capacity(lockfile.packages.len());
    let mut failed_count: usize = 0;

    for (key, entry) in &lockfile.packages {
        match verify_tree(&ctx.paths, &entry.tree_blake3) {
            Ok(_) => rows.push(VerifyEntry {
                package: key.clone(),
                tree_blake3: entry.tree_blake3.clone(),
                ok: true,
                detail: "verified".to_owned(),
            }),
            Err(err) => {
                failed_count = failed_count.saturating_add(1);
                rows.push(VerifyEntry {
                    package: key.clone(),
                    tree_blake3: entry.tree_blake3.clone(),
                    ok: false,
                    detail: err.to_string(),
                });
            }
        }
    }

    Ok(VerifyOutcome {
        verified_count: rows.len().saturating_sub(failed_count),
        failed_count,
        packages: rows,
    })
}
