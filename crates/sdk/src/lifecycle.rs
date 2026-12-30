//! Manifest initialization, sync check, atomic edits, outdated, and update.

mod check;
#[cfg(test)]
mod tests;
mod upstream;

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use bok::{Builder, EnumStr, With};
use indoc::formatdoc;
use pm_core::{LayoutMode, Lockfile, Manifest};
use serde::Serialize;

pub use self::check::check_workspace;
use self::upstream::{SourceScheme, check_upstream_versions, select_packages};
use crate::{
    context::{
        LockMode, OfflineMode, PlacementChoice, ProfileTarget, ProjectContext,
        discover_store_paths, load_manifest, load_optional_lockfile,
    },
    edit::{
        AddPackageSpec, StagedManifest, resolve_package_key, stage_add_package,
        stage_remove_package, stage_update_versions, write_text_atomic,
    },
    error::SdkError,
    workspace::{LockRefreshPolicy, SyncOutcome, WorkspaceBackend, sync_workspace_with_policy},
};

/// Whether an existing manifest may be overwritten by [`init_manifest`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
pub enum OverwriteMode {
    /// Fail when a manifest already exists.
    #[default]
    RefuseExisting,
    /// Overwrite an existing manifest.
    Force,
}

/// Whether an update previews changes or applies them to disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
pub enum DryRunMode {
    /// Apply changes to `pm.toml`, `pm.lock`, and symlink roots.
    #[default]
    Apply,
    /// Report planned updates without modifying disk.
    DryRun,
}

/// Options for [`init_manifest`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Builder, With)]
pub struct InitOptions {
    /// Write `.config/pm.toml` instead of `pm.toml` when using the default
    /// project target.
    pub config_dir: bool,
    /// Initial layout mode written into `[settings]`.
    #[bok(default)]
    pub layout: LayoutMode,
    /// Whether to overwrite an existing manifest.
    #[bok(default)]
    pub overwrite: OverwriteMode,
}

/// Result of [`init_manifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOutcome {
    /// Path where the starter manifest was written.
    pub manifest_path: PathBuf,
    /// Initial layout mode written into the manifest.
    pub layout: LayoutMode,
}

/// Result of [`check_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCheckOutcome {
    /// Active symlink root checked.
    pub root_dir: PathBuf,
    /// Drift, missing tree, or symlink issues found.
    pub issues: Vec<String>,
}

impl SyncCheckOutcome {
    /// Returns `true` when zero issues were found.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Upstream freshness status for one package in [`OutdatedOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(rename_all = "kebab-case", serialize)]
pub enum PackageStatus {
    /// Package is pinned to an immutable digest or commit.
    Pinned,
    /// Newer upstream version or commit is available.
    Outdated,
    /// Package matches upstream.
    UpToDate,
}

/// One row of [`OutdatedOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, Builder, Serialize)]
pub struct OutdatedEntry {
    /// Package key.
    pub package: String,
    /// Current locked or declared version/revision.
    pub current: String,
    /// Latest upstream version/revision.
    pub latest: String,
    /// Freshness status.
    pub status: PackageStatus,
}

/// Result of [`outdated_packages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutdatedOutcome {
    /// Number of outdated packages.
    pub outdated_count: usize,
    /// Per-package upstream check rows.
    pub packages: Vec<OutdatedEntry>,
}

/// Outcome status for one package in [`UpdateOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(rename_all = "kebab-case", serialize)]
pub enum UpdateStatus {
    /// Package is pinned and skipped.
    Pinned,
    /// Package would be updated (dry run).
    WouldUpdate,
    /// Package was updated.
    Updated,
    /// Package already matched upstream.
    UpToDate,
}

/// One row of [`UpdateOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, Builder, Serialize)]
pub struct UpdateEntry {
    /// Package key.
    pub package: String,
    /// Previous version/revision.
    pub from: String,
    /// Target version/revision.
    pub to: String,
    /// Update action status.
    pub status: UpdateStatus,
}

/// Result of [`update_packages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateOutcome {
    /// Whether the update ran in dry-run mode.
    pub dry_run: bool,
    /// Count of updated (or would-update) packages.
    pub updated_count: usize,
    /// Per-package update entries.
    pub packages: Vec<UpdateEntry>,
}

/// Creates a starter `pm.toml` manifest.
///
/// # Errors
///
/// Returns [`SdkError::Usage`] if a manifest already exists and overwrite is
/// refused, or [`SdkError::Runtime`] if paths cannot be resolved or written.
pub fn init_manifest(target: ProfileTarget, options: InitOptions) -> Result<InitOutcome, SdkError> {
    let paths = discover_store_paths()?;
    let (manifest_path, sibling_path) = match target {
        ProfileTarget::Global => (paths.global_manifest_path(), None),
        ProfileTarget::Project(Some(explicit)) => (explicit, None),
        ProfileTarget::Project(None) => {
            let cwd = env::current_dir().map_err(|err| {
                SdkError::runtime(format!("failed to read working directory: {err}"))
            })?;
            if options.config_dir {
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

    if options.overwrite == OverwriteMode::RefuseExisting {
        if manifest_path.exists() {
            return Err(SdkError::usage(format!(
                "manifest already exists at {}; pass --force to overwrite",
                manifest_path.display()
            )));
        }
        if let Some(sibling) = sibling_path
            && sibling.exists()
        {
            return Err(SdkError::usage(format!(
                "manifest already exists at {}; remove it or pass --force",
                sibling.display()
            )));
        }
    }

    let layout_str = options.layout.as_str();
    let content = formatdoc! {r#"
        # pm package manifest.
        [settings]
        layout = "{layout_str}"

        [packages]
    "#};
    let _validated = Manifest::parse(&content).map_err(|err| {
        SdkError::runtime(format!("generated starter manifest is invalid: {err}"))
    })?;
    write_text_atomic(&manifest_path, &content)?;

    Ok(InitOutcome {
        manifest_path,
        layout: options.layout,
    })
}

/// Stages adding a package, syncs the workspace, and atomically commits
/// `pm.toml` (rolling back `pm.lock` on failure).
///
/// # Errors
///
/// Returns [`SdkError`] if staging, syncing, or writing the manifest fails.
pub fn add_package(
    ctx: &ProjectContext,
    spec: &AddPackageSpec,
    placement: PlacementChoice,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome, SdkError> {
    let key = resolve_package_key(spec);
    let staged = stage_add_package(&ctx.manifest_path, &key, spec)?;
    commit_manifest_change(ctx, &staged, placement, offline, backend)
}

/// Stages removing a package, re-syncs the workspace, and atomically commits
/// `pm.toml` (rolling back `pm.lock` on failure).
///
/// # Errors
///
/// Returns [`SdkError`] if staging, syncing, or writing the manifest fails.
pub fn remove_package(
    ctx: &ProjectContext,
    name: &str,
    placement: PlacementChoice,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome, SdkError> {
    let staged = stage_remove_package(&ctx.manifest_path, name)?;
    commit_manifest_change(ctx, &staged, placement, offline, backend)
}

/// Syncs `staged.manifest` and writes `staged.rendered` atomically, restoring
/// the prior lockfile if syncing or writing fails.
///
/// # Errors
///
/// Returns [`SdkError`] if syncing or writing `pm.toml` fails.
pub fn commit_manifest_change(
    ctx: &ProjectContext,
    staged: &StagedManifest,
    placement: PlacementChoice,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome, SdkError> {
    commit_manifest_change_with_policy(
        ctx,
        staged,
        placement,
        offline,
        LockRefreshPolicy::RefreshAll,
        backend,
    )
}

fn commit_manifest_change_with_policy(
    ctx: &ProjectContext,
    staged: &StagedManifest,
    placement: PlacementChoice,
    offline: OfflineMode,
    refresh_policy: LockRefreshPolicy<'_>,
    backend: &dyn WorkspaceBackend,
) -> Result<SyncOutcome, SdkError> {
    let prior_lock = read_prior_lock(&ctx.lock_path);
    let outcome = match sync_workspace_with_policy(
        ctx,
        &staged.manifest,
        LockMode::Unlocked,
        offline,
        placement,
        refresh_policy,
        backend,
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            restore_lockfile(&ctx.lock_path, &prior_lock);
            return Err(err);
        }
    };
    if let Err(err) = write_text_atomic(&ctx.manifest_path, &staged.rendered) {
        restore_lockfile(&ctx.lock_path, &prior_lock);
        return Err(err);
    }
    Ok(outcome)
}

/// Checks upstream versions or commit refs for selected packages.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] when offline or upstream queries fail, or
/// [`SdkError::Usage`] if any selected package is unknown.
pub fn outdated_packages(
    ctx: &ProjectContext,
    requested: &[String],
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<OutdatedOutcome, SdkError> {
    if offline == OfflineMode::Offline {
        return Err(SdkError::runtime("pm outdated requires network access"));
    }
    let manifest = load_manifest(&ctx.manifest_path)?;
    let selected = select_packages(&manifest, requested)?;
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    let results = check_upstream_versions(ctx, &manifest, lockfile.as_ref(), &selected, backend)?;

    let mut outdated_count: usize = 0;
    let packages = results
        .into_iter()
        .map(|item| {
            let status = if item.is_pinned {
                PackageStatus::Pinned
            } else if item.is_outdated {
                outdated_count = outdated_count.saturating_add(1);
                PackageStatus::Outdated
            } else {
                PackageStatus::UpToDate
            };
            OutdatedEntry::builder()
                .package(item.key)
                .current(item.current)
                .latest(item.latest)
                .status(status)
                .build()
        })
        .collect();

    Ok(OutdatedOutcome {
        outdated_count,
        packages,
    })
}

/// Updates selected packages to newer upstream versions or commits.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] when offline or upstream fetches fail, or
/// [`SdkError::Usage`] if any selected package is unknown.
pub fn update_packages(
    ctx: &ProjectContext,
    requested: &[String],
    dry_run: DryRunMode,
    placement: PlacementChoice,
    offline: OfflineMode,
    backend: &dyn WorkspaceBackend,
) -> Result<UpdateOutcome, SdkError> {
    if offline == OfflineMode::Offline {
        return Err(SdkError::runtime("pm update requires network access"));
    }
    let manifest = load_manifest(&ctx.manifest_path)?;
    let selected = select_packages(&manifest, requested)?;
    let lockfile = load_optional_lockfile(&ctx.lock_path)?;
    let results = check_upstream_versions(ctx, &manifest, lockfile.as_ref(), &selected, backend)?;

    let mut version_updates: BTreeMap<String, String> = BTreeMap::new();
    let mut refresh: BTreeSet<String> = BTreeSet::new();
    let mut floating_changed = false;
    let mut rows = Vec::with_capacity(results.len());

    for item in results {
        let status = if item.is_pinned {
            UpdateStatus::Pinned
        } else if item.is_outdated {
            refresh.insert(item.key.clone());
            match item.source_scheme {
                SourceScheme::Packslip if item.is_floating => {
                    floating_changed = true;
                }
                SourceScheme::Packslip => {
                    version_updates.insert(item.key.clone(), item.latest.clone());
                }
                SourceScheme::Git => {
                    floating_changed = true;
                }
                SourceScheme::Oci => {}
            }
            if dry_run == DryRunMode::DryRun {
                UpdateStatus::WouldUpdate
            } else {
                UpdateStatus::Updated
            }
        } else {
            UpdateStatus::UpToDate
        };
        rows.push(
            UpdateEntry::builder()
                .package(item.key)
                .from(item.current)
                .to(item.latest)
                .status(status)
                .build(),
        );
    }

    let updated_count = rows
        .iter()
        .filter(|row| {
            matches!(
                row.status,
                UpdateStatus::Updated | UpdateStatus::WouldUpdate
            )
        })
        .count();

    if dry_run == DryRunMode::DryRun || (version_updates.is_empty() && !floating_changed) {
        return Ok(UpdateOutcome {
            dry_run: dry_run == DryRunMode::DryRun,
            updated_count,
            packages: rows,
        });
    }

    let preserve = preserved_keys(&manifest, lockfile.as_ref(), requested, &refresh);
    let refresh_policy = LockRefreshPolicy::Preserve(&preserve);
    if version_updates.is_empty() {
        let _ = sync_workspace_with_policy(
            ctx,
            &manifest,
            LockMode::Unlocked,
            offline,
            placement,
            refresh_policy,
            backend,
        )?;
    } else {
        let staged = stage_update_versions(&ctx.manifest_path, &version_updates)?;
        let _ = commit_manifest_change_with_policy(
            ctx,
            &staged,
            placement,
            offline,
            refresh_policy,
            backend,
        )?;
    }

    Ok(UpdateOutcome {
        dry_run: false,
        updated_count,
        packages: rows,
    })
}

fn lock_dependency_closure(lockfile: &Lockfile, seeds: &BTreeSet<String>) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<String> = seeds.iter().cloned().collect();
    while let Some(key) = stack.pop() {
        if !visited.insert(key.clone()) {
            continue;
        }
        if let Some(entry) = lockfile.packages.get(&key) {
            stack.extend(entry.dependencies.iter().cloned());
        }
    }
    visited
}

pub(super) fn preserved_keys(
    manifest: &Manifest,
    lockfile: Option<&Lockfile>,
    requested: &[String],
    refresh: &BTreeSet<String>,
) -> BTreeSet<String> {
    let preserved_roots: BTreeSet<String> = manifest
        .packages
        .keys()
        .filter(|key| !refresh.contains(*key))
        .cloned()
        .collect();
    if requested.is_empty() {
        return preserved_roots;
    }
    let Some(lock) = lockfile else {
        return preserved_roots;
    };
    let refreshed_closure = lock_dependency_closure(lock, refresh);
    let mut preserve = lock_dependency_closure(lock, &preserved_roots);
    preserve.retain(|key| !refreshed_closure.contains(key));
    preserve.extend(preserved_roots);
    preserve
}

enum PriorLock {
    Present(String),
    Absent,
    Unreadable,
}

fn read_prior_lock(lock_path: &Path) -> PriorLock {
    match fs::read_to_string(lock_path) {
        Ok(text) => PriorLock::Present(text),
        Err(err) if err.kind() == ErrorKind::NotFound => PriorLock::Absent,
        Err(_) => PriorLock::Unreadable,
    }
}

fn restore_lockfile(lock_path: &Path, prior: &PriorLock) {
    match prior {
        PriorLock::Present(text) => {
            let _ = write_text_atomic(lock_path, text);
        }
        PriorLock::Absent => {
            let _ = fs::remove_file(lock_path);
        }
        PriorLock::Unreadable => {}
    }
}
