//! CLI project context, mode enums, file loaders, and exit-code error helpers.

use std::num::NonZeroU8;
use std::path::{Path, PathBuf};
use std::{env, fs};

use anyhow::Result;
use ctl_core::app::CommandError;
use ctl_core::input::{ConfigSearch, Input, LocatedConfig};
use pm_core::{LayoutMode, Lockfile, Manifest};
use pm_store::{RootPlacement, StorePaths};

const USAGE_EXIT_CODE: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);

/// Builds a usage or manifest error with exit code `2`.
#[must_use]
pub(crate) fn usage_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(
        CommandError::new(message)
            .code("usage")
            .exit_code(USAGE_EXIT_CODE),
    )
}

/// Builds a runtime or verification error with exit code `1`.
#[must_use]
pub(crate) fn runtime_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(CommandError::new(message).code("runtime"))
}

/// Whether network access is permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfflineMode {
    /// Network calls are permitted.
    Online,
    /// Network calls are disabled; read only the local store.
    Offline,
}

impl OfflineMode {
    /// Reads `PM_OFFLINE` from the process environment.
    #[must_use]
    pub(crate) fn from_env() -> Self {
        if is_offline_env() { Self::Offline } else { Self::Online }
    }
}

/// Whether `pm sync` requires an exact, pre-existing lockfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockMode {
    /// Verify `pm.lock` matches `pm.toml` and do not edit `pm.lock`.
    Locked,
    /// Resolve and update `pm.lock` when online.
    Unlocked,
}

/// How the symlink root placement is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlacementChoice {
    /// Follow `manifest.settings.layout` (`state` default or `local`).
    FromManifest,
    /// Force `<project-root>/.pm/`.
    ForceLocal,
}

/// Whether manifest discovery fails closed or defaults to `./pm.toml` when
/// absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManifestLookup {
    /// Fail when no `.config/pm.toml` or `pm.toml` exists inside the repository
    /// boundary.
    RequireExisting,
    /// Allow falling back to `<cwd>/pm.toml` (for commands that create a
    /// manifest).
    DefaultInCwd,
}

/// Selects between a project manifest and the global profile.
#[derive(Debug, Clone)]
pub(crate) enum ProfileTarget {
    /// Project manifest at an explicit path or discovered upward via
    /// `ctl-core`.
    Project(Option<PathBuf>),
    /// Global profile under `$XDG_CONFIG_HOME/pm/`.
    Global,
}

/// Resolved filesystem locations for the active manifest, lockfile, and store.
#[derive(Debug, Clone)]
pub(crate) struct ProjectContext {
    pub(crate) manifest_path: PathBuf,
    pub(crate) lock_path: PathBuf,
    pub(crate) project_root: PathBuf,
    pub(crate) paths: StorePaths,
}

/// Resolves store paths for commands that operate directly on the shared store.
pub(crate) fn discover_store_paths() -> Result<StorePaths> {
    StorePaths::from_env()
        .map_err(|err| runtime_error(format!("failed to resolve pm store paths: {err}")))
}

impl ProjectContext {
    /// Resolves store paths and manifest/lockfile paths from CLI flags and env.
    pub(crate) fn discover(target: ProfileTarget, lookup: ManifestLookup) -> Result<Self> {
        let paths = discover_store_paths()?;

        match target {
            ProfileTarget::Global => {
                let manifest_path = paths.global_manifest_path();
                let lock_path = paths.global_lock_path();
                let project_root = paths.config.clone();
                Ok(Self {
                    manifest_path,
                    lock_path,
                    project_root,
                    paths,
                })
            }
            ProfileTarget::Project(manifest_override) => {
                let cwd = env::current_dir().map_err(|err| {
                    runtime_error(format!("failed to read working directory: {err}"))
                })?;
                let (manifest_path, project_root) = match (manifest_override.as_deref(), lookup) {
                    (Some(_), _) | (None, ManifestLookup::RequireExisting) => {
                        Input::resolve_config(
                            manifest_override.as_deref(),
                            &cwd,
                            "pm",
                            ConfigSearch::project(),
                        )
                        .map_err(|err| usage_error(err.to_string()))?
                        .into_parts()
                    }
                    (None, ManifestLookup::DefaultInCwd) => {
                        Input::locate_config(&cwd, "pm", ConfigSearch::project())
                            .map_err(|err| usage_error(err.to_string()))?
                            .map_or_else(|| (cwd.join("pm.toml"), cwd), LocatedConfig::into_parts)
                    }
                };
                let lock_dir = manifest_path
                    .parent()
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let lock_path = lock_dir.join("pm.lock");
                Ok(Self {
                    manifest_path,
                    lock_path,
                    project_root,
                    paths,
                })
            }
        }
    }

    /// Computes [`RootPlacement`] from `manifest.settings.layout` and flags.
    #[must_use]
    pub(crate) fn placement(&self, manifest: &Manifest, choice: PlacementChoice) -> RootPlacement {
        match (choice, manifest.settings.layout) {
            (PlacementChoice::ForceLocal, _)
            | (PlacementChoice::FromManifest, LayoutMode::Local) => RootPlacement::Local {
                project_root: self.project_root.clone(),
            },
            (PlacementChoice::FromManifest, LayoutMode::State) => RootPlacement::State {
                manifest_path: self.manifest_path.clone(),
            },
        }
    }

    /// Returns The Update Framework (TUF) root cache path next to the store.
    #[must_use]
    pub(crate) fn tuf_cache_path(&self) -> PathBuf {
        self.paths
            .store
            .parent()
            .unwrap_or(&self.paths.store)
            .join("tuf")
            .join("trusted-root-cache.json")
    }
}

/// Reads and validates `pm.toml`.
pub(crate) fn load_manifest(path: &Path) -> Result<Manifest> {
    let input = Input::open(path).map_err(|err| usage_error(err.to_string()))?;
    let manifest: Manifest = input.parse().map_err(|err| usage_error(err.to_string()))?;
    manifest
        .validate()
        .map_err(|err| usage_error(format!("invalid manifest {}: {err}", path.display())))?;
    Ok(manifest)
}

/// Reads and validates `pm.lock`, returning `None` if the file does not exist.
pub(crate) fn load_optional_lockfile(path: &Path) -> Result<Option<Lockfile>> {
    if !path.exists() {
        return Ok(None);
    }
    load_lockfile(path).map(Some)
}

/// Reads and validates an existing `pm.lock`.
pub(crate) fn load_lockfile(path: &Path) -> Result<Lockfile> {
    let raw = fs::read_to_string(path)
        .map_err(|err| runtime_error(format!("failed to read {}: {err}", path.display())))?;
    Lockfile::parse(&raw)
        .map_err(|err| runtime_error(format!("invalid lockfile {}: {err}", path.display())))
}

fn is_offline_env() -> bool {
    env::var("PM_OFFLINE").is_ok_and(|raw| {
        let trimmed = raw.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
    })
}
