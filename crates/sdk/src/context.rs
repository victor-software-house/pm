//! Project discovery, mode enums, and manifest or lockfile loaders.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use bok::{Builder, EnumStr, With};
#[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
use ctl_input::{ConfigSearch, Input, LocatedConfig};
use pm_core::{LayoutMode, Lockfile, Manifest};
use pm_store::{RootPlacement, StorePaths};

use crate::error::SdkError;

/// Whether network access is permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum OfflineMode {
    /// Network calls are permitted.
    Online,
    /// Network calls are disabled; read only the local store.
    Offline,
}

impl OfflineMode {
    /// Reads `PM_OFFLINE` from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        if is_offline_env() { Self::Offline } else { Self::Online }
    }
}

/// Whether `sync_workspace` requires an exact, pre-existing lockfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum LockMode {
    /// Verify `pm.lock` matches `pm.toml` and do not edit `pm.lock`.
    Locked,
    /// Resolve and update `pm.lock` when online.
    Unlocked,
}

/// How the symlink root placement is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum PlacementChoice {
    /// Follow `manifest.settings.layout` (`state` default or `local`).
    FromManifest,
    /// Force `<project-root>/.pm/`.
    ForceLocal,
}

/// Whether manifest discovery fails closed or defaults to `./pm.toml` when
/// absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum ManifestLookup {
    /// Fail when no `.config/pm.toml` or `pm.toml` exists inside the repository
    /// boundary.
    RequireExisting,
    /// Allow falling back to `<cwd>/pm.toml` for manifest creation flows.
    DefaultInCwd,
}

/// Selects between a project manifest and the global profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileTarget {
    /// Project manifest at an explicit path or discovered upward via
    /// `ctl-input`.
    Project(Option<PathBuf>),
    /// Global profile under `$XDG_CONFIG_HOME/pm/`.
    Global,
}

/// Resolved filesystem locations for the active manifest, lockfile, and store.
#[derive(Debug, Clone, PartialEq, Eq, Builder, With)]
pub struct ProjectContext {
    /// Active `pm.toml` path.
    pub manifest_path: PathBuf,
    /// Active `pm.lock` path beside the manifest.
    pub lock_path: PathBuf,
    /// Project root directory for local `.pm/` placement.
    pub project_root: PathBuf,
    /// Resolved global store, state, and config directories.
    pub paths: StorePaths,
}

/// Resolves store paths from Cross-Desktop Group (XDG) and `PM_*` env vars.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] when store directories cannot be determined.
pub fn discover_store_paths() -> Result<StorePaths, SdkError> {
    StorePaths::from_env()
        .map_err(|err| SdkError::runtime(format!("failed to resolve pm store paths: {err}")))
}

impl ProjectContext {
    /// Resolves store, manifest, and lockfile paths from the target profile.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Usage`] if no manifest is found when required, or
    /// [`SdkError::Runtime`] if the working directory or store paths cannot be
    /// resolved.
    pub fn discover(target: ProfileTarget, lookup: ManifestLookup) -> Result<Self, SdkError> {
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
                    SdkError::runtime(format!("failed to read working directory: {err}"))
                })?;
                let (manifest_path, project_root) =
                    discover_project_manifest(manifest_override.as_deref(), &cwd, lookup)?;
                let lock_dir = manifest_path
                    .parent()
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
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
    pub fn placement(&self, manifest: &Manifest, choice: PlacementChoice) -> RootPlacement {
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
    pub fn tuf_cache_path(&self) -> PathBuf {
        self.paths
            .store
            .parent()
            .unwrap_or(&self.paths.store)
            .join("tuf")
            .join("trusted-root-cache.json")
    }
}

/// Reads and validates a manifest file at `path`.
///
/// # Errors
///
/// Returns [`SdkError::Usage`] if the file cannot be opened, parsed, or fails
/// manifest validation.
pub fn load_manifest(path: &Path) -> Result<Manifest, SdkError> {
    #[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
    {
        let input = Input::open(path).map_err(|err| SdkError::usage(err.to_string()))?;
        let manifest: Manifest = input
            .parse()
            .map_err(|err| SdkError::usage(err.to_string()))?;
        manifest.validate().map_err(|err| {
            SdkError::usage(format!("invalid manifest {}: {err}", path.display()))
        })?;
        Ok(manifest)
    }
    #[cfg(not(any(feature = "toml", feature = "yaml", feature = "json")))]
    {
        let raw = fs::read_to_string(path)
            .map_err(|err| SdkError::usage(format!("failed to read {}: {err}", path.display())))?;
        Manifest::parse(&raw)
            .map_err(|err| SdkError::usage(format!("invalid manifest {}: {err}", path.display())))
    }
}

#[cfg(any(feature = "toml", feature = "yaml", feature = "json"))]
fn discover_project_manifest(
    manifest_override: Option<&Path>,
    cwd: &Path,
    lookup: ManifestLookup,
) -> Result<(PathBuf, PathBuf), SdkError> {
    match (manifest_override, lookup) {
        (Some(_), _) | (None, ManifestLookup::RequireExisting) => {
            Ok(
                Input::resolve_config(manifest_override, cwd, "pm", ConfigSearch::project())
                    .map_err(|err| SdkError::usage(err.to_string()))?
                    .into_parts(),
            )
        }
        (None, ManifestLookup::DefaultInCwd) => {
            Ok(Input::locate_config(cwd, "pm", ConfigSearch::project())
                .map_err(|err| SdkError::usage(err.to_string()))?
                .map_or_else(
                    || (cwd.join("pm.toml"), cwd.to_path_buf()),
                    LocatedConfig::into_parts,
                ))
        }
    }
}

#[cfg(not(any(feature = "toml", feature = "yaml", feature = "json")))]
fn discover_project_manifest(
    manifest_override: Option<&Path>,
    cwd: &Path,
    lookup: ManifestLookup,
) -> Result<(PathBuf, PathBuf), SdkError> {
    if let Some(explicit) = manifest_override {
        let root = explicit
            .parent()
            .map_or_else(|| cwd.to_path_buf(), Path::to_path_buf);
        return Ok((explicit.to_path_buf(), root));
    }
    let mut cursor = Some(cwd);
    while let Some(dir) = cursor {
        let config_path = dir.join(".config").join("pm.toml");
        if config_path.is_file() {
            return Ok((config_path, dir.to_path_buf()));
        }
        let root_path = dir.join("pm.toml");
        if root_path.is_file() {
            return Ok((root_path, dir.to_path_buf()));
        }
        if dir.join(".git").exists() {
            break;
        }
        cursor = dir.parent();
    }
    match lookup {
        ManifestLookup::DefaultInCwd => Ok((cwd.join("pm.toml"), cwd.to_path_buf())),
        ManifestLookup::RequireExisting => Err(SdkError::usage(format!(
            "no pm.toml found from {}",
            cwd.display()
        ))),
    }
}

/// Reads and validates `pm.lock`, returning `None` if the file does not exist.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] if the file exists but cannot be read or
/// parsed.
pub fn load_optional_lockfile(path: &Path) -> Result<Option<Lockfile>, SdkError> {
    if !path.exists() {
        return Ok(None);
    }
    load_lockfile(path).map(Some)
}

/// Reads and validates an existing `pm.lock`.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] if the lockfile cannot be read or fails
/// validation.
pub fn load_lockfile(path: &Path) -> Result<Lockfile, SdkError> {
    let raw = fs::read_to_string(path)
        .map_err(|err| SdkError::runtime(format!("failed to read {}: {err}", path.display())))?;
    Lockfile::parse(&raw)
        .map_err(|err| SdkError::runtime(format!("invalid lockfile {}: {err}", path.display())))
}

fn is_offline_env() -> bool {
    env::var("PM_OFFLINE").is_ok_and(|raw| {
        let trimmed = raw.trim();
        !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
    })
}
