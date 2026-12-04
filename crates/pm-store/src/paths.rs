//! Directory paths for the `pm` store, roots, and locks.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

use crate::error::StoreError;

/// Resolved filesystem paths used by `pm-store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePaths {
    /// Content-addressed read-only trees (`store/<tree_blake3>`).
    pub store_dir: PathBuf,
    /// Temporary extract staging dir on the same mount as `store_dir`.
    pub staging_dir: PathBuf,
    /// Private (`0700`) per-hash and sweep lock dir.
    pub locks_dir: PathBuf,
    /// Out-of-tree symlink roots (`env/<manifest-hash>`).
    pub env_dir: PathBuf,
    /// Root symlinks (`gcroots/<root-id>`) kept for cleanup scans.
    pub gcroots_dir: PathBuf,
    /// Global config dir (`pm.toml` and `pm.lock` for `--global`).
    pub config_dir: PathBuf,
}

impl StorePaths {
    /// Builds paths from env vars (`XDG_*_HOME`, `HOME`, and `PM_STORE_DIR`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingHome`] when `HOME` is unset and no env
    /// override provides the needed root.
    pub fn from_env() -> Result<Self, StoreError> {
        let home = env::var_os("HOME").map(PathBuf::from);
        let data_base = resolve_xdg("XDG_DATA_HOME", home.as_deref(), ".local/share")?;
        let state_base = resolve_xdg("XDG_STATE_HOME", home.as_deref(), ".local/state")?;
        let config_base = resolve_xdg("XDG_CONFIG_HOME", home.as_deref(), ".config")?;

        let store_dir = match env::var_os("PM_STORE_DIR").filter(|raw| !raw.is_empty()) {
            Some(override_dir) => PathBuf::from(override_dir),
            None => data_base.join("pm").join("store"),
        };

        let store_parent = store_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| data_base.join("pm"));

        Ok(Self {
            staging_dir: store_parent.join("staging"),
            locks_dir: store_parent.join("locks"),
            store_dir,
            env_dir: state_base.join("pm").join("env"),
            gcroots_dir: state_base.join("pm").join("gcroots"),
            config_dir: config_base.join("pm"),
        })
    }

    /// Builds isolated paths under explicit root dirs.
    #[must_use]
    pub fn from_roots(data_dir: &Path, state_dir: &Path, config_dir: &Path) -> Self {
        Self {
            store_dir: data_dir.join("store"),
            staging_dir: data_dir.join("staging"),
            locks_dir: data_dir.join("locks"),
            env_dir: state_dir.join("env"),
            gcroots_dir: state_dir.join("gcroots"),
            config_dir: config_dir.to_path_buf(),
        }
    }

    /// Creates all store, staging, lock, env, and cleanup root dirs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if creating or setting modes on a dir fails.
    pub fn ensure_dirs(&self) -> Result<(), StoreError> {
        for dir in [
            &self.store_dir,
            &self.staging_dir,
            &self.env_dir,
            &self.gcroots_dir,
        ] {
            fs::create_dir_all(dir).map_err(|err| StoreError::io(dir, err))?;
        }
        ensure_private_dir(&self.locks_dir)?;
        Ok(())
    }

    /// Returns the store path for `tree_blake3`.
    #[must_use]
    pub fn tree_path(&self, tree_blake3: &str) -> PathBuf {
        self.store_dir.join(tree_blake3)
    }

    /// Returns the lock file path for a lock key name.
    #[must_use]
    pub fn lock_path(&self, name: &str) -> PathBuf {
        self.locks_dir.join(format!("{name}.lock"))
    }

    /// Returns the out-of-tree env root path for `manifest_path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if resolving `manifest_path` fails.
    pub fn env_root_for_manifest(&self, manifest_path: &Path) -> Result<PathBuf, StoreError> {
        let key = manifest_hash(manifest_path)?;
        Ok(self.env_dir.join(key))
    }

    /// Returns the global profile `pm.toml` path.
    #[must_use]
    pub fn global_manifest_path(&self) -> PathBuf {
        self.config_dir.join("pm.toml")
    }

    /// Returns the global profile `pm.lock` path.
    #[must_use]
    pub fn global_lock_path(&self) -> PathBuf {
        self.config_dir.join("pm.lock")
    }
}

/// Computes a stable 32-hex BLAKE3 id for a manifest path.
///
/// # Errors
///
/// Returns [`StoreError::Io`] if getting the working dir fails.
pub fn manifest_hash(manifest_path: &Path) -> Result<String, StoreError> {
    let abs = canonical_or_abs(manifest_path)?;
    Ok(path_hash32(&abs))
}

/// Computes a stable 32-hex BLAKE3 id for any path.
#[must_use]
pub fn path_hash32(path: &Path) -> String {
    let bytes = path.as_os_str().as_encoded_bytes();
    let hex = blake3::hash(bytes).to_hex();
    hex.as_str()[..32].to_owned()
}

pub(crate) fn canonical_or_abs(path: &Path) -> Result<PathBuf, StoreError> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return Ok(canon_parent.join(name));
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir().map_err(|err| StoreError::io(path, err))?;
    Ok(cwd.join(path))
}

fn resolve_xdg(
    var: &str,
    home: Option<&Path>,
    fallback_suffix: &str,
) -> Result<PathBuf, StoreError> {
    if let Some(raw) = env::var_os(var).filter(|raw| !raw.is_empty()) {
        return Ok(PathBuf::from(raw));
    }
    let home = home.ok_or(StoreError::MissingHome)?;
    Ok(home.join(fallback_suffix))
}

fn ensure_private_dir(dir: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(dir).map_err(|err| StoreError::io(dir, err))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|err| StoreError::io(dir, err))?;
    Ok(())
}
