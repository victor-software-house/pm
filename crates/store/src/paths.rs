//! Directory paths for the `pm` store, roots, and locks.

use std::{
    env,
    fs::{self, OpenOptions},
    io::{Error as IoError, Write as _},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
};

use bok::{Getter, With};
use unixd_os::private::{
    PathError, ensure_private_dir as ensure_unixd_private_dir, sync_dir, sync_file_barrier,
};

use crate::error::StoreError;

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolved filesystem paths used by `pm-store`.
#[derive(Debug, Clone, PartialEq, Eq, With, Getter)]
pub struct StorePaths {
    /// Content-addressed read-only trees (`store/<tree_blake3>`).
    pub store: PathBuf,
    /// Temporary extract staging dir on the same mount as `store`.
    pub staging: PathBuf,
    /// Private (`0700`) per-hash and sweep lock dir.
    pub locks: PathBuf,
    /// Out-of-tree symlink roots (`env/<manifest-hash>`).
    pub env: PathBuf,
    /// Root symlinks (`gcroots/<root-id>`) kept for cleanup scans.
    pub gcroots: PathBuf,
    /// Global config dir (`pm.toml` and `pm.lock` for `--global`).
    pub config: PathBuf,
}

impl StorePaths {
    /// Builds paths from env vars (`XDG_*_HOME`, `HOME`, `PM_STORE_DIR`, and
    /// `PM_STATE_DIR`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingHome`] when `HOME` is unset and no env
    /// override provides the needed root.
    pub fn from_env() -> Result<Self, StoreError> {
        let home = env::var_os("HOME").map(PathBuf::from);
        let config_base = resolve_xdg("XDG_CONFIG_HOME", home.as_deref(), ".config")?;

        let store = match env::var_os("PM_STORE_DIR").filter(|raw| !raw.is_empty()) {
            Some(custom) => PathBuf::from(custom),
            None => resolve_xdg("XDG_DATA_HOME", home.as_deref(), ".local/share")?
                .join("pm")
                .join("store"),
        };

        let store_parent = store
            .parent()
            .map_or_else(|| store.clone(), Path::to_path_buf);

        let state_root = match env::var_os("PM_STATE_DIR").filter(|raw| !raw.is_empty()) {
            Some(custom) => PathBuf::from(custom),
            None => resolve_xdg("XDG_STATE_HOME", home.as_deref(), ".local/state")?.join("pm"),
        };

        Ok(Self {
            staging: store_parent.join("staging"),
            locks: store_parent.join("locks"),
            store,
            env: state_root.join("env"),
            gcroots: state_root.join("gcroots"),
            config: config_base.join("pm"),
        })
    }

    /// Builds isolated paths under explicit root dirs.
    #[must_use]
    pub fn from_roots(data_dir: &Path, state_dir: &Path, config_dir: &Path) -> Self {
        Self {
            store: data_dir.join("store"),
            staging: data_dir.join("staging"),
            locks: data_dir.join("locks"),
            env: state_dir.join("env"),
            gcroots: state_dir.join("gcroots"),
            config: config_dir.to_path_buf(),
        }
    }

    /// Creates all store, staging, lock, env, and cleanup root dirs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if creating or setting modes on a dir fails.
    pub fn ensure_dirs(&self) -> Result<(), StoreError> {
        for dir in [&self.store, &self.env, &self.gcroots] {
            fs::create_dir_all(dir).map_err(|err| StoreError::io(dir, err))?;
        }
        ensure_private_dir(&self.staging)?;
        ensure_private_dir(&self.locks)?;
        Ok(())
    }

    /// Returns the store path for `tree_blake3`.
    #[must_use]
    pub fn tree_path(&self, tree_blake3: &str) -> PathBuf {
        self.store.join(tree_blake3)
    }

    /// Returns the lock file path for a lock key name.
    #[must_use]
    pub fn lock_path(&self, name: &str) -> PathBuf {
        self.locks.join(format!("{name}.lock"))
    }

    /// Returns the out-of-tree env root path for `manifest_path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if resolving `manifest_path` fails.
    pub fn env_root_for_manifest(&self, manifest_path: &Path) -> Result<PathBuf, StoreError> {
        let key = manifest_hash(manifest_path)?;
        Ok(self.env.join(key))
    }

    /// Returns the global profile `pm.toml` path.
    #[must_use]
    pub fn global_manifest_path(&self) -> PathBuf {
        self.config.join("pm.toml")
    }

    /// Returns the global profile `pm.lock` path.
    #[must_use]
    pub fn global_lock_path(&self) -> PathBuf {
        self.config.join("pm.lock")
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
    hex.as_str().get(..32).unwrap_or(hex.as_str()).to_owned()
}

pub(crate) fn canonical_or_abs(path: &Path) -> Result<PathBuf, StoreError> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    match (
        path.parent()
            .and_then(|parent| fs::canonicalize(parent).ok()),
        path.file_name(),
        path.is_absolute(),
    ) {
        (Some(canon_parent), Some(name), _) => Ok(canon_parent.join(name)),
        (_, _, true) => Ok(path.to_path_buf()),
        (_, _, false) => env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|err| StoreError::io(path, err)),
    }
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
    ensure_unixd_private_dir(dir).map_err(|err| {
        if let PathError::Io(source) = err {
            StoreError::io(dir, source)
        } else {
            StoreError::io(dir, IoError::other(err))
        }
    })
}

/// Atomically writes `bytes` to `path`, syncing file data and parent dir.
///
/// # Errors
///
/// Returns [`StoreError::Io`] on directory creation, file write, sync, or
/// rename failures.
pub fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| StoreError::io(parent, err))?;
    let file_name = path
        .file_name()
        .and_then(|os| os.to_str())
        .unwrap_or("atomic");
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|err| StoreError::io(&tmp, err))?;
    if let Err(err) = file
        .write_all(bytes)
        .and_then(|()| sync_file_barrier(&file))
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::io(&tmp, err));
    }
    drop(file);

    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        StoreError::io(path, err)
    })?;
    sync_dir(parent).map_err(|err| StoreError::io(parent, err))
}
