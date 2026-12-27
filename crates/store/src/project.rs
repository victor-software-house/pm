//! Generic symlink projection builder and atomic root swap.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, process};

use bok::{Builder, With};
use pm_core::{EnvMode, Projection};
use unixd_os::lock::KeyLockGuard;

use crate::error::StoreError;
use crate::hash::{fsync_dir, remove_readonly_tree};
use crate::layout::validate_layout;
use crate::paths::{StorePaths, canonical_or_abs, path_hash32};

static GEN_SEQ: AtomicU64 = AtomicU64::new(1);

/// One mounted package projected into a symlink root.
#[derive(Debug, Clone, PartialEq, Eq, Builder, With)]
pub struct ProjectionMount {
    /// Target projection metadata.
    pub projection: Projection,
    /// Relative mount path under `<root>/<projection.dir>/`.
    pub mount: String,
    /// 64-hex BLAKE3 store hash.
    pub tree_blake3: String,
    /// Optional subpath inside the store tree.
    pub subpath: Option<String>,
}

/// Where to place the symlink root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootPlacement {
    /// Out-of-tree under `$XDG_STATE_HOME/pm/env/<manifest-hash>`.
    State {
        /// Path to `pm.toml`.
        manifest_path: PathBuf,
    },
    /// In-project under `<project-root>/.pm`.
    Local {
        /// Project root dir.
        project_root: PathBuf,
    },
}

/// One symlink written inside a materialized root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedLink {
    /// Projection name.
    pub projection: String,
    /// Normalized mount path.
    pub mount: String,
    /// Symlink path under the stable root.
    pub link_path: PathBuf,
    /// Absolute target path inside the global store.
    pub target_path: PathBuf,
}

/// Result of atomically building and swapping a symlink root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedRoot {
    /// Stable symlink root path (`.../env/<hash>` or `<project>/.pm`).
    pub root_dir: PathBuf,
    /// Env vars exported for active projections that define `env_var`.
    pub env_vars: BTreeMap<String, PathBuf>,
    /// All projected symlinks in sorted order.
    pub links: Vec<MaterializedLink>,
}

/// Computes the stable root path for `placement` without touching disk.
///
/// # Errors
///
/// Returns [`StoreError::Io`] if resolving the manifest or project path fails.
pub fn resolve_root_path(
    paths: &StorePaths,
    placement: &RootPlacement,
) -> Result<PathBuf, StoreError> {
    match placement {
        RootPlacement::State { manifest_path } => paths.env_root_for_manifest(manifest_path),
        RootPlacement::Local { project_root } => {
            let abs = canonical_or_abs(project_root)?;
            Ok(abs.join(".pm"))
        }
    }
}

/// One active environment variable binding derived from projected mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvBinding {
    /// Environment variable name (for example `NU_LIB_DIRS`).
    pub var: String,
    /// Export mode declared by the projection.
    pub mode: EnvMode,
    /// Deduplicated directory paths in declaration order.
    pub paths: Vec<PathBuf>,
}

/// Returns active `env_var -> <root>/<projection.dir>` bindings for `mounts`.
#[must_use]
pub fn active_env_vars(root_dir: &Path, mounts: &[ProjectionMount]) -> BTreeMap<String, PathBuf> {
    let mut vars = BTreeMap::new();
    for mount in mounts {
        if let Some(env_var) = &mount.projection.env_var {
            vars.insert(env_var.clone(), root_dir.join(&mount.projection.dir));
        }
    }
    vars
}

/// Returns structured environment variable bindings with [`EnvMode`] for
/// `mounts`.
#[must_use]
pub fn active_env_bindings(
    root_dir: &Path,
    mounts: &[ProjectionMount],
) -> BTreeMap<String, EnvBinding> {
    let mut bindings: BTreeMap<String, EnvBinding> = BTreeMap::new();
    for mount in mounts {
        if let Some(env_var) = &mount.projection.env_var {
            let path = root_dir.join(&mount.projection.dir);
            bindings
                .entry(env_var.clone())
                .and_modify(|existing| {
                    if !existing.paths.contains(&path) {
                        existing.paths.push(path.clone());
                    }
                })
                .or_insert_with(|| EnvBinding {
                    var: env_var.clone(),
                    mode: mount.projection.env_mode,
                    paths: vec![path],
                });
        }
    }
    bindings
}

/// Validates all mounts, builds a fresh generation dir of symlinks, atomically
/// swaps `root_dir`, and registers a root link.
///
/// # Errors
///
/// Returns [`StoreError`] if a store tree is missing, a layout rule fails, a
/// subpath escapes the store entry, or filesystem operations fail.
pub fn materialize_root(
    paths: &StorePaths,
    placement: &RootPlacement,
    mounts: &[ProjectionMount],
) -> Result<MaterializedRoot, StoreError> {
    paths.ensure_dirs()?;
    let root_path = resolve_root_path(paths, placement)?;
    let root_parent = root_path
        .parent()
        .ok_or_else(|| StoreError::InvalidProjectionPath {
            path: root_path.clone(),
            reason: "root path has no parent directory".to_owned(),
        })?;
    let root_name = root_path
        .file_name()
        .and_then(|os| os.to_str())
        .ok_or_else(|| StoreError::InvalidProjectionPath {
            path: root_path.clone(),
            reason: "root path has no valid file name".to_owned(),
        })?;

    fs::create_dir_all(root_parent).map_err(|err| StoreError::io(root_parent, err))?;

    let lock_key = format!("root-{}", path_hash32(&root_path));
    let lock_path = paths.lock_path(&lock_key);
    let _guard = KeyLockGuard::lock_exclusive(&lock_path).map_err(|source| StoreError::Lock {
        path: lock_path,
        source,
    })?;

    let resolved = resolve_and_validate_mounts(paths, mounts)?;

    let seq = GEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let gen_dir = root_parent.join(format!(".{root_name}.gen-{}-{seq}", process::id()));
    let mut cleanup_gen = GenCleanup {
        path: gen_dir.clone(),
        active: true,
    };
    fs::create_dir(&gen_dir).map_err(|err| StoreError::io(&gen_dir, err))?;

    let mut links = Vec::with_capacity(resolved.len());
    for (mount, target_path) in &resolved {
        let proj_dir = gen_dir.join(&mount.projection.dir);
        let gen_link_path = proj_dir.join(&mount.mount);
        if let Some(parent) = gen_link_path.parent() {
            fs::create_dir_all(parent).map_err(|err| StoreError::io(parent, err))?;
        }
        symlink(target_path, &gen_link_path).map_err(|err| StoreError::io(&gen_link_path, err))?;

        let stable_link = root_path.join(&mount.projection.dir).join(&mount.mount);
        links.push(MaterializedLink {
            projection: mount.projection.name.clone(),
            mount: mount.mount.clone(),
            link_path: stable_link,
            target_path: target_path.clone(),
        });
    }

    let previous_gen = read_previous_generation(&root_path)?;
    atomic_replace_symlink(&root_path, &gen_dir, root_parent, root_name, seq)?;
    cleanup_gen.active = false;

    if let Some(prev) = previous_gen
        && prev != gen_dir
    {
        let _ = remove_readonly_tree(&prev);
    }

    register_gc_root(paths, &root_path, seq)?;

    links.sort_by(|left, right| {
        (&left.projection, &left.mount).cmp(&(&right.projection, &right.mount))
    });
    let env_vars = active_env_vars(&root_path, mounts);

    Ok(MaterializedRoot {
        root_dir: root_path,
        env_vars,
        links,
    })
}

fn resolve_and_validate_mounts<'a>(
    paths: &StorePaths,
    mounts: &'a [ProjectionMount],
) -> Result<Vec<(&'a ProjectionMount, PathBuf)>, StoreError> {
    let mut resolved = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let base_entry = paths.tree_path(&mount.tree_blake3);
        if fs::symlink_metadata(&base_entry).is_err() {
            return Err(StoreError::TreeNotFound {
                tree_blake3: mount.tree_blake3.clone(),
            });
        }
        let canon_base =
            fs::canonicalize(&base_entry).map_err(|err| StoreError::io(&base_entry, err))?;
        let target = match &mount.subpath {
            Some(sub) => {
                let candidate = canon_base.join(sub);
                let canon_candidate = fs::canonicalize(&candidate).map_err(|err| {
                    StoreError::InvalidProjectionPath {
                        path: candidate,
                        reason: format!("subpath '{sub}' does not exist in store tree: {err}"),
                    }
                })?;
                if !canon_candidate.starts_with(&canon_base) {
                    return Err(StoreError::InvalidProjectionPath {
                        path: canon_candidate,
                        reason: format!("subpath '{sub}' escapes store tree"),
                    });
                }
                canon_candidate
            }
            None => canon_base,
        };
        validate_layout(&target, &mount.mount, &mount.projection.layout)?;
        resolved.push((mount, target));
    }
    Ok(resolved)
}

fn read_previous_generation(root_path: &Path) -> Result<Option<PathBuf>, StoreError> {
    match fs::symlink_metadata(root_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = fs::read_link(root_path).map_err(|err| StoreError::io(root_path, err))?;
            Ok(Some(target))
        }
        Ok(_) => Err(StoreError::InvalidProjectionPath {
            path: root_path.to_path_buf(),
            reason: "existing root path is not a symlink managed by pm".to_owned(),
        }),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(StoreError::io(root_path, err)),
    }
}

fn atomic_replace_symlink(
    link_path: &Path,
    target: &Path,
    parent: &Path,
    name: &str,
    seq: u64,
) -> Result<(), StoreError> {
    let tmp_link = parent.join(format!(".{name}.link-{}-{seq}", process::id()));
    let _ = fs::remove_file(&tmp_link);
    symlink(target, &tmp_link).map_err(|err| StoreError::io(&tmp_link, err))?;
    if let Err(err) = fs::rename(&tmp_link, link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(StoreError::io(link_path, err));
    }
    fsync_dir(parent)
}

fn register_gc_root(paths: &StorePaths, root_path: &Path, seq: u64) -> Result<(), StoreError> {
    let root_id = path_hash32(root_path);
    let gc_link = paths.gcroots.join(&root_id);
    atomic_replace_symlink(&gc_link, root_path, &paths.gcroots, &root_id, seq)
}

struct GenCleanup {
    path: PathBuf,
    active: bool,
}

impl Drop for GenCleanup {
    fn drop(&mut self) {
        if self.active {
            let _ = remove_readonly_tree(&self.path);
        }
    }
}
