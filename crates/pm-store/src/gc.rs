//! Store status and garbage-collection sweeps.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pm_core::is_valid_hex_hash64;
use unixd_os::lock::KeyLockGuard;

use crate::error::StoreError;
use crate::hash::{remove_readonly_tree, tree_size_bytes};
use crate::paths::StorePaths;

/// Controls whether [`store_gc`] previews or deletes unreferenced trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcMode {
    /// Report what would be removed without touching disk.
    DryRun,
    /// Remove stale roots and unreferenced store trees.
    Apply,
}

/// Summary of the global store and live roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStatus {
    /// Store directory path.
    pub store_dir: PathBuf,
    /// Total trees stored on disk.
    pub tree_count: usize,
    /// Total bytes across all stored trees.
    pub total_bytes: u64,
    /// Number of live roots.
    pub live_root_count: usize,
    /// Number of stored trees kept by live roots.
    pub live_tree_count: usize,
    /// Number of stored trees with zero live links.
    pub unreferenced_tree_count: usize,
    /// Bytes freed by running a sweep.
    pub reclaimable_bytes: u64,
}

/// Result of running [`store_gc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    /// Sorted 64-hex hashes removed (or removable under [`GcMode::DryRun`]).
    pub removed_trees: Vec<String>,
    /// Bytes freed (or reclaimable under [`GcMode::DryRun`]).
    pub reclaimed_bytes: u64,
    /// Count of dead root symlinks pruned (or prunable).
    pub pruned_roots: usize,
    /// Count of live trees retained.
    pub live_trees: usize,
}

/// Inspects the store and live roots without modifying disk.
///
/// # Errors
///
/// Returns [`StoreError::Io`] if directory traversal fails.
pub fn store_status(paths: &StorePaths) -> Result<StoreStatus, StoreError> {
    let scan = scan_store(paths)?;
    Ok(StoreStatus {
        store_dir: paths.store_dir.clone(),
        tree_count: scan.all_trees.len(),
        total_bytes: scan.total_bytes,
        live_root_count: scan.live_roots,
        live_tree_count: scan.live_trees,
        unreferenced_tree_count: scan.unreferenced.len(),
        reclaimable_bytes: scan.reclaimable_bytes,
    })
}

/// Sweeps unreferenced store trees under an exclusive lock.
///
/// # Errors
///
/// Returns [`StoreError::Lock`] or [`StoreError::Io`] on lock or filesystem
/// failures.
pub fn store_gc(paths: &StorePaths, mode: GcMode) -> Result<GcReport, StoreError> {
    paths.ensure_dirs()?;
    let lock_path = paths.lock_path("gc");
    let _gc_lock = KeyLockGuard::lock_exclusive(&lock_path).map_err(|source| StoreError::Lock {
        path: lock_path,
        source,
    })?;

    let scan = scan_store(paths)?;
    let mut removed_trees = Vec::new();
    let mut reclaimed_bytes: u64 = 0;

    match mode {
        GcMode::DryRun => {
            for (hash, bytes) in scan.unreferenced {
                removed_trees.push(hash);
                reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
            }
            Ok(GcReport {
                removed_trees,
                reclaimed_bytes,
                pruned_roots: scan.dead_gc_links.len(),
                live_trees: scan.live_trees,
            })
        }
        GcMode::Apply => {
            for dead_link in &scan.dead_gc_links {
                let _ = fs::remove_file(dead_link);
            }
            for (hash, bytes) in scan.unreferenced {
                let tree_lock_path = paths.lock_path(&hash);
                let maybe_lock =
                    KeyLockGuard::try_lock_exclusive(&tree_lock_path).map_err(|source| {
                        StoreError::Lock {
                            path: tree_lock_path,
                            source,
                        }
                    })?;
                let Some(_tree_guard) = maybe_lock else {
                    continue;
                };
                let tree_path = paths.tree_path(&hash);
                remove_readonly_tree(&tree_path)?;
                removed_trees.push(hash);
                reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
            }
            Ok(GcReport {
                removed_trees,
                reclaimed_bytes,
                pruned_roots: scan.dead_gc_links.len(),
                live_trees: scan.live_trees,
            })
        }
    }
}

struct StoreScan {
    all_trees: Vec<String>,
    unreferenced: Vec<(String, u64)>,
    dead_gc_links: Vec<PathBuf>,
    live_roots: usize,
    live_trees: usize,
    total_bytes: u64,
    reclaimable_bytes: u64,
}

fn scan_store(paths: &StorePaths) -> Result<StoreScan, StoreError> {
    let mut live_hashes = BTreeSet::new();
    let mut dead_gc_links = Vec::new();
    let mut live_roots: usize = 0;

    let canon_store =
        fs::canonicalize(&paths.store_dir).unwrap_or_else(|_| paths.store_dir.clone());

    if fs::symlink_metadata(&paths.gcroots_dir).is_ok() {
        let iter = fs::read_dir(&paths.gcroots_dir)
            .map_err(|err| StoreError::io(&paths.gcroots_dir, err))?;
        for entry in iter {
            let entry = entry.map_err(|err| StoreError::io(&paths.gcroots_dir, err))?;
            let gc_path = entry.path();
            if let Ok(resolved_root) = fs::canonicalize(&gc_path)
                && resolved_root.is_dir()
            {
                live_roots = live_roots.saturating_add(1);
                collect_referenced_hashes(&resolved_root, &canon_store, &mut live_hashes)?;
            } else {
                dead_gc_links.push(gc_path);
            }
        }
    }

    let mut all_trees = Vec::new();
    if fs::symlink_metadata(&paths.store_dir).is_ok() {
        let iter =
            fs::read_dir(&paths.store_dir).map_err(|err| StoreError::io(&paths.store_dir, err))?;
        for entry in iter {
            let entry = entry.map_err(|err| StoreError::io(&paths.store_dir, err))?;
            if let Some(name) = entry.file_name().to_str()
                && is_valid_hex_hash64(name)
            {
                all_trees.push(name.to_owned());
            }
        }
    }
    all_trees.sort();

    let mut total_bytes: u64 = 0;
    let mut reclaimable_bytes: u64 = 0;
    let mut live_trees: usize = 0;
    let mut unreferenced = Vec::new();

    for hash in &all_trees {
        let bytes = tree_size_bytes(&paths.tree_path(hash))?;
        total_bytes = total_bytes.saturating_add(bytes);
        if live_hashes.contains(hash) {
            live_trees = live_trees.saturating_add(1);
        } else {
            reclaimable_bytes = reclaimable_bytes.saturating_add(bytes);
            unreferenced.push((hash.clone(), bytes));
        }
    }

    Ok(StoreScan {
        all_trees,
        unreferenced,
        dead_gc_links,
        live_roots,
        live_trees,
        total_bytes,
        reclaimable_bytes,
    })
}

fn collect_referenced_hashes(
    root_dir: &Path,
    canon_store: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), StoreError> {
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let iter = fs::read_dir(&dir).map_err(|err| StoreError::io(&dir, err))?;
        for entry in iter {
            let entry = entry.map_err(|err| StoreError::io(&dir, err))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|err| StoreError::io(&path, err))?;
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::canonicalize(&path)
                    && let Ok(rel) = target.strip_prefix(canon_store)
                    && let Some(first) = rel.components().next()
                    && let Some(hash) = first.as_os_str().to_str()
                    && is_valid_hex_hash64(hash)
                {
                    out.insert(hash.to_owned());
                }
            } else if meta.file_type().is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}
