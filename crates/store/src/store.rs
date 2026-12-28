//! Store trait ([`TreeStore`]) and disk backend ([`FsStore`]).
//!
//! Callers such as `pm-fetch` depend on [`TreeStore`] instead of disk paths.
//! This keeps fetch logic separate from disk I/O and testable in memory.

use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{
    error::StoreError,
    extract::{
        ArchiveFormat, StoredTree, StripPrefix, ingest_archive_bytes, ingest_archive_file,
        ingest_directory,
    },
    paths::StorePaths,
};

/// Content-addressed tree storage boundary.
///
/// Implementations ingest archives, raw files, or local directory trees into
/// immutable read-only entries addressed by a 64-hex BLAKE3 tree hash.
pub trait TreeStore {
    /// Extracts archive or raw `bytes` and commits the tree to the store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on unsafe entries, archive limit breaches, parse
    /// errors, lock errors, or storage I/O failures.
    fn ingest_archive_bytes(
        &self,
        bytes: &[u8],
        format: ArchiveFormat,
        strip: StripPrefix,
    ) -> Result<StoredTree, StoreError>;

    /// Extracts an archive or raw file at `archive_path` and commits the tree.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on read failures, unsafe entries, archive limit
    /// breaches, lock errors, or storage I/O failures.
    fn ingest_archive_file(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        strip: StripPrefix,
    ) -> Result<StoredTree, StoreError>;

    /// Copies a local directory tree safely and commits it to the store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on escaping symlinks, special files, limit
    /// breaches, lock errors, or storage I/O failures.
    fn ingest_directory(&self, source_dir: &Path) -> Result<StoredTree, StoreError>;

    /// Returns `true` when an entry for `tree_blake3` exists in the store.
    fn contains(&self, tree_blake3: &str) -> bool;

    /// Returns the canonical path of `tree_blake3` inside the store.
    fn tree_path(&self, tree_blake3: &str) -> PathBuf;
}

/// Disk [`TreeStore`] backed by [`StorePaths`].
///
/// Writes into a private stage dir under `paths.staging`, locks per BLAKE3
/// hash with `unixd-os`, sets `0444`/`0555` modes, and renames trees into
/// `paths.store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsStore {
    paths: StorePaths,
}

impl FsStore {
    /// Wraps `paths` as a concrete filesystem [`TreeStore`].
    #[must_use]
    pub const fn new(paths: StorePaths) -> Self {
        Self { paths }
    }

    /// Resolves store paths from the process environment (`XDG_*_HOME`,
    /// `PM_STORE_DIR`, `PM_STATE_DIR`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingHome`] when `HOME` is unset and no env
    /// override supplies the required directory.
    pub fn from_env() -> Result<Self, StoreError> {
        Ok(Self::new(StorePaths::from_env()?))
    }

    /// Borrows the underlying [`StorePaths`].
    #[must_use]
    pub const fn paths(&self) -> &StorePaths {
        &self.paths
    }
}

impl TreeStore for FsStore {
    fn ingest_archive_bytes(
        &self,
        bytes: &[u8],
        format: ArchiveFormat,
        strip: StripPrefix,
    ) -> Result<StoredTree, StoreError> {
        ingest_archive_bytes(&self.paths, bytes, format, strip)
    }

    fn ingest_archive_file(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        strip: StripPrefix,
    ) -> Result<StoredTree, StoreError> {
        ingest_archive_file(&self.paths, archive_path, format, strip)
    }

    fn ingest_directory(&self, source_dir: &Path) -> Result<StoredTree, StoreError> {
        ingest_directory(&self.paths, source_dir)
    }

    fn contains(&self, tree_blake3: &str) -> bool {
        fs::symlink_metadata(self.paths.tree_path(tree_blake3)).is_ok()
    }

    fn tree_path(&self, tree_blake3: &str) -> PathBuf {
        self.paths.tree_path(tree_blake3)
    }
}
