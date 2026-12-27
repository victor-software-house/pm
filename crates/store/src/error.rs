//! Error types for `pm-store`.

use std::io;
use std::path::PathBuf;

use thiserror::Error;
use unixd_os::lock::LockError;

/// Error returned by store, extract, link, or cleanup calls.
#[derive(Debug, Error)]
pub enum StoreError {
    /// OS filesystem I/O failure.
    #[error("store I/O error at '{}': {source}", path.display())]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },

    /// Exclusive store lock failed.
    #[error("store lock failed at '{}': {source}", path.display())]
    Lock {
        /// Lock file path.
        path: PathBuf,
        /// Underlying lock error.
        #[source]
        source: LockError,
    },

    /// Archive contains an unsafe path, link, or special entry.
    #[error("unsafe archive entry '{entry}': {reason}")]
    UnsafeArchiveEntry {
        /// Offending entry path.
        entry: String,
        /// Why the entry was rejected.
        reason: String,
    },

    /// Archive failed to parse as zip or tar.
    #[error("invalid archive: {reason}")]
    InvalidArchive {
        /// Parse failure detail.
        reason: String,
    },

    /// Archive codec was disabled at compile time via Cargo features.
    #[error("archive format '{format}' requires pm-store feature '{feature}'")]
    UnsupportedArchiveFormat {
        /// Archive format label (for example `tar.gz` or `zip`).
        format: &'static str,
        /// Required Cargo feature name.
        feature: &'static str,
    },

    /// Archive exceeded entry count or extracted size cap.
    #[error("archive limit exceeded: {reason}")]
    ArchiveLimitExceeded {
        /// Which cap tripped.
        reason: String,
    },

    /// Tree contains a non-file, non-dir, non-symlink entry.
    #[error("unsupported file entry at '{}'", path.display())]
    UnsupportedEntry {
        /// Offending path.
        path: PathBuf,
    },

    /// Store tree failed its projection layout rule.
    #[error("layout check failed for mount '{mount}' at '{}': {reason}", path.display())]
    LayoutViolation {
        /// Target mount name.
        mount: String,
        /// Checked store path.
        path: PathBuf,
        /// Why the layout failed.
        reason: String,
    },

    /// Required tree hash does not exist in the store.
    #[error("store tree '{tree_blake3}' is missing")]
    TreeNotFound {
        /// Missing 64-hex BLAKE3 tree hash.
        tree_blake3: String,
    },

    /// Store tree hash does not match the expected BLAKE3 hash.
    #[error("store hash mismatch for '{}': expected {expected}, found {found}", path.display())]
    HashMismatch {
        /// Checked store path.
        path: PathBuf,
        /// Expected 64-hex BLAKE3 hash.
        expected: String,
        /// Computed 64-hex BLAKE3 hash.
        found: String,
    },

    /// Required `HOME` or directory env variable is unset.
    #[error("cannot locate store directories: HOME is not set")]
    MissingHome,

    /// Symlink target or root path is invalid or unsafe.
    #[error("invalid projection path '{}': {reason}", path.display())]
    InvalidProjectionPath {
        /// Path that failed.
        path: PathBuf,
        /// Plain reason.
        reason: String,
    },
}

impl StoreError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
