//! Staging and commit flow for the BLAKE3 store.
//!
//! `extract::archive` reads container formats. `extract::safety` checks paths
//! and link bounds. This module handles staging dirs, per-hash `unixd-os`
//! locks, read-only modes, and atomic renames into `store/<tree_blake3>`.

mod archive;
mod safety;
#[cfg(test)]
mod tests;

use std::fs::{self, File};
#[cfg(any(feature = "tar", feature = "zip"))]
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use bok::EnumStr;
#[cfg(feature = "gzip")]
use flate2::read::GzDecoder;
#[cfg(feature = "xz")]
use lzma_rust2::XzReader;
#[cfg(feature = "zstd")]
use ruzstd::decoding::StreamingDecoder;
use unixd_os::lock::KeyLockGuard;

pub use self::archive::ArchiveFormat;
use self::archive::copy_dir_safe;
#[cfg(feature = "tar")]
use self::archive::extract_tar_stream;
#[cfg(feature = "zip")]
use self::archive::extract_zip_reader;
#[cfg(any(feature = "tar", feature = "zip"))]
use self::safety::resolve_stripped_root;
use self::safety::{ExtractBudget, copy_bounded, write_regular_file};
use crate::error::StoreError;
use crate::hash::{
    fsync_dir, hash_tree, remove_readonly_tree, set_root_readonly, set_tree_readonly_contents,
};
use crate::paths::StorePaths;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Controls stripping one shared top folder on archive extract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum StripPrefix {
    /// Strip one shared top folder when it is the sole entry.
    Auto,
    /// Keep archive paths unchanged.
    Keep,
}

/// Whether a store commit wrote a fresh tree or reused an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum CommitOutcome {
    /// Committed a new tree into the store.
    Created,
    /// Verified and reused an existing identical store tree.
    Reused,
}

/// Result of committing a tree or file into the content-addressed store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTree {
    /// 64-hex BLAKE3 hash of the stored tree.
    pub tree_blake3: String,
    /// Final read-only path inside `store`.
    pub path: PathBuf,
    /// Whether this commit created or reused the store entry.
    pub outcome: CommitOutcome,
}

/// Extracts `bytes` in `format` into staging and commits to the store.
///
/// # Errors
///
/// Returns [`StoreError::UnsupportedArchiveFormat`] when `format` is disabled
/// at compile time, or [`StoreError`] on unsafe entries, limit breaches,
/// archive parse errors, lock errors, or filesystem errors.
pub fn ingest_archive_bytes(
    paths: &StorePaths,
    bytes: &[u8],
    format: ArchiveFormat,
    strip: StripPrefix,
) -> Result<StoredTree, StoreError> {
    paths.ensure_dirs()?;
    let mut stage = StagingDir::create(&paths.staging)?;
    let _ = strip;

    let payload = match format {
        ArchiveFormat::RawFile => {
            let file_path = stage.path().join("payload");
            write_regular_file(&file_path, bytes, 0o644)?;
            file_path
        }
        ArchiveFormat::TarGz => {
            #[cfg(feature = "gzip")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let decoder = GzDecoder::new(Cursor::new(bytes));
                extract_tar_stream(decoder, &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "gzip"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar.gz",
                    feature: "gzip",
                });
            }
        }
        ArchiveFormat::TarZst => {
            #[cfg(feature = "zstd")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let decoder = StreamingDecoder::new(Cursor::new(bytes)).map_err(|err| {
                    StoreError::InvalidArchive {
                        reason: err.to_string(),
                    }
                })?;
                extract_tar_stream(decoder, &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "zstd"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar.zst",
                    feature: "zstd",
                });
            }
        }
        ArchiveFormat::TarXz => {
            #[cfg(feature = "xz")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let decoder = XzReader::new(Cursor::new(bytes), true);
                extract_tar_stream(decoder, &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "xz"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar.xz",
                    feature: "xz",
                });
            }
        }
        ArchiveFormat::Tar => {
            #[cfg(feature = "tar")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                extract_tar_stream(Cursor::new(bytes), &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "tar"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar",
                    feature: "tar",
                });
            }
        }
        ArchiveFormat::Zip => {
            #[cfg(feature = "zip")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                extract_zip_reader(Cursor::new(bytes), &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "zip"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "zip",
                    feature: "zip",
                });
            }
        }
    };

    commit_staged_payload(paths, &payload, &mut stage)
}

/// Extracts `archive_path` in `format` into staging and commits to the store.
///
/// # Errors
///
/// Returns [`StoreError::UnsupportedArchiveFormat`] when `format` is disabled
/// at compile time, or [`StoreError`] on read errors, unsafe entries, limit
/// breaches, lock errors, or filesystem errors.
pub fn ingest_archive_file(
    paths: &StorePaths,
    archive_path: &Path,
    format: ArchiveFormat,
    strip: StripPrefix,
) -> Result<StoredTree, StoreError> {
    paths.ensure_dirs()?;
    let mut stage = StagingDir::create(&paths.staging)?;
    let _ = strip;

    let payload = match format {
        ArchiveFormat::RawFile => {
            let file_path = stage.path().join("payload");
            let mut src =
                File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
            let mut dst =
                File::create(&file_path).map_err(|err| StoreError::io(&file_path, err))?;
            let mut total = 0_u64;
            copy_bounded(&mut src, &mut dst, &mut total, &file_path)?;
            dst.sync_all()
                .map_err(|err| StoreError::io(&file_path, err))?;
            file_path
        }
        ArchiveFormat::TarGz => {
            #[cfg(feature = "gzip")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let file =
                    File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
                extract_tar_stream(GzDecoder::new(file), &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "gzip"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar.gz",
                    feature: "gzip",
                });
            }
        }
        ArchiveFormat::TarZst => {
            #[cfg(feature = "zstd")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let file =
                    File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
                let decoder =
                    StreamingDecoder::new(file).map_err(|err| StoreError::InvalidArchive {
                        reason: err.to_string(),
                    })?;
                extract_tar_stream(decoder, &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "zstd"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar.zst",
                    feature: "zstd",
                });
            }
        }
        ArchiveFormat::TarXz => {
            #[cfg(feature = "xz")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let file =
                    File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
                extract_tar_stream(XzReader::new(file, true), &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "xz"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar.xz",
                    feature: "xz",
                });
            }
        }
        ArchiveFormat::Tar => {
            #[cfg(feature = "tar")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let file =
                    File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
                extract_tar_stream(file, &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "tar"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "tar",
                    feature: "tar",
                });
            }
        }
        ArchiveFormat::Zip => {
            #[cfg(feature = "zip")]
            {
                let extract_root = stage.path().join("tree");
                fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
                let file =
                    File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
                extract_zip_reader(file, &extract_root)?;
                resolve_stripped_root(&extract_root, strip)?
            }
            #[cfg(not(feature = "zip"))]
            {
                return Err(StoreError::UnsupportedArchiveFormat {
                    format: "zip",
                    feature: "zip",
                });
            }
        }
    };

    commit_staged_payload(paths, &payload, &mut stage)
}

/// Copies a local directory tree safely into staging and commits to the store.
///
/// Rejects symlinks whose target escapes `source_dir` and special files.
///
/// # Errors
///
/// Returns [`StoreError`] on unsafe symlinks, special files, limit breaches,
/// lock errors, or filesystem errors.
pub fn ingest_directory(paths: &StorePaths, source_dir: &Path) -> Result<StoredTree, StoreError> {
    paths.ensure_dirs()?;
    let mut stage = StagingDir::create(&paths.staging)?;
    let extract_root = stage.path().join("tree");
    fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;

    let mut budget = ExtractBudget::new();
    copy_dir_safe(source_dir, Path::new(""), &extract_root, &mut budget)?;
    commit_staged_payload(paths, &extract_root, &mut stage)
}

fn commit_staged_payload(
    paths: &StorePaths,
    payload: &Path,
    stage: &mut StagingDir,
) -> Result<StoredTree, StoreError> {
    set_tree_readonly_contents(payload)?;
    let tree_blake3 = hash_tree(payload)?;
    let lock_path = paths.lock_path(&tree_blake3);
    let _guard = KeyLockGuard::lock_exclusive(&lock_path).map_err(|source| StoreError::Lock {
        path: lock_path,
        source,
    })?;

    let final_path = paths.tree_path(&tree_blake3);
    if fs::symlink_metadata(&final_path).is_ok() {
        if hash_tree(&final_path).is_ok_and(|existing| existing == tree_blake3) {
            return Ok(StoredTree {
                tree_blake3,
                path: final_path,
                outcome: CommitOutcome::Reused,
            });
        }
        remove_readonly_tree(&final_path)?;
    }

    fs::rename(payload, &final_path).map_err(|err| StoreError::io(&final_path, err))?;
    set_root_readonly(&final_path)?;
    fsync_dir(&paths.store)?;
    stage.mark_moved();

    Ok(StoredTree {
        tree_blake3,
        path: final_path,
        outcome: CommitOutcome::Created,
    })
}

struct StagingDir {
    path: PathBuf,
    moved: bool,
}

impl StagingDir {
    fn create(staging_parent: &Path) -> Result<Self, StoreError> {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("stage-{}-{seq}", process::id());
        let path = staging_parent.join(name);
        fs::create_dir(&path).map_err(|err| StoreError::io(&path, err))?;
        Ok(Self { path, moved: false })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn mark_moved(&mut self) {
        self.moved = true;
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = remove_readonly_tree(&self.path);
        let _ = self.moved;
    }
}
