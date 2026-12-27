//! Path checks, link bounds, and size limits for archive extract.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::PermissionsExt as _;
#[cfg(any(feature = "tar", feature = "zip"))]
use std::path::Component;
use std::path::{Path, PathBuf};

use crate::error::StoreError;
#[cfg(any(feature = "tar", feature = "zip"))]
use crate::extract::StripPrefix;

pub(super) const MAX_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;
pub(super) const MAX_ARCHIVE_ENTRIES: usize = 100_000;
const COPY_BUF_LEN: usize = 64 * 1024;

/// Running counter of extracted entries and total bytes for one ingest.
pub(super) struct ExtractBudget {
    entries: usize,
    pub(super) bytes: u64,
}

impl ExtractBudget {
    pub(super) const fn new() -> Self {
        Self {
            entries: 0,
            bytes: 0,
        }
    }

    pub(super) fn count_entry(&mut self) -> Result<(), StoreError> {
        self.entries = self.entries.saturating_add(1);
        if self.entries > MAX_ARCHIVE_ENTRIES {
            return Err(StoreError::ArchiveLimitExceeded {
                reason: format!("archive exceeds {MAX_ARCHIVE_ENTRIES} entries"),
            });
        }
        Ok(())
    }
}

#[cfg(any(feature = "tar", feature = "zip"))]
pub(super) fn resolve_stripped_root(
    extract_root: &Path,
    strip: StripPrefix,
) -> Result<PathBuf, StoreError> {
    if strip == StripPrefix::Keep {
        return Ok(extract_root.to_path_buf());
    }
    let mut names = Vec::new();
    let iter = fs::read_dir(extract_root).map_err(|err| StoreError::io(extract_root, err))?;
    for entry in iter {
        let entry = entry.map_err(|err| StoreError::io(extract_root, err))?;
        names.push(entry.path());
    }
    if let [sole] = names.as_slice() {
        let meta = fs::symlink_metadata(sole).map_err(|err| StoreError::io(sole, err))?;
        if meta.file_type().is_dir() {
            return Ok(sole.clone());
        }
    }
    Ok(extract_root.to_path_buf())
}

#[cfg(any(feature = "tar", feature = "zip"))]
pub(super) fn sanitize_archive_path(path: &Path, raw: &str) -> Result<Option<PathBuf>, StoreError> {
    if raw.contains('\0') {
        return Err(StoreError::UnsafeArchiveEntry {
            entry: raw.to_owned(),
            reason: "entry path contains NUL byte".to_owned(),
        });
    }
    if raw.contains('\\') {
        return Err(StoreError::UnsafeArchiveEntry {
            entry: raw.to_owned(),
            reason: "entry path contains backslash".to_owned(),
        });
    }

    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::RootDir | Component::Prefix(_) => {
                return Err(StoreError::UnsafeArchiveEntry {
                    entry: raw.to_owned(),
                    reason: "absolute path is not permitted".to_owned(),
                });
            }
            Component::ParentDir => {
                return Err(StoreError::UnsafeArchiveEntry {
                    entry: raw.to_owned(),
                    reason: "parent traversal '..' is not permitted".to_owned(),
                });
            }
        }
    }

    if clean.as_os_str().is_empty() { Ok(None) } else { Ok(Some(clean)) }
}

pub(super) fn validate_safe_symlink(
    entry_rel: &Path,
    target: &Path,
    raw: &str,
) -> Result<(), StoreError> {
    if target.is_absolute() {
        return Err(StoreError::UnsafeArchiveEntry {
            entry: raw.to_owned(),
            reason: "symlink target must be relative".to_owned(),
        });
    }
    let mut depth: usize = entry_rel
        .parent()
        .map_or(0, |parent| parent.components().count());

    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => {
                depth = depth.saturating_add(1);
            }
            Component::ParentDir => {
                if depth == 0 {
                    return Err(StoreError::UnsafeArchiveEntry {
                        entry: raw.to_owned(),
                        reason: "symlink target escapes archive root".to_owned(),
                    });
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(StoreError::UnsafeArchiveEntry {
                    entry: raw.to_owned(),
                    reason: "symlink target must be relative".to_owned(),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn create_safe_dir_all(dest_root: &Path, rel: &Path) -> Result<(), StoreError> {
    let mut cur = dest_root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(StoreError::UnsafeArchiveEntry {
                        entry: rel.display().to_string(),
                        reason: "path traverses through a non-directory entry".to_owned(),
                    });
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    fs::create_dir(&cur).map_err(|io_err| StoreError::io(&cur, io_err))?;
                }
                Err(err) => return Err(StoreError::io(&cur, err)),
            }
        }
    }
    Ok(())
}

pub(super) fn prepare_parent_for_write(
    dest_root: &Path,
    rel: &Path,
) -> Result<PathBuf, StoreError> {
    if let Some(parent) = rel.parent()
        && !parent.as_os_str().is_empty()
    {
        create_safe_dir_all(dest_root, parent)?;
    }
    let target = dest_root.join(rel);
    if fs::symlink_metadata(&target).is_ok() {
        return Err(StoreError::UnsafeArchiveEntry {
            entry: rel.display().to_string(),
            reason: "duplicate archive entry path".to_owned(),
        });
    }
    Ok(target)
}

pub(super) fn write_regular_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StoreError> {
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > MAX_EXTRACTED_BYTES {
        return Err(StoreError::ArchiveLimitExceeded {
            reason: format!("file exceeds {MAX_EXTRACTED_BYTES} byte limit"),
        });
    }
    let mut file = File::create(path).map_err(|err| StoreError::io(path, err))?;
    file.write_all(bytes)
        .map_err(|err| StoreError::io(path, err))?;
    apply_exec_mode(path, mode)?;
    file.sync_all().map_err(|err| StoreError::io(path, err))
}

pub(super) fn apply_exec_mode(path: &Path, raw_mode: u32) -> Result<(), StoreError> {
    let mode = if raw_mode & 0o111 != 0 { 0o755 } else { 0o644 };
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|err| StoreError::io(path, err))
}

pub(super) fn copy_bounded<R: io::Read, W: io::Write>(
    reader: &mut R,
    writer: &mut W,
    total_bytes: &mut u64,
    dest_path: &Path,
) -> Result<(), StoreError> {
    let mut buf = vec![0_u8; COPY_BUF_LEN];
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|err| StoreError::io(dest_path, err))?;
        if read == 0 {
            break;
        }
        let chunk_len = u64::try_from(read).unwrap_or(u64::MAX);
        *total_bytes = total_bytes.saturating_add(chunk_len);
        if *total_bytes > MAX_EXTRACTED_BYTES {
            return Err(StoreError::ArchiveLimitExceeded {
                reason: format!("extracted payload exceeds {MAX_EXTRACTED_BYTES} bytes"),
            });
        }
        let chunk = buf.get(..read).unwrap_or_default();
        writer
            .write_all(chunk)
            .map_err(|err| StoreError::io(dest_path, err))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
