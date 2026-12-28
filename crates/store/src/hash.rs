//! BLAKE3 tree hashing, verification, read-only modes, and size walks.

use std::{
    fs::{self, File, Permissions},
    io::{ErrorKind, Read as _},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use blake3::Hasher;
use unixd_os::private::sync_dir;

use crate::{error::StoreError, paths::StorePaths};

const HASH_DOMAIN: &[u8] = b"pm-tree-v1\0";
const READ_BUF_LEN: usize = 64 * 1024;

/// Computes the 64-hex BLAKE3 hash of a file or dir tree.
///
/// The hash covers sorted POSIX relative paths, entry types, the executable
/// bit, symlink targets, and file bytes. Timestamps and owners are ignored.
///
/// # Errors
///
/// Returns [`StoreError::Io`] or [`StoreError::UnsupportedEntry`].
pub fn hash_tree(root: &Path) -> Result<String, StoreError> {
    let meta = fs::symlink_metadata(root).map_err(|err| StoreError::io(root, err))?;
    let mut hasher = Hasher::new();
    hasher.update(HASH_DOMAIN);

    if meta.file_type().is_file() {
        hasher.update(b"F\0");
        hash_file_contents(&mut hasher, root, &meta)?;
        return Ok(hasher.finalize().to_hex().to_string());
    }

    if meta.file_type().is_dir() {
        hasher.update(b"D\0");
        let mut entries = Vec::new();
        collect_sorted_entries(root, Path::new(""), &mut entries)?;
        entries.sort_by(|left, right| left.0.cmp(&right.0));

        for (rel, full) in entries {
            hash_entry(&mut hasher, &rel, &full)?;
        }
        return Ok(hasher.finalize().to_hex().to_string());
    }

    Err(StoreError::UnsupportedEntry {
        path: root.to_path_buf(),
    })
}

/// Checks that `expected_blake3` exists in the store and matches its hash.
///
/// # Errors
///
/// Returns [`StoreError::TreeNotFound`], [`StoreError::HashMismatch`], or
/// [`StoreError::Io`].
pub fn verify_tree(paths: &StorePaths, expected_blake3: &str) -> Result<PathBuf, StoreError> {
    let path = paths.tree_path(expected_blake3);
    if fs::symlink_metadata(&path).is_err() {
        return Err(StoreError::TreeNotFound {
            tree_blake3: expected_blake3.to_owned(),
        });
    }
    let found = hash_tree(&path)?;
    if found != expected_blake3 {
        return Err(StoreError::HashMismatch {
            path,
            expected: expected_blake3.to_owned(),
            found,
        });
    }
    Ok(path)
}

/// Sums regular file bytes in `root` without following symlinks.
///
/// # Errors
///
/// Returns [`StoreError::Io`] if metadata or directory reads fail.
pub fn tree_size_bytes(root: &Path) -> Result<u64, StoreError> {
    let meta = fs::symlink_metadata(root).map_err(|err| StoreError::io(root, err))?;
    if meta.file_type().is_file() {
        return Ok(meta.len());
    }
    if !meta.file_type().is_dir() {
        return Ok(0);
    }

    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let iter = fs::read_dir(&dir).map_err(|err| StoreError::io(&dir, err))?;
        for entry in iter {
            let entry = entry.map_err(|err| StoreError::io(&dir, err))?;
            let path = entry.path();
            let entry_meta =
                fs::symlink_metadata(&path).map_err(|err| StoreError::io(&path, err))?;
            if entry_meta.file_type().is_file() {
                total = total.saturating_add(entry_meta.len());
            } else if entry_meta.file_type().is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(total)
}

/// Applies read-only modes (`0444` files, `0555` executables and dirs)
/// bottom-up so writes complete before dirs lose write permission.
///
/// # Errors
///
/// Returns [`StoreError::Io`] if reading metadata or chmod fails.
pub fn set_tree_readonly(root: &Path) -> Result<(), StoreError> {
    set_tree_readonly_contents(root)?;
    set_root_readonly(root)
}

/// Applies read-only modes to files and nested subdirs while leaving a root
/// dir writable until after cross-directory `rename(2)` completes on Linux.
pub(crate) fn set_tree_readonly_contents(root: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(root).map_err(|err| StoreError::io(root, err))?;
    let ft = meta.file_type();
    match (ft.is_symlink(), ft.is_file(), ft.is_dir()) {
        (true, _, _) => Ok(()),
        (false, true, _) => {
            let mode = normalized_file_mode(&meta);
            fs::set_permissions(root, Permissions::from_mode(mode))
                .map_err(|err| StoreError::io(root, err))
        }
        (false, false, false) => Err(StoreError::UnsupportedEntry {
            path: root.to_path_buf(),
        }),
        (false, false, true) => {
            let mut subdirs = Vec::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                if dir != root {
                    subdirs.push(dir.clone());
                }
                let iter = fs::read_dir(&dir).map_err(|err| StoreError::io(&dir, err))?;
                for entry in iter {
                    let entry = entry.map_err(|err| StoreError::io(&dir, err))?;
                    let path = entry.path();
                    let entry_meta =
                        fs::symlink_metadata(&path).map_err(|err| StoreError::io(&path, err))?;
                    if entry_meta.file_type().is_dir() {
                        stack.push(path);
                    } else if entry_meta.file_type().is_file() {
                        let mode = normalized_file_mode(&entry_meta);
                        fs::set_permissions(&path, Permissions::from_mode(mode))
                            .map_err(|err| StoreError::io(&path, err))?;
                    }
                }
            }

            for dir in subdirs.into_iter().rev() {
                fs::set_permissions(&dir, Permissions::from_mode(0o555))
                    .map_err(|err| StoreError::io(&dir, err))?;
            }
            Ok(())
        }
    }
}

/// Locks down the root directory itself to `0555` after `rename(2)`.
pub(crate) fn set_root_readonly(root: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(root).map_err(|err| StoreError::io(root, err))?;
    if meta.file_type().is_dir() {
        fs::set_permissions(root, Permissions::from_mode(0o555))
            .map_err(|err| StoreError::io(root, err))?;
    }
    Ok(())
}

/// Makes a read-only store or staging tree writable and removes it.
///
/// # Errors
///
/// Returns [`StoreError::Io`] if chmod or removal fails.
pub fn remove_readonly_tree(root: &Path) -> Result<(), StoreError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(StoreError::io(root, err)),
    };

    if meta.file_type().is_file() || meta.file_type().is_symlink() {
        if meta.file_type().is_file() {
            let _ = fs::set_permissions(root, Permissions::from_mode(0o644));
        }
        fs::remove_file(root).map_err(|err| StoreError::io(root, err))?;
        return Ok(());
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = fs::set_permissions(&dir, Permissions::from_mode(0o755));
        let iter = fs::read_dir(&dir).map_err(|err| StoreError::io(&dir, err))?;
        for entry in iter {
            let entry = entry.map_err(|err| StoreError::io(&dir, err))?;
            let path = entry.path();
            let entry_meta =
                fs::symlink_metadata(&path).map_err(|err| StoreError::io(&path, err))?;
            if entry_meta.file_type().is_dir() {
                stack.push(path);
            } else if entry_meta.file_type().is_file() {
                let _ = fs::set_permissions(&path, Permissions::from_mode(0o644));
            }
        }
    }

    fs::remove_dir_all(root).map_err(|err| StoreError::io(root, err))
}

pub(crate) fn fsync_dir(dir: &Path) -> Result<(), StoreError> {
    sync_dir(dir).map_err(|err| StoreError::io(dir, err))
}

fn normalized_file_mode(meta: &fs::Metadata) -> u32 {
    if meta.permissions().mode() & 0o111 != 0 { 0o555 } else { 0o444 }
}

fn collect_sorted_entries(
    base: &Path,
    rel_prefix: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), StoreError> {
    let dir = base.join(rel_prefix);
    let iter = fs::read_dir(&dir).map_err(|err| StoreError::io(&dir, err))?;
    let mut children = Vec::new();
    for entry in iter {
        let entry = entry.map_err(|err| StoreError::io(&dir, err))?;
        children.push(entry.file_name());
    }
    children.sort();

    for name in children {
        let rel_path = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let full = base.join(&rel_path);
        let rel_utf8 = rel_path
            .to_str()
            .ok_or_else(|| StoreError::UnsupportedEntry { path: full.clone() })?
            .to_owned();
        let meta = fs::symlink_metadata(&full).map_err(|err| StoreError::io(&full, err))?;
        out.push((rel_utf8, full));
        if meta.file_type().is_dir() {
            collect_sorted_entries(base, &rel_path, out)?;
        }
    }
    Ok(())
}

fn hash_entry(hasher: &mut Hasher, rel: &str, full: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(full).map_err(|err| StoreError::io(full, err))?;
    let ft = meta.file_type();
    match (ft.is_file(), ft.is_dir(), ft.is_symlink()) {
        (true, _, _) => {
            hasher.update(b"f\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hash_file_contents(hasher, full, &meta)
        }
        (false, true, _) => {
            hasher.update(b"d\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            Ok(())
        }
        (false, false, true) => {
            let target = fs::read_link(full).map_err(|err| StoreError::io(full, err))?;
            hasher.update(b"l\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update(target.as_os_str().as_encoded_bytes());
            hasher.update(b"\0");
            Ok(())
        }
        (false, false, false) => Err(StoreError::UnsupportedEntry {
            path: full.to_path_buf(),
        }),
    }
}

fn hash_file_contents(
    hasher: &mut Hasher,
    path: &Path,
    meta: &fs::Metadata,
) -> Result<(), StoreError> {
    let exec_flag: &[u8] = if meta.permissions().mode() & 0o111 != 0 { b"1" } else { b"0" };
    hasher.update(exec_flag);
    hasher.update(b"\0");
    hasher.update(&meta.len().to_le_bytes());

    let mut file = File::open(path).map_err(|err| StoreError::io(path, err))?;
    let mut buf = vec![0_u8; READ_BUF_LEN];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| StoreError::io(path, err))?;
        if read == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..read) {
            hasher.update(chunk);
        }
    }
    Ok(())
}
