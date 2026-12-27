//! Concrete archive and directory readers (`tar`, `tar.gz`, `tar.zst`,
//! `tar.xz`, `zip`, local dir).

use std::fs::{self, File};
#[cfg(any(feature = "tar", feature = "zip"))]
use std::io;
#[cfg(feature = "zip")]
use std::io::Read as _;
#[cfg(feature = "zip")]
use std::io::Seek;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use bok::EnumStr;
#[cfg(feature = "tar")]
use tar::Archive as TarArchive;
#[cfg(feature = "zip")]
use zip::ZipArchive;

#[cfg(any(feature = "tar", feature = "zip"))]
use super::safety::sanitize_archive_path;
use super::safety::{
    ExtractBudget, apply_exec_mode, copy_bounded, create_safe_dir_all, prepare_parent_for_write,
    validate_safe_symlink,
};
use crate::error::StoreError;

/// Archive container format accepted by `pm-store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum ArchiveFormat {
    /// Gzip-compressed POSIX tar archive (`.tar.gz`, `.tgz`).
    TarGz,
    /// Zstandard-compressed POSIX tar archive (`.tar.zst`, `.tzst`).
    TarZst,
    /// Compressed `.tar.xz` or `.txz` POSIX tar archive.
    TarXz,
    /// Uncompressed POSIX tar archive (`.tar`).
    Tar,
    /// Zip archive (`.zip`).
    Zip,
    /// Single raw file (stored directly as one read-only file).
    RawFile,
}

impl ArchiveFormat {
    /// Detects format from magic bytes first, then filename suffix.
    #[must_use]
    pub fn detect(name: &str, head: &[u8]) -> Self {
        if head.starts_with(&[0x1f, 0x8b]) {
            return Self::TarGz;
        }
        if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            return Self::TarZst;
        }
        if head.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
            return Self::TarXz;
        }
        if head.starts_with(&[b'P', b'K', 0x03, 0x04]) {
            return Self::Zip;
        }
        if head.get(257..262) == Some(b"ustar") {
            return Self::Tar;
        }
        let path = Path::new(name);
        let ext = path.extension().and_then(|raw| raw.to_str());
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("tgz")) || has_tar_ext(path, ext, "gz") {
            return Self::TarGz;
        }
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("tzst")) || has_tar_ext(path, ext, "zst") {
            return Self::TarZst;
        }
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("txz")) || has_tar_ext(path, ext, "xz") {
            return Self::TarXz;
        }
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("tar")) {
            return Self::Tar;
        }
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("zip")) {
            return Self::Zip;
        }
        Self::RawFile
    }
}

fn has_tar_ext(path: &Path, ext: Option<&str>, suffix: &str) -> bool {
    ext.is_some_and(|e| e.eq_ignore_ascii_case(suffix))
        && path
            .file_stem()
            .and_then(|stem| Path::new(stem).extension())
            .and_then(|raw| raw.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tar"))
}

#[cfg(feature = "tar")]
pub(super) fn extract_tar_stream<R: io::Read>(
    reader: R,
    dest_root: &Path,
) -> Result<(), StoreError> {
    let mut archive = TarArchive::new(reader);
    let mut budget = ExtractBudget::new();
    let entries = archive
        .entries()
        .map_err(|err| StoreError::InvalidArchive {
            reason: err.to_string(),
        })?;

    for raw_entry in entries {
        let mut entry = raw_entry.map_err(|err| StoreError::InvalidArchive {
            reason: err.to_string(),
        })?;
        budget.count_entry()?;

        let entry_path = entry.path().map_err(|err| StoreError::InvalidArchive {
            reason: err.to_string(),
        })?;
        let raw_display = entry_path.display().to_string();
        let Some(rel) = sanitize_archive_path(&entry_path, &raw_display)? else {
            continue;
        };
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644);

        if entry_type.is_dir() {
            create_safe_dir_all(dest_root, &rel)?;
        } else if entry_type.is_file() || entry_type.is_contiguous() {
            let target = prepare_parent_for_write(dest_root, &rel)?;
            let mut out = File::create(&target).map_err(|err| StoreError::io(&target, err))?;
            copy_bounded(&mut entry, &mut out, &mut budget.bytes, &target)?;
            apply_exec_mode(&target, mode)?;
            out.sync_all().map_err(|err| StoreError::io(&target, err))?;
        } else if entry_type.is_symlink() {
            let link_target = entry
                .link_name()
                .map_err(|err| StoreError::InvalidArchive {
                    reason: err.to_string(),
                })?
                .ok_or_else(|| StoreError::UnsafeArchiveEntry {
                    entry: raw_display.clone(),
                    reason: "symlink entry has no target".to_owned(),
                })?;
            validate_safe_symlink(&rel, &link_target, &raw_display)?;
            let target = prepare_parent_for_write(dest_root, &rel)?;
            symlink(link_target.as_ref(), &target).map_err(|err| StoreError::io(&target, err))?;
        } else if entry_type.is_hard_link() {
            return Err(StoreError::UnsafeArchiveEntry {
                entry: raw_display,
                reason: "hardlinks are not permitted in archives".to_owned(),
            });
        } else if entry_type.is_pax_local_extensions()
            || entry_type.is_pax_global_extensions()
            || entry_type.is_gnu_longname()
            || entry_type.is_gnu_longlink()
        {
            // Skip archive metadata headers.
        } else {
            return Err(StoreError::UnsafeArchiveEntry {
                entry: raw_display,
                reason: format!("unsupported tar entry type {entry_type:?}"),
            });
        }
    }
    Ok(())
}

#[cfg(feature = "zip")]
pub(super) fn extract_zip_reader<R: io::Read + Seek>(
    reader: R,
    dest_root: &Path,
) -> Result<(), StoreError> {
    let mut archive = ZipArchive::new(reader).map_err(|err| StoreError::InvalidArchive {
        reason: err.to_string(),
    })?;
    let mut budget = ExtractBudget::new();

    for index in 0..archive.len() {
        budget.count_entry()?;
        let mut entry = archive
            .by_index(index)
            .map_err(|err| StoreError::InvalidArchive {
                reason: err.to_string(),
            })?;
        let raw_name = entry
            .name()
            .map_err(|err| StoreError::InvalidArchive {
                reason: err.to_string(),
            })?
            .into_owned();
        let Some(rel) = sanitize_archive_path(Path::new(&raw_name), &raw_name)? else {
            continue;
        };

        let unix_mode = entry.unix_mode().unwrap_or(0o644);
        let mode_type_bits = unix_mode & 0o170_000;

        if entry.is_dir() {
            create_safe_dir_all(dest_root, &rel)?;
        } else if mode_type_bits == 0o120_000 {
            let mut link_bytes = Vec::new();
            entry
                .read_to_end(&mut link_bytes)
                .map_err(|err| StoreError::InvalidArchive {
                    reason: err.to_string(),
                })?;
            let link_str =
                String::from_utf8(link_bytes).map_err(|err| StoreError::UnsafeArchiveEntry {
                    entry: raw_name.clone(),
                    reason: format!("zip symlink target is not valid UTF-8: {err}"),
                })?;
            let link_path = Path::new(&link_str);
            validate_safe_symlink(&rel, link_path, &raw_name)?;
            let target = prepare_parent_for_write(dest_root, &rel)?;
            symlink(link_path, &target).map_err(|err| StoreError::io(&target, err))?;
        } else if mode_type_bits == 0 || mode_type_bits == 0o100_000 {
            let target = prepare_parent_for_write(dest_root, &rel)?;
            let mut out = File::create(&target).map_err(|err| StoreError::io(&target, err))?;
            copy_bounded(&mut entry, &mut out, &mut budget.bytes, &target)?;
            apply_exec_mode(&target, unix_mode)?;
            out.sync_all().map_err(|err| StoreError::io(&target, err))?;
        } else {
            return Err(StoreError::UnsafeArchiveEntry {
                entry: raw_name,
                reason: format!("unsupported zip file mode {unix_mode:#o}"),
            });
        }
    }
    Ok(())
}

pub(super) fn copy_dir_safe(
    source_root: &Path,
    rel_prefix: &Path,
    dest_root: &Path,
    budget: &mut ExtractBudget,
) -> Result<(), StoreError> {
    let cur_src = source_root.join(rel_prefix);
    let iter = fs::read_dir(&cur_src).map_err(|err| StoreError::io(&cur_src, err))?;
    let mut names = Vec::new();
    for entry in iter {
        let entry = entry.map_err(|err| StoreError::io(&cur_src, err))?;
        names.push(entry.file_name());
    }
    names.sort();

    for name in names {
        budget.count_entry()?;
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let src_path = source_root.join(&rel);
        let meta = fs::symlink_metadata(&src_path).map_err(|err| StoreError::io(&src_path, err))?;

        if meta.file_type().is_dir() {
            create_safe_dir_all(dest_root, &rel)?;
            copy_dir_safe(source_root, &rel, dest_root, budget)?;
        } else if meta.file_type().is_file() {
            let target = prepare_parent_for_write(dest_root, &rel)?;
            let mut src = File::open(&src_path).map_err(|err| StoreError::io(&src_path, err))?;
            let mut dst = File::create(&target).map_err(|err| StoreError::io(&target, err))?;
            copy_bounded(&mut src, &mut dst, &mut budget.bytes, &target)?;
            apply_exec_mode(&target, meta.permissions().mode())?;
            dst.sync_all().map_err(|err| StoreError::io(&target, err))?;
        } else if meta.file_type().is_symlink() {
            let link_target =
                fs::read_link(&src_path).map_err(|err| StoreError::io(&src_path, err))?;
            let display = rel.display().to_string();
            validate_safe_symlink(&rel, &link_target, &display)?;
            let target = prepare_parent_for_write(dest_root, &rel)?;
            symlink(&link_target, &target).map_err(|err| StoreError::io(&target, err))?;
        } else {
            return Err(StoreError::UnsupportedEntry { path: src_path });
        }
    }
    Ok(())
}
