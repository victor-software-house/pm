//! Safe archive and directory ingestion into the BLAKE3 store.

use std::fs::{self, File};
use std::io::{self, Cursor, Read as _, Seek, Write as _};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Component, Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use tar::{Archive as TarArchive, EntryType};
use unixd_os::lock::KeyLockGuard;
use zip::ZipArchive;

use crate::error::StoreError;
use crate::hash::{fsync_dir, hash_tree, remove_readonly_tree, set_tree_readonly};
use crate::paths::StorePaths;

const MAX_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 100_000;
const COPY_BUF_LEN: usize = 64 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Archive container format accepted by `pm-store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// Gzip-compressed POSIX tar archive (`.tar.gz`, `.tgz`).
    TarGz,
    /// Uncompressed POSIX tar archive (`.tar`).
    Tar,
    /// Zip archive (`.zip`).
    Zip,
    /// Single raw file (stored directly as one read-only file).
    RawFile,
}

impl ArchiveFormat {
    /// Detects format from filename suffix and magic bytes.
    #[must_use]
    pub fn detect(name: &str, head: &[u8]) -> Self {
        if head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b {
            return Self::TarGz;
        }
        if head.len() >= 4 && head[0..4] == [b'P', b'K', 0x03, 0x04] {
            return Self::Zip;
        }
        if head.len() >= 262 && &head[257..262] == b"ustar" {
            return Self::Tar;
        }
        let path = Path::new(name);
        let ext = path.extension().and_then(|raw| raw.to_str());
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("tgz")) {
            return Self::TarGz;
        }
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("gz"))
            && path
                .file_stem()
                .and_then(|stem| Path::new(stem).extension())
                .and_then(|raw| raw.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("tar"))
        {
            return Self::TarGz;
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

/// Controls stripping one shared top folder on archive extract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripPrefix {
    /// Strip one shared top folder when it is the sole entry.
    Auto,
    /// Keep archive paths unchanged.
    Keep,
}

/// Whether a store commit wrote a fresh tree or reused an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
/// Returns [`StoreError`] on unsafe entries, limit breaches, archive parse
/// errors, lock errors, or filesystem errors.
pub fn ingest_archive_bytes(
    paths: &StorePaths,
    bytes: &[u8],
    format: ArchiveFormat,
    strip: StripPrefix,
) -> Result<StoredTree, StoreError> {
    paths.ensure_dirs()?;
    let mut stage = StagingDir::create(&paths.staging)?;

    let payload = match format {
        ArchiveFormat::RawFile => {
            let file_path = stage.path().join("payload");
            write_regular_file(&file_path, bytes, 0o644)?;
            file_path
        }
        ArchiveFormat::TarGz => {
            let extract_root = stage.path().join("tree");
            fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
            let decoder = GzDecoder::new(Cursor::new(bytes));
            extract_tar_stream(decoder, &extract_root)?;
            resolve_stripped_root(&extract_root, strip)?
        }
        ArchiveFormat::Tar => {
            let extract_root = stage.path().join("tree");
            fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
            extract_tar_stream(Cursor::new(bytes), &extract_root)?;
            resolve_stripped_root(&extract_root, strip)?
        }
        ArchiveFormat::Zip => {
            let extract_root = stage.path().join("tree");
            fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
            extract_zip_reader(Cursor::new(bytes), &extract_root)?;
            resolve_stripped_root(&extract_root, strip)?
        }
    };

    commit_staged_payload(paths, &payload, &mut stage)
}

/// Extracts `archive_path` in `format` into staging and commits to the store.
///
/// # Errors
///
/// Returns [`StoreError`] on read errors, unsafe entries, limit breaches, lock
/// errors, or filesystem errors.
pub fn ingest_archive_file(
    paths: &StorePaths,
    archive_path: &Path,
    format: ArchiveFormat,
    strip: StripPrefix,
) -> Result<StoredTree, StoreError> {
    paths.ensure_dirs()?;
    let mut stage = StagingDir::create(&paths.staging)?;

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
            let extract_root = stage.path().join("tree");
            fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
            let file = File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
            extract_tar_stream(GzDecoder::new(file), &extract_root)?;
            resolve_stripped_root(&extract_root, strip)?
        }
        ArchiveFormat::Tar => {
            let extract_root = stage.path().join("tree");
            fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
            let file = File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
            extract_tar_stream(file, &extract_root)?;
            resolve_stripped_root(&extract_root, strip)?
        }
        ArchiveFormat::Zip => {
            let extract_root = stage.path().join("tree");
            fs::create_dir(&extract_root).map_err(|err| StoreError::io(&extract_root, err))?;
            let file = File::open(archive_path).map_err(|err| StoreError::io(archive_path, err))?;
            extract_zip_reader(file, &extract_root)?;
            resolve_stripped_root(&extract_root, strip)?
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
    set_tree_readonly(payload)?;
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
    fsync_dir(&paths.store)?;
    stage.mark_moved();

    Ok(StoredTree {
        tree_blake3,
        path: final_path,
        outcome: CommitOutcome::Created,
    })
}

fn resolve_stripped_root(extract_root: &Path, strip: StripPrefix) -> Result<PathBuf, StoreError> {
    if strip == StripPrefix::Keep {
        return Ok(extract_root.to_path_buf());
    }
    let mut names = Vec::new();
    let iter = fs::read_dir(extract_root).map_err(|err| StoreError::io(extract_root, err))?;
    for entry in iter {
        let entry = entry.map_err(|err| StoreError::io(extract_root, err))?;
        names.push(entry.path());
    }
    if names.len() == 1 {
        let sole = &names[0];
        let meta = fs::symlink_metadata(sole).map_err(|err| StoreError::io(sole, err))?;
        if meta.file_type().is_dir() {
            return Ok(sole.clone());
        }
    }
    Ok(extract_root.to_path_buf())
}

fn extract_tar_stream<R: io::Read>(reader: R, dest_root: &Path) -> Result<(), StoreError> {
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

        match entry_type {
            EntryType::Directory => {
                create_safe_dir_all(dest_root, &rel)?;
            }
            EntryType::Regular | EntryType::Continuous => {
                let target = prepare_parent_for_write(dest_root, &rel)?;
                let mut out = File::create(&target).map_err(|err| StoreError::io(&target, err))?;
                copy_bounded(&mut entry, &mut out, &mut budget.bytes, &target)?;
                apply_exec_mode(&target, mode)?;
                out.sync_all().map_err(|err| StoreError::io(&target, err))?;
            }
            EntryType::Symlink => {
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
                symlink(link_target.as_ref(), &target)
                    .map_err(|err| StoreError::io(&target, err))?;
            }
            EntryType::Link => {
                return Err(StoreError::UnsafeArchiveEntry {
                    entry: raw_display,
                    reason: "hardlinks are not permitted in archives".to_owned(),
                });
            }
            EntryType::XHeader
            | EntryType::XGlobalHeader
            | EntryType::GNULongName
            | EntryType::GNULongLink => {}
            EntryType::Char | EntryType::Block | EntryType::Fifo | EntryType::GNUSparse => {
                return Err(StoreError::UnsafeArchiveEntry {
                    entry: raw_display,
                    reason: format!("special tar entry type {entry_type:?} is not permitted"),
                });
            }
            _ => {
                return Err(StoreError::UnsafeArchiveEntry {
                    entry: raw_display,
                    reason: format!("unsupported tar entry type {entry_type:?}"),
                });
            }
        }
    }
    Ok(())
}

fn extract_zip_reader<R: io::Read + Seek>(reader: R, dest_root: &Path) -> Result<(), StoreError> {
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

fn copy_dir_safe(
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

fn sanitize_archive_path(path: &Path, raw: &str) -> Result<Option<PathBuf>, StoreError> {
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

fn validate_safe_symlink(entry_rel: &Path, target: &Path, raw: &str) -> Result<(), StoreError> {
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

fn create_safe_dir_all(dest_root: &Path, rel: &Path) -> Result<(), StoreError> {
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
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&cur).map_err(|io_err| StoreError::io(&cur, io_err))?;
                }
                Err(err) => return Err(StoreError::io(&cur, err)),
            }
        }
    }
    Ok(())
}

fn prepare_parent_for_write(dest_root: &Path, rel: &Path) -> Result<PathBuf, StoreError> {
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

fn write_regular_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StoreError> {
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

fn apply_exec_mode(path: &Path, raw_mode: u32) -> Result<(), StoreError> {
    let mode = if raw_mode & 0o111 != 0 { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| StoreError::io(path, err))
}

fn copy_bounded<R: io::Read, W: io::Write>(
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
        writer
            .write_all(&buf[..read])
            .map_err(|err| StoreError::io(dest_path, err))?;
    }
    Ok(())
}

struct ExtractBudget {
    entries: usize,
    bytes: u64,
}

impl ExtractBudget {
    const fn new() -> Self {
        Self {
            entries: 0,
            bytes: 0,
        }
    }

    fn count_entry(&mut self) -> Result<(), StoreError> {
        self.entries = self.entries.saturating_add(1);
        if self.entries > MAX_ARCHIVE_ENTRIES {
            return Err(StoreError::ArchiveLimitExceeded {
                reason: format!("archive exceeds {MAX_ARCHIVE_ENTRIES} entries"),
            });
        }
        Ok(())
    }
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
