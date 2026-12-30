//! Pure-Rust full-SHA Git fetcher backed by `gix`.
//!
//! Fetches into a temp bare repo with no external `git` spawn.
//! Checks the 40-hex commit ID and writes its tree to a staging dir.
//! Rejects traversal and `.git` entries, caps depth and bytes, and stores via
//! [`TreeStore::ingest_directory`].

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fmt,
    fs::{self, OpenOptions, Permissions},
    io::Write as _,
    num::NonZeroU32,
    os::unix::{
        ffi::OsStrExt as _,
        fs::{PermissionsExt as _, symlink},
    },
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use gix::{
    ObjectId, Repository, Tree,
    bstr::ByteSlice as _,
    hash::oid as GixOid,
    objs::tree::EntryKind,
    progress::Discard,
    protocol::handshake::Ref as HandshakeRef,
    remote::{
        Direction,
        fetch::{Shallow, Tags},
        ref_map::Options as RefMapOptions,
    },
};
use pm_core::{LockedPackage, PackageSource, ResolvedPackage, is_valid_git_commit_sha};
use pm_store::{StoredTree, TreeStore};
use tempfile::TempDir;

use crate::{
    error::FetchError,
    fetcher::{FetchContext, FetchedPackage, LatestVersion, PinPolicy, SourceFetcher},
    mirror::MirrorConfig,
    transport::MAX_ARTIFACT_BYTES,
};

const MAX_TREE_DEPTH: usize = 64;

/// Concrete [`SourceFetcher`] for `git:` sources.
#[derive(Debug, Default, Clone, Copy)]
pub struct GitFetcher;

impl SourceFetcher for GitFetcher {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        _previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        let PackageSource::Git { url } = &pkg.source else {
            return Err(FetchError::GitCommand {
                url: pkg.raw_source.clone(),
                command: "dispatch".to_owned(),
                reason: "expected a git: package source".to_owned(),
            });
        };
        let rev = match pkg.rev.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            Some(explicit) => explicit,
            None => match ctx.options.pin_policy {
                PinPolicy::Locked => {
                    return Err(FetchError::GitUnpinned {
                        url: url.clone(),
                        rev: String::new(),
                    });
                }
                PinPolicy::AllowResolve => "HEAD",
            },
        };
        let fetched = fetch_git(
            ctx.store,
            url,
            rev,
            ctx.options.pin_policy,
            ctx.options.mirror,
        )?;
        let locked = LockedPackage::builder()
            .source(pkg.raw_source.clone())
            .version(fetched.commit_sha)
            .projection(pkg.projection.name.clone())
            .mount(pkg.mount.clone())
            .maybe_resource(pkg.resource.clone())
            .maybe_subpath(pkg.subpath.clone())
            .tree_blake3(fetched.stored.tree_blake3.clone())
            .dependencies(pkg.dependencies.clone())
            .build()
            .with_strip_prefix(pkg.strip_prefix);
        Ok(FetchedPackage {
            stored: fetched.stored,
            locked,
        })
    }

    fn latest(
        &self,
        pkg: &ResolvedPackage,
        _previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        let PackageSource::Git { url } = &pkg.source else {
            return Err(FetchError::GitCommand {
                url: pkg.raw_source.clone(),
                command: "latest".to_owned(),
                reason: "expected a git: package source".to_owned(),
            });
        };
        let rev = match pkg.rev.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            Some(explicit) if is_valid_git_commit_sha(explicit) => {
                return Ok(LatestVersion::Pinned);
            }
            Some(explicit) => explicit,
            None => "HEAD",
        };
        let effective_url = ctx.options.mirror.rewrite(url);
        let sha = resolve_remote_ref(&effective_url, rev)?;
        Ok(LatestVersion::Resolved(sha))
    }
}

/// Result of fetching a verified Git commit into the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedGit {
    /// Stored read-only tree in `pm-store`.
    pub stored: StoredTree,
    /// Verified 40-char lowercase hex commit SHA.
    pub commit_sha: String,
}

/// Fetches `rev` from `url` via `gix`, checks the commit SHA, materializes its
/// tree into a temp directory, and commits it to `store`.
///
/// Under [`PinPolicy::Locked`], non-SHA refs (branches, tags, short hashes)
/// are rejected before touching the network or disk.
///
/// # Errors
///
/// Fails with [`FetchError::GitUnpinned`] when `policy` is
/// [`PinPolicy::Locked`] and `rev` is not a 40-hex commit SHA,
/// [`FetchError::GitCommand`] when `gix` fetch/verification fails,
/// [`FetchError::ResponseTooLarge`] when extracted bytes exceed
/// [`MAX_ARTIFACT_BYTES`], or [`FetchError::Store`] on ingestion errors.
pub fn fetch_git(
    store: &dyn TreeStore,
    url: &str,
    rev: &str,
    policy: PinPolicy,
    mirror: &MirrorConfig,
) -> Result<FetchedGit, FetchError> {
    let trimmed_rev = rev.trim();
    let effective_url = mirror.rewrite(url);

    let commit_sha = if is_valid_git_commit_sha(trimmed_rev) {
        trimmed_rev.to_owned()
    } else {
        match policy {
            PinPolicy::Locked => {
                return Err(FetchError::GitUnpinned {
                    url: url.to_owned(),
                    rev: trimmed_rev.to_owned(),
                });
            }
            PinPolicy::AllowResolve => resolve_remote_ref(&effective_url, trimmed_rev)?,
        }
    };

    let temp = TempDir::new().map_err(|err| FetchError::io(Path::new("<temp>"), err))?;
    let bare_dir = temp.path().join("repo.git");
    let repo = gix::init_bare(&bare_dir).map_err(|err| git_err(url, "init", err))?;

    fetch_commit_into_bare(&repo, &effective_url, &commit_sha)?;

    let target_oid =
        ObjectId::from_hex(commit_sha.as_bytes()).map_err(|err| FetchError::GitCommand {
            url: url.to_owned(),
            command: "verify".to_owned(),
            reason: err.to_string(),
        })?;
    let commit = repo
        .find_object(target_oid)
        .map_err(|err| git_err(url, "find_object", err))?
        .peel_to_commit()
        .map_err(|err| git_err(url, "peel_to_commit", err))?;
    let actual_sha = commit.id().to_string();
    if actual_sha != commit_sha {
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "verify".to_owned(),
            reason: format!("expected commit '{commit_sha}', resolved '{actual_sha}'"),
        });
    }

    let tree = commit.tree().map_err(|err| git_err(url, "tree", err))?;
    let stage_tree = temp.path().join("tree");
    fs::create_dir(&stage_tree).map_err(|err| FetchError::io(&stage_tree, err))?;
    let mut written_bytes = 0_u64;
    let mut pending_symlinks = Vec::new();
    materialize_tree(
        &repo,
        &tree,
        &stage_tree,
        url,
        0,
        &mut written_bytes,
        &mut pending_symlinks,
    )?;
    write_pending_symlinks(url, &pending_symlinks)?;

    let stored = store.ingest_directory(&stage_tree)?;
    Ok(FetchedGit { stored, commit_sha })
}

fn resolve_remote_ref(url: &str, rev: &str) -> Result<String, FetchError> {
    let temp = TempDir::new().map_err(|err| FetchError::io(Path::new("<temp>"), err))?;
    let repo =
        gix::init_bare(temp.path().join("ls.git")).map_err(|err| git_err(url, "init", err))?;
    let remote = repo
        .remote_at(url)
        .map_err(|err| git_err(url, "remote_at", err))?
        .with_fetch_tags(Tags::None);
    let connection = remote
        .connect(Direction::Fetch)
        .map_err(|err| git_err(url, "connect", err))?;
    let (ref_map, _) = connection
        .ref_map(Discard, RefMapOptions::default())
        .map_err(|err| git_err(url, "ref_map", err))?;

    let candidates = [
        rev.to_owned(),
        format!("refs/heads/{rev}"),
        format!("refs/tags/{rev}"),
    ];
    let mut matches: BTreeSet<ObjectId> = BTreeSet::new();
    for remote_ref in &ref_map.remote_refs {
        let (name, target, peeled) = match remote_ref {
            HandshakeRef::Direct {
                full_ref_name,
                object,
            }
            | HandshakeRef::Symbolic {
                full_ref_name,
                target: _,
                tag: _,
                object,
            } => (full_ref_name.as_bstr(), Some(*object), None),
            HandshakeRef::Peeled {
                full_ref_name,
                tag,
                object,
            } => (full_ref_name.as_bstr(), Some(*tag), Some(*object)),
            HandshakeRef::Unborn {
                full_ref_name: _,
                target: _,
            } => continue,
        };
        if candidates.iter().any(|cand| name == cand.as_bytes())
            && let Some(oid) = peeled.or(target)
        {
            matches.insert(oid);
        }
    }

    match matches.len() {
        0 => Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "ls-remote".to_owned(),
            reason: format!("remote ref '{rev}' not found"),
        }),
        1 => Ok(matches
            .into_iter()
            .next()
            .map_or_else(String::new, |oid| oid.to_string())),
        count => Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "ls-remote".to_owned(),
            reason: format!(
                "remote ref '{rev}' is ambiguous on remote (matched {count} commits); pass a full ref or commit SHA"
            ),
        }),
    }
}

fn fetch_commit_into_bare(
    repo: &Repository,
    url: &str,
    commit_sha: &str,
) -> Result<(), FetchError> {
    let target_spec = format!("+{commit_sha}:refs/pm/target");
    let shallow_ok = try_fetch(
        repo,
        url,
        &[target_spec.as_str()],
        Shallow::DepthAtRemote(NonZeroU32::MIN),
    );
    if shallow_ok.is_ok() {
        return Ok(());
    }
    try_fetch(
        repo,
        url,
        &[
            "+refs/heads/*:refs/remotes/origin/*",
            "+refs/tags/*:refs/tags/*",
        ],
        Shallow::NoChange,
    )
}

fn try_fetch(
    repo: &Repository,
    url: &str,
    refspecs: &[&str],
    shallow: Shallow,
) -> Result<(), FetchError> {
    let cancel = AtomicBool::new(false);
    let remote = repo
        .remote_at(url)
        .map_err(|err| git_err(url, "remote_at", err))?
        .with_fetch_tags(Tags::None)
        .with_refspecs(refspecs.iter().copied(), Direction::Fetch)
        .map_err(|err| git_err(url, "refspecs", err))?;
    let connection = remote
        .connect(Direction::Fetch)
        .map_err(|err| git_err(url, "connect", err))?;
    connection
        .prepare_fetch(Discard, RefMapOptions::default())
        .map_err(|err| git_err(url, "prepare_fetch", err))?
        .with_shallow(shallow)
        .receive(Discard, &cancel)
        .map_err(|err| git_err(url, "fetch", err))?;
    Ok(())
}

fn materialize_tree(
    repo: &Repository,
    tree: &Tree<'_>,
    dest: &Path,
    url: &str,
    depth: usize,
    written_bytes: &mut u64,
    pending_symlinks: &mut Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), FetchError> {
    if depth > MAX_TREE_DEPTH {
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "materialize".to_owned(),
            reason: format!("git tree exceeded max depth {MAX_TREE_DEPTH}"),
        });
    }

    let mut seen_exact: BTreeSet<Vec<u8>> = BTreeSet::new();

    for entry_res in tree.iter() {
        let entry = entry_res.map_err(|err| git_err(url, "tree_entry", err))?;
        let raw_name = entry.filename().as_bytes();
        if raw_name.is_empty()
            || raw_name == b"."
            || raw_name == b".."
            || raw_name == b".git"
            || raw_name.contains(&b'/')
            || raw_name.contains(&b'\\')
            || raw_name.contains(&0)
        {
            return Err(FetchError::GitCommand {
                url: url.to_owned(),
                command: "materialize".to_owned(),
                reason: format!(
                    "unsafe git tree entry name '{}'",
                    entry.filename().to_str_lossy()
                ),
            });
        }
        if !seen_exact.insert(raw_name.to_vec()) {
            return Err(FetchError::GitCommand {
                url: url.to_owned(),
                command: "materialize".to_owned(),
                reason: format!(
                    "duplicate git tree entry '{}'",
                    entry.filename().to_str_lossy()
                ),
            });
        }
        let target = dest.join(OsStr::from_bytes(raw_name));
        match entry.mode().kind() {
            EntryKind::Tree => {
                fs::create_dir(&target).map_err(|err| FetchError::io(&target, err))?;
                let child = repo
                    .find_tree(entry.oid())
                    .map_err(|err| git_err(url, "find_tree", err))?;
                materialize_tree(
                    repo,
                    &child,
                    &target,
                    url,
                    depth + 1,
                    written_bytes,
                    pending_symlinks,
                )?;
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                let mode =
                    if entry.mode().kind() == EntryKind::BlobExecutable { 0o755 } else { 0o644 };
                write_blob_file(repo, entry.oid(), &target, url, mode, written_bytes)?;
            }
            EntryKind::Link => {
                let blob = repo
                    .find_blob(entry.oid())
                    .map_err(|err| git_err(url, "find_blob", err))?;
                if blob.data.contains(&0) {
                    return Err(FetchError::GitCommand {
                        url: url.to_owned(),
                        command: "materialize".to_owned(),
                        reason: format!(
                            "git symlink '{}' contains NUL byte",
                            entry.filename().to_str_lossy()
                        ),
                    });
                }
                pending_symlinks.push((target, blob.data.clone()));
            }
            EntryKind::Commit => {
                // Skip submodule gitlink entries rather than fetching nested
                // repos.
            }
        }
    }
    Ok(())
}

fn write_blob_file(
    repo: &Repository,
    oid: &GixOid,
    target: &Path,
    url: &str,
    mode: u32,
    written_bytes: &mut u64,
) -> Result<(), FetchError> {
    let blob = repo
        .find_blob(oid)
        .map_err(|err| git_err(url, "find_blob", err))?;
    let next_total =
        written_bytes.saturating_add(u64::try_from(blob.data.len()).unwrap_or(u64::MAX));
    if next_total > MAX_ARTIFACT_BYTES {
        return Err(FetchError::ResponseTooLarge {
            url: url.to_owned(),
            limit: MAX_ARTIFACT_BYTES,
        });
    }
    *written_bytes = next_total;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(|err| FetchError::io(target, err))?;
    file.write_all(&blob.data)
        .map_err(|err| FetchError::io(target, err))?;
    file.set_permissions(Permissions::from_mode(mode))
        .map_err(|err| FetchError::io(target, err))
}

fn write_pending_symlinks(url: &str, links: &[(PathBuf, Vec<u8>)]) -> Result<(), FetchError> {
    for (target, raw_link) in links {
        if fs::symlink_metadata(target).is_ok() {
            return Err(FetchError::GitCommand {
                url: url.to_owned(),
                command: "materialize".to_owned(),
                reason: format!("symlink path '{}' already exists", target.display()),
            });
        }
        symlink(OsStr::from_bytes(raw_link), target).map_err(|err| FetchError::io(target, err))?;
    }
    Ok(())
}

fn git_err(url: &str, command: &str, err: impl fmt::Display) -> FetchError {
    FetchError::GitCommand {
        url: url.to_owned(),
        command: command.to_owned(),
        reason: err.to_string(),
    }
}

#[cfg(test)]
mod tests;
