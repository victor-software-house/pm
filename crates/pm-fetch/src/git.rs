//! Pure-Rust full-SHA Git fetcher backed by `gix`.
//!
//! Fetches into a temp bare repo with no external `git` spawn.
//! Checks the 40-hex commit ID and writes its tree to a staging dir.
//! Rejects traversal and `.git` entries, caps depth and bytes, and stores via
//! [`TreeStore::ingest_directory`].

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use gix::bstr::ByteSlice as _;
use gix::objs::tree::EntryKind;
use gix::progress::Discard;
use gix::protocol::handshake::Ref as HandshakeRef;
use gix::remote::Direction;
use gix::remote::fetch::{Shallow, Tags};
use gix::remote::ref_map::Options as RefMapOptions;
use gix::{ObjectId, Repository, Tree};
use pm_core::{LockedPackage, PackageSource, ResolvedPackage, is_valid_git_commit_sha};
use pm_store::{StoredTree, TreeStore};
use tempfile::TempDir;

use crate::error::FetchError;
use crate::fetcher::{FetchContext, FetchedPackage, PinPolicy, SourceFetcher};
use crate::mirror::MirrorConfig;
use crate::transport::MAX_ARTIFACT_BYTES;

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
        let rev = pkg.rev.as_deref().ok_or_else(|| FetchError::GitUnpinned {
            url: url.clone(),
            rev: String::new(),
        })?;
        let fetched = fetch_git(
            ctx.store,
            url,
            rev,
            ctx.options.pin_policy,
            ctx.options.mirror,
        )?;
        let locked = LockedPackage {
            source: pkg.raw_source.clone(),
            version: fetched.commit_sha,
            projection: pkg.projection.name.clone(),
            mount: pkg.mount.clone(),
            resource: pkg.resource.clone(),
            subpath: pkg.subpath.clone(),
            resource_subpath: None,
            strip_prefix: pkg.strip_prefix,
            signer: None,
            archive_sha256: None,
            source_commit: None,
            manifest_digest: None,
            tree_blake3: fetched.stored.tree_blake3.clone(),
            dependencies: pkg.dependencies.clone(),
        };
        Ok(FetchedPackage {
            stored: fetched.stored,
            locked,
        })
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
    materialize_tree(&repo, &tree, &stage_tree, url, 0, &mut written_bytes)?;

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
    let mut matched: Option<ObjectId> = None;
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
        if candidates.iter().any(|cand| name == cand.as_bytes()) {
            matched = peeled.or(target);
            if matched.is_some() {
                break;
            }
        }
    }

    matched
        .map(|oid| oid.to_string())
        .ok_or_else(|| FetchError::GitCommand {
            url: url.to_owned(),
            command: "ls-remote".to_owned(),
            reason: format!("remote ref '{rev}' not found"),
        })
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
) -> Result<(), FetchError> {
    if depth > MAX_TREE_DEPTH {
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "materialize".to_owned(),
            reason: format!("git tree exceeded max depth {MAX_TREE_DEPTH}"),
        });
    }

    for entry_res in tree.iter() {
        let entry = entry_res.map_err(|err| git_err(url, "tree_entry", err))?;
        let raw_name = entry.filename().as_bytes();
        if raw_name.is_empty()
            || raw_name == b"."
            || raw_name == b".."
            || raw_name == b".git"
            || raw_name.contains(&b'/')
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
        let target = dest.join(OsStr::from_bytes(raw_name));
        match entry.mode().kind() {
            EntryKind::Tree => {
                fs::create_dir(&target).map_err(|err| FetchError::io(&target, err))?;
                let child = repo
                    .find_tree(entry.oid())
                    .map_err(|err| git_err(url, "find_tree", err))?;
                materialize_tree(repo, &child, &target, url, depth + 1, written_bytes)?;
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                let blob = repo
                    .find_blob(entry.oid())
                    .map_err(|err| git_err(url, "find_blob", err))?;
                let next_total = written_bytes
                    .saturating_add(u64::try_from(blob.data.len()).unwrap_or(u64::MAX));
                if next_total > MAX_ARTIFACT_BYTES {
                    return Err(FetchError::ResponseTooLarge {
                        url: url.to_owned(),
                        limit: MAX_ARTIFACT_BYTES,
                    });
                }
                *written_bytes = next_total;
                let mut file = File::create(&target).map_err(|err| FetchError::io(&target, err))?;
                file.write_all(&blob.data)
                    .map_err(|err| FetchError::io(&target, err))?;
                let mode =
                    if entry.mode().kind() == EntryKind::BlobExecutable { 0o755 } else { 0o644 };
                fs::set_permissions(&target, fs::Permissions::from_mode(mode))
                    .map_err(|err| FetchError::io(&target, err))?;
            }
            EntryKind::Link => {
                let blob = repo
                    .find_blob(entry.oid())
                    .map_err(|err| git_err(url, "find_blob", err))?;
                let link_target = OsStr::from_bytes(&blob.data);
                symlink(link_target, &target).map_err(|err| FetchError::io(&target, err))?;
            }
            EntryKind::Commit => {
                // Skip submodule gitlink entries rather than fetching nested
                // repos.
            }
        }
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
