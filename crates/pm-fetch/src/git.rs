//! Hardened full-SHA Git fetcher using bare `git fetch` and `git archive`.
//!
//! Fetches into a temporary bare repository with hooks, filters, and
//! submodules disabled. Never checks out a working tree: it verifies the
//! 40-hex commit object and streams `git archive --format=tar` directly
//! through [`TreeStore::ingest_archive_bytes`].

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use pm_core::{LockedPackage, PackageSource, ResolvedPackage, is_valid_git_commit_sha};
use pm_store::{ArchiveFormat, StoredTree, StripPrefix, TreeStore};
use tempfile::TempDir;

use crate::error::FetchError;
use crate::fetcher::{FetchContext, FetchedPackage, PinPolicy, SourceFetcher};
use crate::mirror::MirrorConfig;
use crate::transport::MAX_ARTIFACT_BYTES;

const HARDENED_GIT_ARGS: [&str; 18] = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.symlinks=false",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "fetch.fsckObjects=true",
    "-c",
    "transfer.fsckObjects=true",
];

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

/// Fetches `rev` from `url` into a bare temp repo, checks the commit SHA, and
/// streams `git archive --format=tar` into `store`.
///
/// Under [`PinPolicy::Locked`], non-SHA refs (branches, tags, short hashes)
/// are rejected before running `git`.
///
/// # Errors
///
/// Fails with [`FetchError::GitUnpinned`] when `policy` is
/// [`PinPolicy::Locked`] and `rev` is not a 40-hex commit SHA,
/// [`FetchError::GitCommand`] when `git` fails,
/// [`FetchError::ResponseTooLarge`] when the archive exceeds
/// [`MAX_ARTIFACT_BYTES`], or [`FetchError::Store`] on safe tar extraction
/// errors.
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
    fs::create_dir(&bare_dir).map_err(|err| FetchError::io(&bare_dir, err))?;

    run_git(&bare_dir, &effective_url, &["init", "--bare", "--quiet"])?;
    run_git(
        &bare_dir,
        &effective_url,
        &["remote", "add", "origin", &effective_url],
    )?;

    let shallow = run_git_raw(
        &bare_dir,
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--depth=1",
            "origin",
            &commit_sha,
        ],
    )?;
    if !shallow.status.success() {
        run_git(
            &bare_dir,
            &effective_url,
            &["fetch", "--quiet", "--no-tags", "origin"],
        )?;
    }

    let commit_spec = format!("{commit_sha}^{{commit}}");
    let resolved = run_git(
        &bare_dir,
        &effective_url,
        &["rev-parse", "--verify", &commit_spec],
    )?;
    let actual_sha = resolved.trim();
    if actual_sha != commit_sha {
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "rev-parse".to_owned(),
            reason: format!("expected commit '{commit_sha}', resolved '{actual_sha}'"),
        });
    }

    let tar_bytes = git_archive_tar(&bare_dir, temp.path(), url, &commit_sha)?;
    let stored = store.ingest_archive_bytes(&tar_bytes, ArchiveFormat::Tar, StripPrefix::Keep)?;
    Ok(FetchedGit { stored, commit_sha })
}

fn git_archive_tar(
    bare_dir: &Path,
    temp_root: &Path,
    url: &str,
    commit_sha: &str,
) -> Result<Vec<u8>, FetchError> {
    let stderr_path = temp_root.join("archive.stderr");
    let stderr_file =
        File::create(&stderr_path).map_err(|err| FetchError::io(&stderr_path, err))?;

    let mut child = Command::new("git")
        .current_dir(bare_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(HARDENED_GIT_ARGS)
        .args(["archive", "--format=tar", commit_sha])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .map_err(|err| map_git_spawn_err(url, "archive", &err))?;

    let mut tar_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take(MAX_ARTIFACT_BYTES.saturating_add(1));
        limited
            .read_to_end(&mut tar_bytes)
            .map_err(|err| FetchError::GitCommand {
                url: url.to_owned(),
                command: "archive".to_owned(),
                reason: err.to_string(),
            })?;
    }

    let actual_len = u64::try_from(tar_bytes.len()).unwrap_or(u64::MAX);
    if actual_len > MAX_ARTIFACT_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(FetchError::ResponseTooLarge {
            url: url.to_owned(),
            limit: MAX_ARTIFACT_BYTES,
        });
    }

    let status = child.wait().map_err(|err| FetchError::GitCommand {
        url: url.to_owned(),
        command: "archive".to_owned(),
        reason: err.to_string(),
    })?;
    if !status.success() {
        let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
        let trimmed = stderr.trim();
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "archive".to_owned(),
            reason: if trimmed.is_empty() {
                format!("exited with status {status}")
            } else {
                trimmed.to_owned()
            },
        });
    }

    Ok(tar_bytes)
}

fn resolve_remote_ref(url: &str, reference: &str) -> Result<String, FetchError> {
    let temp = TempDir::new().map_err(|err| FetchError::io(Path::new("<temp>"), err))?;
    let stdout = run_git(temp.path(), url, &["ls-remote", url, reference])?;
    let mut matches = Vec::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        if let Some(sha) = parts.next()
            && is_valid_git_commit_sha(sha)
        {
            matches.push(sha.to_owned());
        }
    }
    matches.sort();
    matches.dedup();
    match matches.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "ls-remote".to_owned(),
            reason: format!("reference '{reference}' not found on remote"),
        }),
        _ => Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "ls-remote".to_owned(),
            reason: format!("reference '{reference}' is ambiguous on remote"),
        }),
    }
}

fn run_git(cwd: &Path, url: &str, args: &[&str]) -> Result<String, FetchError> {
    let output = run_git_raw(cwd, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let command = args.first().copied().unwrap_or("git").to_owned();
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command,
            reason: if stderr.is_empty() {
                format!("exited with status {}", output.status)
            } else {
                stderr
            },
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git_raw(cwd: &Path, args: &[&str]) -> Result<Output, FetchError> {
    let command = args.first().copied().unwrap_or("git");
    Command::new("git")
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(HARDENED_GIT_ARGS)
        .args(args)
        .output()
        .map_err(|err| map_git_spawn_err(&cwd.display().to_string(), command, &err))
}

fn map_git_spawn_err(url: &str, command: &str, err: &io::Error) -> FetchError {
    let reason = if err.kind() == io::ErrorKind::NotFound {
        "git binary not found on PATH".to_owned()
    } else {
        err.to_string()
    };
    FetchError::GitCommand {
        url: url.to_owned(),
        command: command.to_owned(),
        reason,
    }
}
