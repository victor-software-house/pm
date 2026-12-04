//! Pinned full-SHA Git fetcher.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use pm_core::is_valid_git_commit_sha;
use pm_store::{StorePaths, StoredTree, ingest_directory};
use tempfile::TempDir;

use crate::error::FetchError;
use crate::mirror::MirrorConfig;

/// Controls whether unpinned mutable refs (tags, branches) are allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinPolicy {
    /// Rejects non-SHA Git revisions and unpinned OCI tags (`--locked`).
    Locked,
    /// Resolves mutable refs to immutable commits or digests (`pm lock`).
    AllowResolve,
}

/// Result of fetching a verified Git commit into the BLAKE3 store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedGit {
    /// Stored read-only tree in `pm-store`.
    pub stored: StoredTree,
    /// Verified 40-char lowercase hex commit SHA.
    pub commit_sha: String,
}

/// Fetches `rev` from `url`, verifies HEAD equals the pinned 40-hex commit
/// SHA, strips `.git`, and ingests the tree into `store_paths`.
///
/// Under [`PinPolicy::Locked`], non-SHA refs (branches, tags, short hashes)
/// are rejected before running `git`.
///
/// # Errors
///
/// Returns [`FetchError::GitUnpinned`] when `policy` is [`PinPolicy::Locked`]
/// and `rev` is not a 40-hex commit SHA, [`FetchError::GitCommand`] when `git`
/// fails or resolves to an unexpected commit, or [`FetchError::Store`] on
/// ingestion failures.
pub fn fetch_git(
    store_paths: &StorePaths,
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
    let worktree = temp.path().join("checkout");
    fs::create_dir(&worktree).map_err(|err| FetchError::io(&worktree, err))?;

    run_git(&worktree, &effective_url, &["init", "--quiet"])?;
    run_git(
        &worktree,
        &effective_url,
        &["remote", "add", "origin", &effective_url],
    )?;

    let shallow_fetch = run_git_raw(
        &worktree,
        &["fetch", "--quiet", "--depth=1", "origin", &commit_sha],
    )?;
    if !shallow_fetch.status.success() {
        run_git(&worktree, &effective_url, &["fetch", "--quiet", "origin"])?;
    }

    run_git(
        &worktree,
        &effective_url,
        &["checkout", "--quiet", "--detach", &commit_sha],
    )?;

    let head = run_git(&worktree, &effective_url, &["rev-parse", "HEAD"])?;
    let actual_sha = head.trim();
    if actual_sha != commit_sha {
        return Err(FetchError::GitCommand {
            url: url.to_owned(),
            command: "rev-parse HEAD".to_owned(),
            reason: format!("expected commit '{commit_sha}', checked out '{actual_sha}'"),
        });
    }

    let git_meta = worktree.join(".git");
    if git_meta.exists() {
        fs::remove_dir_all(&git_meta).map_err(|err| FetchError::io(&git_meta, err))?;
    }

    let stored = ingest_directory(store_paths, &worktree)?;
    Ok(FetchedGit { stored, commit_sha })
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
    Command::new("git")
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=true"])
        .args(args)
        .output()
        .map_err(|err| FetchError::GitCommand {
            url: cwd.display().to_string(),
            command: args.first().copied().unwrap_or("git").to_owned(),
            reason: err.to_string(),
        })
}
