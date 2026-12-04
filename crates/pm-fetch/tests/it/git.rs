//! Integration tests for pinned full-SHA Git fetching.

use std::fs;
use std::process::Command;

use pm_fetch::{FetchError, MirrorConfig, PinPolicy, fetch_git};
use pm_store::verify_tree;
use tempfile::TempDir;

use crate::test_store;

#[test]
fn rejects_branch_under_locked_and_fetches_exact_sha_without_dot_git() {
    let temp = TempDir::new().expect("temp dir");
    let store = test_store(&temp);
    let mirror = MirrorConfig::default();

    let repo_dir = temp.path().join("sample-git");
    fs::create_dir_all(&repo_dir).expect("create repo");
    fs::write(repo_dir.join("mod.nu"), "export def ping [] { 'pong' }\n").expect("write file");

    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run(&["init", "--quiet", "--initial-branch=main"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    run(&["add", "."]);
    run(&["commit", "--quiet", "-m", "initial commit"]);
    let commit_sha = run(&["rev-parse", "HEAD"]);
    let repo_url = repo_dir.display().to_string();

    // Branch ref rejected under --locked.
    let err = fetch_git(&store, &repo_url, "main", PinPolicy::Locked, &mirror)
        .expect_err("branch ref must fail under --locked");
    assert!(matches!(err, FetchError::GitUnpinned { url: _, rev: _ }));

    // Unlocked mode resolves branch to 40-hex commit SHA.
    let resolved = fetch_git(&store, &repo_url, "main", PinPolicy::AllowResolve, &mirror)
        .expect("unlocked branch resolves");
    assert_eq!(resolved.commit_sha, commit_sha);
    assert!(resolved.stored.path.join("mod.nu").is_file());
    assert!(!resolved.stored.path.join(".git").exists());

    // Exact 40-hex commit SHA passes under --locked and reuses the same store
    // entry.
    let locked = fetch_git(&store, &repo_url, &commit_sha, PinPolicy::Locked, &mirror)
        .expect("full SHA succeeds under --locked");
    assert_eq!(locked.commit_sha, commit_sha);
    assert_eq!(locked.stored.tree_blake3, resolved.stored.tree_blake3);
    verify_tree(&store, &locked.stored.tree_blake3).expect("git store tree verifies");
}
