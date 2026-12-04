//! Integration tests for pinned full-SHA Git fetching.

use std::fs;
use std::process::Command;

use pm_core::{PackageSource, ResolvedPackage, presets};
use pm_fetch::{
    FetchContext, FetchError, FetchOptions, LogPolicy, MirrorConfig, OciTransport, PinPolicy,
    TrustRootSource, fetch_git, fetch_package,
};
use pm_store::verify_tree;
use tempfile::TempDir;

use crate::{InMemoryTransport, test_store};

#[test]
fn rejects_branch_under_locked_and_fetches_exact_sha_without_dot_git() {
    let temp = TempDir::new().expect("temp dir");
    let (paths, store) = test_store(&temp);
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

    // Unlocked mode resolves branch to 40-hex commit SHA via bare archive.
    let resolved = fetch_git(&store, &repo_url, "main", PinPolicy::AllowResolve, &mirror)
        .expect("unlocked branch resolves");
    assert_eq!(resolved.commit_sha, commit_sha);
    assert!(resolved.stored.path.join("mod.nu").is_file());
    assert!(!resolved.stored.path.join(".git").exists());

    // Exact 40-hex commit SHA passes through FetchEngine with zero HTTP.
    let transport = InMemoryTransport::new([]);
    let options = FetchOptions {
        mirror: &mirror,
        pin_policy: PinPolicy::Locked,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: OciTransport::HttpsOnly,
    };
    let ctx = FetchContext {
        transport: &transport,
        store: &store,
        options: &options,
    };
    let raw_source = format!("git:{repo_url}");
    let pkg = ResolvedPackage {
        key: "sample".to_owned(),
        source: PackageSource::Git { url: repo_url },
        raw_source,
        version: None,
        rev: Some(commit_sha.clone()),
        projection: presets::nu(),
        mount: "sample".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let fetched = fetch_package(&ctx, &pkg, None).expect("full SHA succeeds via FetchEngine");
    assert_eq!(fetched.locked.version, commit_sha);
    assert_eq!(fetched.stored.tree_blake3, resolved.stored.tree_blake3);
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("git store tree verifies");
}
