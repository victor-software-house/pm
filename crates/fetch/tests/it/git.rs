//! Integration tests for pure-Rust pinned full-SHA and ref resolution via
//! `gix`.

use ctl_fixture::{TestRepo, suite};
use pm_core::{PackageSource, ResolvedPackage, presets};
use pm_fetch::{
    FetchContext, FetchEngine, FetchError, FetchOptions, GitFetcher, LatestVersion, LogPolicy,
    MirrorConfig, OciCredentials, OciTransport, PinPolicy, SourceFetcher, TrustRootSource,
    fetch_git, fetch_package,
};
use pm_store::verify_tree;

use crate::{InMemoryTransport, test_store_in};

#[test]
fn rejects_branch_under_locked_and_fetches_exact_sha_without_dot_git() {
    let suite = suite!();
    let store_root = suite.scenario("store");
    let (paths, store) = test_store_in(&store_root);
    let mirror = MirrorConfig::default();

    let repo = TestRepo::init_branch(suite.scenario("sample-git"), "main");
    let commit_sha = repo
        .file("mod.nu", "export def ping [] { 'pong' }\n")
        .commit("initial commit");
    repo.annotated_tag("v1.0.0", "release v1.0.0");
    let repo_url = repo.path().display().to_string();

    // Branch ref rejected under --locked.
    let err = fetch_git(&store, &repo_url, "main", PinPolicy::Locked, &mirror)
        .expect_err("branch ref must fail under --locked");
    assert!(matches!(err, FetchError::GitUnpinned { url: _, rev: _ }));

    // Unlocked mode resolves branch and annotated tag to peeled 40-hex commit
    // SHA.
    let resolved_branch = fetch_git(&store, &repo_url, "main", PinPolicy::AllowResolve, &mirror)
        .expect("unlocked branch resolves");
    assert_eq!(resolved_branch.commit_sha, commit_sha);
    assert!(resolved_branch.stored.path.join("mod.nu").is_file());
    assert!(!resolved_branch.stored.path.join(".git").exists());

    let resolved_tag = fetch_git(
        &store,
        &repo_url,
        "v1.0.0",
        PinPolicy::AllowResolve,
        &mirror,
    )
    .expect("unlocked annotated tag resolves to peeled commit");
    assert_eq!(resolved_tag.commit_sha, commit_sha);
    assert_eq!(
        resolved_tag.stored.tree_blake3,
        resolved_branch.stored.tree_blake3
    );

    // Exact 40-hex commit SHA passes through FetchEngine with zero HTTP.
    let transport = InMemoryTransport::new([]);
    let options = FetchOptions {
        mirror: &mirror,
        pin_policy: PinPolicy::Locked,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: OciTransport::HttpsOnly,
        oci_credentials: OciCredentials::None,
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
    assert_eq!(
        fetched.stored.tree_blake3,
        resolved_branch.stored.tree_blake3
    );
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("git store tree verifies");

    // Omitted rev fails under --locked, resolves remote HEAD when unlocked,
    // and reports LatestVersion::Resolved(commit_sha) in latest().
    let unpinned_pkg = ResolvedPackage { rev: None, ..pkg };
    let err = SourceFetcher::fetch(&GitFetcher, &unpinned_pkg, None, &ctx)
        .expect_err("omitted rev must fail under --locked");
    assert!(matches!(err, FetchError::GitUnpinned { url: _, rev: _ }));

    let unlocked_options = FetchOptions {
        pin_policy: PinPolicy::AllowResolve,
        ..options
    };
    let unlocked_ctx = FetchContext {
        transport: &transport,
        store: &store,
        options: &unlocked_options,
    };
    let resolved_head = SourceFetcher::fetch(&GitFetcher, &unpinned_pkg, None, &unlocked_ctx)
        .expect("omitted rev resolves remote HEAD");
    assert_eq!(resolved_head.locked.version, commit_sha);
    let latest = SourceFetcher::latest(&GitFetcher, &unpinned_pkg, None, &unlocked_ctx)
        .expect("latest resolves remote HEAD");
    assert_eq!(latest, LatestVersion::Resolved(commit_sha));
}

#[test]
fn rejects_ambiguous_branch_and_tag_name_until_qualified() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();

    let repo = TestRepo::init_branch(suite.scenario("ambig-git"), "v1");
    let tag_sha = repo.file("a.txt", "tag commit\n").commit("first");
    repo.annotated_tag("v1", "tag v1");
    let branch_sha = repo.file("a.txt", "branch commit\n").commit("second");
    assert_ne!(tag_sha, branch_sha);
    let repo_url = repo.path().display().to_string();

    let err = fetch_git(&store, &repo_url, "v1", PinPolicy::AllowResolve, &mirror)
        .expect_err("ambiguous branch/tag name must fail");
    assert!(
        err.to_string().contains("ambiguous"),
        "unexpected error: {err}"
    );

    let by_branch = fetch_git(
        &store,
        &repo_url,
        "refs/heads/v1",
        PinPolicy::AllowResolve,
        &mirror,
    )
    .expect("qualified branch resolves");
    assert_eq!(by_branch.commit_sha, branch_sha);

    let by_tag = fetch_git(
        &store,
        &repo_url,
        "refs/tags/v1",
        PinPolicy::AllowResolve,
        &mirror,
    )
    .expect("qualified tag resolves");
    assert_eq!(by_tag.commit_sha, tag_sha);
}

#[test]
fn latest_returns_pinned_for_sha_and_resolves_moving_branch() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();
    let transport = InMemoryTransport::new([]);
    let options = FetchOptions {
        mirror: &mirror,
        pin_policy: PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: OciTransport::HttpsOnly,
        oci_credentials: OciCredentials::None,
    };
    let ctx = FetchContext {
        transport: &transport,
        store: &store,
        options: &options,
    };

    let repo = TestRepo::init_branch(suite.scenario("moving-git"), "main");
    let first_sha = repo
        .file("mod.nu", "export def v [] { 1 }\n")
        .commit("first");
    let repo_url = repo.path().display().to_string();

    let pinned_pkg = ResolvedPackage {
        key: "pinned".to_owned(),
        source: PackageSource::Git {
            url: repo_url.clone(),
        },
        raw_source: format!("git:{repo_url}"),
        version: None,
        rev: Some(first_sha.clone()),
        projection: presets::nu(),
        mount: "pinned".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    assert_eq!(
        FetchEngine
            .latest(&pinned_pkg, None, &ctx)
            .expect("pinned latest"),
        LatestVersion::Pinned
    );

    let tracking_pkg = ResolvedPackage {
        rev: Some("main".to_owned()),
        ..pinned_pkg
    };
    assert_eq!(
        FetchEngine
            .latest(&tracking_pkg, None, &ctx)
            .expect("first branch latest"),
        LatestVersion::Resolved(first_sha)
    );

    let second_sha = repo
        .file("mod.nu", "export def v [] { 2 }\n")
        .commit("second");
    assert_eq!(
        FetchEngine
            .latest(&tracking_pkg, None, &ctx)
            .expect("second branch latest"),
        LatestVersion::Resolved(second_sha)
    );
}

fn assert_git_cmd(err: &FetchError) {
    assert!(
        matches!(
            err,
            FetchError::GitCommand {
                url: _,
                command: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[test]
fn git_fetcher_handles_error_branches_and_nested_repo_content() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();
    let transport = InMemoryTransport::new([]);
    let options = FetchOptions {
        mirror: &mirror,
        pin_policy: PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: OciTransport::HttpsOnly,
        oci_credentials: OciCredentials::None,
    };
    let ctx = FetchContext {
        transport: &transport,
        store: &store,
        options: &options,
    };

    let repo = TestRepo::init_branch(suite.scenario("nested-git"), "main");
    let sha = repo
        .file("docs/readme.txt", "hi\n")
        .file("bin/hello.sh", "#!/bin/sh\n")
        .file("mod.nu", "export def hi [] { 'hi' }\n")
        .commit("nested");
    let repo_url = repo.path().display().to_string();

    let pkg = ResolvedPackage {
        key: "nested".to_owned(),
        source: PackageSource::Git {
            url: repo_url.clone(),
        },
        raw_source: format!("git:{repo_url}"),
        version: None,
        rev: Some(sha),
        projection: presets::nu(),
        mount: "nested".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let fetched = FetchEngine
        .fetch(&pkg, None, &ctx)
        .expect("nested fetch ok");
    assert!(fetched.stored.path.join("docs/readme.txt").is_file());
    assert!(fetched.stored.path.join("bin/hello.sh").is_file());

    // Missing ref fails cleanly.
    let missing_ref = ResolvedPackage {
        rev: Some("refs/heads/does-not-exist".to_owned()),
        ..pkg.clone()
    };
    let err = FetchEngine
        .fetch(&missing_ref, None, &ctx)
        .expect_err("missing ref fails");
    assert_git_cmd(&err);

    // Missing rev fails cleanly under --locked.
    let no_rev = ResolvedPackage {
        rev: None,
        ..pkg.clone()
    };
    let locked_options = FetchOptions {
        pin_policy: PinPolicy::Locked,
        ..*ctx.options
    };
    let locked_ctx = FetchContext {
        options: &locked_options,
        ..ctx
    };
    let err = FetchEngine
        .fetch(&no_rev, None, &locked_ctx)
        .expect_err("missing rev fails under --locked");
    assert!(
        matches!(err, FetchError::GitUnpinned { url: _, rev: _ }),
        "{err}"
    );

    // Wrong scheme fails cleanly.
    let wrong = ResolvedPackage {
        source: PackageSource::Packslip {
            project: "github.com/org/pkg".to_owned(),
        },
        raw_source: "packslip:github.com/org/pkg".to_owned(),
        ..pkg
    };
    let err =
        SourceFetcher::fetch(&GitFetcher, &wrong, None, &ctx).expect_err("wrong scheme fails");
    assert_git_cmd(&err);
    let err = SourceFetcher::latest(&GitFetcher, &wrong, None, &ctx)
        .expect_err("wrong scheme latest fails");
    assert_git_cmd(&err);
}
