//! Tests for `packslip:` lists, mirrors, and latest tags.

use std::collections::BTreeMap;

use ctl_fixture::suite;
use jiff::Timestamp;
use packslip::minisign::{SecretKey, key_id_hex};
use packslip::model::{RELEASES_PREDICATE_TYPE, STATEMENT_TYPE};
use pm_core::{LockedSigner, PackageSource, ResolvedPackage, presets};
use pm_fetch::{
    FetchError, LogPolicy, MirrorConfig, MirrorMode, PackslipOptions, PackslipRequest,
    TrustRootSource, fetch_packslip_from_bundle, sha256_hex, verify_and_resolve_release_list,
};
use serde_json::{Value, json};

use super::packslip_source::{build_archive_statement, key_identity_json, sample_key};
use crate::{InMemoryTransport, MockResponse, build_tar, sign_bundle, test_store_in};

fn sample_release_list_statement(secret: &SecretKey, bundle_sha: &str) -> Value {
    let yanked_sha = "b".repeat(64);
    json!({
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": "https://mise.jdx.dev/releases/1.2.0/packslip.sigstore.json",
                "digest": { "sha256": bundle_sha }
            },
            {
                "name": "https://mise.jdx.dev/releases/1.1.0/packslip.sigstore.json",
                "digest": { "sha256": yanked_sha }
            }
        ],
        "predicateType": RELEASES_PREDICATE_TYPE,
        "predicate": {
            "project": "mise.jdx.dev",
            "generated_at": "2026-12-01T00:00:00Z",
            "expires_at": "2026-12-10T00:00:00Z",
            "sequence": 1,
            "latest": "1.2.0",
            "releases": [
                {
                    "version": "1.2.0",
                    "published_at": "2026-12-01T00:00:00Z",
                    "packslip": "https://mise.jdx.dev/releases/1.2.0/packslip.sigstore.json"
                },
                {
                    "version": "1.1.0",
                    "published_at": "2026-11-20T00:00:00Z",
                    "packslip": "https://mise.jdx.dev/releases/1.1.0/packslip.sigstore.json",
                    "status": "yanked",
                    "status_reason": "broken checksum"
                }
            ],
            "identity": key_identity_json(secret),
        }
    })
}

#[test]
fn verifies_domain_release_list_expiry_and_yank_status() {
    let secret = sample_key(15);
    let pubkey_text = secret.public_key().to_file();
    let mirror = MirrorConfig::default();
    let nu_proj = presets::nu();

    let bundle_sha = "a".repeat(64);
    let list_stmt = sample_release_list_statement(&secret, &bundle_sha);
    let list_bundle = sign_bundle(&list_stmt, &secret).expect("sign list bundle");
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let req = PackslipRequest {
        project: "mise.jdx.dev",
        version: "1.2.0",
        mount: "mise",
        projection: &nu_proj,
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };

    let valid_now: Timestamp = "2026-12-05T00:00:00Z".parse().expect("valid ts");
    let resolved = verify_and_resolve_release_list(&req, &list_bundle, valid_now, &opts)
        .expect("current release list resolves");
    assert_eq!(resolved.sequence, 1);
    assert_eq!(
        resolved.expected_sha256.as_deref(),
        Some(bundle_sha.as_str())
    );

    // Monotonic release-list sequence rollback must fail.
    let newer_prev = LockedSigner {
        scheme: "sigstore-key".to_owned(),
        issuer: None,
        key_id: key_id_hex(&secret.public_key().key_id),
        pin_workflow: false,
        repository_id: None,
        signed_project: Some("mise.jdx.dev".to_owned()),
        fingerprint: None,
        attested_by: None,
        list_sequence: Some(5),
    };
    let rollback_req = PackslipRequest {
        previous_signer: Some(&newer_prev),
        ..req
    };
    let rollback_err =
        verify_and_resolve_release_list(&rollback_req, &list_bundle, valid_now, &opts)
            .expect_err("older sequence number must be refused");
    assert!(matches!(
        rollback_err,
        FetchError::ReleaseList {
            project: _,
            reason: _,
        }
    ));

    let expired_now: Timestamp = "2026-12-11T00:00:00Z".parse().expect("expired ts");
    let exp_err = verify_and_resolve_release_list(&req, &list_bundle, expired_now, &opts)
        .expect_err("expired release list must fail");
    assert!(matches!(
        exp_err,
        FetchError::ReleaseList {
            project: _,
            reason: _,
        }
    ));

    let yanked_req = PackslipRequest {
        version: "1.1.0",
        ..req
    };
    let yank_err = verify_and_resolve_release_list(&yanked_req, &list_bundle, valid_now, &opts)
        .expect_err("yanked release must fail");
    assert!(matches!(
        yank_err,
        FetchError::ReleaseList {
            project: _,
            reason: _,
        }
    ));
}

#[test]
fn mirror_config_applies_longest_prefix_env_and_disable_flag() {
    let mut prefixes = BTreeMap::new();
    prefixes.insert(
        "https://github.com/".to_owned(),
        "https://mirror.example/gh/".to_owned(),
    );
    prefixes.insert(
        "https://github.com/org/".to_owned(),
        "https://mirror.example/org-specific/".to_owned(),
    );

    let cfg = MirrorConfig::new(
        prefixes.clone(),
        Some("https://fallback.example".to_owned()),
        MirrorMode::Enabled,
    );
    assert_eq!(
        cfg.rewrite("https://github.com/org/repo/file.tar.gz"),
        "https://mirror.example/org-specific/repo/file.tar.gz"
    );
    assert_eq!(
        cfg.rewrite("https://example.org/file.tar.gz"),
        "https://fallback.example/example.org/file.tar.gz"
    );

    let disabled = MirrorConfig::new(
        prefixes,
        Some("https://fallback.example".to_owned()),
        MirrorMode::Disabled,
    );
    assert_eq!(
        disabled.rewrite("https://github.com/org/repo/file.tar.gz"),
        "https://github.com/org/repo/file.tar.gz"
    );
}

#[rstest::rstest]
#[case::ghcr_v2_regex(
    MirrorMode::Enabled,
    "https://ghcr.io/v2/org/pkg/manifests/latest",
    "https://relay.example/v2/org/pkg/manifests/latest"
)]
#[case::ghcr_token_regex(
    MirrorMode::Enabled,
    "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aorg%2Fpkg%3Apull",
    "https://relay.example/token?service=ghcr.io&scope=repository%3Aorg%2Fpkg%3Apull"
)]
#[case::prefix_fallback(
    MirrorMode::Enabled,
    "https://ghcr.io/v2/other/pkg/manifests/latest",
    "https://prefix.example/v2/other/pkg/manifests/latest"
)]
#[case::disabled_mode(
    MirrorMode::Disabled,
    "https://ghcr.io/v2/org/pkg/manifests/latest",
    "https://ghcr.io/v2/org/pkg/manifests/latest"
)]
fn mirror_config_applies_regex_url_replacements_before_prefixes(
    #[case] mode: MirrorMode,
    #[case] input: &str,
    #[case] expected: &str,
) {
    let mut prefixes = BTreeMap::new();
    prefixes.insert(
        "https://ghcr.io/".to_owned(),
        "https://prefix.example/".to_owned(),
    );
    let mut replacements = BTreeMap::new();
    replacements.insert(
        r"regex:^https://ghcr\.io/(token\?.*scope=repository%3Aorg%2F.*|v2/org/.*)$".to_owned(),
        "https://relay.example/$1".to_owned(),
    );
    let cfg = MirrorConfig::with_replacements(prefixes, &replacements, None, mode);
    assert_eq!(cfg.rewrite(input), expected);
}

#[rstest::rstest]
#[case::github_release(
    "github.com/example/nu-lib",
    "https://api.github.com/repos/example/nu-lib/releases/latest",
    r#"{"tag_name":"v1.4.2"}"#,
    "1.4.2"
)]
#[case::github_subpath_release(
    "github.com/example/mono/nu-lib",
    "https://api.github.com/repos/example/mono/releases?per_page=100",
    r#"[{"tag_name":"other-lib-v9.0.0"},{"tag_name":"nu-lib-extra-v9.9.9"},{"tag_name":"nu-lib-v2.0.1"},{"tag_name":"nu-lib-v1.9.0"},{"tag_name":"nu-lib-v3.0.0-rc.1","prerelease":true},{"tag_name":"nu-lib-v4.0.0","draft":true}]"#,
    "2.0.1"
)]
#[case::gitlab_release(
    "gitlab.com/group/sub/nu-lib",
    "https://gitlab.com/api/v4/projects/group%2Fsub%2Fnu-lib/releases/permalink/latest",
    r#"{"tag_name":"v0.9.3"}"#,
    "0.9.3"
)]
fn packslip_latest_parses_forge_release_json(
    #[case] project: &str,
    #[case] expected_url: &str,
    #[case] body: &str,
    #[case] expected_version: &str,
) {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();
    let transport = InMemoryTransport::new([(
        expected_url.to_owned(),
        MockResponse::ok(body.as_bytes().to_vec()),
    )]);
    let opts = pm_fetch::FetchOptions {
        mirror: &mirror,
        pin_policy: pm_fetch::PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: pm_fetch::OciTransport::HttpsOnly,
        oci_credentials: pm_fetch::OciCredentials::None,
    };
    let ctx = pm_fetch::FetchContext {
        transport: &transport,
        store: &store,
        options: &opts,
    };
    let pkg = ResolvedPackage {
        key: "pkg".to_owned(),
        source: PackageSource::Packslip {
            project: project.to_owned(),
        },
        raw_source: format!("packslip:{project}"),
        version: Some("0.1.0".to_owned()),
        rev: None,
        projection: presets::nu(),
        mount: "pkg".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let latest = pm_fetch::SourceFetcher::latest(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect("latest resolves");
    assert_eq!(
        latest,
        pm_fetch::LatestVersion::Resolved(expected_version.to_owned())
    );
}

#[test]
fn packslip_latest_picks_highest_non_yanked_domain_version() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let secret = sample_key(31);
    let pubkey_text = secret.public_key().to_file();
    let list_stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": "https://mise.jdx.dev/1.2.0/packslip.sigstore.json",
                "digest": { "sha256": "a".repeat(64) }
            },
            {
                "name": "https://mise.jdx.dev/1.10.0/packslip.sigstore.json",
                "digest": { "sha256": "b".repeat(64) }
            },
            {
                "name": "https://mise.jdx.dev/2.0.0/packslip.sigstore.json",
                "digest": { "sha256": "c".repeat(64) }
            },
            {
                "name": "https://mise.jdx.dev/1.10.0-rc.1/packslip.sigstore.json",
                "digest": { "sha256": "d".repeat(64) }
            }
        ],
        "predicateType": RELEASES_PREDICATE_TYPE,
        "predicate": {
            "project": "mise.jdx.dev",
            "sequence": 7,
            "latest": "1.10.0",
            "generated_at": "2026-12-01T00:00:00Z",
            "expires_at": "2036-12-31T00:00:00Z",
            "releases": [
                { "version": "1.2.0", "published_at": "2026-12-01T00:00:00Z", "packslip": "https://mise.jdx.dev/1.2.0/packslip.sigstore.json" },
                { "version": "1.10.0", "published_at": "2026-12-02T00:00:00Z", "packslip": "https://mise.jdx.dev/1.10.0/packslip.sigstore.json" },
                { "version": "2.0.0", "published_at": "2026-12-03T00:00:00Z", "packslip": "https://mise.jdx.dev/2.0.0/packslip.sigstore.json", "status": "yanked", "status_reason": "retracted" },
                { "version": "1.10.0-rc.1", "published_at": "2026-12-01T12:00:00Z", "packslip": "https://mise.jdx.dev/1.10.0-rc.1/packslip.sigstore.json" }
            ],
            "identity": key_identity_json(&secret),
        }
    });
    let list_bundle = sign_bundle(&list_stmt, &secret).expect("sign release list");
    let transport = InMemoryTransport::new([(
        "https://mise.jdx.dev/.well-known/packslip.json".to_owned(),
        MockResponse::ok(list_bundle.into_bytes()),
    )]);
    let mirror = MirrorConfig::default();
    let opts = pm_fetch::FetchOptions {
        mirror: &mirror,
        pin_policy: pm_fetch::PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: pm_fetch::OciTransport::HttpsOnly,
        oci_credentials: pm_fetch::OciCredentials::None,
    };
    let ctx = pm_fetch::FetchContext {
        transport: &transport,
        store: &store,
        options: &opts,
    };
    let pkg = ResolvedPackage {
        key: "mise".to_owned(),
        source: PackageSource::Packslip {
            project: "mise.jdx.dev".to_owned(),
        },
        raw_source: "packslip:mise.jdx.dev".to_owned(),
        version: Some("1.2.0".to_owned()),
        rev: None,
        projection: presets::nu(),
        mount: "mise".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: Some(pubkey_text),
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let latest = pm_fetch::SourceFetcher::latest(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect("domain release list latest");
    assert_eq!(
        latest,
        pm_fetch::LatestVersion::Resolved("1.10.0".to_owned())
    );
}

#[rstest::rstest]
#[case::upgrade("1.10.0", "1.2.0", true)]
#[case::equal("1.2.0", "1.2.0", false)]
#[case::downgrade("1.1.0", "1.2.0", false)]
#[case::stable_beats_prerelease("2.0.0", "2.0.0-rc.1", true)]
#[case::prerelease_loses_to_stable("2.0.0-rc.1", "2.0.0", false)]
fn is_newer_semver_rejects_downgrades(
    #[case] candidate: &str,
    #[case] current: &str,
    #[case] expected: bool,
) {
    assert_eq!(pm_fetch::is_newer_semver(candidate, current), expected);
}

#[test]
fn packslip_latest_rejects_mismatched_monorepo_subpath_tag() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();
    let transport = InMemoryTransport::new([(
        "https://api.github.com/repos/example/mono/releases?per_page=100".to_owned(),
        MockResponse::ok(br#"[{"tag_name":"other-lib-v3.0.0"}]"#.to_vec()),
    )]);
    let opts = pm_fetch::FetchOptions {
        mirror: &mirror,
        pin_policy: pm_fetch::PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: pm_fetch::OciTransport::HttpsOnly,
        oci_credentials: pm_fetch::OciCredentials::None,
    };
    let ctx = pm_fetch::FetchContext {
        transport: &transport,
        store: &store,
        options: &opts,
    };
    let pkg = ResolvedPackage {
        key: "nu-lib".to_owned(),
        source: PackageSource::Packslip {
            project: "github.com/example/mono/nu-lib".to_owned(),
        },
        raw_source: "packslip:github.com/example/mono/nu-lib".to_owned(),
        version: Some("1.0.0".to_owned()),
        rev: None,
        projection: presets::nu(),
        mount: "nu-lib".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let err = pm_fetch::SourceFetcher::latest(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect_err("other subpackage tag must be rejected");
    assert!(matches!(
        err,
        FetchError::ReleaseList {
            project: _,
            reason: _,
        }
    ));
}

#[test]
fn packslip_fetcher_discovers_forge_fallback_domain_list_and_errors() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let secret = sample_key(42);
    let pubkey_text = secret.public_key().to_file();
    let archive = build_tar(&[("pkg-1.0.0/mod.nu", b"export def ok [] { 1 }\n")]).expect("tar");
    let sha256 = sha256_hex(&archive);
    let stmt = build_archive_statement(
        "github.com/example/fb",
        "pkg.tar",
        &sha256,
        None,
        archive.len(),
        "https://upstream.example/pkg.tar",
        &secret,
    );
    let bundle = sign_bundle(&stmt, &secret).expect("sign bundle");
    let transport = InMemoryTransport::new([
        (
            "https://github.com/example/fb/releases/download/v1.0.0/packslip.sigstore.json"
                .to_owned(),
            MockResponse::not_found(),
        ),
        (
            "https://github.com/example/fb/releases/download/1.0.0/packslip.sigstore.json"
                .to_owned(),
            MockResponse::ok(bundle.into_bytes()),
        ),
        (
            "https://upstream.example/pkg.tar".to_owned(),
            MockResponse::ok(archive),
        ),
        (
            "https://github.com/example/err500/releases/download/v1.0.0/packslip.sigstore.json"
                .to_owned(),
            MockResponse {
                status: 500,
                headers: Vec::new(),
                body: b"boom".to_vec(),
            },
        ),
    ]);
    let mirror = MirrorConfig::default();
    let opts = pm_fetch::FetchOptions {
        mirror: &mirror,
        pin_policy: pm_fetch::PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: pm_fetch::OciTransport::HttpsOnly,
        oci_credentials: pm_fetch::OciCredentials::None,
    };
    let ctx = pm_fetch::FetchContext {
        transport: &transport,
        store: &store,
        options: &opts,
    };
    let mut pkg = ResolvedPackage {
        key: "fb".to_owned(),
        source: PackageSource::Packslip {
            project: "github.com/example/fb".to_owned(),
        },
        raw_source: "packslip:github.com/example/fb".to_owned(),
        version: Some("1.0.0".to_owned()),
        rev: None,
        projection: presets::nu(),
        mount: "fb".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: Some(pubkey_text),
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let fetched = pm_fetch::SourceFetcher::fetch(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect("forge fallback succeeds");
    assert_eq!(fetched.locked.version, "1.0.0");

    // Non-404 status aborts immediately.
    pkg.source = PackageSource::Packslip {
        project: "github.com/example/err500".to_owned(),
    };
    let err = pm_fetch::SourceFetcher::fetch(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect_err("500 aborts");
    assert!(
        matches!(
            err,
            FetchError::HttpStatus {
                url: _,
                status: 500
            }
        ),
        "{err}"
    );
}

fn assert_packslip_verify(err: &FetchError) {
    assert!(
        matches!(
            err,
            FetchError::PackslipVerify {
                project: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[test]
fn packslip_fetcher_rejects_missing_version_wrong_scheme_and_mismatch() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let secret = sample_key(43);
    let pubkey_text = secret.public_key().to_file();
    let archive = build_tar(&[("pkg-1.0.0/mod.nu", b"export def ok [] { 1 }\n")]).expect("tar");
    let sha256 = sha256_hex(&archive);
    let stmt = build_archive_statement(
        "github.com/example/fb",
        "pkg.tar",
        &sha256,
        None,
        archive.len(),
        "https://upstream.example/pkg.tar",
        &secret,
    );
    let bundle = sign_bundle(&stmt, &secret).expect("sign bundle");
    let transport = InMemoryTransport::new([]);
    let mirror = MirrorConfig::default();
    let opts = pm_fetch::FetchOptions {
        mirror: &mirror,
        pin_policy: pm_fetch::PinPolicy::AllowResolve,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
        oci_transport: pm_fetch::OciTransport::HttpsOnly,
        oci_credentials: pm_fetch::OciCredentials::None,
    };
    let ctx = pm_fetch::FetchContext {
        transport: &transport,
        store: &store,
        options: &opts,
    };
    let mut pkg = ResolvedPackage {
        key: "fb".to_owned(),
        source: PackageSource::Packslip {
            project: "github.com/example/fb".to_owned(),
        },
        raw_source: "packslip:github.com/example/fb".to_owned(),
        version: None,
        rev: None,
        projection: presets::nu(),
        mount: "fb".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: Some(pubkey_text.clone()),
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let err = pm_fetch::SourceFetcher::fetch(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect_err("missing version fails");
    assert_packslip_verify(&err);
    pkg.source = PackageSource::Git {
        url: "https://example.invalid/r.git".to_owned(),
    };
    let err = pm_fetch::SourceFetcher::fetch(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect_err("wrong scheme fails");
    assert_packslip_verify(&err);
    let err = pm_fetch::SourceFetcher::latest(&pm_fetch::PackslipFetcher, &pkg, None, &ctx)
        .expect_err("wrong scheme latest fails");
    assert_packslip_verify(&err);

    let ps_opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let nu = presets::nu();
    let mismatch_req = PackslipRequest {
        project: "github.com/example/fb",
        version: "9.9.9",
        mount: "fb",
        projection: &nu,
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };
    let err = fetch_packslip_from_bundle(&transport, &store, &mismatch_req, &bundle, &ps_opts)
        .expect_err("bundle version mismatch fails");
    assert_packslip_verify(&err);
}

fn assert_release_list_err(err: &FetchError) {
    assert!(
        matches!(
            err,
            FetchError::ReleaseList {
                project: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[test]
fn verify_release_list_and_bundle_reject_wrong_project_missing_version_and_rollback() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("rl-reject"));
    let secret = sample_key(51);
    let pubkey_text = secret.public_key().to_file();
    let list_stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": "https://mise.jdx.dev/1.0.0/packslip.sigstore.json",
            "digest": { "sha256": "a".repeat(64) }
        }],
        "predicateType": RELEASES_PREDICATE_TYPE,
        "predicate": {
            "project": "mise.jdx.dev",
            "sequence": 5,
            "latest": "1.0.0",
            "generated_at": "2026-12-01T00:00:00Z",
            "expires_at": "2036-12-31T00:00:00Z",
            "releases": [
                { "version": "1.0.0", "published_at": "2026-12-01T00:00:00Z", "packslip": "https://mise.jdx.dev/1.0.0/packslip.sigstore.json" }
            ],
            "identity": key_identity_json(&secret),
        }
    });
    let list_bundle = sign_bundle(&list_stmt, &secret).expect("sign list");
    let mirror = MirrorConfig::default();
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let nu = presets::nu();
    let now = Timestamp::from_second(1_800_000_000).expect("ts");

    let wrong_proj = PackslipRequest {
        project: "other.example.test",
        version: "1.0.0",
        mount: "mise",
        projection: &nu,
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };
    let err = verify_and_resolve_release_list(&wrong_proj, &list_bundle, now, &opts)
        .expect_err("wrong project fails");
    assert_release_list_err(&err);

    let missing_ver = PackslipRequest {
        project: "mise.jdx.dev",
        version: "9.9.9",
        ..wrong_proj
    };
    let err = verify_and_resolve_release_list(&missing_ver, &list_bundle, now, &opts)
        .expect_err("missing version fails");
    assert_release_list_err(&err);

    let prev = LockedSigner {
        scheme: "sigstore-key".to_owned(),
        issuer: None,
        key_id: "0000".to_owned(),
        pin_workflow: false,
        repository_id: None,
        signed_project: Some("mise.jdx.dev".to_owned()),
        fingerprint: None,
        attested_by: Some("vendor".to_owned()),
        list_sequence: Some(99),
    };
    let rollback = PackslipRequest {
        project: "mise.jdx.dev",
        version: "1.0.0",
        previous_signer: Some(&prev),
        ..wrong_proj
    };
    let err = verify_and_resolve_release_list(&rollback, &list_bundle, now, &opts)
        .expect_err("sequence rollback fails");
    assert_release_list_err(&err);

    let stmt = build_archive_statement(
        "github.com/example/right",
        "pkg.tar",
        &"a".repeat(64),
        None,
        4,
        "https://upstream.example/pkg.tar",
        &secret,
    );
    let bundle = sign_bundle(&stmt, &secret).expect("sign bundle");
    let transport = InMemoryTransport::new([]);
    let err = fetch_packslip_from_bundle(&transport, &store, &wrong_proj, &bundle, &opts)
        .expect_err("bundle wrong project fails");
    assert!(
        matches!(
            err,
            FetchError::PackslipVerify {
                project: _,
                reason: _
            }
        ),
        "{err}"
    );
}
