//! Tests for `packslip:` checks, resources, mirrors, and signers.

use std::collections::BTreeMap;

use ctl_fixture::{TestRepo, suite};
use packslip::{
    minisign::{SecretKey, key_id_hex},
    model::{PREDICATE_TYPE, STATEMENT_TYPE},
};
use pm_core::{LockedSigner, PackageSource, ResolvedPackage, presets};
use pm_fetch::{
    FetchContext, FetchError, FetchOptions, LogPolicy, MirrorConfig, MirrorMode, OciCredentials,
    OciTransport, PackslipFetcher, PackslipOptions, PackslipRequest, PinPolicy, ReqwestTransport,
    SourceFetcher, TrustRootSource, fetch_packslip_from_bundle, sha256_hex, sha512_hex,
};
use pm_store::verify_tree;
use serde_json::{Value, json};

use crate::{
    InMemoryTransport, MockResponse, build_tar, sign_bundle, spawn_http_server, test_store_in,
};

pub(super) fn sample_key(seed_byte: u8) -> SecretKey {
    SecretKey::from_seed([seed_byte; 32])
}

pub(super) fn key_identity_json(secret: &SecretKey) -> Value {
    json!({
        "scheme": "sigstore-key",
        "key_id": key_id_hex(&secret.public_key().key_id),
    })
}

pub(super) fn build_archive_statement(
    project: &str,
    name: &str,
    sha256: &str,
    sha512: Option<&str>,
    size: usize,
    url: &str,
    secret: &SecretKey,
) -> Value {
    let mut digest = json!({ "sha256": sha256 });
    if let Some(s512) = sha512 {
        digest["sha512"] = json!(s512);
    }
    json!({
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": name,
            "digest": digest,
        }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "project": project,
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{
                "name": name,
                "format": "tar",
                "size": size,
                "url": url,
            }],
            "identity": key_identity_json(secret),
        }
    })
}

#[test]
fn verifies_signed_packslip_artifact_and_checks_signer_continuity() {
    let suite = suite!();
    let root = suite.scenario("signer-continuity");
    let (paths, store) = test_store_in(&root);
    let secret = sample_key(7);
    let other_key = sample_key(9);
    let pubkey_text = secret.public_key().to_file();

    let archive =
        build_tar(&[("vsh-1.0.0/mod.nu", b"export def hello [] { 'hi' }\n")]).expect("build tar");
    let expected_sha256 = sha256_hex(&archive);
    let expected_sha512 = sha512_hex(&archive);

    let archive_for_server = archive.clone();
    let server = spawn_http_server(1, move |path, _| match path {
        "/releases/vsh-1.0.0.tar" => MockResponse::ok(archive_for_server.clone()),
        _ => MockResponse::not_found(),
    })
    .expect("spawn server");

    let stmt = build_archive_statement(
        "github.com/example/vsh",
        "vsh-1.0.0.tar",
        &expected_sha256,
        Some(&expected_sha512),
        archive.len(),
        &format!("{}/releases/vsh-1.0.0.tar", server.base_url),
        &secret,
    );
    let bundle = sign_bundle(&stmt, &secret).expect("sign bundle");
    let http = ReqwestTransport::new().expect("reqwest transport");
    let mirror = MirrorConfig::default();
    let nu_proj = presets::nu();

    let req = PackslipRequest {
        project: "github.com/example/vsh",
        version: "1.0.0",
        mount: "vsh",
        projection: &nu_proj,
        resource: None,
        subpath: None,
        strip_prefix: Some(true),
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };

    let fetched = fetch_packslip_from_bundle(&http, &store, &req, &bundle, &opts)
        .expect("signed packslip artifact must verify and ingest");
    assert_eq!(
        fetched.archive_sha256.as_deref(),
        Some(expected_sha256.as_str())
    );
    assert_eq!(fetched.signer.scheme, "sigstore-key");
    assert!(fetched.stored.path.join("mod.nu").is_file());
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("store tree verifies");

    // Wrong pinned key fails before any network call.
    let wrong_pubkey = other_key.public_key().to_file();
    let bad_signer_req = PackslipRequest {
        pubkey: Some(&wrong_pubkey),
        ..req
    };
    let err = fetch_packslip_from_bundle(&http, &store, &bad_signer_req, &bundle, &opts)
        .expect_err("mismatched signer key must fail");
    assert!(matches!(
        err,
        FetchError::PackslipVerify {
            project: _,
            reason: _,
        }
    ));

    // Downgrade from sigstore-oidc -> sigstore-key is refused.
    let oidc_prev = LockedSigner {
        scheme: "sigstore-oidc".to_owned(),
        issuer: Some("https://token.actions.githubusercontent.com".to_owned()),
        key_id: "https://github.com/example/vsh/.github/workflows/release.yml@refs/tags/v0.9.0"
            .to_owned(),
        pin_workflow: true,
        repository_id: Some("42".to_owned()),
        signed_project: Some("github.com/example/vsh".to_owned()),
        fingerprint: None,
        attested_by: Some("vendor".to_owned()),
        list_sequence: None,
    };
    let downgrade_req = PackslipRequest {
        previous_signer: Some(&oidc_prev),
        ..req
    };
    let downgrade_err = fetch_packslip_from_bundle(&http, &store, &downgrade_req, &bundle, &opts)
        .expect_err("oidc to key downgrade must fail");
    assert!(matches!(
        downgrade_err,
        FetchError::SignerPolicy {
            project: _,
            reason: _,
        }
    ));
}

#[test]
fn rejects_tampered_packslip_artifact_digest() {
    let suite = suite!();
    let root = suite.scenario("tampered-digest");
    let (_paths, store) = test_store_in(&root);
    let secret = sample_key(8);
    let pubkey_text = secret.public_key().to_file();

    let archive = build_tar(&[("vsh-1.0.0/mod.nu", b"export def ok [] { 1 }\n")]).expect("tar");
    let expected_sha256 = sha256_hex(&archive);
    let server = spawn_http_server(1, move |_, _| MockResponse::ok(b"corrupted bytes".to_vec()))
        .expect("spawn server");

    let stmt = build_archive_statement(
        "github.com/example/vsh",
        "vsh-1.0.0.tar",
        &expected_sha256,
        None,
        archive.len(),
        &format!("{}/releases/tampered.tar", server.base_url),
        &secret,
    );
    let bundle = sign_bundle(&stmt, &secret).expect("sign tampered bundle");
    let http = ReqwestTransport::new().expect("reqwest transport");
    let mirror = MirrorConfig::default();
    let nu_proj = presets::nu();
    let req = PackslipRequest {
        project: "github.com/example/vsh",
        version: "1.0.0",
        mount: "vsh",
        projection: &nu_proj,
        resource: None,
        subpath: None,
        strip_prefix: Some(true),
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };

    let digest_err = fetch_packslip_from_bundle(&http, &store, &req, &bundle, &opts)
        .expect_err("corrupted download must fail digest check");
    assert!(matches!(
        digest_err,
        FetchError::DigestMismatch {
            algorithm: "sha256",
            subject: _,
            expected: _,
            found: _,
        }
    ));
}

#[test]
fn selects_archive_resource_through_mirror() {
    let suite = suite!();
    let root = suite.scenario("archive-mirror");
    let (_paths, store) = test_store_in(&root);
    let secret = sample_key(11);
    let pubkey_text = secret.public_key().to_file();

    let bundle_tar = build_tar(&[
        ("release-1.0/bin/tool", b"binary"),
        ("release-1.0/skills/kiban/SKILL.md", b"# kiban skill\n"),
    ])
    .expect("build archive tar");
    let bundle_sha = sha256_hex(&bundle_tar);
    let bundle_len = bundle_tar.len();

    let server = spawn_http_server(1, move |path, _| match path {
        "/mirror/bundle.tar" => MockResponse::ok(bundle_tar.clone()),
        _ => MockResponse::not_found(),
    })
    .expect("spawn mirror server");

    let archive_stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [{ "name": "bundle.tar", "digest": { "sha256": bundle_sha } }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "project": "github.com/example/kiban",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{
                "name": "bundle.tar",
                "format": "tar",
                "size": bundle_len,
                "url": "https://upstream.example/bundle.tar",
            }],
            "resources": [{
                "kind": "skill",
                "name": "kiban",
                "archive": "release-1.0/skills/kiban",
            }],
            "identity": key_identity_json(&secret),
        }
    });
    let archive_bundle = sign_bundle(&archive_stmt, &secret).expect("sign archive bundle");

    let mut prefixes = BTreeMap::new();
    prefixes.insert(
        "https://upstream.example".to_owned(),
        format!("{}/mirror", server.base_url),
    );
    let mirror = MirrorConfig::new(prefixes, None, MirrorMode::Enabled);
    let http = ReqwestTransport::new().expect("reqwest transport");
    let skills_proj = presets::skills();
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let req = PackslipRequest {
        project: "github.com/example/kiban",
        version: "1.0.0",
        mount: "kiban",
        projection: &skills_proj,
        resource: None,
        subpath: None,
        strip_prefix: Some(true),
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };

    let fetched_archive = fetch_packslip_from_bundle(&http, &store, &req, &archive_bundle, &opts)
        .expect("archive resource succeeds through mirror");
    assert_eq!(
        fetched_archive.resolved_resource.as_deref(),
        Some("skill/kiban")
    );
    assert_eq!(
        fetched_archive.resource_subpath.as_deref(),
        Some("release-1.0/skills/kiban")
    );
    assert!(
        fetched_archive
            .stored
            .path
            .join("release-1.0/skills/kiban/SKILL.md")
            .is_file()
    );
}

#[test]
fn selects_asset_resource_through_mirror() {
    let suite = suite!();
    let root = suite.scenario("asset-mirror");
    let (_paths, store) = test_store_in(&root);
    let secret = sample_key(11);
    let pubkey_text = secret.public_key().to_file();

    let bundle_sha = "a".repeat(64);
    let skill_asset_tar =
        build_tar(&[("kiban-skill/SKILL.md", b"# asset skill\n")]).expect("build skill asset tar");
    let asset_sha = sha256_hex(&skill_asset_tar);

    let server = spawn_http_server(1, move |path, _| match path {
        "/mirror/kiban-skill.tar" => MockResponse::ok(skill_asset_tar.clone()),
        _ => MockResponse::not_found(),
    })
    .expect("spawn mirror server");

    let mut prefixes = BTreeMap::new();
    prefixes.insert(
        "https://upstream.example".to_owned(),
        format!("{}/mirror", server.base_url),
    );
    let mirror = MirrorConfig::new(prefixes, None, MirrorMode::Enabled);
    let http = ReqwestTransport::new().expect("reqwest transport");
    let skills_proj = presets::skills();
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let req = PackslipRequest {
        project: "github.com/example/kiban",
        version: "1.0.0",
        mount: "kiban",
        projection: &skills_proj,
        resource: None,
        subpath: None,
        strip_prefix: Some(true),
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };

    let asset_stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [
            { "name": "bundle.tar", "digest": { "sha256": bundle_sha } },
            { "name": "kiban-skill.tar", "digest": { "sha256": asset_sha } }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "project": "github.com/example/kiban",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{ "name": "bundle.tar", "format": "tar", "size": 1024 }],
            "resources": [{
                "kind": "skill",
                "name": "kiban",
                "asset": "kiban-skill.tar",
                "url": "https://upstream.example/kiban-skill.tar",
            }],
            "identity": key_identity_json(&secret),
        }
    });
    let asset_bundle = sign_bundle(&asset_stmt, &secret).expect("sign asset bundle");
    let fetched_asset = fetch_packslip_from_bundle(&http, &store, &req, &asset_bundle, &opts)
        .expect("asset resource verifies");
    assert_eq!(
        fetched_asset.archive_sha256.as_deref(),
        Some(asset_sha.as_str())
    );
    assert!(fetched_asset.stored.path.join("SKILL.md").is_file());
}

#[test]
fn selects_repo_resource_and_refuses_exec() {
    let suite = suite!();
    let root = suite.scenario("repo-exec");
    let (_paths, store) = test_store_in(&root);
    let secret = sample_key(12);
    let pubkey_text = secret.public_key().to_file();
    let http = ReqwestTransport::new().expect("reqwest transport");
    let mirror = MirrorConfig::default();
    let skills_proj = presets::skills();
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let req = PackslipRequest {
        project: "github.com/example/kiban",
        version: "1.0.0",
        mount: "kiban",
        projection: &skills_proj,
        resource: None,
        subpath: None,
        strip_prefix: Some(true),
        fingerprint: None,
        pubkey: Some(&pubkey_text),
        previous_signer: None,
    };

    let bundle_sha = "a".repeat(64);
    let repo = TestRepo::init_branch(suite.scenario("upstream-repo"), "main");
    let commit_sha = repo
        .file("skills/kiban/SKILL.md", "# repo skill\n")
        .commit("initial");
    let repo_url = repo.path().display().to_string();
    let repo_stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [{ "name": "bundle.tar", "digest": { "sha256": bundle_sha } }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "project": "github.com/example/kiban",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "source": { "repo": repo_url, "commit": commit_sha },
            "artifacts": [{ "name": "bundle.tar", "format": "tar", "size": 1024 }],
            "resources": [{ "kind": "skill", "name": "kiban", "repo": "skills/kiban" }],
            "identity": key_identity_json(&secret),
        }
    });
    let repo_bundle = sign_bundle(&repo_stmt, &secret).expect("sign repo bundle");
    let fetched_repo = fetch_packslip_from_bundle(&http, &store, &req, &repo_bundle, &opts)
        .expect("repo resource fetches pinned commit");
    assert_eq!(
        fetched_repo.source_commit.as_deref(),
        Some(commit_sha.as_str())
    );
    assert_eq!(
        fetched_repo.resource_subpath.as_deref(),
        Some("skills/kiban")
    );
    assert!(
        fetched_repo
            .stored
            .path
            .join("skills/kiban/SKILL.md")
            .is_file()
    );

    let exec_stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [{ "name": "bundle.tar", "digest": { "sha256": bundle_sha } }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "project": "github.com/example/kiban",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{
                "name": "bundle.tar",
                "format": "tar",
                "size": 1024,
                "bin": ["kiban"],
            }],
            "resources": [{
                "kind": "completion",
                "shells": ["nushell"],
                "exec": ["kiban", "complete", "{shell}"],
            }],
            "identity": key_identity_json(&secret),
        }
    });
    let exec_bundle = sign_bundle(&exec_stmt, &secret).expect("sign exec bundle");
    let exec_req = PackslipRequest {
        resource: Some("completion/kiban/nushell"),
        ..req
    };
    let exec_err = fetch_packslip_from_bundle(&http, &store, &exec_req, &exec_bundle, &opts)
        .expect_err("exec resource must be refused");
    assert!(matches!(
        exec_err,
        FetchError::ExecResourceRefused {
            project: _,
            resource: _,
        }
    ));
}

#[rstest::rstest]
#[case::omitted(None)]
#[case::latest(Some("latest"))]
#[case::latest_upper(Some("LATEST"))]
fn packslip_fetcher_resolves_floating_version_and_pins_concrete_lock(
    #[case] floating: Option<&str>,
) {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("store"));
    let secret = sample_key(45);
    let pubkey_text = secret.public_key().to_file();
    let archive = build_tar(&[("pkg-1.0.0/mod.nu", b"export def ok [] { 1 }\n")]).expect("tar");
    let sha256 = sha256_hex(&archive);
    let stmt = json!({
        "_type": STATEMENT_TYPE,
        "subject": [{ "name": "pkg.tar", "digest": { "sha256": sha256 } }],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "project": "github.com/example/fb",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{
                "name": "pkg.tar",
                "format": "tar",
                "size": archive.len(),
                "urls": ["https://upstream.example/pkg.tar"],
            }],
            "resources": [{
                "kind": "nu-module",
                "name": "fb",
                "archive": "pkg.tar",
            }],
            "identity": key_identity_json(&secret),
        }
    });
    let bundle = sign_bundle(&stmt, &secret).expect("sign bundle");
    let transport = InMemoryTransport::new([
        (
            "https://api.github.com/repos/example/fb/releases/latest".to_owned(),
            MockResponse::ok(br#"{"tag_name":"v1.0.0"}"#.to_vec()),
        ),
        (
            "https://github.com/example/fb/releases/download/v1.0.0/packslip.sigstore.json"
                .to_owned(),
            MockResponse::ok(bundle.into_bytes()),
        ),
        (
            "https://github.com/example/fb/releases/download/v1.0.0/pkg.tar".to_owned(),
            MockResponse::ok(archive),
        ),
    ]);
    let mirror = MirrorConfig::default();
    let opts = FetchOptions {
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
        options: &opts,
    };
    let pkg = ResolvedPackage {
        key: "fb".to_owned(),
        source: PackageSource::Packslip {
            project: "github.com/example/fb".to_owned(),
        },
        raw_source: "packslip:github.com/example/fb".to_owned(),
        version: floating.map(str::to_owned),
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
    let fetched = SourceFetcher::fetch(&PackslipFetcher, &pkg, None, &ctx)
        .expect("floating packslip version resolves");
    assert_eq!(fetched.locked.version, "1.0.0");
}
