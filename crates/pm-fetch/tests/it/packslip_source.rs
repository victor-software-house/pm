//! Tests for `packslip:` checks, resources, mirrors, and signers.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::{fs, io};

use jiff::Timestamp;
use packslip::minisign::{SecretKey, key_id_hex};
use packslip::model::{PREDICATE_TYPE, RELEASES_PREDICATE_TYPE, STATEMENT_TYPE};
use pm_core::{LockedSigner, presets};
use pm_fetch::{
    FetchError, LogPolicy, MirrorConfig, MirrorMode, PackslipOptions, PackslipRequest,
    ReqwestTransport, TrustRootSource, fetch_packslip_from_bundle, sha256_hex, sha512_hex,
    verify_and_resolve_release_list,
};
use pm_store::verify_tree;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{MockResponse, build_tar, sign_bundle, spawn_http_server, test_store};

fn sample_key(seed_byte: u8) -> SecretKey {
    SecretKey::from_seed([seed_byte; 32])
}

fn key_identity_json(secret: &SecretKey) -> Value {
    json!({
        "scheme": "sigstore-key",
        "key_id": key_id_hex(&secret.public_key().key_id),
    })
}

fn build_archive_statement(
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
    let temp = TempDir::new().expect("temp dir");
    let (paths, store) = test_store(&temp);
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
    let temp = TempDir::new().expect("temp dir");
    let (_paths, store) = test_store(&temp);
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
    let temp = TempDir::new().expect("temp dir");
    let (_paths, store) = test_store(&temp);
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
    let temp = TempDir::new().expect("temp dir");
    let (_paths, store) = test_store(&temp);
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
    let temp = TempDir::new().expect("temp dir");
    let (_paths, store) = test_store(&temp);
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
    let (repo_url, commit_sha) =
        create_local_git_fixture(temp.path(), "skills/kiban/SKILL.md", "# repo skill\n")
            .expect("create local git fixture");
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

fn create_local_git_fixture(
    root: &Path,
    rel_file: &str,
    contents: &str,
) -> io::Result<(String, String)> {
    let repo_dir = root.join("upstream-repo");
    fs::create_dir_all(&repo_dir)?;
    let target = repo_dir.join(rel_file);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target, contents)?;

    let run = |args: &[&str]| -> io::Result<String> {
        let out = Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };

    run(&["init", "--quiet", "--initial-branch=main"])?;
    run(&["config", "user.email", "test@example.com"])?;
    run(&["config", "user.name", "Test"])?;
    run(&["add", "."])?;
    run(&["commit", "--quiet", "-m", "initial"])?;
    let sha = run(&["rev-parse", "HEAD"])?;
    Ok((repo_dir.display().to_string(), sha))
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
    "https://api.github.com/repos/example/mono/releases/latest",
    r#"{"tag_name":"nu-lib-v2.0.1"}"#,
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
    let suite = ctl_fixture::suite!();
    let (_paths, store) = crate::test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();
    let transport = crate::InMemoryTransport::new([(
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
    let pkg = pm_core::ResolvedPackage {
        key: "pkg".to_owned(),
        source: pm_core::PackageSource::Packslip {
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
    let suite = ctl_fixture::suite!();
    let (_paths, store) = crate::test_store_in(&suite.scenario("store"));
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
    let transport = crate::InMemoryTransport::new([(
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
    let pkg = pm_core::ResolvedPackage {
        key: "mise".to_owned(),
        source: pm_core::PackageSource::Packslip {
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
    let suite = ctl_fixture::suite!();
    let (_paths, store) = crate::test_store_in(&suite.scenario("store"));
    let mirror = MirrorConfig::default();
    let transport = crate::InMemoryTransport::new([(
        "https://api.github.com/repos/example/mono/releases/latest".to_owned(),
        MockResponse::ok(br#"{"tag_name":"other-lib-v3.0.0"}"#.to_vec()),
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
    let pkg = pm_core::ResolvedPackage {
        key: "nu-lib".to_owned(),
        source: pm_core::PackageSource::Packslip {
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
