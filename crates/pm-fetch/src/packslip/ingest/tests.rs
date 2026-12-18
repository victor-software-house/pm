//! Tests for `packslip` file picks and URL helpers.

use std::collections::BTreeMap;

use ctl_fixture::suite;
use packslip::model::Statement;
use pm_core::{LockedSigner, presets};
use pm_store::{ArchiveFormat, FsStore, StorePaths};
use rstest::rstest;
use serde_json::json;

use super::{
    artifact_archive_format, default_release_file_url, ingest_resource,
    is_supported_packslip_format, select_artifact_for_resource, select_packslip_resource,
    select_platform_neutral_artifact,
};
use crate::mirror::MirrorConfig;
use crate::transport::{HttpResponse, HttpTransport, sha256_hex};
use crate::{FetchError, PackslipRequest};

struct EmptyTransport;

impl HttpTransport for EmptyTransport {
    fn get(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        _max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        Err(FetchError::HttpStatus {
            url: url.to_owned(),
            status: 404,
        })
    }
}

struct OkBytesTransport;

impl HttpTransport for OkBytesTransport {
    fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"hello".to_vec(),
        })
    }
}

fn sample_signer() -> LockedSigner {
    LockedSigner {
        scheme: "sigstore-oidc".to_owned(),
        issuer: Some("https://token.actions.githubusercontent.com".to_owned()),
        key_id: "repo:org/pkg:main".to_owned(),
        pin_workflow: true,
        repository_id: Some("1".to_owned()),
        signed_project: Some("github.com/org/pkg".to_owned()),
        fingerprint: Some("ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        attested_by: Some("vendor".to_owned()),
        list_sequence: None,
    }
}

fn statement_from(value: serde_json::Value) -> Statement {
    serde_json::from_value(value).expect("valid statement")
}

fn base_req<'a>(
    project: &'a str,
    mount: &'a str,
    resource: Option<&'a str>,
    proj: &'a pm_core::Projection,
) -> PackslipRequest<'a> {
    PackslipRequest {
        project,
        version: "1.0.0",
        mount,
        projection: proj,
        resource,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        previous_signer: None,
    }
}

#[rstest]
#[case::tar_gz(Some("tar.gz"), true, ArchiveFormat::TarGz)]
#[case::tgz(Some("tgz"), true, ArchiveFormat::TarGz)]
#[case::tar_zst(Some("tar.zst"), true, ArchiveFormat::TarZst)]
#[case::tzst(Some("tzst"), true, ArchiveFormat::TarZst)]
#[case::tar_xz(Some("tar.xz"), true, ArchiveFormat::TarXz)]
#[case::txz(Some("txz"), true, ArchiveFormat::TarXz)]
#[case::tar(Some("tar"), true, ArchiveFormat::Tar)]
#[case::zip(Some("zip"), true, ArchiveFormat::Zip)]
#[case::raw(Some("raw"), true, ArchiveFormat::RawFile)]
#[case::unknown(Some("dmg"), false, ArchiveFormat::RawFile)]
fn classifies_packslip_artifact_formats(
    #[case] fmt: Option<&str>,
    #[case] supported: bool,
    #[case] expected: ArchiveFormat,
) {
    assert_eq!(is_supported_packslip_format(fmt), supported);
    let stmt = statement_from(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "a.bin", "digest": { "sha256": sha256_hex(b"x") } }],
        "predicateType": "https://packslip.dev/release/v1",
        "predicate": {
            "project": "github.com/org/pkg",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{ "name": "a.bin", "size": 1, "format": fmt }],
            "identity": { "scheme": "sigstore-key", "key_id": "0102030405060708" }
        }
    }));
    let art = &stmt.predicate.artifacts[0];
    let got = artifact_archive_format(art, b"x");
    if supported {
        assert_eq!(got.expect("supported"), expected);
    } else {
        let err = got.expect_err("unsupported rejected");
        assert!(
            matches!(
                err,
                FetchError::NoMatchingArtifact {
                    project: _,
                    reason: _
                }
            ),
            "{err}"
        );
    }
}

#[rstest]
#[case::github(
    "github.com/org/pkg",
    Some("https://github.com/org/pkg/releases/download/v1.0.0/a.tar.gz")
)]
#[case::gitlab(
    "gitlab.com/grp/sub/pkg",
    Some("https://gitlab.com/grp/sub/pkg/-/releases/v1.0.0/downloads/a.tar.gz")
)]
#[case::domain("mise.jdx.dev", None)]
fn builds_default_release_file_urls(#[case] project: &str, #[case] expected: Option<&str>) {
    let stmt = statement_from(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [],
        "predicateType": "https://packslip.dev/release/v1",
        "predicate": {
            "project": project,
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [],
            "identity": { "scheme": "sigstore-key", "key_id": "0102030405060708" }
        }
    }));
    assert_eq!(
        default_release_file_url(project, "1.0.0", &stmt, "a.tar.gz").as_deref(),
        expected
    );
}

fn assert_no_matching_artifact(err: &FetchError) {
    assert!(
        matches!(
            err,
            FetchError::NoMatchingArtifact {
                project: _,
                reason: _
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
fn selects_resources_artifacts_and_refuses_exec_and_invalid_sources() {
    let suite = suite!();
    let root = suite.scenario("ingest-unit");
    let store = FsStore::new(StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    ));
    let nu = presets::nu();
    let skill_proj = presets::skills();
    let stmt = statement_from(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "pkg-linux.tar.gz", "digest": { "sha256": sha256_hex(b"abc") } }],
        "predicateType": "https://packslip.dev/release/v1",
        "predicate": {
            "project": "github.com/org/pkg",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [
                { "name": "pkg-linux.tar.gz", "size": 3, "format": "tar.gz", "os": "linux", "arch": "amd64" }
            ],
            "resources": [
                { "kind": "skill", "archive": "skills/demo", "os": "linux", "arch": "amd64" },
                { "kind": "skill", "name": "execmod", "exec": ["bin/run"] },
                { "kind": "skill", "name": "badsrc" },
                { "kind": "skill", "name": "badref", "archive": "x", "artifact": "missing.tar.gz" }
            ],
            "identity": { "scheme": "sigstore-key", "key_id": "0102030405060708" }
        }
    }));

    // No platform-neutral artifact present.
    let err = select_platform_neutral_artifact("github.com/org/pkg", &stmt)
        .expect_err("platform-specific artifact is not neutral");
    assert_no_matching_artifact(&err);

    // Explicit missing resource fails.
    let req_missing = base_req("github.com/org/pkg", "m", Some("skill/nope"), &skill_proj);
    let err = select_packslip_resource(&req_missing, &stmt).expect_err("missing resource fails");
    assert!(
        matches!(
            err,
            FetchError::ResourceNotFound {
                project: _,
                resource: _
            }
        ),
        "{err}"
    );

    // Kind-only fallback matches sole nameless resource.
    let req_kind = base_req("github.com/org/pkg", "other", None, &skill_proj);
    let (id, res) = select_packslip_resource(&req_kind, &stmt)
        .expect("select ok")
        .expect("kind match");
    assert_eq!(id, "skill");
    assert_eq!(
        select_artifact_for_resource("github.com/org/pkg", &stmt, res)
            .expect("matched os/arch")
            .name,
        "pkg-linux.tar.gz"
    );

    // Explicit missing artifact ref fails.
    let badref_res = &stmt.predicate.resources[3];
    let err = select_artifact_for_resource("github.com/org/pkg", &stmt, badref_res)
        .expect_err("missing artifact ref fails");
    assert_no_matching_artifact(&err);

    // Exec resource is refused and empty-source resource errors.
    let mirror = MirrorConfig::default();
    let req_exec = base_req("github.com/org/pkg", "execmod", Some("skill/execmod"), &nu);
    let exec_res = &stmt.predicate.resources[1];
    let err = ingest_resource(
        &EmptyTransport,
        &store,
        &req_exec,
        &stmt,
        "skill/execmod",
        exec_res,
        sample_signer(),
        &mirror,
    )
    .expect_err("exec must be refused");
    assert!(matches!(
        err,
        FetchError::ExecResourceRefused {
            project: _,
            resource: _
        }
    ));

    let req_badsrc = base_req("github.com/org/pkg", "badsrc", Some("skill/badsrc"), &nu);
    let badsrc_res = &stmt.predicate.resources[2];
    let err = ingest_resource(
        &EmptyTransport,
        &store,
        &req_badsrc,
        &stmt,
        "skill/badsrc",
        badsrc_res,
        sample_signer(),
        &mirror,
    )
    .expect_err("empty source must fail");
    assert_packslip_verify(&err);
}

#[test]
fn rejects_size_mismatch_and_missing_resource_fields() {
    let suite = suite!();
    let root = suite.scenario("ingest-errors");
    let store = FsStore::new(StorePaths::from_roots(
        &root.join("data"),
        &root.join("state"),
        &root.join("config"),
    ));
    let nu = presets::nu();
    let mirror = MirrorConfig::default();
    let req = base_req("github.com/org/pkg", "badsrc", Some("skill/badsrc"), &nu);
    let bad_art_stmt = statement_from(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "ok.tar", "digest": { "sha256": sha256_hex(b"hello") } }],
        "predicateType": "https://packslip.dev/release/v1",
        "predicate": {
            "project": "github.com/org/pkg",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [
                { "name": "missing-subj.tar", "size": 5, "format": "tar" },
                { "name": "ok.tar", "size": 999, "format": "tar", "url": "https://u.test/ok.tar" }
            ],
            "resources": [
                { "kind": "skill", "name": "noarchive" },
                { "kind": "skill", "name": "noasset", "asset": "absent.tar" }
            ],
            "identity": { "scheme": "sigstore-key", "key_id": "0102030405060708" }
        }
    }));
    let ok_art = &bad_art_stmt.predicate.artifacts[1];
    let missing_art = &bad_art_stmt.predicate.artifacts[0];
    let err = super::download_and_verify_artifact(
        &EmptyTransport,
        &req,
        &bad_art_stmt,
        missing_art,
        &mirror,
    )
    .expect_err("missing subject fails");
    assert_packslip_verify(&err);
    let err = super::download_and_verify_artifact(
        &OkBytesTransport,
        &req,
        &bad_art_stmt,
        ok_art,
        &mirror,
    )
    .expect_err("size mismatch fails");
    assert!(
        matches!(
            err,
            FetchError::SizeMismatch {
                subject: _,
                expected: _,
                found: _
            }
        ),
        "{err}"
    );
    let err = super::ingest_asset_resource(
        &EmptyTransport,
        &store,
        &req,
        &bad_art_stmt,
        "skill/noasset",
        &bad_art_stmt.predicate.resources[1],
        sample_signer(),
        &mirror,
    )
    .expect_err("unsigned asset fails");
    assert_packslip_verify(&err);
    let err = super::ingest_archive_resource(
        &EmptyTransport,
        &store,
        &req,
        &bad_art_stmt,
        "skill/noarchive",
        &bad_art_stmt.predicate.resources[0],
        sample_signer(),
        &mirror,
    )
    .expect_err("missing archive subpath fails");
    assert_packslip_verify(&err);
    let err = super::ingest_repo_resource(
        &store,
        &req,
        &bad_art_stmt,
        "skill/norepo",
        &bad_art_stmt.predicate.resources[0],
        sample_signer(),
        &mirror,
    )
    .expect_err("missing repo subpath fails");
    assert_packslip_verify(&err);
}

#[test]
fn detects_missing_format_and_rejects_neutral_without_format() {
    let no_fmt_stmt = statement_from(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "auto.tar.gz", "digest": { "sha256": sha256_hex(b"x") } }],
        "predicateType": "https://packslip.dev/release/v1",
        "predicate": {
            "project": "github.com/org/pkg",
            "version": "1.0.0",
            "published_at": "2026-12-01T00:00:00Z",
            "artifacts": [{ "name": "auto.tar.gz", "size": 1 }],
            "identity": { "scheme": "sigstore-key", "key_id": "0102030405060708" }
        }
    }));
    assert_eq!(
        artifact_archive_format(&no_fmt_stmt.predicate.artifacts[0], b"x").expect("detect"),
        ArchiveFormat::TarGz
    );
    assert_eq!(
        default_release_file_url("github.com/org/pkg", "1.0.0", &no_fmt_stmt, "a.tar").as_deref(),
        Some("https://github.com/org/pkg/releases/download/v1.0.0/a.tar")
    );
    let err = select_platform_neutral_artifact("github.com/org/pkg", &no_fmt_stmt)
        .expect_err("missing format is not neutral");
    assert!(
        matches!(
            err,
            FetchError::NoMatchingArtifact {
                project: _,
                reason: _
            }
        ),
        "{err}"
    );
}
