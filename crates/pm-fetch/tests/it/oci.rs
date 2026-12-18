//! Tests for OCI hash checks and auth.

use ctl_fixture::suite;
use pm_core::{PackageSource, ResolvedPackage, presets};
use pm_fetch::{
    FetchContext, FetchError, FetchOptions, LogPolicy, MirrorConfig, MirrorMode, OciCredentials,
    OciRequest, OciTransport, PinPolicy, RegistryCredential, ReqwestTransport, TrustRootSource,
    fetch_oci, fetch_package, sha256_hex,
};
use pm_store::{StripPrefix, verify_tree};
use serde_json::json;

use crate::{InMemoryTransport, MockResponse, build_tar, spawn_http_server, test_store_in};

#[test]
fn fetches_verified_oci_artifact_with_bearer_auth_and_rejects_unpinned_or_tampered() {
    let suite = suite!();
    let root = suite.scenario("bearer");
    let (paths, store) = test_store_in(&root);
    let http = ReqwestTransport::new().expect("reqwest transport");
    let mirror = MirrorConfig::default();

    let layer_tar =
        build_tar(&[("pack/rules.luau", b"return { ok = true }\n")]).expect("build layer tar");
    let layer_hex = sha256_hex(&layer_tar);
    let layer_digest = format!("sha256:{layer_hex}");

    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer_tar.len(),
            "annotations": {
                "org.opencontainers.image.title": "pack.tar"
            }
        }]
    }))
    .expect("serialize oci manifest");
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

    let manifest_path = format!("/v2/org/pack/manifests/{manifest_digest}");
    let blob_path = format!("/v2/org/pack/blobs/{layer_digest}");

    let server = spawn_http_server(6, move |path, headers| {
        if path.starts_with("/token") {
            return MockResponse::ok_json(
                serde_json::to_vec(&json!({ "token": "secret-tok" })).unwrap_or_default(),
            );
        }

        let authed = headers
            .get("authorization")
            .is_some_and(|val| val == "Bearer secret-tok");
        if !authed && path == manifest_path {
            return MockResponse {
                status: 401,
                headers: vec![(
                    "WWW-Authenticate".to_owned(),
                    format!(
                        r#"Bearer realm="http://{}/token",service="local",scope="repository:org/pack:pull""#,
                        headers.get("host").map_or("127.0.0.1", String::as_str)
                    ),
                )],
                body: Vec::new(),
            };
        }

        if path == manifest_path || path == "/v2/org/pack/manifests/v1" {
            return MockResponse::ok_json(manifest_bytes.clone());
        }
        if path == blob_path {
            return MockResponse::ok(layer_tar.clone());
        }
        MockResponse {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        }
    })
    .expect("spawn oci registry");

    let reference = format!("{}/org/pack:v1", server.host_port);

    // 1. Unpinned ref fails under --locked with no HTTP call.
    let unpinned_req = OciRequest {
        reference: &reference,
        digest: None,
        strip_prefix: StripPrefix::Auto,
        pin_policy: PinPolicy::Locked,
        transport: OciTransport::AllowHttpForLoopback,
        mirror: &mirror,
        credentials: OciCredentials::None,
    };
    let unpinned_err =
        fetch_oci(&http, &store, &unpinned_req).expect_err("unpinned oci must fail under locked");
    assert!(matches!(
        unpinned_err,
        FetchError::OciUnpinned { reference: _ }
    ));

    // 2. Pinned hash passes auth, manifest check, and blob check.
    let pinned_req = OciRequest {
        digest: Some(&manifest_digest),
        ..unpinned_req
    };
    let fetched = fetch_oci(&http, &store, &pinned_req).expect("pinned oci artifact verifies");
    assert_eq!(fetched.manifest_digest, manifest_digest);
    assert_eq!(fetched.layer_sha256, layer_hex);
    assert!(fetched.stored.path.join("rules.luau").is_file());
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("oci store tree verifies");

    // 3. Unlocked tag resolves to the real manifest hash.
    let unlocked_req = OciRequest {
        digest: None,
        pin_policy: PinPolicy::AllowResolve,
        ..unpinned_req
    };
    let resolved = fetch_oci(&http, &store, &unlocked_req).expect("unlocked oci tag resolves");
    assert_eq!(resolved.manifest_digest, manifest_digest);
    assert_eq!(resolved.stored.tree_blake3, fetched.stored.tree_blake3);
}

#[test]
fn rejects_tampered_oci_manifest_and_blob_digests() {
    let suite = suite!();
    let root = suite.scenario("tampered");
    let (_paths, store) = test_store_in(&root);
    let http = ReqwestTransport::new().expect("reqwest transport");
    let mirror = MirrorConfig::default();

    let expected_blob_digest = format!("sha256:{}", "c".repeat(64));
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": expected_blob_digest,
            "size": 10,
        }]
    }))
    .expect("serialize manifest");
    let real_manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let wrong_manifest_digest = format!("sha256:{}", "d".repeat(64));

    let server = spawn_http_server(3, move |path, _| {
        if path.contains("/manifests/") {
            return MockResponse::ok_json(manifest_bytes.clone());
        }
        if path.contains("/blobs/") {
            return MockResponse::ok(b"0123456789".to_vec());
        }
        MockResponse {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        }
    })
    .expect("spawn bad oci registry");

    let reference = format!("{}/org/pack", server.host_port);

    // Wrong manifest digest must fail immediately (1 req).
    let bad_manifest_req = OciRequest {
        reference: &reference,
        digest: Some(&wrong_manifest_digest),
        strip_prefix: StripPrefix::Auto,
        pin_policy: PinPolicy::Locked,
        transport: OciTransport::AllowHttpForLoopback,
        mirror: &mirror,
        credentials: OciCredentials::None,
    };
    let manifest_err = fetch_oci(&http, &store, &bad_manifest_req)
        .expect_err("tampered manifest digest must fail");
    assert!(matches!(
        manifest_err,
        FetchError::DigestMismatch {
            algorithm: "sha256",
            subject: _,
            expected: _,
            found: _,
        }
    ));

    // Real manifest digest with wrong blob digest fails on blob verification (2
    // reqs).
    let bad_blob_req = OciRequest {
        digest: Some(&real_manifest_digest),
        ..bad_manifest_req
    };
    let blob_err =
        fetch_oci(&http, &store, &bad_blob_req).expect_err("tampered blob digest must fail");
    assert!(matches!(
        blob_err,
        FetchError::DigestMismatch {
            algorithm: "sha256",
            subject: _,
            expected: _,
            found: _,
        }
    ));
}

#[test]
fn oci_fetcher_runs_against_in_memory_transport_without_tcp() {
    let suite = suite!();
    let root = suite.scenario("in-memory");
    let (paths, store) = test_store_in(&root);
    let mirror = MirrorConfig::default();

    let layer_tar = build_tar(&[("pack/mod.nu", b"export def ok [] { true }\n")]).expect("tar");
    let layer_hex = sha256_hex(&layer_tar);
    let layer_digest = format!("sha256:{layer_hex}");
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer_tar.len(),
        }]
    }))
    .expect("manifest json");
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

    let transport = InMemoryTransport::new([
        (
            format!("https://ghcr.io/v2/org/pack/manifests/{manifest_digest}"),
            MockResponse::ok_json(manifest_bytes),
        ),
        (
            format!("https://ghcr.io/v2/org/pack/blobs/{layer_digest}"),
            MockResponse::ok(layer_tar),
        ),
    ]);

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
    let pkg = ResolvedPackage {
        key: "pack".to_owned(),
        source: PackageSource::Oci {
            reference: "ghcr.io/org/pack".to_owned(),
            digest: Some(manifest_digest.clone()),
        },
        raw_source: format!("oci:ghcr.io/org/pack@{manifest_digest}"),
        version: None,
        rev: None,
        projection: presets::nu(),
        mount: "pack".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };

    let fetched = fetch_package(&ctx, &pkg, None).expect("in-memory oci fetch succeeds");
    assert_eq!(
        fetched.locked.manifest_digest.as_deref(),
        Some(manifest_digest.as_str())
    );
    assert!(fetched.stored.path.join("mod.nu").is_file());
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("store verifies");
}

#[test]
fn rewrites_bearer_token_url_without_leaking_origin_basic_auth() {
    use std::collections::BTreeMap;
    use std::fs;

    let suite = ctl_fixture::suite!();
    let root = suite.scenario("mirror-bearer");
    let (paths, store) = test_store_in(&root);
    let http = ReqwestTransport::new().expect("reqwest transport");
    let layer_tar = build_tar(&[("pack/a.txt", b"mirrored ok\n")]).expect("tar");
    let layer_hex = sha256_hex(&layer_tar);
    let layer_digest = format!("sha256:{layer_hex}");
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer_tar.len(),
        }]
    }))
    .expect("manifest json");
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let manifest_path = format!("/v2/org/pack/manifests/{manifest_digest}");
    let blob_path = format!("/v2/org/pack/blobs/{layer_digest}");

    let server = spawn_http_server(4, move |path, headers| {
        if path.starts_with("/token") {
            if headers.contains_key("authorization") {
                return MockResponse {
                    status: 403,
                    headers: Vec::new(),
                    body: b"origin basic auth leaked to mirror".to_vec(),
                };
            }
            return MockResponse::ok_json(
                serde_json::to_vec(&json!({ "token": "tok-mirrored" })).unwrap_or_default(),
            );
        }

        let authed = headers
            .get("authorization")
            .is_some_and(|val| val == "Bearer tok-mirrored");
        if !authed && path == manifest_path {
            return MockResponse {
                status: 401,
                headers: vec![(
                    "WWW-Authenticate".to_owned(),
                    r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:org/pack:pull""#
                        .to_owned(),
                )],
                body: Vec::new(),
            };
        }
        if path == manifest_path {
            return MockResponse::ok_json(manifest_bytes.clone());
        }
        if path == blob_path {
            return MockResponse::ok(layer_tar.clone());
        }
        MockResponse {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        }
    })
    .expect("spawn mirror server");

    let mut replacements = BTreeMap::new();
    replacements.insert(
        r"regex:^https://ghcr\.io/(token\?.*|v2/org/.*)$".to_owned(),
        format!("{}/$1", server.base_url),
    );
    let mirror =
        MirrorConfig::with_replacements(BTreeMap::new(), &replacements, None, MirrorMode::Enabled);
    let cred = RegistryCredential::UsernamePassword {
        username: "robot".to_owned(),
        password: "secret".to_owned(),
    };
    let req = OciRequest {
        reference: "ghcr.io/org/pack",
        digest: Some(&manifest_digest),
        strip_prefix: StripPrefix::Auto,
        pin_policy: PinPolicy::Locked,
        transport: OciTransport::AllowHttpForLoopback,
        mirror: &mirror,
        credentials: OciCredentials::Explicit(&cred),
    };
    let fetched = fetch_oci(&http, &store, &req).expect("mirrored bearer fetch succeeds");
    assert_eq!(fetched.manifest_digest, manifest_digest);
    insta::assert_snapshot!(
        fs::read_to_string(fetched.stored.path.join("a.txt")).expect("read mirrored file"),
        @"mirrored ok"
    );
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("store verifies");
}

#[test]
fn sends_explicit_basic_auth_to_matching_unrewritten_registry_token_host() {
    use std::fs;

    let suite = ctl_fixture::suite!();
    let root = suite.scenario("same-host-bearer");
    let (paths, store) = test_store_in(&root);
    let http = ReqwestTransport::new().expect("reqwest transport");
    let mirror = MirrorConfig::default();
    let layer_tar = build_tar(&[("pack/a.txt", b"direct ok\n")]).expect("tar");
    let layer_hex = sha256_hex(&layer_tar);
    let layer_digest = format!("sha256:{layer_hex}");
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer_tar.len(),
        }]
    }))
    .expect("manifest json");
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let manifest_path = format!("/v2/org/pack/manifests/{manifest_digest}");
    let blob_path = format!("/v2/org/pack/blobs/{layer_digest}");

    let server = spawn_http_server(4, move |path, headers| {
        if path.starts_with("/token") {
            let has_basic = headers
                .get("authorization")
                .is_some_and(|val| val == "Basic cm9ib3Q6c2VjcmV0");
            if !has_basic {
                return MockResponse {
                    status: 403,
                    headers: Vec::new(),
                    body: Vec::new(),
                };
            }
            return MockResponse::ok_json(
                serde_json::to_vec(&json!({ "token": "tok-direct" })).unwrap_or_default(),
            );
        }
        let authed = headers
            .get("authorization")
            .is_some_and(|val| val == "Bearer tok-direct");
        if !authed && path == manifest_path {
            let host = headers.get("host").map_or("", String::as_str);
            return MockResponse {
                status: 401,
                headers: vec![(
                    "WWW-Authenticate".to_owned(),
                    format!(
                        r#"Bearer realm="http://{host}/token",service="{host}",scope="repository:org/pack:pull""#
                    ),
                )],
                body: Vec::new(),
            };
        }
        if path == manifest_path {
            return MockResponse::ok_json(manifest_bytes.clone());
        }
        if path == blob_path {
            return MockResponse::ok(layer_tar.clone());
        }
        MockResponse::not_found()
    })
    .expect("spawn registry server");

    let registry_host = server
        .base_url
        .strip_prefix("http://")
        .expect("http scheme");
    let reference = format!("{registry_host}/org/pack");
    let cred = RegistryCredential::UsernamePassword {
        username: "robot".to_owned(),
        password: "secret".to_owned(),
    };
    let req = OciRequest {
        reference: &reference,
        digest: Some(&manifest_digest),
        strip_prefix: StripPrefix::Auto,
        pin_policy: PinPolicy::Locked,
        transport: OciTransport::AllowHttpForLoopback,
        mirror: &mirror,
        credentials: OciCredentials::Explicit(&cred),
    };
    let fetched = fetch_oci(&http, &store, &req).expect("direct bearer auth succeeds");
    assert_eq!(fetched.manifest_digest, manifest_digest);
    insta::assert_snapshot!(
        fs::read_to_string(fetched.stored.path.join("a.txt")).expect("read direct file"),
        @"direct ok"
    );
    verify_tree(&paths, &fetched.stored.tree_blake3).expect("store verifies");
}

#[test]
fn oci_fetcher_resolves_index_manifest_and_pinned_latest() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("oci-index"));
    let mirror = MirrorConfig::default();
    let layer_tar = build_tar(&[("pack/a.txt", b"idx\n")]).expect("tar");
    let layer_digest = format!("sha256:{}", sha256_hex(&layer_tar));
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer_tar.len(),
        }]
    }))
    .expect("manifest json");
    let child_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let index_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": child_digest,
            "size": manifest_bytes.len(),
            "platform": { "os": "unknown", "architecture": "unknown" }
        }]
    }))
    .expect("index json");
    let index_digest = format!("sha256:{}", sha256_hex(&index_bytes));

    let transport = InMemoryTransport::new([
        (
            format!("https://ghcr.io/v2/org/idx/manifests/{index_digest}"),
            MockResponse::ok_json(index_bytes),
        ),
        (
            format!("https://ghcr.io/v2/org/idx/manifests/{child_digest}"),
            MockResponse::ok_json(manifest_bytes),
        ),
        (
            format!("https://ghcr.io/v2/org/idx/blobs/{layer_digest}"),
            MockResponse::ok(layer_tar),
        ),
    ]);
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
    let pkg = ResolvedPackage {
        key: "idx".to_owned(),
        source: PackageSource::Oci {
            reference: "ghcr.io/org/idx".to_owned(),
            digest: Some(index_digest.clone()),
        },
        raw_source: format!("oci:ghcr.io/org/idx@{index_digest}"),
        version: None,
        rev: None,
        projection: presets::assets(),
        mount: "idx".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let fetched = pm_fetch::SourceFetcher::fetch(&pm_fetch::OciFetcher, &pkg, None, &ctx)
        .expect("index fetch ok");
    assert!(fetched.stored.path.join("a.txt").is_file());
    assert_eq!(
        pm_fetch::SourceFetcher::latest(&pm_fetch::OciFetcher, &pkg, None, &ctx).expect("pinned"),
        pm_fetch::LatestVersion::Pinned
    );
}

fn assert_oci_protocol(err: &FetchError) {
    assert!(
        matches!(
            err,
            FetchError::OciProtocol {
                reference: _,
                reason: _
            }
        ),
        "{err}"
    );
}

fn empty_layers_manifest() -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            "size": 2,
        },
        "layers": [],
    }))
}

#[test]
fn oci_fetcher_rejects_zero_layers_and_wrong_scheme() {
    let suite = suite!();
    let (_paths, store) = test_store_in(&suite.scenario("oci-bad"));
    let mirror = MirrorConfig::default();
    let bad_layers = empty_layers_manifest().expect("bad layers json");
    let bad_digest = format!("sha256:{}", sha256_hex(&bad_layers));
    let transport = InMemoryTransport::new([(
        format!("https://ghcr.io/v2/org/empty/manifests/{bad_digest}"),
        MockResponse::ok_json(bad_layers),
    )]);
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
    let empty_pkg = ResolvedPackage {
        key: "empty".to_owned(),
        source: PackageSource::Oci {
            reference: "ghcr.io/org/empty".to_owned(),
            digest: Some(bad_digest.clone()),
        },
        raw_source: format!("oci:ghcr.io/org/empty@{bad_digest}"),
        version: None,
        rev: None,
        projection: presets::assets(),
        mount: "empty".to_owned(),
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        dependencies: Vec::new(),
        requested_by: Vec::new(),
    };
    let err = pm_fetch::SourceFetcher::fetch(&pm_fetch::OciFetcher, &empty_pkg, None, &ctx)
        .expect_err("zero layers rejected");
    assert_oci_protocol(&err);

    let wrong_pkg = ResolvedPackage {
        source: PackageSource::Git {
            url: "https://example.invalid/r.git".to_owned(),
        },
        ..empty_pkg
    };
    let err = pm_fetch::SourceFetcher::fetch(&pm_fetch::OciFetcher, &wrong_pkg, None, &ctx)
        .expect_err("wrong scheme rejected");
    assert_oci_protocol(&err);
    assert!(format!("{ctx:?}").contains("FetchContext"));
    assert_eq!(
        pm_fetch::SourceFetcher::latest(
            &pm_fetch::FetchEngine,
            &ResolvedPackage {
                source: PackageSource::Oci {
                    reference: "ghcr.io/org/empty".to_owned(),
                    digest: Some(bad_digest),
                },
                ..wrong_pkg.clone()
            },
            None,
            &ctx,
        )
        .expect("engine oci latest"),
        pm_fetch::LatestVersion::Pinned
    );

    // Nested OCI index is rejected, and missing blob 404 aborts cleanly.
    let nested_idx = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": []
    }))
    .expect("nested idx");
    let nested_digest = format!("sha256:{}", sha256_hex(&nested_idx));
    let nested_transport = InMemoryTransport::new([(
        format!("https://ghcr.io/v2/org/empty/manifests/{nested_digest}"),
        MockResponse::ok_json(nested_idx),
    )]);
    let nested_ctx = FetchContext {
        transport: &nested_transport,
        store: &store,
        options: &options,
    };
    let nested_pkg = ResolvedPackage {
        source: PackageSource::Oci {
            reference: "ghcr.io/org/empty".to_owned(),
            digest: Some(nested_digest),
        },
        ..wrong_pkg
    };
    let err = pm_fetch::SourceFetcher::fetch(&pm_fetch::OciFetcher, &nested_pkg, None, &nested_ctx)
        .expect_err("empty index rejected");
    assert_oci_protocol(&err);
}
