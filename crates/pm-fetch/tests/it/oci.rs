//! Tests for OCI hash checks and auth.

use pm_fetch::{
    FetchError, HttpClient, MirrorConfig, OciRequest, OciTransport, PinPolicy, fetch_oci,
    sha256_hex,
};
use pm_store::{StripPrefix, verify_tree};
use serde_json::json;
use tempfile::TempDir;

use crate::{MockResponse, build_tar, spawn_http_server, test_store};

#[test]
fn fetches_verified_oci_artifact_with_bearer_auth_and_rejects_unpinned_or_tampered() {
    let temp = TempDir::new().expect("temp dir");
    let store = test_store(&temp);
    let http = HttpClient::new();
    let mirror = MirrorConfig::default();

    let layer_tar =
        build_tar(&[("pack/rules.luau", b"return { ok = true }\n")]).expect("build layer tar");
    let layer_hex = sha256_hex(&layer_tar);
    let layer_digest = format!("sha256:{layer_hex}");

    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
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

    let manifest_for_srv = manifest_bytes.clone();
    let layer_for_srv = layer_tar.clone();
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
            return MockResponse::ok_json(manifest_for_srv.clone());
        }
        if path == blob_path {
            return MockResponse::ok(layer_for_srv.clone());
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
    verify_tree(&store, &fetched.stored.tree_blake3).expect("oci store tree verifies");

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
    let temp = TempDir::new().expect("temp dir");
    let store = test_store(&temp);
    let http = HttpClient::new();
    let mirror = MirrorConfig::default();

    let expected_blob_digest = format!("sha256:{}", "c".repeat(64));
    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": expected_blob_digest,
            "size": 10,
        }]
    }))
    .expect("serialize manifest");
    let real_manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let wrong_manifest_digest = format!("sha256:{}", "d".repeat(64));

    let manifest_for_srv = manifest_bytes.clone();
    let server = spawn_http_server(3, move |path, _| {
        if path.contains("/manifests/") {
            return MockResponse::ok_json(manifest_for_srv.clone());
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
