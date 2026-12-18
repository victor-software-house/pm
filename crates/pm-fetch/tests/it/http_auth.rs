//! Tests for host-scoped HTTPS auth headers.

use pm_fetch::HttpAuthConfig;
use rstest::rstest;

fn sample_auth() -> HttpAuthConfig {
    HttpAuthConfig {
        github_token: Some("gh-tok".to_owned()),
        gitlab_token: Some("gl-tok".to_owned()),
        mirror_host: Some("mirror.example.test".to_owned()),
        mirror_token: Some("mir-tok".to_owned()),
        cf_access_client_id: Some("cf-id".to_owned()),
        cf_access_client_secret: Some("cf-secret".to_owned()),
    }
}

#[rstest]
#[case::github_com(
    "https://github.com/org/repo/releases/download/v1/pkg.tar.gz",
    &[],
    vec![("Authorization", "Bearer gh-tok")],
)]
#[case::api_github_com(
    "https://api.github.com/repos/org/repo/releases",
    &[],
    vec![("Authorization", "Bearer gh-tok")],
)]
#[case::gitlab_com(
    "https://gitlab.com/org/repo/-/releases/v1/downloads/pkg.tar.gz",
    &[],
    vec![("PRIVATE-TOKEN", "gl-tok")],
)]
#[case::mirror_host(
    "https://mirror.example.test/gh/org/repo/pkg.tar.gz",
    &[],
    vec![
        ("Authorization", "Bearer mir-tok"),
        ("CF-Access-Client-Id", "cf-id"),
        ("CF-Access-Client-Secret", "cf-secret"),
    ],
)]
#[case::unrelated_https(
    "https://other.example.test/pkg.tar.gz",
    &[],
    vec![],
)]
#[case::plaintext_http(
    "http://github.com/org/repo/pkg.tar.gz",
    &[],
    vec![],
)]
#[case::existing_auth_preserved(
    "https://github.com/org/repo/releases/download/v1/pkg.tar.gz",
    &[("Authorization", "Bearer caller-tok")],
    vec![],
)]
fn scopes_auth_headers_strictly_by_https_host(
    #[case] url: &str,
    #[case] existing: &[(&str, &str)],
    #[case] expected: Vec<(&'static str, &'static str)>,
) {
    let auth = sample_auth();
    let got: Vec<(&'static str, String)> = auth.headers_for_url(url, existing);
    let expected_owned: Vec<(&'static str, String)> = expected
        .into_iter()
        .map(|(k, v)| (k, v.to_owned()))
        .collect();
    assert_eq!(got, expected_owned);
}

#[test]
fn strips_custom_sensitive_headers_on_cross_origin_redirect() {
    use pm_fetch::{HttpTransport as _, ReqwestTransport};

    use crate::{MockResponse, spawn_http_server};

    let target_server = spawn_http_server(1, |_path, headers| {
        for forbidden in [
            "authorization",
            "proxy-authorization",
            "cookie",
            "private-token",
            "cf-access-client-id",
            "cf-access-client-secret",
        ] {
            if headers.contains_key(forbidden) {
                return MockResponse {
                    status: 403,
                    headers: Vec::new(),
                    body: format!("leaked header: {forbidden}").into_bytes(),
                };
            }
        }
        MockResponse::ok(b"redirected ok".to_vec())
    })
    .expect("spawn target server");

    let location = format!("{}/final", target_server.base_url);
    let origin_server = spawn_http_server(1, move |_path, headers| {
        let saw_private = headers
            .get("private-token")
            .is_some_and(|val| val == "gl-secret");
        let saw_cf = headers
            .get("cf-access-client-secret")
            .is_some_and(|val| val == "cf-secret");
        if !saw_private || !saw_cf {
            return MockResponse {
                status: 400,
                headers: Vec::new(),
                body: b"missing origin headers".to_vec(),
            };
        }
        MockResponse {
            status: 302,
            headers: vec![("Location".to_owned(), location.clone())],
            body: Vec::new(),
        }
    })
    .expect("spawn origin server");

    let http = ReqwestTransport::new().expect("reqwest transport");
    let resp = http
        .get(
            &format!("{}/start", origin_server.base_url),
            &[
                ("Authorization", "Bearer tok"),
                ("PRIVATE-TOKEN", "gl-secret"),
                ("CF-Access-Client-Id", "cf-id"),
                ("CF-Access-Client-Secret", "cf-secret"),
            ],
            1024,
        )
        .expect("redirect request succeeds");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"redirected ok");
}

#[test]
fn redacts_http_auth_debug_and_rejects_redirect_loops() {
    use pm_fetch::{HttpTransport as _, ReqwestTransport};

    use crate::{MockResponse, spawn_http_server};

    let auth = sample_auth();
    assert_eq!(
        format!("{auth:?}"),
        r#"HttpAuthConfig { has_github_token: true, has_gitlab_token: true, mirror_host: Some("mirror.example.test"), has_mirror_token: true, has_cf_access: true }"#
    );

    let loop_server = spawn_http_server(11, |path, _headers| MockResponse {
        status: 302,
        headers: vec![("Location".to_owned(), path.to_owned())],
        body: Vec::new(),
    })
    .expect("spawn loop server");

    let http = ReqwestTransport::with_auth(auth).expect("with_auth");
    let err = http
        .get(&format!("{}/loop", loop_server.base_url), &[], 1024)
        .expect_err("redirect loop must fail");
    assert!(
        matches!(err, pm_fetch::FetchError::Http { url: _, ref reason } if reason.contains("max redirects")),
        "{err}"
    );
}

#[test]
fn rejects_oversized_response_and_handles_disabled_mirror() {
    use std::collections::BTreeMap;

    use pm_fetch::{HttpTransport as _, MirrorConfig, MirrorMode, ReqwestTransport};

    use crate::{MockResponse, spawn_http_server};

    let big_server = spawn_http_server(2, |_path, _headers| MockResponse::ok(vec![b'x'; 2048]))
        .expect("spawn big server");
    let http = ReqwestTransport::new().expect("reqwest transport");
    let err = http
        .get(&format!("{}/big", big_server.base_url), &[], 64)
        .expect_err("oversized body rejected");
    assert!(
        matches!(
            err,
            pm_fetch::FetchError::ResponseTooLarge { url: _, limit: 64 }
        ),
        "{err}"
    );

    let mut prefixes = BTreeMap::new();
    prefixes.insert(
        "https://example.invalid/".to_owned(),
        "https://mirror.invalid/".to_owned(),
    );
    let disabled = MirrorConfig::new(prefixes, None, MirrorMode::Disabled);
    assert_eq!(
        disabled.rewrite("https://example.invalid/a"),
        "https://example.invalid/a"
    );

    let mut rules = BTreeMap::new();
    rules.insert("regex:[invalid".to_owned(), "https://m.invalid/".to_owned());
    rules.insert("regex:   ".to_owned(), "https://m.invalid/".to_owned());
    rules.insert(
        "https://exact.invalid".to_owned(),
        "https://m.invalid".to_owned(),
    );
    let cfg = MirrorConfig::with_replacements(
        BTreeMap::new(),
        &rules,
        Some("https://fallback.invalid/".to_owned()),
        MirrorMode::Enabled,
    );
    assert_eq!(cfg.rewrite("https://exact.invalid"), "https://m.invalid");
    assert_eq!(
        cfg.rewrite("https://exact.invalid/sub"),
        "https://m.invalid/sub"
    );
    assert_eq!(
        cfg.rewrite("https://other.invalid/pkg.tar"),
        "https://fallback.invalid/other.invalid/pkg.tar"
    );
    assert_eq!(
        cfg.rewrite("http://other.invalid/pkg.tar"),
        "https://fallback.invalid/other.invalid/pkg.tar"
    );
    assert_eq!(
        cfg.rewrite("https://exact.invalid?q=1"),
        "https://m.invalid/?q=1"
    );
    let err =
        pm_fetch::verify_sha512("f", b"abc", &"0".repeat(128)).expect_err("sha512 mismatch fails");
    assert!(
        matches!(
            err,
            pm_fetch::FetchError::DigestMismatch {
                algorithm: "sha512",
                subject: _,
                expected: _,
                found: _
            }
        ),
        "{err}"
    );
    let err = http
        .get_ok(&format!("{}/big", big_server.base_url), &[], 64)
        .expect_err("get_ok rejects oversized");
    assert!(
        matches!(
            err,
            pm_fetch::FetchError::ResponseTooLarge { url: _, limit: 64 }
        ),
        "{err}"
    );
}
