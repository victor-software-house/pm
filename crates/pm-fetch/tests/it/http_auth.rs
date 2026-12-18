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
