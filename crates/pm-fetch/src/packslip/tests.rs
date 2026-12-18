//! Unit tests for `packslip` forge candidate URLs and `SemVer` ordering.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{Error as IoError, ErrorKind};
use std::path::Path;

use pm_core::presets;
use rstest::rstest;

use super::{
    compare_semver, discover_latest_version, encode_url_path_component, forge_bundle_candidates,
    is_forge_project, normalize_release_tag, pick_highest_semver,
};
use crate::{
    FetchError, HttpResponse, HttpTransport, LogPolicy, MirrorConfig, PackslipOptions,
    PackslipRequest, TrustRootSource,
};

#[rstest]
#[case::github_simple("github.com/org/repo", true, 2)]
#[case::github_subpath("github.com/org/mono/nu-lib", true, 4)]
#[case::gitlab_nested("gitlab.com/group/sub/repo", true, 2)]
#[case::domain_project("mise.jdx.dev", false, 0)]
fn builds_forge_bundle_candidates(
    #[case] project: &str,
    #[case] expected_forge: bool,
    #[case] expected_count: usize,
) {
    assert_eq!(is_forge_project(project), expected_forge);
    assert_eq!(
        forge_bundle_candidates(project, "1.2.3").len(),
        expected_count
    );
}

#[rstest]
#[case::simple("github.com/org/repo", "v1.2.3", Ok("1.2.3"))]
#[case::bare("github.com/org/repo", "1.2.3", Ok("1.2.3"))]
#[case::subpath_ok("github.com/org/mono/nu-lib", "nu-lib-v2.0.0", Ok("2.0.0"))]
#[case::subpath_mismatch("github.com/org/mono/nu-lib", "other-v2.0.0", Err("does not belong"))]
#[case::empty_version("github.com/org/repo", "v", Err("no version"))]
fn normalizes_release_tags(
    #[case] project: &str,
    #[case] tag: &str,
    #[case] expected: Result<&str, &str>,
) {
    let got = normalize_release_tag(project, tag);
    match expected {
        Ok(ver) => assert_eq!(got.expect("ok").as_str(), ver),
        Err(msg) => assert!(got.expect_err("err").to_string().contains(msg)),
    }
}

#[rstest]
#[case::alpha_lt_beta("1.0.0-alpha.1", "1.0.0-beta.1", Ordering::Less)]
#[case::num_lt_text_pre("1.0.0-1", "1.0.0-alpha", Ordering::Less)]
#[case::short_pre_lt_long("1.0.0-alpha", "1.0.0-alpha.1", Ordering::Less)]
#[case::build_ignored("1.0.0+build.1", "1.0.0+build.2", Ordering::Equal)]
#[case::semver_gt_non_semver("1.0.0", "custom", Ordering::Greater)]
#[case::non_semver_lexical("a", "b", Ordering::Less)]
fn orders_semver_variants(#[case] left: &str, #[case] right: &str, #[case] expected: Ordering) {
    assert_eq!(compare_semver(left, right), expected);
}

#[test]
fn encodes_gitlab_path_and_picks_highest_version() {
    assert_eq!(
        encode_url_path_component("group/sub/repo"),
        "group%2Fsub%2Frepo"
    );
    let list = vec![
        "0.9.0".to_owned(),
        "1.10.0-rc.1".to_owned(),
        "1.2.0".to_owned(),
        "1.10.0".to_owned(),
    ];
    assert_eq!(pick_highest_semver(&list).as_deref(), Some("1.10.0"));
    assert_eq!(pick_highest_semver(&[]), None);
    assert_eq!(
        compare_semver("1.0.0-alpha.2", "1.0.0-alpha.10"),
        Ordering::Less
    );
    assert_eq!(
        compare_semver("1.0.0-alpha.1", "1.0.0-alpha.1"),
        Ordering::Equal
    );
    assert_eq!(compare_semver("1.0.0-alpha", "1.0.0-1"), Ordering::Greater);
    assert_eq!(
        compare_semver("1.0.0-alpha.1", "1.0.0-alpha"),
        Ordering::Greater
    );
    assert_eq!(compare_semver("1.0.0", "1.0.0-rc.1"), Ordering::Greater);
    assert_eq!(compare_semver("1.0.0-rc.1", "1.0.0"), Ordering::Less);
    assert_eq!(compare_semver("1.0", "1.0.0"), Ordering::Less);
    assert_eq!(compare_semver("1.0.x", "1.0.0"), Ordering::Less);
}

struct StaticJsonTransport(Vec<u8>);

impl HttpTransport for StaticJsonTransport {
    fn get(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: self.0.clone(),
        })
    }
}

#[test]
fn rejects_invalid_forge_release_json_and_missing_subpath_releases() {
    let nu = presets::nu();
    let mirror = MirrorConfig::default();
    let opts = PackslipOptions {
        mirror: &mirror,
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let bad_json = StaticJsonTransport(b"{bad".to_vec());
    let req_github = PackslipRequest {
        project: "github.com/org/repo",
        version: "1.0.0",
        mount: "repo",
        projection: &nu,
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        previous_signer: None,
    };
    let err =
        discover_latest_version(&bad_json, &req_github, &opts).expect_err("bad github json fails");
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
    let req_sub = PackslipRequest {
        project: "github.com/org/mono/sub",
        ..req_github
    };
    let err = discover_latest_version(&bad_json, &req_sub, &opts)
        .expect_err("bad github releases array fails");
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
    let req_gitlab = PackslipRequest {
        project: "gitlab.com/org/repo",
        ..req_github
    };
    let err =
        discover_latest_version(&bad_json, &req_gitlab, &opts).expect_err("bad gitlab json fails");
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

    let empty_arr = StaticJsonTransport(b"[]".to_vec());
    let err = discover_latest_version(&empty_arr, &req_sub, &opts)
        .expect_err("empty subpath releases fails");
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
    let err = FetchError::io(Path::new("x"), IoError::new(ErrorKind::NotFound, "missing"));
    assert!(err.to_string().contains("missing"));
}
