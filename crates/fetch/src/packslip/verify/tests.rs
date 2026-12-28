//! Tests for signer checks and trust roots.

use ctl_fixture::suite;
use jiff::Timestamp;
use packslip::model::Attestor;
use pm_core::{LockedSigner, presets};
use rstest::rstest;

use super::{
    attestor_label, check_signer_continuity, domain_oidc_policy, previous_forge_pin,
    strip_workflow_ref, verify_and_resolve_release_list, verify_optional_fingerprint,
    verify_release_bundle,
};
#[cfg(feature = "tuf-root")]
use crate::packslip::trust::TufMode;
use crate::{
    FetchError, LogPolicy, MirrorConfig, PackslipOptions, PackslipRequest,
    packslip::trust::{TrustRootSource, load_trusted_root},
};

#[derive(Clone, Copy)]
enum WorkflowPin {
    Pinned,
    Unpinned,
}

fn signer(scheme: &str, attested_by: &str, pin: WorkflowPin, key_id: &str) -> LockedSigner {
    LockedSigner {
        scheme: scheme.to_owned(),
        issuer: Some("https://token.actions.githubusercontent.com".to_owned()),
        key_id: key_id.to_owned(),
        pin_workflow: matches!(pin, WorkflowPin::Pinned),
        repository_id: Some("100".to_owned()),
        signed_project: Some("github.com/org/pkg".to_owned()),
        fingerprint: Some("ps1_aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        attested_by: Some(attested_by.to_owned()),
        list_sequence: Some(1),
    }
}

#[rstest]
#[case::oidc_to_key(
    signer("sigstore-oidc", "vendor", WorkflowPin::Pinned, "repo:org/pkg:main"),
    signer("sigstore-key", "vendor", WorkflowPin::Pinned, "abcd"),
    "sigstore-oidc"
)]
#[case::vendor_to_repackager(
    signer("sigstore-oidc", "vendor", WorkflowPin::Pinned, "repo:org/pkg:main"),
    signer(
        "sigstore-oidc",
        "repackager",
        WorkflowPin::Pinned,
        "repo:org/pkg:main"
    ),
    "repackager"
)]
#[case::pin_workflow_downgrade(
    signer("sigstore-oidc", "vendor", WorkflowPin::Pinned, "repo:org/pkg:main"),
    signer("sigstore-oidc", "vendor", WorkflowPin::Unpinned, "repo:org/pkg:main"),
    "pin_workflow"
)]
#[case::key_id_changed(
    signer("sigstore-key", "vendor", WorkflowPin::Unpinned, "aaaa"),
    signer("sigstore-key", "vendor", WorkflowPin::Unpinned, "bbbb"),
    "key_id"
)]
#[case::workflow_changed(
    signer(
        "sigstore-oidc",
        "vendor",
        WorkflowPin::Pinned,
        "https://github.com/org/pkg/.github/workflows/a.yml@refs/tags/v1"
    ),
    signer(
        "sigstore-oidc",
        "vendor",
        WorkflowPin::Pinned,
        "https://github.com/org/pkg/.github/workflows/b.yml@refs/tags/v2"
    ),
    "workflow"
)]
fn rejects_signer_continuity_downgrades(
    #[case] prev: LockedSigner,
    #[case] current: LockedSigner,
    #[case] expected_substr: &str,
) {
    let err = check_signer_continuity("github.com/org/pkg", &prev, &current, None)
        .expect_err("downgrade must fail");
    assert!(
        err.to_string().contains(expected_substr),
        "expected {expected_substr:?} in {err}"
    );
}

fn assert_signer_policy(err: &FetchError) {
    assert!(
        matches!(
            err,
            FetchError::SignerPolicy {
                project: _,
                reason: _
            }
        ),
        "{err}"
    );
}

#[test]
fn rejects_fingerprint_and_issuer_changes_and_allows_identical_oidc() {
    let prev = signer(
        "sigstore-oidc",
        "vendor",
        WorkflowPin::Pinned,
        "https://github.com/org/pkg/.github/workflows/rel.yml@refs/tags/v1",
    );
    let mut bad_fp = prev.clone();
    bad_fp.fingerprint = Some("ps1_bbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned());
    let err = check_signer_continuity("github.com/org/pkg", &prev, &bad_fp, None)
        .expect_err("fingerprint change must fail");
    assert_signer_policy(&err);

    let mut bad_iss = prev.clone();
    bad_iss.issuer = Some("https://other.issuer.example".to_owned());
    let err = check_signer_continuity("github.com/org/pkg", &prev, &bad_iss, None)
        .expect_err("issuer change must fail");
    assert_signer_policy(&err);

    check_signer_continuity("github.com/org/pkg", &prev, &prev, None).expect("same signer ok");

    // Bad fingerprint text and custom root JSON.
    let err = verify_optional_fingerprint("github.com/org/pkg", Some("bad"), None, None)
        .expect_err("bad fingerprint must fail");
    assert_signer_policy(&err);
    let err = load_trusted_root(TrustRootSource::CustomJson("{not-json"))
        .expect_err("bad trust root json must fail");
    assert!(matches!(err, FetchError::TrustRoot { reason: _ }), "{err}");

    // Check domain policy with and without a pin.
    let nu = presets::nu();
    let req_unpinned = PackslipRequest {
        project: "mise.jdx.dev",
        version: "1.0.0",
        mount: "mise",
        projection: &nu,
        resource: None,
        subpath: None,
        strip_prefix: None,
        fingerprint: None,
        pubkey: None,
        previous_signer: None,
    };
    let err = domain_oidc_policy(&req_unpinned).expect_err("unpinned domain oidc must fail");
    assert_signer_policy(&err);

    let req_pinned = PackslipRequest {
        previous_signer: Some(&prev),
        ..req_unpinned
    };
    let policy = domain_oidc_policy(&req_pinned).expect("pinned oidc policy ok");
    assert_eq!(policy.issuer.as_deref(), prev.issuer.as_deref());

    // Reject bad key pins and missing offline trust-root cache.
    let req_bad_key = PackslipRequest {
        pubkey: Some("not-a-valid-minisign-key"),
        ..req_unpinned
    };
    let opts = PackslipOptions {
        mirror: &MirrorConfig::default(),
        log_policy: LogPolicy::AllowUnloggedForTests,
        trust_root: TrustRootSource::Embedded,
    };
    let Err(_) = verify_release_bundle(&req_bad_key, "{}", &opts) else {
        panic!("bad minisign pubkey must fail");
    };
    let err = verify_and_resolve_release_list(&req_bad_key, "{}", Timestamp::now(), &opts)
        .expect_err("bad pubkey release list fails");
    assert_signer_policy(&err);

    #[cfg(feature = "tuf-root")]
    {
        let suite = suite!();
        let root = suite.scenario("tuf-offline");
        let cache = root.join("tuf/root.json");
        let err = load_trusted_root(TrustRootSource::TufCached {
            cache_path: &cache,
            mode: TufMode::Offline,
        })
        .expect_err("missing offline tuf cache fails");
        assert!(matches!(err, FetchError::TrustRoot { reason: _ }), "{err}");
    }

    // Check key case, forge pin, ref strip, and labels.
    let key_a = signer("sigstore-key", "vendor", WorkflowPin::Unpinned, "AbCd");
    let key_b = signer("sigstore-key", "vendor", WorkflowPin::Unpinned, "abcd");
    check_signer_continuity("github.com/org/pkg", &key_a, &key_b, None)
        .expect("case-insensitive key match ok");
    assert!(previous_forge_pin("github.com/org/pkg", Some(&prev)).is_some());
    assert!(previous_forge_pin("github.com/org/pkg", None).is_none());
    assert_eq!(
        strip_workflow_ref("https://github.com/o/r/.github/workflows/a.yml@refs/tags/v1"),
        "https://github.com/o/r/.github/workflows/a.yml"
    );
    assert_eq!(attestor_label(Attestor::Vendor), "vendor");
    assert_eq!(attestor_label(Attestor::Repackager), "repackager");
}
