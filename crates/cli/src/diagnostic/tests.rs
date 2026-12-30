use std::{io, path::PathBuf};

use ctl_core::{
    color::ColorMode,
    diagnostic::{DiagnosticRenderConfig, render_diagnostic},
};
use insta::assert_snapshot;
use pm_core::CoreError;
use pm_sdk::{SdkError, fetch::FetchError};
use pm_store::StoreError;
use rstest::rstest;

use super::{from_sdk_error, from_store_error, sdk_diagnostic};

#[rstest]
#[case::usage(SdkError::usage("package 'demo' not found"), "pm.usage", 2)]
#[case::runtime(SdkError::runtime("pm lock requires network access"), "pm.runtime", 1)]
#[case::core_invalid_pin(
    SdkError::Core(CoreError::InvalidPin {
        package: "demo".to_owned(),
        reason: "missing version".to_owned(),
    }),
    "pm.core.invalid_pin",
    2
)]
#[case::store_missing_home(SdkError::Store(StoreError::MissingHome), "pm.store.missing_home", 1)]
#[case::store_hash_mismatch(
    SdkError::Store(StoreError::HashMismatch {
        path: PathBuf::from("/store/abcd"),
        expected: "aaaa".to_owned(),
        found: "bbbb".to_owned(),
    }),
    "pm.store.hash_mismatch",
    1
)]
#[case::fetch_digest_mismatch(
    SdkError::Fetch(FetchError::DigestMismatch {
        algorithm: "sha256",
        subject: "pack.tar.gz".to_owned(),
        expected: "1111".to_owned(),
        found: "2222".to_owned(),
    }),
    "pm.fetch.digest_mismatch",
    1
)]
#[case::fetch_backend_disabled(
    SdkError::Fetch(FetchError::BackendDisabled { scheme: "git" }),
    "pm.fetch.backend_disabled",
    1
)]
#[case::fetch_nested_core(
    SdkError::Fetch(FetchError::Core(CoreError::UnknownProjection {
        package: "demo".to_owned(),
        projection: "ghost".to_owned(),
    })),
    "pm.core.unknown_projection",
    2
)]
#[case::fetch_io_preserves_cause(
    SdkError::Fetch(FetchError::Io {
        path: PathBuf::from("/tmp/pack.tgz"),
        source: io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
    }),
    "pm.fetch.io",
    1
)]
fn sdk_error_maps_to_expected_code_exit_and_render(
    #[case] err: SdkError,
    #[case] expected_code: &str,
    #[case] expected_exit: u8,
) {
    let diag = sdk_diagnostic(err);
    assert_eq!(diag.code(), expected_code);
    assert_eq!(diag.exit_code().get(), expected_exit);

    let plain = render_diagnostic(
        &diag,
        DiagnosticRenderConfig::new()
            .with_color(ColorMode::Never)
            .with_width(88),
    );
    let body = diag.to_error_body("pm");
    let json = serde_json::to_string_pretty(&body).expect("serialize error body");

    let snap_name = expected_code.replace('.', "_");
    assert_snapshot!(format!("diag_plain_{snap_name}"), plain);
    assert_snapshot!(format!("diag_json_{snap_name}"), json);
}

#[rstest]
fn sdk_and_store_error_wrappers_carry_diagnostics() {
    let sdk_wrapped = from_sdk_error(SdkError::usage("missing key"));
    assert_eq!(sdk_wrapped.to_string(), "missing key");

    let store_wrapped = from_store_error(StoreError::TreeNotFound {
        tree_blake3: "deadbeef".to_owned(),
    });
    assert_eq!(
        store_wrapped.to_string(),
        "store tree 'deadbeef' is missing"
    );
}
