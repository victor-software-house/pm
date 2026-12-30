use std::{io, path::PathBuf};

use ctl_core::{
    color::ColorMode,
    diagnostic::{DiagnosticRenderConfig, render_diagnostic},
    input::InputError,
};
use insta::assert_snapshot;
use pm_core::{CoreError, Lockfile, Manifest};
use pm_sdk::{SdkError, fetch::FetchError};
use pm_store::StoreError;
use rstest::rstest;

use super::{from_sdk_error, from_store_error, sdk_diagnostic};

#[rstest]
#[case::usage(SdkError::usage("package 'demo' not found"), "pm.usage", 2)]
#[case::runtime(SdkError::runtime("pm lock requires network access"), "pm.runtime", 1)]
#[case::invalid_manifest(
    SdkError::InvalidManifest {
        path: PathBuf::from("project/pm.toml"),
        source: CoreError::InvalidPin {
            package: "demo".to_owned(),
            reason: "missing version".to_owned(),
        },
    },
    "pm.core.invalid_pin",
    2
)]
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
    let is_invalid_manifest = matches!(err, SdkError::InvalidManifest { path: _, source: _ });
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

    let snap_name = if is_invalid_manifest {
        "pm_invalid_manifest".to_owned()
    } else {
        expected_code.replace('.', "_")
    };
    assert_snapshot!(format!("diag_plain_{snap_name}"), plain);
    assert_snapshot!(format!("diag_json_{snap_name}"), json);
}

#[rstest]
#[case::manifest_parse(
    SdkError::Core(Manifest::parse("[").expect_err("invalid toml")),
    "pm.core.manifest_parse",
    2
)]
#[case::manifest_input(
    SdkError::Core(CoreError::ManifestInput {
        format: "toml",
        detail: "bad key".to_owned(),
    }),
    "pm.core.manifest_input",
    2
)]
#[case::lockfile_parse(
    SdkError::Core(Lockfile::parse("[").expect_err("invalid lock")),
    "pm.core.lockfile_parse",
    2
)]
#[case::unsupported_lock_version(
    SdkError::Core(CoreError::UnsupportedLockVersion {
        found: 9,
        expected: 1,
    }),
    "pm.core.unsupported_lock_version",
    2
)]
#[case::invalid_projection(
    SdkError::Core(CoreError::InvalidProjection {
        name: "bad".to_owned(),
        reason: "empty".to_owned(),
    }),
    "pm.core.invalid_projection",
    2
)]
#[case::duplicate_projection_dir(
    SdkError::Core(CoreError::DuplicateProjectionDir {
        first: "a".to_owned(),
        second: "b".to_owned(),
        dir: "nu".to_owned(),
    }),
    "pm.core.duplicate_projection_dir",
    2
)]
#[case::invalid_package_key(
    SdkError::Core(CoreError::InvalidPackageKey {
        key: "a/b".to_owned(),
        reason: "slash".to_owned(),
    }),
    "pm.core.invalid_package_key",
    2
)]
#[case::invalid_relative_path(
    SdkError::Core(CoreError::InvalidRelativePath {
        package: "demo".to_owned(),
        field: "mount",
        path: "../x".to_owned(),
        reason: "parent".to_owned(),
    }),
    "pm.core.invalid_relative_path",
    2
)]
#[case::invalid_source(
    SdkError::Core(CoreError::InvalidSource {
        package: "demo".to_owned(),
        source_spec: "ftp:x".to_owned(),
        reason: "scheme".to_owned(),
    }),
    "pm.core.invalid_source",
    2
)]
#[case::invalid_digest(
    SdkError::Core(CoreError::InvalidDigest {
        package: "demo".to_owned(),
        field: "tree_blake3",
        digest: "bad".to_owned(),
        reason: "hex".to_owned(),
    }),
    "pm.core.invalid_digest",
    2
)]
#[case::mount_conflict(
    SdkError::Core(CoreError::MountConflict {
        projection: "nu".to_owned(),
        mount: "lib".to_owned(),
        first: "a".to_owned(),
        second: "b".to_owned(),
    }),
    "pm.core.mount_conflict",
    2
)]
#[case::nested_conflict(
    SdkError::Core(CoreError::NestedConflict {
        package: "dep".to_owned(),
        requester: "parent".to_owned(),
        reason: "mismatch".to_owned(),
    }),
    "pm.core.nested_conflict",
    2
)]
#[case::dependency_cycle(
    SdkError::Core(CoreError::DependencyCycle {
        cycle: "a -> b -> a".to_owned(),
    }),
    "pm.core.dependency_cycle",
    2
)]
#[case::invalid_mirror(
    SdkError::Core(CoreError::InvalidMirror {
        from: "a".to_owned(),
        to: "b".to_owned(),
        reason: "scheme".to_owned(),
    }),
    "pm.core.invalid_mirror",
    2
)]
#[case::store_io(
    SdkError::Store(StoreError::Io {
        path: PathBuf::from("/store"),
        source: io::Error::other("disk"),
    }),
    "pm.store.io",
    1
)]
#[case::store_unsafe_archive(
    SdkError::Store(StoreError::UnsafeArchiveEntry {
        entry: "../evil".to_owned(),
        reason: "traversal".to_owned(),
    }),
    "pm.store.unsafe_archive",
    1
)]
#[case::store_invalid_archive(
    SdkError::Store(StoreError::InvalidArchive {
        reason: "corrupt".to_owned(),
    }),
    "pm.store.invalid_archive",
    1
)]
#[case::store_unsupported_archive(
    SdkError::Store(StoreError::UnsupportedArchiveFormat {
        format: "zip",
        feature: "zip",
    }),
    "pm.store.unsupported_archive",
    1
)]
#[case::store_archive_limit(
    SdkError::Store(StoreError::ArchiveLimitExceeded {
        reason: "too big".to_owned(),
    }),
    "pm.store.archive_limit",
    1
)]
#[case::store_unsupported_entry(
    SdkError::Store(StoreError::UnsupportedEntry {
        path: PathBuf::from("/store/fifo"),
    }),
    "pm.store.unsupported_entry",
    1
)]
#[case::store_layout_violation(
    SdkError::Store(StoreError::LayoutViolation {
        mount: "lib".to_owned(),
        path: PathBuf::from("/store/lib"),
        reason: "missing mod.nu".to_owned(),
    }),
    "pm.store.layout_violation",
    1
)]
#[case::store_tree_not_found(
    SdkError::Store(StoreError::TreeNotFound {
        tree_blake3: "deadbeef".to_owned(),
    }),
    "pm.store.tree_not_found",
    1
)]
#[case::store_invalid_projection_path(
    SdkError::Store(StoreError::InvalidProjectionPath {
        path: PathBuf::from("/tmp/x"),
        reason: "unsafe".to_owned(),
    }),
    "pm.store.invalid_projection_path",
    1
)]
#[case::fetch_nested_store(
    SdkError::Fetch(FetchError::Store(StoreError::MissingHome)),
    "pm.store.missing_home",
    1
)]
#[case::fetch_http(
    SdkError::Fetch(FetchError::Http {
        url: "https://example.test".to_owned(),
        reason: "timeout".to_owned(),
    }),
    "pm.fetch.http",
    1
)]
#[case::fetch_http_status(
    SdkError::Fetch(FetchError::HttpStatus {
        url: "https://example.test".to_owned(),
        status: 404,
    }),
    "pm.fetch.http_status",
    1
)]
#[case::fetch_response_too_large(
    SdkError::Fetch(FetchError::ResponseTooLarge {
        url: "https://example.test".to_owned(),
        limit: 1024,
    }),
    "pm.fetch.response_too_large",
    1
)]
#[case::fetch_trust_root(
    SdkError::Fetch(FetchError::TrustRoot {
        reason: "expired".to_owned(),
    }),
    "pm.fetch.trust_root",
    1
)]
#[case::fetch_packslip_verify(
    SdkError::Fetch(FetchError::PackslipVerify {
        project: "acme/demo".to_owned(),
        reason: "bad sig".to_owned(),
    }),
    "pm.fetch.packslip_verify",
    1
)]
#[case::fetch_signer_policy(
    SdkError::Fetch(FetchError::SignerPolicy {
        project: "acme/demo".to_owned(),
        reason: "mismatch".to_owned(),
    }),
    "pm.fetch.signer_policy",
    1
)]
#[case::fetch_release_list(
    SdkError::Fetch(FetchError::ReleaseList {
        project: "acme/demo".to_owned(),
        reason: "yanked".to_owned(),
    }),
    "pm.fetch.release_list",
    1
)]
#[case::fetch_resource_not_found(
    SdkError::Fetch(FetchError::ResourceNotFound {
        project: "acme/demo".to_owned(),
        resource: "rules".to_owned(),
    }),
    "pm.fetch.resource_not_found",
    1
)]
#[case::fetch_exec_refused(
    SdkError::Fetch(FetchError::ExecResourceRefused {
        project: "acme/demo".to_owned(),
        resource: "bin".to_owned(),
    }),
    "pm.fetch.exec_refused",
    1
)]
#[case::fetch_no_matching_artifact(
    SdkError::Fetch(FetchError::NoMatchingArtifact {
        project: "acme/demo".to_owned(),
        reason: "none".to_owned(),
    }),
    "pm.fetch.no_matching_artifact",
    1
)]
#[case::fetch_size_mismatch(
    SdkError::Fetch(FetchError::SizeMismatch {
        subject: "pack.tgz".to_owned(),
        expected: 10,
        found: 20,
    }),
    "pm.fetch.size_mismatch",
    1
)]
#[case::fetch_oci_unpinned(
    SdkError::Fetch(FetchError::OciUnpinned {
        reference: "ghcr.io/acme/demo:latest".to_owned(),
    }),
    "pm.fetch.oci_unpinned",
    1
)]
#[case::fetch_oci_protocol(
    SdkError::Fetch(FetchError::OciProtocol {
        reference: "ghcr.io/acme/demo".to_owned(),
        reason: "bad json".to_owned(),
    }),
    "pm.fetch.oci_protocol",
    1
)]
#[case::fetch_git_unpinned(
    SdkError::Fetch(FetchError::GitUnpinned {
        url: "https://example.test/acme/demo.git".to_owned(),
        rev: "main".to_owned(),
    }),
    "pm.fetch.git_unpinned",
    1
)]
#[case::fetch_git_command(
    SdkError::Fetch(FetchError::GitCommand {
        url: "https://example.test/acme/demo.git".to_owned(),
        command: "fetch".to_owned(),
        reason: "denied".to_owned(),
    }),
    "pm.fetch.git_command",
    1
)]
#[case::input_whole(
    SdkError::Input(Box::new(InputError::whole("pm.toml", "cannot read manifest"))),
    "pm.manifest.parse",
    2
)]
fn every_catalog_variant_maps_to_stable_code_and_exit(
    #[case] err: SdkError,
    #[case] expected_code: &str,
    #[case] expected_exit: u8,
) {
    let diag = sdk_diagnostic(err);
    assert_eq!(diag.code(), expected_code);
    assert_eq!(diag.exit_code().get(), expected_exit);
    assert!(
        !diag.helps().is_empty(),
        "{expected_code} must provide help"
    );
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
