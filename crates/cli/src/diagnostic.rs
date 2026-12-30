//! Structured CLI diagnostics built on `#[derive(ctl_core::Diagnostic)]` and
//! `src/assets/errors.toml` compiled via `#[derive(bok::Defaults)]`.

#[cfg(test)]
mod tests;

use std::{error::Error as StdError, num::NonZeroU8};

use anyhow::Error;
use bok::Defaults;
use ctl_core::{
    diagnostic::{Diagnostic, DiagnosticError, SecretFieldMatcher},
    input::InputError,
};
use pm_core::CoreError;
use pm_sdk::{SdkError, fetch::FetchError};
use pm_store::StoreError;
use thiserror::Error;

const USAGE_EXIT_CODE: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);

#[derive(Clone, Copy, Debug, Defaults)]
#[bok(defaults(
    file = "src/assets/errors.toml",
    const,
    preset(section = "core_manifest_parse"),
    preset(section = "core_manifest_input"),
    preset(section = "core_toml_encode"),
    preset(section = "core_lockfile_parse"),
    preset(section = "core_unsupported_lock_version"),
    preset(section = "core_invalid_projection"),
    preset(section = "core_duplicate_projection_dir"),
    preset(section = "core_unknown_projection"),
    preset(section = "core_invalid_package_key"),
    preset(section = "core_invalid_relative_path"),
    preset(section = "core_invalid_source"),
    preset(section = "core_invalid_pin"),
    preset(section = "core_invalid_digest"),
    preset(section = "core_mount_conflict"),
    preset(section = "core_nested_conflict"),
    preset(section = "core_dependency_cycle"),
    preset(section = "core_invalid_mirror"),
    preset(section = "store_io"),
    preset(section = "store_lock"),
    preset(section = "store_unsafe_archive"),
    preset(section = "store_invalid_archive"),
    preset(section = "store_unsupported_archive"),
    preset(section = "store_archive_limit"),
    preset(section = "store_unsupported_entry"),
    preset(section = "store_layout_violation"),
    preset(section = "store_tree_not_found"),
    preset(section = "store_hash_mismatch"),
    preset(section = "store_missing_home"),
    preset(section = "store_invalid_projection_path"),
    preset(section = "fetch_http"),
    preset(section = "fetch_http_status"),
    preset(section = "fetch_response_too_large"),
    preset(section = "fetch_trust_root"),
    preset(section = "fetch_packslip_verify"),
    preset(section = "fetch_signer_policy"),
    preset(section = "fetch_release_list"),
    preset(section = "fetch_resource_not_found"),
    preset(section = "fetch_exec_refused"),
    preset(section = "fetch_no_matching_artifact"),
    preset(section = "fetch_digest_mismatch"),
    preset(section = "fetch_size_mismatch"),
    preset(section = "fetch_oci_unpinned"),
    preset(section = "fetch_oci_protocol"),
    preset(section = "fetch_git_unpinned"),
    preset(section = "fetch_git_command"),
    preset(section = "fetch_backend_disabled"),
    preset(section = "fetch_io"),
))]
struct ErrorEntry {
    code: &'static str,
    help: Option<&'static str>,
}

#[derive(Debug, Error, ctl_core::Diagnostic)]
#[error("{message}")]
#[diagnostic(
    severity = error,
    title { #(message) },
)]
struct PmDiagnostic {
    #[diagnostic(code)]
    code: &'static str,
    #[diagnostic(exit_code)]
    exit_code: NonZeroU8,
    message: String,
    #[diagnostic(help)]
    help: Option<&'static str>,
    #[diagnostic(cause)]
    causes: Vec<String>,
}

/// Converts a [`SdkError`] into an `anyhow::Error` carrying a boxed
/// [`DiagnosticError`].
#[must_use]
pub(crate) fn from_sdk_error(err: SdkError) -> Error {
    Error::new(DiagnosticError::from_diagnostic(sdk_diagnostic(err)))
}

/// Converts a [`StoreError`] into an `anyhow::Error` carrying a boxed
/// [`DiagnosticError`].
#[must_use]
pub(crate) fn from_store_error(err: StoreError) -> Error {
    from_sdk_error(SdkError::Store(err))
}

/// Builds a structured [`Diagnostic`] for any [`SdkError`].
#[must_use]
pub(crate) fn sdk_diagnostic(err: SdkError) -> Diagnostic {
    match err {
        SdkError::Usage(message) => PmDiagnostic {
            code: "pm.usage",
            exit_code: USAGE_EXIT_CODE,
            message,
            help: None,
            causes: Vec::new(),
        }
        .into(),
        SdkError::Runtime(message) => PmDiagnostic {
            code: "pm.runtime",
            exit_code: NonZeroU8::MIN,
            message,
            help: None,
            causes: Vec::new(),
        }
        .into(),
        SdkError::Input(input_err) => input_diagnostic(&input_err),
        ref err @ SdkError::InvalidManifest {
            path: _,
            ref source,
        } => from_entry(core_entry(source), USAGE_EXIT_CODE, err),
        SdkError::Core(core_err) => core_diagnostic(&core_err),
        SdkError::Store(store_err) => store_diagnostic(&store_err),
        SdkError::Fetch(fetch_err) => fetch_diagnostic(&fetch_err),
    }
}

fn input_diagnostic(err: &InputError) -> Diagnostic {
    if err.problems.is_empty() && err.source_excerpt().is_none() {
        return PmDiagnostic {
            code: "pm.manifest.io",
            exit_code: USAGE_EXIT_CODE,
            message: err.to_string(),
            help: Some("check that pm.toml exists and is readable"),
            causes: collect_causes(err),
        }
        .into();
    }
    let diagnostic = Diagnostic::from_input_error(err, &SecretFieldMatcher::default());
    let code = match diagnostic.code() {
        "ctl.input.io" => "pm.manifest.io",
        "ctl.input.validate" => "pm.manifest.validate",
        _ => "pm.manifest.parse",
    };
    diagnostic.with_code(code).with_exit_code(USAGE_EXIT_CODE)
}

fn from_entry(
    ErrorEntry { code, help }: ErrorEntry,
    exit_code: NonZeroU8,
    err: &dyn StdError,
) -> Diagnostic {
    PmDiagnostic {
        code,
        exit_code,
        message: err.to_string(),
        help,
        causes: collect_causes(err),
    }
    .into()
}

fn core_entry(err: &CoreError) -> ErrorEntry {
    use CoreError as E;
    match err {
        E::ManifestParse(_) => ErrorEntry::core_manifest_parse(),
        E::ManifestInput {
            format: _,
            detail: _,
        } => ErrorEntry::core_manifest_input(),
        E::TomlEncode(_) => ErrorEntry::core_toml_encode(),
        E::LockfileParse(_) => ErrorEntry::core_lockfile_parse(),
        E::UnsupportedLockVersion {
            found: _,
            expected: _,
        } => ErrorEntry::core_unsupported_lock_version(),
        E::InvalidProjection { name: _, reason: _ } => ErrorEntry::core_invalid_projection(),
        E::DuplicateProjectionDir {
            first: _,
            second: _,
            dir: _,
        } => ErrorEntry::core_duplicate_projection_dir(),
        E::UnknownProjection {
            package: _,
            projection: _,
        } => ErrorEntry::core_unknown_projection(),
        E::InvalidPackageKey { key: _, reason: _ } => ErrorEntry::core_invalid_package_key(),
        E::InvalidRelativePath {
            package: _,
            field: _,
            path: _,
            reason: _,
        } => ErrorEntry::core_invalid_relative_path(),
        E::InvalidSource {
            package: _,
            source_spec: _,
            reason: _,
        } => ErrorEntry::core_invalid_source(),
        E::InvalidPin {
            package: _,
            reason: _,
        } => ErrorEntry::core_invalid_pin(),
        E::InvalidDigest {
            package: _,
            field: _,
            digest: _,
            reason: _,
        } => ErrorEntry::core_invalid_digest(),
        E::MountConflict {
            projection: _,
            mount: _,
            first: _,
            second: _,
        } => ErrorEntry::core_mount_conflict(),
        E::NestedConflict {
            package: _,
            requester: _,
            reason: _,
        } => ErrorEntry::core_nested_conflict(),
        E::DependencyCycle { cycle: _ } => ErrorEntry::core_dependency_cycle(),
        E::InvalidMirror {
            from: _,
            to: _,
            reason: _,
        } => ErrorEntry::core_invalid_mirror(),
    }
}

fn core_diagnostic(err: &CoreError) -> Diagnostic {
    from_entry(core_entry(err), USAGE_EXIT_CODE, err)
}

fn store_diagnostic(err: &StoreError) -> Diagnostic {
    use StoreError as E;
    let entry = match err {
        E::Io { path: _, source: _ } => ErrorEntry::store_io(),
        E::Lock { path: _, source: _ } => ErrorEntry::store_lock(),
        E::UnsafeArchiveEntry {
            entry: _,
            reason: _,
        } => ErrorEntry::store_unsafe_archive(),
        E::InvalidArchive { reason: _ } => ErrorEntry::store_invalid_archive(),
        E::UnsupportedArchiveFormat {
            format: _,
            feature: _,
        } => ErrorEntry::store_unsupported_archive(),
        E::ArchiveLimitExceeded { reason: _ } => ErrorEntry::store_archive_limit(),
        E::UnsupportedEntry { path: _ } => ErrorEntry::store_unsupported_entry(),
        E::LayoutViolation {
            mount: _,
            path: _,
            reason: _,
        } => ErrorEntry::store_layout_violation(),
        E::TreeNotFound { tree_blake3: _ } => ErrorEntry::store_tree_not_found(),
        E::HashMismatch {
            path: _,
            expected: _,
            found: _,
        } => ErrorEntry::store_hash_mismatch(),
        E::MissingHome => ErrorEntry::store_missing_home(),
        E::InvalidProjectionPath { path: _, reason: _ } => {
            ErrorEntry::store_invalid_projection_path()
        }
    };
    from_entry(entry, NonZeroU8::MIN, err)
}

fn fetch_diagnostic(err: &FetchError) -> Diagnostic {
    use FetchError as E;
    let entry = match err {
        E::Store(inner) => return store_diagnostic(inner),
        E::Core(inner) => return core_diagnostic(inner),
        E::Http { url: _, reason: _ } => ErrorEntry::fetch_http(),
        E::HttpStatus { url: _, status: _ } => ErrorEntry::fetch_http_status(),
        E::ResponseTooLarge { url: _, limit: _ } => ErrorEntry::fetch_response_too_large(),
        E::TrustRoot { reason: _ } => ErrorEntry::fetch_trust_root(),
        E::PackslipVerify {
            project: _,
            reason: _,
        } => ErrorEntry::fetch_packslip_verify(),
        E::SignerPolicy {
            project: _,
            reason: _,
        } => ErrorEntry::fetch_signer_policy(),
        E::ReleaseList {
            project: _,
            reason: _,
        } => ErrorEntry::fetch_release_list(),
        E::ResourceNotFound {
            project: _,
            resource: _,
        } => ErrorEntry::fetch_resource_not_found(),
        E::ExecResourceRefused {
            project: _,
            resource: _,
        } => ErrorEntry::fetch_exec_refused(),
        E::NoMatchingArtifact {
            project: _,
            reason: _,
        } => ErrorEntry::fetch_no_matching_artifact(),
        E::DigestMismatch {
            algorithm: _,
            subject: _,
            expected: _,
            found: _,
        } => ErrorEntry::fetch_digest_mismatch(),
        E::SizeMismatch {
            subject: _,
            expected: _,
            found: _,
        } => ErrorEntry::fetch_size_mismatch(),
        E::OciUnpinned { reference: _ } => ErrorEntry::fetch_oci_unpinned(),
        E::OciProtocol {
            reference: _,
            reason: _,
        } => ErrorEntry::fetch_oci_protocol(),
        E::GitUnpinned { url: _, rev: _ } => ErrorEntry::fetch_git_unpinned(),
        E::GitCommand {
            url: _,
            command: _,
            reason: _,
        } => ErrorEntry::fetch_git_command(),
        E::BackendDisabled { scheme: _ } => ErrorEntry::fetch_backend_disabled(),
        E::Io { path: _, source: _ } => ErrorEntry::fetch_io(),
    };
    from_entry(entry, NonZeroU8::MIN, err)
}

fn collect_causes(err: &dyn StdError) -> Vec<String> {
    let mut causes = Vec::new();
    let mut current = err.source();
    while let Some(cause) = current {
        causes.push(cause.to_string());
        current = cause.source();
    }
    causes
}
