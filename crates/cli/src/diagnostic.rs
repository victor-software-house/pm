//! Structured CLI diagnostics built on `#[derive(ctl_core::Diagnostic)]`.

#[cfg(test)]
mod tests;

use std::{error::Error as StdError, num::NonZeroU8};

use anyhow::Error;
use ctl_core::{
    diagnostic::{Diagnostic, DiagnosticError, SecretFieldMatcher},
    input::InputError,
};
use pm_core::CoreError;
use pm_sdk::{SdkError, fetch::FetchError};
use pm_store::StoreError;
use thiserror::Error;

const USAGE_EXIT_CODE: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);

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

#[derive(Clone, Copy)]
enum CoreTag {
    ManifestParse,
    ManifestInput,
    TomlEncode,
    LockfileParse,
    UnsupportedLockVersion,
    InvalidProjection,
    DuplicateProjectionDir,
    UnknownProjection,
    InvalidPackageKey,
    InvalidRelativePath,
    InvalidSource,
    InvalidPin,
    InvalidDigest,
    MountConflict,
    NestedConflict,
    DependencyCycle,
    InvalidMirror,
}

impl CoreTag {
    const fn classify(err: &CoreError) -> Self {
        match err {
            CoreError::ManifestParse(_) => Self::ManifestParse,
            CoreError::ManifestInput {
                format: _,
                detail: _,
            } => Self::ManifestInput,
            CoreError::TomlEncode(_) => Self::TomlEncode,
            CoreError::LockfileParse(_) => Self::LockfileParse,
            CoreError::UnsupportedLockVersion {
                found: _,
                expected: _,
            } => Self::UnsupportedLockVersion,
            CoreError::InvalidProjection { name: _, reason: _ } => Self::InvalidProjection,
            CoreError::DuplicateProjectionDir {
                first: _,
                second: _,
                dir: _,
            } => Self::DuplicateProjectionDir,
            CoreError::UnknownProjection {
                package: _,
                projection: _,
            } => Self::UnknownProjection,
            CoreError::InvalidPackageKey { key: _, reason: _ } => Self::InvalidPackageKey,
            CoreError::InvalidRelativePath {
                package: _,
                field: _,
                path: _,
                reason: _,
            } => Self::InvalidRelativePath,
            CoreError::InvalidSource {
                package: _,
                source_spec: _,
                reason: _,
            } => Self::InvalidSource,
            CoreError::InvalidPin {
                package: _,
                reason: _,
            } => Self::InvalidPin,
            CoreError::InvalidDigest {
                package: _,
                field: _,
                digest: _,
                reason: _,
            } => Self::InvalidDigest,
            CoreError::MountConflict {
                projection: _,
                mount: _,
                first: _,
                second: _,
            } => Self::MountConflict,
            CoreError::NestedConflict {
                package: _,
                requester: _,
                reason: _,
            } => Self::NestedConflict,
            CoreError::DependencyCycle { cycle: _ } => Self::DependencyCycle,
            CoreError::InvalidMirror {
                from: _,
                to: _,
                reason: _,
            } => Self::InvalidMirror,
        }
    }

    const fn meta(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::ManifestParse => (
                "pm.core.manifest_parse",
                Some("fix the TOML syntax in pm.toml"),
            ),
            Self::ManifestInput => (
                "pm.core.manifest_input",
                Some("fix the reported fields in pm.toml"),
            ),
            Self::TomlEncode => ("pm.core.toml_encode", None),
            Self::LockfileParse => (
                "pm.core.lockfile_parse",
                Some("run `pm lock` to regenerate pm.lock"),
            ),
            Self::UnsupportedLockVersion => (
                "pm.core.unsupported_lock_version",
                Some("upgrade pm or regenerate pm.lock with `pm lock`"),
            ),
            Self::InvalidProjection => (
                "pm.core.invalid_projection",
                Some("check the [projections.<name>] table in pm.toml"),
            ),
            Self::DuplicateProjectionDir => (
                "pm.core.duplicate_projection_dir",
                Some("assign a distinct directory to each projection in pm.toml"),
            ),
            Self::UnknownProjection => (
                "pm.core.unknown_projection",
                Some(
                    "use a built-in preset (nu, kiban, skills, assets) or declare [projections.<name>]",
                ),
            ),
            Self::InvalidPackageKey => (
                "pm.core.invalid_package_key",
                Some("use ASCII letters, digits, hyphens, or underscores for [packages.<key>]"),
            ),
            Self::InvalidRelativePath => (
                "pm.core.invalid_relative_path",
                Some("use a clean relative path without `..` or leading `/`"),
            ),
            Self::InvalidSource => (
                "pm.core.invalid_source",
                Some("use a `packslip:`, `oci:`, or `git:` source URI"),
            ),
            Self::InvalidPin => (
                "pm.core.invalid_pin",
                Some("pin a version, commit SHA, or OCI digest in pm.toml"),
            ),
            Self::InvalidDigest => (
                "pm.core.invalid_digest",
                Some("run `pm lock` to recompute lockfile digests"),
            ),
            Self::MountConflict => (
                "pm.core.mount_conflict",
                Some("set distinct `mount` paths for packages sharing a projection"),
            ),
            Self::NestedConflict => (
                "pm.core.nested_conflict",
                Some("align the conflicting package pins in pm.toml"),
            ),
            Self::DependencyCycle => (
                "pm.core.dependency_cycle",
                Some("break the cycle between nested pm.toml manifests"),
            ),
            Self::InvalidMirror => (
                "pm.core.invalid_mirror",
                Some("check [settings.mirrors] URL prefixes in pm.toml"),
            ),
        }
    }
}

fn core_diagnostic(err: &CoreError) -> Diagnostic {
    let (code, help) = CoreTag::classify(err).meta();
    PmDiagnostic {
        code,
        exit_code: USAGE_EXIT_CODE,
        message: err.to_string(),
        help,
        causes: collect_causes(err),
    }
    .into()
}

fn store_diagnostic(err: &StoreError) -> Diagnostic {
    let (code, help) = store_meta(err);
    PmDiagnostic {
        code,
        exit_code: NonZeroU8::MIN,
        message: err.to_string(),
        help: Some(help),
        causes: collect_causes(err),
    }
    .into()
}

fn store_meta(err: &StoreError) -> (&'static str, &'static str) {
    match err {
        StoreError::Io { path: _, source: _ } => (
            "pm.store.io",
            "check filesystem permissions for the pm store directory",
        ),
        StoreError::Lock { path: _, source: _ } => {
            ("pm.store.lock", "retry once any other pm process finishes")
        }
        StoreError::UnsafeArchiveEntry {
            entry: _,
            reason: _,
        } => (
            "pm.store.unsafe_archive",
            "reject untrusted archives containing symlinks or path traversal",
        ),
        StoreError::InvalidArchive { reason: _ } => (
            "pm.store.invalid_archive",
            "verify the upstream archive is complete and not corrupted",
        ),
        StoreError::UnsupportedArchiveFormat {
            format: _,
            feature: _,
        } => (
            "pm.store.unsupported_archive",
            "rebuild pm with the required archive codec feature enabled",
        ),
        StoreError::ArchiveLimitExceeded { reason: _ } => (
            "pm.store.archive_limit",
            "publish a smaller asset archive or split it across packages",
        ),
        StoreError::UnsupportedEntry { path: _ } => (
            "pm.store.unsupported_entry",
            "remove special files from the packaged tree",
        ),
        StoreError::LayoutViolation {
            mount: _,
            path: _,
            reason: _,
        } => (
            "pm.store.layout_violation",
            "check the projection layout rules or set `subpath` / `strip_prefix`",
        ),
        StoreError::TreeNotFound { tree_blake3: _ } => (
            "pm.store.tree_not_found",
            "run `pm sync` online to repopulate the local store",
        ),
        StoreError::HashMismatch {
            path: _,
            expected: _,
            found: _,
        } => (
            "pm.store.hash_mismatch",
            "run `pm verify` and `pm sync` to restore tampered store entries",
        ),
        StoreError::MissingHome => (
            "pm.store.missing_home",
            "set `HOME`, `XDG_DATA_HOME`, or `PM_STORE_DIR`",
        ),
        StoreError::InvalidProjectionPath { path: _, reason: _ } => (
            "pm.store.invalid_projection_path",
            "check the projection directory and mount paths in pm.toml",
        ),
    }
}

#[derive(Clone, Copy)]
enum FetchTag {
    Http,
    HttpStatus,
    ResponseTooLarge,
    TrustRoot,
    PackslipVerify,
    SignerPolicy,
    ReleaseList,
    ResourceNotFound,
    ExecResourceRefused,
    NoMatchingArtifact,
    DigestMismatch,
    SizeMismatch,
    OciUnpinned,
    OciProtocol,
    GitUnpinned,
    GitCommand,
    BackendDisabled,
    Io,
}

enum FetchTarget<'a> {
    Store(&'a StoreError),
    Core(&'a CoreError),
    Direct(FetchTag),
}

impl FetchTarget<'_> {
    const fn classify(err: &FetchError) -> FetchTarget<'_> {
        match err {
            FetchError::Store(inner) => FetchTarget::Store(inner),
            FetchError::Core(inner) => FetchTarget::Core(inner),
            FetchError::Http { url: _, reason: _ } => FetchTarget::Direct(FetchTag::Http),
            FetchError::HttpStatus { url: _, status: _ } => {
                FetchTarget::Direct(FetchTag::HttpStatus)
            }
            FetchError::ResponseTooLarge { url: _, limit: _ } => {
                FetchTarget::Direct(FetchTag::ResponseTooLarge)
            }
            FetchError::TrustRoot { reason: _ } => FetchTarget::Direct(FetchTag::TrustRoot),
            FetchError::PackslipVerify {
                project: _,
                reason: _,
            } => FetchTarget::Direct(FetchTag::PackslipVerify),
            FetchError::SignerPolicy {
                project: _,
                reason: _,
            } => FetchTarget::Direct(FetchTag::SignerPolicy),
            FetchError::ReleaseList {
                project: _,
                reason: _,
            } => FetchTarget::Direct(FetchTag::ReleaseList),
            FetchError::ResourceNotFound {
                project: _,
                resource: _,
            } => FetchTarget::Direct(FetchTag::ResourceNotFound),
            FetchError::ExecResourceRefused {
                project: _,
                resource: _,
            } => FetchTarget::Direct(FetchTag::ExecResourceRefused),
            FetchError::NoMatchingArtifact {
                project: _,
                reason: _,
            } => FetchTarget::Direct(FetchTag::NoMatchingArtifact),
            FetchError::DigestMismatch {
                algorithm: _,
                subject: _,
                expected: _,
                found: _,
            } => FetchTarget::Direct(FetchTag::DigestMismatch),
            FetchError::SizeMismatch {
                subject: _,
                expected: _,
                found: _,
            } => FetchTarget::Direct(FetchTag::SizeMismatch),
            FetchError::OciUnpinned { reference: _ } => FetchTarget::Direct(FetchTag::OciUnpinned),
            FetchError::OciProtocol {
                reference: _,
                reason: _,
            } => FetchTarget::Direct(FetchTag::OciProtocol),
            FetchError::GitUnpinned { url: _, rev: _ } => {
                FetchTarget::Direct(FetchTag::GitUnpinned)
            }
            FetchError::GitCommand {
                url: _,
                command: _,
                reason: _,
            } => FetchTarget::Direct(FetchTag::GitCommand),
            FetchError::BackendDisabled { scheme: _ } => {
                FetchTarget::Direct(FetchTag::BackendDisabled)
            }
            FetchError::Io { path: _, source: _ } => FetchTarget::Direct(FetchTag::Io),
        }
    }
}

impl FetchTag {
    const fn meta(self) -> (&'static str, &'static str) {
        match self {
            Self::Http => (
                "pm.fetch.http",
                "check network connectivity, proxy settings, and mirror configuration",
            ),
            Self::HttpStatus => (
                "pm.fetch.http_status",
                "verify the upstream URL, release tag, and authentication token",
            ),
            Self::ResponseTooLarge => (
                "pm.fetch.response_too_large",
                "confirm the upstream URL points to the expected asset",
            ),
            Self::TrustRoot => (
                "pm.fetch.trust_root",
                "retry online so pm can refresh the Sigstore TUF trust root",
            ),
            Self::PackslipVerify => (
                "pm.fetch.packslip_verify",
                "verify the release's packslip.sigstore.json attestation",
            ),
            Self::SignerPolicy => (
                "pm.fetch.signer_policy",
                "verify the pinned `fingerprint` or `pubkey` in pm.toml",
            ),
            Self::ReleaseList => (
                "pm.fetch.release_list",
                "check the version exists and is not yanked in the signed release list",
            ),
            Self::ResourceNotFound => (
                "pm.fetch.resource_not_found",
                "check the `resource` name declared in the upstream packslip",
            ),
            Self::ExecResourceRefused => (
                "pm.fetch.exec_refused",
                "select a non-executable asset resource instead",
            ),
            Self::NoMatchingArtifact => (
                "pm.fetch.no_matching_artifact",
                "check the packslip archive entries for this resource",
            ),
            Self::DigestMismatch => (
                "pm.fetch.digest_mismatch",
                "retry the download or verify the upstream release was not altered",
            ),
            Self::SizeMismatch => (
                "pm.fetch.size_mismatch",
                "retry the download or verify the upstream release was not altered",
            ),
            Self::OciUnpinned => (
                "pm.fetch.oci_unpinned",
                "run `pm lock` or pin `@sha256:<digest>` in pm.toml",
            ),
            Self::OciProtocol => (
                "pm.fetch.oci_protocol",
                "check registry credentials and OCI artifact media types",
            ),
            Self::GitUnpinned => (
                "pm.fetch.git_unpinned",
                "run `pm lock` or pin a 40-hex commit SHA in pm.toml",
            ),
            Self::GitCommand => (
                "pm.fetch.git_command",
                "verify the git repository URL, ref, and credentials",
            ),
            Self::BackendDisabled => (
                "pm.fetch.backend_disabled",
                "rebuild pm with the requested source backend feature enabled",
            ),
            Self::Io => ("pm.fetch.io", "check filesystem permissions and disk space"),
        }
    }
}

fn fetch_diagnostic(err: &FetchError) -> Diagnostic {
    match FetchTarget::classify(err) {
        FetchTarget::Store(inner) => store_diagnostic(inner),
        FetchTarget::Core(inner) => core_diagnostic(inner),
        FetchTarget::Direct(tag) => {
            let (code, help) = tag.meta();
            PmDiagnostic {
                code,
                exit_code: NonZeroU8::MIN,
                message: err.to_string(),
                help: Some(help),
                causes: collect_causes(err),
            }
            .into()
        }
    }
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
