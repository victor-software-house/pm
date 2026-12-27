//! Errors returned by `pm-fetch`.

use std::io;
use std::path::PathBuf;

use pm_core::CoreError;
use pm_store::StoreError;
use thiserror::Error;

/// Errors returned when fetching or checking upstream files.
#[derive(Debug, Error)]
pub enum FetchError {
    /// Network or HTTP error for a remote URL.
    #[error("HTTP request failed for '{url}': {reason}")]
    Http {
        /// Request URL.
        url: String,
        /// Reason for the error.
        reason: String,
    },

    /// Remote host returned a bad HTTP status code.
    #[error("HTTP {status} for '{url}'")]
    HttpStatus {
        /// Request URL.
        url: String,
        /// HTTP status code.
        status: u16,
    },

    /// Response grew past the byte cap.
    #[error("response from '{url}' exceeded the {limit} byte limit")]
    ResponseTooLarge {
        /// Request URL.
        url: String,
        /// Byte cap.
        limit: u64,
    },

    /// Sigstore trust root load or refresh failed.
    #[error("Sigstore trust root failed: {reason}")]
    TrustRoot {
        /// Plain reason.
        reason: String,
    },

    /// Bundle or statement check failed.
    #[error("packslip verification failed for '{project}': {reason}")]
    PackslipVerify {
        /// Project name.
        project: String,
        /// Reason for the error.
        reason: String,
    },

    /// Signer pin or signer match check failed.
    #[error("packslip signer check failed for '{project}': {reason}")]
    SignerPolicy {
        /// Project name.
        project: String,
        /// Reason for the error.
        reason: String,
    },

    /// Signed release list was expired, rolled back, yanked, or missing the
    /// version.
    #[error("packslip release list check failed for '{project}': {reason}")]
    ReleaseList {
        /// Project name.
        project: String,
        /// Reason for the error.
        reason: String,
    },

    /// Resource was not found in the checked packslip.
    #[error("resource '{resource}' not found in packslip for '{project}'")]
    ResourceNotFound {
        /// Project name.
        project: String,
        /// Missing resource name.
        resource: String,
    },

    /// Packslip declared an `exec` resource; `pm` never runs vendor code.
    #[error(
        "refusing exec resource '{resource}' in packslip for '{project}': pm never executes vendor code"
    )]
    ExecResourceRefused {
        /// Project name.
        project: String,
        /// Refused resource name.
        resource: String,
    },

    /// No matching file was found in the packslip.
    #[error("no supported artifact found in packslip for '{project}': {reason}")]
    NoMatchingArtifact {
        /// Project name.
        project: String,
        /// Plain reason.
        reason: String,
    },

    /// Downloaded bytes did not match the expected hash.
    #[error("{algorithm} mismatch for '{subject}': expected {expected}, found {found}")]
    DigestMismatch {
        /// Hash name (`sha256` or `sha512`).
        algorithm: &'static str,
        /// File, blob, or manifest name.
        subject: String,
        /// Expected hex hash.
        expected: String,
        /// Actual hex hash.
        found: String,
    },

    /// Downloaded bytes did not match the signed size.
    #[error("size mismatch for '{subject}': expected {expected} bytes, found {found} bytes")]
    SizeMismatch {
        /// File or blob name.
        subject: String,
        /// Expected byte count.
        expected: u64,
        /// Actual byte count.
        found: u64,
    },

    /// OCI ref lacks a pinned hash under `--locked`.
    #[error("oci reference '{reference}' requires '@sha256:<digest>' under --locked")]
    OciUnpinned {
        /// Unpinned OCI ref.
        reference: String,
    },

    /// OCI server returned bad JSON or unsupported layers.
    #[error("oci protocol error for '{reference}': {reason}")]
    OciProtocol {
        /// OCI ref.
        reference: String,
        /// Reason for the error.
        reason: String,
    },

    /// Git ref is not a 40-hex commit SHA under `--locked`.
    #[error("git source '{url}' requires a 40-hex commit SHA under --locked, got '{rev}'")]
    GitUnpinned {
        /// Repo URL.
        url: String,
        /// Non-SHA ref.
        rev: String,
    },

    /// Local `git` run failed or returned the wrong commit.
    #[error("git command '{command}' failed for '{url}': {reason}")]
    GitCommand {
        /// Repo URL.
        url: String,
        /// Git subcommand.
        command: String,
        /// Error text.
        reason: String,
    },

    /// Source backend was disabled at compile time via Cargo features.
    #[error("source backend '{scheme}' is not enabled in this build of pm-fetch")]
    BackendDisabled {
        /// Source scheme name (`packslip`, `oci`, or `git`).
        scheme: &'static str,
    },

    /// Store extract or hash check failed.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Core parse or path check failed.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// File I/O error during fetch.
    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// OS error.
        #[source]
        source: io::Error,
    },
}

#[cfg(any(feature = "git", feature = "tuf-root"))]
impl FetchError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
