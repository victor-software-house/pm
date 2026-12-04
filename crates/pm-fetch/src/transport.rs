//! Abstract sync HTTP transport ([`HttpTransport`]) and hash checks.
//!
//! Protocol fetchers (`packslip`, `oci`) accept `&dyn HttpTransport` instead
//! of a concrete HTTP client. Tests can pass in-memory mocks, while callers
//! wire [`crate::ReqwestTransport`] at the boundary.

use std::collections::BTreeMap;

use sha2::{Digest as _, Sha256, Sha512};

use crate::error::FetchError;

/// Default byte cap for JSON manifests and packslip bundles (16 MiB).
pub const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

/// Default byte cap for downloaded archives and OCI blobs (512 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Buffered HTTP response with lowercased header keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP status code.
    pub status: u16,
    /// Response headers keyed by lowercase header name.
    pub headers: BTreeMap<String, String>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Sync HTTP transport boundary used by protocol fetchers.
pub trait HttpTransport {
    /// Runs a `GET` request with `headers` and reads at most `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Http`] on network failure or
    /// [`FetchError::ResponseTooLarge`] if the response exceeds `max_bytes`.
    fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<HttpResponse, FetchError>;

    /// Runs a `GET` request and requires a `2xx` status code.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::HttpStatus`] for non-`2xx` status codes, or any
    /// error from [`HttpTransport::get`].
    fn get_ok(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<Vec<u8>, FetchError> {
        let resp = self.get(url, headers, max_bytes)?;
        if !(200..300).contains(&resp.status) {
            return Err(FetchError::HttpStatus {
                url: url.to_owned(),
                status: resp.status,
            });
        }
        Ok(resp.body)
    }
}

/// Computes lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes lowercase hex SHA-512 of `bytes`.
#[must_use]
pub fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

/// Verifies that `bytes` matches `expected_hex` under SHA-256.
///
/// # Errors
///
/// Returns [`FetchError::DigestMismatch`] when hashes differ.
pub fn verify_sha256(subject: &str, bytes: &[u8], expected_hex: &str) -> Result<(), FetchError> {
    let found = sha256_hex(bytes);
    if !found.eq_ignore_ascii_case(expected_hex) {
        return Err(FetchError::DigestMismatch {
            algorithm: "sha256",
            subject: subject.to_owned(),
            expected: expected_hex.to_ascii_lowercase(),
            found,
        });
    }
    Ok(())
}

/// Verifies that `bytes` matches `expected_hex` under SHA-512.
///
/// # Errors
///
/// Returns [`FetchError::DigestMismatch`] when hashes differ.
pub fn verify_sha512(subject: &str, bytes: &[u8], expected_hex: &str) -> Result<(), FetchError> {
    let found = sha512_hex(bytes);
    if !found.eq_ignore_ascii_case(expected_hex) {
        return Err(FetchError::DigestMismatch {
            algorithm: "sha512",
            subject: subject.to_owned(),
            expected: expected_hex.to_ascii_lowercase(),
            found,
        });
    }
    Ok(())
}
