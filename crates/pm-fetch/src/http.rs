//! Synchronous HTTPS client backed by `ureq` + `rustls` (`aws-lc-rs`).

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs;
use sha2::{Digest as _, Sha256, Sha512};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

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

/// Synchronous HTTP client configured with `rustls` and `aws-lc-rs`.
#[derive(Clone)]
pub struct HttpClient {
    agent: Agent,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient").finish_non_exhaustive()
    }
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    /// Creates an [`HttpClient`] using WebPKI roots and `aws-lc-rs`.
    #[must_use]
    pub fn new() -> Self {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::WebPki)
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent("pm-fetch/0.0.0")
            .build();
        Self {
            agent: Agent::new_with_config(config),
        }
    }

    /// Executes a `GET` request with `headers` and reads up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Http`] on transport error or
    /// [`FetchError::ResponseTooLarge`] if the response exceeds `max_bytes`.
    pub fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        let mut req = self.agent.get(url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }

        let mut resp = req.call().map_err(|err| FetchError::Http {
            url: url.to_owned(),
            reason: err.to_string(),
        })?;

        let status = resp.status().as_u16();
        let mut lower_headers = BTreeMap::new();
        for (name, value) in resp.headers() {
            if let Ok(val) = value.to_str() {
                lower_headers.insert(name.as_str().to_ascii_lowercase(), val.to_owned());
            }
        }

        let mut body = Vec::new();
        let cap = max_bytes.saturating_add(1);
        resp.body_mut()
            .as_reader()
            .take(cap)
            .read_to_end(&mut body)
            .map_err(|err| FetchError::Http {
                url: url.to_owned(),
                reason: err.to_string(),
            })?;

        if u64::try_from(body.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(FetchError::ResponseTooLarge {
                url: url.to_owned(),
                limit: max_bytes,
            });
        }

        Ok(HttpResponse {
            status,
            headers: lower_headers,
            body,
        })
    }

    /// Executes a `GET` request and requires an HTTP 2xx status code.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::HttpStatus`] for non-2xx responses, or
    /// [`FetchError::Http`] / [`FetchError::ResponseTooLarge`] on transport
    /// failures.
    pub fn get_ok(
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

/// Verifies `bytes` against an expected lowercase hex SHA-256 digest.
///
/// # Errors
///
/// Returns [`FetchError::DigestMismatch`] when the computed digest differs.
pub fn verify_sha256(subject: &str, bytes: &[u8], expected: &str) -> Result<(), FetchError> {
    let found = sha256_hex(bytes);
    if !found.eq_ignore_ascii_case(expected) {
        return Err(FetchError::DigestMismatch {
            algorithm: "sha256",
            subject: subject.to_owned(),
            expected: expected.to_ascii_lowercase(),
            found,
        });
    }
    Ok(())
}

/// Verifies `bytes` against an expected lowercase hex SHA-512 digest.
///
/// # Errors
///
/// Returns [`FetchError::DigestMismatch`] when the computed digest differs.
pub fn verify_sha512(subject: &str, bytes: &[u8], expected: &str) -> Result<(), FetchError> {
    let found = sha512_hex(bytes);
    if !found.eq_ignore_ascii_case(expected) {
        return Err(FetchError::DigestMismatch {
            algorithm: "sha512",
            subject: subject.to_owned(),
            expected: expected.to_ascii_lowercase(),
            found,
        });
    }
    Ok(())
}
