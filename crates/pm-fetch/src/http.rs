//! Concrete [`HttpTransport`] backed by `reqwest::blocking::Client` (`rustls`).
//!
//! Shares the same `reqwest` + `rustls` stack already linked by `packslip` so
//! the binary carries one HTTP client stack.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read as _;
use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::redirect::Policy as RedirectPolicy;

use crate::error::FetchError;
use crate::transport::{HttpResponse, HttpTransport};

/// Blocking HTTPS client implementing [`HttpTransport`] with `rustls`.
#[derive(Clone)]
pub struct ReqwestTransport {
    client: Client,
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestTransport").finish_non_exhaustive()
    }
}

impl ReqwestTransport {
    /// Builds a [`ReqwestTransport`] with bounded redirects and timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Http`] if TLS or client setup fails.
    pub fn new() -> Result<Self, FetchError> {
        let client = Client::builder()
            .redirect(RedirectPolicy::limited(10))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .user_agent("pm-fetch/0.0.0")
            .build()
            .map_err(|err| FetchError::Http {
                url: "<client>".to_owned(),
                reason: err.to_string(),
            })?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        let mut req = self.client.get(url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }

        let resp = req.send().map_err(|err| FetchError::Http {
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

        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            return Err(FetchError::ResponseTooLarge {
                url: url.to_owned(),
                limit: max_bytes,
            });
        }

        let mut body = Vec::new();
        let mut limited = resp.take(max_bytes.saturating_add(1));
        limited
            .read_to_end(&mut body)
            .map_err(|err| FetchError::Http {
                url: url.to_owned(),
                reason: err.to_string(),
            })?;

        let actual = u64::try_from(body.len()).unwrap_or(u64::MAX);
        if actual > max_bytes {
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
}
