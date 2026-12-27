//! Concrete [`HttpTransport`] backed by `reqwest::blocking::Client` (`rustls`).
//!
//! Shares the same `reqwest` + `rustls` stack already linked by `packslip` so
//! the binary carries one HTTP client stack.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::time::Duration;
use std::{env, fmt};

use bok::{Builder, With};
use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::redirect::Policy as RedirectPolicy;

use crate::error::FetchError;
use crate::transport::{HttpResponse, HttpTransport};

const MAX_REDIRECTS: usize = 10;

fn user_agent() -> String {
    format!("pm-fetch/{}", env!("CARGO_PKG_VERSION"))
}

fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("private-token")
        || name.eq_ignore_ascii_case("cf-access-client-id")
        || name.eq_ignore_ascii_case("cf-access-client-secret")
}

fn url_origin(url: &Url) -> (String, Option<String>, Option<u16>) {
    (
        url.scheme().to_ascii_lowercase(),
        url.host_str().map(str::to_ascii_lowercase),
        url.port_or_known_default(),
    )
}

/// Host-scoped authentication tokens for private releases and mirrors.
#[derive(Clone, Default, PartialEq, Eq, Builder, With)]
pub struct HttpAuthConfig {
    /// Bearer token sent only to `github.com` and `api.github.com`.
    pub github_token: Option<String>,
    /// Private token sent only to `gitlab.com`.
    pub gitlab_token: Option<String>,
    /// Exact host parsed from `PM_MIRROR_URL` (lowercase).
    pub mirror_host: Option<String>,
    /// Bearer token sent only to `mirror_host`.
    pub mirror_token: Option<String>,
    /// Cloudflare Access service token ID sent only to `mirror_host`.
    pub cf_access_client_id: Option<String>,
    /// Cloudflare Access service token secret sent only to `mirror_host`.
    pub cf_access_client_secret: Option<String>,
}

impl fmt::Debug for HttpAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAuthConfig")
            .field("has_github_token", &self.github_token.is_some())
            .field("has_gitlab_token", &self.gitlab_token.is_some())
            .field("mirror_host", &self.mirror_host)
            .field("has_mirror_token", &self.mirror_token.is_some())
            .field(
                "has_cf_access",
                &(self.cf_access_client_id.is_some() && self.cf_access_client_secret.is_some()),
            )
            .finish()
    }
}

impl HttpAuthConfig {
    /// Reads host-scoped auth tokens from environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let github_token = first_nonempty_env(&["PM_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]);
        let gitlab_token = first_nonempty_env(&["PM_GITLAB_TOKEN", "GITLAB_TOKEN"]);
        let mirror_host = first_nonempty_env(&["PM_MIRROR_URL"])
            .and_then(|raw| Url::parse(&raw).ok())
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
        let mirror_token = first_nonempty_env(&["PM_MIRROR_TOKEN"]);
        let cf_access_client_id = first_nonempty_env(&["CF_ACCESS_CLIENT_ID"]);
        let cf_access_client_secret = first_nonempty_env(&["CF_ACCESS_CLIENT_SECRET"]);
        Self {
            github_token,
            gitlab_token,
            mirror_host,
            mirror_token,
            cf_access_client_id,
            cf_access_client_secret,
        }
    }

    /// Returns the host-scoped auth headers that would be added for `url_str`.
    ///
    /// Returns an empty list for non-HTTPS URLs, unconfigured hosts, or
    /// headers already supplied in `existing`.
    #[must_use]
    pub fn headers_for_url(
        &self,
        url_str: &str,
        existing: &[(&str, &str)],
    ) -> Vec<(&'static str, String)> {
        let Ok(url) = Url::parse(url_str) else {
            return Vec::new();
        };
        if url.scheme() != "https" {
            return Vec::new();
        }
        let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
            return Vec::new();
        };
        let has_auth = existing
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));

        let mut out = Vec::new();
        if !has_auth
            && (host == "github.com" || host == "api.github.com")
            && let Some(token) = &self.github_token
        {
            out.push(("Authorization", format!("Bearer {token}")));
        } else if host == "gitlab.com"
            && let Some(token) = &self.gitlab_token
        {
            out.push(("PRIVATE-TOKEN", token.clone()));
        }

        if self.mirror_host.as_deref() == Some(host.as_str()) {
            if !has_auth
                && out.is_empty()
                && let Some(token) = &self.mirror_token
            {
                out.push(("Authorization", format!("Bearer {token}")));
            }
            if let (Some(id), Some(secret)) =
                (&self.cf_access_client_id, &self.cf_access_client_secret)
            {
                out.push(("CF-Access-Client-Id", id.clone()));
                out.push(("CF-Access-Client-Secret", secret.clone()));
            }
        }
        out
    }
}

/// Blocking HTTPS client implementing [`HttpTransport`] with `rustls`.
#[derive(Clone)]
pub struct ReqwestTransport {
    client: Client,
    auth: HttpAuthConfig,
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestTransport")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl ReqwestTransport {
    /// Builds an unauthenticated [`ReqwestTransport`] with bounded redirects
    /// and timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Http`] if TLS or client setup fails.
    pub fn new() -> Result<Self, FetchError> {
        Self::with_auth(HttpAuthConfig::default())
    }

    /// Builds a [`ReqwestTransport`] loading host-scoped auth tokens from the
    /// process environment.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Http`] if TLS or client setup fails.
    pub fn from_env() -> Result<Self, FetchError> {
        Self::with_auth(HttpAuthConfig::from_env())
    }

    /// Builds a [`ReqwestTransport`] using explicit host-scoped auth config.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::Http`] if TLS or client setup fails.
    pub fn with_auth(auth: HttpAuthConfig) -> Result<Self, FetchError> {
        let client = Client::builder()
            .redirect(RedirectPolicy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .user_agent(user_agent())
            .build()
            .map_err(|err| FetchError::Http {
                url: "<client>".to_owned(),
                reason: err.to_string(),
            })?;
        Ok(Self { client, auth })
    }
}

impl HttpTransport for ReqwestTransport {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: u64,
    ) -> Result<HttpResponse, FetchError> {
        let mut current_url = Url::parse(url).map_err(|err| FetchError::Http {
            url: url.to_owned(),
            reason: err.to_string(),
        })?;
        let initial_origin = url_origin(&current_url);

        for hop in 0..=MAX_REDIRECTS {
            let same_origin = url_origin(&current_url) == initial_origin;
            let forwarded: Vec<(&str, &str)> = headers
                .iter()
                .copied()
                .filter(|(name, _)| same_origin || !is_sensitive_header(name))
                .collect();

            let mut req = self.client.get(current_url.clone());
            for (name, value) in &forwarded {
                req = req.header(*name, *value);
            }
            for (name, value) in self.auth.headers_for_url(current_url.as_str(), &forwarded) {
                req = req.header(name, value);
            }

            let resp = req.send().map_err(|err| FetchError::Http {
                url: current_url.to_string(),
                reason: err.to_string(),
            })?;

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(loc_val) = resp.headers().get("location")
            {
                if hop == MAX_REDIRECTS {
                    return Err(FetchError::Http {
                        url: url.to_owned(),
                        reason: format!("exceeded max redirects ({MAX_REDIRECTS})"),
                    });
                }
                let loc = loc_val.to_str().map_err(|err| FetchError::Http {
                    url: current_url.to_string(),
                    reason: format!("invalid redirect Location header: {err}"),
                })?;
                let next = current_url.join(loc).map_err(|err| FetchError::Http {
                    url: current_url.to_string(),
                    reason: format!("invalid redirect target '{loc}': {err}"),
                })?;
                if current_url.scheme() == "https" && next.scheme() != "https" {
                    return Err(FetchError::Http {
                        url: current_url.to_string(),
                        reason: "refusing HTTPS redirect downgrade".to_owned(),
                    });
                }
                current_url = next;
                continue;
            }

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
                    url: current_url.to_string(),
                    limit: max_bytes,
                });
            }

            let mut body = Vec::new();
            let mut limited = resp.take(max_bytes.saturating_add(1));
            limited
                .read_to_end(&mut body)
                .map_err(|err| FetchError::Http {
                    url: current_url.to_string(),
                    reason: err.to_string(),
                })?;

            let actual = u64::try_from(body.len()).unwrap_or(u64::MAX);
            if actual > max_bytes {
                return Err(FetchError::ResponseTooLarge {
                    url: current_url.to_string(),
                    limit: max_bytes,
                });
            }

            return Ok(HttpResponse {
                status,
                headers: lower_headers,
                body,
            });
        }

        Err(FetchError::Http {
            url: url.to_owned(),
            reason: format!("exceeded max redirects ({MAX_REDIRECTS})"),
        })
    }
}

fn first_nonempty_env(names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        env::var(name)
            .ok()
            .map(|val| val.trim().to_owned())
            .filter(|val| !val.is_empty())
    })
}
