//! Verified source fetchers for `pm`.
//!
//! `pm-fetch` keeps traits separate from concrete adapters and sets
//! `default = []` so callers opt in only to the backends they need.

#![cfg_attr(docsrs, feature(doc_cfg))]
//!
//! # Abstractions
//!
//! - [`HttpTransport`]: sync HTTP client trait.
//! - [`SourceFetcher`]: backend trait for one package source.
//! - [`FetchContext`]: injected transport, store, and options.
//! - [`FetchEngine`]: source router for enabled backends.
//! - [`MirrorConfig`]: URL prefix rewrites for HTTP downloads.
//! - Storage uses [`pm_store::TreeStore`].
//!
//! # Feature-gated adapters
//!
//! - `http`: `ReqwestTransport` on `reqwest::blocking` with `rustls`.
//! - `packslip`: `PackslipFetcher` checks signed Sigstore bundles, signer pins,
//!   and release lists.
//! - `tuf-root`: live trust-root refresh with The Update Framework (TUF) and an
//!   offline cache (`TrustRootSource::TufCached`).
//! - `oci`: `OciFetcher` checks OCI manifests, layer hashes, and Bearer auth.
//! - `git`: `GitFetcher` runs bare `git fetch` and streams `git archive` into
//!   [`pm_store::TreeStore`] with no working tree on disk.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use pm_fetch::{MirrorConfig, MirrorMode};
//!
//! let mut prefixes = BTreeMap::new();
//! prefixes.insert(
//!     "https://github.com/example/".to_owned(),
//!     "https://mirror.example.test/gh/".to_owned(),
//! );
//! let mirrors = MirrorConfig::new(prefixes, None, MirrorMode::Enabled);
//! assert_eq!(
//!     mirrors.rewrite("https://github.com/example/pkg.tar.gz"),
//!     "https://mirror.example.test/gh/pkg.tar.gz"
//! );
//! ```

mod error;
mod fetcher;
#[cfg(feature = "git")]
mod git;
#[cfg(feature = "http")]
mod http;
mod mirror;
#[cfg(feature = "oci")]
mod oci;
#[cfg(feature = "packslip")]
mod packslip;
mod transport;

#[cfg(feature = "git")]
pub use crate::git::{FetchedGit, GitFetcher, fetch_git};
#[cfg(feature = "http")]
pub use crate::http::{
    HttpAuthConfig, HttpAuthConfigBuilder, ReqwestTransport, http_auth_config_builder,
};
#[cfg(feature = "oci")]
pub use crate::oci::{
    FetchedOci, OciCredentials, OciFetcher, OciRequest, OciRequestBuilder, OciTransport,
    RegistryCredential, fetch_oci, oci_request_builder,
};
#[cfg(feature = "tuf-root")]
pub use crate::packslip::TufMode;
#[cfg(feature = "packslip")]
pub use crate::packslip::{
    FetchedPackslip, LogPolicy, PackslipFetcher, PackslipOptions, PackslipOptionsBuilder,
    PackslipRequest, PackslipRequestBuilder, ResolvedReleaseBundle, TrustRootSource,
    fetch_packslip, fetch_packslip_from_bundle, is_newer_semver, packslip_options_builder,
    packslip_request_builder, verify_and_resolve_release_list,
};
pub use crate::{
    error::FetchError,
    fetcher::{
        FetchContext, FetchContextBuilder, FetchEngine, FetchOptions, FetchedPackage,
        LatestVersion, PinPolicy, SourceFetcher, fetch_context_builder, fetch_package,
    },
    mirror::{MirrorConfig, MirrorMode},
    transport::{
        HttpResponse, HttpTransport, MAX_ARTIFACT_BYTES, MAX_METADATA_BYTES, sha256_hex,
        sha512_hex, verify_sha256, verify_sha512,
    },
};
