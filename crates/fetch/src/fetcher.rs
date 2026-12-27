//! Source fetcher trait ([`SourceFetcher`]), shared fetch context, and
//! [`FetchEngine`] dispatcher.
//!
//! Concrete source adapters (`PackslipFetcher`, `OciFetcher`, `GitFetcher`)
//! each implement [`SourceFetcher`]. Callers interact with [`FetchEngine`] or
//! [`fetch_package`] through trait boundaries ([`HttpTransport`] and
//! [`TreeStore`]).

use std::fmt;

use bok::{Builder, EnumStr, With};
use pm_core::{LockedPackage, PackageSource, ResolvedPackage};
use pm_store::{StoredTree, TreeStore};

use crate::error::FetchError;
#[cfg(feature = "git")]
use crate::git::GitFetcher;
use crate::mirror::MirrorConfig;
#[cfg(feature = "oci")]
use crate::oci::{OciCredentials, OciFetcher, OciTransport};
#[cfg(feature = "packslip")]
use crate::packslip::{LogPolicy, PackslipFetcher, TrustRootSource};
use crate::transport::HttpTransport;

/// Controls whether mutable refs (tags, branches) are allowed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum PinPolicy {
    /// Rejects non-SHA Git revisions and unpinned OCI tags (`--locked`).
    #[default]
    Locked,
    /// Resolves mutable refs to immutable commits or digests (`pm lock`).
    AllowResolve,
}

/// Shared runtime options for high-level package fetches.
#[derive(Debug, Clone, Copy)]
pub struct FetchOptions<'a> {
    /// Mirror rewrite rules.
    pub mirror: &'a MirrorConfig,
    /// Pin enforcement policy (`Locked` vs `AllowResolve`).
    pub pin_policy: PinPolicy,
    /// Sigstore Rekor log policy.
    #[cfg(feature = "packslip")]
    pub log_policy: LogPolicy,
    /// Sigstore trust root source (embedded, custom JSON, or cached).
    #[cfg(feature = "packslip")]
    pub trust_root: TrustRootSource<'a>,
    /// Transport scheme policy for OCI registries.
    #[cfg(feature = "oci")]
    pub oci_transport: OciTransport,
    /// Credential source for private OCI registries.
    #[cfg(feature = "oci")]
    pub oci_credentials: OciCredentials<'a>,
}

impl<'a> FetchOptions<'a> {
    /// Builds [`FetchOptions`] with production defaults for every enabled
    /// source backend.
    #[must_use]
    pub const fn new(mirror: &'a MirrorConfig, pin_policy: PinPolicy) -> Self {
        Self {
            mirror,
            pin_policy,
            #[cfg(feature = "packslip")]
            log_policy: LogPolicy::RequireLog,
            #[cfg(feature = "packslip")]
            trust_root: TrustRootSource::Embedded,
            #[cfg(feature = "oci")]
            oci_transport: OciTransport::HttpsOnly,
            #[cfg(feature = "oci")]
            oci_credentials: OciCredentials::DockerConfig,
        }
    }

    /// Sets the Sigstore transparency log policy.
    #[cfg(feature = "packslip")]
    #[must_use]
    pub const fn with_log_policy(mut self, log_policy: LogPolicy) -> Self {
        self.log_policy = log_policy;
        self
    }

    /// Sets the Sigstore trusted root source.
    #[cfg(feature = "packslip")]
    #[must_use]
    pub const fn with_trust_root(mut self, trust_root: TrustRootSource<'a>) -> Self {
        self.trust_root = trust_root;
        self
    }

    /// Sets the OCI transport scheme policy.
    #[cfg(feature = "oci")]
    #[must_use]
    pub const fn with_oci_transport(mut self, oci_transport: OciTransport) -> Self {
        self.oci_transport = oci_transport;
        self
    }

    /// Sets the OCI registry credential source.
    #[cfg(feature = "oci")]
    #[must_use]
    pub const fn with_oci_credentials(mut self, oci_credentials: OciCredentials<'a>) -> Self {
        self.oci_credentials = oci_credentials;
        self
    }
}

/// Injectable dependencies passed to every [`SourceFetcher`].
#[derive(Builder, With)]
pub struct FetchContext<'a> {
    /// Abstract sync HTTP client.
    pub transport: &'a dyn HttpTransport,
    /// Abstract content-addressed store.
    pub store: &'a dyn TreeStore,
    /// Shared policy and mirror options.
    pub options: &'a FetchOptions<'a>,
}

impl fmt::Debug for FetchContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchContext")
            .field("options", self.options)
            .finish_non_exhaustive()
    }
}

/// Unified result of fetching any supported [`PackageSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedPackage {
    /// Stored read-only tree in `pm-store`.
    pub stored: StoredTree,
    /// Ready-to-persist [`LockedPackage`] record for `pm.lock`.
    pub locked: LockedPackage,
}

/// Upstream version lookup result returned by [`SourceFetcher::latest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LatestVersion {
    /// Upstream resolved to a newer or current version/commit string.
    Resolved(String),
    /// Source is immutably pinned and does not track a moving channel.
    Pinned,
}

/// Abstract backend contract for fetching one [`PackageSource`] scheme.
pub trait SourceFetcher {
    /// Fetches, verifies, and stores `pkg`, returning its [`FetchedPackage`].
    ///
    /// # Errors
    ///
    /// Returns [`FetchError`] on network, trust, digest, pin, or store errors.
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError>;

    /// Checks the latest upstream version or commit for `pkg`.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError`] on network, verification, or ref-lookup failures.
    fn latest(
        &self,
        pkg: &ResolvedPackage,
        previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError>;
}

/// Default dispatcher routing each [`PackageSource`] to its enabled backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct FetchEngine;

impl SourceFetcher for FetchEngine {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        match &pkg.source {
            PackageSource::Packslip { project: _ } => {
                #[cfg(feature = "packslip")]
                {
                    PackslipFetcher.fetch(pkg, previous_lock, ctx)
                }
                #[cfg(not(feature = "packslip"))]
                {
                    let _ = (previous_lock, ctx);
                    Err(FetchError::BackendDisabled { scheme: "packslip" })
                }
            }
            PackageSource::Oci {
                reference: _,
                digest: _,
            } => {
                #[cfg(feature = "oci")]
                {
                    OciFetcher.fetch(pkg, previous_lock, ctx)
                }
                #[cfg(not(feature = "oci"))]
                {
                    let _ = (previous_lock, ctx);
                    Err(FetchError::BackendDisabled { scheme: "oci" })
                }
            }
            PackageSource::Git { url: _ } => {
                #[cfg(feature = "git")]
                {
                    GitFetcher.fetch(pkg, previous_lock, ctx)
                }
                #[cfg(not(feature = "git"))]
                {
                    let _ = (previous_lock, ctx);
                    Err(FetchError::BackendDisabled { scheme: "git" })
                }
            }
        }
    }

    fn latest(
        &self,
        pkg: &ResolvedPackage,
        previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        match &pkg.source {
            PackageSource::Packslip { project: _ } => {
                #[cfg(feature = "packslip")]
                {
                    PackslipFetcher.latest(pkg, previous_lock, ctx)
                }
                #[cfg(not(feature = "packslip"))]
                {
                    let _ = (previous_lock, ctx);
                    Err(FetchError::BackendDisabled { scheme: "packslip" })
                }
            }
            PackageSource::Oci {
                reference: _,
                digest: _,
            } => {
                #[cfg(feature = "oci")]
                {
                    OciFetcher.latest(pkg, previous_lock, ctx)
                }
                #[cfg(not(feature = "oci"))]
                {
                    let _ = (previous_lock, ctx);
                    Err(FetchError::BackendDisabled { scheme: "oci" })
                }
            }
            PackageSource::Git { url: _ } => {
                #[cfg(feature = "git")]
                {
                    GitFetcher.latest(pkg, previous_lock, ctx)
                }
                #[cfg(not(feature = "git"))]
                {
                    let _ = (previous_lock, ctx);
                    Err(FetchError::BackendDisabled { scheme: "git" })
                }
            }
        }
    }
}

/// Fetches and verifies `pkg` using [`FetchEngine`] and returns its
/// [`FetchedPackage`].
///
/// # Errors
///
/// Returns [`FetchError`] on verification, digest, pin, network, backend, or
/// store failures.
pub fn fetch_package(
    ctx: &FetchContext<'_>,
    pkg: &ResolvedPackage,
    previous_lock: Option<&LockedPackage>,
) -> Result<FetchedPackage, FetchError> {
    FetchEngine.fetch(pkg, previous_lock, ctx)
}
