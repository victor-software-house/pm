//! Verified fetchers for `pm`.
//!
//! Supports three package source schemes:
//!
//! - `packslip:`: signed release manifests checked with `packslip`
//!   (`default-features = false`).
//! - `oci:`: OCI manifests and single-layer blobs checked by SHA-256.
//! - `git:`: full 40-hex commit checkout with branch rejection under
//!   `--locked`.

mod error;
mod git;
mod http;
mod mirror;
mod oci;
mod packslip;

use pm_core::{LockedPackage, PackageSource, ResolvedPackage};
use pm_store::{StorePaths, StoredTree, StripPrefix};

pub use crate::error::FetchError;
pub use crate::git::{FetchedGit, PinPolicy, fetch_git};
pub use crate::http::{
    HttpClient, HttpResponse, MAX_ARTIFACT_BYTES, MAX_METADATA_BYTES, sha256_hex, sha512_hex,
    verify_sha256, verify_sha512,
};
pub use crate::mirror::MirrorConfig;
pub use crate::oci::{FetchedOci, OciRequest, OciTransport, fetch_oci};
pub use crate::packslip::{
    FetchedPackslip, LogPolicy, PackslipOptions, PackslipRequest, ResolvedReleaseBundle,
    fetch_packslip, fetch_packslip_from_bundle, verify_and_resolve_release_list,
};

/// Shared runtime options for high-level package fetches.
#[derive(Debug, Clone, Copy)]
pub struct FetchOptions<'a> {
    /// Mirror rewrite rules.
    pub mirror: &'a MirrorConfig,
    /// Pin enforcement policy (`Locked` vs `AllowResolve`).
    pub pin_policy: PinPolicy,
    /// Sigstore Rekor log policy.
    pub log_policy: LogPolicy,
    /// OCI registry transport policy.
    pub oci_transport: OciTransport,
    /// Optional custom Sigstore trusted root JSON.
    pub trusted_root_json: Option<&'a str>,
}

/// Unified result of fetching any supported [`PackageSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedPackage {
    /// Stored read-only tree in `pm-store`.
    pub stored: StoredTree,
    /// Ready-to-persist [`LockedPackage`] record for `pm.lock`.
    pub locked: LockedPackage,
}

/// Fetches and verifies `pkg` into `store_paths`, returning its [`StoredTree`]
/// and updated [`LockedPackage`] metadata.
///
/// # Errors
///
/// Returns [`FetchError`] on verification, digest, pin, network, or store
/// extraction failures.
pub fn fetch_package(
    http: &HttpClient,
    store_paths: &StorePaths,
    pkg: &ResolvedPackage,
    previous_lock: Option<&LockedPackage>,
    opts: &FetchOptions<'_>,
) -> Result<FetchedPackage, FetchError> {
    let strip = if pkg.should_strip_prefix() { StripPrefix::Auto } else { StripPrefix::Keep };

    match &pkg.source {
        PackageSource::Packslip { project } => {
            let version = pkg
                .version
                .as_deref()
                .ok_or_else(|| FetchError::PackslipVerify {
                    project: project.clone(),
                    reason: "packslip package is missing 'version'".to_owned(),
                })?;
            let req = PackslipRequest {
                project,
                version,
                mount: &pkg.mount,
                projection: &pkg.projection,
                resource: pkg.resource.as_deref(),
                subpath: pkg.subpath.as_deref(),
                strip_prefix: pkg.strip_prefix,
                fingerprint: pkg.fingerprint.as_deref(),
                pubkey: pkg.pubkey.as_deref(),
                previous_signer: previous_lock.and_then(|item| item.signer.as_ref()),
            };
            let ps_opts = PackslipOptions {
                mirror: opts.mirror,
                log_policy: opts.log_policy,
                trusted_root_json: opts.trusted_root_json,
            };
            let fetched = fetch_packslip(http, store_paths, &req, &ps_opts)?;
            let locked = LockedPackage {
                source: pkg.raw_source.clone(),
                version: version.to_owned(),
                projection: pkg.projection.name.clone(),
                mount: pkg.mount.clone(),
                resource: pkg.resource.clone(),
                subpath: pkg.subpath.clone(),
                resource_subpath: fetched.resource_subpath,
                strip_prefix: pkg.strip_prefix,
                signer: Some(fetched.signer),
                archive_sha256: fetched.archive_sha256,
                source_commit: fetched.source_commit,
                manifest_digest: None,
                tree_blake3: fetched.stored.tree_blake3.clone(),
                dependencies: pkg.dependencies.clone(),
            };
            Ok(FetchedPackage {
                stored: fetched.stored,
                locked,
            })
        }
        PackageSource::Oci { reference, digest } => {
            let req = OciRequest {
                reference,
                digest: digest.as_deref(),
                strip_prefix: strip,
                pin_policy: opts.pin_policy,
                transport: opts.oci_transport,
                mirror: opts.mirror,
            };
            let fetched = fetch_oci(http, store_paths, &req)?;
            let canonical_source = PackageSource::Oci {
                reference: reference.clone(),
                digest: Some(fetched.manifest_digest.clone()),
            }
            .as_canonical_string();
            let locked = LockedPackage {
                source: canonical_source,
                version: fetched.manifest_digest.clone(),
                projection: pkg.projection.name.clone(),
                mount: pkg.mount.clone(),
                resource: pkg.resource.clone(),
                subpath: pkg.subpath.clone(),
                resource_subpath: None,
                strip_prefix: pkg.strip_prefix,
                signer: None,
                archive_sha256: Some(fetched.layer_sha256),
                source_commit: None,
                manifest_digest: Some(fetched.manifest_digest),
                tree_blake3: fetched.stored.tree_blake3.clone(),
                dependencies: pkg.dependencies.clone(),
            };
            Ok(FetchedPackage {
                stored: fetched.stored,
                locked,
            })
        }
        PackageSource::Git { url } => {
            let rev = pkg.rev.as_deref().ok_or_else(|| FetchError::GitUnpinned {
                url: url.clone(),
                rev: String::new(),
            })?;
            let fetched = fetch_git(store_paths, url, rev, opts.pin_policy, opts.mirror)?;
            let locked = LockedPackage {
                source: pkg.raw_source.clone(),
                version: fetched.commit_sha,
                projection: pkg.projection.name.clone(),
                mount: pkg.mount.clone(),
                resource: pkg.resource.clone(),
                subpath: pkg.subpath.clone(),
                resource_subpath: None,
                strip_prefix: pkg.strip_prefix,
                signer: None,
                archive_sha256: None,
                source_commit: None,
                manifest_digest: None,
                tree_blake3: fetched.stored.tree_blake3.clone(),
                dependencies: pkg.dependencies.clone(),
            };
            Ok(FetchedPackage {
                stored: fetched.stored,
                locked,
            })
        }
    }
}
