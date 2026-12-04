//! Verified OCI Distribution Spec v1.1 artifact fetcher.
//!
//! Protocol logic depends only on [`HttpTransport`] and [`TreeStore`], with
//! zero dependency on a concrete HTTP client or filesystem layout.

mod protocol;

use pm_core::{LockedPackage, PackageSource, ResolvedPackage, is_valid_sha256_digest};
use pm_store::{StoredTree, StripPrefix, TreeStore};

use self::protocol::{
    OciDescriptor, OciManifestOrIndex, detect_oci_layer_format, fetch_verified_manifest,
    get_with_oci_auth, parse_oci_reference, registry_base_url, select_index_entry,
};
use crate::error::FetchError;
use crate::fetcher::{FetchContext, FetchedPackage, PinPolicy, SourceFetcher};
use crate::mirror::MirrorConfig;
use crate::transport::{HttpTransport, MAX_ARTIFACT_BYTES, verify_sha256};

/// Concrete [`SourceFetcher`] for `oci:` sources.
#[derive(Debug, Default, Clone, Copy)]
pub struct OciFetcher;

impl SourceFetcher for OciFetcher {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        _previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        let PackageSource::Oci { reference, digest } = &pkg.source else {
            return Err(FetchError::OciProtocol {
                reference: pkg.raw_source.clone(),
                reason: "expected an oci: package source".to_owned(),
            });
        };
        let strip = if pkg.should_strip_prefix() { StripPrefix::Auto } else { StripPrefix::Keep };
        let req = OciRequest {
            reference,
            digest: digest.as_deref(),
            strip_prefix: strip,
            pin_policy: ctx.options.pin_policy,
            transport: ctx.options.oci_transport,
            mirror: ctx.options.mirror,
        };
        let fetched = fetch_oci(ctx.transport, ctx.store, &req)?;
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
}

/// Transport scheme policy for OCI registry connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OciTransport {
    /// Require HTTPS for every registry (production default).
    #[default]
    HttpsOnly,
    /// Permit plaintext HTTP only for loopback hosts (`127.0.0.1`,
    /// `localhost`, `[::1]`) in local tests.
    AllowHttpForLoopback,
}

/// Request parameters for fetching an OCI artifact into `pm-store`.
#[derive(Debug, Clone, Copy)]
pub struct OciRequest<'a> {
    /// Registry and repository path (`<registry>/<repo>[:<tag>]`).
    pub reference: &'a str,
    /// Optional pinned manifest digest (`sha256:<64-hex>`).
    pub digest: Option<&'a str>,
    /// Whether extraction strips one shared top folder.
    pub strip_prefix: StripPrefix,
    /// Controls whether unpinned tags are permitted.
    pub pin_policy: PinPolicy,
    /// Transport scheme policy.
    pub transport: OciTransport,
    /// Mirror rewrite rules applied to registry URLs.
    pub mirror: &'a MirrorConfig,
}

/// Result of fetching and verifying an OCI artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedOci {
    /// Stored read-only tree in `pm-store`.
    pub stored: StoredTree,
    /// Verified manifest digest (`sha256:<64-hex>`).
    pub manifest_digest: String,
    /// Verified payload layer SHA-256 (64 lowercase hex chars).
    pub layer_sha256: String,
}

/// Fetches an OCI manifest and blob, checks both SHA-256 hashes, and stores
/// the blob in `store`.
///
/// # Errors
///
/// Fails with [`FetchError::OciUnpinned`] if `pin_policy` is
/// [`PinPolicy::Locked`] without a digest pin.
/// Returns [`FetchError::DigestMismatch`] or [`FetchError::SizeMismatch`] if
/// a hash or byte size fails to match.
/// Also fails on bad OCI JSON or store errors.
pub fn fetch_oci(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &OciRequest<'_>,
) -> Result<FetchedOci, FetchError> {
    let parsed = parse_oci_reference(req.reference)?;
    let manifest_ref = match (req.digest, req.pin_policy) {
        (Some(pin), _) => {
            if !is_valid_sha256_digest(pin) {
                return Err(FetchError::OciProtocol {
                    reference: req.reference.to_owned(),
                    reason: format!("invalid sha256 digest '{pin}'"),
                });
            }
            pin
        }
        (None, PinPolicy::Locked) => {
            return Err(FetchError::OciUnpinned {
                reference: req.reference.to_owned(),
            });
        }
        (None, PinPolicy::AllowResolve) => parsed.tag.unwrap_or("latest"),
    };

    let base_url = registry_base_url(parsed.registry, req.transport);
    let mut bearer_token: Option<String> = None;

    let (manifest_bytes, manifest_digest) = fetch_verified_manifest(
        transport,
        &base_url,
        parsed.repo,
        manifest_ref,
        req.digest,
        req.mirror,
        req.transport,
        &mut bearer_token,
    )?;

    let mut parsed_manifest: OciManifestOrIndex =
        serde_json::from_slice(&manifest_bytes).map_err(|err| FetchError::OciProtocol {
            reference: req.reference.to_owned(),
            reason: format!("manifest JSON parse failed: {err}"),
        })?;

    if parsed_manifest.layers.is_empty() && !parsed_manifest.manifests.is_empty() {
        let entry = select_index_entry(&parsed_manifest.manifests).ok_or_else(|| {
            FetchError::OciProtocol {
                reference: req.reference.to_owned(),
                reason: "OCI index contains no usable manifest entry".to_owned(),
            }
        })?;
        if !is_valid_sha256_digest(&entry.digest) {
            return Err(FetchError::OciProtocol {
                reference: req.reference.to_owned(),
                reason: format!("OCI index entry digest '{}' is invalid", entry.digest),
            });
        }
        let (child_bytes, _) = fetch_verified_manifest(
            transport,
            &base_url,
            parsed.repo,
            &entry.digest,
            Some(&entry.digest),
            req.mirror,
            req.transport,
            &mut bearer_token,
        )?;
        parsed_manifest =
            serde_json::from_slice(&child_bytes).map_err(|err| FetchError::OciProtocol {
                reference: req.reference.to_owned(),
                reason: format!("child OCI manifest JSON parse failed: {err}"),
            })?;
    }

    let [layer] = parsed_manifest.layers.as_slice() else {
        return Err(FetchError::OciProtocol {
            reference: req.reference.to_owned(),
            reason: format!(
                "expected 1 artifact payload layer, found {}",
                parsed_manifest.layers.len()
            ),
        });
    };

    let (stored, layer_sha256) = fetch_and_ingest_oci_layer(
        transport,
        store,
        req,
        &base_url,
        parsed.repo,
        layer,
        &mut bearer_token,
    )?;

    Ok(FetchedOci {
        stored,
        manifest_digest,
        layer_sha256,
    })
}

fn fetch_and_ingest_oci_layer(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &OciRequest<'_>,
    base_url: &str,
    repo: &str,
    layer: &OciDescriptor,
    bearer_token: &mut Option<String>,
) -> Result<(StoredTree, String), FetchError> {
    let expected_hex = layer
        .digest
        .strip_prefix("sha256:")
        .filter(|_| is_valid_sha256_digest(&layer.digest))
        .ok_or_else(|| FetchError::OciProtocol {
            reference: req.reference.to_owned(),
            reason: format!("unsupported layer digest '{}'", layer.digest),
        })?;

    let blob_url = req
        .mirror
        .rewrite(&format!("{base_url}/v2/{repo}/blobs/{}", layer.digest));
    let blob_resp = get_with_oci_auth(
        transport,
        &blob_url,
        &[],
        MAX_ARTIFACT_BYTES,
        req.transport,
        bearer_token,
    )?;
    if !(200..300).contains(&blob_resp.status) {
        return Err(FetchError::HttpStatus {
            url: blob_url,
            status: blob_resp.status,
        });
    }

    let blob_bytes = blob_resp.body;
    verify_sha256(&layer.digest, &blob_bytes, expected_hex)?;
    let actual_size = u64::try_from(blob_bytes.len()).unwrap_or(u64::MAX);
    if actual_size != layer.size {
        return Err(FetchError::SizeMismatch {
            subject: layer.digest.clone(),
            expected: layer.size,
            found: actual_size,
        });
    }

    let format = detect_oci_layer_format(layer, &blob_bytes);
    let stored = store.ingest_archive_bytes(&blob_bytes, format, req.strip_prefix)?;
    Ok((stored, expected_hex.to_owned()))
}
