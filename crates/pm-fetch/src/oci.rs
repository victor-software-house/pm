//! Verified OCI Distribution Spec v1.1 artifact fetcher.

use std::collections::BTreeMap;

use pm_core::is_valid_sha256_digest;
use pm_store::{ArchiveFormat, StorePaths, StoredTree, StripPrefix, ingest_archive_bytes};
use serde::Deserialize;

use crate::error::FetchError;
use crate::git::PinPolicy;
use crate::http::{
    HttpClient, HttpResponse, MAX_ARTIFACT_BYTES, MAX_METADATA_BYTES, sha256_hex, verify_sha256,
};
use crate::mirror::MirrorConfig;

const OCI_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciManifestOrIndex {
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    manifests: Vec<OciIndexEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciIndexEntry {
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media: String,
    digest: String,
    size: u64,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct BearerTokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// Fetches an OCI manifest and blob, checks both SHA-256 hashes, and stores
/// the blob in `store_paths`.
///
/// # Errors
///
/// Fails with [`FetchError::OciUnpinned`] if `pin_policy` is
/// [`PinPolicy::Locked`] without a digest pin.
/// Returns [`FetchError::DigestMismatch`] or [`FetchError::SizeMismatch`] if
/// a hash or byte size fails to match.
/// Also fails on bad OCI JSON or store errors.
pub fn fetch_oci(
    http: &HttpClient,
    store_paths: &StorePaths,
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
        http,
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
            http,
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
        http,
        store_paths,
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
    http: &HttpClient,
    store_paths: &StorePaths,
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
        http,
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
    let stored = ingest_archive_bytes(store_paths, &blob_bytes, format, req.strip_prefix)?;
    Ok((stored, expected_hex.to_owned()))
}

struct ParsedOciRef<'a> {
    registry: &'a str,
    repo: &'a str,
    tag: Option<&'a str>,
}

fn parse_oci_reference(reference: &str) -> Result<ParsedOciRef<'_>, FetchError> {
    let Some((registry, rest)) = reference.split_once('/') else {
        return Err(FetchError::OciProtocol {
            reference: reference.to_owned(),
            reason: "missing '<registry>/<repo>' separator".to_owned(),
        });
    };
    if registry.is_empty() || rest.is_empty() {
        return Err(FetchError::OciProtocol {
            reference: reference.to_owned(),
            reason: "registry and repository must not be empty".to_owned(),
        });
    }
    let (repo, tag) = match rest.rsplit_once(':') {
        Some((r, t)) if !r.is_empty() && !t.is_empty() && !t.contains('/') => (r, Some(t)),
        _ => (rest, None),
    };
    Ok(ParsedOciRef {
        registry,
        repo,
        tag,
    })
}

fn registry_base_url(registry: &str, transport: OciTransport) -> String {
    let scheme = match transport {
        OciTransport::HttpsOnly => "https",
        OciTransport::AllowHttpForLoopback if is_loopback_host(registry) => "http",
        OciTransport::AllowHttpForLoopback => "https",
    };
    format!("{scheme}://{registry}")
}

fn is_loopback_host(host_port: &str) -> bool {
    let host = host_port.strip_prefix('[').map_or_else(
        || host_port.split(':').next().unwrap_or_default(),
        |bracketed| bracketed.split(']').next().unwrap_or_default(),
    );
    host == "127.0.0.1" || host == "localhost" || host == "::1"
}

#[expect(
    clippy::too_many_arguments,
    reason = "manifest fetch needs transport, mirror, and shared bearer token cache"
)]
fn fetch_verified_manifest(
    http: &HttpClient,
    base_url: &str,
    repo: &str,
    manifest_ref: &str,
    expected_digest: Option<&str>,
    mirror: &MirrorConfig,
    transport: OciTransport,
    bearer_token: &mut Option<String>,
) -> Result<(Vec<u8>, String), FetchError> {
    let url = mirror.rewrite(&format!("{base_url}/v2/{repo}/manifests/{manifest_ref}"));
    let resp = get_with_oci_auth(
        http,
        &url,
        &[("Accept", OCI_MANIFEST_ACCEPT)],
        MAX_METADATA_BYTES,
        transport,
        bearer_token,
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(FetchError::HttpStatus {
            url,
            status: resp.status,
        });
    }

    let computed_hex = sha256_hex(&resp.body);
    let computed_digest = format!("sha256:{computed_hex}");
    if let Some(expected) = expected_digest
        && !computed_digest.eq_ignore_ascii_case(expected)
    {
        return Err(FetchError::DigestMismatch {
            algorithm: "sha256",
            subject: format!("{repo}@{manifest_ref}"),
            expected: expected.to_ascii_lowercase(),
            found: computed_digest,
        });
    }

    Ok((resp.body, computed_digest))
}

fn get_with_oci_auth(
    http: &HttpClient,
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: u64,
    transport: OciTransport,
    bearer_token: &mut Option<String>,
) -> Result<HttpResponse, FetchError> {
    let first = send_with_optional_bearer(http, url, headers, bearer_token.as_deref(), max_bytes)?;
    if first.status != 401 {
        return Ok(first);
    }

    let Some(challenge) = first.headers.get("www-authenticate") else {
        return Ok(first);
    };
    let Some(token_url) = parse_bearer_challenge_url(challenge, transport) else {
        return Ok(first);
    };

    let token_bytes = http.get_ok(&token_url, &[], MAX_METADATA_BYTES)?;
    let parsed: BearerTokenResponse =
        serde_json::from_slice(&token_bytes).map_err(|err| FetchError::OciProtocol {
            reference: url.to_owned(),
            reason: format!("bearer token response was not valid JSON: {err}"),
        })?;
    let Some(token) = parsed.token.or(parsed.access_token) else {
        return Err(FetchError::OciProtocol {
            reference: url.to_owned(),
            reason: "bearer token response omitted 'token' and 'access_token'".to_owned(),
        });
    };

    *bearer_token = Some(token);
    send_with_optional_bearer(http, url, headers, bearer_token.as_deref(), max_bytes)
}

fn send_with_optional_bearer(
    http: &HttpClient,
    url: &str,
    headers: &[(&str, &str)],
    token: Option<&str>,
    max_bytes: u64,
) -> Result<HttpResponse, FetchError> {
    token.map_or_else(
        || http.get(url, headers, max_bytes),
        |bearer| {
            let auth_header = format!("Bearer {bearer}");
            let mut combined = Vec::with_capacity(headers.len() + 1);
            combined.extend_from_slice(headers);
            combined.push(("Authorization", auth_header.as_str()));
            http.get(url, &combined, max_bytes)
        },
    )
}

fn parse_bearer_challenge_url(header: &str, transport: OciTransport) -> Option<String> {
    let rest = header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| header.trim().strip_prefix("bearer "))?;

    let mut params = BTreeMap::new();
    for segment in rest.split(',') {
        let trimmed = segment.trim();
        if let Some((key, raw_val)) = trimmed.split_once('=') {
            let unquoted = raw_val.trim().trim_matches('"');
            params.insert(key.trim().to_ascii_lowercase(), unquoted.to_owned());
        }
    }

    let realm = params.get("realm")?;
    let scheme_ok = realm.starts_with("https://")
        || realm.strip_prefix("http://").is_some_and(|host_and_path| {
            transport == OciTransport::AllowHttpForLoopback
                && host_and_path
                    .split('/')
                    .next()
                    .is_some_and(is_loopback_host)
        });
    if !scheme_ok {
        return None;
    }

    let mut query_parts = Vec::new();
    if let Some(service) = params.get("service") {
        query_parts.push(format!("service={service}"));
    }
    if let Some(scope) = params.get("scope") {
        query_parts.push(format!("scope={scope}"));
    }
    if query_parts.is_empty() {
        Some(realm.clone())
    } else {
        let sep = if realm.contains('?') { '&' } else { '?' };
        Some(format!("{realm}{sep}{}", query_parts.join("&")))
    }
}

fn select_index_entry(entries: &[OciIndexEntry]) -> Option<&OciIndexEntry> {
    entries
        .iter()
        .find(|entry| match &entry.platform {
            None => true,
            Some(plat) => {
                plat.os.as_deref().is_none_or(|os| os == "unknown")
                    && plat
                        .architecture
                        .as_deref()
                        .is_none_or(|arch| arch == "unknown")
            }
        })
        .or_else(|| (entries.len() == 1).then(|| &entries[0]))
}

fn detect_oci_layer_format(layer: &OciDescriptor, bytes: &[u8]) -> ArchiveFormat {
    let media = layer.media.to_ascii_lowercase();
    if media.contains("tar+gzip") || media.ends_with("+gzip") {
        return ArchiveFormat::TarGz;
    }
    if media.ends_with(".tar") || media.contains("application/x-tar") || media.ends_with("+tar") {
        return ArchiveFormat::Tar;
    }
    if media.contains("zip") {
        return ArchiveFormat::Zip;
    }
    let title = layer
        .annotations
        .get("org.opencontainers.image.title")
        .map_or("", String::as_str);
    ArchiveFormat::detect(title, bytes)
}
