//! OCI JSON types, ref parsing, Bearer auth, and layer format checks.

use std::collections::BTreeMap;
use std::path::Path;

use pm_store::ArchiveFormat;
use serde::Deserialize;

use super::OciTransport;
use crate::error::FetchError;
use crate::mirror::MirrorConfig;
use crate::transport::{HttpResponse, HttpTransport, MAX_METADATA_BYTES, sha256_hex};

pub(super) const OCI_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OciManifestOrIndex {
    #[serde(default)]
    pub(super) layers: Vec<OciDescriptor>,
    #[serde(default)]
    pub(super) manifests: Vec<OciIndexEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OciIndexEntry {
    pub(super) digest: String,
    #[serde(default)]
    pub(super) platform: Option<OciPlatform>,
}

#[derive(Debug, Deserialize)]
pub(super) struct OciPlatform {
    #[serde(default)]
    pub(super) os: Option<String>,
    #[serde(default)]
    pub(super) architecture: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    pub(super) media: String,
    pub(super) digest: String,
    pub(super) size: u64,
    #[serde(default)]
    pub(super) annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct BearerTokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

pub(super) struct ParsedOciRef<'a> {
    pub(super) registry: &'a str,
    pub(super) repo: &'a str,
    pub(super) tag: Option<&'a str>,
}

pub(super) fn parse_oci_reference(reference: &str) -> Result<ParsedOciRef<'_>, FetchError> {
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

pub(super) fn registry_base_url(registry: &str, transport: OciTransport) -> String {
    let scheme = match transport {
        OciTransport::AllowHttpForLoopback if is_loopback_host(registry) => "http",
        OciTransport::HttpsOnly | OciTransport::AllowHttpForLoopback => "https",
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
pub(super) fn fetch_verified_manifest(
    transport: &dyn HttpTransport,
    base_url: &str,
    repo: &str,
    manifest_ref: &str,
    expected_digest: Option<&str>,
    mirror: &MirrorConfig,
    oci_transport: OciTransport,
    bearer_token: &mut Option<String>,
) -> Result<(Vec<u8>, String), FetchError> {
    let url = mirror.rewrite(&format!("{base_url}/v2/{repo}/manifests/{manifest_ref}"));
    let resp = get_with_oci_auth(
        transport,
        &url,
        &[("Accept", OCI_MANIFEST_ACCEPT)],
        MAX_METADATA_BYTES,
        oci_transport,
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

pub(super) fn get_with_oci_auth(
    transport: &dyn HttpTransport,
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: u64,
    oci_transport: OciTransport,
    bearer_token: &mut Option<String>,
) -> Result<HttpResponse, FetchError> {
    let first =
        send_with_optional_bearer(transport, url, headers, bearer_token.as_deref(), max_bytes)?;
    if first.status != 401 {
        return Ok(first);
    }

    let Some(challenge) = first.headers.get("www-authenticate") else {
        return Ok(first);
    };
    let Some(token_url) = parse_bearer_challenge_url(challenge, oci_transport) else {
        return Ok(first);
    };

    let token_bytes = transport.get_ok(&token_url, &[], MAX_METADATA_BYTES)?;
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
    send_with_optional_bearer(transport, url, headers, bearer_token.as_deref(), max_bytes)
}

fn send_with_optional_bearer(
    transport: &dyn HttpTransport,
    url: &str,
    headers: &[(&str, &str)],
    token: Option<&str>,
    max_bytes: u64,
) -> Result<HttpResponse, FetchError> {
    token.map_or_else(
        || transport.get(url, headers, max_bytes),
        |bearer| {
            let auth_header = format!("Bearer {bearer}");
            let mut combined = Vec::with_capacity(headers.len() + 1);
            combined.extend_from_slice(headers);
            combined.push(("Authorization", auth_header.as_str()));
            transport.get(url, &combined, max_bytes)
        },
    )
}

fn parse_bearer_challenge_url(header: &str, oci_transport: OciTransport) -> Option<String> {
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
            oci_transport == OciTransport::AllowHttpForLoopback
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

pub(super) fn select_index_entry(entries: &[OciIndexEntry]) -> Option<&OciIndexEntry> {
    entries
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_none_or(|plat| {
                plat.os.as_deref().is_none_or(|os| os == "unknown")
                    && plat
                        .architecture
                        .as_deref()
                        .is_none_or(|arch| arch == "unknown")
            })
        })
        .or_else(|| (entries.len() == 1).then(|| &entries[0]))
}

pub(super) fn detect_oci_layer_format(layer: &OciDescriptor, bytes: &[u8]) -> ArchiveFormat {
    let media = layer.media.to_ascii_lowercase();
    if media.contains("tar+gzip") || media.ends_with("+gzip") {
        return ArchiveFormat::TarGz;
    }
    if Path::new(&media)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
        || media.contains("application/x-tar")
        || media.ends_with("+tar")
    {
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
