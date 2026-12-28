//! OCI manifest parsing via `oci-spec`.
//!
//! Handles ref parsing, Bearer and Basic auth via `docker_credential`, and
//! layer format checks.

use std::{collections::BTreeMap, path::Path};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use docker_credential::DockerCredential;
use oci_spec::image::{Descriptor, ImageIndex, ImageManifest};
use pm_store::ArchiveFormat;
use serde::Deserialize;
use serde_json::Value;

use super::{OciCredentials, OciTransport, RegistryCredential};
use crate::{
    error::FetchError,
    mirror::MirrorConfig,
    transport::{HttpResponse, HttpTransport, MAX_METADATA_BYTES, sha256_hex},
};

pub(super) const OCI_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

pub(super) enum ParsedManifest {
    Manifest(Box<ImageManifest>),
    Index(Box<ImageIndex>),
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

pub(super) fn parse_oci_manifest_or_index(
    bytes: &[u8],
    reference: &str,
) -> Result<ParsedManifest, FetchError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|err| FetchError::OciProtocol {
        reference: reference.to_owned(),
        reason: format!("manifest JSON parse failed: {err}"),
    })?;
    if value.get("manifests").is_some_and(Value::is_array) {
        let index: ImageIndex =
            serde_json::from_value(value).map_err(|err| FetchError::OciProtocol {
                reference: reference.to_owned(),
                reason: format!("OCI index parse failed: {err}"),
            })?;
        return Ok(ParsedManifest::Index(Box::new(index)));
    }
    let manifest: ImageManifest =
        serde_json::from_value(value).map_err(|err| FetchError::OciProtocol {
            reference: reference.to_owned(),
            reason: format!("OCI manifest parse failed: {err}"),
        })?;
    Ok(ParsedManifest::Manifest(Box::new(manifest)))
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

fn is_safe_url(url: &str, oci_transport: OciTransport) -> bool {
    url.starts_with("https://")
        || url.strip_prefix("http://").is_some_and(|host_and_path| {
            oci_transport == OciTransport::AllowHttpForLoopback
                && host_and_path
                    .split('/')
                    .next()
                    .is_some_and(is_loopback_host)
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "manifest fetch needs transport, registry, mirror, credentials, and shared bearer token cache"
)]
pub(super) fn fetch_verified_manifest(
    transport: &dyn HttpTransport,
    base_url: &str,
    registry: &str,
    repo: &str,
    manifest_ref: &str,
    expected_digest: Option<&str>,
    mirror: &MirrorConfig,
    oci_transport: OciTransport,
    credentials: OciCredentials<'_>,
    bearer_token: &mut Option<String>,
) -> Result<(Vec<u8>, String), FetchError> {
    let url = mirror.rewrite(&format!("{base_url}/v2/{repo}/manifests/{manifest_ref}"));
    let resp = get_with_oci_auth(
        transport,
        &url,
        registry,
        &[("Accept", OCI_MANIFEST_ACCEPT)],
        MAX_METADATA_BYTES,
        mirror,
        oci_transport,
        credentials,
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

#[expect(
    clippy::too_many_arguments,
    reason = "OCI auth retry needs transport, registry, mirror, credentials, and shared bearer token cache"
)]
pub(super) fn get_with_oci_auth(
    transport: &dyn HttpTransport,
    url: &str,
    registry: &str,
    headers: &[(&str, &str)],
    max_bytes: u64,
    mirror: &MirrorConfig,
    oci_transport: OciTransport,
    credentials: OciCredentials<'_>,
    bearer_token: &mut Option<String>,
) -> Result<HttpResponse, FetchError> {
    let first =
        send_with_optional_auth(transport, url, headers, bearer_token.as_deref(), max_bytes)?;
    let Some(challenge) = (first.status == 401)
        .then(|| first.headers.get("www-authenticate"))
        .flatten()
    else {
        return Ok(first);
    };
    if is_basic_challenge(challenge) {
        return retry_basic_auth(
            transport,
            url,
            registry,
            headers,
            max_bytes,
            oci_transport,
            credentials,
            first,
        );
    }

    match parse_bearer_challenge_url(challenge, oci_transport) {
        Some(raw_token_url) => {
            let token = fetch_bearer_token(
                transport,
                url,
                registry,
                &raw_token_url,
                mirror,
                oci_transport,
                credentials,
            )?;
            *bearer_token = Some(token);
            send_with_optional_auth(transport, url, headers, bearer_token.as_deref(), max_bytes)
        }
        None => Ok(first),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "basic-auth retry needs the original request arguments and fallback response"
)]
fn retry_basic_auth(
    transport: &dyn HttpTransport,
    url: &str,
    registry: &str,
    headers: &[(&str, &str)],
    max_bytes: u64,
    oci_transport: OciTransport,
    credentials: OciCredentials<'_>,
    fallback: HttpResponse,
) -> Result<HttpResponse, FetchError> {
    if is_safe_url(url, oci_transport)
        && let Some(target_host) = url_authority(url)
        && let Some(reg_cred) = lookup_scoped_credential(registry, &target_host, credentials)
    {
        let basic = encode_basic_header(&reg_cred);
        return send_with_auth_header(transport, url, headers, &basic, max_bytes);
    }
    Ok(fallback)
}

fn fetch_bearer_token(
    transport: &dyn HttpTransport,
    url: &str,
    registry: &str,
    raw_token_url: &str,
    mirror: &MirrorConfig,
    oci_transport: OciTransport,
    credentials: OciCredentials<'_>,
) -> Result<String, FetchError> {
    let token_url = mirror.rewrite(raw_token_url);
    let token_cred = if is_safe_url(&token_url, oci_transport)
        && let Some(token_host) = url_authority(&token_url)
    {
        let registry_same = url_authority(url).is_some_and(|h| h.eq_ignore_ascii_case(registry));
        let token_same = url_authority(raw_token_url).as_deref() == Some(token_host.as_str());
        if registry_same && token_same {
            lookup_scoped_credential(registry, registry, credentials)
        } else if matches!(credentials, OciCredentials::DockerConfig) {
            lookup_docker_credential(&token_host)
        } else {
            None
        }
    } else {
        None
    };

    let token_bytes = if let Some(ref reg_cred) = token_cred {
        let basic = encode_basic_header(reg_cred);
        transport.get_ok(
            &token_url,
            &[("Authorization", basic.as_str())],
            MAX_METADATA_BYTES,
        )?
    } else {
        transport.get_ok(&token_url, &[], MAX_METADATA_BYTES)?
    };
    let parsed: BearerTokenResponse =
        serde_json::from_slice(&token_bytes).map_err(|err| FetchError::OciProtocol {
            reference: url.to_owned(),
            reason: format!("bearer token response was not valid JSON: {err}"),
        })?;
    parsed
        .token
        .or(parsed.access_token)
        .ok_or_else(|| FetchError::OciProtocol {
            reference: url.to_owned(),
            reason: "bearer token response omitted 'token' and 'access_token'".to_owned(),
        })
}

fn url_authority(raw: &str) -> Option<String> {
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, tail)| tail);
    (!host_port.is_empty()).then(|| host_port.to_ascii_lowercase())
}

fn lookup_scoped_credential(
    registry: &str,
    target_host: &str,
    source: OciCredentials<'_>,
) -> Option<RegistryCredential> {
    match source {
        OciCredentials::None => None,
        OciCredentials::Explicit(cred) => target_host
            .eq_ignore_ascii_case(registry)
            .then(|| cred.clone()),
        OciCredentials::DockerConfig => lookup_docker_credential(target_host),
    }
}

fn lookup_docker_credential(host: &str) -> Option<RegistryCredential> {
    match docker_credential::get_credential(host) {
        Ok(DockerCredential::UsernamePassword(username, password)) => {
            Some(RegistryCredential::UsernamePassword { username, password })
        }
        Ok(DockerCredential::IdentityToken(token)) => {
            Some(RegistryCredential::IdentityToken(token))
        }
        Err(_) => None,
    }
}

fn encode_basic_header(cred: &RegistryCredential) -> String {
    let raw = match cred {
        RegistryCredential::UsernamePassword { username, password } => {
            format!("{username}:{password}")
        }
        RegistryCredential::IdentityToken(token) => format!(":{token}"),
    };
    format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
}

fn is_basic_challenge(header: &str) -> bool {
    let trimmed = header.trim();
    trimmed.starts_with("Basic ") || trimmed.starts_with("basic ")
}

fn send_with_optional_auth(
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
            send_with_auth_header(transport, url, headers, &auth_header, max_bytes)
        },
    )
}

fn send_with_auth_header(
    transport: &dyn HttpTransport,
    url: &str,
    headers: &[(&str, &str)],
    auth_header: &str,
    max_bytes: u64,
) -> Result<HttpResponse, FetchError> {
    let mut combined = Vec::with_capacity(headers.len() + 1);
    combined.extend_from_slice(headers);
    combined.push(("Authorization", auth_header));
    transport.get(url, &combined, max_bytes)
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
    if !is_safe_url(realm, oci_transport) {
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

pub(super) fn select_index_entry(entries: &[Descriptor]) -> Option<&Descriptor> {
    entries
        .iter()
        .find(|entry| {
            entry.platform().as_ref().is_none_or(|plat| {
                plat.os().to_string() == "unknown" && plat.architecture().to_string() == "unknown"
            })
        })
        .or(match entries {
            [sole] => Some(sole),
            _ => None,
        })
}

pub(super) fn detect_oci_layer_format(layer: &Descriptor, bytes: &[u8]) -> ArchiveFormat {
    let media = layer.media_type().to_string().to_ascii_lowercase();
    let is_gzip = media.contains("tar+gzip") || media.ends_with("+gzip");
    let is_zstd = media.contains("tar+zstd") || media.ends_with("+zstd");
    let is_xz = media.contains("tar+xz") || media.ends_with("+xz");
    let is_tar = Path::new(&media)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
        || media.contains("application/x-tar")
        || media.ends_with("+tar");
    match (is_gzip, is_zstd, is_xz, is_tar, media.contains("zip")) {
        (true, _, _, _, _) => ArchiveFormat::TarGz,
        (false, true, _, _, _) => ArchiveFormat::TarZst,
        (false, false, true, _, _) => ArchiveFormat::TarXz,
        (false, false, false, true, _) => ArchiveFormat::Tar,
        (false, false, false, false, true) => ArchiveFormat::Zip,
        (false, false, false, false, false) => {
            let title = layer
                .annotations()
                .as_ref()
                .and_then(|map| map.get("org.opencontainers.image.title"))
                .map_or("", String::as_str);
            ArchiveFormat::detect(title, bytes)
        }
    }
}

#[cfg(test)]
mod tests;
