//! Verified `packslip` v1 fetcher backed by the `packslip` crate.

mod ingest;
mod verify;

use jiff::Timestamp;
use packslip::model::{Statement, list_url, repository, repository_subpath};
use packslip::sigstore;
use pm_core::{LockedSigner, Projection};
use pm_store::{StorePaths, StoredTree};

pub use self::verify::verify_and_resolve_release_list;
use crate::error::FetchError;
use crate::http::{HttpClient, MAX_METADATA_BYTES, verify_sha256, verify_sha512};
use crate::mirror::MirrorConfig;

/// Controls whether Sigstore log entries (Rekor) are required.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogPolicy {
    /// Rejects any bundle with no Rekor log entry.
    #[default]
    RequireLog,
    /// Allows unlogged key-signed bundles in offline tests.
    AllowUnloggedForTests,
}

/// Verification and transport options for `packslip:` fetches.
#[derive(Debug, Clone, Copy)]
pub struct PackslipOptions<'a> {
    /// Mirror rewrite rules applied to bundle and artifact download URLs.
    pub mirror: &'a MirrorConfig,
    /// Transparency log requirement policy.
    pub log_policy: LogPolicy,
    /// Optional custom Sigstore trusted root JSON (defaults to embedded
    /// production root).
    pub trusted_root_json: Option<&'a str>,
}

/// Request parameters for fetching and verifying a `packslip:` package.
#[derive(Debug, Clone, Copy)]
pub struct PackslipRequest<'a> {
    /// Canonical project name (`github.com/owner/repo`, `mise.jdx.dev`, etc.).
    pub project: &'a str,
    /// Expected SemVer release version (without leading `v`).
    pub version: &'a str,
    /// Package mount name inside `projection`.
    pub mount: &'a str,
    /// Target projection metadata (used for `resource_prefix`).
    pub projection: &'a Projection,
    /// Explicit resource identity override from `pm.toml` (for example
    /// `skill/kiban`).
    pub resource: Option<&'a str>,
    /// Explicit subpath inside the selected artifact or resource from
    /// `pm.toml`.
    pub subpath: Option<&'a str>,
    /// Strip top-level folder flag from `pm.toml`.
    pub strip_prefix: Option<bool>,
    /// Optional keyless signer fingerprint pre-pin (`ps1_...`).
    pub fingerprint: Option<&'a str>,
    /// Optional minisign public key pre-pin for `sigstore-key` bundles.
    pub pubkey: Option<&'a str>,
    /// Locked signer pin from `pm.lock` for no-downgrade checks.
    pub previous_signer: Option<&'a LockedSigner>,
}

/// Verified `packslip:` artifact or resource ingested into `pm-store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedPackslip {
    /// Stored read-only tree in `pm-store`.
    pub stored: StoredTree,
    /// Verified signer identity to record in `pm.lock`.
    pub signer: LockedSigner,
    /// Verified archive or asset SHA-256 (64 lowercase hex chars), if not a
    /// `repo` resource.
    pub archive_sha256: Option<String>,
    /// Verified 40-hex source commit SHA for `repo`-backed resources.
    pub source_commit: Option<String>,
    /// Subpath inside `stored.path` derived from an `archive` or `repo`
    /// resource, if any.
    pub resource_subpath: Option<String>,
    /// Resolved resource identity, when a `[[resource]]` entry was selected.
    pub resolved_resource: Option<String>,
}

/// Resolved release entry from a verified domain release list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedReleaseBundle {
    /// Download URL of the release's `packslip.sigstore.json`.
    pub packslip_url: String,
    /// Expected SHA-256 digest of the release bundle, when listed in `subject`.
    pub expected_sha256: Option<String>,
    /// Expected SHA-512 digest of the release bundle, when listed in `subject`.
    pub expected_sha512: Option<String>,
}

/// Fetches, checks, and stores a `packslip:` release.
///
/// # Errors
///
/// Fails when bundle lookup fails, signer checks fail, or a hash mismatches.
/// Also fails on missing resources, `exec` resources, or store errors.
pub fn fetch_packslip(
    http: &HttpClient,
    store_paths: &StorePaths,
    req: &PackslipRequest<'_>,
    opts: &PackslipOptions<'_>,
) -> Result<FetchedPackslip, FetchError> {
    let bundle_json = discover_and_download_bundle(http, req, opts)?;
    fetch_packslip_from_bundle(http, store_paths, req, &bundle_json, opts)
}

/// Checks a `packslip.sigstore.json` bundle, downloads its file, and stores it
/// in `store_paths`.
///
/// # Errors
///
/// Fails on bad signatures, signer downgrades, missing resources, or `exec`
/// entries.
/// Also fails on hash, size, HTTP, or store errors.
pub fn fetch_packslip_from_bundle(
    http: &HttpClient,
    store_paths: &StorePaths,
    req: &PackslipRequest<'_>,
    bundle_json: &str,
    opts: &PackslipOptions<'_>,
) -> Result<FetchedPackslip, FetchError> {
    let outcome = verify::verify_release_bundle(req, bundle_json, opts)?;
    if outcome.verified.version != req.version {
        return Err(FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!(
                "bundle version '{}' does not match requested version '{}'",
                outcome.verified.version, req.version
            ),
        });
    }

    if let Some(prev) = req.previous_signer {
        verify::check_signer_continuity(
            req.project,
            prev,
            &outcome.signer,
            outcome.forge_check.as_ref(),
        )?;
    }

    let payload =
        sigstore::peek_statement(bundle_json).map_err(|err| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: err.to_string(),
        })?;
    let statement: Statement =
        serde_json::from_slice(&payload).map_err(|err| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!("statement JSON decode failed: {err}"),
        })?;

    ingest::ingest_verified_statement(
        http,
        store_paths,
        req,
        &statement,
        outcome.signer,
        opts.mirror,
    )
}

pub(super) fn is_forge_project(project: &str) -> bool {
    repository(project).is_some() || project.starts_with("gitlab.com/")
}

fn discover_and_download_bundle(
    http: &HttpClient,
    req: &PackslipRequest<'_>,
    opts: &PackslipOptions<'_>,
) -> Result<String, FetchError> {
    if is_forge_project(req.project) {
        let candidates = forge_bundle_candidates(req.project, req.version);
        let mut last_status = None;
        for raw_url in candidates {
            let url = opts.mirror.rewrite(&raw_url);
            let resp = http.get(&url, &[], MAX_METADATA_BYTES)?;
            if (200..300).contains(&resp.status) {
                return String::from_utf8(resp.body).map_err(|err| FetchError::PackslipVerify {
                    project: req.project.to_owned(),
                    reason: format!("bundle is not valid UTF-8: {err}"),
                });
            }
            if resp.status != 404 {
                return Err(FetchError::HttpStatus {
                    url,
                    status: resp.status,
                });
            }
            last_status = Some((url, resp.status));
        }
        let (url, status) = last_status.unwrap_or_else(|| (req.project.to_owned(), 404));
        return Err(FetchError::HttpStatus { url, status });
    }

    let host = req.project.split('/').next().unwrap_or(req.project);
    let raw_list_url = list_url(host, req.project);
    let rewritten_list_url = opts.mirror.rewrite(&raw_list_url);
    let list_bytes = http.get_ok(&rewritten_list_url, &[], MAX_METADATA_BYTES)?;
    let list_json = String::from_utf8(list_bytes).map_err(|err| FetchError::ReleaseList {
        project: req.project.to_owned(),
        reason: format!("release list is not valid UTF-8: {err}"),
    })?;

    let resolved = verify_and_resolve_release_list(req, &list_json, Timestamp::now(), opts)?;
    let bundle_url = opts.mirror.rewrite(&resolved.packslip_url);
    let bundle_bytes = http.get_ok(&bundle_url, &[], MAX_METADATA_BYTES)?;
    if let Some(expected_sha256) = &resolved.expected_sha256 {
        verify_sha256(&resolved.packslip_url, &bundle_bytes, expected_sha256)?;
    }
    if let Some(expected_sha512) = &resolved.expected_sha512 {
        verify_sha512(&resolved.packslip_url, &bundle_bytes, expected_sha512)?;
    }

    String::from_utf8(bundle_bytes).map_err(|err| FetchError::PackslipVerify {
        project: req.project.to_owned(),
        reason: format!("bundle is not valid UTF-8: {err}"),
    })
}

fn forge_bundle_candidates(project: &str, version: &str) -> Vec<String> {
    if let Some((_, owner, repo)) = repository(project) {
        let mut tags = Vec::new();
        if let Some(subpath) = repository_subpath(project) {
            tags.push(format!("{subpath}-v{version}"));
            tags.push(format!("{subpath}-{version}"));
        }
        tags.push(format!("v{version}"));
        tags.push(version.to_owned());
        return tags
            .into_iter()
            .map(|tag| {
                format!("https://github.com/{owner}/{repo}/releases/download/{tag}/packslip.sigstore.json")
            })
            .collect();
    }

    if let Some(path) = project.strip_prefix("gitlab.com/") {
        return vec![
            format!(
                "https://gitlab.com/{path}/-/releases/v{version}/downloads/packslip.sigstore.json"
            ),
            format!(
                "https://gitlab.com/{path}/-/releases/{version}/downloads/packslip.sigstore.json"
            ),
        ];
    }

    Vec::new()
}
