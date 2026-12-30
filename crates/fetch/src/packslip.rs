//! Verified `packslip` v1 fetcher backed by the `packslip` crate.
//!
//! Protocol logic depends only on [`HttpTransport`] and [`TreeStore`], never
//! on concrete HTTP clients or filesystem paths.

mod ingest;
mod trust;
mod verify;

use std::{cmp::Ordering, fmt::Write as _};

use bok::{Builder, EnumStr, With};
use jiff::Timestamp;
use packslip::{
    model::{Statement, list_url, repository, repository_subpath},
    sigstore,
};
use pm_core::{
    LATEST_VERSION, LockedPackage, LockedSigner, PackageSource, Projection, ResolvedPackage,
};
use pm_store::{StoredTree, TreeStore};
use serde::Deserialize;

#[cfg(feature = "tuf-root")]
pub use self::trust::TufMode;
use self::{ingest::ingest_verified_statement, verify::verify_release_bundle};
pub use self::{trust::TrustRootSource, verify::verify_and_resolve_release_list};
use crate::{
    error::FetchError,
    fetcher::{FetchContext, FetchedPackage, LatestVersion, PinPolicy, SourceFetcher},
    mirror::MirrorConfig,
    transport::{HttpTransport, MAX_METADATA_BYTES, verify_sha256, verify_sha512},
};

/// Concrete [`SourceFetcher`] for `packslip:` sources.
#[derive(Debug, Default, Clone, Copy)]
pub struct PackslipFetcher;

fn build_packslip_request<'a>(
    project: &'a str,
    version: &'a str,
    pkg: &'a ResolvedPackage,
    previous_lock: Option<&'a LockedPackage>,
) -> PackslipRequest<'a> {
    PackslipRequest::builder()
        .project(project)
        .version(version)
        .mount(&pkg.mount)
        .projection(&pkg.projection)
        .maybe_resource(pkg.resource.as_deref())
        .maybe_subpath(pkg.subpath.as_deref())
        .maybe_fingerprint(pkg.fingerprint.as_deref())
        .maybe_pubkey(pkg.pubkey.as_deref())
        .maybe_previous_signer(previous_lock.and_then(|item| item.signer.as_ref()))
        .build()
        .with_strip_prefix(pkg.strip_prefix)
}

fn build_packslip_options<'a>(ctx: &FetchContext<'a>) -> PackslipOptions<'a> {
    PackslipOptions::builder()
        .mirror(ctx.options.mirror)
        .log_policy(ctx.options.log_policy)
        .trust_root(ctx.options.trust_root)
        .build()
}

fn resolve_floating_packslip_version(
    project: &str,
    pkg: &ResolvedPackage,
    previous_lock: Option<&LockedPackage>,
    ctx: &FetchContext<'_>,
    ps_opts: &PackslipOptions<'_>,
) -> Result<String, FetchError> {
    match ctx.options.pin_policy {
        PinPolicy::Locked => Err(FetchError::PackslipVerify {
            project: project.to_owned(),
            reason: "packslip source must pin a concrete 'version' under --locked".to_owned(),
        }),
        PinPolicy::AllowResolve => {
            let probe = build_packslip_request(project, "0.0.0", pkg, previous_lock);
            discover_latest_version(ctx.transport, &probe, ps_opts)
        }
    }
}

impl SourceFetcher for PackslipFetcher {
    fn fetch(
        &self,
        pkg: &ResolvedPackage,
        previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<FetchedPackage, FetchError> {
        let PackageSource::Packslip { project } = &pkg.source else {
            return Err(FetchError::PackslipVerify {
                project: pkg.raw_source.clone(),
                reason: "expected a packslip: package source".to_owned(),
            });
        };
        let ps_opts = build_packslip_options(ctx);
        let version = match pkg.version.as_deref().map(str::trim) {
            None | Some("") => {
                resolve_floating_packslip_version(project, pkg, previous_lock, ctx, &ps_opts)?
            }
            Some(ver) if ver.eq_ignore_ascii_case(LATEST_VERSION) => {
                resolve_floating_packslip_version(project, pkg, previous_lock, ctx, &ps_opts)?
            }
            Some(concrete) => concrete.to_owned(),
        };
        let req = build_packslip_request(project, &version, pkg, previous_lock);
        let fetched = fetch_packslip(ctx.transport, ctx.store, &req, &ps_opts)?;
        let locked = LockedPackage::builder()
            .source(pkg.raw_source.clone())
            .version(version)
            .projection(pkg.projection.name.clone())
            .mount(pkg.mount.clone())
            .maybe_resource(pkg.resource.clone())
            .maybe_subpath(pkg.subpath.clone())
            .maybe_resource_subpath(fetched.resource_subpath)
            .signer(fetched.signer)
            .maybe_archive_sha256(fetched.archive_sha256)
            .maybe_source_commit(fetched.source_commit)
            .tree_blake3(fetched.stored.tree_blake3.clone())
            .dependencies(pkg.dependencies.clone())
            .build()
            .with_strip_prefix(pkg.strip_prefix);
        Ok(FetchedPackage {
            stored: fetched.stored,
            locked,
        })
    }

    fn latest(
        &self,
        pkg: &ResolvedPackage,
        previous_lock: Option<&LockedPackage>,
        ctx: &FetchContext<'_>,
    ) -> Result<LatestVersion, FetchError> {
        let PackageSource::Packslip { project } = &pkg.source else {
            return Err(FetchError::PackslipVerify {
                project: pkg.raw_source.clone(),
                reason: "expected a packslip: package source".to_owned(),
            });
        };
        let req = build_packslip_request(
            project,
            pkg.version.as_deref().unwrap_or("0.0.0"),
            pkg,
            previous_lock,
        );
        let ps_opts = build_packslip_options(ctx);
        let version = discover_latest_version(ctx.transport, &req, &ps_opts)?;
        Ok(LatestVersion::Resolved(version))
    }
}

/// Controls whether Sigstore log entries (Rekor) are required.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, EnumStr)]
pub enum LogPolicy {
    /// Rejects any bundle with no Rekor log entry.
    #[default]
    RequireLog,
    /// Allows unlogged key-signed bundles in offline tests.
    AllowUnloggedForTests,
}

/// Verification and transport options for `packslip:` fetches.
#[derive(Debug, Clone, Copy, Builder, With)]
pub struct PackslipOptions<'a> {
    /// Mirror rewrite rules applied to bundle and artifact download URLs.
    pub mirror: &'a MirrorConfig,
    /// Transparency log requirement policy.
    #[bok(default)]
    pub log_policy: LogPolicy,
    /// Source for the Sigstore trusted root.
    #[bok(default)]
    pub trust_root: TrustRootSource<'a>,
}

/// Request parameters for fetching and verifying a `packslip:` package.
#[derive(Debug, Clone, Copy, Builder, With)]
#[bok(builder(except(strip_prefix)), with(except(strip_prefix)))]
pub struct PackslipRequest<'a> {
    /// Canonical project name (`github.com/owner/repo`, `mise.jdx.dev`, etc.).
    pub project: &'a str,
    /// Expected `SemVer` release version (without leading `v`).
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

impl PackslipRequest<'_> {
    /// Overrides the optional `strip_prefix` setting (`Some(false)` keeps the
    /// top-level folder).
    #[must_use]
    pub const fn with_strip_prefix(mut self, strip_prefix: Option<bool>) -> Self {
        self.strip_prefix = strip_prefix;
        self
    }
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
    /// Monotonic release-list sequence number recorded for rollback checks.
    pub sequence: u64,
}

/// Fetches, checks, and stores a `packslip:` release.
///
/// # Errors
///
/// Fails when bundle lookup fails, signer checks fail, or a hash mismatches.
/// Also fails on missing resources, `exec` resources, or store errors.
pub fn fetch_packslip(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    opts: &PackslipOptions<'_>,
) -> Result<FetchedPackslip, FetchError> {
    let (bundle_json, list_sequence) = discover_and_download_bundle(transport, req, opts)?;
    let mut fetched = fetch_packslip_from_bundle(transport, store, req, &bundle_json, opts)?;
    if let Some(seq) = list_sequence {
        fetched.signer.list_sequence = Some(seq);
    }
    Ok(fetched)
}

/// Checks a `packslip.sigstore.json` bundle, downloads its file, and stores it
/// in `store`.
///
/// # Errors
///
/// Fails on bad signatures, signer downgrades, missing resources, or `exec`
/// entries. Also fails on hash, size, HTTP, or store errors.
pub fn fetch_packslip_from_bundle(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    bundle_json: &str,
    opts: &PackslipOptions<'_>,
) -> Result<FetchedPackslip, FetchError> {
    let outcome = verify_release_bundle(req, bundle_json, opts)?;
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

    ingest_verified_statement(
        transport,
        store,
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
    transport: &dyn HttpTransport,
    req: &PackslipRequest<'_>,
    opts: &PackslipOptions<'_>,
) -> Result<(String, Option<u64>), FetchError> {
    if is_forge_project(req.project) {
        let candidates = forge_bundle_candidates(req.project, req.version);
        let mut last_status = None;
        for raw_url in candidates {
            let url = opts.mirror.rewrite(&raw_url);
            let resp = transport.get(&url, &[], MAX_METADATA_BYTES)?;
            match resp.status {
                200..300 => {
                    let text =
                        String::from_utf8(resp.body).map_err(|err| FetchError::PackslipVerify {
                            project: req.project.to_owned(),
                            reason: format!("bundle is not valid UTF-8: {err}"),
                        })?;
                    return Ok((text, None));
                }
                404 => last_status = Some((url, resp.status)),
                status => return Err(FetchError::HttpStatus { url, status }),
            }
        }
        let (url, status) = last_status.unwrap_or_else(|| (req.project.to_owned(), 404));
        return Err(FetchError::HttpStatus { url, status });
    }

    let host = req.project.split('/').next().unwrap_or(req.project);
    let raw_list_url = list_url(host, req.project);
    let rewritten_list_url = opts.mirror.rewrite(&raw_list_url);
    let list_bytes = transport.get_ok(&rewritten_list_url, &[], MAX_METADATA_BYTES)?;
    let list_json = String::from_utf8(list_bytes).map_err(|err| FetchError::ReleaseList {
        project: req.project.to_owned(),
        reason: format!("release list is not valid UTF-8: {err}"),
    })?;

    let resolved = verify_and_resolve_release_list(req, &list_json, Timestamp::now(), opts)?;
    let bundle_url = opts.mirror.rewrite(&resolved.packslip_url);
    let bundle_bytes = transport.get_ok(&bundle_url, &[], MAX_METADATA_BYTES)?;
    if let Some(expected_sha256) = &resolved.expected_sha256 {
        verify_sha256(&resolved.packslip_url, &bundle_bytes, expected_sha256)?;
    }
    if let Some(expected_sha512) = &resolved.expected_sha512 {
        verify_sha512(&resolved.packslip_url, &bundle_bytes, expected_sha512)?;
    }

    let text = String::from_utf8(bundle_bytes).map_err(|err| FetchError::PackslipVerify {
        project: req.project.to_owned(),
        reason: format!("bundle is not valid UTF-8: {err}"),
    })?;
    Ok((text, Some(resolved.sequence)))
}

fn forge_bundle_candidates(project: &str, version: &str) -> Vec<String> {
    match (repository(project), project.strip_prefix("gitlab.com/")) {
        (Some((_, owner, repo)), _) => {
            let mut tags = Vec::new();
            if let Some(subpath) = repository_subpath(project) {
                tags.push(format!("{subpath}-v{version}"));
                tags.push(format!("{subpath}-{version}"));
            }
            tags.push(format!("v{version}"));
            tags.push(version.to_owned());
            tags.into_iter()
                .map(|tag| {
                    format!("https://github.com/{owner}/{repo}/releases/download/{tag}/packslip.sigstore.json")
                })
                .collect()
        }
        (None, Some(path)) => vec![
            format!(
                "https://gitlab.com/{path}/-/releases/v{version}/downloads/packslip.sigstore.json"
            ),
            format!(
                "https://gitlab.com/{path}/-/releases/{version}/downloads/packslip.sigstore.json"
            ),
        ],
        (None, None) => Vec::new(),
    }
}

const MAX_RELEASE_PAGES: usize = 5;

#[derive(Debug, Deserialize)]
struct ForgeLatestRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

fn discover_github_subpath_latest(
    transport: &dyn HttpTransport,
    req: &PackslipRequest<'_>,
    opts: &PackslipOptions<'_>,
    owner: &str,
    repo: &str,
    subpath: &str,
) -> Result<String, FetchError> {
    let mut versions = Vec::new();
    for page in 1..=MAX_RELEASE_PAGES {
        let raw_url = if page == 1 {
            format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=100")
        } else {
            format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=100&page={page}")
        };
        let url = opts.mirror.rewrite(&raw_url);
        let bytes = transport.get_ok(
            &url,
            &[("Accept", "application/vnd.github+json")],
            MAX_METADATA_BYTES,
        )?;
        let releases: Vec<ForgeLatestRelease> =
            serde_json::from_slice(&bytes).map_err(|err| FetchError::ReleaseList {
                project: req.project.to_owned(),
                reason: format!("invalid GitHub releases JSON: {err}"),
            })?;
        let page_len = releases.len();
        for release in releases {
            if release.draft || release.prerelease {
                continue;
            }
            if let Ok(version) = normalize_release_tag(req.project, &release.tag_name)
                && parse_semver(&version).is_some()
            {
                versions.push(version);
            }
        }
        if page_len < 100 || !versions.is_empty() {
            break;
        }
    }
    pick_highest_semver(&versions).ok_or_else(|| FetchError::ReleaseList {
        project: req.project.to_owned(),
        reason: format!("no release tag found for subpath '{subpath}'"),
    })
}

fn discover_latest_version(
    transport: &dyn HttpTransport,
    req: &PackslipRequest<'_>,
    opts: &PackslipOptions<'_>,
) -> Result<String, FetchError> {
    match (
        repository(req.project),
        req.project.strip_prefix("gitlab.com/"),
    ) {
        (Some((_, owner, repo)), _) => {
            if let Some(subpath) = repository_subpath(req.project) {
                discover_github_subpath_latest(transport, req, opts, owner, repo, subpath)
            } else {
                let raw_url =
                    format!("https://api.github.com/repos/{owner}/{repo}/releases/latest");
                let url = opts.mirror.rewrite(&raw_url);
                let bytes = transport.get_ok(
                    &url,
                    &[("Accept", "application/vnd.github+json")],
                    MAX_METADATA_BYTES,
                )?;
                let release: ForgeLatestRelease =
                    serde_json::from_slice(&bytes).map_err(|err| FetchError::ReleaseList {
                        project: req.project.to_owned(),
                        reason: format!("invalid GitHub release JSON: {err}"),
                    })?;
                normalize_release_tag(req.project, &release.tag_name)
            }
        }
        (None, Some(path)) => {
            let encoded = encode_url_path_component(path);
            let raw_url =
                format!("https://gitlab.com/api/v4/projects/{encoded}/releases/permalink/latest");
            let url = opts.mirror.rewrite(&raw_url);
            let bytes = transport.get_ok(&url, &[], MAX_METADATA_BYTES)?;
            let release: ForgeLatestRelease =
                serde_json::from_slice(&bytes).map_err(|err| FetchError::ReleaseList {
                    project: req.project.to_owned(),
                    reason: format!("invalid GitLab release JSON: {err}"),
                })?;
            normalize_release_tag(req.project, &release.tag_name)
        }
        (None, None) => {
            let host = req.project.split('/').next().unwrap_or(req.project);
            let raw_list_url = list_url(host, req.project);
            let rewritten_list_url = opts.mirror.rewrite(&raw_list_url);
            let list_bytes = transport.get_ok(&rewritten_list_url, &[], MAX_METADATA_BYTES)?;
            let list_json =
                String::from_utf8(list_bytes).map_err(|err| FetchError::ReleaseList {
                    project: req.project.to_owned(),
                    reason: format!("release list is not valid UTF-8: {err}"),
                })?;
            let versions =
                verify::verified_release_list_versions(req, &list_json, Timestamp::now(), opts)?;
            pick_highest_semver(&versions).ok_or_else(|| FetchError::ReleaseList {
                project: req.project.to_owned(),
                reason: "no active non-yanked versions found in release list".to_owned(),
            })
        }
    }
}

fn normalize_release_tag(project: &str, tag: &str) -> Result<String, FetchError> {
    let trimmed = tag.trim();
    let without_subpath = match repository_subpath(project) {
        Some(subpath) => {
            let prefix = format!("{subpath}-");
            trimmed
                .strip_prefix(&prefix)
                .ok_or_else(|| FetchError::ReleaseList {
                    project: project.to_owned(),
                    reason: format!(
                        "latest release tag '{tag}' does not belong to subpath '{subpath}'"
                    ),
                })?
        }
        None => trimmed,
    };
    let version = without_subpath.strip_prefix('v').unwrap_or(without_subpath);
    if version.is_empty() {
        return Err(FetchError::ReleaseList {
            project: project.to_owned(),
            reason: format!("latest release tag '{tag}' has no version"),
        });
    }
    Ok(version.to_owned())
}

fn encode_url_path_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_mul(2));
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Returns `true` when `candidate` is a strictly newer `SemVer` than `current`.
#[must_use]
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    compare_semver(candidate, current) == Ordering::Greater
}

fn pick_highest_semver(versions: &[String]) -> Option<String> {
    versions
        .iter()
        .max_by(|left, right| compare_semver(left, right))
        .cloned()
}

struct Semver<'a> {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<&'a str>>,
}

fn compare_semver(left: &str, right: &str) -> Ordering {
    match (parse_semver(left), parse_semver(right)) {
        (Some(lhs), Some(rhs)) => (lhs.major, lhs.minor, lhs.patch)
            .cmp(&(rhs.major, rhs.minor, rhs.patch))
            .then_with(|| compare_pre(lhs.pre.as_deref(), rhs.pre.as_deref())),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => left.cmp(right),
    }
}

fn parse_semver(raw: &str) -> Option<Semver<'_>> {
    let without_build = raw.split_once('+').map_or(raw, |(head, _)| head);
    let (core, pre) = without_build
        .split_once('-')
        .map_or((without_build, None), |(head, tail)| (head, Some(tail)));
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let pre = pre.map(|text| text.split('.').collect());
    Some(Semver {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_pre(left: Option<&[&str]>, right: Option<&[&str]>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(lhs), Some(rhs)) => {
            for (a, b) in lhs.iter().zip(rhs.iter()) {
                let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => a.cmp(b),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            lhs.len().cmp(&rhs.len())
        }
    }
}

#[cfg(test)]
mod tests;
