//! Resource pick, download, hash checks, and store writes for `packslip`.

use packslip::model::{Artifact, Resource, ResourceSource, Statement, repository};
use pm_core::LockedSigner;
#[cfg(feature = "git")]
use pm_core::is_valid_git_commit_sha;
use pm_store::{ArchiveFormat, StripPrefix, TreeStore};

use super::{FetchedPackslip, PackslipRequest};
use crate::error::FetchError;
#[cfg(feature = "git")]
use crate::fetcher::PinPolicy;
#[cfg(feature = "git")]
use crate::git::fetch_git;
use crate::mirror::MirrorConfig;
use crate::transport::{HttpTransport, MAX_ARTIFACT_BYTES, verify_sha256, verify_sha512};

pub(super) fn ingest_verified_statement(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    statement: &Statement,
    signer: LockedSigner,
    mirror: &MirrorConfig,
) -> Result<FetchedPackslip, FetchError> {
    if let Some((identity, resource)) = select_packslip_resource(req, statement)? {
        return ingest_resource(
            transport, store, req, statement, &identity, resource, signer, mirror,
        );
    }

    let artifact = select_platform_neutral_artifact(req.project, statement)?;
    let (bytes, sha256) =
        download_and_verify_artifact(transport, req, statement, artifact, mirror)?;
    let format = artifact_archive_format(artifact, &bytes)?;
    let strip = if req.strip_prefix.unwrap_or(true) {
        StripPrefix::Auto
    } else {
        StripPrefix::Keep
    };
    let stored = store.ingest_archive_bytes(&bytes, format, strip)?;

    Ok(FetchedPackslip {
        stored,
        signer,
        archive_sha256: Some(sha256),
        source_commit: None,
        resource_subpath: None,
        resolved_resource: None,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "resource ingest needs transport, store, request, verified statement, and resource"
)]
fn ingest_resource(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    statement: &Statement,
    identity: &str,
    resource: &Resource,
    signer: LockedSigner,
    mirror: &MirrorConfig,
) -> Result<FetchedPackslip, FetchError> {
    let source = resource
        .source()
        .ok_or_else(|| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!("resource '{identity}' declares no valid source"),
        })?;

    match source {
        ResourceSource::Exec => Err(FetchError::ExecResourceRefused {
            project: req.project.to_owned(),
            resource: identity.to_owned(),
        }),
        ResourceSource::Archive => ingest_archive_resource(
            transport, store, req, statement, identity, resource, signer, mirror,
        ),
        ResourceSource::Asset => ingest_asset_resource(
            transport, store, req, statement, identity, resource, signer, mirror,
        ),
        ResourceSource::Repo => {
            ingest_repo_resource(store, req, statement, identity, resource, signer, mirror)
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "archive resource fetch needs transport, store, request, statement, and mirror"
)]
fn ingest_archive_resource(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    statement: &Statement,
    identity: &str,
    resource: &Resource,
    signer: LockedSigner,
    mirror: &MirrorConfig,
) -> Result<FetchedPackslip, FetchError> {
    let archive_subpath =
        resource
            .archive
            .as_deref()
            .ok_or_else(|| FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: format!("archive resource '{identity}' is missing 'archive' path"),
            })?;
    let artifact = select_artifact_for_resource(req.project, statement, resource)?;
    let (bytes, sha256) =
        download_and_verify_artifact(transport, req, statement, artifact, mirror)?;
    let format = artifact_archive_format(artifact, &bytes)?;
    // Archive paths start at the raw root, so keep top folders intact.
    let stored = store.ingest_archive_bytes(&bytes, format, StripPrefix::Keep)?;
    let trimmed = archive_subpath.trim_matches('/').to_owned();
    Ok(FetchedPackslip {
        stored,
        signer,
        archive_sha256: Some(sha256),
        source_commit: None,
        resource_subpath: (!trimmed.is_empty()).then_some(trimmed),
        resolved_resource: Some(identity.to_owned()),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "asset resource fetch needs transport, store, request, statement, and mirror"
)]
fn ingest_asset_resource(
    transport: &dyn HttpTransport,
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    statement: &Statement,
    identity: &str,
    resource: &Resource,
    signer: LockedSigner,
    mirror: &MirrorConfig,
) -> Result<FetchedPackslip, FetchError> {
    let asset_name = resource
        .asset
        .as_deref()
        .ok_or_else(|| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!("asset resource '{identity}' is missing 'asset' filename"),
        })?;
    let subject = statement
        .subject
        .iter()
        .find(|item| item.name == asset_name)
        .ok_or_else(|| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!("asset '{asset_name}' is not signed in statement subject"),
        })?;
    let raw_url = resource
        .url
        .clone()
        .or_else(|| default_release_file_url(req.project, req.version, statement, asset_name))
        .ok_or_else(|| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!("asset '{asset_name}' has no download URL"),
        })?;
    let url = mirror.rewrite(&raw_url);
    let bytes = transport.get_ok(&url, &[], MAX_ARTIFACT_BYTES)?;
    verify_sha256(asset_name, &bytes, &subject.digest.sha256)?;
    if let Some(sha512) = &subject.digest.sha512 {
        verify_sha512(asset_name, &bytes, sha512)?;
    }
    let format = ArchiveFormat::detect(asset_name, &bytes);
    let strip = if req.strip_prefix.unwrap_or(true) {
        StripPrefix::Auto
    } else {
        StripPrefix::Keep
    };
    let stored = store.ingest_archive_bytes(&bytes, format, strip)?;
    Ok(FetchedPackslip {
        stored,
        signer,
        archive_sha256: Some(subject.digest.sha256.clone()),
        source_commit: None,
        resource_subpath: None,
        resolved_resource: Some(identity.to_owned()),
    })
}

fn ingest_repo_resource(
    store: &dyn TreeStore,
    req: &PackslipRequest<'_>,
    statement: &Statement,
    identity: &str,
    resource: &Resource,
    signer: LockedSigner,
    mirror: &MirrorConfig,
) -> Result<FetchedPackslip, FetchError> {
    #[cfg(feature = "git")]
    {
        let repo_subpath = resource
            .repo
            .as_deref()
            .ok_or_else(|| FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: format!("repo resource '{identity}' is missing 'repo' path"),
            })?;
        let src =
            statement
                .predicate
                .source
                .as_ref()
                .ok_or_else(|| FetchError::PackslipVerify {
                    project: req.project.to_owned(),
                    reason: format!("repo resource '{identity}' requires statement 'source'"),
                })?;
        let commit = src
            .commit
            .as_deref()
            .filter(|sha| is_valid_git_commit_sha(sha))
            .ok_or_else(|| FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: format!("repo resource '{identity}' requires a 40-hex 'source.commit' SHA"),
            })?;
        let fetched_git = fetch_git(store, &src.repo, commit, PinPolicy::Locked, mirror)?;
        let trimmed = repo_subpath.trim_matches('/').to_owned();
        Ok(FetchedPackslip {
            stored: fetched_git.stored,
            signer,
            archive_sha256: None,
            source_commit: Some(fetched_git.commit_sha),
            resource_subpath: (!trimmed.is_empty()).then_some(trimmed),
            resolved_resource: Some(identity.to_owned()),
        })
    }
    #[cfg(not(feature = "git"))]
    {
        let _ = (store, req, statement, identity, resource, signer, mirror);
        Err(FetchError::BackendDisabled { scheme: "git" })
    }
}

fn select_packslip_resource<'a>(
    req: &PackslipRequest<'_>,
    statement: &'a Statement,
) -> Result<Option<(String, &'a Resource)>, FetchError> {
    let explicit = req.resource.is_some();
    let target = match (req.resource, req.projection.resource_prefix.as_deref()) {
        (Some(explicit_res), _) => explicit_res.to_owned(),
        (None, Some(prefix)) => format!("{prefix}/{}", req.mount),
        (None, None) => return Ok(None),
    };

    let sole_bin = statement.sole_bin();
    let mut matches: Vec<(String, &Resource)> = statement
        .predicate
        .resources
        .iter()
        .filter_map(|res| {
            let matched_id = res
                .identities_for(sole_bin)
                .into_iter()
                .map(|id| id.to_string())
                .find(|label| label == &target);
            matched_id.map(|label| (label, res))
        })
        .collect();

    if matches.is_empty()
        && !explicit
        && let Some(prefix) = req.projection.resource_prefix.as_deref()
    {
        let kind_matches: Vec<(String, &Resource)> = statement
            .predicate
            .resources
            .iter()
            .filter(|res| res.kind == prefix && res.name.is_none())
            .map(|res| (res.kind.clone(), res))
            .collect();
        if kind_matches.len() == 1 {
            matches = kind_matches;
        }
    }

    if matches.is_empty() {
        if explicit {
            return Err(FetchError::ResourceNotFound {
                project: req.project.to_owned(),
                resource: target,
            });
        }
        return Ok(None);
    }

    matches.sort_by_key(|(_, res)| resource_source_priority(res.source()));
    Ok(matches.into_iter().next())
}

const fn resource_source_priority(source: Option<ResourceSource>) -> u8 {
    match source {
        Some(ResourceSource::Archive) => 0,
        Some(ResourceSource::Asset) => 1,
        Some(ResourceSource::Repo) => 2,
        Some(ResourceSource::Exec) => 3,
        None => 4,
    }
}

fn select_platform_neutral_artifact<'a>(
    project: &str,
    statement: &'a Statement,
) -> Result<&'a Artifact, FetchError> {
    statement
        .predicate
        .artifacts
        .iter()
        .find(|art| {
            art.os.is_none()
                && art.arch.is_none()
                && art.variant.is_none()
                && is_supported_packslip_format(art.format.as_deref())
        })
        .ok_or_else(|| FetchError::NoMatchingArtifact {
            project: project.to_owned(),
            reason: "no platform-neutral archive or raw artifact found".to_owned(),
        })
}

fn select_artifact_for_resource<'a>(
    project: &str,
    statement: &'a Statement,
    resource: &Resource,
) -> Result<&'a Artifact, FetchError> {
    if let Some(target_name) = &resource.artifact {
        return statement
            .predicate
            .artifacts
            .iter()
            .find(|art| art.name == *target_name)
            .ok_or_else(|| FetchError::NoMatchingArtifact {
                project: project.to_owned(),
                reason: format!("resource references missing artifact '{target_name}'"),
            });
    }

    if let Ok(neutral) = select_platform_neutral_artifact(project, statement) {
        return Ok(neutral);
    }

    statement
        .predicate
        .artifacts
        .iter()
        .find(|art| {
            resource
                .os
                .as_deref()
                .is_none_or(|os| art.os.as_deref() == Some(os))
                && resource
                    .arch
                    .as_deref()
                    .is_none_or(|arch| art.arch.as_deref() == Some(arch))
                && is_supported_packslip_format(art.format.as_deref())
        })
        .ok_or_else(|| FetchError::NoMatchingArtifact {
            project: project.to_owned(),
            reason: "no supported archive artifact carries the requested resource".to_owned(),
        })
}

fn download_and_verify_artifact(
    transport: &dyn HttpTransport,
    req: &PackslipRequest<'_>,
    statement: &Statement,
    artifact: &Artifact,
    mirror: &MirrorConfig,
) -> Result<(Vec<u8>, String), FetchError> {
    let subject = statement
        .subject
        .iter()
        .find(|item| item.name == artifact.name)
        .ok_or_else(|| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!(
                "artifact '{}' missing from statement subject",
                artifact.name
            ),
        })?;

    let raw_url = artifact
        .url
        .clone()
        .or_else(|| default_release_file_url(req.project, req.version, statement, &artifact.name))
        .ok_or_else(|| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!("artifact '{}' has no download URL", artifact.name),
        })?;
    let url = mirror.rewrite(&raw_url);
    let bytes = transport.get_ok(&url, &[], MAX_ARTIFACT_BYTES)?;

    verify_sha256(&artifact.name, &bytes, &subject.digest.sha256)?;
    if let Some(sha512) = &subject.digest.sha512 {
        verify_sha512(&artifact.name, &bytes, sha512)?;
    }

    let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_size != artifact.size {
        return Err(FetchError::SizeMismatch {
            subject: artifact.name.clone(),
            expected: artifact.size,
            found: actual_size,
        });
    }

    Ok((bytes, subject.digest.sha256.clone()))
}

fn default_release_file_url(
    project: &str,
    version: &str,
    statement: &Statement,
    filename: &str,
) -> Option<String> {
    let tag = statement
        .predicate
        .source
        .as_ref()
        .and_then(|src| src.tag.clone())
        .unwrap_or_else(|| format!("v{version}"));

    if let Some((_, owner, repo)) = repository(project) {
        return Some(format!(
            "https://github.com/{owner}/{repo}/releases/download/{tag}/{filename}"
        ));
    }
    if let Some(path) = project.strip_prefix("gitlab.com/") {
        return Some(format!(
            "https://gitlab.com/{path}/-/releases/{tag}/downloads/{filename}"
        ));
    }
    None
}

fn is_supported_packslip_format(format: Option<&str>) -> bool {
    matches!(
        format,
        Some("tar.gz" | "tgz" | "tar.zst" | "tzst" | "tar.xz" | "txz" | "tar" | "zip" | "raw")
    )
}

fn artifact_archive_format(artifact: &Artifact, bytes: &[u8]) -> Result<ArchiveFormat, FetchError> {
    match artifact.format.as_deref() {
        Some("tar.gz" | "tgz") => Ok(ArchiveFormat::TarGz),
        Some("tar.zst" | "tzst") => Ok(ArchiveFormat::TarZst),
        Some("tar.xz" | "txz") => Ok(ArchiveFormat::TarXz),
        Some("tar") => Ok(ArchiveFormat::Tar),
        Some("zip") => Ok(ArchiveFormat::Zip),
        Some("raw") => Ok(ArchiveFormat::RawFile),
        Some(other) => Err(FetchError::NoMatchingArtifact {
            project: artifact.name.clone(),
            reason: format!("unsupported artifact format '{other}'"),
        }),
        None => Ok(ArchiveFormat::detect(&artifact.name, bytes)),
    }
}

#[cfg(test)]
mod tests;
