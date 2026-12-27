//! Sigstore checks, signer pins, and release lists for `packslip`.

use std::str::FromStr as _;

use jiff::Timestamp;
use packslip::fingerprint::Fingerprint;
use packslip::forge::{
    Check as ForgeCheck, Expected as ForgeExpected, ForgePin, same_project, same_workflow,
};
use packslip::minisign::PublicKey;
use packslip::model::{Attestor, ReleaseListStatement, Scheme};
use packslip::sigstore::{self, Policy, SourceRepository, Trust};
use packslip::verify::{
    Options as VerifyOptions, Verified, verify, verify_forge, verify_forge_release_list,
    verify_release_list,
};
use pm_core::LockedSigner;

use super::trust::load_trusted_root;
use super::{LogPolicy, PackslipOptions, PackslipRequest, ResolvedReleaseBundle, is_forge_project};
use crate::error::FetchError;

pub(super) struct VerifiedBundleOutcome {
    pub(super) verified: Verified,
    pub(super) signer: LockedSigner,
    pub(super) forge_check: Option<ForgeCheck>,
}

pub(super) fn verified_release_list_versions(
    req: &PackslipRequest<'_>,
    list_bundle_json: &str,
    now: Timestamp,
    opts: &PackslipOptions<'_>,
) -> Result<Vec<String>, FetchError> {
    let list_stmt = verify_release_list_statement(req, list_bundle_json, now, opts)?;
    Ok(list_stmt
        .predicate
        .releases
        .into_iter()
        .filter(|entry| !entry.is_yanked())
        .map(|entry| entry.version)
        .collect())
}

/// Checks a release list for expiry and yanks, then finds `req.version`.
///
/// # Errors
///
/// Fails on bad signatures, expired lists, wrong projects, missing versions,
/// or yanked releases.
pub fn verify_and_resolve_release_list(
    req: &PackslipRequest<'_>,
    list_bundle_json: &str,
    now: Timestamp,
    opts: &PackslipOptions<'_>,
) -> Result<ResolvedReleaseBundle, FetchError> {
    let list_stmt = verify_release_list_statement(req, list_bundle_json, now, opts)?;

    let release = list_stmt
        .predicate
        .releases
        .iter()
        .find(|entry| entry.version == req.version)
        .ok_or_else(|| FetchError::ReleaseList {
            project: req.project.to_owned(),
            reason: format!("version '{}' not listed in release list", req.version),
        })?;

    if release.is_yanked() {
        let reason = release
            .status_reason
            .as_deref()
            .unwrap_or("release was yanked by publisher");
        return Err(FetchError::ReleaseList {
            project: req.project.to_owned(),
            reason: format!("version '{}' is yanked: {reason}", req.version),
        });
    }

    let subject = list_stmt
        .subject
        .iter()
        .find(|item| item.name == release.packslip);

    Ok(ResolvedReleaseBundle {
        packslip_url: release.packslip.clone(),
        expected_sha256: subject.map(|item| item.digest.sha256.clone()),
        expected_sha512: subject.and_then(|item| item.digest.sha512.clone()),
        sequence: list_stmt.predicate.sequence,
    })
}

fn verify_release_list_statement(
    req: &PackslipRequest<'_>,
    list_bundle_json: &str,
    now: Timestamp,
    opts: &PackslipOptions<'_>,
) -> Result<ReleaseListStatement, FetchError> {
    let trusted_root = load_trusted_root(opts.trust_root)?;
    let verify_opts = VerifyOptions {
        require_log: matches!(opts.log_policy, LogPolicy::RequireLog),
        trusted_root: &trusted_root,
    };

    let list_stmt: ReleaseListStatement = if let Some(pk_text) = req.pubkey {
        let pk = PublicKey::parse(pk_text).map_err(|err| FetchError::SignerPolicy {
            project: req.project.to_owned(),
            reason: format!("invalid minisign pubkey: {err}"),
        })?;
        verify_release_list(list_bundle_json, &Trust::Key(&pk), verify_opts)
            .map_err(|err| FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: err.to_string(),
            })?
            .list
    } else if is_forge_project(req.project) {
        let prev_pin = previous_forge_pin(req.project, req.previous_signer);
        let expected = ForgeExpected::new(req.project).pinned(prev_pin.as_ref());
        verify_forge_release_list(list_bundle_json, &expected, verify_opts)
            .map_err(|err| FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: err.to_string(),
            })?
            .verified
            .list
    } else {
        let policy = domain_oidc_policy(req)?;
        verify_release_list(list_bundle_json, &Trust::Identity(&policy), verify_opts)
            .map_err(|err| FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: err.to_string(),
            })?
            .list
    };

    if !same_project(&list_stmt.predicate.project, req.project) {
        return Err(FetchError::ReleaseList {
            project: req.project.to_owned(),
            reason: format!(
                "release list is for '{}', expected '{}'",
                list_stmt.predicate.project, req.project
            ),
        });
    }

    if !list_stmt.is_current(now) {
        return Err(FetchError::ReleaseList {
            project: req.project.to_owned(),
            reason: format!(
                "release list expired at '{}'",
                list_stmt.predicate.expires_at
            ),
        });
    }

    if let Some(prev_seq) = req.previous_signer.and_then(|signer| signer.list_sequence)
        && list_stmt.predicate.sequence < prev_seq
    {
        return Err(FetchError::ReleaseList {
            project: req.project.to_owned(),
            reason: format!(
                "release list sequence {} is older than locked sequence {prev_seq}",
                list_stmt.predicate.sequence
            ),
        });
    }

    Ok(list_stmt)
}

pub(super) fn verify_release_bundle(
    req: &PackslipRequest<'_>,
    bundle_json: &str,
    opts: &PackslipOptions<'_>,
) -> Result<VerifiedBundleOutcome, FetchError> {
    let trusted_root = load_trusted_root(opts.trust_root)?;
    let verify_opts = VerifyOptions {
        require_log: matches!(opts.log_policy, LogPolicy::RequireLog),
        trusted_root: &trusted_root,
    };

    if let Some(pk_text) = req.pubkey {
        return verify_with_minisign_key(req, bundle_json, pk_text, verify_opts);
    }

    if is_forge_project(req.project) {
        return verify_with_forge_oidc(req, bundle_json, verify_opts);
    }

    verify_domain_oidc(req, bundle_json, verify_opts)
}

pub(super) fn check_signer_continuity(
    project: &str,
    prev: &LockedSigner,
    current: &LockedSigner,
    forge_check: Option<&ForgeCheck>,
) -> Result<(), FetchError> {
    let err = |reason: String| FetchError::SignerPolicy {
        project: project.to_owned(),
        reason,
    };

    if prev.scheme == "sigstore-oidc" && current.scheme == "sigstore-key" {
        return Err(err(
            "refusing signer downgrade from 'sigstore-oidc' to 'sigstore-key'".to_owned(),
        ));
    }

    if prev.attested_by.as_deref().unwrap_or("vendor") == "vendor"
        && current.attested_by.as_deref() == Some("repackager")
    {
        return Err(err(
            "refusing attestor downgrade from 'vendor' to 'repackager'".to_owned(),
        ));
    }

    if prev.pin_workflow && !current.pin_workflow {
        return Err(err(
            "refusing pin_workflow downgrade from true to false".to_owned()
        ));
    }

    if let (Some(prev_fp), Some(cur_fp)) = (&prev.fingerprint, &current.fingerprint)
        && prev_fp != cur_fp
    {
        return Err(err(format!(
            "signer fingerprint changed from '{prev_fp}' to '{cur_fp}'"
        )));
    }

    if prev.scheme == "sigstore-key" && current.scheme == "sigstore-key" {
        if !prev.key_id.eq_ignore_ascii_case(&current.key_id) {
            return Err(err(format!(
                "minisign key_id changed from '{}' to '{}'",
                prev.key_id, current.key_id
            )));
        }
        return Ok(());
    }

    if prev.scheme == "sigstore-oidc" && current.scheme == "sigstore-oidc" {
        if let (Some(prev_iss), Some(cur_iss)) = (&prev.issuer, &current.issuer)
            && prev_iss != cur_iss
        {
            return Err(err(format!(
                "OIDC issuer changed from '{prev_iss}' to '{cur_iss}'"
            )));
        }
        if prev.pin_workflow {
            let continues = forge_check.map_or_else(
                || {
                    let prev_pin = previous_forge_pin(project, Some(prev));
                    let cur_pin = current.repository_id.as_deref().map(|repo_id| {
                        ForgePin::of(
                            current.signed_project.as_deref().unwrap_or(project),
                            repo_id,
                        )
                    });
                    same_workflow(
                        &prev.key_id,
                        prev_pin.as_ref(),
                        &current.key_id,
                        cur_pin.as_ref(),
                    )
                },
                |check| check.continues_signer(&prev.key_id),
            );
            if !continues {
                return Err(err(format!(
                    "signing workflow changed from '{}' to '{}' while pin_workflow is enabled",
                    prev.key_id, current.key_id
                )));
            }
        }
    }

    Ok(())
}

fn verify_with_minisign_key(
    req: &PackslipRequest<'_>,
    bundle_json: &str,
    pk_text: &str,
    verify_opts: VerifyOptions<'_>,
) -> Result<VerifiedBundleOutcome, FetchError> {
    let pk = PublicKey::parse(pk_text).map_err(|err| FetchError::SignerPolicy {
        project: req.project.to_owned(),
        reason: format!("invalid minisign pubkey: {err}"),
    })?;
    let verified = verify(bundle_json, &Trust::Key(&pk), verify_opts, &[]).map_err(|err| {
        FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: err.to_string(),
        }
    })?;

    if !same_project(&verified.project, req.project) {
        return Err(FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!(
                "bundle project '{}' does not match expected '{}'",
                verified.project, req.project
            ),
        });
    }

    let signer = LockedSigner {
        scheme: verified.scheme.to_string(),
        issuer: None,
        key_id: verified.key_id.clone(),
        pin_workflow: verified.pin_workflow,
        repository_id: None,
        signed_project: Some(verified.project.clone()),
        fingerprint: Some(pk.fingerprint()),
        attested_by: Some(attestor_label(verified.attested_by).to_owned()),
        list_sequence: req.previous_signer.and_then(|prev| prev.list_sequence),
    };

    Ok(VerifiedBundleOutcome {
        verified,
        signer,
        forge_check: None,
    })
}

fn verify_with_forge_oidc(
    req: &PackslipRequest<'_>,
    bundle_json: &str,
    verify_opts: VerifyOptions<'_>,
) -> Result<VerifiedBundleOutcome, FetchError> {
    let prev_pin = previous_forge_pin(req.project, req.previous_signer);
    let expected = ForgeExpected::new(req.project).pinned(prev_pin.as_ref());
    let forge_verified = verify_forge(bundle_json, &expected, verify_opts, &[]).map_err(|err| {
        FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: err.to_string(),
        }
    })?;

    let source_repo =
        sigstore::source_repository(bundle_json).map_err(|err| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: err.to_string(),
        })?;

    let fingerprint = verify_optional_fingerprint(
        req.project,
        req.fingerprint,
        forge_verified.verified.issuer.as_deref(),
        source_repo.as_ref(),
    )?;

    let signer = LockedSigner {
        scheme: forge_verified.verified.scheme.to_string(),
        issuer: forge_verified.verified.issuer.clone(),
        key_id: forge_verified.verified.key_id.clone(),
        pin_workflow: forge_verified.verified.pin_workflow,
        repository_id: forge_verified
            .check
            .pin
            .as_ref()
            .map(|pin| pin.repository_id.clone()),
        signed_project: Some(forge_verified.verified.project.clone()),
        fingerprint,
        attested_by: Some(attestor_label(forge_verified.verified.attested_by).to_owned()),
        list_sequence: req.previous_signer.and_then(|prev| prev.list_sequence),
    };

    Ok(VerifiedBundleOutcome {
        verified: forge_verified.verified,
        signer,
        forge_check: Some(forge_verified.check),
    })
}

fn verify_domain_oidc(
    req: &PackslipRequest<'_>,
    bundle_json: &str,
    verify_opts: VerifyOptions<'_>,
) -> Result<VerifiedBundleOutcome, FetchError> {
    let policy = domain_oidc_policy(req)?;
    let verified =
        verify(bundle_json, &Trust::Identity(&policy), verify_opts, &[]).map_err(|err| {
            FetchError::PackslipVerify {
                project: req.project.to_owned(),
                reason: err.to_string(),
            }
        })?;

    if !same_project(&verified.project, req.project) {
        return Err(FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: format!(
                "bundle project '{}' does not match expected '{}'",
                verified.project, req.project
            ),
        });
    }

    let source_repo =
        sigstore::source_repository(bundle_json).map_err(|err| FetchError::PackslipVerify {
            project: req.project.to_owned(),
            reason: err.to_string(),
        })?;
    let fingerprint = verify_optional_fingerprint(
        req.project,
        req.fingerprint,
        verified.issuer.as_deref(),
        source_repo.as_ref(),
    )?;

    let signer = LockedSigner {
        scheme: verified.scheme.to_string(),
        issuer: verified.issuer.clone(),
        key_id: verified.key_id.clone(),
        pin_workflow: verified.pin_workflow,
        repository_id: source_repo.and_then(|repo| repo.id),
        signed_project: Some(verified.project.clone()),
        fingerprint,
        attested_by: Some(attestor_label(verified.attested_by).to_owned()),
        list_sequence: req.previous_signer.and_then(|prev| prev.list_sequence),
    };

    Ok(VerifiedBundleOutcome {
        verified,
        signer,
        forge_check: None,
    })
}

fn verify_optional_fingerprint(
    project: &str,
    expected_fp: Option<&str>,
    issuer: Option<&str>,
    source_repo: Option<&SourceRepository>,
) -> Result<Option<String>, FetchError> {
    let computed = Fingerprint::of_signer(issuer, source_repo).map(|fp| fp.to_string());
    if let Some(raw_pin) = expected_fp {
        let pin = Fingerprint::from_str(raw_pin).map_err(|err| FetchError::SignerPolicy {
            project: project.to_owned(),
            reason: format!("invalid signer fingerprint '{raw_pin}': {err}"),
        })?;
        pin.verify(issuer, source_repo)
            .map_err(|err| FetchError::SignerPolicy {
                project: project.to_owned(),
                reason: err.to_string(),
            })?;
        return Ok(Some(pin.to_string()));
    }
    Ok(computed)
}

fn domain_oidc_policy(req: &PackslipRequest<'_>) -> Result<Policy, FetchError> {
    if let Some(prev) = req.previous_signer
        && prev.scheme == Scheme::SigstoreOidc.to_string()
    {
        return Ok(Policy {
            issuer: prev.issuer.clone(),
            identity: None,
            identity_prefix: Some(strip_workflow_ref(&prev.key_id).to_owned()),
        });
    }
    Err(FetchError::SignerPolicy {
        project: req.project.to_owned(),
        reason: "non-forge packslip project requires 'pubkey' or an existing OIDC signer pin"
            .to_owned(),
    })
}

fn strip_workflow_ref(identity: &str) -> &str {
    identity.split_once('@').map_or(identity, |(head, _)| head)
}

fn previous_forge_pin(project: &str, prev: Option<&LockedSigner>) -> Option<ForgePin> {
    let signer = prev?;
    let repo_id = signer.repository_id.as_deref()?;
    let pin_project = signer.signed_project.as_deref().unwrap_or(project);
    Some(ForgePin::of(pin_project, repo_id))
}

const fn attestor_label(attestor: Attestor) -> &'static str {
    match attestor {
        Attestor::Vendor => "vendor",
        Attestor::Repackager => "repackager",
    }
}

#[cfg(test)]
mod tests;
