//! Drift and hash checks for [`crate::Lockfile`].

use crate::error::CoreError;
use crate::lock::{LockDrift, LockedPackage};
use crate::manifest::PackageSpec;
use crate::source::{
    PackageSource, is_valid_git_commit_sha, is_valid_hex_hash64, is_valid_sha256_digest,
};

pub(super) fn check_locked_source_pin(
    key: &str,
    source: &PackageSource,
    spec: &PackageSpec,
    drifts: &mut Vec<LockDrift>,
) {
    match source {
        PackageSource::Oci {
            reference: _,
            digest: None,
        } => {
            drifts.push(LockDrift {
                package: key.to_owned(),
                reason: "oci source must include '@sha256:<digest>' under --locked".to_owned(),
            });
        }
        PackageSource::Git { url: _ }
            if !spec.rev.as_deref().is_some_and(is_valid_git_commit_sha) =>
        {
            drifts.push(LockDrift {
                package: key.to_owned(),
                reason: "git source must pin a 40-hex commit SHA under --locked".to_owned(),
            });
        }
        PackageSource::Packslip { project: _ }
        | PackageSource::Oci {
            reference: _,
            digest: Some(_),
        }
        | PackageSource::Git { url: _ } => {}
    }
}

pub(super) fn compare_locked_fields(
    key: &str,
    source: &PackageSource,
    spec: &PackageSpec,
    locked: &LockedPackage,
    drifts: &mut Vec<LockDrift>,
) {
    let mut push = |reason: String| {
        drifts.push(LockDrift {
            package: key.to_owned(),
            reason,
        });
    };

    if locked.source != source.as_canonical_string() {
        push(format!(
            "source changed from '{}' to '{}'",
            locked.source, spec.source
        ));
    }

    let expected_version = match source {
        PackageSource::Packslip { project: _ } => spec.version.as_deref(),
        PackageSource::Git { url: _ } => spec.rev.as_deref(),
        PackageSource::Oci {
            reference: _,
            digest,
        } => digest.as_deref(),
    };
    if let Some(expected) = expected_version
        && locked.version != expected
    {
        push(format!(
            "version changed from '{}' to '{}'",
            locked.version, expected
        ));
    }

    if locked.projection != spec.projection {
        push(format!(
            "projection changed from '{}' to '{}'",
            locked.projection, spec.projection
        ));
    }

    let expected_mount = spec.effective_mount(key);
    if locked.mount != expected_mount {
        push(format!(
            "mount changed from '{}' to '{}'",
            locked.mount, expected_mount
        ));
    }

    if locked.resource != spec.resource {
        push(format!(
            "resource changed from {:?} to {:?}",
            locked.resource, spec.resource
        ));
    }

    if locked.subpath != spec.subpath {
        push(format!(
            "subpath changed from {:?} to {:?}",
            locked.subpath, spec.subpath
        ));
    }

    if locked.should_strip_prefix() != spec.should_strip_prefix() {
        push(format!(
            "strip_prefix changed from {} to {}",
            locked.should_strip_prefix(),
            spec.should_strip_prefix()
        ));
    }

    if let Some(expected_fp) = &spec.fingerprint {
        let locked_fp = locked
            .signer
            .as_ref()
            .and_then(|signer| signer.fingerprint.as_deref());
        if locked_fp != Some(expected_fp.as_str()) {
            push(format!(
                "signer fingerprint changed from {locked_fp:?} to '{expected_fp}'"
            ));
        }
    }

    if spec.pubkey.is_some()
        && locked.signer.as_ref().map(|signer| signer.scheme.as_str()) != Some("sigstore-key")
    {
        push("manifest pins 'pubkey' but pm.lock is not signed with 'sigstore-key'".to_owned());
    }
}

pub(super) fn validate_locked_hashes(
    key: &str,
    source: &PackageSource,
    entry: &LockedPackage,
) -> Result<(), CoreError> {
    if !is_valid_hex_hash64(&entry.tree_blake3) {
        return Err(CoreError::InvalidDigest {
            package: key.to_owned(),
            field: "tree_blake3",
            digest: entry.tree_blake3.clone(),
            reason: "expected 64 lowercase hex characters".to_owned(),
        });
    }

    if let Some(sha) = &entry.archive_sha256
        && !is_valid_hex_hash64(sha)
    {
        return Err(CoreError::InvalidDigest {
            package: key.to_owned(),
            field: "archive_sha256",
            digest: sha.clone(),
            reason: "expected 64 lowercase hex characters".to_owned(),
        });
    }

    if let Some(commit) = &entry.source_commit
        && !is_valid_git_commit_sha(commit)
    {
        return Err(CoreError::InvalidDigest {
            package: key.to_owned(),
            field: "source_commit",
            digest: commit.clone(),
            reason: "expected 40 lowercase hex characters".to_owned(),
        });
    }

    if let Some(digest) = &entry.manifest_digest
        && !is_valid_sha256_digest(digest)
    {
        return Err(CoreError::InvalidDigest {
            package: key.to_owned(),
            field: "manifest_digest",
            digest: digest.clone(),
            reason: "expected 'sha256:<64 lowercase hex>'".to_owned(),
        });
    }

    match source {
        PackageSource::Packslip { project: _ } => {
            if entry.signer.is_none() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "locked packslip package requires a 'signer' pin".to_owned(),
                });
            }
            if entry.archive_sha256.is_none() && entry.source_commit.is_none() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "locked packslip package requires 'archive_sha256' or 'source_commit'"
                        .to_owned(),
                });
            }
        }
        PackageSource::Oci {
            reference: _,
            digest,
        } => {
            if digest.is_none() || entry.manifest_digest.is_none() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "locked oci package requires '@sha256:...' and 'manifest_digest'"
                        .to_owned(),
                });
            }
        }
        PackageSource::Git { url: _ } => {
            if !is_valid_git_commit_sha(&entry.version) {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: format!(
                        "locked git package requires a 40-hex commit SHA, got '{}'",
                        entry.version
                    ),
                });
            }
        }
    }

    Ok(())
}
