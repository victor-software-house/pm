//! Deterministic `pm.lock` schema, serialization, and manifest drift checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::manifest::{Manifest, PackageSpec};
use crate::projection::normalize_safe_rel_path;
use crate::source::{
    PackageSource, is_valid_git_commit_sha, is_valid_hex_hash64, is_valid_sha256_digest,
};

/// Current `pm.lock` schema version.
pub const LOCKFILE_VERSION: u32 = 1;

/// Pinned signature identity recorded for verified `packslip:` packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedSigner {
    /// Signing scheme (`sigstore-oidc` or `sigstore-key`).
    pub scheme: String,
    /// OIDC issuer URL (present for keyless Sigstore bundles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Verified certificate identity URI or minisign key ID.
    pub key_id: String,
    /// Whether later releases must remain on the exact workflow identity.
    #[serde(default)]
    pub pin_workflow: bool,
    /// Immutable forge repository ID from certificate extensions, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
}

/// One locked package record under `[packages.<key>]` in `pm.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedPackage {
    /// Canonical upstream source string.
    pub source: String,
    /// Locked release version, 40-hex Git commit SHA, or OCI digest.
    pub version: String,
    /// Projection name.
    pub projection: String,
    /// Normalized relative mount path under `<root>/<projection.dir>/`.
    pub mount: String,
    /// Optional explicit resource selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Optional relative subpath inside the store tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    /// Explicit `strip_prefix` override when set in manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<bool>,
    /// Verified signer identity pin (required for `packslip:` sources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<LockedSigner>,
    /// Verified archive SHA-256 hex digest (64 lowercase hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    /// Verified OCI manifest digest (`sha256:<64-hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// Content-addressed BLAKE3 hash of the extracted read-only store tree.
    pub tree_blake3: String,
    /// Sorted keys of nested dependencies declared by this package's `pm.toml`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
}

impl LockedPackage {
    /// Returns whether archive extraction strips one shared top folder.
    #[must_use]
    pub fn should_strip_prefix(&self) -> bool {
        self.strip_prefix.unwrap_or(true)
    }
}

/// Deterministic `pm.lock` file sorted by package key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    /// Schema version (must equal [`LOCKFILE_VERSION`]).
    pub version: u32,
    /// Locked packages sorted deterministically by package key.
    #[serde(default)]
    pub packages: BTreeMap<String, LockedPackage>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

/// Specific mismatch discovered when comparing `pm.toml` against `pm.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDrift {
    /// Package key that drifted.
    pub package: String,
    /// Plain explanation of the drift.
    pub reason: String,
}

impl fmt::Display for LockDrift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "package '{}': {}", self.package, self.reason)
    }
}

impl Lockfile {
    /// Creates an empty version-1 lockfile.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: LOCKFILE_VERSION,
            packages: BTreeMap::new(),
        }
    }

    /// Parses and validates a `pm.lock` document.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] on invalid TOML, unsupported version, malformed
    /// hashes/sources/paths, or mount conflicts.
    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let lockfile: Self = toml::from_str(input).map_err(CoreError::LockfileParse)?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Validates schema version, hashes, sources, paths, and mount uniqueness.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] on the first invariant violation found.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != LOCKFILE_VERSION {
            return Err(CoreError::UnsupportedLockVersion {
                found: self.version,
                expected: LOCKFILE_VERSION,
            });
        }

        let mut claimed_mounts: BTreeMap<(String, String), String> = BTreeMap::new();

        for (key, entry) in &self.packages {
            let source = PackageSource::parse(key, &entry.source)?;
            validate_locked_hashes(key, &source, entry)?;

            let normalized_mount = normalize_safe_rel_path(&entry.mount).map_err(|reason| {
                CoreError::InvalidRelativePath {
                    package: key.clone(),
                    field: "mount",
                    path: entry.mount.clone(),
                    reason: reason.to_owned(),
                }
            })?;

            if let Some(subpath) = &entry.subpath {
                normalize_safe_rel_path(subpath).map_err(|reason| {
                    CoreError::InvalidRelativePath {
                        package: key.clone(),
                        field: "subpath",
                        path: subpath.clone(),
                        reason: reason.to_owned(),
                    }
                })?;
            }

            let mount_key = (entry.projection.clone(), normalized_mount.clone());
            if let Some(first) = claimed_mounts.insert(mount_key, key.clone()) {
                return Err(CoreError::MountConflict {
                    projection: entry.projection.clone(),
                    mount: normalized_mount,
                    first,
                    second: key.clone(),
                });
            }
        }

        Ok(())
    }

    /// Serializes this lockfile deterministically (sorted package keys and
    /// sorted dependency lists).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::TomlEncode`] if serialization fails.
    pub fn to_toml_string(&self) -> Result<String, CoreError> {
        let mut normalized = self.clone();
        for entry in normalized.packages.values_mut() {
            entry.dependencies.sort();
            entry.dependencies.dedup();
        }
        toml::to_string_pretty(&normalized).map_err(CoreError::TomlEncode)
    }

    /// Checks that `manifest` matches this lockfile with zero drift and that
    /// every `git:` or `oci:` source in `manifest` is strictly pinned.
    ///
    /// # Errors
    ///
    /// Returns all detected [`LockDrift`] items when `pm.lock` is stale or
    /// incomplete for `--locked` execution.
    pub fn verify_matches_manifest(&self, manifest: &Manifest) -> Result<(), Vec<LockDrift>> {
        let mut drifts = Vec::new();
        let mut reachable = BTreeSet::new();

        for (key, spec) in &manifest.packages {
            self.check_manifest_package(key, spec, &mut reachable, &mut drifts);
        }

        self.collect_reachable_deps(&mut reachable, &mut drifts);

        for key in self.packages.keys() {
            if !reachable.contains(key) {
                drifts.push(LockDrift {
                    package: key.clone(),
                    reason: "present in pm.lock but removed from pm.toml".to_owned(),
                });
            }
        }

        if drifts.is_empty() { Ok(()) } else { Err(drifts) }
    }

    fn check_manifest_package(
        &self,
        key: &str,
        spec: &PackageSpec,
        reachable: &mut BTreeSet<String>,
        drifts: &mut Vec<LockDrift>,
    ) {
        let source = match PackageSource::parse(key, &spec.source) {
            Ok(parsed) => parsed,
            Err(err) => {
                drifts.push(LockDrift {
                    package: key.to_owned(),
                    reason: err.to_string(),
                });
                return;
            }
        };

        check_locked_source_pin(key, &source, spec, drifts);

        let Some(locked) = self.packages.get(key) else {
            drifts.push(LockDrift {
                package: key.to_owned(),
                reason: "missing from pm.lock".to_owned(),
            });
            return;
        };

        reachable.insert(key.to_owned());
        compare_locked_fields(key, &source, spec, locked, drifts);
    }

    fn collect_reachable_deps(
        &self,
        reachable: &mut BTreeSet<String>,
        drifts: &mut Vec<LockDrift>,
    ) {
        let mut queue: Vec<String> = reachable.iter().cloned().collect();
        while let Some(current) = queue.pop() {
            if let Some(entry) = self.packages.get(&current) {
                for dep in &entry.dependencies {
                    if !self.packages.contains_key(dep) {
                        drifts.push(LockDrift {
                            package: dep.clone(),
                            reason: format!(
                                "referenced as dependency of '{current}' but missing from pm.lock"
                            ),
                        });
                    } else if reachable.insert(dep.clone()) {
                        queue.push(dep.clone());
                    }
                }
            }
        }
    }
}

fn check_locked_source_pin(
    key: &str,
    source: &PackageSource,
    spec: &PackageSpec,
    drifts: &mut Vec<LockDrift>,
) {
    match source {
        PackageSource::Oci { digest: None, .. } => {
            drifts.push(LockDrift {
                package: key.to_owned(),
                reason: "oci source must include '@sha256:<digest>' under --locked".to_owned(),
            });
        }
        PackageSource::Git { .. } if !spec.rev.as_deref().is_some_and(is_valid_git_commit_sha) => {
            drifts.push(LockDrift {
                package: key.to_owned(),
                reason: "git source must pin a 40-hex commit SHA under --locked".to_owned(),
            });
        }
        PackageSource::Packslip { .. }
        | PackageSource::Oci {
            digest: Some(_), ..
        }
        | PackageSource::Git { .. } => {}
    }
}

fn compare_locked_fields(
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
        PackageSource::Packslip { .. } => spec.version.as_deref(),
        PackageSource::Git { .. } => spec.rev.as_deref(),
        PackageSource::Oci { digest, .. } => digest.as_deref(),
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
}

fn validate_locked_hashes(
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
        PackageSource::Packslip { .. } => {
            if entry.signer.is_none() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "locked packslip package requires a 'signer' pin".to_owned(),
                });
            }
            if entry.archive_sha256.is_none() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "locked packslip package requires 'archive_sha256'".to_owned(),
                });
            }
        }
        PackageSource::Oci { digest, .. } => {
            if digest.is_none() || entry.manifest_digest.is_none() {
                return Err(CoreError::InvalidPin {
                    package: key.to_owned(),
                    reason: "locked oci package requires '@sha256:...' and 'manifest_digest'"
                        .to_owned(),
                });
            }
        }
        PackageSource::Git { .. } => {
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
