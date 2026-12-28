//! `pm.lock` schema, TOML output, and drift checks.

mod drift;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use bok::{Builder, With};
use serde::{Deserialize, Serialize};

use self::drift::{check_locked_source_pin, compare_locked_fields, validate_locked_hashes};
use crate::{
    error::CoreError,
    manifest::{Manifest, PackageSpec},
    projection::normalize_safe_rel_path,
    source::PackageSource,
};

/// Current `pm.lock` schema version.
pub const LOCKFILE_VERSION: u32 = 1;

/// Pinned signer identity for `packslip:` packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedSigner {
    /// Signer scheme (`sigstore-oidc` or `sigstore-key`).
    pub scheme: String,
    /// OIDC issuer URL for keyless bundles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Cert identity URI or minisign key ID.
    pub key_id: String,
    /// True if updates must stay on the same workflow.
    #[serde(default)]
    pub pin_workflow: bool,
    /// Forge repo ID from the cert, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    /// Project name recorded in the verified statement (tracks renames).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_project: Option<String>,
    /// Signer fingerprint (`ps1_...` for keyless or minisign key fingerprint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Who attested the release (`vendor` or `repackager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_by: Option<String>,
    /// Highest verified `releases/v1` list sequence number, when used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_sequence: Option<u64>,
}

impl LockedSigner {
    /// Creates a minimal signer pin with optional metadata fields unset.
    #[must_use]
    pub const fn new(scheme: String, key_id: String) -> Self {
        Self {
            scheme,
            issuer: None,
            key_id,
            pin_workflow: false,
            repository_id: None,
            signed_project: None,
            fingerprint: None,
            attested_by: None,
            list_sequence: None,
        }
    }
}

/// One locked package under `[packages.<key>]` in `pm.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Builder, With)]
#[serde(deny_unknown_fields)]
#[bok(builder(except(strip_prefix)), with(except(strip_prefix)))]
pub struct LockedPackage {
    /// Upstream source string.
    pub source: String,
    /// Release version, 40-hex Git SHA, or OCI digest.
    pub version: String,
    /// Projection name.
    pub projection: String,
    /// Relative mount path under `<root>/<projection.dir>/`.
    pub mount: String,
    /// Resource name, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Subpath inside the store tree, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    /// Subpath derived from a verified `packslip:` `archive` or `repo`
    /// resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_subpath: Option<String>,
    /// Strip top folder flag from `pm.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<bool>,
    /// Signer pin (required for `packslip:` sources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<LockedSigner>,
    /// Archive or asset SHA-256 hash (64 lowercase hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    /// Pinned 40-hex source commit SHA for `repo`-backed `packslip:` resources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    /// OCI manifest digest (`sha256:<64-hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// BLAKE3 hash of the read-only store tree.
    pub tree_blake3: String,
    /// Sorted child package keys from this package's `pm.toml`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[bok(default)]
    pub dependencies: Vec<String>,
}

impl LockedPackage {
    /// Overrides the optional `strip_prefix` setting (`Some(false)` keeps the
    /// top-level folder).
    #[must_use]
    pub const fn with_strip_prefix(mut self, strip_prefix: Option<bool>) -> Self {
        self.strip_prefix = strip_prefix;
        self
    }

    /// Returns true if extract strips one top folder.
    #[must_use]
    pub fn should_strip_prefix(&self) -> bool {
        self.strip_prefix.unwrap_or(true)
    }

    /// Combines any `packslip:` resource subpath and declared `subpath`.
    #[must_use]
    pub fn effective_subpath(&self) -> Option<String> {
        match (self.resource_subpath.as_deref(), self.subpath.as_deref()) {
            (Some(base), Some(extra)) => {
                let b = base.trim_matches('/');
                let e = extra.trim_matches('/');
                if b.is_empty() {
                    (!e.is_empty()).then(|| e.to_owned())
                } else if e.is_empty() {
                    Some(b.to_owned())
                } else {
                    Some(format!("{b}/{e}"))
                }
            }
            (Some(base), None) => Some(base.trim_matches('/').to_owned()).filter(|s| !s.is_empty()),
            (None, Some(extra)) => {
                Some(extra.trim_matches('/').to_owned()).filter(|s| !s.is_empty())
            }
            (None, None) => None,
        }
    }
}

/// Sorted `pm.lock` file keyed by package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    /// File version (must match [`LOCKFILE_VERSION`]).
    pub version: u32,
    /// Locked packages sorted by key.
    #[serde(default)]
    pub packages: BTreeMap<String, LockedPackage>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

/// One mismatch between `pm.toml` and `pm.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDrift {
    /// Package key that drifted.
    pub package: String,
    /// Plain reason for the drift.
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

    /// Parses and checks a `pm.lock` string.
    ///
    /// # Errors
    ///
    /// Fails on bad TOML, wrong version, bad hashes, or mount clashes.
    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let lockfile: Self = toml::from_str(input).map_err(CoreError::LockfileParse)?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Checks version, hashes, sources, paths, and mounts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] on the first bad field or mount clash.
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

            if let Some(subpath) = &entry.resource_subpath {
                normalize_safe_rel_path(subpath).map_err(|reason| {
                    CoreError::InvalidRelativePath {
                        package: key.clone(),
                        field: "resource_subpath",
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

    /// Writes this lockfile as sorted TOML.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::TomlEncode`] on encode failure.
    pub fn to_toml_string(&self) -> Result<String, CoreError> {
        let mut normalized = self.clone();
        for entry in normalized.packages.values_mut() {
            entry.dependencies.sort();
            entry.dependencies.dedup();
        }
        toml::to_string_pretty(&normalized).map_err(CoreError::TomlEncode)
    }

    /// Checks that `manifest` matches this lockfile with no drift.
    /// Also checks that all `git:` and `oci:` sources are pinned.
    ///
    /// # Errors
    ///
    /// Returns all [`LockDrift`] items when `pm.lock` is stale or incomplete.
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
