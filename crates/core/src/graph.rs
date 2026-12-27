//! Graph resolver for nested `pm.toml` files.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::CoreError;
use crate::manifest::{Manifest, PackageSpec};
use crate::projection::{Projection, ProjectionRegistry, normalize_safe_rel_path};
use crate::source::PackageSource;

/// One package node in the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    /// Package key.
    pub key: String,
    /// Parsed source.
    pub source: PackageSource,
    /// Source string.
    pub raw_source: String,
    /// Package version.
    pub version: Option<String>,
    /// Git commit SHA.
    pub rev: Option<String>,
    /// Target [`Projection`].
    pub projection: Projection,
    /// Relative mount path under `<root>/<projection.dir>/`.
    pub mount: String,
    /// Resource name.
    pub resource: Option<String>,
    /// Subpath inside the store tree.
    pub subpath: Option<String>,
    /// Strip top folder flag from `pm.toml`.
    pub strip_prefix: Option<bool>,
    /// Optional keyless `packslip` signer fingerprint pin (`ps1_...`).
    pub fingerprint: Option<String>,
    /// Optional minisign public key pin for `sigstore-key` `packslip` bundles.
    pub pubkey: Option<String>,
    /// Direct child keys from this package's `pm.toml`.
    pub dependencies: Vec<String>,
    /// Parent keys that need this package.
    pub requested_by: Vec<String>,
}

impl ResolvedPackage {
    /// Returns true if extract strips one top folder.
    #[must_use]
    pub fn should_strip_prefix(&self) -> bool {
        self.strip_prefix.unwrap_or(true)
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.source == other.source
            && self.version == other.version
            && self.rev == other.rev
            && self.projection == other.projection
            && self.mount == other.mount
            && self.resource == other.resource
            && self.subpath == other.subpath
            && self.should_strip_prefix() == other.should_strip_prefix()
            && self.fingerprint == other.fingerprint
            && self.pubkey == other.pubkey
    }
}

/// Full package graph with merged projections and install order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGraph {
    /// Merged projection map from root and child files.
    pub projections: ProjectionRegistry,
    /// All packages in key order.
    pub packages: BTreeMap<String, ResolvedPackage>,
    /// Install order with child packages first.
    pub order: Vec<String>,
}

/// Resolves `root` and child `pm.toml` files via `load_nested`.
///
/// `load_nested` runs once per package in key order.
/// It returns `Ok(Some(manifest))` when a package has a `pm.toml`.
///
/// # Errors
///
/// Returns [`CoreError`] when a manifest is bad or has a cycle.
/// Also fails on mount clashes or version conflicts.
pub fn resolve_graph<F>(root: &Manifest, mut load_nested: F) -> Result<ResolvedGraph, CoreError>
where
    F: FnMut(&ResolvedPackage) -> Result<Option<Manifest>, CoreError>,
{
    root.validate()?;
    let mut state = ResolverState {
        projections: root.projection_registry()?,
        packages: BTreeMap::new(),
        claimed_mounts: BTreeMap::new(),
        visiting: Vec::new(),
        visited: BTreeSet::new(),
        order: Vec::new(),
    };

    for (key, spec) in &root.packages {
        state.visit_package("<root>", key, spec, &mut load_nested)?;
    }

    for pkg in state.packages.values_mut() {
        pkg.dependencies.sort();
        pkg.dependencies.dedup();
        pkg.requested_by.sort();
        pkg.requested_by.dedup();
    }

    Ok(ResolvedGraph {
        projections: state.projections,
        packages: state.packages,
        order: state.order,
    })
}

struct ResolverState {
    projections: ProjectionRegistry,
    packages: BTreeMap<String, ResolvedPackage>,
    claimed_mounts: BTreeMap<(String, String), String>,
    visiting: Vec<String>,
    visited: BTreeSet<String>,
    order: Vec<String>,
}

impl ResolverState {
    fn visit_package<F>(
        &mut self,
        requester: &str,
        key: &str,
        spec: &PackageSpec,
        load_nested: &mut F,
    ) -> Result<(), CoreError>
    where
        F: FnMut(&ResolvedPackage) -> Result<Option<Manifest>, CoreError>,
    {
        if let Some(cycle_start) = self.visiting.iter().position(|item| item == key) {
            let mut chain: Vec<&str> = self
                .visiting
                .get(cycle_start..)
                .unwrap_or_default()
                .iter()
                .map(String::as_str)
                .collect();
            chain.push(key);
            return Err(CoreError::DependencyCycle {
                cycle: chain.join(" -> "),
            });
        }

        let candidate = self.build_resolved(key, spec, requester)?;

        if let Some(existing) = self.packages.get_mut(key) {
            if !existing.same_identity(&candidate) {
                return Err(CoreError::NestedConflict {
                    package: key.to_owned(),
                    requester: requester.to_owned(),
                    reason: describe_mismatch(existing, &candidate),
                });
            }
            existing.requested_by.push(requester.to_owned());
            return Ok(());
        }

        let mount_key = (candidate.projection.name.clone(), candidate.mount.clone());
        if let Some(existing_key) = self.claimed_mounts.get(&mount_key) {
            return Err(CoreError::MountConflict {
                projection: candidate.projection.name,
                mount: candidate.mount,
                first: existing_key.clone(),
                second: key.to_owned(),
            });
        }

        self.claimed_mounts.insert(mount_key, key.to_owned());
        self.packages.insert(key.to_owned(), candidate.clone());
        self.visiting.push(key.to_owned());

        let nested = load_nested(&candidate)?;
        let mut child_keys = Vec::new();
        if let Some(nested_manifest) = nested {
            nested_manifest.validate()?;
            let nested_registry = nested_manifest.projection_registry()?;
            for (_, proj) in nested_registry.iter() {
                self.projections.merge_checked(proj)?;
            }
            for (child_key, child_spec) in &nested_manifest.packages {
                child_keys.push(child_key.clone());
                self.visit_package(key, child_key, child_spec, load_nested)?;
            }
        }

        let _ = self.visiting.pop();
        if let Some(entry) = self.packages.get_mut(key) {
            entry.dependencies = child_keys;
        }
        if self.visited.insert(key.to_owned()) {
            self.order.push(key.to_owned());
        }

        Ok(())
    }

    fn build_resolved(
        &self,
        key: &str,
        spec: &PackageSpec,
        requester: &str,
    ) -> Result<ResolvedPackage, CoreError> {
        let projection =
            self.projections
                .get(&spec.projection)
                .ok_or_else(|| CoreError::UnknownProjection {
                    package: key.to_owned(),
                    projection: spec.projection.clone(),
                })?;
        let source = PackageSource::parse(key, &spec.source)?;
        let raw_mount = spec.effective_mount(key);
        let mount = normalize_safe_rel_path(raw_mount).map_err(|reason| {
            CoreError::InvalidRelativePath {
                package: key.to_owned(),
                field: "mount",
                path: raw_mount.to_owned(),
                reason: reason.to_owned(),
            }
        })?;
        let subpath = spec
            .subpath
            .as_deref()
            .map(|raw| {
                normalize_safe_rel_path(raw).map_err(|reason| CoreError::InvalidRelativePath {
                    package: key.to_owned(),
                    field: "subpath",
                    path: raw.to_owned(),
                    reason: reason.to_owned(),
                })
            })
            .transpose()?;

        Ok(ResolvedPackage {
            key: key.to_owned(),
            raw_source: source.as_canonical_string(),
            source,
            version: spec.version.clone(),
            rev: spec.rev.clone(),
            projection: projection.clone(),
            mount,
            resource: spec.resource.clone(),
            subpath,
            strip_prefix: spec.strip_prefix,
            fingerprint: spec.fingerprint.clone(),
            pubkey: spec.pubkey.clone(),
            dependencies: Vec::new(),
            requested_by: vec![requester.to_owned()],
        })
    }
}

fn describe_mismatch(existing: &ResolvedPackage, candidate: &ResolvedPackage) -> String {
    if existing.source != candidate.source {
        return format!(
            "source '{}' conflicts with '{}'",
            candidate.raw_source, existing.raw_source
        );
    }
    if existing.version != candidate.version {
        return format!(
            "version {:?} conflicts with {:?}",
            candidate.version, existing.version
        );
    }
    if existing.rev != candidate.rev {
        return format!("rev {:?} conflicts with {:?}", candidate.rev, existing.rev);
    }
    if existing.projection != candidate.projection || existing.mount != candidate.mount {
        return format!(
            "projection/mount '{}/{}' conflicts with '{}/{}'",
            candidate.projection.name, candidate.mount, existing.projection.name, existing.mount
        );
    }
    "resource, subpath, or strip_prefix differs from earlier requirement".to_owned()
}
