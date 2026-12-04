//! Sans-IO recursive manifest graph resolution and conflict detection.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::CoreError;
use crate::manifest::{Manifest, PackageSpec};
use crate::projection::{Projection, ProjectionRegistry, normalize_safe_rel_path};
use crate::source::PackageSource;

/// One resolved package node in the flattened dependency graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    /// Package key.
    pub key: String,
    /// Parsed source origin.
    pub source: PackageSource,
    /// Canonical source string.
    pub raw_source: String,
    /// Declared version (for `packslip:` / optional `oci:`).
    pub version: Option<String>,
    /// Declared Git revision (for `git:`).
    pub rev: Option<String>,
    /// Resolved target [`Projection`].
    pub projection: Projection,
    /// Normalized relative mount path under `<root>/<projection.dir>/`.
    pub mount: String,
    /// Optional explicit resource selector.
    pub resource: Option<String>,
    /// Optional relative subpath inside the store tree.
    pub subpath: Option<String>,
    /// Explicit `strip_prefix` setting from manifest, if provided.
    pub strip_prefix: Option<bool>,
    /// Sorted direct nested dependency keys declared by this package's
    /// `pm.toml`.
    pub dependencies: Vec<String>,
    /// Sorted parent keys (`"<root>"` for top-level manifest entries).
    pub requested_by: Vec<String>,
}

impl ResolvedPackage {
    /// Returns whether archive extraction strips one shared top folder.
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
    }
}

/// Complete resolved dependency graph with merged projections and topological
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGraph {
    /// Effective projection registry merged across root and nested manifests.
    pub projections: ProjectionRegistry,
    /// All resolved packages sorted by key.
    pub packages: BTreeMap<String, ResolvedPackage>,
    /// Topological installation order (dependencies before dependents).
    pub order: Vec<String>,
}

/// Resolves `root` and any nested `pm.toml` manifests returned by
/// `load_nested`.
///
/// `load_nested` is invoked once per newly discovered package in deterministic
/// key order and returns `Ok(Some(nested_manifest))` when that package carries
/// its own `pm.toml`, or `Ok(None)` otherwise.
///
/// # Errors
///
/// Returns [`CoreError`] when any manifest is invalid, two packages claim the
/// same `(projection, mount)` with incompatible specs, a nested package
/// conflicts on version/source/pin, or a dependency cycle exists.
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
            let mut chain: Vec<&str> = self.visiting[cycle_start..]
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
