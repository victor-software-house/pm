//! Graph resolver for nested `pm.toml` files.

use std::collections::{BTreeMap, BTreeSet};

use bok::{Builder, With};

use crate::{
    error::CoreError,
    manifest::{Manifest, PackageSpec, is_floating_packslip_version},
    projection::{Projection, ProjectionRegistry, normalize_safe_rel_path},
    source::PackageSource,
};

/// One package node in the graph.
#[derive(Debug, Clone, PartialEq, Eq, Builder, With)]
#[bok(builder(except(strip_prefix)), with(except(strip_prefix)))]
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
    #[bok(default)]
    pub dependencies: Vec<String>,
    /// Parent keys that need this package.
    #[bok(default)]
    pub requested_by: Vec<String>,
}

impl ResolvedPackage {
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

    fn same_identity(&self, other: &Self) -> bool {
        let same_version = self.version.as_deref().map(str::trim)
            == other.version.as_deref().map(str::trim)
            || (matches!(self.source, PackageSource::Packslip { project: _ })
                && is_floating_packslip_version(self.version.as_deref())
                && is_floating_packslip_version(other.version.as_deref()));
        self.source == other.source
            && same_version
            && self.rev.as_deref().map(str::trim) == other.rev.as_deref().map(str::trim)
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
        graph: ResolvedGraph {
            projections: root.projection_registry()?,
            packages: BTreeMap::new(),
            order: Vec::new(),
        },
        claimed_mounts: BTreeMap::new(),
        visiting: Vec::new(),
        visited: BTreeSet::new(),
    };

    for (key, spec) in &root.packages {
        state.visit_package("<root>", key, spec, &mut load_nested)?;
    }

    for pkg in state.graph.packages.values_mut() {
        pkg.dependencies.sort();
        pkg.dependencies.dedup();
        pkg.requested_by.sort();
        pkg.requested_by.dedup();
    }

    Ok(state.graph)
}

struct ResolverState {
    graph: ResolvedGraph,
    claimed_mounts: BTreeMap<(String, String), String>,
    visiting: Vec<String>,
    visited: BTreeSet<String>,
}

impl ResolverState {
    fn check_cycle(&self, key: &str) -> Result<(), CoreError> {
        let Some(cycle_start) = self.visiting.iter().position(|item| item == key) else {
            return Ok(());
        };
        let mut chain: Vec<&str> = self
            .visiting
            .get(cycle_start..)
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .collect();
        chain.push(key);
        Err(CoreError::DependencyCycle {
            cycle: chain.join(" -> "),
        })
    }

    fn claim_mount(&mut self, key: &str, candidate: &ResolvedPackage) -> Result<(), CoreError> {
        let mount_key = (candidate.projection.name.clone(), candidate.mount.clone());
        if let Some(existing_key) = self.claimed_mounts.get(&mount_key) {
            return Err(CoreError::MountConflict {
                projection: candidate.projection.name.clone(),
                mount: candidate.mount.clone(),
                first: existing_key.clone(),
                second: key.to_owned(),
            });
        }
        self.claimed_mounts.insert(mount_key, key.to_owned());
        Ok(())
    }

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
        self.check_cycle(key)?;
        let candidate = self.build_resolved(key, spec, requester)?;

        if let Some(existing) = self.graph.packages.get_mut(key) {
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

        self.claim_mount(key, &candidate)?;
        self.graph
            .packages
            .insert(key.to_owned(), candidate.clone());
        self.visiting.push(key.to_owned());

        let nested = load_nested(&candidate)?;
        let mut child_keys = Vec::new();
        if let Some(nested_manifest) = nested {
            nested_manifest.validate()?;
            let nested_registry = nested_manifest.projection_registry()?;
            for (_, proj) in nested_registry.iter() {
                self.graph.projections.merge_checked(proj)?;
            }
            for (child_key, child_spec) in &nested_manifest.packages {
                child_keys.push(child_key.clone());
                self.visit_package(key, child_key, child_spec, load_nested)?;
            }
        }

        let _ = self.visiting.pop();
        if let Some(entry) = self.graph.packages.get_mut(key) {
            entry.dependencies = child_keys;
        }
        if self.visited.insert(key.to_owned()) {
            self.graph.order.push(key.to_owned());
        }

        Ok(())
    }

    fn build_resolved(
        &self,
        key: &str,
        spec: &PackageSpec,
        requester: &str,
    ) -> Result<ResolvedPackage, CoreError> {
        let projection = self
            .graph
            .projections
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

        Ok(ResolvedPackage::builder()
            .key(key.to_owned())
            .raw_source(source.as_canonical_string())
            .source(source)
            .maybe_version(spec.version.clone())
            .maybe_rev(spec.rev.clone())
            .projection(projection.clone())
            .mount(mount)
            .maybe_resource(spec.resource.clone())
            .maybe_subpath(subpath)
            .maybe_fingerprint(spec.fingerprint.clone())
            .maybe_pubkey(spec.pubkey.clone())
            .requested_by(vec![requester.to_owned()])
            .build()
            .with_strip_prefix(spec.strip_prefix))
    }
}

fn describe_mismatch(existing: &ResolvedPackage, candidate: &ResolvedPackage) -> String {
    match (
        existing.source != candidate.source,
        existing.version != candidate.version,
        existing.rev != candidate.rev,
        existing.projection != candidate.projection || existing.mount != candidate.mount,
    ) {
        (true, _, _, _) => format!(
            "source '{}' conflicts with '{}'",
            candidate.raw_source, existing.raw_source
        ),
        (false, true, _, _) => format!(
            "version {:?} conflicts with {:?}",
            candidate.version, existing.version
        ),
        (false, false, true, _) => {
            format!("rev {:?} conflicts with {:?}", candidate.rev, existing.rev)
        }
        (false, false, false, true) => format!(
            "projection/mount '{}/{}' conflicts with '{}/{}'",
            candidate.projection.name, candidate.mount, existing.projection.name, existing.mount
        ),
        (false, false, false, false) => {
            "resource, subpath, or strip_prefix differs from earlier requirement".to_owned()
        }
    }
}
