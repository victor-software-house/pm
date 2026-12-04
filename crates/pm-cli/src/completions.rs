//! Dynamic shell completion providers for projections and package keys.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs};

use ctl_core::completion::{ArgValueCompleter, CompletionCandidate, candidate, value_completer};
use pm_core::{Lockfile, Manifest, Projection, ProjectionRegistry};

/// Completes built-in and manifest-declared projection names.
pub(crate) fn projection_completer() -> ArgValueCompleter {
    value_completer(complete_projections)
}

/// Completes package keys declared in `pm.toml` or locked in `pm.lock`.
pub(crate) fn package_completer() -> ArgValueCompleter {
    value_completer(complete_packages)
}

fn complete_projections(prefix: &str) -> Vec<CompletionCandidate> {
    let registry = load_cwd_manifest()
        .and_then(|manifest| manifest.projection_registry().ok())
        .unwrap_or_else(ProjectionRegistry::with_builtins);

    registry
        .iter()
        .filter(|(name, _)| name.starts_with(prefix))
        .map(|(name, projection)| {
            let help = projection_help(projection);
            candidate(name, Some(&help))
        })
        .collect()
}

fn complete_packages(prefix: &str) -> Vec<CompletionCandidate> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();

    if let Some(lockfile) = load_cwd_lockfile() {
        for (key, locked) in lockfile.packages {
            entries.insert(key, locked.projection);
        }
    }
    if let Some(manifest) = load_cwd_manifest() {
        for (key, spec) in manifest.packages {
            entries.insert(key, spec.projection);
        }
    }

    entries
        .into_iter()
        .filter(|(key, _)| key.starts_with(prefix))
        .map(|(key, projection)| candidate(key, Some(&projection)))
        .collect()
}

fn projection_help(projection: &Projection) -> String {
    projection.env_var.as_deref().map_or_else(
        || projection.dir.clone(),
        |var| format!("{var} ({})", projection.dir),
    )
}

fn load_cwd_manifest() -> Option<Manifest> {
    let path = cwd_file("pm.toml")?;
    let raw = fs::read_to_string(path).ok()?;
    Manifest::parse(&raw).ok()
}

fn load_cwd_lockfile() -> Option<Lockfile> {
    let path = cwd_file("pm.lock")?;
    let raw = fs::read_to_string(path).ok()?;
    Lockfile::parse(&raw).ok()
}

fn cwd_file(name: &str) -> Option<PathBuf> {
    env::current_dir()
        .ok()
        .map(|dir| dir.join(Path::new(name)))
        .filter(|path| path.is_file())
}
