//! Shell tab completions for names in `pm.toml` and `pm.lock`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::{env, fs};

use ctl_core::completion::{ArgValueCompleter, CompletionCandidate, candidate, value_completer};
use pm_core::{Lockfile, Manifest, Projection, ProjectionRegistry};

use crate::context::{ProfileTarget, ProjectContext};

/// Lists preset and custom projection names.
pub(crate) fn projection_completer() -> ArgValueCompleter {
    value_completer(complete_projections)
}

/// Lists package keys in `pm.toml` and `pm.lock`.
pub(crate) fn package_completer() -> ArgValueCompleter {
    value_completer(complete_packages)
}

fn complete_projections(prefix: &str) -> Vec<CompletionCandidate> {
    let registry = completion_context()
        .and_then(|ctx| load_manifest_at(&ctx.manifest_path))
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

    if let Some(ctx) = completion_context() {
        if let Some(lockfile) = load_lockfile_at(&ctx.lock_path) {
            for (key, locked) in lockfile.packages {
                entries.insert(key, locked.projection);
            }
        }
        if let Some(manifest) = load_manifest_at(&ctx.manifest_path) {
            for (key, spec) in manifest.packages {
                entries.insert(key, spec.projection);
            }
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

fn completion_context() -> Option<ProjectContext> {
    let args: Vec<OsString> = env::args_os().collect();
    let target = resolve_profile_target(&args);
    ProjectContext::discover(target).ok()
}

fn resolve_profile_target(args: &[OsString]) -> ProfileTarget {
    let partial = args
        .iter()
        .position(|arg| arg == "--")
        .map_or(args, |sep| &args[sep.saturating_add(1)..]);

    let mut global = false;
    let mut manifest: Option<PathBuf> = None;
    let mut iter = partial.iter().skip(1);

    while let Some(arg) = iter.next() {
        if arg == "-g" || arg == "--global" {
            global = true;
            continue;
        }
        if arg == "--manifest" {
            if let Some(value) = iter.next() {
                manifest = Some(PathBuf::from(value));
            }
            continue;
        }
        if let Some(rest) = arg.to_str().and_then(|raw| raw.strip_prefix("--manifest=")) {
            manifest = Some(PathBuf::from(rest));
        }
    }

    if global {
        return ProfileTarget::Global;
    }
    if manifest.is_some() {
        return ProfileTarget::Project(manifest);
    }
    if is_env_flag_true("PM_GLOBAL") {
        return ProfileTarget::Global;
    }
    let env_manifest = env::var_os("PM_MANIFEST")
        .filter(|val| !val.is_empty())
        .map(PathBuf::from);
    ProfileTarget::Project(env_manifest)
}

fn is_env_flag_true(name: &str) -> bool {
    env::var(name).is_ok_and(|raw| {
        let trimmed = raw.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    })
}

fn load_manifest_at(path: &Path) -> Option<Manifest> {
    let raw = fs::read_to_string(path).ok()?;
    Manifest::parse(&raw).ok()
}

fn load_lockfile_at(path: &Path) -> Option<Lockfile> {
    let raw = fs::read_to_string(path).ok()?;
    Lockfile::parse(&raw).ok()
}
