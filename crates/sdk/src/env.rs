//! Environment binding resolution, profile merging, and shell formatting.

use std::collections::BTreeMap;
use std::path::PathBuf;

use bok::EnumStr;
use pm_core::EnvMode;
use pm_store::{EnvBinding, active_env_bindings};
use serde::Serialize;

use crate::context::{
    ManifestLookup, PlacementChoice, ProfileTarget, ProjectContext, load_manifest,
};
use crate::error::SdkError;
use crate::workspace::inspect_active_mounts;

/// Shell syntax for environment exports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, EnumStr)]
#[serde(rename_all = "lowercase")]
#[bok(copy)]
pub enum EnvShell {
    /// Nushell `$env.*` assignments.
    Nu,
    /// Fish `set -gx*` assignments.
    Fish,
    /// POSIX shell `export` statements.
    #[default]
    Sh,
    /// Flat JSON map of environment variables to paths.
    Json,
}

/// Whether global profile bindings are merged under project bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumStr)]
#[bok(copy)]
pub enum GlobalProfileMode {
    /// Merge `$XDG_CONFIG_HOME/pm/pm.toml` when present and targeting a
    /// project.
    MergeGlobal,
    /// Export only the active profile's bindings.
    SkipGlobal,
}

/// Resolved environment exports for an active profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvOutcome {
    /// Target shell syntax used for `text`.
    pub shell: EnvShell,
    /// Active symlink root path.
    pub root_dir: PathBuf,
    /// Flattened variable map (`VAR -> path1:path2`).
    pub vars: BTreeMap<String, String>,
    /// Formatted shell snippet or JSON object.
    pub text: String,
}

/// Resolves active projection bindings, optionally merges the global profile,
/// and formats shell output.
///
/// # Errors
///
/// Returns [`SdkError`] if the active or global manifest cannot be read, mount
/// inspection fails, or JSON encoding fails.
pub fn resolve_env(
    ctx: &ProjectContext,
    target: &ProfileTarget,
    placement: PlacementChoice,
    global_mode: GlobalProfileMode,
    shell: EnvShell,
) -> Result<EnvOutcome, SdkError> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let (root_dir, mounts, _) = inspect_active_mounts(ctx, &manifest, placement)?;
    let mut bindings = active_env_bindings(&root_dir, &mounts);

    if !matches!(target, ProfileTarget::Global)
        && global_mode == GlobalProfileMode::MergeGlobal
        && ctx.paths.global_manifest_path().is_file()
    {
        let global_ctx =
            ProjectContext::discover(ProfileTarget::Global, ManifestLookup::RequireExisting)?;
        let global_manifest = load_manifest(&global_ctx.manifest_path)?;
        let (global_root, global_mounts, _) =
            inspect_active_mounts(&global_ctx, &global_manifest, PlacementChoice::FromManifest)?;
        let global_bindings = active_env_bindings(&global_root, &global_mounts);
        bindings = merge_env_bindings(bindings, global_bindings);
    }

    let text = format_env_bindings(&bindings, shell)?;
    let vars = flatten_bindings(&bindings);

    Ok(EnvOutcome {
        shell,
        root_dir,
        vars,
        text,
    })
}

/// Merges global bindings under project ones.
///
/// Project values win on `Set`.
/// On `Append` and `Prepend`, project paths come first with no duplicates.
#[must_use]
pub fn merge_env_bindings(
    mut project: BTreeMap<String, EnvBinding>,
    global: BTreeMap<String, EnvBinding>,
) -> BTreeMap<String, EnvBinding> {
    for (var, global_binding) in global {
        if let Some(proj_binding) = project.get_mut(&var) {
            match proj_binding.mode {
                EnvMode::Set => {}
                EnvMode::Append | EnvMode::Prepend => {
                    for path in global_binding.paths {
                        if !proj_binding.paths.contains(&path) {
                            proj_binding.paths.push(path);
                        }
                    }
                }
            }
        } else {
            project.insert(var, global_binding);
        }
    }
    project
}

/// Formats bindings for `shell` with no hardcoded variable names.
///
/// # Errors
///
/// Returns [`SdkError::Runtime`] if JSON serialization fails.
pub fn format_env_bindings(
    bindings: &BTreeMap<String, EnvBinding>,
    shell: EnvShell,
) -> Result<String, SdkError> {
    match shell {
        EnvShell::Json => {
            let flat = flatten_bindings(bindings);
            serde_json::to_string_pretty(&flat)
                .map_err(|err| SdkError::runtime(format!("failed to encode env JSON: {err}")))
        }
        EnvShell::Sh => {
            let lines: Vec<String> = bindings.values().map(format_sh_binding).collect();
            Ok(lines.join("\n"))
        }
        EnvShell::Nu => {
            let lines: Vec<String> = bindings.values().map(format_nu_binding).collect();
            Ok(lines.join("\n"))
        }
        EnvShell::Fish => {
            let lines: Vec<String> = bindings.values().map(format_fish_binding).collect();
            Ok(lines.join("\n"))
        }
    }
}

/// Flattens structured [`EnvBinding`] rows into colon-joined strings.
#[must_use]
pub fn flatten_bindings(bindings: &BTreeMap<String, EnvBinding>) -> BTreeMap<String, String> {
    bindings
        .iter()
        .map(|(var, binding)| (var.clone(), join_paths(&binding.paths)))
        .collect()
}

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(":")
}

fn format_sh_binding(binding: &EnvBinding) -> String {
    let joined = join_paths(&binding.paths);
    let quoted = quote_posix(&joined);
    match binding.mode {
        EnvMode::Set => format!("export {}={quoted}", binding.var),
        EnvMode::Append => format!(
            r#"export {}="${{{}:+${{{}}}:}}"{quoted}"#,
            binding.var, binding.var, binding.var
        ),
        EnvMode::Prepend => format!(
            r#"export {}={quoted}"${{{}:+:${{{}}}}}""#,
            binding.var, binding.var, binding.var
        ),
    }
}

fn format_nu_binding(binding: &EnvBinding) -> String {
    let arg = if let [single] = binding.paths.as_slice() {
        quote_nushell(&single.display().to_string())
    } else {
        let items: Vec<String> = binding
            .paths
            .iter()
            .map(|path| quote_nushell(&path.display().to_string()))
            .collect();
        format!("[{}]", items.join(", "))
    };
    match binding.mode {
        EnvMode::Set => {
            let joined = quote_nushell(&join_paths(&binding.paths));
            format!("$env.{} = {joined}", binding.var)
        }
        EnvMode::Append => format!(
            "$env.{} = ($env.{}? | default [] | append {arg} | uniq)",
            binding.var, binding.var
        ),
        EnvMode::Prepend => format!(
            "$env.{} = ($env.{}? | default [] | prepend {arg} | uniq)",
            binding.var, binding.var
        ),
    }
}

fn format_fish_binding(binding: &EnvBinding) -> String {
    let quoted_items: Vec<String> = binding
        .paths
        .iter()
        .map(|path| quote_posix(&path.display().to_string()))
        .collect();
    match binding.mode {
        EnvMode::Set => {
            let joined = quote_posix(&join_paths(&binding.paths));
            format!("set -gx {} {joined}", binding.var)
        }
        EnvMode::Append => format!("set -gxa {} {}", binding.var, quoted_items.join(" ")),
        EnvMode::Prepend => format!("set -gxp {} {}", binding.var, quoted_items.join(" ")),
    }
}

fn quote_posix(raw: &str) -> String {
    let escaped = raw.replace('\'', r"'\''");
    format!("'{escaped}'")
}

fn quote_nushell(raw: &str) -> String {
    if !raw.contains('\'') {
        return format!("'{raw}'");
    }
    let escaped = raw.replace('\\', r"\\").replace('"', r#"\""#);
    format!(r#""{escaped}""#)
}

#[cfg(test)]
mod tests;
