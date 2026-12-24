//! `pm env` shell output, shell detection, and profile merging.

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::path::PathBuf;

use anyhow::Result;
use ctl_core::shell::Shell;
use pm_core::EnvMode;
use pm_store::{EnvBinding, active_env_bindings};

use crate::cli::{EnvArgs, EnvShell};
use crate::context::{
    ManifestLookup, PlacementChoice, ProfileTarget, ProjectContext, load_manifest, runtime_error,
};
use crate::presentation::EnvReport;
use crate::workspace::inspect_active_mounts;

/// Detects the default [`EnvShell`] when `--shell` is omitted.
#[must_use]
pub(crate) const fn detect_env_shell(
    nu_version: Option<&OsStr>,
    running: Option<Shell>,
) -> EnvShell {
    if nu_version.is_some() {
        return EnvShell::Nu;
    }
    match running {
        Some(Shell::Fish) => EnvShell::Fish,
        Some(Shell::Bash | Shell::Zsh | Shell::PowerShell | Shell::Elvish) | None => EnvShell::Sh,
    }
}

/// Gets active bindings, merges the global profile, and prints shell exports.
pub(crate) fn run_env(
    ctx: &ProjectContext,
    target: &ProfileTarget,
    args: &EnvArgs,
) -> Result<EnvReport> {
    let manifest = load_manifest(&ctx.manifest_path)?;
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let (root_dir, mounts, _) = inspect_active_mounts(ctx, &manifest, placement)?;
    let mut bindings = active_env_bindings(&root_dir, &mounts);

    if !matches!(target, ProfileTarget::Global)
        && !args.no_global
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

    let shell = args.shell.unwrap_or_else(|| {
        let nu_version = env::var_os("NU_VERSION");
        detect_env_shell(nu_version.as_deref(), Shell::resolved_running())
    });
    let text = format_env_bindings(&bindings, shell)?;
    let vars = flatten_bindings(&bindings);

    Ok(EnvReport {
        shell,
        root_dir: root_dir.display().to_string(),
        vars,
        text,
    })
}

/// Merges global bindings under project ones.
///
/// Project values win on `Set`.
/// On `Append` and `Prepend`, project paths come first with no duplicates.
#[must_use]
pub(crate) fn merge_env_bindings(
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
pub(crate) fn format_env_bindings(
    bindings: &BTreeMap<String, EnvBinding>,
    shell: EnvShell,
) -> Result<String> {
    match shell {
        EnvShell::Json => {
            let flat = flatten_bindings(bindings);
            serde_json::to_string_pretty(&flat)
                .map_err(|err| runtime_error(format!("failed to encode env JSON: {err}")))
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

fn flatten_bindings(bindings: &BTreeMap<String, EnvBinding>) -> BTreeMap<String, String> {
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
