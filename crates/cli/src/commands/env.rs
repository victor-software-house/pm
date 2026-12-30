//! `pm env` shell detection and thin delegation to `pm-sdk`.

#[cfg(test)]
mod tests;

use std::{env, ffi::OsStr};

use anyhow::Result;
use ctl_core::shell::Shell;
use pm_sdk::{
    EnvShell as SdkEnvShell, GlobalProfileMode, PlacementChoice, ProfileTarget, ProjectContext,
    resolve_env,
};

use crate::{
    cli::{EnvArgs, EnvShell},
    diagnostic::from_sdk_error,
    presentation::EnvReport,
};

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
    let placement = if args.local {
        PlacementChoice::ForceLocal
    } else {
        PlacementChoice::FromManifest
    };
    let global_mode = if args.no_global {
        GlobalProfileMode::SkipGlobal
    } else {
        GlobalProfileMode::MergeGlobal
    };
    let shell = args.shell.unwrap_or_else(|| {
        let nu_version = env::var_os("NU_VERSION");
        detect_env_shell(nu_version.as_deref(), Shell::resolved_running())
    });
    let sdk_shell = match shell {
        EnvShell::Nu => SdkEnvShell::Nu,
        EnvShell::Fish => SdkEnvShell::Fish,
        EnvShell::Sh => SdkEnvShell::Sh,
        EnvShell::Json => SdkEnvShell::Json,
    };

    let outcome =
        resolve_env(ctx, target, placement, global_mode, sdk_shell).map_err(from_sdk_error)?;
    Ok(EnvReport {
        shell,
        root_dir: outcome.root_dir.display().to_string(),
        vars: outcome.vars,
        text: outcome.text,
    })
}
