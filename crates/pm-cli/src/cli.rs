//! Clap command grammar for `pm`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum, ValueHint};
use ctl_core::completion::CompletionCommand;
use ctl_core::prelude::{DryRunArgs, EnvPrefix as _, OutputArgs};
use serde::Serialize;

use crate::completions::{package_completer, projection_completer};

/// Signed, locked package manager for non-binary assets.
#[derive(Debug, Parser)]
#[command(
    version,
    about = "Signed, locked package manager for non-binary assets",
    arg_required_else_help = true,
    env_prefix = "PM"
)]
pub(crate) struct Cli {
    /// Output format, color, quiet, and stream options shared by every command.
    #[command(flatten)]
    pub(crate) output: OutputArgs,
    /// Target the global profile under `$XDG_CONFIG_HOME/pm/`.
    #[arg(short = 'g', long, global = true, conflicts_with = "manifest")]
    pub(crate) global: bool,
    /// Explicit path to `pm.toml`.
    #[arg(long, global = true, value_name = "PATH", value_hint = ValueHint::FilePath)]
    pub(crate) manifest: Option<PathBuf>,
    /// Command to execute.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Top-level `pm` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Create a starter `pm.toml` manifest.
    Init(InitArgs),
    /// Resolve `pm.toml` and nested manifests, verify signatures and hashes,
    /// and write `pm.lock`.
    Lock,
    /// Fill the store and rebuild symlink roots.
    Sync(SyncArgs),
    /// Add a package to `pm.toml`, lock it, and sync roots.
    Add(AddArgs),
    /// Remove a package from `pm.toml`, re-lock, and rebuild roots.
    Remove(RemoveArgs),
    /// Check upstream for newer package versions or commits.
    Outdated(OutdatedArgs),
    /// Update packages to newer upstream versions or commits.
    Update(UpdateArgs),
    /// Print `env_var` exports for active projections.
    Env(EnvArgs),
    /// Print the active root, a projection directory, or a mounted package
    /// path.
    Path(PathArgs),
    /// Show locked packages, projections, mounts, versions, and store state.
    List,
    /// Re-hash store trees and verify them against `pm.lock`.
    Verify,
    /// Inspect or clean the global store.
    Store(StoreArgs),
    /// Print shell completion scripts.
    #[command(flatten)]
    Completion(CompletionCommand),
}

/// Arguments for `pm init`.
#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// Write the manifest at `.config/pm.toml` instead of `pm.toml`.
    #[arg(long)]
    pub(crate) config_dir: bool,
    /// Set `layout = "local"` in the generated manifest.
    #[arg(long)]
    pub(crate) local: bool,
    /// Overwrite an existing manifest file.
    #[arg(long)]
    pub(crate) force: bool,
}

/// Arguments for `pm sync`.
#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap CLI flags map directly to boolean options"
)]
pub(crate) struct SyncArgs {
    /// Require `pm.lock` to match `pm.toml` with zero drift and fail if
    /// unpinned.
    #[arg(long)]
    pub(crate) locked: bool,
    /// Disable network access and read only the local store.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Materialize symlinks under `<project-root>/.pm/` instead of state dir.
    #[arg(long)]
    pub(crate) local: bool,
    /// Check lockfile, store trees, and symlinks without writing or network.
    #[arg(long)]
    pub(crate) check: bool,
}

/// Arguments for `pm outdated`.
#[derive(Debug, Args)]
pub(crate) struct OutdatedArgs {
    /// Package keys to check (checks all declared packages when omitted).
    #[arg(add = package_completer())]
    pub(crate) packages: Vec<String>,
    /// Exit non-zero if any checked package is outdated.
    #[arg(long)]
    pub(crate) check: bool,
}

/// Arguments for `pm update`.
#[derive(Debug, Args)]
pub(crate) struct UpdateArgs {
    /// Package keys to update (updates all declared packages when omitted).
    #[arg(add = package_completer())]
    pub(crate) packages: Vec<String>,
    /// Preview updates without modifying `pm.toml`, `pm.lock`, or roots.
    #[command(flatten)]
    pub(crate) dry_run: DryRunArgs,
    /// Materialize symlinks under `<project-root>/.pm/` after updating.
    #[arg(long)]
    pub(crate) local: bool,
}

/// Arguments for `pm add`.
#[derive(Debug, Args)]
pub(crate) struct AddArgs {
    /// Upstream source (`packslip:...`, `oci:...`, or `git:...`).
    pub(crate) source: String,
    /// Target projection name (preset or `[projections.<name>]`).
    #[arg(long, add = projection_completer())]
    pub(crate) projection: String,
    /// Manifest key under `[packages.<name>]` (inferred when omitted).
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Pinned release version (required for `packslip:`).
    #[arg(long)]
    pub(crate) version: Option<String>,
    /// Git commit SHA or ref (for `git:` sources).
    #[arg(long)]
    pub(crate) rev: Option<String>,
    /// Mount path under `<root>/<projection.dir>/`.
    #[arg(long)]
    pub(crate) mount: Option<String>,
    /// Explicit resource identity inside a `packslip:` bundle.
    #[arg(long)]
    pub(crate) resource: Option<String>,
    /// Subpath inside the extracted store tree.
    #[arg(long)]
    pub(crate) subpath: Option<String>,
    /// Keyless signer fingerprint pre-pin (`ps1_...`).
    #[arg(long)]
    pub(crate) fingerprint: Option<String>,
    /// Minisign public key pre-pin for `sigstore-key` bundles.
    #[arg(long)]
    pub(crate) pubkey: Option<String>,
    /// Keep the top-level archive folder instead of stripping it.
    #[arg(long)]
    pub(crate) no_strip_prefix: bool,
    /// Materialize symlinks under `<project-root>/.pm/` after adding.
    #[arg(long)]
    pub(crate) local: bool,
}

/// Arguments for `pm remove`.
#[derive(Debug, Args)]
pub(crate) struct RemoveArgs {
    /// Package key under `[packages.<name>]` to remove.
    #[arg(add = package_completer())]
    pub(crate) name: String,
    /// Materialize symlinks under `<project-root>/.pm/` after removing.
    #[arg(long)]
    pub(crate) local: bool,
}

/// Shell syntax for `pm env`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum EnvShell {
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

/// Arguments for `pm env`.
#[derive(Debug, Args)]
pub(crate) struct EnvArgs {
    /// Target shell or JSON format (`nu`, `fish`, `sh`, or `json`).
    #[arg(long, value_enum)]
    pub(crate) shell: Option<EnvShell>,
    /// Use `<project-root>/.pm/` instead of state dir.
    #[arg(long)]
    pub(crate) local: bool,
    /// Do not merge bindings from the global profile.
    #[arg(long)]
    pub(crate) no_global: bool,
}

/// Arguments for `pm path`.
#[derive(Debug, Args)]
pub(crate) struct PathArgs {
    /// Locked package key whose mounted path to print.
    #[arg(conflicts_with = "projection", add = package_completer())]
    pub(crate) name: Option<String>,
    /// Print the directory for a specific projection.
    #[arg(long, add = projection_completer())]
    pub(crate) projection: Option<String>,
    /// Use `<project-root>/.pm/` instead of state dir.
    #[arg(long)]
    pub(crate) local: bool,
}

/// Arguments for `pm store`.
#[derive(Debug, Args)]
pub(crate) struct StoreArgs {
    /// Store subcommand.
    #[command(subcommand)]
    pub(crate) command: StoreCommand,
}

/// Subcommands under `pm store`.
#[derive(Debug, Subcommand)]
pub(crate) enum StoreCommand {
    /// Show store disk usage and root counts.
    Status,
    /// Delete unreferenced store trees and stale root links.
    Gc(StoreGcArgs),
}

/// Arguments for `pm store gc`.
#[derive(Debug, Args)]
pub(crate) struct StoreGcArgs {
    /// Preview deletions without modifying disk.
    #[command(flatten)]
    pub(crate) dry_run: DryRunArgs,
}
