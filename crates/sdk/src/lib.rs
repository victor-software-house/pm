//! Workspace SDK and facade for `pm`.
//!
//! `pm-sdk` re-exports [`core`], [`store`], and [`fetch`].
//! It exposes the sync workspace flows that `pm` uses.
//! Callers can find manifests, lock and sync roots, edit `pm.toml`, check store
//! trees, and print shell exports.
//!
//! ## Quick start
//!
//! ```no_run
//! # #[cfg(feature = "http")]
//! # fn example() -> Result<(), pm_sdk::SdkError> {
//! use pm_sdk::{
//!     LiveBackend, LockMode, ManifestLookup, OfflineMode, PlacementChoice, ProfileTarget,
//!     ProjectContext, load_manifest, sync_workspace,
//! };
//!
//! let ctx = ProjectContext::discover(
//!     ProfileTarget::Project(None),
//!     ManifestLookup::RequireExisting,
//! )?;
//! let manifest = load_manifest(&ctx.manifest_path)?;
//! let backend = LiveBackend::new(&ctx);
//! let outcome = sync_workspace(
//!     &ctx,
//!     &manifest,
//!     LockMode::Locked,
//!     OfflineMode::Offline,
//!     PlacementChoice::FromManifest,
//!     &backend,
//! )?;
//! println!("linked {} mounts", outcome.root.links.len());
//! # Ok(())
//! # }
//! ```
//!
//! ## Modules
//!
//! - [`context`] finds project or global `pm.toml` and `pm.lock` paths.
//! - [`workspace`] runs lock, sync, mount, path, list, and store checks over
//!   [`WorkspaceBackend`].
//! - [`lifecycle`] handles init, sync checks, add and remove edits, outdated
//!   checks, and updates.
//! - [`edit`] edits `pm.toml` with `toml_edit` and keeps comments intact.
//! - [`mod@env`] merges project and global bindings and prints shell exports.

//! ## Cargo features
//!
//! - `toml` (default): TOML manifest discovery and parsing via `ctl-input`.
//! - `yaml`, `json`, `all-formats`: opt-in YAML and JSON manifest formats.
//! - `tar`, `gzip`, `xz`, `zstd`, `zip`, `archives`: opt-in `pm-store` codecs.
//! - `http`, `packslip`, `tuf-root`, `oci`, `git`, `all-sources`: opt-in
//!   `pm-fetch` transports and source backends (`LiveBackend` requires `http`).
//! - `full`: enables `all-formats`, `archives`, and `all-sources`.

#![cfg_attr(docsrs, feature(doc_cfg))]

#[doc(no_inline)]
pub use pm_core as core;
#[doc(no_inline)]
pub use pm_fetch as fetch;
#[doc(no_inline)]
pub use pm_store as store;

pub mod context;
pub mod edit;
pub mod env;
pub mod error;
pub mod lifecycle;
pub mod workspace;

pub use context::{
    LockMode, ManifestLookup, OfflineMode, PlacementChoice, ProfileTarget, ProjectContext,
    discover_store_paths, load_lockfile, load_manifest, load_optional_lockfile,
};
pub use edit::{
    AddPackageSpec, StagedManifest, resolve_package_key, stage_add_package, stage_remove_package,
    stage_update_versions, write_text_atomic,
};
pub use env::{
    EnvOutcome, EnvShell, GlobalProfileMode, flatten_bindings, format_env_bindings,
    merge_env_bindings, resolve_env,
};
pub use error::SdkError;
pub use lifecycle::{
    DryRunMode, InitOptions, InitOutcome, OutdatedEntry, OutdatedOutcome, OverwriteMode,
    PackageStatus, SyncCheckOutcome, UpdateEntry, UpdateOutcome, UpdateStatus, add_package,
    check_workspace, commit_manifest_change, init_manifest, outdated_packages, remove_package,
    update_packages,
};
#[cfg(feature = "http")]
pub use workspace::LiveBackend;
pub use workspace::{
    ListEntry, ListOutcome, LockOutcome, PathQuery, StorePresence, SyncOutcome, VerifyEntry,
    VerifyOutcome, WorkspaceBackend, inspect_active_mounts, list_packages, lock_workspace,
    resolve_path, sync_workspace, verify_workspace,
};
