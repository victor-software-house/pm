//! Pure domain model for `pm`.
//!
//! This crate contains the data types, validation rules, and graph solver that
//! `pm-store`, `pm-fetch`, `pm-sdk`, and `pm-cli` share.
//! It performs no disk, network, archive, or async I/O.
//!
//! ## Cargo features
//!
//! - `toml` (default): line-accurate TOML parsing via `ctl-input`.
//! - `yaml`: opt-in YAML manifest parsing via `ctl-input`.
//! - `json`: opt-in JSON manifest parsing via `ctl-input`.
//! - `all-formats`: enables `toml`, `yaml`, and `json`.

#![cfg_attr(docsrs, feature(doc_cfg))]
//!
//! # Architecture
//!
//! - [`Manifest`] parses `pm.toml` with strict field checks
//!   (`deny_unknown_fields`).
//! - [`Projection`] and [`LayoutRule`] define symlink roots and shape rules as
//!   data, with built-in [`presets`] (`nu`, `kiban`, `skills`, `assets`) using
//!   the same path as custom `[projections.<name>]` rows.
//! - [`PackageSource`] parses and checks `packslip:`, `oci:`, and `git:` source
//!   strings.
//! - [`resolve_graph`] flattens nested `pm.toml` trees and rejects clashes on a
//!   `(projection, mount)` pair.
//! - [`Lockfile`] reads, checks drift against a [`Manifest`], and writes sorted
//!   `pm.lock` bytes.
//!
//! # Examples
//!
//! ```
//! use pm_core::{Manifest, resolve_graph};
//!
//! let raw = r#"
//! [packages.vsh-nu]
//! source = "packslip:github.com/example/nu-lib"
//! version = "0.2.0"
//! projection = "nu"
//! mount = "vsh"
//! "#;
//!
//! let manifest = Manifest::parse(raw)?;
//! let graph = resolve_graph(&manifest, |_| Ok(None))?;
//! assert_eq!(graph.packages.len(), 1);
//! # Ok::<(), pm_core::CoreError>(())
//! ```

pub mod error;
pub mod graph;
pub mod lock;
pub mod manifest;
pub mod projection;
pub mod source;

pub use error::CoreError;
pub use graph::{ResolvedGraph, ResolvedPackage, resolve_graph};
pub use lock::{LOCKFILE_VERSION, LockDrift, LockedPackage, LockedSigner, Lockfile};
pub use manifest::{
    LATEST_VERSION, LayoutMode, Manifest, PackageSpec, Settings, is_floating_packslip_version,
    is_locked_git_rev,
};
pub use projection::{
    EnvMode, LayoutRule, Projection, ProjectionRegistry, ProjectionSpec, presets,
};
pub use source::{
    PackageSource, is_valid_git_commit_sha, is_valid_hex_hash64, is_valid_sha256_digest,
};
