//! Core manifest, lockfile, projection, source, and dependency graph types for
//! `pm`.
//!
//! `pm-core` is pure and performs no disk, network, archive, or async I/O.

pub mod error;
pub mod graph;
pub mod lock;
pub mod manifest;
pub mod projection;
pub mod source;

pub use error::CoreError;
pub use graph::{ResolvedGraph, ResolvedPackage, resolve_graph};
pub use lock::{LOCKFILE_VERSION, LockDrift, LockedPackage, LockedSigner, Lockfile};
pub use manifest::{LayoutMode, Manifest, PackageSpec, Settings, is_locked_git_rev};
pub use projection::{LayoutRule, Projection, ProjectionRegistry, ProjectionSpec, presets};
pub use source::{
    PackageSource, is_valid_git_commit_sha, is_valid_hex_hash64, is_valid_sha256_digest,
};
