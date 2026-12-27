//! Global BLAKE3 store, safe extract, link roots, and cleanup.
//!
//! `pm-store` is sync and avoids HTTP, TLS, Sigstore, and async runtimes.
//! Tools such as linters and editors can link it with a small crate graph.
//!
//! ## Cargo features
//!
//! - `default`: none (folder ingest, raw files, hashing, symlink roots, and
//!   garbage collection (GC) with no codec crates).
//! - `tar`: uncompressed POSIX `.tar` archive extraction.
//! - `gzip`: `.tar.gz` / `.tgz` extraction (enables `tar`).
//! - `xz`: `.tar.xz` / `.txz` extraction (enables `tar`).
//! - `zstd`: `.tar.zst` / `.tzst` extraction (enables `tar`).
//! - `zip`: `.zip` archive extraction.
//! - `archives`: enables all archive codecs (`tar`, `gzip`, `xz`, `zstd`,
//!   `zip`).

#![cfg_attr(docsrs, feature(doc_cfg))]
//!
//! # Architecture
//!
//! - [`TreeStore`] is the abstract store trait. [`FsStore`] is the disk
//!   backend.
//! - [`StorePaths`] reads Cross-Desktop Group (XDG), `PM_STORE_DIR`, and
//!   `PM_STATE_DIR` roots.
//! - [`extract`] unpacks `.tar.gz`, `.tar`, `.zip`, and raw files into a
//!   private (`0700`) stage dir. It hashes trees with BLAKE3, locks per hash
//!   with `unixd-os`, and swaps them in one rename.
//! - [`hash`] builds stable BLAKE3 tree hashes and sets `0444` / `0555` modes.
//! - [`layout`] checks a stored tree against a [`pm_core::LayoutRule`].
//! - [`project`] writes link roots under state or `.pm/` and swaps them in one
//!   rename.
//! - [`gc`] scans live root links and deletes unused store trees.
//!
//! # Security rules
//!
//! - Archives reject zero bytes, backslashes, root paths, `..` steps,
//!   hardlinks, device files, duplicate paths, and escaping links.
//! - Extract caps reject trees over 100,000 entries or 1 GiB.
//! - Stored trees stay read-only (`0444` files, `0555` dirs and executables).

pub mod error;
pub mod extract;
pub mod gc;
pub mod hash;
pub mod layout;
pub mod paths;
pub mod project;
pub mod store;

pub use error::StoreError;
pub use extract::{
    ArchiveFormat, CommitOutcome, StoredTree, StripPrefix, ingest_archive_bytes,
    ingest_archive_file, ingest_directory,
};
pub use gc::{GcMode, GcReport, StoreStatus, store_gc, store_status};
pub use hash::{hash_tree, remove_readonly_tree, set_tree_readonly, tree_size_bytes, verify_tree};
pub use layout::validate_layout;
pub use paths::{StorePaths, manifest_hash, path_hash32, write_atomic_file};
pub use project::{
    EnvBinding, MaterializedLink, MaterializedRoot, ProjectionMount, RootPlacement,
    active_env_bindings, active_env_vars, materialize_root, resolve_root_path,
};
pub use store::{FsStore, TreeStore};
