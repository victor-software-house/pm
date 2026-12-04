//! Global BLAKE3 store, safe extract, link roots, and cleanup.

pub mod error;
pub mod extract;
pub mod gc;
pub mod hash;
pub mod layout;
pub mod paths;
pub mod project;

pub use error::StoreError;
pub use extract::{
    ArchiveFormat, CommitOutcome, StoredTree, StripPrefix, ingest_archive_bytes,
    ingest_archive_file, ingest_directory,
};
pub use gc::{GcMode, GcReport, StoreStatus, store_gc, store_status};
pub use hash::{hash_tree, remove_readonly_tree, set_tree_readonly, tree_size_bytes, verify_tree};
pub use layout::validate_layout;
pub use paths::{StorePaths, manifest_hash, path_hash32};
pub use project::{
    MaterializedLink, MaterializedRoot, ProjectionMount, RootPlacement, active_env_vars,
    materialize_root, resolve_root_path,
};
