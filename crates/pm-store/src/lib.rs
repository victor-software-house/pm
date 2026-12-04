//! Read-only BLAKE3 store and generic symlink projections for `pm`.

use pm_core::Projection;

/// Returns the subfolder name under a link root for `projection`.
#[must_use]
pub fn projection_subdir(projection: &Projection) -> &str {
    &projection.dir
}
