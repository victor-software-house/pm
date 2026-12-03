//! Read-only BLAKE3 store and symlink roots for `pm`.

use pm_core::AssetClass;

/// Returns the subfolder name under a link root for `class`.
#[must_use]
pub const fn projection_subdir(class: &AssetClass) -> &'static str {
    class.projection_dir()
}
