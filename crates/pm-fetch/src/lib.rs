//! Verified `packslip` v1, OCI digest, and pinned Git fetchers for `pm`.

use pm_core::AssetClass;

/// Default `packslip` v1 resource prefix for an [`AssetClass`].
#[must_use]
pub const fn default_resource_prefix(class: &AssetClass) -> &'static str {
    match class {
        AssetClass::Nu => "nu-module",
        AssetClass::KibanPack => "kiban-pack",
        AssetClass::Skill => "skill",
        AssetClass::Asset => "asset",
    }
}
