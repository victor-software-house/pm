//! Manifest, lockfile, asset types, and graph types for `pm`.

/// Asset types supported by `pm` roots.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetClass {
    /// Nushell module (`<name>.nu` or `<dir>/mod.nu`) linked into
    /// `NU_LIB_DIRS`.
    Nu,
    /// Rule pack linked into a shared packs root.
    KibanPack,
    /// Agent skill folder with `SKILL.md`.
    Skill,
    /// Pinned file or folder tree.
    Asset,
}

impl AssetClass {
    /// Returns the folder name used under a link root for this asset type.
    #[must_use]
    pub const fn projection_dir(&self) -> &'static str {
        match self {
            Self::Nu => "nu",
            Self::KibanPack => "kiban",
            Self::Skill => "skills",
            Self::Asset => "assets",
        }
    }
}
