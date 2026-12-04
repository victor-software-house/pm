//! Core manifest, lockfile, projection, and graph types for `pm`.

/// Layout check run on a store tree before linking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutRule {
    /// Any file or tree.
    Any,
    /// One file.
    File,
    /// One folder tree.
    Directory,
    /// One file with `ext`, or a folder with `entry`.
    FileOrEntry {
        /// File suffix without a leading dot (such as `"nu"`).
        ext: String,
        /// Required file inside a folder module (such as `"mod.nu"`).
        entry: String,
    },
    /// A folder with each named relative file.
    DirectoryWith {
        /// Relative file paths that must exist in the folder.
        required: Vec<String>,
    },
}

/// Named symlink root built from the global store.
///
/// Built-in presets (`nu`, `kiban`, `skills`, `assets`) use this same struct.
/// Repos can add more projections under `[projections.<name>]` in `pm.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Projection {
    /// Unique projection name (such as `"nu"` or `"schemas"`).
    pub name: String,
    /// Relative folder under the link root.
    pub dir: String,
    /// Default `packslip` v1 `[[resource]]` prefix, when set.
    pub resource_prefix: Option<String>,
    /// Env var exported by `pm env`, when set.
    pub env_var: Option<String>,
    /// Layout check run on extract and verify.
    pub layout: LayoutRule,
}

/// Built-in [`Projection`] presets shipped with `pm`.
pub mod presets {
    use super::{LayoutRule, Projection};

    /// Built-in Nushell module preset (`NU_LIB_DIRS`).
    #[must_use]
    pub fn nu() -> Projection {
        Projection {
            name: "nu".to_owned(),
            dir: "nu".to_owned(),
            resource_prefix: Some("nu-module".to_owned()),
            env_var: Some("NU_LIB_DIRS".to_owned()),
            layout: LayoutRule::FileOrEntry {
                ext: "nu".to_owned(),
                entry: "mod.nu".to_owned(),
            },
        }
    }

    /// Built-in `kiban` rule pack preset (`KIBAN_PACKS_DIR`).
    #[must_use]
    pub fn kiban() -> Projection {
        Projection {
            name: "kiban".to_owned(),
            dir: "kiban".to_owned(),
            resource_prefix: Some("kiban-pack".to_owned()),
            env_var: Some("KIBAN_PACKS_DIR".to_owned()),
            layout: LayoutRule::Directory,
        }
    }

    /// Built-in agent skill preset (`PM_SKILLS_DIR`).
    #[must_use]
    pub fn skills() -> Projection {
        Projection {
            name: "skills".to_owned(),
            dir: "skills".to_owned(),
            resource_prefix: Some("skill".to_owned()),
            env_var: Some("PM_SKILLS_DIR".to_owned()),
            layout: LayoutRule::DirectoryWith {
                required: vec!["SKILL.md".to_owned()],
            },
        }
    }

    /// Built-in file or tree asset preset (`PM_ASSETS_DIR`).
    #[must_use]
    pub fn assets() -> Projection {
        Projection {
            name: "assets".to_owned(),
            dir: "assets".to_owned(),
            resource_prefix: Some("asset".to_owned()),
            env_var: Some("PM_ASSETS_DIR".to_owned()),
            layout: LayoutRule::Any,
        }
    }

    /// Returns all built-in presets in fixed order.
    #[must_use]
    pub fn builtins() -> Vec<Projection> {
        vec![nu(), kiban(), skills(), assets()]
    }
}
