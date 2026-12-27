//! Built-in [`Projection`] presets shipped with `pm`.
//!
//! Each preset is a plain [`Projection`] value registered by default in
//! [`crate::ProjectionRegistry`]. Custom `[projections.<name>]` rows use the
//! exact same code paths.

use super::{EnvMode, LayoutRule, Projection};

/// Built-in Nushell module preset (`NU_LIB_DIRS`).
///
/// Accepts either a single `.nu` file or a directory containing `mod.nu`.
#[must_use]
pub fn nu() -> Projection {
    Projection {
        name: "nu".to_owned(),
        dir: "nu".to_owned(),
        resource_prefix: Some("nu-module".to_owned()),
        env_var: Some("NU_LIB_DIRS".to_owned()),
        env_mode: EnvMode::Append,
        layout: LayoutRule::FileOrEntry {
            ext: "nu".to_owned(),
            entry: "mod.nu".to_owned(),
        },
    }
}

/// Built-in `kiban` rule pack preset (`KIBAN_PACKS_DIR`).
///
/// Accepts any directory tree.
#[must_use]
pub fn kiban() -> Projection {
    Projection {
        name: "kiban".to_owned(),
        dir: "kiban".to_owned(),
        resource_prefix: Some("kiban-pack".to_owned()),
        env_var: Some("KIBAN_PACKS_DIR".to_owned()),
        env_mode: EnvMode::Set,
        layout: LayoutRule::Directory,
    }
}

/// Built-in agent skill preset (`PM_SKILLS_DIR`).
///
/// Requires a directory containing `SKILL.md`.
#[must_use]
pub fn skills() -> Projection {
    Projection {
        name: "skills".to_owned(),
        dir: "skills".to_owned(),
        resource_prefix: Some("skill".to_owned()),
        env_var: Some("PM_SKILLS_DIR".to_owned()),
        env_mode: EnvMode::Set,
        layout: LayoutRule::DirectoryWith {
            required: vec!["SKILL.md".to_owned()],
        },
    }
}

/// Built-in file or tree asset preset (`PM_ASSETS_DIR`).
///
/// Accepts any file or directory tree.
#[must_use]
pub fn assets() -> Projection {
    Projection {
        name: "assets".to_owned(),
        dir: "assets".to_owned(),
        resource_prefix: Some("asset".to_owned()),
        env_var: Some("PM_ASSETS_DIR".to_owned()),
        env_mode: EnvMode::Set,
        layout: LayoutRule::Any,
    }
}

/// Returns all built-in presets in fixed order (`nu`, `kiban`, `skills`,
/// `assets`).
#[must_use]
pub fn builtins() -> Vec<Projection> {
    vec![nu(), kiban(), skills(), assets()]
}
