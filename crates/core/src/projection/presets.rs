//! Built-in [`Projection`] presets shipped with `pm`.
//!
//! Preset rows live in `src/assets/presets.toml` and compile into static Rust
//! constants through `#[derive(bok::Defaults)]` with zero runtime TOML parser
//! overhead. Custom `[projections.<name>]` entries use the exact same code
//! paths.

use bok::Defaults;

use super::{EnvMode, LayoutRule, Projection};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Defaults)]
#[bok(file = "src/assets/presets.toml", section = "nu", const_defaults)]
struct NuPreset {
    name: &'static str,
    dir: &'static str,
    resource_prefix: &'static str,
    env_var: &'static str,
    env_mode: &'static str,
    ext: &'static str,
    entry: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Defaults)]
#[bok(file = "src/assets/presets.toml", section = "kiban", const_defaults)]
struct KibanPreset {
    name: &'static str,
    dir: &'static str,
    resource_prefix: &'static str,
    env_var: &'static str,
    env_mode: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Defaults)]
#[bok(file = "src/assets/presets.toml", section = "skills", const_defaults)]
struct SkillsPreset {
    name: &'static str,
    dir: &'static str,
    resource_prefix: &'static str,
    env_var: &'static str,
    env_mode: &'static str,
    required: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Defaults)]
#[bok(file = "src/assets/presets.toml", section = "assets", const_defaults)]
struct AssetsPreset {
    name: &'static str,
    dir: &'static str,
    resource_prefix: &'static str,
    env_var: &'static str,
    env_mode: &'static str,
}

const fn parse_preset_env_mode(raw: &str) -> Option<EnvMode> {
    match raw.as_bytes() {
        b"set" => Some(EnvMode::Set),
        b"append" => Some(EnvMode::Append),
        b"prepend" => Some(EnvMode::Prepend),
        _ => None,
    }
}

const fn env_mode_from_preset(raw: &str) -> EnvMode {
    match parse_preset_env_mode(raw) {
        Some(mode) => mode,
        None => EnvMode::Set,
    }
}

const _: () = {
    assert!(
        parse_preset_env_mode(NuPreset::DEFAULTS.env_mode).is_some(),
        "presets.toml nu.env_mode must be 'set', 'append', or 'prepend'"
    );
    assert!(
        parse_preset_env_mode(KibanPreset::DEFAULTS.env_mode).is_some(),
        "presets.toml kiban.env_mode must be 'set', 'append', or 'prepend'"
    );
    assert!(
        parse_preset_env_mode(SkillsPreset::DEFAULTS.env_mode).is_some(),
        "presets.toml skills.env_mode must be 'set', 'append', or 'prepend'"
    );
    assert!(
        parse_preset_env_mode(AssetsPreset::DEFAULTS.env_mode).is_some(),
        "presets.toml assets.env_mode must be 'set', 'append', or 'prepend'"
    );
};

/// Built-in Nushell module preset (`NU_LIB_DIRS`).
///
/// Accepts either a single `.nu` file or a directory containing `mod.nu`.
#[must_use]
pub fn nu() -> Projection {
    let preset = NuPreset::DEFAULTS;
    Projection {
        name: preset.name.to_owned(),
        dir: preset.dir.to_owned(),
        resource_prefix: Some(preset.resource_prefix.to_owned()),
        env_var: Some(preset.env_var.to_owned()),
        env_mode: env_mode_from_preset(preset.env_mode),
        layout: LayoutRule::FileOrEntry {
            ext: preset.ext.to_owned(),
            entry: preset.entry.to_owned(),
        },
    }
}

/// Built-in `kiban` rule pack preset (`KIBAN_PACKS_DIR`).
///
/// Accepts any directory tree.
#[must_use]
pub fn kiban() -> Projection {
    let preset = KibanPreset::DEFAULTS;
    Projection {
        name: preset.name.to_owned(),
        dir: preset.dir.to_owned(),
        resource_prefix: Some(preset.resource_prefix.to_owned()),
        env_var: Some(preset.env_var.to_owned()),
        env_mode: env_mode_from_preset(preset.env_mode),
        layout: LayoutRule::Directory,
    }
}

/// Built-in agent skill preset (`PM_SKILLS_DIR`).
///
/// Requires a directory containing `SKILL.md`.
#[must_use]
pub fn skills() -> Projection {
    let preset = SkillsPreset::DEFAULTS;
    Projection {
        name: preset.name.to_owned(),
        dir: preset.dir.to_owned(),
        resource_prefix: Some(preset.resource_prefix.to_owned()),
        env_var: Some(preset.env_var.to_owned()),
        env_mode: env_mode_from_preset(preset.env_mode),
        layout: LayoutRule::DirectoryWith {
            required: preset
                .required
                .iter()
                .map(|entry| (*entry).to_owned())
                .collect(),
        },
    }
}

/// Built-in file or tree asset preset (`PM_ASSETS_DIR`).
///
/// Accepts any file or directory tree.
#[must_use]
pub fn assets() -> Projection {
    let preset = AssetsPreset::DEFAULTS;
    Projection {
        name: preset.name.to_owned(),
        dir: preset.dir.to_owned(),
        resource_prefix: Some(preset.resource_prefix.to_owned()),
        env_var: Some(preset.env_var.to_owned()),
        env_mode: env_mode_from_preset(preset.env_mode),
        layout: LayoutRule::Any,
    }
}

/// Returns all built-in presets in fixed order (`nu`, `kiban`, `skills`,
/// `assets`).
#[must_use]
pub fn builtins() -> Vec<Projection> {
    vec![nu(), kiban(), skills(), assets()]
}

#[cfg(test)]
mod tests {
    use super::{EnvMode, env_mode_from_preset};

    #[test]
    fn maps_all_preset_env_modes_and_falls_back_to_set() {
        assert_eq!(env_mode_from_preset("set"), EnvMode::Set);
        assert_eq!(env_mode_from_preset("append"), EnvMode::Append);
        assert_eq!(env_mode_from_preset("prepend"), EnvMode::Prepend);
        assert_eq!(env_mode_from_preset("unknown"), EnvMode::Set);
    }
}
