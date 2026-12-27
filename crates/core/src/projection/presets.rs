//! Built-in [`Projection`] presets shipped with `pm`.
//!
//! Preset rows live in `src/assets/presets.toml` and compile into static Rust
//! constants through `#[derive(bok::Defaults)]` with zero runtime TOML parser
//! overhead. Custom `[projections.<name>]` entries use the exact same code
//! paths.

use bok::Defaults;

use super::{EnvMode, LayoutRule, Projection};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Defaults)]
#[bok(defaults(
    file = "src/assets/presets.toml",
    const,
    preset(section = "nu"),
    preset(section = "kiban"),
    preset(section = "skills"),
    preset(section = "assets"),
))]
struct PresetRow {
    name: &'static str,
    dir: &'static str,
    resource_prefix: &'static str,
    env_var: &'static str,
    env_mode: &'static str,
    ext: Option<&'static str>,
    entry: Option<&'static str>,
    required: Option<&'static [&'static str]>,
}

impl PresetRow {
    fn into_projection(self, layout: LayoutRule) -> Projection {
        let Self {
            name,
            dir,
            resource_prefix,
            env_var,
            env_mode,
            ext: _,
            entry: _,
            required: _,
        } = self;
        Projection {
            name: name.to_owned(),
            dir: dir.to_owned(),
            resource_prefix: Some(resource_prefix.to_owned()),
            env_var: Some(env_var.to_owned()),
            env_mode: env_mode_from_preset(env_mode),
            layout,
        }
    }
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

const fn assert_preset_env_mode(row: PresetRow) {
    assert!(
        parse_preset_env_mode(row.env_mode).is_some(),
        "presets.toml env_mode must be 'set', 'append', or 'prepend'"
    );
}

const _: () = {
    assert_preset_env_mode(PresetRow::NU);
    assert_preset_env_mode(PresetRow::KIBAN);
    assert_preset_env_mode(PresetRow::SKILLS);
    assert_preset_env_mode(PresetRow::ASSETS);
    assert!(
        PresetRow::NU.ext.is_some() && PresetRow::NU.entry.is_some(),
        "presets.toml nu preset must define ext and entry"
    );
    assert!(
        PresetRow::SKILLS.required.is_some(),
        "presets.toml skills preset must define required"
    );
};

/// Built-in Nushell module preset (`NU_LIB_DIRS`).
///
/// Accepts either a single `.nu` file or a directory containing `mod.nu`.
#[must_use]
pub fn nu() -> Projection {
    let row = PresetRow::NU;
    row.into_projection(LayoutRule::FileOrEntry {
        ext: row.ext.unwrap_or_default().to_owned(),
        entry: row.entry.unwrap_or_default().to_owned(),
    })
}

/// Built-in `kiban` rule pack preset (`KIBAN_PACKS_DIR`).
///
/// Accepts any directory tree.
#[must_use]
pub fn kiban() -> Projection {
    PresetRow::KIBAN.into_projection(LayoutRule::Directory)
}

/// Built-in agent skill preset (`PM_SKILLS_DIR`).
///
/// Requires a directory containing `SKILL.md`.
#[must_use]
pub fn skills() -> Projection {
    let row = PresetRow::SKILLS;
    row.into_projection(LayoutRule::DirectoryWith {
        required: row
            .required
            .unwrap_or_default()
            .iter()
            .map(|entry| (*entry).to_owned())
            .collect(),
    })
}

/// Built-in file or tree asset preset (`PM_ASSETS_DIR`).
///
/// Accepts any file or directory tree.
#[must_use]
pub fn assets() -> Projection {
    PresetRow::ASSETS.into_projection(LayoutRule::Any)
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
