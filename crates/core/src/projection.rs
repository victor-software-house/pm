//! Data-driven projection definitions, layout rules, and built-in presets.

use std::{collections::BTreeMap, fmt};

use bok::{Builder, EnumStr, With};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as DeError, MapAccess, Visitor},
};

use crate::error::CoreError;

/// Layout check run on a store tree before linking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LayoutRule {
    /// Any file or directory tree.
    #[default]
    Any,
    /// A single file.
    File,
    /// A directory tree.
    Directory,
    /// A single file with `ext`, or a directory containing `entry`.
    FileOrEntry {
        /// File suffix without a leading dot (such as `"nu"`).
        ext: String,
        /// Required file inside a directory module (such as `"mod.nu"`).
        entry: String,
    },
    /// A directory containing every listed relative file path.
    DirectoryWith {
        /// Relative file paths that must exist in the directory.
        required: Vec<String>,
    },
}

struct LayoutRuleVisitor;

impl<'de> Visitor<'de> for LayoutRuleVisitor {
    type Value = LayoutRule;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a layout rule string or table")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        match v {
            "any" => Ok(LayoutRule::Any),
            "file" => Ok(LayoutRule::File),
            "directory" => Ok(LayoutRule::Directory),
            other => Err(E::custom(format!(
                "unknown layout shorthand '{other}'; expected 'any', 'file', 'directory', or a table"
            ))),
        }
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut kind: Option<String> = None;
        let mut ext: Option<String> = None;
        let mut entry: Option<String> = None;
        let mut required: Option<Vec<String>> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "kind" => set_once(&mut kind, map.next_value()?, "kind")?,
                "ext" => set_once(&mut ext, map.next_value()?, "ext")?,
                "entry" => set_once(&mut entry, map.next_value()?, "entry")?,
                "required" => set_once(&mut required, map.next_value()?, "required")?,
                other => {
                    return Err(A::Error::unknown_field(
                        other,
                        &["kind", "ext", "entry", "required"],
                    ));
                }
            }
        }

        build_layout_from_fields(kind, ext, entry, required)
    }
}

fn set_once<T, E: DeError>(slot: &mut Option<T>, parsed: T, field: &'static str) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::duplicate_field(field));
    }
    *slot = Some(parsed);
    Ok(())
}

fn build_layout_from_fields<E: DeError>(
    kind: Option<String>,
    ext: Option<String>,
    entry: Option<String>,
    required: Option<Vec<String>>,
) -> Result<LayoutRule, E> {
    let kind = kind.ok_or_else(|| E::missing_field("kind"))?;
    match kind.as_str() {
        "any" | "file" | "directory" => {
            if ext.is_some() || entry.is_some() || required.is_some() {
                return Err(E::custom(format!(
                    "layout kind '{kind}' accepts no extra fields"
                )));
            }
            match kind.as_str() {
                "any" => Ok(LayoutRule::Any),
                "file" => Ok(LayoutRule::File),
                _ => Ok(LayoutRule::Directory),
            }
        }
        "file-or-entry" => {
            if required.is_some() {
                return Err(E::unknown_field("required", &["kind", "ext", "entry"]));
            }
            let ext = ext.ok_or_else(|| E::missing_field("ext"))?;
            let entry = entry.ok_or_else(|| E::missing_field("entry"))?;
            Ok(LayoutRule::FileOrEntry { ext, entry })
        }
        "directory-with" => {
            if ext.is_some() || entry.is_some() {
                return Err(E::custom(
                    "layout kind 'directory-with' accepts only 'kind' and 'required'",
                ));
            }
            let required = required.ok_or_else(|| E::missing_field("required"))?;
            Ok(LayoutRule::DirectoryWith { required })
        }
        other => Err(E::unknown_variant(
            other,
            &[
                "any",
                "file",
                "directory",
                "file-or-entry",
                "directory-with",
            ],
        )),
    }
}

impl<'de> Deserialize<'de> for LayoutRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(LayoutRuleVisitor)
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum LayoutRuleSer<'a> {
    FileOrEntry { ext: &'a str, entry: &'a str },
    DirectoryWith { required: &'a [String] },
}

impl Serialize for LayoutRule {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Any => serializer.serialize_str("any"),
            Self::File => serializer.serialize_str("file"),
            Self::Directory => serializer.serialize_str("directory"),
            Self::FileOrEntry { ext, entry } => {
                LayoutRuleSer::FileOrEntry { ext, entry }.serialize(serializer)
            }
            Self::DirectoryWith { required } => {
                LayoutRuleSer::DirectoryWith { required }.serialize(serializer)
            }
        }
    }
}

/// How `pm env` writes a projection's `env_var`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, EnumStr)]
#[serde(rename_all = "kebab-case")]
#[bok(copy)]
pub enum EnvMode {
    /// Replace the variable value.
    #[default]
    Set,
    /// Append to a list or colon-delimited path variable.
    Append,
    /// Prepend to a list or colon-delimited path variable.
    Prepend,
}

impl EnvMode {
    /// Returns `true` when `self` is [`Self::Set`].
    #[must_use]
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde skip_serializing_if requires &T"
    )]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Set)
    }
}

/// Named symlink root built from the global store.
///
/// Built-in presets (`nu`, `kiban`, `skills`, `assets`) use this same struct.
/// Repos can add more projections under `[projections.<name>]` in `pm.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Builder, With)]
pub struct Projection {
    /// Unique projection name (such as `"nu"` or `"schemas"`).
    pub name: String,
    /// Relative folder under the link root.
    pub dir: String,
    /// Default `packslip` v1 `[[resource]]` prefix, when set.
    pub resource_prefix: Option<String>,
    /// Env var exported by `pm env`, when set.
    pub env_var: Option<String>,
    /// How `pm env` exports `env_var`.
    #[serde(default)]
    #[bok(default)]
    pub env_mode: EnvMode,
    /// Layout check run on extract and verify.
    #[bok(default)]
    pub layout: LayoutRule,
}

/// Manifest declaration under `[projections.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Builder, With)]
#[serde(deny_unknown_fields)]
pub struct ProjectionSpec {
    /// Relative folder under the link root.
    pub dir: String,
    /// Default `packslip` v1 `[[resource]]` prefix, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_prefix: Option<String>,
    /// Env var exported by `pm env`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// How `pm env` exports `env_var` (defaults to `set`).
    #[serde(default, skip_serializing_if = "EnvMode::is_default")]
    #[bok(default)]
    pub env_mode: EnvMode,
    /// Layout check run on extract and verify (defaults to `any`).
    #[serde(default)]
    #[bok(default)]
    pub layout: LayoutRule,
}

/// Registry of active [`Projection`] entries (built-ins plus manifest entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionRegistry {
    projections: BTreeMap<String, Projection>,
}

impl Default for ProjectionRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl ProjectionRegistry {
    /// Creates a registry populated with all built-in presets.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut projections = BTreeMap::new();
        for preset in presets::builtins() {
            projections.insert(preset.name.clone(), preset);
        }
        Self { projections }
    }

    /// Registers a custom projection from a manifest `[projections.<name>]`
    /// entry.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidProjection`] if any field is malformed, or
    /// [`CoreError::DuplicateProjectionDir`] if another projection already uses
    /// the same normalized directory.
    pub fn register(&mut self, name: &str, spec: &ProjectionSpec) -> Result<(), CoreError> {
        validate_projection_name(name)?;
        let normalized_dir = normalize_projection_dir(name, &spec.dir)?;
        if let Some(prefix) = &spec.resource_prefix {
            validate_resource_prefix(name, prefix)?;
        }
        if let Some(env_var) = &spec.env_var {
            validate_env_var(name, env_var)?;
        }
        validate_layout_rule(name, &spec.layout)?;

        for existing in self.projections.values() {
            if existing.name != name && existing.dir == normalized_dir {
                return Err(CoreError::DuplicateProjectionDir {
                    first: existing.name.clone(),
                    second: name.to_owned(),
                    dir: normalized_dir,
                });
            }
        }

        let projection = Projection::builder()
            .name(name.to_owned())
            .dir(normalized_dir)
            .maybe_resource_prefix(spec.resource_prefix.clone())
            .maybe_env_var(spec.env_var.clone())
            .env_mode(spec.env_mode)
            .layout(spec.layout.clone())
            .build();
        self.projections.insert(name.to_owned(), projection);
        Ok(())
    }

    /// Merges a projection into the registry, failing if an existing entry with
    /// the same name conflicts on any field.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidProjection`] if `projection` conflicts with
    /// an existing entry of the same name, or
    /// [`CoreError::DuplicateProjectionDir`] if its directory collides with
    /// another projection.
    pub fn merge_checked(&mut self, projection: &Projection) -> Result<(), CoreError> {
        if let Some(existing) = self.projections.get(&projection.name) {
            if existing != projection {
                return Err(CoreError::InvalidProjection {
                    name: projection.name.clone(),
                    reason: "conflicting definitions across manifests".to_owned(),
                });
            }
            return Ok(());
        }
        validate_projection_name(&projection.name)?;
        let normalized_dir = normalize_projection_dir(&projection.name, &projection.dir)?;
        if let Some(prefix) = &projection.resource_prefix {
            validate_resource_prefix(&projection.name, prefix)?;
        }
        if let Some(env_var) = &projection.env_var {
            validate_env_var(&projection.name, env_var)?;
        }
        validate_layout_rule(&projection.name, &projection.layout)?;
        for existing in self.projections.values() {
            if existing.name != projection.name && existing.dir == normalized_dir {
                return Err(CoreError::DuplicateProjectionDir {
                    first: existing.name.clone(),
                    second: projection.name.clone(),
                    dir: normalized_dir,
                });
            }
        }
        let mut normalized = projection.clone();
        normalized.dir = normalized_dir;
        self.projections.insert(projection.name.clone(), normalized);
        Ok(())
    }

    /// Looks up a projection by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Projection> {
        self.projections.get(name)
    }

    /// Iterates over all registered projections in sorted name order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Projection)> {
        self.projections.iter().map(|(k, v)| (k.as_str(), v))
    }
}

/// Validates a relative path component list with no leading slash, backslash,
/// empty segment, `.`, or `..`.
pub(crate) fn normalize_safe_rel_path(raw: &str) -> Result<String, &'static str> {
    let has_ctrl = raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f);
    let starts_sep = raw.starts_with('/') || raw.starts_with('\\');
    match (raw.is_empty(), has_ctrl, starts_sep, raw.contains('\\')) {
        (true, _, _, _) => Err("path must not be empty"),
        (false, true, _, _) => Err("path must not contain control characters"),
        (false, false, true, _) => Err("path must be relative"),
        (false, false, false, true) => Err("path must use '/' separators"),
        (false, false, false, false) => {
            let mut parts = Vec::new();
            for segment in raw.split('/') {
                if segment.is_empty() {
                    return Err("path must not contain empty segments or trailing '/'");
                }
                if segment == "." || segment == ".." {
                    return Err("path must not contain '.' or '..' segments");
                }
                parts.push(segment);
            }
            Ok(parts.join("/"))
        }
    }
}

fn validate_projection_name(name: &str) -> Result<(), CoreError> {
    let valid = !name.is_empty()
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid {
        return Err(CoreError::InvalidProjection {
            name: name.to_owned(),
            reason: "name must match [a-z0-9][a-z0-9_-]*".to_owned(),
        });
    }
    Ok(())
}

fn normalize_projection_dir(name: &str, dir: &str) -> Result<String, CoreError> {
    normalize_safe_rel_path(dir).map_err(|reason| CoreError::InvalidProjection {
        name: name.to_owned(),
        reason: format!("invalid dir '{dir}': {reason}"),
    })
}

fn validate_resource_prefix(name: &str, prefix: &str) -> Result<(), CoreError> {
    let valid = !prefix.is_empty()
        && prefix
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid {
        return Err(CoreError::InvalidProjection {
            name: name.to_owned(),
            reason: format!("invalid resource_prefix '{prefix}'"),
        });
    }
    Ok(())
}

fn validate_env_var(name: &str, env_var: &str) -> Result<(), CoreError> {
    let valid = !env_var.is_empty()
        && env_var
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && env_var
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(CoreError::InvalidProjection {
            name: name.to_owned(),
            reason: format!("invalid env_var '{env_var}'; expected POSIX uppercase identifier"),
        });
    }
    Ok(())
}

fn validate_layout_rule(name: &str, layout: &LayoutRule) -> Result<(), CoreError> {
    match layout {
        LayoutRule::Any | LayoutRule::File | LayoutRule::Directory => Ok(()),
        LayoutRule::FileOrEntry { ext, entry } => {
            if ext.is_empty() || ext.starts_with('.') || ext.contains('/') || ext.contains('\\') {
                return Err(CoreError::InvalidProjection {
                    name: name.to_owned(),
                    reason: format!("layout ext '{ext}' must be a bare file extension"),
                });
            }
            normalize_safe_rel_path(entry).map_err(|reason| CoreError::InvalidProjection {
                name: name.to_owned(),
                reason: format!("layout entry '{entry}': {reason}"),
            })?;
            Ok(())
        }
        LayoutRule::DirectoryWith { required } => {
            if required.is_empty() {
                return Err(CoreError::InvalidProjection {
                    name: name.to_owned(),
                    reason: "directory-with layout requires at least one path".to_owned(),
                });
            }
            for item in required {
                normalize_safe_rel_path(item).map_err(|reason| CoreError::InvalidProjection {
                    name: name.to_owned(),
                    reason: format!("layout required path '{item}': {reason}"),
                })?;
            }
            Ok(())
        }
    }
}

pub mod presets;
