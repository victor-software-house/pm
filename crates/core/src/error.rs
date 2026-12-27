//! Error types returned by `pm-core` parsing, validation, and resolution.

use thiserror::Error;
use toml::de::Error as TomlDeError;
use toml::ser::Error as TomlSerError;

/// Error produced while parsing, validating, or resolving `pm` metadata.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Failed to parse `pm.toml`.
    #[error("invalid manifest: {0}")]
    ManifestParse(#[source] TomlDeError),

    /// Failed to parse a manifest through `ctl-input` with line spans.
    #[error("invalid {format} manifest: {detail}")]
    ManifestInput {
        /// Format label (`toml`, `yaml`, or `json`).
        format: &'static str,
        /// Line-accurate diagnostic rendered by `ctl-input`.
        detail: String,
    },

    /// Failed to encode `pm.toml` or `pm.lock`.
    #[error("failed to encode TOML: {0}")]
    TomlEncode(#[source] TomlSerError),

    /// Failed to parse `pm.lock`.
    #[error("invalid lockfile: {0}")]
    LockfileParse(#[source] TomlDeError),

    /// Unsupported `pm.lock` schema version.
    #[error("unsupported lockfile version {found}; expected {expected}")]
    UnsupportedLockVersion {
        /// Version found in `pm.lock`.
        found: u32,
        /// Supported version.
        expected: u32,
    },

    /// Invalid projection definition under `[projections.<name>]`.
    #[error("invalid projection '{name}': {reason}")]
    InvalidProjection {
        /// Projection name.
        name: String,
        /// Why the projection definition is invalid.
        reason: String,
    },

    /// Two distinct projections share the same relative directory.
    #[error("projection '{second}' shares directory '{dir}' with projection '{first}'")]
    DuplicateProjectionDir {
        /// First registered projection name.
        first: String,
        /// Conflicting projection name.
        second: String,
        /// Shared relative directory path.
        dir: String,
    },

    /// Package references a projection that is neither built-in nor declared.
    #[error("package '{package}' references unknown projection '{projection}'")]
    UnknownProjection {
        /// Package key in `pm.toml`.
        package: String,
        /// Unknown projection name.
        projection: String,
    },

    /// Invalid package key in `[packages.<key>]`.
    #[error("invalid package key '{key}': {reason}")]
    InvalidPackageKey {
        /// Offending package key.
        key: String,
        /// Why the key is invalid.
        reason: String,
    },

    /// Invalid relative path in a manifest or lockfile field.
    #[error("package '{package}' has invalid {field} '{path}': {reason}")]
    InvalidRelativePath {
        /// Package key.
        package: String,
        /// Field name (`mount` or `subpath`).
        field: &'static str,
        /// Offending path string.
        path: String,
        /// Why the path is invalid.
        reason: String,
    },

    /// Invalid `source` URI syntax or scheme.
    #[error("package '{package}' has invalid source '{source_spec}': {reason}")]
    InvalidSource {
        /// Package key.
        package: String,
        /// Raw source string.
        source_spec: String,
        /// Why the source string is invalid.
        reason: String,
    },

    /// Missing or invalid version/revision pin for a package.
    #[error("package '{package}' has invalid pin: {reason}")]
    InvalidPin {
        /// Package key.
        package: String,
        /// Why the pin is invalid.
        reason: String,
    },

    /// Invalid digest string in `pm.lock`.
    #[error("locked package '{package}' has invalid {field} '{digest}': {reason}")]
    InvalidDigest {
        /// Package key.
        package: String,
        /// Digest field name.
        field: &'static str,
        /// Offending digest string.
        digest: String,
        /// Why the digest is invalid.
        reason: String,
    },

    /// Two packages target the same `(projection, mount)` path.
    #[error(
        "mount conflict in projection '{projection}' for mount '{mount}': packages '{first}' and '{second}'"
    )]
    MountConflict {
        /// Target projection name.
        projection: String,
        /// Conflicting normalized mount path.
        mount: String,
        /// First package key claiming the mount.
        first: String,
        /// Second package key claiming the mount.
        second: String,
    },

    /// Nested manifest conflicts with an already-resolved package definition.
    #[error(
        "conflicting nested requirement for package '{package}' (requested by '{requester}'): {reason}"
    )]
    NestedConflict {
        /// Package key in conflict.
        package: String,
        /// Parent package requesting the conflicting dependency.
        requester: String,
        /// Human-readable description of the mismatch.
        reason: String,
    },

    /// Nested manifests form a dependency cycle.
    #[error("dependency cycle detected: {cycle}")]
    DependencyCycle {
        /// Cycle path joined with ` -> `.
        cycle: String,
    },

    /// Invalid mirror prefix or replacement URL in `[settings.mirrors]`.
    #[error("invalid mirror mapping '{from}' -> '{to}': {reason}")]
    InvalidMirror {
        /// Upstream prefix key.
        from: String,
        /// Replacement prefix value.
        to: String,
        /// Why the mapping is invalid.
        reason: String,
    },
}
