# manifest-and-lock Specification

## Purpose

Define generic `Projection` and `LayoutRule` types, built-in presets, `pm.toml`, `pm.lock`, mount conflict rules, and nested manifest resolution in `pm-core`.

## Requirements

### Requirement: Generic projection registry with built-in presets

`pm-core` SHALL model every target root as a generic `Projection` (`name`, `dir`, optional `resource_prefix`, optional `env_var`, `layout`).
Built-in presets (`nu`, `kiban`, `skills`, `assets`) SHALL be concrete `Projection` instances, and `pm.toml` SHALL allow custom `[projections.<name>]` definitions.

#### Scenario: Custom projection works like a built-in preset

- **WHEN** `pm.toml` defines `[projections.schemas]` with `env_var = "SCHEMA_DIRS"` and a package with `projection = "schemas"`
- **THEN** resolution validates and locks it with the same rules as `nu` or `skills`

### Requirement: Strict manifest parsing

`pm-core` SHALL parse `pm.toml` with `deny_unknown_fields`.
It SHALL reject unknown keys, unknown `projection` names, and invalid mounts.

#### Scenario: Unknown field in manifest fails

- **WHEN** `pm.toml` has an unknown key under `[packages.foo]`
- **THEN** parsing fails with a manifest error naming that key

#### Scenario: Path traversal in mount fails

- **WHEN** a package sets `mount = "../outside"` or an absolute path
- **THEN** validation fails before any fetch or link runs

### Requirement: Mount uniqueness per projection

`pm-core` SHALL reject any graph where two packages targeting the same `projection` share one normalized `mount`.

#### Scenario: Duplicate mount within one projection fails closed

- **WHEN** two packages targeting `projection = "nu"` both map to `mount = "vsh"`
- **THEN** resolution fails with a conflict error naming both keys

### Requirement: Deterministic lockfile serialization

`pm-core` SHALL write `pm.lock` sorted by package key.
Each row SHALL record `source`, `version`, `projection`, `mount`, `signer` (when signed), download digest, and `tree_blake3`.

#### Scenario: Repeated lock on unchanged inputs is identical

- **WHEN** `pm lock` runs twice on the same manifest and artifacts
- **THEN** the `pm.lock` output bytes match

### Requirement: Nested manifest resolution

`pm-core` SHALL resolve nested `pm.toml` files found inside fetched package roots and record all resolved packages in `pm.lock`.

#### Scenario: Nested module dependency is locked

- **WHEN** package `a` contains a `pm.toml` that needs `b`
- **THEN** `pm.lock` records both `a` and `b`, and version conflicts for one `(projection, mount)` fail closed
