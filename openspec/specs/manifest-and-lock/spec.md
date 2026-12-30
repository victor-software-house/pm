# manifest-and-lock Specification

## Purpose

Define generic `Projection` and `LayoutRule` types, built-in presets, `pm.toml`, `pm.lock`, mount conflict rules, and nested manifest resolution in `pm-core`.

## Requirements

### Requirement: Generic projection registry with built-in presets

`pm-core` SHALL model each root as a `Projection` (`name`, `dir`, optional `resource_prefix`, optional `env_var`, `layout`).
Built-in presets (`nu`, `kiban`, `skills`, `assets`) SHALL build from `crates/core/src/assets/presets.toml` via `bok::Defaults`, and manifests SHALL allow custom `[projections.<name>]` rows.

#### Scenario: Custom projection works like a built-in preset

- **WHEN** a manifest adds `[projections.schemas]` with `env_var = "SCHEMA_DIRS"` and a package uses `projection = "schemas"`
- **THEN** resolution checks and locks it with the same rules as presets built from `presets.toml`

### Requirement: Strict manifest parsing

`pm-core` SHALL parse manifests with `ctl-input` and `deny_unknown_fields`, with `toml` on by default and `yaml` and `json` opt-in.
It SHALL reject unknown keys, unknown `projection` names, bad mounts, and sibling manifests in one folder.

#### Scenario: Unknown field in manifest fails

- **WHEN** a manifest has an unknown key under `[packages.foo]`
- **THEN** parsing fails with an error naming that key

#### Scenario: TOML works by default while YAML and JSON are opt-in

- **WHEN** a caller links `pm-core` with default features
- **THEN** TOML manifests parse with line spans and YAML and JSON parsers stay out unless turned on

#### Scenario: Path traversal in mount fails

- **WHEN** a package sets `mount = "../outside"` or an absolute path
- **THEN** checks fail before any fetch or link runs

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

### Requirement: Build-time builders and enum codecs in pm-core

`pm-core` SHALL derive `bok::Builder`, `bok::With`, and `bok::EnumStr` (`default-features = false`) on its public config, spec, and enum types.

#### Scenario: Fluent config updates need no mutable setup

- **WHEN** a caller builds `Settings` or `PackageSpec` with `with_*` methods and reads public fields
- **THEN** values pass checks and write the same output as hand-built structs
