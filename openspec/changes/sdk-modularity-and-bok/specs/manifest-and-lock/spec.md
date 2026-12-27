# Manifest and lockfile delta

## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: Build-time builders and enum codecs in pm-core

`pm-core` SHALL derive `bok::With`, `bok::Getters`, and `bok::EnumStr` (`default-features = false`) on its public config, spec, and enum types.

#### Scenario: Fluent config updates need no mutable setup

- **WHEN** a caller builds `Settings` or `PackageSpec` with `with_*` methods and reads fields via getters
- **THEN** values pass checks and write the same output as hand-built structs
