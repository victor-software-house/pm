# Manifest and lockfile

## Purpose

Define `pm.toml`, `pm.lock`, asset types, mount conflict rules, and nested manifest resolution in `pm-core`.

## ADDED Requirements

### Requirement: Strict manifest parsing

`pm-core` SHALL parse `pm.toml` with `deny_unknown_fields`.
It SHALL accept `nu`, `kiban-pack`, `skill`, and `asset`, and reject unknown keys or invalid mounts.

#### Scenario: Unknown field in manifest fails

- **WHEN** `pm.toml` has an unknown key under `[packages.foo]`
- **THEN** parsing fails with a manifest error naming that key

#### Scenario: Path traversal in mount fails

- **WHEN** a package sets `mount = "../outside"` or an absolute path
- **THEN** validation fails before any fetch or link runs

### Requirement: Mount uniqueness per asset type

`pm-core` SHALL reject any graph where two packages of the same asset type share one normalized `mount`.

#### Scenario: Duplicate Nushell module mount fails closed

- **WHEN** two `kind = "nu"` packages both map to `mount = "vsh"`
- **THEN** resolution fails with a conflict error naming both keys

### Requirement: Deterministic lockfile serialization

`pm-core` SHALL write `pm.lock` sorted by package key.
Each row SHALL record `source`, `version`, `kind`, `mount`, `signer` (when signed), download digest, and `tree_blake3`.

#### Scenario: Repeated lock on unchanged inputs is identical

- **WHEN** `pm lock` runs twice on the same manifest and artifacts
- **THEN** the `pm.lock` output bytes match

### Requirement: Nested manifest resolution

`pm-core` SHALL resolve nested `pm.toml` files found inside fetched package roots and record all resolved packages in `pm.lock`.

#### Scenario: Nested module dependency is locked

- **WHEN** package `a` contains a `pm.toml` that needs `b`
- **THEN** `pm.lock` records both `a` and `b`, and version conflicts for one `(kind, mount)` fail closed
