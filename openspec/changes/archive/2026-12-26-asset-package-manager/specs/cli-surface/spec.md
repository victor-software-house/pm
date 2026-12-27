# CLI surface and env export

## Purpose

Define `pm` commands, `--locked` and `--offline` rules, global profiles, and projection-driven env exports in `pm-cli`.

## ADDED Requirements

### Requirement: Locked and offline sync guarantees

`pm sync --locked` SHALL not edit `pm.lock` and SHALL fail on drift, digest mismatch, or signer drift.
It SHALL pass offline when every locked `tree_blake3` is already in the store.

#### Scenario: Warm store syncs offline in CI

- **WHEN** `pm sync --locked --offline` runs with all locked trees in `PM_STORE_DIR`
- **THEN** `pm` verifies the trees, builds the symlink roots, and exits `0` with no network call

#### Scenario: Manifest drift fails locked sync

- **WHEN** `pm.toml` changes a version without updating `pm.lock` and `pm sync --locked` runs
- **THEN** `pm` exits non-zero, names the drifted key, and does not change `pm.lock`

### Requirement: Projection-driven environment export

`pm env` SHALL print `env_var` exports for every active projection that configures one, including built-in presets (`NU_LIB_DIRS`, `KIBAN_PACKS_DIR`, `PM_SKILLS_DIR`, `PM_ASSETS_DIR`) and custom `[projections.<name>]` entries.
It SHALL support `--shell nu`, `--shell sh`, and `--shell json`.

#### Scenario: Nushell imports linked module via bare use

- **WHEN** a shell loads `pm env --shell nu` and runs `nu -c 'use vsh/check.nu *'`
- **THEN** Nushell loads `vsh/check.nu` from the single `NU_LIB_DIRS` root at parse time

#### Scenario: Custom projection exports its own env var

- **WHEN** a manifest defines `[projections.schemas]` with `env_var = "SCHEMA_DIRS"` and runs `pm env --shell json`
- **THEN** the JSON output maps `SCHEMA_DIRS` to `<root>/schemas`

### Requirement: Integrity verification command

`pm verify` SHALL re-hash every stored tree in the active manifest and fail if any file changed or is missing.

#### Scenario: Altered store file fails verify

- **WHEN** a file in `$XDG_DATA_HOME/pm/store/<tree_blake3>/` changes and `pm verify` runs
- **THEN** `pm verify` exits non-zero naming the package and hash mismatch

### Requirement: Global user profile support

`pm --global` (`-g`) SHALL read `$XDG_CONFIG_HOME/pm/pm.toml` and `$XDG_CONFIG_HOME/pm/pm.lock` and share the same global store.

#### Scenario: Global Nushell modules work outside any repo

- **WHEN** `pm --global sync --locked` runs outside a repo
- **THEN** `pm` links the global profile and `pm --global env --shell nu` prints its `NU_LIB_DIRS`
