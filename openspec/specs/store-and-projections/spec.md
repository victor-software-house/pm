# store-and-projections Specification

## Purpose

Define the read-only BLAKE3 global store, safe archive extract, generic symlink projections, and garbage collection (GC) in `pm-store`.

## Requirements

### Requirement: Read-only global store

`pm-store` SHALL store each tree once at `$XDG_DATA_HOME/pm/store/<tree_blake3>/` (`PM_STORE_DIR` overrides it).
Trees SHALL be read-only and renamed into place under a per-hash file lock.

#### Scenario: Concurrent sync calls share one store entry

- **WHEN** two `pm sync` runs extract the same `tree_blake3` at once
- **THEN** the file lock orders them and both leave one valid read-only tree

### Requirement: Safe archive extraction and layout checks

`pm-store` SHALL reject archives with absolute paths, `..` parts, hardlinks, device nodes, or symlinks pointing outside the tree root.
It SHALL validate each extracted tree against its `Projection.layout` rule before committing to the store.

#### Scenario: Archive with parent path is rejected

- **WHEN** a tarball contains `../escape.nu`
- **THEN** extract fails, deletes the staging folder, and leaves the store clean

### Requirement: Single-root symlink projections without copying

`pm-store` SHALL link installed packages by `Projection.dir` into `<root>/<projection.dir>/<mount>` with symlinks only, using no consumer-specific branches.

#### Scenario: Nushell modules share one NU_LIB_DIRS path

- **WHEN** a manifest installs three `projection = "nu"` packages named `vsh`, `nutest`, and `gitx`
- **THEN** `<root>/nu` contains three symlinks to the store and `NU_LIB_DIRS` needs only that one path

### Requirement: Out-of-tree and local layouts

`pm-store` SHALL link under `$XDG_STATE_HOME/pm/env/<manifest-hash>/` by default and support `<project>/.pm/` via `layout = "local"` or `--local`, using atomic swaps.

#### Scenario: Default sync leaves repo worktree clean

- **WHEN** `pm sync` runs with default settings
- **THEN** no `.pm/` folder is created in the repo and links live under `$XDG_STATE_HOME/pm/env/`

### Requirement: Garbage collection via GC roots

`pm-store` SHALL write one GC root per active link root and remove unused store trees in `pm store gc`, with `--dry-run` preview.

#### Scenario: Unreferenced store entry is deleted

- **WHEN** a package version leaves all active link roots and `pm store gc` runs
- **THEN** that `<tree_blake3>` folder is deleted and all live entries stay intact

### Requirement: Opt-in archive codec features

`pm-store` SHALL set `default = []` and gate `tar`, `gzip`, `xz`, `zstd`, `zip`, and `archives` behind opt-in Cargo features.
Folder ingest, BLAKE3 hashes, link roots, and garbage collection (GC) SHALL build and work with no codec features on.

#### Scenario: Disabled archive format returns a clear error

- **WHEN** `pm-store` builds without `zip` and reads a `.zip` file
- **THEN** ingest returns `StoreError::UnsupportedArchiveFormat` naming `zip` and does not panic

#### Scenario: Core store builds with no codec crates

- **WHEN** a caller links `pm-store` with `default-features = false`
- **THEN** `tar`, `flate2`, `lzma-rust2`, `ruzstd`, and `zip` stay out of the build

### Requirement: Build-time derives in pm-store

`pm-store` SHALL use `bok` (`builder`, `with`, `getter`, `enum-str`) on `StorePaths`, `ProjectionMount`, `StoreStatus`, `StripPrefix`, `CommitOutcome`, `GcMode`, and `ArchiveFormat`.

#### Scenario: StorePaths uses fluent updates and getters

- **WHEN** a caller updates `StorePaths` with `with_*` methods
- **THEN** the new data, state, and config roots apply across store and GC calls
