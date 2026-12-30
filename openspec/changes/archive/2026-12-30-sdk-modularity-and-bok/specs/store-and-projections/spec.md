# Store and symlink roots delta

## ADDED Requirements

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
