# Proposal

## Motivation

[`pm`][readme] already locks, checks, stores, and links non-binary assets as a CLI.
Four gaps hold it back as a reusable Rust SDK and crates.io library set:

1. Workspace flow (`lock`, `sync`, `outdated`, `update`, `verify`, discovery, and file edits) lives inside [`pm-cli`][pm-cli-ws].
   Other Rust tools cannot embed `pm` as a library without copying that code.
2. Library defaults pull heavy crates.
   [`pm-store`][pm-store-toml] always builds `tar`, `flate2`, `lzma-rust2`, `ruzstd`, and `zip`.
   [`pm-fetch`][pm-fetch-toml] turns on `git`, `http`, `oci`, `packslip`, and `tuf-root` by default, and CI runs no `feature_sets` check.
3. [`pm-core`][pm-core-toml] reads TOML only and writes built-in presets by hand in Rust.
   None of the crates use [`bok`][bok] `0.0.1` for builders, readers, enum codecs, or build-time defaults.
4. Crate folders repeat the `pm-` prefix (`crates/pm-*`).
   [`pm-fetch` tests][pm-fetch-tests] hand-roll a raw `TcpListener` HTTP mock, and crates.io publishing is still off.

This change belongs to [PM-003][tasks].

## Changes

1. Rename `crates/pm-*` to `crates/{core,store,fetch,cli}/`.
   Add a public [`pm-sdk`][design] crate at `crates/sdk/` that owns workspace runs and re-exports the leaf crates.
   Keep `pm-cli` thin as `[[bin]] name = "pm"`.
2. Make library defaults small with opt-in features.
   Add `feature_sets` in [`.copier-answers.yml`][copier] so `check:features` builds `--no-default-features`, each feature alone, and `--all-features`.
3. Use [`ctl-input`][ctl-core] in `pm-core` with `toml` on by default and `yaml` and `json` opt-in.
4. Use [`bok`][bok] `0.0.1` on public request, option, config, and enum types.
   Move built-in presets (`nu`, `kiban`, `skills`, `assets`) to a TOML file built via `bok::Defaults`.
5. Replace the raw `TcpListener` mock in [`pm-fetch` tests][pm-fetch-tests] with `tiny_http`.
   Share `insta` filters through `rstest` fixtures.
6. Turn on crates.io OpenID Connect (OIDC) publishing in [`.config/ver.toml`][ver-toml] and `.copier-answers.yml` for `pm-core`, `pm-store`, `pm-fetch`, `pm-sdk`, and `pm-cli`.

## Capabilities

### New Capabilities

- `workspace-sdk`: public `pm-sdk` crate, workspace flow API, stripped folder layout, feature matrix, and crates.io OIDC setup.

### Modified Capabilities

- `manifest-and-lock`: TOML-default `ctl-input` parsing (`toml`, `yaml`, `json`), `bok` derives, and build-time presets.
- `store-and-projections`: `default = []`, opt-in codec features (`tar`, `gzip`, `xz`, `zstd`, `zip`, `archives`), and `bok` derives.
- `verified-fetch`: `default = []`, opt-in source features (`http`, `packslip`, `tuf-root`, `oci`, `git`, `all-sources`), `bok` builders, and `tiny_http` tests.

## Impact

1. Layout: moves `crates/pm-*` to `crates/{core,store,fetch,cli}` and adds `crates/sdk` (`pm-sdk`), updating [`Cargo.toml`][cargo-toml], `deny.toml`, and [`.config/ver.toml`][ver-toml].
2. Crates: adds `bok = "0.0.1"` (`default-features = false`), `ctl-input` in `pm-core`, and `tiny_http` in `pm-fetch` dev-dependencies.
3. Users: Rust callers link `pm-sdk` or leaf crates with only the features they need.
   CLI users keep the `pm` command and `pm.lock` format as before.

[readme]: ../../../../README.md
[tasks]: ../../../../tasks.yaml
[design]: ./design.md
[cargo-toml]: ../../../../Cargo.toml
[copier]: ../../../../.copier-answers.yml
[ver-toml]: ../../../../.config/ver.toml
[pm-cli-ws]: ../../../../crates/sdk/src/workspace.rs
[pm-core-toml]: ../../../../crates/core/Cargo.toml
[pm-store-toml]: ../../../../crates/store/Cargo.toml
[pm-fetch-toml]: ../../../../crates/fetch/Cargo.toml
[pm-fetch-tests]: ../../../../crates/fetch/tests/it/main.rs
[bok]: https://github.com/victor-software-house/bok
[ctl-core]: https://github.com/victor-software-house/ctl-core
