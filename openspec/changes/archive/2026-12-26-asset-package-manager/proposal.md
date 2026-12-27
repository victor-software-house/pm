# Proposal

## Motivation

Repos share non-binary assets such as [Nushell][nushell] modules, [kiban][kiban] rule packs, agent skills, templates, and schemas.
Today no shared tool signs, locks, and links them cleanly.

1. Tool managers such as [mise][mise] lock only `[tools]`.
   They add every tool to `PATH` and drop earlier values of non-`PATH` env vars (`toolset_env.rs:522-551`).
2. `mise` remote task includes (`oci::`, `git::`, `zip::`) expose tasks for `mise run`.
   They do not expose a stable `NU_LIB_DIRS` root for local scripts, shells, or editors.
3. [nupm][nupm] is ~1,200 lines of early Nushell code with no releases, no lockfile, and no signature checks.
   It copies files into `NUPM_HOME` and serves Nushell only.
4. A linter such as `kiban` should not own package fetch, lock, and store logic for all assets.

Meanwhile, [`packslip`][packslip] v1 already signs bundles with platform-neutral artifacts (`os: null`, `arch: null`, `bin: []`).
It also supports open `[[resource]]` rows (`skill/NAME`, `completion`, `man`, `cli-spec`, `nu-module/NAME`, `kiban-pack/NAME`, or custom names).

This change belongs to [PM-001][tasks].

## Changes

1. Define a generic `Projection` and `LayoutRule` model plus `pm.toml` and `pm.lock` schemas in [`pm-core`][pm-core].
   Ship `nu`, `kiban`, `skills`, and `assets` as built-in concrete `Projection` presets that repositories can extend via `[projections.<name>]`.
2. Build a read-only BLAKE3 global store (`$XDG_DATA_HOME/pm/store/`) and generic symlink projections in [`pm-store`][pm-store].
   Support out-of-tree (`$XDG_STATE_HOME/pm/env/`) and opt-in local (`.pm/`) layouts plus garbage collection (GC).
3. Build source fetchers in [`pm-fetch`][pm-fetch] for `packslip:` v1, `oci:` digests, and full-SHA `git:` pins.
   Add mirror URL rewrite support.
4. Build the `pm` binary in [`pm-cli`][pm-cli] (`sync`, `lock`, `add`, `remove`, `env`, `path`, `list`, `verify`, `store`) on [`ctl-core`][ctl-core].
   Fail closed under `--locked` and run offline when warm.

## Capabilities

### New Capabilities

- `manifest-and-lock`: generic `Projection` definitions, built-in presets, `pm.toml` and `pm.lock` schemas, graph resolution, and conflict checks.
- `store-and-projections`: read-only BLAKE3 store, file locks, safe extract, generic symlink projections, and GC roots.
- `verified-fetch`: `packslip` v1 signature and digest checks, OCI digest fetch, pinned Git fetch, and mirror rewrites.
- `cli-surface`: `pm` commands, `--locked` and `--offline` rules, projection-driven env export, and typed output.

## Impact

1. Code: `crates/pm-core`, `crates/pm-store`, `crates/pm-fetch`, and `crates/pm-cli` (`[[bin]] name = "pm"`).
2. Crates: `serde`, `toml`, `blake3`, `tar`, `flate2`, `zip`, `unixd-os`, `packslip` (`default-features = false`), sync HTTP/TLS in `pm-fetch`, and `ctl-core` in `pm-cli`.
   `cargo-deny` `wrappers` isolate each crate with zero async runtime.
3. Users: repos and dotfiles project any asset tree via built-in (`nu`, `kiban`, `skills`, `assets`) or custom projections with no copied files.

[nushell]: https://www.nushell.sh
[kiban]: https://github.com/victor-software-house/kiban
[mise]: https://mise.jdx.dev
[nupm]: https://github.com/nushell/nupm
[packslip]: https://packslip.dev
[tasks]: ../../../../tasks.yaml
[pm-core]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-core/src/lib.rs
[pm-store]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-store/src/lib.rs
[pm-fetch]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-fetch/src/lib.rs
[pm-cli]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-cli/src/main.rs
[ctl-core]: https://github.com/victor-software-house/ctl-core
