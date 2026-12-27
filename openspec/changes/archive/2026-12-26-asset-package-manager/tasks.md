# Tasks: `pm` asset package manager

Tracked as [PM-001][tasks].

## 1. Pure core (`pm-core`)

- [x] 1.1 Build `Projection`, `LayoutRule`, built-in presets (`nu`, `kiban`, `skills`, `assets`), `pm.toml` and `pm.lock` serde types (`deny_unknown_fields`), mount checks, and sorted lock output in [`pm-core`][pm-core].
  Verify: tests check bad keys, custom `[projections.<name>]` rows, `..` mounts, clashes, and stable lock bytes.
- [x] 1.2 Build nested `pm.toml` graph resolution and clash checks in `pm-core`.
  Verify: tests prove sorted lock output and errors on clashing nested versions.

## 2. Store and symlink roots (`pm-store`)

- [x] 2.1 Build `tree_blake3` hashing, `LayoutRule` checks, and safe tar/zip extract into `$XDG_DATA_HOME/pm/staging/` with read-only modes and atomic rename under [`unixd-os`][unixd-os] locks.
  Verify: tests reject `../`, absolute paths, hardlinks, bad links, and bad layouts, and prove lock safety under parallel runs.
- [x] 2.2 Build atomic symlink roots (`state` default and `.pm/` opt-in) driven by `Projection`, plus garbage collection (GC) roots and `gc --dry-run` in [`pm-store`][pm-store].
  Verify: tests check zero file copies, custom roots, atomic root swap, and safe cleanup of unused store entries.

## 3. Verified fetchers (`pm-fetch`)

- [x] 3.1 Build `packslip:` v1 fetch with the [`packslip`][packslip] crate (`default-features = false`) for platform-neutral artifacts and `archive`/`asset`/`repo` resources using `Projection.resource_prefix`, rejecting `exec`, with signer pins and mirror rewrites (`PM_MIRROR_URL`, `PM_NO_MIRROR`).
  Verify: saved `packslip.sigstore.json` fixtures pass, fail on bad digest or signer, and reject `exec`.
- [x] 3.2 Build `oci:` digest fetch and full-SHA `git:` commit fetch in [`pm-fetch`][pm-fetch].
  Verify: local HTTP and Git fixtures prove digest checks and branch rejection under `--locked`.

## 4. CLI and Nushell checks (`pm-cli`)

- [x] 4.1 Wire `pm` commands (`lock`, `sync`, `add`, `remove`, `env`, `path`, `list`, `verify`, `store`) on [`ctl-core`][ctl-core] with `--locked`, `--offline`, `--local`, and `--global`.
  Verify: tests prove offline `--locked` sync, drift failure, `pm verify`, custom roots, and `nu -n` `use <mount>/<mod>` via `pm env --shell nu`.
- [x] 4.2 Add `verctl` release config (`.config/ver.toml` and `packslip.sigstore.json` for `linux-x64-musl`, `linux-arm64-musl`, `darwin-arm64`) for `0.0.1`.
  Verify: release dry-run prints a valid plan and `verify / Verify` passes.
  Evidence (2026-12-26 UTC): Activated in [commit `7d47056`][c-7d47056] and shipped in [`v0.0.1`][v001] through [`v0.0.4`][v004].

[tasks]: ../../../../tasks.yaml
[pm-core]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-core/src/lib.rs
[pm-store]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-store/src/lib.rs
[pm-fetch]: https://github.com/victor-software-house/pm/blob/404c806/crates/pm-fetch/src/lib.rs
[unixd-os]: https://github.com/victor-software-house/unixd
[packslip]: https://packslip.dev
[ctl-core]: https://github.com/victor-software-house/ctl-core
[c-7d47056]: https://github.com/victor-software-house/pm/commit/7d47056
[v001]: https://github.com/victor-software-house/pm/releases/tag/v0.0.1
[v004]: https://github.com/victor-software-house/pm/releases/tag/v0.0.4
