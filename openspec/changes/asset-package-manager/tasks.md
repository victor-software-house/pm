# Tasks: `pm` asset package manager

Tracked as [PM-001][tasks].

## 1. Pure core (`pm-core`)

- [ ] 1.1 Implement `pm.toml` and `pm.lock` serde types (`deny_unknown_fields`), `AssetClass`, mount checks, and sorted lock output in [`pm-core`][pm-core].
  Verify: unit tests check bad keys, `..` mounts, mount clashes, and stable lock bytes.
- [ ] 1.2 Implement nested `pm.toml` graph resolution and clash checks in `pm-core`.
  Verify: unit tests prove sorted lock output and errors on clashing nested versions.

## 2. Store and symlink roots (`pm-store`)

- [ ] 2.1 Implement `tree_blake3` hashing and safe tar/zip extract into `$XDG_DATA_HOME/pm/staging/` with read-only modes and atomic rename under [`unixd-os`][unixd-os] locks.
  Verify: tests reject `../`, absolute paths, hardlinks, and escaping links, and prove lock safety under parallel runs.
- [ ] 2.2 Implement atomic symlink roots (`state` default and `.pm/` opt-in) with one folder per asset type, plus garbage collection (GC) roots and `gc --dry-run` in [`pm-store`][pm-store].
  Verify: tests confirm zero file copies, atomic root swap, and safe deletion of unused store entries.

## 3. Verified fetchers (`pm-fetch`)

- [ ] 3.1 Implement `packslip:` v1 fetch with the [`packslip`][packslip] crate (`default-features = false`) for platform-neutral artifacts and `archive`/`asset`/`repo` resources, rejecting `exec`, with signer pins and mirror rewrites (`PM_MIRROR_URL`, `PM_NO_MIRROR`).
  Verify: recorded `packslip.sigstore.json` fixtures pass, fail on altered digest or signer, and reject `exec`.
- [ ] 3.2 Implement `oci:` digest fetch and full-SHA `git:` commit fetch in [`pm-fetch`][pm-fetch].
  Verify: local HTTP and Git fixtures prove digest checks and branch rejection under `--locked`.

## 4. CLI and Nushell checks (`pm-cli`)

- [ ] 4.1 Wire `pm` commands (`lock`, `sync`, `add`, `remove`, `env`, `path`, `list`, `verify`, `store`) on [`ctl-core`][ctl-core] with `--locked`, `--offline`, `--local`, and `--global`.
  Verify: tests prove offline `--locked` sync, drift failure, `pm verify`, and `nu -n` `use <mount>/<mod>` via `pm env --shell nu`.
- [ ] 4.2 Add `verctl` release config (`.ctl/ver.yaml` and `packslip.sigstore.json` for `linux-x64-musl`, `linux-arm64-musl`, `darwin-arm64`) for `0.0.1`.
  Verify: release dry-run prints a valid plan and `verify / Verify` passes.

[tasks]: ../../../tasks.yaml
[pm-core]: ../../../crates/pm-core/src/lib.rs
[pm-store]: ../../../crates/pm-store/src/lib.rs
[pm-fetch]: ../../../crates/pm-fetch/src/lib.rs
[unixd-os]: https://github.com/victor-software-house/unixd
[packslip]: https://packslip.dev
[ctl-core]: https://github.com/victor-software-house/ctl-core
