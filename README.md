# pm

A signed, locked package manager for non-binary assets.
It keeps one shared store and links files into generic symlink projections.

## Overview

`pm` manages Nushell modules, rule packs, agent skills, templates, schemas, and any other file tree.
It does not copy files into a repo or put non-tools on `PATH`.

- **Signed and locked:** reads [`packslip`](https://packslip.dev) v1 bundles, OCI digests, or pinned Git commits.
  `pm.lock` saves signer details, SHA-256 digests, and BLAKE3 tree hashes.
- **Shared global store:** extracts each tree once into `$XDG_DATA_HOME/pm/store/`.
  Store entries are read-only and guarded by file locks.
  `pm store gc` removes unused entries.
- **Generic symlink projections:** links packages into named symlink roots driven by `Projection` definitions, with `nu`, `kiban`, `skills`, and `assets` shipped as built-in presets and custom `[projections.<name>]` entries supported in `pm.toml`.
  By default it writes under `$XDG_STATE_HOME/pm/env/`.
  Repos can also opt into `.pm/`.
- **Offline in CI:** `pm sync --locked` rejects drift, bad digests, and signer changes.
  When the store is warm, it needs no network.

## Workspace layout

The binary is `pm` (`[[bin]] name = "pm"` in `pm-cli`).

| Crate | Role |
|:--|:--|
| `pm-core` | Generic `Projection`, `LayoutRule`, built-in presets, `pm.toml`, `pm.lock`, graph, and errors |
| `pm-store` | Read-only BLAKE3 store, safe archive extract, symlink projections, and cleanup |
| `pm-fetch` | Verified `packslip` v1, OCI digest, and Git commit fetchers |
| `pm-cli` | Thin `pm` CLI (`sync`, `lock`, `add`, `remove`, `env`, `path`, `list`, `verify`, `store`) |

## Status

Version `0.0.0` (first release will be `0.0.1`).

## License

[MIT](LICENSE)
