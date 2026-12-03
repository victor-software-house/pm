# pm

A signed, locked package manager for non-binary assets with content-addressed storage and typed directory projections.

## Overview

`pm` manages versioned, non-executable packages such as Nushell modules, rule packs, agent skills, templates, and schemas without copying files into repositories or misusing binary tool managers.

- **Signed and locked:** resolves packages from [`packslip`](https://packslip.dev) v1 release bundles (platform-independent artifacts and typed `[[resource]]` entries), OCI manifest digests, or pinned Git commits, recording signer identity, SHA-256 download digests, and extracted BLAKE3 tree hashes in `pm.lock`.
- **Content-addressed global store:** extracts each verified tree once into a read-only BLAKE3 store (`$XDG_DATA_HOME/pm/store/`), guarded by verified file locks and reclaimed by `pm store gc`.
- **Typed symlink projections:** links resolved packages into one root per asset kind (`nu` for `NU_LIB_DIRS`, `kiban-pack` for rule packs, `skill` for agent skills, `asset` for pinned files) either out of tree under `$XDG_STATE_HOME/pm/env/` or opt-in under `.pm/`.
- **Offline and CI safe:** `pm sync --locked` refuses drift, digest mismatches, and signer changes, and completes offline when the store is warm.

## Workspace layout

The binary is named `pm` (`[[bin]] name = "pm"` inside `pm-cli`).

| Crate | Role |
|:--|:--|
| `pm-core` | Manifest (`pm.toml`), lockfile (`pm.lock`), asset kinds, dependency graph, and error types |
| `pm-store` | Read-only BLAKE3 global store, safe archive extraction, symlink projections, and garbage collection |
| `pm-fetch` | Verified `packslip` v1, OCI digest, and pinned Git fetchers with mirror URL rewrite support |
| `pm-cli` | Thin `pm` CLI (`sync`, `lock`, `add`, `remove`, `env`, `path`, `list`, `verify`, `store`) |

## Status

Version `0.0.0` (first release will be `0.0.1`).

## License

[MIT](LICENSE)
