# pm

A signed, locked package manager and Rust SDK for non-binary assets.
It keeps one shared store and links files into generic symlink projections.

## Overview

`pm` manages Nushell modules, rule packs, agent skills, templates, schemas, and any other file tree.
It does not copy files into a repo or put non-tools on `PATH`.

- **Signed and locked:** reads [`packslip`](https://packslip.dev) v1 bundles, OCI digests, or pinned Git commits.
  `pm.lock` saves signer details, SHA-256 digests, and BLAKE3 tree hashes.
  Git fetches run through `gix` with no external `git` process.
- **Shared global store:** extracts `.tar.gz`, `.tar.zst`, `.tar.xz`, `.tar`, `.zip`, and raw files once into `$XDG_DATA_HOME/pm/store/`.
  Store entries are read-only and guarded by file locks.
  `pm store gc` removes unused entries.
- **Generic symlink projections:** links packages into named symlink roots driven by `Projection` definitions.
  Built-in presets (`nu`, `kiban`, `skills`, and `assets`) compile from `crates/core/src/assets/presets.toml`.
  Manifests can add custom `[projections.<name>]` entries with `env_mode` (`set`, `append`, or `prepend`).
  By default, links live under `$XDG_STATE_HOME/pm/env/`.
  Repos can also opt into `.pm/`.
- **Config discovery and mirrors:** discovers `.config/pm.toml` or `pm.toml` upward to the repository boundary.
  Supports TOML by default plus opt-in YAML and JSON parsing via `ctl-input`.
  Supports literal prefix mirrors and `regex:<pattern>` rules under `[settings.url_replacements]` or `PM_URL_REPLACEMENTS`.
- **Offline checks in CI:** `pm sync --locked --offline` rejects drift, bad digests, and signer changes.
  `pm sync --check` verifies the lockfile, store entries, and symlinks without writing disk or calling the network.

## Workspace layout

The binary is `pm` (`[[bin]] name = "pm"` in `pm-cli`).
Rust callers embed `pm-sdk` directly and opt into only the formats, codecs, and fetchers they need.

| Crate | Path | Default features | Opt-in features | Role |
|:--|:--|:--|:--|:--|
| `pm-core` | `crates/core` | `toml` | `yaml`, `json`, `all-formats` | `Projection`, `EnvMode`, `LayoutRule`, compiled presets, `pm.toml`, `pm.lock`, graph, and errors |
| `pm-store` | `crates/store` | none | `tar`, `gzip`, `xz`, `zstd`, `zip`, `archives` | Read-only BLAKE3 store, safe archive extract, symlink roots, and cleanup |
| `pm-fetch` | `crates/fetch` | none | `http`, `packslip`, `tuf-root`, `oci`, `git`, `all-sources` | Verified `packslip` v1, OCI (`oci-spec`), pure-Rust Git (`gix`), and mirror fetchers |
| `pm-sdk` | `crates/sdk` | `toml` | all leaf features, `full` | Facade re-exporting `core`, `store`, and `fetch`, plus workspace lock, sync, edit, verify, and env flows |
| `pm-cli` | `crates/cli` | `pm-sdk/full` | none | Thin `pm` binary over `pm-sdk` |

## Rust SDK quick start

Add `pm-sdk` with the feature tier you need:

```toml
[dependencies]
pm-sdk = { version = "0.0", features = ["full"] }
```

Use `pm-sdk` to discover a workspace, sync locked trees, and resolve mounted paths:

```rust,no_run
use pm_sdk::{
    LiveBackend, LockMode, ManifestLookup, OfflineMode, PlacementChoice, ProfileTarget,
    ProjectContext, load_manifest, sync_workspace,
};

let ctx = ProjectContext::discover(
    ProfileTarget::Project(None),
    ManifestLookup::RequireExisting,
)?;
let manifest = load_manifest(&ctx.manifest_path)?;
let backend = LiveBackend::new(&ctx);
let outcome = sync_workspace(
    &ctx,
    &manifest,
    LockMode::Locked,
    OfflineMode::Offline,
    PlacementChoice::FromManifest,
    &backend,
)?;
println!("linked {} mounts", outcome.root.links.len());
# Ok::<(), pm_sdk::SdkError>(())
```

## Commands

| Command | Role |
|:--|:--|
| `pm init [--config-dir] [--local] [--force]` | Create a starter `pm.toml` manifest |
| `pm lock` | Resolve manifests, verify signatures and hashes, and write `pm.lock` |
| `pm sync [--locked] [--offline] [--local] [--check]` | Fill the store and rebuild or check symlink roots |
| `pm add <source> --projection <name>` | Add a package, lock it, and sync roots |
| `pm remove <name>` | Remove a package, re-lock, and rebuild roots |
| `pm outdated [<package>...] [--check]` | Check upstream versions or Git refs |
| `pm update [<package>...] [--dry-run] [--local]` | Update selected packages safely |
| `pm env [--shell nu\|fish\|sh\|json] [--no-global]` | Print shell exports using projection `env_mode` |
| `pm path [<name> \| --projection <name>]` | Print the active root, projection dir, or package path |
| `pm list` | Show locked packages, mounts, versions, and store state |
| `pm verify` | Re-hash store trees against `pm.lock` |
| `pm store status \| gc [--dry-run]` | Inspect store usage or delete unreferenced trees |

## License

[MIT](LICENSE)
