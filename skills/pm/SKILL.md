---
name: pm
description: "Install, lock, check, and link asset packs from pm.toml and pm.lock."
---

# pm

`pm` manages asset packs such as Nushell libs, `kiban` rule packs, agent skills, and static files.
It checks each signature and hash, unpacks files into a store, and links them into a root dir.

## Scope

Use `pm` when a repo or global profile declares packs in `pm.toml` and pins them in `pm.lock`.
Run `pm describe --format json` or `pm skill` for the full list of verbs and flags.

## Rules

- Commit `pm.lock` next to `pm.toml`.
- Run `pm sync --locked` in CI so drift fails before links are built.
- Pass `--offline` with `--locked` to read only from the local store.
- Pass `pm --global` (`-g`) to work on the user profile in `$XDG_CONFIG_HOME/pm/`.

## Common verbs

| Command | Action |
| :--- | :--- |
| `pm add <source> --projection <name>` | Add a pack to `pm.toml`, lock it, and build links |
| `pm remove <name>` | Drop a pack from `pm.toml`, update `pm.lock`, and rebuild links |
| `pm lock` | Resolve `pm.toml` and write `pm.lock` |
| `pm sync [--locked] [--offline] [--local]` | Fill the store and rebuild links |
| `pm list` | Show locked packs, projections, mounts, tags, and store state |
| `pm verify` | Re-hash store trees against `pm.lock` |
| `pm env --shell <sh\|nu\|json>` | Print env vars for active projections |
| `pm path [<name> \| --projection <name>]` | Print the root, a projection dir, or a mounted pack path |
| `pm store status` | Show store disk use and active root counts |
| `pm store gc [--dry-run]` | Delete unused store trees and dead root links |
| `pm describe [command...]` | Print the catalog of verbs and flags |
| `pm skill` | Print the generated skill file for agents |

## Presets

| Name | Dir | Env var |
| :--- | :--- | :--- |
| `nu` | `nu` | `NU_LIB_DIRS` |
| `kiban` | `kiban` | `KIBAN_PACKS_DIR` |
| `skills` | `skills` | `PM_SKILLS_DIR` |
| `assets` | `assets` | `PM_ASSETS_DIR` |
