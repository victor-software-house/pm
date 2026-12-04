---
name: pm
description: "Install, lock, verify, and project non-binary asset packages from pm.toml and pm.lock."
---

# pm

`pm` manages non-binary assets such as Nushell libraries, `kiban` rule packs, agent skills, and static files.
It verifies upstream signatures and digests, unpacks each tree into a content-addressed store, and projects symlinks into a root directory.

## When to use

Use `pm` when a repository or global profile declares dependencies in `pm.toml` and pins them in `pm.lock`.
Run `pm describe --format json` or `pm skill` from the installed binary for the full schema of every command and flag.

## Rules

- Keep `pm.lock` committed beside `pm.toml`.
- Run `pm sync --locked` in CI so drift between `pm.toml` and `pm.lock` fails before materialization.
- Use `--offline` with `--locked` when reading only from the local content-addressed store.
- Use `pm --global` (`-g`) to operate on the user profile under `$XDG_CONFIG_HOME/pm/`.

## Common commands

| Command | Purpose |
| :--- | :--- |
| `pm add <source> --projection <name>` | Add a package to `pm.toml`, lock it, and materialize roots |
| `pm remove <name>` | Remove a package from `pm.toml`, update `pm.lock`, and rebuild roots |
| `pm lock` | Resolve `pm.toml` and write `pm.lock` |
| `pm sync [--locked] [--offline] [--local]` | Hydrate the store and rebuild symlink roots |
| `pm list` | Show locked packages, projections, mounts, versions, and store state |
| `pm verify` | Re-hash materialized store trees against `pm.lock` |
| `pm env --shell <sh\|nu\|json>` | Print environment variables for active projections |
| `pm path [<name> \| --projection <name>]` | Print the active root, a projection directory, or a mounted package path |
| `pm store status` | Show global store disk usage and active root counts |
| `pm store gc [--dry-run]` | Delete unreferenced store trees and stale root links |
| `pm describe [command...]` | Print the machine-readable command catalog |
| `pm skill` | Print the generated command reference skill document |

## Built-in projections

| Preset | Directory | Environment variable |
| :--- | :--- | :--- |
| `nu` | `nu` | `NU_LIB_DIRS` |
| `kiban` | `kiban` | `KIBAN_PACKS_DIR` |
| `skills` | `skills` | `PM_SKILLS_DIR` |
| `assets` | `assets` | `PM_ASSETS_DIR` |
