# Design: `pm` asset package manager

This design covers [PM-001][tasks] for the [`pm`][readme] workspace (`pm-core`, `pm-store`, `pm-fetch`, `pm-cli`).

## 1. Crate boundaries

```text
pm-cli (bin "pm", ctl-core)
  ├──► pm-fetch (packslip verifier, OCI, pinned git, sync HTTP)
  ├──► pm-store (BLAKE3 global store, archive extract, symlink roots, unixd-os locks)
  └──► pm-core  (pm.toml, pm.lock, AssetClass, graph, errors; zero IO)
```

1. **`pm-core` stays pure:** no disk, network, archive, or async code.
   All other crates share its manifest, lock, mount, and error types.
2. **`pm-store` stays sync and small:** tools such as [kiban][kiban] can link `pm-store` without pulling HTTP, TLS, or Tokio.
3. **`pm-fetch` owns network and trust checks:** `packslip` (`default-features = false`), HTTP/TLS, OCI, and Git stay behind `cargo-deny` `wrappers`.
4. **`pm-cli` stays thin:** parses flags with [`ctl-core`][ctl-core], calls `pm-fetch` and `pm-store`, and contains no core logic.

## 2. Manifest (`pm.toml`) and lockfile (`pm.lock`)

### 2.1 Manifest shape

```toml
[settings]
layout = "state" # "state" (default, out-of-tree) or "local" (.pm/ symlinks)

[packages.vsh-nu]
source = "packslip:github.com/victor-software-house/nu-lib"
version = "0.2.0"
kind = "nu"
mount = "vsh"

[packages.vsh-rules]
source = "packslip:github.com/victor-software-house/kiban-packs"
version = "0.1.0"
kind = "kiban-pack"

[packages.kiban-skill]
source = "packslip:github.com/victor-software-house/kiban"
version = "0.1.0"
kind = "skill"
resource = "skill/kiban"
```

1. Every table uses `#[serde(deny_unknown_fields)]` so typos fail on parse.
2. `mount` defaults to the package key.
   It must be a relative path with no `..` or leading `/`, unique within its asset type.
   Two packages targeting the same `(kind, mount)` fail with a conflict error.
3. Nested dependencies: if a fetched package root has its own `pm.toml`, `pm lock` resolves it into `pm.lock` too.
   Conflicting versions or hashes for one `(kind, mount)` fail closed with an error instead of hiding one entry.

### 2.2 Lockfile shape

`pm.lock` sorts all packages by key and records:

1. `source`, `version` (or full 40-hex Git SHA / OCI digest), `kind`, `mount`, and optional `resource`.
2. `signer`: for `packslip:` entries, the verified `scheme`, `issuer`, `key_id`, and `pin_workflow`.
   Any later bundle signed by another repo or workflow fails checks.
3. `archive_sha256` (or `manifest_digest` for OCI) for the downloaded file.
4. `tree_blake3`: a BLAKE3 hash over sorted paths, file modes (`0444` or `0555`), relative symlink targets, and file bytes.
   This hash is the store key.

### 2.3 Alternatives considered

- **Using `mise.lock` via `[tools]` archives:** `mise` puts each tool on `PATH` and drops prior values of non-`PATH` env vars (`NU_LIB_DIRS`).
  It has no root model for Nushell modules, rule packs, or skills.
- **Using `nupm`:** it is ~1,200 lines of early Nushell with no releases, no lockfile, and no signature checks.
  It copies files and works only for Nushell.
- **Putting a store inside `kiban`:** Nushell modules, skills, and schemas do not belong in a linter.

## 3. Verified source fetchers (`pm-fetch`)

1. **`packslip:<project>` (primary):**
   - Fetches `packslip.sigstore.json` for `version`, applying `PM_MIRROR_URL` or `[settings.mirrors]` rewrites first.
   - Verifies the Dead Simple Signing Envelope (DSSE) bundle and signer with the [`packslip`][packslip] crate (`default-features = false`).
   - Picks either the named `[[resource]]` (`archive`, `asset`, or `repo`) or the platform-neutral `[[artifact]]` (`os == None`, `arch == None`).
   - Rejects `exec` resources because `pm` never runs downloaded vendor code.
   - Checks the file bytes against the signed SHA-256 digest before extract.
2. **`oci:<registry>/<repo>@sha256:<digest>`:**
   - Pulls the OCI manifest, checks its digest, checks each layer blob digest, and rejects escaping symlinks.
3. **`git:<url>` with `rev = "<40-hex-sha>"`:**
   - Fallback for repos without `packslip` releases.
   - Rejects branches or mutable tags under `--locked`.
   - Checks `HEAD == rev`, strips `.git`, and locks `tree_blake3`.
4. **Overrides and disable paths:**
   - `PM_MIRROR_URL` or `[settings.mirrors]` rewrites upstream prefixes to a mirror.
   - `PM_NO_MIRROR=1` disables all mirror rewrites.
   - `PM_OFFLINE=1` or `--offline` disables all network calls and reads only the local store.

## 4. Store and symlink roots (`pm-store`)

1. **Store path:** `$XDG_DATA_HOME/pm/store/<tree_blake3>/` (override: `PM_STORE_DIR`).
2. **Atomic, locked extract:**
   - Takes a per-hash `(dev, ino)` lock through [`unixd-os`][unixd-os] so parallel runs never race.
   - Extracts into `$XDG_DATA_HOME/pm/staging/` and rejects absolute paths, `..`, hardlinks, device nodes, and escaping symlinks.
   - Strips one shared top folder by default (`strip_prefix = false` disables this).
   - Computes `tree_blake3`, checks it against `pm.lock` under `--locked`, sets `0444`/`0555` modes, syncs, and renames into `store/<tree_blake3>/`.
3. **One symlink root per asset type (no copies):**
   - Default (`layout = "state"`): `$XDG_STATE_HOME/pm/env/<manifest-hash>/` (override: `PM_STATE_DIR`).
     Git worktrees stay clean.
   - Opt-in (`layout = "local"` or `pm sync --local`): `<project-root>/.pm/` (gitignored).
   - Each package links as `<root>/<type>/<mount> -> <store>/<tree_blake3>/<subpath>`.
   - Updates build `<root>.tmp` and swap it in one rename.
   - `NU_LIB_DIRS` takes one path (`<root>/nu`), so `use <mount>/<mod>` works in `mise`, shells, CI, `nu-lint`, and `nu --ide-check`.
4. **Garbage collection (GC):**
   - Each active root adds a link in `$XDG_STATE_HOME/pm/gcroots/<manifest-hash>`.
   - `pm store gc` locks the store, drops dead links, finds live hashes, and deletes unreferenced store dirs.
   - `pm store gc --dry-run` prints what it would delete and changes nothing.

## 5. CLI surface (`pm-cli`)

| Command | Role |
|:--|:--|
| `pm lock` | Resolve `pm.toml` and nested manifests, check signatures and hashes, write `pm.lock` |
| `pm sync [--locked] [--offline] [--local]` | Fill the store and rebuild symlink roots |
| `pm add <source> --kind <type> [--version <v>] [--mount <m>]` | Add to `pm.toml`, lock, and sync |
| `pm remove <name>` | Remove from `pm.toml`, re-lock, and rebuild roots |
| `pm env [--shell nu\|sh\|json]` | Print `NU_LIB_DIRS`, `KIBAN_PACKS_DIR`, `PM_SKILLS_DIR`, and `PM_ASSETS_DIR` |
| `pm path [<name> \| --kind <type>]` | Print a root or package path |
| `pm list` | Show locked packages, types, mounts, versions, and store state |
| `pm verify` | Re-hash store trees and check them against `pm.lock` |
| `pm store status \| gc [--dry-run]` | Show store size or delete unreferenced trees |

- `pm --global` (`-g`) targets `$XDG_CONFIG_HOME/pm/pm.toml` and `$XDG_CONFIG_HOME/pm/pm.lock` using the same store.
- `pm-cli` uses [`ctl-core`][ctl-core] open formats (`pretty`, `json`, `tsv`) and exit codes (`0` ok, `1` check or runtime error, `2` usage or manifest error).

[tasks]: ../../../tasks.yaml
[readme]: ../../../README.md
[kiban]: https://github.com/victor-software-house/kiban
[ctl-core]: https://github.com/victor-software-house/ctl-core
[packslip]: https://packslip.dev
[unixd-os]: https://github.com/victor-software-house/unixd
