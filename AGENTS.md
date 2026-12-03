# pm: contributor and agent guidance

`pm` is a public MIT Rust workspace providing a signed, locked package manager for non-binary assets.

## Core rules

1. **Public repository hygiene:** never name private repositories, internal hosts, private caches, or private tools in tracked files, commits, or pull requests.
2. **Modular crate boundaries:** keep `pm-core` pure with zero network, filesystem, or async dependencies.
   Isolate archive extraction, store locking, and symlink projections in `pm-store`.
   Isolate HTTP, TLS, OCI, Git, and `packslip` verification in `pm-fetch`.
   Keep `pm-cli` thin and enforce every boundary with `cargo-deny` `wrappers`.
3. **Zero copying into repositories:** every asset lives once in the read-only content-addressed store under `$XDG_DATA_HOME/pm/store/`.
   Projections use symlinks only, never file copies.
4. **Fail-closed verification:** `--locked` refuses missing lock entries, unpinned refs, digest mismatches, signer identity drift, and path-traversal or symlink escapes during extraction.
5. **No async runtime in core or store:** `pm-core` and `pm-store` stay synchronous and lightweight so other Rust tools can embed the store without pulling an async runtime.

## Planning and releases

- Unimplemented work is planned as OpenSpec changes under `openspec/changes/` and tracked in `tasks.yaml` (`PM-###`).
- Starts at `0.0.0`; the first release is `0.0.1`.
- Publishes `pm-core`, `pm-store`, `pm-fetch`, and `pm-cli` (`[[bin]] name = "pm"`) together at one workspace version, with signed `packslip.sigstore.json` release archives for `linux-x64-musl`, `linux-arm64-musl`, and `darwin-arm64`.

## Writing

Use plain technical English in comments, diagnostics, docs, commits, and pull requests.
Start each Markdown sentence on its own line with no em-dashes and no emojis.
