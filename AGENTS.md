# pm: contributor and agent guidance

`pm` is a public MIT Rust workspace for signed, locked non-binary assets.

## Core rules

1. **Public repo rules:** never name private repos, internal hosts, or private tools in tracked files, commits, or pull requests.
2. **Clear crate splits:** keep `pm-core` pure with no disk, network, or async code.
   Keep archive extract, store locks, and symlink roots in `pm-store`.
   Keep HTTP, TLS, OCI, Git, and `packslip` checks in `pm-fetch`.
   Keep `pm-cli` thin and enforce each split with `cargo-deny` `wrappers`.
3. **No file copies in repos:** store each asset tree once under `$XDG_DATA_HOME/pm/store/`.
   Link into target roots with symlinks only.
4. **Fail closed:** `--locked` rejects missing lock rows, unpinned refs, bad digests, signer drift, and bad archive paths.
5. **No async runtime:** `pm-core` and `pm-store` stay sync so other Rust tools can link them cheaply.

## Planning and releases

- Plan new work in `openspec/changes/` and track it in `tasks.yaml` (`PM-###`).
- Starts at `0.0.0`; the first release is `0.0.1`.
- Release `pm-core`, `pm-store`, `pm-fetch`, and `pm-cli` (`[[bin]] name = "pm"`) at one version.
  Attach `packslip.sigstore.json` archives for `linux-x64-musl`, `linux-arm64-musl`, and `darwin-arm64`.

## Writing

Use plain English in comments, errors, docs, commits, and pull requests.
Start each Markdown sentence on its own line with no em-dashes and no emojis.
