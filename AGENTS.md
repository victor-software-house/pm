# pm: contributor and agent guidance

`pm` is a public MIT Rust workspace for signed, locked non-binary assets.

## Core rules

1. **Public repo rules:** never name private repos, internal hosts, or private tools in tracked files, commits, or pull requests.
2. **Clear crate splits:** keep `pm-core` (`crates/core`) pure with no disk, network, or async code.
   Compile built-in presets from `crates/core/src/assets/presets.toml` via `#[derive(bok::Defaults)]`.
   Keep `pm-cli` (`crates/cli`) thin over `pm-sdk` (`crates/sdk`), and enforce splits with `cargo-deny` `wrappers`.
3. **Minimal defaults:** keep `pm-store` (`crates/store`) and `pm-fetch` (`crates/fetch`) at `default = []`.
   Put archive codecs and source fetchers behind additive features.
4. **No file copies in repos:** store each asset tree once under `$XDG_DATA_HOME/pm/store/`.
   Link into target roots with symlinks only.
5. **Fail closed:** `--locked` rejects missing lock rows, unpinned refs, bad digests, signer drift, and bad archive paths.
6. **No async runtime:** `pm-core`, `pm-store`, and `pm-sdk` stay sync so other Rust tools can link them cheaply.

## Planning and releases

- Plan new work in `openspec/changes/` and track it in `tasks.yaml` (`PM-###`).
- Publish `pm-core`, `pm-store`, `pm-fetch`, `pm-sdk`, and `pm-cli` (`[[bin]] name = "pm"`) at one version to crates.io via OIDC.
  Attach `packslip.sigstore.json` archives for `linux-x64-musl`, `linux-arm64-musl`, and `darwin-arm64`.

## Writing

Use plain English in comments, errors, docs, commits, and pull requests.
Start each Markdown sentence on its own line with no em-dashes and no emojis.
