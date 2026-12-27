# Tasks: Modular SDK, opt-in features, `bok`, and crates.io

Tracked as [PM-003][tasks].

## 1. Crate layout and `pm-sdk` (PR 1)

- [ ] 1.1 Rename `crates/pm-{core,store,fetch,cli}/` to `crates/{core,store,fetch,cli}/` and add `crates/sdk/` (`pm-sdk`).
  Update [`Cargo.toml`][cargo-toml], `deny.toml`, and [`.config/ver.toml`][ver-toml].
  Verify: folder layout matches `rust-projects` §6.3 and CI `verify` passes.
- [ ] 1.2 Move `ProjectContext`, manifest lookup, lock/sync/outdated/update/verify/env/store runs, and atomic file edits from [`pm-cli`][pm-cli-ws] into `pm-sdk`.
  Re-export `core`, `store`, and `fetch` from `pm-sdk`.
  Verify: `pm-cli` calls `pm-sdk` for all runs, and `pm-sdk` tests prove lock, sync, verify, and edits without running the CLI.

## 2. Opt-in features and `ctl-input` (PR 2)

- [ ] 2.1 Use `ctl-input` in `pm-core` with `default = ["toml"]` and opt-in `yaml` and `json` (`all-formats`).
  Add multi-format lookup and sibling-file clash checks in `pm-sdk`.
  Verify: tests prove TOML, YAML, and JSON parse with line spans and sibling manifests fail closed.
- [ ] 2.2 Split `pm-store` codecs into `default = []` with opt-in `tar`, `gzip`, `xz`, `zstd`, `zip`, and `archives`.
  Return `StoreError::UnsupportedArchiveFormat` for disabled formats.
  Verify: `--no-default-features` and single-codec builds pass and disabled formats return a typed error.
- [ ] 2.3 Set `pm-fetch` to `default = []` with opt-in `http`, `packslip`, `tuf-root`, `oci`, `git`, and `all-sources`.
  Forward all leaf features through `pm-sdk` (`default = ["toml"]`, `full`) and set `feature_sets` in [`.copier-answers.yml`][copier].
  Verify: CI `check:features` passes for `--no-default-features`, each single feature, and `--all-features`.

## 3. `bok` `0.0.1`, build-time presets, and tests (PR 3)

- [ ] 3.1 Move built-in presets (`nu`, `kiban`, `skills`, `assets`) from [`presets.rs`][presets-rs] to `crates/core/src/assets/presets.toml` via `#[derive(bok::Defaults)]`.
  Verify: `presets::{nu, kiban, skills, assets, builtins}` snapshots match and build without runtime TOML parsing.
- [ ] 3.2 Use `bok` `0.0.1` (`builder`, `with`, `getters`, `enum-str`) on public request, option, config, and enum types in `pm-core`, `pm-store`, `pm-fetch`, and `pm-sdk`.
  Verify: CI `verify`, `test:doc`, and `rustdoc` pass with no lint exceptions.
- [ ] 3.3 Swap the raw `TcpListener` mock in [`pm-fetch` tests][pm-fetch-tests] for `tiny_http`.
  Move workspace snapshot tests to shared `rstest` `insta::Settings` fixtures with `filters` and `redactions`.
  Verify: no `TcpListener` HTTP mocks or manual `.replace(...)` snapshot masks remain, and CI `verify` passes under `INSTA_UPDATE=no`.

## 4. Docs, skills, and crates.io OIDC bootstrap (PR 4)

- [ ] 4.1 Update `SkillDoc`, `README.md`, `AGENTS.md`, crate-root `//!` docs (`[package.metadata.docs.rs]`), and `.changeset/`.
  Verify: `pm skill`, `pm describe`, surface snapshots, `rumdl`, `hakkiri`, and `rustdoc` pass in CI.
- [ ] 4.2 Set `published: true` in [`.copier-answers.yml`][copier] and crates.io OIDC entries in [`.config/ver.toml`][ver-toml].
  Merge the Version PR, run local `mise run release:bootstrap`, and dispatch `release.yml`.
  Verify: each crate sets `trustpub_only = true`, CI OIDC publish passes, and signed binary archives ship.

[tasks]: ../../../tasks.yaml
[cargo-toml]: ../../../Cargo.toml
[copier]: ../../../.copier-answers.yml
[ver-toml]: ../../../.config/ver.toml
[pm-cli-ws]: ../../../crates/pm-cli/src/workspace.rs
[presets-rs]: ../../../crates/pm-core/src/projection/presets.rs
[pm-fetch-tests]: ../../../crates/pm-fetch/tests/it/main.rs
