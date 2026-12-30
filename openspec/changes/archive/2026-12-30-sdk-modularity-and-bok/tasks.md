# Tasks: Modular SDK, opt-in features, `bok`, and crates.io

Tracked as [PM-003][tasks].

## 1. Crate layout and `pm-sdk` (PR 1)

- [x] 1.1 Rename `crates/pm-{core,store,fetch,cli}/` to `crates/{core,store,fetch,cli}/` and add `crates/sdk/` (`pm-sdk`).
  Update [`Cargo.toml`][cargo-toml], `deny.toml`, and [`.config/ver.toml`][ver-toml].
  Verify: folder layout matches `rust-projects` §6.3 and CI `verify` passes.
  Evidence (2026-12-27): landed in [PR #35][pr-35].
- [x] 1.2 Move `ProjectContext`, workspace sync, checks, edits, and env runs from [`pm-cli`][pm-cli-ws] into `pm-sdk`.
  Re-export `core`, `store`, and `fetch` from `pm-sdk`.
  Verify: `pm-cli` calls `pm-sdk`, and `pm-sdk` tests cover workspace flows.
  Evidence (2026-12-27): landed in [PR #35][pr-35] and [PR #37][pr-37].

## 2. Opt-in features and `ctl-input` (PR 2)

- [x] 2.1 Use `ctl-input` in `pm-core` with `default = ["toml"]` and opt-in `yaml` and `json` (`all-formats`).
  Add multi-format lookup and sibling-file clash checks in `pm-sdk`.
  Verify: tests prove TOML, YAML, and JSON parse with line spans and sibling manifests fail closed.
  Evidence (2026-12-27): landed in [PR #37][pr-37].
- [x] 2.2 Split `pm-store` codecs into `default = []` with opt-in `tar`, `gzip`, `xz`, `zstd`, `zip`, and `archives`.
  Return `StoreError::UnsupportedArchiveFormat` for disabled formats.
  Verify: `--no-default-features` and single-codec builds pass and disabled formats return a typed error.
  Evidence (2026-12-27): landed in [PR #37][pr-37]; archive reader helper unified in [PR #39][pr-39].
- [x] 2.3 Set `pm-fetch` to `default = []` with opt-in `http`, `packslip`, `tuf-root`, `oci`, `git`, and `all-sources`.
  Forward all leaf features through `pm-sdk` (`default = ["toml"]`, `full`) and auto-discover the matrix in `mise-tasks/check/features.sh`.
  Verify: CI `check:features` passes for `--no-default-features`, each single feature, and `--all-features`.
  Evidence (2026-12-27): landed in [PR #37][pr-37].

## 3. `bok` `0.0.1`, build-time presets, and tests (PR 3)

- [x] 3.1 Move built-in presets (`nu`, `kiban`, `skills`, `assets`) from [`presets.rs`][presets-rs] to `crates/core/src/assets/presets.toml` via `#[derive(bok::Defaults)]`.
  Verify: `presets::{nu, kiban, skills, assets, builtins}` tests match and build without runtime TOML parsing.
  Evidence (2026-12-27): landed in [PR #38][pr-38].
- [x] 3.2 Use `bok` `0.0.1` (`builder`, `with`, `getters`, `enum-str`) on public request, option, config, and enum types in `pm-core`, `pm-store`, `pm-fetch`, and `pm-sdk`.
  Verify: CI `verify`, `test:doc`, and `rustdoc` pass with no lint exceptions.
  Evidence (2026-12-27): landed in [PR #38][pr-38].
- [x] 3.3 Swap the raw `TcpListener` mock in [`pm-fetch` tests][pm-fetch-tests] for `tiny_http`.
  Move workspace snapshot tests to shared `rstest` `insta::Settings` fixtures with `filters`.
  Verify: no `TcpListener` HTTP mocks or manual `.replace(...)` snapshot masks remain, and CI `verify` passes under `INSTA_UPDATE=no`.
  Evidence (2026-12-27): landed in [PR #38][pr-38].

## 4. Docs, skills, and crates.io OIDC bootstrap (PR 4)

- [x] 4.1 Update `README.md`, `AGENTS.md`, crate-root `//!` docs (`[package.metadata.docs.rs]`), and `.changeset/`.
  Verify: `check:docs`, `rumdl`, `hakkiri`, and `rustdoc` pass in CI.
  Evidence (2026-12-27): landed in [PR #39][pr-39] with `mise run check:docs` passing.
- [x] 4.2 Set `published: true` in [`.copier-answers.yml`][copier] and OIDC config in [`.config/ver.toml`][ver-toml].
  Verify: each crate sets `trustpub_only = true`, CI OIDC publish passes, and signed archives ship.
  Evidence (2026-12-30): enabled in [PR #39][pr-39].
  Released `v0.1.0` ([PR #32][pr-32], [run 52233002378][run-v010]) and `v0.1.1` ([PR #45][pr-45], [run 52628734082][run-v011]) with `trustpub_only = true` on all five crates.

[tasks]: ../../../../tasks.yaml
[cargo-toml]: ../../../../Cargo.toml
[copier]: ../../../../.copier-answers.yml
[ver-toml]: ../../../../.config/ver.toml
[pm-cli-ws]: ../../../../crates/sdk/src/workspace.rs
[presets-rs]: ../../../../crates/core/src/projection/presets.rs
[pm-fetch-tests]: ../../../../crates/fetch/tests/it/main.rs
[pr-32]: https://github.com/victor-software-house/pm/pull/32
[pr-35]: https://github.com/victor-software-house/pm/pull/35
[pr-37]: https://github.com/victor-software-house/pm/pull/37
[pr-38]: https://github.com/victor-software-house/pm/pull/38
[pr-39]: https://github.com/victor-software-house/pm/pull/39
[pr-45]: https://github.com/victor-software-house/pm/pull/45
[run-v010]: https://github.com/victor-software-house/pm/actions/runs/52233002378
[run-v011]: https://github.com/victor-software-house/pm/actions/runs/52628734082
