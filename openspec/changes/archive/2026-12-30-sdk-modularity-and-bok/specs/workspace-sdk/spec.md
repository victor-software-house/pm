# Workspace SDK, feature matrix, and publishing

## Purpose

Define the public `pm-sdk` crate, short crate folders, feature matrix checks, and crates.io OpenID Connect (OIDC) release setup.

## ADDED Requirements

### Requirement: Short crate folders and public SDK facade

The workspace SHALL place crates at `crates/core` (`pm-core`), `crates/store` (`pm-store`), `crates/fetch` (`pm-fetch`), `crates/sdk` (`pm-sdk`), and `crates/cli` (`pm-cli`).
`pm-sdk` SHALL expose project lookup, manifest edits, lock, sync, outdated, update, verify, env, and store runs with no `clap` or render crates.

#### Scenario: Rust caller runs lock and sync via pm-sdk

- **WHEN** a Rust crate links `pm-sdk` and runs lock and sync on a folder
- **THEN** `pm-sdk` reads the manifest, writes `pm.lock`, fills the store, and writes symlink roots without running the CLI

### Requirement: Thin CLI and crate bans

`pm-cli` SHALL send workspace lookup, manifest edits, lock, sync, outdated, update, verify, and store work to `pm-sdk`.
`cargo-deny` `wrappers` SHALL keep codecs in `pm-store` and network, Sigstore, OCI, and Git crates in `pm-fetch`.

#### Scenario: CLI stays a thin layer over pm-sdk

- **WHEN** `pm-cli` runs `pm sync --locked`
- **THEN** it parses flags with `ctl-core`, calls `pm-sdk`, and prints the typed result with no duplicate flow code

### Requirement: Feature matrix checks

CI SHALL run `check:features` across the workspace crates (`pm-core`, `pm-store`, `pm-fetch`, `pm-sdk`, and `pm-cli`).
Each crate SHALL build cleanly with `--no-default-features`, each non-default feature alone, paired feature combinations, and `--all-features`.

#### Scenario: Lean caller builds with no extra backends

- **WHEN** a crate builds `pm-store` or `pm-fetch` with `default-features = false`
- **THEN** the build passes with no codec, HTTP, OCI, Git, or Sigstore crates

### Requirement: Crates.io OIDC release setup

`.config/ver.toml` SHALL configure workspace publishing (`path = "Cargo.toml"` with internal pins for `pm-core`, `pm-store`, `pm-fetch`, and `pm-sdk`).
`.github/workflows/release.yml` SHALL publish all five crates in order via OIDC trusted publishing with no static token in CI.

#### Scenario: Release workflow publishes via OIDC

- **WHEN** `.github/workflows/release.yml` runs on a release commit
- **THEN** it uses `crates-io-trusted-publishing: true`, publishes crates in order, and keeps signed binary archives
