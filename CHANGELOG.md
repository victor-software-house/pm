# Changelog

## pm [0.1.2](https://github.com/victor-software-house/pm/compare/v0.1.1...v0.1.2) - 2026-12-30

- Upgrade `ctl-core` to `0.9.0-rc.31` and `unixd-os` to `0.1.0-rc.4`.
  `pm skill` now drops the repeated blurb below its title ([`8577e49`](https://github.com/victor-software-house/pm/commit/8577e49500c15fa391e74b12fad705b476eb28e0)).

## pm [0.1.1](https://github.com/victor-software-house/pm/compare/v0.1.0...v0.1.1) - 2026-12-29

### Breaking

- Update `bok` to `0.0.4`, `ctl-core` to `0.9.0-rc.23`, and `unixd-os` to `0.1.0-rc.3`.
  Replace the four preset structs with one `bok::Defaults` type and move optional `strip_prefix` overrides off generated builders onto `.build().with_strip_prefix(...)` ([`f312492`](https://github.com/victor-software-house/pm/commit/f3124928084e745ddada640ec2e0aae481d3f984)).
- Upgrade `bok` to `0.0.5`, `ctl-core` to `0.9.0-rc.25`, and `templates` to `v0.0.265` ([`dcb4536`](https://github.com/victor-software-house/pm/commit/dcb4536fc6e2c1ed771df6b0ea0e53b54b7d3500)).

## pm [0.1.0](https://github.com/victor-software-house/pm/compare/v0.0.4...v0.1.0) - 2026-12-28

- Upgrade `ctl-core` and `ctl-fixture` to `0.9.0-rc.16`, dropping `bon` and `darling` 0.24 from the build graph ([`97ba5fd`](https://github.com/victor-software-house/pm/commit/97ba5fd88baf4b2d8aeb6ae9ded218daaf4f0526)).
- Add the `pm-sdk` facade crate and strip the `pm-` prefix from crate folders.
  Archive codecs in `pm-store` and fetch backends in `pm-fetch` are now opt-in.
  `pm-core` gains YAML and JSON support through `ctl-input`, `bok` derives, and compiled `presets.toml` defaults.
  All workspace crates now publish to crates.io via OIDC ([`8cd549d`](https://github.com/victor-software-house/pm/commit/8cd549d0d082dd3a43384fdd6e36eecc360916e6)).

## pm [0.0.4](https://github.com/victor-software-house/pm/compare/v0.0.3...v0.0.4) - 2026-12-24

- Upgrade `ctl-core` to `0.9.0-rc.13`.
  Align skill tables and add CLI surface snapshots ([`b30a267`](https://github.com/victor-software-house/pm/commit/b30a267da829f4f2cfe6f75d1f512d0dbeb2ee81)).

## pm [0.0.3](https://github.com/victor-software-house/pm/compare/v0.0.2...v0.0.3) - 2026-12-23

### Breaking

- Move `pm` to `ctl-core` `0.9.0-rc.9` with structured docs and native `pm skill` topics (`projections`, `store`).
  Pack `share/skills/pm/SKILL.md` in release tarballs via `packslip`, and drop `skills/pm/SKILL.md` ([`8d4a4aa`](https://github.com/victor-software-house/pm/commit/8d4a4aab9d7715143ca05d1540e48275623fe5cc)).

## pm [0.0.2](https://github.com/victor-software-house/pm/compare/v0.0.1...v0.0.2) - 2026-12-18

- Add `EnvMode` (`set`, `append`, `prepend`) to projections and drop the hardcoded `NU_LIB_DIRS` check ([`902e9b4`](https://github.com/victor-software-house/pm/commit/902e9b416329a8fe9e9f24eda57bc56a47c41cec)).

  Compose global and project `pm env` bindings and add Fish output plus shell auto-detection.

  Add `pm init`, `pm sync --check`, `pm outdated`, and `pm update`.
- Use `ctl-core` to find `.config/pm.toml` and `pm.toml` from nested folders.
  Read manifests with `Input::open`.
  Use `unixd-os::private` for safe file writes.
  Update workspace deps ([`834e26f`](https://github.com/victor-software-house/pm/commit/834e26f788a7db15548df87476be47f487cc8691)).
- Use `oci-spec`, `docker_credential`, and `gix` instead of custom OCI types and the `git` CLI.
  Add `.tar.zst` and `.tar.xz` extraction.
  Add `regex:` URL rules and Bearer token mirror rewrites.
  Send versioned user agents and host-scoped auth tokens ([`3b89c06`](https://github.com/victor-software-house/pm/commit/3b89c0633d5f8cef46e02a42dd3ba2071da92b1f)).
- Use `mimalloc` on static `musl` Linux builds instead of the default `musl` heap ([`2b5046d`](https://github.com/victor-software-house/pm/commit/2b5046df4a20feb0864dd31563e408418e0f624d)).

## pm 0.0.1

- First release of the `pm` CLI for signed, locked asset trees.
  Fetch packslip v1, OCI, and pinned Git sources into a read-only BLAKE3 store.
  Project symlink roots for `nu`, `kiban`, `skills`, `assets`, or custom layouts, and export env vars with `pm env`.
  Ships completions, a usage spec, and an agent skill ([`7d47056`](https://github.com/victor-software-house/pm/commit/7d47056ba58b4f817dfc1d47ddfd5225f60e2b35)).
