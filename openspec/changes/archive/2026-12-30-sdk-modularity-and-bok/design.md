# Design: Modular SDK, Opt-In Features, `bok`, and Crates.io

This design covers [PM-003][tasks] for the [`pm`][readme] workspace.

## 1. Crate layout and boundaries

```text
crates/cli  (pm-cli, bin "pm") ──► crates/sdk (pm-sdk, facade + flow)
                                      ├──► crates/fetch (pm-fetch, default = [])
                                      ├──► crates/store (pm-store, default = [])
                                      └──► crates/core  (pm-core,  default = ["toml"])
```

1. **Short folder names:** move `crates/pm-{core,store,fetch,cli}/` to `crates/{core,store,fetch,cli}/`.
   Keep the package names `pm-core`, `pm-store`, `pm-fetch`, and `pm-cli` (`[[bin]] name = "pm"`).
2. **New facade crate `pm-sdk` (`crates/sdk/`):**
   - Owns project lookup (`ProjectContext`), manifest and lockfile disk IO, atomic file edits (`add`, `remove`), and top-level runs (`lock`, `sync`, `outdated`, `update`, `verify`, `env`, `store`).
   - Re-exports `pm_core`, `pm_store`, and `pm_fetch` with `#[doc(no_inline)] pub use` as `core`, `store`, and `fetch` so callers need one crate without foreign doc noise.
   - Stays sync with no `clap` or `ctl-core` render crates.
   - `pm-cli` stays a thin [`ctl-core`][ctl-core] command layer that calls `pm-sdk` and prints typed `Document` output.
   - `cargo-deny` `wrappers` keep `packslip`, `blake3`, `gix`, `reqwest`, `tar`, `flate2`, `lzma-rust2`, `ruzstd`, `zip`, and `unixd-os` in their own crates.
3. **Facade name note:** bare `pm` on crates.io is taken by a yanked `0.0.1` stub from 2017 (name request sent).
   Using `pm-sdk` lets work move ahead now.
   If bare `pm` clears before bootstrap, the facade crate can take `pm` with no API change.

### Alternatives

- **One crate for both SDK and binary:** pulls `clap`, `ctl-core` output, and shell completions into every library caller.
- **Keeping flow in `pm-cli`:** forces every Rust caller to copy manifest lookup, lock checks, and link swaps.

## 2. Opt-in Cargo features

Each leaf crate keeps its defaults small and adds features without breaking other combinations.

| Crate | `default` | Opt-in features | Bundles |
|:--|:--|:--|:--|
| `pm-core` | `["toml"]` | `toml`, `yaml`, `json` | `all-formats = ["toml", "yaml", "json"]` |
| `pm-store` | `[]` | `tar`, `gzip`, `xz`, `zstd`, `zip` | `archives = ["tar", "gzip", "xz", "zstd", "zip"]` |
| `pm-fetch` | `[]` | `http`, `packslip`, `tuf-root`, `oci`, `git` | `all-sources = ["http", "packslip", "tuf-root", "oci", "git"]` |
| `pm-sdk` | `["toml"]` | forwards every leaf feature | `full = ["all-formats", "archives", "all-sources"]` |
| `pm-cli` | n/a (bin) | enables `pm-sdk` with `full` | n/a |

1. **Multi-format manifests in `pm-core` (`ctl-input`):**
   - `pm-core` depends on `ctl-input` with `default-features = false`.
   - `toml` is on by default; `yaml` and `json` are opt-in.
   - `Manifest::parse_toml` (and `Manifest::parse` with `toml`) stays the default entry point.
   - `Manifest::parse_yaml` and `Manifest::parse_json` turn on with their flags.
   - `pm-sdk` looks for `.config/pm.{toml,yaml,yml,json}` or `pm.{toml,yaml,yml,json}` in fixed order (`toml`, `yaml`/`yml`, `json`) and rejects sibling files in one folder.
   - `pm.lock` always stays sorted TOML.
2. **Codecs in `pm-store`:**
   - Core store work (folder ingest, BLAKE3 hashes, `LayoutRule` checks, link roots, and garbage collection (GC)) builds under `--no-default-features` with no codec crates.
   - `ArchiveFormat` returns `StoreError::UnsupportedArchiveFormat` when a disabled format is asked for.
   - Compressed tar formats (`tar.gz`, `tar.xz`, `tar.zst`) need `tar` plus their stream feature (`gzip`, `xz`, `zstd`).
3. **Sources in `pm-fetch`:**
   - `--no-default-features` builds `HttpTransport`, `SourceFetcher`, `FetchContext`, `FetchOptions`, `FetchEngine`, and `MirrorConfig` with no HTTP, TLS, Sigstore, OCI, or Git crates.
   - Each backend turns on only with its feature flag.
   - `FetchEngine` returns `FetchError::UnsupportedSource` when a manifest picks a source whose feature is off.
4. **CI feature matrix:**
   - Add `feature_sets` in [`.copier-answers.yml`][copier] so `mise run check:features` tests `--no-default-features`, each single feature, and `--all-features`.
   - Callers override or drop defaults with `default-features = false` and an explicit feature list.

### Alternatives

- **TOML-only `pm-core`:** blocks YAML-first repos from using `pm` cleanly, even though `ctl-input` already ships small opt-in parsers.
- **All-on defaults in `pm-fetch`:** forces callers that need one backend to compile `gix`, `oci-spec`, and `tokio`.

## 3. `bok` `0.0.1` and build-time presets

Use [`bok`][bok] `0.0.1` (`default-features = false`) and turn on only the features each crate uses (`builder`, `with`, `getters`, `enum-str`, `defaults-toml`).

1. **Typestate builders (`#[derive(bok::Builder)]`) with borrowed fields:**
   - `PackslipRequest<'a>`, `PackslipOptions<'a>`, `OciRequest<'a>`, `FetchOptions<'a>`, `FetchContext<'a>` in `pm-fetch`.
   - `WorkspaceOptions<'a>`, `LockRequest<'a>`, `SyncRequest<'a>`, `UpdateRequest<'a>` in `pm-sdk`.
2. **Fluent updates and readers (`#[derive(bok::With, bok::Getters)]`):**
   - `Settings`, `PackageSpec`, `ProjectionSpec`, `Projection` in `pm-core`.
   - `StorePaths`, `ProjectionMount` in `pm-store`.
   - `HttpAuthConfig`, `MirrorConfig` in `pm-fetch`.
3. **Enum string codecs (`#[derive(bok::EnumStr)]`):**
   - `LayoutMode`, `EnvMode` in `pm-core`.
   - `StripPrefix`, `GcMode`, `RootPlacement`, `ArchiveFormat` in `pm-store`.
   - `PinPolicy`, `LogPolicy`, `TufMode`, `OciTransport`, `MirrorMode` in `pm-fetch`.
4. **Build-time presets (`#[derive(bok::Defaults)]`):**
   - Move built-in presets (`nu`, `kiban`, `skills`, `assets`) out of [`presets.rs`][presets-rs] into `crates/core/src/assets/presets.toml`.
   - Compile `presets.toml` at build time with `#[derive(bok::Defaults)]` so `pm-core` needs no runtime parser to build them.
   - Keep `presets::{nu, kiban, skills, assets, builtins}` as public functions.
   - Repos still override or extend any preset through `[projections.<name>]`.

### Alternatives

- **Hand-written builders and setters:** adds noise and misses compile-time checks for required fields.
- **Runtime `include_str!` TOML parse for presets:** keeps `toml` required even under `--no-default-features`.

## 4. Test cleanup

1. **Real HTTP mock in `pm-fetch` tests:** swap the raw `TcpListener` parser in [`crates/pm-fetch/tests/it/main.rs`][pm-fetch-tests] for `tiny_http` in a shared test helper.
2. **Shared `insta` fixtures:** move repeated `insta::with_settings!` blocks into an `rstest` `#[fixture]` returning `SettingsBindDropGuard` with `filters` for temp paths, hashes, and ports.
   Remove manual `.replace(...)` calls on snapshot inputs.

### Alternatives

- **`wiremock` in `pm-fetch` tests:** pulls Tokio into a sync crate; `tiny_http` stays sync and small.

## 5. Crates.io OpenID Connect (OIDC) publishing

1. Set `published: true` and `feature_sets` in [`.copier-answers.yml`][copier].
2. Set `publisher = "crates.io"` in [`.config/ver.toml`][ver-toml] for `pm-core`, `pm-store`, `pm-fetch`, `pm-sdk`, and `pm-cli` in build order.
   Keep GitHub Release binary archives and `packslip.sigstore.json` files.
3. Keep `.github/workflows/release.yml` on `crates-io-trusted-publishing: true` with no `CARGO_REGISTRY_TOKEN` secret and no `publish-new`.
4. Run local `mise run release:bootstrap` once per new crate to bind `release.yml` and set `trustpub_only = true`, then dispatch `release.yml`.
5. Set `[package.metadata.docs.rs]` (`all-features = true`, `rustdoc-args = ["--cap-lints", "warn"]`, never `--cfg docsrs`), `#![cfg_attr(docsrs, feature(doc_cfg))]` on feature-gated crates, `[profile.dev] debug = "line-tables-only"`, and `# Errors` / `# Panics` docs on every crate.

### Alternatives

- **Binary-only releases (`publisher = "none"`):** blocks other Rust repos from pinning `pm-core`, `pm-store`, `pm-fetch`, or `pm-sdk` from crates.io.

[tasks]: ../../../../tasks.yaml
[readme]: ../../../../README.md
[copier]: ../../../../.copier-answers.yml
[ver-toml]: ../../../../.config/ver.toml
[presets-rs]: ../../../../crates/core/src/projection/presets.rs
[pm-fetch-tests]: ../../../../crates/fetch/tests/it/main.rs
[bok]: https://github.com/victor-software-house/bok
[ctl-core]: https://github.com/victor-software-house/ctl-core
