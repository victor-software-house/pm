# verified-fetch Specification

## Purpose

Define signature, identity, and digest checks for `packslip:`, `oci:`, and pinned `git:` sources in `pm-fetch`.

## Requirements

### Requirement: Packslip v1 bundle verification

`pm-fetch` SHALL verify `packslip.sigstore.json` with the `packslip` crate before using any file.
It SHALL pin `scheme`, `issuer`, `key_id`, and `pin_workflow` in `pm.lock`.

#### Scenario: Changed signer identity fails locked sync

- **WHEN** a bundle is signed by a new repo or workflow not in `pm.lock`
- **THEN** the check fails before writing any bytes to the store

### Requirement: Platform-neutral artifacts and projection-selected resources

`pm-fetch` SHALL select explicit `package.resource`, or `<projection.resource_prefix>/<mount>` when declared, or a platform-neutral `[[artifact]]` (`os == None`, `arch == None`).
It SHALL support `archive`, `asset`, and `repo` sources and reject `exec` resources.

#### Scenario: Exec resource is rejected

- **WHEN** a package picks a `packslip` resource with source `exec`
- **THEN** `pm-fetch` rejects it and runs no command

### Requirement: OCI digest verification

`pm-fetch` SHALL require `@sha256:<digest>` pins for `oci:` sources under `--locked` and verify both manifest and layer digests.

#### Scenario: Layer digest mismatch stops fetch

- **WHEN** an OCI layer does not match the manifest digest
- **THEN** `pm-fetch` fails with a digest error and writes nothing to the store

### Requirement: Pinned Git commit fallback

`pm-fetch` SHALL allow `git:` sources only with a 40-hex commit SHA under `--locked` and verify `HEAD` and `tree_blake3` against `pm.lock`.

#### Scenario: Unpinned Git branch fails locked sync

- **WHEN** a `git:` entry names a branch under `--locked`
- **THEN** `pm-fetch` rejects it with no network call

### Requirement: Mirror URL rewrites

`pm-fetch` SHALL apply `PM_MIRROR_URL` or `[settings.mirrors]` rewrites while checking signatures against the real upstream identity.
`PM_NO_MIRROR=1` SHALL turn off rewrites.

#### Scenario: Mirror fetch still checks upstream signer

- **WHEN** `PM_MIRROR_URL` rewrites a GitHub download URL
- **THEN** `pm-fetch` reads from the mirror and checks the original GitHub signer

### Requirement: Minimal defaults and opt-in source backend features

`pm-fetch` SHALL set `default = []` and expose strictly additive features `http`, `packslip`, `tuf-root`, `oci`, `git`, and `all-sources`.
`FetchEngine` SHALL return `FetchError::UnsupportedSource` when a manifest selects a source whose backend feature is disabled.

#### Scenario: Disabled backend reports missing feature cleanly

- **WHEN** `pm-fetch` is built with only `packslip` and `http` and asked to fetch an `oci:` package
- **THEN** `FetchEngine` returns `FetchError::UnsupportedSource` naming the `oci` feature

### Requirement: Typestate request builders via bok

`pm-fetch` SHALL derive `bok::Builder` with borrowed lifetimes on `PackslipRequest`, `PackslipOptions`, `OciRequest`, and `FetchContext`, `bok::Builder` and `bok::With` on `HttpAuthConfig`, `bok::With` on `FetchOptions`, and `bok::EnumStr` on its policy enums.

#### Scenario: Missing required request field fails at compile time

- **WHEN** a caller omits a required field on `PackslipRequest::builder()` or `OciRequest::builder()`
- **THEN** the Rust compiler rejects the incomplete builder call before runtime

### Requirement: Real HTTP test server and shared snapshot settings

`pm-fetch` integration tests SHALL serve mock HTTP fixtures through `tiny_http` instead of a hand-rolled `TcpListener` parser, and workspace integration tests SHALL share `insta` filter settings through `rstest` fixtures.

#### Scenario: HTTP auth and OCI tests run against tiny_http

- **WHEN** `pm-fetch` integration tests run against local HTTP fixtures
- **THEN** requests are served by `tiny_http` with no raw socket HTTP parsing in test code
