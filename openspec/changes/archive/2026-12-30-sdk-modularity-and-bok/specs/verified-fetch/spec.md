# Verified source fetchers delta

## ADDED Requirements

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
