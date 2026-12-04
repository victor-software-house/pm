# Verified source fetchers

## Purpose

Define signature, identity, and digest checks for `packslip:`, `oci:`, and pinned `git:` sources in `pm-fetch`.

## ADDED Requirements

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
