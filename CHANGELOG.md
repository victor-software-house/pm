# Changelog

## pm 0.0.2

- Use `mimalloc` on static `musl` Linux builds instead of the default `musl` heap ([`2b5046d`](https://github.com/victor-software-house/pm/commit/2b5046df4a20feb0864dd31563e408418e0f624d)).

## pm 0.0.1

- First release of the `pm` CLI for signed, locked asset trees.
  Fetch packslip v1, OCI, and pinned Git sources into a read-only BLAKE3 store.
  Project symlink roots for `nu`, `kiban`, `skills`, `assets`, or custom layouts, and export env vars with `pm env`.
  Ships completions, a usage spec, and an agent skill ([`7d47056`](https://github.com/victor-software-house/pm/commit/7d47056ba58b4f817dfc1d47ddfd5225f60e2b35)).
