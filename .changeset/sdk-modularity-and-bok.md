---
pm: minor
---

Add the `pm-sdk` facade crate and strip the `pm-` prefix from crate folders.
Archive codecs in `pm-store` and fetch backends in `pm-fetch` are now opt-in.
`pm-core` gains YAML and JSON support through `ctl-input`, `bok` derives, and compiled `presets.toml` defaults.
All workspace crates now publish to crates.io via OIDC.
