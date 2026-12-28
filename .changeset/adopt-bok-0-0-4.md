---
"pm": patch!
---

Update `bok` to `0.0.4`, `ctl-core` to `0.9.0-rc.23`, and `unixd-os` to `0.1.0-rc.3`.
Replace the four preset structs with one `bok::Defaults` type and move optional `strip_prefix` overrides off generated builders onto `.build().with_strip_prefix(...)`.
