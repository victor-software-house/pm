---
"pm-core": patch
"pm-fetch": patch
"pm-sdk": patch
"pm-cli": patch
---

Allow `version = "latest"` or no `version` on `packslip:` entries and no `rev` on `git:` entries.
Unlocked commands resolve the latest release or remote `HEAD` and pin it in `pm.lock`.
Locked sync still rejects floating entries.
