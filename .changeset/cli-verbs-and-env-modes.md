---
pm-core: patch
pm-store: patch
pm-fetch: patch
pm-cli: patch
---

Add `EnvMode` (`set`, `append`, `prepend`) to projections and drop the hardcoded `NU_LIB_DIRS` check.

Compose global and project `pm env` bindings and add Fish output plus shell auto-detection.

Add `pm init`, `pm sync --check`, `pm outdated`, and `pm update`.
