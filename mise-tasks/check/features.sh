#!/usr/bin/env bash
#MISE description="Each advertised feature set compiles alone"
#MISE env={CARGO_TARGET_DIR = "target/features"}
# verify depends on check:features.
# This file is a starter: the template writes it once and never rewrites it.
# The repository keeps its own feature sets here.
# --workspace covers every member of a workspace and the one package of a
# single crate.
set -euo pipefail
cargo check --locked --workspace --all-targets --no-default-features
cargo check --locked -p pm-fetch --no-default-features --features git
cargo check --locked -p pm-fetch --no-default-features --features http,oci
cargo check --locked -p pm-fetch --no-default-features --features packslip
