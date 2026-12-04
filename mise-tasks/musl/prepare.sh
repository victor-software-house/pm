#!/usr/bin/env bash
#MISE description="Add the Rust target and musl C compiler for release builds"
#USAGE arg "<triple>" help="The musl Rust target triple, such as x86_64-unknown-linux-musl"
# aws-lc-sys and ring build C code.
# Install musl-tools on Ubuntu runners when musl-gcc is missing.
set -euo pipefail

# shellcheck disable=SC2154 # mise populates usage_triple from #USAGE
rustup target add "${usage_triple}"
if ! command -v musl-gcc >/dev/null; then
  sudo apt-get update --quiet
  sudo apt-get install --yes --quiet --no-install-recommends musl-tools
fi
