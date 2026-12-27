#!/usr/bin/env bash
#MISE description="Build each workspace crate and feature set with no warnings"
#MISE env={CARGO_TARGET_DIR = "target/features"}
# Reads every crate and feature from `cargo metadata` so none are skipped.
set -euo pipefail
export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-D warnings"

COMPOUND_CHECKS=(
  "pm-core:toml,yaml"
  "pm-core:toml,json"
  "pm-core:yaml,json"
  "pm-store:tar,gzip"
  "pm-store:tar,xz"
  "pm-store:tar,zstd"
  "pm-fetch:http,packslip"
  "pm-fetch:http,oci"
  "pm-fetch:http,git"
  "pm-sdk:toml,http,packslip"
  "pm-sdk:yaml,http,git"
  "pm-sdk:json,archives,oci"
)

metadata="$(cargo metadata --locked --no-deps --format-version 1)"

feature_exists() {
  local pkg="$1"
  local feat="$2"
  jq -e --arg pkg "${pkg}" --arg feat "${feat}" \
    '.packages[] | select(.name == $pkg) | .features | has($feat)' \
    <<<"${metadata}" >/dev/null
}

for entry in "${COMPOUND_CHECKS[@]}"; do
  pkg="${entry%%:*}"
  feats="${entry#*:}"
  IFS=',' read -r -a feat_list <<<"${feats}"
  for feat in "${feat_list[@]}"; do
    if ! feature_exists "${pkg}" "${feat}"; then
      echo "check:features: unknown feature ${pkg}:${feat} in COMPOUND_CHECKS (${entry})" >&2
      exit 1
    fi
  done
done

# Check each crate with no default flags and each flag alone.
while IFS= read -r pkg; do
  cargo check --locked --package "${pkg}" --no-default-features
  while IFS= read -r feat; do
    cargo check --locked --package "${pkg}" --no-default-features --features "${feat}"
  done < <(jq -r --arg pkg "${pkg}" \
    '.packages[] | select(.name == $pkg) | .features | keys[] | select(. != "default")' \
    <<<"${metadata}")
done < <(jq -r '.packages[].name' <<<"${metadata}")

# Check paired flags and the full workspace.
for entry in "${COMPOUND_CHECKS[@]}"; do
  pkg="${entry%%:*}"
  feats="${entry#*:}"
  cargo check --locked --package "${pkg}" --no-default-features --features "${feats}"
done

cargo check --locked --workspace --all-targets --all-features
