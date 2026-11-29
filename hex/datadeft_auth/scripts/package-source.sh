#!/usr/bin/env bash
set -euo pipefail

# Build a local Hex archive only. Package the same Rust sources as the repo
# build, without relying on a published token-core version or a checkout.
root=$(cd "$(dirname "$0")/../../.." && pwd -P)
package="$root/hex/datadeft_auth"
core="$root/crates/datadeft-auth-token-core"
IFS= read -r version < "$root/version.txt"
output=${1:-"$root/target/hex/datadeft_auth-$version.tar"}
mkdir -p "$(dirname "$output")"
output="$(cd "$(dirname "$output")" && pwd -P)/$(basename "$output")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -R "$package/lib" "$stage/"
cp "$package/mix.exs" "$package/LICENSE" "$package/"*.md "$stage/"
mkdir -p "$stage/native/datadeft_auth_nif" "$stage/native/datadeft-auth-token-core"
cp -R "$package/native/datadeft_auth_nif/src" "$stage/native/datadeft_auth_nif/"
cp -R "$core/src" "$core/Cargo.toml" "$core/README.md" "$core/LICENSE" \
  "$stage/native/datadeft-auth-token-core/"

# Preserve workspace package metadata and lints; these are the only inherited
# tables the two crates use. Only the sibling token-core path changes.
{
  printf '[workspace]\nresolver = "3"\nmembers = ["datadeft_auth_nif", "datadeft-auth-token-core"]\n\n'
  awk '/^\[/ { keep = $0 ~ /^\[workspace\.(package|lints)(\.[^]]+)?\]$/ } keep' "$root/Cargo.toml"
} > "$stage/native/Cargo.toml"
awk '{ sub(/\.\.\/\.\.\/\.\.\/\.\.\/crates\/datadeft-auth-token-core/, "../datadeft-auth-token-core"); print }' \
  "$package/native/datadeft_auth_nif/Cargo.toml" > "$stage/native/datadeft_auth_nif/Cargo.toml"
cp "$root/Cargo.lock" "$stage/native/Cargo.lock"
# Let Cargo prune the repository lock to this workspace; carry those pins
# in the archive. Never package the repository target directory or binaries.
cargo metadata --format-version 1 --manifest-path "$stage/native/Cargo.toml" >/dev/null
cargo metadata --format-version 1 --locked --manifest-path "$stage/native/Cargo.toml" >/dev/null

(cd "$stage" && mix hex.build --output "$output")
