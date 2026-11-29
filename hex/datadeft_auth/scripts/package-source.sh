#!/bin/sh
set -eu

# Build a local Hex archive only; there is no publish or native build step.
root=$(cd "$(dirname "$0")/../../.." && pwd -P)
IFS= read -r version < "$root/version.txt"
output=${1:-"$root/target/hex/datadeft_auth-$version.tar"}
mkdir -p "$(dirname "$output")"
output="$(cd "$(dirname "$output")" && pwd -P)/$(basename "$output")"

cd "$root/hex/datadeft_auth"
mix hex.build --output "$output"
