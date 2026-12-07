#!/usr/bin/env bash
# Copy the crate from tools/dl-helper of an unshackle checkout and rename it to boltcutter.
# Keeps the version of this repo's Cargo.toml.
set -euo pipefail
src=${1:?usage: scripts/sync.sh <unshackle checkout> [ref]}
ref=${2:-HEAD}
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")

rm -rf "$root/src"
git -C "$src" archive "$ref" tools/dl-helper/src tools/dl-helper/Cargo.toml tools/dl-helper/Cargo.lock |
  tar -x --strip-components=2 -C "$root"
sed -i 's/dl-helper/boltcutter/g' "$root"/src/*.rs "$root/Cargo.toml"
sed -i "0,/^version = .*/s//version = \"$version\"/" "$root/Cargo.toml"
cargo update --workspace --manifest-path "$root/Cargo.toml"
echo "synced $(git -C "$src" rev-parse --short "$ref") into $root"
