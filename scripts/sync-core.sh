#!/bin/sh
# Import a specific upstream engine commit, not a moving branch.
set -eu
if [ "$#" -ne 1 ] || [ "${#1}" -ne 40 ]; then
    echo "usage: sh scripts/sync-core.sh <40-character commit SHA>" >&2
    exit 2
fi
case "$1" in *[!0-9a-f]*) echo "expected a lowercase hex commit SHA" >&2; exit 2;; esac
rev=$1
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
git -C "$tmp" fetch --quiet --depth=1 https://github.com/rmaw22/redacted-core.git "$rev"
test "$(git -C "$tmp" rev-parse FETCH_HEAD)" = "$rev"
git -C "$tmp" checkout -q --detach FETCH_HEAD
core="$tmp/crates/redacted-core"
test -f "$core/src/lib.rs"
test -f "$core/src/engine.yml"
test -d "$core/corpus/clean"
test -f "$tmp/LICENSE"
# Fetch and validate before replacing the previous snapshot.
mkdir -p "$root/vendor/redacted-core" "$root/corpus"
rm -rf "$root/vendor/redacted-core/src" "$root/corpus/clean"
cp -R "$core/src" "$root/vendor/redacted-core/src"
cp -R "$core/corpus/clean" "$root/corpus/clean"
cp "$tmp/LICENSE" "$root/vendor/redacted-core/LICENSE"
printf '%s\n' "$rev" > "$root/CORE_REVISION"
printf '%s\n' "Imported $rev. Review upstream Cargo.toml for dependency changes; run CI and cargo package --locked before releasing."
