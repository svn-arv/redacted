#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: scripts/release.sh <version> [--dry-run] [--skip-deploy]" >&2
  exit 2
}

dry_run=0
skip_deploy=0
raw_version=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --skip-deploy) skip_deploy=1 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *)
      [ -z "$raw_version" ] || usage
      raw_version="$1"
      ;;
  esac
  shift
done

[ -n "$raw_version" ] || usage
version="${raw_version#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid semver: $raw_version" >&2; exit 2; }
tag="v$version"

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

branch="$(git rev-parse --abbrev-ref HEAD)"
[ "$branch" = "main" ] || { echo "expected branch main, got $branch" >&2; exit 1; }

if [ -n "$(git status --porcelain)" ]; then
  if [ "$dry_run" -eq 1 ]; then
    echo "note: working tree is dirty (real run will stop here)"
  else
    echo "working tree is dirty; commit or stash changes first" >&2
    exit 1
  fi
fi

if [ "$dry_run" -eq 0 ]; then
  git fetch --quiet origin main --tags
  git merge-base --is-ancestor origin/main HEAD || { echo "main is behind or diverged from origin/main" >&2; exit 1; }
fi

if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  echo "tag $tag already exists" >&2
  exit 1
fi

test -s CORE_REVISION || { echo "CORE_REVISION is missing or empty" >&2; exit 1; }
test -s vendor/redacted-core/LICENSE || { echo "vendor/redacted-core/LICENSE is missing or empty" >&2; exit 1; }
cargo metadata --locked --no-deps --format-version 1 | jq -e '
  [.packages[].dependencies[]]
  | all(.[]; .source == "registry+https://github.com/rust-lang/crates.io-index")
' >/dev/null || { echo "non-registry dependency found in Cargo.toml" >&2; exit 1; }

if [ "$skip_deploy" -eq 0 ]; then
  if command -v wrangler >/dev/null 2>&1; then
    wrangler_cmd=(wrangler)
  elif command -v npx >/dev/null 2>&1; then
    wrangler_cmd=(npx --yes wrangler)
  else
    echo "wrangler or npx is required for deploy (or pass --skip-deploy)" >&2
    exit 1
  fi
fi

if [ "$dry_run" -eq 1 ]; then
  echo "dry-run OK for redacted $tag"
  echo "would bump: Cargo.toml [package].version -> $version and update Cargo.lock"
  echo "would run: cargo fmt --check"
  echo "would run: cargo clippy --locked --all-targets -- -D warnings"
  echo "would run: cargo test --locked"
  echo "would run: cargo package --locked --allow-dirty"
  echo "would run: sh scripts/migration-check.sh"
  echo "would run: git add Cargo.toml Cargo.lock && git commit -m \"chore: release $version\""
  echo "would run: git tag -a $tag -m \"Redacted $version\""
  echo "would run: git push origin main $tag"
  if [ "$skip_deploy" -eq 0 ]; then
    echo "would run: ${wrangler_cmd[*]} deploy"
  fi
  exit 0
fi

awk -v v="$version" '
  !done && /^version = ".*"$/ { print "version = \"" v "\""; done = 1; next }
  { print }
  END { if (!done) exit 1 }
' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml

cargo update --workspace --offline

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo package --locked --allow-dirty
sh scripts/migration-check.sh

git add Cargo.toml Cargo.lock
git commit -m "chore: release $version"
git tag -a "$tag" -m "Redacted $version"
git push origin main "$tag"

if [ "$skip_deploy" -eq 0 ]; then
  "${wrangler_cmd[@]}" deploy
fi

echo "released redacted $tag"
