#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: scripts/release.sh <version> [--dry-run]" >&2
  exit 2
}

dry_run=0
raw_version=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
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

author_name="${GIT_AUTHOR_NAME:-$(git config user.name || true)}"
author_email="${GIT_AUTHOR_EMAIL:-$(git config user.email || true)}"
committer_name="${GIT_COMMITTER_NAME:-$(git config user.name || true)}"
committer_email="${GIT_COMMITTER_EMAIL:-$(git config user.email || true)}"

if [ -z "$author_name" ] || [ -z "$author_email" ] \
  || [ "$author_name" = "Antigravity" ] || [ "$author_email" = "noreply@github.com" ] \
  || [ -z "$committer_name" ] || [ -z "$committer_email" ] \
  || [ "$committer_name" = "Antigravity" ] || [ "$committer_email" = "noreply@github.com" ]; then
  if [ "$dry_run" -eq 1 ]; then
    echo "note: git identity resolves to '$author_name <$author_email>' / '$committer_name <$committer_email>' (real run will stop here)"
  else
    echo "refusing to commit/tag as '$author_name <$author_email>' (committer '$committer_name <$committer_email>'); set git user.name/user.email or GIT_AUTHOR_*/GIT_COMMITTER_*" >&2
    exit 1
  fi
fi

if [ "$dry_run" -eq 0 ]; then
  git fetch --quiet origin main --tags
  [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || {
    echo "local main does not match origin/main; sync main first" >&2
    exit 1
  }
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

read_pkg_version() {
  awk '
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && /^version = ".*"$/ {
      sub(/^version = "/, "")
      sub(/"$/, "")
      print
      exit
    }
  ' Cargo.toml
}

current_version="$(read_pkg_version)"
[ -n "$current_version" ] || { echo "could not read [package].version from Cargo.toml" >&2; exit 1; }

release_branch="chore/release-$version"
needs_bump=0
if [ "$current_version" != "$version" ]; then
  needs_bump=1
  command -v gh >/dev/null 2>&1 || { echo "gh CLI is required to open the version bump PR" >&2; exit 1; }
  if git rev-parse -q --verify "refs/heads/$release_branch" >/dev/null; then
    echo "branch $release_branch already exists" >&2
    exit 1
  fi
fi

if [ "$dry_run" -eq 1 ]; then
  echo "dry-run OK for redacted $tag (current: $current_version)"
  echo "would run: cargo fmt --check"
  echo "would run: cargo clippy --locked --all-targets -- -D warnings"
  echo "would run: cargo test --locked"
  echo "would run: sh scripts/migration-check.sh"
  if [ "$needs_bump" -eq 1 ]; then
    echo "would branch: git checkout -b $release_branch"
    echo "would bump: Cargo.toml [package].version -> $version and cargo update --workspace --offline"
    echo "would run: cargo package --locked --allow-dirty && cargo test --locked"
    echo "would run: git add Cargo.toml Cargo.lock && git commit -m \"chore: release $version\""
    echo "would run: git push -u origin $release_branch"
    echo "would run: gh pr create --base main --head $release_branch"
    echo "would run: gh pr checks <pr> --watch --required"
    echo "would run: gh pr merge <pr> --squash --delete-branch --admin"
    echo "would run: git checkout main && git pull --ff-only origin main && git branch -D $release_branch"
  else
    echo "would skip bump PR: Cargo.toml already at $version"
    echo "would run: cargo package --locked"
  fi
  echo "would run: git tag -a $tag -m \"Redacted $version\""
  echo "would run: git push origin $tag"
  exit 0
fi

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh scripts/migration-check.sh

if [ "$needs_bump" -eq 1 ]; then
  pushed_branch=0
  cleanup() {
    if [ "$pushed_branch" -eq 0 ]; then
      git checkout -- Cargo.toml Cargo.lock 2>/dev/null || true
      if [ "$(git rev-parse --abbrev-ref HEAD)" = "$release_branch" ]; then
        git checkout main 2>/dev/null || true
      fi
      git branch -D "$release_branch" 2>/dev/null || true
    fi
  }
  trap cleanup EXIT

  git checkout -b "$release_branch"

  awk -v v="$version" '
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && !done && /^version = ".*"$/ { print "version = \"" v "\""; done = 1; next }
    { print }
    END { if (!done) exit 1 }
  ' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml

  cargo update --workspace --offline
  cargo package --locked --allow-dirty
  cargo test --locked

  git add Cargo.toml Cargo.lock
  git commit -m "chore: release $version"
  git push -u origin "$release_branch"
  pushed_branch=1

  pr_url="$(gh pr create -R svn-arv/redacted --base main --head "$release_branch" \
    --title "chore: release $version" \
    --body "Bump redacted-cli to $version for release $tag.")"
  gh pr checks "$pr_url" --watch --required
  gh pr merge "$pr_url" --squash --delete-branch --admin

  git checkout main
  git pull --ff-only origin main
  git branch -D "$release_branch"
else
  cargo package --locked
fi

merged_version="$(read_pkg_version)"
[ "$merged_version" = "$version" ] || {
  echo "Cargo.toml on main is $merged_version, expected $version" >&2
  exit 1
}

git tag -a "$tag" -m "Redacted $version"
git push origin "$tag"

echo "released redacted $tag (Cloudflare Workers Builds deploys main; GitHub Actions publishes $tag)"
