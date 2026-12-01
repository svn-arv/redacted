# Contributing

## Development

```bash
git clone https://github.com/svn-arv/redacted.git
cd redacted
cargo build
cargo test
```

CI runs these on Linux and macOS. All must pass:

| Command | Checks |
| --- | --- |
| `cargo fmt --check` | formatting |
| `cargo clippy --locked --all-targets -- -D warnings` | lints, warnings are errors |
| `cargo test --locked` | unit, CLI, and golden tests |
| `cargo package --locked --list` | files included in the CLI package |
| `sh scripts/migration-check.sh` | fresh install, v1 upgrade, v2 config |

Run the native plugin smoke tests with [Bun](https://bun.sh) for OpenCode and Node 24 or newer for Amp.

```bash
cargo build
bun plugins/opencode/smoke.mjs
node plugins/amp/smoke.mjs
```

- A behavior change starts with a test that fails for the right reason. Then change the code until it passes.
- Never commit a real or real-looking secret. Build test secrets at runtime with the upstream `fake_secrets` module, or with a `{{kind:n}}` placeholder in a golden fixture.

How the code fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Adding or changing a detection rule

Send detection changes to the shared engine repository, which owns the
rules, synthetic fixtures, clean corpus, and precision and recall tests.
The CLI's golden tests pin both raw output and stderr to the Go 0.7
fixtures. [Engine contributing guide](https://github.com/rmaw22/redacted-core/blob/main/CONTRIBUTING.md)

## Pull requests

- Branch off `main` (`feat/...`, `fix/...`, `chore/...`).
- Use [Conventional Commits](https://www.conventionalcommits.org/).
- Fill in `.github/pull_request_template.md`, including the linked issue.
- CI (fmt, clippy, test, migration check) must pass.
- A maintainer reviews and merges. External PRs need a maintainer approval.

## Releasing

The CLI ships a pinned snapshot of the shared engine, compiled as a library target of the same Cargo package. No separate core crate publication is required.

To adopt a new upstream commit:

```bash
sh scripts/sync-core.sh <full-upstream-commit-sha>
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo package --locked
```

Review the imported source, dependency requirements and corpus before committing. Do not edit the snapshot directly; send engine changes upstream. If upstream dependencies change, update Cargo.toml and regenerate Cargo.lock with Cargo.

Bump `version` in `Cargo.toml` to match the tag (it is what `--version` prints), then tag and push. The workflow checks the version, checks that all dependencies are registry-sourced, and verifies the Cargo package before distribution. GoReleaser builds binaries for all platforms, creates the GitHub release and updates the Homebrew tap, then `cargo publish` pushes the crate to crates.io (needs the `CARGO_REGISTRY_TOKEN` secret).

```bash
git tag vX.Y.Z
git push origin vX.Y.Z
```
