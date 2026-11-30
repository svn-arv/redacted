# Embedded engine

Source: https://github.com/rmaw22/redacted-core/tree/main/crates/redacted-core

The upstream source is compiled as the `redacted_core` library target of the same CLI package. The upstream clean test corpus is in `corpus/clean` at the package root to retain the original test paths.

`CORE_REVISION` records the imported commit. Use `sh scripts/sync-core.sh <commit>` to update the snapshot, and review dependencies and tests. Engine changes belong upstream. See the accompanying MIT license for attribution.
