# Pull request discipline (mandatory)

1. If you open a PR, merge it or close it before you finish your session. Never leave a PR open. Merge only after CI is green; if CI is red, fix it or close the PR with a comment saying why.
2. Never open a new PR while an older PR of yours on the same area is still open. Finish or close the old one first.
3. A red CI on the default branch is top priority: nothing merges except its fix.
4. Docs and code must never contradict each other; fix any inconsistency you notice in the same PR (e.g. the probe report schema in `tessera_storage/examples/README.md` must match `benchmark.rs`).
