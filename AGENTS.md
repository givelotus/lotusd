# Lotus daemon contributor workflow

Use the node build and test commands in [CONTRIBUTING.md](CONTRIBUTING.md) and
work in a branch in a separate worktree under `.worktrees/`.

Squash-merge a reviewed pull request into `main` only after
`TeamCity / Lotus daemon tests` succeeds on the current head and GitHub confirms
the branch is up to date. A pull request with no result yet is not green.
Pending, failed and canceled runs also block the merge. Documentation changes
receive the same check.

After merging, fast-forward the main checkout and remove the completed worktree
and branch. Release qualification is a separate TeamCity job.
