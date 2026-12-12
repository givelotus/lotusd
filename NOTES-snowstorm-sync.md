# NOTES — Snowstorm host and tests (ticket N5, handoff section 5.6)

Branch `port/snowstorm-sync`, from `staging/testnet-reset` 52c999accb.
Worktree `/Users/shammah/repos/lotusd-worktrees/snowstorm-sync`, build folder `/Users/shammah/repos/lotusd-worktrees/snowstorm-sync-build`.
Handoff: `/Users/shammah/repos/lotusd-worktrees/staging/TODO-testnet-reset.md`. Audit (read-only, nothing in it was run):
`~/lotus-backups/branch-sweep-20261212/snowstorm-audit.md`.

Sources (all reachable in this repository):
- Lotus host handling: `snowstorm/host-v2C` 6fefddbe16, `snowstorm/host-v2C-bench` 4350bf7064.
- Test option registration: 7b7d582fe4.
- Acceptance test lane: a8fd475c21 = `origin/backup/snowstorm-clone/node-tests-v537`
  (fetched with `git fetch origin 'refs/heads/backup/snowstorm-clone/*:refs/remotes/origin/backup/snowstorm-clone/*'`).

Rules for this lane: one commit per item, push `port/snowstorm-sync` after every commit (never staging, never main,
never force). Test first, watch it fail on staging for the stated reason, then restore. Build `-j2`, functional
`--jobs=2`, one build or test run at a time; count real `ninja` processes first (`pgrep -fl ninja` also lists
waiting shells that merely mention ninja; those are not builds). `src/txmempool.*` belongs to the coinbase lane:
any edit there is minimal, alone in its own commit, and named below.

Not to do: regenerate `src/snowstorm/ACCEPTANCE.sha256`; restore the regtest-only restriction; restore the
`-miningpool` or `finalizetransaction` refusals (owner undecided: list them in the report); change the sample size
rules; port a core.

## Items

1. Mint inputs — not started
2. Variants (same transaction id, different hash) — not started
3. Domain tags `eCash/snowstorm/` -> `Lotus/snowstorm/` — not started
4. `-snowstormtestadmitdelayms` registration + `p2p_snowstorm_absent_parent.py` — not started
5. Missing host tests (unit, 13 functional, bench tools) — not started
6. Acceptance test lane a8fd475c21 under `src/snowstorm/test/v2` — not started

## Done

- Worktree and branch created; acceptance-lane refs fetched; this file pushed.

## In progress

- Reading the host on staging against 6fefddbe16; baseline build of staging.

## Next

- Item 1 test.

## Edits outside the lane's own files

(none yet)

## Surprises

(none yet)
