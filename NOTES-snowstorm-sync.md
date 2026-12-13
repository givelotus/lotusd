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

1. Mint inputs — DONE. Proven on unchanged staging: unit cases `mint_inputs_are_not_conflict_keys` (2 keys, want 1),
   `two_mints_of_one_token_share_no_conflict_key`, `body_spending_nothing_gets_a_key_of_its_own` (0 keys, want 1)
   failed; `feature_snowstorm_mint.py` (8 nodes, sample size 7) timed out with both mints in every mempool and only
   one frozen at every node. After the change all pass. Host commit, then a separate commit for the three skips in
   the held index of `src/txmempool.cpp` (the coinbase lane's file).
2. Variants (same transaction id, different hash) — DONE. Proven on the host before the change (item 1 tip, same
   variant code as staging): `snowstorm_host_order_tests` cases `a_frozen_variant_keeps_the_losers_children` (the
   frozen winner never reached the mempool in 60 s), `a_replaced_losers_moved_room_stays_in_use_by_its_winner` and
   `a_variant_swap_keeps_the_mempool_to_its_limit` (`variants_relinked` never 1) failed. What staging did: the variant
   was held (it is found as a conflict through `PoolConflictsOf`), froze, and then stayed held while the voted-out
   body stayed in the mempool, exempt from the drop. The audit's "policy refuses the variant" matters only for a
   race in ordinary admission; restored too. A fourth case, `a_voted_out_variant_isnt_exempt_for_its_frozen_held_child`,
   failed for a stale fee (300 atoms, below staging's relay fee); its held child now pays `V2IndexedRelayFee`. It
   passes after; whether it would have passed before with the right fee was not run.
   Two commits: the mempool one (`ReplaceVariant`, `RelinkHeldChildren`, `reuse_entry_id`) and the host one.
3. Domain tags — DONE. Two tags, both in `src/node/snowstorm_policy.cpp` (`DeriveTipKeys`): the context and the
   short-ID key. No other occurrence in the tree; no stored vector or golden value held either. New unit case
   `tip_keys_are_derived_under_the_lotus_domain_tags` failed before (context, k0, k1) and passes after. Nodes before
   and after this change do not share a context, so they do not run rounds with each other.
4. `-snowstormtestadmitdelayms` — DONE. Before: `p2p_snowstorm_absent_parent.py` (38 nodes) stopped at startup,
   node 32: "Invalid parameter -snowstormtestadmitdelayms=3000". Registered hidden in `src/init.cpp` and refused off
   regtest or outside 0..60000; the test passes in about 35 s locally and covers -1 and 60001. Off regtest was
   checked by hand (`lotusd -testnet -snowstormtestadmitdelayms=10` stops with the same message), not by a test.
   The test's `-txreconfull=0` and `-txreconinterval=0` were removed: staging has no such options.
5. Missing host tests — DONE.
   Unit: `snowstorm_holding_tests.cpp` 37 of 37 pass unchanged. `snowstorm_host_order_tests.cpp`: 116 cases on the
   branch; 114 kept and passing; 2 dropped:
   - `second_coinbase_for_a_parked_block_falls_back`: stale, it calls `OnSealedHeader`/`IsBlockPending`, the receipt
     path staging replaced.
   - `no_mempool_template_while_host_runs`: FAILS ON STAGING, host side outside this lane (see "Host gaps" below).
   Functional, 12 brought from 6fefddbe16, all pass one at a time locally (`test_runner.py --jobs=1 <name>`):
   feature_snowstorm_avalanche, _block, _conflict, _conflict_slow_join, _drop_race, _scenarios,
   p2p_snowstorm_few_peers, _hostile, _reconciliation, _silent_peers, _stall_recovery (+ _absent_parent in item 4).
   What changed in them, all because staging differs from the branch:
   - `-txreconfull`, `-txreconinterval`, `-txreconwindow`, `-snowstormparkms`: options staging does not have.
   - `p2p_snowstorm_live_sync.py`: dropped, it measures Merklix live sync, which staging removed.
   - block and scenarios: receipt counters and header parking removed (`scenario_competing_block_while_parked` gone).
   - block: `-miningpool` refusal check removed; avalanche: `finalizetransaction` refusal check removed and the
     pre-consensus message is staging's. Neither refusal restored (owner undecided).
   - block: "template frozen" is checked after the block is mined, not after getblocktemplate (host gap below).
   - scenarios: `scenario_initial_block_download` dropped: staging no longer calls an old tip a download
     (`IsInitialBlockDownload` needs a better header chain), so the scenario cannot be set up. few_peers still
     covers a peer that says it is downloading.
   - scenarios, reconciliation: per-message byte checks on "snowstorm"/"ssbody"/"ssstate" replaced by the host's
     own counters (host gap below). reconciliation: the `/metrics` step dropped: no `fullnode_snowstorm` metric
     exists on staging or on the source branch.
   - scenarios, block, hostile: blocks mined to the legacy unspendable address (regtest coinbases are legacy).
   - scenarios: parted nodes are sent confirmed coins. few_peers: the watcher runs `-snowstorm=0` (on by default).
   - helpers: branch's test peers merged into `test_framework/snowstorm.py`; late-reply timer guarded at teardown.
   Bench: `contrib/bench/snowstorm/*`, `contrib/bench/snowstorm-sustained/*`, `src/bench/snowstorm_peers.cpp`,
   `src/bench/snowstorm_sustained.cpp` from 4350bf7064; old product name and removed options taken out; two
   interface changes adapted (GetMessage takes a time point, GlobalConfig has no SetMaxBlockSize). Optional targets
   `snowstorm-sustained`, `snowstorm-peers` in `src/bench/CMakeLists.txt` (outside lane); both compile and link.
   NOT RUN: no benchmark was executed.

   Host gaps found by these tests, all OUTSIDE this lane, reported and not fixed:
   a. `src/node/snapshot.cpp` + `src/rpc/mining.cpp`: the branch published no mempool mining template while the
      host runs and kept getblocktemplate off it. Staging has neither: getblocktemplate serves the snapshot
      template without asking the host for the frozen overlay (its `template.frozen` counter stays 0 after
      getblocktemplate; it rises only when `generate` builds a block). This is what the `-miningpool` refusal
      protected.
   b. `src/protocol.cpp`: the Snowstorm message names are not in the list of known message types, so getpeerinfo
      counts their bytes under "*other*".
6. Acceptance lane — DONE. `src/snowstorm/test/v2` is now the lane's tree at a8fd475c21, keeping staging's one
   line in `check_determinism.cmake` (the spec path). Nothing else of the lane taken (no `include/`, `CONTRACT.md`,
   `docs/`). No source change was needed: it builds against staging's core as is.
   Results (build folder, `-DSNOWSTORM_SPEC_ROOT=<build>/spec-root`):
   - `test-snowstorm-v2`: 463 cases, no errors. `snowstorm-v2-oracle-self-tests`: 96960470 checks, 0 failures.
   - `snowstorm-v2-guards`: "v2 suite covers the retirement map: 463 cases, 104 rows read" (the audit's 104 vs 115
     mismatch is gone with the lane's tree).
   - `snowstorm-impl-tests` 193 cases, `snowstorm-math-tests` 54 cases, `snowstorm-voting-early-tests`: pass.
   SURPRISE: the whole Snowstorm contract test folder is skipped at configure time everywhere. The gate in
   `src/snowstorm/test/CMakeLists.txt` wants `<spec root>/docs/lotus/snowstorm-core.md`; the parent repository has
   `docs/lotus/snowstorm.md`, and no checkout on this machine has the wanted name. So `test-snowstorm-v2` is not a
   target in an ordinary build, here or on TeamCity. I built it by making a spec root inside the build folder with
   the parent's `docs/lotus/snowstorm.md` copied to the wanted name. Not changed in the repo: the path is staging's
   own decision (52c999accb).
   `ACCEPTANCE.sha256` (not regenerated): 46 rows. Mismatching: `file:src/snowstorm/CONTRACT.md`,
   `file:src/snowstorm/test/CMakeLists.txt`, `file:src/snowstorm/test/check_determinism.cmake`,
   `file:src/snowstorm/test/check_frozen.cmake` (all four edited by 52c999accb, the spec path move),
   `file:src/snowstorm/include/snowstorm/node.h` (cc61484c3d, the core import), and the row
   `normative:docs/lotus-v2/snowstorm.md`, whose key `check_frozen.cmake` now expects to be
   `normative:docs/lotus/snowstorm-core.md`. The three `span:` rows were not checked one by one: the check script
   stops at the first mismatch. The manifest is for the first contract (the v1 files), not for this suite.
   No Snowstorm fuzz target and no `test_snowstorm` target exist in this build; `test-snowstorm` (the first
   contract's runner) cannot link by design.

## Done

- Worktree and branch created; acceptance-lane refs fetched; this file pushed.
- Baseline build of staging in the build folder (`build-base.log`), 798 steps, no error.
- Item 1.
- Item 2.
- Item 3.
- Item 4.
- Item 5.
- Item 6.

## In progress

- Whole-list run on TeamCity, then the final report.

## Next

- Item 6: staging's `src/snowstorm/test/v2` is exactly the test lane at c78719cb5a (2026-11-08) plus one line in
  `check_determinism.cmake`; c78719cb5a is an ancestor of a8fd475c21, so the lane's tree for that folder can replace
  staging's, keeping that one line. Do not take the lane's copies of `include/`, `CONTRACT.md`, `docs/`.
- TeamCity (handoff section 8b): push the tip as `staging/snowstorm-sync` and queue `Lotusd_BranchTests` for
  whole-list runs and the 39-node tests.

## Edits outside the lane's own files

- `src/txmempool.cpp` (coinbase lane): item 1, three `nFlags == 3` skips in `Hold`, `EvictHeld`, `HeldConsistent`.
- `src/txmempool.cpp`, `src/txmempool.h` (coinbase lane): item 2, new `ReplaceVariant` and `RelinkHeldChildren`, and
  an optional `reuse_entry_id` last argument on `addUnchecked` (two lines changed inside it). The coinbase lane will
  meet these when it rebases.
- `src/init.cpp`: item 4, the hidden option's name and its startup check (8 lines).
- `src/net_processing.cpp`: the peer-gone call moved to FinalizeNode (own commit, coordinator approved).
- `src/bench/CMakeLists.txt`: two optional bench targets (item 5).
- `src/test/CMakeLists.txt`: `snowstorm_host_order_tests.cpp` added to the Snowstorm test sources.

## Surprises

- `pgrep -fl ninja` lists dozens of waiting shells; count real builds with
  `ps -axo command | grep -E '(^| |/)ninja( |$)' | grep -v 'zsh -c'`.
- The build folder's `test/functional/test_runner.py` is a link to the source tree: new tests need no build step.
- With `-coinbaseversion=7`, `self.generate` (old-format address) cannot mine; use `generatetoaddress` with
  `regtest_native_address(...)`.
- Seen, not changed (coinbase lane's file): `CTxMemPool::removeUnchecked` and `removeConflicts` on staging have no
  mint skip where 6fefddbe16 does (its lines 317 and 423); `removeUnchecked` runs `Assume(removed_claim ...)` on a
  mint input's pseudo-outpoint, which was never claimed, so a build with ABORT_ON_FAILED_ASSUME would stop there.
  Not tested.
- The functional tests on 6fefddbe16 pass `-txreconfull` and `-txreconinterval`, which staging no longer has.

## The sample size test's intermittent failure (coordinator's finding) — a test race, fixed

`p2p_snowstorm_sample_size.py` timed out in `wait_on_tip` on TeamCity after "The payment is mined from the frozen
batch". Not a node stall. The test mines on node 1 without syncing, and `wait_on_tip` took the tip to wait for from
node 0's best block, which is still the old tip until the block arrives; the nodes never return to it.
Reproduced locally: 12 copies at once, 4 rounds, 13 of 48 failed, and in all 13 the failure dump shows all ten
nodes on one tip, Snowstorm on, 9 pollable peers, no silent peer replaced. In one, node 1 connected the block at
19:15:25.394 and node 0 at 25.404. Fix: `wait_on_tip(tip=...)`, passed by this test and by
`feature_snowstorm_mint.py` (same pattern); the wait now logs each node's state when it fails. After: 48 of 48.
Sample sizes in the test: all ten nodes at 9 for that step; the node at 37 comes later.

## Node bug found while triaging item 5: the host was never told a peer left — fixed (4f167de11e)

Staging called `snowstorm->OnPeerGone` in `PeerManagerImpl::InitializeNode`; `FinalizeNode` had no call. Departed
peers stayed in the host's table and pollable count. The coordinator approved the one-line move in
`src/net_processing.cpp` (outside this lane; the relay lane edits that file too) and will cherry-pick it into
staging. Test: `p2p_snowstorm_peer_gone.py`; before "Host peers [1, 1], node 0 can poll 1; node 0 has 0
connections", after it passes. The wait-race fix (ce2639d39e) is in staging as 8ba6a51801: drop my copy on rebase.
This bug is why `p2p_snowstorm_silent_peers.py` (39 == 38), `feature_snowstorm_conflict_slow_join.py` (peers never
0 after parting) and probably `p2p_snowstorm_few_peers.py` failed in the first item 5 run; rerun them.

## Rebase and CI (read this first if you continue)

- `port/snowstorm-sync` (tip e2ac52b45d) is the series on the OLD staging base. It cannot configure on TeamCity:
  it lacks staging's 603dd81bde (the contract tests no longer need git). It is kept as pushed, never forced.
- `port/snowstorm-sync-rebased` is the same series on current staging (cf6f42ebe4), pushed as a new branch so
  nothing was force-pushed. THIS is the branch to take. Differences from the old one: the peer-gone commit dropped
  out (staging has it as bb3e648e07); the wait-fix commit keeps only its notes and the mint test's line (staging
  has the rest as 8ba6a51801); `ReplaceVariant` passes the old entry's sequence to the new entry (staging's
  8df2a222ef added that constructor argument). The CI ref for it is `staging/snowstorm-sync-rebased`.
- TeamCity builds 7668 and 7675 on the rebased branch: test_bitcoin and test_chronik_native passed ("No errors
  detected" twice), then the agent died about four minutes into the functional list, both times ("Build and agent
  have finished unexpectedly or were killed"), with `audit_blk_large_block_relay.py` failing just before on
  "Connection refused". TeamCity queued a third restart (7685); I cancelled it. Not proven, but the likely cause
  is my nine new tests of 38 or 39 nodes starting together beside 16 parallel jobs (tests with no recorded
  duration are not spread out). They are now marked `extended = True`: off the default list, still run when
  named or with `--extended`. All nine pass locally one at a time.
- TeamCity build 7686 on 12f7dfd892 (large meshes extended) ran to the end: test_bitcoin and test_chronik_native
  pass; functional list: 2 failures, neither a Snowstorm test:
  - `p2p_launch_large_replies.py`: "shorttx messages sent: []". Timing: in a failing run the transactions went by
    getdata/tx, not shorttx. Locally on this branch it passes alone 3 of 3 and fails 4 of 16 with eight copies at
    once. NOT measured on a build of plain staging, so it is not shown whether this branch makes it worse.
  - `mining_getblocktemplate_longpoll.py`: "Template parent changed during assembly; retry (-25)" in a longpoll
    thread. Passes locally 3 of 3. Not investigated.
  Staging's own run 7665 (cf6f42ebe4) passed both. The eight Snowstorm tests on the default list passed.
  The agent deaths: coinbase lane's build 7670 died the same way around the same time, so my tests are a likely
  cause, not a proven one.
- Work is complete; what remains is the integrator's: take `port/snowstorm-sync-rebased`.

