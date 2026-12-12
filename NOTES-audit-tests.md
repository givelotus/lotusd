# N7 — audit tests and the cannot-tell checks

Branch `test/audit-reorg-and-checks`, worktree `/Users/shammah/repos/lotusd-worktrees/audit-tests`,
build `/Users/shammah/repos/lotusd-worktrees/audit-tests-build` (section 9 configuration).

## Findings: the node is wrong (not fixed here)

1. **Version 7 coinbase data is not shown by the RPCs** (lost fix `f91b65283f`, `src/core_write.cpp`).
   `test/functional/audit_rpc_coinbase_data.py` fails on staging:
   `AssertionError: not(('getblock', '') == ('getblock', '5100'))`.
   Raw coinbase data `5100`; shown: `{'getblock': '', 'getrawtransaction': '', 'decoderawtransaction': ''}`.
   `TxToUniv` still writes the (empty) scriptSig for a version 7 coinbase. The test has `extended = True`,
   so the default list stays green; it runs by name or with `--extended`. Drop `extended` once ported.
   FIXED on `fix/audit-findings`; the test is now `rpc_coinbase_data_version7.py`, in the default list.
2. **A token output above MAX_MONEY passes the context-free transaction check** (lost fix `bfc08225ab`,
   `src/consensus/tx_check.cpp`: the `nFlags & 1` skip comes before the `MAX_MONEY` test).
   `src/test/audit_token_money_range_tests.cpp`, case `token_amount_limit`, marked
   `expected_failures(3)`. Failing checks (refusal is empty, so the transaction is accepted):
   - `Refusal(OneOutput(HAS_TOKEN, MAX_MONEY + SATOSHI)) == "bad-txns-vout-toolarge"` has failed `[ != bad-txns-vout-toolarge]`
   - same for `HAS_TOKEN | IS_BURN` at `MAX_MONEY + 1`
   - same for `HAS_TOKEN` at `INT64_MAX`
   Native outputs above MAX_MONEY are refused (case `native_amount_limit` passes). The mint-amount half of
   the lost fix (`bad-txns-mint-toolarge`) was not tested; whether a later check refuses such a token
   output in a real block was not tested either. Remove `expected_failures` once ported.
   FIXED on `fix/audit-findings`; the test is now `src/test/money_range_tests.cpp`. See `NOTES-audit-fixes.md`.

## Sources

- `~/lotus-backups/scratch-worktrees-uncommitted-20261212/audit-net.untracked.tgz`: 18 scripts;
  `audit-paths.untracked.tgz`: 2 scripts. Unpacked in `.scratch/` (not committed).
- Both `.tracked.diff` files are empty (0 bytes): no node or framework change came with them; nothing to list.
- The ticket says "18 tests named `audit_blk_deep_reorg_*`"; the archives hold 20 scripts under several
  `audit_*` names. All 20 are sorted below.
- The originals were exploratory and mostly logged instead of asserting, on options the node no longer has
  (`-regtestlaunchissuance`, `-automaticunparking`, `-enableminerfund`). Each kept test now asserts the
  behaviour the node should have, on `-coinbaseversion=7` (and `-wallettxversion=7` where a wallet pays).

## Test list

`test_runner.py` has no per-test list: it finds every `*.py` in `test/functional`. The one line changed
there adds `audit` to the allowed name prefixes (without it the runner refuses to start: 33 names outside
the convention, 13 allowed).

## Status

| Test | Result |
|---|---|
| audit_blk_deep_reorg_split | passes; original expected a permanent split, the node now parks no deep reorg without a quorum |
| audit_blk_deep_reorg_unparked | passes; test was wrong: returned payments are not re-announced, so the node that holds them mines them |
| audit_blk_fastsync_peer_ibd | dropped: covered by `p2p_launch_fast_synced_peer.py` |
| audit_blk_large_block_relay | passes (4+ MB blocks, blocksonly node) |
| audit_blk_shorttx_oversize | passes; 3.47 MB of bodies go as two shorttx of 2,096,557 and 1,378,411 bytes |
| audit_blk_two_miners_rapid | passes |
| audit_dos_utxo_serving | passes; each answer built once (served-reply cache); 2,000 at once not all answered |
| audit_dos_zstd_expansion | dropped: covered by `p2p_launch_compressed_frame_limit.py` (sealedheader 30 MB disconnects) |
| audit_fin_small_network | passes; miner-fund part dropped (miner fund removed) |
| audit_fin_snowstorm_launch | passes (38 nodes, about 8 s) |
| audit_net_chronik_crash | passes; test was wrong to require the same tip: a lone node may lose unwritten blocks after SIGKILL (seen: 121 -> 118 without Chronik) |
| audit_net_epoch_loss | passes |
| audit_net_explore | passes |
| audit_net_operator | passes; same tip-after-SIGKILL correction |
| audit_net_orphan_v7 | passes; test was wrong: the node drops a peer that resends a refused transaction ("refused transaction sent again") after one check |
| audit_net_rate_step | passes |
| audit_net_stalled_chain | passes; test was wrong: an old tip alone no longer means initial download; mocktime must advance for relay timers |
| audit_scale_shorttx_oversize | dropped: same case as audit_blk_shorttx_oversize |
| audit_burn_stateroot_split | passes (version 7 burn of 5,000 atoms, block accepted by a node without the transaction) |
| audit_expiry_sweep_split | passes; rewritten: no sweep or bounty exists now, so it checks cache-independent agreement at the expiry height |
| check: token amount above MAX_MONEY | **node is wrong**, finding 2 |
| check: version 7 coinbase data in RPCs | **node is wrong**, finding 1 |
| check: stake parameters (`audit_avalanche_stake_params`) | passes: quorum nodes 8/15/8, quorum stake 62,500,000,000/62,500,000,000/10,000 XPI, supply permille 10/10/1. The stake dust and maturity are hidden options with no help, not checked. Staging's values replace those of lost `b13596a30c` |

## Not verified

- Tests of behaviour already fixed on staging could not be watched failing first (no old binary built).
- Getutxoroots requests cycling over different retained blocks (each built anew) were not measured.
