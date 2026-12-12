# B1: coinbase coins enter the committed coin tree one block later

Working notes for branch `feat/coinbase-pipeline` (base `staging/testnet-reset`
3e223c2ccf). Plan item B1 in
`/Users/shammah/repos/lotusd-worktrees/staging/TODO-testnet-reset.md`.
Build folder: `/Users/shammah/repos/lotusd-worktrees/coinbase-pipeline-build`
(Ninja, RelWithDebInfo, Chronik native, Snowstorm, wallet).

## Rebase onto staging cf6f42ebe4 (branch `feat/coinbase-pipeline-2`)

The ten commits of `feat/coinbase-pipeline` (tip 1258c42512, base
3e223c2ccf) were rebased onto `origin/staging/testnet-reset` cf6f42ebe4 as
a new branch, `feat/coinbase-pipeline-2`; the old branch is untouched.
Everything under "Status" below this section describes the old branch.

Conflicts and what was chosen:

- `src/lotus_v2/utxo_tree_store.cpp` (the only textual conflict): staging
  took schema 4 for the check at the end of every value. This change's
  record format is now schema 5; the comment lists 4 and 5. Schema 3 and 4
  are both refused. The store says "was written by another version of this
  program and cannot be read by this one"; what to do (restart with
  -reindex, or remove the data directory and synchronise again) is added
  once, by the node, as staging does for every store it cannot use. The
  old branch had the remedy in the store's message too, and the node
  printed it twice. Seen on a schema-4 data directory: the node exits at
  start with that message.
  `utxo_tree_store_tests/open_checks_chain_and_schema` now takes 6 as the
  unknown schema, 3 and 4 as the older ones, 5 as the one that opens.
- The check and the new field: staging's check is taken by the store over
  table, key and the whole value, and the record of a block's state is that
  value, so the coinbase coins in it are covered with no code of their own.
  New unit test
  `v2_coinbase_pipeline_tests/no_damaged_byte_of_a_stored_block_state_is_read`
  inverts each byte of a stored record that holds two such coins and
  requires a store error every time.
- Store failures (merged without a textual conflict, changed by hand):
  `PublishChainTipSnapshot` reads the tree store now (the tip's tree plus
  its coinbase coins). Its catch calls staging's `StopOnTreeStoreFailure`
  and no longer `fatalError` itself. The catch stays where it is, and the
  failure is not left to travel to the thread's top, because the tip must
  still be published (without a tree) so that no reader keeps the last
  tip's tree, and because publication runs in the middle of chain
  activation. `ConnectBlock`'s new reads report through `FatalError` with
  the validation state, as every other store read in `ConnectBlock` does on
  staging. The two mempool overlay resets still anchor on no tree and leave
  the report to publication, which reads the same state next.
- `src/primitives/block.cpp`: staging's range executor in
  `AddTransactionsToOverlayBatch` kept as it is (merged cleanly).
- `feature_utxo_tree_damage.py`, `feature_utxo_tree_crash.py`: staging's
  versions, untouched by this change.

After the rebase (f981d1a3ec and the commit after it):

- `test_bitcoin`, `test-avalanche`, `test_chronik_native` pass.
- Pins: the three commands changed NO pinned value. Step 05: "0 pins
  replaced, 0 failures seen". Step 08: the three tests pass as they are.
  Genesis ids untouched. The `rpc_getblockstats.py --gen-test-data` command
  rewrites the data of heights 102 and 103 every time it runs (it signs with
  fresh wallet keys); the committed file passes the test, so it was kept.
- `test/cache` in the source folder is a data directory cache written by
  whatever build ran last. One written before the rebase holds a schema-4
  store, and every test that starts from the cache then fails with "node
  exited with status 1 during initialization" (the refusal above). Remove
  `test/cache` after any change of store schema.

- Reference comparison (`feature_reference_roots.py`): all 130 blocks agree
  (state root, coin tree root, monetary record, history root).
- Live boot, `lotusd -testnet -chronik=1 -noconnect` on a fresh data
  directory: genesis
  00000003bcd153666757a5cfe795200bf7655bc6a97a8b42c05a27855a554150,
  Chronik answers `/blockchain-info` and `/block/0` with 200, `stop` exits 0.
- TeamCity `Lotusd_BranchTests` on `staging/coinbase-pipeline-2` (986cc15dc5):
  build id 7666 (number 25) FAILED on two tests:
  - `feature_utxo_tree_damage.py`: a fault of this change after the rebase,
    fixed in 8bc6dedd64 (below).
  - `mining_getblocktemplate_longpoll.py`: the test is wrong, with or
    without this change. It pays a random fee rate,
    `Decimal("0.10") * random.randint(0, 20)`, and the node refuses the low
    ones: "indexed-fee-too-low, required=6068 paid=0 rate=14800". Six runs
    here: one failed the same way. Not this lane's file; not changed.
- The damage test's fault: the tip's tree with its coinbase coins was first
  built when the tip was published. With a damaged node on that path the
  node started, the first RPC of the test framework met the damage on an
  RPC thread, and the node stopped with "A fatal internal error occurred"
  while the framework still waited for it to start; the test (staging's)
  accepts a start that fails only with "The UTXO tree store cannot be
  used". Now `LoadNativeBlockStates` reads that tree where it loads the
  tip's, inside the same catch, so the node refuses to start and says what
  to do. The mempool's two overlay resets no longer swallow a store
  failure: it reaches the caller (`ConnectTip`'s own catch, or the thread's
  top, where staging put `StopOnTreeStoreFailure`). Tip publication keeps
  its catch (it calls `StopOnTreeStoreFailure`).
- After that fix the damage test passed 8 runs of 9 here. The ninth (kept:
  `coinbase-pipeline-build/ft/fix5`) NOT EXPLAINED: in a "byte flipped
  somewhere in what the store has written" trial the node died with signal
  10 (SIGBUS, exit code -10) during the flush that `gettxoutsetinfo` asks
  for, right after "Writing final batch" of the coins; no store error in
  its log, no crash report written. A copy of that data directory starts
  and flushes without error. Six runs of the same test on a build without
  this change (`wallet-native-default-build`, the tree-store lane's): no
  crash. A guess, not shown: the flipped byte was in a page of MDBX's own
  structure, which nothing checks (the store is opened without
  `MDBX_VALIDATION`; the check added on staging covers values only).
- `feature_utxo_tree_fast_sync.py` failed once in the first run of the
  list ("the tree of the tip was not read from the store") and passed 3
  runs after. The node's log line was written 8 ms before the test read
  the log (23:04:57.362 against .370); the log is written by a thread of
  its own. A race of the test with the log, not looked into further.

### The three "node exited during startup" failures of the extended run

Explained: not the node, and not this change. The kept directories of the
three failures (`coinbase-pipeline-build/ft/test_runner_*_110833_26493/`
`feature_expired_spend_5`, `rpc_atomic_tx_batch_207`, `rpc_misc_397`) all
show the same thing: node 0's stderr is "Error: Unable to start HTTP
server", and its debug.log has "Binding RPC on address ::1 port 23000
failed", "Binding RPC on address 127.0.0.1 port 23000 failed", "Unable to
bind any endpoint for RPC server". Port 23000 is the RPC port of node 0 in
runner slot 0 (`--portseed=0`): another process held it.

The test runner gives each of its jobs a port range by slot number, the
same ranges in every runner on the machine. The framework asks whether a
port is free before it writes the node's configuration, and the node binds
about 0.2 s later; two runners that start a slot-0 test within that time
both see the port free. Other lanes ran functional tests from their own
build folders at that hour (`audit-tests-build/ft/test_runner_*` at 11:06
to 11:12, the failures were at 11:14, 11:31 and 11:35).

Reproduction on the rebased build
(`coinbase-pipeline-build/startup-loop/loop.sh`): the three tests, 8 copies
at once, 12 rounds, each copy with its own port seed: 0 failures of 96. The
same with two copies per port seed: 9 failures of 16 in two rounds, with
the stderr and debug.log lines above, word for word.

What is left to do, none of it in this change: a runner could take its port
base from its own process (or `TEST_RUNNER_PORT_MIN`, which exists: set it
differently per lane); the node's "Binding RPC ... failed" line does not
give the system's reason.

- Tests this change touches, `test_runner.py --jobs=2`, on 8bc6dedd64, all
  passed: feature_assumeutxo, feature_coinbase_pipeline,
  feature_fast_sync_late_block, feature_launch_fast_sync,
  feature_logging_snapshot_state, feature_utxo_tree_crash (189 s),
  feature_utxo_tree_damage, feature_utxo_tree_fast_sync,
  feature_utxo_tree_overlay_root, feature_utxo_tree_reorg,
  feature_utxo_tree_scale (1006 s, inside the runner's limit this time),
  feature_utxo_tree_store, p2p_launch_fast_sync_serving,
  p2p_launch_fast_synced_peer, p2p_v2_fast_sync_and_reverse_peel,
  rpc_dumptxoutset, rpc_getblockstats, wallet_assumeutxo (both variants).
  Run with `TEST_RUNNER_PORT_MIN=40000` so that other lanes' runners do not
  take the same ports. The whole extended list was not rerun locally.
- Staging moved to a87cd32811 (one commit, a test file of another lane)
  while this ran. `origin/feat/coinbase-pipeline-2` stays on cf6f42ebe4
  (no force push); the same commits on a87cd32811 are pushed as
  `staging/coinbase-pipeline-4`.

## Status

Steps are those of ticket N6 (section 11 of
`/Users/shammah/repos/lotusd-worktrees/staging/TODO-testnet-reset.md`).
Branch is still based on staging 3e223c2ccf: NOT rebased (the coordinator
says when; other lanes land first).

- Done and tested (test_bitcoin, test-avalanche, test_chronik_native pass):
  - (1) the rule: `V2PendingCoinbaseCoins`, `V2CoinIsPendingAt`,
    `GetV2ChildBaseState` (the one function that puts a parent's coinbase
    coins into the tree its child starts from), the stored
    `pending_coinbase` field, store schema 4 (schema 3 refused with a
    message that says to reindex or synchronise again; tested).
  - (2) connect and validate; (3) undo and reorg; (4) template, pool,
    mining RPCs, and `doc/mining/pow-descriptor.md` ("Changing the
    coinbase"), `doc/mining-pool.md`.
  - (5) restart from the store and undo from the store (unit),
    restart and reindex (functional).
  - (6) snapshot load splits the coins by `V2CoinIsPendingAt`; pivot
    activation needs the pivot block; the swarm fetches it first (new swarm
    state `fetching_pivot_block`); reverse peel checks block h-1's coinbase
    coins.
  - (7) `gettxout` and the mempool read tree + pending (the published
    `tip_utxo_root` and the overlay base are the child base);
    `getblockmonetarystate` reports `utxo_root`.
  - (8) overlay fix: an overlay root that disagrees is a logged local fault
    and the state is built again from the block.
  - (9) `test/functional/feature_reference_roots.py`: all 130 blocks agree
    with the reference (state root, coin tree root, monetary record, history
    root). Run:
    `LOTUS_REFERENCE_PATH=/Users/shammah/repos/lotus/.worktrees/ref-order-and-roots/tools/lotus-v2-reference <that dir>/.venv/bin/python test/functional/feature_reference_roots.py --configfile=<build>/test/config.ini`
  - New tests: `src/test/v2_coinbase_pipeline_tests.cpp`,
    `test/functional/feature_coinbase_pipeline.py`.
- Whole default functional list, local, --jobs=2, on 614eadce30: 11 tests
  failed, everything else passed. All 11 are fixed and pass alone (see
  "What the functional list found"). Not yet rerun as a whole list.
- Overlay-fault unit test
  `mempool_overlay_tests/overlay_root_mismatch_does_not_invalidate_block`
  passes: an overlay anchored with a wrong monetary state gives another
  root; the fault is logged and the block connects.
- TeamCity cannot build this branch before the rebase: its base lacks
  staging's fix to `src/snowstorm/test/CMakeLists.txt` (the agent has no
  `git`), so configure fails.
- Extended list (`test_runner.py --extended --jobs=2`, which reruns the
  default list too) on 47ca692dcd: 878 passed, 6 failed:
  - `feature_expired_spend.py`, `rpc_atomic_tx_batch.py`, `rpc_misc.py`: the
    node did not start (exit 1 during initialization) in the run; each
    passes alone. Not explained; they ran while the long scale test loaded
    the machine.
  - `feature_utxo_tree_crash.py`: timed out waiting for a log line in the
    run; passes alone. Staging has since changed this test for timing.
  - `feature_utxo_tree_scale.py`: runner timeout at 1200 s; passes alone in
    1135 s. A build without this change (`audit-tests-build`) takes
    1245 s alone, with the same 15 to 17 minutes in the last phase (100
    blocks behind): the test does not fit the runner's limit on this
    machine with or without this change. Not this lane's.
  - `p2p_websocket_block_limits.py`: fails the same way on a build without
    this change (`audit-tests-build`): its 100 MB block needs twice the
    funds the test gives it (`AssertionError: (12413580322265,
    24876783141158)` in `fund_block`). Not this lane's.
- Live boot: `lotusd -testnet -chronik=1` on a fresh datadir starts, reports
  genesis 00000003bcd153666757a5cfe795200bf7655bc6a97a8b42c05a27855a554150,
  Chronik answers, clean stop.
- Next: wait for the coordinator's word, rebase onto staging, regenerate
  pins (below), run the whole gate.

## What the functional list found

- Pins only (fixed by the second pin command below, tests:
  `wallet_assumeutxo.py feature_assumeutxo.py rpc_dumptxoutset.py`, which
  also set the height-299 snapshot pin), and `rpc_getblockstats.py`, whose
  data file is written again by
  `python3 test/functional/rpc_getblockstats.py --gen-test-data --configfile=B/test/config.ini`.
- `setfastsyncpivot` with shards failed on a node that has only headers
  ("Pivot block not available"). The RPC has a new optional fourth argument
  `block_hex`, the pivot block; four tests pass it
  (`feature_fast_sync_late_block`, `feature_launch_fast_sync`,
  `feature_utxo_tree_fast_sync`, `p2p_launch_fast_synced_peer`).
- `p2p_v2_fast_sync_and_reverse_peel.py`: its mock swarm peer now serves
  the pivot block; the test checks the node asked for it once. Its check
  that peeling the pivot without a supplied body fails is gone: the node
  stores the pivot block when it activates.
- `feature_utxo_tree_damage.py` found a real fault of this change: putting
  the tip's coinbase coins into its tree reads the tree store when the tip
  is published, and a damaged store threw out of an RPC instead of stopping
  the node. Fixed: `PublishChainTipSnapshot` and `ConnectBlock` report it as
  a fatal error; the mempool anchors its overlay on no tree and leaves the
  report to them.

## Regenerating the pins (one command each; repeat after the rebase)

Every block id from height 1 changes, so every pinned block id, snapshot
hash and state root changes. Both steps only write values the node itself
printed; review the diff. `W` = this worktree, `B` = its build folder.

    python3 ~/lotus-backups/rename-script-20261212/05-unit-pins.py W B
    python3 ~/lotus-backups/rename-script-20261212/08-functional-pins.py W B B/ft-pins <tests that fail on a pinned hash>

The first fixes the regtest height-110 snapshot pin in
`src/kernel/chainparams.cpp` and every pinned literal in the three unit
suites (it rebuilds with ninja -j3: run it when no other build is running).
The second fixes pinned hashes in the named functional tests and the
height-299 snapshot pin. On this branch the first step changed only: the
height-110 pin (block id and content hash) and the same content hash twice in
`src/test/validation_tests.cpp`. The functional tests that needed the second
step are listed under "Findings" once the whole list has run.

## For the client change list

- Every data directory must be rebuilt: the coin tree store is schema 4 and
  there is no migration. A node refuses an older store at start and says to
  restart with -reindex or to remove the data directory and synchronise
  again. This includes the public testnet peer's.
- Every block id and state root from height 1 differs from what an earlier
  build computes for the same transactions: block h's coin tree holds the
  coinbase coins of block h-1 and not its own. The genesis blocks do not
  change.
- `getblockmonetarystate` has a new field `utxo_root`: the root of the coin
  tree the block commits (present while the node holds the block's record).
- Fast sync fetches the pivot block before it activates the pivot (swarm
  state `fetching_pivot_block` in the status RPC): the pivot's own coinbase
  coins are not in its coin tree and come from the block. A node that serves
  fast sync must be able to serve the pivot block.
- `setfastsyncpivot` has a new optional fourth argument `block_hex`, the
  serialized pivot block; with shards it is needed when the node has not
  stored that block.
- A miner or pool may change the coinbase without recomputing the state
  root; it recomputes the transaction root, the header's size, and the block
  id. `getblocktemplate`, `getminingjob`, `getrawunsolvedblock` return a
  state root that stays valid under such a change.
- Nothing changes in which coins `gettxout`, `listunspent`,
  `gettxoutsetinfo`, `scantxoutset`, `dumptxoutset` and Chronik show: they
  read the coin view, which holds a block's coinbase coins from that block
  on. The snapshot file format is unchanged.

## The rule (spec C17, C12; P02 "Coinbase and root dependency order")

For h >= 1 the tree of block h is: the parent's tree, plus the spendable
coinbase outputs of block h-1 (records with height h-1, coinbase set), plus
the outputs of block h's ordinary transactions, less the coins block h
spends. Block h's own coinbase outputs enter at h+1. Burn outputs never
enter. Genesis: empty tree, its coinbase is never inserted; block 1 inserts
nothing from a parent coinbase; block 1's coinbase enters at block 2.

Purpose: UtxoRoot at h does not depend on block h's coinbase, so every node
can compute it before a block is found.

Today the node inserts the coinbase in its own block:
`src/primitives/block.cpp` `FinishV2BlockState` (the `SmtInsert` loop under
"The coinbase's coins"). That is the only place the coinbase touches the
state root.

## What the lost November code did

The staging line never had the pipeline (`git log 3e223c2ccf -S
pending_coinbase -- src` is empty). A full implementation exists on local
branches of the main clone: carrier `11d5217036`
(scratch/v2fix/indexed-blockstats-fixture), also `08329bf486`; tests
`src/test/v2_coinbase_pipeline_tests.cpp` (449 lines, at `e553dde69f`) and
`src/test/v2_state_paths_tests.cpp` (`9d193c730d`).

- Each block state carried `pending_coinbase`: the block's own coinbase
  coins, which its child inserts. It was serialized with the state file.
- `V2CoinbasePendingCoins(coinbase, height, parent_mtp)` built them;
  `GetV2BlockPendingCoinbase(hash, out)` read them; the template base state
  had `parent_pending_coinbase`.
- Supply = tree total + pending.
- Fast-sync pivot activation required the pivot BLOCK ("Pivot block not
  available" otherwise): the header's TxRoot authenticates the coinbase
  ("Pivot block does not match its header's TxRoot"). The pending coins went
  into the coin view at the pivot height and into the imported state.
- Reverse peel: the coins of UTXO_h with coinbase set and creation height
  h-1 are block h-1's coinbase coins; they leave the tree going back to h-1
  and become its pending. Where block h-1 is stored they must equal its
  coinbase's coins ("UTXO_h coinbase coins of block h-1 do not match its
  coinbase"). None of block h's own coinbase coins may be in UTXO_h.
- assumeutxo load: coins of the coins DB with coinbase set and height ==
  base height are the base's pending, the rest are its tree.
- `e553dde69f` "never let the mempool overlay mark a valid block invalid":
  in ConnectBlock, a state root taken from the mempool overlay that
  disagrees with the block's is logged as a local fault and recomputed from
  the parent's state; only that result can make the block invalid. Test in
  `mempool_overlay_tests.cpp` (transaction in the pool under the wrong fee).
  Staging lacks this: `validation.cpp` ~7204 and ~7742-7763.

Difference from today: that code lived in a block model (`src/lotus_v2/
block.cpp`, `block_transition`, `disk_block` state files) that has been
deleted. Today there is one MDBX tree store holding the tree of one block
and small per-block records (`src/primitives/block_state_store.*`). So the
design and the tests are ported, not the code.

## Design

1. One rule, in `src/primitives/block.cpp`:
   - `V2PendingCoinbaseCoins(coinbase, height, parent_mtp, rent)`: empty at
     height 0; otherwise the coin records of the coinbase's spendable
     outputs (the same records as today: height h, coinbase = 1, terms from
     `CoinTermsOf` with zero fee).
   - `V2CoinIsPendingAt(coin, h)` = `coin.coinbase && coin.creation_height
     == h && h >= 1`, for paths that hold only a coin set (snapshot load,
     peel).
   - One child-base function: parent's tree + parent's pending. Every
     builder of a block's tree starts from it (exported as
     `GetV2ChildBaseState(parent, root_out, mon_out)`); the result is kept
     with the parent's state once computed.
2. Storage: `pending_coinbase` in `V2BlockStateSnapshot` and in
   `StoredBlockState`, encoded in the record (`u32 count`, then each coin
   length-prefixed, before the checksum). Written in the same MDBX
   transaction as the tree and the records. `SCHEMA_VERSION` 3 -> 4 in
   `src/lotus_v2/utxo_tree_store.cpp` (old stores refused; no migration).
   This covers restart, a stop between the coins write and the tree write,
   pruning, and snapshot or fast-sync bases, with no need for the parent
   block on disk.
3. `FinishV2BlockState` sets pending instead of inserting.
   `ComputeV2StateRootFromTemplate` loses its coinbase parameter.
4. Undo: `RecordParentBlockState` takes the parent's pending coins, removes
   them from the child's tree and keeps them as the parent's pending.
   `DeriveParentBlockState` reads them from the parent's record and no
   longer counts the child's coinbase outputs as created.
5. Supply (`circulating_supply`, used only for the avalanche quorum
   threshold, not consensus) = tree total + pending, so its value does not
   change.
6. The RPC snapshot's `tip_utxo_root` (gettxout fast path, mempool
   pre-admission) becomes the spendable tree (tip tree + pending) so the
   tip's coinbase output stays visible. Native PSBT stays on the committed
   tree (a tip coinbase is immature).
7. `getblockmonetarystate` gains `utxo_root` (from the block's record).
8. Overlay fault fix ported from `e553dde69f`.

## Every place that computes or checks a state root, or changes the tree

- `src/primitives/block.cpp`: `BuildV2TemplateBaseState`,
  `FinishV2BlockState`, `BuildNextV2BlockState` (and its candidate cache),
  `ComputeV2BlockStateRoot`, `RecordV2BlockState`, `PrepareV2BlockState`
  (two overloads) and `V2PreparedBlockState::Commit`,
  `ComputeV2StateRootFromTemplate`, `ComputeV2StateRootFromOverlay`,
  `V2TemplateBaseStateOfOverlay`, `RecordParentBlockState`,
  `ImportV2BlockStateCoinsAndMonetary`, `FlushBlockStates`,
  `StoreBlockStateRecords`, `SnapshotOfStoredState`,
  `GetV2BlockStateCoinsAndMonetary`.
- `src/primitives/block_state_store.cpp`: `EncodeState`, `DecodeState`,
  `Flush`.
- `src/validation.cpp`: `ConnectBlock` (genesis ~6718, overlay fast path
  ~7178-7215, check ~7742-7763, commit ~7771), `InitCoinsDB` (genesis),
  `NativeBlockStateMatchesHeader`, `DeriveBlockStateFromParent`,
  `DeriveParentBlockState` (counts coinbase outputs as created: must
  change), `EnsureBlockState`, `LoadNativeBlockStates`,
  `ActivateVerifiedFastSyncPivot` (~4931), `PeelFastSyncBlock` (~5046;
  treats the block's coinbase outputs as net outputs of its own tree: must
  change), `PopulateAndValidateSnapshot` (~13990, assumeutxo: builds the
  tree from every coin in the coins DB: must split).
- `src/txmempool.cpp`: `SyncMerklixOverlayToTip`, `ConnectBlockReset`
  (overlay base = tip tree; becomes tip tree + tip's pending).
- Mining: `src/node/miner.cpp` ~652; `src/node/snapshot.cpp` (template base
  ~840, `EnsureRoots` ~1005, `PublishChainTipSnapshot` ~1215);
  `src/node/mining_pool.cpp` ~688; `src/rpc/mining.cpp` 168, 590, 1597,
  1804, 2356; `src/test/util/mining.cpp` 75, 123.
- Net: `src/net/v2_protocol_handler.cpp` sealed-header reconstruction (478,
  537, 666), `HandleGetUtxoRoots` ~2238 and `HandleGetUtxoShard` ~2428
  (serve the tree), `HandleGetBlockUndo` ~2655 (counts coinbase outputs as
  created by their own block: must change); `src/lotus_v2/fast_sync.cpp`
  `VerifyUtxoRootsAgainstHeader`, `ExportUtxoRoots`.
- `src/kernel/chainparams.cpp` 105-107 (genesis root; empty tree).
- `src/avalanche/processor.cpp` ~1748: batch announcement `utxo_root` is the
  overlay's digest; with the new base it is the next block's UtxoRoot.
- `src/rpc/native_psbt.cpp` 296 and `src/rpc/blockchain.cpp` 1290/1304 read
  the tip tree.

## Readers that are unaffected (coin view or blocks/undo, not the tree)

Chronik, `gettxoutsetinfo`, coinstats index, `scantxoutset`, REST
`getutxos`, `gettxoutproof`, wallet `listunspent`, `dumptxoutset` (file
format and `hash_serialized` definition unchanged: the coins DB already
holds the base block's coinbase).

## Findings

- The monetary record is a function of the parent's record and nBits only
  (`AdvanceV2MonetaryStateForBlock`). Fees, block cost and the coinbase
  claim are checked against it (`CheckV2BlockIssuance`), not committed. So
  with the rule in place the state root does not depend on the coinbase at
  all; a miner may change its outputs, size and cost with the state root
  fixed (TxRoot and the header's size field change). To go in
  `doc/mining-pool.md` and `doc/mining/pow-descriptor.md`.
- Fast sync needs no wire change. Receiving is started only by hidden RPCs
  (`syncutxoshardswarm`, `setfastsyncpivot`, `peelfastsyncblock`); serving
  is on by default.
- assumeutxo pins exist on regtest only (heights 110 and 299); they change
  because every block hash from height 1 changes.
- Several checks use "base root != nullptr || height <= 1" for "a base is
  there". A block-1 coinbase with no spendable output makes block 2's base
  empty, so these need an explicit flag.
- Block state records carry no version byte; only the store has one.

## Implementation order

1. block.cpp / block.h / block_state_store: pending in the state, the rule
   functions, child base, undo, import; schema version. Unit tests of the
   rule function.
2. validation.cpp: overlay fault fix, DeriveParentBlockState, pivot
   activation, peel, assumeutxo load. txmempool.cpp overlay base.
3. Mining, node/snapshot.cpp, RPC (`utxo_root`), net handler
   (`HandleGetBlockUndo`), docs.
4. Port `v2_coinbase_pipeline_tests.cpp`; reorg, restart and snapshot
   functional tests; same-UtxoRoot test.
5. Regenerate pins (scripts in
   `/Users/shammah/lotus-backups/rename-script-20261212`: steps 05 and 08
   only, individually).
6. Gate: test_bitcoin, test-avalanche, test_chronik_native, default and
   extended functional lists, testnet boot (genesis must stay
   00000003bcd153666757a5cfe795200bf7655bc6a97a8b42c05a27855a554150).
7. Tell the coordinator so the reference comparison (B2) can run.

## Requirements added by the coordinator when it accepted the design

1. Point (a) is to be proved, not asserted: a unit test that builds two
   blocks on the same parent with the same ordinary transactions and
   coinbases of different outputs, size and cost, and checks that
   `state_root` and the reported `utxo_root` are equal. `doc/mining*` must
   say what else a miner recomputes when it changes the coinbase (tx_root,
   and the header: its size field and tx_root). If any committed value turns
   out to depend on fees or block cost after all: stop and tell the
   coordinator.
2. Store schema 4, no migration: the refusal message must tell the operator
   exactly what to do (restart with -reindex, or remove the data directory
   and synchronise again). EVERY EXISTING DATA DIRECTORY MUST BE REBUILT,
   including the public testnet peer's: every block from height 1 has a new
   state root and so a new hash, and the tree store format changed. This
   goes in the client change list.
3. Commit and push (`git push origin feat/coinbase-pipeline`, plain push of
   this branch only) after every step.

## The design message, as sent to the coordinator and accepted as written

Coinbase pipeline design (nothing implemented yet; I am proceeding on this unless you answer).

Worktree /Users/shammah/repos/lotusd-worktrees/coinbase-pipeline, branch feat/coinbase-pipeline at 3e223c2ccf; baseline build running in /Users/shammah/repos/lotusd-worktrees/coinbase-pipeline-build.

PRIOR WORK (November)
- A full pipeline implementation existed (carrier 11d5217036; tests in src/test/v2_coinbase_pipeline_tests.cpp, 449 lines). The staging line never had it: `git log 3e223c2ccf -S pending_coinbase` is empty.
- What it did: each block state carried `pending_coinbase` (the block's own coinbase coins, inserted by its child), serialized with the state file; `V2CoinbasePendingCoins()` built them; `GetV2BlockPendingCoinbase()` read them; supply = tree + pending; fast-sync pivot activation required the pivot BLOCK (its TxRoot authenticates the coinbase) and put the pending coins in the coin view; reverse peel took "coins of UTXO_h with coinbase set and creation height h-1" as the parent's pending and checked them against the stored parent block; assumeutxo load split the coins DB by the same predicate.
- Difference from today: it lived in a block model (src/lotus_v2/block.cpp, block_transition, disk_block state files) that has since been deleted. Today's model is the MDBX tree store with one flushed tree plus per-block records. So I port the design and the tests, not the code.

DESIGN
1. One rule, in src/primitives/block.cpp:
   - `V2PendingCoinbaseCoins(coinbase, height, parent_mtp, rent)`: empty at height 0, otherwise the coinbase's spendable outputs as coin records (height h, coinbase=1; same records as today, only the insertion block moves).
   - `V2CoinIsPendingAt(coin, h)` = coinbase && creation_height == h && h >= 1, for paths that only have a coin set (snapshot load, peel).
   - One child-base function: parent tree + parent's pending. Every builder of a block's tree starts from it.
2. Storage: `pending_coinbase` added to V2BlockStateSnapshot and to StoredBlockState (block_state_store), written in the same MDBX transaction as the tree and records. Store SCHEMA_VERSION 3 -> 4 (old stores refused, no migration). This covers restart, crash between coins and tree writes, pruning, snapshot and fast-sync bases, without needing the parent block on disk.
3. FinishV2BlockState no longer inserts the coinbase; it sets pending. `ComputeV2StateRootFromTemplate` loses its coinbase parameter.
4. Undo: RecordParentBlockState also removes the parent's pending coins from the child's tree and sets them as the parent's pending. DeriveParentBlockState takes them from the parent's record and no longer counts the child's coinbase as created.

EVERY PLACE THAT COMPUTES/CHECKS A STATE ROOT OR MUTATES THE TREE
- block.cpp: BuildV2TemplateBaseState, FinishV2BlockState, BuildNextV2BlockState (+ candidate cache), ComputeV2BlockStateRoot, RecordV2BlockState, PrepareV2BlockState x2 / Commit, ComputeV2StateRootFromTemplate/FromOverlay, V2TemplateBaseStateOfOverlay, RecordParentBlockState, ImportV2BlockStateCoinsAndMonetary, FlushBlockStates/StoreBlockStateRecords, SnapshotOfStoredState.
- validation.cpp: ConnectBlock (overlay fast path ~7178, check ~7742, genesis 6718), InitCoinsDB genesis, NativeBlockStateMatchesHeader, DeriveBlockStateFromParent, DeriveParentBlockState, EnsureBlockState, LoadNativeBlockStates, ActivateVerifiedFastSyncPivot, PeelFastSyncBlock, PopulateAndValidateSnapshot (assumeutxo).
- txmempool.cpp: SyncMerklixOverlayToTip, ConnectBlockReset (overlay base = tip tree today; becomes tip tree + tip's pending).
- Mining: node/miner.cpp:652, node/snapshot.cpp (template base, EnsureRoots, tip_utxo_root), node/mining_pool.cpp:688, rpc/mining.cpp:168/590/1597/1804/2356, test/util/mining.cpp.
- Net: v2_protocol_handler.cpp sealed-header reconstruction (478/537/666), HandleGetUtxoRoots/Shard (serve the tree), HandleGetBlockUndo (counts coinbase outputs as created by their own block: must change), lotus_v2/fast_sync.cpp verify/export.
- kernel/chainparams.cpp genesis root; avalanche/processor.cpp batch announcement utxo_root (overlay digest).

FOUND, NOT ANTICIPATED
a. The monetary record in the node is a function of the parent's record and nBits only (AdvanceV2MonetaryStateForBlock); fees, block cost and the coinbase claim are checked against it, not committed. So after this change state_root does not depend on the coinbase AT ALL: a miner may change outputs, size and cost of the coinbase with the state root fixed (tx_root and header size change). I will document that, and not introduce a cost dependency.
b. gettxout's fast path and mempool pre-admission read the tip's committed tree (snap->tip_utxo_root), not the coin view. Left alone, the tip's coinbase output would vanish from gettxout for one block. I will point that snapshot at the spendable tree (tip tree + pending). Native PSBT/wallet funding also reads the tip tree; a tip coinbase is immature, so it stays on the committed tree.
c. No RPC reports the coin root. I will add `utxo_root` to getblockmonetarystate (from the block's record), for the same-UtxoRoot test and the reference comparison.
d. Fast sync: no wire change. Pivot activation will require the pivot block, as in November; peel derives the parent's pending by the predicate. Receiving is started only by hidden RPCs; serving is on by default.
e. assumeutxo: file format and hash_serialized definition unchanged (the coins DB already holds the base block's coinbase); the loader splits by the predicate. Only regtest has pins (heights 110, 299); they change because every block hash from height 1 changes.
f. Supply (avalanche quorum only, not consensus) stays tree + pending, so its value is unchanged.
g. Chronik, coinstats, gettxoutsetinfo, scantxoutset, listunspent read the coin view or blocks/undo: unchanged.
h. Overlay fault: confirmed, ConnectBlock returns bad-blk-stateroot from an overlay-prepared root with no recompute. I will port the November fix (mismatch from the overlay = local fault, recompute from the parent, only that decides) with its test.
i. Several checks use "base root != nullptr || height <= 1" to mean "have a base"; a block-1 coinbase with no spendable output makes the block-2 base empty. I will make those explicit.

OPEN POINTS (my reading in each; none blocks)
- Coin record of a pipelined coin: height h-1, parent MTP and lifespan terms as computed at h-1. The spec says "height = h - 1, coinbase = 1"; lifespan counting from h-1 matches the November test. Not ambiguous to me.
- Testnet: genesis root is the empty tree and should not change; I will verify the hash before anything else.
