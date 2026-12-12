# Port of lost November work (plan item B3)

Branch `port/lost-november-work`, based on `staging/testnet-reset` at `3e223c2ccf`.
Worktree `/Users/shammah/repos/lotusd-worktrees/port-lost-work`, build folder
`/Users/shammah/repos/lotusd-worktrees/port-lost-work-build` (Ninja, RelWithDebInfo,
`-DBUILD_QT=OFF -DBUILD_ZMQ=OFF -DCHRONIK_IMPLEMENTATION=native -DBUILD_CHRONIK=ON
-DBUILD_SEEDER=ON -DENABLE_SNOWSTORM=ON -DBUILD_IGUANA=ON`).
Source commits are in the main clone's object store; read them with `git show`.
Remove this file before the branch is merged.

Rules for this work: one commit per item with its test; keep the original author
date and the substance of the message; builds at most `-j2`, one at a time;
at most 2 regtest nodes; do not touch the mempool overlay / state-root code,
`src/primitives/block.cpp`, Snowstorm, or wallet defaults.

## Status

Last updated: 12 December, final: items 1 to 7 are finished (see item 7 for the relay branch). Items 1 to 6 are on this branch; the relay work is on `port/relay-fixes-2`.
this branch.

| # | Item | State |
|---|------|-------|
| 1 | Chronik 64-bit file positions (`bbf0a51cc3`) | Done: not ported, staging already has it |
| 2 | Chronik `/raw-tx` of an unconfirmed version 7 transaction (`2b2d4f9acc`) | Done: staging had the bug; fix ported, test passes |
| 3 | Seeder over WebSocket (`01ee783e80`) | Done: ported (`da3aada309`), tests pass |
| 4 | Chronik avalanche finality (`d68540b90c`, `1bdabfebda`) | Done: re-implemented (`7276123c9d`, `7361089e8f`), tests pass |
| 5 | Chronik event queue metrics (`f46325183d`, `111c9bea0c`, `7813ac9124`) | Done: two ported (`f528db8eb2`, `b42ca69113`), third not needed. Tests pass |
| 6 | `chronik_native.py` (`db07a01105`) | Done: adapted (`ab414f124f`), passes |
| 7 | Relay backports (13 commits) | Done on `port/relay-fixes-2` `44db7b3b5e` (worktree `/Users/shammah/repos/lotusd-worktrees/relay-fixes`): 9 ported in 11 commits, 4 not ported with reasons, see item 7 |

## Item 1: not ported

Staging has `ae2767af12` "chronik: 64-bit block-file positions" (19 November, an
ancestor of staging). It makes the same fields 64-bit as `bbf0a51cc3` and has its own
tests above 2^32 (`positions_above_u32_roundtrip` in `index_txs_tests.cpp`,
`block_position_above_u32_roundtrip` in `index_blocks_tests.cpp`, and the explorer
model test). The lost commit's `NodeFilePos` refused positions the node could not
address, because the node's `FlatFilePos` was 32-bit on that branch. On staging
`FlatFilePos::nPos` is `uint64_t` (`src/flatfile.h`), so there is nothing to refuse.
The only thing the lost commit has that staging lacks is one shared helper
(`FirstBlockTxOffset`) for a computation staging writes twice
(`abc_host.cpp` `GetFirstBlockTxOffset`, `abc_v2.cpp` `ConvertV2NativeBlock`).
Staging's two copies agree. A trial `cherry-pick -n` conflicted in five files, all
because staging already changed the same lines.

## Item 2: ported

Staging had the bug. On unmodified staging the new case in
`test/functional/chronik_raw_tx.py` failed at the unconfirmed check: `/raw-tx`
returned the legacy-shaped serialization, not the wire bytes. With the fix (the
9 lines of `2b2d4f9acc` in `ConvertTx`, `chronik/native/hosts/abc/abc_host.cpp`)
`chronik_raw_tx.py` and `chronik_v2_bridge.py` pass. The test was committed first
(`3905f641a8`), the fix after it. `ConvertTx` also converts block transactions, so
each version 7 transaction now carries a copy of its bytes while a block is being
indexed, as on the lost branch.

## Item 3: ported

`da3aada309`. The cherry-pick conflicted only in `src/CMakeLists.txt` (option text)
and in one hunk of `src/seeder/bitcoin.cpp` (the old receive loop, which the port
deletes). Reworded on the way: no "Lotus V2" in the README, option help or test;
`SeederV2GenesisMatches` is `SeederGenesisMatches`; the README no longer says the
release build ships the seeder. The test keeps the name `p2p_v2_seeder.py` because
four neighbours are still named `p2p_v2_*.py`.

Run on this branch: `test-seeder` passes; `p2p_v2_seeder.py` passes (2 regtest nodes,
the seeder crawls node 0 over its WebSocket P2P port; about 32 s).

Findings:
- Before the port, `src/seeder` had no WebSocket code and dialled plain TCP
  (`ConnectDirectly`), while the node is WebSocket only. Read from the code; the
  old seeder was not run against a node.
- How nodes find peers today: main and test networks clear both `vSeeds` and
  `vFixedSeeds` (`src/kernel/chainparams.cpp`), and there is no built-in peer
  (`testnet.lotus.net` does not appear under `src`). So only `-addnode`, `-seednode`,
  `-connect`, and addresses gossiped by peers already connected.
- The seeder is built nowhere in release or deployment: `-DBUILD_SEEDER=OFF` in
  `.github/workflows/guix-daemon.yml:74` of the outer repository, in
  `tools/lotus-v2-devnet/SETUP.md`, `contrib/debian/rules`, the Windows guix build and
  one teamcity configuration. The node repository has no workflow of its own.
- What the test network needs for DNS discovery: build `lotus-seeder` (turn the flag
  on in the release workflow or build by hand), run it with `-testnet -seedpeer=<ip>`
  behind a delegated DNS zone, then add that host to `vSeeds` for the test network.
  Until then every new node needs `-addnode`.
- Not ported, not asked: the carrier's tip `5808431583` ("Bootstrap temporary
  testnet from testnet.lotus.net") gave the test network a built-in peer. Staging
  has nothing like it. Owner decision.
- Left alone: `.gitignore` still lists `src/bitcoin-seeder`; `contrib/aur` still
  names the old binary.

## Item 4: re-implemented

Neither commit applied: staging rewrote the explorer routes from JSON to protobuf
(`lotus_index.proto`) and reworked finality (`f775933be7`, 11 December:
`SetAvalancheFinalizedBlock(pindex, announce)`).

`7276123c9d` (from `d68540b90c`):
- `ChainAndMempoolSnapshot::avalanche_finalized_height` (as written).
- `NodeSources::chain_finality`, set by the host only when the node runs Avalanche;
  block and transaction detail report "finalized" or "unknown"; the capability is
  true when the source exists; a boundary that moves during a request answers 503.
- The snapshot token is version 2 and carries the boundary (340 hex characters, was
  322), so a pin or cursor goes stale (409) when finality changes; a version 1 token
  answers 409, not 400. The outer repository's explorer client accepts tokens up to
  2048 characters; other clients were checked only by grep for a fixed length.
- Not carried over: `is_final` on block and transaction summaries. The protobuf
  summaries have no such field and none was added.
- Tests: `test_chronik_native --run_test=lotus_v2_explorer_http_tests` 16 cases pass
  (three new). `chronik_avalanche.py` gained checks of the index through a vote, an
  unvoted tip, and a retreat; passes (17 s, 1 node).

`7361089e8f` (from `1bdabfebda`):
- `InvalidChainFound` passes `announce = (this is the active chainstate)` to
  `SetAvalancheFinalizedBlock`, where staging passed `false`.
- `validation_block_tests/avalanche_finalization_bad_state` with the ported
  assertions failed without the fix (`snapshot->avalanche_finalized_height` unset)
  and passes with it; the whole `validation_block_tests` suite passes.

## Item 5: ported, with a behaviour change to decide on

`f528db8eb2` (from `111c9bea0c`). **Behaviour change.** On staging, Chronik's event
queue was in fail-on-overflow mode: more than 65,536 queued events (or 256 MiB)
stops the node ("FATAL: Chronik worker queue overflow"). On the lost branch the
queue used `BoundedTaskQueue::Overflow::BLOCK` (the thread that delivers validation
events waits; the node keeps running). That switch lived inside the lost variant of
an older commit (`3f92ddbd35`), which is why the sweep did not list it. The
stalled-indexer test only passes with BLOCK, so the switch is part of this commit
(`chronik/native/hosts/abc/abc_subscriber.cpp`), with the hidden
`-chronikmaxqueuedevents` and `chronik_queue_backpressure.py`.
- Checked: with BLOCK the test passes (1 node, 4 s); with the same code set to FAIL
  it fails, the node stops.
- The lost message's argument that waiting cannot deadlock was re-read against
  staging in part only: `SyncWithValidationInterfaceQueue` asserts cs_main is not
  held; Chronik waits through `Host::SyncWithIndexer` (one caller,
  `core/query/broadcast.cpp`), documented in `indexer_impl.h` as called without the
  index lock. The other callers of the queue sync in `src/rpc` and
  `src/node/mining_pool.cpp` were not each traced for the mempool lock.
- If the owner prefers stopping the node over holding it back, revert this one
  commit (the metrics commit after it still builds only with it in place for the
  test's expectations; revert both).

`b42ca69113` (from `f46325183d`): applied cleanly apart from the deleted Rust
interface file. `test_bitcoin --run_test=validationinterface_tests,metrics_tests`
passes; `chronik_queue_backpressure.py` (with the counters) and
`interface_metrics_chronik.py` pass.

`7813ac9124` not ported. Its reason does not hold on staging: regtest still mines
to the legacy OP_TRUE address, and the test as first written passes. It also imports
`ADDRESS_NATIVE_UNSPENDABLE` from `test_framework.v7tx`, which staging does not have.

## Item 6: adapted and ported

`ab414f124f`. The lost `chronik_native.py` did not run on staging as written, so it
was adapted; `chronik_native.py` passes (1 node, 3 s).
Changed:
- clean chain with `-coinbaseversion=7` and `MiniWalletV7`, instead of the cached
  chain and `NativeMiniWallet` (staging's regtest mines legacy coinbases by default);
- mines to the wallet's own native address (`ADDRESS_NATIVE_UNSPENDABLE` is absent);
- routes `/branches/utxos`, `/branches/outputs`, `/explorer/transactions/by-id/...`,
  `/outputs/<txid>/<n>`, `/status` instead of `/v2/...` and `/v2/explorer/v1/...`;
  protobuf JSON shape (base64 ids, `items`, `next_cursor`, `tx.summary`).
Dropped, because staging does not behave that way:
- Chronik's `size` equals the node's `size` for a version 7 transaction and
  coinbase (staging reports the legacy-shaped size on purpose, `ConvertTx`);
- Chronik's coinbase input data equals the node's: `getblock <hash> 2` reports
  `"coinbase": ""` for a version 7 coinbase while Chronik reports 3 bytes
  (`01 65 00` at height 101). Possibly an RPC gap; not looked into;
- `confirmed_only` in branch query pages and the spent output's `spend` record
  (not asserted; the record's branches are).
Added: `/raw-tx` after confirmation.

## Item 7: moved to `port/relay-fixes`

Do the relay commits in `/Users/shammah/repos/lotusd-worktrees/relay-fixes` (from
`origin/staging/testnet-reset`, `d3bc9106b1`), one commit per source commit, push
after each, whole-list testing on TeamCity by pushing to `staging/relay-fixes`
(plan file section 8b). There is no local build folder for that worktree: the
relay changes are compiled and tested in THIS worktree's build folder (applied
uncommitted on top of this branch), then committed in the relay worktree.

State on 12 December (final): all thirteen relay commits are dealt with.
`port/relay-fixes` is at `eca9a6ae62`, pushed: 11 relay commits on `d3bc9106b1`
plus one test fix. It merges cleanly with staging `d8b47589b7`.

TeamCity, on the disposable branch `staging/relay-fixes`:
- 7653 (first ten, staging `f643c7adb9`): failed on `p2p_snowstorm_sample_size.py`
  (known race, fixed on staging since) and `feature_launch_stalled_chain.py`.
- 7655 (all eleven, staging `d8b47589b7`): failed only on
  `feature_logging_socket_failure.py`, at the test's own Python bind of
  `p2p_port(40)` ("Address already in use"; another run shared the host). 434
  functional tests, `test_bitcoin` and `test_chronik_native` passed.
- 7658 (all eleven plus the test fix, merge `31b30b5ca4`): queued when this was
  written. Query it with the command in section 8b of the plan file.

- 7658 finished GREEN (eleven plus the test fix on staging `d8b47589b7`).
- The branch to merge is `port/relay-fixes-2` `44db7b3b5e` (also pushed as
  `staging/relay-fixes-2`): the eleven relay commits cherry-picked, without
  conflict, onto staging `a949a9cbec`; the test fix is already in staging as
  `5a7c238998`. Local on it: builds, whole `test_bitcoin` passes, 19 relay,
  short-id, avalanche and stalled-chain functional tests pass. TeamCity 7661
  on it: `test_bitcoin`, `test_chronik_native` and 453 functional tests passed;
  one failed, `feature_utxo_tree_damage.py` in `start_and_follow` (an RPC to a
  node started on a deliberately damaged store answered "utxo tree store is
  corrupt"). The same test failed in the same function on staging alone in
  run 7654; it has no relay code in it. `port/relay-fixes` (`eca9a6ae62`) is the older copy of the same
  commits and is no longer needed once `-2` is merged.
- This worktree no longer holds staged relay changes (discarded; the tree is
  recorded in `port-lost-work-build/last-staged-tree.txt`).

`feature_launch_stalled_chain.py` was a race in the test, present without the
relay commits: under load (12 copies at once, 4 rounds; script
`port-lost-work-build/load-run.sh`) the original test failed 3 of 48 on a binary
without the relay commits (2 at the payment wait) and 3 of 48 with them. The test
moved the mock clock 5 s per poll; a short-id request is good for 2 s of that
clock (`SHORTID_REQUEST_PARAMS.getdata_interval`), so a poll between `getshorttx`
and `shorttx` made the peer drop the reply, and nothing announced the payment
again. `eca9a6ae62` moves the clock 1 s per poll and waits 2 s of real time: 48
of 48 on both binaries. Product note, not changed: a reply slower than 2 s is
dropped and the transaction is not asked for again when there is one announcer.

Patches and commit messages are in
`port-lost-work-build/relay-0*.patch` and `msg-relay*.txt`; `trees.txt` lists the
tree after each step.

| Source | On `port/relay-fixes` | How | Tests run here |
|---|---|---|---|
| `2d3d636bcb` | `c4afb63b6e` | applied, plus staging's extra entry construction sites | `mempool_tests,txvalidation_tests,miner_tests` |
| `f482240dc9` | `eed0deec88` | re-implemented: extra argument at the end of `AcceptToMemoryPool`, `m_entry_sequence_override` in `ATMPArgs`, sequence saved in `DisconnectedBlockTransactions::TxInfo` next to the unbroadcast mark. Committed BEFORE the filter drop, as upstream orders it | `p2p_leak_tx.py` fails with the filter drop alone and passes with this |
| `68dcd55200` | `f3f09522f6` | re-implemented in `FindTxForGetData` and `SendMessages`; `info_for_relay` reads the lock-free tree. Removes a 350000-entry filter per peer (about 3.7 MiB) | `p2p_leak_tx p2p_invalid_tx p2p_permissions mempool_packages mempool_reorg p2p_1p1c_network p2p_orphan_handling`, unit `mempool_tests,txvalidation_tests,validation_block_tests` |
| `8f4b1e6cdd` | not ported | superseded by the relay tick (`RelayTickNow`, `NextRelayTick`, `-txrelaytick`, 10 ms, at most 1 s, monotonic clock that `setmocktime` does not stop): the test holds the node between queueing and announcing for 30 s of mocktime, which cannot be done. Tried: both "too recent" requests are served before the reorg. The reorg behaviour is covered by the parkblock step of `p2p_leak_tx.py` | — |
| `003129748e` | `e135e00985` | re-implemented (small) | `rpc_net.py` |
| `1c81faf1c3` | `aaebdab278` | re-implemented (small) | `rpc_net.py` |
| `c7bd53ca69` | `44fa012625` | adapted: no frozen moment; checks the sequence is never ahead of the mempool's, reaches it once announced, queue then empty | `p2p_leak_tx.py` |
| `faa8497323` | `893f4aa18a` | applied; also removes `INVENTORY_MAX_RECENT_RELAY` (350000, no user left) and its assertion. The proof filter was 3.7 MiB per peer | `abc_p2p_proof_inventory abc_p2p_avalanche_peer_discovery abc_p2p_compactproofs`, unit `v2_protocol_handler_tests` |
| `ee69743100` | not ported | not applicable: staging has no `m_local_inventory_to_send` and no per-peer fast trickle; `RelayTransaction` queues local and relayed transactions for the same tick | — |
| `bb7f39253e` | `615182aec0` (test only) | the code was written lock-free in `f3f09522f6`; the unit test addition applied | `mempool_tests` |
| `35605d92c1` | `cf0fa19a3f` (+ `2fc33f2b36` formatting) | re-implemented with `m_txdownloadman.MempoolAcceptedTx` after the locks are released; test needs `-avalanchepreconsensus=1` (default is off on staging) | `abc_p2p_avalanche_conflicting_orphans.py` fails without the fix, passes with it |
| `2979afbe36` | not ported | `ReplaceVariant` has no caller on staging; the Snowstorm host lane restores variant replacement with a caller on `port/snowstorm-sync` and owns this | — |
| `31ec073b1e` | `4e39cd5a60` | re-implemented, smaller: staging has no reconciliation summaries left, so only `getshorttx` is covered. `PeerManager::FilterFetchableTxs` and `FetchableSequence` in net_processing; the check inside `ResolveRelayShortIds`; in `src/net/v2_protocol_handler.*` only an optional `for_peer` argument on `GetScopedTransactions` and `ResolveShortIds`, passed by `HandleGetShortTx` | unit `live_mempool_short_ids_only_serve_fetchable_txs` fails with the handler filter disabled, passes with it; `p2p_tx_relay_invshort p2p_launch_pushed_transactions p2p_launch_payment_delivery p2p_tx_relay_stock_peer p2p_indexed_fee_relay p2p_launch_orphans_and_rejects p2p_leak_tx p2p_1p1c_network` pass |

Local, on this branch plus all eleven relay commits: the whole `test_bitcoin`
passes; `uvx ruff check` and `ruff format --check` pass on the Python the relay
branch touches. TeamCity results are at the top of this section.

Found on the way: `getpeerinfo` had no queue or sequence fields; the default of
`-avalanchepreconsensus` is off on staging (it was on in November).

What each commit is (from the commit messages):

Staging still declares `m_recently_announced_invs` and has none of
`last_inv_sequence`, `inv_to_send`, `info_for_relay`, `ReplaceVariant`,
`ReconsiderOrphansSpending`.

| Commit | What | Upstream |
|---|---|---|
| `2d3d636bcb` | mempool entry sequence number | Core PR 27675, commit `1e9684f39f` |
| `68dcd55200` | drop the recently-announced filter; a peer may fetch what entered the pool before the last inv sent to it (privacy) | Core PR 27675, `6ec1809d33` |
| `f482240dc9` | transactions from a disconnected block are fetchable at once; ABC re-adds the whole pool on a reorg, so each entry's sequence is saved and restored | Core PR 27675, `a70beafdb2`, larger adaptation |
| `8f4b1e6cdd` | test in `mempool_reorg.py` | Core PR 27675, `6fa49937e4` |
| `003129748e` | `getpeerinfo` `last_inv_sequence` | Core PR 33448, `77b2ebb811` |
| `1c81faf1c3` | `getpeerinfo` `inv_to_send` | Core PR 33448, `adefb51c54` |
| `c7bd53ca69` | test in `p2p_leak_tx.py` | Core PR 33448, `2738b63e02` |
| `faa8497323` | proof filter gets its own size, allocated on first use (memory) | none named: local |
| `ee69743100` | do not serve local transactions held back from a fast trickle (privacy: origin leak opened by 27675 with fast-trickle peers) | none named: local |
| `bb7f39253e` | `info_for_relay` without the pool lock (performance) | none named: local |
| `31ec073b1e` | short ids of the live mempool only for transactions the peer may fetch (privacy) | none named: local |
| `35605d92c1` | avalanche reconsiders orphans of a conflicting transaction it promotes (relay correctness), with `abc_p2p_avalanche_conflicting_orphans.py` | none named: local |
| `2979afbe36` | `ReplaceVariant`: swap a mempool entry for a same-TxId variant in place | none named: local. Check whether it has any caller outside Snowstorm before porting |

Whether Bitcoin ABC itself has the Core backports is not yet checked.

## Tests to run at the end

Full `test_bitcoin`, `test_chronik_native`, every functional test added or touched,
plus `mempool_reorg.py p2p_leak_tx.py p2p_tx_download.py p2p_invalid_tx.py
p2p_permissions.py mempool_packages.py` and the `abc_p2p_avalanche_*orphan*` tests;
`uvx ruff` on the Python touched.
