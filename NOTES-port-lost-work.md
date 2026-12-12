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

Last updated: 12 December, during item 4 (uncommitted work in the worktree, see item 4). The build folder holds a full build of
this branch.

| # | Item | State |
|---|------|-------|
| 1 | Chronik 64-bit file positions (`bbf0a51cc3`) | Done: not ported, staging already has it |
| 2 | Chronik `/raw-tx` of an unconfirmed version 7 transaction (`2b2d4f9acc`) | Done: staging had the bug; fix ported, test passes |
| 3 | Seeder over WebSocket (`01ee783e80`) | Done: ported (`da3aada309`), tests pass |
| 4 | Chronik avalanche finality (`d68540b90c`, `1bdabfebda`) | In progress |
| 5 | Chronik event queue metrics (`f46325183d`, `111c9bea0c`, `7813ac9124`) | Not started |
| 6 | `chronik_native.py` (`db07a01105`) | Not started |
| 7 | Relay backports (13 commits) | Not started; messages read (below) |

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

## Item 4: in progress, uncommitted in the worktree

Neither commit applies: staging rewrote the explorer routes from JSON to protobuf
(`lotus_index.proto`) and reworked finality (`f775933be7`, 11 December:
`SetAvalancheFinalizedBlock(pindex, announce)`). Both are re-implemented.

Part 1 (`d68540b90c`, author date `Thu Nov 19 13:17:42 2026 -0800`), files:
`chronik/native/ext/lotus_v2/http/{explorer_routes.cpp,v2_http.h,test/v2_explorer_http_tests.cpp}`,
`chronik/native/hosts/abc/abc_v2.cpp`, `src/node/snapshot.{h,cpp}`.
- `ChainAndMempoolSnapshot::avalanche_finalized_height` (applied as written).
- `NodeSources::chain_finality` (new member, set by the host only when the node runs
  Avalanche); `FinalizedHeight()` and `Context::Finality()` in the routes; block and
  transaction detail report "finalized" or "unknown"; the capability is true when
  the source exists; a boundary that moves during a request answers 503.
- The snapshot token is version 2 and carries the boundary (340 hex characters, was
  322), so a pinned token goes stale (409) when finality changes; a version 1 token
  answers 409, not 400.
- Not carried over: `is_final` on block and transaction summaries. The protobuf
  summaries have no such field and none was added.
- Three unit tests rewritten for protobuf. `test_chronik_native
  --run_test=lotus_v2_explorer_http_tests`: 16 cases pass.

Part 2 (`1bdabfebda`, author date `Thu Nov 19 13:36:43 2026 -0800`), files
`src/validation.cpp`, `src/test/validation_block_tests.cpp`.
- Staging's `InvalidChainFound` calls
  `SetAvalancheFinalizedBlock(pindexNew->pprev, /*announce=*/false)`. The port passes
  `this == &m_chainman.ActiveChainstate()` instead, so the snapshot is republished.
- Being checked now: that `validation_block_tests/avalanche_finalization_bad_state`
  (with the ported assertions) fails without the fix. For that run
  `src/validation.cpp` in the worktree is TEMPORARILY the staging version; the fixed
  file is saved as `port-lost-work-build/validation.cpp.item4`. Copy it back over
  `src/validation.cpp` before committing part 2.

Commit the two parts separately, by path. No functional test covers finality through
Chronik's explorer routes yet; consider adding an assertion to an avalanche Chronik
test if one fits.

## Item 7: what each commit is (from the commit messages; nothing applied yet)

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
