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

Last updated: 12 December, during the first (baseline) build of staging. Nothing
has been built or run on this branch yet.

| # | Item | State |
|---|------|-------|
| 1 | Chronik 64-bit file positions (`bbf0a51cc3`) | Done: not ported, staging already has it |
| 2 | Chronik `/raw-tx` of an unconfirmed version 7 transaction (`2b2d4f9acc`) | In progress: test written, not yet run |
| 3 | Seeder over WebSocket (`01ee783e80`) | Next: read, not started |
| 4 | Chronik avalanche finality (`d68540b90c`, `1bdabfebda`) | Not started |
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

## Item 2: in progress

Reading the code says staging has the bug, but this is not yet shown by a test.
`chronik/native/core/query/txs.cpp:70` serves a mempool transaction from `tx->raw`
and falls back to `SerializeLegacyTx` when `raw` is empty. `ConvertTx` in
`chronik/native/hosts/abc/abc_host.cpp` never sets `raw`; only `DecodeRawTx` does
(the path of Chronik's own broadcast). So a version 7 transaction that reaches the
mempool through the node (RPC or P2P) should come back in the wrong form.
`chronik_v2_bridge.py` does not catch it: it broadcasts through Chronik and checks
`/raw-tx` only after mining.

Test added to `test/functional/chronik_raw_tx.py` (committed here, NOT YET RUN):
sends a version 7 bridge spend with `sendrawtransaction`, checks `/raw-tx` equals
the wire bytes while unconfirmed and again after mining.

Next steps: run the test on unmodified staging; if it fails, apply the fix from
`2b2d4f9acc` (9 lines in `ConvertTx`: for `tx.nVersion == 7`, serialize the node's
transaction into `out.raw`), rebuild, rerun, commit with author date
`Mon Nov 16 07:02:10 2026 -0800`. If it passes, keep the test and say staging has
no bug.

## Item 3: findings so far

- Staging's `src/seeder` has no WebSocket code (`grep -i websocket src/seeder`
  is empty). `src/seeder/bitcoin.cpp` connects with `ConnectDirectly` /
  `ConnectThroughProxy`, plain TCP. The claim holds as far as read; not yet run
  against a node.
- How staging nodes find peers today: main and test networks clear both
  `vSeeds` and `vFixedSeeds` (`src/kernel/chainparams.cpp` about lines 280-292 and
  388-391). So only `-addnode`, `-seednode`, `-connect`, and addresses gossiped by
  peers already connected.
- `BUILD_SEEDER=OFF` appears in `contrib/teamcity/build-configurations.yml:545` and
  the Windows guix build (`contrib/guix/libexec/build.sh:293`). Whether any workflow
  under `.github` or any deployment builds the seeder is not yet checked.
- What the port needs is present on staging: `src/net_websocket_dialer.h`
  (`StartP2PWebSocketDialer`, `DEFAULT_P2P_WEBSOCKET_OFFER` = `"p2p-lotus"`),
  `CChainParams::V2ChainId()`.
- The lost commit renames the binary `bitcoin-seeder` to `lotus-seeder`, rewrites
  `src/seeder/bitcoin.cpp` (530 lines) and `test/p2p_messaging_tests.cpp`, adds
  `-seedpeer`, and adds `test/functional/p2p_v2_seeder.py`. Its README and message
  say "Lotus V2": reword when porting. Name the test like its neighbours.
- Staging changed `src/seeder` after the pin (`47371b567e` "net: message lengths are
  64-bit on every transport"), so expect conflicts.

## Item 4: findings so far

Staging sets finality "unknown" in
`chronik/native/ext/lotus_v2/http/explorer_routes.cpp` (lines 764 and 1463) and the
capability false (line 1786). `d68540b90c` touches 6 files including
`src/node/snapshot.{h,cpp}`; `1bdabfebda` touches `src/validation.cpp` and
`src/test/validation_block_tests.cpp`. Not yet tried.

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
