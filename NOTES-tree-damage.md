# Notes: node aborted on a damaged UTXO tree store

## Done

- Abort found and reproduced (macOS, this build): exit -6, stderr
  `libc++abi: terminating due to uncaught exception of type
  lotus::v2::UtxoTreeStoreError: utxo tree store is corrupt: node ... is named
  with an impossible depth or count` (or `... is missing`, or `... does not
  have the sums its parent recorded`).
- Site: `AddTransactionsToOverlayBatch` (src/primitives/block.cpp) priced 64
  or more mempool transactions on its own `std::thread`s. A spent coin is
  looked up in the tree (`SmtFind` -> `SmtLoadUnloaded`), the store's read
  failure is thrown inside a worker, nothing catches it there, and
  `std::terminate` ends the process. When the caller's own share threw, the
  still-joinable threads terminated it the same way. Caller in every crash
  report: msghand, `MatchCandidateOverlay` -> `GetMerklixOverlay` ->
  `FlushPendingOverlayAdds`, on a sealed header.
- Fix: the batch runs on `util::GetParallelRangeExecutor()`, which hands a
  worker's exception back to the caller. The error then takes the path every
  other store read failure on msghand takes: the `V2StateCacheError` catch in
  `ProcessMessages` -> `fatalError` -> clean stop naming the store.
- Test: `feature_utxo_tree_damage.py` first case flips the depth an interior
  node records for a coin's leaf (256 -> 511, the byte 32 after the coin's
  txid used as the leaf's key) and has the peer relay a transaction per
  spendable coin before mining. Fails 3/3 before the fix with exit -6,
  passes after. Unit test `missing_nodes_met_by_a_batch_of_the_mempool` in
  `src/test/utxo_tree_flush_tests.cpp`: SIGABRT before, passes after.

## Found, not fixed here (needs a decision)

- A damaged child summary can give a wrong tree with no error. The depth,
  key and sums an interior record keeps for a child are not covered by the
  parent's digest; they are checked only when the child is loaded
  (`SameSummary`). `SmtInsertInto` / `SmtEraseFrom` decide on an unloaded
  child's depth and key before loading it (`split < node->depth`,
  `FirstDifferentBit(...) < node->depth`). A depth flipped from d to 255-d
  makes block derivation split above the child, so the node computes another
  state root and marks the peer's block `bad-blk-stateroot`. Reproduced with
  the CI shift list (+32) and deterministically with the scratch "depth"
  damage; a replay from a kept datadir with `-loadblock` gives it every time.
- `wait_for_rpc_connection` can meet `getblockcount` failing with the store
  error (-1) while the node keeps running (`LoadOrInitChainSnapshot` reads
  the tree in the RPC thread); the test then fails without a verdict. Seen
  3 times in about 250 trials.
- Not reproduced but same shape: `AcceptToMemoryPoolStaged` on the txadmit
  thread rethrows `V2StateCacheError` after `fatalError`
  (validation.cpp, indexed fee); `ThreadTxAdmission` has no catch, so that
  would also end in `std::terminate`.

## Scratch

Scans and kept datadirs: wallet-native-default-build/scan (not committed).
