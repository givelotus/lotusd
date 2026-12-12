# Audit fixes — the two lost fixes the audit tests found

Branch `fix/audit-findings`, worktree `/Users/shammah/repos/lotusd-worktrees/audit-fixes`,
build `/Users/shammah/repos/lotusd-worktrees/audit-fixes-build` (section 9 configuration).
Based on `test/audit-reorg-and-checks`, rebased onto `staging/testnet-reset` at `d8b47589b7`.

## Done

1. **Every output amount, token amounts included, is at most MAX_MONEY** (C16a; lost fix `bfc08225ab`).
   - `CheckOutputAmount` in `src/consensus/tx_check.cpp` is the one decision on a single output's amount
     (`bad-txns-vout-negative`, `bad-txns-vout-toolarge`). Callers:
     - `CheckTransactionCommon` (same file), run by `CheckRegularTransaction` and `CheckCoinbase`. Those are
       called from mempool admission (`src/validation.cpp`: `MemPoolAccept::PreChecks`,
       `MemPoolAccept::PreChecksBatch`, `ComputeAdmissionChecks`, `PrecomputeSingleTxData`,
       `PrepareNativeCryptoFromSnapshot`) and from block validation (`CheckBlock`: `CheckCoinbase` for the
       coinbase, `CheckRegularTransaction` for every other transaction).
     - `Consensus::CheckTxInputs` and `Consensus::CheckTxInputsFromSpentCoins` (`src/consensus/tx_verify.cpp`),
       for each token output before it is added to the token's total.
       These run in mempool admission (`PreChecks`, `PreChecksBatch`), in `Chainstate::ConnectBlock`,
       `PeelFastSyncBlock` and `RollforwardBlock`, in `PrepareNativeCryptoFromSnapshot`, in the mempool's
       self-check (`src/txmempool.cpp`) and in the coin statistics index.
   - The template builder (`src/node/miner.cpp`) has no amount check of its own: it takes transactions the
     mempool admitted and the finished template goes through `TestBlockValidity`, which runs `CheckBlock`.
   - `src/lotus_v2` holds no second per-output decision. `MAX_MONEY_ATOMS` (`output.h`) is the constant;
     `MAX_ASSET_TOTAL_ATOMS` and `CheckedAdd` (`deferred_checks.{h,cpp}`) are the per-asset totals of C14;
     `tx_verify.cpp` has a `static_assert` that the two limits are the same number. `output.cpp` checks the
     value of a stored legacy coin when it is decoded, which is not a transaction output.
   - Tests: `src/test/money_range_tests.cpp` (was `audit_token_money_range_tests.cpp`), and
     `feature_v2_reject_reasons.py` `test_amount_range`.
2. **An output amount from 2^63 is reported as out of range** (lost fix `fb596a8cb2`; it was not in staging).
   `sendrawtransaction` and `testmempoolaccept` answer `bad-txns-vout-toolarge` (-26), not "TX decode failed".
3. **The RPCs show a version 7 coinbase's data** (lost fix `f91b65283f`). Test
   `test/functional/rpc_coinbase_data_version7.py` (was `audit_rpc_coinbase_data.py`), in the default list.

## Surprising

- Fix 1 changes no transaction's or block's validity. Staging already totals each token's outputs per
  transaction with a limit of MAX_MONEY (C14, `TokenConservation::AddOutput`), so a token output above
  MAX_MONEY was already refused at mempool admission and when a block is connected, as
  `bad-txns-txouttotal-toolarge`. What was missing is the refusal in the context-free check, which runs
  first; the reason for such an output is now `bad-txns-vout-toolarge` everywhere.
- The mint-amount half of the lost fix (`bad-txns-mint-toolarge`) is not ported, because it cannot happen
  on staging: a mint is the excess of a token's outputs over its inputs, and the outputs already total at
  most MAX_MONEY. A mint above MAX_MONEY is refused as `bad-txns-txouttotal-toolarge` (tested).
- The lost fix allowed a transfer whose token totals pass MAX_MONEY (checked in 128 bits). C14 in the
  spec now refuses it, and so does staging; the tests follow the spec.
- `generateblock` with a transaction whose output is above MAX_MONEY fails with RPC error -1 before
  `TestBlockValidity` is reached (the state root computation throws). The block test is therefore a unit
  test of `CheckBlock`.
- `test/functional/chronik_native.py` arrived on staging while this lane ran. Its `check_coinbase` now
  asserts again that Chronik's coinbase input data equals the node's `coinbase` field, and is not empty.
- The reference model already refuses these: `asset_total` in
  `tools/lotus-v2-reference/lotus_v2_reference/monetary.py` ("amount above MAX_MONEY",
  "transaction total above MAX_MONEY").

## Not verified

- No functional test submits a real block holding an out-of-range amount over the network or `submitblock`.
