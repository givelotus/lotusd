# Built-in mining pool

The pool is compiled into the daemon and starts during node initialization when
RPC service is enabled (`-server=1`). It is enabled by default in that mode;
`miningpool=0` in the configuration file or `-miningpool=0` disables it. A
P2P-only node does not create a pool. The existing RPC listener access controls
and public-listener route restrictions also apply to the pool HTTP routes;
this change does not add public access or additional authentication.

Each node owns a separate pool manager. RPC and HTTP handlers retain that node's
manager throughout each request, including long polling. Shutdown rejects new
job/share work, cancels RPC waits, drains handlers and active pool operations,
then releases chainstate. A manager cannot be restarted after interruption;
node startup creates a new one.

The default PPLNS window is **1000 shares**, configurable with
`-poolpplnswindow`. Pool jobs, workers, accepted-share history, and counters are
in memory and reset on restart. The ledger of carried balances (below) is kept
on disk.

Pool state and configuration are protected by the manager mutex. Share nonce
deduplication, PPLNS accounting and the block-submission claim happen under that
mutex. Block validation runs after releasing it; shutdown waits for validation
to finish before releasing node dependencies. Statistics return copies rather
than references to mutable worker/job state. Startup and final shutdown are
serialized by the node lifecycle; concurrently invoking startup twice is not a
supported API. Test-only Reset requires no active job/share operation.

Jobs require an explicit native address for this network in `pooladdress`.
Both native address types use their canonical branch root; legacy addresses,
raw script hex, and invented hash-of-label keys are not payout destinations.
Native-address workers (optionally followed by `.worker`) pay that address.
Short symbolic worker labels and `sub:` newsletter workers explicitly pay the
configured pool address. The operator must control that recipient's native
spending policy; type0 addresses do not prove knowledge of its witness.
Missing or invalid configuration leaves statistics available with
`payout_ready=false` and a diagnostic, but job creation fails before caching a
job. Unknown native policies for required legacy miner-fund/staking payees fail
closed. Configuration becomes immutable on first worker/job use. The pool does
not add a legacy signing bridge or change consensus reward policy.

## Fee

`poolfeepercent=1.25` (or `-poolfeepercent=1.25`) takes 1.25% of the miner's
part of each coinbase as the pool's fee; the default is 5. The fee is paid to
`-poolfeeaddress`, or without one to the network's fund address. The input is
an exact decimal percentage from 0 through 100 with at most two decimal places.
In integer atoms the fee is `floor(minerSlice * basisPoints / 10000)`; a fee
below the dust limit is not taken. The rest of the miner's part is the worker
reward. Operators should publish these terms; workers can read the basis points
and the fee address in pool stats and in each job before hashing it.
Configuration freezes on first use; changing it requires restarting the node,
and jobs already issued keep their outputs and fee terms.

## Who is paid, and when

The pool pays workers directly in the coinbase of each block it finds. It
never holds funds: every block pays its whole worker reward to workers, and no
output of a pool block belongs to the pool beyond its fee.

A coinbase is limited to 10,000 bytes and 256 outputs, which leaves room for
about 217 worker outputs beside the fee, the staking reward and the treasury.
A pool can have more payees than that in its window, and a payee's share of one
block can be below the dust limit, which no output may carry. So a block
cannot always pay everyone it credits. The pool keeps a ledger of the
difference: one balance in atoms for each payee (a payout address; all workers
of one address share it).

For each block the pool finds, with worker reward `R`:

1. **Credit.** Each payee in the PPLNS window is credited
   `floor(R * weight / total weight)`, where a share's weight is its
   difficulty. The few atoms left over go to the payee with the greatest
   weight. The credits sum to exactly `R`. Before the first share the window is
   the worker asking for the job.
2. **Candidates.** A payee whose balance, with this credit, is at least the
   dust limit can be paid. One below it is not: its balance stays owed and it
   keeps its place in the order.
3. **Order.** Candidates are paid in the order they have waited: the one
   whose balance was opened or last paid the longest ago comes first. The
   coinbase takes the first as many as it has room for. If those are owed
   less than `R` between them and there are more candidates, the last of them
   give way, one at a time, to the candidates owed the most, until the chosen
   payees are owed `R`. The longest-waiting candidate never gives way.
4. **Payment.** In that order each chosen payee is paid its whole balance
   while `R` lasts. The payee `R` runs out on is paid what is left of it and
   stays owed the rest. Every payee paid anything goes to the back of the
   order.
5. **Paid ahead.** If the chosen payees are owed less than `R` in all, or
   what is left of `R` is below the dust limit, the remainder is still paid to
   workers: it is added to the outputs of the payees this block credits, in
   proportion to their credits. Their balances go negative by that amount, and
   their later credits work it off before they are owed anything again. (When
   no chosen payee is credited by the block, the payee with the greatest credit
   takes the remainder in an output of its own; the last chosen payee is paid
   less, or not in this block, if that is what it takes to make that output.)

The worker outputs of a pool block therefore sum to exactly `R`, each is at
least the dust limit, and the coinbase is never over its size or output limit.
A job is always created, however many payees there are. When `R` itself is
below the dust limit nothing is credited or paid and the coinbase does not
claim it.

Because every block credits `R` and pays `R`, the balances always sum to zero:
what the pool owes some payees is exactly what it has paid others ahead of
their credits. Nothing is held anywhere.

### What an owed balance is

An owed balance is an accounting promise. It is paid out of blocks the pool
finds later, and from nothing else: there is no fund behind it, and the
operator does not hold it.

- A payee owed at least the dust limit is paid even if it has stopped mining.
  Each pool block pays whoever has waited longest, and no payee can join the
  order ahead of one already in it once one more pool block has passed, so a
  payee waits at most one pool block for each ledger entry ahead of it. With
  1000 payees of equal weight and 217 outputs each is paid within five pool
  blocks.
- A payee owed less than the dust limit is paid when its balance reaches the
  limit. If it stops mining first, it stays owed that amount.
- If the pool stops finding blocks, owed balances are not paid. The ledger
  stays on disk and payment resumes with the pool's next block.
- A payee paid ahead that stops mining keeps what it was paid. The same
  amount then stays owed to other payees until the pool's last block, and is
  not paid after it.

`getpoolworker` (and `/pool/stats?worker=`) shows a worker's `owed_sats`,
`paid_ahead_sats` and `waiting_since_height`. `getpoolinfo` (and `/pool/stats`)
shows `ledger_owed_sats`, the total owed; `ledger_creditors`, how many payees
are owed; and `ledger_paid_ahead`, how many were paid ahead.

### The ledger follows the chain

A job records what its block would credit and pay; a job that never becomes a
block changes nothing. The ledger changes only for a block the pool found that
is on the active chain. If such a block is reorganised out, its credits and
payments are taken back, and entered again if the chain returns to it. Blocks
found by others never change it. Several jobs outstanding on one parent are
worked out from the same ledger, and at most one of them can be on the chain.
A pool block 100 blocks below the tip is final for the ledger.

The ledger is the file `pool_ledger.dat` in the network's data directory. It is
replaced as a whole (written to a temporary file, flushed, renamed) each time
it changes, and a block the pool finds is recorded in it before the block is
submitted. The file carries the network's magic bytes, a format version and a
checksum. A node whose pool is enabled does not start if the file is for
another network, of another version, cut short or damaged: it says so and
stops, rather than start owing nothing. Restore the file from a backup, or move
it away to accept an empty ledger. Back the file up: it is the only record of
what the pool owes.
