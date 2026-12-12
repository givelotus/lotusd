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
in memory and reset on restart. The pool keeps nothing on disk.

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

## Who is paid

The pool pays workers directly in the coinbase of each block it finds, and
that is all it does with money. Nothing is owed and nothing is held: the pool
keeps no balances, and a block's whole worker reward goes to workers in that
block.

A coinbase is limited to 10,000 bytes and 256 outputs, which leaves room for
about 217 worker outputs beside the fee, the staking reward and the treasury.
The pool therefore pays the most recent shares, as many recipients as fit. A
recipient is a payout address; all workers of one address are one recipient.

For a job with worker reward `R` and room for `N` worker outputs:

1. **Recipients.** The window is walked from its newest share backwards, and
   the walk stops before the share that would add recipient `N + 1`. The
   shares walked are the payout window. When the whole window has no more than
   `N` recipients, it is the whole window. Before the first share the window
   is the worker asking for the job.
2. **Credit.** Each recipient gets `floor(R * weight / total weight)`, by the
   weight of its shares in the payout window. A share's weight is its
   difficulty.
3. **Remainder.** A credit below the dust limit gets no output. Those atoms,
   and the few the division leaves over, go to the recipient with the
   greatest weight (of equal weights, the lowest address root).

The worker outputs sum to exactly `R`, each is at least the dust limit, and
the coinbase is never over its size or output limit. A job is always created,
however many workers there are. When `R` itself is below the dust limit no
worker is paid and the coinbase does not claim it.

### With more miners than fit

A pool with more recipients than outputs pays each of them in some blocks and
not in others. A miner is paid by a block if one of its shares is among the
newest when the block is found, and then it is paid a larger part of that
block than its part of the pool's work. Over time the two even out, and a
miner is paid in proportion to its work.

With 1,000 miners of equal work and 217 outputs, a miner is paid in about one
block in five (21.7%) and gets about 4.6 times a thousandth of the reward
when it is. Simulated over 10,000 pool blocks, every miner's total was within
9% of its exact share. A miner doing nine tenths of the work among 999 small
ones got 90.0% of the rewards over 20,000 blocks, and each small miner's total
was within 14% of its share: the small ones are paid rarely, so their totals
take longer to even out.

Which blocks pay a miner is chance, as finding the block is. A miner that
stops is paid by the blocks found while its last shares are still among the
newest, and by none after that. A share that is never among the newest
`N` recipients' when a block is found is not paid.

`getpoolworker` (and `/pool/stats?worker=`) shows, once the pool has built a
job, `in_payout_window`: whether a block found now would pay the worker's
address; and `expected_payment_sats`: how much, on the terms of the last job
built. Both change with every share the pool accepts.
