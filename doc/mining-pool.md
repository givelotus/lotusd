# Built-in mining pool

The pool is compiled into the daemon and starts during node initialization when
RPC service is enabled (`-server=1`). It is enabled by default in that mode;
`miningpool=0` in the configuration file or `-miningpool=0` disables it. A
P2P-only node does not create a pool. The RPC listener applies its normal access controls.
The pool also registers `/pool/jobs`, `/pool/submit` and `/pool/stats` on
`-publicbind` listeners. See the HTTP section for proxy configuration.

Each node owns a separate pool manager. RPC and HTTP handlers retain that node's
manager throughout each request, including long polling. Shutdown rejects new
job/share work, cancels RPC waits, drains handlers and active pool operations,
then releases chainstate. A manager cannot be restarted after interruption;
node startup creates a new one.

Pool jobs, workers and counters are in memory and reset on restart. The
shares the pool has not paid are kept on disk, in `pool_unpaid_shares.dat` in
the node's data directory (see "Who is paid"). Each start draws a random salt
that every job's coinbase carries with the job's id, so no job has the header
of another, before a restart or after.

A job's transactions come from the node's block template, and where that
template comes from is one rule for the whole node
(`node::AssemblerBuildsTemplates` in `src/node/miner.h`), the same for
`generate`, `getblocktemplate` and the pool. While Snowstorm runs, which is the
default, the block assembler builds it: the job holds the overlay the node
froze and nothing else, or, before anything usable is frozen, the mempool's
transactions without those that spend an input of a frozen payment. The pool
keeps that template until the tip changes or the node freezes more, which
replace it at once, or the mempool changes. While assembling takes under 50 ms
a mempool change replaces it at once too; past that, only when twenty times
the last build's duration has passed, so that the pool's builds hold the chain
lock for a twentieth of the time at most. With `-snowstorm=0` jobs are
built from the template the node publishes with each mempool change.

Pool state and configuration are protected by the manager mutex. Share
deduplication, the unpaid shares and the block-submission claim happen under that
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

## Jobs and shares

A job is handed out to one worker, and only that worker's shares for it are
taken. The pool keeps a job for two minutes after handing it out, however
many a worker has. So any number of rigs can mine under one worker name, each
on a job of its own; no two jobs have the same header, though the jobs of one worker have the same
nonce prefix. A share for a job it no longer keeps, or for a job whose parent
is no longer the chain's tip, is rejected `job-not-found`. A job takes 64
shares; past that a share for it is rejected `job-not-found` too, and the
miner asks for a new job, which comes with its worker's target as variable
difficulty has moved it. The pool takes note of the tip, with the chain lock
held, whenever it brings the unpaid shares in line with the chain (which
every job does), when one of its blocks joins the chain and every second, so
that taking a share never waits for the chain lock. Two minutes outlasts a
long poll (at most 30 seconds) and a block interval. How many workers there
are does not matter: each keeps its own jobs.

Kept jobs may take 64 MiB at most. Each is counted with room for its 64
shares when it is made, so shares never take memory a job does not already
hold. A job takes about 22 KB when its coinbase is full (some 217 workers
paid), so 3,000 of them fit; it takes about 6 KB when 40 are paid. A miner
that long polls for 25 seconds at a time has five or six jobs in two minutes.
Past 64 MiB the pool forgets the oldest job of whoever has the most. Workers
with an accepted share count by worker name, so a farm that gives each rig a
name of its own is not one that has many. Workers without one count by the
address they pay, because a name costs nothing to make up. So a worker name
that asks for thousands of jobs displaces its own, and rigs that mine under
one name keep the job they are on while they are fewer than the jobs that fit.

Asking for a job is free, so jobs of workers without an accepted share
displace only each other when they take more than an eighth of the memory.
Within that eighth, one name with a share cannot keep them out, however much
it asks for. The eighth is not guaranteed against many names that each have a
share: once each of those has no more jobs than the address without a share
that has the most, that address gives up its oldest. When there is no room for
a job at all, the request is answered `code: retry` (HTTP 503 with
`Retry-After`) and nothing is kept.

Names with a share can be had for a few seconds of a GPU each, and they can
fill the memory together. Then every name keeps about as many jobs as the
others. Rigs with a name each keep the job they are on; a farm under one name
keeps 9 jobs, for example, when 300 such names ask for 5,000. A name for each
rig is safer.

A flood of job requests from one address does not disturb rigs that start
under a new name. A flood from thousands of addresses, one job each, does: the
new name then has the most jobs, and keeps only its newest until one of its
rigs finds a share. That job too goes once enough others have asked: some 380
when miners with shares fill the other seven eighths and coinbases are full,
up to 3,000 when they do not. No rule can tell such addresses from new miners.

A share is judged against the share target the job was handed out with, not
the worker's target when the share arrives, and weighs what that target
says. Only shares at the worker's current target can adjust difficulty;
shares already in flight when the reply to an earlier share changed the
target still earn credit at their job's target. A job's share target is
never harder than its network target, so a hash that is a block is always
a share.

An easier target that was handed out stays good for the two minutes its job
is kept, and for its 64 shares. That gains a miner nothing: a share's weight is its difficulty,
and an easier target finds shares as much more often as each weighs less,
so the work paid per hash is the same at any target. All a miner gets from
holding an old job is more shares to send, which it gets as well from a new
worker id, whose target starts at the easiest.

A share may set its time from its job's time to 60 seconds after it, and is
rejected `time-out-of-range` otherwise. A job's time is the node's adjusted
time, or the parent's median time past plus one if that is later. The
miners that use the pool (the `lotus-miner` pool mode and the browser
wallets) never change the time; a miner that runs out of nonces asks for a
new job.

A hash is credited once. Every job's coinbase names the job, so no two jobs
have the same header and a share is work for its own job alone; the same
nonce and time sent again for a job are rejected `duplicate-share`. The same
nonce on another job, or on a job after a restart, is another hash: the
pool's own work, worth one hash, as any nonce sent without searching is.

The pool keeps a worker while it has a kept job, so it forgets a worker two
minutes after it last asked for a job, or sooner if the pool has forgotten
its jobs for room. It remembers 16,384 workers at most. Past that a new
worker takes the place of a worker without an accepted share: the one that
asked for its job first among those paid to the address that has the most
jobs of such workers. An address asking under made up worker names is that address,
and its new names take the places of its own, not of the workers of other
addresses. When many addresses have one such worker each, none can be told
from another, and the one that asked first goes. When every worker has an
accepted share there is no room, and the request is answered
`code: retry`. A worker with an
accepted share is never forgotten to make room for one without. A worker id
is at most 128 bytes, and one that names no payee is refused before any job
is built. A share never makes a worker. `active_workers` and
`pool_hashrate` in `getpoolinfo` and `/pool/stats` count the workers the
pool keeps. A worker that is forgotten keeps its unpaid shares, which are
kept by payout address ("Who is paid") until paid or, if all its address
has unpaid stays worth less than the dust limit, until they expire ("What
is kept, and what can be lost"); its counters, its newsletter credits
and its nonce prefix are not kept, and it is given a new prefix when it
comes back.

`estimated_hashrate` (a worker's, from `getpoolworker` and
`/pool/stats?worker=`) is the work its accepted shares stand for in the last
ten minutes, divided by those ten minutes, or by the time since its first
share while that is shorter. It is worked out when it is read, so it falls to
zero within ten minutes of the last share. `pool_hashrate` is the sum of the
workers', added up at most once a second. Finding shares is chance: with about a share every five seconds, a
steady miner reads within about a third of its real rate either way, and
its figure settles over its first ten minutes.

`last_share_time`, in the same two answers, is when the worker's last
accepted share arrived, in seconds since the epoch. It is left out for a
worker without an accepted share, and for one the pool has forgotten, two
minutes after it last asked for a job; so its absence can mean a miner that
has stopped.

A worker that has not yet found a share cannot be told from a made-up id,
so a flood of free job requests can delay a new worker's first job; it never
touches a worker that has found shares. An operator who expects such floods
should rate-limit `/pool/jobs` per client in front of the node.

`POST /pool/submit` takes the share's fields (`job_id`, `nonce`, `worker`
or `worker_id`, and optionally `time` or `ntime`) as a JSON object in the
body, or, with no body, from the query string. A body larger than 4 KiB is
refused with HTTP 413 (`body-too-large`) before it is parsed.

`GET /pool/jobs?longpoll=1` waits for the next block before answering, for
`timeout_ms` (default 15,000, at most 30,000, with up to 10% jitter so that
many miners do not ask again at once). With `since_tip=<block id>` it
answers at once if the tip is no longer that block, so a miner that missed
a block is not kept waiting; a `since_tip` that is not 64 hex digits gets
the current job at once. Waiting long polls do not use the HTTP work
queue, so they never delay shares, statistics or RPC calls. At most
`-poolmaxlongpoll` (default 4,096) wait at once; past that a long poll gets
the current job at once, with the header `X-Pool-Longpoll: busy`.

When a block arrives every waiting miner is answered, and they all ask for
the next one and send shares at the same moment. Up to `-rpcworkqueue`
requests (default 4,096, one for each miner that may wait) queue for the
node's `-rpcthreads` workers; past that a request is refused with HTTP 503.
The same setting is how many RPC calls that wait for an event, such as
`waitfornewblock`, may do so without taking a place in that queue.

`GET /pool/jobs?message=<percent-encoded bytes>` (or the third argument of
`getminingjob`) asks for those bytes in the coinbase of a block found on the
job. They are pushed, unchanged, after the height, `OP_0` and the job's tag.
A message may be at most 1,024 bytes (`POOL_MAX_MESSAGE_BYTES`, a pool rule;
the consensus limits of 8,192 bytes of coinbase data and 10,000 bytes of
coinbase are unchanged), and one that long always fits: when the payouts
leave too little room, the job pays fewer workers, chosen by the payout rule
run with just enough fewer worker outputs (at most 23 fewer). The worker
reward is the same; the workers left out keep their unpaid work and are paid
by later blocks. A longer message is left out and the job is handed out
anyway. The reply's `message_included` says whether it went in and
`message_max_bytes` gives the limit. A request without a message is answered
as before, without those fields.

The pool does not limit how many requests an address makes: many GPUs may
mine from behind one address. `/pool/jobs`, `/pool/submit` and `/pool/stats`
are also served on `-publicbind` listeners. A reverse proxy in front of the
pool should send its requests to such a listener, and the node should name it
in `-trustedproxy`: a public listener keeps at most 64 connections from any
other address. (Sent to the RPC listener instead, a forwarded address is
checked against `-rpcallowip`.)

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
that is all it does with money. It holds no funds and owes none: a block's
whole worker reward goes to workers in that block.

What the pool keeps is work, not money: the shares it has not paid. A share
is kept until a block pays for it, and it is paid once, with one exception:
work older than 128 pool blocks whose recipient's unpaid work is all still
worth less than the dust limit expires unpaid ("What is kept, and what can
be lost"). All credited work is paid, still unpaid, or expired, except
that a crash loses the shares credited since the file was last written, at
most the last 30 seconds of them (same section). Every payment is for work
already done; nobody is paid ahead.

A coinbase is limited to 10,000 bytes and 256 outputs, which leaves room for
about 217 worker outputs beside the fee, the staking reward and the treasury.
So each block pays as many recipients as fit. A recipient is a payout
address; all workers of one address are one recipient. A share's weight is
its difficulty. A round is the work between two blocks of the pool.

For a job with worker reward `R` and room for `N` worker outputs:

1. **Payment.** The block pays each recipient for one eighth of its own
   unpaid work, rounded up and taken from its oldest. The payment is
   `floor(R * weight / total)` by the weight paid for.
2. **When they do not all fit.** When there are more recipients than `N`,
   those with the most unpaid work are paid (of equals the one whose work is
   oldest, then the lowest address root). The others keep all their work.
3. **Dust.** A recipient whose payment would be less than the dust limit is
   paid for all its work instead. If that is still less, it is not paid and
   keeps its work.
4. **Remainder.** The few atoms the division leaves go to the recipient
   with the most work paid (of equals, the lowest address root).

The worker outputs sum to exactly `R`, each is at least the dust limit, and
the coinbase is never over its size or output limit. A job is always created,
however many workers there are. When the pool has no unpaid work that can be
paid, the job pays the worker asking for it. When `R` itself is below the
dust limit no worker is paid and the coinbase does not claim it.

The work a block pays for is taken from the unpaid shares when the block is
on the chain, and not before. A block that is reorganised out gives its work
back; jobs that found no block, and blocks found by others, change nothing.
After 100 blocks (when its coinbase matures) a pool block is final.

Every job on one parent with the same transactions carries the same state
root, whatever its coinbase pays: a coinbase's coins enter the committed
coin tree with the next block. Jobs differ in the transaction root and, when
the coinbase's size differs, in the header's block size. See "Changing the
coinbase" in `doc/mining/pow-descriptor.md`.

### What to expect

These figures are from simulations with fixed seeds in the unit tests
(`pool_payout_tests`); "paid 1.00" means paid exactly in proportion to work.

While all recipients fit in a block, a block pays everyone, and pays for an
eighth of all unpaid work:

| Pool | Paid per unit of work | Unpaid work, rounds' worth |
| --- | --- | --- |
| One miner with 90%, 199 small | the large one 1.000; the small ones 1.000 together, each 0.992 to 1.009 | mean 8, most 16 |
| 200 miners, sizes spanning 1,000 times | by tenth of size 0.999 to 1.001, each 0.977 to 1.021 | mean 8, most 18 |
| 200 miners, 20,000 shares a block | each 0.996 to 1.004 | mean 8, most 15 |
| 200 miners, 20 shares a block | each 0.996 to 1.005 | mean 8, most 22 |

A miner with 5% of the pool was paid the same for the same work under one
address (1.000), 20 addresses (1.000) or a new address for every block
(1.001).

**More recipients than outputs.** A recipient is paid when its unpaid work is
among the 217 or so largest, so what is unpaid grows, and the smaller a miner
is the longer it waits. Those who mine on are paid for close to the work they
do:

| Pool | Paid per unit of work | All paid at least once within |
| --- | --- | --- |
| 1,000 equal miners | each 0.988 to 1.018 | 34 pool blocks |
| 16,384 equal miners | | 237 pool blocks |
| One miner with 90%, 999 small | the large one 0.998; the small ones 1.020 together | |
| 300 miners, sizes spanning 1,000 times | 1.147 for the smallest tenth, 0.997 to 1.076 for the others | |

- Among 1,000 larger miners, a miner with a tenth of the work of each of them
  waited up to 365 pool blocks for a payment, and one with a hundredth up to
  3,641.
- A miner that stops while more than 217 others have more unpaid than it does
  is not paid until they no longer do. If that does not change, it is never
  paid.
- A miner with 5% of the pool gains at most 1.02 times by using many
  addresses. One with 90% gains 1.20 times with 1,000 addresses.
- Addresses with next to no work take nothing: 16,000 of them, with 0.008% of
  the work between them, were paid nothing while 40 miners mined.

**A miner that stops** when all recipients fit is paid an eighth of what is
left at each block, so most of it soon (two thirds in 8 blocks) and the last
of it after about a hundred. Until then it is still a recipient.

**Timing.** Paying every share exactly once has a cost: a block's luck shows
in what a share is paid, and part of that can be foreseen. The pool's unpaid
weight is public, and a share found while it is low is paid more. A miner
that mines here only at chosen times, and elsewhere otherwise, is paid more
per unit of work than one that mines steadily:

| Mines only | Paid per unit of work | Share of the time |
| --- | --- | --- |
| in the first 43.5% of a usual round | 1.05 | 34% |
| late in a round | 0.97 | 65% |
| while the unpaid work is below 80% of usual | 1.18 | 22% |
| both: early, and while it is below 80% | 1.19 | 12% |
| while the unpaid work is below 60% of usual | 1.31 | 3% |

The choosier the miner, the better its rate and the less it mines at it. What
it gains, the steady miners lose between them. Joining just before a block
cannot be done on purpose, and leaving just after one gains nothing: the
shares already found stay and are paid.

When a pool starts, its first blocks pay their whole reward for the little
work there is, so the first shares are paid more than later ones.

### What is kept, and what can be lost

Unpaid shares are kept by recipient and round, as weights. They are written
to `pool_unpaid_shares.dat` when the pool finds a block, when the chain
changes under one of its blocks, on shutdown, and otherwise at most every 30
seconds; a crash can lose the shares of the last 30 seconds. The file has a
version and a checksum and is replaced whole. A node does not start its pool
on a file it cannot read: restore the file, or move it away to start with no
unpaid shares.

What is kept is bounded:

- A recipient's work is kept by round for 16 rounds; later shares join its
  newest round.
- At most 16,384 recipients have unpaid work. When they do, a share of a new
  recipient takes the place of the recipient with the least unpaid work if
  it weighs more than that work, and is not recorded if it does not.
- Work older than 128 pool blocks is dropped if all its recipient has unpaid
  is still worth less than the dust limit.

Unpaid shares are a claim on blocks the pool has yet to find. If the pool
stops finding blocks, they are never paid: there is nothing to pay them
from. A miner that leaves a pool that goes on is paid; the miners of a pool
that ends lose its unpaid work, about eight rounds' worth.

`getpoolinfo` (and `/pool/stats`) shows `unpaid_recipients`, how many
addresses have unpaid work; `unpaid_weight`, its total weight (a share's
difficulty in units of 1/65536); and `payout_round`, how many of the pool's
blocks have paid. Weights are decimal strings, not JSON numbers: they can
be too large for a client that reads numbers as doubles. `getpoolworker` (and `/pool/stats?worker=`) shows the
worker's `unpaid_weight` and, once the pool has built a job,
`paid_next_block`: whether a block found now would pay the worker's address;
and `expected_payment_sats`: how much, on the terms of the last job built. If
a job on the same tip pays fewer workers to make room for a message, either
job may find the block: `paid_next_block` is then true only if both would pay
the address, and `expected_payment_sats` is the smaller payment.
These change with every share the pool accepts.

## Real-time targeting

A node with a finalized tip holds every new block to a real-time target as
well as to the network target: the block's hash must not exceed a target that
starts far below the network's and grows with the seconds since the node
received the block's parent (and, more loosely, the blocks before it). A
block that arrives too soon for its hash is parked. About three blocks in
ten found at the network target fail it, nearly all of those found within
some 23 seconds of their parent.

The pool asks the node's own rule before it submits a block. A share that
meets the network target and the real-time target is submitted at once. A
share that meets the network target only is held: the pool keeps the block
with the lowest hash found on the current tip and submits it in the second
the real-time target reaches that hash, which it checks every second and on
every share. If another block becomes the tip first, the held block is
dropped. `-enablertt=0` turns the rule off for the node and the pool
together.

What a miner sees: the share is accepted and counted whether or not its
block is held, and its work is unpaid like any other share's. The reply to
the share says `block_found` only if that share's block joined the chain in
the same call. A held block shows as `block_held` in `getpoolinfo` (and
`/pool/stats`); when it is released, `blocks_found` and the finder's
`worker_blocks_found` go up. The shares of a held block that is dropped
stay unpaid and are paid by the pool's later blocks.

A held block outlives the node. Before it waits it is saved to a file of its
own in `pool_held_blocks` in the network's data directory, with the unpaid
work it takes and the first second the real-time target allows it. A node
that starts with the file holds the block again, also while its chain is
still below the block, and submits it no earlier than that second. It drops
the block once the chain has another one of its height, or the block itself.
The file is deleted when the block is dropped, or 100 blocks after it was
submitted: a node that is killed can come back without the last blocks of
its chain, and then submits the block again. When the node cannot store the
block, because its disk is full for example, the pool keeps the block and its
file and tries again, after 1, 2, 4, 8 and then every 16 seconds, also after a
restart. It gives a block up only when the block is invalid. A file that cannot be
read is ignored, with an error in the log, and the pool starts without the
block. If `pool_held_blocks` itself cannot be read, the pool starts and holds
blocks in memory only. A node of a version before this one ignores the files.

The pool counts a block as found when the active
chain has it.
