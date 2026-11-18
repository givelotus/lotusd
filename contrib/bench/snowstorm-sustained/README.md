# Sustained Snowstorm load benchmark

Measures what a V2 node, or a mesh of them, sustains under a fixed offered
transaction rate held for minutes rather than a short burst: accepted
transactions per second, CPU, RSS, mempool size, block times and, with
Snowstorm on, the host's admit-to-freeze time. The node starts from a UTXO set
of a chosen size, since a burst against a near-empty UTXO set says little about
a node with millions of coins.

## Files

- `src/bench/snowstorm_sustained.cpp` (target `snowstorm-sustained`) signs
  and sends the load. It uses the node's own transaction, signing and P2P code:
  - `program SEED` prints the BIP340 program the fixture pays.
  - `fanout ...` signs the fan-out transactions that split coinbases into coins.
  - `split ...` signs rounds of one-input two-output transactions that double
    a coin set, for the payments fixture.
  - `stream ...` signs a stream of spends ahead of time, in threads, to a
    file. Shape `pay` (the `run.py` default) makes each a one-input two-output
    payment: 1-10% of the input to a new output, the rest as change, on which
    the coin's chain continues. Shape `chain` makes one-output spends.
  - `feed ...` offers a stream at a fixed rate over the node's WebSocket
    p2p-v2 transport (`ws://host:port/p2p/ws`, the default; raw V1 P2P is off
    with `-p2prawlisten=0`), one connection per entry node and port.
- `fixture.py` builds a fixture: version 7 coinbases to the program, then
  coins, mined, and the stopped datadir copied out with `coins.txt` and
  `fixture.json` (shape, coin count, tip, UTXO set size). `--shape=payments`
  (the default, and the one to use) splits each coinbase once 128 ways into
  seed coins, then doubles them `--rounds` times with two-output transactions.
  Almost every UTXO is then an output of a two-output transaction, as real
  payments leave them. `--shape=fanout` splits twice 128 ways. It is quicker
  to build, but every UTXO comes from a 128-output transaction, and that hides
  per-transaction costs in the UTXO tree. Use it only for setup and smoke
  tests.
- `run.py` runs one load: every node starts from a clone of the fixture's
  regtest directory (`cp -c` on APFS), the stream is signed or reused, fed for
  `--seconds`, and a block is mined on node 0 every `--block-interval`. With
  `--snowstorm=1` the nodes form the full Snowstorm mesh (`SnowstormMesh`,
  38 nodes) with the test framework's `MESH_ARGS`.
- `summarize.py` prints one JSON summary per `run.py` result, over the window
  from 10 s after the load starts until the feed ends.
- `peers.py` with `src/bench/snowstorm_peers.cpp` (target `snowstorm-peers`,
  macOS only) runs one real node against 37 synthetic Snowstorm peers:
  unchanged Snowstorm core instances behind a minimal host loop in one
  process. It stands in for a 38-node mesh when the machine cannot hold 38
  full nodes at the target load.

## Reproducing

```
B=<build>; S=<scratch>
cmake --build $B --target lotusd snowstorm-sustained
contrib/bench/snowstorm-sustained/fixture.py --configfile=$B/test/config.ini \
    --tmpdir=$S/fx-build --tool=$B/src/bench/snowstorm-sustained \
    --out=$S/fx-64k --coins=65536 --shape=payments
contrib/bench/snowstorm-sustained/run.py --configfile=$B/test/config.ini \
    --tmpdir=$S/run --tool=$B/src/bench/snowstorm-sustained \
    --fixture=$S/fx-64k --nodes=38 --snowstorm=1 --rate=2000 --seconds=300 \
    --entries=8 --per-entry=2 --block-interval=30 --maxmempool=300 \
    --json=$S/a-2000.json
contrib/bench/snowstorm-sustained/summarize.py $S/a-*.json
```

A single node at a high rate on a large UTXO set:

```
contrib/bench/snowstorm-sustained/run.py ... --fixture=$S/fx-3m --nodes=1 \
    --rate=100000 --seconds=300 --per-entry=8 --block-interval=15 \
    --maxmempool=3000 --stream=$S/b-3m.bin --json=$S/b.json
```

`run.py` signs `rate × seconds` spends, round-robin over the fixture's coins:
spend i spends the latest output of coin i mod coins, so each coin carries a
chain. Between blocks the mempool holds chains about
`rate × block-interval / coins` deep. A small fixture at a high rate makes
deep unconfirmed chains, so pick a fixture large enough to keep chains short.
The feed reports `exhausted` if the stream ends before `--seconds`.

## One node against synthetic peers

`peers.py` offers signed payments from a `fixture.py` fixture to one node
whose 37 outbound Snowstorm peers are the tool's. `--cores` sets how many core
instances stand behind the 37 peer identities (fewer cores than peers means
fewer independent views); `--model key=value` sets the tool's delay, miss and
drop model (see `Run()` in `snowstorm_peers.cpp`).

```
B=<build>; S=<scratch>
cmake --build $B --target lotusd snowstorm-sustained snowstorm-peers
contrib/bench/snowstorm-sustained/fixture.py --configfile=$B/test/config.ini \
    --tmpdir=$S/fx-build --tool=$B/src/bench/snowstorm-sustained \
    --shape=payments --coins=4096 --out=$S/fx-pay-small
contrib/bench/snowstorm-sustained/peers.py --configfile=$B/test/config.ini \
    --tmpdir=$S/run-d1 --tool=$B/src/bench/snowstorm-peers \
    --fixture=$S/fx-pay-small --rates=1000:20 --peers=37 --cores=4 \
    --workers=4 --gen-threads=2 --feed-conns=4 --fee=2000 --maxset=65536 \
    --block-interval=2 --dbcache=300 --maxmempool=300 --shape=pay \
    --stream=$S/pay-20k.bin --sign-tool=$B/src/bench/snowstorm-sustained \
    --json=$S/d1.json
```

The result's `summary` gives what was offered, what the node mined or holds,
CPU per second of the node and of the tool, the node's RSS, admit-to-freeze
over the per-second samples, and freezes per second. Without `--stream` the
tool builds its own V2 OP_TRUE chains instead, over a fixture made by
`peers.py --build-fixture`, so script checks cost next to nothing.

## What the numbers are, and are not

- Transactions are version 7 spends of the native BIP340 program
  (`0x20 <xonly> 0xbb`) with V0 leaf outputs, really signed. With the default
  shape every one is a one-input two-output payment. They are not P2PKH, and
  there are no multi-input or multisig spends.
- Every result records `settings.shape`, the fixture's `shape`, and
  `--label`. Label each run with the tree the node was built from, so a
  number is never read as belonging to a different UTXO tree.
- `sent` is what the feeder wrote per second. `accepted` is node 0's mempool
  plus mined transactions per second. Only accepted is throughput.
- Node CPU and RSS come from `ps` once a second. CPU is process CPU seconds
  per wall second, so 4.0 means four cores busy.
- Admit-to-freeze is the host's ring of its last 4096 freezes, read through
  `getsnowstorminfo`, which reports only p50, p90 and max. It is not a full
  latency distribution, and at high rates the ring covers well under a second.
- The mesh runs on one machine. All 38 nodes share its cores and memory, and
  `MESH_ARGS` sets `-par=1` and the other test settings. A mesh figure is
  for that machine, not for 38 separate hosts.
- A V2 node holds about 1.4 KB of heap per UTXO from startup, whatever
  `-dbcache` is set to. On a 3,014,763-output set it uses 4.6 GB RSS. So a
  38-node mesh on one 48 GB machine uses the 64k-coin fixture, and only the
  single-node runs use the 3M fixture.
- Any per-node core count at a rate that was not run is a projection from
  measured CPU per transaction, and is labelled as one.
- The synthetic peers of `peers.py` run the real core, but their delays,
  misses and drops are a model, and they all share one process and machine
  with the node.
