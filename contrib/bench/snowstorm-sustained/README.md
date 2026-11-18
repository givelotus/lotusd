# Sustained Snowstorm load benchmark

Measures what a V2 node, or a mesh of them, sustains under a fixed offered
transaction rate held for minutes rather than a short burst: accepted
transactions per second, CPU, RSS, mempool size, block times and, with
Snowstorm on, the host's admit-to-freeze time. The node starts from a UTXO set
of a chosen size, since a burst against a near-empty UTXO set says little about
a node with millions of coins.

## Files

- `src/bench/snowstorm_sustained.cpp` (target `snowstorm-sustained`) signs
  the fixture's transactions with the node's own transaction and signing code:
  - `program SEED` prints the BIP340 program the fixture pays.
  - `fanout ...` signs the fan-out transactions that split coinbases into coins.
  - `split ...` signs rounds of one-input two-output transactions that double
    a coin set, for the payments fixture.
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

## Reproducing

```
B=<build>; S=<scratch>
cmake --build $B --target lotusd snowstorm-sustained
contrib/bench/snowstorm-sustained/fixture.py --configfile=$B/test/config.ini \
    --tmpdir=$S/fx-build --tool=$B/src/bench/snowstorm-sustained \
    --out=$S/fx-64k --coins=65536 --shape=payments
```
