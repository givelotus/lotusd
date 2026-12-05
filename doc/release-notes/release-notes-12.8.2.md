# Lotus 12.8.2 Release Notes

Lotus 12.8.2 runs the same consensus rules as Lotus 12.7.2 on a new engine.
It keeps every 12.7.2 rule: the 2nd Kings epoch at
2026-12-21 20:50 UTC (`1797886200`), the coinbase height commitment at every
height, replay protection with the Lotus chain fork id `0x4c4f54`, the
160-byte block header, Merkleized transaction IDs, the difficulty-based
subsidy, the miner fund, Taproot with `SIGHASH_LOTUS`, XAddresses and the
`logos` coinbase prefix. A 12.8.2 node and a 12.7.2 node accept the same
blocks and transactions, and they talk to each other over the same P2P
protocol.

Lotus version numbers are major.RPC.security. No consensus rule or activation
changes, so the major number stays 12. The RPC interface changes, so the RPC
number moves to 8.

Everything in the 12.7.2 release notes still applies.

## Before you upgrade: the databases are converted

The engine stores the block index, the UTXO set and the indexes in MDBX
instead of LevelDB. On its first start, 12.8.2 copies the existing LevelDB
databases into MDBX and moves the old files into a `leveldb.bak` directory
next to each database. The copy can take a while on a full mainnet node, and
it needs free disk space for a second copy of the chainstate.

The conversion is one way. A 12.7.2 node can't read the new databases. To go
back to 12.7.2, restore the `leveldb.bak` contents (they are not updated after
the conversion, so the node then resyncs from that point) or reindex.

Chronik is now the engine's native C++ implementation, which stores its
index in MDBX. It can't read the RocksDB index of the 12.7.2 Rust Chronik.
If the node runs Chronik (`-chronik=1`) and the data directory has a
12.7.2 index, 12.8.2 stops at startup with an error until you:

1. stop the node,
2. move `<datadir>/indexes/chronik` out of the data directory (keep it if
   you may go back to 12.7.2),
3. start with `-chronik=1 -chronikreindex=1`.

Chronik then indexes the chain again from the block files. On mainnet this
took 2 h 10 min for 1,411,124 blocks on an Apple Silicon Mac. The node
serves no RPC and doesn't connect to peers until the index has caught up.
Nodes that don't run Chronik are not affected.

Take a backup of the data directory, and of `wallet.dat` in particular,
before the first start.

## New engine

12.8.2 is built on a newer Bitcoin ABC base with a large set of engine
changes. The ones operators notice:

### Performance

- Block validation runs transaction checks, script checks and Merkle root
  computation in parallel, and pipelines block reads and script checks
  during initial block download.
- The mempool accepts transactions in parallel (`-parallelmempool`,
  `-parallelmempoolthreads`). Many read paths no longer take the mempool or
  chain locks.
- A transaction's scripts are executed once. The standard script check
  made when it enters the mempool is reused when its block connects; earlier
  Lotus releases ran the scripts again at that point, because blocks are
  checked with the standard flags.
- Transactions are stored in one allocation with their serialized bytes,
  and their signature hash midstate is computed once and cached.
- A block served to several peers is serialized and checksummed once and
  kept for the next peers (`-blockmessagecache`, MiB, default 64, 0
  disables).
- Block templates for `getblocktemplate` and the built-in miner are
  filled from a snapshot of the mempool.
- RPC requests are served by a Boost.Beast HTTP server with a configurable
  thread pool (`-rpciothreads`).

### Logging

- New `-logformat` option: `text` (default), `logfmt`, `json` and
  `json-gcp` (Google Cloud Logging). The structured formats write one record
  per line, with typed fields for each event. See `doc/logging.md`.
- `-logtextpriority` and `-debuglogjsonfile` control how text and JSON logs
  are written. Many log lines are now structured events with stable names
  and fields.

### Metrics

- The node serves Prometheus metrics at `/metrics` on the RPC port, to
  clients allowed by `-rpcallowip`, without authentication. It is on by
  default; with the default RPC settings only localhost can reach it. Turn it
  off with `-metrics=0`. `-metricslabel` adds labels. See `doc/metrics.md`.

### Transaction relay

- Transaction announcements go out on a fixed tick (`-txrelaytick`, default
  10 ms) instead of after a random delay. A relayed transaction is announced
  to a subset of peers: between `-txrelayfanoutmin` (8) and
  `-txrelayfanoutmax` (32), with `-txrelayfanoutpct` (0.25) of the relay
  peers in between. A transaction from this node's own wallet or RPC goes to
  every peer. Announcements per peer are capped by `-txrelayratemax`. The
  messages are unchanged, so 12.7.2 peers see ordinary `inv` messages.
- Privacy: relay timing no longer hides which node a transaction entered the
  network at.

### Other

- libevent is no longer a dependency, and zstd is a new one. The
  `libevent` logging category is still accepted but does nothing.
- The RPC command line client tries each address of a host name given to
  `-rpcconnect`, and `-rpcclienttimeout=0` means no timeout.
- New RPCs: `estimatesmartfee`, `getfeerateinfo`, `getorphantxs`,
  `submitrawtxbatch` and `testrawtxbatch`.

## Engine features that are off on Lotus

The engine has transports and relay protocols that other Lotus nodes do not
speak, and an elastic block size. Lotus 12.8.2 builds or enables none of them
by default, so it advertises no new service bits and opens no new listening
sockets:

- Snowstorm mempool reconciliation (`-snowstorm`, build option
  `ENABLE_SNOWSTORM`).
- Short-id transaction relay (`-txrelayshortids`).
- SnapSync, reverse sync and UTXO shard serving (`-snapsync`,
  `-reversesync`, `-serveutxoshards`).
- P2P over WebSocket on the P2P port (`-p2pwslisten`) and P2P over
  WebTransport (`-p2pwebtransport`, build option `ENABLE_WEBTRANSPORT`).
- HTTP/2 (build option `ENABLE_HTTP2`).
- Adaptive block size (`-adaptiveblocksize`). Blocks stay limited by
  `-excessiveblocksize` (32 MB), and generated blocks by `-blockmaxsize`
  (16 MB by default).

These options exist and can be turned on, but they are not supported on the
Lotus network.

Avalanche (`-avalanche`) is now off by default, and with it transaction
pre-consensus (`-avalanchepreconsensus`, `-avalanchepreconsensusmining`).
Lotus runs no Avalanche network; a node no longer sends `avahello` to its
peers unless Avalanche is turned on.

## Removed

No RPC of 12.7.2 is removed. The only configuration options of 12.7.2
that no longer work are Chronik's Electrum server options
(`-chronikelectrumbind`, `-chronikelectrumcert`, `-chronikelectrumprivkey`,
`-chronikelectrumurl`, `-chronikelectrummaxhistory`,
`-chronikelectrumdonationaddress`,
`-chronikelectrumpeersvalidationinterval`, `-chronikelectrumidletimeout`):
the native Chronik has no Electrum server, and a node started with any of
them stops with an error. Run an Electrum server elsewhere, or stay on
12.7.2 for that node. The engine's own mining RPCs `submitminedheader`,
`submitsealedheader`, `submitsealedblock` and `getchainconfig`, and the
extra `getblocktemplate` fields that go with them, are not part of Lotus:
they assume an 80-byte double-SHA256 header and the eCash Merkle tree. Mine
with `getblocktemplate` or `getrawunsolvedblock` and `submitblock`, as
before.

## Chronik

Chronik is the engine's native C++ indexer. It serves the same HTTP and
WebSocket API as before (without the Electrum server, see above), with Lotus 160-byte block headers, Lotus
transaction IDs, and Lotus Taproot outputs as the `p2tr` script type
(`/script/p2tr/<commitment>`).

## Building

- Chronik is built from C++ only: `BUILD_CHRONIK=ON` no longer needs Rust,
  and `CHRONIK_IMPLEMENTATION` and `BUILD_CHRONIK_PLUGINS` are gone, as is
  the `check-crates` target. Its tests are `test_chronik_native` (target
  `check-chronik-native`).
- The minimum peer protocol version is now 70016. Every Lotus release sends
  70016 or higher.
