# Bitcoin ABC 0.34.6 Release Notes

Bitcoin ABC version 0.34.6 is now available from:

  <https://download.bitcoinabc.org/0.34.6/>

This release includes the following features and fixes:
 - `importdescriptors` now rejects a `range` ending at 2147483647 (2^31-1), as
   the wallet cannot store it. The same applies to imports without a `range`
   when `-keypool` is above 2147483647, since `-keypool` is then used as the end
   of the range. Previously such imports could crash the node.
 - Tor onion services that are created automatically by Bitcoin ABC will have
   [PoW defenses](https://tpo.pages.torproject.net/onion-services/ecosystem/technology/security/pow/)
   enabled if the Tor daemon supports that.
 - The default value for the `-peerbloomfilters` configuration option (and, thus,
   NODE_BLOOM support) has been changed to false.
   Clients which rely on the availability of NODE_BLOOM-supporting nodes on the
   P2P network should consider the process of migrating to a more modern
   alternative like Chronik or run their own node with the feature enabled.

- On zstd P2P WebSocket connections (`p2p-zstd-v1`, `p2p-zstd`), large
  blocks are sent as independent zstd frames, compressed once and shared by
  every such peer instead of once per peer. See
  `-p2pcompressoncethreshold`, `-p2pcompressoncecache` and
  doc/p2p-websocket.md.
- A block served to several peers (typically a new tip) is read or
  serialized and checksummed once: the serialized message is kept for the
  next peers (`-blockmessagecache`, MiB, default 64, 0 disables). Blocks
  under 64 KiB are not kept.
- Wallets receive chain notifications (blocks, mempool transactions and chain
  state flushes) on a per-wallet worker thread instead of the validation
  scheduler thread, in the same order as before. A wallet that is busy, for
  example during a long rescan, no longer delays notifications to the rest of
  the node until its bounded queue fills. RPCs that wait for wallet
  notifications (`sendrawtransaction`, `submitpackage` and wallet RPCs that
  sync to the chain) also wait for this worker.
- `unloadwallet` now waits until the wallet has processed the notifications
  already queued for it.
- An error while a wallet processes a chain notification now shuts the node
  down cleanly instead of aborting it. The wallet rescans from its last flushed
  best block on restart.
- libevent is no longer a dependency. The RPC command line client now uses
  Boost.Beast and the Tor controller Boost.Asio, like the HTTP server. The
  `libevent` logging category is still accepted by `-debug`, `-debugexclude`
  and the `logging` RPC but has no effect; it is deprecated. A host name given
  to the command line client's `-rpcconnect` is now tried on each of its
  addresses, and `-rpcclienttimeout=0` now means no timeout at all.
- In the shared eCash engine, P2P over WebSocket is accepted on the P2P port, beside raw P2P:
  connections starting with a TLS ClientHello or an HTTP `GET` go to the
  WebSocket endpoint, everything else is raw P2P, so stock peers connect
  as with Bitcoin ABC. The P2P port serves nothing else over HTTP (404, or
  `-publicfallback`).
- In the shared eCash engine, new `-p2prawlisten` (default 1) and `-p2pwslisten` (default 1) select
  which transports `-listen` accepts. With
  `-p2prawlisten=0` the node closes raw P2P connections, advertises no raw
  P2P address and refuses `-externalip`, `-listenonion`, onion binds and
  `-i2pacceptincoming`. See doc/p2p-websocket.md for a WebSocket-only node.
- Lotus v2 accepts only WebSocket P2P: `-p2prawlisten` defaults to 0 and
  cannot be enabled. `-p2pwslisten` must remain enabled when listening;
  public Chronik and P2P can share the HTTP listener.
- New `-p2prequiretls` (default 0) refuses WebSocket peers that did not use
  TLS, or that a `-trustedproxy` does not vouch for (`X-Forwarded-Proto`,
  PROXY v2 SSL TLV).
- `-onlynet=wss` (WebSocket over TLS) applies to manual connections
  (`-addnode`, `-connect`) too, and allows no unencrypted `ws://` dials.

Nucleation transaction relay
----------------------------

Transaction relay no longer delays announcements randomly. Every peer is
sent announcements on one fixed tick (`-txrelaytick`, default 10 ms). A
relayed transaction is announced to a fan-out of peers,
clamp(max(min, ceil(pct x relay peers)), min, max) (`-txrelayfanoutmin` 8,
`-txrelayfanoutpct` 0.25, `-txrelayfanoutmax` 32); a transaction this node
originated (wallet, RPC) goes to every peer at the next tick. Peers that
negotiate it (`sendinvshort`) receive 8-byte short ids (`invshort`,
`-txrelayshortids`) and reconcile recently admitted transactions every
`-txreconinterval` (250 ms) over a `-txreconwindow` (30 s); other peers keep
receiving ordinary `inv` messages. Unsolicited bodies to high-bandwidth
peers now need `-txrelaypushhb=1`. Announcements per peer are capped by
`-txrelayratemax` (250,000 per second).

Privacy: relay timing no longer hides which node a transaction entered the
network at, and a node's own transactions go to all of its peers at once.
Wallets that care should submit each transaction to several independent
nodes (`sendrawtransaction` on each).

Lotus V2:
- ZeroMQ support has been removed. The `-zmqpub*` options are no longer
  recognized and make the node fail at startup, the `getzmqnotifications` RPC
  and the `zmq` log category are gone, and `-DBUILD_ZMQ=ON` is rejected at
  configure time. Use Chronik's WebSocket endpoint (`/chronik/ws`) for block
  and transaction push notifications.
- The `bitcoin-qt` GUI has been removed, along with its build options
  (`-DBUILD_QT`, `-DENABLE_QRCODE`, `-DENABLE_BIP70`,
  `-DENABLE_DBUS_NOTIFICATIONS`) and its depends packages. Passing one of
  these options now only produces CMake's unused-variable warning. Use
  `lotus-cli` or the RPC interface to operate the wallet.
- `gettxout`, `scantxoutset` and `listunspent` report `expiryheight` for a
  confirmed coin: the height from which the coin is no longer protected by its
  script. It is read from the node's record of the coin.
- Chronik reports the same height as `expiry_height` wherever it returns an
  unspent confirmed coin (`/script/:type/:payload/utxos`, `/branches/utxos`,
  `/branches/outputs`, `/outputs/:txid/:index` and the explorer output lists),
  and `GET /status` publishes `coin_lifespan`: the tip height, the target block
  interval and the lifespan rule (minimum and maximum blocks, atoms of fee
  share per extra block).
