# Bitcoin ABC 0.34.6 Release Notes

Bitcoin ABC version 0.34.6 is now available from:

  <https://download.bitcoinabc.org/0.34.6/>

This release includes the following features and fixes:
 - macOS builds require macOS 13.3 or later.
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
- P2P over WebSocket is accepted on the P2P port, beside raw P2P:
  connections starting with a TLS ClientHello or an HTTP `GET` go to the
  WebSocket endpoint, everything else is raw P2P, so stock peers connect
  as with Bitcoin ABC. The P2P port serves nothing else over HTTP (404, or
  `-publicfallback`).
- New `-p2prawlisten` (default 1) and `-p2pwslisten` (default 1) select
  which transports `-listen` accepts. With
  `-p2prawlisten=0` the node closes raw P2P connections, advertises no raw
  P2P address and refuses `-externalip`, `-listenonion`, onion binds and
  `-i2pacceptincoming`. See doc/p2p-websocket.md for a WebSocket-only node.
- New `-p2prequiretls` (default 0) refuses WebSocket peers that did not use
  TLS, or that a `-trustedproxy` does not vouch for (`X-Forwarded-Proto`,
  PROXY v2 SSL TLV).
- `-onlynet=wss` (WebSocket over TLS) applies to manual connections
  (`-addnode`, `-connect`) too, and allows no unencrypted `ws://` dials.
