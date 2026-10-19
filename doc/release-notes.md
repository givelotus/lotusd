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

- libevent is no longer a dependency. The RPC command line client now uses
  Boost.Beast and the Tor controller Boost.Asio, like the HTTP server. The
  `libevent` logging category is still accepted by `-debug`, `-debugexclude`
  and the `logging` RPC but has no effect; it is deprecated. A host name given
  to the command line client's `-rpcconnect` is now tried on each of its
  addresses, and `-rpcclienttimeout=0` now means no timeout at all.
