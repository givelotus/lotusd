# Lotus 20.1.4: security release, upgrade now

**Everyone should upgrade, miners and pool operators first.** Four faults in
how a node checks scripts are fixed. Two of the fixes change consensus: a node
of an older version can accept a block that 20.1.4 refuses, and refuse one
that it accepts. Mainnet had no tokens when these were found (block 290), so
no token was minted through the first one.

- **A mint could create more than its script allowed (consensus).** Coins of a
  token that a transaction only read were subtracted from the amount its mint
  script was told. A script that caps, prices or signs the amount could be
  passed with a larger mint. Reading a coin now has no effect on a mint.
- **Some scripts were charged too little (consensus).** An output or path
  number of 2^64 or more was priced as a small one when the script ran, but
  not when its fee and the block's limit were worked out. Both now agree.
- **A script could stop a node on macOS and Windows.** Deeply nested
  conditions, which the rules allow up to 64 levels, used up the memory these
  systems give a thread: about 40 levels on macOS, and fewer than 64 on
  Windows. All 64 now fit. Linux was not affected with its usual settings.
- **Some cheap scripts took very long to price.** Blocks full of them could
  have held up every node. They are now priced 5 to 8 times faster. No charge
  changes.

Also fixed: when the mempool is full and drops transactions of a batch that was
just sent with `submitrawtxbatch`, the answer now says "mempool full" for those
transactions. It said that they were accepted.

Coming from 20.0.3 or older, read the notes of 20.1.3 below as well.

**Going back to 20.1.3 needs one start with `-reindex`**, as below for 20.0.3:
a node does not open the block index of a newer version.

**If a node stops with "Error loading block database" or "Error initializing
block database"**, start it once with `-reindex`, let it finish, then start it
as usual without it. It rebuilds the chain data from the blocks on disk and
does not change wallets. If it is interrupted, start with `-reindex` again.
`-reindex-chainstate`, which older versions also suggest here, may not be enough.

# Lotus 20.1.3: before you upgrade

No consensus change: which blocks and transactions are valid is the same as
in 20.0.3. **If you still run 20.0.2 or older, upgrade before 10,000,000 XPI
is staked.** From then on nodes from 20.0.3 on can vote, and enforce the
stakers' and the treasury's share of the coinbase; older nodes wait for
62,500,000,000 XPI.

For miners and pool operators:

- **A held block survives a crash.** When the pool finds a block too soon
  after the last one, it holds it, usually for up to about 23 seconds. A node
  that stopped in that time lost the block. It is now kept in
  `pool_held_blocks` in the network's data directory, and the pool holds it
  again after a restart.
- **All rigs that share a worker name keep their jobs.** The pool kept the 8
  newest jobs of a name, so larger farms under one name lost shares. A name
  now keeps all its jobs for their two minutes, within 64 MiB for the whole
  pool. Still give each rig its own name, for example `<address>.rig1`: its
  jobs are then safer when the pool is flooded, and you see each rig's
  figures.
- **No request limit per address.** The pool refused more than 240 requests a
  minute from one internet address, about 15 GPUs in one place. That limit is
  gone.
- **4,096 requests can wait, not 16.** A rush of miners after a new block was
  turned away. If your configuration sets `rpcworkqueue`, that value still
  applies; remove it to get the new default.
- **`last_share_time` says when a worker's last share arrived.** It is in
  `getpoolworker` and `/pool/stats?worker=`, and is left out until there is
  one.
- **The pool starts once the chain is loaded.** A node under load could stop
  with an error at startup.

For everyone:

- **Restoring a wallet never deletes one.** A restore onto a name already in
  use could delete the wallet that was there. A wallet name that goes through
  a missing folder, such as `missing/../name`, is now refused.
- **A new browser wallet.** The wallet page in the node can back up, restore
  and encrypt wallets, and opens them again after the node restarts.
- **Every address of a peer is tried over WebTransport.** Only the first was,
  so a peer set as `wt://` with an IPv6 and an IPv4 address could be missed.
- **A node on a freshly started computer behaves like any other.** It took
  "never" for "when the computer started", and for a while ignored a peer's
  first Avalanche poll.

**Going back to 20.0.3 needs one start with `-reindex`**: it does not open the
block index of a newer version. On mainnet this takes seconds today. Remove
`-reindex` afterwards. Unpaid work is kept. 20.0.3 ignores
`pool_held_blocks`: a block held at that moment is not sent, and the work in
it stays unpaid until later blocks pay it.

# Lotus 20.0.3: before you upgrade

No consensus change: which blocks and transactions are valid is the same as
in 20.0.0 to 20.0.2. **Upgrade every node before 10,000,000 XPI is staked.**
From then on an upgraded node can vote, and enforces the stakers' and the
treasury's share of the coinbase. A 20.0.2 node waits for 62,500,000,000 XPI.

- **Voting starts at 10,000,000 XPI staked.** The least total stake for an
  Avalanche quorum was 62,500,000,000 XPI and 1% of the issued supply, on
  mainnet and the public testnet. It is 10,000,000 XPI, and no share of the
  supply. The other conditions are unchanged, among them the least stake of
  100,000 XPI, its age of 5,040 blocks, and 8 nodes on mainnet and 15 on the
  public testnet.
- **The pool pays every miner in every block.** The built-in pool paid the
  oldest eighth of all unpaid work, so a miner whose work was recent waited.
  It now pays each miner for an eighth of its own unpaid work. When they do
  not all fit in the block, those with the most unpaid work are paid. Unpaid
  work is kept across the upgrade, and across a return to 20.0.2.
- **The pool's hash rate is measured over ten minutes.** `pool_hashrate` and
  `estimated_hashrate` read far too high when shares were rare. A worker now
  reads 0 until its second share.
- **Two index lookups at once no longer fail one of them.** The
  `/branches/*`, `/outputs/*`, `/explorer/*` and `/status` routes answered 503
  while another request or a block was using the index. They now wait.

# Lotus 20.0.2: before you upgrade

No consensus change. A 20.0.0 or 20.0.1 node stays compatible.

- **A pool worker can put a message in the block it finds.** A worker passes
  `message=` on `GET /pool/jobs` (third argument of `getminingjob`), at most
  1,024 bytes. If that worker's job finds the block, the text is written after
  the pool tag in the coinbase data. The coinbase limits are unchanged; to
  make room the pool defers at most 23 payouts to later blocks and pays the
  same total. A longer message is not written: the job is still issued and
  the reply says so (`message_included`, `message_room`).
- **A wallet from another network is refused instead of stopping the node.**
  `restorewallet` or `loadwallet` given a wallet that was last used on another
  network (for example a testnet backup on mainnet) aborted the node with
  `Assertion failed: (wtx.GetId() == wtxid)`. A version 7 transaction id
  includes the network's chain id, so the wallet's records had other ids
  there. The node now answers with an error naming both genesis blocks, and a
  wallet transaction record that is not stored under its own id is left out
  with the usual load warning. To use a key on another network, export and
  import the key, not the wallet file.

# Lotus 20.0.1: before you upgrade

- **A node started before the mainnet launch time now keeps its peers.**
  20.0.0 treated a peer whose clock read earlier than the genesis block's
  time (2026-12-21T20:50:00Z) as misbehaving. Until that time, that was every
  peer: a node started early disconnected from the seed, did not dial it
  again, and stayed without peers after launch until it was restarted. A
  20.0.0 node started after the launch time is not affected.
- **The Windows build compiles again.** The Lotus index service created its
  directory with a POSIX-only call.

# Lotus 20.0.0-preview.11: before you upgrade

- **Mainnet genesis is set.** Nonce `17503505717181416971`, id
  `00000000000079514549e150a0954d6345c16f71b8ce6989332eec5e3601d324`, time
  2026-12-21T20:50:00Z. A node now starts on mainnet; earlier previews
  refused to.
- macOS builds require macOS 13.3 or later.
- **SHRINCS folded into `CHECKDATASIG` / `CHECKDATAMULTISIG`**:
  - BIP 363 v0.2.0 SHRINCS verification moves from standalone opcodes to
    `CHECKDATASIG` (`0xbd`), `CHECKDATASIGVERIFY` (`0xc6`),
    `CHECKDATAMULTISIG` (`0xfd`), and `CHECKDATAMULTISIGVERIFY` (`0xfe`) as
    algorithms `7` (either), `8` (stateful only), and `9` (stateless only),
    with the BIP 363 context string fixed to empty and arbitrary-length
    messages up to `max_element_bytes`.
  - Deferred verification is preserved for SHRINCS under `CHECKDATASIGVERIFY`
    (`0xc6`) and `CHECKDATAMULTISIGVERIFY` (`0xfe`).
  - Bytes `0xfb` and `0xfc` are unassigned again (treated like the other
    unassigned success bytes: succeed unconditionally in blocks, refused by
    relay).
  - Pricing carries over with empty context (`V + ceil(5 * m / 1024)` per
    signature; `CHECKDATAMULTISIG` multiplies by `m` using the maximum
    signature bound across the `m` signatures). Non-constant algorithms keep
    `CHECKDATASIG`'s fallback price (`49,400` / `41,000`).
- **New opcode `SHA3_256` (`0x84`)**:
  - Computes FIPS 202 SHA3-256 (`bytes -> 32-byte digest`, padding
    `0x06..0x80`), priced identically to `KECCAK256` (`3 + 16` cost units per
    KiB of input).

# Lotus 20.0.0-preview.10: before you upgrade

`preview.8` and `preview.9` were tagged but never released: `preview.8`
stopped on a coherency-check bug in vendored `libmdbx` under concurrent
readers on layered filesystems, and `preview.9` passed all daemon unit and
functional suites before failing the embedded wallet payment-review browser
test because its pinned wallet page pre-dated byte-reversed standalone hash
text. This preview carries everything that was in them, plus the `libmdbx`
fix, the Snowstorm read-input update below, and the updated embedded wallet
page.

- Every node must upgrade, and the public testnet resets. Raising the
  BIP340 signature price from 210 to 320 cost units increases the consensus
  fee floor on existing transactions and rejects the earlier public testnet
  chain at block 201 (`bad-txns-fee-below-floor`). Nodes running preview.7
  or older will also be disconnected during the P2P handshake (protocol
  version 70018 below).
- New opcodes active at genesis:
  - CHECKSHRINCS (`0xfb`) and CHECKSHRINCSVERIFY (`0xfc`), BIP 363 v0.2.0
    (superseded by preview.11's SHRINCS fold into `CHECKDATASIG` /
    `CHECKDATAMULTISIG` algorithms 7–9).
  - CHECKDATAMULTISIG (`0xfd`) and CHECKDATAMULTISIGVERIFY (`0xfe`),
    supporting all `CHECKDATASIG` signature algorithms.
  - ML-DSA-87 as `CHECKDATASIG` / `CHECKDATASIGVERIFY` /
    `CHECKDATAMULTISIG` / `CHECKDATAMULTISIGVERIFY` algorithm `6` (FIPS 204).
- Verified opcode prices calibrated on dedicated quiet hardware
  (`c2d-highcpu-32`, AMD EPYC Milan, SMT off; all 415/415 measured rows
  pass with 0 below the 1.5x requirement):
  - Signatures (both plain and `VERIFY` forms): BIP340 `320` (was 210),
    secp256k1 ECDSA `330` (was 210), P-256 `870` (was 720), ML-DSA-44 `730`
    (was 650), ML-DSA-65 `1,150`, ML-DSA-87 `2,000` (Ed25519 `49,400` /
    `41,000` and SHRINCS unchanged).
  - `BLS_PAIRING_CHECK` (`0xf8`): `3,600 + 2,600 * k` (was `3,500 + 2,500 * k`;
    `BLS_G1_MSM` unchanged at `300 + 1,300 * k`).
  - `MODEXP` (`0xf9`): quadratic limb factor raised from `6` to `8`.
  - `POPCOUNT` (`0x97`): optimized with 64-bit SWAR over 8-byte chunks and
    priced at `{1, 6, 0}` (6 cost units per KiB, replacing `{1, 1, 1}`).
  - `ROLL` (`0x7e`): linear depth surcharge `depth / 32` under approved
    pricing in both static analysis and runtime metering (0 for depth < 32).
  - Static size analysis (`SizePass`): replaced flat stack copies with a
    linear-time persistent 32-ary `SizeStack` (zero consensus change).
- P2P `VERSION` handshake genesis check (`PROTOCOL_VERSION` and
  `MIN_PEER_PROTO_VERSION` bumped to `70018`): every P2P `VERSION` payload
  now carries the active chain's 32-byte genesis block hash immediately
  after `extraEntropy`, strictly inside the encrypted P2P `VERSION`
  payload (zero bytes changed outside TLS). Peers advertising an older
  protocol version or a missing, truncated, or mismatched genesis hash are
  disconnected cleanly before `VERACK`.
- Standalone hash text order restored: standalone 32-byte hash identifiers
  in text forms (RPC, REST, Chronik URLs and Proto3 JSON, wallet, CLI, and
  logs) are byte-reversed again; digest-order text from `preview.7` is no
  longer accepted, while binary wire and on-disk forms stay unchanged (see
  the detailed note below).
- Mining pool vardiff tightening allows up to 4x tightening per share on
  non-regtest bursts.
- Snowstorm read inputs: a transaction reading a coin is accepted while a
  frozen batch spends that coin, so an oracle coin can be read until the
  block that replaces it.
- Vendored `libmdbx` coherency check: fixed reversed `ptr_dist` arguments
  in `coherency_check()` so concurrent readers verify root-page transaction
  ids and retry cleanly on layered filesystems.
- Mainnet symbolic genesis transactions are restored to Satoshi's 2009
  genesis key (symbolic only, adding nothing to the UTXO set or supply;
  mainnet's genesis nonce and id are still not set, so mainnet cannot be
  started yet).

# Lotus 20.0.0-preview.7: before you upgrade

preview.6 was tagged but never released: its release builds stopped on a
test tool that GCC does not compile. This preview carries everything that
was in it, and more.

- Every node must be upgraded: this preview changes consensus rules since
  preview.5 (the two below, the new opcodes and read inputs). A node of
  this version and a node of preview.5 or older can disagree on whether a
  block is valid once a transaction that uses any of them is mined. The
  public testnet is not reset: its chain, genesis and balances stay as
  they are, and a node of this version syncs it from genesis with full
  validation. No transaction on the public testnet uses any of them.
- STATEVERIFY's cost. The static cost pass now follows STATEVERIFY (`0xed`,
  `Hash32 ->`): it pops the 32-byte root at the size it tracked for it and
  pushes nothing, so the instructions after it keep their tracked sizes.
  Before, the pass lost track of the stack there and charged STATEVERIFY
  and everything after it as if every item were 8,192 bytes. Every script
  with a STATEVERIFY now costs less (details below). No script on the
  public testnet has ever used STATEVERIFY.
- The signature rule. Every signature opcode now comes in two forms.
  CHECKSIG, CHECKDATASIG and CHECKMULTISIG push true or false: a signature
  that does not verify, of any size, the empty one included, pushes false
  and the script goes on. CHECKSIGVERIFY and the two new opcodes
  CHECKMULTISIGVERIFY (`c5`) and CHECKDATASIGVERIFY (`c6`) push nothing and
  fail the script on such a signature; their checks are left to the
  block's batch (BIP340, Ed25519) or verified in parallel (ECDSA). A
  malformed key, algorithm, message width, count or bitfield is still a
  script error under both forms. CHECKMULTISIG no longer treats 64 zero
  bytes as an abstaining signer: the abstain value is removed, and 64 zero
  bytes are a signature that does not verify. Prices per signature: BIP340
  210 in both forms; secp256k1 ECDSA 210 in both forms; P-256 720 in both
  forms (up from 620); Ed25519 49,400 under CHECKDATASIG and 41,000 under
  CHECKDATASIGVERIFY. Each price covers a deferred check alone in its
  batch. Every script on the public testnet is a key-hash payment ending
  in CHECKSIG, whose result and price are unchanged.
- New opcodes. Each byte below was reserved before, so a script that used
  it could not be spent; it now has a meaning:
  - SLICE (`0x95`), SPLICE (`0x96`) and SMT_ROOT (`0xc7`).
  - WOTS_PK (`0xb5`) and TWEAK_MERKLE (`0xb6`).
  - POPCOUNT (`0x97`) and KECCAK256 (`0xb7`, Ethereum's Keccak-256).
  - BLS_G1_MSM (`0xf7`) and BLS_PAIRING_CHECK (`0xf8`), BLS12-381 on the
    vendored blst.
  - MULMOD (`0x83`), MODEXP (`0xf9`) and MODINV (`0xfa`).
  - CHECKDATASIG and CHECKDATASIGVERIFY take algorithm 4 (ML-DSA-44) and
    5 (ML-DSA-65), FIPS 204 on the vendored pq-crystals code.

  Their prices are provisional: they come from timings on a loaded
  machine, and they will change after a clean measurement. Do not build
  anything that depends on what these opcodes cost today.
- Read inputs (input kind `05`). A transaction may name coins it reads
  without spending them: TXREADCOUNT (`0x85`) and READCOIN (`0x86`) see
  them, they count toward the 256-input cap and pay by their bytes, and
  signature modes 01 and 02 commit to them. Transactions without reads
  keep their bytes, identities and signatures. Chronik records reads as
  selector 7.
- Relay and mining refuse a script that reaches an unassigned opcode byte
  (`reserved-opcode`). A block that holds one stays valid.
- Pool miners will notice:
  - `GET /pool/jobs?longpoll=1` takes `since_tip=<block id>` and answers at
    once when the tip is already another block; a malformed `since_tip`
    gets the current job at once. `timeout_ms` is now at most 30,000 (it
    was 60,000), with up to 10% jitter. Long polls no longer use the HTTP
    work queue: at most `-poolmaxlongpoll` (default 4,096) wait at once, and
    past that a long poll gets the current job at once with the header
    `X-Pool-Longpoll: busy`.
  - Each address may make 240 pool requests a minute; past that the answer
    is HTTP 429 with `code: retry` and `Retry-After`. Behind a reverse
    proxy, serve the pool from a `-publicbind` listener (which now serves
    `/pool/jobs`, `/pool/submit` and `/pool/stats`) and set `-trustedproxy`,
    so each miner is counted by its own address and not the proxy's.
  - A job request can be answered `code: retry` (wait and ask again, not an
    error). A job takes 64 shares; past that, ask for a new job. Every job
    has its own header, so a hash is credited once.
  - `POST /pool/submit` refuses a body larger than 4 KiB with HTTP 413
    (`body-too-large`); a share's fields may also be sent in the query
    string with no body. The embedded wallet's browser miner handles all
    of these.
- Mainnet's seed is `mainnet.lotus.net`. Mainnet's genesis block restores
  its two symbolic transactions: the coinbase carries `"In the beginning was
  the Logos"`, pushes the Lotus Legacy mainnet genesis id, and pays 50 coins
  to Satoshi's 2009 genesis key; a second version 1 transaction spends
  Bitcoin's genesis coinbase output back to Satoshi's key (`"Returned to
  sender"`). Both transactions are symbolic only and add nothing to the coin
  set or supply. Testnet and regtest genesis blocks are unchanged. Mainnet
  still cannot be started: its genesis nonce and id are not yet set.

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
- Lotus accepts only WebSocket P2P: `-p2prawlisten` defaults to 0 and
  cannot be enabled. `-p2pwslisten` must remain enabled when listening;
  public Chronik and P2P can share the HTTP listener.
- New `-p2prequiretls` (default 0) refuses WebSocket peers that did not use
  TLS, or that a `-trustedproxy` does not vouch for (`X-Forwarded-Proto`,
  PROXY v2 SSL TLV).
- `-onlynet=wss` (WebSocket over TLS) applies to manual connections
  (`-addnode`, `-connect`) too, and allows no unencrypted `ws://` dials.

Estimated network size
----------------------

The node estimates how many nodes speak the new `netsize` message (service
bit `NODE_NETWORK_SIZE`), from the smallest per-block ids nodes relay for
recent blocks. It is shown as `estimated_network_size` and
`estimated_network_size_blocks` in `getnetworkinfo` and as
`fullnode_estimated_network_size` and
`fullnode_estimated_network_size_blocks` in `/metrics`. It is informational
only: a peer can inflate it by trying many keys, and nothing in the node acts
on it. The node keeps the key for it in `<datadir>/netsize_key`. See
`doc/p2p-network-size.md`.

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

Lotus:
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
- The block size limit is a consensus rule computed from the chain. A block
  may declare at most 4 times the median size of the previous 5,040 blocks
  on its own chain, and never less than 32,000,000 bytes. The median is the
  lower of the two middle sizes. The median is always over 5,040 values:
  on a chain younger than 5,040 blocks each missing block counts as size 0,
  so the limit cannot rise before height 2,521. A header that declares
  more is refused before the block is fetched, with reject reason
  `bad-blk-size` and a log line that gives the declared size and the limit.
  The signature-check limit of a block is one check per 141 bytes of the
  same limit.
- `-excessiveblocksize` and `-adaptiveblocksize` are removed and make the
  node fail at startup: the limit is not a node setting. `-blockmaxsize`
  remains, as the largest block this node builds; without it the node builds
  up to the limit. The `getexcessiveblock` RPC is removed, and the user agent
  no longer carries an `EB` comment.
- `getblockchaininfo` and `getmininginfo` report `block_size_limit` (the
  largest size the next block may declare), `block_size_median` and
  `block_size_window`. `getblocktemplate` reports the same limit as
  `sizelimit`, and `sigchecklimit` follows from it. Chronik's `/status`
  reports it as `block_size_limit` (`limit`, `median`, `window`, `height`).
  Two metrics follow the tip: `block_size_limit_bytes` and
  `block_size_median_bytes`.
- A block holds at most 33,554,432 transactions (`MAX_BLOCK_TRANSACTIONS`).
- Peer-to-peer message lengths are 64-bit, so that a block of any size the
  block size rule allows can be sent. The message header is 28 bytes (the
  payload length is 8 bytes, little-endian), and the WebTransport frame
  length is 8 bytes. A node of this version cannot talk to an earlier one.
  Messages a node did not ask for are still limited to 2 MiB. With RPC
  credentials an HTTP request body has no size limit, so `submitblock`
  takes any block. Chronik's size bounds are 64-bit as well.
- Regtest only: `-regtestblocksizefloor` and `-regtestblocksizewindow` set
  the floor and the window of the block size rule for tests. Every node of a
  test network needs the same values.
- Sums of amounts are reported exactly past 64 bits. One amount is at most
  2^62 atoms, but the coins of the chain together, or the outputs of one
  block, can hold more than 2^63. The node keeps these sums in 128 bits and
  reports each as a JSON string holding a decimal number, in the same unit
  and with the same decimals as an amount, instead of a JSON number:
  `gettxoutsetinfo` (`total_amount`, `total_unspendable_amount` and every
  amount under `block_info`), `getblockstats` (`total_out`, `totalfee`) and
  `scantxoutset` (`total_amount`). `gettxoutsetinfo` and `getblockstats` no
  longer fail when a sum passes the range of an amount. Chronik's `BlockInfo`
  reports `sum_input_sats`, `sum_coinbase_output_sats`,
  `sum_normal_output_sats` and `sum_burned_sats` as decimal strings in atoms,
  in fields 15 to 18; fields 10 to 13, the 64-bit forms, are gone. An
  existing `-coinstatsindex` database is rebuilt with `-reindex`.
- `gettxout`, `scantxoutset` and `listunspent` report `expiryheight` for a
  confirmed coin: the height from which the coin is no longer protected by its
  script. It is read from the node's record of the coin.
- Chronik reports the same height as `expiry_height` wherever it returns an
  unspent confirmed coin (`/script/:type/:payload/utxos`, `/branches/utxos`,
  `/branches/outputs`, `/outputs/:txid/:index` and the explorer output lists),
  and `GET /status` publishes `coin_lifespan`: the tip height, the target block
  interval and the minimum and maximum lifespan in blocks. The rent that buys
  blocks beyond the minimum is `rent_atoms_per_block_q32` of the same reply.
- Chronik gives every transaction and coin a `tx_status`: unconfirmed (in
  the mempool), frozen (in the mempool and a member of a complete frozen
  Snowstorm layer on the node's current tip) or confirmed (in a block). It is
  on `Tx`, `ScriptUtxo` and `Utxo` of the core routes and on every output
  record of the confirmed index, read when the reply is built; a node with
  Snowstorm off for its tip reports nothing frozen. `is_final` keeps its
  Avalanche meaning.
- Chronik's WebSocket sends `TX_STATUS_CHANGED` (`TxMsgType` 5) to the
  subscribers of a transaction (its txid, its scripts and branch or asset
  groups, all transactions) when the transaction, still in the mempool,
  becomes frozen, or stops being frozen because a new tip dropped its layer;
  `MsgTx.tx_status` (field 4) is the new status. A transaction mined while
  frozen gets `TX_CONFIRMED` only. Events can be missed, for example across
  a reconnection: a client reloads `tx_status` over HTTP.
- Chronik lists at most 10,000 coins in a response.
  `/script/:type/:payload/utxos` and `/token-id/:token_id/utxos` take
  `?page=` (from 0) and `?page_size=` (1 to 10,000) and then report
  `num_pages` (field 3 of `ScriptUtxos`, field 2 of `Utxos`). A page is cut
  from the confirmed coins followed by the mempool coins, and leaves out a
  confirmed coin that a mempool transaction spends, so it may hold fewer
  than `page_size`. A request without those parameters is answered as
  before while the coins fit in one page; past that it is refused with a
  400 that names the parameters. `/script/batch/utxos` is refused with a 400
  once its scripts hold more than 10,000 coins together.
- `/branches/utxos` and `/branches/outputs` report the mempool. The first
  page (a request without a cursor) lists in `unconfirmed_items`, all of
  them and in outpoint order, the mempool outputs that match the filter, in
  the same record shape with no `creation`. Cursors and the snapshot token
  cover the confirmed `items` alone, which the mempool does not change. A
  coin a mempool transaction spends, confirmed or not, carries
  `unconfirmed_spend` with that transaction, its input and its status; a
  wallet must not spend it again.
- Chronik reports an expired spend as such. From a coin's expiry height
  anyone may spend it with an input that names the coin and carries no
  witness. The coin's record names the transaction and input that took it and
  sets `spend.expired`; the taking transaction's input list gives the input
  the kind `expired_spend` (`flags` 6) with the coin it took; and `TxInput`
  on the transaction routes sets `expired_spend`. A spend by the coin's own
  script is reported as before.
- Standalone hash identifiers in text forms are byte-reversed again.
  `20.0.0-preview.7` shipped digest-order text hex; this release restores the
  reversed byte order everywhere a standalone hash is written or accepted as
  text: block ids, transaction ids and hashes, token ids, proof and delegation
  ids, and state and Merkle roots across JSON-RPC results and arguments, REST
  paths and results, Chronik URL paths, Proto3 JSON (`Accept: application/json`
  and `Content-Type: application/json`), WebSocket string subscriptions, the
  wallet, `lotus-cli`, `lotus-tx`, structured and text log fields, error
  messages, and `decodepsbt`. The digest-order text form from `preview.7` is
  no longer accepted: it parses to a different hash, and lookups with it
  answer "not found". Binary forms are unchanged and keep raw digest bytes:
  protobuf `bytes` payloads, network messages, on-disk storage, serialized
  transactions and blocks, raw hex of whole structures (`scriptPubKey.hex`,
  raw tx/block hex, PSBT maps), keys, signatures, push data, and `xpi1...`
  addresses.
- Chain work and proof-of-work targets and limits remain numbers written in
  hex with the most significant digit first (`chainwork`, `getblocktemplate`
  `target`, pool `share_target` / `network_target` / `target`, and
  `-minimumchainwork`), so a block hash and its target read the same way.
- `getblock`, `getrawtransaction`, `decoderawtransaction` and `gettxout` show
  each version 7 output's own fields in an `output` object: `flags`, `value`
  in atoms as an integer, `has_token` and `token_id`, `is_burn`, `has_state`
  and `state_root`, the `branches` and the `paths`. `gettxout` shows it for
  every coin; a coin in the inherited format has `is_legacy`, `value` and
  `legacy_script`. The existing fields are unchanged.
- The built-in mining pool keeps each job for two minutes after handing it
  out, and each worker's eight newest jobs, in place of 64 jobs shared by all
  workers, so a share for a job handed out moments ago is no longer rejected
  `job-not-found` when workers are many. A job is its worker's alone, and a
  share for a job whose parent is no longer the tip is rejected
  `job-not-found`. A share is judged against, and weighs, the share target
  its job was handed out with, so a share in flight when the worker's target
  tightened is still a share; a job's share target is never harder than the
  network target. Every job's coinbase names the job and a salt drawn when
  the node starts, so no two jobs have the same header, before a restart or
  after, and a hash is credited once (`duplicate-share`). A share's time may
  be from its job's time to 60 seconds after it (`time-out-of-range`
  otherwise), and a job's time follows the node's clock, back as well as
  forward. A job takes 64 shares, and is counted with room for them, so
  shares never push jobs out of memory; past 64 a share for it is rejected
  `job-not-found` and the miner asks for a new job. A worker is kept while
  it has a kept job, keeping its unpaid shares when it is forgotten; at most
  16,384 workers with ids of at most 128 bytes are kept, and a share never
  makes a worker. A job asked for without work never takes the place of a
  worker, or of a job, of a worker with an accepted share: when there is no
  room the request is answered `code: retry`. Among workers without an
  accepted share, room is made at the expense of the address with the most
  of them, so worker names made up under one address take the places of its
  own workers only. `active_workers` and
  `pool_hashrate` count the workers kept. A share that is a block the node
  takes at once is answered `block_found`: before, the thread that looks at
  held blocks every second could submit it first, and the worker was told
  only of a share. See doc/mining-pool.md.
- `POST /pool/submit` refuses a body larger than 4 KiB with HTTP 413
  (`body-too-large`) before parsing it, and with no body takes the share's
  fields from the query string, as the browser wallet sends them.
- `GET /pool/jobs?longpoll=1` takes `since_tip=<block id>` and answers at
  once when the tip is already another block (a malformed value gets the
  current job at once). `timeout_ms` is clamped to 10..30,000 ms and
  jittered by up to 10%. Waiting long polls no longer count against
  `-rpcworkqueue` and `-rpcthreads`; `-poolmaxlongpoll` (default 4,096)
  bounds them, and past it a long poll gets the current job at once with
  `X-Pool-Longpoll: busy`. A long poll woken by shutdown is answered 503
  with `code: unavailable`. Long-poll waiters register and leave in
  constant time and their wake condition is never checked under the
  waiter's lock. See doc/mining-pool.md.
- A WebSocket peer's frames are decoded about one message at a time. Before,
  one read decoded every frame it held, so a peer (even before the version
  handshake) could pack thousands of small compressed frames, each expanding
  to a whole message, into one packet and make the node allocate gigabytes.
- A WebSocket peer that sends pings without reading our replies gets one
  pong waiting to be sent, not one per ping: the answer to its latest ping
  goes out once the previous pong has (RFC 6455 allows this). Before, each
  ping queued a pong without limit.
- A `getshorttx` request that names the same short id more than once is
  answered with that transaction once. Before, one small request repeating
  a short id could make the node serialize and queue the same transaction
  thousands of times.
- A `getshorttx` request for the live mempool is answered only under a
  relay epoch, from the relay index, at the cost of the request. A request
  without one is no longer answered from a copy of the whole mempool, which
  any peer could make the node build, sort and hash for every message. This
  node never sends such requests.
- A peer has at most 128 `netsize` claims checked per tip; more are ignored,
  without penalty, until the tip changes. Before, a peer could make keys and
  send its claims for a block largest id first, so that each was checked
  (four curve multiplications on the message handler) and passed on to
  every peer.
- Installing a fast-sync pivot, loading a UTXO snapshot (`loadtxoutset`) and
  peeling a block back during fast sync took time growing with the square of
  the number of coins: each coin added was compared with every coin already
  held, about 77 seconds at 100,000 coins and hours at a million. Coins are
  now found through an index, so the same work takes about 3 seconds at a
  million coins, and a peel step about 10 seconds. The roots computed are
  unchanged.
- A fresh node syncs from its seed when the seed is the only node it can
  find. A seed name with no seeder records (as `testnet.lotus.net`) is now
  kept as the node's address and dialed as an ordinary outbound peer, which
  syncs from it and asks it for addresses. Before, the node only fetched
  addresses from it and left; a seed with none to give left the node with
  no peer and no blocks, and `addnode=testnet.lotus.net:11605` was needed.
  A node that reaches itself at such a name (the seed itself) does not dial
  it again.
- Mainnet names its seed: `mainnet.lotus.net`, a plain host name like
  `testnet.lotus.net`, dialed as the node it names on mainnet's default
  port. The genesis block's nonce and id are still unset, so the node
  still refuses to start on mainnet.
- The `rtt` object of `getblocktemplate` and `getrawunsolvedblock` is
  computed for the node's own clock (`gettime`'s `local`), the clock the
  real time target policy reads receive times from, instead of the
  adjusted time. `rtt.nodetime` changes accordingly. With a time offset
  from peers the reported `nexttarget` no longer differs from the target
  the policy holds the block to.
- A node serving fast sync (`-serveutxoshards`, on by default) answers
  `getutxoshard`, `getutxoroots` and `getblockundo` by walking its UTXO tree
  to what the reply carries: a shard's own coins and the path to it, the 256
  shard roots, or each coin the block spent. Before, every such request
  copied, sorted and re-indexed the whole coin set on the message handler,
  holding the lock that block states are changed under: about 8 ms per
  shard at 10,000 coins and a second at a million, so one peer within its
  request allowance could stall the node from a few thousand coins on. A
  shard now takes about 3 ms at a million coins, a roots or undo reply well
  under a millisecond, and the replies are byte for byte what they were. A
  kept `utxoroots` reply is now sent before the block's state is looked for,
  and a block's body is read for `getblockundo` without holding `cs_main`.
- A compressed WebTransport (QUIC) message stops decoding as soon as it
  passes the peer's message limit. Before, the rest of the frame was still
  decoded and thrown away, so a peer, even before the version handshake,
  could send a frame of a megabyte that expanded to tens of gigabytes and
  hold the network thread for as long as that took. The WebSocket and
  WebTransport decoders now share one bounded decoder.
- A WebTransport session's receive bound no longer wraps when the peer may
  send an unbounded solicited reply (a block whose size only its header
  bounds). Before, the bound wrapped to about 40 MiB, and a peer sending a
  larger block the node had asked for was disconnected.
- An inbound WebTransport connection must open its session (the CONNECT
  and the five class streams) within the QUIC handshake timeout (10 s) of
  finishing TLS, or it is closed. Before, such a connection never reached
  the node's peer limits, kept itself open with QUIC PINGs, and held one of
  the 256 inbound WebTransport slots forever, so 16 addresses could fill
  them all.
- Bytes a peer sends on a closed WebTransport session's CONNECT stream are
  no longer buffered while the session lingers before the connection
  closes.
- `getshorttx` replies are queued as the peer reads them: once its send
  buffer is full the rest wait, and the peer's next message is read after
  they are all queued, as for `getdata`. Before, one request of 32 KiB
  naming 4,096 large mempool transactions queued all of them (hundreds of
  megabytes) at once. Every transaction is still sent, once and in request
  order.
- An inbound peer's 128 `netsize` claim checks per tip are its network
  group's, and are not returned when it disconnects. Before, each connection
  had its own, so reconnecting, or opening several connections, gave a peer
  128 more each time.
- The scheme a request was made with (which the wallet web app checks for
  its origin policy and to allow a login only over HTTPS or loopback)
  follows `X-Forwarded-Proto` only from a trusted proxy that speaks the HTTP
  itself, as the P2P WebSocket TLS check does, and honours a trusted
  proxy's PROXY header TLS flag. Before, a client whose address a trusted
  L4 proxy forwarded could claim https.
- Consensus change; every node must be upgraded. The static cost of a script
  now follows STATEVERIFY (`0xed`, `Hash32 ->`): its root is charged at the
  size the cost pass tracked for it (32 bytes when it comes from STATEHASH
  or a 32-byte push) and nothing is pushed, so the instructions after it
  keep their tracked sizes. Before, the pass lost track of the stack at
  STATEVERIFY and charged it and every instruction after it as if every
  item were 8,192 bytes: 81 cost units each under the approved schedule
  instead of about 2. Every script with a STATEVERIFY, which is every state
  contract the compiler writes, now costs less, so its transaction's cost,
  fee floor and block cost change. A node of this version and one of an
  earlier version price such transactions differently and can disagree on
  whether a block is valid. Scripts without STATEVERIFY cost what they did,
  so a chain on which no script has used STATEVERIFY continues without a
  reset once its nodes are upgraded. The public testnet is such a chain: a
  node of this version synced it from genesis with full validation (116
  blocks, three ordinary transactions, every input a single-key spend) and
  rejected no block.
- An RPC or HTTP request that reads the published tip's UTXO tree no longer
  stops the node when the tree store flushes twice while it reads. The
  published tree holds the store's view of its nodes for up to eight
  flushes that delete nodes; a request still reading after that fails on its
  own with an error saying its tree is older than the node keeps, and the
  node runs on. A node missing from a tree nobody holds is still a store
  failure, and the node still stops.
- `dumpwallet` now writes the native multisig addresses a wallet watches
  (`addmultisigaddress` with the native type), and `importwallet` watches
  them again. A wallet restored from a dump used to lose them: it showed none
  of their coins and could not sign for them.
- `importaddress` and `importmulti` refuse a native address with
  `RPC_INVALID_ADDRESS_OR_KEY` and a message that says so. They used to fail
  with a generic error (`importmulti`: "Missing required fields").
- Snowstorm collision repair no longer gives up on a transaction for the
  rest of the tip because one donor did not have it, sent another body, or
  was refused for hold room. Only an invalid body or a lasting refusal keeps
  the transaction from being fetched again; a later repair fetches it from
  another peer.
- `loadtxoutset` refuses a snapshot with an output no transaction can
  create while it reads the coins, and any failure while it loads a
  snapshot now removes the half-built snapshot chainstate. Before, such a
  snapshot failed later with an error and left `chainstate_snapshot/` on
  disk.
- `CHECKDATASIG` with a P-256 key whose x coordinate is not on the curve
  now fails the script as a malformed key, decided by the node itself,
  instead of as an operational error from the crypto library. Which scripts
  and blocks are valid does not change: the script failed either way.
- `CHECKDATASIG` follows the signature rule described at the top of these
  notes: a malformed key is a script error, and a signature that does not
  verify pushes false; CHECKDATASIGVERIFY (c6) fails on it instead.
- `dumpwallet` fails, and removes the file, when the dump could not be
  written whole (for example on a full disk); it used to report success
  with a truncated dump. `importwallet` imports what it can read and then
  fails, saying how many lines were neither a key nor a script, or that
  the file could not be read to its end; it used to skip such lines and
  report success.
- A wallet backup (`backupwallet`) that fails no longer leaves an empty or
  partial file at its destination. A file that was there before is left
  as it was.
- A block that connects while a Snowstorm mempool capture is due (after the
  journal of mempool changes overflowed) keeps the frozen batches it leaves,
  as any other block of the first batches does. Before, the capture's reset
  kept nothing, and those batches were voted again.
- A Snowstorm drop of a frozen body's mempool conflicts that was still
  queued when the tip changed and came back now does nothing. Before, it
  could remove the conflict and move the body into the mempool, though the
  body was no longer frozen.
- WebTransport (HTTP/3) request headers are bounded as HTTP/2's are: 16384
  bytes, counted as name + value + 32 bytes per field, and advertised in
  SETTINGS. A larger request gets 431. Before, the number of header fields
  was unbounded.
- A full WebTransport admission table (4,096 recent sources) refuses a new
  unvalidated source after one look instead of walking the table on the
  QUIC thread for every Initial, about 260 us each, which a few thousand
  spoofed packets a second could keep busy.
- A seed given as a public address (through `-overridednsseed`) is dialed as
  an ordinary outbound peer, as a seed name with no seeder records is, so a
  fresh node syncs from it even when it is the only node. A seed address the
  address book cannot keep (loopback, a private network) is still only asked
  for addresses.
- A job request is answered `code: retry` when the bits of the block
  template give no proof-of-work target. Before, the pool went on with a
  network target of zero. The bits come from the tip's header, so this is
  not expected to happen.
- The built-in mining pool submits a held block from a thread of its own.
  Before, the node's scheduler thread submitted it, and submitting a block
  can wait for that thread to deliver the node's queued notifications: with
  more than ten queued, the node stopped there for good, with `cs_main` free
  but no block or transaction notification delivered again.
- Fast sync's reverse peel checks the coinbase coins waiting with the state
  of the block it peels against that block's coinbase. Before, it checked
  them only when it peeled the next block up and the block below was stored
  on disk, so a node that had not stored it took them unchecked.
- Fast sync's reverse peel checks what a block's scripts cost in total
  against the block's budget, and every output against the dust limit, with
  the code that connecting a block uses. Before, a peeled block was not
  held to either rule.
- A fast-sync pivot with less work than the active chain's tip, or one
  marked invalid, is refused before the node's coins are replaced.
- A fast-sync pivot that Avalanche has not finalized is refused unless 100
  headers are above it on the best header chain and outbound peers of three
  network groups hold it. `setfastsyncpivot` and `syncutxoshardswarm` both
  apply this, and `setfastsyncpivot` with a block hash alone is no longer
  exempt from the pivot checks. Regtest, where a block costs no work, is
  not held to the burial.
- A node serving fast sync derives the state of an old block it is asked
  for from the nearest block above it whose state it holds. Before, it
  started from the tip each time, so a peer asking for the blocks below the
  tip one after the other, each lower than the last, made work and memory
  grow with the square of how far down it went: 0.6 seconds and 11 MB
  for 250 blocks of 200 outputs each, held until the tree was next written.
- Each block a node serving fast sync undoes to reach the state a peer
  asked for counts against that peer's 512 requests a second as a request
  does. Before, one request could have 50 blocks undone, and a peer walking
  down the chain 50 blocks at a time and starting again kept the node at
  it: five seconds of such requests, over blocks of 200 outputs, took the
  node 45 seconds to work through.
- A failure of the UTXO tree store while the node answers `getutxoroots`,
  `getutxoshard` or `getblockundo` stops the node, as such a failure does
  elsewhere, instead of being logged while the node runs on. This holds
  also for a node found missing while the store has let go of a view kept
  for a slow reader, which fails only the request of an RPC: these
  requests read under the lock that flushes take and read no such kept
  view, so for them a missing node means a damaged store. A request for a
  block whose state the node does not hold is still answered as before.
