# Estimated network size (`netsize`)

Source: `src/net/netsize.*` (key, id, proof), `src/net/netsize_gossip.*`
(window, relay, estimate). The protocol text is in the spec repository's
`docs/lotus/peering.md`.

## Message

- Feature: service bit `NODE_NETWORK_SIZE` (bit 29) in `version`. A node
  sends `netsize` only to full-relay peers that set the bit (never on
  block-relay-only or feeler connections). p2p-lotus message id 60.
- Payload, 162 bytes: `block` (32, digest order), `pubkey` (33,
  compressed), `gamma` (33, compressed), `c` (32), `s` (32).
- `TH(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)`.
  `H` = the first `0x02 || TH("LotusNetSize/H", pk || block || i)` (one-byte
  `i` from 0) that is a point; `gamma = sk*H`; `(c, s)` proves
  `log_G(pk) = log_H(gamma)` (Chaum-Pedersen): `k = TH("LotusNetSize/nonce",
  sk || H || j)`, `c = TH("LotusNetSize/challenge", pk || H || gamma || k*G ||
  k*H)` in `[1, n-1]` (not reduced), `s = k + c*sk mod n`. Valid when `pk`,
  `gamma` are compressed points, `c`, `s` in `[1, n-1]`, and `c` equals the
  challenge over `s*G - c*pk` and `s*H - c*gamma` (neither at infinity).
- Id: `TH("LotusNetSize/id", gamma)` as a big-endian 256-bit number, computed
  by the receiver. Fixed by the key and the block: the holder cannot choose it.
- The key is the node's own, made on first start in `<datadir>/netsize_key`
  (hex, mode 0600) and used for nothing else.

## Handling

- Window: the last 64 blocks of the active chain; per block the smallest
  valid claim seen. The window starts at the chain the node has when it
  starts, before any peer connects. A claim for a block outside it is held
  unchecked, up to 64 a peer (oldest dropped first), and taken if the block
  enters the window; otherwise it is dropped silently.
- A claim that is not smaller than the block's minimum is ignored without
  penalty and not checked. A smaller one with a bad proof is misbehaviour.
- A node forwards improvements only: a minimum goes to a peer only when it
  is smaller than what that peer is known to hold for the block, never back
  to its sender. Claims for the tip go out with the next block, so peers
  have the block when they arrive. A node claims each block that enters its
  window, and sends a new peer the window's minima. Only a node that runs
  Snowstorm and listens claims (any node relays): the estimate counts the
  nodes a Snowstorm node could poll, not wallets or nodes behind -listen=0.
  A listening node behind a NAT is still counted.
- Bounds: 64 claims; at most 64 ids per peer. Claims are accepted from
  inbound and outbound full-relay peers.

## Purpose and use

The estimate uses the covered window blocks at least 3 below the tip. A
block is covered when it entered the window while a peer was connected, or
a peer has sent a claim for it since: its minimum is then the network's,
not the node's own. With fewer than 16 covered blocks, or covered blocks no
more than half of the settled ones, there is none, so a node alone, or one
whose window filled while it had no peer, has no estimate rather than an
estimate of about one. For the median minimum `m` it is `ln 2 / -ln(1 - m)`.
Every reader (the metric, `getnetworkinfo`, Snowstorm) reads this one
estimate. It
is shown as `fullnode_estimated_network_size` (absent while unknown) and
`fullnode_estimated_network_size_blocks` ([metrics](metrics.md)), and as
`estimated_network_size` (null while unknown) and
`estimated_network_size_blocks` in `getnetworkinfo`. No consensus rule reads
it.

Snowstorm reads it for one decision (contract v5.44, the owner's decision of
2026-12-13). A node with fewer pollable peers than its sample size K opens
rounds only when those peers and itself are about the whole network:
`(n + 1) * 3/2 >= E`, for `n` peers polled and the estimate `E` sampled as
the tip arrived (`may_freeze`, `src/snowstorm/include/snowstorm/v2/evidence.h`),
compared unrounded. The host asks for the estimate of the tip's height, so
the blocks behind it are that tip's settled blocks whether or not the
gossip has processed the tip yet. With no estimate, or one they do not cover, the node is off for the tip:
ordinary relay and ordinary block templates. Within a tip, a drop below K to
peers that do not cover the tip's estimate pauses rounds until they do, and
exclusive relay with them: what reconciliation would have spread is
announced ordinarily at once. At K
or more the estimate is not consulted. It never changes the sample size and
never stops polling a node that has K peers; it is sampled once per tip, so
every round of a tip uses one value.

Intended, not implemented: a node may use it to raise its Snowstorm sample
size above the default on a large network, up to 63. It must not use it to
lower the sample size.

## Attacks and limits

- Inflating: a peer that tries many keys sends small ids. Each attempt
  costs about 32 us on one core (key generation, hash-to-curve, point
  multiplication), about 15 times a hash of a stepped public key. Inflating
  by F on T nodes takes about F*T attempts per block: 0.32 CPU-seconds for
  T = 1,000, F = 10.
- Deflating: a peer can withhold its own ids (the estimate tends to the
  honest count) but cannot suppress honest ones, since every honest node
  relays the smallest valid claim it has seen. Suppression needs a full
  eclipse; Snowstorm polls only outbound peers. Accepting claims from
  inbound peers is safe: an extra claim can only lower a minimum.
- Against the Snowstorm gate: inflating the estimate only stops a network
  smaller than K from freezing, so its nodes fall back to ordinary relay and
  mining (liveness, not safety); a node with K peers is unaffected.
  Deflating it, to let a part of a network freeze as if it were the whole,
  needs the eclipse above.
- The gate's factor 3/2 against the estimate's spread (exact simulation of
  the estimator, 3,000 to 4,000 trials a case): a whole small network is
  gated on about 2% of tips with a full 61-block window and 13% with the
  16-block minimum; an exact half of a network split within a tip passes on
  about 5%, rising as the halves mine apart (about 50% after 30 blocks, when
  each half is in effect a network of its own).
- The median ignores an occasional false id, not a persistent one.
- It counts nodes that claim. It provides no Sybil resistance and is not a
  safety bound.
- At K or more the gate is not read, so it does nothing for a group of K or
  more nodes that freezes apart from the rest (a clustered or partitioned
  network, or one with a hostile share): on testnet, K = 15, any group of 16.
  That limit of the contract is not addressed by this gate.
