# Chain configuration and mining capabilities

`getchainconfig` is the authoritative one-call discovery RPC. Schema version 1
returns these objects together, using the selected node parameters:

- `chain`: `family` (`bitcoin`), `kind` (`ecash` or `lotus`), `network`,
  `genesis` (normal RPC hash hex), and stable `identifier` (`kind-network:genesis`).
  Lotus also has its raw 32-byte `chainid`.
- `currency`: `ticker`, decimal-string `atomsperunit`, `rpcdecimals`, and
  `displaydecimals` (2). The RPC denomination comes from the same builder as
  `getcurrencyinfo`; amounts on the wire and consensus integer units do not change.
  Display policy must preserve nonzero atoms rather than rounding them away.
- `address`: current output `format` (`cashaddr` or `base58check`), CashAddr `hrp`,
  supported CashAddr `types` (0 pubkeyhash, 1 scripthash), `acceptedformats`, and
  raw hex `base58prefixes` (`pubkeyhash`, `scripthash`). These describe implemented
  codecs, not planned native MAST-address templates.
- `mining`: `pow` (below) and `testgeneration` (test-chain generation support).
- `features`: `legacytransactions` (whether this network accepts transactions in
  the inherited format: only regtest does), implemented `nativetransactions`,
  `message_signing` (`lotus-chain-bound-compact-ecdsa-v1`),
  `native_keyhash_message_signing` (`true`) and `message_address`. A message
  signature is a 65-byte compact recoverable ECDSA signature (base64, low S,
  compressed-key header) over the double SHA-256 of the serialized string
  `"Lotus Signed Message:\n"`, the byte 1, the network's 32-byte chain id and the
  serialized message, so a signature made for one network does not verify on
  another. `signmessagewithprivkey` signs with the key itself; `signmessage` and
  `verifymessage` accept a native key-hash address (`message_address`: `format`
  `xpiaddr`, the network's `hrp`, `types` `[1]`, `keyhash` `blake3-xonly32`: the
  hash of the key's 32-byte x coordinate) and an inherited
  pay-to-public-key-hash address.
- `node`: compiled `client` and numeric `version`, for diagnostics, not chain selection.

A client chooses its compiled ChainAdaptor using this explicit identity and
capability object, freezes one connection-scoped ChainConfig, and discards it
when changing node or network. It must reject unknown versions, unsupported
algorithms, inconsistent identity, and unknown required capabilities. No ticker
or header-length guessing, repeated polling, or remote executable code is needed.
Capabilities do not grant RPC authorization. `getmininginfo.pow` uses exactly the
same proof-of-work builder for clients that separately query mining statistics.

`getmininginfo.pow` is schema version 1, a read-only description of the
selected chain's mining format. Clients must implement and whitelist the named
algorithm; no field contains executable code. Unknown versions or algorithms
must be rejected. RPC authorization and normal consensus validation still apply.

For `sha256d`, hash exactly the first 80 header bytes twice with SHA-256.
The four-byte nonce starts at byte 76 and is little endian. Interpret the raw
32-byte digest as a little-endian integer when comparing it with the target.
RPC block hash strings use the reverse of those raw digest bytes.

`template_rpc` names `getrawunsolvedblock(address)`: obtain the complete block
from the node, preserve its transactions, coinbase and commitments, and change
only its nonce. `submit_rpc` names `submitblock(blockhex)`; the node validates
the result. The descriptor reports `targetbyteorder: "big"` because the template's
64-character `target` string is a big-endian hexadecimal integer. It is distinct
from `hashbyteorder: "little"`. Clients should check that the target agrees with
the compact target in the supplied header before starting work.

The descriptor is separate from `getcurrencyinfo`: currency symbols and display
precision do not identify a proof-of-work algorithm. Network identity remains
`getmininginfo.chain`. This interface changes no chain parameters or consensus.

## Lotus adapter

`lotus-blockid` uses a 134-byte header, an eight-byte little-endian nonce
at byte 42, and the selected network's raw 32-byte `chainid` (hex without reversal).
Do not hash the flat header with BLAKE3. For raw header bytes `H`, compute:

```
Body = BLAKE3("Lotus/header/body" || 0x00 || chainid || H[50:134])
Work = BLAKE3("Lotus/header/work" || 0x00 || H[32:50] || Body)
ID   = BLAKE3("Lotus/blockid"     || 0x00 || H[0:32] || Work)
```

Tags are ASCII; BLAKE3 is the unkeyed 32-byte output. Interpret raw `ID` as a
little-endian integer for the target comparison, just as SHA256d above. The
compact target occupies bytes 32–35. Every network, regtest included,
has its own nonzero chain id. Derive it from the descriptor,
never from a currency ticker. Nonce work must preserve all other header and
transaction bytes, including the state root and serialized block size.

## Changing the coinbase

A block's state root does not depend on its coinbase. The coins a coinbase
creates enter the committed coin tree with the next block, so the state root
of a block follows from its parent and its transactions other than the
coinbase. Fees and block cost are checked against the coinbase but are not
committed in the state root.

A miner that changes the coinbase of a block it was given (its outputs, its
data field, its size) therefore keeps the state root and must recompute only:

1. the transaction root, whose first leaf is the coinbase;
2. the header's block size, when the coinbase's serialized size changed;
3. the block id, from the new header.

The block must still be valid: the coinbase may claim no more than the
subsidy and fees, must pay the outputs the rules require, and must stay
within the coinbase size and output limits. `getblocktemplate`,
`getminingjob` and `getrawunsolvedblock` return a state root that stays right
under any such change; `getblockmonetarystate` reports the coin tree root
(`utxo_root`) of a connected block for comparison.
