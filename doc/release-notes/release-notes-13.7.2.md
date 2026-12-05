# Lotus 13.7.2 Release Notes

Lotus 13.7.2 is a required upgrade for the Winter Solstice 2026 network
upgrade, the **2nd Kings** epoch, which activates on mainnet at 2026-12-21
20:50 UTC (`1797886200`) and on testnet at 2026-11-30 20:50 UTC. It adds
chain-specific replay protection to 2nd Kings. Everything in the 12.7.1 and
12.7.2 release notes still applies, except the section of the 12.7.1 notes
that moved replay protection to 1st Chronicles.

Lotus version numbers are major.RPC.security. 13.7.2 changes what 2nd Kings
enforces, so 12.7.x and 13.7.2 nodes disagree once it activates and the major
number changes. No RPC changes and no activation time moves.

## Replay protection at 2nd Kings uses the Lotus chain fork id

From activation, every signature commits to the Lotus chain fork id
`CHAIN_FORK_ID = 0x4c4f54` ("LOT"), defined in `src/script/sighashtype.h`.
`SignatureHash` uses it whenever `SCRIPT_ENABLE_REPLAY_PROTECTION` is set, in
place of the stock `forkValue ^ 0xdead | 0xff0000` transform. It applies
before the signature algorithm is chosen, so it covers legacy, BIP143 and
`SIGHASH_LOTUS` signatures. After activation, signatures with fork value 0 or
with the old `0xffdead` value are invalid.

Why: a second chain shares Lotus history up to height 1,428,770, and its own
scheduled upgrade activates at the same time as 2nd Kings. Coins from before
that split are spendable on both chains, so without replay protection a
transaction made on one chain can be replayed on the other. The stock
transform is not a chain identity: any chain that activated it would land on
the same `0xffdead` value. A Lotus-specific fork id separates the chains in
both directions whatever the other chain runs.

The default activation is `secondKingsActivationTime` (`1797886200`).
`-replayprotectionactivationtime` still overrides it for testnet and regtest.
**1st Chronicles** (`1813587000`, 2027-06-21 14:10 UTC) remains the next
scheduled epoch and has no rules of its own.

## Wallets and signing tools

- The built-in wallet, `signrawtransactionwithkey`,
  `signrawtransactionwithwallet` and PSBT signing commit the fork id required
  by the next block. They switch automatically at activation.
- A wallet transaction signed before activation but still unconfirmed at
  activation is removed from the mempool and can never confirm, because its
  signatures commit to fork value 0. The wallet does not re-sign it. Abandon
  it with `abandontransaction` and send again.
- `lotus-tx` is offline and has no median time past, so it takes the fork id
  explicitly: `-forkid=0x4c4f54` commits the chain id. The default,
  `-forkid=0`, produces signatures that are invalid after activation.
- External wallets, exchanges and libraries that sign Lotus transactions must
  commit `0x4c4f54` in the 24-bit fork-value field of the sighash type from
  activation. Only the low byte of the sighash type is serialized in the
  signature; the fork value is implicit.
- The local completeness check used by the signing RPCs does not apply the
  `SIGHASH_LOTUS` phaseout. A transaction those RPCs report as complete can
  still be refused by relay policy if it uses `SIGHASH_LOTUS` after its
  phaseout.

## Compatibility at 2nd Kings

| Release                                         | After 2nd Kings activates |
| ----------------------------------------------- | ------------------------- |
| Lotus 13.7.2                                    | follows the network       |
| LotusiaStewardship/lotusd v12.1.0 and later     | follows the network       |
| Lotus 12.7.x, LotusiaStewardship/lotusd 12.0.x  | splits off                |
| Lotus 11.6.x and older                          | splits off                |

Before activation all of them accept the same transactions. The coinbase rule
described in the 12.7.2 notes is the one pre-activation difference.

A node that split off and has already rejected a block can rejoin after
upgrading: run `lotus-cli reconsiderblock <hash>` with the hash of the first
rejected block.

## Other notes

- The change is ported from givelotus/lotusd#323 and LotusiaStewardship/lotusd
  v12.1.0 (commits 5463ed8ce, 54739e491, ff7ae63fb and 7def74c82a), by Matthew
  (maff1989).
