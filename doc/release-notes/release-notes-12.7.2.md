# Lotus 12.7.2 Release Notes

Lotus 12.7.2 is a required upgrade for the Winter Solstice 2026 network
upgrade, the **2nd Kings** epoch, which activates on mainnet at 2026-12-21
20:50 UTC (`1797886200`) and on testnet at 2026-11-30 20:50 UTC. It closes a
duplicate coinbase hole at every height and adds chain-specific replay
protection to 2nd Kings. Everything in the 12.7.1 release notes still
applies, except the section that moved replay protection to 1st Chronicles.

Lotus version numbers are major.RPC.security. This release changes no RPC and
moves no activation. 12.7.1 was never published, so the replay protection
below finishes the 2nd Kings rules before they activate instead of starting a
new fork; the major number stays 12.

## Coinbase height commitment enforced at every height (security fix)

The first output of every coinbase must start with `OP_RETURN "logos"
<height>`. Lotus 8.3.4 loosened this rule: from height 1,018,000 a coinbase
whose first output did not carry the `logos` prefix was accepted without any
height check. Because the coinbase input script is not part of a Lotus
transaction ID and there is no BIP30 check, the height commitment is what
keeps coinbase transaction IDs unique. Without it, a miner could create a
coinbase with the same ID as an earlier one and overwrite its unspent outputs
(the class of bug fixed in Bitcoin by BIP30, CVE-2012-1909).

12.7.1 restored the rule only from the 2nd Kings activation. That left the
hole open until 2026-12-21, and a duplicate mined in the last block before
activation would have stayed valid for good, because the check keys off the
parent block's median time. 12.7.2 enforces the rule at every height after
genesis, from the moment a node runs it. The loosened parser is gone.

This rejects nothing historical. Every block on the chain from height 1 to the
tip commits its height (heights 1..16 as `OP_1`..`OP_16`, which is what the
miner emits for those values), so no block mined under the loose rule exists.
A block whose first coinbase output does not begin with `OP_RETURN "logos"
<height>` is rejected with `bad-cb-height`. Data after the height is still
allowed. Mining software that builds its own coinbase must emit this form;
`getblocktemplate` and the built-in miner already do.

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

## Compatibility

Before 2nd Kings activates, nodes disagree only on a coinbase without the
height commitment:

| Release                                        | Coinbase without the commitment |
| ---------------------------------------------- | ------------------------------- |
| Lotus 12.7.2                                   | rejected at every height        |
| LotusiaStewardship/lotusd 12.0.1 and later     | rejected at every height        |
| LotusiaStewardship/lotusd 12.0.0               | accepted until 2nd Kings        |
| Lotus 11.6.x                                   | accepted                        |

No such block has been mined, so all of them follow the same chain today.

After 2nd Kings activates:

| Release                                         | After activation    |
| ----------------------------------------------- | ------------------- |
| Lotus 12.7.2                                    | follows the network |
| LotusiaStewardship/lotusd v12.1.0 and later     | follows the network |
| LotusiaStewardship/lotusd 12.0.x                | splits off          |
| Lotus 11.6.x and older                          | splits off          |

A node that split off and has already rejected a block can rejoin after
upgrading: run `lotus-cli reconsiderblock <hash>` with the hash of the first
rejected block.

## Other notes

- The coinbase change is ported from givelotus/lotusd#322 and
  LotusiaStewardship/lotusd 12.0.1 (commit 9d776c7db8), by Matthew
  (maff1989).
- The replay protection is ported from givelotus/lotusd#323 and
  LotusiaStewardship/lotusd v12.1.0 (commits 5463ed8ce, 54739e491, ff7ae63fb
  and 7def74c82a), by Matthew (maff1989).
