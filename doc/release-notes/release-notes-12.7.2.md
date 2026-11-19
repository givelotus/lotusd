# Lotus 12.7.2 Release Notes

Lotus 12.7.2 is a security release on top of 12.7.1. It is a required upgrade
for the Winter Solstice 2026 network upgrade, the **2nd Kings** epoch, which
activates on mainnet at 2026-12-21 20:50 UTC (`1797886200`) and on testnet at
2026-11-30 20:50 UTC. Everything in the 12.7.1 release notes still applies.

Lotus version numbers are major.RPC.security. This release changes no RPC and
moves no activation, so only the security number changes.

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

## Compatibility before 2nd Kings

Until 2nd Kings activates, this is the one rule on which nodes disagree:

| Release                              | Coinbase without the commitment |
| ------------------------------------ | ------------------------------- |
| Lotus 12.7.2                         | rejected at every height        |
| LotusiaStewardship/lotusd 12.0.1 and later | rejected at every height  |
| Lotus 12.7.1, LotusiaStewardship/lotusd 12.0.0 | accepted until 2nd Kings |
| Lotus 11.6.x                         | accepted                        |

No such block has been mined, so all of them follow the same chain today.
After activation every release except 11.6.x rejects it.

## Other notes

- The change is ported from givelotus/lotusd#322 and LotusiaStewardship/lotusd
  12.0.1 (commit 9d776c7db8), by Matthew (maff1989).
