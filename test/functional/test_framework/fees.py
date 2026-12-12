#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a transaction has to pay, for tests that build their own.

A node prices a transaction by its cost: 2 units for each byte it travels in,
plus what its scripts cost to check. A transaction in the inherited
serialization runs no VM script and is charged one signature check for each
coin it spends.

Two fees follow from the cost:

- to be relayed, a transaction pays its cost at the node's indexed rate
  (`getfeerateinfo`), which follows the subsidy and how full recent blocks
  were;
- to be valid in a block, it pays its cost at the block's floor rate, which
  rises steeply with the cost of all the block's transactions.

Neither is a constant, so tests read them from the node instead of writing an
amount down.
"""

BYTE_COST = 2
SIGNATURE_CHECK_COST = 210
# Tests pay this many times what the node asks, so that a rate that moved by a
# block or two since it was read still admits the transaction.
FEE_MARGIN = 2


def legacy_cost(size, inputs=1):
    """Cost of a transaction of `size` bytes in the inherited serialization
    that spends `inputs` coins."""
    return BYTE_COST * size + SIGNATURE_CHECK_COST * inputs


def tx_cost(tx):
    """Cost of a CTransaction in the inherited serialization."""
    return legacy_cost(len(tx.serialize()), len(tx.vin))


def relay_fee(node, cost, *, margin=FEE_MARGIN):
    """Atoms a transaction of `cost` pays to enter the node's mempool, times
    the margin."""
    rate = node.getfeerateinfo()["indexed_feerate_per_kcu"]
    return margin * -(-cost * rate // 1000)


def tx_relay_fee(node, tx, *, margin=FEE_MARGIN):
    """relay_fee for a CTransaction in the inherited serialization."""
    return relay_fee(node, tx_cost(tx), margin=margin)


def block_floor_fee(node, cost, block_cost=None):
    """Atoms a transaction of `cost` must pay in the next block when the
    block's transactions other than the coinbase cost `block_cost` together
    (by default the transaction is alone in it). Exact: one atom less and the
    block is invalid."""
    if block_cost is None:
        block_cost = cost
    state = node.getblockmonetarystate(node.getbestblockhash())
    capacity = node.getfeerateinfo()["block_cost_capacity"]
    base = state["next_fee_floor_base_per_kcu"]
    subsidy = int(state["next_subsidy"])
    numerator = base * capacity**10 + 2000 * subsidy * block_cost**9
    return -(-cost * numerator // (1000 * capacity**10))
