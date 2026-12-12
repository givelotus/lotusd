#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reference vectors for the header history tree and the two-step state root.

This is an independent implementation of the format in
src/lotus_v2/header_history.h and of StateRoot in src/lotus_v2/sparse_state.h:
it builds every tree from scratch, level by level, where the node appends one
leaf at a time to a frontier. The unit test
lotus_v2_header_history_tests/reference_vectors requires the two to agree.

    python3 src/test/data/generate_header_history_vectors.py \
        > src/test/data/header_history_vectors.json

FORMAT. Integers are little-endian. H(tag, x) is BLAKE3(tag || 0x00 || x).

  HH(x) = H("Lotus/v2/header/history", x)
  A node is (hash: 32 bytes, w: u256, mtp: u64) and is written in a
  preimage as hash || w:32 bytes || mtp:8 bytes (72 bytes).

  leaf j        hash = HH(chain_id || 0x00 || j:u64 || block_id_j)
                w    = floor(2^256 / (target_j + 1))
                mtp  = median-time-past of block j
  internal, children L and R of height k
                hash = HH(chain_id || 0x01 || k:u8 || L || R)
                w = L.w + R.w (must stay below 2^256), mtp = R.mtp,
                and L.mtp <= R.mtp is required
  internal, right child empty
                hash = HH(chain_id || 0x01 || k:u8 || L || 72 zero bytes)
                w = L.w, mtp = L.mtp
  root, count >= 1
                HH(chain_id || 0x02 || count:u64 || top)
  root, count 0 32 zero bytes

  core       = H("Lotus/v2/state", 0x01 || utxo_root || len:u8 || record)
  state_root = H("Lotus/v2/state",
                 0x00 || chain_id || height:u64 || core || history_root)
"""

import json
import os
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "..", "..", "test", "functional"))
from test_framework.messages import lotus_v2_tagged_hash  # noqa: E402

HISTORY = "Lotus/v2/header/history"
STATE = "Lotus/v2/state"
EMPTY = (bytes(32), 0, 0)
COUNTS = [0, 1, 2, 3, 4, 5, 8]


def le(value, width):
    return value.to_bytes(width, "little")


def work_of_bits(bits):
    """floor(2^256 / (target + 1)) of a compact target."""
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    assert not bits & 0x00800000 and mantissa != 0
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    assert 0 < target < (1 << 256)
    return (1 << 256) // (target + 1)


def ser(node):
    return node[0] + le(node[1], 32) + le(node[2], 8)


def leaf(chain_id, height, block_id, w, mtp):
    return (lotus_v2_tagged_hash(
        HISTORY, chain_id + b"\x00" + le(height, 8) + block_id), w, mtp)


def internal(chain_id, level, left, right):
    preimage = chain_id + b"\x01" + bytes([level]) + ser(left) + ser(right)
    node_hash = lotus_v2_tagged_hash(HISTORY, preimage)
    if right == EMPTY:
        return (node_hash, left[1], left[2]), preimage
    assert left[2] <= right[2], "times out of order"
    assert left[1] + right[1] < (1 << 256), "work overflow"
    return (node_hash, left[1] + right[1], right[2]), preimage


def build(chain_id, leaves):
    """Every level of the tree over `leaves`, and the root."""
    levels = [list(leaves)]
    preimages = []
    while len(levels[-1]) > 1:
        below = levels[-1]
        level = len(levels) - 1
        above, level_preimages = [], []
        for i in range(0, len(below), 2):
            right = below[i + 1] if i + 1 < len(below) else EMPTY
            node, preimage = internal(chain_id, level, below[i], right)
            above.append(node)
            level_preimages.append(preimage)
        levels.append(above)
        preimages.append(level_preimages)
    if not leaves:
        return levels, preimages, None, bytes(32)
    root_preimage = chain_id + b"\x02" + le(len(leaves), 8) + ser(levels[-1][0])
    return (levels, preimages, root_preimage,
            lotus_v2_tagged_hash(HISTORY, root_preimage))


def node_json(node):
    return {"hash": node[0].hex(), "w": le(node[1], 32).hex(), "mtp": node[2]}


def main():
    chain_id = bytes(range(32))
    # Eight blocks: ids, compact targets and times chosen to exercise small
    # and large work and equal neighbouring times.
    bits = [0x207FFFFF, 0x207FFFFF, 0x1D00FFFF, 0x1D00FFFF,
            0x1C0FFFF0, 0x1B0404CB, 0x1A280830, 0x1A280830]
    mtps = [1796947200, 1796947200, 1796947260, 1796947500,
            1796947500, 1796948100, 1796948700, 1796949000]
    leaves_json, leaves = [], []
    for j in range(8):
        block_id = bytes([0xA0 + j]) * 32
        w = work_of_bits(bits[j])
        leaves.append(leaf(chain_id, j, block_id, w, mtps[j]))
        leaves_json.append({
            "height": j,
            "block_id": block_id.hex(),
            "bits": bits[j],
            "preimage": (chain_id + b"\x00" + le(j, 8) + block_id).hex(),
            **node_json(leaves[j]),
        })

    trees = []
    for count in COUNTS:
        levels, preimages, root_preimage, root = build(chain_id, leaves[:count])
        trees.append({
            "count": count,
            # levels[k][i] is node i of height k; levels[0] are the leaves.
            "levels": [[node_json(n) for n in level] for level in levels]
            if count else [],
            # internal_preimages[k][i] hashes to levels[k + 1][i].
            "internal_preimages": [[p.hex() for p in level]
                                   for level in preimages],
            "root_preimage": root_preimage.hex() if root_preimage else "",
            "root": root.hex(),
            "total_work": le(sum(n[1] for n in leaves[:count]), 32).hex(),
        })

    # The state root of a block at height 5, which commits the tree of
    # count 5, and of a genesis block, which commits the empty tree.
    utxo_root = bytes([0x77]) * 32
    record = bytes(range(100))
    core_preimage = b"\x01" + utxo_root + bytes([len(record)]) + record
    core = lotus_v2_tagged_hash(STATE, core_preimage)
    states = []
    for height, history_root in ((5, bytes.fromhex(trees[5]["root"])),
                                 (0, bytes(32))):
        preimage = b"\x00" + chain_id + le(height, 8) + core + history_root
        states.append({
            "height": height,
            "history_root": history_root.hex(),
            "preimage": preimage.hex(),
            "state_root": lotus_v2_tagged_hash(STATE, preimage).hex(),
        })

    json.dump({
        "chain_id": chain_id.hex(),
        "leaves": leaves_json,
        "trees": trees,
        "state": {
            "utxo_root": utxo_root.hex(),
            "record": record.hex(),
            "core_preimage": core_preimage.hex(),
            "core": core.hex(),
            "roots": states,
        },
    }, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
