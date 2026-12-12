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

PROOFS (the "proofs" object, over a chain of 37 blocks).

  An inclusion proof is leaf_height:u64 || total_count:u64 || block_hash
  || w:32 || mtp:u64 || n:u8 || n siblings of 72 bytes, one sibling per
  level from the leaf up, n = ceil(log2(total_count)). A sibling where the
  tree is padded is 72 zero bytes and nothing else is accepted there.
  Verifying one yields prefix_work, the sum of w over the left siblings
  (the work of leaves 0..leaf_height-1), and total_work, top.w.

  inclusion    proofs that verify against "root", with both sums
  opening      a state root and the 32-byte core that opens its history
               root: state_root == H(0x00 || chain_id || height || core ||
               history_root)
  prefix       leaf h proved in a tree of total_count leaves; the siblings
               at the set bits of h are the frontier of the tree of count
               h, whose root must be committed_root and none of other_roots
  windows      for leaf h and each level i >= 4 with (h >> i) >= 1: the
               proof of the complete node at (level i, index (h >> i) - 1),
               one sibling per level from i up, and the exact work of
               leaves [begin, h), which is that node's w plus the w of h's
               left siblings below level i
  must_reject  inclusion proofs that must not verify against "root"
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


def depth_of(count):
    """Height of the top node: ceil(log2(count))."""
    depth = 0
    while (1 << depth) < count:
        depth += 1
    return depth


def sibling(levels, level, index):
    row = levels[level]
    return row[index ^ 1] if (index ^ 1) < len(row) else EMPTY


def inclusion_wire(height, count, block_id, node, siblings):
    """leaf_height:u64 || total_count:u64 || block_hash || w:32 || mtp:u64
    || n:u8 || n siblings of 72 bytes."""
    return (le(height, 8) + le(count, 8) + block_id + le(node[1], 32)
            + le(node[2], 8) + bytes([len(siblings)])
            + b"".join(ser(s) for s in siblings))


def proof_vectors(chain_id):
    """Proofs over a chain of 37 blocks: 37 = 32 + 4 + 1, so the tree has
    three peaks and padding at three levels."""
    count = 37
    bits_cycle = [0x207FFFFF, 0x1D00FFFF, 0x1C0FFFF0, 0x1B0404CB, 0x1A280830]
    ids, leaves = [], []
    for j in range(count):
        ids.append(le(j + 1, 4) * 8)
        leaves.append(leaf(chain_id, j, ids[j],
                           work_of_bits(bits_cycle[j % len(bits_cycle)]),
                           1796947200 + 600 * (j // 2)))
    works = [n[1] for n in leaves]

    def tree(n):
        levels, _, _, root = build(chain_id, leaves[:n])
        return levels, root

    def inclusion(height, n):
        levels, root = tree(n)
        siblings = [sibling(levels, k, height >> k) for k in range(depth_of(n))]
        return inclusion_wire(height, n, ids[height], leaves[height],
                              siblings), siblings, root

    def node_proof(level, index, n):
        levels, root = tree(n)
        assert ((index + 1) << level) <= n, "node must be complete"
        return {
            "level": level,
            "index": index,
            "total_count": n,
            "node": node_json(levels[level][index]),
            "siblings": [node_json(sibling(levels, k, index >> (k - level)))
                         for k in range(level, depth_of(n))],
        }, root

    out = {
        "count": count,
        "leaves": [{"height": j, "block_id": ids[j].hex(), **node_json(n)}
                   for j, n in enumerate(leaves)],
        "root": tree(count)[1].hex(),
    }

    # Inclusion: the first and last leaves and the leaves on each side of a
    # peak boundary (31|32 and 35|36).
    out["inclusion"] = []
    for height in (0, 31, 32, 35, 36):
        wire, _, root = inclusion(height, count)
        out["inclusion"].append({
            "leaf_height": height,
            "total_count": count,
            "proof": wire.hex(),
            "root": root.hex(),
            "prefix_work": le(sum(works[:height]), 32).hex(),
            "total_work": le(sum(works[:count]), 32).hex(),
        })

    # The 32-byte opening of the history root from the state root of the
    # block at height 37, which commits this tree.
    utxo_root = bytes([0x55]) * 32
    record = bytes(range(100, 200))
    core = lotus_v2_tagged_hash(
        STATE, b"\x01" + utxo_root + bytes([len(record)]) + record)
    history_root = tree(count)[1]
    out["opening"] = {
        "height": count,
        "utxo_root": utxo_root.hex(),
        "record": record.hex(),
        "core": core.hex(),
        "history_root": history_root.hex(),
        "state_root": lotus_v2_tagged_hash(
            STATE, b"\x00" + chain_id + le(count, 8) + core
            + history_root).hex(),
    }

    # Prefix: leaf h proved in a later tree; its left siblings rebuild the
    # root of the tree of count h, the one block h itself committed.
    out["prefix"] = []
    for height, tip in ((5, 37), (20, 33), (32, 37), (36, 37), (1, 2)):
        wire, _, root = inclusion(height, tip)
        out["prefix"].append({
            "leaf_height": height,
            "total_count": tip,
            "proof": wire.hex(),
            "root": root.hex(),
            "committed_root": tree(height)[1].hex(),
            # Roots the same proof must not match.
            "other_roots": [tree(height - 1)[1].hex(),
                            tree(height + 1)[1].hex()],
        })

    # Windows: for leaf h and each level i >= 4 with (h >> i) >= 1, the
    # work of leaves [b, h), b = ((h >> i) - 1) << i, from the proof of the
    # node at (level i, index (h >> i) - 1) and h's own inclusion proof.
    out["windows"] = []
    for height, tip in ((36, 37), (20, 37), (31, 33)):
        wire, _, root = inclusion(height, tip)
        entry = {"leaf_height": height, "total_count": tip,
                 "proof": wire.hex(), "root": root.hex(), "levels": []}
        level = 4
        while (height >> level) >= 1:
            index = (height >> level) - 1
            begin = index << level
            neighbour, _ = node_proof(level, index, tip)
            entry["levels"].append({
                "level": level,
                "left_neighbour": neighbour,
                "begin": begin,
                "work": le(sum(works[begin:height]), 32).hex(),
            })
            level += 1
        out["windows"].append(entry)

    # Proofs that must be rejected against the root of the 37-leaf tree.
    root = tree(count)[1]
    reject = []

    def bad(why, height, n, mutate):
        _, siblings, _ = inclusion(height, n)
        fields = {"height": height, "count": n, "id": ids[height],
                  "node": leaves[height], "siblings": list(siblings)}
        mutate(fields)
        reject.append({
            "why": why,
            "proof": inclusion_wire(fields["height"], fields["count"],
                                    fields["id"], fields["node"],
                                    fields["siblings"]).hex(),
            "root": root.hex(),
        })

    def set_sibling(k, node):
        def mutate(f):
            f["siblings"][k] = node
        return mutate

    def set_field(name, value):
        def mutate(f):
            f[name] = value
        return mutate

    _, last_siblings, _ = inclusion(36, count)
    assert last_siblings[0] == EMPTY and last_siblings[1] == EMPTY
    _, mid_siblings, _ = inclusion(20, count)
    reject_cases = [
        ("padding sibling with work", 36,
         set_sibling(0, (bytes(32), 1, 0))),
        ("padding sibling with a time", 36,
         set_sibling(1, (bytes(32), 0, 1))),
        ("padding sibling with a hash", 36,
         set_sibling(0, (bytes([1]) + bytes(31), 0, 0))),
        ("real sibling replaced by padding", 20, set_sibling(0, EMPTY)),
        ("wrong leaf work", 20,
         set_field("node", (leaves[20][0], leaves[20][1] + 1, leaves[20][2]))),
        ("wrong leaf time", 20,
         set_field("node", (leaves[20][0], leaves[20][1], leaves[20][2] + 1))),
        ("wrong sibling work", 20,
         set_sibling(2, (mid_siblings[2][0], mid_siblings[2][1] + 1,
                         mid_siblings[2][2]))),
        ("wrong sibling time", 20,
         set_sibling(2, (mid_siblings[2][0], mid_siblings[2][1],
                         mid_siblings[2][2] + 1))),
        ("count one more", 20, set_field("count", count + 1)),
        ("count one less", 20, set_field("count", count - 1)),
        ("wrong leaf height", 20, set_field("height", 21)),
        ("wrong block", 20, set_field("id", ids[21])),
        ("one sibling too few", 20,
         lambda f: f["siblings"].pop()),
        ("one sibling too many", 20,
         lambda f: f["siblings"].append(EMPTY)),
    ]
    for why, height, mutate in reject_cases:
        bad(why, height, count, mutate)
    out["must_reject"] = reject
    return out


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
        "proofs": proof_vectors(chain_id),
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
