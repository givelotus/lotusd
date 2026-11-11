#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Independent reference for the native m-of-n wallet policy ("xpimulti/1").

This mirrors src/lotus_v2/multisig.h from the written rules, not from the C++
code: every m-key subset of the ascending x-only keys is one leaf
``20 k1 bc ... 20 km bb``; leaves are hashed with the branch domain, sorted by
little-endian value and split at the largest power of two below the count
(the compiler's sorted-leaves-largest-power-split-v1 recipe).
"""

from itertools import combinations
import unittest

from .messages import lotus_v2_branch_leaf, lotus_v2_tagged_hash


def branch_node(a, b):
    low, high = sorted((a, b), key=lambda h: h[::-1])
    return lotus_v2_tagged_hash("Lotus/v2/branch", b"\x01" + low + high)


def leaf_script(signers):
    script = b""
    for i, key in enumerate(signers):
        assert len(key) == 32
        script += b"\x20" + key + (b"\xbb" if i + 1 == len(signers) else b"\xbc")
    return script


def sorted_tree(leaves):
    """Return (root, {leaf: bottom-up proof})."""
    items = sorted(leaves, key=lambda h: h[::-1])
    assert len(set(items)) == len(items)

    def build(part):
        if len(part) == 1:
            return part[0], {part[0]: []}
        k = 1
        while k * 2 < len(part):
            k *= 2
        left, lp = build(part[:k])
        right, rp = build(part[k:])
        proofs = {leaf: p + [right] for leaf, p in lp.items()}
        proofs.update({leaf: p + [left] for leaf, p in rp.items()})
        return branch_node(left, right), proofs

    return build(items)


def policy(threshold, keys):
    keys = sorted(keys)
    assert 1 <= threshold <= len(keys) <= 16 and len(set(keys)) == len(keys)
    subsets = [list(c) for c in combinations(keys, threshold)]
    scripts = [leaf_script(s) for s in subsets]
    leaves = [lotus_v2_branch_leaf(s) for s in scripts]
    root, proofs = sorted_tree(leaves)
    return {
        "root": root,
        "spends": {
            tuple(s): (script, proofs[leaf])
            for s, script, leaf in zip(subsets, scripts, leaves)
        },
    }


def proof_root(leaf, siblings):
    for sibling in siblings:
        leaf = branch_node(leaf, sibling)
    return leaf


class TestFrameworkXpiMulti(unittest.TestCase):
    def test_every_spend_reaches_root(self):
        keys = [bytes([i]) * 32 for i in (3, 1, 2)]
        result = policy(2, keys)
        for script, siblings in result["spends"].values():
            self.assertEqual(
                proof_root(lotus_v2_branch_leaf(script), siblings), result["root"]
            )
