#!/usr/bin/env python3
"""Write the UTXO tree vectors the node tests check, from the Python reference.

    generate_utxo_tree_reference_vectors.py --reference <tools/lotus-v2-reference>
        [--output src/test/data/utxo_tree_reference.json]

Every hash in the output is computed by the reference implementation
(lotus_v2_reference.utxo_tree and lotus_v2_reference.coin); nothing here
hashes a tree itself. Before writing, the script

  * runs the reference's own fixed-vector tests (tests/test_utxo_tree.py,
    tests/test_utxo_proof.py, tests/test_coin_record.py), so the reference
    agrees with the values pinned there, and checks the values it writes
    against the constants those tests export;
  * checks that the node's independent Python model of the tree
    (generate_sparse_vectors.py, which the other fixture generators use)
    gives the same root as the reference for every coin set written.

The node test (src/test/utxo_tree_reference_tests.cpp) rebuilds each coin set
with every tree implementation in the node and compares roots, leaves and
proofs with this file. Requires blake3==1.0.11.
"""

import argparse
import json
import pathlib
import sys
import unittest

parser = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--reference", type=pathlib.Path, required=True)
parser.add_argument(
    "--output", type=pathlib.Path,
    default=pathlib.Path(__file__).resolve().parents[1] / "test" / "data" / "utxo_tree_reference.json")
args = parser.parse_args()
sys.path.insert(0, str(args.reference.resolve()))
sys.path.insert(0, str((args.reference / "tests").resolve()))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import blake3

assert blake3.__version__ == "1.0.11"

from lotus_v2_reference import utxo_tree as t
from lotus_v2_reference.utxo_tree import Proof

import test_coin_record
import test_utxo_proof
import test_utxo_tree
from _coins import coin

import generate_sparse_vectors as model

suite = unittest.TestSuite()
for module in (test_utxo_tree, test_utxo_proof, test_coin_record):
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
outcome = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)
assert outcome.wasSuccessful(), "the reference fails its own tests"

TXID = bytes(range(32))
c0, c48, c1, c2 = (coin(TXID, i) for i in (0, 48, 1, 2))
paid = coin(TXID, 5, coinbase=False, fee=250000)
forty = test_utxo_proof.forty()

assert c0 == test_utxo_tree.FixedVectors.COIN_0
assert paid == test_coin_record.PAID_COIN
assert t.leaf_hash(paid).hex() == test_coin_record.PAID_LEAF
assert t.root(forty).hex() == test_utxo_proof.FORTY_ROOT


def model_root(records):
    return model.tree([model.entry(r) for r in records])


def tree(name, records):
    root = t.root(records)
    assert model_root(records) == root, name
    return {"name": name, "coins": [r.hex() for r in records], "root": root.hex()}


def proof(name, records, query, p, valid):
    assert t.verify(query, p, t.root(records)) == valid, name
    return {
        "name": name,
        "coins": [r.hex() for r in records],
        "query": query.hex(),
        "valid": valid,
        "presence": p.presence,
        "coin": p.coin.hex() if p.coin is not None else None,
        "node": None if p.node is None else {
            "depth": p.node[0], "prefix": p.node[1].hex(),
            "left": p.node[2].hex(), "right": p.node[3].hex()},
        "bitmap": p.bitmap.to_bytes(32, "little").hex(),
        "siblings": [s.hex() for s in p.siblings],
    }


def honest(name, records, query, presence):
    p = t.prove(records, query)
    assert p.presence == presence, name
    return proof(name, records, query, p, True)


# Coin 0 of the forty is present. Its proof cut after the top split, ending
# at the real node of the twenty even coins, folds to the true root; only the
# rule that the query must leave the terminal node's prefix rejects it.
forty_query = forty[0][:36]
evens = [r for r in forty if not t.bit(t.outpoint_key(r[:36]), 0)]
forged = Proof(
    3,
    node=(1, bytes(32),
          t.root([r for r in evens if not t.bit(t.outpoint_key(r[:36]), 1)]),
          t.root([r for r in evens if t.bit(t.outpoint_key(r[:36]), 1)])),
    bitmap=1,
    siblings=[t.prove(forty, forty_query).siblings[-1]])
assert t.encode_proof(forged).hex() == test_utxo_proof.FORTY_FORGED

three = [c0, c48, c1]
vectors = {
    "source": "lotus_v2_reference.utxo_tree and lotus_v2_reference.coin, "
              "written by src/lotus_v2/generate_utxo_tree_reference_vectors.py",
    "empty_root": t.EMPTY_ROOT.hex(),
    "leaves": [
        {"name": "coinbase coin", "coin": c0.hex(), "leaf": t.leaf_hash(c0).hex()},
        {"name": "coin with a fee share", "coin": paid.hex(), "leaf": t.leaf_hash(paid).hex()},
    ],
    "trees": [
        tree("no coins", []),
        tree("one coin", [c0]),
        tree("two outputs of one transaction, split at bit 228", [c0, c48]),
        tree("three outputs of one transaction, split at bits 224 and 228", three),
        tree("forty transactions", forty),
    ],
    "proofs": [
        honest("empty tree", [], c0[:36], 0),
        honest("present", three, c48[:36], 1),
        honest("another coin ends the walk", [c0], c1[:36], 2),
        honest("the walk leaves a node's prefix", three, c2[:36], 3),
        honest("present among forty", forty, forty_query, 1),
        proof("a member is not absent below its top split", forty, forty_query, forged, False),
    ],
}
args.output.write_text(json.dumps(vectors, indent=1) + "\n")
print("wrote", args.output, file=sys.stderr)
