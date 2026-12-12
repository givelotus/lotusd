#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Every block a regtest node connects commits the state the reference computes.

A node mines a chain past coinbase maturity that holds, among blocks with a
coinbase alone:

- ordinary version 7 payments, one to a block and several to a block;
- spends of matured coinbase coins;
- a parent and its child in one block with the child first in the block;
- a chain of three in one block in the reverse of the order they spend in;
- so, coins created and spent in the same block;
- two payments whose ids order one way as little-endian integers and the
  other way as byte strings.

Each block's bytes are then given to the Python reference model
(tools/lotus-v2-reference in the Lotus repository), which connects them from
the genesis block on and knows nothing else of the node. For every block the
state root in the node's header, the 92-byte monetary record and the header
history root the node publishes (getblockmonetarystate) are compared with the
reference's, and so is the coin tree root the node reports there
(`utxo_root`): a block's tree holds its parent's coinbase coins and not its
own.

The order of the node's blocks is checked against the reference's reading of
a transaction id: every block the node built is in ascending order of its
ids read as little-endian integers of the bytes the reference hashes, and the
same block with two transactions exchanged is refused by the node with
`tx-ordering` and by the reference with "transaction order".

On a difference the test fails at the first height that differs and prints
both sides: the two state roots, the reference's coin tree root, and the
record and history root of each. With --dump=FILE the chain and the node's
values are also written as JSON, one entry a block with the fields of
`_replay.NodeBlock`, so a difference can be studied without a node.

Where this file lives. It is kept with the reference, in
tools/lotus-v2-reference/tests/node/, and runs against a node's functional
test framework:

    LOTUS_FUNCTIONAL_PATH=<lotusd>/test/functional \\
    <python with blake3> tools/lotus-v2-reference/tests/node/feature_reference_roots.py \\
        --configfile=<build>/test/config.ini

It belongs in the node repository as test/functional/feature_reference_roots.py,
beside feature_launch_issuance.py, which already runs the reference there. In
that place LOTUS_FUNCTIONAL_PATH is not needed and the reference is found as
that test finds it (LOTUS_REFERENCE_PATH, or the path it has in a Lotus
checkout); tests/_replay.py of the reference comes with it.
"""

import json
import os
import sys
from pathlib import Path


def _framework_path():
    configured = os.environ.get("LOTUS_FUNCTIONAL_PATH")
    return Path(configured) if configured else Path(__file__).resolve().parent


def reference_path():
    configured = os.environ.get("LOTUS_REFERENCE_PATH")
    if configured:
        return Path(configured)
    here = Path(__file__).resolve()
    # tools/lotus-v2-reference/tests/node/<this file>.
    if here.parents[1].name == "tests" and (here.parents[2] / "lotus_v2_reference").is_dir():
        return here.parents[2]
    # daemon/lotusd/test/functional/<this file> inside a Lotus checkout.
    if len(here.parents) > 4:
        return here.parents[4] / "tools" / "lotus-v2-reference"
    return None


sys.path.insert(0, str(_framework_path()))
# The framework reads constants from the node's sources, which it looks for
# above the test that runs; here they are above the framework.
os.environ.setdefault("SRCDIR", str(_framework_path().resolve().parents[1]))

from test_framework.messages import CBlock, FromHex  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework, SkipTest  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402
from test_framework.wallet import NativeMiniWallet  # noqa: E402

COINBASE_MATURITY = 100


def le(txid_hex):
    """A transaction id as the node orders it. The hex the node prints is its
    256-bit integer, most significant byte first."""
    return int(txid_hex, 16)


class ReferenceRootsTest(BitcoinTestFramework):
    def set_test_params(self):
        # The first node builds the chain. The second is never connected to
        # it and is handed its blocks one at a time.
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-acceptnonstdtxn=1"]] * 2

    def setup_network(self):
        self.setup_nodes()

    def add_options(self, parser):
        parser.add_argument("--dump", dest="dump", default=None,
                            help="Write the chain and the node's roots to this JSON file")

    def skip_test_if_missing_module(self):
        path = reference_path()
        if path is None or not (path / "lotus_v2_reference" / "block.py").is_file():
            raise SkipTest(f"reference model not found at {path}")
        try:
            import blake3  # noqa: F401
        except ImportError:
            raise SkipTest("the reference model needs the blake3 package")
        sys.path.insert(0, str(path))
        sys.path.insert(0, str(path / "tests"))

    # ---- the chain ----------------------------------------------------------

    def mine(self, wallet, count=1):
        return self.generate(wallet, count, sync_fun=self.no_op)

    def send(self, wallet, tx):
        wallet.sendrawtransaction(from_node=self.nodes[0], tx_hex=tx["hex"])
        return tx["txid"]

    def matured_coinbase(self, wallet):
        """One of the wallet's matured coinbase coins, the oldest first."""
        tip = self.nodes[0].getblockcount()
        coin = min((utxo for utxo in wallet.get_utxos(mark_as_spent=False)
                    if utxo["coinbase"]), key=lambda utxo: utxo["height"])
        assert tip + 1 - coin["height"] >= COINBASE_MATURITY
        return wallet.get_utxo(txid=coin["txid"], vout=coin["vout"])

    def descending_chain(self, wallet, length):
        """A chain of `length` payments, each spending the one before, whose
        ids descend: block order is the reverse of spending order. The fee of
        the first is varied until the ids fall that way."""
        funding = self.matured_coinbase(wallet)
        size = len(wallet.create_self_transfer(utxo_to_spend=funding)["tx"].serialize())
        base = wallet.default_fee(size, 1)
        for extra in range(1, 100_000):
            fee = wallet._currency.from_atoms(base + extra)
            chain = wallet.create_self_transfer_chain(
                chain_length=1, utxo_to_spend=funding, fee=fee)
            chain += wallet.create_self_transfer_chain(
                chain_length=length - 1, utxo_to_spend=chain[0]["new_utxo"])
            ids = [le(tx["txid"]) for tx in chain]
            if all(a > b for a, b in zip(ids, ids[1:])):
                return chain
        raise AssertionError("no descending chain found")

    def disagreeing_pair(self, wallet):
        """Two unrelated payments whose ids order one way as little-endian
        integers and the other way as byte strings."""
        first = wallet.create_self_transfer(utxo_to_spend=self.matured_coinbase(wallet))
        funding = self.matured_coinbase(wallet)
        size = len(first["tx"].serialize())
        base = wallet.default_fee(size, 1)
        raw = bytes.fromhex(first["txid"])[::-1]
        for extra in range(1, 100_000):
            second = wallet.create_self_transfer(
                utxo_to_spend=funding, fee=wallet._currency.from_atoms(base + extra))
            other = bytes.fromhex(second["txid"])[::-1]
            if (raw < other) != (le(first["txid"]) < le(second["txid"])):
                return first, second
        raise AssertionError("no pair found")

    def build_chain(self):
        node = self.nodes[0]
        wallet = NativeMiniWallet(node)
        marks = {}

        self.log.info("Coinbase-only blocks past coinbase maturity")
        self.mine(wallet, COINBASE_MATURITY + 12)

        self.log.info("One payment to a block, each spending a matured coinbase")
        for _ in range(3):
            txid = self.send(wallet, wallet.create_self_transfer(
                utxo_to_spend=self.matured_coinbase(wallet)))
            (block,) = self.mine(wallet)
            assert txid in node.getblock(block)["tx"]
        marks["matured coinbase spend"] = node.getblockcount()

        self.log.info("A parent and its child in one block, the child first")
        parent, child = self.descending_chain(wallet, 2)
        self.send(wallet, parent)
        self.send(wallet, child)
        (block,) = self.mine(wallet)
        assert_equal(node.getblock(block)["tx"][1:], [child["txid"], parent["txid"]])
        marks["child before parent"] = node.getblockcount()

        self.mine(wallet, 2)

        self.log.info("A chain of three in one block, in reverse")
        chain = self.descending_chain(wallet, 3)
        for tx in chain:
            self.send(wallet, tx)
        (block,) = self.mine(wallet)
        assert_equal(node.getblock(block)["tx"][1:], [tx["txid"] for tx in reversed(chain)])
        marks["chain of three in reverse"] = node.getblockcount()

        self.log.info("Two payments that byte order and integer order place differently")
        first, second = self.disagreeing_pair(wallet)
        self.send(wallet, first)
        self.send(wallet, second)
        (block,) = self.mine(wallet)
        mined = node.getblock(block)["tx"][1:]
        assert_equal(mined, sorted((first["txid"], second["txid"]), key=le))
        marks["byte order disagrees"] = node.getblockcount()

        self.log.info("Several unrelated payments and a chain in one block")
        for _ in range(4):
            self.send(wallet, wallet.create_self_transfer(
                utxo_to_spend=self.matured_coinbase(wallet)))
        for tx in wallet.create_self_transfer_chain(chain_length=3):
            self.send(wallet, tx)
        self.mine(wallet)
        marks["mixed block"] = node.getblockcount()

        self.mine(wallet, 8)
        assert node.getblockcount() >= 120
        return marks

    # ---- the comparison -----------------------------------------------------

    def served(self):
        from _replay import NodeBlock

        node = self.nodes[0]
        blocks = []
        for height in range(node.getblockcount() + 1):
            block_hash = node.getblockhash(height)
            monetary = node.getblockmonetarystate(block_hash)
            blocks.append(NodeBlock(
                bytes.fromhex(node.getblock(block_hash, 0)),
                bytes.fromhex(node.getblockheader(block_hash)["stateroot"])[::-1],
                bytes.fromhex(monetary["core"]),
                bytes.fromhex(monetary["history_root"])[::-1],
            ))
        return blocks

    def check_order(self, blocks, marks):
        """The node's order is the reference's order of the same bytes."""
        from _replay import REGTEST_TX_PROFILE, ordinary_txids
        from lotus_v2_reference.block import check_transaction_order, txid_order_key
        from lotus_v2_reference.block_wire import decode_block_wire
        from lotus_v2_reference.regtest_genesis import REGTEST_CHAIN_ID

        node = self.nodes[0]
        several = 0
        for height, served in enumerate(blocks):
            ids = ordinary_txids(served.wire)
            # The reference's id is the node's: the node prints it reversed.
            assert_equal([txid[::-1].hex() for txid in ids],
                         node.getblock(node.getblockhash(height))["tx"][1:])
            check_transaction_order(ids)
            assert_equal(ids, sorted(ids, key=txid_order_key))
            several += len(ids) > 1
        assert several >= 4

        # In the marked block the two ids ascend as integers and descend as
        # byte strings: only the little-endian reading accepts the node's block.
        ids = ordinary_txids(blocks[marks["byte order disagrees"]].wire)
        assert_equal(len(ids), 2)
        assert ids[0] > ids[1]
        assert txid_order_key(ids[0]) < txid_order_key(ids[1])

        # The same block with its two payments exchanged has the same header:
        # the transaction root commits to the set and not to its order. A
        # node that has not seen the block refuses that copy for its order,
        # and so does the reference; both then accept the block as mined.
        height = marks["byte order disagrees"]
        fresh = self.nodes[1]
        for served in blocks[1:height]:
            assert_equal(fresh.submitblock(served.wire.hex()), None)
        mined = blocks[height]
        swapped = FromHex(CBlock(), mined.wire.hex())
        swapped.vtx[1], swapped.vtx[2] = swapped.vtx[2], swapped.vtx[1]
        raw = swapped.serialize()
        assert_equal(len(raw), len(mined.wire))
        assert raw != mined.wire
        assert_equal(raw[:134], mined.wire[:134])
        assert_equal(fresh.submitblock(raw.hex()), "tx-ordering")
        assert_equal(fresh.getblockcount(), height - 1)
        try:
            decode_block_wire(raw, REGTEST_TX_PROFILE, REGTEST_CHAIN_ID)
        except ValueError as reason:
            assert_equal(str(reason), "transaction order")
        else:
            raise AssertionError("the reference accepted a block out of order")
        assert_equal(fresh.submitblock(mined.wire.hex()), None)
        assert_equal(fresh.getbestblockhash(), node.getblockhash(height))

    def run_test(self):
        marks = self.build_chain()
        blocks = self.served()
        if self.options.dump:
            with open(self.options.dump, "w", encoding="utf8") as out:
                json.dump({
                    "marks": marks,
                    # `txids` is the node's own list for the block, as it
                    # prints transaction ids; the rest is `_replay.NodeBlock`.
                    "blocks": [{"wire": b.wire.hex(), "state_root": b.state_root.hex(),
                                "monetary_record": b.monetary_record.hex(),
                                "history_root": b.history_root.hex(),
                                "txids": self.nodes[0].getblock(
                                    self.nodes[0].getblockhash(height))["tx"]}
                               for height, b in enumerate(blocks)],
                }, out, indent=0)
                out.write("\n")

        self.log.info("The node's block order is the reference's")
        self.check_order(blocks, marks)

        self.log.info("Replay %d blocks through the reference", len(blocks))
        from _replay import child_before_parent, replay

        results = replay(blocks)
        differing = [entry for entry in results if not entry.agrees]
        if differing:
            first = differing[0]
            self.log.error("First difference:\n%s", first.describe())
            self.log.error("%d of %d blocks compared before it agree",
                           first.height, len(blocks))
            raise AssertionError(
                f"node and reference differ first at height {first.height}: "
                f"{', '.join(first.differs)}")
        assert_equal(len(results), len(blocks))

        # The chain held what it was built to hold.
        assert sum(1 for entry in results if entry.transactions == 1) >= 100
        assert sum(entry.coinbase_spends for entry in results) >= 11
        assert sum(entry.in_block_spends for entry in results) >= 5
        assert_equal(child_before_parent(blocks[marks["child before parent"]].wire), 1)
        assert_equal(child_before_parent(blocks[marks["chain of three in reverse"]].wire), 2)
        # The coin tree root the node reports for each block is the
        # reference's.
        node = self.nodes[0]
        for entry in results:
            reported = node.getblockmonetarystate(
                node.getblockhash(entry.height))["utxo_root"]
            assert_equal(reported, entry.utxo_root[::-1].hex())
        self.log.info("All %d blocks agree: state root, coin tree root, "
                      "monetary record, history root", len(results))


if __name__ == "__main__":
    ReferenceRootsTest().main()
