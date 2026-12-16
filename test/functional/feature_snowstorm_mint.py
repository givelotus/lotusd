#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Two transactions that mint one token both freeze.

A mint input names a token, not a coin: it spends nothing, and any number of
transactions in one block can mint the same token. Two that spend different
coins and mint the same token are both valid together, so the rounds must not
set one against the other. Each is given to a different node; both spread, both
freeze at every node, and one block takes both.

A frozen layer that holds a mint, alone or with a child spending its output,
is a template as it is: the miner's check that each input spends a member or
a coin of the chain passes over the mint input, which spends neither. A layer
of a mint is kept frozen across a block of the layer before it, and mined from
the new tip's overlay.
"""
import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh, close_overlay
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import regtest_native_address

SIZE = 7
NODES = SIZE + 1
OP_TRUE = b"\x4e"
# The mint delta is pushed before the script runs: DROP it, then push 1.
MINT_SCRIPT = b"\x79\x4e"
FEE = 100_000
MINT_AMOUNT = 1000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    # Bytes(script) || Vec(siblings) || Vec(args), all empty but the script.
    return ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def spend_input(txid: bytes, vout: int, script: bytes) -> bytes:
    out = txid + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    return out + ser_compact_size(0) + ser_compact_size(1) + witness(script)


def mint_input(token_id: bytes, script: bytes) -> bytes:
    return token_id + struct.pack("<IIB", 0, 0xFFFFFFFF, 3) + witness(script)


def output(value: int, root: bytes, token_id: bytes = None) -> bytes:
    out = struct.pack("<BQ", 1 if token_id else 0, value)
    if token_id:
        out += token_id
    out += ser_compact_size(1) + root
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class SnowstormMintTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.extra_args = [MESH_ARGS + [
            "-snowstorm=1", "-snowstormidlepollms=100", f"-snowstormsamplesize={SIZE}",
            "-txrelayfanoutmin=0", "-txrelayfanoutmax=0",
            "-acceptnonstdtxn=0", "-coinbaseversion=7"]] * NODES

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()

    def mint(self, height):
        """Spend the coinbase of the block at `height` and mint the token beside it"""
        node = self.nodes[0]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        value = int(cb["vout"][0]["value"] * XEC)
        return v7(
            [spend_input(bytes.fromhex(cb["txid"])[::-1], 0, OP_TRUE),
             mint_input(self.token_id, MINT_SCRIPT)],
            [output(value - FEE, self.root), output(MINT_AMOUNT, self.root, self.token_id)])

    def coinbase_value(self, height):
        node = self.nodes[0]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return bytes.fromhex(cb["txid"])[::-1], int(cb["vout"][0]["value"] * XEC)

    def spend(self, height):
        """Spend the coinbase of the block at `height`"""
        txid, value = self.coinbase_value(height)
        return v7([spend_input(txid, 0, OP_TRUE)], [output(value - FEE, self.root)])

    def child_of(self, raw, txid):
        """Spend the first output of the mint `raw`, whose txid is `txid`"""
        value = self.nodes[0].decoderawtransaction(raw)["vout"][0]["value"]
        return v7([spend_input(bytes.fromhex(txid)[::-1], 0, OP_TRUE)],
                  [output(int(value * XEC) - FEE, self.root)])

    def mine_frozen_through_overlay(self, raws, closer_height):
        """Freeze `raws` as one layer and mine them from the frozen overlay"""
        node = self.nodes[0]
        before = [self.info(n)["frozen"]["overlay_size"] for n in self.nodes]
        txids = [node.sendrawtransaction(raw) for raw in raws]
        self.wait_until(lambda: all(
            self.info(n)["frozen"]["overlay_size"] == before[i] + len(raws)
            for i, n in enumerate(self.nodes)), timeout=60)
        closer = close_overlay(
            self, lambda: node.sendrawtransaction(self.spend(closer_height)), self.nodes)
        unusable = self.info(node)["template"]["unusable"]
        template = node.getblocktemplate()
        # The overlay one behind the newest, as it is: the mints and nothing
        # of ordinary selection, which would take the closer too.
        assert_equal(sorted(t["txid"] for t in template["transactions"]), sorted(txids))
        assert_equal(self.info(node)["template"]["unusable"], unusable)
        tip = self.generatetoaddress(node, 1, self.address, sync_fun=self.no_op)[0]
        assert_equal(sorted(node.getblock(tip, 1)["tx"][1:]), sorted(txids))
        self.wait_on_tip(tip=tip)
        self.mine_closer(closer)

    def carry_a_mint(self, spend_height, mint_height):
        """Freeze a spend, then a mint in a layer of its own. The miner's block
        holds the spend, the layer one behind the newest; every node keeps the
        mint's layer frozen on the new tip, and the next block holds it."""
        node = self.nodes[0]
        frozen_before = [self.info(n)["frozen"]["overlay_size"] for n in self.nodes]
        first = node.sendrawtransaction(self.spend(spend_height))
        self.wait_until(lambda: all(
            self.info(n)["frozen"]["overlay_size"] == frozen_before[i] + 1
            for i, n in enumerate(self.nodes)), timeout=60)
        mint = node.sendrawtransaction(self.mint(mint_height))
        self.wait_until(lambda: all(
            self.info(n)["frozen"]["overlay_size"] == frozen_before[i] + 2
            for i, n in enumerate(self.nodes)), timeout=60)
        carried = [self.info(n)["frozen"]["carried"] for n in self.nodes]
        tip = self.generatetoaddress(node, 1, self.address, sync_fun=self.no_op)[0]
        assert_equal(node.getblock(tip, 1)["tx"][1:], [first])
        self.wait_on_tip(tip=tip)
        self.wait_until(lambda: all(
            self.info(n)["frozen"]["carried"] == carried[i] + 1
            for i, n in enumerate(self.nodes)), timeout=60)
        for n in self.nodes:
            assert_equal(self.info(n)["frozen"]["overlay_size"], 1)
            assert mint in n.getrawmempool()
        unusable = self.info(node)["template"]["unusable"]
        tip = self.generatetoaddress(node, 1, self.address, sync_fun=self.no_op)[0]
        assert_equal(node.getblock(tip, 1)["tx"][1:], [mint])
        assert_equal(self.info(node)["template"]["unusable"], unusable)
        self.wait_on_tip(tip=tip)

    def mine_closer(self, closer):
        """Mine `closer`, frozen alone on the tip"""
        node = self.nodes[0]
        self.wait_until(lambda: all(self.info(n)["frozen"]["overlay_size"] == 1
                                    for n in self.nodes), timeout=60)
        tip = self.generatetoaddress(node, 1, self.address, sync_fun=self.no_op)[0]
        assert_equal(node.getblock(tip, 1)["tx"][1:], [closer])
        self.wait_on_tip(tip=tip)

    def run_test(self):
        self.root = lotus_v2_branch_leaf(OP_TRUE)
        self.token_id = lotus_v2_branch_leaf(MINT_SCRIPT)
        address = regtest_native_address(self.root)
        self.address = address
        self.generatetoaddress(self.nodes[0], 110, address, sync_fun=self.sync_blocks)
        # The tip that turns Snowstorm on, mined to the native address as the rest.
        self.wait_for_pollable(count=SIZE)
        self.generatetoaddress(self.nodes[0], 1, address, sync_fun=self.sync_blocks)
        self.wait_on_tip()
        for node in self.nodes:
            assert self.info(node)["host"]["in_rounds"]

        self.log.info("Two transactions mint one token, each spending a coin of its own")
        mints = [self.mint(1), self.mint(2)]
        for raw in mints:
            assert_equal(self.nodes[0].testvmtransaction(raw)["valid"], True)
        txids = [self.nodes[0].sendrawtransaction(mints[0]),
                 self.nodes[1].sendrawtransaction(mints[1])]
        assert txids[0] != txids[1]

        self.log.info("Neither is a conflict of the other: both reach every mempool and freeze")

        def report():
            for i, node in enumerate(self.nodes):
                info = self.info(node)
                pool = node.getrawmempool()
                self.log.info(
                    "node%d: mempool has %s of the two, frozen=%d, held=%d, losers_removed=%d, "
                    "frozen_conflicts=%d", i, [t in pool for t in txids],
                    info["bodies"]["frozen"], info["host"]["held_size"],
                    info["host"]["losers_removed"], info["host"]["frozen_conflicts"])
        try:
            self.wait_until(lambda: all(
                set(txids) <= set(n.getrawmempool()) and self.info(n)["bodies"]["frozen"] == 2
                for n in self.nodes), timeout=60)
        except AssertionError:
            report()
            raise
        for node in self.nodes:
            host = self.info(node)["host"]
            assert_equal(host["losers_removed"], 0)
            assert_equal(host["frozen_conflicts"], 0)

        self.log.info("One block takes both")
        # A block holds the frozen overlay one behind the newest.
        closer = close_overlay(
            self, lambda: self.nodes[0].sendrawtransaction(self.spend(3)), self.nodes)
        tip = self.generatetoaddress(self.nodes[2], 1, address, sync_fun=self.no_op)[0]
        assert_equal(sorted(self.nodes[2].getblock(tip, 1)["tx"][1:]), sorted(txids))
        # The block is still on its way to the other nodes.
        self.wait_on_tip(tip=tip)
        for node in self.nodes:
            for txid in txids:
                assert node.gettxout(txid, 1) is not None
        self.mine_closer(closer)

        self.log.info("A frozen mint is mined from the frozen overlay")
        self.mine_frozen_through_overlay([self.mint(4)], closer_height=5)

        self.log.info("So is a mint with a child spending its output, in one layer")
        mint = self.mint(6)
        mint_txid = self.nodes[0].decoderawtransaction(mint)["txid"]
        self.mine_frozen_through_overlay([mint, self.child_of(mint, mint_txid)],
                                         closer_height=7)

        self.log.info("A layer of a mint stays frozen across a block of the layer before it")
        self.carry_a_mint(spend_height=8, mint_height=9)


if __name__ == "__main__":
    SnowstormMintTest().main()
