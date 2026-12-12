#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block a node mines is one every other node accepts.

A payment with a value-carrying burn (OP_RETURN) output is sent to one node
only. That node mines it; a second node, which never saw the transaction,
must connect the block. The value on a burn output is an output of the
transaction, not part of its fee, so both nodes give the transaction's coins
the same fee share and expiry and derive the same state root from the block.

Run on the development profile, with -strictstateroot, and on the launch
issuance rules.
"""

from decimal import Decimal

from test_framework.messages import CTxOut
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

BURN_ATOMS = 5000


class BurnStateRootTest(BitcoinTestFramework):
    # The test runner runs all three: the development rules, the same with
    # every block required to commit its state root, and the launch rules.
    variants = {
        "default": {},
        "strict": {"strict": True},
        "launch": {"launch": True},
    }

    def add_options(self, parser):
        parser.add_argument(
            "--launch",
            action="store_true",
            help="Run on the launch issuance rules (-regtestlaunchissuance)",
        )
        parser.add_argument(
            "--strict",
            action="store_true",
            help="Require every block to commit its state root",
        )

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        args = ["-acceptnonstdtxn=1"]
        if self.options.launch:
            args.append("-regtestlaunchissuance")
        if self.options.strict:
            args.append("-strictstateroot")
        self.extra_args = [args, args]
        super().setup_network()

    def mine_and_offer(self, txid):
        """node0 mines its mempool; node1 is handed the block."""
        n0, n1 = self.nodes
        assert_equal(n1.getrawmempool(), [])
        block_hash = self.generate(n0, 1, sync_fun=self.no_op)[0]
        assert txid in n0.getblock(block_hash)["tx"]
        header = n0.getblockheader(block_hash)
        assert int(header["stateroot"], 16) != 0
        assert_equal(n1.submitblock(n0.getblock(block_hash, 0)), None)
        assert_equal(n1.getbestblockhash(), block_hash)
        return block_hash

    def run_test(self):
        n0, n1 = self.nodes
        wallet = MiniWallet(n0)
        self.generate(wallet, 10)
        self.generate(n0, 101)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)
        fee = Decimal("0.05") if self.options.launch else Decimal("0.001")

        self.log.info("An ordinary payment known only to the miner")
        plain = wallet.send_self_transfer(from_node=n0, fee=fee)
        self.mine_and_offer(plain["txid"])

        self.log.info("A payment with a value-carrying burn output")
        tx = wallet.create_self_transfer(fee=fee)["tx"]
        tx.vout[0].nValue -= BURN_ATOMS
        tx.vout.append(CTxOut(BURN_ATOMS, CScript([OP_RETURN, b"burn"])))
        txid = n0.sendrawtransaction(tx.serialize().hex())
        block_hash = self.mine_and_offer(txid)

        self.log.info("Both nodes hold the same coin, with the same expiry")
        coins = [n.gettxout(txid, 0) for n in self.nodes]
        assert coins[0] is not None
        assert_equal(coins[0], coins[1])
        assert_equal(n0.gettxout(txid, 1), None)
        a = n0.gettxoutsetinfo("muhash")
        b = n1.gettxoutsetinfo("muhash")
        for key in ("height", "bestblock", "txouts", "muhash", "total_amount"):
            assert_equal(a[key], b[key])

        self.log.info("A node that restarts keeps the block")
        self.restart_node(1)
        assert_equal(n1.getbestblockhash(), block_hash)

        self.log.info("The chain carries on from the burn block on both nodes")
        self.connect_nodes(0, 1)
        self.generate(n0, 1)
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())


if __name__ == "__main__":
    BurnStateRootTest().main()
