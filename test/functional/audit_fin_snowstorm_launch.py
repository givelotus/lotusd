#!/usr/bin/env python3
"""Audit (finality): a payment on the launch rules with Snowstorm ON.

Snowstorm turns on for a tip only when a node has 37 outbound Snowstorm
peers. No shipped test runs it on the launch issuance rules. A 38-node mesh
on the launch rules: a native payment submitted on one node must reach every
mempool through reconciliation, enter another node's template, and be mined.
"""
import time
from decimal import Decimal

from test_framework.snowstorm import MESH_ARGS, MESH_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
T = 600


class AuditFinSnowstormLaunch(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = MESH_SIZE
        self.setup_clean_chain = True
        self.rpc_timeout = 240
        self.wallet_names = []
        self.extra_args = [MESH_ARGS + LAUNCH + ["-snowstorm=1"]] * MESH_SIZE

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh(timeout=T)

    def pay(self, wallet, node, dest, amount):
        prepared = wallet.walletcreatefundednativepsbt([{dest: amount}])
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        assert_equal(signed["complete"], True)
        return node.sendrawtransaction(node.finalizepsbt(signed["psbt"])["hex"])

    def run_test(self):
        sender = self.nodes[0]
        miner = self.nodes[5]
        for n in (sender, miner):
            n.createwallet(wallet_name=self.default_wallet_name, descriptors=self.options.descriptors, load_on_startup=True)
        wallet = sender.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        miner_address = miner.get_wallet_rpc(self.default_wallet_name).getnewaddress(
            "mine", "native")
        dest = miner.get_wallet_rpc(self.default_wallet_name).getnewaddress("pay", "native")
        self.generatetoaddress(sender, 110, address,
                               sync_fun=lambda: self.sync_blocks(timeout=T))
        self.wait_for_pollable(timeout=T)
        tip = self.generatetoaddress(sender, 1, address, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(n.getbestblockhash() == tip for n in self.nodes), timeout=T)
        self.wait_on_tip(timeout=T)
        info = self.info(sender)
        self.log.info("snowstorm_on=%s exclusive=%s pollable=%s", info["snowstorm_on"],
                      info["host"]["exclusive_relay"], info["host"]["pollable_peers"])
        assert all(self.info(n)["host"]["exclusive_relay"] for n in self.nodes)

        self.log.info("A native payment with Snowstorm on")
        txid = self.pay(wallet, sender, dest, Decimal("1.000000"))
        sent = time.time()

        def have():
            return sum(txid in n.getrawmempool() for n in self.nodes)
        last = -1
        deadline = time.time() + 180
        while time.time() < deadline:
            n = have()
            if n != last:
                self.log.info("t+%.1fs: in %d of %d mempools", time.time() - sent, n,
                              self.num_nodes)
                last = n
            if n == self.num_nodes:
                break
            time.sleep(1)
        host = self.info(sender)
        self.log.info("sender: stalled_relay_bodies=%s stalled_relay_announced=%s bodies=%s "
                      "last_error=%s", host["host"]["stalled_relay_bodies"],
                      host["host"]["stalled_relay_announced"], host["bodies"],
                      host["last_error"])
        minfo = self.info(miner)
        self.log.info("miner: bodies=%s batches=%s frozen_absent=%s", minfo["bodies"],
                      len(minfo["batches"]), minfo["frozen_absent_members"])
        assert_equal(last, self.num_nodes)

        self.log.info("It enters another node's template and block")
        start = time.time()
        in_template = False
        while time.time() < start + 120:
            tmpl = miner.getblocktemplate()
            if txid in {t["txid"] for t in tmpl["transactions"]}:
                in_template = True
                break
            time.sleep(2)
        self.log.info("in miner template after %.1fs: %s", time.time() - start, in_template)
        block = self.generatetoaddress(miner, 1, miner_address, sync_fun=self.no_op)[0]
        mined = txid in miner.getblock(block)["tx"]
        self.log.info("mined in next block: %s", mined)
        self.wait_until(lambda: all(n.getbestblockhash() == block for n in self.nodes),
                        timeout=T)
        self.log.info("mempools after block: %s",
                      sorted({len(n.getrawmempool()) for n in self.nodes}))
        assert in_template and mined


if __name__ == "__main__":
    AuditFinSnowstormLaunch().main()
