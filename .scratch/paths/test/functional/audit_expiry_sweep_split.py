#!/usr/bin/env python3
"""AUDIT REPRODUCTION (not for merge).

Block validation sweeps expired coins from the coins cache of the view the
block is connected in (CCoinsViewCache::SweepExpiredCoins iterates cacheCoins
only), and the number swept raises the coinbase entitlement (cleaning bounty).
Two nodes on the same chain whose coin caches differ therefore

  1. end up with different UTXO sets after the same honest block, and
  2. disagree on the validity of a block whose coinbase claims the bounty.

The test mines past the minimum coin lifespan (131400 blocks), copies the
datadir to a second node so both hold the identical chain, loads the expiring
coin into ONE node's cache with a read-only RPC (gettxout), and then shows
both effects under the launch rules (-regtestlaunchissuance).
"""

import os
import shutil
import time
from decimal import Decimal

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlock, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.txtools import pad_tx
from test_framework.util import assert_equal

ATOMS = 10**6
MIN_LIFESPAN = 131400
BOUNTY_PER_COIN = 2000


class ExpirySweepSplit(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 3600
        self.extra_args = [
            ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1",
             "-checkmempool=0", "-nodebuglogfile"]
        ] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # Start both nodes; never connect them until the very end.
        self.setup_nodes()

    def pay(self, wallet, node, dest, amount):
        prepared = wallet.walletcreatefundednativepsbt([{dest: amount}])
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        assert_equal(signed["complete"], True)
        raw = node.finalizepsbt(signed["psbt"])["hex"]
        txid = node.sendrawtransaction(raw)
        return txid, raw, int(prepared["fee"] * ATOMS), prepared["changepos"]

    def run_test(self):
        n0, n1 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        fund = wallet.getnewaddress("fund", "native")
        n0.createwallet("recipient")
        recipient = n0.get_wallet_rpc("recipient")
        n0.createwallet("sink")
        sink = n0.get_wallet_rpc("sink").getnewaddress("sink", "native")
        n0.unloadwallet("sink")

        self.generatetoaddress(n0, 110, fund, sync_fun=self.no_op)

        self.log.info("Create the ordinary coin that will expire")
        dest = recipient.getnewaddress("expiring", "native")
        txid, _, fee_atoms, changepos = self.pay(wallet, n0, dest, Decimal("1"))
        created = self.generatetoaddress(n0, 1, sink, sync_fun=self.no_op)[0]
        h_created = n0.getblockcount()
        assert txid in n0.getblock(created)["tx"]
        decoded = n0.getrawtransaction(txid, True, created)
        n_out = len(decoded["vout"])
        assert_equal(n_out, 2)
        expiring_vout = 1 - changepos
        # Keep the wallet away from the sibling (change) coin, which expires
        # at the same height.
        wallet.lockunspent(False, [{"txid": txid, "vout": changepos}])
        expiry = h_created + MIN_LIFESPAN + fee_atoms // n_out
        self.log.info(
            f"coin {txid}:{expiring_vout} created at {h_created}, fee {fee_atoms} atoms, "
            f"expires at height {expiry}"
        )

        self.log.info("Mine to two blocks below the expiry height")
        start = time.time()
        target = expiry - 2
        while n0.getblockcount() < target:
            n = min(2000, target - n0.getblockcount())
            self.generatetoaddress(n0, n, sink, sync_fun=self.no_op)
            h = n0.getblockcount()
            if h % 10000 < 2000:
                rate = (h - h_created) / (time.time() - start)
                self.log.info(f"height {h}, {rate:.0f} blocks/s")
        assert_equal(n0.getblockcount(), expiry - 2)

        self.log.info("PHASE A: a mempool transaction whose input expires before it is mined")
        stuck_txid, _, _, _ = self.pay(recipient, n0, wallet.getnewaddress("back", "native"), Decimal("0.5"))
        assert_equal(n0.getrawmempool(), [stuck_txid])
        spent = n0.getrawtransaction(stuck_txid, True)["vin"]
        self.log.info(f"stuck tx {stuck_txid} spends {[(i['txid'], i['vout']) for i in spent]}")
        # A block that does not include it (any miner may leave a transaction out).
        n0.generateblock(sink, [])
        assert_equal(n0.getblockcount(), expiry - 1)
        self.log.info(f"after block {expiry - 1} without it, mempool = {n0.getrawmempool()}")
        results_a = {}
        for name, call in (("generatetoaddress", lambda: n0.generatetoaddress(1, sink)),
                           ("getblocktemplate", lambda: n0.getblocktemplate())):
            try:
                call()
                results_a[name] = "ok"
            except Exception as e:  # noqa
                results_a[name] = str(e)[:200]
        self.log.info(f"RESULT_A height={n0.getblockcount()} mempool={n0.getrawmempool()} {results_a}")
        if n0.getblockcount() != expiry - 1:
            raise AssertionError("mining unexpectedly succeeded; later phases need tip at expiry-1")

        self.log.info("Give node1 the identical chain by copying node0's datadir")
        self.stop_nodes()
        mp = os.path.join(str(n0.chain_path), "mempool.dat")
        if os.path.exists(mp):
            os.remove(mp)
        src, dst = str(n0.chain_path), str(n1.chain_path)
        self.log.info(f"node0 chain dir entries: {sorted(os.listdir(src))}")
        keep = {"wallets", "debug.log", "peers.dat", "banlist.dat", "banlist.json",
                "anchors.dat", "node_tls_cert.pem", "node_tls_key.pem", "debug-framework.jsonl", ".cookie", "lotusd.pid", ".lock", "settings.json",
                "mempool.dat", "fee_estimates.dat"}
        for name in os.listdir(dst):
            if name not in keep:
                p = os.path.join(dst, name)
                shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
        for name in os.listdir(src):
            if name in keep:
                continue
            s, d = os.path.join(src, name), os.path.join(dst, name)
            shutil.copytree(s, d) if os.path.isdir(s) else shutil.copy2(s, d)
        self.start_nodes()
        n0, n1 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())
        assert_equal(n0.getblockcount(), expiry - 1)
        parent = n0.getbestblockhash()

        self.log.info("A fee-paying transaction for the next block (in node0's mempool)")
        n0.loadwallet("recipient") if "recipient" not in n0.listwallets() else None
        recipient = n0.get_wallet_rpc("recipient")
        fee_txid, fee_raw, fee2_atoms, _ = self.pay(
            wallet, n0, recipient.getnewaddress("fee", "native"), Decimal("2")
        )
        bounty = min(BOUNTY_PER_COIN, fee2_atoms // 2)
        assert bounty > 0
        self.log.info(f"fee tx pays {fee2_atoms} atoms; one swept coin is worth a bounty of {bounty}")

        self.log.info("ONLY node0 reads the expiring coin (read-only RPC puts it in the coins cache)")
        assert n0.gettxout(txid, expiring_vout) is not None
        before0 = n0.gettxoutsetinfo()
        before1 = n1.gettxoutsetinfo()
        assert_equal(before0["txouts"], before1["txouts"])
        # gettxoutsetinfo flushes; read the coin again so it is cached on node0.
        assert n0.gettxout(txid, expiring_vout) is not None

        self.log.info("Effect 1: the same honest block leaves different UTXO sets")
        honest = self.generatetoaddress(n0, 1, sink, sync_fun=self.no_op)[0]
        assert fee_txid in n0.getblock(honest)["tx"]
        honest_hex = n0.getblock(honest, 0)
        r_honest = n1.submitblock(honest_hex)
        self.log.info(f"RESULT_B honest block {honest} at height {expiry} mined by node0 (coin cached): node1 submitblock -> {r_honest!r}")
        if n1.getbestblockhash() != honest:
            self.log.info("node1 REJECTED node0's honest block; skipping UTXO-set comparison")
        after0 = n0.gettxoutsetinfo()
        after1 = n1.gettxoutsetinfo()
        self.log.info(f"node0 txouts {after0['txouts']}  node1 txouts {after1['txouts']}")
        self.log.info(f"node0 utxo info {after0}")
        self.log.info(f"node1 utxo info {after1}")
        utxo_sets_differ = after0["txouts"] != after1["txouts"]

        cb_txid = n0.getblock(honest)["tx"][0]
        cb = n0.getrawtransaction(cb_txid, True, honest)
        honest_claim = sum(int(o["value"] * ATOMS) for o in cb["vout"])
        self.log.info(f"honest coinbase claims {honest_claim} atoms (no bounty)")

        self.log.info("Effect 2: a block claiming the bounty splits the two nodes")
        for node in (n0, n1):
            node.invalidateblock(honest)
            assert_equal(node.getbestblockhash(), parent)
        self.log.info(f"mempools after invalidate: {n0.getrawmempool()} / {n1.getrawmempool()}")
        # node0's undo data put the swept coin back; make sure it is cached.
        assert n0.gettxout(txid, expiring_vout, False) is not None

        height = expiry
        tip_time = n0.getblockheader(parent)["time"]
        fee_tx = FromHex(CBlock(), honest_hex).vtx[1]

        def block_claiming(claim):
            coinbase = create_coinbase(height)
            pad_tx(coinbase)
            coinbase.vout[0].nValue = claim
            block = create_block(
                int(parent, 16), coinbase, tip_time + 1, txlist=[fee_tx], height=height
            )
            block.solve()
            return block

        over = block_claiming(honest_claim + bounty)
        r0 = n0.submitblock(over.serialize().hex())
        r1 = n1.submitblock(over.serialize().hex())
        self.log.info(f"bounty-claiming block {over.hash_hex}: node0 -> {r0!r}, node1 -> {r1!r}")
        self.log.info(f"node0 tip {n0.getbestblockhash()} height {n0.getblockcount()}")
        self.log.info(f"node1 tip {n1.getbestblockhash()} height {n1.getblockcount()}")

        self.log.info(f"RESULT utxo_sets_differ={utxo_sets_differ} node0={r0!r} node1={r1!r}")
        assert_equal(r0, None)
        assert_equal(n0.getbestblockhash(), over.hash_hex)
        assert_equal(r1, "bad-cb-amount")
        assert_equal(n1.getbestblockhash(), parent)

        self.log.info("Connected, node1 never follows node0's longer chain")
        self.generatetoaddress(n0, 5, sink, sync_fun=self.no_op)
        try:
            self.connect_nodes(0, 1)
        except Exception as e:  # noqa
            self.log.info(f"connect failed: {e}")
        time.sleep(15)
        assert_equal(n0.getblockcount(), expiry + 5)
        assert_equal(n1.getblockcount(), expiry - 1)
        self.log.info(f"node1 chaintips: {n1.getchaintips()}")
        self.log.info("CHAIN SPLIT REPRODUCED")


if __name__ == "__main__":
    ExpirySweepSplit().main()
