#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Nodes whose coin caches differ agree on a block at a coin's expiry height.

Nothing happens to a coin at its expiry height: no node removes it, and no
coinbase may claim anything for it. So what a node happens to hold in its
coins cache cannot change the outcome of a block. Two launch-rule nodes on
one chain reach a coin's expiry height; only one of them has just read the
coin (gettxout puts it in the cache). Both offer the same coinbase value in
their templates, both accept the block mined at the expiry height, and both
end with the same coin set, the expired coin still in it.
"""

import re

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import MiniWalletV7

LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]
# The regtest minimum lifespan, in blocks.
MIN_LIFESPAN = 1000


class ExpirySweepSplitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 240
        self.extra_args = [LAUNCH] * 2

    def run_test(self):
        n0, n1 = self.nodes
        mw = MiniWalletV7(n0)
        self.generate(mw, 110)
        # A coin that will expire, and that nobody spends: one of 256
        # outputs, so that its share of the fee buys it few blocks past the
        # minimum lifespan.
        funding = mw.get_utxo()
        fee = 1
        while True:
            each = (funding["value"] - fee) // 256
            tx = build_v2_op_true_tx(int(funding["txid"], 16), funding["vout"], [each] * 256)
            res = n0.testmempoolaccept([tx.serialize().hex()], 0)[0]
            if res["allowed"]:
                break
            m = re.search(r"required=(\d+)", res.get("reject-details", "") + res["reject-reason"])
            assert m, res
            fee = int(m.group(1)) + 1000
        txid = n0.sendrawtransaction(tx.serialize().hex(), 0)
        self.generate(mw, 1)
        coin = {"txid": txid, "vout": 0}
        expiry = n0.gettxout(coin["txid"], coin["vout"])["expiryheight"]
        assert_equal(n1.gettxout(coin["txid"], coin["vout"])["expiryheight"], expiry)
        self.log.info(f"coin {coin['txid']}:{coin['vout']} expires at height {expiry}")
        assert MIN_LIFESPAN < expiry - n0.getblockcount() < 5 * MIN_LIFESPAN, expiry

        self.log.info("Mine to the block before the expiry height")
        while n0.getblockcount() < expiry - 1:
            n = min(500, expiry - 1 - n0.getblockcount())
            self.generatetoaddress(n0, n, V2_OP_TRUE_ADDRESS)
        mw.send_self_transfer()
        self.sync_mempools()

        self.log.info("Only node0 reads the coin; both offer the same coinbase")
        n0.gettxoutsetinfo()
        assert n0.gettxout(coin["txid"], coin["vout"]) is not None
        value = [n.getblocktemplate()["coinbasevalue"] for n in self.nodes]
        assert n0.gettxout(coin["txid"], coin["vout"]) is not None
        assert_equal(value[0], value[1])

        self.log.info("The block at the expiry height: both accept it, same coin set")
        block = self.generatetoaddress(n0, 1, V2_OP_TRUE_ADDRESS)[0]
        assert_equal(n0.getblockcount(), expiry)
        assert_equal(n1.getbestblockhash(), block)
        coinbase = n0.getblock(block, 2)["tx"][0]
        claimed = sum(int(o["value"] * 10**6) for o in coinbase["vout"])
        assert_equal(claimed, value[0])
        a, b = n0.gettxoutsetinfo(), n1.gettxoutsetinfo()
        for key in ("txouts", "hash_serialized", "total_amount"):
            assert_equal(a[key], b[key])
        for n in self.nodes:
            assert n.gettxout(coin["txid"], coin["vout"]) is not None

        self.log.info("And after it, still")
        self.generatetoaddress(n1, 5, V2_OP_TRUE_ADDRESS)
        a, b = n0.gettxoutsetinfo(), n1.gettxoutsetinfo()
        assert_equal(a["hash_serialized"], b["hash_serialized"])


if __name__ == "__main__":
    ExpirySweepSplitTest().main()
