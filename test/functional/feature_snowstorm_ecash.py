#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""An opt-in eCash peer relays and follows chain changes with a plain peer."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet


class SnowstormECashTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        common = ["-avalanche=0", "-txreconinterval=0"]
        self.extra_args = [common + ["-snowstorm=1"], common]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def run_test(self):
        opt_in, plain = self.nodes
        assert opt_in.getsnowstorminfo()["enabled"]
        assert not plain.getsnowstorminfo()["enabled"]
        wallet = MiniWallet(opt_in)
        self.generate(wallet, 102)

        payment = wallet.send_self_transfer(from_node=opt_in)["txid"]
        self.sync_mempools()
        assert payment in plain.getrawmempool()

        self.disconnect_nodes(0, 1)
        short = self.generate(wallet, 1, sync_fun=self.no_op)[0]
        assert payment in opt_in.getblock(short, 1)["tx"]
        plain_addr = plain.get_deterministic_priv_key().address
        for _ in range(2):
            self.generateblock(
                plain, output=plain_addr, transactions=[], sync_fun=self.no_op
            )
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.wait_until(lambda: payment in opt_in.getrawmempool())
        tip = plain.getbestblockhash()

        self.restart_node(0)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.wait_until(lambda: opt_in.getsnowstorminfo()["tip"] == tip)
        assert opt_in.getbestblockhash() == tip
        assert payment in opt_in.getrawmempool()


if __name__ == "__main__":
    SnowstormECashTest().main()
