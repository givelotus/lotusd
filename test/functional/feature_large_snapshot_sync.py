#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Two peers transfer a complete snapshot larger than one serving window."""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.currency import RpcCurrency
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class LargeSnapshotSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        source, joiner = self.nodes
        currency = RpcCurrency.from_node(source)

        def mine(n):
            self.generatetoaddress(
                source, n, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
            )

        # Spread the outputs over several blocks. Each coin carries at least
        # its outpoint and the single-branch output in the snapshot.
        mine(420)
        for height in range(1, 321):
            coinbase = source.getblock(source.getblockhash(height), 2)["tx"][0]
            value = currency.to_atoms(coinbase["vout"][0]["value"])
            tx = build_v2_op_true_tx(
                int(coinbase["txid"], 16), 0, [value * 9 // 2560] * 256
            )
            source.sendrawtransaction(tx.serialize().hex(), 0)
            if height % 32 == 0:
                mine(1)
        assert_equal(source.getrawmempool(), [])
        pivot = source.getbestblockhash()
        for height in range(1, source.getblockcount() + 1):
            joiner.submitheader(source.getblockheader(source.getblockhash(height), False))

        self.connect_nodes(1, 0)
        joiner.syncutxoshardswarm(pivot)
        self.wait_until(
            lambda: joiner.getfastsyncinfo()["swarm_state"] in ("completed", "failed"),
            timeout=90,
        )
        result = joiner.getfastsyncinfo()
        self.log.info("Snapshot result %s", result)
        assert_equal(result["banned_swarm_peers"], 0)
        assert_equal(result["swarm_state"], "completed")
        assert_equal(result["verified_shards"], result["total_non_empty_shards"])
        assert result["verified_shards"] > 0
        assert result["coins_imported"] >= 320 * 256
        assert_equal(joiner.getbestblockhash(), pivot)


if __name__ == "__main__":
    LargeSnapshotSyncTest().main()
