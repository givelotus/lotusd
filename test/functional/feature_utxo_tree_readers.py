#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""RPC readers of the UTXO tree keep the node up while the tree store flushes.

gettxout reads the published tip's UTXO tree while blocks that spend coins
are connected and every block is flushed, so the store deletes nodes the
readers' trees still use. The tree a reader holds stays readable, the node
keeps running, and every answer is either the coin or null.
"""

import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_rpc_proxy
from test_framework.wallet import MiniWallet

READERS = 4
BLOCKS = 30


class UtxoTreeReadersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0", "-rpcthreads=8"]]

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 120)
        node.gettxoutsetinfo()

        outpoints = [(u["txid"], u["vout"]) for u in wallet.get_utxos(mark_as_spent=False)]
        stop = threading.Event()
        errors = []
        reads = [0] * READERS

        def read(index):
            client = get_rpc_proxy(node.url, 0, timeout=60)
            i = index
            while not stop.is_set():
                txid, vout = outpoints[i % len(outpoints)]
                i += READERS
                try:
                    result = client.gettxout(txid, vout, False)
                    if result is not None:
                        assert "value" in result
                    reads[index] += 1
                except Exception as e:
                    errors.append(repr(e))
                    return

        threads = [threading.Thread(target=read, args=(n,)) for n in range(READERS)]
        for thread in threads:
            thread.start()
        try:
            for _ in range(BLOCKS):
                for _ in range(5):
                    wallet.send_self_transfer(from_node=node)
                self.generate(node, 1, sync_fun=self.no_op)
                node.gettxoutsetinfo()  # flushes, deleting the spent coins' nodes
        finally:
            time.sleep(1)
            stop.set()
            for thread in threads:
                thread.join()

        assert_equal(errors, [])
        assert all(count > 0 for count in reads)
        self.log.info(f"{sum(reads)} reads across {BLOCKS} flushes")
        # The node is still up and answers.
        assert_equal(node.getblockcount(), 120 + BLOCKS)


if __name__ == "__main__":
    UtxoTreeReadersTest().main()
