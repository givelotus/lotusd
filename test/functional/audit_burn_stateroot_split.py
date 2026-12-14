#!/usr/bin/env python3
"""AUDIT REPRODUCTION (not for merge).

A block mined from the mempool commits the state root computed from the
mempool overlay; a node that did not have the block's transactions in its
mempool recomputes the root from the block. The two computations price a
transaction's fee-per-output differently when the transaction has a
value-carrying unspendable (OP_RETURN) output. Expect: node1, with an empty
mempool, rejects node0's honestly mined block.
"""
from test_framework.messages import CTxOut, FromHex, CTransaction
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class BurnStateRootSplit(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        import os
        launch = ["-regtestlaunchissuance"] if os.environ.get("AUDIT_LAUNCH") else []
        self.fee = __import__("decimal").Decimal(os.environ.get("AUDIT_FEE", "0"))
        self.extra_args = [["-acceptnonstdtxn=1"] + launch] * 2

    def run_test(self):
        n0, n1 = self.nodes
        wallet = MiniWallet(n0)
        self.generate(wallet, 10)
        self.generate(n0, 101)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)

        def mine_and_offer(label):
            h = self.generate(n0, 1, sync_fun=self.no_op)[0]
            hdr = n0.getblockheader(h)
            self.log.info(f"{label}: block {h} stateroot fields: "
                          f"{ {k: v for k, v in hdr.items() if 'root' in k.lower()} }")
            res = n1.submitblock(n0.getblock(h, 0))
            self.log.info(f"{label}: node1 submitblock -> {res!r}; node1 tip == block: {n1.getbestblockhash() == h}")
            return h, res

        self.log.info("Control: an ordinary payment known only to node0's mempool")
        t = wallet.send_self_transfer(from_node=n0, fee=self.fee)
        assert_equal(n1.getrawmempool(), [])
        h, res = mine_and_offer("control")
        assert t["txid"] in n0.getblock(h)["tx"]
        assert_equal(res, None)
        assert_equal(n1.getbestblockhash(), h)

        self.log.info("A payment with a 5000-atom OP_RETURN output, known only to node0's mempool")
        created = wallet.create_self_transfer(fee=self.fee)
        tx = created["tx"]
        tx.vout[0].nValue -= 5000
        tx.vout.append(CTxOut(5000, CScript([OP_RETURN, b"audit"])))
        txid = n0.sendrawtransaction(tx.serialize().hex())
        assert_equal(n1.getrawmempool(), [])
        h, res = mine_and_offer("burn")
        assert txid in n0.getblock(h)["tx"]
        self.log.info(f"RESULT node0 accepted its own block at height {n0.getblockcount()}; node1 -> {res!r} at height {n1.getblockcount()}")
        assert_equal(res, "bad-blk-stateroot")

        self.log.info("Same transaction shape when node1 also has it in its mempool")
        created = wallet.create_self_transfer(fee=self.fee)
        tx2 = created["tx"]
        tx2.vout[0].nValue -= 5000
        tx2.vout.append(CTxOut(5000, CScript([OP_RETURN, b"audit2"])))
        raw2 = tx2.serialize().hex()
        n1.sendrawtransaction(raw2)
        n1.submitblock  # node1 is one block behind node0: put node0 back on node1's tip
        n0.invalidateblock(h)
        n0.sendrawtransaction(raw2) if tx2.txid_hex not in n0.getrawmempool() else None
        # drop the first burn tx from node0 so both mempools hold only tx2
        self.log.info(f"node0 mempool {n0.getrawmempool()} node1 mempool {n1.getrawmempool()}")
        n1.sendrawtransaction(tx.serialize().hex())
        assert_equal(sorted(n0.getrawmempool()), sorted(n1.getrawmempool()))
        self.bump = getattr(self, "bump", 0)
        n0.setmocktime(n0.getblockheader(n0.getbestblockhash())["time"] + 600)
        h2 = self.generate(n0, 1, sync_fun=self.no_op)[0]
        res2 = n1.submitblock(n0.getblock(h2, 0))
        self.log.info(f"RESULT with the txs in node1's mempool too: node1 -> {res2!r}, tip match {n1.getbestblockhash() == h2}")


if __name__ == "__main__":
    BurnStateRootSplit().main()
