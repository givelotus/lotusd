# Copyright (c) 2023 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Test if the `BlockInfo` fields are set correctly in Chronik.
"""

from test_framework.address import (
    ADDRESS_ECREG_UNSPENDABLE,
    P2SH_OP_TRUE,
    SCRIPTSIG_OP_TRUE,
)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.currency import RpcCurrency
from test_framework.fees import tx_relay_fee
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.p2p import P2PDataStore
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, coin_atoms


class ChronikBlockInfoTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 1
    extra_args = [["-chronik"]]
    rpc_timeout = 240

    requires = {"chronik"}

    def run_test(self):
        node = self.nodes[0]
        node.setmocktime(1300000000)
        chronik = node.get_chronik_client()

        peer = node.add_p2p_connection(P2PDataStore())

        cointx, _ = self.mine_mature_coin(node)
        coinvalue = coin_atoms(node, cointx)
        currency = RpcCurrency.from_node(node)
        prev_hash = node.getbestblockhash()

        tx = CTransaction()
        tx.vin = [
            CTxIn(outpoint=COutPoint(int(cointx, 16), 0), scriptSig=SCRIPTSIG_OP_TRUE)
        ]
        tx.vout = [
            CTxOut(coinvalue, P2SH_OP_TRUE),
            CTxOut(1000, CScript([OP_RETURN, b"test"])),
        ]
        fee = tx_relay_fee(node, tx)
        tx.vout[0].nValue = coinvalue - fee - 1000

        txid = node.sendrawtransaction(tx.serialize().hex())

        tip_hash = self.generatetoaddress(node, 1, ADDRESS_ECREG_UNSPENDABLE)[-1]

        from test_framework.chronik.client import pb

        # The coinbase claims the block's subsidy and half of its fees
        tip_coinbase = sum(
            currency.to_atoms(out["value"])
            for out in node.getblock(tip_hash, 2)["tx"][0]["vout"]
        )

        assert_equal(
            chronik.block(tip_hash).ok(),
            pb.Block(
                block_info=pb.BlockInfo(
                    hash=bytes.fromhex(tip_hash)[::-1],
                    prev_hash=bytes.fromhex(prev_hash)[::-1],
                    height=102,
                    n_bits=0x207FFFFF,
                    timestamp=1300000018,
                    block_size=node.getblock(tip_hash)["size"],
                    num_txs=2,
                    num_inputs=2,
                    num_outputs=3,
                    sum_input_sats=str(coinvalue),
                    sum_coinbase_output_sats=str(tip_coinbase),
                    sum_normal_output_sats=str(coinvalue - fee),
                    sum_burned_sats="1000",
                ),
            ),
        )

        node.invalidateblock(tip_hash)
        chronik.block(tip_hash).err(404)

        tx2 = CTransaction()
        tx2.vin = [
            CTxIn(outpoint=COutPoint(int(txid, 16), 0), scriptSig=SCRIPTSIG_OP_TRUE)
        ]
        tx2.vout = [
            CTxOut(3000, CScript([OP_RETURN, b"test"])),
            CTxOut(5000, CScript([OP_RETURN, b"test"])),
            CTxOut(0, P2SH_OP_TRUE),
        ]
        fee2 = tx_relay_fee(node, tx2)
        tx2.vout[2].nValue = tx.vout[0].nValue - 8000 - fee2

        block = create_block(
            int(prev_hash, 16),
            create_coinbase(102, b"\x03" * 33),
            1300000500,
            txlist=[tx, tx2],
        )
        block.solve()
        peer.send_blocks_and_test([block], node)
        node.syncwithvalidationinterfacequeue()

        assert_equal(
            chronik.block(block.hash_hex).ok(),
            pb.Block(
                block_info=pb.BlockInfo(
                    hash=bytes.fromhex(block.hash_hex)[::-1],
                    prev_hash=bytes.fromhex(prev_hash)[::-1],
                    height=102,
                    n_bits=0x207FFFFF,
                    timestamp=1300000500,
                    block_size=len(block.serialize()),
                    num_txs=3,
                    num_inputs=3,
                    num_outputs=7,
                    sum_input_sats=str(coinvalue + tx.vout[0].nValue),
                    sum_coinbase_output_sats=str(
                        sum(out.nValue for out in block.vtx[0].vout)
                    ),
                    sum_normal_output_sats=str(
                        coinvalue - fee + tx.vout[0].nValue - fee2
                    ),
                    sum_burned_sats="9000",
                ),
            ),
        )


if __name__ == "__main__":
    ChronikBlockInfoTest().main()
