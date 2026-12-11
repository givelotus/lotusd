#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Finalizing a native PSBT and the mempool give the same verdict.

Finalization asks the node's mempool acceptance whether the transaction can
be spent now, so there is one set of rules. A signed PSBT whose input has a
relative lock of five blocks is reported incomplete, with the mempool's
reason, while the mempool refuses the same transaction, and complete once the
mempool accepts it. A sequence number with the high bit set other than
0xffffffff is not a way to switch the lock off: no such transaction can be
encoded.
"""

from rpc_psbt_native import args, encode, prop
from test_framework.key import ECKey
from test_framework.messages import (
    XEC,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    blake3_single_chunk,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import NativeMiniWallet
from test_framework.wallet_util import bytes_to_wif

LOCK_BLOCKS = 5
# What the template leaves for the fee, in atoms.
FEE = 100_000


class NativePsbtRelativeLockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-coinbaseversion=7"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def template(self, outpoint, program, amount, sequence):
        tx = CTransaction()
        tx.nVersion = 7
        txin = CTxIn(COutPoint(int(outpoint[0], 16), outpoint[1]), nSequence=sequence)
        txin.nFlags, txin.nPathIndex = 1, 0
        txin.vWitnesses = [(program, [], [])]
        tx.vin = [txin]
        tx.vout = [CTxOut(amount - FEE, b"\x4e")]
        return tx.serialize().hex()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        miner = NativeMiniWallet(node)
        self.generate(miner, 101)
        key = ECKey()
        key.set((3).to_bytes(32, "big"), True)
        public = key.get_pubkey().get_bytes()[1:]
        program = b"\x7a\xba\x20" + blake3_single_chunk(public) + b"\x92\xbb"
        wallet.importprivkey(bytes_to_wif(key.get_bytes()), "", False)
        amount = 1_000 * XEC
        funded = miner.send_to(from_node=node, scriptPubKey=program, amount=amount)
        self.generate(miner, 1)

        self.log.info("Sign a PSBT whose input is locked for five blocks")
        document = node.decodepsbt(
            node.converttopsbt(self.template(funded, program, amount, LOCK_BLOCKS))
        )
        document["inputs"][0][prop(2, b"\x00\x00")] = args([b"", public])
        document["inputs"][0][prop(3, b"\x00" * 4)] = (b"\x00\x00" + public).hex()
        document["inputs"][0][prop(0x80)] = "00ff"
        unsigned = node.utxoupdatepsbt(encode(document))
        processed = wallet.walletprocesspsbt(unsigned, finalize=False)
        assert_equal(processed["complete"], False)
        signed = processed["psbt"]

        self.log.info("Too early: finalization and the mempool refuse alike")
        early = node.finalizepsbt(signed)
        assert_equal(early["complete"], False)
        assert "non-BIP68-final" in early["error"], early["error"]

        self.log.info("After five blocks both accept")
        self.generate(miner, LOCK_BLOCKS - 1)
        final = node.finalizepsbt(signed)
        assert_equal(final["complete"], True)
        assert_equal(node.testmempoolaccept([final["hex"]])[0]["allowed"], True)
        assert_equal(wallet.walletprocesspsbt(unsigned)["complete"], True)

        self.log.info("One block back the same transaction is refused by both")
        tip = node.getbestblockhash()
        node.invalidateblock(tip)
        refused = node.testmempoolaccept([final["hex"]])[0]
        assert_equal(refused["allowed"], False)
        assert_equal(refused["reject-reason"], "non-BIP68-final")
        again = node.finalizepsbt(signed)
        assert_equal(again["complete"], False)
        assert "non-BIP68-final" in again["error"], again["error"]
        node.reconsiderblock(tip)
        txid = node.sendrawtransaction(final["hex"])
        assert txid in node.getrawmempool()

        self.log.info("The high bit does not switch a relative lock off")
        other = miner.send_to(from_node=node, scriptPubKey=program, amount=amount)
        self.generate(miner, 1)
        for sequence in (0x80000000 | LOCK_BLOCKS, 0x80000000):
            raw = self.template(other, program, amount, sequence)
            assert_raises_rpc_error(
                -22, "TX decode failed", node.testmempoolaccept, [raw]
            )
        raw = self.template(other, program, amount, 0xFFFFFFFF)
        verdict = node.testmempoolaccept([raw])[0]
        assert verdict["reject-reason"] != "non-BIP68-final", verdict

if __name__ == "__main__":
    NativePsbtRelativeLockTest().main()
