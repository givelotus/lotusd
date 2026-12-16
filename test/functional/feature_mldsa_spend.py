#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ML-DSA signatures spend coins, through CHECKDATASIGVERIFY profiles 4 to 6.

A coin is locked by the single script

    0 SIGHASH <ML-DSA public key> N(alg) CHECKDATASIGVERIFY 1

and spent with one argument, the ML-DSA signature (FIPS 204, pure, empty
context) of the input's mode 0 signing message, which SIGHASH computes. N(alg)
is 4 for ML-DSA-44 (1,312-byte key, 2,420-byte signature), 5 for ML-DSA-65
(1,952-byte key, 3,309-byte signature) and 6 for ML-DSA-87 (2,592-byte key,
4,627-byte signature). The signatures are made by
an independent pure-Python ML-DSA (test_framework/fips204.py).

The node runs the launch rules and requires standard transactions. The test
checks that
- a spend under each parameter set passes the mempool and is mined;
- the script's static charge includes the parameter set's price, 650,
  1,150 or 2,000 units, and the relay fee follows from it;
- a signature by another key, of another message, cut short by a byte, or
  empty, makes CHECKDATASIGVERIFY fail, and every entry point refuses it;
- a key of the wrong size committed in a coin's script is a script error;
- a block that holds a spend with a wrong signature is rejected.
"""

import re

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.authproxy import JSONRPCException
from test_framework.fips204 import ML_DSA
from test_framework.messages import COutPoint, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import (
    coin_of,
    new_v7_tx,
    signing_message,
    v2_op_true_txout,
    v2_txout,
    v7_input,
)

ATOMS = 10**6
COIN_ATOMS = 1000 * ATOMS
REJECT = "mandatory-script-verify-flag-failed (Witness program failed)"
SIGHASH, CHECKDATASIGVERIFY = b"\xc2", b"\xc6"
# name, selector, its push, key size, signature size, price
PARAMETER_SETS = [
    ("ML-DSA-44", 4, b"\x51", 1312, 2420, 650),
    ("ML-DSA-65", 5, b"\x52", 1952, 3309, 1150),
    ("ML-DSA-87", 6, b"\x53", 2592, 4627, 2000),
]


def push(data: bytes) -> bytes:
    if not data:
        return b"\x4c\x00"
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) < 253:
        return b"\x4c" + bytes([len(data)]) + data
    return b"\x4c\xfd" + len(data).to_bytes(2, "little") + data


def lock(key: bytes, selector_push: bytes) -> bytes:
    """0 SIGHASH <key> N(alg) CHECKDATASIGVERIFY 1"""
    return b"\x00" + SIGHASH + push(key) + selector_push + CHECKDATASIGVERIFY + b"\x4e"


class MlDsaSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def mine(self, count=1):
        return self.generatetoaddress(
            self.nodes[0], count, V2_OP_TRUE_ADDRESS, coinbase_version=7
        )

    def relay_fee(self, build):
        """The smallest fee the node relays build(fee) at, and the cost it
        priced the transaction at."""
        try:
            self.nodes[0].sendrawtransaction(build(0).serialize().hex(), 0)
        except JSONRPCException as refusal:
            message = refusal.error["message"]
            assert "indexed-fee-too-low" in message, message
            fee = int(re.search(r"required=(\d+)", message).group(1))
            rate = int(re.search(r"rate=(\d+)", message).group(1))
            return fee, fee * 1000 // rate
        raise AssertionError("the node relayed a transaction that pays nothing")

    def spend(self, coin, signer=None, fee=0, tamper=None):
        """Spend coin (txid, index, txout, script, scheme, secret key)."""
        txid, index, txout, script, scheme, secret = coin
        tx = new_v7_tx()
        tx.vin = [v7_input(COutPoint(int(txid, 16), index), script)]
        tx.vout = [v2_op_true_txout(COIN_ATOMS - fee)]
        message = signing_message(tx, [coin_of(txout)], 0, 0)
        if tamper == "message":
            message = bytes([message[0] ^ 1]) + message[1:]
        signature = scheme.sign(signer or secret, message, b"", bytes(32))
        if tamper == "short":
            signature = signature[:-1]
        elif tamper == "empty":
            signature = b""
        tx.vin[0].vWitnesses = [(script, [], [signature])]
        return tx

    def refused(self, tx, vm_error):
        """Every entry point refuses tx and names the VM's error."""
        node = self.nodes[0]
        raw = tx.serialize().hex()
        result = node.testvmtransaction(raw)
        assert_equal(result["valid"], False)
        assert_equal(result["invocations"][0]["error"], vm_error)
        assert_raises_rpc_error(-26, vm_error, node.sendrawtransaction, raw, 0)
        [accept] = node.testmempoolaccept([raw], 0)
        assert_equal(accept["allowed"], False)
        assert_equal(accept["reject-reason"], REJECT)
        assert vm_error in accept["reject-details"], accept["reject-details"]
        assert tx.txid_hex not in node.getrawmempool()

    def run_test(self):
        node = self.nodes[0]
        self.mine(102)

        self.log.info("Make keys and fund ML-DSA-44, ML-DSA-65 and ML-DSA-87 coins")
        keys, scripts = [], []
        for n, (name, _, selector_push, key_size, _, _) in enumerate(PARAMETER_SETS):
            scheme = ML_DSA(name)
            public, secret = scheme.keygen_internal(bytes([n + 1]) * 32)
            assert_equal(len(public), key_size)
            other_public, other_secret = scheme.keygen_internal(bytes([n + 9]) * 32)
            keys.append((scheme, public, secret, other_secret))
            scripts.append(lock(public, selector_push))
        # A coin whose committed key is one byte short of ML-DSA-44's.
        short_key_script = lock(keys[0][1][:-1], b"\x51")
        per_set = 4
        sets = range(len(PARAMETER_SETS))
        layout = [s for s in sets for _ in range(per_set)] + [len(PARAMETER_SETS)]
        all_scripts = scripts + [short_key_script]

        coinbase = node.getblock(node.getblockhash(1), 2)["tx"][0]
        value = int(coinbase["vout"][0]["value"] * ATOMS)

        def fund(fee):
            tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [1])
            tx.vout = [
                v2_txout(COIN_ATOMS, lotus_v2_branch_leaf(all_scripts[s]))
                for s in layout
            ]
            tx.vout.append(v2_op_true_txout(value - len(layout) * COIN_ATOMS - fee))
            return tx

        fee, _ = self.relay_fee(fund)
        funding = fund(fee)
        funding_txid = node.sendrawtransaction(funding.serialize().hex(), 0)
        assert funding_txid in node.getblock(self.mine()[0])["tx"]
        coins = {s: [] for s in sets}
        for n, s in enumerate(layout):
            if s == len(PARAMETER_SETS):
                short_key_coin = (funding_txid, n, funding.vout[n], short_key_script,
                                  keys[0][0], keys[0][2])
                continue
            scheme, _, secret, _ = keys[s]
            coins[s].append((funding_txid, n, funding.vout[n], scripts[s], scheme, secret))

        for s, (name, _, _, key_size, sig_size, price) in enumerate(PARAMETER_SETS):
            scheme, public, secret, other_secret = keys[s]
            self.log.info(f"{name}: a spend passes the mempool and is mined")
            fee, cost = self.relay_fee(lambda fee: self.spend(coins[s][0], fee=fee))
            tx = self.spend(coins[s][0], fee=fee)
            assert_equal(len(tx.vin[0].vWitnesses[0][2][0]), sig_size)
            result = node.testvmtransaction(tx.serialize().hex())
            assert_equal(result["valid"], True)
            txid = node.sendrawtransaction(tx.serialize().hex(), 0)
            assert txid in node.getrawmempool()
            assert txid in node.getblock(self.mine()[0])["tx"]
            assert_equal(node.getrawmempool(), [])

            self.log.info(f"{name}: the charge includes the price {price}")
            # Two units per byte the transaction travels in, plus the
            # script's static charge: one unit per script byte; 2 for each
            # of the constants 0, N(alg) and 1 (a base of 1 and a started
            # KiB of result); for the key's push, 1 and 1 per started KiB of
            # key (3 for ML-DSA-44 and -65, 4 for ML-DSA-87); 5 for SIGHASH
            # (a base of 4 and its 32-byte result); and the parameter set's
            # price for CHECKDATASIGVERIFY.
            key_push = 1 + -(-key_size // 1024)
            script_charge = len(scripts[s]) + 3 * 2 + key_push + 5 + price
            assert_equal(result["invocations"][0]["accounting_cost"], script_charge)
            assert_equal(cost, 2 * len(tx.serialize()) + script_charge)
            self.log.info(
                f"{name}: spend of {len(tx.serialize())} bytes, witness script "
                f"{len(scripts[s])} bytes, signature {sig_size} bytes, "
                f"script charge {script_charge} cu, relay cost {cost} cu"
            )

            self.log.info(f"{name}: wrong signatures fail CHECKDATASIGVERIFY")
            coin = coins[s][1]
            self.refused(self.spend(coin, signer=other_secret), "CHECKDATASIGVERIFY false")
            self.refused(self.spend(coin, tamper="message"), "CHECKDATASIGVERIFY false")
            self.refused(self.spend(coin, tamper="short"), "CHECKDATASIGVERIFY false")
            self.refused(self.spend(coin, tamper="empty"), "CHECKDATASIGVERIFY false")

            self.log.info(f"{name}: a block holding a wrong signature is rejected")
            fee, _ = self.relay_fee(lambda fee: self.spend(coin, fee=fee))
            bad = self.spend(coin, signer=other_secret, fee=fee)
            tip = node.getbestblockhash()
            try:
                self.generateblock(
                    node,
                    output=V2_OP_TRUE_ADDRESS,
                    transactions=[bad.serialize().hex()],
                    sync_fun=self.no_op,
                )
                raise AssertionError("a block was mined with a wrong ML-DSA signature")
            except JSONRPCException as refusal:
                assert "TestBlockValidity failed" in refusal.error["message"]
                assert "CHECKDATASIGVERIFY false" in refusal.error["message"]
            assert_equal(node.getbestblockhash(), tip)
            good = self.spend(coin, fee=fee)
            mined = self.generateblock(
                node,
                output=V2_OP_TRUE_ADDRESS,
                transactions=[good.serialize().hex()],
                sync_fun=self.no_op,
            )["hash"]
            assert good.txid_hex in node.getblock(mined)["tx"]

        self.log.info("A committed key of the wrong size is a script error")
        self.refused(self.spend(short_key_coin), "CHECKDATASIG ML-DSA key encoding")


if __name__ == "__main__":
    MlDsaSpendTest().main()
