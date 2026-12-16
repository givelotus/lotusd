#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""CHECKMULTISIG (opcode c4) in version 7 transactions, on the launch rules.

A 2-of-3 coin is locked by the single script

    <key 1> <key 2> <key 3> 2 3 CHECKMULTISIG

and spent with the arguments  bitfield, signature, signature: the bitfield
names which two keys signed and the signatures follow in key order.

The node runs the launch issuance rules and requires standard transactions,
as mainnet and testnet do. The test checks that
- getvmprofile lists c4 as an assigned opcode;
- funding the coins and spending one with keys 1 and 3 passes the mempool
  and is mined, with every other pair working as well;
- the static charge is the price of two signature checks, not of three and
  not of the worst case: the node asks the same relay fee as for a script of
  two CHECKSIGs of the same length;
- a bitfield that names a pair other than the one that signed, signatures in
  the wrong order, or a signature of 64 zero bytes make CHECKMULTISIG push
  false, so the script ends false (there is no abstain value);
- a bitfield with the wrong number of bits, a bit beyond the last key, and a
  missing signer are script errors that name CHECKMULTISIG;
- each is refused by sendrawtransaction, testmempoolaccept and
  testvmtransaction alike;
- a block that holds such a spend is rejected.
"""

import re

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.authproxy import JSONRPCException
from test_framework.key import SECP256K1, SECP256K1_G
from test_framework.messages import COutPoint, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import (
    bip340_sign,
    coin_of,
    new_v7_tx,
    signing_message,
    v2_op_true_txout,
    v2_txout,
    v7_input,
)

ATOMS = 10**6
COIN_ATOMS = 1000 * ATOMS
COINS = 12
CHECKMULTISIG = b"\xc4"
SIG_PRICE = 320
REJECT = "mandatory-script-verify-flag-failed (Witness program failed)"

SECRETS = [bytes(31) + bytes([i]) for i in (1, 2, 3)]


def xonly(secret: bytes) -> bytes:
    point = SECP256K1.affine(
        SECP256K1.mul([(SECP256K1_G, int.from_bytes(secret, "big"))])
    )
    return point[0].to_bytes(32, "big")


KEYS = [xonly(secret) for secret in SECRETS]
# <key 1> <key 2> <key 3> 2 3 CHECKMULTISIG
MULTISIG = b"".join(b"\x20" + key for key in KEYS) + b"\x4f\x50" + CHECKMULTISIG


def bitfield(selected) -> bytes:
    return bytes([sum(1 << i for i in selected)])


class CheckMultisigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def setup_network(self):
        # Where Chronik is built, the node also indexes: the last step checks
        # that the indexer follows these coins.
        self.chronik = self.is_chronik_compiled()
        if self.chronik:
            self.extra_args[0].append("-chronik")
        super().setup_network()

    def mine(self, count=1):
        return self.generatetoaddress(
            self.nodes[0], count, V2_OP_TRUE_ADDRESS, coinbase_version=7
        )

    def relay_fee(self, build):
        """The smallest fee the node relays build(fee) at, and the cost it
        priced the transaction at."""
        node = self.nodes[0]
        try:
            node.sendrawtransaction(build(0).serialize().hex(), 0)
        except JSONRPCException as refusal:
            message = refusal.error["message"]
            assert "indexed-fee-too-low" in message, message
            fee = int(re.search(r"required=(\d+)", message).group(1))
            rate = int(re.search(r"rate=(\d+)", message).group(1))
            return fee, fee * 1000 // rate
        raise AssertionError("the node relayed a transaction that pays nothing")

    def spend(self, coin, selected, signers=None, fee=0, field=None, script=MULTISIG):
        """Spend multisig coin number `coin`: the bitfield names `selected`
        and `signers` (key indexes, in the order given) sign."""
        txid, index, txout = self.coins[coin]
        tx = new_v7_tx()
        tx.vin = [v7_input(COutPoint(int(txid, 16), index), script)]
        tx.vout = [v2_op_true_txout(COIN_ATOMS - fee)]
        message = signing_message(tx, [coin_of(txout)], 0, 0)
        signers = selected if signers is None else signers
        signatures = [bip340_sign(SECRETS[i], message) for i in signers]
        field = bitfield(selected) if field is None else field
        tx.vin[0].vWitnesses = [(script, [], [field, *signatures])]
        return tx

    def send_spend(self, coin, selected):
        fee, cost = self.relay_fee(lambda fee: self.spend(coin, selected, fee=fee))
        tx = self.spend(coin, selected, fee=fee)
        txid = self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)
        assert txid in self.nodes[0].getrawmempool()
        return txid, cost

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

        self.log.info("getvmprofile lists c4 as assigned")
        profile = node.getvmprofile()
        classes = {entry["byte"]: entry["class"] for entry in profile["opcodes"]}
        assert_equal(classes["c4"], "assigned")
        assert_equal(classes["bb"], "assigned")
        assert_equal(classes["c5"], "assigned")
        assert_equal(classes["c6"], "assigned")
        assert_equal(classes["85"], "assigned")
        assert_equal(classes["86"], "assigned")
        assert_equal(
            sum(1 for value in classes.values() if value == "success"), 11
        )
        assert_equal(classes["f7"], "assigned")
        assert_equal(classes["f8"], "assigned")
        assert_equal(classes["fd"], "assigned")
        assert_equal(classes["fe"], "assigned")

        self.mine(102)

        self.log.info("Fund 2-of-3 CHECKMULTISIG coins")
        leaf = lotus_v2_branch_leaf(MULTISIG)
        coinbase = node.getblock(node.getblockhash(1), 2)["tx"][0]
        value = int(coinbase["vout"][0]["value"] * ATOMS)

        def fund(fee):
            tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [1])
            tx.vout = [v2_txout(COIN_ATOMS, leaf) for _ in range(COINS)]
            tx.vout.append(v2_op_true_txout(value - COINS * COIN_ATOMS - fee))
            return tx

        fee, _ = self.relay_fee(fund)
        funding = fund(fee)
        funding_txid = node.sendrawtransaction(funding.serialize().hex(), 0)
        self.coins = [(funding_txid, n, funding.vout[n]) for n in range(COINS)]
        block = node.getblock(self.mine()[0])
        assert funding_txid in block["tx"]

        self.log.info("Spend one with keys 1 and 3: mempool, then a block")
        txid, cost = self.send_spend(0, [0, 2])
        block = node.getblock(self.mine()[0])
        assert txid in block["tx"]
        assert_equal(node.getrawmempool(), [])

        self.log.info("The other two pairs spend as well")
        pair_txids = [self.send_spend(1, [0, 1])[0], self.send_spend(2, [1, 2])[0]]
        block = node.getblock(self.mine()[0])
        for txid in pair_txids:
            assert txid in block["tx"]

        self.log.info("The charge is two signature checks")
        # A transaction costs 2 units per byte it travels in plus the static
        # charge of its scripts. This script's charge is one unit per byte,
        # two for each of its five pushes and constants, and the signature
        # price for each of the two signatures the counts name: not for the
        # three keys and not for the most an instruction may check.
        spent = self.spend(0, [0, 2], fee=1)
        script_charge = len(MULTISIG) + 2 * 5 + 2 * SIG_PRICE
        assert_equal(script_charge, 752)
        assert_equal(cost, 2 * len(spent.serialize()) + script_charge)

        self.log.info("Wrong pair, wrong order and malformed bitfields are refused")
        # Keys 1 and 2 signed; the bitfield names keys 2 and 3.
        self.refused(self.spend(3, [1, 2], signers=[0, 1]), "unclean final stack")
        # Keys 1 and 3 signed, in the wrong order.
        self.refused(self.spend(3, [0, 2], signers=[2, 0]), "unclean final stack")
        # One key signed twice.
        self.refused(self.spend(3, [0, 1], signers=[0, 0]), "unclean final stack")
        # Three bits for two signatures; one bit for two signatures.
        self.refused(
            self.spend(3, [0, 1], field=b"\x07"), "CHECKMULTISIG bitfield count"
        )
        self.refused(
            self.spend(3, [0, 1], field=b"\x01"), "CHECKMULTISIG bitfield count"
        )
        # A bit beyond the third key.
        self.refused(
            self.spend(3, [0, 1], field=b"\x09"), "CHECKMULTISIG bitfield range"
        )
        # A bitfield of the wrong length.
        self.refused(
            self.spend(3, [0, 1], field=b"\x03\x00"), "CHECKMULTISIG bitfield width"
        )
        # One signature only.
        self.refused(self.spend(3, [0], field=b"\x01"), "stack underflow")
        # 64 zero bytes is not an abstain value: it is a signature that
        # does not verify, for one signer or both.
        partly = self.spend(3, [0, 1])
        script, siblings, arguments = partly.vin[0].vWitnesses[0]
        partly.vin[0].vWitnesses = [(script, siblings, [arguments[0], arguments[1], bytes(64)])]
        self.refused(partly, "unclean final stack")
        both = self.spend(3, [0, 1])
        both.vin[0].vWitnesses = [(script, siblings, [arguments[0], bytes(64), bytes(64)])]
        self.refused(both, "unclean final stack")

        self.log.info("A block holding a wrong-pair spend is rejected")
        # It pays the fee the valid spend owes, so only the signatures are
        # wrong. The miner cannot build the block: its own validity check
        # of the block runs the script.
        fee, _ = self.relay_fee(lambda fee: self.spend(3, [1, 2], fee=fee))
        bad = self.spend(3, [1, 2], signers=[0, 1], fee=fee)
        tip = node.getbestblockhash()
        try:
            self.generateblock(
                node,
                output=V2_OP_TRUE_ADDRESS,
                transactions=[bad.serialize().hex()],
                sync_fun=self.no_op,
            )
            raise AssertionError("a block was mined with a wrong-pair multisig")
        except JSONRPCException as refusal:
            assert "TestBlockValidity failed" in refusal.error["message"]
            assert "unclean final stack" in refusal.error["message"]
        assert_equal(node.getbestblockhash(), tip)
        # The same block with the right signatures is mined.
        good = self.spend(3, [1, 2], fee=fee)
        mined = self.generateblock(
            node,
            output=V2_OP_TRUE_ADDRESS,
            transactions=[good.serialize().hex()],
            sync_fun=self.no_op,
        )["hash"]
        assert good.txid_hex in node.getblock(mined)["tx"]

        self.log.info("Three more coins go through the mempool together")
        txids = [self.send_spend(coin, [0, 2])[0] for coin in (4, 5, 6)]
        block = node.getblock(self.mine()[0])
        for txid in txids:
            assert txid in block["tx"]

        if self.chronik:
            self.log.info("Chronik indexes the multisig coins and their spends")
            chronik = node.get_chronik_client()
            indexed = chronik.tx(funding_txid).ok()
            assert_equal(len(indexed.outputs), COINS + 1)
            assert_equal(indexed.block.height, 103)
            # A spend seen in the mempool first, and one that arrived in a block.
            for spend_txid in (txids[0], good.txid_hex):
                spend = chronik.tx(spend_txid).ok()
                assert_equal(spend.version, 7)
                assert_equal(len(spend.inputs), 1)
                assert_equal(spend.inputs[0].prev_out.txid[::-1].hex(), funding_txid)
                assert_equal(spend.inputs[0].sats, COIN_ATOMS)
                assert spend.block.height > indexed.block.height
            # The funding output is marked spent by the transaction that spent it.
            assert_equal(
                indexed.outputs[3].spent_by.txid[::-1].hex(), good.txid_hex
            )
            # An unspent coin is not, and the index agrees with the node's tip.
            assert not indexed.outputs[COINS - 1].HasField("spent_by")
            assert_equal(
                chronik.blockchain_info().ok().tip_hash[::-1].hex(),
                node.getbestblockhash(),
            )


if __name__ == "__main__":
    CheckMultisigTest().main()
