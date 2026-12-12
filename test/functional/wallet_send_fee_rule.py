#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""The node wallet's send RPCs pay the fee the node's own mempool asks.

A node asks one fee before it relays a transaction: the transaction's cost
at the rate it publishes (getfeerateinfo), never less than the cost at the
floor rate, with a discount for each coin the transaction removes from the
set. The wallet reads that fee from the transaction it is building, so:

- a send with no fee setting is accepted by the mempool, is mined, and pays
  that fee and nothing more;
- a transaction that spends more coins than it creates gets the discount;
- a rate the user chooses is paid only when it comes to more, and a rate
  given with the request that comes to less is refused;
- a send the mempool refuses returns the refusal as an error and leaves
  nothing in the wallet.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

# Cost units of each byte a transaction travels in, and of each coin an
# inherited-format transaction spends (one signature check).
BYTE_COST = 2
SIGNATURE_CHECK_COST = 210

ATOMS = 10**6  # atoms per XPI


def atoms(amount):
    return int(Decimal(str(amount)) * ATOMS)


class WalletSendFeeRuleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Standardness is required, as on a public network.
        self.extra_args = [["-regtestlaunchissuance", "-acceptnonstdtxn=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def required_fees(self, txid):
        """The fees the node asks of the wallet's transaction `txid`, as a
        set: the wallet prices the transaction before it signs, with
        signatures of the largest size, and a real signature may be one byte
        shorter. One element for each number of inputs that came out
        shorter."""
        node = self.nodes[0]
        raw = node.gettransaction(txid)["hex"]
        decoded = node.decoderawtransaction(raw)
        inputs, outputs = len(decoded["vin"]), len(decoded["vout"])
        rates = node.getfeerateinfo()
        rate = rates["indexed_feerate_per_kcu"]
        floor = rates["floor_feerate_per_kcu"]
        dust = rates["dust_limit"]
        removed = max(0, inputs - outputs)
        fees = set()
        for shorter in range(inputs + 1):
            cost = (
                BYTE_COST * (len(raw) // 2 + shorter) + SIGNATURE_CHECK_COST * inputs
            )
            at_rate = -(-cost * rate // 1000)
            at_floor = -(-cost * floor // 1000)
            fees.add(max(at_floor, at_rate - dust * removed))
        return fees

    def paid(self, txid):
        return -atoms(self.nodes[0].gettransaction(txid)["fee"])

    def check_sent(self, txid):
        """The transaction is in the mempool, pays what the node asks and is
        mined."""
        node = self.nodes[0]
        assert txid in node.getrawmempool()
        assert self.paid(txid) in self.required_fees(txid), (
            self.paid(txid),
            self.required_fees(txid),
        )
        self.generate(node, 1)
        assert_equal(node.gettransaction(txid)["confirmations"], 1)

    def run_test(self):
        node = self.nodes[0]
        self.generatetoaddress(node, 110, node.getnewaddress())

        self.log.info("A send with no fee setting pays what the mempool asks")
        self.check_sent(node.sendtoaddress(node.getnewaddress(), 1000))
        self.check_sent(
            node.sendmany(
                "", {node.getnewaddress(): 2000, node.getnewaddress(): 3000}
            )
        )
        self.check_sent(
            node.sendtoaddress(
                address=node.getnewaddress(), amount=500, subtractfeefromamount=True
            )
        )

        self.log.info("Removing coins from the set earns the discount")
        pieces = {node.getnewaddress(): 100 for _ in range(6)}
        split = node.sendmany("", pieces)
        self.check_sent(split)
        small = [
            {"txid": split, "vout": n}
            for n, out in enumerate(node.decoderawtransaction(
                node.gettransaction(split)["hex"])["vout"])
            if atoms(out["value"]) == 100 * ATOMS
        ]
        assert_equal(len(small), 6)
        merged = node.send(
            outputs={node.getnewaddress(): 550},
            options={"inputs": small, "add_inputs": False},
        )
        assert merged["complete"]
        # Six coins spent, two created: the discount applies, and the fee is
        # below the transaction's cost at the published rate.
        raw = node.gettransaction(merged["txid"])["hex"]
        rate = node.getfeerateinfo()["indexed_feerate_per_kcu"]
        cost = BYTE_COST * (len(raw) // 2) + SIGNATURE_CHECK_COST * 6
        assert self.paid(merged["txid"]) < -(-cost * rate // 1000)
        self.check_sent(merged["txid"])

        self.log.info("A rate the user chooses is paid when it comes to more")
        node.settxfee(1)  # 1 XPI per kilobyte: 1,000 atoms per byte
        txid = node.sendtoaddress(node.getnewaddress(), 1000)
        size = len(node.gettransaction(txid)["hex"]) // 2
        assert self.paid(txid) in (1000 * size, 1000 * (size + 1))
        assert self.paid(txid) > max(self.required_fees(txid))
        assert txid in node.getrawmempool()
        self.log.info("and is ignored when it comes to less")
        node.settxfee(Decimal("0.000002"))  # 2 atoms per kilobyte
        self.check_sent(node.sendtoaddress(node.getnewaddress(), 1000))
        node.settxfee(0)

        self.log.info("A rate given with the request that comes to less is refused")
        assert_raises_rpc_error(
            -4,
            "less than the",
            node.send,
            outputs={node.getnewaddress(): 1000},
            options={"fee_rate": Decimal("0.000002")},
        )

        self.log.info("A send the mempool refuses is an error and leaves no trace")
        history = node.listtransactions("*", 1000)
        balances = node.getbalances()
        unspent = node.listunspent()
        assert_raises_rpc_error(
            -26,
            "non-final",
            node.send,
            outputs={node.getnewaddress(): 1000},
            options={"locktime": node.getblockcount() + 1000},
        )
        assert_equal(node.listtransactions("*", 1000), history)
        assert_equal(node.getbalances(), balances)
        assert_equal(node.listunspent(), unspent)
        assert_equal(node.getrawmempool(), [])
        # The coins the refused transaction would have spent are spendable.
        self.check_sent(node.sendtoaddress(node.getnewaddress(), 1000))


if __name__ == "__main__":
    WalletSendFeeRuleTest().main()
