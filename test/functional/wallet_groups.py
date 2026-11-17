# Copyright (c) 2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test wallet group functionality."""

from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import CTransaction, FromHex, ToHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_approx, assert_equal


class WalletGroupTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 5
    generate_pays_wallet = True
    noban_tx_relay = True
    extra_args = [
        [],
        [],
        ["-avoidpartialspends"],
        # 0.000361 XPI is the threshold that causes a node to prefer a
        # non-grouped tx (3 inputs, 2 outputs) to a grouped tx (5 inputs,
        # 2 outputs). The fee for the grouped native tx is 362 sats higher
        # than the fee for the non-grouped tx. See tx5 below.
        ["-maxapsfee=0.000361"],
        ["-maxapsfee=0.000362"],
    ]

    rpc_timeout = 480
    supports_cli = False

    requires = {"wallet"}

    def run_test(self):
        # Mine some coins
        self.generate(self.nodes[0], COINBASE_MATURITY + 10)

        # Get some addresses from the two nodes
        addr1 = [self.nodes[1].getnewaddress() for _ in range(3)]
        addr2 = [self.nodes[2].getnewaddress() for _ in range(3)]
        addrs = addr1 + addr2

        # Send 1 + 0.5 coin to each address
        [self.nodes[0].sendtoaddress(addr, 100) for addr in addrs]
        [self.nodes[0].sendtoaddress(addr, 50) for addr in addrs]

        self.generate(self.nodes[0], 1)

        # For each node, send 0.2 coins back to 0;
        # - node[1] should pick one 0.5 UTXO and leave the rest
        # - node[2] should pick one (1.0 + 0.5) UTXO group corresponding to a
        #   given address, and leave the rest
        txid1 = self.nodes[1].sendtoaddress(self.nodes[0].getnewaddress(), 20)
        tx1 = self.nodes[1].getrawtransaction(txid1, True)
        # txid1 should have 1 input and 2 outputs
        assert_equal(1, len(tx1["vin"]))
        assert_equal(2, len(tx1["vout"]))
        # one output should be 0.2, the other should be ~0.3
        v = sorted([vout["value"] for vout in tx1["vout"]])
        assert_approx(v[0], vexp=20, vspan=Decimal("0.01"))
        assert_approx(v[1], vexp=30, vspan=Decimal("0.01"))

        txid2 = self.nodes[2].sendtoaddress(self.nodes[0].getnewaddress(), 20)
        tx2 = self.nodes[2].getrawtransaction(txid2, True)
        # txid2 should have 2 inputs and 2 outputs
        assert_equal(2, len(tx2["vin"]))
        assert_equal(2, len(tx2["vout"]))
        # one output should be 0.2, the other should be ~1.3
        v = sorted([vout["value"] for vout in tx2["vout"]])
        assert_approx(v[0], vexp=20, vspan=Decimal("0.01"))
        assert_approx(v[1], vexp=130, vspan=Decimal("0.01"))

        # Test 'avoid partial if warranted, even if disabled'
        self.sync_all()
        self.generate(self.nodes[0], 1)
        # Nodes 1-2 now have confirmed UTXOs (letters denote destinations):
        # Node #1:      Node #2:
        # - A  1.0      - D0 1.0
        # - B0 1.0      - D1 0.5
        # - B1 0.5      - E0 1.0
        # - C0 1.0      - E1 0.5
        # - C1 0.5      - F  ~1.3
        # - D ~0.3
        assert_approx(self.nodes[1].getbalance(), vexp=430, vspan=Decimal("0.01"))
        assert_approx(self.nodes[2].getbalance(), vexp=430, vspan=Decimal("0.01"))
        # Sending 1.4 btc should pick one 1.0 + one more. For node #1,
        # this could be (A / B0 / C0) + (B1 / C1 / D). We ensure that it is
        # B0 + B1 or C0 + C1, because this avoids partial spends while not being
        # detrimental to transaction cost
        txid3 = self.nodes[1].sendtoaddress(self.nodes[0].getnewaddress(), 140)
        tx3 = self.nodes[1].getrawtransaction(txid3, True)
        # tx3 should have 2 inputs and 2 outputs
        assert_equal(2, len(tx3["vin"]))
        assert_equal(2, len(tx3["vout"]))
        # the accumulated value should be 1.5, so the outputs should be
        # ~0.1 and 1.4 and should come from the same destination
        values = sorted([vout["value"] for vout in tx3["vout"]])
        assert_approx(values[0], vexp=10, vspan=Decimal("0.01"))
        assert_approx(values[1], vexp=140, vspan=Decimal("0.01"))

        input_txids = [vin["txid"] for vin in tx3["vin"]]
        input_addrs = [
            self.nodes[1].gettransaction(txid)["details"][0]["address"]
            for txid in input_txids
        ]
        assert_equal(input_addrs[0], input_addrs[1])
        # Node 2 enforces avoidpartialspends so needs no checking here

        # Test wallet option maxapsfee with Node 3
        addr_aps = self.nodes[3].getnewaddress()
        self.nodes[0].sendtoaddress(addr_aps, 100)
        self.nodes[0].sendtoaddress(addr_aps, 100)
        self.generate(self.nodes[0], 1)
        with self.nodes[3].assert_debug_log(
            ["Fee non-grouped = 287, grouped = 468, using grouped"]
        ):
            txid4 = self.nodes[3].sendtoaddress(self.nodes[0].getnewaddress(), 10)
        tx4 = self.nodes[3].getrawtransaction(txid4, True)
        # tx4 should have 2 inputs and 2 outputs although one output would
        # have been enough and the transaction caused higher fees
        assert_equal(2, len(tx4["vin"]))
        assert_equal(2, len(tx4["vout"]))

        addr_aps2 = self.nodes[3].getnewaddress()
        [self.nodes[0].sendtoaddress(addr_aps2, 100) for _ in range(5)]
        self.generate(self.nodes[0], 1)
        with self.nodes[3].assert_debug_log(
            ["Fee non-grouped = 649, grouped = 1011, using non-grouped"]
        ):
            txid5 = self.nodes[3].sendtoaddress(
                self.nodes[0].getnewaddress(), 295
            )
        tx5 = self.nodes[3].getrawtransaction(txid5, True)
        # tx5 should have 3 inputs (1.0, 1.0, 1.0) and 2 outputs
        assert_equal(3, len(tx5["vin"]))
        assert_equal(2, len(tx5["vout"]))

        # Test wallet option maxapsfee with node 4, which sets maxapsfee
        # 1 sat higher, crossing the threshold from non-grouped to grouped.
        addr_aps3 = self.nodes[4].getnewaddress()
        [self.nodes[0].sendtoaddress(addr_aps3, 100) for _ in range(5)]
        self.generate(self.nodes[0], 1)
        with self.nodes[4].assert_debug_log(
            ["Fee non-grouped = 649, grouped = 1011, using grouped"]
        ):
            txid6 = self.nodes[4].sendtoaddress(
                self.nodes[0].getnewaddress(), 295
            )
        tx6 = self.nodes[4].getrawtransaction(txid6, True)
        # tx6 should have 5 inputs and 2 outputs
        assert_equal(5, len(tx6["vin"]))
        assert_equal(2, len(tx6["vout"]))

        # Empty out node2's wallet
        self.nodes[2].sendtoaddress(
            address=self.nodes[0].getnewaddress(),
            amount=self.nodes[2].getbalance(),
            subtractfeefromamount=True,
        )
        self.sync_all()
        self.generate(self.nodes[0], 1)

        # Fill node2's wallet with 10000 outputs corresponding to the same
        # scriptPubKey (a transaction has at most 256 outputs)
        for _ in range(5):
            for _ in range(8):
                # A native transaction has at least one input, so start from
                # one of node 0's coins and let funding add the rest.
                coin = self.nodes[0].listunspent()[0]
                raw_tx = self.nodes[0].createrawtransaction(
                    [{"txid": coin["txid"], "vout": coin["vout"]}], [{addr2[0]: 5}]
                )
                tx = FromHex(CTransaction(), raw_tx)
                tx.vout = [tx.vout[0]] * 250
                funded_tx = self.nodes[0].fundrawtransaction(ToHex(tx))
                signed_tx = self.nodes[0].signrawtransactionwithwallet(funded_tx["hex"])
                self.nodes[0].sendrawtransaction(signed_tx["hex"])
            self.generate(self.nodes[0], 1)

        # Check that we can create a transaction that only requires ~100 of our
        # utxos, without pulling in all outputs and creating a transaction that
        # is way too big.
        assert self.nodes[2].sendtoaddress(address=addr2[0], amount=500)


if __name__ == "__main__":
    WalletGroupTest().main()
