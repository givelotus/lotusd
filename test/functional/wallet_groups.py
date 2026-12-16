# Copyright (c) 2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test wallet group functionality."""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import CTransaction, FromHex, ToHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_approx, assert_equal


class WalletGroupTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    setup_clean_chain = True
    num_nodes = 5
    noban_tx_relay = True
    extra_args = [
        [],
        [],
        ["-avoidpartialspends"],
        # Node 3 and node 4 prefer the cheaper of "spend only the coins
        # needed" and "spend the whole address group" unless the group costs
        # more than -maxapsfee extra. The threshold case below (10 coins on
        # one address, 1 needed) has the 1-coin send at 11,396 atoms and the
        # 10-coin group at the fee floor of 23,302 atoms, so the group pays
        # 11,906 atoms (119.06 display units) more than the 1 needed coin
        # (see tx6). Node 3 allows one atom less than that difference and so
        # spends 1 coin; node 4 allows exactly that difference and so spends
        # the whole group. Node 3's limit also covers the 90.88 display units
        # the 2-coin case (tx4) costs extra.
        ["-maxapsfee=119.05"],
        ["-maxapsfee=119.06"],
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
        [self.nodes[0].sendtoaddress(addr, 1000000) for addr in addrs]
        [self.nodes[0].sendtoaddress(addr, 500000) for addr in addrs]

        self.generate(self.nodes[0], 1)

        # For each node, send 0.2 coins back to 0;
        # - node[1] should pick one 0.5 UTXO and leave the rest
        # - node[2] should pick one (1.0 + 0.5) UTXO group corresponding to a
        #   given address, and leave the rest
        txid1 = self.nodes[1].sendtoaddress(self.nodes[0].getnewaddress(), 200000)
        tx1 = self.nodes[1].getrawtransaction(txid1, True)
        # txid1 should have 1 input and 2 outputs
        assert_equal(1, len(tx1["vin"]))
        assert_equal(2, len(tx1["vout"]))
        # one output should be 0.2, the other should be ~0.3
        v = sorted([vout["value"] for vout in tx1["vout"]])
        assert_approx(v[0], vexp=200_000, vspan=100)
        assert_approx(v[1], vexp=300_000, vspan=150)  # 1-input fee: 113.96

        txid2 = self.nodes[2].sendtoaddress(self.nodes[0].getnewaddress(), 200000)
        tx2 = self.nodes[2].getrawtransaction(txid2, True)
        # txid2 should have 2 inputs and 2 outputs
        assert_equal(2, len(tx2["vin"]))
        assert_equal(2, len(tx2["vout"]))
        # one output should be 0.2, the other should be ~1.3
        v = sorted([vout["value"] for vout in tx2["vout"]])
        assert_approx(v[0], vexp=200_000, vspan=100)
        assert_approx(v[1], vexp=1_300_000, vspan=250)  # 2-input fee: 204.84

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
        assert_approx(self.nodes[1].getbalance(), vexp=4_300_000, vspan=150)
        assert_approx(
            self.nodes[2].getbalance(), vexp=4_300_000, vspan=250
        )  # 2-input fee: 204.84
        # Sending 1.4 btc should pick one 1.0 + one more. For node #1,
        # this could be (A / B0 / C0) + (B1 / C1 / D). We ensure that it is
        # B0 + B1 or C0 + C1, because this avoids partial spends while not being
        # detrimental to transaction cost
        txid3 = self.nodes[1].sendtoaddress(self.nodes[0].getnewaddress(), 1400000)
        tx3 = self.nodes[1].getrawtransaction(txid3, True)
        # tx3 should have 2 inputs and 2 outputs
        assert_equal(2, len(tx3["vin"]))
        assert_equal(2, len(tx3["vout"]))
        # the accumulated value should be 1.5, so the outputs should be
        # ~0.1 and 1.4 and should come from the same destination
        values = sorted([vout["value"] for vout in tx3["vout"]])
        assert_approx(values[0], vexp=100_000, vspan=250)  # 2-input fee: 204.84
        assert_approx(values[1], vexp=1_400_000, vspan=100)

        input_txids = [vin["txid"] for vin in tx3["vin"]]
        input_addrs = [
            self.nodes[1].gettransaction(txid)["details"][0]["address"]
            for txid in input_txids
        ]
        assert_equal(input_addrs[0], input_addrs[1])
        # Node 2 enforces avoidpartialspends so needs no checking here

        # Test wallet option maxapsfee with Node 3. Two 1.0 coins on one
        # address and a send of 0.1: spending one coin pays 11,396 atoms
        # (113.96 display units); spending both pays 20,484. Two coins cost
        # more than one: with at most as many inputs as outputs there is no
        # coin discount, so the fee is the cost times the relay rate. The
        # group costs 9,088 atoms (90.88) more and node 3's -maxapsfee
        # allows it.
        addr_aps = self.nodes[3].getnewaddress()
        self.nodes[0].sendtoaddress(addr_aps, 1000000)
        self.nodes[0].sendtoaddress(addr_aps, 1000000)
        self.generate(self.nodes[0], 1)
        with self.nodes[3].assert_debug_log(
            ["Fee non-grouped = 11396, grouped = 20484, using grouped"]
        ):
            txid4 = self.nodes[3].sendtoaddress(self.nodes[0].getnewaddress(), 100_000)
        tx4 = self.nodes[3].getrawtransaction(txid4, True)
        # tx4 should have 2 inputs and 2 outputs although one output would
        # have been enough and the transaction caused higher fees
        assert_equal(2, len(tx4["vin"]))
        assert_equal(2, len(tx4["vout"]))

        # A small group is cheaper to spend whole. The wallet pays
        # max(floor, cost * 14.8 - 10,000 * coins removed net) atoms, where
        # the floor is a quarter of the relay rate (3.7 per cost unit) and
        # each coin removed net (inputs minus outputs) discounts 10,000 atoms.
        # Spending 3 of 5 coins pays 19,571; spending all 5 pays 17,745.
        # So the wallet takes the group whatever -maxapsfee says.
        addr_aps2 = self.nodes[3].getnewaddress()
        [self.nodes[0].sendtoaddress(addr_aps2, 1_000_000) for _ in range(5)]
        self.generate(self.nodes[0], 1)
        with self.nodes[3].assert_debug_log(
            ["Fee non-grouped = 19571, grouped = 17745, using grouped"]
        ):
            txid5 = self.nodes[3].sendtoaddress(
                self.nodes[0].getnewaddress(), 2_950_000
            )
        tx5 = self.nodes[3].getrawtransaction(txid5, True)
        # tx5 should have 5 inputs and 2 outputs
        assert_equal(5, len(tx5["vin"]))
        assert_equal(2, len(tx5["vout"]))

        # With 10 coins of 5,000,000 on an address and a send of 4,500,000
        # (more than node 3's earlier change coins combined, so only 1 of the
        # 10 coins is needed), 1 coin pays 11,396 atoms while all 10 hit the
        # fee floor at 23,302 atoms (11,906 atoms extra). Node 3 allows 1 atom
        # less than the difference and picks non-grouped.
        addr_aps3 = self.nodes[3].getnewaddress()
        [self.nodes[0].sendtoaddress(addr_aps3, 5_000_000) for _ in range(10)]
        self.generate(self.nodes[0], 1)
        with self.nodes[3].assert_debug_log(
            ["Fee non-grouped = 11396, grouped = 23302, using non-grouped"]
        ):
            txid6 = self.nodes[3].sendtoaddress(
                self.nodes[0].getnewaddress(), 4_500_000
            )
        tx6 = self.nodes[3].getrawtransaction(txid6, True)
        # tx6 should have 1 input and 2 outputs
        assert_equal(1, len(tx6["vin"]))
        assert_equal(2, len(tx6["vout"]))

        # Node 4 allows exactly the difference and crosses the threshold
        # from non-grouped to grouped.
        addr_aps4 = self.nodes[4].getnewaddress()
        [self.nodes[0].sendtoaddress(addr_aps4, 5_000_000) for _ in range(10)]
        self.generate(self.nodes[0], 1)
        with self.nodes[4].assert_debug_log(
            ["Fee non-grouped = 11396, grouped = 23302, using grouped"]
        ):
            txid7 = self.nodes[4].sendtoaddress(
                self.nodes[0].getnewaddress(), 4_500_000
            )
        tx7 = self.nodes[4].getrawtransaction(txid7, True)
        # tx7 should have 10 inputs and 2 outputs
        assert_equal(10, len(tx7["vin"]))
        assert_equal(2, len(tx7["vout"]))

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
            raw_tx = self.nodes[0].createrawtransaction(
                [{"txid": "0" * 64, "vout": 0}], [{addr2[0]: 50_000}]
            )
            tx = FromHex(CTransaction(), raw_tx)
            tx.vin = []
            tx.vout = [tx.vout[0]] * 250
            for _ in range(8):
                funded_tx = self.nodes[0].fundrawtransaction(ToHex(tx))
                signed_tx = self.nodes[0].signrawtransactionwithwallet(funded_tx["hex"])
                self.nodes[0].sendrawtransaction(signed_tx["hex"])
            self.generate(self.nodes[0], 1)

        # Check that we can create a transaction that only requires ~100 of our
        # utxos, without pulling in all outputs and creating a transaction that
        # is way too big.
        assert self.nodes[2].sendtoaddress(address=addr2[0], amount=5000000)


if __name__ == "__main__":
    WalletGroupTest().main()
