#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A client can price and send a payment from what Chronik publishes.

On the launch issuance rules the mempool asks a fee that follows the subsidy
index. GET /status carries the rate the node asks for a transaction entering
the next block, with the height of the tip it was computed on; a transaction
of cost C owes ceil(C * rate / 1000) atoms. This test reads that rate, checks
it against the node's own RPC, and broadcasts through Chronik:

- a transaction paying one atom less than the fee is refused, and the refusal
  names what was required, what was paid and the rate;
- one paying exactly the fee is accepted, as is one paying a hundred times
  it, and one atom more than that is refused as excessive;
- /broadcast-txs holds each of its transactions to the same bounds;
- a payment the node wallet funded, whose fee is the standard payment's cost
  at the published rate, is accepted as it stands.
"""

import http.client
import json
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ATOMS = 10**6  # atoms per XPI
# Cost of a payment from one keyhash coin to a recipient and change: 287 bytes
# at 2 each and 256 for its script, 830, plus the quadratic term of 2.
STANDARD_PAYMENT_COST = 832
# Each coin a transaction spends takes this much off its fee.
DUST_LIMIT = 546


class ChronikIndexedFeeTest(BitcoinTestFramework):
    requires = {"chronik", "wallet"}

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-regtestlaunchissuance",
                "-acceptnonstdtxn=1",
                "-coinbaseversion=7",
                "-chronik",
            ]
        ]

    def status(self):
        chronik = self.nodes[0].get_chronik_client()
        connection = http.client.HTTPConnection(chronik.host, chronik.port, timeout=30)
        connection.request("GET", "/status", headers={"Accept": "application/json"})
        response = connection.getresponse()
        assert_equal(response.status, 200)
        return json.loads(response.read())

    def published_rate(self):
        """The rate Chronik publishes, checked against the node's RPC."""
        node = self.nodes[0]
        fee_rate = self.status()["fee_rate"]
        info = node.getfeerateinfo()
        assert_equal(int(fee_rate["atoms_per_kcu"]), info["indexed_feerate_per_kcu"])
        assert_equal(int(fee_rate["height"]), info["indexed_feerate_height"])
        # The floor rate of the same tip: with the dust limit below, all a
        # wallet needs to compute the fee of a transaction that removes coins.
        assert_equal(
            int(fee_rate["floor_atoms_per_kcu"]), info["floor_feerate_per_kcu"]
        )
        assert_equal(int(fee_rate["height"]), node.getblockcount())
        # The dust limit and the rent rate are published beside the rate and
        # read from the same tip.
        status = self.status()
        assert_equal(int(status["dust_limit_atoms"]), info["dust_limit"])
        assert_equal(
            status["rent_atoms_per_block_q32"], info["rent_atoms_per_block_q32"]
        )
        assert_equal(info["rent_height"], info["indexed_feerate_height"])
        return int(fee_rate["atoms_per_kcu"])

    def run_test(self):
        node = self.nodes[0]
        chronik = node.get_chronik_client()
        wallet = MiniWallet(node)
        self.generate(wallet, 110)
        node.syncwithvalidationinterfacequeue()

        rate = self.published_rate()
        self.log.info(f"Chronik publishes {rate} atoms per 1,000 cost units")
        # At launch the index is one, less the little the bootstrap has decayed.
        assert 14_780 <= rate <= 14_800

        def spend(utxo, paying):
            # The wallet reads a fee of zero as "use the fee rate".
            return bytes.fromhex(
                wallet.create_self_transfer(
                    utxo_to_spend=utxo,
                    fee=Decimal(paying) / ATOMS,
                    fee_rate=Decimal(0),
                )["hex"]
            )

        self.log.info("The refusal of an unpaid transaction names the fee")
        utxo = wallet.get_utxo(confirmed_only=True)
        refusal = chronik.broadcast_tx(spend(utxo, 1)).err(400).msg
        prefix = (
            "400: Broadcast failed: Transaction rejected by mempool: "
            "indexed-fee-too-low, required="
        )
        assert refusal.startswith(prefix), refusal
        fee = int(refusal[len(prefix) :].split()[0])
        assert_equal(refusal, f"{prefix}{fee} paid=1 rate={rate}")
        # The fee is a whole cost at the published rate, rounded up once,
        # less the dust limit for the one coin the transaction spends.
        cost = (fee + DUST_LIMIT) * 1000 // rate
        assert_equal(fee, -(-cost * rate // 1000) - DUST_LIMIT)

        self.log.info("One atom below the fee is refused; the fee is accepted")
        assert_equal(
            chronik.broadcast_tx(spend(utxo, fee - 1)).err(400).msg,
            f"{prefix}{fee} paid={fee - 1} rate={rate}",
        )
        excessive = (
            "400: Broadcast failed: Fee exceeds maximum configured by user "
            "(e.g. -maxtxfee, maxfeerate)"
        )
        assert_equal(
            chronik.broadcast_tx(spend(utxo, 100 * fee + 1)).err(400).msg, excessive
        )
        txid = chronik.broadcast_tx(spend(utxo, fee)).ok().txid[::-1].hex()
        assert_equal(node.getrawmempool(), [txid])
        self.log.info(f"Chronik accepted {txid} paying exactly {fee} atoms")
        most = wallet.get_utxo(confirmed_only=True)
        chronik.broadcast_tx(spend(most, 100 * fee)).ok()

        self.log.info("A batch holds each transaction to the same bounds")
        first = wallet.get_utxo(confirmed_only=True)
        second = wallet.get_utxo(confirmed_only=True)
        short = chronik.broadcast_txs([spend(first, fee), spend(second, fee - 1)])
        assert "indexed-fee-too-low" in short.err(400).msg, short.err(400).msg
        dear = chronik.broadcast_txs([spend(first, fee), spend(second, 100 * fee + 1)])
        assert "Fee exceeds maximum" in dear.err(400).msg, dear.err(400).msg
        chronik.broadcast_txs([spend(first, fee), spend(second, fee)]).ok()
        assert_equal(len(node.getrawmempool()), 4)

        self.log.info("The rate follows the tip")
        self.generate(wallet, 1)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getrawmempool(), [])
        rate = self.published_rate()

        self.log.info("A payment the node wallet funds is accepted as it stands")
        funder = node.get_wallet_rpc(self.default_wallet_name)
        address = funder.getnewaddress("fund", "native")
        node.rpc.generatetoaddress(101, address)
        node.syncwithvalidationinterfacequeue()
        rate = self.published_rate()
        recipient = funder.getnewaddress("payment", "native")
        prepared = funder.walletcreatefundednativepsbt([{recipient: Decimal("3")}])
        # What a client computes from the published rate alone.
        computed = -(-STANDARD_PAYMENT_COST * rate // 1000) - DUST_LIMIT
        assert_equal(int(prepared["fee"] * ATOMS), computed)
        signed = funder.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        raw = node.finalizepsbt(signed["psbt"])["hex"]
        payment = chronik.broadcast_tx(bytes.fromhex(raw)).ok().txid[::-1].hex()
        assert_equal(node.getrawmempool(), [payment])
        self.log.info(
            f"Chronik accepted the wallet's payment {payment} at {computed} atoms "
            f"({STANDARD_PAYMENT_COST} cost units at {rate} per 1,000)"
        )
        block = node.rpc.generatetoaddress(1, address)[0]
        assert payment in node.getblock(block)["tx"]


if __name__ == "__main__":
    ChronikIndexedFeeTest().main()
