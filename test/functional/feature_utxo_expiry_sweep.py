#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Expired coins are swept the same way by every node and every block builder.

A coin's minimum lifespan is shortened with -utxominlifespan so that it
expires within the test. Three coins expire at three successive heights. The
first expiry block is built by generate and connected by a peer whose coin
cache was emptied by a restart; the second is built from getblocktemplate and
the third from a pool job. Each block sweeps its coin, and its coinbase claims
the cleaning bounty on top of the subsidy and its half of the fees.
"""

from decimal import Decimal

from test_framework.blocktools import (
    coinbase_reward,
    get_block_subsidy,
    required_underclaim,
)
from test_framework.messages import XEC, CBlock, CBlockHeader, CTransaction, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import NativeMiniWallet
from test_framework.xpiaddr import encode

MIN_LIFESPAN = 2
CLEANING_CREW_REWARD = 2000
# Atoms of fee the transaction in each expiry block pays.
SWEEP_BLOCK_FEE = 10_000
POOL_ADDRESS = encode("rxpi", bytes(32), 0)


def atoms(xpi):
    return int(Decimal(str(xpi)) * XEC)


def xpi(n):
    return Decimal(n) / XEC


class UtxoExpirySweepTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.extra_args = [
            [
                f"-utxominlifespan={MIN_LIFESPAN}",
                "-coinstatsindex=1",
                f"-pooladdress={POOL_ADDRESS}",
            ],
            [f"-utxominlifespan={MIN_LIFESPAN}"],
        ]

    def expected_claim(self, block_hash, fee, swept, token_burn=0):
        """S + floor(G/2) + Bounty - U_required, in atoms, where G is the
        block's fees F less its token-output burns and the bounty is
        min(swept * reward, floor(F/2), G - floor(G/2))."""
        node = self.nodes[0]
        block = FromHex(CBlock(), node.getblock(block_hash, 0))
        g = fee - token_burn
        bounty = min(swept * CLEANING_CREW_REWARD, fee // 2, g - g // 2)
        burned = g - g // 2 - bounty
        return (
            get_block_subsidy(block.nHeight)
            + g // 2
            + bounty
            - required_underclaim(block, burned_fees=burned)
        ), bounty

    def check_swept(self, block_hash, outpoint, fee):
        """Every node connected the block, swept the coin, holds the same coin
        set, and the coinbase claimed one coin's bounty."""
        self.sync_all()
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), block_hash)
            assert_equal(node.gettxout(*outpoint), None)
        a = self.nodes[0].gettxoutsetinfo("muhash", use_index=False)
        b = self.nodes[1].gettxoutsetinfo("muhash")
        for key in ("height", "bestblock", "txouts", "muhash", "total_amount"):
            assert_equal(a[key], b[key])

        # The blocks here carry no token outputs, so G = F.
        claim, bounty = self.expected_claim(block_hash, fee, swept=1)
        assert_equal(atoms(coinbase_reward(self.nodes[0], block_hash)), claim)
        self.wait_until(
            lambda: self.nodes[0].getindexinfo("coinstatsindex")["coinstatsindex"][
                "best_block_height"
            ]
            == self.nodes[0].getblockcount()
        )
        info = self.nodes[0].gettxoutsetinfo("muhash", block_hash)["block_info"]
        assert_equal(info["cleaning_bounty"], xpi(bounty))

    def pay_fee(self):
        """Put a transaction paying SWEEP_BLOCK_FEE in both mempools."""
        tx = self.wallet.send_self_transfer(
            from_node=self.nodes[0], fee=xpi(SWEEP_BLOCK_FEE)
        )
        self.sync_mempools()
        return tx

    def run_test(self):
        node, peer = self.nodes
        self.wallet = NativeMiniWallet(node)

        self.log.info("Create three coins that expire at successive heights")
        coins = []
        for extra in range(3):
            fee = 400 + extra
            tx = self.wallet.send_self_transfer(from_node=node, fee=xpi(fee))
            # The wallet must not spend the coins before they expire.
            self.wallet.get_utxo(txid=tx["txid"])
            coins.append(((tx["txid"], 0), fee))
        self.generate(node, 1)
        created = node.getblockcount()
        # Each lives the minimum lifespan plus one block per atom of fee.
        expiries = [created + MIN_LIFESPAN + fee for _, fee in coins]
        assert_equal(expiries, [expiries[0] + i for i in range(3)])

        self.generate(node, expiries[0] - 1 - created)
        for n in self.nodes:
            for outpoint, _ in coins:
                assert n.gettxout(*outpoint) is not None

        self.log.info("A peer with a cold coin cache connects a generated sweep")
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.pay_fee()
        [block_hash] = self.generate(node, 1)
        assert_equal(node.getblockcount(), expiries[0])
        self.check_swept(block_hash, coins[0][0], SWEEP_BLOCK_FEE)
        for outpoint, _ in coins[1:]:
            assert node.gettxout(*outpoint) is not None

        self.log.info("A block built from getblocktemplate sweeps and claims")
        self.pay_fee()
        tmpl = node.getblocktemplate()
        block = CBlock(FromHex(CBlockHeader(), tmpl["headerhex"]))
        block.vtx = [FromHex(CTransaction(), tmpl["coinbasetxhex"])] + [
            FromHex(CTransaction(), tx["data"]) for tx in tmpl["transactions"]
        ]
        assert_equal(block.calc_merkle_root(), int(tmpl["merkleroot"], 16))
        assert_equal(block.hashStateRoot, int(tmpl["stateroot"], 16))
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        self.check_swept(block.hash_hex, coins[1][0], SWEEP_BLOCK_FEE)

        self.log.info("A block built from a pool job sweeps and claims")
        self.pay_fee()
        job = node.getminingjob(POOL_ADDRESS)
        header = FromHex(CBlockHeader(), job["header_hex"])
        target = int(job["network_target"], 16)
        for local_nonce in range(1, 10_000):
            header.nNonce = (job["nonce_prefix"] << 40) | local_nonce
            if header.hash_int <= target:
                break
        result = node.submitminingshare(job["job_id"], POOL_ADDRESS, header.nNonce)
        assert result["accepted"] and result["block_found"], result
        self.check_swept(result["block_hash"], coins[2][0], SWEEP_BLOCK_FEE)

        self.log.info("Only regtest accepts -utxominlifespan, within its range")
        self.stop_node(1)
        peer.assert_start_raises_init_error(
            ["-utxominlifespan=1"],
            "-utxominlifespan must be between 2 and 21024000 blocks",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        peer.assert_start_raises_init_error(
            ["-regtest=0", "-testnet", "-utxominlifespan=5"],
            "-utxominlifespan is only supported on regtest",
            match=ErrorMatch.PARTIAL_REGEX,
        )


if __name__ == "__main__":
    UtxoExpirySweepTest().main()
