#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Anyone may spend a coin once its expiry height has passed.

A coin whose expiry height is E can be spent by an expired-spend input (input
kind 4: an outpoint and nothing else, no witness, no script) in a block of
height E or more. The spender receives the coin's value like any other input.
Nothing else happens at expiry: no node removes expired coins, the owner's own
script spends the coin for as long as it is unspent, and a miner's coinbase
does not depend on expiry.

Two nodes check, on the regtest lifespan (1,000 blocks plus one block per
atom of fee share):

- an expired spend one block early is refused by both nodes, in the mempool
  and in a block;
- at the expiry height a stranger spends a coin nobody could spend by script
  and receives its value, and both nodes keep the block across a restart;
- the owner's ordinary spend still works after expiry, and the block's
  coinbase is what it is for any spend paying the same fee;
- a transaction may not spend one coin twice, an expired spend of a coin that
  does not exist is refused, and a block spending a coin twice is refused;
- an owner and a stranger racing for the same expired coin are an ordinary
  conflict: the first into a block wins and the other, with its descendant,
  leaves the mempool;
- disconnecting a block restores the coin it expired-spent exactly, and the
  owner can then spend it;
- an expired coin carrying tokens moves under the token rules;
- a chain on which nobody spends the expired coins stays valid.
"""

import os
import struct

from test_framework.authproxy import JSONRPCException
from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
# The mint delta is pushed before the script runs: DROP it, then push 1.
MINT_SCRIPT = b"\x79\x4e"
MINT_AMOUNT = 1000
# Large enough for a coin to pay two launch-rule fees and leave an output
# above the dust limit.
COIN = 2_000_000
PAD = 10_000
SMALL_FEE = 1_000
# The regtest minimum lifespan, in blocks (REGTEST_UTXO_LIFESPAN).
MIN_LIFESPAN = 1000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    return ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def outpoint(txid: str, vout: int) -> bytes:
    return bytes.fromhex(txid)[::-1] + struct.pack("<I", vout)


def spend_input(txid: str, vout: int, script: bytes = OP_TRUE) -> bytes:
    """The owner's spend: path 0, one witness holding the script."""
    out = outpoint(txid, vout) + struct.pack("<IB", 0xFFFFFFFF, 1)
    return out + ser_compact_size(0) + ser_compact_size(1) + witness(script)


def expired_input(txid: str, vout: int) -> bytes:
    """An expired spend: the outpoint, the sequence and the kind."""
    return outpoint(txid, vout) + struct.pack("<IB", 0xFFFFFFFF, 4)


def mint_input(token_id: bytes, script: bytes) -> bytes:
    return token_id + struct.pack("<IIB", 0, 0xFFFFFFFF, 3) + witness(script)


def output(value: int, root: bytes, token_id: bytes = None) -> bytes:
    out = struct.pack("<BQ", 1 if token_id else 0, value)
    if token_id:
        out += token_id
    out += ser_compact_size(1) + root
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class ExpiredSpendTest(BitcoinTestFramework):
    # The test runner runs both: the development rules and the launch rules.
    variants = {"default": {}, "launch": {"launch": True}}

    def add_options(self, parser):
        parser.add_argument(
            "--launch",
            action="store_true",
            help="Run on the launch issuance rules (-regtestlaunchissuance)",
        )

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.rpc_timeout = 240

    def setup_network(self):
        # Standard transactions are required, as on the launch networks: an
        # expired spend must relay there.
        args = ["-acceptnonstdtxn=0", "-coinbaseversion=7"]
        if self.options.launch:
            args.append("-regtestlaunchissuance")
        self.extra_args = [args, args]
        super().setup_network()

    def mine(self, n=1, node=None, **kwargs):
        return self.generatetoaddress(
            node or self.nodes[0], n, self.miner_address, **kwargs
        )

    def txid_of(self, raw):
        return self.nodes[0].decoderawtransaction(raw)["txid"]

    def mine_only(self, raws):
        """A block holding exactly these transactions, on both nodes."""
        block = self.generateblock(
            self.nodes[0], output=self.miner_address, transactions=raws
        )["hash"]
        return block

    def refused_everywhere(self, raw, reason):
        tip = self.nodes[0].getbestblockhash()
        for n in self.nodes:
            assert_raises_rpc_error(-26, reason, n.sendrawtransaction, raw)
        # A block holding it is invalid too: the miner cannot build one.
        try:
            self.generateblock(
                self.nodes[0],
                output=self.miner_address,
                transactions=[raw],
                sync_fun=self.no_op,
            )
            raise AssertionError("a block was mined with an invalid transaction")
        except JSONRPCException as e:
            assert reason in e.error["message"], e.error
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)

    def coinbase_atoms(self, block_hash):
        block = self.nodes[0].getblock(block_hash, 2)
        return sum(int(o["value"] * XEC) for o in block["tx"][0]["vout"])

    def run_test(self):
        n0, n1 = self.nodes
        owner_root = lotus_v2_branch_leaf(OP_TRUE)
        # No script is known for these roots: only expiry can move such a coin.
        locked_root = os.urandom(32)
        stranger_root = os.urandom(32)
        token_id = lotus_v2_branch_leaf(MINT_SCRIPT)
        self.miner_address = regtest_native_address(owner_root)
        fee = 2_000_000 if self.options.launch else 100_000

        self.mine(110)
        cb = n0.getblock(n0.getblockhash(1), 2)["tx"][0]
        funds = int(cb["vout"][0]["value"] * XEC)

        self.log.info("Create the coins that will expire")
        # 0-5: coins nobody can spend by script. 6-11: the owner's coins.
        # 12: a token coin nobody can spend by script. 13: change. The rest
        # pad the transaction so that its fee buys each coin few blocks.
        outputs = [output(COIN, locked_root) for _ in range(6)]
        outputs += [output(COIN, owner_root) for _ in range(6)]
        outputs += [output(MINT_AMOUNT, locked_root, token_id)]
        pads = 186
        change = funds - 12 * COIN - pads * PAD - fee
        outputs += [output(change, owner_root)]
        outputs += [output(PAD, owner_root) for _ in range(pads)]
        fan = v7(
            [spend_input(cb["txid"], 0), mint_input(token_id, MINT_SCRIPT)], outputs
        )
        fan_txid = n0.sendrawtransaction(fan, 0)
        # The price of lifespan in the next block, fixed by the tip's state:
        # atoms per block of lifespan, times 2^32. Both nodes derive the
        # same number, and a restarted node derives it again.
        rent = [n.getfeerateinfo() for n in self.nodes]
        for key in ("rent_atoms_per_block_q32", "rent_atoms_per_block",
                    "rent_min_blocks", "rent_max_blocks", "rent_height"):
            assert_equal(rent[0][key], rent[1][key])
        assert_equal(rent[0]["rent_min_blocks"], MIN_LIFESPAN)
        assert_equal(rent[0]["rent_height"], n0.getblockcount())
        q = int(rent[0]["rent_atoms_per_block_q32"])
        if self.options.launch:
            # The rate follows the chain's index. It is one atom per block
            # at the first block and stays near it on this short chain.
            assert (1 << 32) * 9 // 10 < q < (1 << 32) * 11 // 10
        else:
            # A network without an index keeps one atom per block.
            assert_equal(q, 1 << 32)
            assert_equal(rent[0]["rent_atoms_per_block"], "1.000000000000")
        self.restart_node(1)
        self.connect_nodes(0, 1)
        assert_equal(
            n1.getfeerateinfo()["rent_atoms_per_block_q32"],
            rent[0]["rent_atoms_per_block_q32"],
        )
        self.mine()
        created = n0.getblockcount()
        # A coin lives the minimum lifespan plus the blocks its share of the
        # fee buys at that rate, rounded down, counted from the block that
        # created it. The checks below hold only if this is exact.
        expiry = created + MIN_LIFESPAN + ((fee // len(outputs)) << 32) // q
        self.log.info(f"The coins expire at height {expiry}")

        self.log.info("An output below the next block's dust limit is refused")
        # The limit is fixed by the tip's state, as the rent rate is, and a
        # block is held to it as the mempool is.
        dust = n0.getfeerateinfo()["dust_limit"]
        assert_equal(n1.getfeerateinfo()["dust_limit"], dust)
        assert dust > 1
        spend_fee = fee // 4 if self.options.launch else SMALL_FEE
        for low in (0, dust - 1):
            self.refused_everywhere(
                v7(
                    [spend_input(fan_txid, 9)],
                    [
                        output(low, owner_root),
                        output(COIN - spend_fee - low, owner_root),
                    ],
                ),
                "bad-txns-vout-dust",
            )
        at_limit = v7(
            [spend_input(fan_txid, 9)],
            [output(dust, owner_root), output(COIN - spend_fee - dust, owner_root)],
        )
        accepted = n0.testmempoolaccept([at_limit], 0)[0]
        assert accepted["allowed"], accepted

        self.log.info("Mine to two blocks short of the expiry height")
        while n0.getblockcount() < expiry - 2:
            self.mine(min(500, expiry - 2 - n0.getblockcount()))
        assert_equal(n1.getblockcount(), expiry - 2)

        self.log.info("One block early, an expired spend is refused")
        sweep0 = v7(
            [expired_input(fan_txid, 0)], [output(COIN - SMALL_FEE, stranger_root)]
        )
        if self.options.launch:
            sweep0 = v7(
                [expired_input(fan_txid, 0)], [output(COIN - fee // 4, stranger_root)]
            )
        self.refused_everywhere(sweep0, "bad-txns-input-not-expired")

        self.log.info("At the expiry height a stranger takes the coin")
        self.mine()
        assert_equal(n0.getblockcount(), expiry - 1)
        sweep0_txid = n1.sendrawtransaction(sweep0, 0)
        self.sync_mempools()
        [sweep_block] = self.mine()
        assert_equal(n0.getblockcount(), expiry)
        assert sweep0_txid in n0.getblock(sweep_block)["tx"]
        sweep_fee = fee // 4 if self.options.launch else SMALL_FEE
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), sweep_block)
            assert n.gettxout(fan_txid, 0) is None
            assert_equal(
                int(n.gettxout(sweep0_txid, 0)["value"] * XEC), COIN - sweep_fee
            )

        self.log.info("The owner's own spend still works after expiry")
        owner6 = v7(
            [spend_input(fan_txid, 6)], [output(COIN - sweep_fee, owner_root)]
        )
        owner6_txid = n0.sendrawtransaction(owner6, 0)
        self.sync_mempools()
        [owner_block] = self.mine()
        assert owner6_txid in n1.getblock(owner_block)["tx"]
        if not self.options.launch:
            # The coinbase is the same for an expired spend as for any spend
            # paying the same fee: expiry adds nothing to it.
            assert_equal(
                self.coinbase_atoms(sweep_block), self.coinbase_atoms(owner_block)
            )

        self.log.info("Both nodes keep the blocks across a restart")
        tip = n0.getbestblockhash()
        self.restart_node(0)
        self.restart_node(1)
        self.connect_nodes(0, 1)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert n.gettxout(fan_txid, 0) is None
        self.mine()

        self.log.info("One coin, one spend")
        twice = v7(
            [expired_input(fan_txid, 1), spend_input(fan_txid, 1)],
            [output(2 * COIN - sweep_fee, stranger_root)],
        )
        # A transaction naming one coin twice does not even decode.
        for n in self.nodes:
            assert_raises_rpc_error(
                -22, "TX decode failed", n.sendrawtransaction, twice
            )
        ghost = v7(
            [expired_input("ab" * 32, 0)], [output(COIN - sweep_fee, stranger_root)]
        )
        for n in self.nodes:
            assert_raises_rpc_error(
                -25, "bad-txns-inputs-missingorspent", n.sendrawtransaction, ghost
            )
        one = v7(
            [expired_input(fan_txid, 1)], [output(COIN - sweep_fee, stranger_root)]
        )
        other = v7(
            [expired_input(fan_txid, 1)], [output(COIN - sweep_fee, owner_root)]
        )
        tip = n0.getbestblockhash()
        try:
            self.generateblock(
                n0,
                output=self.miner_address,
                transactions=[one, other],
                sync_fun=self.no_op,
            )
            raise AssertionError("a block spent one coin twice")
        except JSONRPCException:
            pass
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert n.gettxout(fan_txid, 1) is not None

        self.log.info("Owner and stranger race for one coin")
        self.disconnect_nodes(0, 1)
        owner7 = v7(
            [spend_input(fan_txid, 7)], [output(COIN - sweep_fee, owner_root)]
        )
        stranger7 = v7(
            [expired_input(fan_txid, 7)], [output(COIN - sweep_fee, owner_root)]
        )
        owner7_txid = n0.sendrawtransaction(owner7, 0)
        stranger7_txid = n1.sendrawtransaction(stranger7, 0)
        child = v7(
            [spend_input(stranger7_txid, 0)],
            [output(COIN - 2 * sweep_fee, stranger_root)],
        )
        child_txid = n1.sendrawtransaction(child, 0)
        assert_equal(set(n1.getrawmempool()), {stranger7_txid, child_txid})
        [race_block] = self.mine(sync_fun=self.no_op)
        assert owner7_txid in n0.getblock(race_block)["tx"]
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(n1.getbestblockhash(), race_block)
        assert_equal(n1.getrawmempool(), [])
        assert n1.gettxout(owner7_txid, 0) is not None

        self.log.info("A reorg restores an expired-spent coin exactly")
        before = [n.gettxout(fan_txid, 8) for n in self.nodes]
        assert_equal(before[0], before[1])
        stranger8 = v7(
            [expired_input(fan_txid, 8)], [output(COIN - sweep_fee, stranger_root)]
        )
        stranger8_txid = n1.sendrawtransaction(stranger8, 0)
        self.sync_mempools()
        [reorg_block] = self.mine()
        for n in self.nodes:
            assert n.gettxout(fan_txid, 8) is None
        for n in self.nodes:
            n.invalidateblock(reorg_block)
        for n in self.nodes:
            restored = n.gettxout(fan_txid, 8, False)
            for key in ("value", "scriptPubKey", "coinbase"):
                assert_equal(restored[key], before[0][key])
        # The owner spends it in the block that replaces the stranger's.
        owner8 = v7(
            [spend_input(fan_txid, 8)], [output(COIN - sweep_fee, owner_root)]
        )
        owner8_txid = self.txid_of(owner8)
        replacement = self.mine_only([owner8])
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), replacement)
            assert n.gettxout(owner8_txid, 0) is not None
            assert stranger8_txid not in n.getrawmempool()

        self.log.info("An expired token coin moves under the token rules")

        def token_sweep(amount):
            return v7(
                [expired_input(fan_txid, 12), expired_input(fan_txid, 2)],
                [
                    output(amount, stranger_root, token_id),
                    output(COIN - sweep_fee, stranger_root),
                ],
            )

        for n in self.nodes:
            try:
                n.sendrawtransaction(token_sweep(MINT_AMOUNT + 1), 0)
                raise AssertionError("tokens were created by an expired spend")
            except JSONRPCException:
                pass
        token_txid = n1.sendrawtransaction(token_sweep(MINT_AMOUNT), 0)
        self.sync_mempools()
        [token_block] = self.mine()
        for n in self.nodes:
            assert token_txid in n.getblock(token_block)["tx"]
            assert n.gettxout(token_txid, 0) is not None
            assert n.gettxout(fan_txid, 12) is None

        self.log.info("Nobody has to spend an expired coin")
        self.mine(5)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), n0.getbestblockhash())
            for vout in (3, 4, 5, 9, 10, 11):
                assert n.gettxout(fan_txid, vout) is not None

        self.log.info("One relayed transaction sweeps many expired coins")
        # Every input is an expired spend, so the transaction carries no
        # witness at all. The nodes require standard transactions, as the
        # launch networks do, and relay it like any other.
        many = (3, 4, 5, 10, 11)
        many_raw = v7(
            [expired_input(fan_txid, vout) for vout in many],
            [output(len(many) * (COIN - sweep_fee), stranger_root)],
        )
        many_txid = n1.sendrawtransaction(many_raw, 0)
        self.sync_mempools()
        [many_block] = self.mine()
        for n in self.nodes:
            assert many_txid in n.getblock(many_block)["tx"]
            for vout in many:
                assert n.gettxout(fan_txid, vout) is None
        assert_equal(n0.verifychain(4, 20), True)
        info = [n.gettxoutsetinfo("muhash") for n in self.nodes]
        for key in ("height", "bestblock", "txouts", "muhash", "total_amount"):
            assert_equal(info[0][key], info[1][key])


if __name__ == "__main__":
    ExpiredSpendTest().main()
