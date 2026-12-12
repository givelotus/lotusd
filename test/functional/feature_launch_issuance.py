#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node on the launch issuance rules pays and charges as the reference model.

The node runs regtest with -regtestlaunchissuance: the launch monetary profile
(moving-reference tail, 100-byte monetary state, subsidy-indexed fee floors)
at regtest's trivial proof-of-work target. Every block is replayed through the
separate Python reference model (tools/lotus-v2-reference in the Lotus
repository), which is given only what a block contains:

- every transaction's cost is the reference's price of it (2 per byte it
  travels in plus the static charge of its scripts, read from the transaction
  alone), so the monetary state each block commits equals the
  model's, block by block, for coinbases, legacy payments, native payments,
  bridged legacy coins, signature checks and many-output transactions;
- each mined coinbase pays exactly the model's largest valid claim;
- a coinbase claiming one atom more is rejected, the exact claim accepted;
- the node publishes the model's relay fee rate for its tip; a transaction
  one atom below the fee at that rate is refused by the mempool, one at that
  fee is accepted and mined, and one above a hundred times it is refused as
  excessive unless the caller names its own maximum;
- a block may hold a transaction that pays less than the relay fee, down to
  the fee floor of the block, and no less: one atom under the floor, or
  nothing, makes the block invalid;
- a coinbase of 257 outputs is rejected, and one of 256 is accepted and
  priced as the model prices it.

The reference model lives outside this repository. Set LOTUS_REFERENCE_PATH to
its directory; when unset, the path it has in a Lotus checkout is tried. The
test is skipped when the model cannot be found.
"""

import os
import sys
from decimal import Decimal
from pathlib import Path

from test_framework.blocktools import create_block, create_coinbase
from io import BytesIO

from test_framework.key import SECP256K1, SECP256K1_G
from test_framework.messages import (
    COutPoint,
    CBlock,
    CTxOut,
    _lotus_v2_to_output,
    lotus_v2_branch_leaf,
)
from test_framework.script import OP_TRUE, CScript
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.txtools import pad_tx
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import (
    V2_OP_TRUE,
    V2Coin,
    bip340_sign,
    new_v7_tx,
    signing_message,
    v2_op_true_txout,
    v2_txout,
    v7_input,
)
from test_framework.wallet import MiniWallet

COINBASE_MATURITY = 100
ATOMS = 10**6  # atoms per XPI
REGTEST_BITS = 0x207FFFFF
BLOCK_SIZE_LIMIT = 32_000_000


def reference_path():
    configured = os.environ.get("LOTUS_REFERENCE_PATH")
    if configured:
        return Path(configured)
    # daemon/lotusd/test/functional/<this file> inside a Lotus checkout.
    parents = Path(__file__).resolve().parents
    if len(parents) <= 4:
        return None
    return parents[4] / "tools" / "lotus-v2-reference"


def work_of(bits):
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    target = mantissa << (8 * (exponent - 3))
    return (1 << 256) // (target + 1)


class LaunchIssuanceTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-regtestlaunchissuance", "-acceptnonstdtxn=1", "-coinstatsindex"]]

    def skip_test_if_missing_module(self):
        path = reference_path()
        if path is None or not (path / "lotus_v2_reference" / "monetary.py").is_file():
            raise SkipTest(f"reference model not found at {path}")
        sys.path.insert(0, str(path))

    # ---- the reference model, fed only block contents ----------------------

    def load_reference(self):
        from lotus_v2_reference import monetary

        try:
            import blake3  # noqa: F401
        except ImportError:
            # The reference imports the blake3 package for its hashes. Pricing
            # a transaction hashes nothing, so where the package is missing
            # the framework's own BLAKE3 stands in to let the import succeed.
            import types

            from test_framework.messages import blake3_single_chunk

            class _Blake3:
                def __init__(self, data=b""):
                    self._data = bytes(data)

                def update(self, data):
                    self._data += bytes(data)
                    return self

                def digest(self):
                    return blake3_single_chunk(self._data)

            shim = types.ModuleType("blake3")
            shim.blake3 = _Blake3
            sys.modules["blake3"] = shim
        from lotus_v2_reference import approved_cost
        from lotus_v2_reference.encoding import Profile as OutputProfile

        self.m = monetary
        self.approved_cost = approved_cost
        # The node's limits: its transaction profile and VM profile, with the
        # approved opcode charges and the node's per-invocation cap.
        self.output_profile = OutputProfile(16, 16, 844, 8192)
        self.vm = approved_cost.approved_vm_profile(
            max_script_bytes=10000,
            max_arguments=65535,
            max_element_bytes=8192,
            max_stack_items=1000,
            max_altstack_items=1000,
            max_vm_bytes=65536,
            max_ast_depth=64,
            max_invocation_cost=1000000,
        )
        # Every output seen, by outpoint: the output and whether its coin is
        # native (an output of a version 7 transaction) or legacy.
        self.profile = monetary.Profile(
            boot_shift=22,
            ema_shift=10,
            ema_min=1 << 34,
            linear_shift=32,
            quad_shift=32,
            dust_limit=10_000,
            min_fee_per_kb=1000,
            genesis_tail=2_400_000 * ATOMS,
            genesis_work=work_of(REGTEST_BITS),
            ref_shift=19,
            index_tail=7_000 * ATOMS,
        )
        genesis_work = self.profile.genesis_work
        # states[h] is the model's state after block h.
        self.states = [
            monetary.MonetaryState(
                42_000_000_000_000 * ATOMS,
                self.profile.genesis_tail,
                genesis_work,
                1 << 34,
                genesis_work << self.profile.ref_shift,
            )
        ]

    def linear_cost(self, tx):
        """The reference's L(tx) of a transaction as the node holds it: 2 per
        byte it travels in, plus the static charge of its scripts. Nothing
        about the coins it spends enters.

        A transaction in the inherited format runs no VM script: each coin
        it spends pays one signature check."""
        from lotus_v2_reference.encoding import Output
        from lotus_v2_reference.signing import Input, Transaction, Witness

        ac = self.approved_cost
        coinbase = len(tx.vin) == 1 and (
            getattr(tx.vin[0], "nFlags", 0) == 2
            or (tx.vin[0].prevout.txid == 0 and tx.vin[0].prevout.n == 0xFFFFFFFF)
        )
        wire = ac.WIRE_BYTE * len(tx.serialize())
        if tx.nVersion != 7:
            return wire + (0 if coinbase else ac.EMPTY_SCRIPT_CHARGE * len(tx.vin))

        def output(txout):
            flags, value, token, branches, paths = _lotus_v2_to_output(txout)
            return Output(
                flags,
                value,
                token if flags & 1 else None,
                tuple(branches),
                tuple(tuple(path) for path in paths),
            )

        inputs = []
        for txin in tx.vin:
            flags = 2 if coinbase else getattr(txin, "nFlags", 1)
            if flags == 2:
                data = bytes(getattr(txin, "vCoinbaseData", txin.scriptSig))
                inputs.append(Input(bytes(32), 0, 0xFFFFFFFF, 2, coinbase_data=data or None))
                continue
            inputs.append(
                Input(
                    bytes.fromhex(f"{txin.prevout.txid:064x}"),
                    txin.prevout.n,
                    txin.nSequence,
                    flags,
                    getattr(txin, "nPathIndex", 0),
                    tuple(
                        Witness(bytes(script), tuple(siblings), tuple(arguments))
                        for script, siblings, arguments in txin.vWitnesses
                    ),
                )
            )
        projected = Transaction(0, tuple(inputs), tuple(output(o) for o in tx.vout))
        return wire + sum(
            ac.static_invocation_charges(projected, self.vm, self.output_profile)
        )

    def model_block(self, height, coinbase, ordinary, claim):
        """Run block `height` through the model. `coinbase` and each entry of
        `ordinary` are (size, linear cost); an ordinary entry also carries
        its native input and output sums. Returns the model's transition."""
        m, profile = self.m, self.profile
        assert_equal(height, len(self.states))
        linears = [coinbase[1]] + [tx[1] for tx in ordinary]
        # The block's cost is the sum of its transactions' costs. It feeds
        # the average the state carries. The fee floor reads the costs of
        # the transactions other than the coinbase, at the block size limit.
        cost = m.block_cost(0, tuple(linears), profile)
        return m.advance(
            profile,
            self.states[height - 1],
            work=work_of(REGTEST_BITS),
            transactions=tuple(
                m.OrdinaryTx(tx[2], tx[3], tx[0], 0, 0, tx[1]) for tx in ordinary
            ),
            coinbase_native_outputs=claim,
            coinbase_native_burn=0,
            coinbase_bytes=coinbase[0],
            tx_frame_prefix_bytes=0,
            account_block_cost=cost,
            enforce_block_cost=cost,
            block_size_limit=BLOCK_SIZE_LIMIT,
        )

    def max_claim(self, height, coinbase, ordinary):
        unclaimed = self.model_block(height, coinbase, ordinary, 0)
        return unclaimed.actual_underclaim - unclaimed.required_underclaim

    def recent_block_cost(self, height):
        """How full the blocks before `height` were, as the node measures it
        for relay: twice the mean size of the last 8 of them."""
        node = self.nodes[0]
        sizes = [
            node.getblock(node.getblockhash(h))["size"]
            for h in range(max(0, height - 8), height)
        ]
        return 2 * (sum(sizes) // 8)

    def relay_rates(self, height):
        """The model's relay fee rate and floor rate, in atoms per 1,000 cost
        units, for a transaction meant for block `height`."""
        args = (self.profile, self.states[height - 1], BLOCK_SIZE_LIMIT,
                self.recent_block_cost(height))
        return self.m.indexed_fee_rate(*args), self.m.relay_floor_rate(*args)

    def relay_rate(self, height):
        return self.relay_rates(height)[0]

    def relay_fee(self, height, linear_cost, coins_removed=0):
        """Relay fee of a transaction meant for block `height` that makes no
        token output and spends `coins_removed` more coins than it creates
        (none, for the one-coin-in, one-coin-out spends of this test):
        policy, four times what a quiet block must ask."""
        m, profile = self.m, self.profile
        dust = m.indexed_dust_limit(profile, self.states[height - 1])
        rate, floor_rate = self.relay_rates(height)
        return m.relay_fee(linear_cost, rate, floor_rate, 0, coins_removed, dust)

    def floor_fee(self, height, linear_cost, block_cost=None):
        """What block `height` asks of a transaction of this cost: the fee
        floor at the block's cost, the transaction's own when it is alone."""
        return self.m.fee_floor(
            self.profile, self.states[height - 1], BLOCK_SIZE_LIMIT,
            linear_cost if block_cost is None else block_cost,
        ).fee(linear_cost)

    # ---- the node -----------------------------------------------------------

    def node_record(self, height):
        """ADAPTATION: the model's record at `height` as the node commits it.

        The node's record is the reference model's 100 bytes followed by
        chain_work:u256, the work of the chain up to and including the block.
        Every block of this chain, genesis included, has the same work. The
        reference model has no such field yet, so it is appended here from
        that rule; the 100 bytes before it are still compared exactly.
        Compare with to_bytes() alone once the model's MonetaryState carries
        chain_work."""
        chain_work = (height + 1) * work_of(REGTEST_BITS)
        return (
            self.states[height].to_bytes() + chain_work.to_bytes(32, "little")
        ).hex()

    def shape(self, tx):
        return (len(tx.serialize()), self.linear_cost(tx))

    def check_block(self, block_hash, ordinary_values=None):
        """Replay a connected block through the model and compare."""
        node = self.nodes[0]
        header = node.getblockheader(block_hash)
        height = header["height"]
        assert_equal(int(header["bits"], 16), REGTEST_BITS)
        block = node.getblock(block_hash, 0)
        txs = block_transactions(block)
        coinbase = txs[0]
        ordinary = []
        for tx in txs[1:]:
            inputs, outputs = (ordinary_values or {})[tx.txid_hex]
            ordinary.append(self.shape(tx) + (inputs, outputs))
        claim = sum(out.nValue for out in coinbase.vout)
        expected = self.max_claim(height, self.shape(coinbase), ordinary)
        transition = self.model_block(height, self.shape(coinbase), ordinary, claim)
        self.states.append(transition.state)
        committed = node.getblockmonetarystate(block_hash)
        assert_equal(committed["height"], height)
        assert_equal(committed["core"], self.node_record(height))
        # The committed bytes are the core record followed by the block's
        # header history root, which is zero at genesis only.
        # The RPC prints the root in display order, like a block hash.
        history_root = bytes.fromhex(committed["history_root"])[::-1].hex()
        assert_equal(committed["committed"], committed["core"] + history_root)
        assert_equal(len(committed["committed"]), 2 * 164)
        assert committed["history_root"] != "00" * 32
        assert_equal(int(committed["bootstrap_reserve"]), transition.state.bootstrap_reserve)
        assert_equal(int(committed["tail_subsidy"]), transition.state.tail_subsidy)
        return claim, expected, transition

    def run_test(self):
        node = self.nodes[0]
        self.load_reference()
        m, profile = self.m, self.profile

        self.log.info("Genesis commits the launch monetary state")
        genesis = node.getblockmonetarystate(node.getblockhash(0))
        assert_equal(genesis["core"], self.node_record(0))
        assert_equal(genesis["history_root"], "00" * 32)
        assert_equal(genesis["committed"], genesis["core"] + "00" * 32)
        # The genesis header's state root is the reference's hash over the
        # empty UTXO tree of the record without its chain work, which the
        # genesis root alone leaves out, and the zero history root.
        from lotus_v2_reference.block import empty_utxo_root, state_root
        from test_framework.messages import V2_REGTEST_CHAIN_ID
        assert_equal(
            node.getblockheader(node.getblockhash(0))["stateroot"],
            state_root(V2_REGTEST_CHAIN_ID, 0, empty_utxo_root(), self.states[0])[::-1].hex())
        assert_equal(genesis["tail_formula_version"], 2)
        assert_equal(genesis["fees_indexed"], True)
        assert_equal(len(self.states[0].to_bytes()), 100)

        self.log.info("Mine past coinbase maturity; every coinbase is the model's claim")
        wallet = MiniWallet(node)
        blocks = COINBASE_MATURITY + 10
        first_subsidy = None
        claims = []
        for _ in range(blocks):
            block_hash = self.generate(wallet, 1)[0]
            claim, expected, transition = self.check_block(block_hash)
            claims.append(claim)
            assert_equal(claim, expected)
            # A coinbase-only block burns nothing: it claims the whole subsidy.
            assert_equal(claim, transition.subsidy)
            first_subsidy = first_subsidy or transition.subsidy
        assert_equal(first_subsidy, (42_000_000_000_000 * ATOMS >> 22) + 2_400_000 * ATOMS)
        # The bootstrap decays, so the subsidy falls from block to block.
        assert transition.subsidy < first_subsidy
        assert_equal(
            int(node.getblockmonetarystate(node.getbestblockhash())["next_subsidy"]),
            m.subsidy_index(self.states[-1], profile).subsidy,
        )

        self.log.info("The coin statistics index counts the subsidy the parent's state pays")
        self.wait_until(lambda: node.getindexinfo()["coinstatsindex"]["synced"])
        # A coinbase-only block claims its whole subsidy, so nothing is left
        # unclaimed. With the inherited height schedule the index would
        # report the difference between the two subsidies here.
        for height in (1, 2, COINBASE_MATURITY, blocks):
            info = node.gettxoutsetinfo("muhash", height)
            assert_equal(info["block_info"]["coinbase"] * ATOMS, claims[height - 1])
            assert_equal(info["block_info"]["unspendables"]["unclaimed_rewards"], 0)
            assert_equal(info["block_info"]["unspendable"], 0)
            assert_equal(info["total_amount"] * ATOMS, sum(claims[:height]))

        self.log.info("A coinbase one atom over the claim is rejected")
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]

        def block_paying(claim, txlist=None, block_height=None):
            block_height = block_height or height
            coinbase = create_coinbase(block_height)
            pad_tx(coinbase)
            coinbase.vout[0].nValue = claim
            block = create_block(
                tip, coinbase, tip_time + 1, txlist=txlist, height=block_height
            )
            block.solve()
            return block, coinbase

        _, probe = block_paying(0)
        allowed = self.max_claim(height, self.shape(probe), [])
        over, _ = block_paying(allowed + 1)
        assert_equal(node.submitblock(over.serialize().hex()), "bad-cb-amount")
        assert_equal(node.getblockcount(), height - 1)
        exact, _ = block_paying(allowed)
        assert_equal(node.submitblock(exact.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), exact.hash_hex)
        claim, expected, _ = self.check_block(exact.hash_hex)
        assert_equal(claim, expected)

        self.log.info("The mempool asks the indexed fee, to the atom")
        wallet.rescan_utxos()
        height = node.getblockcount() + 1
        utxo = wallet.get_utxo(confirmed_only=True)
        trial = wallet.create_self_transfer(utxo_to_spend=utxo, fee=Decimal("1"))["tx"]
        size, linear = self.shape(trial)
        fee = self.relay_fee(height, linear)
        # The node publishes the rate the fee is computed from, with the
        # height of the tip it was computed on.
        rate = self.relay_rate(height)
        published = node.getfeerateinfo()
        assert_equal(published["indexed_feerate_per_kcu"], rate)
        assert_equal(published["indexed_feerate_height"], height - 1)
        # The transfer spends one coin and makes one, so it removes none and
        # pays its cost in full.
        assert_equal(fee, -(-linear * rate // 1000))
        assert_equal(
            published["dust_limit"],
            self.m.indexed_dust_limit(self.profile, self.states[height - 1]),
        )
        # At launch the index is one, less the little the bootstrap has
        # decayed: about 14.8 atoms per cost unit, well above one atom per
        # byte, and four times the floor rate published beside it.
        assert_equal(published["floor_feerate_per_kcu"], self.relay_rates(height)[1])
        assert_equal(published["block_cost_capacity"], 2 * BLOCK_SIZE_LIMIT)
        assert_equal(published["recent_block_cost"], self.recent_block_cost(height))
        assert 14_780 <= rate <= 14_800
        assert fee > 2 * size

        def spend(paying):
            # The wallet reads a fee of zero as "use the fee rate".
            created = wallet.create_self_transfer(
                utxo_to_spend=utxo,
                fee=Decimal(paying) / ATOMS,
                fee_rate=Decimal(0),
            )
            assert_equal(self.shape(created["tx"]), (size, linear))
            return created

        cheap = spend(fee - 1)
        assert_raises_rpc_error(
            -26,
            f"indexed-fee-too-low, required={fee} paid={fee - 1} rate={rate}",
            node.sendrawtransaction,
            cheap["hex"],
        )
        # A caller that names no maximum may pay up to a hundred times the
        # fee, and one that names a maximum is held to its own.
        dear = spend(100 * fee + 1)
        assert_raises_rpc_error(
            -25, "Fee exceeds maximum", node.sendrawtransaction, dear["hex"]
        )
        assert_equal(
            node.testmempoolaccept([dear["hex"]])[0]["reject-reason"],
            "max-fee-exceeded",
        )
        assert node.testmempoolaccept([dear["hex"]], 0)[0]["allowed"]
        assert node.testmempoolaccept([spend(100 * fee)["hex"]])[0]["allowed"]
        paid = spend(fee)
        txid = node.sendrawtransaction(paid["hex"])
        assert txid in node.getrawmempool()
        input_atoms = int(utxo["value"] * ATOMS)
        block_hash = self.generate(wallet, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]
        values = {paid["tx"].txid_hex: (input_atoms, input_atoms - fee)}
        claim, expected, transition = self.check_block(block_hash, values)
        assert_equal(claim, expected)
        assert_equal(transition.total_fees, fee)
        # Half of the fee burns and the miner keeps the other half.
        assert_equal(claim, transition.subsidy + fee // 2)
        assert_equal(transition.required_underclaim, 0)

        self.log.info("A block may hold a transaction that pays less than the relay fee, down to the floor")
        wallet.rescan_utxos()
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        utxo = wallet.get_utxo(confirmed_only=True)
        input_atoms = int(utxo["value"] * ATOMS)

        def block_with(paying):
            created = spend(paying)
            tx = created["tx"]
            entry = self.shape(tx) + (input_atoms, input_atoms - paying)
            _, probe = block_paying(0, [tx], height)
            allowed = self.max_claim(height, self.shape(probe), [entry])
            block, _ = block_paying(allowed, [tx], height)
            over, _ = block_paying(allowed + 1, [tx], height)
            return block, over, tx, entry

        # The relay fee is what a node asks before it accepts a transaction.
        # A miner may include one that pays less: here, one atom under the
        # relay fee, and then exactly the fee floor of the block. The
        # coinbase claims the subsidy and half of what the block's
        # transactions paid, never less.
        for one_atom_short in (True, False):
            height = node.getblockcount() + 1
            floor = self.floor_fee(height, linear)
            paying = self.relay_fee(height, linear) - 1 if one_atom_short else floor
            assert floor <= paying < self.relay_fee(height, linear)
            tip = int(node.getbestblockhash(), 16)
            tip_time = node.getblockheader(node.getbestblockhash())["time"]
            assert_raises_rpc_error(
                -26,
                "indexed-fee-too-low",
                node.sendrawtransaction,
                spend(paying)["hex"],
                0,
            )
            # One atom under the floor, or nothing: no block may hold it,
            # and the model refuses the block as the node does.
            for below in (floor - 1, 0):
                created = spend(below)
                refused, _ = block_paying(0, [created["tx"]], height)
                assert_equal(
                    node.submitblock(refused.serialize().hex()),
                    "bad-txns-fee-below-floor",
                )
                try:
                    self.model_block(
                        height,
                        self.shape(refused.vtx[0]),
                        [self.shape(created["tx"]) + (input_atoms, input_atoms - below)],
                        0,
                    )
                except ValueError as refusal:
                    assert "fee below the floor" in str(refusal)
                else:
                    raise AssertionError("the model accepted a fee below the floor")
            assert_equal(node.getblockcount(), height - 1)
            low, over, tx, entry = block_with(paying)
            assert_equal(node.submitblock(over.serialize().hex()), "bad-cb-amount")
            assert_equal(node.submitblock(low.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), low.hash_hex)
            alone = self.max_claim(height, self.shape(low.vtx[0]), [])
            claim, expected, transition = self.check_block(
                low.hash_hex, {tx.txid_hex: entry[2:]}
            )
            assert_equal(claim, expected)
            assert_equal(claim, alone + paying // 2)
            assert_equal(transition.required_underclaim, 0)
            wallet.rescan_utxos()
            utxo = wallet.get_utxo(confirmed_only=True)
            input_atoms = int(utxo["value"] * ATOMS)
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]

        self.log.info("Blocks of many transaction shapes cost what the reference prices")
        secret = (7).to_bytes(32, "big")
        point = SECP256K1.affine(
            SECP256K1.mul([(SECP256K1_G, int.from_bytes(secret, "big"))])
        )
        checksig_script = b"\x20" + point[0].to_bytes(32, "big") + b"\xbb"
        checksig_leaf = lotus_v2_branch_leaf(checksig_script)

        def submit(spends):
            """Submit a block of (transaction, native input atoms) pairs at the
            model's largest claim, and replay it through the model."""
            txs = [tx for tx, _ in spends]
            values = {
                tx.txid_hex: (atoms, sum(out.nValue for out in tx.vout))
                for tx, atoms in spends
            }
            probe_block, probe = block_paying(0, txs, height)
            entries = [
                self.shape(tx) + values[tx.txid_hex] for tx in probe_block.vtx[1:]
            ]
            allowed = self.max_claim(height, self.shape(probe), entries)
            block, _ = block_paying(allowed, txs, height)
            over, _ = block_paying(allowed + 1, txs, height)
            assert_equal(node.submitblock(over.serialize().hex()), "bad-cb-amount")
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
            claim, expected, _ = self.check_block(block.hash_hex, values)
            assert_equal(claim, expected)
            return [self.shape(tx)[1] for tx in probe_block.vtx[1:]]

        def at_fee(build, atoms):
            """`build(output atoms)` at twice the model's relay fee."""
            size, linear = self.shape(build(atoms))
            tx = build(atoms - 2 * self.relay_fee(height, linear))
            assert_equal(len(tx.serialize()), size)
            return tx, atoms

        def native(inputs, outputs):
            tx = new_v7_tx()
            tx.vin, tx.vout = inputs, outputs
            return tx

        def outpoint(utxo):
            return COutPoint(int(utxo["txid"], 16), utxo["vout"])

        wallet.rescan_utxos()
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        legacy = [wallet.get_utxo(confirmed_only=True) for _ in range(5)]
        atoms_of = [int(utxo["value"] * ATOMS) for utxo in legacy]

        # A legacy coin bridged into four native coins and a burn: three that
        # anyone can spend, one behind a signature check.
        def bridge(total):
            share = total // 4
            return native(
                [v7_input(outpoint(legacy[0]), bytes(CScript([OP_TRUE])), [])],
                [
                    v2_op_true_txout(share),
                    v2_op_true_txout(share),
                    v2_op_true_txout(share),
                    v2_txout(total - 3 * share, checksig_leaf),
                    CTxOut(0, b"\x6a\x04burn"),
                ],
            )

        bridged, bridged_atoms = at_fee(bridge, atoms_of[0])
        # A legacy payment of two inputs to twenty outputs.
        fanned = wallet.create_self_transfer_multi(
            utxos_to_spend=legacy[1:3], num_outputs=20, fee_per_output=400_000
        )["tx"]
        costs = submit([(bridged, bridged_atoms), (fanned, atoms_of[1] + atoms_of[2])])
        assert_equal(len(set(costs)), 2)

        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        coin = [COutPoint(int(bridged.txid_hex, 16), n) for n in range(4)]
        value = [out.nValue for out in bridged.vout]

        # One native coin to one output; two native coins to forty outputs,
        # one of them spent in the block that creates it; a signature check;
        # and a legacy payment beside them.
        single, single_atoms = at_fee(
            lambda total: native(
                [v7_input(coin[0], V2_OP_TRUE)], [v2_op_true_txout(total)]
            ),
            value[0],
        )

        def fan(total):
            share = total // 40
            return native(
                [
                    v7_input(coin[1], V2_OP_TRUE),
                    v7_input(COutPoint(int(single.txid_hex, 16), 0), V2_OP_TRUE),
                ],
                [v2_op_true_txout(share)] * 39
                + [v2_op_true_txout(total - 39 * share)],
            )

        fan_tx, fan_atoms = at_fee(fan, value[1] + single.vout[0].nValue)

        def signed(total):
            tx = native(
                [v7_input(coin[3], checksig_script, [bytes(64)])],
                [v2_op_true_txout(total)],
            )
            spent = [V2Coin(_lotus_v2_to_output(bridged.vout[3]))]
            signature = bip340_sign(secret, signing_message(tx, spent, 0, 0))
            tx.vin[0].vWitnesses[0] = (checksig_script, [], [signature])
            return tx

        signed_tx, signed_atoms = at_fee(signed, value[3])
        plain = wallet.create_self_transfer(
            utxo_to_spend=legacy[3], fee=Decimal("2")
        )["tx"]
        costs = submit(
            [
                (single, single_atoms),
                (fan_tx, fan_atoms),
                (signed_tx, signed_atoms),
                (plain, atoms_of[3]),
            ]
        )
        assert_equal(len(set(costs)), 4)
        # The signature check is charged whether or not the block is ever
        # replayed: its script's static charge is in the transaction's cost.
        assert self.shape(signed_tx)[1] > self.shape(single)[1] + 200

        self.log.info("The mempool and the miner price a native transaction the same way")
        height = node.getblockcount() + 1

        def native_spend(fee):
            return native(
                [v7_input(coin[2], V2_OP_TRUE)], [v2_op_true_txout(value[2] - fee)]
            )

        size, linear = self.shape(native_spend(0))
        fee = self.relay_fee(height, linear)
        assert_raises_rpc_error(
            -26,
            f"indexed-fee-too-low, required={fee} paid={fee - 1}",
            node.sendrawtransaction,
            native_spend(fee - 1).serialize().hex(),
        )
        # A transaction is priced from the script it reveals, before the
        # coin it spends is looked up. Revealing a script the coin does not
        # commit to still gets a price, and the fee it pays covers it, but
        # the transaction is refused when the script is checked against the
        # coin, and it never enters the mempool.
        other_script = b"\x4f"
        forged = native(
            [v7_input(coin[2], other_script)], [v2_op_true_txout(value[2] - fee)]
        )
        assert_equal(self.shape(forged), (size, linear))
        result = node.testmempoolaccept([forged.serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert "script" in result["reject-reason"], result
        assert_equal(node.getrawmempool(), [])
        paid = native_spend(fee)
        txid = node.sendrawtransaction(paid.serialize().hex())
        block_hash = self.generate(wallet, 1)[0]
        assert txid in node.getblock(block_hash)["tx"]
        claim, expected, transition = self.check_block(
            block_hash, {paid.txid_hex: (value[2], value[2] - fee)}
        )
        assert_equal(claim, expected)
        assert_equal(claim, transition.subsidy + fee // 2)

        self.log.info("A coinbase is held to the output limit and priced by its size")
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]

        def wide_block(outputs, claim=None):
            coinbase = create_coinbase(height)
            coinbase.vout[0].nValue = 0
            # create_coinbase has already padded with a data output.
            coinbase.vout += [
                CTxOut(0, CScript([OP_TRUE]))
                for _ in range(outputs - len(coinbase.vout))
            ]
            assert_equal(len(coinbase.vout), outputs)
            if claim is None:
                claim = self.max_claim(height, self.shape(coinbase), [])
            coinbase.vout[0].nValue = claim
            block = create_block(tip, coinbase, tip_time + 1, height=height)
            block.solve()
            return block, claim

        too_wide, _ = wide_block(257, claim=0)
        assert_equal(
            node.submitblock(too_wide.serialize().hex()),
            "bad-txns-v2-too-many-outputs",
        )
        narrow_claim = self.max_claim(height, self.shape(create_coinbase(height)), [])
        widest, wide_claim = wide_block(256)
        # A coinbase pays no linear charge for its own cost, and this one is
        # far below the size where the concentration charge starts, so the
        # output limit is what bounds it: the claim is the narrow one's.
        assert_equal(wide_claim, narrow_claim)
        over, _ = wide_block(256, claim=wide_claim + 1)
        assert_equal(node.submitblock(over.serialize().hex()), "bad-cb-amount")
        assert_equal(node.submitblock(widest.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), widest.hash_hex)
        claim, expected, _ = self.check_block(widest.hash_hex)
        assert_equal(claim, expected)

        self.log.info("A block's scripts may cost no more than the block budget")
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        # Two nested loops of 256 passes over a small body: a short script
        # that is charged a large part of what one script may be charged.
        count = bytes([16]) + (256).to_bytes(16, "little")
        costly = count + b"\x69\x79" + count + b"\x69\x79" + b"\x4e\x79" + b"\x6a\x6a\x4e"

        def costly_tx(first, inputs):
            return native(
                [
                    v7_input(COutPoint(0xC0570000 + first + i, 0), costly)
                    for i in range(inputs)
                ],
                # Above the dust limit, so that the output is not what is
                # wrong with the block.
                [v2_op_true_txout(ATOMS)],
            )

        size, linear = self.shape(costly_tx(0, 1))
        charge = linear - 2 * size
        assert 100_000 < charge <= 1_000_000, charge
        # The budget is 2 cost units for each byte of the largest block the
        # node accepts, 32 MB.
        budget = 2 * 32_000_000

        def costly_block(inputs):
            txs, first = [], 0
            while first < inputs:
                txs.append(costly_tx(first, min(256, inputs - first)))
                first += 256
            assert_equal(
                sum(self.shape(tx)[1] - 2 * self.shape(tx)[0] for tx in txs),
                inputs * charge,
            )
            block = create_block(
                tip, create_coinbase(height), tip_time + 1, height=height, txlist=txs
            )
            block.solve()
            return block

        most = budget // charge
        # One script too many: refused for its cost, though none of the
        # coins it names exists. Nothing was looked up and nothing ran.
        assert_equal(
            node.submitblock(costly_block(most + 1).serialize().hex()),
            "bad-blk-script-cost",
        )
        # At the budget the block passes this rule and is refused for the
        # next thing wrong with it, its missing coins.
        assert_equal(
            node.submitblock(costly_block(most).serialize().hex()),
            "bad-txns-inputs-missingorspent",
        )
        assert_equal(node.getblockcount(), height - 1)


def block_transactions(block_hex):
    block = CBlock()
    block.deserialize(BytesIO(bytes.fromhex(block_hex)))
    return block.vtx


if __name__ == "__main__":
    LaunchIssuanceTest().main()
