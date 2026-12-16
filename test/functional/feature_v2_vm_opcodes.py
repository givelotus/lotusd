#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test V2 stateful outputs, ENFORCEOUTPUT and the V2 VM RPCs.

A counter vault holds HAS_STATE root STATEHASH(n). Spending it proves n with
STATEVERIFY, and ENFORCEOUTPUT requires an exact continuation of the vault
(INHERIT paths, same branches) holding STATEHASH(n + 1) and the vault's value
minus a fixed fee. The test creates, spends and continues the vault; checks
rejected transitions, unauthorized state, legacy EMITLOG; checks that
ENFORCEOUTPUT claims are assigned by maximum flow (a transaction a
first-match rule would reject is accepted, an infeasible one rejected);
exercises
getvmprofile, testvmtransaction and simulatevmtransaction (which builds the
continuation from a zero-output draft); and checks that a reorg restores the
spent state root and its continuation.
"""

import json
import struct
import time
import urllib.request

from test_framework.messages import (
    XEC,
    lotus_v2_branch_leaf,
    lotus_v2_tagged_hash,
    ser_compact_size,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, chronik_port
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
# What each transaction here pays; the vault's script fixes it, so it is one
# amount for all. A spend of the vault costs under 500 cost units: its script
# is charged 77 (it runs STATEHASH twice, STATEVERIFY and ENFORCEOUTPUT), the
# rest is its bytes. That is under 7,400 atoms at the quiet regtest relay
# rate of 14.8 atoms per cost unit. Before the static charge followed
# STATEVERIFY the script alone was charged 9,708 and the spend about 10,100;
# this fee still covers that, so it is not what the test checks.
FEE = 300_000

# Opcodes (P03 registry).
N0, N1 = b"\x00", b"\x4e"
DUP, ADD, SUB = b"\x7a", b"\x9e", b"\x9f"
STATEHASH, INPUTINDEX, UTXOVALUE = b"\xc3", b"\xd0", b"\xd6"
ENFORCEOUTPUT, STATEVERIFY, EMITLOG = b"\xeb", b"\xed", b"\x6c"


def num(n: int) -> bytes:
    return n.to_bytes(16, "little", signed=True)


def push(data: bytes) -> bytes:
    if not data:
        return b"\x4c\x00"
    if len(data) <= 75:
        return bytes([len(data)]) + data
    assert len(data) <= 255
    return b"\x4c" + bytes([len(data)]) + data


def statehash(items: list) -> bytes:
    payload = ser_compact_size(len(items))
    for item in items:
        payload += ser_compact_size(len(item)) + item
    return lotus_v2_tagged_hash("Lotus/contractstate", payload)


def template(
    *,
    value_mode=0,
    token_mode=0,
    paths_mode=0,
    burn=False,
    wildcard=False,
    value=0,
    branch_count=0,
    mask=0,
    stack_mask=0,
    state_mode=0,
    output_mode=0,
    branches=(),
) -> bytes:
    flags = (
        value_mode
        | token_mode << 2
        | paths_mode << 4
        | int(burn) << 6
        | int(wildcard) << 7
    )
    out = bytes([flags])
    if value_mode in (1, 2):
        out += struct.pack("<Q", value)
    out += struct.pack(
        "<BHHBB", branch_count, mask, stack_mask, state_mode, output_mode
    )
    for branch in branches:
        out += branch
    return out


# Counter vault: args [n].
#   n DUP N(1) STATEHASH STATEVERIFY       -- the coin holds STATEHASH(n)
#   N(1) ADD N(1) STATEHASH                -- next state STATEHASH(n + 1)
#   INPUTINDEX UTXOVALUE <FEE> SUB         -- next value
#   <template> N(0) ENFORCEOUTPUT TRUE       -- ENFORCEOUTPUT pushes nothing
VAULT_TEMPLATE = template(value_mode=3, paths_mode=2, state_mode=2)
VAULT = (
    DUP
    + N1
    + STATEHASH
    + STATEVERIFY
    + N1
    + ADD
    + N1
    + STATEHASH
    + INPUTINDEX
    + UTXOVALUE
    + push(num(FEE))
    + SUB
    + push(VAULT_TEMPLATE)
    + N0
    + ENFORCEOUTPUT
    + N1
)
VAULT_ROOT = lotus_v2_branch_leaf(VAULT)

# Creator: args [state, branch root, value]; authorizes one stateful output
# with that single branch. (Anyone may spend it: state authorization alone
# does not authenticate state, see plan I-10.)
CREATOR_TEMPLATE = template(value_mode=3, branch_count=1, stack_mask=1, state_mode=2)
CREATOR = push(CREATOR_TEMPLATE) + N0 + ENFORCEOUTPUT + N1
CREATOR_ROOT = lotus_v2_branch_leaf(CREATOR)


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def spend_input(txid_hex: str, vout: int, script: bytes, args=()) -> bytes:
    out = bytes.fromhex(txid_hex)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)  # path 0, one witness
    out += ser_bytes(script) + ser_compact_size(0)  # no siblings
    out += ser_compact_size(len(args)) + b"".join(ser_bytes(a) for a in args)
    return out


def output(value: int, root: bytes, state: bytes = None) -> bytes:
    flags = 4 if state is not None else 0
    out = struct.pack("<BQ", flags, value)
    if state is not None:
        out += state
    out += ser_compact_size(1) + root
    out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
    return out


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()



def approved_opcode_costs():
    """The approved opcode cost schedule, as (base, per operand byte, per
    result byte, per transaction output) for each opcode byte.

    Copied from ApprovedVmCostProfile in src/lotus_v2/vm.cpp (the prices of
    signature checks and Merkle steps are the APPROVED_* constants of
    src/lotus_v2/vm_cost.inc). An opcode the table does not name pays 1 to
    dispatch, 1 per operand byte to release and 1 per result byte to copy."""
    costs = dict.fromkeys(range(256), (1, 1, 1, 0))
    # Numeric, additive.
    for op in (0x98, 0x99, 0x9A, 0x9B, 0x9E, 0x9F, 0xAD, 0xAE):
        costs[op] = (2, 20, 20, 0)
    # Numeric, comparing.
    for op in (0x9C, 0x9D, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAF):
        costs[op] = (2, 25, 1, 0)
    costs.update(
        {
            0xEB: (2, 0, 0, 1),  # ENFORCEOUTPUT, plus 1 per transaction output
            0x88: (1, 0, 1, 0),  # CAT
            0x8A: (2, 25, 4, 0),  # NUM2BIN
            0x8B: (2, 17, 17, 0),  # BIN2NUM
            0x94: (1, 11, 1, 0),  # RAWLEFTBITSHIFT
            0x95: (1, 0, 1, 0),  # SLICE
            0x96: (1, 0, 1, 0),  # SPLICE
            0x97: (1, 6, 0, 0),  # POPCOUNT
            0xA0: (2, 7, 7, 0),  # MUL
            0xA1: (2, 24, 24, 0),  # DIV
            0xA2: (2, 24, 24, 0),  # MOD
            0xA3: (2, 25, 25, 0),  # MULPOW2
            0xB0: (2, 9, 9, 0),  # ADDCARRY
            0xB1: (2, 9, 9, 0),  # SUBCARRY
            0xB2: (2, 8, 8, 0),  # MUL128_WIDE
            0xB3: (3, 175, 1, 0),  # LOG
            0xB4: (4, 34, 1, 0),  # SQRT
            0xB5: (4, 0, 0, 0),  # WOTS_PK
            0xB6: (3, 0, 0, 0),  # TWEAK_MERKLE
            0x83: (3, 3, 1, 0),  # MULMOD
            0xf9: (3, 3, 1, 0),  # MODEXP
            0xfa: (3, 4, 1, 0),  # MODINV
            0xB7: (3, 16, 0, 0),  # KECCAK256
            0xB8: (3, 5, 0, 0),  # SHA256
            0xB9: (4, 5, 0, 0),  # HASH256
            0xBA: (2, 11, 0, 0),  # BLAKE3
            0xBE: (2, 14, 0, 0),  # LEAFHASH
            0xBF: (3, 0, 0, 0),  # NODEHASH
            0xC2: (4, 0, 1, 0),  # SIGHASH
            0xC3: (2, 11, 0, 0),  # STATEHASH
            # One charge per signature check: a BIP340 check is 320 in
            # either form (a deferred check may be alone in its batch).
            0xBB: (320, 0, 0, 0),  # CHECKSIG
            0xBC: (320, 0, 0, 0),  # CHECKSIGVERIFY
            # CHECKMULTISIG(VERIFY) pays the same for each of its m signatures.
            0xC4: (320, 0, 0, 0),
            0xC5: (320, 0, 0, 0),
            # CHECKDATASIG(VERIFY) is priced by its selector; the entry holds
            # the costliest (Ed25519, 49,400 in place, 41,000 deferred).
            0xBD: (49400, 0, 0, 0),
            0xC6: (41000, 0, 0, 0),
            # CHECKDATAMULTISIG(VERIFY) pays CHECKDATASIG(VERIFY)'s price
            # for its algorithm once per signature; the entries hold the
            # costliest, as for CHECKDATASIG.
            0xFD: (49400, 0, 0, 0),
            0xFE: (41000, 0, 0, 0),
            # The two Merkle opcodes are priced by selector; the entries
            # hold the base charge of 3.
            0xC0: (3, 0, 0, 0),
            0xC1: (3, 0, 0, 0),
            0xC7: (515, 0, 0, 0),  # SMT_ROOT (3 + 2 * 256)
            # The BLS opcodes are priced by their counts; the entries hold
            # the charge per term or pair.
            0xF7: (1300, 0, 0, 0),  # BLS_G1_MSM
            0xF8: (2600, 0, 0, 0),  # BLS_PAIRING_CHECK
            # CHECKSHRINCS(VERIFY) is priced by its operands' sizes; the
            # entries hold the stateless charge, the costliest.
            0xFB: (8000, 0, 0, 0),
            0xFC: (8000, 0, 0, 0),
        }
    )
    return costs


APPROVED_OPCODE_COSTS = approved_opcode_costs()

class V2VmOpcodesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        # V2 coinbases: the test spends them with version 7 transactions.
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def setup_nodes(self):
        self.chronik = self.is_chronik_compiled()
        if self.chronik:
            self.extra_args = [self.extra_args[0] + ["-chronik"]]
        super().setup_nodes()

    def chronik_get(self, path: str, headers=None) -> bytes:
        url = f"http://127.0.0.1:{chronik_port(0)}{path}"
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.read()

    def chronik_get_json(self, path: str) -> dict:
        return json.loads(
            self.chronik_get(path, headers={"Accept": "application/json"})
        )

    def chronik_synced(self):
        import base64

        tip_b64 = base64.b64encode(
            bytes.fromhex(self.node.getbestblockhash())
        ).decode("ascii")
        deadline = time.time() + 30
        while time.time() < deadline:
            status = self.chronik_get_json("/status")
            anchor = status.get("indexed_anchor") or {}
            if anchor.get("block_id") == tip_b64:
                return
            time.sleep(0.2)
        raise AssertionError("Chronik did not index the tip")

    def check_chronik_state(self, txid: str, state: bytes):
        """Chronik reports the state root in /tx (TxOutput.state_root, field
        7) and in the confirmed-index output record."""
        if not self.chronik:
            return
        import base64

        self.chronik_synced()
        tx_pb = self.chronik_get(f"/tx/{txid}")
        assert b"\x3a\x20" + state in tx_pb
        record = self.chronik_get_json(f"/outputs/{txid}/0")
        assert_equal(record["output"]["has_state"], True)
        assert_equal(
            record["output"]["state_root"],
            base64.b64encode(state[::-1]).decode("ascii"),
        )

    def coinbase(self, height: int):
        block = self.node.getblock(self.node.getblockhash(height), 2)
        cb = block["tx"][0]
        return cb["txid"], 0, int(cb["vout"][0]["value"] * XEC)

    def mine(self, n=1):
        return self.generatetoaddress(
            self.node, n, regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        )

    def run_test(self):
        self.node = self.nodes[0]
        self.mine(110)

        self.test_profile()
        vault = self.test_create_vault()
        vault = self.test_continue_vault(vault)
        self.test_rejections(vault)
        self.test_claim_assignment()
        self.test_simulation_and_reorg(vault)

    def test_profile(self):
        self.log.info("getvmprofile reports the allocation and costs")
        profile = self.node.getvmprofile()
        classes = {e["byte"]: e["class"] for e in profile["opcodes"]}
        assert_equal(len(classes), 256)
        assert_equal(classes["eb"], "assigned")
        assert_equal(classes["c3"], "assigned")
        assert_equal(classes["6b"], "assigned")
        assert_equal(classes["6c"], "simulation-only")
        assert_equal(classes["6d"], "assigned")
        assert_equal(classes["ff"], "ext2-prefix")
        assert_equal(classes["67"], "success")
        assert_equal(profile["ext2_assigned"], [])
        assert_equal(len(profile["profile_digest"]), 64)
        assert_equal(profile["limits"]["max_inputs"], 256)
        assert_equal(profile["limits"]["max_outputs"], 256)
        assert_equal(profile["simulation_rpc"], True)
        # The node prices opcodes by the approved schedule, and reports it
        # whole: one entry for each of the 256 opcode bytes.
        cost_profile = profile["cost_profile"]
        assert_equal(cost_profile["structural_byte_cost"], 1)
        reported = {
            int(c["byte"], 16): (
                c["base"],
                c["per_operand_byte"],
                c["per_result_byte"],
                c["per_tx_output"],
            )
            for c in cost_profile["opcodes"]
        }
        assert_equal(reported, APPROVED_OPCODE_COSTS)
        # ENFORCEOUTPUT is the one opcode charged per transaction output.
        assert_equal(reported[0xEB], (2, 0, 0, 1))
        assert_equal(
            [op for op, cost in reported.items() if cost[3] != 0], [0xEB]
        )
        assert_equal(profile["limits"]["max_tx_claim_pairs"], 4096)

    def test_create_vault(self):
        self.log.info("Fund a creator coin, then create a stateful vault")
        txid, vout, value = self.coinbase(1)
        creator_value = value - FEE
        fund = v7(
            [spend_input(txid, vout, OP_TRUE)], [output(creator_value, CREATOR_ROOT)]
        )
        fund_txid = self.node.sendrawtransaction(fund)
        self.mine()

        vault_value = creator_value - FEE
        state0 = statehash([num(0)])
        args = [state0, VAULT_ROOT, num(vault_value)]
        create = v7(
            [spend_input(fund_txid, 0, CREATOR, args)],
            [output(vault_value, VAULT_ROOT, state0)],
        )
        result = self.node.testvmtransaction(create)
        assert_equal(result["valid"], True)
        effects = result["invocations"][0]["effects"]
        # A claim records its amount and every output its template matches.
        assert_equal(effects["claims"], [{"amount": 0, "matches": [0]}])
        assert_equal(effects["state_authorized"], [0])
        assert_equal(result["post_check"]["ok"], True)
        create_txid = self.node.sendrawtransaction(create)
        self.mine()
        coin = self.node.gettxout(create_txid, 0)
        assert_equal(coin["stateRoot"], state0[::-1].hex())
        assert_equal(coin["output"]["flags"], 4)
        assert_equal(coin["output"]["has_state"], True)
        assert_equal(coin["output"]["state_root"], state0[::-1].hex())
        assert_equal(coin["output"]["value"], vault_value)
        assert_equal(coin["output"]["branches"], [VAULT_ROOT[::-1].hex()])
        self.check_chronik_state(create_txid, state0)
        return create_txid, vault_value, 0

    def continuation(self, vault, n_args=None, state=None, value=None):
        txid, value_in, n = vault
        return v7(
            [spend_input(txid, 0, VAULT, [num(n if n_args is None else n_args)])],
            [
                output(
                    value_in - FEE if value is None else value,
                    VAULT_ROOT,
                    statehash([num(n + 1)]) if state is None else state,
                )
            ],
        )

    def test_continue_vault(self, vault):
        self.log.info("Spend the vault into its continuation")
        txid, value, n = vault
        tx = self.continuation(vault)
        result = self.node.testvmtransaction(tx)
        assert_equal(result["valid"], True)
        # Sizes are exact all the way through STATEVERIFY: the static charge
        # is the metered work.
        invocation = result["invocations"][0]
        assert_equal(invocation["accounting_cost"], 77)
        assert_equal(invocation["executed_cost"], 77)
        next_txid = self.node.sendrawtransaction(tx)
        self.mine()
        assert_equal(self.node.gettxout(txid, 0), None)
        coin = self.node.gettxout(next_txid, 0)
        assert_equal(coin["stateRoot"], statehash([num(n + 1)])[::-1].hex())
        self.check_chronik_state(next_txid, statehash([num(n + 1)]))
        return next_txid, value - FEE, n + 1

    def test_rejections(self, vault):
        self.log.info("Reject a wrong proof, wrong next state and wrong value")
        # Proving the wrong current counter fails STATEVERIFY.
        wrong_proof = self.continuation(
            vault, n_args=vault[2] + 1, state=statehash([num(vault[2] + 2)])
        )
        result = self.node.testvmtransaction(wrong_proof)
        assert_equal(result["valid"], False)
        assert_equal(result["invocations"][0]["error"], "STATEVERIFY mismatch")
        assert_raises_rpc_error(-26, None, self.node.sendrawtransaction, wrong_proof)
        # A different next state, or value, matches no output.
        for bad in (
            self.continuation(vault, state=statehash([num(99)])),
            self.continuation(vault, value=vault[1] - FEE - 1),
        ):
            result = self.node.testvmtransaction(bad)
            assert_equal(
                result["invocations"][0]["error"], "ENFORCEOUTPUT no matching output"
            )
            assert_raises_rpc_error(-26, None, self.node.sendrawtransaction, bad)

        self.log.info("Reject an unauthorized state output")
        txid, vout, value = self.coinbase(2)
        forged = v7(
            [spend_input(txid, vout, OP_TRUE)],
            [output(value - FEE, VAULT_ROOT, statehash([num(7)]))],
        )
        result = self.node.testvmtransaction(forged)
        assert_equal(result["invocations"][0]["status"], "success")
        assert_equal(result["post_check"]["ok"], False)
        assert_equal(result["post_check"]["error"], "state-output-unauthorized")
        assert_raises_rpc_error(
            -26, "state-output-unauthorized", self.node.sendrawtransaction, forged
        )

        self.log.info("EMITLOG is invalid on-chain")
        emit_script = push(b"topic") + N1 + EMITLOG + N1
        txid, vout, value = self.coinbase(3)
        emit_coin = v7(
            [spend_input(txid, vout, OP_TRUE)],
            [output(value - FEE, lotus_v2_branch_leaf(emit_script))],
        )
        emit_txid = self.node.sendrawtransaction(emit_coin)
        self.mine()
        emit = v7(
            [spend_input(emit_txid, 0, emit_script)],
            [output(value - 2 * FEE, lotus_v2_branch_leaf(OP_TRUE))],
        )
        result = self.node.testvmtransaction(emit)
        assert_equal(result["invocations"][0]["error"], "EMITLOG is invalid on-chain")
        assert_raises_rpc_error(-26, None, self.node.sendrawtransaction, emit)
        sim = self.node.simulatevmtransaction(emit)
        assert_equal(sim["invocations"][0]["status"], "success")
        assert_equal(sim["events"][0]["topic"], b"topic".hex())

    def test_claim_assignment(self):
        self.log.info("Claims are assigned by maximum flow, not first match")
        # Two payment coins pin root R. A claims 20k from an output of
        # exactly 20k; B claims 20k from any output with R. Both templates
        # match o0 first, so a first-match rule would put 40k on o0 (20k);
        # the maximum flow assigns B to o1 instead.
        root = bytes([0x11]) * 32

        def pay(claim, **tpl):
            return (
                push(template(mask=1, branches=[root], **tpl))
                + push(num(claim))
                + ENFORCEOUTPUT
                + N1
            )

        pay_a = pay(20_000, value_mode=1, value=20_000)
        pay_b = pay(20_000)
        txid, vout, value = self.coinbase(4)
        # Each payment coin holds 100,000 atoms and half the fee of the
        # transaction that spends the two.
        payment_coin = 100_000 + FEE // 2
        fund = v7(
            [spend_input(txid, vout, OP_TRUE)],
            [
                output(payment_coin, lotus_v2_branch_leaf(pay_b)),
                output(payment_coin, lotus_v2_branch_leaf(pay_a)),
                output(value - 2 * payment_coin - FEE, lotus_v2_branch_leaf(OP_TRUE)),
            ],
        )
        fund_txid = self.node.sendrawtransaction(fund)
        self.mine()

        def spend(o1_value):
            return v7(
                [spend_input(fund_txid, 0, pay_b), spend_input(fund_txid, 1, pay_a)],
                [
                    output(20_000, root),
                    output(o1_value, root),
                    output(
                        2 * payment_coin - 20_000 - o1_value - FEE,
                        lotus_v2_branch_leaf(OP_TRUE),
                    ),
                ],
            )

        # o1 has room for B: feasible.
        result = self.node.testvmtransaction(spend(30_000))
        assert_equal(result["valid"], True)
        claims = [inv["effects"]["claims"] for inv in result["invocations"]]
        assert_equal(
            claims,
            [
                [{"amount": 20_000, "matches": [0, 1]}],
                [{"amount": 20_000, "matches": [0]}],
            ],
        )
        assigned = [o["claimed"] for o in result["post_check"]["outputs"]]
        assert_equal(assigned, [20_000, 20_000, 0])
        # o1 too small for B: no assignment exists.
        result = self.node.testvmtransaction(spend(19_999))
        assert_equal(result["valid"], False)
        assert_equal(result["post_check"]["error"], "output-overclaimed")
        assert_raises_rpc_error(
            -26, "output-overclaimed", self.node.sendrawtransaction, spend(19_999)
        )
        self.node.sendrawtransaction(spend(30_000))
        self.mine()
        assert_equal(self.node.getrawmempool(), [])

    def test_simulation_and_reorg(self, vault):
        self.log.info("Simulate the continuation from a zero-output draft")
        txid, value, n = vault
        draft = v7([spend_input(txid, 0, VAULT, [num(n)])], [])
        sim = self.node.simulatevmtransaction(draft)
        assert_equal(sim["invocations"][0]["status"], "success")
        assert_equal(sim["provisional"], True)
        assert_equal(len(sim["drafts"]), 1)
        assert_equal(sim["drafts"][0]["template"], VAULT_TEMPLATE.hex())
        assert_equal(sim["drafts"][0]["wallet_fill_required"], False)
        assert_equal(sim["post_check"]["ok"], True)
        assert_equal(sim["hex"], self.continuation(vault))
        # The completed draft is a valid transaction.
        assert_equal(self.node.testvmtransaction(sim["hex"])["valid"], True)
        next_txid = self.node.sendrawtransaction(sim["hex"])
        [block] = self.mine()
        state_next = statehash([num(n + 1)])[::-1].hex()
        assert_equal(self.node.gettxout(next_txid, 0)["stateRoot"], state_next)

        self.log.info("A reorg restores the spent state root")
        self.node.invalidateblock(block)
        assert_equal(
            self.node.gettxout(txid, 0, False)["stateRoot"], statehash([num(n)])[::-1].hex()
        )
        assert next_txid in self.node.getrawmempool()
        assert_equal(self.node.gettxout(next_txid, 0)["stateRoot"], state_next)
        self.node.reconsiderblock(block)
        assert_equal(self.node.getbestblockhash(), block)
        assert_equal(self.node.gettxout(txid, 0), None)
        assert_equal(self.node.gettxout(next_txid, 0)["stateRoot"], state_next)

        self.log.info("simulatevmtransaction can be disabled")
        self.restart_node(0, self.extra_args[0] + ["-vmsimulationrpc=0"])
        assert_raises_rpc_error(
            -1,
            "simulatevmtransaction is disabled",
            self.node.simulatevmtransaction,
            draft,
        )
        assert_equal(self.node.getvmprofile()["simulation_rpc"], False)


if __name__ == "__main__":
    V2VmOpcodesTest().main()
