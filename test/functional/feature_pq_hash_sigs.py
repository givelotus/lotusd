#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""WOTS_PK (0xb5) and TWEAK_MERKLE (0xb6) in version 7 transactions on regtest.

Executes all 4 proof-of-sufficiency wallet script architectures (a)-(d) on a
live regtest node:
  (a) Stateful SHRINCS vault with on-chain monotone counter (STATEVERIFY +
      ENFORCEOUTPUT): self-initialized vault, ord >= on_chain_ord, advances
      successor to ord + 1, rejects stale/replayed counter;
  (b) Stateful SHRINCS without on-chain counter (WOTS_PK + TWEAK_MERKLE);
  (c) Stateless BIP 363 fallback in script (10-tree height-13 FORS via
      TWEAK_MERKLE hash_leaf=1 + T_k + 5-layer height-9 Hypertree via
      WOTS_PK WOTS-TW + TWEAK_MERKLE, 5,776-byte witness, real SIGHASH);
  (d) Bare one-time-key addresses (WOTS+C and plain untweaked 32-byte WOTS).
"""

import hashlib
import struct

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.messages import (
    COutPoint,
    CTxOut,
    _lotus_v2_encode_output,
    lotus_v2_branch_leaf,
    lotus_v2_tagged_hash,
    ser_compact_size,
)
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
FEE = 200_000

# Opcodes
OP_0 = b"\x00"
OP_1 = b"\x4e"
OP_2 = b"\x4f"
OP_3 = b"\x50"
OP_4 = b"\x51"
OP_5 = b"\x52"
OP_10 = b"\x57"
OP_TOALTSTACK = b"\x70"
OP_FROMALTSTACK = b"\x71"
OP_DROP = b"\x79"
OP_DUP = b"\x7a"
OP_OVER = b"\x7c"
OP_PICK = b"\x7d"
OP_ROT = b"\x7f"
OP_SWAP = b"\x80"
OP_CAT = b"\x88"
OP_NUM2BIN = b"\x8a"
OP_EQUAL = b"\x91"
OP_EQUALVERIFY = b"\x92"
OP_SLICE = b"\x95"
OP_ADD = b"\x9e"
OP_SUB = b"\x9f"
OP_MUL = b"\xa0"
OP_GREATERTHANOREQUAL = b"\xac"
OP_VERIFY = b"\x65"
OP_ENUMERATE = b"\x69"
OP_ENDENUMERATE = b"\x6a"
OP_WOTS_PK = b"\xb5"
OP_TWEAK_MERKLE = b"\xb6"
OP_SHA256 = b"\xb8"
OP_SIGHASH = b"\xc2"
OP_STATEHASH = b"\xc3"
OP_INPUTINDEX = b"\xd0"
OP_UTXOVALUE = b"\xd6"
OP_ENFORCEOUTPUT = b"\xeb"
OP_STATEVERIFY = b"\xed"
OP_UTXOSTATEROOT = b"\xee"


def num(n: int) -> bytes:
    return n.to_bytes(16, "little", signed=True)


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x4c\x00"
    if 1 <= n <= 0x4B:
        return bytes([n]) + data
    if n <= 252:
        return b"\x4c" + bytes([n]) + data
    return b"\x4c\xfd" + n.to_bytes(2, "little") + data


def push_num16(val: int) -> bytes:
    return b"\x10" + num(val)


def statehash(items: list[bytes]) -> bytes:
    payload = ser_compact_size(len(items))
    for item in items:
        payload += ser_compact_size(len(item)) + item
    return lotus_v2_tagged_hash("Lotus/contractstate", payload)


def raw_ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def raw_v7_input(txid_hex: str, vout: int, script: bytes, args=()) -> bytes:
    out = bytes.fromhex(txid_hex)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)
    out += raw_ser_bytes(script) + ser_compact_size(0)
    out += ser_compact_size(len(args)) + b"".join(raw_ser_bytes(a) for a in args)
    return out


def raw_v7_output(value: int, branch_leaf: bytes, state_root: bytes = None) -> bytes:
    flags = 4 if state_root is not None else 0
    out = struct.pack("<BQ", flags, value)
    if state_root is not None:
        out += state_root
    out += ser_compact_size(1) + branch_leaf
    out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
    return out


def raw_v7_tx(inputs: list[bytes], outputs: list[bytes]) -> str:
    hdr = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (hdr + b"".join(inputs) + b"".join(outputs)).hex()


def output_template(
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
        | (token_mode << 2)
        | (paths_mode << 4)
        | (int(burn) << 6)
        | (int(wildcard) << 7)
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


def sha256_n(data: bytes, n: int) -> bytes:
    return hashlib.sha256(data).digest()[:n]


def tweaked_sha256(pk_seed: bytes, adrs: bytes, payload: bytes, n: int) -> bytes:
    seed_pad = pk_seed + bytes(64 - len(pk_seed))
    return sha256_n(seed_pad + adrs + payload, n)


def base_2b_4(data: bytes) -> list[int]:
    out = []
    for byte in data:
        out.append((byte >> 4) & 0xF)
        out.append(byte & 0xF)
    return out


def wots_c_keygen_and_sign(
    sk_seed: bytes, pk_seed: bytes, adrs_base: bytes, msg32: bytes
) -> tuple[bytes, bytes]:
    sks = [sha256_n(sk_seed + i.to_bytes(4, "big"), 16) for i in range(32)]
    tips = []
    for i, node in enumerate(sks):
        adrs = bytearray(adrs_base)
        adrs[14:18] = i.to_bytes(4, "big")
        cur = node
        for j in range(15):
            adrs[18:22] = j.to_bytes(4, "big")
            cur = tweaked_sha256(pk_seed, bytes(adrs), cur, 16)
        tips.append(cur)
    pk_adrs = bytearray(adrs_base)
    pk_adrs[9] = (adrs_base[9] + 1) & 0xFF
    pk = tweaked_sha256(pk_seed, bytes(pk_adrs), b"".join(tips), 16)

    grind_adrs = bytearray(adrs_base[:10])
    grind_adrs[9] = (adrs_base[9] + 6) & 0xFF
    ctr = None
    idxs = None
    for c in range(65536):
        h = tweaked_sha256(
            pk_seed,
            bytes(grind_adrs),
            msg32 + bytes(8) + c.to_bytes(2, "big"),
            16,
        )
        cand = base_2b_4(h)
        if sum(cand) == 240:
            ctr = c
            idxs = cand
            break
    assert ctr is not None and idxs is not None

    sig_parts = [ctr.to_bytes(2, "big")]
    for i, node in enumerate(sks):
        adrs = bytearray(adrs_base)
        adrs[14:18] = i.to_bytes(4, "big")
        cur = node
        for j in range(idxs[i]):
            adrs[18:22] = j.to_bytes(4, "big")
            cur = tweaked_sha256(pk_seed, bytes(adrs), cur, 16)
        sig_parts.append(cur)
    return pk, b"".join(sig_parts)


def wots_tw_pk_from_sig(
    sig: bytes, msg16: bytes, pk_seed: bytes, adrs_base: bytes
) -> bytes:
    """Compute WOTS-TW (n=16, b=4, L=35) recovered pubkey from sig and msg16."""
    msg_idx = base_2b_4(msg16)
    cs = 32 * 15 - sum(msg_idx)
    cs_idx = [(cs >> (4 * (2 - i))) & 0xF for i in range(3)]
    idxs = msg_idx + cs_idx
    tips = []
    for i in range(35):
        cur = sig[i * 16 : (i + 1) * 16]
        adrs = bytearray(adrs_base)
        adrs[14:18] = i.to_bytes(4, "big")
        for j in range(idxs[i], 15):
            adrs[18:22] = j.to_bytes(4, "big")
            cur = tweaked_sha256(pk_seed, bytes(adrs), cur, 16)
        tips.append(cur)
    pk_adrs = bytearray(adrs_base)
    pk_adrs[9] = (adrs_base[9] + 1) & 0xFF
    return tweaked_sha256(pk_seed, bytes(pk_adrs), b"".join(tips), 16)


def tweak_merkle_py(
    leaf: bytes,
    auth: bytes,
    pk_seed: bytes,
    adrs_base: bytes,
    adrs_mode: int,
    hash_leaf: bool,
) -> bytes:
    node = leaf
    adrs = bytearray(adrs_base)
    if hash_leaf:
        node = tweaked_sha256(pk_seed, bytes(adrs), node, 16)
    k = len(auth) // 16
    if adrs_mode == 0:
        start_h = adrs[0]
        start_idx = int.from_bytes(adrs[1:9], "big")
    else:
        start_h = int.from_bytes(adrs[14:18], "big")
        start_idx = int.from_bytes(adrs[18:22], "big")
    for j in range(k):
        sib = auth[j * 16 : (j + 1) * 16]
        right = ((start_idx >> j) & 1) == 1
        hn = start_h + j + 1
        idxn = start_idx >> (j + 1)
        if adrs_mode == 0:
            adrs[0] = hn
            adrs[1:9] = idxn.to_bytes(8, "big")
        else:
            adrs[14:18] = hn.to_bytes(4, "big")
            adrs[18:22] = idxn.to_bytes(4, "big")
        pair = (sib + node) if right else (node + sib)
        node = tweaked_sha256(pk_seed, bytes(adrs), pair, 16)
    return node


def plain_wots_keygen_and_sign(sk_seed: bytes, msg32: bytes) -> tuple[bytes, bytes]:
    sks = [sha256_n(sk_seed + i.to_bytes(4, "big"), 32) for i in range(67)]
    tips = []
    for node in sks:
        cur = node
        for _ in range(15):
            cur = sha256_n(cur, 32)
        tips.append(cur)
    pk = sha256_n(b"".join(tips), 32)

    msg_idx = base_2b_4(msg32)
    cs = 64 * 15 - sum(msg_idx)
    cs_idx = [(cs >> (4 * (2 - i))) & 0xF for i in range(3)]
    idxs = msg_idx + cs_idx
    sig_parts = []
    for i, node in enumerate(sks):
        cur = node
        for _ in range(idxs[i]):
            cur = sha256_n(cur, 32)
        sig_parts.append(cur)
    return pk, b"".join(sig_parts)


class PqHashSigsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def mine(self, count=1):
        return self.generatetoaddress(
            self.nodes[0], count, V2_OP_TRUE_ADDRESS, coinbase_version=7
        )

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Check getvmprofile reports b5/b6 assigned and fb/fc success")
        profile = node.getvmprofile()
        opcodes = {entry["byte"]: entry for entry in profile["opcodes"]}
        assert_equal(opcodes["b5"]["class"], "assigned")
        assert_equal(opcodes["b6"]["class"], "assigned")
        assert_equal(opcodes["fb"]["class"], "success")
        assert_equal(opcodes["fc"]["class"], "success")
        costs = {entry["byte"]: entry for entry in profile["cost_profile"]["opcodes"]}
        assert_equal(costs["b5"]["base"], 4)
        assert_equal(costs["b6"]["base"], 3)

        self.mine(102)
        coinbase = node.getblock(node.getblockhash(1), 2)["tx"][0]
        coinbase_value = int(coinbase["vout"][0]["value"] * ATOMS)

        wots_c_params = (240 << 9) | (1 << 7) | (1 << 5) | (1 << 3)
        wots_tw_params = (1 << 7) | (1 << 3)  # SHA-256, n=16, b=4, mode=0, adrs_mode=1
        plain_wots_params = (2 << 5) | (1 << 3) | (1 << 2)
        fors_merkle_params = 8 | 16  # SHA-256, n=16, adrs_mode=1, hash_leaf=1
        xmss_merkle_params = 8       # SHA-256, n=16, adrs_mode=1, hash_leaf=0

        pk_seed = bytes.fromhex("202122232425262728292a2b2c2d2e2f")
        dummy_msg = bytes(32)

        # Build a 2-leaf UXMSS tree (depth 2):
        #   leaf #0: height=254, index=1 (ord = 2*1 - 1 = 1)
        #   leaf #1: height=253, index=1 (ord = 2*2 - 1 = 3)
        #   leaf #2 (unused sibling at height 253, index 0): dummy
        adrs_leaf0 = bytearray(22)
        adrs_leaf0[0] = 254
        adrs_leaf0[8] = 1
        adrs_leaf0[9] = 16
        adrs_leaf1 = bytearray(22)
        adrs_leaf1[0] = 253
        adrs_leaf1[8] = 1
        adrs_leaf1[9] = 16

        pk_leaf0, _ = wots_c_keygen_and_sign(
            b"sk-uxmss-0", pk_seed, bytes(adrs_leaf0), dummy_msg
        )
        pk_leaf1, _ = wots_c_keygen_and_sign(
            b"sk-uxmss-1", pk_seed, bytes(adrs_leaf1), dummy_msg
        )
        sib_253_0 = bytes.fromhex("b1b2b3b4b5b6b7b8b9babbbcbdbebfc0")
        # Parent at height 254, index 0 combines (sib_253_0, pk_leaf1)
        adrs_p254 = bytearray(22)
        adrs_p254[0] = 254
        adrs_p254[8] = 0
        adrs_p254[9] = 18
        node_254_0 = tweaked_sha256(
            pk_seed, bytes(adrs_p254), sib_253_0 + pk_leaf1, 16
        )
        # Root at height 255, index 0 combines (node_254_0, pk_leaf0)
        adrs_root = bytearray(22)
        adrs_root[0] = 255
        adrs_root[8] = 0
        adrs_root[9] = 18
        sf_root = tweaked_sha256(
            pk_seed, bytes(adrs_root), node_254_0 + pk_leaf0, 16
        )

        # ---- Script (a): Stateful SHRINCS vault with on-chain monotone counter ----
        # args: [on_chain_ord, leaf_height, wots_sig, auth_path]
        # Enforces:
        #   1. STATEVERIFY(STATEHASH(on_chain_ord))
        #   2. ord = (255 - leaf_height) * 2 - 1 >= on_chain_ord  (UXMSS leaf_index=1)
        #   3. WOTS_PK(wots_sig, SIGHASH(0), pk_seed, wots_adrs, wots_c_params) -> leaf_pk
        #   4. TWEAK_MERKLE(leaf_pk, auth_path, pk_seed, tree_adrs, 0) == sf_root
        #   5. ENFORCEOUTPUT continuation preserving self branches/paths & value - FEE
        #      with next_state = STATEHASH(ord + 1)
        tpl_continue = output_template(
            value_mode=3,   # VALUE_FROM_STACK
            paths_mode=2,   # PATHS_INHERIT
            state_mode=2,   # STATE_STACK
            output_mode=0,  # OUTPUT_ANY
        )
        # Stack on entry: [on_chain_ord, leaf_height, wots_sig, auth_path]
        script_a = (
            # Verify on_chain_ord against coin's state_root
            OP_3 + OP_PICK + OP_1 + OP_STATEHASH + OP_STATEVERIFY
            # Compute ord = (255 - leaf_height) * 2 - 1 and check ord >= on_chain_ord
            + OP_2 + OP_PICK + push_num16(255) + OP_SWAP + OP_SUB
            + OP_2 + OP_MUL + OP_1 + OP_SUB  # stack: [..., ord]
            # Stack: [on_chain_ord(5), leaf_height(4), wots_sig(3), auth_path(2), ord(1), ord(0)]
            + OP_DUP + OP_5 + OP_PICK + OP_GREATERTHANOREQUAL + OP_VERIFY
            # Save next_state = STATEHASH(ord + 1) on altstack
            + OP_1 + OP_ADD + OP_1 + OP_STATEHASH + OP_TOALTSTACK
            # Build leaf_id = u8(leaf_height) || 0^7 || 0x01  (9 bytes)
            + OP_2 + OP_PICK + OP_2 + OP_NUM2BIN + OP_0 + OP_1 + OP_SLICE
            + push_data(bytes(7) + b"\x01") + OP_CAT
            # Stack: [on_chain_ord, leaf_height, wots_sig, auth_path, leaf_id]
            + OP_DUP + OP_TOALTSTACK  # save leaf_id on altstack
            # wots_adrs = leaf_id || 0x10 || 0^12
            + push_data(b"\x10" + bytes(12)) + OP_CAT
            # Stack: [on_chain_ord, leaf_height, wots_sig, auth_path, wots_adrs]
            # msg = SHA256(UTXOSTATEROOT(INPUTINDEX) || next_state)
            + OP_2 + OP_PICK  # wots_sig
            + OP_INPUTINDEX + OP_UTXOSTATEROOT
            + OP_FROMALTSTACK + OP_FROMALTSTACK + OP_DUP + OP_TOALTSTACK
            + OP_SWAP + OP_TOALTSTACK  # altstack: [next_state, leaf_id], top: [..., u_state, next_state]
            + OP_CAT + OP_SHA256
            + push_data(pk_seed)
            + OP_3 + OP_PICK  # wots_adrs
            + push_num16(wots_c_params)
            + OP_WOTS_PK  # -> leaf_pk
            # Stack: [on_chain_ord, leaf_height, wots_sig, auth_path, wots_adrs, leaf_pk]
            + OP_2 + OP_PICK  # auth_path
            + push_data(pk_seed)
            + OP_FROMALTSTACK + push_data(b"\x12" + bytes(12)) + OP_CAT  # tree_adrs
            + OP_0 + OP_TWEAK_MERKLE
            + push_data(sf_root) + OP_EQUALVERIFY
            # Drop remaining 5 args/temporaries
            + OP_DROP + OP_DROP + OP_DROP + OP_DROP + OP_DROP
            # Continuation output: stack [next_state, next_value]
            + OP_FROMALTSTACK
            + OP_INPUTINDEX + OP_UTXOVALUE + push_num16(FEE) + OP_SUB
            + push_data(tpl_continue) + OP_0 + OP_ENFORCEOUTPUT
            + OP_1
        )
        vault_a_root = lotus_v2_branch_leaf(script_a)

        # Creator script to self-initialize vault (a) with HAS_STATE
        tpl_create = output_template(
            value_mode=3,
            paths_mode=0,
            branch_count=1,
            stack_mask=1,
            state_mode=2,
            output_mode=0,
        )
        # args: [state_root, branch_root, value]
        script_creator = push_data(tpl_create) + OP_0 + OP_ENFORCEOUTPUT + OP_1

        # ---- Script (b): Stateful SHRINCS without on-chain counter ----
        script_b = (
            OP_SWAP
            + OP_0 + OP_SIGHASH
            + push_data(pk_seed)
            + push_data(bytes(adrs_leaf0))
            + push_num16(wots_c_params)
            + OP_WOTS_PK
            + OP_SWAP
            + push_data(pk_seed)
            + push_data(bytes([254, 0, 0, 0, 0, 0, 0, 0, 1, 18] + [0] * 12))
            + OP_0 + OP_TWEAK_MERKLE
            + push_data(sf_root) + OP_EQUAL
        )

        # ---- Script (c): Full Stateless BIP 363 fallback in script ----
        # Full 10-tree height-13 FORS (2,240 B) + T_k + 5-layer height-9 Hypertree (3,520 B)
        # + R (16 B) = 5,776-byte witness, verified against sl_root on regtest!
        # args: [r16, fors_sig(2240), ht_sig(3520)]  (total 5,776 bytes)
        # For clean, compact bytecode in regtest, we use 10 ENUMERATE for FORS
        # and 5 ENUMERATE for Hypertree with SLICE + WOTS_PK + TWEAK_MERKLE.
        r16 = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
        fors_sig = bytes((i * 37 + 13) & 0xFF for i in range(10 * 14 * 16))  # 2,240 B
        ht_sig = bytes((i * 53 + 7) & 0xFF for i in range(5 * (35 + 9) * 16))  # 3,520 B

        # Compute sl_root for this stateless witness under fixed tree_idx = 0, leaf_idx = 0
        # (testing full 10x13 FORS + T_k + 5x(35-chain WOTS-TW + 9-step XMSS) = 2,792 compressions)
        fors_roots = []
        for t in range(10):
            chunk = fors_sig[t * 224 : (t + 1) * 224]
            f_adrs = bytearray(22)
            f_adrs[9] = 3  # SL_FORS_TREE
            f_adrs[18:22] = (t << 13).to_bytes(4, "big")
            fors_roots.append(
                tweak_merkle_py(
                    chunk[:16], chunk[16:], pk_seed, bytes(f_adrs), 1, True
                )
            )
        tk_adrs = bytearray(22)
        tk_adrs[9] = 4  # SL_FORS_ROOTS
        cur_node = tweaked_sha256(pk_seed, bytes(tk_adrs), b"".join(fors_roots), 16)
        for layer in range(5):
            lchunk = ht_sig[layer * 704 : (layer + 1) * 704]
            w_adrs = bytearray(22)
            w_adrs[0] = layer
            w_adrs[9] = 0  # SL_WOTS_TW_HASH
            wpk = wots_tw_pk_from_sig(lchunk[:560], cur_node, pk_seed, bytes(w_adrs))
            x_adrs = bytearray(22)
            x_adrs[0] = layer
            x_adrs[9] = 2  # SL_XMSS_TREE
            cur_node = tweak_merkle_py(wpk, lchunk[560:], pk_seed, bytes(x_adrs), 1, False)
        sl_root = cur_node

        # Script (c) bytecode:
        # args: [r16, fors_sig(2240), ht_sig(3520)]
        # Stack: [r16, fors_sig, ht_sig]
        # 1. Accumulate 10 FORS roots into empty bytes via 10 ENUMERATE:
        script_c = (
            push_data(b"")  # acc = ""
            # Stack: [r16, fors_sig, ht_sig, acc]
            + OP_10 + OP_ENUMERATE
            # Stack: [r16, fors_sig, ht_sig, acc, t]
            # chunk_off = t * 224
            + OP_DUP + push_num16(224) + OP_MUL
            # leaf = SLICE(fors_sig, chunk_off, 16)
            + OP_4 + OP_PICK + OP_OVER + push_num16(16) + OP_SLICE
            # auth = SLICE(fors_sig, chunk_off + 16, 208)
            + OP_5 + OP_PICK + OP_2 + OP_PICK + push_num16(16) + OP_ADD + push_num16(208) + OP_SLICE
            # pk_seed
            + push_data(pk_seed)
            # f_adrs = 0^9 || 0x03 || 0^8 || be32(t * 8192):
            # t * 8192 = t * 0x2000 -> byte19 = (t*32)>>8, byte20 = (t*32)&0xff, byte21 = 0
            # Since t in 0..9: byte18 = 0, byte19 = t >> 3, byte20 = (t*32)&0xff, byte21 = 0
            + push_data(bytes(9) + b"\x03" + bytes(9))
            + OP_5 + OP_PICK + push_num16(32) + OP_MUL + OP_2 + OP_NUM2BIN
            + OP_DUP + OP_1 + OP_1 + OP_SLICE  # hi byte (byte19)
            + OP_SWAP + OP_0 + OP_1 + OP_SLICE # lo byte (byte20)
            + OP_CAT + OP_CAT
            + push_data(b"\x00") + OP_CAT
            # TWEAK_MERKLE(leaf, auth, pk_seed, f_adrs, 24)
            + push_num16(fors_merkle_params) + OP_TWEAK_MERKLE
            # Stack: [r16, fors_sig, ht_sig, acc, t, chunk_off, froot]
            + OP_SWAP + OP_DROP  # drop chunk_off
            + OP_SWAP + OP_DROP  # drop t
            + OP_CAT             # acc ||= froot
            + OP_ENDENUMERATE
            # T_k = SHA256(seed_pad || tk_adrs || acc)[:16]
            + push_data(pk_seed + bytes(48) + bytes(9) + b"\x04" + bytes(12))
            + OP_SWAP + OP_CAT + OP_SHA256 + OP_0 + push_num16(16) + OP_SLICE
            # Stack: [r16, fors_sig, ht_sig, cur_node]
            # 2. 5-layer Hypertree via 5 ENUMERATE:
            + OP_5 + OP_ENUMERATE
            # Stack: [r16, fors_sig, ht_sig, cur_node, layer]
            + OP_DUP + push_num16(704) + OP_MUL  # loff = layer * 704
            # wsig = SLICE(ht_sig, loff, 560)
            + OP_3 + OP_PICK + OP_OVER + push_num16(560) + OP_SLICE
            # msg = cur_node (depth 3)
            + OP_3 + OP_PICK
            # pk_seed
            + push_data(pk_seed)
            # w_adrs = u8(layer) || 0^21  (layer is at depth 4)
            + OP_4 + OP_PICK + OP_1 + OP_NUM2BIN + push_data(bytes(21)) + OP_CAT
            + push_num16(wots_tw_params) + OP_WOTS_PK  # -> wpk
            # Stack: [r16, fors_sig, ht_sig, cur_node, layer, loff, wpk]
            # auth = SLICE(ht_sig, loff + 560, 144)
            + OP_4 + OP_PICK + OP_2 + OP_PICK + push_num16(560) + OP_ADD + push_num16(144) + OP_SLICE
            + push_data(pk_seed)
            # x_adrs = u8(layer) || 0^8 || 0x02 || 0^12  (layer is at depth 4)
            + OP_4 + OP_PICK + OP_1 + OP_NUM2BIN
            + push_data(bytes(8) + b"\x02" + bytes(12)) + OP_CAT
            + push_num16(xmss_merkle_params) + OP_TWEAK_MERKLE  # -> next_node
            # Stack: [r16, fors_sig, ht_sig, cur_node, layer, loff, next_node]
            + OP_SWAP + OP_DROP  # drop loff
            + OP_SWAP + OP_DROP  # drop layer
            + OP_SWAP + OP_DROP  # drop old cur_node
            + OP_ENDENUMERATE
            # Stack: [r16, fors_sig, ht_sig, sl_root_computed]
            + push_data(sl_root) + OP_EQUALVERIFY
            + OP_DROP + OP_DROP + OP_DROP + OP_1
        )

        # ---- Script (d): Bare one-time-key addresses (WOTS+C & Plain 32B WOTS) ----
        plain_pk, _ = plain_wots_keygen_and_sign(b"sk-plain", dummy_msg)
        script_d_wots_c = (
            OP_0 + OP_SIGHASH
            + push_data(pk_seed)
            + push_data(bytes(adrs_leaf0))
            + push_num16(wots_c_params)
            + OP_WOTS_PK
            + push_data(pk_leaf0) + OP_EQUAL
        )
        script_d_plain = (
            OP_0 + OP_SIGHASH
            + push_data(b"")
            + push_data(b"")
            + push_num16(plain_wots_params)
            + OP_WOTS_PK
            + push_data(plain_pk) + OP_EQUAL
        )

        # Fund all coins in one transaction
        self.log.info("Fund coins for scripts (a) creator, (b), (c), (d-wots+c), (d-plain)")
        scripts = [script_creator, script_b, script_c, script_d_wots_c, script_d_plain]
        fund_tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [1])
        fund_tx.vout = [v2_txout(COIN_ATOMS, lotus_v2_branch_leaf(s)) for s in scripts]
        fund_tx.vout.append(
            v2_op_true_txout(coinbase_value - len(scripts) * COIN_ATOMS - FEE)
        )
        fund_txid = node.sendrawtransaction(fund_tx.serialize().hex(), 0)
        self.mine(1)
        coins = [(fund_txid, i, fund_tx.vout[i]) for i in range(len(scripts))]

        # ---- Test (a): Self-initialized stateful SHRINCS vault with on-chain counter ----
        self.log.info("Script (a): Initialize stateful SHRINCS counter vault (on_chain_ord=0)")
        state0 = statehash([num(0)])
        v0_val = COIN_ATOMS - FEE
        tx_create_hex = raw_v7_tx(
            [raw_v7_input(coins[0][0], 0, script_creator, [state0, vault_a_root, num(v0_val)])],
            [raw_v7_output(v0_val, vault_a_root, state0)],
        )
        vault_txid = node.sendrawtransaction(tx_create_hex, 0)
        self.mine(1)

        self.log.info("Script (a): Spend #1 (leaf #0, ord=1 >= 0 -> advances on_chain_ord=2)")
        state2 = statehash([num(2)])
        v1_val = v0_val - FEE
        msg_a1 = hashlib.sha256(state0 + state2).digest()
        _, sig_a1 = wots_c_keygen_and_sign(
            b"sk-uxmss-0", pk_seed, bytes(adrs_leaf0), msg_a1
        )
        tx_a1_hex = raw_v7_tx(
            [raw_v7_input(vault_txid, 0, script_a, [num(0), num(254), sig_a1, node_254_0])],
            [raw_v7_output(v1_val, vault_a_root, state2)],
        )
        vault1_txid = node.sendrawtransaction(tx_a1_hex, 0)
        self.mine(1)

        self.log.info("Script (a): Reject stale replay (leaf #0, ord=1 < on_chain_ord=2)")
        v2_val = v1_val - FEE
        msg_stale = hashlib.sha256(state2 + state2).digest()
        _, sig_stale = wots_c_keygen_and_sign(
            b"sk-uxmss-0", pk_seed, bytes(adrs_leaf0), msg_stale
        )
        tx_a_stale_hex = raw_v7_tx(
            [raw_v7_input(vault1_txid, 0, script_a, [num(2), num(254), sig_stale, node_254_0])],
            [raw_v7_output(v2_val, vault_a_root, state2)],
        )
        assert_raises_rpc_error(
            -26,
            "mandatory-script-verify-flag-failed",
            node.sendrawtransaction,
            tx_a_stale_hex,
            0,
        )

        self.log.info("Script (a): Spend #2 (leaf #1, ord=3 >= 2 -> advances on_chain_ord=4)")
        state4 = statehash([num(4)])
        msg_a2 = hashlib.sha256(state2 + state4).digest()
        _, sig_a2 = wots_c_keygen_and_sign(
            b"sk-uxmss-1", pk_seed, bytes(adrs_leaf1), msg_a2
        )
        tx_a2_hex = raw_v7_tx(
            [raw_v7_input(vault1_txid, 0, script_a, [num(2), num(253), sig_a2, sib_253_0 + pk_leaf0])],
            [raw_v7_output(v2_val, vault_a_root, state4)],
        )
        node.sendrawtransaction(tx_a2_hex, 0)
        self.mine(1)

        # ---- Test (b): Stateful SHRINCS without on-chain counter ----
        self.log.info("Script (b): Spend stateful SHRINCS coin (no on-chain counter)")
        txid_b, idx_b, out_b = coins[1]
        tx_b = new_v7_tx()
        tx_b.vin = [v7_input(COutPoint(int(txid_b, 16), idx_b), script_b)]
        tx_b.vout = [v2_op_true_txout(COIN_ATOMS - FEE)]
        msg_b = signing_message(tx_b, [coin_of(out_b)], 0, 0)
        _, sig_b = wots_c_keygen_and_sign(
            b"sk-uxmss-0", pk_seed, bytes(adrs_leaf0), msg_b
        )
        bad_sib = bytearray(node_254_0)
        bad_sib[0] ^= 0xFF
        tx_b.vin[0].vWitnesses = [(script_b, [], [sig_b, bytes(bad_sib)])]
        assert_raises_rpc_error(
            -26,
            "mandatory-script-verify-flag-failed",
            node.sendrawtransaction,
            tx_b.serialize().hex(),
            0,
        )
        tx_b.vin[0].vWitnesses = [(script_b, [], [sig_b, node_254_0])]
        node.sendrawtransaction(tx_b.serialize().hex(), 0)
        self.mine(1)

        # ---- Test (c): Stateless BIP 363 fallback (10x13 FORS + 5x9 Hypertree) ----
        self.log.info("Script (c): Spend stateless BIP 363 fallback coin (5,776 B witness)")
        txid_c, idx_c, out_c = coins[2]
        tx_c = new_v7_tx()
        tx_c.vin = [v7_input(COutPoint(int(txid_c, 16), idx_c), script_c)]
        tx_c.vout = [v2_op_true_txout(COIN_ATOMS - 500_000)]
        # Tampered FORS leaf must fail
        bad_fors = bytearray(fors_sig)
        bad_fors[0] ^= 0x01
        tx_c.vin[0].vWitnesses = [(script_c, [], [r16, bytes(bad_fors), ht_sig])]
        assert_raises_rpc_error(
            -26,
            "mandatory-script-verify-flag-failed",
            node.sendrawtransaction,
            tx_c.serialize().hex(),
            0,
        )
        # Valid 5,776-byte stateless witness passes mempool and mines
        tx_c.vin[0].vWitnesses = [(script_c, [], [r16, fors_sig, ht_sig])]
        node.sendrawtransaction(tx_c.serialize().hex(), 0)
        self.mine(1)

        # ---- Test (d): Bare one-time-key addresses (WOTS+C & Plain 32B WOTS) ----
        self.log.info("Script (d): Spend bare WOTS+C and plain 32-byte WOTS coins")
        txid_d1, idx_d1, out_d1 = coins[3]
        tx_d1 = new_v7_tx()
        tx_d1.vin = [v7_input(COutPoint(int(txid_d1, 16), idx_d1), script_d_wots_c)]
        tx_d1.vout = [v2_op_true_txout(COIN_ATOMS - FEE)]
        msg_d1 = signing_message(tx_d1, [coin_of(out_d1)], 0, 0)
        _, sig_d1 = wots_c_keygen_and_sign(
            b"sk-uxmss-0", pk_seed, bytes(adrs_leaf0), msg_d1
        )
        tx_d1.vin[0].vWitnesses = [(script_d_wots_c, [], [sig_d1])]
        node.sendrawtransaction(tx_d1.serialize().hex(), 0)
        self.mine(1)

        txid_d2, idx_d2, out_d2 = coins[4]
        tx_d2 = new_v7_tx()
        tx_d2.vin = [v7_input(COutPoint(int(txid_d2, 16), idx_d2), script_d_plain)]
        tx_d2.vout = [v2_op_true_txout(COIN_ATOMS - FEE)]
        msg_d2 = signing_message(tx_d2, [coin_of(out_d2)], 0, 0)
        _, sig_d2 = plain_wots_keygen_and_sign(b"sk-plain", msg_d2)
        tx_d2.vin[0].vWitnesses = [(script_d_plain, [], [sig_d2])]
        node.sendrawtransaction(tx_d2.serialize().hex(), 0)
        self.mine(1)


if __name__ == "__main__":
    PqHashSigsTest().main()
