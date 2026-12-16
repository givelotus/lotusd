#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""2-of-3 multisig coins under every CHECKDATASIG scheme, spent through
CHECKDATAMULTISIGVERIFY (0xfe).

A coin is locked by the single script

    0 SIGHASH <key_1> <key_2> <key_3> 2 3 N(alg) CHECKDATAMULTISIGVERIFY 1

and spent with the arguments bitfield, signature, signature: the bitfield
names which two keys signed, and the signatures, in key order, are the
scheme's signatures of the input's mode 0 signing message, which SIGHASH
pushes as the message. This is how a script signs a transaction with a
scheme other than BIP340: SIGHASH in front of the data form. N(alg) is 0
BIP340, 1 P-256 ECDSA, 2 Ed25519, 3 secp256k1 ECDSA, 4 ML-DSA-44, 5 ML-DSA-65
and 6 ML-DSA-87. The signers are written out below (ECDSA over the two curves,
Ed25519 per RFC 8032) or test_framework's (BIP340, FIPS 204 ML-DSA).

The node runs the launch rules and requires standard transactions. The test
checks, for each scheme, that
- getvmprofile lists fd and fe as assigned;
- a spend by keys 1 and 3 passes the mempool and is mined;
- the static charge is the scheme's CHECKDATASIGVERIFY price for two
  signatures, and the relay fee follows from it;
- a signature of another scheme in place of the second one is refused by
  every entry point (CHECKDATAMULTISIGVERIFY false).
"""

import json
import os
import re
from hashlib import sha256, sha512

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.authproxy import JSONRPCException
from test_framework.fips204 import ML_DSA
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
REJECT = "mandatory-script-verify-flag-failed (Witness program failed)"
SIGHASH, CHECKDATAMULTISIGVERIFY = b"\xc2", b"\xfe"
# name, algorithm, CHECKDATASIGVERIFY price
SCHEMES = [
    ("BIP340", 0, 320),
    ("P-256", 1, 870),
    ("Ed25519", 2, 41000),
    ("secp256k1 ECDSA", 3, 330),
    ("ML-DSA-44", 4, 730),
    ("ML-DSA-65", 5, 1150),
    ("ML-DSA-87", 6, 2000),
]


class Curve:
    """A short Weierstrass curve in affine coordinates, for ECDSA."""

    def __init__(self, p, a, b, gx, gy, n):
        self.p, self.a, self.b, self.n, self.g = p, a, b, n, (gx, gy)

    def add(self, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        (x1, y1), (x2, y2) = p1, p2
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if p1 == p2:
            slope = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, self.p)
        x3 = (slope * slope - x1 - x2) % self.p
        return x3, (slope * (x1 - x3) - y1) % self.p

    def mul(self, k, point):
        result = None
        while k:
            if k & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            k >>= 1
        return result

    def public(self, secret):
        x, y = self.mul(secret, self.g)
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")

    def sign(self, secret, digest):
        """Low-S r||s over the 32-byte digest itself."""
        e = int.from_bytes(digest, "big")
        k = int.from_bytes(sha256(secret.to_bytes(32, "big") + digest).digest(), "big")
        k = k % (self.n - 1) + 1
        r = self.mul(k, self.g)[0] % self.n
        s = pow(k, -1, self.n) * (e + r * secret) % self.n
        return r.to_bytes(32, "big") + min(s, self.n - s).to_bytes(32, "big")


P256 = Curve(
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    2**256 - 2**224 + 2**192 + 2**96 - 4,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)
K1 = Curve(
    2**256 - 2**32 - 977,
    0,
    7,
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)

# Ed25519 (RFC 8032), in extended-free affine form: slow but short.
ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, -1, ED_P)) % ED_P


def ed_add(p1, p2):
    (x1, y1), (x2, y2) = p1, p2
    t = ED_D * x1 * x2 * y1 * y2 % ED_P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, ED_P) % ED_P,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, ED_P) % ED_P)


def ed_mul(k, point):
    result = (0, 1)
    while k:
        if k & 1:
            result = ed_add(result, point)
        point = ed_add(point, point)
        k >>= 1
    return result


ED_BY = 4 * pow(5, -1, ED_P) % ED_P
ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
ED_B = (ED_BX, ED_BY)


def ed_encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_keys(seed):
    h = sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return a, h[32:], ed_encode(ed_mul(a, ED_B))


def ed_sign(seed, message):
    a, prefix, public = ed_keys(seed)
    r = int.from_bytes(sha512(prefix + message).digest(), "little") % ED_L
    big_r = ed_encode(ed_mul(r, ED_B))
    k = int.from_bytes(sha512(big_r + public + message).digest(), "little") % ED_L
    return big_r + ((r + k * a) % ED_L).to_bytes(32, "little")


class Signer:
    """Key `index` of a scheme: its public key and its signatures."""

    def __init__(self, algorithm, index):
        self.algorithm = algorithm
        self.secret = 1000 + 17 * index + algorithm
        if algorithm == 0:
            self.public = K1.mul(self.secret, K1.g)[0].to_bytes(32, "big")
        elif algorithm == 1:
            self.public = P256.public(self.secret)
        elif algorithm == 2:
            self.seed = bytes([index + 1]) * 32
            self.public = ed_keys(self.seed)[2]
        elif algorithm == 3:
            self.public = K1.public(self.secret)
        else:
            self.scheme = ML_DSA({4: "ML-DSA-44", 5: "ML-DSA-65"}.get(algorithm, "ML-DSA-87"))
            self.public, self.private = self.scheme.keygen_internal(
                bytes([algorithm, index]) * 16
            )

    def sign(self, message):
        if self.algorithm == 0:
            return bip340_sign(self.secret.to_bytes(32, "big"), message)
        if self.algorithm == 1:
            return P256.sign(self.secret, message)
        if self.algorithm == 2:
            return ed_sign(self.seed, message)
        if self.algorithm == 3:
            return K1.sign(self.secret, message)
        return self.scheme.sign(self.private, message, b"", bytes(32))


def push(data: bytes) -> bytes:
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) < 253:
        return b"\x4c" + bytes([len(data)]) + data
    return b"\x4c\xfd" + len(data).to_bytes(2, "little") + data


def constant(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    if 1 <= value <= 16:
        return bytes([0x4D + value])
    return b"\x10" + value.to_bytes(16, "little", signed=True)


def lock(keys, algorithm, threshold=2) -> bytes:
    """0 SIGHASH <key_1> ... <key_n> m n N(alg) CHECKDATAMULTISIGVERIFY 1"""
    return (b"\x00" + SIGHASH + b"".join(push(k) for k in keys)
            + constant(threshold) + constant(len(keys))
            + constant(algorithm) + CHECKDATAMULTISIGVERIFY + b"\x4e")


class DataMultisigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def mine(self, count=1):
        return self.generatetoaddress(
            self.nodes[0], count, V2_OP_TRUE_ADDRESS, coinbase_version=7
        )

    def relay_fee(self, build):
        try:
            self.nodes[0].sendrawtransaction(build(0).serialize().hex(), 0)
        except JSONRPCException as refusal:
            message = refusal.error["message"]
            assert "indexed-fee-too-low" in message, message
            fee = int(re.search(r"required=(\d+)", message).group(1))
            rate = int(re.search(r"rate=(\d+)", message).group(1))
            return fee, fee * 1000 // rate
        raise AssertionError("the node relayed a transaction that pays nothing")

    def spend(self, coin, signers, fee=0, foreign=None):
        """Spend coin (txid, index, txout, script, signers) by keys 1 and 3;
        `foreign` replaces the second signature."""
        txid, index, txout, script, keys = coin
        tx = new_v7_tx()
        tx.vin = [v7_input(COutPoint(int(txid, 16), index), script)]
        tx.vout = [v2_op_true_txout(COIN_ATOMS - fee)]
        message = signing_message(tx, [coin_of(txout)], 0, 0)
        signatures = [keys[0].sign(message), keys[2].sign(message)]
        if foreign is not None:
            signatures[1] = foreign.sign(message)
        tx.vin[0].vWitnesses = [(script, [], [bytes([0b101]), *signatures])]
        return tx

    def refused(self, tx, vm_error):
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
        profile = node.getvmprofile()
        classes = {entry["byte"]: entry["class"] for entry in profile["opcodes"]}
        assert_equal(classes["fd"], "assigned")
        assert_equal(classes["fe"], "assigned")
        assert_equal(classes["87"], "success")
        self.mine(102)

        self.log.info("Make 2-of-3 keys under every scheme and fund two coins each")
        signers = {a: [Signer(a, i) for i in range(3)] for _, a, _ in SCHEMES}
        scripts = {a: lock([s.public for s in signers[a]], a) for _, a, _ in SCHEMES}
        layout = [a for _, a, _ in SCHEMES for _ in range(2)]
        coinbase = node.getblock(node.getblockhash(1), 2)["tx"][0]
        value = int(coinbase["vout"][0]["value"] * ATOMS)

        def fund(fee):
            tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [1])
            tx.vout = [v2_txout(COIN_ATOMS, lotus_v2_branch_leaf(scripts[a]))
                       for a in layout]
            tx.vout.append(v2_op_true_txout(value - len(layout) * COIN_ATOMS - fee))
            return tx

        fee, _ = self.relay_fee(fund)
        funding = fund(fee)
        funding_txid = node.sendrawtransaction(funding.serialize().hex(), 0)
        assert funding_txid in node.getblock(self.mine()[0])["tx"]
        coins = {a: [] for a in scripts}
        for n, a in enumerate(layout):
            coins[a].append((funding_txid, n, funding.vout[n], scripts[a], signers[a]))

        for name, a, price in SCHEMES:
            self.log.info(f"{name}: a 2-of-3 spend passes the mempool and is mined")
            fee, cost = self.relay_fee(lambda fee: self.spend(coins[a][0], signers, fee))
            tx = self.spend(coins[a][0], signers, fee)
            result = node.testvmtransaction(tx.serialize().hex())
            assert_equal(result["valid"], True)
            txid = node.sendrawtransaction(tx.serialize().hex(), 0)
            assert txid in node.getblock(self.mine()[0])["tx"]
            assert_equal(node.getrawmempool(), [])

            # One unit per script byte; 2 for each constant (0, 2, 3, N(alg)
            # and 1); 1 plus a unit per started KiB for each key's push; 5
            # for SIGHASH; and two signatures at the scheme's price.
            script = scripts[a]
            key_size = len(signers[a][0].public)
            pushes = 3 * (1 + -(-key_size // 1024))
            script_charge = len(script) + 5 * 2 + pushes + 5 + 2 * price
            assert_equal(result["invocations"][0]["accounting_cost"], script_charge)
            assert_equal(cost, 2 * len(tx.serialize()) + script_charge)
            self.log.info(
                f"{name}: spend of {len(tx.serialize())} bytes, witness script "
                f"{len(script)} bytes, script charge {script_charge} cu"
            )

            self.log.info(f"{name}: a signature of another scheme is refused")
            other = {0: 1, 1: 0, 2: 0, 3: 0, 4: 5, 5: 4, 6: 5}[a]
            self.refused(self.spend(coins[a][1], signers, foreign=Signer(other, 2)),
                         "CHECKDATAMULTISIGVERIFY false")

        self.log.info("64-key CHECKDATAMULTISIGVERIFY (2-of-64 BIP340)")
        keys64 = [Signer(0, 100 + i) for i in range(64)]
        script64 = lock([k.public for k in keys64], 0, threshold=2)
        cb2 = node.getblock(node.getblockhash(2), 2)["tx"][0]
        val2 = int(cb2["vout"][0]["value"] * ATOMS)

        def fund64(fee):
            tx = build_v2_op_true_tx(int(cb2["txid"], 16), 0, [1])
            tx.vout = [
                v2_txout(COIN_ATOMS, lotus_v2_branch_leaf(script64)),
                v2_op_true_txout(val2 - COIN_ATOMS - fee),
            ]
            return tx

        fee64_fund, _ = self.relay_fee(fund64)
        f64 = fund64(fee64_fund)
        f64_txid = node.sendrawtransaction(f64.serialize().hex(), 0)
        assert f64_txid in node.getblock(self.mine()[0])["tx"]

        def spend64(fee, bad=False):
            tx = new_v7_tx()
            tx.vin = [v7_input(COutPoint(int(f64_txid, 16), 0), script64)]
            tx.vout = [v2_op_true_txout(COIN_ATOMS - fee)]
            msg = signing_message(tx, [coin_of(f64.vout[0])], 0, 0)
            bitfield = ((1 << 0) | (1 << 63)).to_bytes(8, "little")
            sigs = [keys64[0].sign(msg),
                    keys64[1 if bad else 63].sign(msg)]
            tx.vin[0].vWitnesses = [(script64, [], [bitfield, *sigs])]
            return tx

        self.refused(spend64(0, bad=True), "CHECKDATAMULTISIGVERIFY false")
        fee64_spend, _ = self.relay_fee(spend64)
        tx64 = spend64(fee64_spend)
        assert_equal(node.testvmtransaction(tx64.serialize().hex())["valid"], True)
        tx64_id = node.sendrawtransaction(tx64.serialize().hex(), 0)
        assert tx64_id in node.getblock(self.mine()[0])["tx"]

        self.log.info("SHRINCS algs 7, 8, 9 via CHECKDATAMULTISIGVERIFY (1-of-2)")
        vec_path = os.path.join(self.config["environment"]["SRCDIR"], "src",
                                "lotus_v2", "vm_test", "shrincs_vectors.json")
        with open(vec_path, encoding="utf8") as f:
            vecs = {v["name"]: v for v in json.load(f)["valid"]}
        shrincs_cases = [
            (7, vecs["uxmss_d255_ctr254"]),
            (8, vecs["uxmss_d255_ctr254"]),
            (9, vecs["uxmss_d4_stateless_alg9_msg45"]),
        ]
        cb3 = node.getblock(node.getblockhash(3), 2)["tx"][0]
        val3 = int(cb3["vout"][0]["value"] * ATOMS)
        shrincs_scripts = []
        for alg, vec in shrincs_cases:
            pk = bytes.fromhex(vec["pubkey"])
            dummy_pk = bytes([pk[0] ^ 1]) + pk[1:]
            msg = bytes.fromhex(vec["msg"])
            s = (push(msg) + push(dummy_pk) + push(pk)
                 + constant(1) + constant(2) + constant(alg)
                 + CHECKDATAMULTISIGVERIFY + b"\x4e")
            shrincs_scripts.append((alg, vec, s))

        def fund_shrincs(fee):
            tx = build_v2_op_true_tx(int(cb3["txid"], 16), 0, [1])
            tx.vout = [v2_txout(COIN_ATOMS, lotus_v2_branch_leaf(s))
                       for _, _, s in shrincs_scripts]
            tx.vout.append(v2_op_true_txout(
                val3 - len(shrincs_scripts) * COIN_ATOMS - fee))
            return tx

        fee_sf, _ = self.relay_fee(fund_shrincs)
        fs_tx = fund_shrincs(fee_sf)
        fs_txid = node.sendrawtransaction(fs_tx.serialize().hex(), 0)
        assert fs_txid in node.getblock(self.mine()[0])["tx"]

        for idx, (alg, vec, script_s) in enumerate(shrincs_scripts):
            sig = bytes.fromhex(vec["sig"])
            bad_sig = sig[:-1] + bytes([sig[-1] ^ 1])

            def spend_s(fee, sig_bytes=sig):
                tx = new_v7_tx()
                tx.vin = [v7_input(COutPoint(int(fs_txid, 16), idx), script_s)]
                tx.vout = [v2_op_true_txout(COIN_ATOMS - fee)]
                tx.vin[0].vWitnesses = [(script_s, [], [bytes([0b10]), sig_bytes])]
                return tx

            self.refused(spend_s(0, bad_sig), "CHECKDATAMULTISIGVERIFY false")
            fee_s, _ = self.relay_fee(spend_s)
            tx_s = spend_s(fee_s)
            assert_equal(node.testvmtransaction(tx_s.serialize().hex())["valid"], True)
            tx_s_id = node.sendrawtransaction(tx_s.serialize().hex(), 0)
            assert tx_s_id in node.getblock(self.mine()[0])["tx"]


if __name__ == "__main__":
    DataMultisigTest().main()
