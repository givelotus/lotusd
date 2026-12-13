#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Network-size claims (src/net/netsize.h), written independently in Python.

id = TaggedHash("LotusNetSize/id", gamma) read big-endian, where gamma = sk*H,
H = hash-to-curve(pk, block) and (c, s) is a Chaum-Pedersen proof that
log_G(pk) = log_H(gamma). Slow (pure Python): for tests only.
"""

import hashlib

from .key import SECP256K1, SECP256K1_G, SECP256K1_ORDER

P = SECP256K1.p
N = SECP256K1_ORDER


def tagged_hash(tag, data):
    th = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(th + th + data).digest()


def ser(point):
    a = SECP256K1.affine(point)
    assert a is not None
    return bytes([0x02 + (a[1] & 1)]) + a[0].to_bytes(32, "big")


def parse(data):
    """A compressed point, or None"""
    if len(data) != 33 or data[0] not in (2, 3):
        return None
    x = int.from_bytes(data[1:], "big")
    if x >= P or not SECP256K1.is_x_coord(x):
        return None
    p = SECP256K1.lift_x(x)
    if (p[1] & 1) != (data[0] & 1):
        p = SECP256K1.negate(p)
    return p


def mul(point, k):
    return SECP256K1.mul([(point, k)])


def hash_to_curve(pk, block):
    for ctr in range(256):
        x = tagged_hash("LotusNetSize/H", pk + block + bytes([ctr]))
        h = parse(b"\x02" + x)
        if h is not None:
            return ser(h)
    return None


def claim_id(gamma):
    return int.from_bytes(tagged_hash("LotusNetSize/id", gamma), "big")


def id_fraction(i):
    return i / 2**256


def challenge(pk, h, gamma, a, b):
    return tagged_hash("LotusNetSize/challenge", pk + h + gamma + a + b)


def make_claim(sk, block):
    """sk: int secret key, block: 32 bytes (digest order). Returns a dict."""
    pk = ser(mul(SECP256K1_G, sk))
    h = hash_to_curve(pk, block)
    hp = parse(h)
    gamma = ser(mul(hp, sk))
    for ctr in range(256):
        k = int.from_bytes(
            tagged_hash(
                "LotusNetSize/nonce", sk.to_bytes(32, "big") + h + bytes([ctr])
            ),
            "big",
        )
        if not 0 < k < N:
            continue
        c = challenge(pk, h, gamma, ser(mul(SECP256K1_G, k)), ser(mul(hp, k)))
        ci = int.from_bytes(c, "big")
        if not 0 < ci < N:
            continue
        s = (k + ci * sk) % N
        if s == 0:
            continue
        return {
            "block": block,
            "pubkey": pk,
            "gamma": gamma,
            "c": c,
            "s": s.to_bytes(32, "big"),
        }
    return None


def gamma_id(sk, block):
    """The id only (no proof): what a key search computes per key"""
    pk = ser(mul(SECP256K1_G, sk))
    return claim_id(ser(mul(parse(hash_to_curve(pk, block)), sk)))


def verify_claim(claim):
    """The id if the proof is good, else None"""
    pk = parse(claim["pubkey"])
    gamma = parse(claim["gamma"])
    c = int.from_bytes(claim["c"], "big")
    s = int.from_bytes(claim["s"], "big")
    if pk is None or gamma is None or not 0 < c < N or not 0 < s < N:
        return None
    h = hash_to_curve(claim["pubkey"], claim["block"])
    hp = parse(h)
    a = SECP256K1.add(mul(SECP256K1_G, s), SECP256K1.negate(mul(pk, c)))
    b = SECP256K1.add(mul(hp, s), SECP256K1.negate(mul(gamma, c)))
    if SECP256K1.affine(a) is None or SECP256K1.affine(b) is None:
        return None
    if challenge(claim["pubkey"], h, claim["gamma"], ser(a), ser(b)) != claim["c"]:
        return None
    return claim_id(claim["gamma"])


if __name__ == "__main__":
    # Prints the fixed vector of src/test/netsize_tests.cpp
    block = bytes.fromhex(
        "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
    )
    cl = make_claim(0xb7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef, block)
    print("pk", cl["pubkey"].hex())
    print("H", hash_to_curve(cl["pubkey"], block).hex())
    print("gamma", cl["gamma"].hex())
    print("c", cl["c"].hex())
    print("s", cl["s"].hex())
    print("id", f"{claim_id(cl['gamma']):064x}")
    assert verify_claim(cl) == claim_id(cl["gamma"])
