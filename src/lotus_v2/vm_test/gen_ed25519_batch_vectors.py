#!/usr/bin/env python3
"""Adversarial strict-Ed25519 vectors for the batch check of CHECKDATASIGVERIFY.

Usage: python3 gen_ed25519_batch_vectors.py > ed25519_batch_vectors.inc

Writes a C++ table that test_vm.cpp (Ed25519BatchEquivalence) includes. Each
row is a key, a 64-byte signature, a 32-byte message and the verdict of the
strict profile 2 rule checked alone, computed here with Python integers:

  - the key and R decode canonically (RFC 8032: y < p, and x = 0 only with
    sign bit 0); a key that does not is a script error (`key_error`);
  - S < L;
  - A and R are not the identity and [L]A = [L]R = identity;
  - [S]B = R + [h]A with h = SHA512(R || A || M) mod L (uncofactored).

The rows cover what a batch could get wrong if it relied on the equation
alone: keys and commitments with a torsion component chosen so that the
uncofactored equation still holds (only the subgroup check rejects them),
torsion that only the cofactored equation would forgive, small-order keys
and commitments, the identity, S >= L, non-canonical R (y >= p, and x = 0
with the sign bit set), non-canonical keys, and a pair of signatures whose
errors cancel when the batch weights are all one.
"""

import hashlib
import random

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1)


def decode(encoded):
    raw = int.from_bytes(encoded, "little")
    sign, y = raw >> 255, raw & ((1 << 255) - 1)
    if y >= P:
        return None
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    root = pow(u * pow(v, P - 2, P) % P, (P + 3) // 8, P)
    squared = (v * root * root) % P
    if squared == u:
        x = root
    elif squared == (-u) % P:
        x = (root * SQRT_M1) % P
    else:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = P - x
    return x, y


def encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = (D * x1 * x2 * y1 * y2) % P
    return (((x1 * y2 + y1 * x2) * pow(1 + t, -1, P)) % P,
            ((y1 * y2 + x1 * x2) * pow(1 - t, -1, P)) % P)


def mul(k, point):
    out, acc = IDENTITY, point
    while k:
        if k & 1:
            out = add(out, acc)
        acc = add(acc, acc)
        k >>= 1
    return out


B = decode(bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"))


def challenge(r_bytes, a_bytes, msg):
    return int.from_bytes(hashlib.sha512(r_bytes + a_bytes + msg).digest(),
                          "little") % L


def strict(key, sig, msg):
    """True/False for the signature, None if the key is malformed."""
    a = decode(key)
    if a is None:
        return None
    r = decode(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if r is None or s >= L:
        return False
    for point in (a, r):
        if point == IDENTITY or mul(L, point) != IDENTITY:
            return False
    h = challenge(sig[:32], key, msg)
    return mul(s, B) == add(r, mul(h, a))


rng = random.Random(0xED25519)
# A point of order 8: the torsion part of a random point, multiplied by L.
T8 = None
while T8 is None:
    candidate = decode(rng.randbytes(32))
    if candidate is None:
        continue
    torsion = mul(L, candidate)
    if mul(4, torsion) != IDENTITY:
        T8 = torsion
T4, T2 = mul(2, T8), mul(4, T8)
assert mul(8, T8) == IDENTITY and T2 != IDENTITY and mul(2, T2) == IDENTITY

rows = []


def row(name, key, sig, msg):
    rows.append((name, key, sig, msg, strict(key, sig, msg)))


def honest(secret, nonce, msg):
    key = encode(mul(secret, B))
    r = encode(mul(nonce, B))
    s = (nonce + challenge(r, key, msg) * secret) % L
    return key, r + s.to_bytes(32, "little")


for i in range(8):
    secret, nonce, msg = rng.randrange(1, L), rng.randrange(1, L), rng.randbytes(32)
    key, sig = honest(secret, nonce, msg)
    row(f"valid {i}", key, sig, msg)

# A = [a]B + T8, R = [r]B, S = r + h a: [S]B = R + [h]A exactly when [h]T8
# is the identity, h = 0 mod 8. Grind the message for that: the
# uncofactored equation holds and only the subgroup check rejects A.
secret, nonce = rng.randrange(1, L), rng.randrange(1, L)
mixed_key = encode(add(mul(secret, B), T8))
r_bytes = encode(mul(nonce, B))
while True:
    msg = rng.randbytes(32)
    h = challenge(r_bytes, mixed_key, msg)
    if h % 8 == 0:
        break
s = (nonce + h * secret) % L
sig = r_bytes + s.to_bytes(32, "little")
assert mul(s, B) == add(decode(r_bytes), mul(h, decode(mixed_key)))
row("mixed-order key, uncofactored equation holds", mixed_key, sig, msg)
# R = [r]B + T4 and A = [a]B + T4 with h = 3 mod 4, so R + [h]A loses the
# torsion ([1 + h] T4 = identity): the equation holds, both fail subgroup.
mixed_key4 = encode(add(mul(secret, B), T4))
while True:
    r_mixed = encode(add(mul(nonce, B), T4))
    msg = rng.randbytes(32)
    h = challenge(r_mixed, mixed_key4, msg)
    if h % 4 == 3:
        break
s = (nonce + h * secret) % L
sig = r_mixed + s.to_bytes(32, "little")
assert mul(s, B) == add(decode(r_mixed), mul(h, decode(mixed_key4)))
row("mixed-order key and R, uncofactored equation holds", mixed_key4, sig, msg)
# R with torsion and an honest A: only the cofactored equation would hold.
key, sig = honest(secret, nonce, msg)
r_torsion = encode(add(decode(sig[:32]), T8))
row("mixed-order R, only the cofactored equation holds", key,
    r_torsion + sig[32:], msg)
# Small-order keys: the identity, order 2, 4 and 8, with signatures that
# satisfy the equation (S = r, R = [r]B, h A = identity needs h = 0 mod
# order, ground for).
for name, point in (("identity key", IDENTITY), ("order-2 key", T2),
                    ("order-4 key", T4), ("order-8 key", T8)):
    small = encode(point)
    while True:
        nonce = rng.randrange(1, L)
        r_bytes = encode(mul(nonce, B))
        msg = rng.randbytes(32)
        if mul(challenge(r_bytes, small, msg), point) == IDENTITY:
            break
    sig = r_bytes + nonce.to_bytes(32, "little")
    assert mul(nonce, B) == add(decode(r_bytes), mul(challenge(r_bytes, small, msg), point))
    row(f"{name}, equation holds", small, sig, msg)
# Small-order R with a valid scalar for some honest key: R = T8.
secret = rng.randrange(1, L)
key = encode(mul(secret, B))
msg = rng.randbytes(32)
row("order-8 R", key, encode(T8) + (challenge(encode(T8), key, msg) * secret % L).to_bytes(32, "little"), msg)
row("identity R and S = 0, identity key", encode(IDENTITY), encode(IDENTITY) + bytes(32), msg)
# S >= L: an honest signature with L added to S (still below 2^256).
key, sig = honest(rng.randrange(1, L), rng.randrange(1, L), msg)
lifted = (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")
row("S + L", key, sig[:32] + lifted, msg)
row("S = L", key, sig[:32] + L.to_bytes(32, "little"), msg)
# Non-canonical R: every y = p + k below 2^255 (k = 0..18) whose k is a
# point's y, under both sign bits, and the identity with the sign bit set
# (x = 0, sign 1).
for k in range(0, 19):
    if decode(k.to_bytes(32, "little")) is None:
        continue
    for sign in (0, 1):
        encoded = (P + k + (sign << 255)).to_bytes(32, "little")
        row(f"R with y = p + {k}, sign {sign}", key, encoded + sig[32:], msg)
row("R = identity with the sign bit", key,
    bytes.fromhex("01" + "00" * 30 + "80") + sig[32:], msg)
row("R not on the curve", key, (2).to_bytes(32, "little") + sig[32:], msg)
# Non-canonical keys are script errors (not added to a batch).
row("key with y = p", P.to_bytes(32, "little"), sig, msg)
row("key = identity with the sign bit", bytes.fromhex("01" + "00" * 30 + "80"), sig, msg)
# A wrong message.
row("valid signature, other message", key, sig, bytes(32))
# Two valid signatures whose S are shifted by +d and -d: each fails alone,
# and an unweighted sum of their equations would cancel.
k1, s1 = honest(rng.randrange(1, L), rng.randrange(1, L), msg)
k2, s2 = honest(rng.randrange(1, L), rng.randrange(1, L), msg)
delta = rng.randrange(1, L)
plus = s1[:32] + ((int.from_bytes(s1[32:], "little") + delta) % L).to_bytes(32, "little")
minus = s2[:32] + ((int.from_bytes(s2[32:], "little") - delta) % L).to_bytes(32, "little")
row("cancelling pair, first", k1, plus, msg)
row("cancelling pair, second", k2, minus, msg)

print("// Generated by gen_ed25519_batch_vectors.py; do not edit.")
print("// name, key, signature, message, verdict alone (1 true, 0 false,")
print("// -1 a malformed key).")
for name, key, sig, msg, verdict in rows:
    v = -1 if verdict is None else int(verdict)
    print(f'{{"{name}", "{key.hex()}",\n "{sig.hex()}",\n "{msg.hex()}", {v}}},')
