#!/usr/bin/env python3
"""Independent Merkle-fold vectors for P03 c0/c1 native VM operations.

Usage: python3 differential_merkle.py NATIVE_RUNNER
"""

import hashlib
import random
import subprocess
import sys

from blake3 import blake3

runner = sys.argv[1]
rng = random.Random(0xC01C12026)
checked = 0


def n(value):
    return value.to_bytes(16, "little", signed=True)


def tagged(tag, payload):
    return blake3(tag + b"\x00" + payload).digest()


def pair_hash(algorithm, indexed, layer, left, right):
    if algorithm == 0:
        if indexed:
            return tagged(b"Lotus/merkleidx",
                          b"\x01" + layer.to_bytes(2, "little") + left + right)
        return tagged(b"Lotus/branch", b"\x01" + left + right)
    pair = left + right
    if algorithm == 1:
        return blake3(pair).digest()
    first = hashlib.sha256(pair).digest()
    return first if algorithm == 2 else hashlib.sha256(first).digest()


def check(op, args, expected):
    global checked
    script = bytes((op,))
    if expected is None:
        script += b"\x79\x4e"  # accepting an invalid proof would succeed
        status = "I"
    else:
        script += b"\x20" + expected + b"\x92\x4e"
        status = "S"
    if any(len(arg) > 1024 for arg in args):
        cmd = [runner, "--charge-derived", script.hex(),
               *(arg.hex() for arg in args)]
    else:
        cmd = [runner, "--charge-fields", script.hex(), "0", "0",
               *(arg.hex() for arg in args)]
    actual = subprocess.check_output(cmd, text=True).split()[0]
    if actual != status:
        raise SystemExit(f"{op:02x} {[a.hex() for a in args]} expected {expected.hex() if expected else None}: {status} != {actual}")
    checked += 1


for indexed in (False, True):
    for algorithm in range(4):
        for depth in range(7):
            for _ in range(12):
                leaf = rng.randbytes(32)
                siblings = [rng.randbytes(32) for _ in range(depth)]
                proof = b"".join(siblings)
                key = rng.randbytes(max(1, (depth + 7) // 8))
                acc = leaf
                for layer, sibling in enumerate(siblings):
                    if indexed:
                        right = bool((key[layer // 8] >> (layer % 8)) & 1)
                        left, other = (sibling, acc) if right else (acc, sibling)
                    else:
                        left, other = sorted((acc, sibling),
                                             key=lambda h: int.from_bytes(h, "little"))
                    acc = pair_hash(algorithm, indexed, layer, left, other)
                args = (leaf, key, proof, n(algorithm)) if indexed else (leaf, proof, n(algorithm))
                check(0xc1 if indexed else 0xc0, args, acc)

for algorithm in (-1, 4):
    check(0xc0, (bytes(32), b"", n(algorithm)), None)
    check(0xc1, (bytes(32), b"\x00", b"", n(algorithm)), None)
for leaf, proof in ((bytes(31), b""), (bytes(33), b""),
                    (bytes(32), b"\x00"), (bytes(32), bytes(33))):
    check(0xc0, (leaf, proof, n(0)), None)
for key, proof in ((b"", b""), (bytes(33), b""),
                   (b"\x00", bytes(32 * 9)), (b"\x00", b"\x00")):
    check(0xc1, (bytes(32), key, proof, n(0)), None)

# SMT_ROOT (0xc7)
empty_smt = [bytes(32)]
for s in range(255):
    empty_smt.append(tagged(b"Lotus/smt-node",
                            b"\x01" + bytes((s,)) + empty_smt[s] + empty_smt[s]))


def smt_root_ref(leaf, key, mask, siblings):
    if len(leaf) != 32 or len(key) != 32 or len(mask) != 32:
        return None
    popcount = sum(b.bit_count() for b in mask)
    if len(siblings) != 32 * popcount:
        return None
    acc = leaf
    off = 0
    for s in range(256):
        kb = (key[s // 8] >> (s % 8)) & 1
        mb = (mask[s // 8] >> (s % 8)) & 1
        if mb:
            sib = siblings[off:off + 32]
            off += 32
            if sib == empty_smt[s]:
                return None
        else:
            sib = empty_smt[s]
        left, right = (sib, acc) if kb else (acc, sib)
        acc = tagged(b"Lotus/smt-node", b"\x01" + bytes((s,)) + left + right)
    return acc


for pop in (0, 1, 2, 7, 16, 256):
    leaf = rng.randbytes(32)
    key = rng.randbytes(32)
    if pop == 256:
        mask = b"\xff" * 32
        sibs = b"".join(rng.randbytes(32) for _ in range(256))
    else:
        mask_arr = bytearray(32)
        chosen = rng.sample(range(256), pop)
        for bit in chosen:
            mask_arr[bit // 8] |= 1 << (bit % 8)
        mask = bytes(mask_arr)
        sibs = b"".join(rng.randbytes(32) for _ in range(pop))
    check(0xc7, (leaf, key, mask, sibs), smt_root_ref(leaf, key, mask, sibs))

# Non-canonical empty sibling rejection & bad widths
for s in (0, 1, 255):
    m = bytearray(32)
    m[s // 8] |= 1 << (s % 8)
    check(0xc7, (bytes(32), bytes(32), bytes(m), empty_smt[s]), None)
check(0xc7, (bytes(31), bytes(32), bytes(32), b""), None)
check(0xc7, (bytes(32), bytes(32), bytes(32), bytes(32)), None)
check(0xc7, (bytes(32), bytes(32), b"\x01" + bytes(31), b""), None)

print(f"{checked} independent Merkle vectors agree with native VM")
