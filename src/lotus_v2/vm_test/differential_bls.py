#!/usr/bin/env python3
"""BLS_G1_MSM (f7) and BLS_PAIRING_CHECK (f8): the native VM (blst) against
the reference model's independent BLS12-381 (py_ecc).

Usage: python3 differential_bls.py PYTHON_REFERENCE_ROOT NATIVE_RUNNER

Random terms built from multiples of the generators, with the edges mixed
in: the point at infinity, zero and r - 1 scalars, scalars of r and above,
negated points (the sign flag flipped), points off the subgroup or the curve
and bad flags (from the shared vectors), repeated points and cancelling
terms. Pairing products are built true by bilinearity, then perturbed. The
reference decides each case: a G1 result or a Boolean, or a script error.
The native runner must agree on every one; all divergences are listed.
"""

import json
import random
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
runner = sys.argv[2]
sys.path.insert(0, str(root))
from lotus_v2_reference import bls12_381 as bls  # noqa: E402
from py_ecc.optimized_bls12_381 import G1, G2, multiply, neg  # noqa: E402

rng = random.Random(0xB15381)
vectors = json.loads((root / "vectors" / "bls12_381_vectors.json").read_text())
BAD_G1 = [bytes.fromhex(c["point"]) for c in vectors["decode_g1"] if not c["valid"]]
BAD_G2 = [bytes.fromhex(c["point"]) for c in vectors["decode_g2"] if not c["valid"]]
# The runner's --bigint profile: 32 stack items, 2,048-byte elements,
# 8,192 script bytes.
MAX_MSM = 15


def push(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x4c\x00"
    if n <= 75:
        return bytes([n]) + data
    return b"\x4c" + bytes([n]) + data


def count(k: int) -> bytes:
    return bytes([0x4D + k]) if 1 <= k <= 16 else push(k.to_bytes(16, "little", signed=True))


def g1(k: int) -> bytes:
    return bls.encode_g1(multiply(G1, k % bls.R))


def g2(k: int) -> bytes:
    return bls.encode_g2(multiply(G2, k % bls.R))


def scalar() -> bytes:
    pick = rng.randrange(10)
    if pick == 0:
        return bytes(32)
    if pick == 1:
        return (bls.R - 1).to_bytes(32, "little")
    if pick == 2:
        return (bls.R + rng.randrange(3)).to_bytes(32, "little")
    if pick == 3:
        return rng.randbytes(32)  # often >= r
    if pick == 4:
        return rng.randbytes(rng.choice((0, 31, 33)))
    return rng.randrange(bls.R).to_bytes(32, "little")


def point() -> bytes:
    pick = rng.randrange(12)
    if pick == 0:
        return bls.INFINITY_G1
    if pick == 1:
        return rng.choice(BAD_G1)
    if pick == 2:
        p = bytearray(g1(rng.randrange(1, 1000)))
        p[0] ^= 0x20  # the negation
        return bytes(p)
    return g1(rng.randrange(1, 1 << 64))


failures = []
cases = 0


def run(script: bytes, args, expect_ok: bool, what: str) -> None:
    # The operands are pushed by the script: the profile allows 16 arguments.
    global cases
    cases += 1
    script = b"".join(push(a) for a in args) + script
    # At 16 pairs or 32 terms the count itself exceeds the small stack.
    mode = "--charge-approved-full" if len(args) >= 32 else "--bigint"
    out = subprocess.check_output([runner, mode, script.hex(), "0", "0"],
                                  text=True).split()[0]
    want = "S" if expect_ok else "I"
    if out != want:
        failures.append(f"{what}: reference {want}, native {out}")


def msm_case(terms, k=None) -> None:
    k = len(terms) if k is None else k
    args = [x for t in terms for x in t]
    try:
        result = bls.g1_msm(terms) if 1 <= k <= 64 and k == len(terms) else None
    except bls.BlsError:
        result = None
    script = count(k) + b"\xf7"
    if result is not None:
        script += push(result) + b"\x91"
    else:
        script += b"\x79\x4e"
    run(script, args, result is not None, f"msm {[(p.hex()[:8], s.hex()[:8]) for p, s in terms]}")


def pairing_case(pairs, k=None) -> None:
    k = len(pairs) if k is None else k
    args = [x for p in pairs for x in p]
    try:
        result = bls.pairing_check(pairs) if 1 <= k <= 16 and k == len(pairs) else None
    except bls.BlsError:
        result = None
    script = count(k) + b"\xf8"
    if result is None:
        script += b"\x79\x4e"
    elif not result:
        script += b"\x9c"
    run(script, args, result is not None, f"pairing of {len(pairs)}, k={k}")


# Valid terms exercise both sides of the native Pippenger threshold.
for size in (31, 32, 64):
    msm_case([(g1(i), (i + 1).to_bytes(32, "little"))
              for i in range(1, size + 1)])
pairing_case([(g1(1), g2(1)), (g1(-1), g2(1))] * 8)

for _ in range(300):
    n = rng.randrange(1, MAX_MSM + 1)
    terms = [(point(), scalar()) for _ in range(n)]
    if rng.randrange(4) == 0:
        p = g1(rng.randrange(1, 1 << 32))
        terms = [(p, scalar()) for _ in range(n)]  # one point repeated
    if rng.randrange(6) == 0 and n >= 2:
        terms[1] = (bytes([terms[0][0][0] ^ 0x20]) + terms[0][0][1:], terms[0][1])
    msm_case(terms)
# Counts out of range or not matching the items.
msm_case([(g1(1), (1).to_bytes(32, "little"))], k=0)
msm_case([(g1(1), (1).to_bytes(32, "little"))], k=65)
msm_case([(g1(1), (1).to_bytes(32, "little"))], k=-1)

for _ in range(40):
    n = rng.randrange(1, 5)
    pairs = []
    total = 0
    for _ in range(n):
        a, b = rng.randrange(1, bls.R), rng.randrange(1, bls.R)
        pairs.append((g1(a), g2(b)))
        total = (total + a * b) % bls.R
    pairs.append((bls.encode_g1(neg(multiply(G1, total))), g2(1)))  # product one
    pick = rng.randrange(6)
    if pick == 0:
        pairs[0] = (g1(rng.randrange(1, bls.R)), pairs[0][1])  # product not one
    elif pick == 1:
        pairs[0] = (rng.choice(BAD_G1), pairs[0][1])
    elif pick == 2:
        pairs[-1] = (pairs[-1][0], rng.choice(BAD_G2))
    elif pick == 3:
        pairs.append((bls.INFINITY_G1, g2(5)))
    elif pick == 4:
        pairs.insert(0, (g1(3), bls.INFINITY_G2))
    pairing_case(pairs)
pairing_case([(g1(1), g2(1))], k=0)
pairing_case([(g1(1), g2(1))], k=17)
pairing_case([(g2(1), g1(1))])

for line in failures:
    print(line)
if failures:
    raise SystemExit(f"{len(failures)} of {cases} BLS cases diverge")
print(f"{cases} BLS cases agree between the native VM and the reference")
