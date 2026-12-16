#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Write reference_sign.json: ML-DSA keys and signatures made by the
independent pure-Python ML-DSA (test/functional/test_framework/fips204.py)
from fixed seeds, for test_lotus_mldsa to reproduce byte for byte with the
vendored C code and to verify. Each case is a key generation seed xi, a
32-byte message, the signing randomness rnd, and the empty context (pure
ML-DSA, the form CHECKDATASIG profiles 4, 5 and 6 check).

Run from the repository root:
    python3 src/lotus_v2/mldsa_test/gen_reference_vectors.py
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "test", "functional", "test_framework"))
from fips204 import ML_DSA  # noqa: E402


def stream(label: str, n: int) -> bytes:
    return hashlib.shake_256(label.encode()).digest(n)


def main():
    cases = []
    for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        scheme = ML_DSA(name)
        for i in range(4):
            xi = stream(f"{name} xi {i}", 32)
            message = stream(f"{name} message {i}", 32)
            rnd = bytes(32) if i == 0 else stream(f"{name} rnd {i}", 32)
            pk, sk = scheme.keygen_internal(xi)
            sig = scheme.sign(sk, message, b"", rnd)
            assert scheme.verify(pk, message, sig)
            cases.append({
                "parameterSet": name, "xi": xi.hex(), "rnd": rnd.hex(),
                "message": message.hex(),
                "pk": hashlib.shake_256(pk).hexdigest(32),
                "sk": hashlib.shake_256(sk).hexdigest(32),
                "signature": sig.hex(),
            })
    out = {
        "source": "src/lotus_v2/mldsa_test/gen_reference_vectors.py",
        "note": "pk and sk are 32-byte SHAKE256 digests of the encodings; the "
                "signature is given whole",
        "tests": cases,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "reference_sign.json")
    with open(path, "w", encoding="utf8") as f:
        json.dump(out, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
