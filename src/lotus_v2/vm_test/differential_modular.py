#!/usr/bin/env python3
"""Independent oracle for MULMOD (83), MODEXP (f9) and MODINV (fa).

Usage: python3 differential_modular.py NATIVE_RUNNER [CASES [VECTORS]]

VECTORS is the reference's vectors/modular_vectors.json; with it, each row's
static charge under the approved schedule is checked too.

Python integers are the oracle: (a * b) % m, pow(b, e, m) and pow(a, -1, m)
give the residue in [0, m) whatever the operands' signs, which is the rule.
A modulus of zero or below, a negative exponent and a missing inverse are
script errors. Each valid case compares every result byte (the result has
the modulus's width) with EQUALVERIFY; each invalid case drops the result and
pushes ONE, so an opcode that wrongly accepts becomes a success. Operands are
16 to 1,024 bytes, both signs, with edge values (0, 1, m - 1, m, -1, -m), even
and odd moduli, m = 1, and non-invertible pairs. Every divergence is listed
before the tool exits nonzero.
"""

import random
import subprocess
import sys

runner = sys.argv[1]
cases = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
rng = random.Random(0x40D2026)
WIDTHS = (16, 17, 32, 33, 48, 64, 128, 256, 512, 1024)
failures = []


def enc(value, width):
    return value.to_bytes(width, "little", signed=True)


def push(data):
    if len(data) <= 75:
        return bytes((len(data),)) + data
    if len(data) < 253:
        return b"\x4c" + bytes((len(data),)) + data
    return b"\x4c\xfd" + len(data).to_bytes(2, "little") + data


def fits(value, width):
    return -(1 << (8 * width - 1)) <= value < (1 << (8 * width - 1))


def operand(width, m=None):
    limit = 1 << (8 * width - 1)
    choice = rng.randrange(10)
    if m is not None and choice < 5:
        value = rng.choice((0, 1, -1, m - 1, m, -m, m + 1, 2 * m - 1, -(m - 1)))
        if fits(value, width):
            return value
    return rng.randrange(-limit, limit)


def modulus(width):
    limit = 1 << (8 * width - 1)
    choice = rng.randrange(20)
    if choice == 0:
        return rng.choice((0, -1, -rng.randrange(1, limit)))
    if choice == 1:
        return 1
    if choice == 2:
        return 2
    m = rng.randrange(1, limit)
    if choice < 8:
        m |= 1 << (8 * width - 2)  # full width
    if choice < 5:
        m &= ~1  # even
    return max(m, 1)


def check(op, args, expected, width_m):
    script = bytes((op,))
    if expected is None:
        script += b"\x79\x4e"
        status = "I"
    else:
        script += push(enc(expected, width_m)) + b"\x92\x4e"
        status = "S"
    out = subprocess.check_output(
        [runner, "--bigint", script.hex(), "0", "0", *(a.hex() for a in args)],
        text=True).strip()
    if out != status:
        failures.append(f"{op:02x} {[a.hex() for a in args]}: expected {status}, got {out}")


counts = {"MULMOD": 0, "MODEXP": 0, "MODINV": 0}
# Make the top positive bit significant even at maximum operand width.
for width in (65, 256, 1024):
    exponent = (1 << (8 * width - 2)) + 3
    check(0xf9, (enc(7, 16), enc(101, 16), enc(exponent, width)),
          pow(7, exponent, 101), 16)
    counts["MODEXP"] += 1

for i in range(cases):
    wm = rng.choice(WIDTHS)
    m = modulus(wm)
    kind = i % 3
    if kind == 0:
        wa, wb = rng.choice(WIDTHS), rng.choice(WIDTHS)
        a, b = operand(wa, m), operand(wb, m)
        expected = (a * b) % m if m > 0 else None
        check(0x83, (enc(a, wa), enc(b, wb), enc(m, wm)), expected, wm)
        counts["MULMOD"] += 1
    elif kind == 1:
        wb = rng.choice(WIDTHS)
        b = operand(wb, m)
        # Keep the run short: wide exponents only on narrow moduli.
        we = rng.choice((16, 17, 32)) if wm >= 256 else rng.choice((16, 32, 64))
        e = rng.choice((0, 1, 2, 3, 65537, -1, -rng.randrange(1, 1 << 64),
                        rng.randrange(0, 1 << (8 * we - 1))))
        expected = pow(b, e, m) if m > 0 and e >= 0 else None
        check(0xf9, (enc(b, wb), enc(m, wm), enc(e, we)), expected, wm)
        counts["MODEXP"] += 1
    else:
        wa = rng.choice(WIDTHS)
        a = operand(wa, m)
        if rng.randrange(4) == 0 and m > 2:
            # A shared factor: no inverse.
            g = rng.choice((2, 3, 5, m))
            a = (a // g) * g if g <= m else a
            if not fits(a, wa):
                a = 0
        expected = None
        if m > 0:
            try:
                expected = pow(a, -1, m)
            except ValueError:
                expected = None
        check(0xfa, (enc(a, wa), enc(m, wm)), expected, wm)
        counts["MODINV"] += 1

vector_rows = 0
if len(sys.argv) > 3:
    import json
    vectors = json.loads(open(sys.argv[3], encoding="utf-8").read())
    for row in vectors["valid"] + vectors["errors"]:
        out = subprocess.check_output(
            [runner, "--charge-approved-bigint", row["script_hex"], "1", "1",
             *row["args_hex"]], text=True).split()
        want = "I" if row["result_hex"] is None else "S"
        if out[0] != want or (want == "S" and int(out[1]) != row["static_cost"]):
            failures.append(f"vector {row['name']}: {out} vs {want} {row['static_cost']}")
        vector_rows += 1

if failures:
    print("\n".join(failures[:50]))
    raise SystemExit(f"{len(failures)} modular cases diverge")
print(f"{sum(counts.values())} independent modular vectors agree with native VM: "
      + ", ".join(f"{k} {v}" for k, v in counts.items())
      + (f"; {vector_rows} shared vectors match the reference charge" if vector_rows else ""))
