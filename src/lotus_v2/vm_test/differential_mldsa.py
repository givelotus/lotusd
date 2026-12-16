#!/usr/bin/env python3
"""Independent vectors for CHECKDATASIG (bd) and CHECKDATASIGVERIFY (c6)
profiles 4 (ML-DSA-44), 5 (ML-DSA-65) and 6 (ML-DSA-87), under the approved
schedule.

Usage: python3 differential_mldsa.py NATIVE_RUNNER [PYTHON_REFERENCE_ROOT]

The oracle's verdicts come from ../mldsa_test/reference_sign.json, keys and
signatures made by the independent Python ML-DSA of the functional test
framework (test/functional/test_framework/fips204.py, py-acvp-pqc pinned),
and from changes whose verdict FIPS 204 fixes: another message, another
key, a signature of another size, non-canonical hints, a key of the wrong
size (a script error), a selector out of range (a script error). Each vector
runs through the native runner (--charge-approved-wide); with a reference
root (tools/lotus-v2-reference of givelotus/lotus) the Python reference VM
must agree on the verdict and on the approved static charge.
"""
import json
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[2] / "test" / "functional" / "test_framework"))
from fips204 import ML_DSA  # noqa: E402

runner = sys.argv[1]
reference = None
if len(sys.argv) >= 3:
    sys.path.insert(0, str(Path(sys.argv[2]).resolve()))
    from lotus_v2_reference.approved_cost import approved_vm_profile  # noqa: E402
    from lotus_v2_reference.vm import VMError, decode, evaluate  # noqa: E402
    from lotus_v2_reference.vm_cost import static_size_cost  # noqa: E402
    # The runner's --charge-approved-wide profile.
    reference = approved_vm_profile(10_000, 64, 8192, 1000, 1000, 65536, 64,
                                    10_000_000)

SETS = {4: ("ML-DSA-44", 1312, 2420, 80, 4), 5: ("ML-DSA-65", 1952, 3309, 55, 6),
        6: ("ML-DSA-87", 2592, 4627, 75, 8)}
ALGORITHM = {name: algorithm for algorithm, (name, *_) in SETS.items()}
counts: dict[str, int] = {}
divergences: list[str] = []


def n(value):
    return value.to_bytes(16, "little", signed=True)


def push(data):
    if not data:
        return b"\x4c\x00"
    if len(data) <= 75:
        return bytes((len(data),)) + data
    if len(data) < 0xfd:
        return b"\x4c" + bytes((len(data),)) + data
    return b"\x4c\xfd" + len(data).to_bytes(2, "little") + data


def run(script, args):
    output = subprocess.check_output(
        [runner, "--charge-approved-wide", script.hex(), "0", "0",
         *(a.hex() for a in args)], text=True).strip()
    status, _, cost = output.partition(" ")
    return status, None if cost == "-" else int(cost)


def run_reference(script, args):
    try:
        evaluate(script, tuple(args), reference)
        status = "S"
    except VMError:
        status = "I"
    try:
        cost = len(script) + static_size_cost(
            decode(script, reference), reference,
            initial_sizes=tuple(map(len, args)), script_length=len(script),
            input_count=0, output_count=0).cost
    except VMError:
        cost = None
    return status, cost


def check(group, script, args, expected):
    native = run(script, args)
    if native[0] != expected:
        divergences.append(f"{group} {script[:8].hex()}..: oracle {expected}, "
                           f"native {native}")
    if reference is not None:
        python = run_reference(script, args)
        if python != native:
            divergences.append(f"{group} {script[:8].hex()}..: native {native}, "
                               f"Python reference {python}")
    counts[group] = counts.get(group, 0) + 1


def datasig(group, sig, msg, key, algorithm, verdict):
    """verdict True/False is the signature's; None is a script error."""
    args = (sig, msg, key, n(algorithm))
    if verdict is None:
        check(group, b"\xbd\x79\x4e", args, "I")
        check(group, b"\xc6\x4e", args, "I")
        return
    check(group, b"\xbd" + push(n(int(verdict))) + b"\x92\x4e", args, "S")
    check(group, b"\xc6\x4e", args, "S" if verdict else "I")


vectors = json.loads((here.parent / "mldsa_test" / "reference_sign.json").read_text())
for case in vectors["tests"]:
    algorithm = ALGORITHM[case["parameterSet"]]
    name, key_bytes, sig_bytes, omega, k = SETS[algorithm]
    scheme = ML_DSA(name)
    pk, _ = scheme.keygen_internal(bytes.fromhex(case["xi"]))
    msg = bytes.fromhex(case["message"])
    sig = bytes.fromhex(case["signature"])
    group = name
    datasig(group, sig, msg, pk, algorithm, True)
    datasig(group, sig, bytes((msg[0] ^ 1,)) + msg[1:], pk, algorithm, False)
    other, _ = scheme.keygen_internal(bytes(32))
    datasig(group, sig, msg, other, algorithm, False)
    for wrong in (b"", bytes(64), sig[:-1], sig + b"\x00"):
        datasig(group + " size", wrong, msg, pk, algorithm, False)
    # Another parameter set's selector: the key is the wrong size.
    for other_set in SETS:
        if other_set != algorithm:
            datasig(group + " key", sig, msg, pk, other_set, None)
    for bad_key in (pk[:-1], pk + b"\x00", b"", bytes(32)):
        datasig(group + " key", sig, msg, bad_key, algorithm, None)
        datasig(group + " key", b"", msg, bad_key, algorithm, None)
    datasig(group + " message", sig, msg[:31], pk, algorithm, None)
    # Non-canonical hints (FIPS 204 HintBitUnpack): a count above omega,
    # nonzero padding after the last index.
    start = len(sig) - omega - k
    over = bytearray(sig)
    over[-1] = omega + 1
    datasig(group + " hint", bytes(over), msg, pk, algorithm, False)
    if sig[-1] < omega:
        padded = bytearray(sig)
        padded[start + omega - 1] = 1
        datasig(group + " hint", bytes(padded), msg, pk, algorithm, False)

# Selectors 7 and above remain script errors.
for algorithm in (7, 8, 255):
    for key_bytes in (1312, 2592):
        datasig("SELECTOR", b"", bytes(32), bytes(key_bytes), algorithm, None)

if divergences:
    print("\n".join(divergences))
    raise SystemExit(f"{len(divergences)} divergences")
total = sum(counts.values())
print(f"{total} independent ML-DSA data signature vectors agree "
      f"({'native + Python reference' if reference else 'native'}): "
      + ", ".join(f"{k} {v}" for k, v in counts.items()))
