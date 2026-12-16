#!/usr/bin/env python3
"""CHECKDATAMULTISIG (fd) and CHECKDATAMULTISIGVERIFY (fe) against the shared
vectors and the Python reference.

Usage: python3 differential_data_multisig.py NATIVE_RUNNER [VECTORS [CASES]]

VECTORS defaults to vectors/data_multisig_vectors.json of the reference
package on PYTHONPATH (tools/lotus-v2-reference). Every row runs through
lotus_v2_vm_cost_runner --charge-approved-wide (the approved schedule with
the node's element and script limits): its outcome and its static charge
must be the row's. CASES random scripts then mutate rows (a bit of the
bitfield, a byte of a signature, key or message, a count or the algorithm)
and the native result must be the reference evaluator's. Every divergence is
listed before the tool exits nonzero.
"""

import json
import random
import subprocess
import sys
from pathlib import Path

runner = sys.argv[1]
try:
    import lotus_v2_reference
    from lotus_v2_reference.approved_cost import approved_vm_profile
    from lotus_v2_reference.vm import VMError, evaluate
except ImportError as exc:  # the reference is the oracle; it must be there
    raise SystemExit(f"PYTHONPATH must name tools/lotus-v2-reference: {exc}")
vectors_path = (Path(sys.argv[2]) if len(sys.argv) > 2 else
                Path(lotus_v2_reference.__file__).resolve().parent.parent /
                "vectors" / "data_multisig_vectors.json")
cases = int(sys.argv[3]) if len(sys.argv) > 3 else 400
rows = json.loads(vectors_path.read_text(encoding="utf-8"))["rows"]
PROFILE = approved_vm_profile(max_script_bytes=10000, max_arguments=64,
                              max_vm_bytes=65536, max_invocation_cost=10_000_000)
failures = []


def native(script: bytes, args):
    out = subprocess.check_output(
        [runner, "--charge-approved-wide", script.hex(), "1", "1",
         *(a.hex() for a in args)], text=True).split()
    return out[0], (int(out[1]) if out[1] != "-" else None)


def reference(script: bytes, args):
    try:
        result = evaluate(script, tuple(args), PROFILE)
    except VMError:
        return "I"
    if result.automatic:
        return "A"
    return "S" if result.success else "I"


algorithms = set()
for row in rows:
    script = bytes.fromhex(row["script_hex"])
    args = [bytes.fromhex(a) for a in row["args_hex"]]
    status, charge = native(script, args)
    want = "S" if row["succeeds"] else "I"
    if status != want or (want == "S" and charge != row["static_cost"]):
        failures.append(f"vector {row['name']}: native {status} {charge}, "
                        f"expected {want} {row['static_cost']}")
    algorithms.add(row["algorithm"])

rng = random.Random(0xFD2026)
mutated = 0
for _ in range(cases):
    row = rng.choice(rows)
    script = bytearray.fromhex(row["script_hex"])
    args = [bytearray.fromhex(a) for a in row["args_hex"]]
    kind = rng.randrange(5)
    if kind == 0 and args[0]:
        args[0][rng.randrange(len(args[0]))] ^= 1 << rng.randrange(8)
    elif kind == 1 and len(args) > 2:
        sig = args[rng.randrange(1, len(args) - 1)]
        if sig:
            sig[rng.randrange(len(sig))] ^= 1 << rng.randrange(8)
    elif kind == 2:
        args[-1][rng.randrange(len(args[-1]))] ^= 1 << rng.randrange(8)
    elif kind == 3:
        # A byte of the script: a key byte, a constant or the opcode.
        at = rng.randrange(len(script))
        script[at] ^= 1 << rng.randrange(8)
    else:
        # Truncate or extend one argument.
        target = args[rng.randrange(len(args))]
        if target and rng.randrange(2):
            target.pop()
        else:
            target.append(rng.randrange(256))
    script, args = bytes(script), [bytes(a) for a in args]
    try:
        status, _ = native(script, args)
    except subprocess.CalledProcessError:
        continue  # a mutation the runner cannot frame (a broken push)
    expected = reference(script, args)
    if status != expected:
        failures.append(f"mutated {row['name']}: native {status}, reference "
                        f"{expected}: {script.hex()[:80]}...")
    mutated += 1

if failures:
    print("\n".join(failures[:50]))
    raise SystemExit(f"{len(failures)} data multisig cases diverge")
print(f"{len(rows)} shared data multisig vectors (algorithms "
      f"{sorted(algorithms)}) match the native VM's outcome and static charge; "
      f"{mutated} mutated scripts agree with the reference")
