#!/usr/bin/env python3
"""Compare deterministic P03 core scripts with the independent Python VM.

Usage: python3 differential.py PYTHON_REFERENCE_ROOT NATIVE_RUNNER
The selected scripts avoid context-dependent opcodes and P05-only rejection.
"""
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from lotus_v2_reference.vm import (  # noqa: E402
    ASSIGNED, VMError, VMProfile, UnsupportedFeature, evaluate, number,
)

profile = VMProfile(512, 8, 128, 16, 8, 256, 8, 100000, 1,
                    {op: 1 for op in ASSIGNED})
runner = sys.argv[2]
fixed = [
    ("66615e4c", (), 0, 0), ("614e635e64", (), 0, 0),
    ("5e4cfd", (), 0, 0), ("015e4e91", (), 0, 0),
    ("0244", (), 0, 0), ("4cfd01005e", (), 0, 0),
    ("4c015e5e", (), 0, 0), ("4cfd", (), 0, 0),
    ("bd", (), 0, 0), ("0064", (), 0, 0),
    ("616a64", (), 0, 0), ("4e69610069646a", (), 0, 0),
    ("0069006900696a6a6a", (), 0, 0),
    ("4d4e9e00a6", (), 0, 0), ("00696a4e", (), 0, 0),
    ("4e69614e6b646a4e", (), 0, 0),
    ("c96979c969794f6b6a666a4e", (), 1, 0),
    ("c96979c969794e4f6d6a666a4e", (), 1, 0),
    ("4e7a91", (), 0, 0), ("4c004c00914e91", (), 0, 0),
    ("006179634e64", (), 0, 0),
    ("03616263b820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad91", (), 0, 0),
    ("03616263ba206437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d8591", (), 0, 0),
    ("61", (number(2),), 0, 0), ("98", (number(2**127-1),), 0, 0),
    ("4e4e", (), 0, 0), ("4e6b", (), 0, 0),
    ("89026263920161924e", (b"abc", number(1)), 0, 0),
]
# BREAK (6b) pops N(depth) and always exits; COND_BREAK (6d) also pops a
# Boolean beneath the depth and exits only when it is true.
break_scripts = (
    # Three scripts from a consensus review.
    "4e4e6d", "4e697a4e4e6d6a4e", "4e697a4e6b6a4e",
    # BREAK: taken at depth 1 and 2, with work after it, leaving an item.
    "00506979984e6b6a4ea74e", "00506979984e6b666a4ea74e",
    "004f69794f6979984f6b6a6a4ea74e", "004f69794f6979984e6b6a6a4fa74e",
    "4e69794e4e6b6a", "4e6979004e6b6a4e", "5269794e6b6a4e",
    "00506979984e6b03616263b8796a4ea74e",
    # BREAK: depth 0, negative, beyond the nesting, outside a loop,
    # underflow, a depth that is not numeric, never executed.
    "4e6979006b6a4e", "4e69794d6b6a4e", "4e69794f6b6a4e", "4e6b4e", "4e6b",
    "4e614e6b644e", "4e69796b6a4e", "6b", "4e697901016b6a4e",
    "00614d6b644e", "00694d6b6a4e", "4e694e6b6a4e",
    # COND_BREAK: false and true conditions at depth 1 and 2.
    "0050697998004e6d6a50a74e", "00506979984e4e6d6a4ea74e",
    "00506979984e4e6d666a4ea74e", "0050697998004e6d666a4e",
    "004f69794f6979984e4f6d6a6a4ea74e", "004f69794f697998004f6d6a6a51a74e",
    "004f69794f6979984e4e6d6a6a4fa74e", "5269794e4e6d6a4e",
    "0050697998004e6d03616263b8796a50a74e",
    "00506979984e4e6d03616263b8796a4ea74e",
    # COND_BREAK: bad depth with either condition and with none, outside a
    # loop, non-Boolean condition, underflow, never executed, beside a byte
    # that is still unassigned.
    "4e6979004f6d6a4e", "4e697900006d6a4e", "4e69794e4d6d6a4e",
    "4e69794e4f6d6a4e", "4e69794f6d6a4e", "004e6d4e", "4e4e6d4e",
    "4e61004e6d644e", "4e69794f4e6d6a4e", "4e69794d4e6d6a4e",
    "4e69794e6d6a4e", "6d", "00614d4d6d644e", "00694d4d6d6a4e",
    "666d", "00616d644e", "6d4c", "5e6d", "6d5e",
)
fixed += [(script, (), 0, 0) for script in break_scripts]
# A COND_BREAK whose condition is an argument.
fixed += [("4e69794e6d666a4e", (arg,), 0, 0)
          for arg in (number(1), number(0), number(2), b"\x01", number(1, 32))]
stack_cases = (
    ((1, 2), 0x72, ()),
    ((1, 2), 0x73, (1, 2, 1, 2)),
    ((1, 2, 3), 0x74, (1, 2, 3, 1, 2, 3)),
    ((1, 2, 3, 4), 0x75, (1, 2, 3, 4, 1, 2)),
    ((1, 2, 3, 4, 5, 6), 0x76, (3, 4, 5, 6, 1, 2)),
    ((1, 2, 3, 4), 0x77, (3, 4, 1, 2)),
    ((1, 2), 0x78, (1, 2, 2)),
    ((1, 2), 0x79, (1,)),
    ((1, 2), 0x7a, (1, 2, 2)),
    ((1, 2), 0x7b, (2,)),
    ((1, 2), 0x7c, (1, 2, 1)),
    ((1, 2, 1), 0x7d, (1, 2, 1)),
    ((1, 2, 3, 2), 0x7e, (2, 3, 1)),
    ((1, 2, 3), 0x7f, (2, 3, 1)),
    ((1, 2), 0x80, (2, 1)),
    ((1, 2), 0x81, (2, 1, 2)),
)
for initial, op, expected in stack_cases:
    script = (bytes(0x4d + n for n in initial) + bytes((op,)) +
              b"".join(bytes((0x4d + n, 0x92)) for n in reversed(expected)) +
              b"\x4e")
    fixed.append((script.hex(), (), 0, 0))
rng = random.Random(0x1032026)
# Generated scripts produce a Boolean from arithmetic or byte equality,
# sometimes under one or two conditional frames.
for _ in range(256):
    a, b = rng.randrange(-12, 13), rng.randrange(-12, 13)
    opcode = rng.choice([0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3,
                         0xa4, 0xa5, 0xa6, 0xa8, 0xa9, 0xaa,
                         0xad, 0xae])
    prefix = (bytes((0x10,)) + number(a) + bytes((0x10,)) + number(b) +
              bytes((opcode,)))
    if opcode in (0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xad, 0xae):
        # Convert arbitrary arithmetic result to canonical Boolean.
        prefix += bytes((0x9d,))
    if rng.getrandbits(1):
        prefix += bytes((0x61, 0x4e, 0x63, 0x00, 0x64))
    fixed.append((prefix.hex(), (), 0, 0))

for _ in range(64):
    x, lo, hi = (rng.randrange(-12, 13) for _ in range(3))
    script = b"".join(bytes((0x10,)) + number(n) for n in (x, lo, hi))
    fixed.append(((script + b"\xaf").hex(), (), 0, 0))

for index, (script_hex, args, inputs, outputs) in enumerate(fixed):
    try:
        result = evaluate(bytes.fromhex(script_hex), args, profile,
                          input_count=inputs, output_count=outputs)
        expected = "A" if result.automatic else "S"
    except UnsupportedFeature:
        expected = "U"
    except VMError:
        expected = "I"
    actual = subprocess.check_output(
        [runner, script_hex, str(inputs), str(outputs), *(arg.hex() for arg in args)],
        text=True).strip()
    if actual != expected:
        raise SystemExit(f"case {index} {script_hex}: Python {expected}, native {actual}")
print(f"{len(fixed)} Python/native P03 core cases agree")
