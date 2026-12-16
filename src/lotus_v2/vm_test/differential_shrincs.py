#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Differential test of CHECKSHRINCS (fb) and CHECKSHRINCSVERIFY (fc).

Signs random messages and contexts under random keys with the BIP 363
executable specification (bip-0363/impl/shrincs.py at bitcoin/bips commit
0e04c857ad30c1fd26f7875e1981f64cf35f0c91, checked by its SHA-256): both
paths, both tree shapes, depths 1 to 255 (unbalanced) and 1 to 10
(balanced), every leaf-index width, messages of 0 to 1,000 bytes, contexts
of 0 to 255 bytes and all three modes. Each signature is then changed: a
bit flipped in each field, truncated, extended, its indicator changed, its
leaf index put out of range, the message, context, key or mode changed, the
mode encoded at other widths, the key or context made the wrong size.

The expected verdict is shrincs_verify's, with the opcode's mode rule, and
for each case the four verdicts of test_lotus_shrincs --stdin: the
verifier (1/0, or - for an operand error), CHECKSHRINCS (T/F/E),
CHECKSHRINCSVERIFY checked inline and deferred (O/X). Every other runner
named with --runner reads the same lines and must print the same verdicts
(the Lotus Python reference VM and the TypeScript VM have one each).

    differential_shrincs.py BIP_SHRINCS_PY NATIVE_RUNNER [--runner CMD ...]
        [--cases FILE] [--stateful N] [--stateless N] [--jobs J]

Cases are written to --cases (default: next to nothing; pass a path) and
reused when the file exists.
"""

import argparse
import hashlib
import importlib.util
import multiprocessing
import os
import random
import shlex
import subprocess
import sys

BIP_SHA256 = "c52077fb67f1df92efee6bdbacecb6b286caf2c7f777543a455d9efe2d5010f4"
SL_SIZE = 5777
_bip = None


def load_bip(path):
    data = open(path, "rb").read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != BIP_SHA256:
        sys.exit(f"{path}: sha256 {digest}, expected {BIP_SHA256}")
    spec = importlib.util.spec_from_file_location("bip363_shrincs", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _init(path):
    global _bip
    _bip = load_bip(path)


def num(value, width=16):
    return value.to_bytes(width, "little", signed=True)


def expected(mode_el, pk, msg, ctx, sig):
    """The four verdicts the opcode must give."""
    if not 16 <= len(mode_el) <= 1024:
        return "- E X X"
    mode = int.from_bytes(mode_el, "little", signed=True)
    if mode not in (0, 1, 2) or len(pk) != 48 or len(ctx) > 255:
        return "- E X X"
    ok = True
    if sig and mode == 1 and sig[0] == 0xFF:
        ok = False
    elif sig and mode == 2 and sig[0] != 0xFF:
        ok = False
    else:
        try:
            ok = bool(_bip.shrincs_verify(msg, sig, ctx, pk))
        except Exception as e:  # the specification must not raise
            raise SystemExit(f"shrincs_verify raised {e!r} on sig {sig[:4].hex()}..")
    return "1 T O O" if ok else "0 F X X"


def sign_job(job):
    """job: (index, shape, depth, ctr or None, msg_len, ctx_len, mode)."""
    index, shape, depth, ctr, msg_len, ctx_len, mode = job
    rng = random.Random(index)
    seed = rng.randbytes(48)
    sk, pk = _bip.shrincs_keygen(seed, bytes([shape, depth]))
    msg = rng.randbytes(msg_len)
    ctx = rng.randbytes(ctx_len)
    sig = _bip.shrincs_sign(msg, ctx, sk, ctr, None)
    assert isinstance(sig, bytes), sig
    return (index, mode, pk, msg, ctx, sig)


def plan(stateful, stateless, rng):
    jobs = []
    special = [1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128,
               200, 254, 255]
    for i in range(stateful):
        if i % 4 == 0:
            shape, depth = 1, rng.randint(1, 10)
            ctr = rng.randrange(2 ** depth)
        else:
            shape = 0
            depth = special[i % len(special)] if i % 3 else rng.randint(1, 255)
            ctr = rng.choice([0, depth, depth - 1, rng.randint(0, depth)])
        mode = rng.choice([0, 1])
        jobs.append((len(jobs), shape, depth, ctr,
                     rng.choice([0, 1, 32, 33, 64, 1000]),
                     rng.choice([0, 1, 20, 255]), mode))
    for i in range(stateless):
        jobs.append((len(jobs), rng.randint(0, 1), rng.randint(1, 8), None,
                     rng.choice([0, 32, 1000]), rng.choice([0, 20, 255]),
                     rng.choice([0, 2])))
    return jobs


def flip(data, i, bit):
    out = bytearray(data)
    out[i] ^= 1 << bit
    return bytes(out)


def mutations(case, other_sig, rng):
    """Yields (name, mode_el, pk, msg, ctx, sig) for one signed case."""
    _, mode, pk, msg, ctx, sig = case
    m = num(mode)
    yield "valid", m, pk, msg, ctx, sig
    stateless = sig[0] == 0xFF
    if stateless:
        fields = {"R": (1, 17), "FORS": (17, 17 + 2240),
                  "hypertree": (17 + 2240, SL_SIZE)}
    else:
        depth = 255 - sig[0]
        idx = (min(depth, 32) + 7) // 8
        start = 17 + idx
        fields = {"R": (1, 17), "leaf index": (17, start),
                  "counter": (start, start + 2),
                  "chains": (start + 2, start + 514),
                  "auth": (start + 514, len(sig))}
    for name, (lo, hi) in fields.items():
        if hi > lo:
            i = rng.randrange(lo, hi)
            yield f"flip {name}", m, pk, msg, ctx, flip(sig, i, rng.randrange(8))
    yield "flip indicator low bit", m, pk, msg, ctx, flip(sig, 0, 0)
    yield "truncate 1", m, pk, msg, ctx, sig[:-1]
    yield "truncate 16", m, pk, msg, ctx, sig[:-16]
    yield "truncate random", m, pk, msg, ctx, sig[:rng.randrange(len(sig))]
    yield "trailing byte", m, pk, msg, ctx, sig + b"\x00"
    yield "trailing 16", m, pk, msg, ctx, sig + bytes(16)
    if stateless:
        yield "indicator fe", m, pk, msg, ctx, b"\xfe" + sig[1:]
        yield "indicator 00", m, pk, msg, ctx, b"\x00" + sig[1:]
    else:
        yield "indicator +1", m, pk, msg, ctx, bytes([sig[0] + 1]) + sig[1:]
        if sig[0] > 0:
            yield "indicator -1", m, pk, msg, ctx, bytes([sig[0] - 1]) + sig[1:]
        yield "indicator ff", m, pk, msg, ctx, b"\xff" + sig[1:]
        depth = 255 - sig[0]
        idx = (min(depth, 32) + 7) // 8
        if depth < 32:
            for bad in (2 ** depth, 2 ** (8 * idx) - 1):
                if bad < 2 ** (8 * idx):
                    yield (f"leaf index {bad} out of range", m, pk, msg, ctx,
                           sig[:17] + bad.to_bytes(idx, "big") + sig[17 + idx:])
    if msg:
        yield "flip msg", m, pk, flip(msg, rng.randrange(len(msg)), 0), ctx, sig
    yield "append msg", m, pk, msg + b"\x00", ctx, sig
    if ctx:
        yield "flip ctx", m, pk, msg, flip(ctx, rng.randrange(len(ctx)), 0), sig
        yield "drop ctx byte", m, pk, msg, ctx[:-1], sig
    if len(ctx) < 255:
        yield "append ctx", m, pk, msg, ctx + b"\x00", sig
    yield "ctx 256 bytes", m, pk, msg, bytes(256), sig
    for third in range(3):
        yield (f"flip pubkey third {third}", m,
               flip(pk, 16 * third + rng.randrange(16), rng.randrange(8)),
               msg, ctx, sig)
    yield "pubkey 47", m, pk[:47], msg, ctx, sig
    yield "pubkey 49", m, pk + b"\x00", msg, ctx, sig
    for other in (0, 1, 2):
        if other != mode:
            yield f"mode {other}", num(other), pk, msg, ctx, sig
    yield "mode 32-byte", num(mode, 32), pk, msg, ctx, sig
    yield "mode 1024-byte", num(mode, 1024), pk, msg, ctx, sig
    yield "mode 15-byte", num(mode)[:15], pk, msg, ctx, sig
    yield "mode 1025-byte", num(mode, 1025), pk, msg, ctx, sig
    yield "mode 3", num(3), pk, msg, ctx, sig
    yield "mode -1", num(-1), pk, msg, ctx, sig
    yield "mode 2^127", num(2 ** 127, 17), pk, msg, ctx, sig
    yield "empty signature", m, pk, msg, ctx, b""
    yield "signature of another key", m, pk, msg, ctx, other_sig


def hx(b):
    return b.hex() if b else "-"


def build_cases(args):
    rng = random.Random(363)
    jobs = plan(args.stateful, args.stateless, rng)
    with multiprocessing.Pool(args.jobs, _init, (args.bip,)) as pool:
        signed = []
        for n, case in enumerate(pool.imap_unordered(sign_job, jobs, 4), 1):
            signed.append(case)
            if n % 200 == 0 or n == len(jobs):
                print(f"signed {n}/{len(jobs)}", file=sys.stderr, flush=True)
        signed.sort()
        lines = []
        rows = []
        for k, case in enumerate(signed):
            other = signed[(k + 1) % len(signed)][5]
            for name, *fields in mutations(case, other, random.Random(k)):
                rows.append((f"{case[0]}:{name}", fields))
        verdicts = pool.starmap(expected, [tuple(f) for _, f in rows], 64)
    for (name, f), v in zip(rows, verdicts):
        lines.append(" ".join(hx(x) for x in f) + f" {v.replace(' ', '')} {name.replace(' ', '_')}")
    with open(args.cases, "w") as out:
        out.write("\n".join(lines) + "\n")


def run(cmd, inputs):
    proc = subprocess.run(cmd, input="\n".join(inputs) + "\n", text=True,
                          capture_output=True, check=False)
    if proc.returncode != 0:
        sys.exit(f"{cmd}: exit {proc.returncode}: {proc.stderr[-2000:]}")
    return proc.stdout.splitlines()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bip")
    ap.add_argument("native")
    ap.add_argument("--runner", action="append", default=[])
    ap.add_argument("--cases", required=True)
    ap.add_argument("--stateful", type=int, default=2700)
    ap.add_argument("--stateless", type=int, default=300)
    ap.add_argument("--jobs", type=int, default=min(6, os.cpu_count() or 1))
    args = ap.parse_args()
    if not os.path.exists(args.cases):
        build_cases(args)
    lines = open(args.cases).read().splitlines()
    inputs = [" ".join(line.split()[:5]) for line in lines]
    want = [line.split()[5] for line in lines]
    names = [line.split()[6] for line in lines]
    runners = [[args.native, "--stdin"]] + [shlex.split(r) for r in args.runner]
    failures = 0
    for cmd in runners:
        got = [g.replace(" ", "") for g in run(cmd, inputs)]
        if len(got) != len(want):
            sys.exit(f"{cmd[0]}: {len(got)} verdicts for {len(want)} cases")
        bad = [(n, w, g) for n, w, g in zip(names, want, got) if w != g]
        for n, w, g in bad[:20]:
            print(f"{cmd[0]}: {n}: expected {w}, got {g}")
        failures += len(bad)
        print(f"{' '.join(cmd)}: {len(want) - len(bad)}/{len(want)} agree")
    signed = len({n.split(':')[0] for n in names})
    kinds = {}
    for w in want:
        kinds[w] = kinds.get(w, 0) + 1
    print(f"{signed} signatures, {len(want)} cases, verdicts {kinds}, "
          f"{failures} disagreements")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
