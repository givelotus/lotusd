#!/usr/bin/env python3
"""Differential P06 arithmetic against the separate Python reference.

Usage: check_reference.py NATIVE_TEST_EXE PATH_TO_lotus-v2-reference
The reference source is supplied explicitly; no source is copied into this tree.

Covers tail formula version 2 (the moving reference for work): the carried
average, the tail, the 100-byte MonetaryState record and one issuance step of a
coinbase-only block, and StateRoot over that record. Every row is computed by the reference model and by the
native test executable's --moving-vectors mode, and must agree exactly.
"""
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[2]).resolve()))
from lotus_v2_reference.block import empty_utxo_root, state_root  # noqa: E402
from lotus_v2_reference.monetary import (  # noqa: E402
    FeeIndex, MonetaryState, Profile, advance, moving_tail, next_reference)

U256 = (1 << 256) - 1
XPI = 10**6
T_G = 2_400_000 * XPI
K_REF = 19
W_G = 1_800_000_641_450_944
R_0 = 42_000_000_000_000 * XPI
E_MIN = 1 << 34


def profile(tail=T_G, ref_shift=K_REF, work=W_G, boot_shift=22):
    return Profile(boot_shift=boot_shift, tx_knee_shift=18, ema_shift=10, ema_min=E_MIN,
                   linear_shift=32, quad_shift=32, dust_limit=546, min_fee_per_kb=1000,
                   genesis_tail=tail, genesis_work=work, ref_shift=ref_shift)


def attempt(fn):
    try:
        return str(fn())
    except (ValueError, OverflowError):
        return "ERR"


rows, expected = [], []


def add(row, want):
    rows.append(" ".join(map(str, row)))
    expected.append(want)


def add_tail(work, acc, tail=T_G, k=K_REF, wg=W_G):
    # The reference returns the exact root. A carried average that includes the
    # work keeps it inside u64; for any other input the native code refuses a
    # tail that does not fit the record, as the reference's advance() does.
    def run():
        value = moving_tail(profile(tail, k, wg), work, acc)
        if value >= 1 << 64:
            raise ValueError("tail exceeds u64")
        return value
    add(("tail", tail, k, wg, work, acc), attempt(run))


def add_next(acc, work, k=K_REF):
    add(("next", T_G, k, W_G, acc, work), attempt(lambda: next_reference(profile(ref_shift=k), acc, work)))


def add_record(reserve, tail, work, acc, ema):
    add(("enc", reserve, tail, work, acc, ema),
        attempt(lambda: MonetaryState(reserve, tail, work, ema, acc).to_bytes().hex()))


def step(p, state, work):
    """One coinbase-only block of 2,000 cu that claims nothing."""
    result = advance(p, state, work=work, transactions=(), coinbase_native_outputs=0,
                     coinbase_native_burn=0, coinbase_bytes=300, tx_frame_prefix_bytes=1,
                     account_block_cost=2000, enforce_block_cost=2000, enforce_own_cost=2000,
                     fee_index=FeeIndex(1, 1))
    return result


def add_step(p, state, work):
    def run():
        result = step(p, state, work)
        return f"{result.state.to_bytes().hex()} {result.bootstrap_issued} {result.subsidy}"
    add(("adv", p.genesis_tail, p.ref_shift, p.genesis_work, p.boot_shift, state.bootstrap_reserve,
         state.tail_subsidy, state.prev_work, state.ref_work_acc, state.ema_block_cost, work),
        attempt(run))


P = profile()
GENESIS_ACC = W_G << K_REF

# Named edge cases: work 1, the largest work, the 724-fold ceiling, a
# 1,000,000-fold leap, and steady work at several levels.
for work in (1, 2, (1 << K_REF) - 1, 1 << K_REF, (1 << 20) - 1, W_G, 1 << 200, U256):
    for acc in (1 << K_REF, GENESIS_ACC, (1 << 288) - 1):
        add_next(acc, work)
        add_tail(work, acc)
        add_tail(work, acc + work - (acc >> K_REF))
for mult in (1, 1000, 10**9):
    add_tail(W_G * mult, (W_G * mult) << K_REF)
add_tail(U256, next_reference(P, 1 << K_REF, U256))          # the ceiling itself
add_tail(10**6 * W_G, next_reference(P, GENESIS_ACC, 10**6 * W_G))  # a 10^6-fold leap
add_tail(0, GENESIS_ACC)
add_tail(W_G, (1 << K_REF) - 1)                               # reference of zero
add_next(GENESIS_ACC, 0)
add_next((1 << 288) - 1, U256)                               # result past u288
for k in (1, 2, 19, 31, 32, 33, 0):
    add_tail(W_G * 3, (W_G << k) if k else W_G, k=k)
    add_next(W_G << k, W_G * 3, k=k)

# The 100-byte record.
add_record(R_0, T_G, W_G, GENESIS_ACC, E_MIN)
add_record((1 << 128) - 1, (1 << 64) - 1, U256, (1 << 288) - 1, (1 << 64) - 1)
add_record(0, 0, 1, 1, 0)
add_record(1, 1, 0, 1, 1)          # zero work
add_record(1, 1, 1, 0, 1)          # zero reference
add_record(1 << 64, 7, 1 << 255, 1 << 287, 9)

# StateRoot over the 100-byte record (P02), at genesis and at random.
def add_root(chain, height, utxo, state):
    add(("root", chain.hex(), height, utxo.hex(), state.bootstrap_reserve, state.tail_subsidy,
         state.prev_work, state.ref_work_acc, state.ema_block_cost),
        attempt(lambda: state_root(chain, height, utxo, state).hex()))


add_root(bytes(32), 0, empty_utxo_root(), MonetaryState(R_0, T_G, W_G, E_MIN, GENESIS_ACC))
root_rng = random.Random(0x57A7E)
for _ in range(40):
    add_root(root_rng.randbytes(32), root_rng.randrange(1 << root_rng.choice((1, 20, 64))),
             root_rng.randbytes(32),
             MonetaryState(root_rng.randrange(1 << 128), root_rng.randrange(1 << 64),
                           root_rng.randrange(1, 1 << 256), root_rng.randrange(1 << 64),
                           root_rng.randrange(1, 1 << 288)))

# Issuance steps from the accepted genesis state, including a long leap.
genesis = MonetaryState(R_0, T_G, W_G, E_MIN, GENESIS_ACC)
state = genesis
for work in (W_G, W_G, 100 * W_G, W_G // 100, 1, U256, 10**6 * W_G, 10**6 * W_G, W_G):
    add_step(P, state, work)
    try:
        state = step(P, state, work).state
    except ValueError:
        pass
add_step(P, MonetaryState(R_0, T_G + 1, W_G, E_MIN, GENESIS_ACC), W_G)   # wrong cached tail
add_step(P, MonetaryState(0, T_G, W_G, E_MIN, GENESIS_ACC), W_G)          # reserve exhausted
add_step(P, MonetaryState(5, T_G, W_G, E_MIN, GENESIS_ACC), W_G)          # B = max(1, ...)

rng = random.Random(0xC16A06)
for _ in range(400):
    k = rng.choice((1, 5, 19, 19, 19, 32))
    wg = rng.randrange(1, 1 << rng.choice((8, 51, 100, 128)))
    tail = rng.randrange(1, 1 << rng.choice((8, 41, 44)))
    p = profile(tail, k, wg, rng.choice((1, 20, 22)))
    acc = rng.randrange(1 << k, 1 << rng.choice((k + 1, 80, 200, 288)))
    work = rng.randrange(1, 1 << rng.choice((1, 51, 128, 256)))
    add_next(acc, work, k)
    add_tail(work, acc, tail, k, wg)
    prev = rng.randrange(1, 1 << rng.choice((8, 51, 256)))
    cached = attempt(lambda: moving_tail(p, prev, acc))
    if cached != "ERR" and int(cached) < 1 << 64:
        reserve = rng.randrange(0, 1 << rng.choice((3, 64, 80)))
        parent = MonetaryState(reserve, int(cached) + (rng.randrange(8) == 0), prev,
                               rng.randrange(0, 1 << 40), acc)
        add_step(p, parent, work)
        add_record(reserve, int(cached), prev, acc, parent.ema_block_cost)

result = subprocess.run([sys.argv[1], "--moving-vectors"], input="\n".join(rows) + "\n",
                        text=True, capture_output=True, check=True)
actual = result.stdout.splitlines()
assert len(actual) == len(expected), (len(actual), len(expected), result.stderr)
for index, (got, want) in enumerate(zip(actual, expected)):
    if got != want:
        raise AssertionError(f"vector {index}: got {got!r}, want {want!r}; {rows[index]}")
accepted = sum(value != "ERR" for value in expected)
assert accepted >= 400, f"too few valid rows: {accepted}"
print(f"{len(rows)} Python/native moving-reference vectors passed ({accepted} accepted)")
