#!/usr/bin/env python3
"""Differential P06 arithmetic against the separate Python reference.

Usage: check_reference.py NATIVE_TEST_EXE PATH_TO_lotus-v2-reference
The reference source is supplied explicitly; no source is copied into this tree.

Covers tail formula version 2 (the moving reference for work): the carried
average, the tail, the MonetaryState record and one issuance step of a
coinbase-only block, and StateRoot over that record. Every row is computed by the reference model and by the
native test executable's --moving-vectors mode, and must agree exactly.

Then the launch-profile fee rules, against --fee-vectors. Consensus: every
row of the fee floor in the reference's vectors/fee_vectors.json and
randomized floors; the block that holds each vector's transaction alone, the
same block with the transaction paying exactly its token burn and fee floor,
one atom less, and only its token burn; named blocks filled to a share of
their capacity; the coinbase size cap; and randomized whole blocks. Relay
policy: every vector and randomized quotes (the relay rate, the floor rate
and the fee). A block on a profile with an index tail owes no burn beyond
half of its fees and its token burn, so every accepted row has a required
underclaim of zero.
"""
import json
import random
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[2]).resolve()))
from lotus_v2_reference.block import empty_utxo_root, state_root, tagged  # noqa: E402
from lotus_v2_reference.monetary import (  # noqa: E402
    FeeIndex, MonetaryState, OrdinaryTx, Profile, advance, moving_tail, next_reference,
    fee_floor, indexed_dust_limit, indexed_fee_rate, indexed_rent_per_block, relay_fee,
    relay_floor_rate, subsidy_index, token_output_burn)

U256 = (1 << 256) - 1
XPI = 10**6
T_G = 2_400_000 * XPI
K_REF = 19
W_G = 1_800_000_641_450_944
R_0 = 42_000_000_000_000 * XPI
E_MIN = 1 << 34


def profile(tail=T_G, ref_shift=K_REF, work=W_G, boot_shift=22):
    return Profile(boot_shift=boot_shift, ema_shift=10, ema_min=E_MIN,
                   linear_shift=32, quad_shift=32, dust_limit=10_000, min_fee_per_kb=1000,
                   genesis_tail=tail, genesis_work=work, ref_shift=ref_shift)


def attempt(fn):
    try:
        return str(fn())
    except (ValueError, OverflowError):
        return "ERR"


# ---- ADAPTATION: the node's record carries chain work, the reference's not --
# The node's moving-reference record is 132 bytes: the 100 bytes the reference
# model writes, then chain_work:u256, the work of the chain up to and
# including the block (the parent's chain work plus the block's work). The
# state root above height zero is taken over that record followed by the
# history root (164 bytes, a 238-byte preimage); at height zero it is taken
# without chain_work, as the reference does. No fee, rent, dust or issuance
# rule reads chain_work.
#
# The reference model has no such field yet. Until it does, this script fills
# the gap in the open, and every row is still compared in full:
#   - a record handed to the node is the reference's with chain work zero;
#   - a record the node returns must be the reference's 100 bytes followed
#     by the chain work the rule above gives, which is computed here;
#   - a state root above height zero is computed here over the node's
#     preimage with the reference's hash function.
# Remove these three helpers, and use the reference's own to_bytes() and
# state_root(), once the reference's MonetaryState has chain_work.
def node_parent_record(state):
    """The reference state as the node's record, on a chain with no work yet."""
    return state.to_bytes().hex() + bytes(32).hex()


def node_child_record(reference_hex, chain_work):
    """What the node must return for a state the reference computed."""
    if chain_work > U256:
        raise ValueError("chain work width")
    return reference_hex + chain_work.to_bytes(32, "little").hex()


def node_state_root(chain, height, utxo, state, history):
    if height == 0:
        return state_root(chain, height, utxo, state, history)
    if len(history) != 32:
        raise ValueError("header history root")
    record = bytes.fromhex(node_parent_record(state)) + history
    return tagged("Lotus/v2/state", bytes([0]) + chain + height.to_bytes(8, "little") + utxo +
                  bytes([len(record)]) + record)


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
        attempt(lambda: node_parent_record(MonetaryState(reserve, tail, work, ema, acc))))


def step(p, state, work):
    """One coinbase-only block of 2,000 cu that claims nothing.

    These profiles name no index tail, so the reference applies its frozen
    development rule and needs the two development-only arguments."""
    result = advance(p, state, work=work, transactions=(), coinbase_native_outputs=0,
                     coinbase_native_burn=0, coinbase_bytes=300, tx_frame_prefix_bytes=1,
                     account_block_cost=2000, enforce_block_cost=2000, enforce_own_cost=2000,
                     fee_index=FeeIndex(1, 1))
    return result


def add_step(p, state, work):
    def run():
        result = step(p, state, work)
        return (f"{node_child_record(result.state.to_bytes().hex(), work)} "
                f"{result.bootstrap_issued} {result.subsidy}")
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

# The record: the reference's 100 bytes, and the node's chain work after it.
add_record(R_0, T_G, W_G, GENESIS_ACC, E_MIN)
add_record((1 << 128) - 1, (1 << 64) - 1, U256, (1 << 288) - 1, (1 << 64) - 1)
add_record(0, 0, 1, 1, 0)
add_record(1, 1, 0, 1, 1)          # zero work
add_record(1, 1, 1, 0, 1)          # zero reference
add_record(1 << 64, 7, 1 << 255, 1 << 287, 9)

# StateRoot over the record (P02), at genesis and at random.
def add_root(chain, height, utxo, state, history=bytes(32)):
    add(("root", chain.hex(), height, utxo.hex(), history.hex(), state.bootstrap_reserve,
         state.tail_subsidy, state.prev_work, state.ref_work_acc, state.ema_block_cost),
        attempt(lambda: node_state_root(chain, height, utxo, state, history).hex()))


add_root(bytes(32), 0, empty_utxo_root(), MonetaryState(R_0, T_G, W_G, E_MIN, GENESIS_ACC))
root_rng = random.Random(0x57A7E)
for _ in range(40):
    add_root(root_rng.randbytes(32), root_rng.randrange(1 << root_rng.choice((1, 20, 64))),
             root_rng.randbytes(32),
             MonetaryState(root_rng.randrange(1 << 128), root_rng.randrange(1 << 64),
                           root_rng.randrange(1, 1 << 256), root_rng.randrange(1 << 64),
                           root_rng.randrange(1, 1 << 288)),
             root_rng.randbytes(32))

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

# ---- P05: fees on a profile with an index tail ------------------------------
# Relay policy (quotes) and consensus (blocks), against --fee-vectors.
rows, expected = [], []
vector_file = Path(sys.argv[2]).resolve() / "vectors" / "fee_vectors.json"
shared = json.loads(vector_file.read_text(encoding="utf-8"))
assert shared["schema"] == "lotus/fee-vectors/8", shared["schema"]
vp = shared["profile"]
VP = Profile(boot_shift=vp["boot_shift"], ema_shift=vp["ema_shift"],
             ema_min=int(vp["ema_min"]), linear_shift=vp["linear_shift"], quad_shift=vp["quad_shift"],
             dust_limit=vp["dust_limit"], min_fee_per_kb=vp["min_fee_per_kb"],
             genesis_tail=int(vp["genesis_tail"]), genesis_work=int(vp["genesis_work"]),
             ref_shift=vp["ref_shift"], index_tail=int(vp["index_tail"]))
# The networks differ only in their genesis work.
PROFILES = {row["network"]: replace(VP, genesis_work=int(row["genesis_work"]))
            for row in shared["rate_vectors"]}
assert PROFILES["mainnet"] == VP, "the vector profile is the mainnet profile"
assert (VP.ema_shift, VP.ema_min, VP.linear_shift, VP.quad_shift, VP.dust_limit,
        VP.min_fee_per_kb) == (10, E_MIN, 32, 32, 10_000, 1000), "native test profile differs"


def args(p):
    return (p.genesis_tail, p.ref_shift, p.genesis_work, p.boot_shift, p.fee_index_tail)


LIMIT = 32_000_000


def quote_line(p, tip, cost, tokens, removed, limit=LIMIT, recent=0):
    """The relay fee of one transaction with this many token outputs that
    removes this many coins: the relay rate and the floor rate at `tip`, for
    a block size limit and a recent block cost, and the fee owed, then the
    dust limit and the rent per block read from the same state."""
    def run():
        rate = indexed_fee_rate(p, tip, limit, recent)
        floor_rate = relay_floor_rate(p, tip, limit, recent)
        dust = indexed_dust_limit(p, tip)
        fee = relay_fee(cost, rate, floor_rate, token_output_burn(dust, tokens), removed, dust)
        return f"{rate} {floor_rate} {fee} {dust} {indexed_rent_per_block(p, tip)}"
    want = attempt(run)
    add(("quote", *args(p), node_parent_record(tip), cost, tokens, removed, limit, recent), want)
    return want


def floor_line(p, parent, limit, block_cost, cost):
    """The consensus fee floor of a block of `block_cost` on `parent` at a
    block size limit: the exact ratio, the rate rounded up, and what a
    transaction of `cost` owes."""
    def run():
        floor = fee_floor(p, parent, limit, block_cost)
        return f"{floor.numerator} {floor.denominator} {floor.rate_per_kcu} {floor.fee(cost)}"
    want = attempt(run)
    add(("floor", *args(p), node_parent_record(parent), limit, block_cost, cost), want)
    return want


def block_line(p, parent, work, enforce, account, payout, cb_burn, cb_bytes, prefix, txs,
               limit=LIMIT):
    """One block through the consensus step. No fee index and no own cost:
    the block is priced by its parent state and its block size limit."""
    flat = [field for tx in txs for field in (tx.native_inputs, tx.native_outputs,
                                              tx.serialized_bytes, tx.token_outputs,
                                              tx.explicit_native_burn, tx.cost)]
    row = ("block", *args(p), node_parent_record(parent), work, enforce, account, payout, cb_burn,
           cb_bytes, prefix, limit, len(txs), *flat)
    try:
        result = advance(p, parent, work=work, transactions=tuple(txs),
                         coinbase_native_outputs=payout, coinbase_native_burn=cb_burn,
                         coinbase_bytes=cb_bytes, tx_frame_prefix_bytes=prefix,
                         account_block_cost=account, enforce_block_cost=enforce,
                         block_size_limit=limit)
    except (ValueError, OverflowError):
        add(row, "ERR")
        return None
    assert result.required_underclaim == 0, "an indexed profile requires no underclaim"
    add(row, " ".join(map(str, (
        node_child_record(result.state.to_bytes().hex(), work), result.bootstrap_issued,
        result.subsidy, result.total_fees,
        result.token_burn, result.burned_fees, result.required_underclaim,
        result.actual_underclaim, result.spendable_supply_delta))))
    return result


# The consensus fee floor on its own: every committed row.
for row in shared["fee_floor_vectors"]:
    state = MonetaryState.from_bytes(bytes.fromhex(row["monetary_state_hex"]))
    for tx in row["transactions"]:
        got = floor_line(PROFILES[row["network"]], state, int(row["block_size_limit"]),
                         int(row["block_cost_cu"]), int(tx["transaction_cost_cu"]))
        assert got.split() == [row["numerator"], row["denominator"], row["floor_rate_per_kcu"],
                               tx["floor_fee_atoms"]], row
floor_rows = len(rows)

for vector in shared["vectors"]:
    inputs, cost, alone = vector["inputs"], vector["cost"], vector["consensus_block_alone"]
    cu_state = MonetaryState.from_bytes(bytes.fromhex(inputs["monetary_state_hex"]))
    # Relay policy: the committed vector, the reference function and the node agree.
    profile = PROFILES[vector["network"]]
    quoted = quote_line(profile, cu_state, cost["transaction_cost_cu"], vector["token_outputs"],
                        vector["coins_removed"], int(inputs["block_size_limit"]),
                        int(inputs["recent_block_cost"]))
    assert quoted.split()[:3] == [vector["rate_per_kcu"], vector["floor_rate_per_kcu"],
                                  vector["relay_fee_atoms"]], vector["name"]
    assert quoted.split()[3:] == [inputs["dust_limit_atoms"], inputs["rent_per_block_q32"]], vector["name"]
    if profile != VP:  # the block rows below are on the mainnet constants
        continue
    # Consensus: the block holding the transaction alone. Its coinbase claims
    # the subsidy plus the unburned half of the fee, and one atom more fails.
    fee, burn = int(vector["fee_paid_atoms"]), int(vector["token_burn_atoms"])
    payout = int(alone["coinbase_payout_atoms"])
    block, size, tokens = alone["block_cost_cu"], vector["size_bytes"], vector["token_outputs"]
    units, limit = cost["transaction_cost_cu"], int(alone["block_size_limit"])
    shape = (alone["coinbase_size_bytes"], alone["frame_prefix_bytes"])

    def paying(amount):
        return [OrdinaryTx(amount + 10**7, 10**7, size, tokens, 0, units)]

    paid = block_line(VP, cu_state, cu_state.prev_work, block, block, payout, 0, *shape,
                      paying(fee), limit)
    assert paid is not None, vector["name"]
    assert str(paid.burned_fees) == alone["burned_fees_atoms"], vector["name"]
    assert (paid.required_underclaim, paid.actual_underclaim) == (0, 0), vector["name"]
    assert block_line(VP, cu_state, cu_state.prev_work, block, block, payout + 1, 0, *shape,
                      paying(fee), limit) is None, vector["name"]
    # The least the block accepts of the same transaction is its token burn
    # plus the fee floor at the block's cost, which is the transaction's own.
    # The coinbase then claims the subsidy and the unburned half of the floor.
    owed = int(alone["fee_floor_atoms"])
    least = block_line(VP, cu_state, cu_state.prev_work, block, block, paid.subsidy + owed // 2, 0,
                       *shape, paying(burn + owed), limit)
    assert least is not None and least.total_fees == burn + owed <= fee, vector["name"]
    assert (least.required_underclaim, least.actual_underclaim) == (0, 0)
    # One atom less is refused, and so is the transaction paying only its
    # token burn.
    assert block_line(VP, cu_state, cu_state.prev_work, block, block, 0, 0, *shape,
                      paying(burn + owed - 1), limit) is None, vector["name"]
    assert block_line(VP, cu_state, cu_state.prev_work, block, block, 0, 0, *shape,
                      paying(burn), limit) is None, vector["name"]
shared_rows = len(rows)

# Named consensus rows on the launch constants, at a quiet and at a loaded
# EMA, which the floor does not read: blocks filled to a share of their
# capacity by equal transactions that each pay exactly the floor, or one atom
# less. The enforced block cost is range-checked only.
named_parent = MonetaryState(R_0, T_G, W_G, E_MIN, GENESIS_ACC)
loaded_parent = MonetaryState(R_0, T_G, W_G, 1 << 50, GENESIS_ACC)
named = []
for parent in (named_parent, loaded_parent):
    subsidy = subsidy_index(parent, VP).subsidy
    for limit in (LIMIT, 1_000_000_000):
        capacity = 2 * limit
        for count, each in ((1, 830), (3, capacity // 12), (4, capacity // 8), (4, capacity // 4),
                            (250, 830), (8, capacity // 4)):
            owed = fee_floor(VP, parent, limit, count * each).fee(each)
            for short in (0, 1):
                fees = count * owed - short
                txs = [OrdinaryTx(10**7 + owed, 10**7, 287, 0, 0, each)] * (count - 1) + [
                    OrdinaryTx(10**7 + owed - short, 10**7, 287, 0, 0, each)]
                claim = subsidy + fees // 2
                result = block_line(VP, parent, W_G, 1 << 44, 1 << 44, claim, 0, 103, 4, txs, limit)
                if result is not None:
                    assert (result.total_fees, result.required_underclaim) == (fees, 0)
                    assert block_line(VP, parent, W_G, 1 << 44, 1 << 44, claim + 1, 0, 103, 4,
                                      txs, limit) is None
                named.append(result is not None)
    # The coinbase size cap, and a block without transactions needing no limit.
    named.append(block_line(VP, parent, W_G, 1 << 20, 1 << 20, subsidy, 0, 10_000, 4, []) is not None)
    named.append(block_line(VP, parent, W_G, 1 << 20, 1 << 20, subsidy, 0, 10_001, 4, []) is None)
    named.append(block_line(VP, parent, W_G, 1 << 20, 1 << 20, subsidy, 0, 103, 4, [], 0) is not None)
    named.append(block_line(VP, parent, W_G, 1 << 20, 1 << 20, 0, 0, 103, 4,
                            [OrdinaryTx(10**9, 1, 287, 0, 0, 830)], 0) is None)
# Paying the floor is accepted and one atom less refused, every time.
assert named == ([True, False] * 12 + [True] * 4) * 2, named
named_rows = len(rows) - shared_rows

rng = random.Random(0x05F33)
# Every block needs its dust limit, and more than half of these random states
# have none that fits 64 bits, so about one block in five is accepted. The
# rounds are enough for 300 of them.
for _ in range(5000):
    k = rng.choice((1, 5, 19, 19, 32))
    wg = rng.randrange(1, 1 << rng.choice((8, 51, 100, 128)))
    tail = rng.randrange(1, 1 << rng.choice((8, 41, 44)))
    p = Profile(boot_shift=rng.choice((1, 20, 22)), ema_shift=10, ema_min=E_MIN,
                linear_shift=32, quad_shift=32, dust_limit=10_000, min_fee_per_kb=1000,
                genesis_tail=tail, genesis_work=wg, ref_shift=k,
                index_tail=rng.randrange(1, 1 << rng.choice((4, 33, 44))))

    def state():
        acc = rng.randrange(1 << k, 1 << rng.choice((k + 1, 80, 200, 288)))
        work = rng.randrange(1, 1 << rng.choice((8, 51, 128, 256)))
        try:
            cached = moving_tail(p, work, acc)
        except ValueError:
            return None
        if cached >= 1 << 64:
            return None
        return MonetaryState(rng.randrange(0, 1 << rng.choice((3, 64, 80))), cached, work,
                             rng.randrange(0, 1 << rng.choice((20, 34, 40))), acc)

    parent, other = state(), state()
    if parent is None or other is None:
        continue
    txs = []
    # The token burn of a block on this parent: twice its dust limit for each
    # token output. Where the limit cannot be computed the block is refused
    # whatever its transactions pay.
    try:
        unit = token_output_burn(indexed_dust_limit(p, parent), 1)
    except (ValueError, OverflowError):
        unit = 0
    limit = rng.choice((0, 500, 500, LIMIT, LIMIT, LIMIT, LIMIT, 1 << 40, 1 << 40, (1 << 64) - 1))
    costs = [rng.randrange(0, 1 << rng.choice((1, 10, 20, 26, 40))) for _ in range(rng.randrange(0, 4))]
    try:
        floor = fee_floor(p, parent, limit, sum(costs))
    except (ValueError, OverflowError):
        floor = None
    for cost in costs:
        size = rng.randrange(60, 5000)
        tokens = rng.choice((0, 0, 0, 1, 2))
        owed = unit * tokens + (floor.fee(cost) if floor else 0)
        # Exactly what the block asks (the token burn and the fee floor), one
        # atom less, nothing, or any amount.
        fee = rng.choice((owed, owed, owed, owed, owed, owed, max(0, owed - 1), 0,
                          rng.randrange(0, 1 << rng.choice((8, 16, 30, 50)))))
        out = rng.randrange(0, 1 << 40)
        txs.append(OrdinaryTx(out + fee, out, size, tokens, rng.randrange(0, out + 1), cost))
    enforce = rng.randrange(300, 1 << rng.choice((12, 20, 34, 36, 63, 70)))
    account = rng.randrange(0, enforce + 1)
    payout = rng.randrange(0, 1 << rng.choice((1, 8, 20, 40, 60)))
    block_line(p, parent, rng.randrange(1, 1 << rng.choice((8, 51, 128))), enforce, account,
               payout, rng.randrange(0, 2) * rng.randrange(0, payout + 1),
               rng.choice((*(rng.randrange(60, 400) for _ in range(8)), 10_000, 10_001)), rng.randrange(1, 12), txs,
               limit)
    # A relay quote and a floor on each state.
    for tip in (parent, other):
        quote_limit = rng.choice((LIMIT, 1 << 30, 1 << 40))
        recent = rng.choice((0, rng.randrange(0, 4 * quote_limit + 1)))
        quote_line(p, tip, rng.randrange(0, 1 << rng.choice((12, 18, 30, 36, 64))),
                   rng.randrange(0, 4), rng.randrange(0, 1 << rng.choice((0, 1, 3, 8, 16))),
                   quote_limit, recent)
        floor_line(p, tip, quote_limit, recent, rng.randrange(0, 1 << rng.choice((12, 30, 64))))

result = subprocess.run([sys.argv[1], "--fee-vectors"], input="\n".join(rows) + "\n",
                        text=True, capture_output=True, check=True)
actual = result.stdout.splitlines()
assert len(actual) == len(expected), (len(actual), len(expected), result.stderr)
for index, (got, want) in enumerate(zip(actual, expected)):
    if got != want:
        raise AssertionError(f"fee vector {index}: got {got!r}, want {want!r}; {rows[index]}")
randomized = list(zip(rows, expected))[shared_rows + named_rows:]
floors = sum(row.startswith("floor") and want != "ERR" for row, want in randomized)
blocks = sum(row.startswith("block") and want != "ERR" for row, want in randomized)
quotes = sum(row.startswith("quote") and want != "ERR" for row, want in randomized)
refused = sum(row.startswith("block") and want == "ERR" for row, want in randomized)
assert blocks >= 300 and quotes >= 300 and floors >= 300 and refused >= 100, (
    f"too few randomized rows: {blocks} blocks and {quotes} quotes accepted, {refused} blocks refused")
print(f"{floor_rows} shared fee floor rows, "
      f"{len(shared['vectors'])} shared fee vectors ({shared_rows - floor_rows} rows), {named_rows} named block rows "
      f"and {len(randomized)} randomized fee rows passed ({blocks} blocks and {quotes} quotes accepted)")
