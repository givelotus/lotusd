#!/usr/bin/env python3
"""Differential P06 arithmetic against the separate Python reference.

Usage: check_reference.py NATIVE_TEST_EXE PATH_TO_lotus-v2-reference
The reference source is supplied explicitly; no source is copied into this tree.

Covers tail formula version 2 (the moving reference for work): the carried
average, the tail, the MonetaryState record and one issuance step of a
coinbase-only block, and StateRoot over that record. Every row is computed by the reference model and by the
native test executable's --moving-vectors mode, and must agree exactly.

Then the launch-profile fee rules, against --fee-vectors. Relay policy: every
vector in the reference's vectors/fee_vectors.json and randomized quotes (the
indexed byte fee, the inputs of the cost share and the recommended fee).
Consensus: the block that holds each vector's transaction alone, the same
block with the transaction paying nothing, named blocks far above E_min, and
randomized whole blocks. A block on a profile with an index tail owes no burn
beyond half of its fees and its token burn, so every accepted row has a
required underclaim of zero.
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
    indexed_dust_limit, indexed_fee_rate, indexed_rent_per_block, relay_fee, subsidy_index,
    token_output_burn)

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
assert shared["schema"] == "lotus/fee-vectors/7", shared["schema"]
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


def quote_line(p, tip, cost, tokens, removed):
    """The relay fee of one transaction with this many token outputs that
    removes this many coins: the rate at `tip` and the fee owed, then the
    dust limit and the rent per block read from the same state."""
    def run():
        rate = indexed_fee_rate(p, tip)
        dust = indexed_dust_limit(p, tip)
        return (f"{rate} {relay_fee(cost, rate, token_output_burn(dust, tokens), removed, dust)} "
                f"{dust} {indexed_rent_per_block(p, tip)}")
    want = attempt(run)
    add(("quote", *args(p), node_parent_record(tip), cost, tokens, removed), want)
    return want


def block_line(p, parent, work, enforce, account, payout, cb_burn, cb_bytes, prefix, txs):
    """One block through the consensus step. No fee index and no own cost:
    the block is priced by nothing but its parent state."""
    flat = [field for tx in txs for field in (tx.native_inputs, tx.native_outputs,
                                              tx.serialized_bytes, tx.token_outputs,
                                              tx.explicit_native_burn)]
    row = ("block", *args(p), node_parent_record(parent), work, enforce, account, payout, cb_burn,
           cb_bytes, prefix, len(txs), *flat)
    try:
        result = advance(p, parent, work=work, transactions=tuple(txs),
                         coinbase_native_outputs=payout, coinbase_native_burn=cb_burn,
                         coinbase_bytes=cb_bytes, tx_frame_prefix_bytes=prefix,
                         account_block_cost=account, enforce_block_cost=enforce)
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


for vector in shared["vectors"]:
    inputs, cost, alone = vector["inputs"], vector["cost"], vector["consensus_block_alone"]
    cu_state = MonetaryState.from_bytes(bytes.fromhex(inputs["monetary_state_hex"]))
    ema = int(inputs["ema_block_cost"])
    assert cu_state.ema_block_cost == ema, vector["name"]
    # Relay policy: the committed vector, the reference function and the node agree.
    profile = PROFILES[vector["network"]]
    quoted = quote_line(profile, cu_state, cost["transaction_cost_cu"], vector["token_outputs"],
                        vector["coins_removed"])
    assert quoted.split()[:2] == [vector["rate_per_kcu"], vector["relay_fee_atoms"]], vector["name"]
    assert quoted.split()[2:] == [inputs["dust_limit_atoms"], inputs["rent_per_block_q32"]], vector["name"]
    if profile != VP:  # the block rows below are on the mainnet constants
        continue
    # Consensus: the block holding the transaction alone. Its coinbase claims
    # the subsidy plus the unburned half of the fee, and one atom more fails.
    fee, burn = int(vector["fee_paid_atoms"]), int(vector["token_burn_atoms"])
    payout = int(alone["coinbase_payout_atoms"])
    block, size, tokens = alone["block_cost_cu"], vector["size_bytes"], vector["token_outputs"]
    shape = (alone["coinbase_size_bytes"], alone["frame_prefix_bytes"])
    paid = block_line(VP, cu_state, cu_state.prev_work, block, block, payout, 0, *shape,
                      [OrdinaryTx(fee + 10**7, 10**7, size, tokens, 0)])
    assert paid is not None, vector["name"]
    assert str(paid.burned_fees) == alone["burned_fees_atoms"], vector["name"]
    assert (paid.required_underclaim, paid.actual_underclaim) == (0, 0), vector["name"]
    assert block_line(VP, cu_state, cu_state.prev_work, block, block, payout + 1, 0, *shape,
                      [OrdinaryTx(fee + 10**7, 10**7, size, tokens, 0)]) is None, vector["name"]
    # The same transaction paying only its token burn (nothing at all when it
    # has no token outputs) is still valid in a block: the relay fee is not a
    # block rule. The coinbase then claims the subsidy alone.
    least = block_line(VP, cu_state, cu_state.prev_work, block, block, paid.subsidy, 0, *shape,
                       [OrdinaryTx(burn + 10**7, 10**7, size, tokens, 0)])
    assert least is not None and least.total_fees == burn < fee, vector["name"]
    assert (least.burned_fees, least.required_underclaim, least.actual_underclaim) == (0, 0, 0)
    if burn:  # one atom below the token burn is the only fee a block refuses
        assert block_line(VP, cu_state, cu_state.prev_work, block, block, 0, 0, *shape,
                          [OrdinaryTx(burn - 1 + 10**7, 10**7, size, tokens, 0)]) is None
shared_rows = len(rows)

# Named consensus rows on the launch constants: blocks whose cost is far above
# E_min, at a quiet and at a loaded EMA, built only of transactions that pay
# nothing or next to nothing. Each is accepted with no required underclaim,
# and the coinbase claims the whole subsidy plus the unburned half of the fees.
named_parent = MonetaryState(R_0, T_G, W_G, E_MIN, GENESIS_ACC)
loaded_parent = MonetaryState(R_0, T_G, W_G, 1 << 50, GENESIS_ACC)
named = []
for parent in (named_parent, loaded_parent):
    subsidy = subsidy_index(parent, VP).subsidy
    zero_fee = OrdinaryTx(10**7, 10**7, 287, 0, 0)
    one_atom = OrdinaryTx(10**7 + 1, 10**7, 287, 0, 0)
    for cost, txs, fees in ((1_926, [zero_fee], 0),               # one free payment
                            (1 << 44, [zero_fee] * 3, 0),          # 1,024 E_min, all free
                            (1 << 44, [one_atom] * 250, 250),      # 1,024 E_min, 250 atoms of fees
                            ((1 << 64) - 1, [zero_fee], 0),        # the largest u64 cost
                            (1 << 64, [zero_fee], 0)):             # past it: only the EMA width decides
        claim = subsidy + fees // 2
        result = block_line(VP, parent, W_G, cost, cost, claim, 0, 103, 4, txs)
        if result is not None:
            assert (result.total_fees, result.required_underclaim, result.actual_underclaim) == (fees, 0, 0)
            assert block_line(VP, parent, W_G, cost, cost, claim + 1, 0, 103, 4, txs) is None
        named.append(result is not None)
# Every named block is valid except where the next EMA would not fit u64.
assert named[:4] == [True] * 4 and named[5:9] == [True] * 4, named
named_rows = len(rows) - shared_rows

rng = random.Random(0x05F33)
# Every block needs its dust limit, and more than half of these random states
# have none that fits 64 bits, so about one block in five is accepted. The
# rounds are enough for 300 of them.
for _ in range(3000):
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
    for _ in range(rng.randrange(0, 4)):
        size = rng.randrange(60, 5000)
        tokens = rng.choice((0, 0, 0, 1, 2))
        # Nothing, exactly the token burn, one atom less, or any amount.
        fee = rng.choice((0, unit * tokens, max(0, unit * tokens - 1),
                          rng.randrange(0, 1 << rng.choice((8, 16, 30, 50)))))
        out = rng.randrange(0, 1 << 40)
        txs.append(OrdinaryTx(out + fee, out, size, tokens, rng.randrange(0, out + 1)))
    enforce = rng.randrange(300, 1 << rng.choice((12, 20, 34, 36, 63, 70)))
    account = rng.randrange(0, enforce + 1)
    payout = rng.randrange(0, 1 << rng.choice((1, 8, 20, 40, 60)))
    block_line(p, parent, rng.randrange(1, 1 << rng.choice((8, 51, 128))), enforce, account,
               payout, rng.randrange(0, 2) * rng.randrange(0, payout + 1),
               rng.randrange(60, 400), rng.randrange(1, 12), txs)
    # A relay quote on each state.
    for tip in (parent, other):
        quote_line(p, tip, rng.randrange(0, 1 << rng.choice((12, 18, 30, 36, 64))),
                   rng.randrange(0, 4), rng.randrange(0, 1 << rng.choice((0, 1, 3, 8, 16))))

result = subprocess.run([sys.argv[1], "--fee-vectors"], input="\n".join(rows) + "\n",
                        text=True, capture_output=True, check=True)
actual = result.stdout.splitlines()
assert len(actual) == len(expected), (len(actual), len(expected), result.stderr)
for index, (got, want) in enumerate(zip(actual, expected)):
    if got != want:
        raise AssertionError(f"fee vector {index}: got {got!r}, want {want!r}; {rows[index]}")
randomized = list(zip(rows, expected))[shared_rows + named_rows:]
blocks = sum(row.startswith("block") and want != "ERR" for row, want in randomized)
quotes = sum(row.startswith("quote") and want != "ERR" for row, want in randomized)
refused = sum(row.startswith("block") and want == "ERR" for row, want in randomized)
assert blocks >= 300 and quotes >= 300 and refused >= 100, (
    f"too few randomized rows: {blocks} blocks and {quotes} quotes accepted, {refused} blocks refused")
print(f"{len(shared['vectors'])} shared fee vectors ({shared_rows} rows), {named_rows} named block rows "
      f"and {len(randomized)} randomized fee rows passed ({blocks} blocks and {quotes} quotes accepted)")
