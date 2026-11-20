#!/usr/bin/env python3
"""Regenerate reorg fixture after authenticated Coin-v2 provenance changes.

Requires blake3==1.0.11 and the frozen Python reference at the manifest's reference_revision.
Export tools/lotus-v2-reference from that Git revision to a separate directory;
pass the exported tools/lotus-v2-reference directory with --reference. Every
module hash is checked against the immutable input manifest. The adapter below
adds only Coin encoding/version/fee-lifetime provenance; it never calls C++.
All valid bodies pass the independent VM, monetary, ASERT, PoW, and full-connect
engine. The invalid spend remains unresolved; its child retains a bad ancestor.

Each block's own coinbase coins enter the UTXO set one block later (C17), and
every post-genesis state root commits the header history root (C26). Both are
carried per block from the reference's connect result.
"""

import argparse
import dataclasses
import hashlib
import json
import pathlib
import re
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--reference", type=pathlib.Path, required=True)
parser.add_argument(
    "--input",
    type=pathlib.Path,
    default=pathlib.Path(__file__).with_name("testdata")
    / "reorg_recovery_coin_v2_input.json",
)
parser.add_argument("--output", type=pathlib.Path, required=True)
parser.add_argument("--check-cpp", type=pathlib.Path)
args = parser.parse_args()
assert (
    hashlib.sha256(args.input.read_bytes()).hexdigest()
    == "8bc8713245c2d0bcd883fb1ed22383ed8ae3a7685a5b3afb60370c52fe47e6e6"
)
manifest = json.loads(args.input.read_text())
for name, expected in manifest["reference_files"].items():
    assert (
        hashlib.sha256((args.reference / name).read_bytes()).hexdigest() == expected
    ), name
sys.path.insert(0, str(args.reference.resolve()))
import blake3

assert blake3.__version__ == "1.0.11"
from lotus_v2_reference import block as b, block_cost as bc
from lotus_v2_reference.signing import TxProfile, identity_digests, encode_transaction
from lotus_v2_reference.block_wire import (
    decode_block_wire,
    encode_block_wire,
    complete_transaction_root,
)
from lotus_v2_reference.block_seal import parse_header, block_id
from lotus_v2_reference.header_context import HeaderChainProfile, parent_median_time
from lotus_v2_reference.asert import compact_decode
from lotus_v2_reference.monetary import Profile, MonetaryState, advance, block_cost
from lotus_v2_reference.encoding import encode_compact_size
from lotus_v2_reference.vm import VMProfile, ASSIGNED

# The vendored files are byte-for-byte copies of the reference's
# lotus_v2_reference/utxo_tree.py and coin.py (sha256 pinned below), loaded
# into the reference package so their relative imports resolve there.
import importlib.util

HERE = pathlib.Path(__file__).with_name("testdata") / "utxo_tree_reference"
VENDORED = {
    "coin.py": "1c3ff9534b305bc1c69c3e85a4b87249cc789d36e6b763d4b3c74bcbae129191",
    "utxo_tree.py": "4890e61339233f4747369acd25bb5ca5a763aa94a1704501140e8edd7cdd13c5",
}
for name, digest in VENDORED.items():
    assert hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name


def _load(module: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location("lotus_v2_reference." + module, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_load("coin", HERE / "coin.py")
utxo_tree = _load("utxo_tree", HERE / "utxo_tree.py")

# The shared C vectors (P02; test_sparse_state.cpp, tests/test_utxo_*.py).
from lotus_v2_reference.coin import CoinRecord
from lotus_v2_reference.encoding import Output

_out = Output(0, 1000, None, (b"\x11" * 32,), ((0,),))
_mk = lambda i, **kw: CoinRecord(bytes(range(32)), i, _out, 7, 1234, kw.get("cb", True), kw.get("fee", 0)).encode()
assert utxo_tree.root([_mk(0), _mk(48), _mk(1)]).hex() == \
    "10cacfc00bcc3e3e3fce5f6cfac823b2a2aac5c5100907fd10d050ae49038fe2"
assert utxo_tree.leaf_hash(_mk(5, cb=False, fee=250000)).hex() == \
    "2fd68aeaeea74d4a0be91d2efc702dcf69e0a008e358c04a635ca19115f144b3"
_forty = [CoinRecord(bytes([i, 0x5A]) + bytes(30), 0, Output(0, 1000 + i, None, (b"\x11" * 32,), ((0,),)),
                     7, 1234, True, 0).encode() for i in range(40)]
assert utxo_tree.root(_forty).hex() == \
    "ae0b64b01c51be326ab018f8f8c86d7713c6e4b554a4917d3b13ef1e88354f22"

b.utxo_root = lambda coins: utxo_tree.root(c.encode() for c in coins.values())
b.empty_utxo_root = lambda: utxo_tree.EMPTY_ROOT


pat = r'\{"([a-z0-9-]+)",\s*"([0-9a-f]*)",\s*"([0-9a-f]*)",\s*"([0-9a-f]*)",\s*"([0-9a-f]*)",\s*\{([^}]*)\}\}'
rows = manifest["original_vectors"]
genesis = parse_header(bytes.fromhex(manifest["genesis_wire"])[:134])
initial_money = MonetaryState.from_bytes(bytes.fromhex(manifest["initial_monetary"]))
chain = bytes.fromhex(manifest["chain_id"])
TX = TxProfile(*manifest["transaction_profile"])
MP = Profile(*manifest["monetary_profile"])
COST = bc.BlockCostProfile(*manifest["cost_profile"])
HP = HeaderChainProfile(chain, *manifest["header_profile"])
coeff = manifest["opcode_costs"]
VM = VMProfile(
    8192,
    64,
    8192,
    256,
    256,
    1048576,
    64,
    100000000,
    1,
    {
        op: (
            lambda operands, results, c=coeff[op]: c[0]
            + c[1] * sum(operands)
            + c[2] * sum(results)
        )
        for op in ASSIGNED
    },
)
fees = {}
BaseCoin = b.Coin


@dataclasses.dataclass(frozen=True)
class CoinV2(BaseCoin):
    fee_per_output: int = 0

    @property
    def expiration_height(self):
        lifespan = (
            21024000 if self.coinbase else min(21024000, 131400 + self.fee_per_output)
        )
        return min((1 << 64) - 1, self.creation_height + lifespan)

    def encode(self):
        raw = super().encode()
        expiry = self.expiration_height
        return (
            raw
            + bytes([2])
            + self.fee_per_output.to_bytes(8, "little")
            + expiry.to_bytes(8, "little")
        )


def make_coin(*args, **kw):
    c = CoinV2(*args, **kw)
    return dataclasses.replace(c, fee_per_output=fees.get(c.tx_id, 0))


b.Coin = bc.Coin = make_coin
from lotus_v2_reference.header_history import HeaderHistoryFrontier

start = (genesis, initial_money, {}, [genesis], HeaderHistoryFrontier(chain), ())
states = {block_id(chain, genesis): start}
ids = {block_id(chain, genesis): block_id(chain, genesis)}
txids = {}
stateroots = {}
result = []
for row in rows:
    old = decode_block_wire(bytes.fromhex(row["wire"]), TX, chain)
    oldparent = old.header.prev_id
    newparent = ids[oldparent]
    valid = bool(row["coins"])
    parent, money, coins, history, frontier, pending = (
        states[oldparent] if oldparent in states else (None,) * 6
    )
    txs = []
    oldtxs = old.transactions
    for tx in oldtxs:
        nt = dataclasses.replace(
            tx,
            inputs=tuple(
                dataclasses.replace(
                    i,
                    prev_txid=ids.get(i.prev_txid, txids.get(i.prev_txid, i.prev_txid)),
                )
                for i in tx.inputs
            ),
        )
        txs.append(nt)
        txids[identity_digests(tx, TX, chain).txid] = identity_digests(
            nt, TX, chain
        ).txid
    header = dataclasses.replace(
        old.header,
        prev_id=newparent,
        tx_root=complete_transaction_root(tuple(txs), TX, chain),
        nonce=0,
    )
    if valid:
        ctx = b.Parent(
            chain, parent.height, parent.time, parent.state_root, money, parent, frontier
        )
        height = header.height
        mtp = parent_median_time(HP, parent, history)
        staged = dict(coins)
        for c in pending:  # the parent's coinbase coins, created at height - 1
            staged[c.key()] = c
        accounted = []
        linear = []
        for n, tx in enumerate(txs):
            spent = []
            invocation = 0
            fee = 0
            if n:
                rec, invocation, spent = b._complete_ordinary(
                    tx,
                    ctx,
                    staged,
                    MP,
                    height=height,
                    mtp=mtp,
                    maturity=2,
                    vm_profile=VM,
                    tx_profile=TX,
                    block_cap=(1 << 128) - 1,
                )
                accounted.append(rec)
                fee = sum(c.value for c in spent) - sum(o.value for o in tx.outputs)
            tid = identity_digests(tx, TX, chain).txid
            fees[tid] = fee // sum(not o.flags & 2 for o in tx.outputs)
            linear.append(
                bc.authenticated_transaction_costs(
                    tx, TX, staged, height, mtp, invocation, COST
                ).account_linear
            )
            for c in spent:
                del staged[c.key()]
            for j, out in enumerate(tx.outputs):
                if not out.flags & 2 and n:  # coinbase coins wait for height + 1
                    c = make_coin(
                        tid, j, out.value, out.branches[0], height, mtp, False, out
                    )
                    staged[c.key()] = c
        frames = sum(
            len(encode_compact_size(len(encode_transaction(t, TX)))) for t in txs
        )
        envelope = bc.authenticated_envelope_cost(frames, len(txs), COST)
        cost = block_cost(envelope, tuple(linear), MP)
        transition = advance(
            MP,
            money,
            work=(1 << 256) // (compact_decode(header.bits, HP.pow_limit) + 1),
            transactions=tuple(accounted),
            coinbase_native_outputs=sum(o.value for o in txs[0].outputs),
            coinbase_native_burn=0,
            coinbase_bytes=len(encode_transaction(txs[0], TX)),
            tx_frame_prefix_bytes=frames,
            account_block_cost=cost,
            enforce_block_cost=cost,
        )
        root = b.utxo_root(staged)
        history_root = frontier.append(block_id(chain, parent)).root()
        state = b.state_root(chain, height, root, transition.state, history_root)
        header = dataclasses.replace(header, state_root=state)
        stateroots[old.header.state_root] = state
    else:
        header = dataclasses.replace(
            header, state_root=stateroots[old.header.state_root]
        )
    for nonce in range(1000000):
        header = dataclasses.replace(header, nonce=nonce)
        if int.from_bytes(block_id(chain, header), "little") <= compact_decode(
            header.bits, HP.pow_limit
        ):
            break
    else:
        raise ValueError("nonce exhausted")
    wire = encode_block_wire(header, tuple(txs), TX)
    bid = block_id(chain, header)
    ids[bytes.fromhex(row["id"])] = bid
    if valid:
        actual = dict(coins)
        connected = b.connect_complete_block(
            wire,
            ctx,
            history,
            HP,
            actual,
            money,
            MP,
            COST,
            tx_profile=TX,
            vm_profile=VM,
            block_cap=(1 << 128) - 1,
            coinbase_maturity=2,
            parent_coinbase=pending,
        )
        assert connected.utxo_root == root
        nm = MonetaryState.from_bytes(connected.monetary_bytes)
        states[bytes.fromhex(row["id"])] = (
            header,
            nm,
            actual,
            [header, *history][:11],
            connected.frontier,
            connected.pending_coinbase,
        )
        out = dict(
            name=row["name"],
            wire=wire.hex(),
            id=bid.hex(),
            root=root.hex(),
            # MonetaryState(h): the 56-byte core and, from h = 1, the history root.
            monetary=b.monetary_record(height, nm, connected.history_root).hex(),
            coins=[c.encode().hex() for c in actual.values()],
        )
    else:
        if parent is not None:
            before = dict(coins)
            try:
                b.connect_complete_block(
                    wire,
                    b.Parent(
                        chain,
                        parent.height,
                        parent.time,
                        parent.state_root,
                        money,
                        parent,
                        frontier,
                    ),
                    history,
                    HP,
                    before,
                    money,
                    MP,
                    COST,
                    tx_profile=TX,
                    vm_profile=VM,
                    block_cap=(1 << 128) - 1,
                    coinbase_maturity=2,
                    parent_coinbase=pending,
                )
            except ValueError as exc:
                assert str(exc) == "unresolved spend", str(exc)
            else:
                raise AssertionError("invalid spend accepted by reference")
            assert before == coins, "invalid connect mutated parent coins"
        out = dict(
            name=row["name"],
            wire=wire.hex(),
            id=bid.hex(),
            root="",
            monetary="",
            coins=[],
        )
    result.append(out)
    print(
        row["name"],
        "reference_validated" if valid else "negative_body_preserved",
        file=sys.stderr,
    )
args.output.write_text(json.dumps(result, indent=2) + "\n")
if args.check_cpp:
    actual = [
        dict(
            name=n,
            wire=w,
            id=i,
            root=r,
            monetary=m,
            coins=re.findall(r"\"([0-9a-f]+)\"", cs),
        )
        for n, w, i, r, m, cs in re.findall(pat, args.check_cpp.read_text())
    ]
    assert actual == result, "C++ pinned vectors differ from independent reference"
    print("all 16 C++ vectors exactly match independent generation", file=sys.stderr)
