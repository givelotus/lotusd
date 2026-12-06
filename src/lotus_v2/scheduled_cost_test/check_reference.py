#!/usr/bin/env python3
"""Compare the native L(tx) with the Python reference, approved P05 schedule.

Usage: check_reference.py NATIVE_RUNNER PATH_TO_lotus-v2-reference

Rows are the shared fee vectors (vectors/fee_vectors.json: payments, token
transfers and mints, hash-locked claims and refunds, a legacy-bridge spend, a
256-in/256-out batch) and coinbases of several sizes. For every row the
reference prices the transaction twice: from the vector's recorded values,
and again from the bytes alone with `approved_cost`, which is what a node has.
"""
import json
import subprocess
import sys
from pathlib import Path

REF = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(REF))
from lotus_v2_reference import approved_cost as ac  # noqa: E402
from lotus_v2_reference.encoding import Output, Profile as OutputProfile  # noqa: E402
from lotus_v2_reference.legacy import decode_coin_output, encode_coin_output  # noqa: E402
from lotus_v2_reference.signing import (  # noqa: E402
    Input, Transaction, TxProfile, decode_transaction, encode_transaction,
)

OUTPUT_PROFILE = OutputProfile(16, 16, 844, 8192)
TX_PROFILE = TxProfile(256, 256, 256, 10000, 65535, 8192, 64)
VM = ac.approved_vm_profile()


def price(tx, resolved):
    charges = ac.static_invocation_charges(tx, resolved, VM, OUTPUT_PROFILE)
    return sum(charges), ac.transaction_linear_cost(tx, TX_PROFILE, resolved, charges)


def row(tx, resolved):
    coins = ["-" if coin is None else encode_coin_output(coin).hex() for coin in resolved]
    return " ".join([encode_transaction(tx, TX_PROFILE).hex(), str(len(coins)), *coins])


rows, expected, names = [], [], []
shared = json.loads((REF / "vectors" / "fee_vectors.json").read_text(encoding="utf-8"))
for vector in shared["vectors"]:
    tx = decode_transaction(bytes.fromhex(vector["transaction_hex"]), TX_PROFILE)
    resolved = [None] * len(tx.inputs)
    for coin in vector["spent_coins"]:
        if coin["kind"] != "mint":
            resolved[coin["input"]] = decode_coin_output(bytes.fromhex(coin["coin_output_hex"]))
    recorded = (sum(vector["cost"]["invocation_charges_cu"]), vector["cost"]["linear_cost_cu"])
    derived = price(tx, resolved)
    assert derived == recorded, (vector["name"], vector["scenario"], derived, recorded)
    rows.append(row(tx, resolved))
    expected.append(recorded)
    names.append(f'{vector["name"]} / {vector["scenario"]}')

# Coinbases: one input that spends nothing, with and without data, 1 to 256 outputs.
for outputs, data in ((1, None), (1, b"\x01" * 100), (2, b"x"), (16, None), (256, b"y" * 40)):
    tx = Transaction(0, (Input(bytes([7]) * 32, 1234, 0xFFFFFFFF, 2, coinbase_data=data),),
                     tuple(Output(0, 1000 + k, None, (bytes([k % 251]) * 32,), ((0,),))
                           for k in range(outputs)))
    rows.append(row(tx, [None]))
    expected.append(price(tx, [None]))
    names.append(f"coinbase {outputs} outputs")

# A row the native side must refuse: a spend with no resolved coin.
bad = shared["vectors"][0]
rows.append(f'{bad["transaction_hex"]} 1 -')
expected.append(None)
names.append("unresolved spend")

result = subprocess.run([sys.argv[1]], input="\n".join(rows) + "\n", text=True,
                        capture_output=True, check=True)
actual = result.stdout.split("\n")[:-1]
assert len(actual) == len(rows), (len(actual), len(rows))
for name, want, got in zip(names, expected, actual, strict=True):
    have = None if got == "ERR" else tuple(map(int, got.split()))
    if have != want:
        raise SystemExit(f"{name}: Python {want}, native {got}")
kinds = len({v["transaction_kind"] for v in shared["vectors"]})
print(f"{len(rows)} Python/native transaction costs agree "
      f"({len(shared['vectors'])} shared vectors of {kinds} kinds)")
