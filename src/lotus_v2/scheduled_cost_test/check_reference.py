#!/usr/bin/env python3
"""Compare the native L(tx) of the launch networks with the Python reference.

Usage: check_reference.py NATIVE_RUNNER PATH_TO_lotus-v2-reference

L(tx) is 2 cost units per wire byte plus the static charge of every script
the transaction reveals, read from the transaction alone. Rows are the shared
fee vectors (vectors/fee_vectors.json: payments, token transfers and mints,
hash-locked claims and refunds, a legacy-bridge spend, a 256-in/256-out
batch), coinbases of several sizes, and witnesses that are not VM scripts.
For every vector the reference prices the transaction twice: from the
vector's recorded values, and again from the bytes alone with
`approved_cost`, which is what a node has.
"""
import json
import subprocess
import sys
from pathlib import Path

REF = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(REF))
from lotus_v2_reference import approved_cost as ac  # noqa: E402
from lotus_v2_reference.encoding import Output, Profile as OutputProfile  # noqa: E402
from lotus_v2_reference.signing import (  # noqa: E402
    Input, Transaction, TxProfile, Witness, decode_transaction, encode_transaction,
)

OUTPUT_PROFILE = OutputProfile(16, 16, 844, 8192)
TX_PROFILE = TxProfile(256, 256, 256, 10000, 65535, 8192, 64)
VM = ac.approved_vm_profile()


def price(tx):
    charges = ac.static_invocation_charges(tx, VM, OUTPUT_PROFILE)
    return sum(charges), ac.transaction_linear_cost(tx, TX_PROFILE, charges)


def row(tx):
    return encode_transaction(tx, TX_PROFILE).hex()


rows, expected, names = [], [], []
shared = json.loads((REF / "vectors" / "fee_vectors.json").read_text(encoding="utf-8"))
for vector in shared["vectors"]:
    tx = decode_transaction(bytes.fromhex(vector["transaction_hex"]), TX_PROFILE)
    recorded = (sum(vector["cost"]["invocation_charges_cu"]), vector["cost"]["linear_cost_cu"])
    derived = price(tx)
    assert derived == recorded, (vector["name"], vector["scenario"], derived, recorded)
    assert derived[1] == 2 * vector["size_bytes"] + derived[0]
    rows.append(row(tx))
    expected.append(recorded)
    names.append(f'{vector["name"]} / {vector["scenario"]}')


def output(k=0):
    return Output(0, 1000 + k, None, (bytes([k % 251]) * 32,), ((0,),))


# Coinbases: one input that spends nothing, with and without data, 1 to 256 outputs.
for outputs, data in ((1, None), (1, b"\x01" * 100), (2, b"x"), (16, None), (256, b"y" * 40)):
    tx = Transaction(0, (Input(bytes([7]) * 32, 1234, 0xFFFFFFFF, 2, coinbase_data=data),),
                     tuple(output(k) for k in range(outputs)))
    rows.append(row(tx))
    expected.append(price(tx))
    names.append(f"coinbase {outputs} outputs")

# Witnesses priced from the input alone: an empty script (one signature
# check), scripts the VM cannot charge (their bytes), a script with an
# unassigned opcode (its bytes), and reads of the spent coin (the element
# limit, with no coin given).
for label, script, arguments in (
        ("empty script", b"", (bytes(64), bytes(33))),
        ("truncated push", bytes.fromhex("20aabb"), ()),
        ("EMITLOG", bytes.fromhex("6c"), ()),
        ("unassigned opcode", bytes.fromhex("5e"), ()),
        ("UTXOOUTPUT", bytes.fromhex("00dc75"), ()),
        ("UTXOOUTPUT hashed", bytes.fromhex("00dcba75"), ()),
        ("UTXOPATH", bytes.fromhex("0000db75"), ()),
        ("OUTPUTRECORD", bytes.fromhex("00e775"), ())):
    tx = Transaction(0, (Input(bytes([5]) * 32, 0, 0xFFFFFFFF, 1, 0,
                               (Witness(script, (), tuple(arguments)),)),), (output(), output(1)))
    rows.append(row(tx))
    expected.append(price(tx))
    names.append(label)

# A row the native side must refuse: bytes that are not a transaction.
rows.append("00")
expected.append(None)
names.append("undecodable")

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
