#!/usr/bin/env python3
"""Check the daemon's P05 outer costs against the shared fee fixtures.

Usage: check_p05_cost.py TEST_EXE PATH_TO_FEE_VECTORS_JSON
Invocation prices come from the fixtures, including their assumed legacy
bridge charge. The daemon decodes transactions and resolved Coin outputs.
"""

import json
import subprocess
import sys
from pathlib import Path


def main(exe, fixture_path):
    vectors = json.loads(Path(fixture_path).read_text())["vectors"]
    rows = []
    expected = []
    for vector in vectors:
        block = vector["block_alone"]
        cost = vector["cost"]
        spends = [coin for coin in vector["spent_coins"] if coin["kind"] != "mint"]
        rows.append((vector["transaction_hex"], block["coinbase_hex"],
                     sum(cost["invocation_charges_cu"]), len(spends)))
        for coin in spends:
            rows.append((coin["outpoint_txid"], coin["outpoint_index"],
                         coin["coin_output_hex"], coin["coin_record_bytes"]))
        expected.append((vector["size_bytes"], cost["linear_cost_cu"],
                         block["coinbase_linear_cost_cu"],
                         block["own_cost_cu"] - block["coinbase_transaction_cost_cu"],
                         block["envelope_cost_cu"]))
    result = subprocess.run(
        [exe, "--vectors"], input="".join(" ".join(map(str, row)) + "\n" for row in rows),
        text=True, capture_output=True, check=True,
    )
    lines = result.stdout.splitlines()
    if len(lines) != len(vectors):
        raise ValueError(f"received {len(lines)} results for {len(vectors)} vectors")
    for vector, actual, wanted in zip(vectors, lines, expected):
        want = " ".join(map(str, wanted))
        if actual != want:
            raise ValueError(f"{vector['name']}: got {actual!r}, expected {want!r}")
    print(f"{len(vectors)} shared P05 outer cost vectors passed")


if __name__ == "__main__":
    main(*sys.argv[1:])
