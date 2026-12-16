#!/usr/bin/env python3
# Copyright (c) 2026 The Lotusia Stewardship
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for the split marker rules (ADR 004, rule 1) in dual-regime tests.

The wallet suite runs in two regimes: with the split marker rules active
(the gate in the past, e.g. forced via -secondkingsactivationtime) and
with them pending (default regtest params, the CI regime at merge time).
These helpers let a test behave correctly in both without weakening what
it verifies:

* ``append_split_marker`` appends the marker output to a raw transaction.
  The marker template is valid at every height — below the gate it is
  "just a transaction with an ordinary output" (consensus/split_marker.h),
  from the gate it satisfies the last-output requirement — so raw flows
  that must produce a VALID spend can append it unconditionally.
* ``append_split_marker_to_psbt`` does the same for a base64 PSBT before
  its inputs are signed (the marker must be covered by the signatures).
* ``is_marker_vout``/``money_vouts`` identify the marker in decoded output
  lists so shape/count assertions can account for it regime-agnostically.
* ``split_marker_active`` reports whether the rules are active for new
  transactions on a node, mirroring IsSecondKingsEnabled: the effective
  -secondkingsactivationtime (argv override, else the chain default
  1797886200, the mainnet 2nd Kings instant that regtest also defaults to)
  compared against the tip's median time past — the same instant the
  signing surfaces read (validation.cpp SeedChainAnchor).
* ``CHAIN_ANCHOR_REFUSAL`` is the pinned refusal string signing surfaces
  return for SIGHASH_NONE / SIGHASH_SINGLE while the rules are active.
"""

from .messages import CTransaction, CTxOut, FromHex, ToHex
from .script import CScript

# The marker template from ADR 004 (consensus/split_marker.h).
MARKER_SCRIPT_HEX = "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac"
MARKER_SCRIPT = CScript(bytes.fromhex(MARKER_SCRIPT_HEX))
MARKER_VALUE = -2

# The pinned refusal string (rpc_signrawtransaction / chain_anchor rule).
CHAIN_ANCHOR_REFUSAL = (
    "SIGHASH_NONE and SIGHASH_SINGLE are refused by the chain anchor "
    "rule: signatures must use SIGHASH_ALL while the split marker rules "
    "are active")

# chainparams: the mainnet 2nd Kings instant; regtest defaults to it too.
DEFAULT_ACTIVATION_TIME = 1797886200


def _marker_txout():
    return CTxOut(nValue=MARKER_VALUE, scriptPubKey=MARKER_SCRIPT)


def append_split_marker(hex_tx):
    """Return hex_tx with the split marker output appended as the last
    output (unsigned; sign afterwards)."""
    tx = FromHex(CTransaction(), hex_tx)
    tx.vout.append(_marker_txout())
    tx.rehash()
    return ToHex(tx)


def _read_compactsize(raw, pos):
    n = raw[pos]
    pos += 1
    if n < 253:
        return n, pos
    if n == 253:
        return int.from_bytes(raw[pos:pos + 2], "little"), pos + 2
    if n == 254:
        return int.from_bytes(raw[pos:pos + 4], "little"), pos + 4
    return int.from_bytes(raw[pos:pos + 8], "little"), pos + 8


def _write_compactsize(n):
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def append_split_marker_to_psbt(psbt_b64):
    """Return a base64 PSBT with the split marker output appended to its
    unsigned transaction and an empty section for the new output.

    BIP 174 layout: magic, global key-value pairs, 0x00 separator, per-input
    sections, per-output sections (each closed by its own 0x00). The unsigned
    transaction is the global entry under the single-byte key 0x00. The
    marker must be added before signing: SIGHASH_ALL commits to all outputs.
    """
    import base64

    raw = bytearray(base64.b64decode(psbt_b64))
    if bytes(raw[:5]) != b"psbt\xff":
        raise ValueError("not a PSBT")
    out = bytearray(raw[:5])
    pos = 5
    while True:
        keylen, pos = _read_compactsize(raw, pos)
        if keylen == 0:
            # separator closing the global section
            out += b"\x00"
            break
        key = bytes(raw[pos:pos + keylen])
        pos += keylen
        vallen, pos = _read_compactsize(raw, pos)
        value = bytes(raw[pos:pos + vallen])
        pos += vallen
        if key == b"\x00":
            # The global unsigned tx: serialize legacy (BIP 174 requires no
            # witness data here), append the marker, re-serialize.
            tx = FromHex(CTransaction(), value.hex())
            tx.vout.append(_marker_txout())
            tx.rehash()
            value = bytes.fromhex(ToHex(tx))
        out += _write_compactsize(len(key)) + key
        out += _write_compactsize(len(value)) + value
    # Everything after the global separator is the per-input and per-output
    # sections verbatim; append one empty section for the new output.
    out += raw[pos:]
    out += b"\x00"
    return base64.b64encode(bytes(out)).decode()


def is_marker_vout(decoded_vout):
    """True if a decoded (decoderawtransaction/decodepsbt/getrawtransaction
    verbose) vout entry is the split marker output."""
    return decoded_vout["scriptPubKey"]["hex"] == MARKER_SCRIPT_HEX


def money_vouts(decoded_tx):
    """The decoded transaction's outputs excluding the split marker."""
    return [vout for vout in decoded_tx["vout"] if not is_marker_vout(vout)]


def split_marker_active(node):
    """Whether the split marker rules are active for new transactions on
    this node — mirrors IsSecondKingsEnabled: the effective
    -secondkingsactivationtime compared against the tip's median time past
    (the same instant SeedChainAnchor feeds the signing surfaces)."""
    activation = DEFAULT_ACTIVATION_TIME
    if node.process is not None and node.process.args is not None:
        for arg in node.process.args:
            if arg.startswith("-secondkingsactivationtime="):
                activation = int(arg.split("=", 1)[1])
                break
    mediantime = node.getblockheader(node.getbestblockhash())["mediantime"]
    return mediantime >= activation
