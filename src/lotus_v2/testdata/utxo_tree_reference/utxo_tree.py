"""P02 `UtxoRoot`: the prefix-compressed binary tree and its proofs.

Entries are canonical Coin records (``coin.py``). A record starts with its
36-byte outpoint (`txid:h32 || output_index:u32`), from which its key is
derived. The model is scalar and recomputes subtrees; it is a specification
oracle, not a database.

Every hash argument is exactly 32 bytes. The node preimage is a fixed-width
concatenation, so a child of another width could be repartitioned with its
neighbour (``(L[:31], L[31:] + R)``) into the same preimage; widths are
checked wherever a hash is accepted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence

import blake3

from .coin import MAX_COIN_BYTES_WITH_STATE, decode_coin
from .encoding import DecodeError, Reader

TAG = b"Lotus/v2/utxo\0"
LEAF, EMPTY_DOMAIN, NODE = 0, 2, 3


def _h(payload: bytes) -> bytes:
    return blake3.blake3(TAG + payload).digest()


def _compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def outpoint_key(outpoint: bytes) -> bytes:
    if len(outpoint) != 36:
        raise ValueError("outpoint is 36 bytes")
    tail = int.from_bytes(outpoint[28:32], "little") ^ int.from_bytes(outpoint[32:36], "little")
    return outpoint[:28] + tail.to_bytes(4, "little")


def bit(key: bytes, d: int) -> int:
    return (key[d // 8] >> (d % 8)) & 1


def prefix(key: bytes, d: int) -> bytes:
    """Bits 0 .. d - 1 of `key`; bits d .. 255 zero."""
    value = int.from_bytes(key, "little") & ((1 << d) - 1)
    return value.to_bytes(32, "little")


EMPTY_ROOT = _h(bytes([EMPTY_DOMAIN]))


def _is_h32(value) -> bool:
    return isinstance(value, bytes) and len(value) == 32


def leaf_hash(record: bytes) -> bytes:
    """UtxoLeaf = H_utxo(00 || key || Bytes(Coin)) for a canonical Coin record."""
    decode_coin(record)
    key = outpoint_key(record[:36])
    return _h(bytes([LEAF]) + key + _compact_size(len(record)) + record)


def node_hash(d: int, p: bytes, left: bytes, right: bytes) -> bytes:
    if not 0 <= d < 256 or not all(_is_h32(x) for x in (p, left, right)):
        raise ValueError("node depth or hash width")
    if prefix(p, d) != p:
        raise ValueError("node prefix has a bit at or above its depth")
    return _node(d, p, left, right)


def _node(d: int, p: bytes, left: bytes, right: bytes) -> bytes:
    # Callers have checked the depth and every width.
    return _h(bytes([NODE]) + d.to_bytes(2, "little") + p + left + right)


def _keyed(records: Iterable[bytes]) -> list[tuple[bytes, bytes]]:
    rows = [(outpoint_key(r[:36]), r) for r in records]
    if len({k for k, _ in rows}) != len(rows):
        raise ValueError("duplicate key")
    return rows


def _split(rows: Sequence[tuple[bytes, bytes]]) -> int:
    """Lowest bit index at which the keys are not all equal."""
    first = int.from_bytes(rows[0][0], "little")
    diff = 0
    for key, _ in rows[1:]:
        diff |= first ^ int.from_bytes(key, "little")
    return (diff & -diff).bit_length() - 1


def _root(rows: Sequence[tuple[bytes, bytes]]) -> bytes:
    if not rows:
        return EMPTY_ROOT
    if len(rows) == 1:
        return leaf_hash(rows[0][1])
    d = _split(rows)
    left = [r for r in rows if not bit(r[0], d)]
    right = [r for r in rows if bit(r[0], d)]
    return node_hash(d, prefix(rows[0][0], d), _root(left), _root(right))


def root(records: Iterable[bytes]) -> bytes:
    return _root(_keyed(records))


@dataclass
class Proof:
    presence: int
    coin: Optional[bytes] = None
    node: Optional[tuple[int, bytes, bytes, bytes]] = None
    bitmap: int = 0
    siblings: list[bytes] = field(default_factory=list)  # Deepest first.


def prove(records: Iterable[bytes], query: bytes) -> Proof:
    query_key = outpoint_key(query)
    rows = _keyed(records)
    if not rows:
        return Proof(0)
    path: list[tuple[int, bytes]] = []
    while len(rows) > 1:
        d = _split(rows)
        left = [r for r in rows if not bit(r[0], d)]
        right = [r for r in rows if bit(r[0], d)]
        p = prefix(rows[0][0], d)
        if prefix(query_key, d) != p:
            proof = Proof(3, node=(d, p, _root(left), _root(right)))
            break
        near, far = (right, left) if bit(query_key, d) else (left, right)
        path.append((d, _root(far)))
        rows = near
    else:
        record = rows[0][1]
        proof = Proof(1 if record[:36] == query else 2, coin=record)
    for d, sibling in reversed(path):
        proof.bitmap |= 1 << d
        proof.siblings.append(sibling)
    return proof


def verify(query: bytes, proof: Proof, expected_root: bytes) -> bool:
    if not isinstance(query, bytes) or len(query) != 36 or not _is_h32(expected_root):
        return False
    query_key = outpoint_key(query)
    bitmap = proof.bitmap
    if not isinstance(bitmap, int) or not 0 <= bitmap < 1 << 256:
        return False
    depths = [d for d in range(255, -1, -1) if bitmap >> d & 1]
    if len(proof.siblings) != len(depths):
        return False
    if not all(_is_h32(s) for s in proof.siblings) or EMPTY_ROOT in proof.siblings:
        return False
    k = depths[0] + 1 if depths else 0
    if proof.presence == 0:
        if proof.coin is not None or proof.node is not None or bitmap:
            return False
        acc = EMPTY_ROOT
    elif proof.presence in (1, 2):
        if not isinstance(proof.coin, bytes) or proof.node is not None:
            return False
        try:
            outpoint = decode_coin(proof.coin).outpoint
        except (DecodeError, ValueError):
            return False
        if (outpoint == query) != (proof.presence == 1):
            return False
        if prefix(outpoint_key(outpoint), k) != prefix(query_key, k):
            return False
        acc = leaf_hash(proof.coin)
    elif proof.presence == 3:
        if proof.coin is not None or proof.node is None:
            return False
        if len(proof.node) != 4:
            return False
        d_t, p_t, l_t, r_t = proof.node
        if not isinstance(d_t, int) or not all(_is_h32(x) for x in (p_t, l_t, r_t)):
            return False
        if not k <= d_t < 256 or prefix(p_t, d_t) != p_t:
            return False
        if prefix(p_t, k) != prefix(query_key, k) or prefix(query_key, d_t) == p_t:
            return False
        if EMPTY_ROOT in (l_t, r_t):
            return False
        acc = _node(d_t, p_t, l_t, r_t)
    else:
        return False
    for d, sibling in zip(depths, proof.siblings):
        p = prefix(query_key, d)
        acc = _node(d, p, sibling, acc) if bit(query_key, d) else _node(d, p, acc, sibling)
    return acc == expected_root


def encode_proof(proof: Proof) -> bytes:
    """presence:u8 || [Bytes(Coin)] || [u16 d_t || P_t || l_t || r_t] || bitmap:32 || siblings."""
    out = bytes([proof.presence])
    if proof.presence in (1, 2):
        out += _compact_size(len(proof.coin)) + proof.coin
    elif proof.presence == 3:
        d_t, p_t, l_t, r_t = proof.node
        out += d_t.to_bytes(2, "little") + p_t + l_t + r_t
    return out + proof.bitmap.to_bytes(32, "little") + b"".join(proof.siblings)


def decode_proof(wire: bytes) -> Proof:
    """Parse one proof frame exactly; truncated, trailing or noncanonical bytes raise.

    Field-level checks (canonical Coin, shortest CompactSize, presence range,
    sibling count) happen here; the walk conditions are ``verify``'s.
    """
    r = Reader(wire)
    presence = r.integer(1)
    coin = node = None
    if presence in (1, 2):
        coin = r.bytes_field(max_length=MAX_COIN_BYTES_WITH_STATE)
        decode_coin(coin)
    elif presence == 3:
        depth = r.integer(2)
        if depth >= 256:
            raise DecodeError("terminal node depth")
        node = (depth, r.take(32), r.take(32), r.take(32))
    elif presence != 0:
        raise DecodeError("proof presence")
    bitmap = int.from_bytes(r.take(32), "little")
    siblings = [r.take(32) for _ in range(bin(bitmap).count("1"))]
    r.finish()
    return Proof(presence, coin, node, bitmap, siblings)
