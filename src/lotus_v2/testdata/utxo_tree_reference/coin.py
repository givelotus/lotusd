"""P02 canonical `Coin` records: the bytes a `UtxoLeaf` hashes.

    Coin = txid:h32 || output_index:u32 || Bytes(Output)
           || creation_height:u64 || creation_parent_mtp:u64 || coinbase:u8
           || encoding_version:u8 (= 2) || fee_per_output:u64
           || expiration_height:u64

`Bytes(x)` is the shortest CompactSize of `len(x)` followed by `x`. The
version byte and the lifespan provenance are always present. A record is
canonical only if it re-encodes to itself: the output is a well-formed
spendable output, `coinbase` is 0 or 1, and `expiration_height` is nonzero.
Block connection sets `expiration_height` from the coin's other fields when
it creates the coin (``expiration_height`` below); a decoder does not
recompute it, since the lifespan depends on the network's minimum. A record
received with a proof is authenticated by its leaf.
"""

from __future__ import annotations

from dataclasses import dataclass

from .encoding import DecodeError, Output, Profile, Reader, decode_output, encode_compact_size, encode_output

COIN_ENCODING_VERSION = 2
UTXO_MIN_LIFESPAN_BLOCKS = 131400
UTXO_MAX_LIFESPAN_BLOCKS = 21024000
UTXO_RENT_ATOMS_PER_BLOCK = 1
U64_MAX = (1 << 64) - 1
OUTPUT_PROFILE = Profile(16, 16, 844, 8192)
# P05's native coin bounds (MAX_NATIVE_COIN_BYTES in sparse_state.h): 917,
# and 885 without a state root. P02's MAX_COIN_BYTES (10,085) also covers
# coins holding a legacy output, which this reference does not encode.
MAX_NATIVE_STATELESS_COIN_BYTES = 885
MAX_NATIVE_COIN_BYTES = 917


def fee_per_output(fee: int, spendable_outputs: int) -> int:
    """A transaction's fee divided evenly among its spendable outputs."""
    return 0 if spendable_outputs == 0 else fee // spendable_outputs


def expiration_height(creation_height: int, coinbase: bool, fee_share: int) -> int:
    if coinbase:
        lifespan = UTXO_MAX_LIFESPAN_BLOCKS
    else:
        lifespan = min(UTXO_MAX_LIFESPAN_BLOCKS,
                       UTXO_MIN_LIFESPAN_BLOCKS + fee_share // UTXO_RENT_ATOMS_PER_BLOCK)
    return min(U64_MAX, creation_height + lifespan)


@dataclass(frozen=True)
class CoinRecord:
    txid: bytes
    output_index: int
    output: Output
    creation_height: int
    creation_parent_mtp: int
    coinbase: bool
    fee_per_output: int
    expiration: int = 0  # 0: the lifespan rule's value for these fields.

    @property
    def outpoint(self) -> bytes:
        return self.txid + self.output_index.to_bytes(4, "little")

    @property
    def expiration_height(self) -> int:
        if self.expiration:
            return self.expiration
        return expiration_height(self.creation_height, self.coinbase, self.fee_per_output)

    def encode(self) -> bytes:
        if len(self.txid) != 32 or not 0 <= self.output_index <= 0xFFFFFFFF:
            raise ValueError("coin outpoint")
        for value in (self.creation_height, self.creation_parent_mtp, self.fee_per_output):
            if not 0 <= value <= U64_MAX:
                raise ValueError("coin field width")
        if self.output.flags & 2:
            raise ValueError("burn outputs never enter the UTXO map")
        output = encode_output(self.output, OUTPUT_PROFILE)
        record = (
            self.outpoint
            + encode_compact_size(len(output)) + output
            + self.creation_height.to_bytes(8, "little")
            + self.creation_parent_mtp.to_bytes(8, "little")
            + bytes([1 if self.coinbase else 0])
            + bytes([COIN_ENCODING_VERSION])
            + self.fee_per_output.to_bytes(8, "little")
            + self.expiration_height.to_bytes(8, "little")
        )
        if len(record) > (MAX_NATIVE_COIN_BYTES if self.output.flags & 4 else MAX_NATIVE_STATELESS_COIN_BYTES):
            raise ValueError("coin encoding exceeds MAX_NATIVE_COIN_BYTES")
        return record


def decode_coin(raw: bytes) -> CoinRecord:
    """Parse one canonical Coin record; anything else raises DecodeError."""
    r = Reader(raw)
    txid = r.take(32)
    index = r.integer(4)
    output = decode_output(r.bytes_field(max_length=OUTPUT_PROFILE.max_output_bytes), OUTPUT_PROFILE)
    height, mtp = r.integer(8), r.integer(8)
    coinbase = r.integer(1)
    if coinbase > 1:
        raise DecodeError("coinbase flag")
    if r.integer(1) != COIN_ENCODING_VERSION:
        raise DecodeError("coin encoding version")
    fee = r.integer(8)
    expiry = r.integer(8)
    r.finish()
    if output.flags & 2:
        raise DecodeError("burn coin")
    if expiry == 0:
        raise DecodeError("zero expiration height")
    coin = CoinRecord(txid, index, output, height, mtp, coinbase == 1, fee, expiry)
    if coin.encode() != raw:
        raise DecodeError("noncanonical coin")
    return coin
