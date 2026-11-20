# Copyright (c) 2015-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Utilities for manipulating blocks and transactions."""

import struct
import time
import unittest
from decimal import Decimal
from typing import Optional, Union

from .currency import RpcCurrency
from .key import ECKey
from .messages import (
    XEC,
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    FromHex,
    ToHex,
    ser_compact_size,
)
from .script import (
    OP_1,
    OP_CHECKSIG,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_RETURN,
    OP_TRUE,
    CScript,
    CScriptNum,
    CScriptOp,
)
from .txtools import pad_tx, sign_input
from .util import assert_equal, satoshi_round

# Genesis block data (regtest)
TIME_GENESIS_BLOCK = 1296688602
GENESIS_BLOCK_HASH = "fe7a9139937396ffbc37b1fdf51b58a37460d23c1dce73dc6f0a1fd031af7419"
GENESIS_BLOCK_HEADER = "0000000000000000000000000000000000000000000000000000000000000000ffff7f20dae5494d00000200000000000000020000003e0100000000000000000000000000006b15cfe4630e9efc6c2bfcbc584c1f1a635a69500204fc4d3293bd11a1ed6bd859f93977bc549d8581018c8d1ad2b89c0b460f15e6da026ea804d4ba0038c1b3"
GENESIS_CB_TXID = "78ed0987fc96a13401dfc646adc9c6747a772055f37ace7a8e0645b13a22a786"
GENESIS_CB_PK = (
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38"
    "c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
)
GENESIS_CB_SCRIPT_PUBKEY = CScript.fromhex(f"41{GENESIS_CB_PK}ac")
GENESIS_CB_SCRIPT_SIG = CScript(
    b"\x04\xff\xff\x00\x1d\x01\x04EThe Times 03/Jan/2009 Chancellor on brink of "
    b"second bailout for banks"
)

MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60

# Coinbase transaction outputs can only be spent after this number of new blocks
# (network rule)
COINBASE_MATURITY = 100

MIN_BLOCKS_TO_KEEP = 288


def prepare_block(block: CBlock) -> CBlock:
    block.hashMerkleRoot = block.calc_merkle_root()
    block.update_size()
    block.solve()
    return block


def create_block(
    hashprev: Optional[int] = None,
    coinbase: Optional[CTransaction] = None,
    ntime: Optional[int] = None,
    *,
    version: Optional[int] = None,
    tmpl: Optional[dict] = None,
    txlist: Optional[list] = None,
    height: Optional[int] = None,
) -> CBlock:
    """Create a block (with regtest difficulty)."""
    block = CBlock()
    if tmpl is None:
        tmpl = {}
    raw_v = version if version is not None else tmpl.get("version", 2)
    block.nHeaderVersion = 2 if raw_v in (4, 5, 0x20000000) else raw_v
    block.nTime = ntime or tmpl.get("curtime", int(time.time() + 600))
    block.hashPrevBlock = hashprev or int(tmpl["previousblockhash"], 0x10)
    if tmpl.get("bits") is not None:
        block.nBits = struct.unpack(">I", bytes.fromhex(tmpl["bits"]))[0]
    else:
        # difficulty retargeting is disabled in REGTEST chainparams
        block.nBits = 0x207FFFFF
    cb = coinbase or create_coinbase(height=tmpl["height"])
    block.vtx.append(cb)
    if height is not None:
        block.nHeight = height
    elif getattr(cb, "_height", None) is not None:
        block.nHeight = cb._height
    elif "height" in tmpl:
        block.nHeight = int(tmpl["height"])
    if txlist:
        block.vtx.extend(txlist)
        make_conform_to_ctor(block)
    fit_coinbase(block)
    block.hashMerkleRoot = block.calc_merkle_root()
    block.update_size()
    return block


def make_conform_to_ctor(block: CBlock):
    # The node orders transactions by TxID read as a little-endian number.
    block.vtx = [block.vtx[0]] + sorted(
        block.vtx[1:], key=lambda tx: bytes.fromhex(tx.txid_hex)[::-1]
    )


def script_BIP34_coinbase_height(height: int) -> CScript:
    if height <= 16:
        res = CScriptOp.encode_op_n(height)
        # Append dummy to increase scriptSig size above 2
        # (see bad-cb-length consensus rule)
        return CScript([res, OP_1])
    return CScript([CScriptNum(height)])


def get_block_subsidy(height: int) -> int:
    """The regtest block subsidy in atoms (GetBlockSubsidy): a flat 5,000 XPI
    tail at every height, with no bootstrap reserve."""
    return 5000 * XEC


# The regtest variant of the development profile (network_profile.h).
REGTEST_MIN_FEE_PER_KB = 1000
REGTEST_TX_KNEE_SHIFT = 18
REGTEST_EMA_MIN = 65536
REGTEST_LINEAR_SHIFT = 64
REGTEST_QUAD_SHIFT = 32


def byte_fee(nbytes: int) -> int:
    """MIN_FEE_PER_KB applied to a byte count, rounded up."""
    return (nbytes * REGTEST_MIN_FEE_PER_KB + 999) // 1000


def required_underclaim(
    block: CBlock, *, ema: int = REGTEST_EMA_MIN, burned_fees: int = 0
) -> int:
    """The part of its entitlement a block's coinbase must leave unclaimed:
    max(K, R - burned fees). K is the byte fee of the coinbase, the header, the
    transaction count and every frame prefix. R is the block's required burn
    from its cost (the regtest cost stand-ins) and the parent's EMA, which is
    the floor E_min unless a test has filled blocks."""
    raws = [tx.serialize() for tx in block.vtx]
    prefixes = sum(len(ser_compact_size(len(raw))) for raw in raws)
    k = byte_fee(len(raws[0]) + 134 + 4 + prefixes)
    cost = 138 + 64 * len(raws)
    for tx, raw in zip(block.vtx, raws):
        linear = len(raw) + 64 * (len(tx.vin) + len(tx.vout))
        cost += linear + ((linear * linear) >> REGTEST_TX_KNEE_SHIFT)
    r = ((cost * max(ema, REGTEST_EMA_MIN)) >> REGTEST_LINEAR_SHIFT) + (
        (cost * cost) >> REGTEST_QUAD_SHIFT
    )
    return max(k, r - burned_fees)


def coinbase_claim(block: CBlock, height: int) -> int:
    """The most a coinbase claiming no fees may pay in this block."""
    return get_block_subsidy(height) - required_underclaim(block)


def fit_coinbase(block: CBlock):
    """Give a framework coinbase (create_coinbase without nValue) the subsidy
    less the block's required underclaim. Run it once the block's transactions
    are final; CBlock.solve does. A value the test has changed since is left
    alone, and a merkle root that matched the old coinbase is recomputed."""
    if not block.vtx:
        return
    coinbase = block.vtx[0]
    if (
        getattr(coinbase, "_fit_value", None) is None
        or not coinbase.vout
        or coinbase.vout[0].nValue != coinbase._fit_value
    ):
        return
    root_was_current = block.hashMerkleRoot == block.calc_merkle_root()
    others = sum(out.nValue for out in coinbase.vout[1:])
    coinbase.vout[0].nValue = coinbase_claim(block, coinbase._height) - others
    coinbase._fit_value = coinbase.vout[0].nValue
    if root_was_current:
        block.hashMerkleRoot = block.calc_merkle_root()


def coinbase_reward(node, block=None) -> Decimal:
    """What a block's coinbase claims, in XPI, as the node reports it: the
    subsidy and fee share less the block's required underclaim. `block` is a
    height or a block hash; the default is the tip."""
    if block is None:
        block = node.getbestblockhash()
    elif isinstance(block, int):
        block = node.getblockhash(block)
    coinbase = node.getblock(block, 2)["tx"][0]
    return sum((Decimal(str(out["value"])) for out in coinbase["vout"]), Decimal(0))


def coinbase_atoms(node, block=None) -> int:
    """coinbase_reward, in atoms."""
    return int(coinbase_reward(node, block) * XEC)


def coinbase_rewards(node, first: int, last: int) -> Decimal:
    """The coinbase rewards of the blocks at heights first..last, in XPI."""
    return sum(
        (coinbase_reward(node, height) for height in range(first, last + 1)),
        Decimal(0),
    )


def create_coinbase(
    height: int,
    pubkey: Optional[bytes] = None,
    *,
    script_pubkey: Optional[bytes] = None,
    nValue: Optional[int] = None,
) -> CTransaction:
    """Create a coinbase transaction, assuming no miner fees.

    Without nValue (in XPI) the coinbase claims the subsidy less the required
    underclaim of the block it ends up in (fit_coinbase).

    If pubkey is passed in, the coinbase output will be a P2PK output;
    otherwise an anyone-can-spend output."""
    coinbase = CTransaction()
    coinbase._height = height
    coinbase.vin.append(
        CTxIn(
            COutPoint(0, 0xFFFFFFFF), script_BIP34_coinbase_height(height), 0xFFFFFFFF
        )
    )
    coinbaseoutput = CTxOut()
    if nValue is None:
        coinbaseoutput.nValue = get_block_subsidy(height)
    else:
        coinbaseoutput.nValue = nValue * XEC
    if pubkey is not None:
        coinbaseoutput.scriptPubKey = CScript([pubkey, OP_CHECKSIG])
    elif script_pubkey is not None:
        coinbaseoutput.scriptPubKey = script_pubkey
    else:
        coinbaseoutput.scriptPubKey = CScript([OP_TRUE])
    coinbase.vout = [coinbaseoutput]

    # Make sure the coinbase is at least 100 bytes
    pad_tx(coinbase)
    if nValue is None:
        # On its own; fit_coinbase lowers it again once the block is known.
        block = CBlock()
        block.vtx = [coinbase]
        coinbase.vout[0].nValue = coinbase_claim(block, height)
        coinbase._fit_value = coinbase.vout[0].nValue
        coinbase._fit_block = fit_coinbase

    return coinbase


def create_tx_with_script(
    prevtx, n, script_sig=b"", *, amount, script_pub_key: Optional[CScript] = None
):
    """Return one-input, one-output transaction object
    spending the prevtx's n-th output with the given amount.

    Can optionally pass scriptPubKey and scriptSig, default is anyone-can-spend output.
    """
    tx = CTransaction()
    script_pub_key = script_pub_key or CScript()
    assert n < len(prevtx.vout)
    tx.vin.append(CTxIn(COutPoint(prevtx.txid_int, n), script_sig, 0xFFFFFFFF))
    tx.vout.append(CTxOut(amount, script_pub_key))
    pad_tx(tx)
    return tx


def create_transaction(node, txid, to_address, *, amount):
    """Return signed transaction spending the first output of the
    input txid. Note that the node must be able to sign for the
    output that is being spent, and the node must not be running
    multiple wallets.
    """
    raw_tx = create_raw_transaction(node, txid, to_address, amount=amount)
    tx = FromHex(CTransaction(), raw_tx)
    return tx


def create_raw_transaction(node, txid, to_address, *, amount):
    """Return raw signed transaction spending the first output of the
    input txid. Note that the node must be able to sign for the
    output that is being spent, and the node must not be running
    multiple wallets.
    """
    rawtx = node.createrawtransaction(
        inputs=[{"txid": txid, "vout": 0}], outputs={to_address: amount}
    )
    signresult = node.signrawtransactionwithwallet(rawtx)
    assert_equal(signresult["complete"], True)
    return signresult["hex"]


def create_confirmed_utxos(test_framework, node, count, age=101, **kwargs):
    """
    Helper to create at least "count" utxos
    """
    to_generate = int(0.5 * count) + age
    while to_generate > 0:
        test_framework.generate(node, min(25, to_generate), **kwargs)
        to_generate -= 25
    utxos = node.listunspent()
    iterations = count - len(utxos)
    addr1 = node.getnewaddress()
    addr2 = node.getnewaddress()
    if iterations <= 0:
        return utxos
    for i in range(iterations):
        t = utxos.pop()
        inputs = []
        inputs.append({"txid": t["txid"], "vout": t["vout"]})
        outputs = {}
        outputs[addr1] = satoshi_round(t["amount"] / 2)
        outputs[addr2] = satoshi_round(t["amount"] / 2)
        raw_tx = node.createrawtransaction(inputs, outputs)
        ctx = FromHex(CTransaction(), raw_tx)
        fee = node.calculate_fee(ctx) // 2
        ctx.vout[0].nValue -= fee
        # Due to possible truncation, we go ahead and take another satoshi in
        # fees to ensure the transaction gets through
        ctx.vout[1].nValue -= fee + 1
        signed_tx = node.signrawtransactionwithwallet(ToHex(ctx))["hex"]
        node.sendrawtransaction(signed_tx)

    while node.getmempoolinfo()["size"] > 0:
        test_framework.generate(node, 1, **kwargs)

    utxos = node.listunspent()
    assert len(utxos) >= count
    return utxos


def mine_big_block(test_framework, node, utxos=None):
    # generate a 66k transaction,
    # and 14 of them is close to the 1MB block limit
    num = 14
    utxos = utxos if utxos is not None else []
    if len(utxos) < num:
        utxos.clear()
        utxos.extend(node.listunspent())
    send_big_transactions(node, utxos, num, 100)
    test_framework.generate(node, 1)


def send_big_transactions(node, utxos, num, fee_multiplier):
    from .cashaddr import decode

    txids = []
    padding = "1" * 512
    addrHash = decode(node.getnewaddress())[2]
    currency = RpcCurrency.from_node(node)

    for _ in range(num):
        ctx = CTransaction()
        utxo = utxos.pop()
        txid = int(utxo["txid"], 16)
        ctx.vin.append(CTxIn(COutPoint(txid, int(utxo["vout"])), b""))
        ctx.vout.append(
            CTxOut(
                currency.to_atoms(utxo["amount"]),
                CScript([OP_DUP, OP_HASH160, addrHash, OP_EQUALVERIFY, OP_CHECKSIG]),
            )
        )
        for i in range(0, 127):
            ctx.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(padding, "utf-8")])))
        # Create a proper fee for the transaction to be mined
        ctx.vout[0].nValue -= int(fee_multiplier * node.calculate_fee(ctx))
        signresult = node.signrawtransactionwithwallet(ToHex(ctx), None, "NONE|FORKID")
        txid = node.sendrawtransaction(signresult["hex"], 0)
        txids.append(txid)
    return txids


class BlockTestMixin:
    """A mixin for functional test classes to factor some common code."""

    BlockNumber = Union[int, str]
    """Shortcut for type used for block numbers. Can be an int or a string when branch
    information is to be stored (e.g. "64a", "b56p2"...)"""

    blocks: dict[BlockNumber, CBlock] = {}

    tip: Optional[CBlock] = None

    genesis_hash = int(GENESIS_BLOCK_HASH, 16)

    block_heights: dict[int, int] = {genesis_hash: 0}
    """A sha256 to block height map"""

    coinbase_key: Optional[ECKey] = None
    """The key used to sign the coinbase transactions. If None, coinbase transactions
    will be anyone-can-spend.
    """

    coinbase_pubkey: Optional[bytes] = None

    # move the tip back to a previous block
    def move_tip(self, number: BlockNumber):
        self.tip = self.blocks[number]

    # adds transactions to the block and updates state
    def update_block(
        self,
        block_number: Union[int, str],
        new_transactions: list[CTransaction],
        reorder=True,
        *,
        nTime: Optional[int] = None,
    ) -> CBlock:
        block = self.blocks[block_number]
        block.vtx.extend(new_transactions)
        old_sha256 = block.hash_int
        if nTime is not None:
            block.nTime = nTime
        if reorder:
            make_conform_to_ctor(block)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.update_size()
        block.solve()
        # Update the internal state just like in next_block
        self.tip = block
        if block.hash_int != old_sha256:
            self.block_heights[block.hash_int] = self.block_heights[old_sha256]
        self.blocks[block_number] = block
        return block

    def generate_coinbase_key(self):
        self.coinbase_key = ECKey()
        self.coinbase_key.generate()
        self.coinbase_pubkey = self.coinbase_key.get_pubkey().get_bytes()

    # sign a transaction, using the key we know about
    # this signs input 0 in tx, which is assumed to be spending output n in
    # spend_tx
    def sign_tx(self, tx: CTransaction, spend_tx: CTransaction):
        assert self.coinbase_key is not None
        scriptPubKey = bytearray(spend_tx.vout[0].scriptPubKey)
        if scriptPubKey[0] == OP_TRUE:  # an anyone-can-spend
            tx.vin[0].scriptSig = CScript()
            return
        sign_input(
            tx,
            0,
            spend_tx.vout[0].scriptPubKey,
            self.coinbase_key,
            spend_tx.vout[0].nValue,
        )

    # this is a little handier to use than create_tx_with_script
    def create_tx(self, spend_tx, n, value: int, script: Optional[CScript] = None):
        script = script or CScript([OP_TRUE])
        return create_tx_with_script(spend_tx, n, amount=value, script_pub_key=script)

    def create_and_sign_transaction(
        self, spend_tx: CTransaction, value: int, script: Optional[CScript] = None
    ) -> CTransaction:
        script = script or CScript([OP_TRUE])
        tx = self.create_tx(spend_tx, 0, value, script)
        self.sign_tx(tx, spend_tx)
        return tx

    def next_block(
        self,
        number: BlockNumber,
        *,
        additional_coinbase_value=0,
        script: Optional[CScript] = None,
        spend: Optional[CTransaction] = None,
        version=2,
        coinbase_time: Optional[int] = None,
    ) -> CBlock:
        """Create a new block building on the current tip, and advance the tip to it.
        The caller is responsible for broadcasting the generated block, either by storing
        the returned block or by immediately broadcasting self.tip after this method returns.
        """
        script = script or CScript([OP_TRUE])
        if self.tip is None:
            base_block_hash = self.genesis_hash
            block_time = coinbase_time or int(time.time()) + 1
        else:
            base_block_hash = self.tip.hash_int
            block_time = self.tip.nTime + 1
        # First create the coinbase
        height = self.block_heights[base_block_hash] + 1
        coinbase = create_coinbase(height, self.coinbase_pubkey)
        coinbase.vout[0].nValue += additional_coinbase_value
        if spend is None:
            block = create_block(base_block_hash, coinbase, block_time, version=version)
        else:
            # all but one satoshi to fees
            coinbase.vout[0].nValue += spend.vout[0].nValue - 1
            # spend 1 satoshi
            tx = self.create_tx(spend, 0, 1, script)
            self.sign_tx(tx, spend)
            block = create_block(
                base_block_hash, coinbase, block_time, version=version, txlist=[tx]
            )
        # Block is created. Find a valid nonce.
        block.solve()
        self.tip = block
        self.block_heights[block.hash_int] = height
        assert number not in self.blocks
        self.blocks[number] = block
        return block


class TestFrameworkBlockTools(unittest.TestCase):
    def test_create_coinbase(self):
        height = 20
        coinbase_tx = create_coinbase(height=height)
        assert_equal(CScriptNum.decode(coinbase_tx.vin[0].scriptSig), height)
