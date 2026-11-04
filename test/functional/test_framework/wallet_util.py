# Copyright (c) 2018 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Useful util functions for testing the wallet"""

from collections import namedtuple

from test_framework.address import (
    base58_to_byte,
    byte_to_base58,
    key_to_p2pkh,
    script_to_p2sh,
)
from test_framework.hash import hash160
from test_framework.key import ECKey
from test_framework.messages import lotus_v2_branch_leaf
from test_framework.script import (
    OP_2,
    OP_3,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_DUP,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_HASH160,
    CScript,
)

Key = namedtuple("Key", ["privkey", "pubkey", "p2pkh_script", "p2pkh_addr"])

Multisig = namedtuple(
    "Multisig", ["privkeys", "pubkeys", "p2sh_script", "p2sh_addr", "redeem_script"]
)


def get_key(node):
    """Generate a fresh key on node

    Returns a named tuple of privkey, pubkey and all address and scripts."""
    addr = node.getnewaddress()
    pubkey = node.getaddressinfo(addr)["pubkey"]
    pkh = hash160(bytes.fromhex(pubkey))
    return Key(
        privkey=node.dumpprivkey(addr),
        pubkey=pubkey,
        p2pkh_script=CScript(
            [OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG]
        ).hex(),
        p2pkh_addr=key_to_p2pkh(pubkey),
    )


def get_generate_key():
    """Generate a fresh key

    Returns a named tuple of privkey, pubkey and all address and scripts."""
    eckey = ECKey()
    eckey.generate()
    privkey = bytes_to_wif(eckey.get_bytes())
    pubkey = eckey.get_pubkey().get_bytes().hex()
    pkh = hash160(bytes.fromhex(pubkey))
    return Key(
        privkey=privkey,
        pubkey=pubkey,
        p2pkh_script=CScript(
            [OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG]
        ).hex(),
        p2pkh_addr=key_to_p2pkh(pubkey),
    )


def get_multisig(node):
    """Generate a fresh 2-of-3 multisig on node

    Returns a named tuple of privkeys, pubkeys and all address and scripts."""
    addrs = []
    pubkeys = []
    for _ in range(3):
        addr = node.getaddressinfo(node.getnewaddress())
        addrs.append(addr["address"])
        pubkeys.append(addr["pubkey"])
    script_code = CScript(
        [OP_2]
        + [bytes.fromhex(pubkey) for pubkey in pubkeys]
        + [OP_3, OP_CHECKMULTISIG]
    )
    return Multisig(
        privkeys=[node.dumpprivkey(addr) for addr in addrs],
        pubkeys=pubkeys,
        p2sh_script=CScript([OP_HASH160, hash160(script_code), OP_EQUAL]).hex(),
        p2sh_addr=script_to_p2sh(script_code),
        redeem_script=script_code.hex(),
    )


def test_address(node, address, **kwargs):
    """Get address info for `address` and test whether the returned values are as expected."""
    addr_info = node.getaddressinfo(address)
    for key, value in kwargs.items():
        if value is None:
            if key in addr_info.keys():
                raise AssertionError(
                    f"key {key} unexpectedly returned in getaddressinfo."
                )
        elif addr_info[key] != value:
            raise AssertionError(
                f"key {key} value {addr_info[key]} did not match expected value {value}"
            )


def bytes_to_wif(b, compressed=True):
    if compressed:
        b += b"\x01"
    return byte_to_base58(b, 239)


def generate_wif_key():
    # Makes a WIF privkey for imports
    k = ECKey()
    k.generate()
    return bytes_to_wif(k.get_bytes(), k.is_compressed)



def native_v0_leaf_script(script: bytes) -> bytes:
    """The 45-byte native V2 output encoding committing to `script` as its
    single V0 leaf (flags 0, one branch, path [0]). The value field is zero;
    a coinbase or transaction output carries its own value."""
    leaf = lotus_v2_branch_leaf(script)
    return b"\x00" + b"\x00" * 8 + b"\x01" + leaf + b"\x01\x01\x00"


def native_checksig_script(wif: str) -> bytes:
    """The native output paying a BIP340 CHECKSIG over the WIF key's x-only
    public key: the single V0 leaf "<xonly> OP_CHECKSIG (0xbb)"."""
    payload, _ = base58_to_byte(wif)
    key = ECKey()
    key.set(payload[:32], True)
    xonly = key.get_pubkey().get_bytes()[1:]
    return native_v0_leaf_script(b"\x20" + xonly + b"\xbb")
