#!/usr/bin/env python3
"""MULMOD (0x83), MODEXP (0xf9) and MODINV (0xfa) on regtest.

A coin is locked to a script that checks all three over the secp256k1 field
prime: x * y mod p, x^(p-2) mod p (the inverse by Fermat) and MODINV x mod p
must agree, and x * x^-1 mod p must be 1. The spender supplies x and y. A
wrong y is refused and the right one is mined.
"""
import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
FEE = 300_000
P = 2**256 - 2**32 - 977
X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
MULMOD, MODEXP, MODINV = b"\x83", b"\xf9", b"\xfa"
DUP, OVER, SWAP, EQUALVERIFY, NUMEQUAL, NUMEQUALVERIFY = (
    b"\x7a", b"\x7c", b"\x80", b"\x92", b"\xa6", b"\xa7")


def n(value: int, width: int = 33) -> bytes:
    return value.to_bytes(width, "little", signed=True)


def push(data: bytes) -> bytes:
    assert 0 < len(data) <= 75
    return bytes([len(data)]) + data


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def spend_input(txid_hex, vout, script, args=()):
    out = bytes.fromhex(txid_hex)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)
    out += ser_bytes(script) + ser_compact_size(0)
    out += ser_compact_size(len(args)) + b"".join(ser_bytes(a) for a in args)
    return out


def output(value, root):
    out = struct.pack("<BQ", 0, value)
    out += ser_compact_size(1) + root
    out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
    return out


def v7(inputs, outputs):
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


PRODUCT = X * Y % P
INVERSE = pow(X, -1, P)
MOD = push(n(P))
# Stack: x y.
SCRIPT = (
    OVER + SWAP + MOD + MULMOD + push(n(PRODUCT)) + NUMEQUALVERIFY  # x*y mod p
    + DUP + MOD + push(n(P - 2)) + MODEXP                         # x^(p-2)
    + OVER + MOD + MODINV                                         # x^-1
    + DUP + push(n(INVERSE)) + NUMEQUALVERIFY
    + NUMEQUALVERIFY                                              # Fermat = MODINV
    + push(n(INVERSE)) + MOD + MULMOD + b"\x4e" + NUMEQUAL         # x * x^-1 = 1
)


class ModularArithmeticTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def run_test(self):
        node = self.nodes[0]
        address = regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        self.generatetoaddress(node, 110, address)
        cb = node.getblock(node.getblockhash(1), 2)["tx"][0]
        value = int(cb["vout"][0]["value"] * XEC)
        fund = v7([spend_input(cb["txid"], 0, OP_TRUE)],
                  [output(value - FEE, lotus_v2_branch_leaf(SCRIPT))])
        coin = node.sendrawtransaction(fund)
        self.generatetoaddress(node, 1, address)
        back = [output(value - 2 * FEE, lotus_v2_branch_leaf(OP_TRUE))]

        self.log.info("A wrong factor is refused")
        wrong = v7([spend_input(coin, 0, SCRIPT, [n(X), n(Y + 1)])], back)
        assert_equal(node.testvmtransaction(wrong)["valid"], False)
        assert_raises_rpc_error(-26, None, node.sendrawtransaction, wrong)

        self.log.info("MULMOD, MODEXP and MODINV agree over the secp256k1 field")
        good = v7([spend_input(coin, 0, SCRIPT, [n(X), n(Y)])], back)
        result = node.testvmtransaction(good)
        assert_equal(result["valid"], True)
        txid = node.sendrawtransaction(good)
        block = self.generatetoaddress(node, 1, address)[0]
        assert txid in node.getblock(block)["tx"]


if __name__ == "__main__":
    ModularArithmeticTest().main()
