# Copyright (c) 2024 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Function to compute merkle trees
"""

import math
import unittest

from .messages import hash256
from .util import assert_equal


def branch_length(num_hashes: int):
    return math.ceil(math.log2(num_hashes))


def hash_one_level(hashes: list[bytes]) -> list[bytes]:
    """Return a new list of hashes half of the original size.
    The number of input hashes must be even.

    input: h0 h1 h2 h3 ...  h_n-1 h_n

    output: hash(h0 + h1) hash(h2 + h3) ... hash(h_n-1 + h_n)
    """
    assert len(hashes) % 2 == 0
    out = []
    for i in range(0, len(hashes), 2):
        out.append(hash256(hashes[i] + hashes[i + 1]))
    return out


def merkle_root_and_branch(
    hashes: list[bytes], index: int
) -> tuple[bytes, list[bytes]]:
    """Return the merkle root of a list of  hashes, and a list of intermediate
    hashes in the merkle tree that are needed to prove that the hash at a given index
    is part of the tree.
    """
    assert 0 <= index < len(hashes)

    bl = branch_length(len(hashes))
    branch = []

    working_hashes = hashes.copy()

    for _ in range(bl):
        if len(working_hashes) % 2 == 1:
            # odd number of hashes, duplicate last one
            working_hashes.append(working_hashes[-1])

        branch.append(working_hashes[index ^ 1])
        index >>= 1

        working_hashes = hash_one_level(working_hashes)

    assert len(working_hashes) == 1
    return working_hashes[0], branch


def merkle_root_from_hash_and_branch(
    hash_: bytes, index: int, branch: list[bytes]
) -> bytes:
    """Given a block hash at a specified index/height in the blockchain and a branch
    of intermediate hashes, compute the merkle root.
    """
    working_hash = hash_
    for intermediate_hash in branch:
        if index & 1:
            working_hash = hash256(intermediate_hash + working_hash)
        else:
            working_hash = hash256(working_hash + intermediate_hash)
        index >>= 1
    assert index == 0, "index out of range for branch"
    return working_hash


class TestFrameworkMerkle(unittest.TestCase):
    """Same test vectors as unittests in merkle.rs, using the first blockhashes of
    the mainnet chain and tested against value returned by Fulcrum"""

    def setUp(self):
        self.block_hashes = [
            bytes.fromhex(h)
            for h in (
                "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
                "4860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000",
                "bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a00000000",
                "4944469562ae1c2c74d9a535e00b6f3e40ffbad4f2fda3895501b58200000000",
                "85144a84488ea88d221c8bd6c059da090e88f8a2c99690ee55dbba4e00000000",
                "fc33f596f822a0a1951ffdbf2a897b095636ad871707bf5d3162729b00000000",
                "8d778fdc15a2d3fb76b7122a3b5582bea4f21f5a0c693537e7a0313000000000",
                "4494c8cf4154bdcc0720cd4a59d9c9b285e4b146d45f061d2b6c967100000000",
                "c60ddef1b7618ca2348a46e868afc26e3efc68226c78aa47f8488c4000000000",
                "0508085c47cc849eb80ea905cc7800a3be674ffc57263cf210c59d8d00000000",
                "e915d9a478e3adf3186c07c61a22228b10fd87df343c92782ecc052c00000000",
                "7330d7adf261c69891e6ab08367d957e74d4044bc5d9cd06d656be9700000000",
                "5e2b8043bd9f8db558c284e00ea24f78879736f4acd110258e48c22700000000",
                "89304d4ba5542a22fb616d1ca019e94222ee45c1ad95a83120de515c00000000",
                "378a6f6593e2f0251132d96616e837eb6999bca963f6675a0c7af18000000000",
                "7384231257343f2fa3c55ee69ea9e676a709a06dcfd2f73e8c2c32b300000000",
                "f5c46c41c30df6aaff3ae9f74da83e4b1cffdec89c009b39bb254a1700000000",
            )
        ]

        self.expected_roots = [
            bytes.fromhex(h)
            for h in (
                "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
                "b8c02be1675dc8b30aacf903a1a752927057125c0815be774b112dd02722dcab",
                "f64f241194e96eb2bc4d02474a7d6c6973c9b1e75dd5c049e4da49ece268e66c",
                "36b6b206991a8b9e2dc71501ab03e73cc39c1e65758045fecfbbce8240c95a96",
                "a5439a8aa3ccc9e4741b1c87c385c3790a58196ad8ec643848a11dc98ee3b8a7",
                "521f691e5f34b4dd36df57a305c31c9946f20ce987cbbabdef1ba46912c72881",
                "888d68bb71f872aa64db5c99854c690033a5fb102a2abb9105518695e4dc7218",
                "a2249296d16bfe0d6602e3bbdd80cbd7f68ae8055f6fff74c4b4a498a6e709c8",
                "db255eb8fe455f40c3f9240e4daf8db78482db0827d9f05b41b5d93fc4b147e3",
                "7e6a98c08abfaa8ca9d904b6a04ba7ced51b71fe79064005ef3ea522e727508a",
                "5f9f80c1bb07946fd3669dde64cd3ce22b0497cd0fc7da2c1febfe343a518f8b",
                "6d702e2ad73cc51796dd0e201453f61f4eb54d037ee34a234d38d96e645251b0",
                "f0f58f85a2d672ebb487f16cb2202b9927bdf11ac90199804b9933a2278b2815",
                "7af67e39b2f00509f67721ae336808116cf6b8f6b26f742ff9181eae6ebcf977",
                "7611bdfda838705deb1f3b85908b07859be82a8e9cae5b92b133cd9eac2ffb4f",
                "d794e0917d3b95ae210df16ad3938bcb1cb6c5222c7c73a245fcc3354fb6dc3c",
                "219f70537573375c267ca3b2603ba449dae51a80cc81c23c2e78eb4eb8b21bad",
            )
        ]

    def test_roots(self):
        for i in range(len(self.block_hashes)):
            root, _branch = merkle_root_and_branch(self.block_hashes[: i + 1], 0)
            assert_equal(root, self.expected_roots[i])

    def test_branches(self):
        def assert_branch(
            hashes: list[bytes], index: int, expected_branch: list[bytes]
        ):
            root, branch = merkle_root_and_branch(hashes, index)
            assert_equal(branch, expected_branch)
            assert_equal(
                merkle_root_from_hash_and_branch(
                    self.block_hashes[index], index, branch
                ),
                root,
            )

        assert_branch(self.block_hashes[:1], 0, [])
        assert_branch(self.block_hashes[:2], 0, [self.block_hashes[1]])
        assert_branch(self.block_hashes[:2], 1, [self.block_hashes[0]])
        assert_branch(
            self.block_hashes[:3],
            0,
            [
                self.block_hashes[1],
                bytes.fromhex(
                    "2bc9c533c43698b1f79f83716bb978e731277a90ddcb65ac83ea2ce0a612e566"
                ),
            ],
        )
        assert_branch(
            self.block_hashes[:3],
            1,
            [
                self.block_hashes[0],
                bytes.fromhex(
                    "2bc9c533c43698b1f79f83716bb978e731277a90ddcb65ac83ea2ce0a612e566"
                ),
            ],
        )
        assert_branch(
            self.block_hashes[:3],
            2,
            [
                self.block_hashes[2],
                bytes.fromhex(
                    "b8c02be1675dc8b30aacf903a1a752927057125c0815be774b112dd02722dcab"
                ),
            ],
        )
        assert_branch(
            self.block_hashes[:16],
            7,
            [
                self.block_hashes[6],
                bytes.fromhex(
                    "a51c98ba86758140eedf3322ae7f11f40b37df5611b1cc0e92b0026d3c7af1f9"
                ),
                bytes.fromhex(
                    "36b6b206991a8b9e2dc71501ab03e73cc39c1e65758045fecfbbce8240c95a96"
                ),
                bytes.fromhex(
                    "623fcd9ebb7002e4098f23f66ff827f6a4dcdcf3c98a270f37f1e81d03dfc4a0"
                ),
            ],
        )
        assert_branch(
            self.block_hashes[:16],
            10,
            [
                self.block_hashes[11],
                bytes.fromhex(
                    "c2b6702758a97c3dd20a7e9d49e64e918fc36e9ebd62c88d5cd68abca5215dcd"
                ),
                bytes.fromhex(
                    "3a7d71fc7b4791bc7b5e93e009630d5c99150397501ddd29d1b8704611d74ed8"
                ),
                bytes.fromhex(
                    "a2249296d16bfe0d6602e3bbdd80cbd7f68ae8055f6fff74c4b4a498a6e709c8"
                ),
            ],
        )
        assert_branch(
            self.block_hashes[:16],
            15,
            [
                self.block_hashes[14],
                bytes.fromhex(
                    "d109908999ed88eb576c851b56cfdef63c6aa7589072e287379cf86e732150e5"
                ),
                bytes.fromhex(
                    "85100f0ab5a72aa56e6903589221fecb52322b3cedee0f71eac915dc876910e9"
                ),
                bytes.fromhex(
                    "a2249296d16bfe0d6602e3bbdd80cbd7f68ae8055f6fff74c4b4a498a6e709c8"
                ),
            ],
        )
