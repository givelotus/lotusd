// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Port of the Rust tests in chronik-indexer merkle.rs, plus hook/error tests.

#include <chronik/native/merkle.h>

#include <test/test_sha256.h>

#include <boost/test/unit_test.hpp>

#include <climits>
#include <stdexcept>
#include <string>
#include <vector>

using namespace chronik::native;

namespace {

Sha256dFn TestSha256d() {
    return Sha256dFromSha256(
        [](ByteView data, uint8_t out[32]) { test::TestSha256(data, out); });
}

Hash32 HexToSha256d(const std::string &hex) {
    BOOST_REQUIRE_EQUAL(hex.size(), 64u);
    Bytes bytes;
    for (size_t i = 0; i < 64; i += 2) {
        bytes.push_back(uint8_t(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    // The hex of the hash's bytes in order.
    return Hash32::FromBytes(bytes);
}

std::vector<Hash32> GetBlockchainHashes() {
    // First block hashes in the bitcoin blockchain
    const char *hexes[] = {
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
    };
    std::vector<Hash32> out;
    for (const char *h : hexes) {
        out.push_back(HexToSha256d(h));
    }
    return out;
}

// These roots as well as the merkle branches tested below can be checked
// using Electrum ABC's console (see merkle.rs).
std::vector<Hash32> GetMerkleRoots() {
    const char *hexes[] = {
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
    };
    std::vector<Hash32> out;
    for (const char *h : hexes) {
        out.push_back(HexToSha256d(h));
    }
    return out;
}

MerkleHashGetter MakeGetter(const std::vector<Hash32> &hashes) {
    return [&hashes](size_t start, size_t count) {
        return std::vector<Hash32>(hashes.begin() + start,
                                   hashes.begin() + start + count);
    };
}

std::pair<Hash32, std::vector<Hash32>>
Uncached(const std::vector<Hash32> &hashes, size_t length, size_t index) {
    return MerkleRootAndBranch(
        TestSha256d(), std::span<const Hash32>(hashes.data(), length), index);
}

} // namespace

BOOST_AUTO_TEST_SUITE(merkle_tests)

BOOST_AUTO_TEST_CASE(test_roots) {
    const auto blockhashes = GetBlockchainHashes();
    const auto roots = GetMerkleRoots();
    BOOST_REQUIRE_EQUAL(blockhashes.size(), roots.size());
    for (size_t i = 0; i < blockhashes.size(); ++i) {
        const auto [root, branch] = Uncached(blockhashes, i + 1, 0);
        BOOST_CHECK(root == roots[i]);
    }
}

BOOST_AUTO_TEST_CASE(test_branches) {
    const auto bh = GetBlockchainHashes();

    auto branch = Uncached(bh, 1, 0).second;
    BOOST_CHECK(branch.empty());

    branch = Uncached(bh, 2, 0).second;
    BOOST_REQUIRE_EQUAL(branch.size(), 1u);
    BOOST_CHECK(branch[0] == bh[1]);

    branch = Uncached(bh, 2, 1).second;
    BOOST_REQUIRE_EQUAL(branch.size(), 1u);
    BOOST_CHECK(branch[0] == bh[0]);

    using V = std::vector<Hash32>;
    BOOST_CHECK(Uncached(bh, 3, 0).second ==
                (V{bh[1], HexToSha256d("2bc9c533c43698b1f79f83716bb978e731277a"
                                       "90ddcb65ac83ea2ce0a612e566")}));
    BOOST_CHECK(Uncached(bh, 3, 1).second ==
                (V{bh[0], HexToSha256d("2bc9c533c43698b1f79f83716bb978e731277a"
                                       "90ddcb65ac83ea2ce0a612e566")}));
    BOOST_CHECK(Uncached(bh, 3, 2).second ==
                (V{bh[2], HexToSha256d("b8c02be1675dc8b30aacf903a1a75292705712"
                                       "5c0815be774b112dd02722dcab")}));
    BOOST_CHECK(Uncached(bh, 16, 7).second ==
                (V{bh[6],
                   HexToSha256d("a51c98ba86758140eedf3322ae7f11f40b37df5611b1cc"
                                "0e92b0026d3c7af1f9"),
                   HexToSha256d("36b6b206991a8b9e2dc71501ab03e73cc39c1e65758045"
                                "fecfbbce8240c95a96"),
                   HexToSha256d("623fcd9ebb7002e4098f23f66ff827f6a4dcdcf3c98a27"
                                "0f37f1e81d03dfc4a0")}));
    BOOST_CHECK(Uncached(bh, 16, 10).second ==
                (V{bh[11],
                   HexToSha256d("c2b6702758a97c3dd20a7e9d49e64e918fc36e9ebd62c8"
                                "8d5cd68abca5215dcd"),
                   HexToSha256d("3a7d71fc7b4791bc7b5e93e009630d5c99150397501ddd"
                                "29d1b8704611d74ed8"),
                   HexToSha256d("a2249296d16bfe0d6602e3bbdd80cbd7f68ae8055f6fff"
                                "74c4b4a498a6e709c8")}));
    BOOST_CHECK(Uncached(bh, 16, 15).second ==
                (V{bh[14],
                   HexToSha256d("d109908999ed88eb576c851b56cfdef63c6aa7589072e2"
                                "87379cf86e732150e5"),
                   HexToSha256d("85100f0ab5a72aa56e6903589221fecb52322b3cedee0f"
                                "71eac915dc876910e9"),
                   HexToSha256d("a2249296d16bfe0d6602e3bbdd80cbd7f68ae8055f6fff"
                                "74c4b4a498a6e709c8")}));
}

BOOST_AUTO_TEST_CASE(test_cached_matches_uncached) {
    const auto bh = GetBlockchainHashes();
    const auto roots = GetMerkleRoots();
    MerkleTree cache(TestSha256d());
    for (size_t i = 0; i < bh.size(); ++i) {
        const size_t length = i + 1;
        for (size_t index = 0; index < length; ++index) {
            const auto got = cache.MerkleRootAndBranch(length, index, MakeGetter(bh));
            const auto expected = Uncached(bh, length, index);
            BOOST_CHECK(got == expected);
            if (index == 0) {
                BOOST_CHECK(got.first == roots[i]);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(test_cache_fetches_only_segment_when_warm) {
    const auto bh = GetBlockchainHashes();
    MerkleTree cache(TestSha256d());
    // Warm the cache for all hashes.
    cache.MerkleRootAndBranch(bh.size(), 0, MakeGetter(bh));

    size_t max_count = 0, total_fetched = 0;
    cache.MerkleRootAndBranch(bh.size(), 7, [&](size_t start, size_t count) {
        BOOST_CHECK(start + count <= bh.size());
        max_count = std::max(max_count, count);
        total_fetched += count;
        return std::vector<Hash32>(bh.begin() + start,
                                   bh.begin() + start + count);
    });
    // After warm-up, a proof should only pull one mid-level segment.
    BOOST_CHECK(max_count < bh.size());
    BOOST_CHECK(total_fetched < bh.size());
}

BOOST_AUTO_TEST_CASE(test_truncate) {
    const auto bh = GetBlockchainHashes();
    MerkleTree cache(TestSha256d());
    cache.MerkleRootAndBranch(bh.size(), 0, MakeGetter(bh));
    BOOST_CHECK(cache.IsInitialized());
    BOOST_CHECK_EQUAL(cache.Length(), bh.size());

    cache.Truncate(8);
    BOOST_CHECK(cache.IsInitialized());
    BOOST_CHECK_EQUAL(cache.Length(), 8u);

    const auto got = cache.MerkleRootAndBranch(8, 3, MakeGetter(bh));
    BOOST_CHECK(got == Uncached(bh, 8, 3));

    cache.Truncate(0);
    BOOST_CHECK(!cache.IsInitialized());
    BOOST_CHECK_EQUAL(cache.Length(), 0u);
}

BOOST_AUTO_TEST_CASE(test_functional_sequence) {
    // Mirrors chronik_block_header.py: grow cache tip-first, then query
    // shorter checkpoints (including lengths aligned to the segment size).
    const auto bh = GetBlockchainHashes();
    MerkleTree cache(TestSha256d());
    for (size_t i = 1; i < 11; ++i) {
        const size_t length = i + 1;
        BOOST_CHECK_MESSAGE(cache.MerkleRootAndBranch(length, i, MakeGetter(bh)) ==
                                Uncached(bh, length, i),
                            "grow i=" << i);
    }
    for (size_t cp = 1; cp < 11; ++cp) {
        const size_t length = cp + 1;
        for (size_t h = 0; h < length; ++h) {
            BOOST_CHECK_MESSAGE(
                cache.MerkleRootAndBranch(length, h, MakeGetter(bh)) ==
                    Uncached(bh, length, h),
                "cp=" << cp << " h=" << h);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_truncate_then_extend_after_reorg) {
    auto bh = GetBlockchainHashes();
    MerkleTree cache(TestSha256d());
    cache.MerkleRootAndBranch(bh.size(), 0, MakeGetter(bh));

    // Invalidate from height 5 upward (same idea as chronik_block_header.py).
    cache.Truncate(5);
    // Replace the tip and grow a new fork.
    bh.resize(5);
    bh.push_back(HexToSha256d(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    for (int k = 0; k < 10; ++k) {
        Hash32 h;
        h.b.fill(uint8_t(bh.size()));
        bh.push_back(h);
    }
    for (size_t cp = 1; cp < bh.size(); ++cp) {
        const size_t length = cp + 1;
        for (size_t h = 0; h < length; ++h) {
            BOOST_CHECK_MESSAGE(
                cache.MerkleRootAndBranch(length, h, MakeGetter(bh)) ==
                    Uncached(bh, length, h),
                "cp=" << cp << " h=" << h);
        }
    }
}

BOOST_AUTO_TEST_CASE(test_bad_args) {
    MerkleTree cache(TestSha256d());
    const auto hashes = GetBlockchainHashes();
    try {
        cache.MerkleRootAndBranch(0, 0, MakeGetter(hashes));
        BOOST_FAIL("expected MerkleTreeError");
    } catch (const MerkleTreeError &e) {
        BOOST_CHECK(e.kind() == MerkleTreeError::Kind::BadArgs);
        BOOST_CHECK_EQUAL(std::string(e.what()), "Invalid merkle tree arguments");
    }
}

BOOST_AUTO_TEST_CASE(test_calc_branch_len_0_panics) {
    BOOST_CHECK_THROW(CalcBranchLen(0), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(test_calc_branch_len) {
    BOOST_CHECK_EQUAL(CalcBranchLen(1), 0u);
    BOOST_CHECK_EQUAL(CalcBranchLen(2), 1u);
    // for i in 2..usize::MAX.ilog2()
    for (size_t i = 2; i < 63; ++i) {
        const size_t p = size_t(1) << i;
        BOOST_CHECK_EQUAL(CalcBranchLen(p - 1), i);
        BOOST_CHECK_EQUAL(CalcBranchLen(p), i);
        BOOST_CHECK_EQUAL(CalcBranchLen(p + 1), i + 1);
    }
}

// ---- native-only tests ----

BOOST_AUTO_TEST_CASE(native_hash_count_mismatch) {
    const auto bh = GetBlockchainHashes();
    MerkleTree cache(TestSha256d());
    try {
        cache.MerkleRootAndBranch(4, 0, [&](size_t start, size_t count) {
            return std::vector<Hash32>(bh.begin() + start,
                                       bh.begin() + start + count - 1);
        });
        BOOST_FAIL("expected MerkleTreeError");
    } catch (const MerkleTreeError &e) {
        BOOST_CHECK(e.kind() == MerkleTreeError::Kind::HashCountMismatch);
        BOOST_CHECK_EQUAL(std::string(e.what()),
                          "Expected 4 hashes from provider, got 3");
    }
    BOOST_CHECK(!cache.IsInitialized());
}

BOOST_AUTO_TEST_CASE(native_getter_error_propagates) {
    MerkleTree cache(TestSha256d());
    BOOST_CHECK_EXCEPTION(
        cache.MerkleRootAndBranch(3, 1,
                                  [](size_t, size_t) -> std::vector<Hash32> {
                                      throw ChronikError("404: nope");
                                  }),
        ChronikError,
        [](const ChronikError &e) { return std::string(e.what()) == "404: nope"; });
}

BOOST_AUTO_TEST_CASE(native_index_out_of_range) {
    const auto bh = GetBlockchainHashes();
    MerkleTree cache(TestSha256d());
    BOOST_CHECK_THROW(cache.MerkleRootAndBranch(3, 3, MakeGetter(bh)),
                      MerkleTreeError);
    BOOST_CHECK_THROW(MerkleRootAndBranch(TestSha256d(), {}, 0), std::logic_error);
    BOOST_CHECK_THROW(
        MerkleRootAndBranch(TestSha256d(), std::span<const Hash32>(bh.data(), 2), 2),
        std::logic_error);
}

BOOST_AUTO_TEST_CASE(native_sha256d_hook) {
    // sha256d("") = 56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d
    const Hash32 h = TestSha256d()(ByteView());
    BOOST_CHECK(h == Hash32::FromBytes(
                         std::vector<uint8_t>{
                             0x5d, 0xf6, 0xe0, 0xe2, 0x76, 0x13, 0x59, 0xd3,
                             0x0a, 0x82, 0x75, 0x05, 0x8e, 0x29, 0x9f, 0xcc,
                             0x03, 0x81, 0x53, 0x45, 0x45, 0xf5, 0x5c, 0xf4,
                             0x3e, 0x41, 0x98, 0x3f, 0x5d, 0x4c, 0x94, 0x56}));
}

BOOST_AUTO_TEST_CASE(native_large_chain_cached_matches_uncached) {
    // Exercise several depth_higher changes and segment boundaries.
    std::vector<Hash32> hashes;
    for (int i = 0; i < 300; ++i) {
        Hash32 h;
        h.b[0] = uint8_t(i);
        h.b[1] = uint8_t(i >> 8);
        h.b[31] = 0x77;
        hashes.push_back(h);
    }
    MerkleTree cache(TestSha256d());
    const size_t lengths[] = {1, 2, 3, 5, 16, 17, 64, 65, 100, 255, 256, 257, 300,
                              120, 33, 299};
    for (size_t length : lengths) {
        for (size_t index : {size_t(0), length / 3, length / 2, length - 1}) {
            BOOST_CHECK_MESSAGE(
                cache.MerkleRootAndBranch(length, index, MakeGetter(hashes)) ==
                    Uncached(hashes, length, index),
                "len=" << length << " idx=" << index);
        }
        if (length == 257) {
            cache.Truncate(70);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
