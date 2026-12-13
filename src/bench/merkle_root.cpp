// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>

#include <consensus/merkle.h>
#include <random.h>
#include <uint256.h>

#include <cassert>
#include <vector>

static void MerkleRoot(benchmark::Bench &bench) {
    FastRandomContext rng{/*fDeterministic=*/true};

    std::vector<uint256> hashes{};
    hashes.resize(9001);
    for (auto &item : hashes) {
        item = rng.rand256();
    }

    const uint256 expected_root{uint256S(
        "08cb9e17c3b0754d1613f724f17a70a8f3e7a63f66b84139bc33a514d0dfd4d8")};
    for (bool mutate : {false, true}) {
        bench.name(mutate ? "MerkleRootWithMutation" : "MerkleRoot")
            .batch(hashes.size())
            .unit("leaf")
            .run([&] {
                std::vector<uint256> leaves;
                leaves.reserve((hashes.size() + 1) &
                               ~1ULL); // capacity rounded up to even
                for (size_t s = 0; s < hashes.size(); s++) {
                    leaves.push_back(hashes[s]);
                }

                bool mutated{false};
                const uint256 root{ComputeMerkleRoot(
                    std::move(leaves), mutate ? &mutated : nullptr)};
                assert(root == expected_root);
            });
    }
}

BENCHMARK(MerkleRoot);
