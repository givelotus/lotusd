// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Times the UtxoSet work of the three paths that load a whole coin set:
// installing a fast-sync pivot and loading a snapshot (insert every coin,
// then take the root), and one step of peeling a block back (insert every
// coin of the block's state, copy the set, erase the block's net outputs,
// restore the coins it spent, take the root).
//
// Usage: utxo_set_bench <coins> [<coins changed by the peeled block>]
//
// Prints one line: coins, seconds to insert them all, seconds for the root,
// and seconds for one whole peel step.

#include "sparse_state.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {
using lotus::v2::Coin;
using lotus::v2::Hash;
using lotus::v2::UtxoSet;
using Clock = std::chrono::steady_clock;

uint64_t g_state = 0x243f6a8885a308d3ULL;
uint64_t Next() {
    uint64_t z = (g_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

Coin RandomCoin() {
    Coin coin;
    for (auto &byte : coin.outpoint.tx_id) byte = uint8_t(Next());
    coin.outpoint.index = uint32_t(Next() % 4);
    coin.output.flags = 0;
    coin.output.value = 1000 + Next() % 1000000;
    Hash branch;
    branch.fill(0x11);
    coin.output.branches = {branch};
    coin.output.paths = {{0}};
    coin.creation_height = 1 + Next() % 1000;
    coin.creation_parent_mtp = 1234;
    coin.coinbase = false;
    return coin;
}

double Since(Clock::time_point start) {
    return std::chrono::duration<double>(Clock::now() - start).count();
}

bool Fill(UtxoSet &set, const std::vector<Coin> &coins) {
    for (const Coin &coin : coins) {
        if (!set.Insert(coin)) return false;
    }
    return true;
}
} // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <coins> [<changed coins>]\n", argv[0]);
        return 2;
    }
    const size_t count = std::strtoull(argv[1], nullptr, 10);
    const size_t changed = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 1000;
    std::vector<Coin> coins;
    coins.reserve(count);
    for (size_t i = 0; i < count; ++i) coins.push_back(RandomCoin());
    std::vector<Coin> restored;
    for (size_t i = 0; i < changed; ++i) restored.push_back(RandomCoin());

    // Pivot install and snapshot load.
    auto start = Clock::now();
    UtxoSet set;
    if (!Fill(set, coins)) {
        std::fprintf(stderr, "duplicate coin\n");
        return 1;
    }
    const double insert_seconds = Since(start);
    start = Clock::now();
    const Hash root = set.Root();
    const double root_seconds = Since(start);

    // One peel step.
    start = Clock::now();
    UtxoSet current;
    if (!Fill(current, coins)) return 1;
    UtxoSet parent = current;
    for (size_t i = 0; i < changed && i < coins.size(); ++i) {
        if (!parent.Erase(coins[coins.size() - 1 - i].outpoint)) return 1;
    }
    if (!Fill(parent, restored)) return 1;
    const Hash parent_root = parent.Root();
    const double peel_seconds = Since(start);

    std::printf("coins %zu insert %.3f s root %.3f s peel %.3f s (root %02x%02x, parent %02x%02x)\n",
                count, insert_seconds, root_seconds, peel_seconds, root[0], root[1],
                parent_root[0], parent_root[1]);
    return 0;
}
