// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <lotus_v2/sparse_state.h>
#include <random.h>

#include <vector>

/**
 * Cost of building a lotus::v2::UtxoSet from a list of coins, per coin.
 *
 * The node builds one whenever it turns a stored state into a set it can
 * prove from: serving fast-sync roots and shards, assembling a downloaded
 * state, and loading a state at startup. Each insert used to compare the new
 * coin against every coin already present, so a set of n coins cost O(n^2)
 * (about 208 s for 300,000 coins). Inserts are now keyed, so the per-coin
 * cost should grow only with log n between the two sizes below.
 *
 * Reproduce: build the bench target, then
 *   src/bench/bench_bitcoin -filter='V2UtxoSet.*'
 */
namespace {

std::vector<lotus::v2::Coin> MakeCoins(size_t n) {
    FastRandomContext rng(/*fDeterministic=*/true);
    std::vector<lotus::v2::Coin> coins(n);
    lotus::v2::Hash branch;
    branch.fill(0x11);
    for (auto &coin : coins) {
        const uint256 txid = rng.rand256();
        std::copy(txid.begin(), txid.end(), coin.outpoint.tx_id.begin());
        coin.outpoint.index = rng.randrange(4);
        coin.output.value = 1000;
        coin.output.branches = {branch};
        coin.output.paths = {{0}};
        coin.creation_height = 7;
    }
    return coins;
}

void BuildSet(benchmark::Bench &bench, size_t n) {
    const auto coins = MakeCoins(n);
    bench.batch(n).unit("coin").run([&] {
        lotus::v2::UtxoSet set;
        for (const auto &coin : coins) set.Insert(coin);
        ankerl::nanobench::doNotOptimizeAway(set.Size());
    });
}

} // namespace

static void V2UtxoSetBuild10k(benchmark::Bench &bench) {
    BuildSet(bench, 10'000);
}
static void V2UtxoSetBuild100k(benchmark::Bench &bench) {
    BuildSet(bench, 100'000);
}

BENCHMARK(V2UtxoSetBuild10k);
BENCHMARK(V2UtxoSetBuild100k);
