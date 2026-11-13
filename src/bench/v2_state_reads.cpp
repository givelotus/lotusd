// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <lotus_v2/disk_state.h>
#include <random.h>

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * Cost of one coin insert followed by one coin read inside a disk-state
 * transaction that already holds `ops` earlier inserts. The V2 block
 * connector works this way: per transaction it reads coins (spent inputs,
 * created-output occupancy) between writes, so every read flushes the
 * transaction's staged tree nodes. The time per operation must not grow
 * with the number of earlier operations in the block.
 */
namespace {

using namespace lotus::v2;

void Ok(bool ok, const DiskStateError &error) {
    if (!ok) {
        throw std::runtime_error("V2 state bench: " + error.message);
    }
}

Coin MakeCoin(FastRandomContext &rng) {
    Coin coin;
    const uint256 id = rng.rand256();
    std::copy(id.begin(), id.end(), coin.outpoint.tx_id.begin());
    coin.output.value = 1000;
    coin.output.branches = {Hash{1}};
    coin.output.paths = {{0}};
    coin.creation_height = 1;
    return coin;
}

void InterleavedReads(benchmark::Bench &bench, size_t ops) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("lotus-v2-state-reads-" + GetRandHash().ToString().substr(0, 16));
    FastRandomContext rng(/*fDeterministic=*/true);
    DiskStateOptions options;
    options.identity[0] = 1;
    options.profile_digest[0] = 2;
    DiskStateMetadata meta;
    meta.header = {1};
    DiskStateError error;
    {
        DiskStateStore store;
        Ok(DiskStateStore::Open(dir.string(), options, meta, store, error), error);
        // A committed base set, so reads and tree paths reach the database.
        DiskStateTransaction seed;
        Ok(store.Begin(seed, error), error);
        for (size_t i = 0; i < 20'000; ++i) {
            Ok(seed.Insert(MakeCoin(rng), error), error);
        }
        meta.tip[0] = 1;
        Ok(seed.Commit(meta, error), error);
        seed.Abort();
        std::vector<Coin> coins;
        for (size_t i = 0; i < ops; ++i) {
            coins.push_back(MakeCoin(rng));
        }
        bench.batch(ops).unit("op").epochs(3).epochIterations(1).run([&] {
            DiskStateTransaction tx;
            Ok(store.Begin(tx, error), error);
            std::optional<Coin> found;
            for (const Coin &coin : coins) {
                Ok(tx.Insert(coin, error), error);
                Ok(tx.ReadCoin(coin.outpoint, found, error) && found, error);
            }
            tx.Abort();
        });
    }
    std::filesystem::remove_all(dir);
}

} // namespace

static void V2StateInsertRead1k(benchmark::Bench &bench) {
    InterleavedReads(bench, 1'000);
}
static void V2StateInsertRead4k(benchmark::Bench &bench) {
    InterleavedReads(bench, 4'000);
}
static void V2StateInsertRead16k(benchmark::Bench &bench) {
    InterleavedReads(bench, 16'000);
}

BENCHMARK(V2StateInsertRead1k);
BENCHMARK(V2StateInsertRead4k);
BENCHMARK(V2StateInsertRead16k);
