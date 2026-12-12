// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/utxo_tree_store.h>
#include <primitives/block_state_store.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/fs.h>

#include <cstring>
#include <vector>

/**
 * What the UTXO tree store costs: writing the tree of 10,000 coins in one
 * flush, and reading back every node of it, one record at a time, as a tree
 * that is not in memory is read.
 */
namespace {

constexpr size_t COINS = 10'000;
const lotus::v2::ChainId CHAIN{{0xBE}};

std::shared_ptr<const lotus::v2::SmtNode> MakeTree(FastRandomContext &rng) {
    std::shared_ptr<const lotus::v2::SmtNode> root;
    for (size_t i = 0; i < COINS; ++i) {
        lotus::v2::Coin coin;
        const uint256 id = rng.rand256();
        std::memcpy(coin.outpoint.tx_id.data(), id.begin(), 32);
        coin.output.value = 1 + rng.randrange(1'000'000);
        coin.output.legacy_script = std::vector<uint8_t>(25, 0x51);
        coin.creation_height = 1;
        coin.expiration_height = 100'000;
        lotus::v2::SmtInsert(root, coin);
    }
    return root;
}

StoredBlockState StateOf(std::shared_ptr<const lotus::v2::SmtNode> root) {
    StoredBlockState state;
    state.utxo_root = std::move(root);
    state.mon_state = lotus::v2::GetInitialV2MonetaryState();
    state.height = 1;
    return state;
}

void UtxoTreeFlush10k(benchmark::Bench &bench) {
    const auto testing_setup{MakeNoLogFileContext<const TestingSetup>(
        ChainType::REGTEST)};
    const fs::path dir = testing_setup->m_args.GetDataDirBase() / "flush10k";
    FastRandomContext rng(/*fDeterministic=*/true);
    const StoredBlockState state = StateOf(MakeTree(rng));
    BlockHash block;
    block.SetNull();
    bench.unit("flush").minEpochIterations(10).run([&] {
        fs::remove_all(dir);
        BlockStateStore store(fs::PathToString(dir), CHAIN);
        store.Flush(block, state, {}, 0);
    });
}

void UtxoTreeReadNodes10k(benchmark::Bench &bench) {
    const auto testing_setup{MakeNoLogFileContext<const TestingSetup>(
        ChainType::REGTEST)};
    const fs::path dir = testing_setup->m_args.GetDataDirBase() / "read10k";
    FastRandomContext rng(/*fDeterministic=*/true);
    BlockHash block;
    block.SetNull();
    BlockStateStore store(fs::PathToString(dir), CHAIN);
    store.Flush(block, StateOf(MakeTree(rng)), {}, 0);
    std::vector<lotus::v2::Hash> nodes;
    store.Nodes().ForEachNode(
        [&](const lotus::v2::Hash &hash, std::span<const uint8_t>) {
            nodes.push_back(hash);
        });
    bench.batch(nodes.size()).unit("node").run([&] {
        size_t bytes = 0;
        for (const auto &hash : nodes) {
            bytes += store.Nodes().ReadNode(hash)->size();
        }
        ankerl::nanobench::doNotOptimizeAway(bytes);
    });
}

} // namespace

BENCHMARK(UtxoTreeFlush10k);
BENCHMARK(UtxoTreeReadNodes10k);
