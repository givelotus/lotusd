// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/fast_sync_serve.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <primitives/block_state_store.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/fs.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <vector>

/**
 * What one fast-sync request costs the node that serves it, for a coin set
 * of 10,000, 100,000 and 1,000,000 coins: a getutxoshard (a depth-8 shard,
 * a different one each time), a getutxoroots and a getblockundo (a block
 * spending 200 coins) that no kept reply answers.
 *
 * "Copy" is how the node answered until now: every coin of the state
 * copied out of the tree and sorted, filled into a UtxoSet (or a map, for
 * an undo), and the reply exported from that. "CopyCoins" is the first step
 * alone, the part made under the lock that block states are changed under.
 * "Tree" is how it answers now: walks down the tree to what the reply
 * carries. "Stored" runs on a tree whose nodes are in a UtxoTreeStore, read
 * through a node cache too small to hold them, as a node whose coins do not
 * fit in memory reads them.
 *
 * To reproduce:
 *   ninja src/bench/bitcoin-bench
 *   src/bench/bitcoin-bench -filter='UtxoServe.*'
 * Peak memory of one kind of request: run one benchmark under
 * `/usr/bin/time -l` (macOS) or `/usr/bin/time -v` (Linux) and compare the
 * Copy and Tree runs of the same size, which build the same tree.
 */
namespace {

const lotus::v2::ChainId CHAIN{{0xBE}};
constexpr size_t UNDO_SPENT_COINS = 200;

lotus::v2::Coin MakeCoin(FastRandomContext &rng, const lotus::v2::Hash &txid,
                         uint32_t index) {
    lotus::v2::Coin coin;
    coin.outpoint.tx_id = txid;
    coin.outpoint.index = index;
    coin.output.value = 1 + rng.randrange(1'000'000);
    coin.output.branches = {
        lotus::v2::BranchLeaf(std::vector<uint8_t>(33, 0x4e))};
    coin.output.paths = {{0}};
    coin.creation_height = 1 + rng.randrange(1000);
    coin.creation_parent_mtp = 1'000'000 + coin.creation_height * 120;
    coin.fee_per_output = 100;
    coin.expiration_height = 1'000'000;
    return coin;
}

// Coins of transactions with one to four outputs each.
std::vector<lotus::v2::Coin> MakeCoins(size_t count) {
    FastRandomContext rng(/*fDeterministic=*/true);
    std::vector<lotus::v2::Coin> coins;
    coins.reserve(count);
    while (coins.size() < count) {
        lotus::v2::Hash txid;
        const uint256 id = rng.rand256();
        std::memcpy(txid.data(), id.begin(), 32);
        const uint32_t outputs = 1 + rng.randrange(4);
        for (uint32_t i = 0; i < outputs && coins.size() < count; ++i) {
            coins.push_back(MakeCoin(rng, txid, i));
        }
    }
    return coins;
}

lotus::v2::Header MakeHeader(const lotus::v2::SmtNodePtr &root,
                             const lotus::v2::MonetaryState &monetary) {
    lotus::v2::Header h{};
    h.version = 2;
    h.prev_id.fill(0x11);
    h.bits = 0x207fffff;
    h.time = 1'000'000;
    h.nonce = 42;
    h.size = lotus::v2::HEADER_SIZE + 4;
    h.height = 1000;
    h.tx_root.fill(0x22);
    h.state_root =
        lotus::v2::StateRoot(CHAIN, h.height, lotus::v2::SmtRoot(root), monetary);
    return h;
}

struct Served {
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::SmtNodePtr root;
    lotus::v2::MonetaryState monetary;
    lotus::v2::Header header;
    lotus::v2::Hash pivot_id{};
    std::vector<lotus::v2::Outpoint> spent;
    std::optional<BlockStateStore> store;
};

void Prepare(Served &served, size_t count, bool stored, const fs::path &dir) {
    served.coins = MakeCoins(count);
    lotus::v2::SmtBatchUpdateParallel(
        served.root, std::span<const lotus::v2::Outpoint>{}, served.coins);
    served.monetary = lotus::v2::GetInitialV2MonetaryState();
    served.header = MakeHeader(served.root, served.monetary);
    lotus::v2::BlockId(CHAIN, served.header, served.pivot_id);
    for (size_t i = 0; i < UNDO_SPENT_COINS; ++i) {
        served.spent.push_back(
            served.coins[(i * 7919) % served.coins.size()].outpoint);
    }
    if (stored) {
        fs::remove_all(dir);
        served.store.emplace(fs::PathToString(dir), CHAIN);
        StoredBlockState state;
        state.utxo_root = served.root;
        state.mon_state = served.monetary;
        state.height = 1;
        BlockHash block;
        block.SetNull();
        served.store->Flush(block, state, {}, 0);
        served.root = served.store->Flushed()->second.utxo_root;
        // A node cache of 4 MiB: most reads go to the store.
        lotus::v2::SetSmtNodeCacheBytesForTest(size_t{4} << 20);
    }
    served.coins = {};
}

// The handlers' copy of the coin set (CollectSmtCoins and the sort in
// GetV2BlockStateCoinsAndMonetary).
void CollectCoins(const lotus::v2::SmtNodePtr &node,
                  std::vector<lotus::v2::Coin> &out) {
    if (!node) {
        return;
    }
    lotus::v2::SmtNodePtr hold;
    const lotus::v2::SmtNode *loaded = lotus::v2::SmtLoad(node, hold);
    if (loaded->IsLeaf()) {
        out.push_back(*loaded->coin);
        return;
    }
    CollectCoins(loaded->child[0], out);
    CollectCoins(loaded->child[1], out);
}

std::vector<lotus::v2::Coin> CopyCoins(const lotus::v2::SmtNodePtr &root) {
    std::vector<lotus::v2::Coin> coins;
    CollectCoins(root, coins);
    std::sort(coins.begin(), coins.end(),
              [](const lotus::v2::Coin &a, const lotus::v2::Coin &b) {
                  if (a.outpoint.tx_id != b.outpoint.tx_id) {
                      return a.outpoint.tx_id < b.outpoint.tx_id;
                  }
                  return a.outpoint.index < b.outpoint.index;
              });
    return coins;
}

lotus::v2::UtxoSet CopySet(const lotus::v2::SmtNodePtr &root) {
    lotus::v2::UtxoSet set;
    for (const auto &coin : CopyCoins(root)) {
        set.Insert(coin);
    }
    return set;
}

size_t Shard(const Served &served, bool copy, uint16_t prefix) {
    lotus::v2::UtxoShardMessage msg;
    std::string error;
    bool ok;
    if (copy) {
        ok = lotus::v2::ExportUtxoShard(CopySet(served.root), served.pivot_id,
                                        8, prefix, msg, error);
    } else {
        ok = lotus::v2::ExportUtxoShardFromTree(served.root, served.pivot_id,
                                                8, prefix, msg, error);
    }
    std::vector<uint8_t> payload;
    if (ok) {
        lotus::v2::EncodeUtxoShardMessage(msg, payload, error);
    }
    return payload.size();
}

size_t Roots(const Served &served, bool copy) {
    lotus::v2::UtxoRootsMessage msg;
    std::string error;
    if (copy) {
        lotus::v2::ExportUtxoRoots(CopySet(served.root), CHAIN, served.header,
                                   served.monetary, msg, error);
    } else {
        lotus::v2::ExportUtxoRootsFromTree(served.root, CHAIN, served.header,
                                           served.monetary, msg, error);
    }
    return lotus::v2::EncodeUtxoRootsMessage(msg).size();
}

struct OutpointLess {
    bool operator()(const lotus::v2::Outpoint &a,
                    const lotus::v2::Outpoint &b) const {
        if (a.tx_id != b.tx_id) {
            return a.tx_id < b.tx_id;
        }
        return a.index < b.index;
    }
};

size_t Undo(const Served &served, bool copy) {
    lotus::v2::BlockUndoMessage msg;
    msg.block_id = served.pivot_id;
    msg.parent_monetary_state = lotus::v2::EncodeMonetaryState(served.monetary);
    if (copy) {
        std::map<lotus::v2::Outpoint, lotus::v2::Coin, OutpointLess> view;
        for (const auto &coin : CopyCoins(served.root)) {
            view.emplace(coin.outpoint, coin);
        }
        for (const auto &op : served.spent) {
            msg.prior_spent_coins.push_back(view.at(op));
        }
    } else {
        for (const auto &op : served.spent) {
            msg.prior_spent_coins.push_back(
                *lotus::v2::SmtFind(served.root, op));
        }
    }
    std::vector<uint8_t> payload;
    std::string error;
    lotus::v2::EncodeBlockUndoMessage(msg, msg.prior_spent_coins.size(),
                                      payload, error);
    return payload.size();
}

enum class Kind { COPY, SHARD, ROOTS, UNDO };

void Serve(benchmark::Bench &bench, Kind kind, size_t count, bool copy,
           bool stored) {
    const auto testing_setup{
        MakeNoLogFileContext<const TestingSetup>(ChainType::REGTEST)};
    Served served;
    Prepare(served, count, stored,
            testing_setup->m_args.GetDataDirBase() / "utxo_serving");
    // A copy of a million coins takes seconds: a few runs of one request.
    if (copy && count >= 100'000) {
        bench.epochs(3).epochIterations(1).warmup(0);
    } else if (!copy) {
        bench.minEpochIterations(20);
    }
    uint16_t prefix = 0;
    bench.unit("request").run([&] {
        size_t bytes = 0;
        switch (kind) {
            case Kind::COPY:
                bytes = CopyCoins(served.root).size();
                break;
            case Kind::SHARD:
                bytes = Shard(served, copy, prefix);
                prefix = (prefix + 1) & 0xFF;
                break;
            case Kind::ROOTS:
                bytes = Roots(served, copy);
                break;
            case Kind::UNDO:
                bytes = Undo(served, copy);
                break;
        }
        ankerl::nanobench::doNotOptimizeAway(bytes);
    });
    if (stored) {
        lotus::v2::SetSmtNodeCacheBytesForTest(lotus::v2::SMT_NODE_CACHE_BYTES);
    }
}

#define SERVE_BENCH(name, kind, count, copy, stored)                           \
    void name(benchmark::Bench &bench) {                                       \
        Serve(bench, Kind::kind, count, copy, stored);                         \
    }                                                                          \
    BENCHMARK(name)

// The copy alone: what the node did under the lock of its block states.
SERVE_BENCH(UtxoServeCopyCoins10k, COPY, 10'000, true, false)
SERVE_BENCH(UtxoServeCopyCoins100k, COPY, 100'000, true, false)
SERVE_BENCH(UtxoServeCopyCoins1M, COPY, 1'000'000, true, false)

SERVE_BENCH(UtxoServeShardCopy10k, SHARD, 10'000, true, false)
SERVE_BENCH(UtxoServeShardTree10k, SHARD, 10'000, false, false)
SERVE_BENCH(UtxoServeShardCopy100k, SHARD, 100'000, true, false)
SERVE_BENCH(UtxoServeShardTree100k, SHARD, 100'000, false, false)
SERVE_BENCH(UtxoServeShardCopy1M, SHARD, 1'000'000, true, false)
SERVE_BENCH(UtxoServeShardTree1M, SHARD, 1'000'000, false, false)
SERVE_BENCH(UtxoServeShardStoredCopy100k, SHARD, 100'000, true, true)
SERVE_BENCH(UtxoServeShardStoredTree100k, SHARD, 100'000, false, true)
SERVE_BENCH(UtxoServeShardStoredTree1M, SHARD, 1'000'000, false, true)

SERVE_BENCH(UtxoServeRootsCopy10k, ROOTS, 10'000, true, false)
SERVE_BENCH(UtxoServeRootsTree10k, ROOTS, 10'000, false, false)
SERVE_BENCH(UtxoServeRootsCopy100k, ROOTS, 100'000, true, false)
SERVE_BENCH(UtxoServeRootsTree100k, ROOTS, 100'000, false, false)
SERVE_BENCH(UtxoServeRootsCopy1M, ROOTS, 1'000'000, true, false)
SERVE_BENCH(UtxoServeRootsTree1M, ROOTS, 1'000'000, false, false)
SERVE_BENCH(UtxoServeRootsStoredTree1M, ROOTS, 1'000'000, false, true)

SERVE_BENCH(UtxoServeUndoCopy10k, UNDO, 10'000, true, false)
SERVE_BENCH(UtxoServeUndoTree10k, UNDO, 10'000, false, false)
SERVE_BENCH(UtxoServeUndoCopy100k, UNDO, 100'000, true, false)
SERVE_BENCH(UtxoServeUndoTree100k, UNDO, 100'000, false, false)
SERVE_BENCH(UtxoServeUndoCopy1M, UNDO, 1'000'000, true, false)
SERVE_BENCH(UtxoServeUndoTree1M, UNDO, 1'000'000, false, false)
SERVE_BENCH(UtxoServeUndoStoredTree1M, UNDO, 1'000'000, false, true)

} // namespace
