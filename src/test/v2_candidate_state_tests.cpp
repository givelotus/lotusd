// Copyright (c) 2026 The Lotus developers
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <lotus_v2/candidate_state_key.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>
#include <stdexcept>
#include <type_traits>
#include <future>
#include <thread>
#include <fstream>
#include <filesystem>
#include <chrono>
#ifndef WIN32
#include <sys/stat.h>
#endif

BOOST_FIXTURE_TEST_SUITE(v2_candidate_state_tests, BasicTestingSetup)
BOOST_AUTO_TEST_CASE(key_binds_bytes_ignored_by_old_fingerprint) {
    std::array<uint8_t, 32> parent{}, id{}, hash{};
    auto key = [&](const auto &p, const auto &i, const auto &h) {
        lotus::v2::CandidateStateHasher hasher(p);
        hasher.Add(i, h);
        return hasher.Finalize();
    };
    const auto original = key(parent, id, hash);
    // Each old fingerprint read only bytes0..7. These pairs collide exactly
    // under that mixer while differing in an authenticated identity byte.
    id[31] = 1;
    BOOST_CHECK(original != key(parent, id, hash));
    id[31] = 0;
    hash[31] = 1;
    BOOST_CHECK(original != key(parent, id, hash));
    hash[31] = 0;
    parent[31] = 1;
    BOOST_CHECK(original != key(parent, id, hash));
}
BOOST_AUTO_TEST_CASE(reject_mismatched_header_before_recording_candidate) {
    CBlock block;
    block.nBits = 0x207fffff;
    const auto correct = ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, false);
    block.hashStateRoot = correct;
    BOOST_CHECK_NO_THROW(RecordV2BlockState(block, block.GetHash(), BlockHash{}, 1, 0));
    block.hashStateRoot.begin()[0] ^= 1;
    // Warm candidate cache is hit in both calls. A hit still cannot authenticate
    // a header whose declared state root disagrees with the computed state.
    BOOST_CHECK_THROW(RecordV2BlockState(block, block.GetHash(), BlockHash{}, 1, 0),
                      std::invalid_argument);
    BOOST_CHECK(ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, true) == correct);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(!GetV2BlockStateSnapshot(block.GetHash(), root, monetary));
    BOOST_CHECK(ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, false) == correct);
}
BOOST_AUTO_TEST_CASE(accepted_zero_root_state_uses_actual_header_hash) {
    CBlock block;
    block.nBits = 0x207fffff;
    block.nNonce = 0x1003;
    const auto expected = ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, false);
    const auto actual_hash = block.GetHash();
    CBlock synthetic = block;
    synthetic.hashStateRoot = expected;
    BOOST_REQUIRE(actual_hash != synthetic.GetHash());
    BOOST_CHECK_THROW(RecordV2BlockState(block, actual_hash, BlockHash{}, 1, 0), std::invalid_argument);
    BOOST_CHECK_NO_THROW(RecordV2BlockState(block, actual_hash, BlockHash{}, 1, 0, true));
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(GetV2BlockStateSnapshot(actual_hash, root, monetary));
    BOOST_CHECK(!GetV2BlockStateSnapshot(synthetic.GetHash(), root, monetary));
    block.hashStateRoot = expected;
    block.hashStateRoot.begin()[0] ^= 1;
    BOOST_CHECK_THROW(RecordV2BlockState(block, block.GetHash(), BlockHash{}, 1, 0, true), std::invalid_argument);
}
namespace {
std::filesystem::path FreshDir(const char *name) {
    return std::filesystem::temp_directory_path() /
           (std::string(name) +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count()));
}

CTransactionRef CoinbaseAt(uint64_t height) {
    CMutableTransaction cb;
    cb.nVersion = 7;
    cb.vin.resize(1);
    cb.vin[0].prevout = COutPoint();
    cb.vin[0].nFlags = 2;
    // The amount makes each block's coin a different one.
    cb.vout.push_back(OpTrueOutput(int64_t(100 + height) * SATOSHI));
    return MakeTransactionRef(std::move(cb));
}

// A chain of blocks with one coin each, on a genesis whose state is recorded:
// a block's history leaf carries the work of its parent's bits, so the first
// block needs the state of the one before it.
std::vector<CBlock> RecordChain(uint64_t length, uint32_t nonce) {
    std::vector<CBlock> chain;
    BlockHash previous{uint256::ONE};
    CBlock genesis;
    genesis.nBits = 0x207fffff;
    genesis.hashStateRoot =
        ComputeV2BlockStateRoot(genesis, BlockHash(), 0, 0, false);
    RecordV2BlockState(genesis, previous, BlockHash(), 0, 0);
    for (uint64_t height = 1; height <= length; ++height) {
        CBlock block;
        block.nBits = 0x207fffff;
        block.nHeight = height;
        block.nNonce = nonce;
        block.hashPrevBlock = previous;
        block.vtx.push_back(CoinbaseAt(height));
        block.hashStateRoot =
            ComputeV2BlockStateRoot(block, previous, height, 0, false);
        BOOST_REQUIRE(!block.hashStateRoot.IsNull());
        RecordV2BlockState(block, block.GetHash(), previous, height, 0);
        previous = block.GetHash();
        chain.push_back(block);
    }
    return chain;
}

bool StateGivesRoot(const CBlock &block) {
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    if (!GetV2BlockStateSnapshot(block.GetHash(), root, monetary)) {
        return false;
    }
    // Every node of the tree can be read.
    uint64_t coins = 0;
    lotus::v2::SmtForEachNode(root, [&](const lotus::v2::SmtNodePtr &node) {
        coins += node->IsLeaf();
    });
    BOOST_CHECK_EQUAL(coins, root ? root->count : 0);
    const auto digest = lotus::v2::StateRoot(
        GetActiveV2ChainId(), block.nHeight, lotus::v2::SmtRoot(root), monetary);
    return std::equal(digest.begin(), digest.end(), block.hashStateRoot.begin());
}

uint64_t TreeNodes(const BlockHash &block) {
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(block, root, monetary));
    uint64_t nodes = 0;
    lotus::v2::SmtForEachNode(root,
                              [&](const lotus::v2::SmtNodePtr &) { ++nodes; });
    return nodes;
}
} // namespace

// Recording a block's state writes nothing. The nodes it created are counted
// until a flush stores the tree of one block; then only that block's tree
// is at hand, read from the store, and a child is derived from it.
BOOST_AUTO_TEST_CASE(states_stay_in_memory_until_a_flush) {
    ForgetBlockStatesForTest();
    const auto dir = FreshDir("lotus-flush-states-");
    OpenBlockStateStore(dir.string());
    BOOST_CHECK(GetBlockStateStoreInfo(dir.string()).open);
    BOOST_CHECK(GetBlockStateStoreInfo(dir.string()).flushed_block.IsNull());

    // What each block adds to the count is the memory of the nodes its tree
    // has and its parent's tree lacks.
    uint64_t expected_bytes = 0;
    std::shared_ptr<const lotus::v2::SmtNode> parent_root;
    const std::vector<CBlock> chain = RecordChain(30, 0x5701);
    for (const CBlock &block : chain) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(block.GetHash(), root, monetary));
        lotus::v2::SmtDiff(
            parent_root, root, [](const lotus::v2::Hash &) {},
            [&](const lotus::v2::SmtNodePtr &node) {
                expected_bytes += lotus::v2::SmtNodeMemory(*node);
            });
        parent_root = root;
    }
    BlockStateStoreInfo info = GetBlockStateStoreInfo(dir.string());
    BOOST_CHECK_EQUAL(info.states, 0U);
    BOOST_CHECK_EQUAL(info.nodes, 0U);
    BOOST_CHECK_GT(expected_bytes, 0U);
    BOOST_CHECK_EQUAL(info.unflushed_bytes, expected_bytes);
    for (const CBlock &block : chain) {
        BOOST_CHECK(StateGivesRoot(block));
    }

    // Flush at block 25: its tree is stored, the records of blocks 21 and
    // up are kept, and the count starts again.
    const CBlock &flushed = chain[24];
    const BlockStateFlushResult result =
        FlushBlockStates(dir.string(), flushed.GetHash(), 25, 21);
    info = GetBlockStateStoreInfo(dir.string());
    BOOST_CHECK(info.flushed_block == flushed.GetHash());
    BOOST_CHECK_EQUAL(info.flushed_height, 25U);
    BOOST_CHECK_EQUAL(info.unflushed_bytes, 0U);
    BOOST_CHECK_EQUAL(info.states, 10U);
    BOOST_CHECK_EQUAL(result.states_written, 31U);
    BOOST_CHECK_EQUAL(info.nodes, TreeNodes(flushed.GetHash()));
    BOOST_CHECK_EQUAL(result.nodes_written, info.nodes);
    BOOST_CHECK_EQUAL(result.nodes_deleted, 0U);
    for (const CBlock &block : chain) {
        // Only the flushed block's tree is at hand; what else a recent
        // block commits to is on record.
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_CHECK_EQUAL(
            GetV2BlockStateSnapshot(block.GetHash(), root, monetary),
            block.nHeight == 25);
        BOOST_CHECK_EQUAL(GetV2CommittedMonetaryState(block.GetHash(),
                                                      block.nHeight, monetary),
                          block.nHeight >= 21);
    }
    BOOST_CHECK(StateGivesRoot(flushed));

    // After a restart the store alone gives that tree, and the blocks above
    // are derived from it again.
    for (int reopened = 0; reopened < 2; ++reopened) {
        CloseBlockStateStore(dir.string());
        ForgetBlockStatesForTest();
        OpenBlockStateStore(dir.string());
        BOOST_CHECK(StateGivesRoot(flushed));
        std::shared_ptr<const lotus::v2::SmtNode> stored;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(flushed.GetHash(), stored, monetary));
        BOOST_CHECK(!stored->IsLoaded());
    }
    for (size_t i = 25; i < chain.size(); ++i) {
        const CBlock &block = chain[i];
        RecordV2BlockState(block, block.GetHash(), block.hashPrevBlock,
                           block.nHeight, 0);
        BOOST_CHECK(StateGivesRoot(block));
    }
    BOOST_CHECK_GT(GetBlockStateStoreInfo(dir.string()).unflushed_bytes, 0U);

    // Flush at block 30, then step back to block 28 by undoing blocks: each
    // block's tree gained its parent's coinbase coin and nothing else (a
    // block's own coinbase coin enters the tree with its child), and that
    // coin is on the parent's record.
    FlushBlockStates(dir.string(), chain[29].GetHash(), 30, 0);
    BOOST_CHECK_EQUAL(GetBlockStateStoreInfo(dir.string()).nodes,
                      TreeNodes(chain[29].GetHash()));
    for (size_t i = 29; i >= 28; --i) {
        const CBlock &child = chain[i];
        const CBlock &parent = chain[i - 1];
        lotus::v2::MonetaryState monetary;
        lotus::v2::HeaderHistoryFrontier frontier;
        BOOST_REQUIRE(GetRecordedBlockState(parent.GetHash(), monetary, frontier));
        std::vector<lotus::v2::Coin> parent_pending;
        BOOST_REQUIRE(
            GetV2BlockPendingCoinbase(parent.GetHash(), parent_pending));
        BOOST_REQUIRE_EQUAL(parent_pending.size(), 1U);
        BOOST_CHECK(std::memcmp(parent_pending[0].outpoint.tx_id.data(),
                                parent.vtx[0]->GetId().begin(), 32) == 0);
        // The child's own coinbase coin is not in its tree.
        lotus::v2::Outpoint own{};
        std::memcpy(own.tx_id.data(), child.vtx[0]->GetId().begin(), 32);
        lotus::v2::Hash committed{};
        std::memcpy(committed.data(), parent.hashStateRoot.begin(), 32);
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState unused;
        BOOST_REQUIRE(!GetV2BlockStateSnapshot(parent.GetHash(), root, unused));
        // An undo that does not lead to the tree the parent's header
        // commits to keeps nothing.
        BOOST_CHECK(!RecordParentBlockState(child.GetHash(), parent.GetHash(),
                                            parent.nHeight, {}, {}, {},
                                            monetary, frontier, parent.nBits,
                                            &committed));
        BOOST_CHECK(!GetV2BlockStateSnapshot(parent.GetHash(), root, unused));
        // Neither does one that takes out a coin that is not the parent's
        // coinbase coin as recorded.
        std::vector<lotus::v2::Coin> forged = parent_pending;
        forged[0].output.value += 1;
        BOOST_CHECK(!RecordParentBlockState(child.GetHash(), parent.GetHash(),
                                            parent.nHeight, {}, {}, forged,
                                            monetary, frontier, parent.nBits,
                                            &committed));
        BOOST_CHECK(!GetV2BlockStateSnapshot(parent.GetHash(), root, unused));
        BOOST_REQUIRE(RecordParentBlockState(child.GetHash(), parent.GetHash(),
                                             parent.nHeight, {&own, 1}, {},
                                             parent_pending, monetary,
                                             frontier, parent.nBits,
                                             &committed));
        BOOST_CHECK(StateGivesRoot(parent));
        // The parent holds its coinbase coin for its child again.
        std::vector<lotus::v2::Coin> held;
        BOOST_REQUIRE(GetV2BlockPendingCoinbase(parent.GetHash(), held));
        BOOST_CHECK_EQUAL(held.size(), 1U);
        BOOST_REQUIRE(GetV2BlockStateSnapshot(parent.GetHash(), root, unused));
        BOOST_CHECK(!lotus::v2::SmtFind(root, parent_pending[0].outpoint));
    }
    {
        // Without the child's state there is nothing to derive from.
        lotus::v2::MonetaryState monetary;
        lotus::v2::HeaderHistoryFrontier frontier;
        BOOST_CHECK_THROW(
            RecordParentBlockState(chain[21].GetHash(), chain[20].GetHash(), 21,
                                   {}, {}, {}, monetary, frontier, 0, nullptr),
            V2StateCacheError);
    }
    // Flushed there, the store holds that block's tree and no node of
    // another.
    const BlockStateFlushResult back =
        FlushBlockStates(dir.string(), chain[27].GetHash(), 28, 0);
    // The two historical records were already on disk. Only the new
    // flushed tip itself needs writing.
    BOOST_CHECK_EQUAL(back.states_written, 1U);
    BOOST_CHECK_GT(back.nodes_deleted, 0U);
    BOOST_CHECK_EQUAL(GetBlockStateStoreInfo(dir.string()).nodes,
                      TreeNodes(chain[27].GetHash()));
    BOOST_CHECK(StateGivesRoot(chain[27]));
    // A block can still be built on it.
    CBlock next;
    next.nBits = 0x207fffff;
    next.nHeight = 29;
    next.hashPrevBlock = chain[27].GetHash();
    next.vtx.push_back(CoinbaseAt(31));
    BOOST_CHECK(
        !ComputeV2BlockStateRoot(next, chain[27].GetHash(), 29, 0, false).IsNull());

    CloseBlockStateStore(dir.string());
    ForgetBlockStatesForTest();
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(unusable_store_is_an_error_and_nothing_is_published) {
    ForgetBlockStatesForTest();
    const auto dir = FreshDir("lotus-import-failure-");
    { std::ofstream obstruction(dir); obstruction << "not a directory"; }
    // A store that cannot be opened is reported; the node does not carry on
    // without one.
    BOOST_CHECK_THROW(OpenBlockStateStore(dir.string()), V2StateCacheError);
    BOOST_CHECK(!GetBlockStateStoreInfo(dir.string()).open);
    // Nor is a store that is not open written to.
    BOOST_CHECK_THROW(FlushBlockStates(dir.string(), BlockHash{uint256::ONE}, 1, 0),
                      V2StateCacheError);
    std::filesystem::remove(dir);
    OpenBlockStateStore(dir.string());
    BOOST_CHECK(GetBlockStateStoreInfo(dir.string()).open);
    const BlockHash hash{uint256::ONE};
    lotus::v2::MonetaryState monetary;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(BlockHash{}, root, monetary));
    BOOST_CHECK(!GetV2BlockStateSnapshot(hash, root, monetary));
    // A block whose state is not in memory cannot be flushed.
    BOOST_CHECK_THROW(FlushBlockStates(dir.string(), hash, 1, 0),
                      V2StateCacheError);
    BOOST_CHECK(GetBlockStateStoreInfo(dir.string()).flushed_block.IsNull());
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(hash, {}, monetary, lotus::v2::HeaderHistoryFrontier{}, {}, 0x207fffff, true));
    // An imported state is in memory only until it is flushed.
    CloseBlockStateStore(dir.string());
    OpenBlockStateStore(dir.string());
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
    FlushBlockStates(dir.string(), hash, 1, 0);
    CloseBlockStateStore(dir.string());
    ForgetBlockStatesForTest();
    BOOST_CHECK(!GetV2BlockStateSnapshot(hash, root, monetary));
    OpenBlockStateStore(dir.string());
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
    CloseBlockStateStore(dir.string());
    ForgetBlockStatesForTest();
    std::filesystem::remove_all(dir);
}
// The value total of the UTXO tree counts native atoms only and does not wrap
// at 2^64: five coins of 2^62 atoms sum to 5 * 2^62, a token coin of 2^63
// units adds nothing, and erasing coins subtracts exactly.
BOOST_AUTO_TEST_CASE(utxo_tree_value_total_is_wide_and_native_only) {
    const uint64_t big = uint64_t{1} << 62;
    auto coin_at = [](uint8_t n, uint64_t value, bool token) {
        lotus::v2::Coin coin;
        coin.outpoint.tx_id.fill(n);
        coin.outpoint.index = n;
        const uint8_t script[1] = {V2_OP_TRUE};
        coin.output = V0LeafV2Output(1 * SATOSHI, script);
        coin.output.value = value;
        if (token) {
            coin.output.flags |= 1;
            coin.output.token_id.fill(0x77);
        }
        coin.creation_height = 1;
        return coin;
    };
    std::shared_ptr<const lotus::v2::SmtNode> root;
    for (uint8_t n = 1; n <= 5; ++n) {
        lotus::v2::SmtInsert(root, coin_at(n, big, false));
    }
    BOOST_REQUIRE(root != nullptr);
    BOOST_CHECK_EQUAL(root->count, 5U);
    BOOST_CHECK(lotus::v2::SmtTotal(root) == lotus::v2::SmtValue{5} * big);
    BOOST_CHECK(lotus::v2::SmtTotal(root) > lotus::v2::SmtValue{UINT64_MAX});

    lotus::v2::SmtInsert(root, coin_at(9, uint64_t{1} << 63, true));
    BOOST_CHECK_EQUAL(root->count, 6U);
    BOOST_CHECK(lotus::v2::SmtTotal(root) == lotus::v2::SmtValue{5} * big);

    lotus::v2::SmtErase(root, coin_at(2, big, false).outpoint);
    lotus::v2::SmtErase(root, coin_at(9, 0, true).outpoint);
    BOOST_CHECK_EQUAL(root->count, 4U);
    BOOST_CHECK(lotus::v2::SmtTotal(root) == lotus::v2::SmtValue{4} * big);

    // The batch path builds the same totals.
    std::shared_ptr<const lotus::v2::SmtNode> batched;
    std::vector<lotus::v2::Coin> coins;
    for (uint8_t n = 1; n <= 40; ++n) {
        coins.push_back(coin_at(n, big, n % 8 == 0));
    }
    lotus::v2::SmtBatchUpdateParallel(batched, {}, coins);
    BOOST_REQUIRE(batched != nullptr);
    BOOST_CHECK_EQUAL(batched->count, 40U);
    BOOST_CHECK(lotus::v2::SmtTotal(batched) == lotus::v2::SmtValue{35} * big);

    // And the supply a block state reports is that total.
    const BlockHash hash{uint256::ONE};
    SetV2BlockCirculatingSupplyForTest(hash, lotus::v2::SmtTotal(batched));
    BOOST_CHECK(GetV2BlockCirculatingSupply(hash) == lotus::v2::SmtValue{35} * big);
    SetV2BlockCirculatingSupplyForTest(hash, 0);
}

BOOST_AUTO_TEST_SUITE_END()
