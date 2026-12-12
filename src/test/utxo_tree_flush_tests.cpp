// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The UTXO tree of a chain state on disk: written by the flush that writes
// the coins, and brought back to the tip from the blocks when the node
// starts with a tree that is behind its coins or on another branch.

#include <chain.h>
#include <consensus/validation.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <mdbx.h>
#include <primitives/block.h>
#include <script/script.h>
#include <txdb.h>
#include <util/fs.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

struct TreeOnDiskSetup : TestChain100Setup {
    TreeOnDiskSetup()
        : TestChain100Setup(ChainType::REGTEST, {},
                            /*coins_db_in_memory=*/false) {}

    const CScript m_script{CScript() << ToByteVector(coinbaseKey.GetPubKey())
                                     << OP_CHECKSIG};
    size_t m_next_coinbase{0};

    Chainstate &Active() { return m_node.chainman->ActiveChainstate(); }

    std::string TreeDir() {
        return fs::PathToString(m_args.GetDataDirNet() / "chainstate" /
                                "utxo_tree");
    }

    BlockStateStoreInfo Store() { return GetBlockStateStoreInfo(TreeDir()); }

    CBlockIndex *Tip() {
        return WITH_LOCK(cs_main, return Active().m_chain.Tip());
    }

    // A block that spends coins of earlier blocks, creates coins, and
    // spends one of the coins it creates itself.
    void MineSpends() {
        const int height = Tip()->nHeight + 1;
        std::vector<CMutableTransaction> txs;
        for (int i = 0; i < 3; ++i) {
            const size_t n = m_next_coinbase++;
            BOOST_REQUIRE_LE(int(n) + 1 + 100, height);
            txs.push_back(CreateValidMempoolTransaction(
                m_coinbase_txns[n], 0, int(n) + 1, coinbaseKey, m_script,
                10 * COIN, /*submit=*/false));
        }
        txs.push_back(CreateValidMempoolTransaction(
            MakeTransactionRef(txs[0]), 0, height, coinbaseKey, m_script,
            5 * COIN, /*submit=*/false));
        const CBlock block = CreateAndProcessBlock(txs, m_script);
        BOOST_REQUIRE(Tip()->GetBlockHash() == block.GetHash());
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 5U);
    }

    lotus::v2::Hash TreeRoot(const CBlockIndex *index) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(
            GetV2BlockStateSnapshot(index->GetBlockHash(), root, monetary));
        return lotus::v2::SmtRoot(root);
    }

    bool HaveState(const CBlockIndex *index) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        return GetV2BlockStateSnapshot(index->GetBlockHash(), root, monetary);
    }

    uint64_t TreeNodes(const CBlockIndex *index) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(
            GetV2BlockStateSnapshot(index->GetBlockHash(), root, monetary));
        uint64_t nodes = 0;
        lotus::v2::SmtForEachNode(root,
                                  [&](const lotus::v2::SmtNodePtr &) { ++nodes; });
        return nodes;
    }

    // What a restart does to the tree: everything in memory is gone, and
    // the store is opened again.
    void ForgetTreesInMemory() {
        CloseBlockStateStore(TreeDir());
        OpenBlockStateStore(TreeDir());
    }

    // Changes one byte of the stored state of `block` behind the store's
    // back.
    void DamageStoredState(const BlockHash &block) {
        CloseBlockStateStore(TreeDir());
        MDBX_env *env = nullptr;
        BOOST_REQUIRE_EQUAL(mdbx_env_create(&env), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_env_set_maxdbs(env, 8), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(
            mdbx_env_open(env, TreeDir().c_str(), MDBX_ENV_DEFAULTS, 0600),
            MDBX_SUCCESS);
        MDBX_txn *txn = nullptr;
        BOOST_REQUIRE_EQUAL(
            mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &txn),
            MDBX_SUCCESS);
        MDBX_dbi dbi = 0;
        BOOST_REQUIRE_EQUAL(
            mdbx_dbi_open(txn, "block_states", MDBX_DB_DEFAULTS, &dbi),
            MDBX_SUCCESS);
        MDBX_val key{const_cast<uint8_t *>(block.begin()), 32};
        MDBX_val stored;
        BOOST_REQUIRE_EQUAL(mdbx_get(txn, dbi, &key, &stored), MDBX_SUCCESS);
        std::vector<uint8_t> value(
            static_cast<const uint8_t *>(stored.iov_base),
            static_cast<const uint8_t *>(stored.iov_base) + stored.iov_len);
        BOOST_REQUIRE_GT(value.size(), 12U);
        value[12] ^= 0xFF;
        MDBX_val changed{value.data(), value.size()};
        BOOST_REQUIRE_EQUAL(mdbx_put(txn, dbi, &key, &changed, MDBX_UPSERT),
                            MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_txn_commit(txn), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_env_close_ex(env, false), MDBX_SUCCESS);
        OpenBlockStateStore(TreeDir());
    }

    // Deletes every tree node from the store behind its back.
    void DeleteStoredNodes() {
        CloseBlockStateStore(TreeDir());
        MDBX_env *env = nullptr;
        BOOST_REQUIRE_EQUAL(mdbx_env_create(&env), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_env_set_maxdbs(env, 8), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(
            mdbx_env_open(env, TreeDir().c_str(), MDBX_ENV_DEFAULTS, 0600),
            MDBX_SUCCESS);
        MDBX_txn *txn = nullptr;
        BOOST_REQUIRE_EQUAL(
            mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &txn),
            MDBX_SUCCESS);
        MDBX_dbi dbi = 0;
        BOOST_REQUIRE_EQUAL(mdbx_dbi_open(txn, "nodes", MDBX_DB_DEFAULTS, &dbi),
                            MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_drop(txn, dbi, false), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_txn_commit(txn), MDBX_SUCCESS);
        BOOST_REQUIRE_EQUAL(mdbx_env_close_ex(env, false), MDBX_SUCCESS);
        OpenBlockStateStore(TreeDir());
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_tree_flush_tests, TreeOnDiskSetup)

// Connecting blocks writes nothing to the tree store; the flush of the
// chain state writes the tree of the tip, and what was held in memory for
// it counts towards the cache that triggers the flush.
BOOST_AUTO_TEST_CASE(tree_is_written_by_the_flush_of_the_coins) {
    mineBlocks(12);
    Active().ForceFlushStateToDisk();
    const BlockStateStoreInfo start = Store();
    BOOST_REQUIRE(start.open);
    BOOST_CHECK(start.flushed_block == Tip()->GetBlockHash());
    BOOST_CHECK_EQUAL(start.flushed_height, uint64_t(Tip()->nHeight));
    BOOST_CHECK_EQUAL(start.unflushed_bytes, 0U);
    BOOST_CHECK_EQUAL(start.nodes, TreeNodes(Tip()));

    uint64_t unflushed = 0;
    for (int block = 0; block < 3; ++block) {
        MineSpends();
        const BlockStateStoreInfo now = Store();
        // Nothing reached the disk, and the new nodes are accounted for.
        BOOST_CHECK(now.flushed_block == start.flushed_block);
        BOOST_CHECK_EQUAL(now.nodes, start.nodes);
        BOOST_CHECK_EQUAL(now.states, start.states);
        BOOST_CHECK_GT(now.unflushed_bytes, unflushed);
        unflushed = now.unflushed_bytes;
    }
    {
        LOCK(cs_main);
        const size_t coins = Active().CoinsTip().DynamicMemoryUsage();
        BOOST_CHECK(Active().GetCoinsCacheSizeState(coins + unflushed - 1, 0) ==
                    CoinsCacheSizeState::CRITICAL);
        BOOST_CHECK(Active().GetCoinsCacheSizeState(coins + unflushed, 0) !=
                    CoinsCacheSizeState::CRITICAL);
    }
    const CBlockIndex *tip = Tip();
    const lotus::v2::Hash root = TreeRoot(tip);
    BOOST_CHECK(HaveState(tip->pprev));

    Active().ForceFlushStateToDisk();
    const BlockStateStoreInfo flushed = Store();
    BOOST_CHECK(flushed.flushed_block == tip->GetBlockHash());
    BOOST_CHECK_EQUAL(flushed.unflushed_bytes, 0U);
    BOOST_CHECK_EQUAL(flushed.states, start.states + 3);
    // The store holds the tip's tree and nothing else, and the tip's state
    // is now its root alone.
    BOOST_CHECK_EQUAL(flushed.nodes, TreeNodes(tip));
    BOOST_CHECK(TreeRoot(tip) == root);
    std::shared_ptr<const lotus::v2::SmtNode> stored;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(tip->GetBlockHash(), stored, monetary));
    BOOST_CHECK(!stored->IsLoaded());
    BOOST_CHECK(WITH_LOCK(cs_main,
                          return Active().NativeBlockStateMatchesHeader(tip)));
    // The trees of the blocks below went with the flush; what else they
    // commit to is still on record.
    BOOST_CHECK(!HaveState(tip->pprev));
    BOOST_CHECK(GetV2CommittedMonetaryState(tip->pprev->GetBlockHash(),
                                            uint64_t(tip->pprev->nHeight),
                                            monetary));
    // The next block is built on the stored tree.
    MineSpends();
    BOOST_CHECK(WITH_LOCK(
        cs_main, return Active().NativeBlockStateMatchesHeader(Tip())));
}

// The tree of a block below the flushed one is derived from it by undoing
// the blocks between, and matches that block's header.
BOOST_AUTO_TEST_CASE(tree_of_an_older_block_is_derived_with_undo_data) {
    mineBlocks(12);
    std::vector<lotus::v2::Hash> roots;
    std::vector<const CBlockIndex *> blocks;
    for (int block = 0; block < 5; ++block) {
        MineSpends();
        blocks.push_back(Tip());
        roots.push_back(TreeRoot(Tip()));
    }
    Active().ForceFlushStateToDisk();
    BOOST_REQUIRE(!HaveState(blocks[0]));
    LOCK(cs_main);
    std::string error;
    BOOST_REQUIRE_MESSAGE(Active().EnsureBlockState(blocks[0], error), error);
    for (size_t i = 0; i < blocks.size(); ++i) {
        BOOST_CHECK(HaveState(blocks[i]));
        BOOST_CHECK(TreeRoot(blocks[i]) == roots[i]);
        BOOST_CHECK(Active().NativeBlockStateMatchesHeader(blocks[i]));
    }
    // What was derived is in memory and is counted until the next flush,
    // which lets go of it again.
    BOOST_CHECK_GT(Store().unflushed_bytes, 0U);
    Active().ForceFlushStateToDisk();
    BOOST_CHECK_EQUAL(Store().unflushed_bytes, 0U);
    BOOST_CHECK(!HaveState(blocks[0]));
    BOOST_CHECK_EQUAL(Store().nodes, TreeNodes(blocks.back()));
}

// A node that stopped after its coins were written and before the tree was
// starts with a tree behind its coins, and brings it to the tip by applying
// the blocks between.
BOOST_AUTO_TEST_CASE(tree_behind_the_coins_is_rolled_forward) {
    mineBlocks(12);
    MineSpends();
    Active().ForceFlushStateToDisk();
    const CBlockIndex *flushed = Tip();
    for (int block = 0; block < 4; ++block) {
        MineSpends();
    }
    const CBlockIndex *tip = Tip();
    const lotus::v2::Hash root = TreeRoot(tip);

    ForgetTreesInMemory();
    BOOST_CHECK(Store().flushed_block == flushed->GetBlockHash());
    BOOST_CHECK(!HaveState(tip));
    LOCK(cs_main);
    std::string error;
    BOOST_REQUIRE_MESSAGE(Active().LoadNativeBlockStates(error), error);
    BOOST_CHECK(Store().flushed_block == tip->GetBlockHash());
    BOOST_CHECK(TreeRoot(tip) == root);
    BOOST_CHECK(Active().NativeBlockStateMatchesHeader(tip));
    BOOST_CHECK_EQUAL(Store().nodes, TreeNodes(tip));
}

// The same when the coins went to another branch since: the tree is
// stepped back to the fork with undo data, then forward.
BOOST_AUTO_TEST_CASE(tree_on_another_branch_is_stepped_back_then_forward) {
    mineBlocks(12);
    for (int block = 0; block < 4; ++block) {
        MineSpends();
    }
    Active().ForceFlushStateToDisk();
    CBlockIndex *old_tip = Tip();
    CBlockIndex *fork = old_tip->pprev->pprev->pprev;
    {
        // Disconnecting steps the tree back in memory, block by block.
        BlockValidationState state;
        BOOST_REQUIRE(Active().InvalidateBlock(state, fork));
        BOOST_REQUIRE(Tip() == fork->pprev);
        BOOST_CHECK(WITH_LOCK(
            cs_main, return Active().NativeBlockStateMatchesHeader(Tip())));
    }
    // The spends went back to the mempool; they are not needed there.
    WITH_LOCK(cs_main, LOCK(m_node.mempool->cs); m_node.mempool->clear());
    mineBlocks(2);
    const CBlockIndex *tip = Tip();
    BOOST_REQUIRE(tip->GetAncestor(old_tip->nHeight) != old_tip);
    const lotus::v2::Hash root = TreeRoot(tip);
    BOOST_CHECK(Store().flushed_block == old_tip->GetBlockHash());

    ForgetTreesInMemory();
    BOOST_CHECK(!HaveState(tip));
    LOCK(cs_main);
    std::string error;
    BOOST_REQUIRE_MESSAGE(Active().LoadNativeBlockStates(error), error);
    BOOST_CHECK(Store().flushed_block == tip->GetBlockHash());
    BOOST_CHECK(TreeRoot(tip) == root);
    BOOST_CHECK(Active().NativeBlockStateMatchesHeader(tip));
    BOOST_CHECK_EQUAL(Store().nodes, TreeNodes(tip));
}

// A store that lost nodes is a failure of this node. It is reported as
// such: the tree is never taken to be empty or another tree.
BOOST_AUTO_TEST_CASE(missing_nodes_are_a_storage_failure) {
    mineBlocks(12);
    MineSpends();
    Active().ForceFlushStateToDisk();
    MineSpends();
    const CBlockIndex *tip = Tip();

    DeleteStoredNodes();
    BOOST_CHECK(!HaveState(tip));
    LOCK(cs_main);
    std::string error;
    BOOST_CHECK(!Active().LoadNativeBlockStates(error));
    BOOST_CHECK_MESSAGE(error.find("The UTXO tree store cannot be used") !=
                            std::string::npos,
                        error);
    BOOST_CHECK(!HaveState(tip));
    BOOST_CHECK_THROW(Active().EnsureBlockState(tip, error), V2StateCacheError);
}

// The mempool prices many transactions at once on several threads, reading
// the coins they spend from the tree. A node that is missing from the store
// is the same storage failure there: it reaches the caller, whichever
// thread met it, and does not end the process.
BOOST_AUTO_TEST_CASE(missing_nodes_met_by_a_batch_of_the_mempool) {
    mineBlocks(12);
    MineSpends();
    Active().ForceFlushStateToDisk();
    const CBlockIndex *tip = Tip();
    ForgetTreesInMemory();
    std::shared_ptr<const lotus::v2::SmtNode> stored;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(
        GetV2BlockStateSnapshot(tip->GetBlockHash(), stored, monetary));
    // The top of the tree is read; what is below it is not, and is gone.
    const lotus::v2::SmtNodePtr root = lotus::v2::SmtLoadUnloaded(*stored);
    BOOST_REQUIRE(!root->IsLeaf());
    BOOST_REQUIRE(!root->child[0]->IsLoaded() && !root->child[1]->IsLoaded());
    DeleteStoredNodes();

    lotus::v2::Hash tip_id{};
    std::memcpy(tip_id.data(), tip->GetBlockHash().begin(), 32);
    lotus::v2::MempoolOverlayLayer overlay(
        tip_id, root, monetary, uint64_t(tip->nHeight) + 1,
        uint64_t(tip->GetMedianTimePast()));
    std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> batch;
    for (size_t i = 0; i < 64; ++i) {
        CMutableTransaction spend;
        spend.nVersion = 2;
        spend.vin.emplace_back(COutPoint(m_coinbase_txns[i]->GetId(), 0));
        spend.vout.emplace_back(1 * COIN, m_script);
        batch.emplace_back(MakeTransactionRef(spend), 1000, 1);
    }
    BOOST_CHECK_THROW(AddTransactionsToOverlayBatch(overlay, batch),
                      V2StateCacheError);
}

// The indexed fee is priced from the states of the last blocks. One of them
// that the store holds and cannot read is a failure of the store, not a
// state too far back to be held: the window does not end there quietly.
BOOST_AUTO_TEST_CASE(damaged_state_in_the_fee_window_is_a_storage_failure) {
    // Blocks no other test mines: what the node remembers of the fees after
    // a block it has seen before is not read from the store again.
    CKey key;
    key.MakeNewKey(true);
    const CScript script = CScript() << ToByteVector(key.GetPubKey())
                                     << OP_CHECKSIG;
    for (int i = 0; i < 12; ++i) {
        CreateAndProcessBlock({}, script);
    }
    Active().ForceFlushStateToDisk();
    const CBlockIndex *tip = Tip();
    const CBlockIndex *older = tip->GetAncestor(tip->nHeight - 3);
    DamageStoredState(older->GetBlockHash());
    ForgetTreesInMemory();
    LOCK(cs_main);
    BOOST_CHECK_THROW(GetV2IndexedFeeRate(tip), V2StateCacheError);
}

// The pivot of a fast sync is on disk, tree and all, before the marker in
// the coins database names it.
BOOST_AUTO_TEST_CASE(fast_sync_pivot_tree_is_flushed_before_its_marker) {
    mineBlocks(3);
    Active().ForceFlushStateToDisk();
    mineBlocks(2);
    LOCK(cs_main);
    CBlockIndex *tip = Active().m_chain.Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        tip->GetBlockHash(), uint64_t(tip->nHeight), coins, monetary));
    BOOST_REQUIRE(Store().flushed_block != tip->GetBlockHash());
    std::string error;
    BOOST_REQUIRE_MESSAGE(
        Active().ActivateVerifiedFastSyncPivot(tip, coins, monetary, error),
        error);
    BOOST_CHECK(Active().CoinsDB().GetFastSyncSnapshot().has_value());
    BOOST_CHECK(Store().flushed_block == tip->GetBlockHash());
    // What a restart finds: the store alone gives the pivot's state.
    ForgetTreesInMemory();
    BOOST_CHECK(Active().NativeBlockStateMatchesHeader(tip));
    BOOST_CHECK_EQUAL(Store().nodes, TreeNodes(tip));
}

BOOST_AUTO_TEST_SUITE_END()
