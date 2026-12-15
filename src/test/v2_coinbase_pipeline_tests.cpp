// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A block's coinbase outputs enter the UTXO tree one block late (C17). Block
// h's UtxoRoot holds the spendable outputs of block h-1's coinbase (created at
// height h-1, coinbase = 1) together with what block h's other transactions
// create, less what they spend; block h's own coinbase outputs enter at h+1.
// The genesis block creates no coins, so the tree of block 1 is empty and
// block 1's coinbase coins enter at block 2. Burn outputs never enter. So a
// block's UtxoRoot, and with it its state root, follows from its parent and
// its other transactions alone, whatever its coinbase pays.

#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/node_profile.h>
#include <lotus_v2/sparse_state.h>
#include <node/miner.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <script/script.h>
#include <txmempool.h>
#include <validation.h>

#include <test/util/logging.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <mdbx.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace {

lotus::v2::Outpoint V2Outpoint(const TxId &txid, uint32_t index) {
    lotus::v2::Outpoint op{};
    std::memcpy(op.tx_id.data(), txid.begin(), 32);
    op.index = index;
    return op;
}

CTxOut BurnOutput() {
    const uint8_t script[1] = {V2_OP_TRUE};
    lotus::v2::Output burn{};
    burn.flags = 0x02;
    burn.value = 0;
    burn.branches = {lotus::v2::BranchLeaf(script)};
    return CTxOut::FromV2Output(burn);
}

// A version 7 coinbase for a block at nHeight, as a test that builds blocks
// by hand needs it.
CTransactionRef HandCoinbase(const std::vector<CTxOut> &outputs, uint8_t salt) {
    CMutableTransaction cb;
    cb.nVersion = 7;
    cb.vin.resize(1);
    cb.vin[0].nFlags = 2;
    cb.vin[0].fHasCoinbaseData = true;
    cb.vin[0].vCoinbaseData = {salt};
    cb.vout = outputs;
    return MakeTransactionRef(std::move(cb));
}

struct PipelineSetup : public TestChain100Setup {
    explicit PipelineSetup(const std::vector<const char *> &extra_args = {},
                           bool coins_db_in_memory = true)
        : TestChain100Setup(ChainType::REGTEST, extra_args,
                            coins_db_in_memory) {
        m_coinbase_version = 7;
    }

    Chainstate &Active() { return m_node.chainman->ActiveChainstate(); }

    const CBlockIndex *Tip() {
        return WITH_LOCK(cs_main, return Active().m_chain.Tip());
    }

    // A version 7 block on the tip with these transactions, its coinbase
    // paying `outputs`, not yet processed.
    CBlock MakeBlock(const std::vector<CTxOut> &outputs,
                     const std::vector<CMutableTransaction> &txns = {}) {
        const CBlockIndex *parent = Tip();
        CBlock block = CreateBlock(txns, CScript() << OP_TRUE, Active());
        CMutableTransaction coinbase{*block.vtx[0]};
        // SetCoinbaseOutputs takes spendable outputs; a burn output is
        // appended as it is.
        std::vector<CTxOut> spendable, burns;
        for (const CTxOut &out : outputs) {
            (out.ToV2Output().IsBurn() ? burns : spendable).push_back(out);
        }
        node::SetCoinbaseOutputs(coinbase, spendable);
        coinbase.vout.insert(coinbase.vout.end(), burns.begin(), burns.end());
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
        createCoinbaseAndMerkleRoot(&block, parent);
        const Consensus::Params &params = Params().GetConsensus();
        while (!CheckProofOfWork(block.GetHash(), block.nBits, params)) {
            ++block.nNonce;
        }
        return block;
    }

    void Process(const CBlock &block) {
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            std::make_shared<const CBlock>(block), true, true, nullptr));
        BOOST_REQUIRE_EQUAL(Tip()->GetBlockHash(), block.GetHash());
    }

    CBlock Mine(const std::vector<CTxOut> &outputs,
                const std::vector<CMutableTransaction> &txns = {}) {
        const CBlock block = MakeBlock(outputs, txns);
        Process(block);
        return block;
    }

    std::shared_ptr<const lotus::v2::SmtNode> Tree(const BlockHash &hash) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, monetary));
        return root;
    }

    lotus::v2::Hash Root(const BlockHash &hash) {
        return lotus::v2::SmtRoot(Tree(hash));
    }

    lotus::v2::MonetaryState Monetary(const BlockHash &hash) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, monetary));
        return monetary;
    }

    std::vector<lotus::v2::Coin> Pending(const BlockHash &hash) {
        std::vector<lotus::v2::Coin> pending;
        BOOST_REQUIRE(GetV2BlockPendingCoinbase(hash, pending));
        return pending;
    }

    bool Holds(const BlockHash &hash, const TxId &txid, uint32_t index) {
        return lotus::v2::SmtFind(Tree(hash), V2Outpoint(txid, index)) !=
               nullptr;
    }

    lotus::v2::BlockUndoMessage CoinbaseOnlyUndo(const CBlock &block,
                                                 const BlockHash &parent) {
        lotus::v2::BlockUndoMessage undo;
        std::copy_n(block.GetHash().begin(), 32, undo.block_id.begin());
        undo.parent_monetary_state =
            lotus::v2::EncodeMonetaryState(Monetary(parent));
        return undo;
    }

    void Invalidate(const BlockHash &hash) {
        BlockValidationState state;
        CBlockIndex *index = WITH_LOCK(
            cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(hash));
        BOOST_REQUIRE(Active().InvalidateBlock(state, index));
    }

    void Reconsider(const BlockHash &hash) {
        {
            LOCK(cs_main);
            CBlockIndex *index =
                m_node.chainman->m_blockman.LookupBlockIndex(hash);
            Active().ResetBlockFailureFlags(index);
        }
        BlockValidationState state;
        BOOST_REQUIRE(Active().ActivateBestChain(state));
    }
};

struct StoredPipelineSetup : public PipelineSetup {
    StoredPipelineSetup() : PipelineSetup({}, /*coins_db_in_memory=*/false) {}

    std::string TreeDir() {
        return fs::PathToString(m_args.GetDataDirNet() / "chainstate" /
                                "utxo_tree");
    }
};


// Behind the store's back: the size of the stored record of a block's
// state, after one byte of it is inverted when `offset` is given.
size_t DamageStoredBlockState(const std::string &dir, const BlockHash &block,
                              std::optional<size_t> offset) {
    MDBX_env *env = nullptr;
    BOOST_REQUIRE_EQUAL(mdbx_env_create(&env), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_set_maxdbs(env, 8), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(
        mdbx_env_open(env, dir.c_str(), MDBX_ENV_DEFAULTS, 0600),
        MDBX_SUCCESS);
    MDBX_txn *txn = nullptr;
    BOOST_REQUIRE_EQUAL(
        mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &txn), MDBX_SUCCESS);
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
    if (offset) {
        BOOST_REQUIRE_LT(*offset, value.size());
        value[*offset] ^= 0xFF;
        MDBX_val changed{value.data(), value.size()};
        BOOST_REQUIRE_EQUAL(mdbx_put(txn, dbi, &key, &changed, MDBX_UPSERT),
                            MDBX_SUCCESS);
    }
    BOOST_REQUIRE_EQUAL(mdbx_txn_commit(txn), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_close_ex(env, false), MDBX_SUCCESS);
    return value.size();
}
} // namespace

BOOST_AUTO_TEST_SUITE(v2_coinbase_pipeline_tests)

// The one rule, on blocks built by hand from the genesis block: the genesis
// block hands nothing to block 1; block 1's tree is empty and its coinbase
// coins wait; they are in block 2's tree, created at height 1; a burn output
// never enters; a coinbase with no spendable output hands over nothing.
BOOST_FIXTURE_TEST_CASE(rule_from_genesis_to_block_three, BasicTestingSetup) {
    ForgetBlockStatesForTest();
    const CBlock &genesis = Params().GenesisBlock();
    const BlockHash genesis_hash = genesis.GetHash();
    RecordV2BlockState(genesis, genesis_hash, BlockHash(), 0, 0);

    // The genesis block: the empty tree, and none of its coinbase outputs
    // wait for block 1, whatever their flags.
    std::shared_ptr<const lotus::v2::SmtNode> tree;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(genesis_hash, tree, monetary));
    BOOST_CHECK(tree == nullptr);
    std::vector<lotus::v2::Coin> pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(genesis_hash, pending));
    BOOST_CHECK(pending.empty());
    BOOST_CHECK(V2PendingCoinbaseCoins(*genesis.vtx[0], 0, 0).empty());
    BOOST_CHECK(
        V2PendingCoinbaseCoins(
            *HandCoinbase({OpTrueOutput(5 * COIN)}, 1), 0, 0)
            .empty());
    BOOST_REQUIRE(GetV2ChildBaseState(genesis_hash, tree, monetary));
    BOOST_CHECK(tree == nullptr);

    const auto record = [&](const BlockHash &parent, uint64_t height,
                            const std::vector<CTxOut> &outputs) {
        CBlock block;
        block.nHeaderVersion = lotus::v2::kHeaderVersion;
        block.hashPrevBlock = parent;
        block.nHeight = height;
        block.nBits = 0x207fffff;
        block.SetBlockTime(1'700'000'000 + height);
        block.vtx.push_back(HandCoinbase(outputs, uint8_t(height)));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.hashStateRoot =
            ComputeV2BlockStateRoot(block, parent, height, 1000, false);
        BOOST_REQUIRE(!block.hashStateRoot.IsNull());
        RecordV2BlockState(block, block.GetHash(), parent, height, 1000);
        return block;
    };
    const auto tree_of = [&](const CBlock &block) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState unused;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(block.GetHash(), root, unused));
        return root;
    };
    const auto pending_of = [&](const CBlock &block) {
        std::vector<lotus::v2::Coin> coins;
        BOOST_REQUIRE(GetV2BlockPendingCoinbase(block.GetHash(), coins));
        return coins;
    };

    // Block 1: two spendable outputs and a burn.
    const CBlock b1 = record(genesis_hash, 1,
                             {OpTrueOutput(7 * COIN), BurnOutput(),
                              OpTrueOutput(3 * COIN)});
    const TxId cb1 = b1.vtx[0]->GetId();
    BOOST_CHECK(tree_of(b1) == nullptr);
    BOOST_CHECK(lotus::v2::SmtRoot(tree_of(b1)) == lotus::v2::EmptyUtxoRoot());
    const std::vector<lotus::v2::Coin> p1 = pending_of(b1);
    BOOST_REQUIRE_EQUAL(p1.size(), 2U);
    BOOST_CHECK(p1[0].outpoint == V2Outpoint(cb1, 0));
    BOOST_CHECK(p1[1].outpoint == V2Outpoint(cb1, 2));
    for (const lotus::v2::Coin &coin : p1) {
        BOOST_CHECK(coin.coinbase);
        BOOST_CHECK_EQUAL(coin.creation_height, 1U);
        BOOST_CHECK(V2CoinIsPendingAt(coin, 1));
        BOOST_CHECK(!V2CoinIsPendingAt(coin, 2));
        BOOST_CHECK(!V2CoinIsPendingAt(coin, 0));
    }
    // The supply counts coins that exist, in the tree or waiting.
    BOOST_CHECK(GetV2BlockCirculatingSupply(b1.GetHash()) ==
                V2Supply(10 * COIN / SATOSHI));

    // Block 2: no spendable output at all.
    const CBlock b2 = record(b1.GetHash(), 2, {BurnOutput()});
    const auto t2 = tree_of(b2);
    BOOST_REQUIRE(lotus::v2::SmtFind(t2, V2Outpoint(cb1, 0)));
    BOOST_REQUIRE(lotus::v2::SmtFind(t2, V2Outpoint(cb1, 2)));
    BOOST_CHECK(!lotus::v2::SmtFind(t2, V2Outpoint(cb1, 1)));
    BOOST_CHECK_EQUAL(lotus::v2::SmtFind(t2, V2Outpoint(cb1, 0))
                          ->creation_height,
                      1U);
    BOOST_CHECK(lotus::v2::SmtFind(t2, V2Outpoint(cb1, 0))->coinbase);
    BOOST_CHECK(!lotus::v2::SmtFind(t2, V2Outpoint(b2.vtx[0]->GetId(), 0)));
    BOOST_CHECK(pending_of(b2).empty());
    BOOST_CHECK(GetV2BlockCirculatingSupply(b2.GetHash()) ==
                V2Supply(10 * COIN / SATOSHI));

    // Block 3 inserts nothing: its tree is block 2's. Its several outputs
    // wait.
    const CBlock b3 = record(
        b2.GetHash(), 3,
        {OpTrueOutput(COIN), OpTrueOutput(2 * COIN), OpTrueOutput(3 * COIN),
         OpTrueOutput(4 * COIN)});
    BOOST_CHECK(lotus::v2::SmtRoot(tree_of(b3)) == lotus::v2::SmtRoot(t2));
    BOOST_CHECK_EQUAL(pending_of(b3).size(), 4U);

    // The tree a child starts from, and every coin that exists after the
    // block: its tree with its coinbase coins.
    BOOST_REQUIRE(GetV2ChildBaseState(b3.GetHash(), tree, monetary));
    for (uint32_t i = 0; i < 4; ++i) {
        BOOST_CHECK(lotus::v2::SmtFind(tree, V2Outpoint(b3.vtx[0]->GetId(), i)));
    }
    BOOST_CHECK(lotus::v2::SmtFind(tree, V2Outpoint(cb1, 0)));
    ForgetBlockStatesForTest();
}

// Block h's coinbase is not in h's tree; it is in h+1's, created at height h.
BOOST_FIXTURE_TEST_CASE(coinbase_enters_the_tree_at_the_next_block,
                        PipelineSetup) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN)});
    const int height = Tip()->nHeight;
    const TxId cb = block.vtx[0]->GetId();
    BOOST_CHECK(!Holds(block.GetHash(), cb, 0));
    // The coin exists all the same: the coin view has it.
    BOOST_CHECK(!WITH_LOCK(cs_main, return Active().CoinsTip().AccessCoin(
                                        COutPoint(cb, 0)))
                     .IsSpent());

    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    const auto coin =
        lotus::v2::SmtFind(Tree(next.GetHash()), V2Outpoint(cb, 0));
    BOOST_REQUIRE(coin);
    BOOST_CHECK_EQUAL(coin->creation_height, uint64_t(height));
    BOOST_CHECK(coin->coinbase);
    BOOST_CHECK(!Holds(next.GetHash(), next.vtx[0]->GetId(), 0));
}

// A burn output never enters the tree, at h or at h+1.
BOOST_FIXTURE_TEST_CASE(coinbase_burn_outputs_never_enter_the_tree,
                        PipelineSetup) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN), BurnOutput()});
    const TxId cb = block.vtx[0]->GetId();
    BOOST_CHECK_EQUAL(Pending(block.GetHash()).size(), 1U);
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    BOOST_CHECK(Holds(next.GetHash(), cb, 0));
    BOOST_CHECK(!Holds(block.GetHash(), cb, 1));
    BOOST_CHECK(!Holds(next.GetHash(), cb, 1));
}

// Two blocks on one parent with the same other transactions, whose coinbases
// differ in outputs, size and cost: the same UtxoRoot and the same state
// root. Nothing a block commits in its state root depends on its coinbase,
// fees and block cost included; only the TxRoot and the header's size do.
BOOST_FIXTURE_TEST_CASE(coinbase_does_not_change_the_state_root,
                        PipelineSetup) {
    // A transaction with a fee, so that the block has fees and a cost
    // beyond its coinbase.
    const CTransactionRef funding = MineV2Coinbase({OpTrueOutput(50 * COIN)});
    CMutableTransaction spend;
    spend.nVersion = 7;
    spend.nV2Lock = 0;
    CTxIn in(COutPoint(funding->GetId(), 0));
    in.nFlags = 1;
    in.nPathIndex = 0;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    in.vWitnesses = {witness};
    spend.vin.push_back(in);
    spend.vout.push_back(OpTrueOutput(40 * COIN));

    const CBlock a = MakeBlock({OpTrueOutput(1000 * COIN)}, {spend});
    const CBlock b = MakeBlock(
        {OpTrueOutput(900 * COIN), OpTrueOutput(60 * COIN),
         OpTrueOutput(30 * COIN), OpTrueOutput(9 * COIN), BurnOutput()},
        {spend});
    BOOST_REQUIRE_EQUAL(a.vtx.size(), 2U);
    BOOST_REQUIRE_EQUAL(b.vtx.size(), 2U);
    BOOST_CHECK(a.hashPrevBlock == b.hashPrevBlock);
    BOOST_CHECK(a.vtx[1]->GetHash() == b.vtx[1]->GetHash());
    // The coinbases differ in outputs, size and cost, and the blocks in
    // TxRoot and size.
    BOOST_CHECK(a.vtx[0]->vout.size() != b.vtx[0]->vout.size());
    BOOST_CHECK(GetSerializeSize(*a.vtx[0]) != GetSerializeSize(*b.vtx[0]));
    BOOST_CHECK(V2TransactionLinearCost(*a.vtx[0]).value() !=
                V2TransactionLinearCost(*b.vtx[0]).value());
    BOOST_CHECK(a.hashMerkleRoot != b.hashMerkleRoot);
    BOOST_CHECK(a.GetSize() != b.GetSize());
    // The state roots the two headers carry are equal.
    BOOST_CHECK(!a.hashStateRoot.IsNull());
    BOOST_CHECK_EQUAL(a.hashStateRoot, b.hashStateRoot);

    Process(a);
    const lotus::v2::Hash root_a = Root(a.GetHash());
    lotus::v2::Hash reported_a;
    BOOST_REQUIRE(GetRecordedBlockUtxoRoot(a.GetHash(), reported_a));
    const lotus::v2::MonetaryState money_a = Monetary(a.GetHash());
    Invalidate(a.GetHash());
    Process(b);
    const lotus::v2::Hash root_b = Root(b.GetHash());
    lotus::v2::Hash reported_b;
    BOOST_REQUIRE(GetRecordedBlockUtxoRoot(b.GetHash(), reported_b));

    BOOST_CHECK(root_a == root_b);
    BOOST_CHECK(reported_a == root_a);
    BOOST_CHECK(reported_b == root_b);
    BOOST_CHECK(money_a == Monetary(b.GetHash()));
    // The transaction's output is in both trees; neither coinbase is.
    BOOST_CHECK(Holds(b.GetHash(), spend.GetId(), 0));
    BOOST_CHECK(!Holds(b.GetHash(), b.vtx[0]->GetId(), 0));
    // What waits for the next block does differ.
    BOOST_CHECK_EQUAL(Pending(b.GetHash()).size(), 4U);
}

// Disconnecting h+1 puts block h's coinbase coins back to waiting, exactly;
// connecting it again gives the same trees. Over a reorganisation three
// blocks deep.
BOOST_FIXTURE_TEST_CASE(disconnect_and_reconnect_restore_the_pipeline,
                        PipelineSetup) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN), OpTrueOutput(COIN)});
    const lotus::v2::Hash root_h = Root(block.GetHash());
    const std::vector<lotus::v2::Coin> pending_h = Pending(block.GetHash());
    BOOST_REQUIRE_EQUAL(pending_h.size(), 2U);
    std::vector<CBlock> above;
    std::vector<lotus::v2::Hash> roots;
    for (int i = 0; i < 3; ++i) {
        above.push_back(Mine({OpTrueOutput(1000 * COIN)}));
        roots.push_back(Root(above.back().GetHash()));
    }
    BOOST_CHECK(Holds(above[0].GetHash(), block.vtx[0]->GetId(), 0));
    BOOST_CHECK(Holds(above[0].GetHash(), block.vtx[0]->GetId(), 1));

    // Forget the lower trees, so that going back derives each from its
    // child's by undoing the child.
    Invalidate(above[0].GetHash());
    BOOST_REQUIRE_EQUAL(Tip()->GetBlockHash(), block.GetHash());
    BOOST_CHECK(Root(block.GetHash()) == root_h);
    BOOST_CHECK(!Holds(block.GetHash(), block.vtx[0]->GetId(), 0));
    const std::vector<lotus::v2::Coin> again = Pending(block.GetHash());
    BOOST_REQUIRE_EQUAL(again.size(), pending_h.size());
    for (size_t i = 0; i < again.size(); ++i) {
        std::vector<uint8_t> a, b;
        BOOST_REQUIRE(lotus::v2::EncodeCoin(again[i], a));
        BOOST_REQUIRE(lotus::v2::EncodeCoin(pending_h[i], b));
        BOOST_CHECK(a == b);
    }
    Reconsider(above[0].GetHash());
    BOOST_REQUIRE_EQUAL(Tip()->GetBlockHash(), above[2].GetHash());
    for (int i = 0; i < 3; ++i) {
        BOOST_CHECK(Root(above[i].GetHash()) == roots[i]);
    }
}

// Stepping a tree back over a block with the node's own undo data, as after
// a restart with the tree store ahead of the wanted block: the parent's
// coinbase coins come from its record and leave the tree.
BOOST_FIXTURE_TEST_CASE(undo_from_the_store_restores_the_parents_pending,
                        StoredPipelineSetup) {
    const CBlock parent = Mine({OpTrueOutput(700 * COIN), OpTrueOutput(COIN)});
    const lotus::v2::Hash parent_root = Root(parent.GetHash());
    const CBlock child = Mine({OpTrueOutput(1000 * COIN)});
    const lotus::v2::Hash child_root = Root(child.GetHash());
    BlockValidationState state;
    BOOST_REQUIRE(Active().FlushStateToDisk(state, FlushStateMode::ALWAYS));
    BOOST_REQUIRE(GetBlockStateStoreInfo(TreeDir()).flushed_block ==
                  child.GetHash());
    // A restart: nothing in memory, the store opened again.
    CloseBlockStateStore(TreeDir());
    OpenBlockStateStore(TreeDir());
    BOOST_CHECK(Root(child.GetHash()) == child_root);
    // The tip's coinbase coins came back with the tree.
    BOOST_CHECK_EQUAL(Pending(child.GetHash()).size(), 1U);
    std::shared_ptr<const lotus::v2::SmtNode> unused_root;
    lotus::v2::MonetaryState unused;
    BOOST_REQUIRE(
        !GetV2BlockStateSnapshot(parent.GetHash(), unused_root, unused));
    {
        LOCK(cs_main);
        std::string error;
        BOOST_REQUIRE_MESSAGE(
            Active().EnsureBlockState(
                m_node.chainman->m_blockman.LookupBlockIndex(parent.GetHash()),
                error),
            error);
    }
    BOOST_CHECK(Root(parent.GetHash()) == parent_root);
    BOOST_CHECK_EQUAL(Pending(parent.GetHash()).size(), 2U);
    BOOST_CHECK(!Holds(parent.GetHash(), parent.vtx[0]->GetId(), 0));
    // And the next block connects on the restarted state.
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    BOOST_CHECK(Holds(next.GetHash(), child.vtx[0]->GetId(), 0));
}

// The coinbase coins that wait for the next block are bytes of the block's
// stored record like any other: whichever byte of the record is changed, the
// store refuses the record, and the coins are never read from it.
BOOST_FIXTURE_TEST_CASE(no_damaged_byte_of_a_stored_block_state_is_read,
                        StoredPipelineSetup) {
    const CBlock block = Mine({OpTrueOutput(700 * COIN), OpTrueOutput(COIN)});
    const BlockHash hash = block.GetHash();
    BlockValidationState state;
    BOOST_REQUIRE(Active().FlushStateToDisk(state, FlushStateMode::ALWAYS));
    BOOST_REQUIRE(GetBlockStateStoreInfo(TreeDir()).flushed_block == hash);
    BOOST_REQUIRE_EQUAL(Pending(hash).size(), 2U);
    CloseBlockStateStore(TreeDir());

    const size_t size = DamageStoredBlockState(TreeDir(), hash, std::nullopt);
    // The record holds two coins, so it is longer than one without them.
    BOOST_REQUIRE_GT(size, 100U);
    for (size_t offset = 0; offset < size; ++offset) {
        DamageStoredBlockState(TreeDir(), hash, offset);
        bool refused = false;
        try {
            OpenBlockStateStore(TreeDir());
            std::vector<lotus::v2::Coin> pending;
            GetV2BlockPendingCoinbase(hash, pending);
        } catch (const V2StateCacheError &) {
            refused = true;
        }
        CloseBlockStateStore(TreeDir());
        BOOST_CHECK_MESSAGE(refused,
                            "byte " << offset << " of " << size
                                    << " changed and the record was read");
        DamageStoredBlockState(TreeDir(), hash, offset);
    }
    // Undamaged again, the record gives the coins back.
    OpenBlockStateStore(TreeDir());
    BOOST_CHECK_EQUAL(Pending(hash).size(), 2U);
}

// A node that holds only block h's coins and block h itself, as after fast
// sync or a snapshot load at pivot h, reaches the UtxoRoot of block h+1: the
// pivot's coins plus the pivot block's coinbase outputs.
BOOST_FIXTURE_TEST_CASE(pivot_coins_and_pivot_block_give_the_next_root,
                        PipelineSetup) {
    const CBlock pivot = Mine({OpTrueOutput(1000 * COIN)});
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        pivot.GetHash(), uint64_t(Tip()->nHeight), coins, monetary));

    std::shared_ptr<const lotus::v2::SmtNode> rebuilt;
    for (const lotus::v2::Coin &coin : coins) {
        BOOST_CHECK(!V2CoinIsPendingAt(coin, uint64_t(Tip()->nHeight)));
        lotus::v2::SmtInsert(rebuilt, coin);
    }
    for (const lotus::v2::Coin &coin : V2PendingCoinbaseCoins(
             *pivot.vtx[0], uint64_t(Tip()->nHeight),
             uint64_t(Tip()->pprev->GetMedianTimePast()))) {
        lotus::v2::SmtInsert(rebuilt, coin);
    }
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    BOOST_CHECK(lotus::v2::SmtRoot(rebuilt) == Root(next.GetHash()));
}

// A block the node builds from its mempool overlay commits the root the
// block's transactions give, so connecting it logs no overlay fault.
BOOST_FIXTURE_TEST_CASE(overlay_template_root_matches_the_full_path,
                        PipelineSetup) {
    const CTransactionRef funding = MineV2Coinbase({OpTrueOutput(50 * COIN)});
    CMutableTransaction spend;
    spend.nVersion = 7;
    spend.nV2Lock = 0;
    CTxIn in(COutPoint(funding->GetId(), 0));
    in.nFlags = 1;
    in.nPathIndex = 0;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    in.vWitnesses = {witness};
    spend.vin.push_back(in);
    spend.vout.push_back(OpTrueOutput(40 * COIN));
    {
        LOCK(cs_main);
        const MempoolAcceptResult result = m_node.chainman->ProcessTransaction(
            MakeTransactionRef(spend));
        BOOST_REQUIRE_MESSAGE(
            result.m_result_type == MempoolAcceptResult::ResultType::VALID,
            result.m_state.ToString());
    }
    node::BlockAssembler::Options options;
    options.coinbase_version = 7;
    const auto tmpl =
        node::BlockAssembler(node::BlockFitter(GetConfig()), Active(),
                             m_node.mempool.get(), options)
            .CreateNewBlock(OpTrueOutput(Amount::zero()));
    BOOST_REQUIRE(tmpl);
    CBlock block = tmpl->block;
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 2U);
    const Consensus::Params &params = Params().GetConsensus();
    while (!CheckProofOfWork(block.GetHash(), block.nBits, params)) {
        ++block.nNonce;
    }
    BOOST_CHECK(block.hashStateRoot ==
                ComputeV2BlockStateRoot(block, block.hashPrevBlock,
                                        uint64_t(Tip()->nHeight + 1),
                                        uint64_t(Tip()->GetMedianTimePast()),
                                        false));
    bool fault = false;
    {
        DebugLogHelper log("Local fault: the mempool overlay",
                           [&](const std::string *line) {
                               if (line) {
                                   fault = true;
                               }
                               return false;
                           });
        Process(block);
    }
    BOOST_CHECK(!fault);
}

// A coinbase output's lifespan counts from the block that created it, not
// from the block whose tree it enters.
BOOST_FIXTURE_TEST_CASE(pipelined_coinbase_lifespan_counts_from_its_block,
                        PipelineSetup) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN)});
    const uint64_t height = uint64_t(Tip()->nHeight);
    const TxId cb = block.vtx[0]->GetId();
    BOOST_CHECK(!Holds(block.GetHash(), cb, 0));
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    const auto coin =
        lotus::v2::SmtFind(Tree(next.GetHash()), V2Outpoint(cb, 0));
    BOOST_REQUIRE(coin);
    BOOST_CHECK_EQUAL(coin->creation_height, height);
    BOOST_CHECK_EQUAL(coin->expiration_height,
                      lotus::v2::ComputeUtxoExpirationHeight(height, true, 0));
    // The coin view holds the same terms from the block that created it.
    const Coin viewed = WITH_LOCK(
        cs_main, return Active().CoinsTip().AccessCoin(COutPoint(cb, 0)));
    BOOST_CHECK_EQUAL(viewed.GetExpirationHeight(), coin->expiration_height);
    BOOST_CHECK_EQUAL(viewed.GetHeight(), height);
}

// Going back from h to h-1, the coins of UTXO_h with coinbase set and creation
// height h-1 are block h-1's coinbase coins. Where block h-1 is stored, they
// must be exactly the spendable outputs of its coinbase.
BOOST_FIXTURE_TEST_CASE(reverse_peel_checks_the_parents_coinbase_coins,
                        PipelineSetup) {
    const CBlock parent =
        Mine({OpTrueOutput(500 * COIN), OpTrueOutput(300 * COIN),
              OpTrueOutput(199 * COIN), BurnOutput()});
    const CBlock block = Mine({OpTrueOutput(1000 * COIN)});
    LOCK(cs_main);
    CBlockIndex *index =
        m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash());
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        block.GetHash(), uint64_t(index->nHeight), coins, monetary));
    std::string error;
    // A pivot state that claims one of the pivot block's own coinbase coins
    // for its tree is refused.
    {
        std::vector<lotus::v2::Coin> with_own = coins;
        const std::vector<lotus::v2::Coin> own = V2PendingCoinbaseCoins(
            *block.vtx[0], uint64_t(index->nHeight),
            uint64_t(index->pprev->GetMedianTimePast()));
        BOOST_REQUIRE_EQUAL(own.size(), 1U);
        with_own.push_back(own[0]);
        BOOST_CHECK(!Active().ActivateVerifiedFastSyncPivot(
            index, with_own, monetary, error));
        BOOST_CHECK_EQUAL(error, "Invalid or duplicate pivot coin");
        BOOST_CHECK(!Active().IsFastSyncActive());
    }
    BOOST_REQUIRE_MESSAGE(Active().ActivateVerifiedFastSyncPivot(
                              index, coins, monetary, error),
                          error);
    lotus::v2::HeaderHistoryFrontier frontier;
    BOOST_REQUIRE(
        Active().m_header_history_tree.GetFrontierAt(index->nHeight, frontier));
    const std::vector<lotus::v2::Coin> pending = Pending(block.GetHash());
    BOOST_CHECK_EQUAL(pending.size(), 1U);
    const TxId parent_cb = parent.vtx[0]->GetId();
    Chainstate::FastSyncPeelResult result;

    // A state that claims a coin that is not the block's own coinbase coin
    // as waiting is not imported at all.
    BOOST_CHECK(!ImportV2BlockStateCoinsAndMonetary(
        block.GetHash(), coins, monetary, frontier, {coins.front()},
        index->nBits, true));

    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
        block.GetHash(), coins, monetary, frontier, pending, index->nBits,
        true));
    BOOST_REQUIRE_MESSAGE(Active().PeelFastSyncBlock(
                              block.GetHash(),
                              CoinbaseOnlyUndo(block, parent.GetHash()),
                              nullptr, result, error),
                          error);
    // The parent's three spendable coinbase outputs wait with its state
    // again, not in its tree; the burn output is in neither.
    const std::vector<lotus::v2::Coin> parent_pending =
        Pending(parent.GetHash());
    BOOST_CHECK_EQUAL(parent_pending.size(), 3U);
    for (const auto &coin : parent_pending) {
        BOOST_CHECK(coin.coinbase);
        BOOST_CHECK_EQUAL(coin.creation_height, uint64_t(index->nHeight - 1));
        BOOST_CHECK(!Holds(parent.GetHash(), parent_cb, coin.outpoint.index));
    }
    BOOST_CHECK(!Holds(parent.GetHash(), parent_cb, 3));
}

// The coinbase coins of block h that a pivot at h+1 holds in its tree are
// checked against block h's coinbase, whether or not block h is stored when
// h+1 is peeled: a node that connects h+1 derives them from block h and
// rejects a tree with any other (bad-blk-stateroot). One coin too many, and
// one coin altered, are each refused when block h is peeled.
struct ForgedParentCoinbaseSetup : PipelineSetup {
    void PeelWith(const std::function<void(std::vector<lotus::v2::Coin> &,
                                           const lotus::v2::Coin &)> &forge) {
        const CBlock parent = Mine({OpTrueOutput(500 * COIN),
                                    OpTrueOutput(300 * COIN), BurnOutput()});
        const CBlock block = Mine({OpTrueOutput(1000 * COIN)});
        LOCK(cs_main);
        CBlockIndex *index =
            m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash());
        CBlockIndex *parent_index = index->pprev;
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
            block.GetHash(), uint64_t(index->nHeight), coins, monetary));
        const auto grandparent_monetary =
            Monetary(parent_index->pprev->GetBlockHash());
        const auto parent_monetary = Monetary(parent.GetHash());
        std::string error;
        BOOST_REQUIRE_MESSAGE(Active().ActivateVerifiedFastSyncPivot(
                                  index, coins, monetary, error),
                              error);
        lotus::v2::HeaderHistoryFrontier frontier;
        BOOST_REQUIRE(Active().m_header_history_tree.GetFrontierAt(
            index->nHeight, frontier));

        // The pivot's tree with block h's coinbase coins forged.
        const auto it =
            std::find_if(coins.begin(), coins.end(), [&](const auto &c) {
                return c.coinbase &&
                       c.outpoint == V2Outpoint(parent.vtx[0]->GetId(), 1);
            });
        BOOST_REQUIRE(it != coins.end());
        const lotus::v2::Coin real = *it;
        forge(coins, real);
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
            block.GetHash(), coins, monetary, frontier,
            Pending(block.GetHash()), index->nBits, true));
        // Block h is not stored.
        parent_index->nStatus = parent_index->nStatus.withData(false);

        Chainstate::FastSyncPeelResult result;
        lotus::v2::BlockUndoMessage undo;
        std::copy_n(block.GetHash().begin(), 32, undo.block_id.begin());
        undo.parent_monetary_state =
            lotus::v2::EncodeMonetaryState(parent_monetary);
        BOOST_REQUIRE_MESSAGE(Active().PeelFastSyncBlock(block.GetHash(), undo,
                                                         nullptr, result,
                                                         error),
                              error);
        BOOST_REQUIRE_EQUAL(Active().GetEarliestVerifiedHeight(),
                            parent_index->nHeight);

        lotus::v2::BlockUndoMessage parent_undo;
        std::copy_n(parent.GetHash().begin(), 32, parent_undo.block_id.begin());
        parent_undo.parent_monetary_state =
            lotus::v2::EncodeMonetaryState(grandparent_monetary);
        BOOST_CHECK(!Active().PeelFastSyncBlock(parent.GetHash(), parent_undo,
                                                &parent, result, error));
        BOOST_CHECK_EQUAL(error,
                          "The coinbase coins waiting with the state of "
                          "block h do not match its coinbase");
        BOOST_CHECK_EQUAL(Active().GetEarliestVerifiedHeight(),
                          parent_index->nHeight);
        BOOST_CHECK(!parent_index->nStatus.hasData());
    }
};

BOOST_FIXTURE_TEST_CASE(reverse_peel_refuses_an_extra_coinbase_coin_of_block_h,
                        ForgedParentCoinbaseSetup) {
    PeelWith([](std::vector<lotus::v2::Coin> &coins,
                const lotus::v2::Coin &real) {
        lotus::v2::Coin extra = real;
        extra.outpoint.index = 7;
        coins.push_back(extra);
    });
}

BOOST_FIXTURE_TEST_CASE(reverse_peel_refuses_an_altered_coinbase_coin_of_block_h,
                        ForgedParentCoinbaseSetup) {
    PeelWith([](std::vector<lotus::v2::Coin> &coins,
                const lotus::v2::Coin &real) {
        for (auto &coin : coins) {
            if (coin.outpoint == real.outpoint) {
                coin.output.value -= 1;
            }
        }
    });
}

// The pivot's tree does not hold the pivot block's own coinbase coins, so
// activation needs the pivot block. Without it activation fails and changes
// nothing; once the block is stored it succeeds.
BOOST_FIXTURE_TEST_CASE(pivot_activation_waits_for_the_pivot_block,
                        PipelineSetup) {
    const CBlock pivot =
        Mine({OpTrueOutput(600 * COIN), OpTrueOutput(400 * COIN)});
    LOCK(cs_main);
    CBlockIndex *index =
        m_node.chainman->m_blockman.LookupBlockIndex(pivot.GetHash());
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        pivot.GetHash(), uint64_t(index->nHeight), coins, monetary));
    const BlockHash best = Active().CoinsTip().GetBestBlock();
    std::string error;
    index->nStatus = index->nStatus.withData(false);
    BOOST_CHECK(
        !Active().ActivateVerifiedFastSyncPivot(index, coins, monetary, error));
    BOOST_CHECK_EQUAL(error, "Pivot block not available");
    BOOST_CHECK(!Active().IsFastSyncActive());
    BOOST_CHECK(Active().CoinsTip().GetBestBlock() == best);

    index->nStatus = index->nStatus.withData(true);
    BOOST_REQUIRE_MESSAGE(
        Active().ActivateVerifiedFastSyncPivot(index, coins, monetary, error),
        error);
    BOOST_CHECK_EQUAL(Pending(pivot.GetHash()).size(), 2U);
    // The coin view holds the pivot's coinbase outputs.
    for (uint32_t i = 0; i < 2; ++i) {
        BOOST_CHECK(!Active()
                         .CoinsTip()
                         .AccessCoin(COutPoint(pivot.vtx[0]->GetId(), i))
                         .IsSpent());
    }
}

// A pivot block whose coinbase does not match its header's TxRoot is
// refused, and the pivot is not activated.
BOOST_FIXTURE_TEST_CASE(pivot_block_failing_its_tx_root_is_refused,
                        PipelineSetup) {
    const CBlock pivot = Mine({OpTrueOutput(1000 * COIN)});
    LOCK(cs_main);
    CBlockIndex *index =
        m_node.chainman->m_blockman.LookupBlockIndex(pivot.GetHash());
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        pivot.GetHash(), uint64_t(index->nHeight), coins, monetary));
    CBlock forged = pivot;
    CMutableTransaction coinbase{*forged.vtx[0]};
    lotus::v2::Output paid = coinbase.vout[0].ToV2Output();
    paid.value -= COIN / SATOSHI;
    coinbase.vout[0] = CTxOut::FromV2Output(paid);
    forged.vtx[0] = MakeTransactionRef(std::move(coinbase));
    BOOST_REQUIRE(forged.GetHash() == pivot.GetHash());

    const BlockHash best = Active().CoinsTip().GetBestBlock();
    std::string error;
    BOOST_CHECK(!Active().ActivateVerifiedFastSyncPivot(index, coins, monetary,
                                                        error, &forged));
    BOOST_CHECK_EQUAL(error, "Pivot block does not match its header's TxRoot");
    BOOST_CHECK(!Active().IsFastSyncActive());
    BOOST_CHECK(Active().CoinsTip().GetBestBlock() == best);
    BOOST_CHECK_MESSAGE(Active().ActivateVerifiedFastSyncPivot(
                            index, coins, monetary, error, &pivot),
                        error);
}

// A block below a pivot is peeled by the rules a node that connects it
// applies (CheckConnectedBlockLimits): here, that every spendable native
// output holds at least the dust limit. A block whose coinbase pays one atom
// to an output is refused, as ConnectBlock refuses it.
BOOST_FIXTURE_TEST_CASE(reverse_peel_refuses_an_output_below_the_dust_limit,
                        PipelineSetup) {
    const CBlock block =
        MakeBlock({OpTrueOutput(999 * COIN), OpTrueOutput(1 * SATOSHI)});
    LOCK(cs_main);
    CBlockIndex *parent = Active().m_chain.Tip();
    BOOST_REQUIRE_GT(V2DustLimitAfter(parent->GetBlockHash(),
                                      uint64_t(parent->nHeight)),
                     1U);
    {
        // A node that connects it refuses it.
        BlockValidationState state;
        CCoinsViewCache view(&Active().CoinsTip());
        CBlockIndex index{block};
        const BlockHash hash = block.GetHash();
        index.phashBlock = &hash;
        index.pprev = parent;
        index.nHeight = parent->nHeight + 1;
        BOOST_CHECK(!Active().ConnectBlock(block, state, &index, view,
                                           BlockValidationOptions(GetConfig()),
                                           nullptr, /*fJustCheck=*/true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-dust");
    }
    // As a header that came from a peer is: a pivot is one the node knows.
    CBlockIndex *index = m_node.chainman->m_blockman.AddToBlockIndex(
        block, m_node.chainman->m_best_header);
    BOOST_REQUIRE(index != nullptr);
    RecordV2BlockState(block, block.GetHash(), block.hashPrevBlock,
                       block.nHeight, parent->GetMedianTimePast());
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        block.GetHash(), uint64_t(index->nHeight), coins, monetary));
    std::string error;
    BOOST_REQUIRE_MESSAGE(Active().ActivateVerifiedFastSyncPivot(
                              index, coins, monetary, error, &block),
                          error);
    lotus::v2::BlockUndoMessage undo;
    std::copy_n(block.GetHash().begin(), 32, undo.block_id.begin());
    undo.parent_monetary_state =
        lotus::v2::EncodeMonetaryState(Monetary(parent->GetBlockHash()));
    Chainstate::FastSyncPeelResult result;
    BOOST_CHECK(!Active().PeelFastSyncBlock(block.GetHash(), undo, &block,
                                            result, error));
    BOOST_CHECK_MESSAGE(error.find("bad-txns-vout-dust") != std::string::npos,
                        error);
    BOOST_CHECK_EQUAL(Active().GetEarliestVerifiedHeight(), index->nHeight);
    BOOST_CHECK(!index->IsValid(BlockValidity::TRANSACTIONS));
}

// A node serving fast sync derives the state of an old block on request,
// from a block above it whose state it holds. A peer asking for the blocks
// below the tip one after the other, each lower than the last, is served
// from the block it asked for before: one step each, as one request for the
// lowest would take. Before, each was derived from the tip again, so the
// work and the memory it holds until the tree is next written grew with
// the square of how far down the peer went.
BOOST_FIXTURE_TEST_CASE(old_states_asked_for_downwards_are_derived_once,
                        StoredPipelineSetup) {
    std::vector<CTxOut> outs;
    for (int i = 0; i < 50; ++i) {
        outs.push_back(OpTrueOutput(18 * COIN));
    }
    constexpr int DEPTH = 120;
    for (int i = 0; i < DEPTH + 5; ++i) {
        Mine(outs);
    }
    LOCK(cs_main);
    const CBlockIndex *tip = Active().m_chain.Tip();
    const CBlockIndex *lowest = tip->GetAncestor(tip->nHeight - DEPTH);
    std::string error;
    // What one request for the lowest block holds in memory.
    Active().FlushBlockStateTree();
    BOOST_REQUIRE_MESSAGE(Active().EnsureBlockState(lowest, error), error);
    const size_t once = GetBlockStateStoreInfo(TreeDir()).unflushed_bytes;
    BOOST_REQUIRE_GT(once, 0U);
    // The same blocks asked for one below the other.
    Active().FlushBlockStateTree();
    for (int depth = 1; depth <= DEPTH; ++depth) {
        BOOST_REQUIRE_MESSAGE(Active().EnsureBlockState(
                                  tip->GetAncestor(tip->nHeight - depth),
                                  error),
                              error);
    }
    const size_t downwards =
        GetBlockStateStoreInfo(TreeDir()).unflushed_bytes;
    BOOST_CHECK_MESSAGE(downwards <= 2 * once,
                        strprintf("%u bytes held asking downwards, %u for "
                                  "the lowest alone",
                                  downwards, once));
}

BOOST_AUTO_TEST_SUITE_END()
