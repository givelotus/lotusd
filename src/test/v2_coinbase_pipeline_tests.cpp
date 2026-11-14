// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A block's coinbase outputs enter the UTXO tree one block late. Block h's
// UtxoRoot holds the spendable outputs of block h-1's coinbase (created at
// height h-1, coinbase = 1) together with block h's ordinary transactions;
// block h's own coinbase outputs enter at h+1. Genesis pays only a burn, so
// the height 0 tree is empty. Burn outputs never enter the tree. So a block's
// UtxoRoot follows from its parent and its ordinary transactions alone,
// whatever its coinbase pays.

#include <chainparams.h>
#include <consensus/validation.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>
#include <node/miner.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <script/script.h>
#include <validation.h>

#include <test/util/logging.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <memory>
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

struct PipelineSetup : public TestChain100Setup {
    explicit PipelineSetup(const std::vector<const char *> &extra_args = {})
        : TestChain100Setup(ChainType::REGTEST, extra_args) {
        m_coinbase_version = 7;
    }

    Chainstate &Active() { return m_node.chainman->ActiveChainstate(); }

    const CBlockIndex *Tip() {
        return WITH_LOCK(cs_main, return Active().m_chain.Tip());
    }

    // A version 7 block on parent, its coinbase paying outputs, not yet
    // processed.
    CBlock MakeBlock(const CBlockIndex *parent,
                     const std::vector<CTxOut> &outputs) {
        CBlock block = CreateBlock({}, CScript() << OP_TRUE, Active());
        if (block.hashPrevBlock != parent->GetBlockHash()) {
            throw std::runtime_error("MakeBlock builds on the tip only");
        }
        CMutableTransaction coinbase{*block.vtx[0]};
        // SetCoinbaseOutputs takes spendable outputs; a burn output has no
        // branches, so it is appended as it is.
        std::vector<CTxOut> spendable, burns;
        for (const CTxOut &out : outputs) {
            (out.ToV2Output().IsBurn() ? burns : spendable).push_back(out);
        }
        node::SetCoinbaseOutputs(coinbase, spendable);
        coinbase.vout.insert(coinbase.vout.end(), burns.begin(), burns.end());
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
        createCoinbaseAndMerkleRoot(&block, parent,
                                    GetConfig().GetMaxBlockSize());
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

    CBlock Mine(const std::vector<CTxOut> &outputs) {
        const CBlock block = MakeBlock(Tip(), outputs);
        Process(block);
        return block;
    }

    std::shared_ptr<const lotus::v2::SmtNode> Tree(const BlockHash &hash) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, monetary));
        return root;
    }

    lotus::v2::MonetaryState Monetary(const BlockHash &hash) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, monetary));
        return monetary;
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

struct ShortLifespanPipelineSetup : public PipelineSetup {
    ShortLifespanPipelineSetup()
        : PipelineSetup({"-regtest", "-utxominlifespan=2"}) {}
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_coinbase_pipeline_tests, PipelineSetup)

// Block h's coinbase is not in h's tree; it is in h+1's, created at height h.
BOOST_AUTO_TEST_CASE(coinbase_enters_the_tree_at_the_next_block) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN)});
    const int height = Tip()->nHeight;
    const TxId cb = block.vtx[0]->GetId();
    BOOST_CHECK(!Holds(block.GetHash(), cb, 0));

    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    const auto coin =
        lotus::v2::SmtFind(Tree(next.GetHash()), V2Outpoint(cb, 0));
    BOOST_REQUIRE(coin);
    BOOST_CHECK_EQUAL(coin->creation_height, uint64_t(height));
    BOOST_CHECK(coin->coinbase);
    BOOST_CHECK(!Holds(next.GetHash(), next.vtx[0]->GetId(), 0));
}

// Genesis pays only a burn: the height 0 tree is empty and no coinbase coins
// wait for block 1.
BOOST_AUTO_TEST_CASE(genesis_coinbase_pays_only_a_burn) {
    const CBlock &genesis = Params().GenesisBlock();
    for (const CTxOut &out : genesis.vtx[0]->vout) {
        BOOST_CHECK(out.ToV2Output().IsBurn());
    }
    BOOST_CHECK(Tree(genesis.GetHash()) == nullptr);
    std::vector<lotus::v2::Coin> pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(genesis.GetHash(), pending));
    BOOST_CHECK(pending.empty());
}

// A burn output never enters the tree, at h or at h+1.
BOOST_AUTO_TEST_CASE(coinbase_burn_outputs_never_enter_the_tree) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN), BurnOutput()});
    const TxId cb = block.vtx[0]->GetId();
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    BOOST_CHECK(Holds(next.GetHash(), cb, 0));
    BOOST_CHECK(!Holds(block.GetHash(), cb, 1));
    BOOST_CHECK(!Holds(next.GetHash(), cb, 1));
}

// Two templates for one parent that differ only in what the coinbase pays
// reach the same UtxoRoot; they differ in TxRoot and MonetaryState only.
BOOST_AUTO_TEST_CASE(coinbase_payout_does_not_change_the_utxo_root) {
    const CBlockIndex *parent = Tip();
    const CBlock a = MakeBlock(parent, {OpTrueOutput(1000 * COIN)});
    const CBlock b = MakeBlock(parent, {OpTrueOutput(900 * COIN),
                                        OpTrueOutput(99 * COIN)});
    BOOST_CHECK(a.hashMerkleRoot != b.hashMerkleRoot);

    Process(a);
    const lotus::v2::Hash root_a = lotus::v2::SmtRoot(Tree(a.GetHash()));
    const lotus::v2::MonetaryState money_a = Monetary(a.GetHash());
    Invalidate(a.GetHash());
    Process(b);
    const lotus::v2::Hash root_b = lotus::v2::SmtRoot(Tree(b.GetHash()));
    const lotus::v2::MonetaryState money_b = Monetary(b.GetHash());

    BOOST_CHECK(root_a == root_b);
    // The state roots then differ exactly when the monetary states do.
    BOOST_CHECK_EQUAL(a.hashStateRoot == b.hashStateRoot, money_a == money_b);
}

// Disconnecting h+1 and connecting it again gives the same trees.
BOOST_AUTO_TEST_CASE(disconnect_and_reconnect_restore_the_pipeline) {
    const CBlock block = Mine({OpTrueOutput(1000 * COIN)});
    const lotus::v2::Hash root_h = lotus::v2::SmtRoot(Tree(block.GetHash()));
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    const lotus::v2::Hash root_next = lotus::v2::SmtRoot(Tree(next.GetHash()));
    BOOST_CHECK(Holds(next.GetHash(), block.vtx[0]->GetId(), 0));

    Invalidate(next.GetHash());
    BOOST_REQUIRE_EQUAL(Tip()->GetBlockHash(), block.GetHash());
    BOOST_CHECK(lotus::v2::SmtRoot(Tree(block.GetHash())) == root_h);
    Reconsider(next.GetHash());
    BOOST_REQUIRE_EQUAL(Tip()->GetBlockHash(), next.GetHash());
    BOOST_CHECK(lotus::v2::SmtRoot(Tree(next.GetHash())) == root_next);
}

// A node that holds only block h's coins and block h itself, as after fast
// sync or a snapshot load at pivot h, reaches the UtxoRoot of an empty
// block h+1: the pivot's coins plus the pivot block's coinbase outputs.
BOOST_AUTO_TEST_CASE(pivot_coins_and_pivot_block_give_the_next_root) {
    const CBlock pivot = Mine({OpTrueOutput(1000 * COIN)});
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
        pivot.GetHash(), uint64_t(Tip()->nHeight), coins, monetary));

    std::shared_ptr<const lotus::v2::SmtNode> rebuilt;
    for (const lotus::v2::Coin &coin : coins) {
        lotus::v2::SmtInsert(rebuilt, coin);
    }
    const CTransaction &cb = *pivot.vtx[0];
    for (uint32_t i = 0; i < cb.vout.size(); ++i) {
        const lotus::v2::Output out = cb.vout[i].ToV2Output();
        if (out.IsBurn()) {
            continue;
        }
        lotus::v2::Coin coin{V2Outpoint(cb.GetId(), i), out,
                             uint64_t(Tip()->nHeight),
                             uint64_t(Tip()->pprev->GetMedianTimePast()),
                             true};
        coin.expiration_height = lotus::v2::ComputeUtxoExpirationHeight(
            coin.creation_height, true, 0);
        lotus::v2::SmtInsert(rebuilt, coin);
    }
    const CBlock next = Mine({OpTrueOutput(1000 * COIN)});
    BOOST_CHECK(lotus::v2::SmtRoot(rebuilt) ==
                lotus::v2::SmtRoot(Tree(next.GetHash())));
}

// A block the node builds from its mempool overlay commits the same root as
// the full path recomputes, so connecting it logs no overlay fault.
BOOST_AUTO_TEST_CASE(overlay_template_root_matches_the_full_path) {
    const CScript keyScript =
        GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    CreateValidMempoolTransaction(m_coinbase_txns[0], 0, 0, coinbaseKey,
                                  keyScript,
                                  m_coinbase_txns[0]->vout[0].nValue -
                                      10000 * SATOSHI);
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
    Process(block);
}

// A coinbase output's lifespan counts from the block that created it, not
// from the block whose tree it enters: it expires UTXO_MAX_LIFESPAN_BLOCKS
// after height h, even under the shortest regtest minimum lifespan.
BOOST_FIXTURE_TEST_CASE(pipelined_coinbase_lifespan_counts_from_its_block,
                        ShortLifespanPipelineSetup) {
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
                      height + lotus::v2::UTXO_MAX_LIFESPAN_BLOCKS);
}

// Going back from h to h-1, the coins of UTXO_h with coinbase set and creation
// height h-1 are block h-1's coinbase coins. Where block h-1 is stored, they
// must be exactly the spendable outputs of its coinbase.
BOOST_AUTO_TEST_CASE(reverse_peel_checks_the_parents_coinbase_coins) {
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
    BOOST_REQUIRE_MESSAGE(Active().ActivateVerifiedFastSyncPivot(
                              index, coins, monetary, error),
                          error);
    lotus::v2::HeaderHistoryFrontier frontier;
    BOOST_REQUIRE(
        Active().m_header_history_tree.GetFrontierAt(index->nHeight, frontier));
    std::vector<lotus::v2::Coin> pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(block.GetHash(), pending));

    // A UTXO_h whose copy of one of block h-1's coinbase coins differs.
    std::vector<lotus::v2::Coin> forged = coins;
    const TxId parent_cb = parent.vtx[0]->GetId();
    auto it = std::find_if(forged.begin(), forged.end(), [&](const auto &c) {
        return c.coinbase && c.outpoint == V2Outpoint(parent_cb, 1);
    });
    BOOST_REQUIRE(it != forged.end());
    it->output.value -= 1;
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
        block.GetHash(), forged, monetary, frontier, pending, true));
    Chainstate::FastSyncPeelResult result;
    BOOST_CHECK(!Active().PeelFastSyncBlock(
        block.GetHash(), CoinbaseOnlyUndo(block, parent.GetHash()), nullptr,
        result, error));
    BOOST_CHECK_EQUAL(
        error, "UTXO_h coinbase coins of block h-1 do not match its coinbase");

    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
        block.GetHash(), coins, monetary, frontier, pending, true));
    BOOST_REQUIRE_MESSAGE(Active().PeelFastSyncBlock(
                              block.GetHash(),
                              CoinbaseOnlyUndo(block, parent.GetHash()),
                              nullptr, result, error),
                          error);
    // The parent's three spendable coinbase outputs are its pending coins,
    // not in its tree; the burn output is in neither.
    std::vector<lotus::v2::Coin> parent_pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(parent.GetHash(), parent_pending));
    BOOST_CHECK_EQUAL(parent_pending.size(), 3U);
    for (const auto &coin : parent_pending) {
        BOOST_CHECK(coin.coinbase);
        BOOST_CHECK_EQUAL(coin.creation_height, uint64_t(index->nHeight - 1));
        BOOST_CHECK(!Holds(parent.GetHash(), parent_cb, coin.outpoint.index));
    }
    BOOST_CHECK(!Holds(parent.GetHash(), parent_cb, 3));
}

// The pivot's tree doesn't hold the pivot block's own coinbase coins, so
// activation needs the pivot block. Without it activation fails and changes
// nothing; once the block is stored it succeeds.
BOOST_AUTO_TEST_CASE(pivot_activation_waits_for_the_pivot_block) {
    const CBlock pivot = Mine({OpTrueOutput(600 * COIN), OpTrueOutput(400 * COIN)});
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
    std::vector<lotus::v2::Coin> pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(pivot.GetHash(), pending));
    BOOST_CHECK_EQUAL(pending.size(), 2U);
    // The coins view holds the pivot's coinbase outputs.
    for (uint32_t i = 0; i < 2; ++i) {
        BOOST_CHECK(!Active()
                         .CoinsTip()
                         .AccessCoin(COutPoint(pivot.vtx[0]->GetId(), i))
                         .IsSpent());
    }
}

// A pivot block whose coinbase doesn't match its header's TxRoot is refused,
// and the pivot isn't activated.
BOOST_AUTO_TEST_CASE(pivot_block_failing_its_tx_root_is_refused) {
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

BOOST_AUTO_TEST_SUITE_END()
