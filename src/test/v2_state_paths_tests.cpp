// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The node computes V2 state along several paths that must agree:
//
//  - forward: ComputeV2BlockStateRoot rebuilds a block's coins and the tree
//    from the parent snapshot (every block a peer sends);
//  - overlay: a template the node mines from its mempool takes its root from
//    the mempool's speculative overlay (ComputeV2StateRootFromOverlay);
//  - chainstate: ConnectBlock writes the same coins, with their fee share and
//    expiration height, to the coins database;
//  - reverse peel: fast sync rebuilds each parent state from the child's
//    state and a BLOCKUNDO message (Chainstate::PeelFastSyncBlock).
//
// One random chain of real V2 payments is driven through all of them. Each
// check reports what differs rather than stopping at the first difference.

#include <coins.h>
#include <common/args.h>
#include <config.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/output.h>
#include <node/miner.h>
#include <node/v2_block_undo.h>
#include <node/v2_fast_sync_serve.h>
#include <node/v2_state_checkpoint.h>
#include <node/v2_state_prune.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <primitives/v2_outputs.h>
#include <primitives/v2_state_retention.h>
#include <random.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <txmempool.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
const Bytes kOpTrue{0x4e};
constexpr uint64_t kFund = 200'000;

CTxOut Leaf(uint64_t value) {
    lotus::v2::Output o;
    o.value = value;
    o.branches = {lotus::v2::BranchLeaf(kOpTrue)};
    o.paths = {{0}};
    return CTxOut::FromV2Output(o);
}

CTxIn Spend(const COutPoint &prevout) {
    CTxIn in(prevout, CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    in.nPathIndex = 0;
    lotus::v2::BranchWitness w;
    w.script = kOpTrue;
    in.vWitnesses = {w};
    return in;
}

lotus::v2::Outpoint V2Outpoint(const COutPoint &o) {
    lotus::v2::Outpoint out;
    std::copy_n(o.GetTxId().begin(), 32, out.tx_id.begin());
    out.index = o.GetN();
    return out;
}

COutPoint NodeOutpoint(const lotus::v2::Outpoint &o) {
    return COutPoint(TxId(uint256(Span<const uint8_t>(o.tx_id.data(), 32))),
                     o.index);
}

std::string Describe(const lotus::v2::Outpoint &o) {
    return NodeOutpoint(o).ToString();
}


struct Unspent {
    COutPoint outpoint;
    uint64_t value;
};

struct StatePaths : TestChain100Setup {
    FastRandomContext rng{uint256::ONE};
    std::vector<Unspent> pool;
    // Blocks mined after funding, in height order.
    std::vector<CBlock> blocks;
    size_t payments{}, chained{}, overlay_blocks{};

    StatePaths() : TestChain100Setup(ChainType::REGTEST) {}

    CBlockIndex *Tip() {
        return WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    }

    void Fund(size_t count) {
        std::vector<CTxOut> outs(count, Leaf(kFund));
        const auto coinbase = MineV2Coinbase(outs);
        for (size_t i = 0; i < count; ++i) {
            pool.push_back({COutPoint(coinbase->GetId(), uint32_t(i)), kFund});
        }
    }

    // A payment of 1-3 coins to 1-4 outputs. The fee varies over four orders
    // of magnitude, so outputs get different fee shares and lifespans.
    // Spent pool coins are removed; the outputs are returned, not pooled.
    std::optional<CMutableTransaction> Pay(std::vector<Unspent> &from,
                                           std::vector<Unspent> &created) {
        if (from.empty()) return std::nullopt;
        CMutableTransaction tx;
        tx.nVersion = 7;
        tx.nV2Lock = 0;
        tx.nLockTime = 0;
        uint64_t total = 0;
        const size_t inputs = 1 + rng.randrange(std::min<size_t>(3, from.size()));
        for (size_t i = 0; i < inputs; ++i) {
            const size_t at = rng.randrange(from.size());
            tx.vin.push_back(Spend(from[at].outpoint));
            total += from[at].value;
            from.erase(from.begin() + at);
        }
        const uint64_t fee = std::min<uint64_t>(total / 4, 1000 * (1 + rng.randrange(1000)));
        const size_t outputs = 1 + rng.randrange(4);
        uint64_t left = total - fee;
        for (size_t o = 0; o + 1 < outputs && left >= 4000; ++o) {
            const uint64_t v = 1000 + rng.randrange(left / 2 - 999);
            tx.vout.push_back(Leaf(v));
            left -= v;
        }
        tx.vout.push_back(Leaf(left));
        const TxId id = CTransaction(tx).GetId();
        for (size_t o = 0; o < tx.vout.size(); ++o) {
            created.push_back({COutPoint(id, uint32_t(o)), tx.vout[o].ToV2Output().value});
        }
        ++payments;
        return tx;
    }

    // Payments for one block: some spend the pool, some spend outputs of
    // earlier payments in the same block.
    std::vector<CMutableTransaction> Payments(size_t count) {
        std::vector<CMutableTransaction> txs;
        std::vector<Unspent> fresh;
        for (size_t i = 0; i < count; ++i) {
            const bool chain = !fresh.empty() && rng.randrange(3) == 0;
            std::vector<Unspent> created;
            auto tx = Pay(chain ? fresh : pool, created);
            if (!tx) break;
            chained += chain;
            fresh.insert(fresh.end(), created.begin(), created.end());
            txs.push_back(std::move(*tx));
        }
        pool.insert(pool.end(), fresh.begin(), fresh.end());
        return txs;
    }

    // The forward path: the block is built outside the mempool and its root
    // computed by ComputeV2BlockStateRoot.
    void MineForward(const std::vector<CMutableTransaction> &txs) {
        const auto before = Tip();
        const CBlock block = CreateAndProcessBlock(txs, CScript() << OP_TRUE);
        BOOST_REQUIRE_MESSAGE(Tip() != before && Tip()->GetBlockHash() == block.GetHash(),
                              "forward block at height " << before->nHeight + 1 << " rejected");
        blocks.push_back(block);
    }

    // The overlay path: the payments go through the mempool and the node
    // mines its own template, whose root the overlay supplies. The same block
    // is then recomputed along the forward path.
    void MineOverlay(const std::vector<CMutableTransaction> &txs) {
        {
            LOCK(cs_main);
            for (const auto &tx : txs) {
                const auto result = m_node.chainman->ProcessTransaction(MakeTransactionRef(tx));
                BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                                      "mempool refused a payment: " << result.m_state.ToString());
            }
        }
        const auto prev = Tip();
        node::BlockAssembler::Options options;
        options.coinbase_version = 7;
        CBlock block = node::BlockAssembler{node::BlockFitter(GetConfig()),
                                            m_node.chainman->ActiveChainstate(),
                                            m_node.mempool.get(), options}
                           .CreateNewBlock(V0LeafOutput(Amount::zero(), CScript() << OP_TRUE))
                           ->block;
        BOOST_CHECK_MESSAGE(block.vtx.size() == txs.size() + 1,
                            "template took " << block.vtx.size() - 1 << " of " << txs.size()
                                             << " payments");
        const uint256 forward = ComputeV2BlockStateRoot(
            block, prev->GetBlockHash(), uint64_t(prev->nHeight + 1),
            uint64_t(prev->GetMedianTimePast()), false);
        BOOST_CHECK_MESSAGE(forward == block.hashStateRoot,
                            "divergence: overlay root " << block.hashStateRoot.ToString()
                                << " but forward root " << forward.ToString()
                                << " at height " << prev->nHeight + 1);
        const auto &params = GetConfig().GetChainParams().GetConsensus();
        while (!CheckProofOfWork(block.GetHash(), block.nBits, params)) ++block.nNonce;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block),
                                                       true, true, nullptr));
        BOOST_REQUIRE_MESSAGE(Tip()->GetBlockHash() == block.GetHash(),
                              "overlay block at height " << prev->nHeight + 1 << " rejected");
        blocks.push_back(block);
        ++overlay_blocks;
    }

    // The chainstate's coins and the tree's coins at the tip must be the same
    // set, with the same height, coinbase flag, fee share and expiration.
    void CompareChainstate() {
        LOCK(cs_main);
        auto &cs = m_node.chainman->ActiveChainstate();
        cs.ForceFlushStateToDisk();
        const auto *tip = cs.m_chain.Tip();
        std::vector<lotus::v2::Coin> tree;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, tree,
                                                      monetary));
        std::map<COutPoint, Coin> chain;
        auto cursor = cs.CoinsDB().Cursor();
        for (; cursor->Valid(); cursor->Next()) {
            COutPoint key;
            Coin coin;
            BOOST_REQUIRE(cursor->GetKey(key) && cursor->GetValue(coin));
            chain.emplace(key, coin);
        }
        size_t differences = 0;
        for (const auto &coin : tree) {
            const auto it = chain.find(NodeOutpoint(coin.outpoint));
            if (it == chain.end()) {
                BOOST_ERROR("divergence: tree coin " << Describe(coin.outpoint)
                                                     << " missing from the chainstate");
                ++differences;
                continue;
            }
            const Coin &c = it->second;
            const uint64_t expiry = c.GetExpirationHeight();
            if (!(c.GetTxOut().ToV2Output() == coin.output) || c.GetHeight() != coin.creation_height ||
                c.IsCoinBase() != coin.coinbase || c.GetFeePerOutput() != coin.fee_per_output ||
                expiry != lotus::v2::ComputeUtxoExpirationHeight(coin)) {
                if (++differences <= 5) {
                    BOOST_ERROR("divergence: coin " << Describe(coin.outpoint) << " chainstate "
                                << "height=" << c.GetHeight() << " coinbase=" << c.IsCoinBase()
                                << " fee_share=" << c.GetFeePerOutput() << " expiry=" << expiry
                                << " tree height=" << coin.creation_height
                                << " coinbase=" << coin.coinbase
                                << " fee_share=" << coin.fee_per_output
                                << " expiry=" << lotus::v2::ComputeUtxoExpirationHeight(coin)
                                << " outputs equal="
                                << (c.GetTxOut().ToV2Output() == coin.output));
                }
            }
            chain.erase(it);
        }
        for (const auto &[outpoint, coin] : chain) {
            if (++differences <= 10) {
                BOOST_ERROR("divergence: chainstate coin " << outpoint.ToString()
                            << " (height " << coin.GetHeight() << ", legacy " << coin.IsLegacy()
                            << ") missing from the tree");
            }
        }
        BOOST_CHECK_MESSAGE(differences == 0,
                            differences << " chainstate/tree differences at height " << tip->nHeight
                                        << " (" << tree.size() << " tree coins)");
    }

    // The BLOCKUNDO a serving peer builds for `index` (as
    // V2PeerProtocolHandler does): prior-block spends in input order, then
    // the expiry sweep over the parent tree less those spends.
    lotus::v2::BlockUndoMessage Undo(const CBlockIndex *index, const CBlock &block) {
        lotus::v2::BlockUndoMessage undo;
        std::copy_n(index->GetBlockHash().begin(), 32, undo.block_id.begin());
        std::vector<lotus::v2::Coin> parent_coins;
        lotus::v2::MonetaryState parent_monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(index->pprev->GetBlockHash(),
                                                      index->pprev->nHeight, parent_coins,
                                                      parent_monetary));
        undo.parent_monetary_state = lotus::v2::EncodeMonetaryState(parent_monetary);
        std::map<lotus::v2::Outpoint, lotus::v2::Coin, lotus::v2::OutpointLess> parent;
        for (auto &coin : parent_coins) parent.emplace(coin.outpoint, std::move(coin));
        std::set<lotus::v2::Outpoint, lotus::v2::OutpointLess> created;
        for (const auto &tx : block.vtx) {
            for (size_t i = 0; i < tx->vout.size(); ++i) {
                created.insert(V2Outpoint(COutPoint(tx->GetId(), uint32_t(i))));
            }
        }
        for (const auto &tx : block.vtx) {
            if (tx->IsCoinBase()) continue;
            for (const auto &in : tx->vin) {
                if (in.nFlags == 3) continue;
                const auto op = V2Outpoint(in.prevout);
                if (created.count(op)) continue;
                const auto it = parent.find(op);
                BOOST_REQUIRE_MESSAGE(it != parent.end(),
                                      "spent coin " << Describe(op) << " not in the parent tree");
                undo.prior_spent_coins.push_back(it->second);
            }
        }
        bool found = false;
        auto post_spends = GetV2BlockUtxoRoot(index->pprev->GetBlockHash(), &found);
        BOOST_REQUIRE(found);
        for (const auto &coin : undo.prior_spent_coins) lotus::v2::SmtErase(post_spends, coin.outpoint);
        undo.expired_swept_coins = lotus::v2::SmtCollectExpired(post_spends, index->nHeight);
        return undo;
    }

    // Fast sync from the tip: activate the tip as a verified pivot, then peel
    // every block back down to the funding block. Each peel rebuilds the
    // parent state from the child's and checks it against the parent header.
    using UndoSource =
        std::function<lotus::v2::BlockUndoMessage(const CBlockIndex *, const CBlock &)>;

    void PeelAll() {
        PeelAll([this](const CBlockIndex *index, const CBlock &block) {
            return Undo(index, block);
        });
    }

    void PeelAll(const UndoSource &source) {
        LOCK(cs_main);
        auto &cs = m_node.chainman->ActiveChainstate();
        auto *tip = cs.m_chain.Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        for (int height = 1; height <= tip->nHeight; ++height) {
            cs.m_chain[height]->nStatus =
                cs.m_chain[height]->nStatus.withValidity(BlockValidity::TRANSACTIONS);
        }
        std::string error;
        BOOST_REQUIRE_MESSAGE(cs.ActivateVerifiedFastSyncPivot(tip, coins, monetary, error), error);
        cs.m_chain.SetTip(*cs.m_chain.Genesis());
        BOOST_REQUIRE(cs.LoadChainTip());
        size_t peeled = 0;
        for (auto block = blocks.rbegin(); block != blocks.rend(); ++block) {
            auto *index = cs.m_chain[cs.GetEarliestVerifiedHeight()];
            BOOST_REQUIRE(index->GetBlockHash() == block->GetHash());
            Chainstate::FastSyncPeelResult result;
            const auto undo = source(index, *block);
            if (!cs.PeelFastSyncBlock(index->GetBlockHash(), undo, nullptr, result, error)) {
                BOOST_ERROR("divergence: reverse peel of height " << index->nHeight
                            << " failed: " << error);
                return;
            }
            ++peeled;
        }
        BOOST_TEST_MESSAGE("peeled " << peeled << " blocks");
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(v2_state_paths_tests)

BOOST_FIXTURE_TEST_CASE(forward_overlay_chainstate_and_peel_agree, StatePaths) {
    Fund(60);
    for (int i = 0; i < 12; ++i) {
        const auto txs = Payments(1 + rng.randrange(12));
        if (i % 2) {
            MineOverlay(txs);
        } else {
            MineForward(txs);
        }
        CompareChainstate();
    }
    BOOST_TEST_MESSAGE(blocks.size() << " blocks (" << overlay_blocks << " from the overlay), "
                                     << payments << " payments, " << chained
                                     << " spending a coin of the same block");
    PeelAll();
}

// A serving node answers BLOCKUNDO from each block's own undo record. With
// every V2 state file gone, it still answers for every block, and a peer
// peels the whole chain with those answers.
BOOST_FIXTURE_TEST_CASE(blockundo_from_undo_records_without_state_files, StatePaths) {
    Fund(60);
    for (int i = 0; i < 12; ++i) {
        const auto txs = Payments(1 + rng.randrange(12));
        if (i % 2) {
            MineOverlay(txs);
        } else {
            MineForward(txs);
        }
    }
    const auto *tip = Tip();
    std::vector<lotus::v2::Coin> tip_coins;
    lotus::v2::MonetaryState tip_monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, tip_coins,
                                                  tip_monetary));
    const auto tip_frontier =
        GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
    BOOST_REQUIRE(tip_frontier);
    // Point the state store at an empty directory: every cached state is
    // dropped and no state file exists.
    const auto dir = m_path_root / "empty-v2-state";
    SetV2StatePersistDir(fs::PathToString(dir));
    std::map<BlockHash, lotus::v2::BlockUndoMessage> served;
    for (const auto &block : blocks) {
        const auto *index = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(
                                                   block.GetHash()));
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(!GetV2BlockStateSnapshot(index->pprev->GetBlockHash(), root, monetary));
        lotus::v2::BlockUndoMessage msg;
        std::string error;
        BOOST_REQUIRE_MESSAGE(ServeV2BlockUndo(*m_node.chainman, block.GetHash(), msg, error),
                              "no BLOCKUNDO for height " << index->nHeight << ": " << error);
        served.emplace(block.GetHash(), std::move(msg));
    }
    // The peer starts from the tip's verified state, as fast sync does.
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
        tip->GetBlockHash(), tip_coins, tip_monetary, *tip_frontier));
    PeelAll([&](const CBlockIndex *, const CBlock &block) { return served.at(block.GetHash()); });
    SetV2StatePersistDir("");
}

// Serving one block's BLOCKUNDO reads that block and its undo record. Its
// cost must not depend on how many coins the chain holds.
BOOST_FIXTURE_TEST_CASE(blockundo_cost_does_not_depend_on_coin_count, StatePaths) {
    Fund(20);
    MineForward(Payments(8));
    const auto *tip = Tip();
    // The answer reads no state: no state file and no coin of any state.
    auto serve = [&] {
        lotus::v2::BlockUndoMessage msg;
        std::string error;
        const uint64_t files = GetV2StateFilesRead();
        const uint64_t coins = GetV2StateCoinsCollected();
        BOOST_REQUIRE_MESSAGE(ServeV2BlockUndo(*m_node.chainman, tip->GetBlockHash(), msg, error),
                              error);
        BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files);
        BOOST_CHECK_EQUAL(GetV2StateCoinsCollected(), coins);
        return msg;
    };
    const auto small = serve();
    // Give the parent state 300,000 more coins.
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->pprev->GetBlockHash(),
                                                  tip->pprev->nHeight, coins, monetary));
    for (uint32_t i = 0; i < 300'000; ++i) {
        lotus::v2::Coin coin;
        coin.outpoint.tx_id[0] = 0xee;
        std::memcpy(coin.outpoint.tx_id.data() + 1, &i, sizeof(i));
        coin.output = Leaf(1000).ToV2Output();
        coin.creation_height = 1;
        coin.fee_per_output = 0;
        coin.expiration_height = lotus::v2::ComputeUtxoExpirationHeight(coin);
        coins.push_back(coin);
    }
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
        tip->pprev->GetBlockHash(), coins, monetary,
        *GetV2NextBlockHistoryFrontier(tip->pprev->pprev->GetBlockHash(), tip->pprev->nHeight),
        /*is_tip=*/false));
    const auto large = serve();
    BOOST_CHECK_EQUAL(large.prior_spent_coins.size(), small.prior_spent_coins.size());
}

BOOST_FIXTURE_TEST_CASE(utxo_roots_and_shards_served_from_the_state_tree, StatePaths) {
    // GETUTXOROOTS/GETUTXOSHARD answers read from the block's state tree
    // equal the exports from a UtxoSet built from the same block's coins.
    Fund(20);
    MineForward(Payments(8));
    const auto *tip = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                  monetary));
    lotus::v2::UtxoSet utxo;
    for (const auto &coin : coins) BOOST_REQUIRE(utxo.Insert(coin));
    std::string error;
    lotus::v2::UtxoRootsMessage expected;
    BOOST_REQUIRE_MESSAGE(lotus::v2::ExportUtxoRoots(utxo, GetActiveV2ChainId(),
                                                     tip->GetBlockHeader().ToV2Header(),
                                                     monetary, expected, error),
                          error);
    lotus::v2::GetUtxoRootsRequest roots_request;
    roots_request.pivot_block_id = expected.pivot_block_id;
    lotus::v2::UtxoRootsMessage served;
    BOOST_REQUIRE_MESSAGE(ServeV2UtxoRoots(*m_node.chainman, roots_request, served, error),
                          error);
    BOOST_CHECK(served == expected);
    size_t shard_coins = 0;
    for (uint16_t s = 0; s < 256; ++s) {
        lotus::v2::GetUtxoShardRequest request;
        request.pivot_block_id = expected.pivot_block_id;
        request.prefix_depth = 8;
        request.prefix_bits = s;
        lotus::v2::UtxoShardMessage want, got;
        BOOST_REQUIRE(lotus::v2::ExportUtxoShard(utxo, expected.pivot_block_id, 8, s, want,
                                                 error));
        BOOST_REQUIRE_MESSAGE(ServeV2UtxoShard(*m_node.chainman, request, got, error), error);
        std::vector<uint8_t> want_wire, got_wire;
        BOOST_REQUIRE(lotus::v2::EncodeUtxoShardMessage(want, want_wire, error));
        BOOST_REQUIRE(lotus::v2::EncodeUtxoShardMessage(got, got_wire, error));
        BOOST_CHECK(want_wire == got_wire);
        shard_coins += got.coins.size();
    }
    BOOST_CHECK_EQUAL(shard_coins, coins.size());
    // A block off the active chain is not served.
    roots_request.pivot_block_id.fill(0x5a);
    BOOST_CHECK(!ServeV2UtxoRoots(*m_node.chainman, roots_request, served, error));
}

BOOST_FIXTURE_TEST_CASE(fast_sync_restart_costs_one_state_load, StatePaths) {
    // A node restarted during fast sync checks its pivot and frontier
    // states against their headers. That check must cost no more than
    // loading the state from its file: no copy of the coin set, no rebuilt
    // set, no rehash.
    Fund(4);
    MineForward(Payments(2));
    // Give the tip's state 200,000 more coins and mine on it, so the next
    // block's header commits to a large state.
    {
        const auto *tip = Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        for (uint32_t i = 0; i < 200'000; ++i) {
            lotus::v2::Coin coin;
            coin.outpoint.tx_id[0] = 0xee;
            std::memcpy(coin.outpoint.tx_id.data() + 1, &i, sizeof(i));
            coin.output = Leaf(1000).ToV2Output();
            coin.creation_height = 1;
            coin.fee_per_output = 0;
            coin.expiration_height = lotus::v2::ComputeUtxoExpirationHeight(coin);
            coins.push_back(coin);
        }
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
            tip->GetBlockHash(), coins, monetary,
            *GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight)));
    }
    MineForward(Payments(1));
    LOCK(cs_main);
    auto &cs = m_node.chainman->ActiveChainstate();
    auto *pivot = cs.m_chain.Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(pivot->GetBlockHash(), pivot->nHeight, coins,
                                                  monetary));
    BOOST_REQUIRE_GT(coins.size(), 200'000U);
    const auto frontier =
        GetV2NextBlockHistoryFrontier(pivot->pprev->GetBlockHash(), pivot->nHeight);
    BOOST_REQUIRE(frontier);
    // Store the pivot's state as the node keeps a fast-sync pivot: one
    // complete file.
    const auto dir = m_path_root / "restart-states";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(pivot->GetBlockHash(), coins, monetary,
                                                     *frontier));
    for (int height = 1; height <= pivot->nHeight; ++height) {
        cs.m_chain[height]->nStatus =
            cs.m_chain[height]->nStatus.withValidity(BlockValidity::TRANSACTIONS);
    }
    std::string error;
    BOOST_REQUIRE_MESSAGE(cs.ActivateVerifiedFastSyncPivot(pivot, coins, monetary, error), error);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    // Drop every cached state, as a restart does.
    auto restart = [&] {
        SetV2StatePersistDir("");
        SetV2StatePersistDir(fs::PathToString(dir));
    };
    restart();
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot->GetBlockHash(), root, monetary));
    restart();
    cs.m_chain.SetTip(*cs.m_chain.Genesis());
    const uint64_t files = GetV2StateFilesRead();
    const uint64_t coins_copied = GetV2StateCoinsCollected();
    BOOST_REQUIRE(cs.LoadChainTip());
    BOOST_CHECK(cs.m_chain.Tip() == pivot);
    // One file read for the pivot (also the frontier), and no coin copied.
    BOOST_CHECK_EQUAL(GetV2StateFilesRead() - files, 1U);
    BOOST_CHECK_EQUAL(GetV2StateCoinsCollected() - coins_copied, 0U);
    BOOST_CHECK_GT(root->count, 200'000U);
    SetV2StatePersistDir("");
}

// Peeling a block in fast sync turns the block's state into its parent's
// by undoing that block: its new coins come out, the coins it spent go
// back. The parent's tree must be the child's with those paths copied, not
// a tree rebuilt from every coin, and its file must hold those changes
// only, so that a peel's cost depends on the block, not on the coin count.
BOOST_FIXTURE_TEST_CASE(peel_cost_does_not_depend_on_coin_count, StatePaths) {
    Fund(8);
    MineForward(Payments(2));
    {
        // 200,000 more coins in the tip's state; the next headers commit to it.
        const auto *tip = Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        for (uint32_t i = 0; i < 200'000; ++i) {
            lotus::v2::Coin coin;
            coin.outpoint.tx_id[0] = 0xee;
            std::memcpy(coin.outpoint.tx_id.data() + 1, &i, sizeof(i));
            coin.output = Leaf(1000).ToV2Output();
            coin.creation_height = 1;
            coin.fee_per_output = 0;
            coin.expiration_height = lotus::v2::ComputeUtxoExpirationHeight(coin);
            coins.push_back(coin);
        }
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
            tip->GetBlockHash(), coins, monetary,
            *GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight)));
    }
    MineForward(Payments(2));
    MineForward(Payments(3));
    LOCK(cs_main);
    auto &cs = m_node.chainman->ActiveChainstate();
    auto *pivot = cs.m_chain.Tip();
    const auto undo = Undo(pivot, blocks.back());
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(pivot->GetBlockHash(), pivot->nHeight, coins,
                                                  monetary));
    const auto frontier =
        GetV2NextBlockHistoryFrontier(pivot->pprev->GetBlockHash(), pivot->nHeight);
    BOOST_REQUIRE(frontier);
    const auto dir = m_path_root / "peel-states";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(pivot->GetBlockHash(), coins, monetary,
                                                     *frontier));
    for (int height = 1; height <= pivot->nHeight; ++height) {
        cs.m_chain[height]->nStatus =
            cs.m_chain[height]->nStatus.withValidity(BlockValidity::TRANSACTIONS);
    }
    std::string error;
    BOOST_REQUIRE_MESSAGE(cs.ActivateVerifiedFastSyncPivot(pivot, coins, monetary, error), error);
    cs.m_chain.SetTip(*cs.m_chain.Genesis());
    BOOST_REQUIRE(cs.LoadChainTip());
    BOOST_REQUIRE_EQUAL(cs.GetEarliestVerifiedHeight(), pivot->nHeight);

    std::shared_ptr<const lotus::v2::SmtNode> child;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot->GetBlockHash(), child, monetary));
    const uint64_t coins_copied = GetV2StateCoinsCollected();
    // The peel records its progress durably, naming the parent: the
    // parent's state file and its directory must be synced before that.
    const BlockHash parent_hash = pivot->pprev->GetBlockHash();
    const auto parent_file = dir / (parent_hash.GetHex() + ".bin");
    CCoinsViewDB &coins_db = cs.CoinsDB();
    bool parent_file_synced = false;
    bool directory_synced = false;
    size_t synced_after_progress = 0;
    SetV2StateSyncObserverForTest([&](const std::filesystem::path &path) {
        const auto progress = coins_db.GetFastSyncProgress();
        if (progress && progress->first == parent_hash) {
            ++synced_after_progress;
            return;
        }
        const auto synced_path = fs::PathFromString(path.string());
        if (synced_path == parent_file) parent_file_synced = true;
        if (synced_path == dir) directory_synced = true;
    });
    Chainstate::FastSyncPeelResult result;
    const bool peeled = cs.PeelFastSyncBlock(pivot->GetBlockHash(), undo, nullptr, result, error);
    SetV2StateSyncObserverForTest(nullptr);
    BOOST_REQUIRE_MESSAGE(peeled, error);
    BOOST_CHECK_EQUAL(GetV2StateCoinsCollected() - coins_copied, 0U);
    BOOST_CHECK(parent_file_synced);
    BOOST_CHECK(directory_synced);
    BOOST_CHECK_EQUAL(synced_after_progress, 0U);
    BOOST_CHECK(cs.CoinsDB().GetFastSyncProgress()->first == parent_hash);
    BOOST_CHECK_EQUAL(GetV2StateFilesUnsynced(), 0U);
    std::shared_ptr<const lotus::v2::SmtNode> parent;
    BOOST_REQUIRE(GetCachedV2BlockStateSnapshot(pivot->pprev->GetBlockHash(), parent, monetary));
    BOOST_REQUIRE_GT(parent->count, 200'000U);
    // Nodes of the parent's tree that are not the child's own.
    std::function<uint64_t(const lotus::v2::SmtNode *, const lotus::v2::SmtNode *)> fresh =
        [&](const lotus::v2::SmtNode *tree, const lotus::v2::SmtNode *base) -> uint64_t {
        if (!tree || tree == base) return 0;
        uint64_t nodes = 1;
        for (unsigned bit = 0; bit < 2; ++bit) {
            nodes += fresh(tree->child[bit].get(),
                           base && !base->IsLeaf() ? base->child[bit].get() : nullptr);
        }
        return nodes;
    };
    const uint64_t copied = fresh(parent.get(), child.get());
    BOOST_TEST_MESSAGE("parent tree: " << parent->count << " coins, " << copied
                                       << " nodes not shared with the child");
    BOOST_CHECK_LT(copied, 1000U);
    // The parent's file holds the block's changes, not every coin.
    const auto file = dir / fs::u8path(pivot->pprev->GetBlockHash().GetHex() + ".bin");
    BOOST_REQUIRE(fs::exists(file));
    BOOST_CHECK_LT(fs::file_size(file), 64U * 1024);
    // And it loads again, checked against the parent's header.
    const auto expected = lotus::v2::SmtRoot(parent);
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot->pprev->GetBlockHash(), parent, monetary));
    BOOST_CHECK(lotus::v2::SmtRoot(parent) == expected);
    SetV2StatePersistDir("");
}

// A peel stores each parent's state as its child's minus the block, so the
// states below a fast-sync pivot form a chain of change files leading up to
// the pivot. At each checkpoint height the peel writes the complete state,
// as forward sync does: a restart part way through a long peel then loads
// the earliest peeled state from at most one interval of change files.
BOOST_FIXTURE_TEST_CASE(peel_writes_complete_states_at_checkpoint_heights, StatePaths) {
    Fund(8);
    for (int i = 0; i < 8; ++i) MineForward(Payments(1 + i % 3));
    gArgs.ForceSetArg("-v2statecheckpointblocks", "3");
    const auto *tip = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                  monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
    BOOST_REQUIRE(frontier);
    std::map<BlockHash, lotus::v2::BlockUndoMessage> undos;
    for (const auto &block : blocks) {
        const auto *index = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(
                                                   block.GetHash()));
        undos.emplace(block.GetHash(), Undo(index, block));
    }
    const auto dir = m_path_root / "peel-checkpoints";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                     *frontier));
    // The complete files are written off the peeling thread (under
    // cs_main): about 1.4 s each at 3 million coins.
    std::mutex writers_mutex;
    std::set<std::thread::id> writers;
    GetV2StateCheckpointer().m_before_write = [&] {
        std::lock_guard<std::mutex> lock(writers_mutex);
        writers.insert(std::this_thread::get_id());
    };
    PeelAll([&](const CBlockIndex *, const CBlock &block) { return undos.at(block.GetHash()); });
    GetV2StateCheckpointer().WaitForIdle();
    GetV2StateCheckpointer().m_before_write = nullptr;
    BOOST_CHECK(!writers.empty());
    BOOST_CHECK(!writers.count(std::this_thread::get_id()));
    const int earliest =
        WITH_LOCK(cs_main, return m_node.chainman->ActiveChainstate().GetEarliestVerifiedHeight());
    BOOST_REQUIRE_LE(earliest, tip->nHeight - 8);
    const auto *lowest = tip;
    for (const auto *index = tip->pprev; index->nHeight >= std::max(earliest, 1);
         index = index->pprev) {
        const auto info = InspectV2StateFile(dir, index->GetBlockHash());
        BOOST_REQUIRE_MESSAGE(info.exists, "no state file at height " << index->nHeight);
        BOOST_CHECK_MESSAGE(info.complete == (index->nHeight % 3 == 0),
                            "height " << index->nHeight << " complete: " << info.complete);
        lowest = index;
    }
    // A cold load of the lowest peeled state stops at the next checkpoint.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    const uint64_t files = GetV2StateFilesRead();
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(lowest->GetBlockHash(), root, monetary));
    BOOST_CHECK_LE(GetV2StateFilesRead() - files, 3U);
    SetV2StatePersistDir("");
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
}

BOOST_FIXTURE_TEST_CASE(damaged_state_file_is_a_local_error, StatePaths) {
    // A state rebuilt from its files must match the state root in its
    // block's header. A damaged file is the node's own storage failing: the
    // load fails, and the next block, which is honest, must not be marked
    // invalid because of it.
    Fund(4);
    MineForward(Payments(2));
    const auto *tip = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                  monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
    BOOST_REQUIRE(frontier);
    const CBlock next = CreateBlock(Payments(1), CScript() << OP_TRUE,
                                    m_node.chainman->ActiveChainstate());
    // Keep the tip's state as one complete file, then flip a bit in the
    // first coin's transaction id.
    const auto dir = m_path_root / "damaged-state";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                     *frontier));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const auto file = dir / fs::u8path(tip->GetBlockHash().GetHex() + ".bin");
    {
        // monetary 56 | marker 8 | parent 32 | erased 4 | inserted 4 | length 4 | coin
        std::fstream stream(file, std::ios::in | std::ios::out | std::ios::binary);
        stream.seekg(108);
        char byte = 0;
        stream.read(&byte, 1);
        byte ^= 1;
        stream.seekp(108);
        stream.write(&byte, 1);
    }
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_CHECK(!GetV2BlockStateSnapshot(tip->GetBlockHash(), root, monetary));

    bool new_block = false;
    m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(next), /*force_processing=*/true,
                                     /*min_pow_checked=*/true, &new_block);
    {
        LOCK(cs_main);
        const auto *index = m_node.chainman->m_blockman.LookupBlockIndex(next.GetHash());
        BOOST_REQUIRE(index);
        BOOST_CHECK(!index->nStatus.isInvalid());
        BOOST_CHECK(m_node.chainman->ActiveTip() == tip);
    }
    SetV2StatePersistDir("");
}

// Loading a state from its files checks it against its block's header. That
// check must not take cs_main: states are loaded under mempool.cs (the
// mempool's overlay following a tip) and other locks the node takes after
// cs_main, so waiting for cs_main there inverts the lock order and can
// deadlock with block connection, which takes cs_main and then mempool.cs.
BOOST_FIXTURE_TEST_CASE(loading_a_state_never_waits_for_cs_main, StatePaths) {
    Fund(4);
    MineForward(Payments(2));
    const auto *tip = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                  monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
    BOOST_REQUIRE(frontier);
    const auto dir = m_path_root / "lock-order";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                     *frontier));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    // Drop the cached states: the next lookup reads the file.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    // The node's order (a DEBUG_LOCKORDER build reports the inversion).
    { LOCK2(cs_main, m_node.mempool->cs); }
    std::promise<void> holding;
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    std::thread holder([&] {
        LOCK(cs_main);
        holding.set_value();
        released.wait();
    });
    holding.get_future().wait();
    auto load = std::async(std::launch::async, [&] {
        LOCK(m_node.mempool->cs);
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState loaded;
        return GetV2BlockStateSnapshot(tip->GetBlockHash(), root, loaded);
    });
    const bool finished = load.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
    release.set_value();
    holder.join();
    BOOST_CHECK_MESSAGE(finished, "loading a state waited for cs_main");
    BOOST_CHECK(load.get());
    SetV2StatePersistDir("");
}

// A restart resumes from the coins database's best block and loads its
// state. Pruning removes the state files below a deep checkpoint, so it
// must happen only once the coins database has reached the block it prunes
// for: had it pruned before the coins flush, a crash or a failed flush
// would leave the restart's block with its files gone.
BOOST_FIXTURE_TEST_CASE(state_files_are_pruned_after_the_coins_flush, StatePaths) {
    Fund(4);
    {
        const auto *tip = Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        const auto frontier =
            GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
        BOOST_REQUIRE(frontier);
        const auto dir = m_path_root / "prune-order";
        SetV2StatePersistDir(fs::PathToString(dir));
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                         *frontier));
        gArgs.ForceSetArg("-v2statecheckpointblocks", "4");
        gArgs.ForceSetArg("-v2statepruneblocks", "4");
        GetV2StateCheckpointer().Open(dir);
        GetV2StatePruner().Open(dir);
    }
    auto &cs = m_node.chainman->ActiveChainstate();
    std::vector<std::pair<int, int>> records; // (base, coins best height)
    GetV2StatePruner().m_before_record = [&](int base) {
        AssertLockHeld(cs_main);
        const auto *best = m_node.chainman->m_blockman.LookupBlockIndex(cs.CoinsDB().GetBestBlock());
        records.emplace_back(base, best ? best->nHeight : -1);
        BOOST_CHECK_MESSAGE(best == cs.m_chain.Tip(),
                            "pruning below " << base << " with the coins database at height "
                                             << (best ? best->nHeight : -1) << ", tip "
                                             << cs.m_chain.Height());
    };
    for (int i = 0; i < 16; ++i) {
        MineForward(Payments(1));
        if (i % 3 == 2) {
            cs.ForceFlushStateToDisk();
            GetV2StateCheckpointer().WaitForIdle();
            GetV2StatePruner().WaitForIdle();
        }
    }
    GetV2StatePruner().m_before_record = nullptr;
    BOOST_CHECK(!records.empty());
    GetV2StatePruner().Open({});
    GetV2StateCheckpointer().Open({});
    gArgs.ClearForcedArg("-v2statepruneblocks");
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
    SetV2StatePersistDir("");
}

// A state that fails its header check must leave the caller with nothing
// of it. Block 1's parent is genesis, whose state is empty by definition, so
// a caller that finds no genesis state starts block 1 from the empty state;
// had the failed load handed back the damaged genesis tree instead, block 1,
// which is honest, would be marked invalid (bad-blk-stateroot).
struct RegtestGenesis : TestingSetup {
    RegtestGenesis() : TestingSetup(ChainType::REGTEST) {}
};

BOOST_FIXTURE_TEST_CASE(damaged_genesis_state_does_not_reject_block_one, RegtestGenesis) {
    const Config &config = m_node.chainman->GetConfig();
    const CBlock &genesis = m_node.chainman->GetParams().GenesisBlock();
    node::BlockAssembler::Options options;
    options.coinbase_version = 2; // As TestChain100Setup mines.
    auto block = PrepareBlock(config, m_node, CScript() << OP_TRUE, options);
    while (!CheckProofOfWork(block->GetHash(), block->nBits,
                             m_node.chainman->GetParams().GetConsensus())) {
        ++block->nNonce;
    }
    const auto dir = m_path_root / "damaged-genesis";
    SetV2StatePersistDir(fs::PathToString(dir));
    RecordV2BlockState(genesis, genesis.GetHash(), BlockHash(), 0, 0);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const auto file = dir / fs::u8path(genesis.GetHash().GetHex() + ".bin");
    BOOST_REQUIRE(fs::exists(file));
    {
        // A bit of the monetary record, the file's first bytes.
        std::fstream stream(file, std::ios::in | std::ios::out | std::ios::binary);
        char byte = 0;
        stream.read(&byte, 1);
        byte ^= 1;
        stream.seekp(0);
        stream.write(&byte, 1);
    }
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(!GetV2BlockStateSnapshot(genesis.GetHash(), root, monetary));
    // Block 1's root computed from its parent's state, as block connection
    // does when the mempool's overlay does not supply it.
    const auto parent_mtp = WITH_LOCK(
        cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(genesis.GetHash())
                     ->GetMedianTimePast());
    BOOST_CHECK(ComputeV2BlockStateRoot(*block, genesis.GetHash(), 1, uint64_t(parent_mtp)) ==
                block->hashStateRoot);

    m_node.chainman->ProcessNewBlock(block, /*force_processing=*/true, /*min_pow_checked=*/true,
                                     nullptr);
    {
        LOCK(cs_main);
        const auto *index = m_node.chainman->m_blockman.LookupBlockIndex(block->GetHash());
        BOOST_REQUIRE(index);
        BOOST_CHECK(!index->nStatus.isInvalid());
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveHeight(), 1);
    }
    SetV2StatePersistDir("");
}

// Loading a state rebuilds every state between it and the nearest complete
// file, and keeps the nearest of them in the cache. Each is checked against
// its own block's header before it is kept: a damaged file can leave the
// requested state right (its own file restates the monetary record) while
// an intermediate one is wrong, and a block built on that one would be
// rejected.
BOOST_FIXTURE_TEST_CASE(damaged_intermediate_state_is_not_cached, StatePaths) {
    Fund(4);
    {
        const auto *tip = Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        const auto frontier =
            GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
        BOOST_REQUIRE(frontier);
        SetV2StatePersistDir(fs::PathToString(m_path_root / "damaged-intermediate"));
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                         *frontier));
    }
    MineForward(Payments(2));
    const auto *b = Tip();
    MineForward(Payments(2));
    const auto *c = Tip();
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState b_monetary, monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(b->GetBlockHash(), root, b_monetary));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const auto dir = m_path_root / "damaged-intermediate";
    BOOST_REQUIRE(!InspectV2StateFile(dir, b->GetBlockHash()).complete);
    {
        // A bit of b's monetary record, its file's first bytes.
        std::fstream stream(dir / fs::u8path(b->GetBlockHash().GetHex() + ".bin"),
                            std::ios::in | std::ios::out | std::ios::binary);
        char byte = 0;
        stream.read(&byte, 1);
        byte ^= 1;
        stream.seekp(0);
        stream.write(&byte, 1);
    }
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(c->GetBlockHash(), root, monetary));
    // Not cached, b is read again and fails its check; cached, it is
    // returned as it was rebuilt.
    if (GetV2BlockStateSnapshot(b->GetBlockHash(), root, monetary)) {
        BOOST_CHECK_MESSAGE(monetary == b_monetary, "a damaged state was cached");
    }
    SetV2StatePersistDir("");
}

// A state already in the cache is returned by the loads that do not look
// there first (the fast-sync server's checkpoint load, the checkpointer's
// load of an interval state), never rebuilt from no files: that gave an
// empty tree, which the checkpointer would have written over the block's
// state, and a false header mismatch, which the server took for damage.
BOOST_FIXTURE_TEST_CASE(uncached_loads_of_a_cached_state_return_it, StatePaths) {
    Fund(4);
    MineForward(Payments(2));
    const auto *a = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(a->GetBlockHash(), a->nHeight, coins, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(a->pprev->GetBlockHash(), a->nHeight);
    BOOST_REQUIRE(frontier);
    SetV2StatePersistDir(fs::PathToString(m_path_root / "cached-uncached"));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(a->GetBlockHash(), coins, monetary, *frontier));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    std::shared_ptr<const lotus::v2::SmtNode> cached;
    lotus::v2::MonetaryState cached_monetary;
    BOOST_REQUIRE(GetCachedV2BlockStateSnapshot(a->GetBlockHash(), cached, cached_monetary));
    BOOST_REQUIRE(cached);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    bool damaged = true;
    BOOST_CHECK(LoadV2StateCheckpointUncached(a->GetBlockHash(), root, monetary, &damaged));
    BOOST_CHECK(!damaged);
    BOOST_CHECK(lotus::v2::SmtRoot(root) == lotus::v2::SmtRoot(cached));
    root.reset();
    lotus::v2::HeaderHistoryFrontier loaded_frontier;
    BOOST_CHECK(LoadV2BlockStateUncached(a->GetBlockHash(), std::nullopt, root, monetary,
                                         loaded_frontier));
    BOOST_CHECK(lotus::v2::SmtRoot(root) == lotus::v2::SmtRoot(cached));
    BOOST_CHECK(monetary == cached_monetary);
    SetV2StatePersistDir("");
}

BOOST_FIXTURE_TEST_CASE(fast_sync_serves_only_cached_or_checkpointed_pivots, StatePaths) {
    // A peer's GETUTXOROOTS/GETUTXOSHARD must not make the node replay
    // change files or push its own states out of the cache. A pivot is
    // served only if its state is cached or stored as one complete file, and
    // a state loaded for a peer is not added to the cache.
    Fund(4);
    MineForward(Payments(2));
    MineForward(Payments(2));
    const auto *b = Tip();
    const auto *a = b->pprev;
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(a->GetBlockHash(), a->nHeight, coins, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(a->pprev->GetBlockHash(), a->nHeight);
    BOOST_REQUIRE(frontier);
    // A is stored as one complete file, B as a change file on top of it, and
    // A's height is the newest checkpoint height.
    BOOST_REQUIRE_GT(a->nHeight, 1);
    gArgs.ForceSetArg("-v2statecheckpointblocks", util::ToString(a->nHeight));
    const auto dir = m_path_root / "served-pivots";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(a->GetBlockHash(), coins, monetary, *frontier));
    RecordV2BlockState(blocks.back(), b->GetBlockHash(), a->GetBlockHash(), b->nHeight,
                       WITH_LOCK(cs_main, return a->GetMedianTimePast()));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));

    auto request = [](const CBlockIndex *index) {
        lotus::v2::GetUtxoRootsRequest req;
        std::copy_n(index->GetBlockHash().begin(), 32, req.pivot_block_id.begin());
        return req;
    };
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::UtxoRootsMessage roots;
    std::string error;
    const uint64_t files = GetV2StateFilesRead();
    BOOST_CHECK(!ServeV2UtxoRoots(*m_node.chainman, request(b), roots, error));
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files);
    BOOST_CHECK(!GetCachedV2BlockStateSnapshot(b->GetBlockHash(), root, monetary));

    BOOST_REQUIRE_MESSAGE(ServeV2UtxoRoots(*m_node.chainman, request(a), roots, error), error);
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files + 1);
    BOOST_CHECK(!GetCachedV2BlockStateSnapshot(a->GetBlockHash(), root, monetary));
    // Further requests for the same pivot reuse the state loaded for peers.
    lotus::v2::GetUtxoShardRequest shard_request;
    shard_request.pivot_block_id = roots.pivot_block_id;
    lotus::v2::UtxoShardMessage shard;
    BOOST_CHECK(ServeV2UtxoRoots(*m_node.chainman, request(a), roots, error));
    BOOST_CHECK_MESSAGE(ServeV2UtxoShard(*m_node.chainman, shard_request, shard, error), error);
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files + 1);

    // Once the node itself loads B, B is cached and served without a read.
    BOOST_REQUIRE(GetV2BlockStateSnapshot(b->GetBlockHash(), root, monetary));
    const uint64_t after_own_load = GetV2StateFilesRead();
    BOOST_CHECK(ServeV2UtxoRoots(*m_node.chainman, request(b), roots, error));
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), after_own_load);
    SetV2StatePersistDir("");
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
}

// The pivot a fast-sync client asks for is one an honest server serves
// even when its byte budget has pushed every state but the newest out of its
// cache: the newest checkpoint at or below the tip, not a recent block.
BOOST_FIXTURE_TEST_CASE(client_pivot_is_served_under_the_byte_budget, StatePaths) {
    Fund(4);
    {
        const auto *tip = Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        const auto frontier =
            GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
        BOOST_REQUIRE(frontier);
        SetV2StatePersistDir(fs::PathToString(m_path_root / "budget-pivot"));
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                         *frontier));
    }
    const auto dir = m_path_root / "budget-pivot";
    gArgs.ForceSetArg("-v2statecheckpointblocks", "4");
    GetV2StateCheckpointer().Open(dir);
    // Room for the minimum number of states only.
    SetV2StateCacheBudget(1);
    auto &cs = m_node.chainman->ActiveChainstate();
    for (int i = 0; i < 10; ++i) {
        MineForward(Payments(1));
        cs.ForceFlushStateToDisk();
        GetV2StateCheckpointer().WaitForIdle();
    }
    const auto *tip = Tip();
    const auto *target = tip->pprev->pprev;
    const CBlockIndex *pivot = V2FastSyncPivotFor(*target, tip);
    BOOST_REQUIRE(pivot);
    lotus::v2::GetUtxoRootsRequest request;
    std::copy_n(pivot->GetBlockHash().begin(), 32, request.pivot_block_id.begin());
    lotus::v2::UtxoRootsMessage roots;
    std::string error;
    BOOST_CHECK_MESSAGE(ServeV2UtxoRoots(*m_node.chainman, request, roots, error),
                        "pivot at height " << pivot->nHeight << " (tip " << tip->nHeight
                                           << ") not served: " << error);
    SetV2StateCacheBudget(DEFAULT_V2_STATE_CACHE_BYTES);
    GetV2StateCheckpointer().Open({});
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
    SetV2StatePersistDir("");
}

// A damaged newest checkpoint fails its header check after a full read.
// The server remembers that, rather than reading the whole file again for
// every peer request until the next checkpoint height.
BOOST_FIXTURE_TEST_CASE(damaged_newest_checkpoint_is_read_once, StatePaths) {
    Fund(4);
    MineForward(Payments(2));
    const auto *a = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(a->GetBlockHash(), a->nHeight, coins, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(a->pprev->GetBlockHash(), a->nHeight);
    BOOST_REQUIRE(frontier);
    gArgs.ForceSetArg("-v2statecheckpointblocks", util::ToString(a->nHeight));
    const auto dir = m_path_root / "damaged-checkpoint";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(a->GetBlockHash(), coins, monetary, *frontier));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    {
        // monetary 56 | marker 8 | parent 32 | erased 4 | inserted 4 | length 4 | coin
        std::fstream stream(dir / fs::u8path(a->GetBlockHash().GetHex() + ".bin"),
                            std::ios::in | std::ios::out | std::ios::binary);
        stream.seekg(108);
        char byte = 0;
        stream.read(&byte, 1);
        byte ^= 1;
        stream.seekp(108);
        stream.write(&byte, 1);
    }
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    lotus::v2::GetUtxoRootsRequest request;
    std::copy_n(a->GetBlockHash().begin(), 32, request.pivot_block_id.begin());
    lotus::v2::UtxoRootsMessage roots;
    std::string error;
    const uint64_t files = GetV2StateFilesRead();
    BOOST_CHECK(!ServeV2UtxoRoots(*m_node.chainman, request, roots, error));
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files + 1);
    for (int i = 0; i < 3; ++i) {
        BOOST_CHECK(!ServeV2UtxoRoots(*m_node.chainman, request, roots, error));
    }
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files + 1);
    SetV2StatePersistDir("");
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
}

// The checkpoint a server keeps for fast-sync peers is a whole tree read
// from its file. It is held apart from the cache and outside its byte
// budget, so serving peers leaves the node's own cache its normal size.
BOOST_FIXTURE_TEST_CASE(serving_a_checkpoint_leaves_the_cache_its_size, StatePaths) {
    Fund(4);
    MineForward(Payments(2));
    const auto *a = Tip();
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(a->GetBlockHash(), a->nHeight, coins, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(a->pprev->GetBlockHash(), a->nHeight);
    BOOST_REQUIRE(frontier);
    // A's state is the newest checkpoint, one complete file.
    gArgs.ForceSetArg("-v2statecheckpointblocks", util::ToString(a->nHeight));
    const auto dir = m_path_root / "served-budget";
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(a->GetBlockHash(), coins, monetary, *frontier));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    lotus::v2::GetUtxoRootsRequest request;
    std::copy_n(a->GetBlockHash().begin(), 32, request.pivot_block_id.begin());
    lotus::v2::UtxoRootsMessage roots;
    std::string error;
    BOOST_REQUIRE_MESSAGE(ServeV2UtxoRoots(*m_node.chainman, request, roots, error), error);
    // A budget the served tree alone would fill, were it charged: the
    // node's own states, much smaller, all stay cached.
    SetV2StateCacheBudget(EstimateV2StateRetainedBytes(0, coins.size(), coins.size()));
    for (int i = 0; i < 6; ++i) MineForward(Payments(1));
    BOOST_CHECK_GE(GetV2StateCacheEntries(), 6U);
    SetV2StateCacheBudget(DEFAULT_V2_STATE_CACHE_BYTES);
    // Replacing the state directory frees the served tree.
    std::shared_ptr<const lotus::v2::SmtNode> served;
    BOOST_REQUIRE(GetV2ServedState(a->GetBlockHash(), served, monetary));
    const std::weak_ptr<const lotus::v2::SmtNode> held = served;
    served.reset();
    BOOST_CHECK(!held.expired());
    SetV2StatePersistDir("");
    BOOST_CHECK(held.expired());
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
}

BOOST_FIXTURE_TEST_CASE(fast_sync_serves_only_the_newest_checkpoint, StatePaths) {
    // A peer alternating requests between old checkpoints must not make the
    // node read state files: only cached states and the newest checkpoint
    // are served, and the newest is read once.
    Fund(4);
    for (int i = 0; i < 3; ++i) MineForward(Payments(1));
    if (Tip()->nHeight % 2) MineForward(Payments(1));
    // Checkpoints every 2 blocks: A and C are checkpoint heights, C the newest.
    gArgs.ForceSetArg("-v2statecheckpointblocks", "2");
    const auto *c = Tip();
    const auto *b = c->pprev;
    const auto *a = b->pprev;
    struct Saved {
        const CBlockIndex *index;
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        lotus::v2::HeaderHistoryFrontier frontier;
    };
    std::vector<Saved> saved;
    for (const auto *index : {a, b, c}) {
        Saved state{index, {}, {}, {}};
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(index->GetBlockHash(), index->nHeight,
                                                      state.coins, state.monetary));
        state.frontier = *GetV2NextBlockHistoryFrontier(index->pprev->GetBlockHash(), index->nHeight);
        saved.push_back(std::move(state));
    }
    // A, B and C are each stored as one complete file.
    const auto dir = m_path_root / "newest-checkpoint";
    SetV2StatePersistDir(fs::PathToString(dir));
    GetV2StateCheckpointer().Open(dir);
    for (const auto &state : saved) {
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(state.index->GetBlockHash(), state.coins,
                                                         state.monetary, state.frontier));
    }
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));

    auto ask = [&](const CBlockIndex *index) {
        lotus::v2::GetUtxoRootsRequest req;
        std::copy_n(index->GetBlockHash().begin(), 32, req.pivot_block_id.begin());
        lotus::v2::UtxoRootsMessage roots;
        std::string error;
        return ServeV2UtxoRoots(*m_node.chainman, req, roots, error);
    };
    const uint64_t files = GetV2StateFilesRead();
    for (int i = 0; i < 4; ++i) {
        BOOST_CHECK(!ask(a));
        BOOST_CHECK(!ask(b));
    }
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files);
    for (int i = 0; i < 4; ++i) BOOST_CHECK(ask(c));
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files + 1);
    GetV2StateCheckpointer().Open({});
    SetV2StatePersistDir("");
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
}

// What a node writes for its states (change files, an imported state's
// complete file, a checkpoint) must not depend on how a cached state holds
// the coins its block inserted. The digest below was recorded when cached
// states held their own copies of those coins; any change to the bytes
// written, or to their order, fails here. Each block's state, loaded back
// from the files, must also give the state root its header commits to.
BOOST_FIXTURE_TEST_CASE(state_files_match_the_recorded_digest, StatePaths) {
    Fund(80);
    const auto dir = m_path_root / "recorded";
    {
        const auto *tip = Tip();
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), tip->nHeight, coins,
                                                      monetary));
        const auto frontier =
            GetV2NextBlockHistoryFrontier(tip->pprev->GetBlockHash(), tip->nHeight);
        BOOST_REQUIRE(frontier);
        SetV2StatePersistDir(fs::PathToString(dir));
        // One complete file, written from the imported state's coins.
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(tip->GetBlockHash(), coins, monetary,
                                                         *frontier));
    }
    // Under 32 changes a block's coins go into the tree one by one, from 32
    // on through the parallel batch update; the overlay path takes them from
    // the mempool.
    MineForward(Payments(2));
    MineForward(Payments(40));
    const auto *checkpointed = Tip();
    MineOverlay(Payments(3));
    MineOverlay(Payments(30));
    MineForward(Payments(5));
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    {
        // A checkpoint, written from the tree, replaces one change file.
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        lotus::v2::HeaderHistoryFrontier frontier;
        BOOST_REQUIRE(GetCachedV2BlockStateSnapshot(checkpointed->GetBlockHash(), root, monetary,
                                                    &frontier));
        V2StateCheckpointer checkpoints{
            V2CheckpointPolicy{.max_blocks = 1000, .min_bytes = 1ull << 40}};
        checkpoints.Open(dir);
        BOOST_REQUIRE(checkpoints.WriteInBackground(dir, checkpointed->GetBlockHash(),
                                                    checkpointed->nHeight, root, monetary,
                                                    frontier));
        checkpoints.WaitForIdle();
        checkpoints.Open({});
        BOOST_REQUIRE(InspectV2StateFile(dir, checkpointed->GetBlockHash()).complete);
    }
    std::vector<fs::path> files;
    for (const auto &entry : fs::directory_iterator(dir)) files.push_back(entry.path());
    std::sort(files.begin(), files.end());
    BOOST_CHECK_EQUAL(files.size(), blocks.size() + 1);
    CSHA256 all;
    for (const auto &path : files) {
        std::ifstream in(path, std::ios::binary);
        const std::string bytes{std::istreambuf_iterator<char>(in), {}};
        const std::string name = fs::PathToString(path.filename());
        uint8_t digest[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size())
            .Finalize(digest);
        BOOST_TEST_MESSAGE(name << " " << bytes.size() << " " << HexStr(digest));
        all.Write(reinterpret_cast<const uint8_t *>(name.data()), name.size());
        all.Write(digest, sizeof(digest));
    }
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    all.Finalize(digest);
    BOOST_CHECK_EQUAL(HexStr(digest),
                      "db02d03a1a9bcf1461006cff4dec48a1a8d71c56f48abefe5a6fea69f949432b");

    // Loaded back from the files alone, each state gives its header's root.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    for (const auto &block : blocks) {
        const auto *index = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(
                                                   block.GetHash()));
        BOOST_REQUIRE(index);
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(block.GetHash(), root, monetary));
        const lotus::v2::Hash committed = lotus::v2::StateRoot(
            GetActiveV2ChainId(), uint64_t(index->nHeight), lotus::v2::SmtRoot(root), monetary);
        BOOST_CHECK_MESSAGE(std::equal(committed.begin(), committed.end(),
                                       block.hashStateRoot.begin()),
                            "the state loaded for height " << index->nHeight
                                                           << " does not match its header");
    }
    SetV2StatePersistDir("");
}

BOOST_AUTO_TEST_SUITE_END()
