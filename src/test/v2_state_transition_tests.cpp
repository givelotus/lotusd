// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <util/fs.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <random>
#include <tuple>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(v2_state_transition_tests, TestChain100Setup)

namespace {
const std::vector<uint8_t> PROGRAM{0x4e}; // Native OP_1.
constexpr int64_t COIN_ATOMS = 50'000'000;

CTxOut NativeOutput(int64_t atoms, uint8_t flags = 0,
                    const lotus::v2::Hash32 &token = {}) {
    lotus::v2::Output out;
    out.flags = flags;
    out.value = uint64_t(atoms);
    out.token_id = token;
    out.branches = {lotus::v2::BranchLeaf(PROGRAM)};
    if ((flags & 0x02) == 0) {
        out.paths = {{0}};
    }
    return CTxOut::FromV2Output(out);
}

CTransactionRef Coinbase(size_t outputs, uint8_t salt) {
    CMutableTransaction cb;
    cb.nVersion = 7;
    cb.vin.resize(1);
    cb.vin[0].nFlags = 2;
    cb.vin[0].fHasCoinbaseData = true;
    cb.vin[0].vCoinbaseData = {salt};
    for (size_t i = 0; i < outputs; ++i) {
        cb.vout.push_back(NativeOutput(COIN_ATOMS));
    }
    return MakeTransactionRef(std::move(cb));
}

CTxIn Spend(const COutPoint &prevout) {
    CTxIn in(prevout);
    in.nFlags = 1;
    in.nPathIndex = 0;
    lotus::v2::BranchWitness witness;
    witness.script = PROGRAM;
    in.vWitnesses = {witness};
    return in;
}

struct Spendable {
    COutPoint outpoint;
    int64_t atoms;
};

struct Generated {
    CTransactionRef tx;
    int64_t fee;
};

// A random valid-shaped transaction over `pool`: one to three native inputs,
// a random number of outputs, and at random a value-carrying burn output, a
// token mint with a token output, or (once) a very large number of outputs.
// Its native outputs are returned to the pool, so later transactions chain
// off it.
Generated RandomTx(std::mt19937_64 &rng, std::vector<Spendable> &pool,
                   bool many_outputs) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    mtx.nV2Lock = 0;
    int64_t in_atoms = 0;
    const size_t inputs = 1 + rng() % 3;
    for (size_t i = 0; i < inputs && !pool.empty(); ++i) {
        const size_t pick = rng() % pool.size();
        CTxIn in = Spend(pool[pick].outpoint);
        if (rng() % 4 == 0) {
            // An expired spend: the same coin spent, with no witness. Whether
            // the coin has expired is a validity rule, not part of the state
            // the transaction leaves behind.
            in.nFlags = 4;
            in.vWitnesses.clear();
        }
        mtx.vin.push_back(std::move(in));
        in_atoms += pool[pick].atoms;
        pool[pick] = pool.back();
        pool.pop_back();
    }
    int64_t left = in_atoms;
    // The fee: sometimes nothing, sometimes enough to buy lifespan.
    const int64_t fee =
        (rng() % 4 == 0) ? 0 : std::min<int64_t>(rng() % 50'000, left / 4);
    left -= fee;
    if (rng() % 3 == 0 && left >= 4) {
        // A burn output that carries value: an output, not fee.
        const int64_t burned =
            1 + std::min<int64_t>(rng() % 100'000, left / 4);
        mtx.vout.push_back(NativeOutput(burned, 0x02));
        left -= burned;
    }
    if (rng() % 3 == 0) {
        // Mint a token and hold it in a token output. The token's id is the
        // root of the minting script, which is also the mint's outpoint.
        const lotus::v2::Hash32 token = lotus::v2::BranchLeaf(
            std::vector<uint8_t>{0x4e, uint8_t(rng()), uint8_t(rng())});
        CTxIn mint{COutPoint(TxId(uint256(std::vector<uint8_t>(
                                 token.begin(), token.end()))),
                             0)};
        mint.nFlags = 3;
        mint.nSequence = CTxIn::SEQUENCE_FINAL;
        lotus::v2::BranchWitness witness;
        witness.script = PROGRAM;
        mint.vWitnesses = {witness};
        mtx.vin.push_back(std::move(mint));
        mtx.vout.push_back(NativeOutput(1 + int64_t(rng() % 1000), 0x01,
                                        token));
    }
    const size_t native_outputs = size_t(std::min<int64_t>(
        many_outputs ? 2000 : 1 + int64_t(rng() % 4), left));
    for (size_t i = 0; i < native_outputs; ++i) {
        const int64_t atoms = i + 1 == native_outputs
                                  ? left
                                  : left / int64_t(native_outputs - i) / 2 + 1;
        left -= atoms;
        mtx.vout.push_back(NativeOutput(atoms));
    }
    std::shuffle(mtx.vout.begin(), mtx.vout.end(), rng);
    CTransactionRef tx = MakeTransactionRef(std::move(mtx));
    for (uint32_t n = 0; n < tx->vout.size(); ++n) {
        const CTxOut &out = tx->vout[n];
        if (out.CreatesCoin() && (out.nFlags & 0x01) == 0) {
            pool.push_back({COutPoint(tx->GetId(), n), out.nValue / SATOSHI});
        }
    }
    return {tx, fee};
}

} // namespace

// One state transition, however it is reached. The mempool's overlay applies
// a transaction as it arrives; a block applies its transactions in the
// block's order; a template applies them and never looks at the coinbase,
// whose coins enter the tree with the next block. All three start from the
// same tree (the parent's with the parent's coinbase coins) and run the same
// per-transaction function, so for the same set of transactions they commit
// the same root, whatever order the transactions arrived in and whatever
// the coinbase pays.
void CheckEveryPathCommitsTheSameRoot(TestChain100Setup &chain) {
    // The parent is the tip of a real chain; its coins are the chain's
    // coinbase outputs. The block is built on the parent's tree with the
    // parent's own coinbase coins.
    const CBlockIndex *tip = WITH_LOCK(
        chain.m_node.chainman->GetMutex(), return chain.m_node.chainman->ActiveTip());
    const BlockHash base_hash = tip->GetBlockHash();
    const uint64_t NEXT_HEIGHT = uint64_t(tip->nHeight) + 1;
    const uint64_t NEXT_MTP = uint64_t(tip->GetMedianTimePast());
    std::shared_ptr<const lotus::v2::SmtNode> base_root;
    lotus::v2::MonetaryState base_money{};
    BOOST_REQUIRE(GetV2ChildBaseState(base_hash, base_root, base_money));
    lotus::v2::Hash base_id{};
    std::memcpy(base_id.data(), base_hash.begin(), 32);

    for (uint64_t seed = 1; seed <= 12; ++seed) {
        std::mt19937_64 rng(seed);
        std::vector<Spendable> pool;
        for (const CTransactionRef &coinbase : chain.m_coinbase_txns) {
            pool.push_back({COutPoint(coinbase->GetId(), 0),
                            coinbase->vout[0].nValue / SATOSHI});
        }

        // Arrival order: a transaction never arrives before one it spends.
        std::vector<Generated> arrived;
        const size_t count = 40 + rng() % 60;
        const size_t big = rng() % count;
        for (size_t i = 0; i < count && !pool.empty(); ++i) {
            arrived.push_back(RandomTx(rng, pool, i == big));
        }

        // The overlay, fed one transaction at a time.
        lotus::v2::MerklixOverlayManager one_by_one;
        one_by_one.ResetToTip(base_id, base_root, base_money, NEXT_HEIGHT,
                              NEXT_MTP);
        for (const Generated &g : arrived) {
            BOOST_REQUIRE(AddTransactionToOverlay(one_by_one, g.tx, g.fee, 1));
        }
        // The last few leave again, newest first, as on a mempool eviction.
        const size_t evicted = rng() % 6;
        for (size_t i = 0; i < evicted && arrived.size() > 1; ++i) {
            BOOST_REQUIRE(
                RemoveTransactionFromOverlay(one_by_one, *arrived.back().tx));
            arrived.pop_back();
        }
        const auto &spec = one_by_one.GetSpeculativeOverlay();
        BOOST_REQUIRE_EQUAL(spec.GetTxCount(), arrived.size());

        // The same transactions as one batch, in a different order.
        std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> batch;
        for (const Generated &g : arrived) {
            batch.emplace_back(g.tx, g.fee, 1);
        }
        std::shuffle(batch.begin(), batch.end(), rng);
        lotus::v2::MerklixOverlayManager batched;
        batched.ResetToTip(base_id, base_root, base_money, NEXT_HEIGHT,
                           NEXT_MTP);
        BOOST_REQUIRE_EQUAL(AddTransactionsToOverlayBatch(batched, batch),
                            batch.size());

        // The block of those transactions, in the block's own order.
        CBlock block;
        block.nHeaderVersion = lotus::v2::kHeaderVersion;
        block.hashPrevBlock = base_hash;
        block.nHeight = NEXT_HEIGHT;
        block.nBits = 0x207fffff;
        block.SetBlockTime(1'700'000'200);
        block.vtx.push_back(Coinbase(3, uint8_t(seed + 100)));
        for (const auto &[id, entry] : spec.GetOrderedTxs()) {
            block.vtx.push_back(
                std::static_pointer_cast<const CTransaction>(entry.tx_ref));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);

        const uint256 from_block = ComputeV2BlockStateRoot(
            block, base_hash, NEXT_HEIGHT, NEXT_MTP, false);
        BOOST_REQUIRE(!from_block.IsNull());
        BOOST_CHECK_EQUAL(
            ComputeV2StateRootFromOverlay(spec, block.nBits), from_block);
        BOOST_CHECK_EQUAL(
            ComputeV2StateRootFromOverlay(batched.GetSpeculativeOverlay(),
                                          block.nBits),
            from_block);
        BOOST_CHECK_EQUAL(
            ComputeV2StateRootFromTemplate(
                BuildV2TemplateBaseState(
                    std::span<const CTransactionRef>{block.vtx}.subspan(1),
                    base_hash, NEXT_HEIGHT, NEXT_MTP),
                block.nBits),
            from_block);

        // A block with the same transactions and a coinbase of other
        // outputs, another size and another cost commits the same root.
        CBlock other = block;
        other.vtx[0] = Coinbase(1, uint8_t(seed + 200));
        other.hashMerkleRoot = BlockMerkleRoot(other);
        BOOST_CHECK(other.hashMerkleRoot != block.hashMerkleRoot);
        BOOST_CHECK(GetSerializeSize(*other.vtx[0]) !=
                    GetSerializeSize(*block.vtx[0]));
        BOOST_CHECK_EQUAL(ComputeV2BlockStateRoot(other, base_hash,
                                                  NEXT_HEIGHT, NEXT_MTP,
                                                  false),
                          from_block);
    }
}

BOOST_AUTO_TEST_CASE(overlay_block_and_template_commit_the_same_root) {
    CheckEveryPathCommitsTheSameRoot(*this);
}

// The same with the parent's tree in the tree store: the coins and the tree
// are flushed first, so every path reads the parent's nodes from the store
// as it needs them instead of holding the whole tree.
struct StoredTreeSetup : TestChain100Setup {
    StoredTreeSetup()
        : TestChain100Setup(ChainType::REGTEST, {},
                            /*coins_db_in_memory=*/false) {}
};

BOOST_FIXTURE_TEST_CASE(every_path_commits_the_same_root_on_a_stored_tree,
                        StoredTreeSetup) {
    Chainstate &active = m_node.chainman->ActiveChainstate();
    BlockValidationState state;
    BOOST_REQUIRE(active.FlushStateToDisk(state, FlushStateMode::ALWAYS));
    const BlockStateStoreInfo store = GetBlockStateStoreInfo(fs::PathToString(
        m_args.GetDataDirNet() / "chainstate" / "utxo_tree"));
    BOOST_REQUIRE(store.open);
    BOOST_REQUIRE(store.flushed_block ==
                  WITH_LOCK(cs_main, return active.m_chain.Tip())
                      ->GetBlockHash());
    BOOST_REQUIRE_EQUAL(store.unflushed_bytes, 0U);
    CheckEveryPathCommitsTheSameRoot(*this);
}

BOOST_AUTO_TEST_SUITE_END()
