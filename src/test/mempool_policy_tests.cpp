// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/mempool_policy.h>

#include <chain.h>
#include <coins.h>
#include <kernel/disconnected_transactions.h>
#include <consensus/validation.h>
#include <node/miner.h>
#include <util/time.h>
#include <addresstype.h>
#include <script/solver.h>
#include <txmempool.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <functional>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace {

/** Records every call, in order, as text. */
class RecordingPolicy : public MempoolPolicy {
public:
    void OnTxAdded(const CTransactionRef &tx, uint64_t entry_id) override {
        Record("add " + tx->GetId().ToString().substr(0, 8) + " " +
               std::to_string(entry_id));
    }
    void OnTxRemoved(const CTransactionRef &tx, uint64_t entry_id,
                     MemPoolRemovalReason why) override {
        Record("remove " + tx->GetId().ToString().substr(0, 8) + " " +
               std::to_string(entry_id) + " " + RemovalReasonToString(why));
    }
    void OnCleared() override { Record("clear"); }
    void BeginTipSection() override { Record("begin"); }
    void EndTipSection(bool changed, const BlockHash &tip,
                       int height) override {
        Record(std::string{"end "} + (changed ? "changed " : "same ") +
               tip.ToString().substr(0, 8) + " " + std::to_string(height));
    }

    std::vector<std::string> Take() {
        StdLockGuard guard{m_mutex};
        return std::exchange(m_calls, {});
    }

private:
    void Record(std::string call) {
        StdLockGuard guard{m_mutex};
        m_calls.push_back(std::move(call));
    }

    StdMutex m_mutex;
    std::vector<std::string> m_calls GUARDED_BY(m_mutex);
};

std::string Short(const TxId &txid) {
    return txid.ToString().substr(0, 8);
}
std::string Short(const BlockHash &hash) {
    return hash.ToString().substr(0, 8);
}

CMutableTransaction Spending(const TxId &prev, uint32_t n) {
    CMutableTransaction tx;
    tx.vin.emplace_back(prev, n, CScript() << OP_TRUE);
    tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
    return tx;
}

/** Sets the node's mempool policy before the chain setup constructs it. */
struct WithRecordingPolicy {
    std::shared_ptr<RecordingPolicy> policy{
        std::make_shared<RecordingPolicy>()};
    WithRecordingPolicy() { g_mempool_policy_for_test = policy; }
};

struct RecordingChainSetup : WithRecordingPolicy, TestChain100Setup {
    RecordingChainSetup() { g_mempool_policy_for_test.reset(); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mempool_policy_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(a_mempool_without_a_policy_tracks_ordinarily) {
    CTxMemPool pool{GetConfig(), CTxMemPool::Options{}};
    LOCK(pool.cs);
    BOOST_CHECK(dynamic_cast<OrdinaryPolicy *>(&pool.Policy()) != nullptr);
    BOOST_CHECK(dynamic_cast<OrdinaryPolicy *>(&m_node.mempool->Policy()) !=
                nullptr);
}

BOOST_AUTO_TEST_CASE(membership_changes_reach_the_policy_in_commit_order) {
    auto policy{std::make_shared<RecordingPolicy>()};
    CTxMemPool::Options opts;
    opts.policy = policy;
    CTxMemPool pool{GetConfig(), opts};
    // The constructor starts from an empty pool.
    BOOST_CHECK(policy->Take() == std::vector<std::string>{"clear"});

    const CMutableTransaction parent{Spending(TxId{uint256::ONE}, 0)};
    const CMutableTransaction child{Spending(CTransaction{parent}.GetId(), 0)};
    const TxId parent_id{CTransaction{parent}.GetId()};
    const TxId child_id{CTransaction{child}.GetId()};
    TestMemPoolEntryHelper entry;
    {
        LOCK2(cs_main, pool.cs);
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(parent));
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(child));
        const uint64_t parent_entry{(**pool.GetIter(parent_id))->GetEntryId()};
        const uint64_t child_entry{(**pool.GetIter(child_id))->GetEntryId()};
        BOOST_CHECK_LT(parent_entry, child_entry);
        BOOST_CHECK(policy->Take() ==
                    (std::vector<std::string>{
                        "add " + Short(parent_id) + " " +
                            std::to_string(parent_entry),
                        "add " + Short(child_id) + " " +
                            std::to_string(child_entry)}));

        // Removing the parent takes its child, each reported once.
        pool.removeRecursive(CTransaction{parent},
                             MemPoolRemovalReason::MANUAL);
        auto calls{policy->Take()};
        std::vector<std::string> expected{
            "remove " + Short(parent_id) + " " + std::to_string(parent_entry) +
                " manual",
            "remove " + Short(child_id) + " " + std::to_string(child_entry) +
                " manual"};
        std::sort(calls.begin(), calls.end());
        std::sort(expected.begin(), expected.end());
        BOOST_CHECK(calls == expected);

        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(parent));
        policy->Take();
    }
    // A clear drops the pool with one call, not one per entry.
    pool.clear();
    BOOST_CHECK(policy->Take() == std::vector<std::string>{"clear"});
}

BOOST_FIXTURE_TEST_CASE(a_connected_block_is_one_tip_section,
                        RecordingChainSetup) {
    const CScript script{
        GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const auto &coinbase{m_coinbase_txns.front()};
    const CMutableTransaction tx{CreateValidMempoolTransaction(
        coinbase, /*input_vout=*/0, /*input_height=*/1, coinbaseKey, script,
        coinbase->vout[0].nValue - 10000 * SATOSHI)};
    const TxId txid{CTransaction{tx}.GetId()};
    uint64_t entry_id;
    {
        LOCK(m_node.mempool->cs);
        entry_id = (**m_node.mempool->GetIter(txid))->GetEntryId();
    }
    policy->Take();

    const CBlock block{CreateAndProcessBlock({tx}, script)};
    int height;
    {
        LOCK(cs_main);
        height = m_node.chainman->ActiveHeight();
    }
    // The block's removal is inside the section, which ends at the new tip.
    BOOST_CHECK(policy->Take() ==
                (std::vector<std::string>{
                    "begin",
                    "remove " + Short(txid) + " " + std::to_string(entry_id) +
                        " block",
                    "end changed " + Short(block.GetHash()) + " " +
                        std::to_string(height)}));

    // Invalidating it returns the transaction inside one section, which ends
    // at the old tip.
    BlockValidationState state;
    CBlockIndex *index;
    {
        LOCK(cs_main);
        index = m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash());
    }
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state,
                                                                      index));
    const auto calls{policy->Take()};
    BOOST_REQUIRE_GE(calls.size(), 3U);
    BOOST_CHECK_EQUAL(calls.front(), "begin");
    BOOST_CHECK(std::find_if(calls.begin(), calls.end(), [&](const auto &c) {
                    return c.rfind("add " + Short(txid), 0) == 0;
                }) != calls.end());
    BOOST_CHECK_EQUAL(calls.back(),
                      "end changed " +
                          Short(block.hashPrevBlock) + " " +
                          std::to_string(height - 1));
}

namespace {
/** A policy that sets the size limit and keeps what it names. */
struct KeepingPolicy : MempoolPolicy {
    size_t limit{std::numeric_limits<size_t>::max()};
    std::set<TxId> kept;
    size_t SizeLimit(size_t, size_t) override { return limit; }
    size_t SizeLimitNow(size_t) const override { return limit; }
    std::function<bool(const TxId &)> TrimKeep() override {
        return [this](const TxId &txid) { return kept.count(txid) != 0; };
    }
};

CMutableTransaction SpendOf(const COutPoint &prevout, int salt) {
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = prevout;
    tx.vin[0].scriptSig = CScript() << salt;
    tx.vout.resize(1);
    tx.vout[0].scriptPubKey = CScript() << OP_1;
    tx.vout[0].nValue = 10 * COIN;
    return tx;
}

CTxMemPool::Options WithPolicy(std::shared_ptr<MempoolPolicy> policy) {
    CTxMemPool::Options opts;
    opts.policy = std::move(policy);
    return opts;
}
} // namespace

BOOST_AUTO_TEST_CASE(the_policy_limit_replaces_the_configured_size) {
    // Configured far too small for two bodies: an ordinary mempool trims them,
    // and one whose policy sets a larger limit keeps them.
    CTxMemPool::Options small;
    small.max_size_bytes = 1;
    CTxMemPool ordinary{GetConfig(), small};
    auto policy{std::make_shared<KeepingPolicy>()};
    policy->limit = std::numeric_limits<size_t>::max();
    small.policy = policy;
    CTxMemPool roomy{GetConfig(), small};
    const auto a{SpendOf(COutPoint{}, 8)};
    const auto b{SpendOf(COutPoint{}, 9)};
    LOCK(cs_main);
    CCoinsViewCache &coins{m_node.chainman->ActiveChainstate().CoinsTip()};
    for (CTxMemPool *pool : {&ordinary, &roomy}) {
        LOCK(pool->cs);
        TestMemPoolEntryHelper entry;
        pool->addUnchecked(entry.Fee(1000 * SATOSHI).Time(GetTime()).FromTx(a));
        pool->addUnchecked(entry.Fee(2000 * SATOSHI).Time(GetTime()).FromTx(b));
        pool->LimitSize(coins);
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(ordinary.cs, return ordinary.size()), 0U);
    BOOST_CHECK_EQUAL(WITH_LOCK(roomy.cs, return roomy.size()), 2U);
    // And the other way: a policy limit below the configured size trims.
    policy->limit = 1;
    {
        LOCK(roomy.cs);
        roomy.LimitSize(coins);
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(roomy.cs, return roomy.size()), 0U);
}

BOOST_AUTO_TEST_CASE(the_policy_keeps_what_it_names_from_trim_and_expiry) {
    auto policy{std::make_shared<KeepingPolicy>()};
    CTxMemPool pool{GetConfig(), WithPolicy(policy)};
    LOCK2(cs_main, pool.cs);
    CCoinsViewCache &coins{m_node.chainman->ActiveChainstate().CoinsTip()};
    TestMemPoolEntryHelper entry;
    const int64_t now{GetTime()};
    // The kept parent has the lowest fee rate; its child is kept with it.
    const auto kept_parent{SpendOf(COutPoint{}, 1)};
    const auto kept_child{SpendOf(COutPoint{kept_parent.GetId(), 0}, 2)};
    const auto other{SpendOf(COutPoint{}, 3)};
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).Time(now).FromTx(kept_parent));
    pool.addUnchecked(entry.Fee(90000 * SATOSHI).Time(now).FromTx(kept_child));
    pool.addUnchecked(entry.Fee(50000 * SATOSHI).Time(now).FromTx(other));
    policy->kept = {kept_parent.GetId(), kept_child.GetId()};
    policy->limit = 1;
    pool.LimitSize(coins);
    BOOST_CHECK(pool.exists(kept_parent.GetId()));
    BOOST_CHECK(pool.exists(kept_child.GetId()));
    BOOST_CHECK(!pool.exists(other.GetId()));
    // Expiry spares them too, and takes the rest.
    pool.addUnchecked(entry.Fee(50000 * SATOSHI).Time(now).FromTx(other));
    policy->limit = std::numeric_limits<size_t>::max();
    SetMockTime(now + count_seconds(pool.m_opts.expiry) + 1);
    pool.LimitSize(coins);
    BOOST_CHECK(pool.exists(kept_parent.GetId()));
    BOOST_CHECK(pool.exists(kept_child.GetId()));
    BOOST_CHECK(!pool.exists(other.GetId()));
    SetMockTime(0);
}

namespace {
/** Counts the size limit reads it answers. */
struct CountingPolicy : MempoolPolicy {
    mutable std::atomic<int> reads{0};
    size_t SizeLimitNow(size_t max_size) const override {
        ++reads;
        return max_size;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(the_min_fee_never_asks_the_policy) {
    // GetMinFee() is read without the mempool lock (relay, metrics,
    // snapshots), and the policy may only be called under it.
    auto policy{std::make_shared<CountingPolicy>()};
    CTxMemPool pool{GetConfig(), WithPolicy(policy)};
    const auto low{SpendOf(COutPoint{}, 6)};
    const auto high{SpendOf(COutPoint{}, 7)};
    {
        LOCK2(cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).Time(GetTime()).FromTx(low));
        pool.addUnchecked(entry.Fee(90000 * SATOSHI).Time(GetTime()).FromTx(high));
        // A trim sets a rolling minimum, so GetMinFee reads the limit.
        pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
        std::vector<CTransactionRef> none;
        DisconnectedBlockTransactions disconnected;
        disconnected.removeForBlock(none, pool);
    }
    SetMockTime(GetTime() + 100);
    const int before{policy->reads.load()};
    BOOST_CHECK(pool.GetMinFee().GetFeePerK() > Amount::zero());
    BOOST_CHECK_EQUAL(policy->reads.load(), before);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(the_min_fee_decays_by_the_policy_limit_without_the_lock) {
    // The rolling minimum fee decays faster the emptier the mempool is
    // against its limit; with a policy, that's the limit it set when last
    // read under the lock, not the configured size.
    auto policy{std::make_shared<KeepingPolicy>()};
    CTxMemPool pool{GetConfig(), WithPolicy(policy)};
    const auto low{SpendOf(COutPoint{}, 4)};
    const auto high{SpendOf(COutPoint{}, 5)};
    {
        LOCK2(cs_main, pool.cs);
        TestMemPoolEntryHelper entry;
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).Time(GetTime()).FromTx(low));
        pool.addUnchecked(entry.Fee(90000 * SATOSHI).Time(GetTime()).FromTx(high));
        pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
        BOOST_REQUIRE(!pool.exists(low.GetId()));
        // As full as its policy limit: the slowest decay.
        policy->limit = pool.DynamicMemoryUsage();
        BOOST_CHECK_EQUAL(pool.SizeLimitNow(), policy->limit);
    }
    SetMockTime(1000);
    const Amount start{pool.GetMinFee(1).GetFeePerK()};
    BOOST_REQUIRE(start > Amount::zero());
    std::vector<CTransactionRef> none;
    DisconnectedBlockTransactions disconnected;
    WITH_LOCK(pool.cs, disconnected.removeForBlock(none, pool));
    SetMockTime(1000 + CTxMemPool::ROLLING_FEE_HALFLIFE / 4);
    // A quarter of a full halflife: well above half.
    BOOST_CHECK_GT(pool.GetMinFee().GetFeePerK(), start / 2 + 2 * SATOSHI);
    SetMockTime(0);
}

BOOST_AUTO_TEST_SUITE_END()
