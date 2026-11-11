// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/mempool_policy.h>

#include <chain.h>
#include <coins.h>
#include <kernel/disconnected_transactions.h>
#include <lotus_v2/transaction.h>
#include <primitives/v2_outputs.h>
#include <consensus/validation.h>
#include <node/miner.h>
#include <util/time.h>
#include <script/standard.h>
#include <txmempool.h>
#include <validation.h>
#include <validationinterface.h>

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

#ifndef WIN32
#include <pthread.h>
#endif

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

namespace {
/** A version 7 spend of `prevout`. Its TxId leaves out `argument`. */
CTransactionRef V7Spend(const COutPoint &prevout, uint8_t argument) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(prevout, CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    witness.arguments = {std::vector<uint8_t>{argument}};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    mtx.vout.push_back(OpTrueOutput(10 * COIN));
    return MakeTransactionRef(std::move(mtx));
}

/**
 * Runs the whole-pool check with these outpoints as the chain's coins: legacy
 * outputs, or V2 ones for version 7 spends.
 */
void CheckWithCoins(const CTxMemPool &pool, const std::vector<COutPoint> &chain,
                    bool v2 = false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    BOOST_REQUIRE_GT(pool.m_opts.check_ratio, 0);
    CCoinsView empty;
    CCoinsViewCache coins{&empty};
    for (const COutPoint &outpoint : chain) {
        coins.AddCoin(outpoint,
                      Coin(v2 ? OpTrueOutput(100 * COIN)
                              : CTxOut(100 * COIN, CScript() << OP_1),
                           1, false),
                      false);
    }
    pool.check(coins, 200);
}

CTxMemPool::Options Checked(std::shared_ptr<MempoolPolicy> policy = nullptr) {
    CTxMemPool::Options opts;
    opts.policy = std::move(policy);
    opts.check_ratio = 1;
    return opts;
}
} // namespace

BOOST_AUTO_TEST_CASE(a_variant_replaces_an_entry_in_place_keeping_its_children) {
    auto policy{std::make_shared<RecordingPolicy>()};
    CTxMemPool pool{GetConfig(), Checked(policy)};
    const auto loser{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 1)};
    const auto winner{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 2)};
    BOOST_REQUIRE(loser->GetId() == winner->GetId());
    BOOST_REQUIRE(loser->GetHash() != winner->GetHash());
    const auto child{V7Spend(COutPoint{loser->GetId(), 0}, 3)};
    const auto unrelated{V7Spend(COutPoint{TxId{uint256::ONE}, 1}, 4)};

    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(5000 * SATOSHI).Time(100).FromTx(loser));
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).Time(200).FromTx(child));
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).Time(300).FromTx(unrelated));
    const uint64_t loser_id{(**pool.GetIter(loser->GetId()))->GetEntryId()};
    pool.AddUnbroadcastTx(loser->GetId());
    policy->Take();

    // Nothing to replace: the same body, or a TxId not here.
    BOOST_CHECK(!pool.ReplaceVariant(loser, 1, 1, nullptr));
    BOOST_CHECK(!pool.ReplaceVariant(V7Spend(COutPoint{TxId{uint256::ONE}, 2}, 5),
                                     1, 1, nullptr));
    BOOST_CHECK(policy->Take().empty());

    const auto replaced{pool.ReplaceVariant(winner, /*sigchecks=*/2,
                                            /*height=*/1, nullptr)};
    BOOST_REQUIRE(replaced);
    const auto &now{**replaced};
    BOOST_CHECK(now->GetTx().GetHash() == winner->GetHash());
    // Its place, fee and time are the loser's.
    BOOST_CHECK_EQUAL(now->GetEntryId(), loser_id);
    BOOST_CHECK(now->GetFee() == 5000 * SATOSHI);
    BOOST_CHECK_EQUAL(count_seconds(now->GetTime()), 100);
    BOOST_CHECK_EQUAL(now->GetSigChecks(), 2);
    // The child stays, linked to the variant.
    const auto child_it{pool.GetIter(child->GetId())};
    BOOST_REQUIRE(child_it);
    BOOST_CHECK_EQUAL(now->GetMemPoolChildrenConst().size(), 1U);
    BOOST_REQUIRE_EQUAL((**child_it)->GetMemPoolParentsConst().size(), 1U);
    BOOST_CHECK((**child_it)->GetMemPoolParentsConst().begin()->get()->GetTx().GetHash() ==
                winner->GetHash());
    BOOST_CHECK_EQUAL(pool.size(), 3U);
    // The policy hears the removal, then the addition under the same id.
    BOOST_CHECK(policy->Take() ==
                (std::vector<std::string>{
                    "remove " + Short(loser->GetId()) + " " +
                        std::to_string(loser_id) + " conflict",
                    "add " + Short(winner->GetId()) + " " +
                        std::to_string(loser_id)}));
    // It still awaits its first broadcast, as the loser did.
    BOOST_CHECK(now->IsUnbroadcast());
    BOOST_CHECK(pool.GetUnbroadcastTxs().count(winner->GetId()));
    CheckWithCoins(pool, {COutPoint{TxId{uint256::ONE}, 0}, COutPoint{TxId{uint256::ONE}, 1}},
                   /*v2=*/true);
}

BOOST_AUTO_TEST_CASE(subscribers_hear_of_a_variant_with_the_coins_it_spends) {
    // Chronik, among the subscribers, indexes a mempool addition only with
    // the coins it spends.
    struct Observer : CValidationInterface {
        void TransactionAddedToMempool(const CTransactionRef &tx,
                                       std::shared_ptr<const std::vector<Coin>> coins,
                                       uint64_t) override {
            added.emplace_back(tx->GetHash(), std::move(coins));
        }
        std::vector<std::pair<TxHash, std::shared_ptr<const std::vector<Coin>>>> added;
    };
    CTxMemPool::Options opts;
    opts.signals = m_node.validation_signals.get();
    CTxMemPool pool{GetConfig(), opts};
    const COutPoint coin{TxId{uint256::ONE}, 0};
    const auto loser{V7Spend(coin, 1)};
    const auto winner{V7Spend(coin, 2)};
    {
        LOCK2(cs_main, pool.cs);
        pool.addUnchecked(TestMemPoolEntryHelper{}.Fee(5000 * SATOSHI).FromTx(loser));
    }
    auto observer{std::make_shared<Observer>()};
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    m_node.validation_signals->RegisterSharedValidationInterface(observer);
    const auto spent{std::make_shared<const std::vector<Coin>>(
        std::vector<Coin>{Coin{OpTrueOutput(100 * COIN), 1, false}})};
    {
        LOCK2(cs_main, pool.cs);
        BOOST_REQUIRE(pool.ReplaceVariant(winner, 1, 1, spent));
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    m_node.validation_signals->UnregisterSharedValidationInterface(observer);
    BOOST_REQUIRE_EQUAL(observer->added.size(), 1U);
    BOOST_CHECK(observer->added[0].first == winner->GetHash());
    BOOST_CHECK(observer->added[0].second == spent);
}

BOOST_AUTO_TEST_CASE(a_held_body_is_kept_beside_the_live_pool) {
    auto policy{std::make_shared<RecordingPolicy>()};
    CTxMemPool pool{GetConfig(), Checked(policy)};
    const COutPoint coin{TxId{uint256::ONE}, 0};
    const auto live{MakeTransactionRef(SpendOf(coin, 1))};
    const auto rival{MakeTransactionRef(SpendOf(coin, 2))};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(live));
    const uint64_t live_id{(**pool.GetIter(live->GetId()))->GetEntryId()};
    policy->Take();
    const size_t live_usage{pool.DynamicMemoryUsage()};

    const HeldEntry *held{pool.Hold(rival, 2000 * SATOSHI, 1, {})};
    BOOST_REQUIRE(held);
    BOOST_CHECK(!pool.Hold(rival, 2000 * SATOSHI, 1, {}));
    // One sequence of ids for both.
    BOOST_CHECK_GT(held->entry_id, live_id);
    // The live pool doesn't see it, and the policy isn't told: it held it.
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK(!pool.exists(rival->GetId()));
    BOOST_CHECK(pool.GetConflictTx(coin)->GetId() == live->GetId());
    BOOST_CHECK_EQUAL(pool.DynamicMemoryUsage(), live_usage);
    BOOST_CHECK(policy->Take().empty());
    // The held indexes do.
    BOOST_CHECK_EQUAL(pool.HeldCount(), 1U);
    BOOST_CHECK_EQUAL(pool.HeldUsage(), CTxMemPool::HeldUsageOf(*rival, 0));
    const auto spenders{pool.HeldSpendersOf(coin)};
    BOOST_REQUIRE_EQUAL(spenders.size(), 1U);
    BOOST_CHECK(spenders[0] == PoolKey::Of(*rival));
    BOOST_CHECK(pool.FindHeld(PoolKey::Of(*rival)) == held);
    BOOST_CHECK(pool.FindHeld(PoolKey::Of(*live)) == nullptr);
    CheckWithCoins(pool, {coin});

    // A clear leaves it.
    pool.clear();
    BOOST_CHECK_EQUAL(pool.HeldCount(), 1U);
    const auto evicted{pool.EvictHeld(PoolKey::Of(*rival))};
    BOOST_REQUIRE(evicted);
    BOOST_CHECK(evicted->tx == rival);
    BOOST_CHECK(evicted->fee == 2000 * SATOSHI);
    BOOST_CHECK_EQUAL(pool.HeldCount(), 0U);
    BOOST_CHECK_EQUAL(pool.HeldUsage(), 0U);
    BOOST_CHECK(pool.HeldSpendersOf(coin).empty());
    BOOST_CHECK(!pool.EvictHeld(PoolKey::Of(*rival)));
    CheckWithCoins(pool, {coin});
}

BOOST_AUTO_TEST_CASE(a_held_descendant_survives_its_live_parents_removal) {
    // Storage only: removing a live parent doesn't touch its held child. The
    // policy is told of the removal, and the link stays for it to act on.
    auto policy{std::make_shared<RecordingPolicy>()};
    CTxMemPool pool{GetConfig(), Checked(policy)};
    const auto parent{MakeTransactionRef(SpendOf(COutPoint{TxId{uint256::ONE}, 0}, 1))};
    const auto live_child{MakeTransactionRef(SpendOf(COutPoint{parent->GetId(), 0}, 2))};
    const auto held_child{MakeTransactionRef(SpendOf(COutPoint{parent->GetId(), 0}, 3))};
    const auto grandchild{MakeTransactionRef(SpendOf(COutPoint{held_child->GetId(), 0}, 4))};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(parent));
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(live_child));
    const uint64_t parent_id{(**pool.GetIter(parent->GetId()))->GetEntryId()};
    const uint64_t child_id{(**pool.GetIter(live_child->GetId()))->GetEntryId()};
    BOOST_REQUIRE(pool.Hold(held_child, 1000 * SATOSHI, 1, {PoolKey::Of(*parent)}));
    BOOST_REQUIRE(pool.Hold(grandchild, 1000 * SATOSHI, 1, {PoolKey::Of(*held_child)}));
    policy->Take();
    BOOST_CHECK(pool.HeldDescendantsOf(PoolKey::Of(*parent)) ==
                (std::vector<PoolKey>{PoolKey::Of(*held_child), PoolKey::Of(*grandchild)}));
    CheckWithCoins(pool, {COutPoint{TxId{uint256::ONE}, 0}});

    pool.removeRecursive(*parent, MemPoolRemovalReason::CONFLICT);
    // The live child goes with its parent; the held ones stay.
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    BOOST_CHECK_EQUAL(pool.HeldCount(), 2U);
    BOOST_CHECK(pool.FindHeld(PoolKey::Of(*held_child))->parents ==
                std::vector<PoolKey>{PoolKey::Of(*parent)});
    BOOST_CHECK(pool.HeldChildrenOf(PoolKey::Of(*parent)) ==
                std::vector<PoolKey>{PoolKey::Of(*held_child)});
    // The policy is told of each live removal, and nothing of the held set.
    auto calls{policy->Take()};
    std::sort(calls.begin(), calls.end());
    std::vector<std::string> expected{
        "remove " + Short(parent->GetId()) + " " + std::to_string(parent_id) + " conflict",
        "remove " + Short(live_child->GetId()) + " " + std::to_string(child_id) + " conflict"};
    std::sort(expected.begin(), expected.end());
    BOOST_CHECK(calls == expected);

    // Evicting the middle body leaves its child, with its link.
    BOOST_REQUIRE(pool.EvictHeld(PoolKey::Of(*held_child)));
    BOOST_CHECK(pool.HeldDescendantsOf(PoolKey::Of(*parent)).empty());
    BOOST_CHECK(pool.HeldChildrenOf(PoolKey::Of(*held_child)) ==
                std::vector<PoolKey>{PoolKey::Of(*grandchild)});
    BOOST_CHECK(pool.HeldSpendersOf(COutPoint{parent->GetId(), 0}).empty());
    CheckWithCoins(pool, {});
}

BOOST_AUTO_TEST_CASE(a_held_variant_shares_a_live_entrys_txid) {
    CTxMemPool pool{GetConfig(), Checked()};
    const auto live{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 1)};
    const auto held{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 2)};
    const auto other{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 3)};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(live));
    BOOST_REQUIRE(pool.Hold(held, 1000 * SATOSHI, 1, {}));
    BOOST_REQUIRE(pool.Hold(other, 1000 * SATOSHI, 1, {}));
    BOOST_CHECK((**pool.GetIter(live->GetId()))->GetTx().GetHash() == live->GetHash());
    const auto variants{pool.FindHeldByTxId(live->GetId())};
    BOOST_REQUIRE_EQUAL(variants.size(), 2U);
    BOOST_CHECK(pool.HeldSpendersOf(COutPoint{TxId{uint256::ONE}, 0}).size() == 2U);
    BOOST_CHECK(pool.HeldOrdered().front()->tx == held);
    CheckWithCoins(pool, {COutPoint{TxId{uint256::ONE}, 0}}, /*v2=*/true);
}

BOOST_AUTO_TEST_CASE(a_body_spending_two_outputs_of_a_parent_links_to_it_once) {
    CTxMemPool pool{GetConfig(), Checked()};
    const auto parent{MakeTransactionRef(SpendOf(COutPoint{TxId{uint256::ONE}, 0}, 1))};
    CMutableTransaction both{SpendOf(COutPoint{parent->GetId(), 0}, 2)};
    both.vin.emplace_back(COutPoint{parent->GetId(), 1}, CScript() << OP_TRUE);
    CMutableTransaction two_outputs{*parent};
    two_outputs.vout.push_back(two_outputs.vout[0]);
    const auto two{MakeTransactionRef(two_outputs)};
    both.vin[0].prevout = COutPoint{two->GetId(), 0};
    both.vin[1].prevout = COutPoint{two->GetId(), 1};
    const auto child{MakeTransactionRef(both)};
    LOCK2(cs_main, pool.cs);
    BOOST_REQUIRE(pool.Hold(two, 1000 * SATOSHI, 1, {}));
    BOOST_REQUIRE(pool.Hold(child, 1000 * SATOSHI, 1,
                            {PoolKey::Of(*two), PoolKey::Of(*two)}));
    BOOST_CHECK(pool.FindHeld(PoolKey::Of(*child))->parents ==
                std::vector<PoolKey>{PoolKey::Of(*two)});
    BOOST_CHECK_EQUAL(pool.HeldUsage(), CTxMemPool::HeldUsageOf(*two, 0) +
                                            CTxMemPool::HeldUsageOf(*child, 1));
    CheckWithCoins(pool, {});
    BOOST_REQUIRE(pool.EvictHeld(PoolKey::Of(*child)));
    BOOST_CHECK(pool.HeldChildrenOf(PoolKey::Of(*two)).empty());
    CheckWithCoins(pool, {});
}

BOOST_AUTO_TEST_CASE(a_parent_held_again_still_comes_before_its_child) {
    CTxMemPool pool{GetConfig(), Checked()};
    const auto live{MakeTransactionRef(SpendOf(COutPoint{TxId{uint256::ONE}, 0}, 1))};
    const auto parent{MakeTransactionRef(SpendOf(COutPoint{live->GetId(), 0}, 2))};
    const auto child{MakeTransactionRef(SpendOf(COutPoint{parent->GetId(), 0}, 3))};
    const auto unrelated{MakeTransactionRef(SpendOf(COutPoint{TxId{uint256::ONE}, 1}, 4))};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(live));
    BOOST_REQUIRE(pool.Hold(parent, 1000 * SATOSHI, 1, {PoolKey::Of(*live)}));
    BOOST_REQUIRE(pool.Hold(child, 1000 * SATOSHI, 1, {PoolKey::Of(*parent)}));
    BOOST_REQUIRE(pool.Hold(unrelated, 1000 * SATOSHI, 1, {}));
    // Evicted and held again, the parent has the newest id of the three.
    BOOST_REQUIRE(pool.EvictHeld(PoolKey::Of(*parent)));
    BOOST_REQUIRE(pool.Hold(parent, 1000 * SATOSHI, 1, {PoolKey::Of(*live)}));
    BOOST_REQUIRE_GT(pool.FindHeld(PoolKey::Of(*parent))->entry_id,
                     pool.FindHeld(PoolKey::Of(*child))->entry_id);
    BOOST_CHECK(pool.HeldDescendantsOf(PoolKey::Of(*live)) ==
                (std::vector<PoolKey>{PoolKey::Of(*parent), PoolKey::Of(*child)}));
    std::vector<CTransactionRef> ordered;
    for (const HeldEntry *held : pool.HeldOrdered()) ordered.push_back(held->tx);
    // The child, held before the unrelated body, still comes before it.
    BOOST_CHECK(ordered == (std::vector<CTransactionRef>{parent, child, unrelated}));
    CheckWithCoins(pool, {COutPoint{TxId{uint256::ONE}, 0}});
}

BOOST_AUTO_TEST_CASE(a_variant_takes_the_held_children_of_the_entry_it_replaces) {
    CTxMemPool pool{GetConfig(), Checked()};
    const auto loser{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 1)};
    const auto winner{V7Spend(COutPoint{TxId{uint256::ONE}, 0}, 2)};
    const auto held_child{V7Spend(COutPoint{loser->GetId(), 0}, 3)};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(5000 * SATOSHI).FromTx(loser));
    BOOST_REQUIRE(pool.Hold(held_child, 1000 * SATOSHI, 1, {PoolKey::Of(*loser)}));
    BOOST_REQUIRE(pool.ReplaceVariant(winner, 1, 1, nullptr));
    BOOST_CHECK(pool.HeldChildrenOf(PoolKey::Of(*winner)) ==
                std::vector<PoolKey>{PoolKey::Of(*held_child)});
    BOOST_CHECK(pool.HeldChildrenOf(PoolKey::Of(*loser)).empty());
    BOOST_CHECK(pool.FindHeld(PoolKey::Of(*held_child))->parents ==
                std::vector<PoolKey>{PoolKey::Of(*winner)});
    BOOST_CHECK(pool.HeldDescendantsOf(PoolKey::Of(*winner)) ==
                std::vector<PoolKey>{PoolKey::Of(*held_child)});
    CheckWithCoins(pool, {COutPoint{TxId{uint256::ONE}, 0}}, /*v2=*/true);
}

namespace {
/** A policy that gives a scripted overlay and avoids scripted transactions. */
struct TemplatePolicy : MempoolPolicy {
    std::shared_ptr<const TemplateLayer> overlay;
    bool restricts{false};
    std::set<TxId> avoided;
    std::vector<TemplateOutcome> outcomes;
    std::shared_ptr<const TemplateLayer>
    TemplateOverlay(const BlockHash &) const override {
        return overlay;
    }
    void CountTemplate(TemplateOutcome outcome) override {
        outcomes.push_back(outcome);
    }
    bool RestrictsOrdinarySelection(const BlockHash &) const override {
        return restricts;
    }
    bool AvoidsInputsOf(const CTransaction &tx) const override {
        return avoided.count(tx.GetId()) != 0;
    }
};

struct WithTemplatePolicy {
    std::shared_ptr<TemplatePolicy> policy{std::make_shared<TemplatePolicy>()};
    WithTemplatePolicy() { g_mempool_policy_for_test = policy; }
};

struct TemplateChainSetup : WithTemplatePolicy, TestChain100Setup {
    TemplateChainSetup() {
        g_mempool_policy_for_test.reset();
        mineBlocks(5);
    }
    CScript Script() const {
        return GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    }
    CTransactionRef Spend(size_t coinbase, Amount fee, bool submit) {
        const auto &tx{m_coinbase_txns[coinbase]};
        return MakeTransactionRef(CreateValidMempoolTransaction(
            tx, 0, 1, coinbaseKey, Script(), tx->vout[0].nValue - fee, submit));
    }
    std::set<TxId> Mined() {
        const auto block{node::BlockAssembler(GetConfig(),
                                              m_node.chainman->ActiveChainstate(),
                                              m_node.mempool.get())
                             .CreateNewBlock(OpTrueOutput(Amount::zero()))};
        BOOST_REQUIRE(block);
        std::set<TxId> mined;
        for (size_t i{1}; i < block->block.vtx.size(); ++i) {
            mined.insert(block->block.vtx[i]->GetId());
        }
        return mined;
    }
};

std::shared_ptr<const TemplateLayer>
Layer(std::vector<CTransactionRef> batch) {
    auto layer{std::make_shared<TemplateLayer>()};
    layer->cumulative_size = batch.size();
    layer->batch = std::move(batch);
    return layer;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(a_template_takes_the_policy_overlay_from_the_held_set,
                        TemplateChainSetup) {
    const auto live{Spend(0, 10000 * SATOSHI, /*submit=*/true)};
    const auto rival{Spend(0, 20000 * SATOSHI, /*submit=*/false)};
    const auto other{Spend(1, 10000 * SATOSHI, /*submit=*/true)};
    {
        LOCK(m_node.mempool->cs);
        BOOST_REQUIRE(m_node.mempool->Hold(rival, 20000 * SATOSHI, 1, {}));
    }
    // No overlay: ordinary selection, and the policy is told.
    BOOST_CHECK(Mined() == (std::set<TxId>{live->GetId(), other->GetId()}));
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::NO_OVERLAY});

    // The overlay fills the template, its held member included.
    policy->outcomes.clear();
    policy->overlay = Layer({rival});
    BOOST_CHECK(Mined() == std::set<TxId>{rival->GetId()});
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::USED});

    // A member in neither part makes it unusable, and selection is ordinary.
    policy->outcomes.clear();
    policy->overlay = Layer({Spend(2, 10000 * SATOSHI, /*submit=*/false)});
    BOOST_CHECK(Mined() == (std::set<TxId>{live->GetId(), other->GetId()}));
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::UNUSABLE});

    // Ordinary selection leaves out what the policy avoids.
    policy->overlay.reset();
    policy->restricts = true;
    policy->avoided = {live->GetId()};
    BOOST_CHECK(Mined() == std::set<TxId>{other->GetId()});
    // Without the restriction it isn't asked.
    policy->restricts = false;
    BOOST_CHECK(Mined() == (std::set<TxId>{live->GetId(), other->GetId()}));
}

BOOST_FIXTURE_TEST_CASE(an_overlay_failing_validation_is_left_out_of_that_template_only,
                        TemplateChainSetup) {
    const auto live{Spend(0, 10000 * SATOSHI, /*submit=*/true)};
    // A held rival whose signature is broken: usable as far as the miner
    // checks, and refused by block validation.
    CMutableTransaction broken{*Spend(0, 20000 * SATOSHI, /*submit=*/false)};
    // Inside the signature's r value: still well formed, no longer valid.
    broken.vin[0].scriptSig[10] ^= 1;
    const auto bad{MakeTransactionRef(broken)};
    const auto good{Spend(1, 20000 * SATOSHI, /*submit=*/false)};
    {
        LOCK(m_node.mempool->cs);
        BOOST_REQUIRE(m_node.mempool->Hold(bad, 20000 * SATOSHI, 1, {}));
        BOOST_REQUIRE(m_node.mempool->Hold(good, 20000 * SATOSHI, 1, {}));
    }
    node::BlockAssembler assembler{GetConfig(), m_node.chainman->ActiveChainstate(),
                                   m_node.mempool.get()};
    const auto mined{[&] {
        const auto block{assembler.CreateNewBlock(OpTrueOutput(Amount::zero()))};
        BOOST_REQUIRE(block);
        std::set<TxId> txids;
        for (size_t i{1}; i < block->block.vtx.size(); ++i) {
            txids.insert(block->block.vtx[i]->GetId());
        }
        return txids;
    }};
    policy->overlay = Layer({bad});
    BOOST_CHECK(mined() == std::set<TxId>{live->GetId()});
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::INVALID});
    // The same assembler's next template may use an overlay again.
    policy->outcomes.clear();
    policy->overlay = Layer({good});
    BOOST_CHECK(mined() == std::set<TxId>{good->GetId()});
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::USED});
}

BOOST_FIXTURE_TEST_CASE(an_unusable_layer_falls_back_to_the_one_before_it,
                        TemplateChainSetup) {
    const auto first{Spend(0, 20000 * SATOSHI, /*submit=*/true)};
    const auto other{Spend(1, 10000 * SATOSHI, /*submit=*/true)};
    // The newest batch has a member in neither part of the pool.
    auto head{std::make_shared<TemplateLayer>()};
    head->prev = Layer({first});
    head->batch = {Spend(2, 10000 * SATOSHI, /*submit=*/false)};
    head->cumulative_size = 2;
    policy->overlay = head;
    BOOST_CHECK(Mined() == std::set<TxId>{first->GetId()});
    // Only the older layer: ordinary selection would have taken `other` too.
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::USED});
}

BOOST_FIXTURE_TEST_CASE(a_member_whose_parent_is_in_no_pool_leaves_the_overlay_out,
                        TemplateChainSetup) {
    const auto live{Spend(0, 10000 * SATOSHI, /*submit=*/true)};
    // Held, spending a parent that is neither a member, in a pool, nor mined.
    const auto parent{Spend(1, 10000 * SATOSHI, /*submit=*/false)};
    const auto orphan{MakeTransactionRef(CreateValidMempoolTransaction(
        parent, 0, 1, coinbaseKey, Script(), parent->vout[0].nValue - 10000 * SATOSHI,
        /*submit=*/false))};
    {
        LOCK(m_node.mempool->cs);
        BOOST_REQUIRE(m_node.mempool->Hold(orphan, 10000 * SATOSHI, 1, {}));
    }
    policy->overlay = Layer({orphan});
    BOOST_CHECK(Mined() == std::set<TxId>{live->GetId()});
    // Left out before the template is built, not after it fails validation.
    BOOST_CHECK(policy->outcomes == std::vector{TemplateOutcome::UNUSABLE});
}

#ifndef WIN32
namespace {
//! Longer than any pool bound, and each layer may hold a single transaction.
constexpr size_t LONG_CHAIN{1 << 18};
//! Far below any platform's default, so a recursive free can't go unnoticed.
constexpr size_t SMALL_STACK{64 * 1024};

using LayerRef = std::shared_ptr<const TemplateLayer>;

//! Each layer records its place, counted from the oldest, as its size.
LayerRef MakeChain(size_t length, LayerRef head = nullptr) {
    for (size_t i{0}; i < length; ++i) {
        auto layer{std::make_shared<TemplateLayer>()};
        layer->prev = std::move(head);
        layer->cumulative_size = i + 1;
        head = std::move(layer);
    }
    return head;
}

//! A crash here is the failure this tests for: it can't be reported any other way.
template <typename Fn> void RunOnSmallStack(Fn fn) {
    pthread_attr_t attr;
    BOOST_REQUIRE_EQUAL(pthread_attr_init(&attr), 0);
    BOOST_REQUIRE_EQUAL(pthread_attr_setstacksize(&attr, SMALL_STACK), 0);
    pthread_t thread;
    const auto entry{[](void *arg) -> void * {
        (*static_cast<Fn *>(arg))();
        return nullptr;
    }};
    BOOST_REQUIRE_EQUAL(pthread_create(&thread, &attr, entry, &fn), 0);
    BOOST_REQUIRE_EQUAL(pthread_join(thread, nullptr), 0);
    pthread_attr_destroy(&attr);
}
} // namespace

BOOST_AUTO_TEST_CASE(a_long_layer_chain_frees_on_a_small_stack) {
    LayerRef head{MakeChain(LONG_CHAIN)};
    const std::weak_ptr<const TemplateLayer> first{head};
    LayerRef oldest{head};
    while (oldest->prev) oldest = oldest->prev;
    const std::weak_ptr<const TemplateLayer> last{oldest};
    oldest.reset();
    RunOnSmallStack([&head] { head.reset(); });
    BOOST_CHECK(first.expired());
    BOOST_CHECK(last.expired());
}

BOOST_AUTO_TEST_CASE(a_reader_holding_the_last_reference_frees_on_a_small_stack) {
    // The policy dropped its head, and what a reader kept is what remains.
    LayerRef reader{MakeChain(LONG_CHAIN)};
    const std::weak_ptr<const TemplateLayer> head{reader};
    size_t walked{0};
    RunOnSmallStack([&] {
        for (const TemplateLayer *layer{reader.get()}; layer; layer = layer->prev.get()) {
            ++walked;
        }
        reader.reset();
    });
    BOOST_CHECK_EQUAL(walked, LONG_CHAIN);
    BOOST_CHECK(head.expired());
}

BOOST_AUTO_TEST_CASE(a_walker_holding_the_last_reference_frees_behind_itself) {
    LayerRef layer{MakeChain(LONG_CHAIN)};
    size_t walked{0};
    RunOnSmallStack([&] {
        while (layer) {
            ++walked;
            layer = LayerRef{layer->prev};
        }
    });
    BOOST_CHECK_EQUAL(walked, LONG_CHAIN);
}

BOOST_AUTO_TEST_CASE(freeing_a_chain_leaves_the_layers_another_holder_keeps) {
    const size_t kept_length{LONG_CHAIN / 2};
    LayerRef kept{MakeChain(kept_length)};
    LayerRef head{MakeChain(LONG_CHAIN - kept_length, kept)};
    const std::weak_ptr<const TemplateLayer> gone{head};
    RunOnSmallStack([&head] { head.reset(); });
    BOOST_CHECK(gone.expired());
    size_t remaining{0};
    for (const TemplateLayer *layer{kept.get()}; layer; layer = layer->prev.get()) ++remaining;
    BOOST_CHECK_EQUAL(remaining, kept_length);
    BOOST_CHECK_EQUAL(kept->cumulative_size, kept_length);
    RunOnSmallStack([&kept] { kept.reset(); });
}
#endif // WIN32

BOOST_AUTO_TEST_SUITE_END()
