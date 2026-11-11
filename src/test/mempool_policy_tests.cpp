// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/mempool_policy.h>

#include <chain.h>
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
#include <memory>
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

BOOST_AUTO_TEST_SUITE_END()
