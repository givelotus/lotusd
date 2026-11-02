// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/commitment.h>
#include <lotus_v2/snowstorm_root.h>
#include <node/snowstorm_journal.h>
#include <script/script.h>

#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <thread>
#include <vector>

using node::SnowstormJournal;
using snowstorm::v2::TxHandle;

namespace {

CTransactionRef RandomTx(FastRandomContext &rng, size_t inputs = 1) {
    CMutableTransaction tx;
    tx.nVersion = 2;
    for (size_t i{0}; i < inputs; ++i) {
        tx.vin.emplace_back(COutPoint(TxId{rng.rand256()}, uint32_t(i)));
        tx.vin.back().scriptSig = CScript() << OP_TRUE;
    }
    tx.vout.emplace_back(Amount::zero(), CScript() << OP_TRUE);
    return MakeTransactionRef(std::move(tx));
}

TxHandle Handle(const CTransactionRef &tx) {
    return std::make_shared<const lotus::v2::SnowstormTxBody>(tx);
}

std::vector<TxHandle> SortedHandles(std::vector<CTransactionRef> txs) {
    std::vector<TxHandle> out;
    for (const auto &tx : txs) {
        out.push_back(Handle(tx));
    }
    std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) {
        return std::make_pair(a->txid(), a->tx_hash()) <
               std::make_pair(b->txid(), b->tx_hash());
    });
    return out;
}

lotus::v2::Hash ConsensusSubtreeA(const std::vector<CTransactionRef> &txs) {
    std::vector<lotus::v2::TxIdentityPair> pairs;
    for (const auto &tx : txs) {
        lotus::v2::TxIdentityPair pair{};
        std::memcpy(pair.tx_id.data(), tx->GetId().begin(), 32);
        std::memcpy(pair.tx_hash.data(), tx->GetHash().begin(), 32);
        pairs.push_back(pair);
    }
    return lotus::v2::BuildTxSubtreeA(pairs);
}

CTransactionRef SomeTx(FastRandomContext &rng) { return RandomTx(rng); }

} // namespace

BOOST_FIXTURE_TEST_SUITE(snowstorm_host_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(commitment_is_the_consensus_subtree_root) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto commitment{lotus::v2::MakeSnowstormCommitment()};
    BOOST_CHECK_EQUAL(commitment->empty()->size(), 0U);
    BOOST_CHECK(commitment->empty()->root() == ConsensusSubtreeA({}));

    std::vector<CTransactionRef> txs;
    for (int i{0}; i < 200; ++i) {
        txs.push_back(RandomTx(rng));
    }
    const auto whole{commitment->apply(commitment->empty(), SortedHandles(txs), {})};
    BOOST_CHECK_EQUAL(whole->size(), txs.size());
    BOOST_CHECK(whole->root() == ConsensusSubtreeA(txs));
}

BOOST_AUTO_TEST_CASE(commitment_is_path_independent_and_views_are_immutable) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto commitment{lotus::v2::MakeSnowstormCommitment()};
    std::vector<CTransactionRef> txs;
    for (int i{0}; i < 300; ++i) {
        txs.push_back(RandomTx(rng));
    }
    const std::vector<CTransactionRef> first(txs.begin(), txs.begin() + 100);
    const std::vector<CTransactionRef> second(txs.begin() + 100, txs.end());

    const auto a{commitment->apply(commitment->empty(), SortedHandles(first), {})};
    const auto a_root{a->root()};
    const auto ab{commitment->apply(a, SortedHandles(second), {})};
    BOOST_CHECK(ab->root() == ConsensusSubtreeA(txs));

    // The earlier view keeps its root and size after a later change.
    BOOST_CHECK(a->root() == a_root);
    BOOST_CHECK_EQUAL(a->size(), 100U);
    BOOST_CHECK(a->root() == ConsensusSubtreeA(first));

    // Removing a delta returns exactly to the root of what remains.
    const auto back{commitment->apply(ab, {}, SortedHandles(second))};
    BOOST_CHECK(back->root() == a_root);

    // A view stays readable and droppable on another thread while the owner
    // writes.
    auto held{ab};
    std::thread reader{[&held, expect = ab->root()] {
        for (int i{0}; i < 1000; ++i) {
            assert(held->root() == expect);
        }
        held.reset();
    }};
    auto view{ab};
    for (const auto &tx : first) {
        view = commitment->apply(view, {}, std::vector<TxHandle>{Handle(tx)});
    }
    reader.join();
    BOOST_CHECK(view->root() == ConsensusSubtreeA(second));
}

BOOST_AUTO_TEST_CASE(tx_handle_inputs_are_sorted) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto handle{Handle(RandomTx(rng, 16))};
    const auto inputs{handle->spent_inputs()};
    BOOST_CHECK_EQUAL(inputs.size(), 16U);
    BOOST_CHECK(std::is_sorted(inputs.begin(), inputs.end()));
}

BOOST_AUTO_TEST_CASE(journal_orders_records_and_withholds_open_sections) {
    FastRandomContext rng{/*fDeterministic=*/true};
    int wakes{0};
    SnowstormJournal journal{100, [&] { ++wakes; }};
    const auto a{SomeTx(rng)}, b{SomeTx(rng)}, c{SomeTx(rng)};

    journal.OnTxAdded(a, 1);
    journal.OnTxAdded(b, 2);
    BOOST_CHECK_EQUAL(wakes, 2);

    journal.BeginTipSection();
    journal.OnTxRemoved(a, 1, MemPoolRemovalReason::BLOCK);
    journal.OnTxAdded(c, 3);

    // A reader mid-section sees only what came before it.
    auto drained{journal.Drain()};
    BOOST_CHECK_EQUAL(drained.records.size(), 2U);
    BOOST_CHECK(drained.records[0].entry_id == 1 &&
                drained.records[0].kind == SnowstormJournal::Kind::ADD);
    BOOST_CHECK(drained.records[1].seq > drained.records[0].seq);
    BOOST_CHECK(!drained.mark);

    const BlockHash tip{BlockHash{rng.rand256()}};
    journal.EndTipSection(/*changed=*/true, tip, 7);
    drained = journal.Drain();
    BOOST_CHECK_EQUAL(drained.records.size(), 2U);
    BOOST_REQUIRE(drained.mark);
    BOOST_CHECK(drained.mark->hash == tip);
    BOOST_CHECK_EQUAL(drained.mark->height, 7);
    // The mark covers all of its section's records.
    BOOST_CHECK(drained.mark->seq > drained.records.back().seq);

    // A section that didn't change the tip leaves ordinary records, no mark.
    journal.BeginTipSection();
    journal.OnTxRemoved(c, 3, MemPoolRemovalReason::EXPIRY);
    journal.EndTipSection(/*changed=*/false, tip, 7);
    drained = journal.Drain();
    BOOST_CHECK_EQUAL(drained.records.size(), 1U);
    BOOST_CHECK(!drained.mark);

    // Unread marks coalesce to the newest.
    journal.BeginTipSection();
    journal.EndTipSection(true, BlockHash{rng.rand256()}, 8);
    const BlockHash newest{BlockHash{rng.rand256()}};
    journal.BeginTipSection();
    journal.EndTipSection(true, newest, 9);
    drained = journal.Drain();
    BOOST_REQUIRE(drained.mark);
    BOOST_CHECK(drained.mark->hash == newest);
    BOOST_CHECK_EQUAL(drained.mark->height, 9);
}

BOOST_AUTO_TEST_CASE(journal_overflow_is_bounded_and_keeps_tip_marks) {
    FastRandomContext rng{/*fDeterministic=*/true};
    SnowstormJournal journal{4, nullptr};
    for (uint64_t i{1}; i <= 4; ++i) {
        journal.OnTxAdded(SomeTx(rng), i);
    }
    BOOST_CHECK_EQUAL(journal.OverflowCount(), 0U);
    journal.OnTxAdded(SomeTx(rng), 5);
    BOOST_CHECK_EQUAL(journal.OverflowCount(), 1U);
    // Nothing is held after an overflow, however much is written.
    for (uint64_t i{6}; i <= 1000; ++i) {
        journal.OnTxAdded(SomeTx(rng), i);
    }
    BOOST_CHECK_EQUAL(journal.Size(), 0U);
    BOOST_CHECK_EQUAL(journal.OverflowCount(), 1U);

    const BlockHash tip{BlockHash{rng.rand256()}};
    journal.BeginTipSection();
    journal.EndTipSection(true, tip, 3);
    auto drained{journal.Drain()};
    BOOST_CHECK(drained.overflowed);
    BOOST_CHECK(drained.records.empty());
    BOOST_REQUIRE(drained.mark);
    BOOST_CHECK(drained.mark->hash == tip);

    // The flag stands until a capture.
    journal.OnTxAdded(SomeTx(rng), 1001);
    BOOST_CHECK(journal.Drain().overflowed);
    journal.BeginCapture();
    const auto later{SomeTx(rng)};
    journal.OnTxAdded(later, 1002);
    drained = journal.Drain();
    BOOST_CHECK(!drained.overflowed);
    BOOST_REQUIRE_EQUAL(drained.records.size(), 1U);
    BOOST_CHECK(drained.records[0].tx == later);
}

BOOST_AUTO_TEST_SUITE_END()
