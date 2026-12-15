// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <common/args.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <lotus_v2/tx_merklix.h>
#include <net.h>
#include <node/snowstorm.h>
#include <node/snowstorm_root.h>
#include <net/snowstorm_net.h>
#include <node/snowstorm_journal.h>
#include <node/snowstorm_policy.h>
#include <primitives/v2_outputs.h>
#include <script/script.h>
#include <snowstorm/v2/evidence.h>

#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <iterator>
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

std::array<uint8_t, 32> Bytes32Of(const uint256 &v) {
    std::array<uint8_t, 32> out;
    std::memcpy(out.data(), v.begin(), 32);
    return out;
}

TxHandle Handle(const CTransactionRef &tx) {
    return std::make_shared<const node::SnowstormTxBody>(tx);
}

snowstorm::v2::TxKey KeyOf(const CTransactionRef &tx) {
    return {Bytes32Of(tx->GetId()), Bytes32Of(tx->GetHash())};
}

//! The commitment takes keys, ascending, from v5.39.
std::vector<snowstorm::v2::TxKey> SortedKeys(std::vector<CTransactionRef> txs) {
    std::vector<snowstorm::v2::TxKey> out;
    for (const auto &tx : txs) {
        out.push_back(KeyOf(tx));
    }
    std::sort(out.begin(), out.end());
    return out;
}

lotus::v2::Hash TransactionSetRoot(const std::vector<CTransactionRef> &txs) {
    lotus::v2::txmerklix::Tree tree;
    for (const auto &tx : txs) {
        tree.Insert(Bytes32Of(tx->GetId()), Bytes32Of(tx->GetHash()));
    }
    return tree.RootDigest();
}

CTransactionRef SomeTx(FastRandomContext &rng) { return RandomTx(rng); }

} // namespace

BOOST_FIXTURE_TEST_SUITE(snowstorm_host_tests, BasicTestingSetup)

// -snowstormsamplesize takes odd values from 7 to 63, and says why it refuses
// another.
BOOST_AUTO_TEST_CASE(sample_size_option_is_odd_and_bounded) {
    using node::SnowstormSampleSize;
    for (const int64_t value : {7, 9, 15, 37, 63}) {
        const auto size{SnowstormSampleSize(value)};
        BOOST_REQUIRE(size);
        BOOST_CHECK_EQUAL(*size, value);
    }
    for (const int64_t value : {8, 36, 38, 62}) {
        const auto size{SnowstormSampleSize(value)};
        BOOST_REQUIRE(!size);
        BOOST_CHECK(util::ErrorString(size).original.find(
                        "it must be odd, so that no round can be a tie") !=
                    std::string::npos);
    }
    for (const int64_t value :
         std::initializer_list<int64_t>{-1, 0, 5, 6, 64, 65, 128,
                                        int64_t{1} << 33}) {
        const auto size{SnowstormSampleSize(value)};
        BOOST_REQUIRE(!size);
        BOOST_CHECK(util::ErrorString(size).original.find(
                        "it must be from 7 to 63") != std::string::npos);
    }
}

// Each network has its own sample size, 15 on the testnet and 37 on mainnet
// and regtest, and -snowstormsamplesize overrides it on any of them.
BOOST_AUTO_TEST_CASE(sample_size_is_the_networks_unless_set) {
    ArgsManager args;
    const auto main{CreateChainParams(args, ChainType::MAIN)};
    const auto test{CreateChainParams(args, ChainType::TESTNET)};
    const auto reg{CreateChainParams(args, ChainType::REGTEST)};
    BOOST_CHECK_EQUAL(main->SnowstormSampleSize(), 37U);
    BOOST_CHECK_EQUAL(test->SnowstormSampleSize(), 15U);
    BOOST_CHECK_EQUAL(reg->SnowstormSampleSize(), 37U);
    for (const auto *params : {main.get(), test.get(), reg.get()}) {
        const auto size{node::SnowstormSampleSize(args, *params)};
        BOOST_REQUIRE(size);
        BOOST_CHECK_EQUAL(*size, params->SnowstormSampleSize());
        // Every network's own value is one the option would take.
        BOOST_CHECK(node::SnowstormSampleSize(int64_t(*size)));
    }
    args.ForceSetArg("-snowstormsamplesize", "9");
    for (const auto *params : {main.get(), test.get(), reg.get()}) {
        BOOST_CHECK_EQUAL(*node::SnowstormSampleSize(args, *params), 9U);
    }
    args.ForceSetArg("-snowstormsamplesize", "8");
    BOOST_CHECK(!node::SnowstormSampleSize(args, *test));
}

// The one rule for how many peers a round polls: with D pollable peers and a
// sample size K, K of them from K up and every one below it; none at zero,
// which opens no round and leaves a tip off.
BOOST_AUTO_TEST_CASE(a_round_polls_every_peer_below_the_sample_size) {
    using snowstorm::v2::polled_peers;
    for (const uint32_t k : {15U, 37U}) {
        BOOST_CHECK_EQUAL(polled_peers(0, k), 0U);
        BOOST_CHECK_EQUAL(polled_peers(1, k), 1U);
        BOOST_CHECK_EQUAL(polled_peers(2, k), 2U);
        BOOST_CHECK_EQUAL(polled_peers(6, k), 6U);
        BOOST_CHECK_EQUAL(polled_peers(7, k), 7U);
        BOOST_CHECK_EQUAL(polled_peers(k - 1, k), k - 1);
        BOOST_CHECK_EQUAL(polled_peers(k, k), k);
        BOOST_CHECK_EQUAL(polled_peers(k + 1, k), k);
        BOOST_CHECK_EQUAL(polled_peers(1024, k), k);
    }
}

// What a round that polled n peers needs. Below 7, every one of them: the
// root and both item sides succeed only at n of n, and staying IN takes all n;
// a run qualifies at the length where n peers agreeing at p0 = 3/5 for that
// many rounds in a row has chance at most epsilon (root) or epsilon/2 (item).
// From 7 up, the table's row for n, as for K: at n = K nothing changed.
BOOST_AUTO_TEST_CASE(the_evidence_of_a_round_follows_the_number_polled) {
    namespace ss = snowstorm::v2;
    const auto &table{ss::default_run_table()};
    // Below 7 polled, the root and an item side alike qualify after three
    // unanimous rounds in a row.
    BOOST_CHECK_EQUAL(ss::UNANIMOUS_RUN_LENGTH, 3U);
    for (uint32_t n{1}; n < ss::UNANIMOUS_BELOW; ++n) {
        const uint32_t root{3}, item{3};
        BOOST_TEST_CONTEXT("n=" << n) {
            BOOST_CHECK_EQUAL(ss::round_threshold(table, n), n);
            const auto bars{ss::vote_thresholds(n, n)};
            BOOST_CHECK_EQUAL(bars.t_in, n);
            BOOST_CHECK_EQUAL(bars.final_in_gate, n);
            BOOST_CHECK_EQUAL(ss::round_max_run_length(table, n, ss::RunScope::root), root);
            BOOST_CHECK_EQUAL(ss::round_max_run_length(table, n, ss::RunScope::item_side), item);
            BOOST_CHECK_EQUAL(ss::round_score(table, n, n), 1U);
            BOOST_CHECK_EQUAL(ss::round_score(table, n, n - 1), 0U);
            BOOST_CHECK(!ss::round_run_qualifies(table, n, ss::RunScope::root, root - 1, root - 1));
            BOOST_CHECK(ss::round_run_qualifies(table, n, ss::RunScope::root, root, root));
            BOOST_CHECK(!ss::round_run_qualifies(table, n, ss::RunScope::item_side, item - 1, item - 1));
            BOOST_CHECK(ss::round_run_qualifies(table, n, ss::RunScope::item_side, item, item));
        }
    }
    BOOST_CHECK_EQUAL(ss::round_max_run_length(table, 0, ss::RunScope::root), 0U);
    BOOST_CHECK(!ss::round_run_qualifies(table, 0, ss::RunScope::root, 4096, 4096));
    // From 7 up, the table's lengths: three unanimous rounds are not enough at 7.
    BOOST_CHECK(!ss::round_run_qualifies(table, 7, ss::RunScope::root, 3, 3 * ss::round_score(table, 7, 7)));
    // {n, a, t_in, t_out, FINAL-in gate}: the existing derivation at n.
    const std::array<std::array<uint32_t, 5>, 8> derived{{{7, 5, 6, 4, 6},
                                                          {8, 6, 7, 5, 7},
                                                          {9, 6, 7, 5, 8},
                                                          {14, 9, 10, 8, 12},
                                                          {15, 10, 11, 8, 13},
                                                          {16, 11, 12, 9, 14},
                                                          {36, 23, 24, 19, 30},
                                                          {37, 23, 24, 19, 31}}};
    for (const auto &[n, a, t_in, t_out, gate] : derived) {
        BOOST_TEST_CONTEXT("n=" << n) {
            BOOST_CHECK_EQUAL(ss::round_threshold(table, n), a);
            BOOST_CHECK_EQUAL(ss::round_threshold(table, n), table.threshold(n));
            const auto bars{ss::vote_thresholds(n, a)};
            BOOST_CHECK_EQUAL(bars.t_in, t_in);
            BOOST_CHECK_EQUAL(bars.t_out, t_out);
            BOOST_CHECK_EQUAL(bars.final_in_gate, gate);
            BOOST_CHECK_EQUAL(ss::round_max_run_length(table, n, ss::RunScope::root),
                              table.max_run_length(n, ss::RunScope::root));
            for (uint32_t y{0}; y <= n; ++y) {
                BOOST_CHECK_EQUAL(ss::round_score(table, n, y), table.score(n, y));
            }
            for (uint64_t length{0}; length <= 8; ++length) {
                for (const uint64_t score : {0ULL, 500ULL, 3000ULL}) {
                    BOOST_CHECK_EQUAL(
                        ss::round_run_qualifies(table, n, ss::RunScope::root, length, score),
                        ss::run_qualifies(table, n, ss::RunScope::root, length, score));
                }
            }
        }
    }
}

// A full round samples 37 outbound peers on mainnet, so a Snowstorm node aims
// for far more than the 16 full-relay connections of a node without it.
BOOST_AUTO_TEST_CASE(outbound_target_fills_what_avalanche_leaves) {
    using node::SnowstormOutboundFullRelay;
    // The default node: 150 Avalanche, 2 block relay only, 98 full relay.
    BOOST_CHECK_EQUAL(SnowstormOutboundFullRelay(
                          node::SNOWSTORM_MAX_CONNECTIONS,
                          DEFAULT_MAX_AVALANCHE_OUTBOUND_CONNECTIONS,
                          MAX_BLOCK_RELAY_ONLY_CONNECTIONS),
                      98);
    BOOST_CHECK_GT(SnowstormOutboundFullRelay(
                       node::SNOWSTORM_MAX_CONNECTIONS,
                       DEFAULT_MAX_AVALANCHE_OUTBOUND_CONNECTIONS,
                       MAX_BLOCK_RELAY_ONLY_CONNECTIONS),
                   MAX_OUTBOUND_FULL_RELAY_CONNECTIONS);
    // Without Avalanche the full-relay connections make up the difference.
    BOOST_CHECK_EQUAL(SnowstormOutboundFullRelay(500, 0, 2), 248);
    // A lower -maxconnections bounds it, down to nothing.
    BOOST_CHECK_EQUAL(SnowstormOutboundFullRelay(200, 150, 2), 50);
    BOOST_CHECK_EQUAL(SnowstormOutboundFullRelay(40, 0, 2), 40);
    BOOST_CHECK_EQUAL(SnowstormOutboundFullRelay(150, 150, 2), 0);
    BOOST_CHECK_EQUAL(SnowstormOutboundFullRelay(100, 150, 2), 0);
}

BOOST_AUTO_TEST_CASE(commitment_is_path_independent_and_views_are_immutable) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto commitment{node::MakeSnowstormCommitment()};
    std::vector<CTransactionRef> txs;
    for (int i{0}; i < 300; ++i) {
        txs.push_back(RandomTx(rng));
    }
    const std::vector<CTransactionRef> first(txs.begin(), txs.begin() + 100);
    const std::vector<CTransactionRef> second(txs.begin() + 100, txs.end());

    const auto a{commitment->apply(commitment->empty(), SortedKeys(first), {})};
    const auto a_root{a->root()};
    const auto ab{commitment->apply(a, SortedKeys(second), {})};
    BOOST_CHECK(ab->root() == TransactionSetRoot(txs));

    // The earlier view keeps its root and size after a later change.
    BOOST_CHECK(a->root() == a_root);
    BOOST_CHECK_EQUAL(a->size(), 100U);
    BOOST_CHECK(a->root() == TransactionSetRoot(first));

    // Removing a delta returns exactly to the root of what remains.
    const auto back{commitment->apply(ab, {}, SortedKeys(second))};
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
        view = commitment->apply(view, {}, std::vector<snowstorm::v2::TxKey>{KeyOf(tx)});
    }
    reader.join();
    BOOST_CHECK(view->root() == TransactionSetRoot(second));
}

namespace {
//! A version 7 transaction with these inputs and one output.
CTransactionRef NativeTx(std::vector<CTxIn> inputs) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    mtx.vin = std::move(inputs);
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    for (auto &in : mtx.vin) {
        in.vWitnesses = {witness};
    }
    CTxOut out(1000 * SATOSHI, CScript());
    out.vBranches = {lotus::v2::Hash32{}};
    out.vPaths = {{0}};
    mtx.vout = {std::move(out)};
    return MakeTransactionRef(std::move(mtx));
}

//! An input with these flags: 1 spends an output, 3 mints under a token.
CTxIn NativeInput(uint8_t flags, const uint256 &txid, uint32_t n) {
    CTxIn in{COutPoint(TxId{txid}, n)};
    in.nFlags = flags;
    return in;
}
} // namespace

BOOST_AUTO_TEST_CASE(mint_inputs_are_not_conflict_keys) {
    // A mint spends nothing, so two transactions minting under one reference don't
    // conflict for it. Only the ordinary spend beside it is a key.
    const auto mixed{NativeTx({NativeInput(3, uint256S("02"), 0), NativeInput(1, uint256::ONE, 4)})};
    const auto body{Handle(mixed)};
    BOOST_REQUIRE_EQUAL(body->spent_inputs().size(), 1U);
    BOOST_CHECK(body->spent_inputs()[0].txid == Bytes32Of(uint256::ONE));
    BOOST_CHECK_EQUAL(body->spent_inputs()[0].index, 4U);

    // The transaction identity refuses a body of mints alone, so none reaches this
    // path. If that ever changes, this test should say so.
    BOOST_CHECK_THROW(NativeTx({NativeInput(3, uint256S("02"), 0)}), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(two_mints_of_one_token_share_no_conflict_key) {
    // The core treats two bodies as conflicting when their keys intersect. Two
    // transactions that mint the same token and spend different coins are both
    // valid in one block, so they must have no key in common.
    const uint256 token{uint256S("02")};
    const auto first{Handle(NativeTx({NativeInput(1, uint256S("0a"), 0), NativeInput(3, token, 0)}))};
    const auto second{Handle(NativeTx({NativeInput(1, uint256S("0b"), 0), NativeInput(3, token, 0)}))};
    BOOST_REQUIRE(first->txid() != second->txid());
    std::vector<snowstorm::v2::OutPointKey> shared;
    std::set_intersection(first->spent_inputs().begin(), first->spent_inputs().end(),
                          second->spent_inputs().begin(), second->spent_inputs().end(),
                          std::back_inserter(shared));
    BOOST_CHECK(shared.empty());
}

BOOST_AUTO_TEST_CASE(body_spending_nothing_gets_a_key_of_its_own) {
    // The core requires every body to spend something. A transaction with no keys
    // takes one derived from its TxId, which can't conflict with anything else.
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vout.emplace_back(Amount::zero(), CScript() << OP_TRUE);
    const auto tx{MakeTransactionRef(mtx)};
    const auto body{Handle(tx)};
    BOOST_REQUIRE_EQUAL(body->spent_inputs().size(), 1U);
    std::array<uint8_t, 32> expected;
    CSHA256().Write(tx->GetId().begin(), 32).Finalize(expected.data());
    BOOST_CHECK(body->spent_inputs()[0].txid == expected);
    BOOST_CHECK_EQUAL(body->spent_inputs()[0].index, 0xFFFFFFFFu);

    mtx.nLockTime = 1;
    const auto other{Handle(MakeTransactionRef(mtx))};
    BOOST_CHECK(!(other->spent_inputs()[0] == body->spent_inputs()[0]));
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
    // The mark waits for the capture that ends the overflow.
    BOOST_CHECK(!drained.mark);

    // The flag stands until a capture, which takes the mark.
    journal.OnTxAdded(SomeTx(rng), 1001);
    BOOST_CHECK(journal.Drain().overflowed);
    const auto mark{journal.BeginCapture()};
    BOOST_REQUIRE(mark);
    BOOST_CHECK(mark->hash == tip);
    BOOST_CHECK_EQUAL(mark->height, 3);
    const auto later{SomeTx(rng)};
    journal.OnTxAdded(later, 1002);
    drained = journal.Drain();
    BOOST_CHECK(!drained.overflowed);
    BOOST_REQUIRE_EQUAL(drained.records.size(), 1U);
    BOOST_CHECK(drained.records[0].tx == later);
    BOOST_CHECK(!drained.mark);
}

BOOST_AUTO_TEST_CASE(admission_failures_map_to_the_right_outcome) {
    using node::snowstorm_policy::AdmissionVerdict;
    using node::snowstorm_policy::ClassifyFailure;
    const auto classify = [](TxValidationResult result, const std::string &reason = "",
                             bool same = false) {
        return ClassifyFailure(result, reason, same);
    };
    // Only a consensus failure of the matched body makes it invalid.
    BOOST_CHECK(classify(TxValidationResult::TX_CONSENSUS) == AdmissionVerdict::INVALID);
    for (const auto result :
         {TxValidationResult::TX_INPUTS_NOT_STANDARD, TxValidationResult::TX_NOT_STANDARD,
          TxValidationResult::TX_MEMPOOL_POLICY, TxValidationResult::TX_PACKAGE_RECONSIDERABLE,
          TxValidationResult::TX_AVALANCHE_RECONSIDERABLE}) {
        BOOST_CHECK(classify(result) == AdmissionVerdict::REFUSED_POLICY);
    }
    BOOST_CHECK(classify(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full") ==
                AdmissionVerdict::REFUSED_RESOURCE);
    BOOST_CHECK(classify(TxValidationResult::TX_NO_MEMPOOL) == AdmissionVerdict::REFUSED_RESOURCE);
    BOOST_CHECK(classify(TxValidationResult::TX_UNKNOWN) == AdmissionVerdict::REFUSED_RESOURCE);
    BOOST_CHECK(classify(TxValidationResult::TX_RESULT_UNSET) == AdmissionVerdict::REFUSED_RESOURCE);
    // A conflict with the mempool is the holding set's case, however reported.
    BOOST_CHECK(classify(TxValidationResult::TX_CONFLICT) == AdmissionVerdict::HOLD_CANDIDATE);
    BOOST_CHECK(classify(TxValidationResult::TX_AVALANCHE_RECONSIDERABLE, "txn-mempool-conflict") ==
                AdmissionVerdict::HOLD_CANDIDATE);
    // Nothing displaces a finalized body.
    BOOST_CHECK(classify(TxValidationResult::TX_CONFLICT, "finalized-tx-conflict") ==
                AdmissionVerdict::REFUSED_CONTEXT);
    BOOST_CHECK(classify(TxValidationResult::TX_PREMATURE_SPEND) == AdmissionVerdict::REFUSED_CONTEXT);
    // A child that arrives first stays open.
    BOOST_CHECK(classify(TxValidationResult::TX_MISSING_INPUTS) == AdmissionVerdict::WAIT_FOR_PARENT);
    BOOST_CHECK(classify(TxValidationResult::TX_CHILD_BEFORE_PARENT) == AdmissionVerdict::WAIT_FOR_PARENT);
    // A duplicate is an admission only of the very same body.
    BOOST_CHECK(classify(TxValidationResult::TX_DUPLICATE, "", true) == AdmissionVerdict::ADMITTED);
    BOOST_CHECK(classify(TxValidationResult::TX_DUPLICATE, "", false) == AdmissionVerdict::REFUSED_CONTEXT);
    // Another body of the same TxId conflicts with the one in the mempool.
    BOOST_CHECK(classify(TxValidationResult::TX_DUPLICATE, "txn-already-in-mempool", false) ==
                AdmissionVerdict::HOLD_CANDIDATE);
}

BOOST_AUTO_TEST_CASE(tip_keys_depend_on_the_tip_and_have_separate_domains) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const BlockHash tip{BlockHash{rng.rand256()}};
    const auto keys{node::snowstorm_policy::DeriveTipKeys(tip, 5)};
    const auto same{node::snowstorm_policy::DeriveTipKeys(tip, 5)};
    BOOST_CHECK(keys.context == same.context && keys.k0 == same.k0 && keys.k1 == same.k1);
    const auto other_height{node::snowstorm_policy::DeriveTipKeys(tip, 6)};
    BOOST_CHECK(keys.context != other_height.context && keys.k0 != other_height.k0);
    const auto other_tip{node::snowstorm_policy::DeriveTipKeys(BlockHash{rng.rand256()}, 5)};
    BOOST_CHECK(keys.context != other_tip.context && keys.k1 != other_tip.k1);
    uint64_t context_k0;
    std::memcpy(&context_k0, keys.context.data(), 8);
    BOOST_CHECK(context_k0 != keys.k0);
}

BOOST_AUTO_TEST_CASE(tip_keys_are_derived_under_the_lotus_domain_tags) {
    // The context and the short-ID key are SHA-256 over a tag, the tip and the
    // height as eight little-endian bytes. The tags name this network.
    const BlockHash tip{uint256S("11")};
    const int height{258};
    const auto tagged{[&](const std::string &tag) {
        uint8_t height_le[8] = {0x02, 0x01, 0, 0, 0, 0, 0, 0};
        std::array<uint8_t, 32> digest;
        CSHA256()
            .Write(reinterpret_cast<const uint8_t *>(tag.data()), tag.size())
            .Write(tip.begin(), 32)
            .Write(height_le, sizeof(height_le))
            .Finalize(digest.data());
        return digest;
    }};
    const auto keys{node::snowstorm_policy::DeriveTipKeys(tip, height)};
    BOOST_CHECK(keys.context == tagged("Lotus/snowstorm/context"));
    const auto short_id_key{tagged("Lotus/snowstorm/short-id-key")};
    BOOST_CHECK_EQUAL(keys.k0, ReadLE64(short_id_key.data()));
    BOOST_CHECK_EQUAL(keys.k1, ReadLE64(short_id_key.data() + 8));
}

BOOST_AUTO_TEST_CASE(body_messages_round_trip_and_reject_bad_frames) {
    namespace wire = node::snowstorm_net;
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto stream = [](const std::vector<uint8_t> &bytes) {
        return DataStream{MakeByteSpan(bytes)};
    };

    wire::BodyRequest request;
    request.context = rng.rand256();
    request.entries.push_back({7, 9});
    request.entries.push_back({8, 10});
    auto encoded{wire::EncodeBodyRequest(request)};
    auto s1{stream(encoded)};
    const auto decoded{wire::DecodeBodyRequest(s1)};
    BOOST_REQUIRE(decoded);
    BOOST_CHECK(decoded->context == request.context);
    BOOST_REQUIRE_EQUAL(decoded->entries.size(), 2U);
    BOOST_CHECK_EQUAL(decoded->entries[1].short_id, 10U);

    // Every truncation and a trailing byte fail, without throwing.
    for (size_t size{0}; size < encoded.size(); ++size) {
        auto s{stream({encoded.begin(), encoded.begin() + size})};
        BOOST_CHECK(!wire::DecodeBodyRequest(s));
    }
    auto trailing{encoded};
    trailing.push_back(0);
    auto s2{stream(trailing)};
    BOOST_CHECK(!wire::DecodeBodyRequest(s2));

    // A count above the limit fails before anything is allocated for it.
    DataStream too_many;
    too_many << request.context;
    WriteCompactSize(too_many, wire::MAX_GETBODY_ENTRIES + 1);
    BOOST_CHECK(!wire::DecodeBodyRequest(too_many));
    DataStream huge;
    huge << request.context;
    WriteCompactSize(huge, uint64_t{1} << 40);
    BOOST_CHECK(!wire::DecodeBodyRequest(huge));

    const auto tx{RandomTx(rng)};
    auto s3{stream(wire::EncodeBodyFound(42, *tx))};
    const auto found{wire::DecodeBodyResponse(s3)};
    BOOST_REQUIRE(found && found->tx);
    BOOST_CHECK_EQUAL(found->fetch_id, 42U);
    BOOST_CHECK(found->tx->GetHash() == tx->GetHash());

    auto s4{stream(wire::EncodeBodyNotFound(43))};
    const auto missing{wire::DecodeBodyResponse(s4)};
    BOOST_REQUIRE(missing);
    BOOST_CHECK(missing->not_found && !missing->tx);

    // Bad transaction bytes still answer the request.
    auto corrupt{wire::EncodeBodyFound(44, *tx)};
    corrupt.resize(corrupt.size() - 1);
    auto s5{stream(corrupt)};
    const auto bad{wire::DecodeBodyResponse(s5)};
    BOOST_REQUIRE(bad);
    BOOST_CHECK(bad->malformed_body && !bad->tx && !bad->not_found);
    BOOST_CHECK_EQUAL(bad->fetch_id, 44U);

    // A frame with no token can't be attributed to a request.
    auto s6{stream({1, 2, 3})};
    BOOST_CHECK(!wire::DecodeBodyResponse(s6));
    // An unknown status isn't a body.
    DataStream unknown;
    unknown << uint64_t{1} << uint8_t{7};
    BOOST_CHECK(!wire::DecodeBodyResponse(unknown));
}

BOOST_AUTO_TEST_SUITE_END()
