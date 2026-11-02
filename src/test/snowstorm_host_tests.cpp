// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/snowstorm_root.h>
#include <net/snowstorm_net.h>
#include <node/snowstorm.h>
#include <node/snowstorm_journal.h>
#include <node/snowstorm_policy.h>
#include <primitives/v2_outputs.h>
#include <script/script.h>

#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <thread>
#include <vector>

#ifndef WIN32
#include <pthread.h>
#endif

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

BOOST_AUTO_TEST_CASE(mint_inputs_are_not_conflict_keys) {
    const auto native = [](std::vector<CTxIn> inputs) {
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
    };
    const auto input = [](uint8_t flags, const uint256 &txid, uint32_t n) {
        CTxIn in{COutPoint(TxId{txid}, n)};
        in.nFlags = flags;
        return in;
    };

    // A mint spends nothing, so two transactions minting under one reference don't
    // conflict for it. Only the ordinary spend beside it is a key.
    const auto mixed{native({input(3, uint256S("02"), 0), input(1, uint256::ONE, 4)})};
    const auto body{Handle(mixed)};
    BOOST_REQUIRE_EQUAL(body->spent_inputs().size(), 1U);
    BOOST_CHECK(body->spent_inputs()[0].txid == Bytes32Of(uint256::ONE));
    BOOST_CHECK_EQUAL(body->spent_inputs()[0].index, 4U);

    // The transaction identity refuses a body of mints alone, so none reaches this
    // path. If that ever changes, this test should say so.
    BOOST_CHECK_THROW(native({input(3, uint256S("02"), 0)}), std::ios_base::failure);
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

#ifndef WIN32
namespace {
//! Longer than the default set bound, and each layer holds one freeze.
constexpr size_t LONG_CHAIN{1 << 18};
//! Far below any platform's default, so a recursive free can't go unnoticed.
constexpr size_t SMALL_STACK{64 * 1024};

using LayerRef = std::shared_ptr<const node::SnowstormFrozenLayer>;

LayerRef MakeChain(size_t length) {
    LayerRef head;
    for (size_t i{0}; i < length; ++i) {
        auto layer{std::make_shared<node::SnowstormFrozenLayer>()};
        layer->prev = std::move(head);
        layer->epoch = i + 1;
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

BOOST_AUTO_TEST_CASE(long_frozen_chain_frees_on_a_small_stack) {
    LayerRef head{MakeChain(LONG_CHAIN)};
    const std::weak_ptr<const node::SnowstormFrozenLayer> first{head};
    LayerRef oldest{head};
    while (oldest->prev) oldest = oldest->Prev();
    const std::weak_ptr<const node::SnowstormFrozenLayer> last{oldest};
    oldest.reset();
    RunOnSmallStack([&head] { head.reset(); });
    BOOST_CHECK(first.expired());
    BOOST_CHECK(last.expired());
}

BOOST_AUTO_TEST_CASE(reader_holding_the_last_reference_frees_on_a_small_stack) {
    // The host dropped its head and a reader's view is what remains, as on the
    // miner, msghand and the job thread.
    auto view{std::make_shared<node::SnowstormFrozenView>()};
    view->head = MakeChain(LONG_CHAIN);
    const std::weak_ptr<const node::SnowstormFrozenLayer> head{view->head};
    size_t walked{0};
    RunOnSmallStack([&] {
        for (auto layer{view->head}; layer; layer = layer->Prev()) ++walked;
        view.reset();
    });
    BOOST_CHECK_EQUAL(walked, LONG_CHAIN);
    BOOST_CHECK(head.expired());
}

BOOST_AUTO_TEST_CASE(walker_holding_the_last_reference_frees_behind_itself) {
    LayerRef layer{MakeChain(LONG_CHAIN)};
    size_t walked{0};
    RunOnSmallStack([&] {
        while (layer) {
            ++walked;
            layer = layer->Prev();
        }
    });
    BOOST_CHECK_EQUAL(walked, LONG_CHAIN);
}

BOOST_AUTO_TEST_CASE(freeing_a_chain_leaves_layers_another_holder_keeps) {
    const size_t kept_length{LONG_CHAIN / 2};
    LayerRef kept{MakeChain(kept_length)};
    LayerRef head{kept};
    for (size_t i{0}; i < LONG_CHAIN - kept_length; ++i) {
        auto layer{std::make_shared<node::SnowstormFrozenLayer>()};
        layer->prev = std::move(head);
        head = std::move(layer);
    }
    const std::weak_ptr<const node::SnowstormFrozenLayer> gone{head};
    RunOnSmallStack([&head] { head.reset(); });
    BOOST_CHECK(gone.expired());
    size_t remaining{0};
    for (const auto *layer{kept.get()}; layer; layer = layer->Prev().get()) ++remaining;
    BOOST_CHECK_EQUAL(remaining, kept_length);
    BOOST_CHECK_EQUAL(kept->epoch, kept_length);
    RunOnSmallStack([&kept] { kept.reset(); });
}
#endif // WIN32

BOOST_AUTO_TEST_SUITE_END()
