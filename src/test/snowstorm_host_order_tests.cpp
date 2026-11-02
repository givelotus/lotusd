// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/snowstorm_root.h>
#include <net/snowstorm_net.h>
#include <node/snapshot.h>
#include <node/snowstorm.h>
#include <node/snowstorm_core.h>
#include <sync.h>
#include <txmempool.h>
#include <univalue.h>
#include <validation.h>

#include <snowstorm/short_id.h>

#include <test/util/admission.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

namespace ss = snowstorm::v2;
namespace wire = node::snowstorm_net;

namespace {

constexpr auto WAIT_LIMIT{std::chrono::seconds{60}};

std::array<uint8_t, 32> Bytes32(const uint256 &v) {
    std::array<uint8_t, 32> out;
    std::memcpy(out.data(), v.begin(), 32);
    return out;
}

/** Index of each event type in the ss::Event variant. */
template <typename T> constexpr size_t Index() {
    return ss::Event{T{}}.index();
}

/**
 * Records every call and returns only what the test scripted. It can stall the
 * owner inside a call, which freezes the owner at a chosen point in its loop.
 */
struct FakeState {
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<ss::Event> events;
    std::deque<ss::Action> script;
    std::optional<size_t> stall_on;
    bool stalled{false};
    snowstorm::Time now{0};

    size_t Count(size_t index) {
        std::lock_guard lock{mutex};
        size_t count{0};
        for (const auto &event : events) {
            count += event.index() == index;
        }
        return count;
    }

    template <typename Pred> bool WaitFor(Pred pred) {
        std::unique_lock lock{mutex};
        return cv.wait_for(lock, WAIT_LIMIT, [&] { return pred(); });
    }

    void Open() {
        std::lock_guard lock{mutex};
        stall_on.reset();
        cv.notify_all();
    }

    std::vector<ss::BodyOutcome> Outcomes(uint64_t fetch_id) {
        std::lock_guard lock{mutex};
        std::vector<ss::BodyOutcome> out;
        for (const auto &event : events) {
            if (const auto *o{std::get_if<ss::BodyOutcome>(&event)};
                o && o->fetch_id == fetch_id) {
                out.push_back(*o);
            }
        }
        return out;
    }

    //! Position of the first event of this type matching pred, or nothing.
    template <typename T, typename Pred>
    std::optional<size_t> Position(Pred pred) {
        std::lock_guard lock{mutex};
        for (size_t i{0}; i < events.size(); ++i) {
            if (const auto *e{std::get_if<T>(&events[i])}; e && pred(*e)) {
                return i;
            }
        }
        return std::nullopt;
    }
};

class FakeCore final : public node::SnowstormCore {
public:
    explicit FakeCore(std::shared_ptr<FakeState> state)
        : m_state(std::move(state)) {}

    ss::Actions apply(const ss::Event &event, snowstorm::Time now) override {
        std::unique_lock lock{m_state->mutex};
        ss::Event copy{event};
        // The frame's bytes belong to the call.
        if (auto *wire_message{std::get_if<ss::WireMessage>(&copy)}) {
            wire_message->bytes = {};
        }
        m_state->events.push_back(std::move(copy));
        m_state->now = now;
        m_state->cv.notify_all();
        if (m_state->stall_on == event.index()) {
            m_state->stalled = true;
            m_state->cv.notify_all();
            m_state->cv.wait(lock, [&] { return !m_state->stall_on; });
            m_state->stalled = false;
        }
        ss::Actions actions(m_state->script.begin(), m_state->script.end());
        m_state->script.clear();
        return actions;
    }
    ss::ApiError last_error() const override { return ss::ApiError::ok; }
    ss::Stats stats() const override { return {}; }

private:
    std::shared_ptr<FakeState> m_state;
};

//! Built before the chain setup, whose mempool takes this policy.
struct WithSnowstormPolicy {
    std::shared_ptr<node::SnowstormPolicy> policy{
        std::make_shared<node::SnowstormPolicy>()};
    WithSnowstormPolicy() { g_mempool_policy_for_test = policy; }
};

struct OrderSetup : public WithSnowstormPolicy, public TestChain100Setup {
    admission_test::Wallet wallet{admission_test::MakeWallet()};
    size_t next_output{0};
    ArgsManager args;
    std::shared_ptr<FakeState> state{std::make_shared<FakeState>()};
    std::unique_ptr<node::SnowstormInterface> host;
    ss::TipChanged tip;
    static constexpr NodeId PEER_A{10};
    static constexpr NodeId PEER_B{11};

    OrderSetup() {
        g_mempool_policy_for_test.reset();
        admission_test::FundWallet(*this, wallet, 64);
        BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    }
    ~OrderSetup() {
        if (host) {
            state->Open();
            host->Stop();
        }
    }

    void StartHost() {
        host = node::MakeSnowstormHostWithCore(
            args,
            node::SnowstormDependencies{*m_node.connman, *m_node.peerman,
                                        *m_node.mempool, *m_node.chainman,
                                        *policy},
            [this](ss::Config) -> std::unique_ptr<node::SnowstormCore> {
                return std::make_unique<FakeCore>(state);
            });
        host->Start();
        BOOST_REQUIRE(state->WaitFor([&] {
            for (const auto &event : state->events) {
                if (const auto *t{std::get_if<ss::TipChanged>(&event)}) {
                    tip = *t;
                    return true;
                }
            }
            return false;
        }));
        // More than the floor of seven, so that a test can lose a peer.
        for (NodeId peer{PEER_A}; peer < PEER_A + 9; ++peer) {
            host->OnPeerReady(peer, std::chrono::milliseconds{1});
            host->OnPeerRounds(peer, true);
        }
        Settle();
    }

    CTransactionRef NewTx(uint32_t salt = 0) {
        BOOST_REQUIRE(next_output < wallet.outputs.size());
        return admission_test::SignedSpend(
            wallet, {wallet.outputs[next_output++]}, 2, true, salt);
    }

    void AdmitDirectly(const CTransactionRef &tx) {
        const auto result{
            WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx))};
        BOOST_REQUIRE(result.m_result_type !=
                      MempoolAcceptResult::ResultType::INVALID);
    }

    bool InMempool(const CTransactionRef &tx) {
        LOCK(m_node.mempool->cs);
        return m_node.mempool->mapTx.find(tx->GetId()) !=
               m_node.mempool->mapTx.end();
    }

    uint64_t ShortIdOf(const CTransactionRef &tx) {
        return snowstorm::short_id(tip.key, Bytes32(tx->GetHash()));
    }

    void SendCore(NodeId peer, size_t size = 2) {
        std::vector<uint8_t> frame(size, 0);
        frame[0] = 3;
        DataStream recv{MakeByteSpan(frame)};
        host->OnMessage(peer, std::string{node::SNOWSTORM_MSG_CORE}, recv);
    }

    /**
     * Returns once the owner has finished everything queued before this call:
     * its answer to the report comes after all of it.
     */
    void Settle() {
        UniValue info;
        host->FillInfo(info);
    }

    /** Have the core ask `peer` for this body, and wait until it has. */
    void Fetch(NodeId peer, uint64_t short_id, uint64_t fetch_id) {
        {
            std::lock_guard lock{state->mutex};
            ss::FetchBody fetch;
            fetch.peer = snowstorm::PeerId(peer) + 1;
            fetch.short_id = short_id;
            fetch.fetch_id = fetch_id;
            state->script.push_back(fetch);
        }
        SendCore(PEER_A);
        Settle();
    }

    void SendBody(NodeId peer, uint64_t fetch_id, const CTransactionRef &tx) {
        auto bytes{wire::EncodeBodyFound(fetch_id, *tx)};
        DataStream recv{MakeByteSpan(bytes)};
        BOOST_REQUIRE(!host->OnMessage(
            peer, std::string{node::SNOWSTORM_MSG_BODY}, recv));
    }

    UniValue Info() {
        UniValue info;
        host->FillInfo(info);
        return info;
    }

    int64_t FetchCounter(const std::string &name) {
        return Info()["fetches"][name].getInt<int64_t>();
    }
    int64_t HostCounter(const std::string &name) {
        return Info()["host"][name].getInt<int64_t>();
    }

    /**
     * Freeze the owner in a timer callback, after its journal drain for that
     * pass. Whatever the workers post is then handled first on the next pass,
     * ahead of the next drain.
     */
    void StallAfterDrain() {
        {
            std::lock_guard lock{state->mutex};
            state->stall_on = Index<ss::TimerFired>();
            state->script.push_back(ss::ScheduleTimer{state->now + 1});
        }
        SendCore(PEER_A);
        BOOST_REQUIRE(state->WaitFor([&] { return state->stalled; }));
    }

    bool OutcomeArrives(uint64_t fetch_id, size_t count = 1) {
        return state->WaitFor([&] {
            size_t seen{0};
            for (const auto &event : state->events) {
                if (const auto *o{std::get_if<ss::BodyOutcome>(&event)};
                    o && o->fetch_id == fetch_id) {
                    ++seen;
                }
            }
            return seen >= count;
        });
    }

    std::optional<size_t> AdmittedPosition(const CTransactionRef &tx) {
        const auto hash{Bytes32(tx->GetHash())};
        return state->Position<ss::TxAdmitted>([&](const ss::TxAdmitted &a) {
            return a.entry.tx->tx_hash() == hash;
        });
    }
    std::optional<size_t> OutcomePosition(uint64_t fetch_id) {
        return state->Position<ss::BodyOutcome>(
            [&](const ss::BodyOutcome &o) { return o.fetch_id == fetch_id; });
    }

    size_t AdmittedCount(const CTransactionRef &tx) {
        const auto hash{Bytes32(tx->GetHash())};
        std::lock_guard lock{state->mutex};
        size_t count{0};
        for (const auto &event : state->events) {
            if (const auto *a{std::get_if<ss::TxAdmitted>(&event)};
                a && a->entry.tx->tx_hash() == hash) {
                ++count;
            }
        }
        return count;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(snowstorm_host_order_tests, OrderSetup)

BOOST_AUTO_TEST_CASE(invalid_body_penalizes_its_donor) {
    StartHost();
    const auto good{NewTx()};
    // The inputs are there, and the signature doesn't verify under any rules.
    CMutableTransaction forged{*good};
    BOOST_REQUIRE(!forged.vin[0].scriptSig.empty());
    std::vector<uint8_t> script(forged.vin[0].scriptSig.begin(), forged.vin[0].scriptSig.end());
    script[script.size() / 2] ^= 1;
    forged.vin[0].scriptSig = CScript(script.begin(), script.end());
    const auto tx{MakeTransactionRef(std::move(forged))};
    Fetch(PEER_A, ShortIdOf(tx), 7);
    SendBody(PEER_A, 7, tx);
    BOOST_REQUIRE(OutcomeArrives(7));
    Settle();
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::invalid);
    BOOST_CHECK(!InMempool(tx));
    BOOST_CHECK_EQUAL(HostCounter("penalized"), 1);
}

BOOST_AUTO_TEST_CASE(admitted_before_outcome) {
    StartHost();
    const auto tx{NewTx()};
    // Ordinary admission reaches the core first; then the core fetches the body.
    AdmitDirectly(tx);
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (const auto *a{std::get_if<ss::TxAdmitted>(&event)};
                a && a->entry.tx->tx_hash() == Bytes32(tx->GetHash())) {
                return true;
            }
        }
        return false;
    }));
    Fetch(PEER_A, ShortIdOf(tx), 7);
    SendBody(PEER_A, 7, tx);
    BOOST_REQUIRE(OutcomeArrives(7));
    Settle();
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::admitted);
    BOOST_CHECK(outcomes[0].binding == ss::BodyBinding::matched);
    BOOST_CHECK(outcomes[0].body_tx_hash == Bytes32(tx->GetHash()));
    BOOST_CHECK_EQUAL(AdmittedCount(tx), 1U);
    BOOST_CHECK_LT(*AdmittedPosition(tx), *OutcomePosition(7));
}

BOOST_AUTO_TEST_CASE(outcome_before_admitted) {
    StartHost();
    // The worker reports a moment after it releases cs_main, so the owner might
    // rarely reach its next pass first. Each attempt still has to deliver both
    // events once; the order has to appear within a few attempts.
    bool saw_outcome_first{false};
    for (uint64_t attempt{0}; attempt < 5 && !saw_outcome_first; ++attempt) {
        const auto tx{NewTx()};
        const uint64_t id{100 + attempt};
        Fetch(PEER_A, ShortIdOf(tx), id);
        {
            // Hold the worker before admission until the owner is frozen.
            LOCK(cs_main);
            SendBody(PEER_A, id, tx);
            Settle();
            StallAfterDrain();
        }
        BOOST_REQUIRE(state->WaitFor([&] { return InMempool(tx); }));
        // Leave the worker time to post, having released cs_main.
        WITH_LOCK(cs_main, );
        std::this_thread::sleep_for(std::chrono::milliseconds{200});
        state->Open();
        BOOST_REQUIRE(OutcomeArrives(id));
        BOOST_REQUIRE(state->WaitFor([&] {
            for (const auto &event : state->events) {
                if (const auto *a{std::get_if<ss::TxAdmitted>(&event)};
                    a && a->entry.tx->tx_hash() == Bytes32(tx->GetHash())) {
                    return true;
                }
            }
            return false;
        }));
        Settle();
        const auto outcomes{state->Outcomes(id)};
        BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
        BOOST_CHECK(outcomes[0].status == ss::BodyStatus::admitted);
        BOOST_CHECK_EQUAL(AdmittedCount(tx), 1U);
        saw_outcome_first = *OutcomePosition(id) < *AdmittedPosition(tx);
    }
    BOOST_CHECK(saw_outcome_first);
}

BOOST_AUTO_TEST_CASE(one_outcome_on_disconnect) {
    StartHost();
    const auto tx{NewTx()};
    Fetch(PEER_B, ShortIdOf(tx), 7);
    host->OnPeerGone(PEER_B);
    BOOST_REQUIRE(OutcomeArrives(7));
    // The disconnect comes first, so the core counts the outcome as stale.
    const auto gone{state->Position<ss::PeerDisconnected>(
        [](const ss::PeerDisconnected &d) {
            return d.peer == snowstorm::PeerId(PEER_B) + 1;
        })};
    BOOST_REQUIRE(gone);
    BOOST_CHECK_LT(*gone, *OutcomePosition(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::not_found);
    BOOST_CHECK(outcomes[0].binding == ss::BodyBinding::unbound);
    // A second disconnect and a late body change nothing.
    host->OnPeerGone(PEER_B);
    SendBody(PEER_B, 7, tx);
    Settle();
    BOOST_CHECK_EQUAL(state->Outcomes(7).size(), 1U);
    BOOST_CHECK_EQUAL(state->Count(Index<ss::PeerDisconnected>()), 1U);
    BOOST_CHECK_EQUAL(FetchCounter("unsolicited"), 1);
}

BOOST_AUTO_TEST_CASE(one_outcome_on_disconnect_during_validation) {
    StartHost();
    const auto tx{NewTx()};
    Fetch(PEER_B, ShortIdOf(tx), 7);
    {
        LOCK(cs_main);
        SendBody(PEER_B, 7, tx);
        host->OnPeerGone(PEER_B);
        BOOST_REQUIRE(OutcomeArrives(7));
    }
    // The verdict is late, but the journal still reports the admission.
    BOOST_REQUIRE(state->WaitFor([&] { return InMempool(tx); }));
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::TxAdmitted>(event)) return true;
        }
        return false;
    }));
    BOOST_CHECK_EQUAL(state->Outcomes(7).size(), 1U);
    BOOST_CHECK_EQUAL(AdmittedCount(tx), 1U);
}

BOOST_AUTO_TEST_CASE(one_outcome_on_deadline) {
    args.ForceSetArg("-snowstormfetchtimeoutms", "100");
    StartHost();
    const auto tx{NewTx()};
    Fetch(PEER_A, ShortIdOf(tx), 7);
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::not_found);
    BOOST_CHECK_EQUAL(FetchCounter("deadlines"), 1);
    SendBody(PEER_A, 7, tx);
    Settle();
    BOOST_CHECK_EQUAL(state->Outcomes(7).size(), 1U);
    BOOST_CHECK_EQUAL(FetchCounter("unsolicited"), 1);
}

BOOST_AUTO_TEST_CASE(owner_stall_is_not_a_missed_deadline) {
    args.ForceSetArg("-snowstormfetchtimeoutms", "100");
    StartHost();
    const auto tx{NewTx()};
    Fetch(PEER_A, ShortIdOf(tx), 7);
    // The owner is stuck inside the core past the deadline while the answer arrives.
    {
        std::lock_guard lock{state->mutex};
        state->stall_on = Index<ss::WireMessage>();
    }
    SendCore(PEER_A);
    BOOST_REQUIRE(state->WaitFor([&] { return state->stalled; }));
    std::this_thread::sleep_for(std::chrono::milliseconds{300});
    SendBody(PEER_A, 7, tx);
    state->Open();
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::admitted);
    BOOST_CHECK_EQUAL(FetchCounter("deadlines"), 0);
}

BOOST_AUTO_TEST_CASE(validation_outlives_deadline) {
    args.ForceSetArg("-snowstormfetchtimeoutms", "50");
    StartHost();
    const auto tx{NewTx()};
    Fetch(PEER_A, ShortIdOf(tx), 7);
    {
        LOCK(cs_main);
        SendBody(PEER_A, 7, tx);
        Settle();
        // A worker that's held up doesn't turn the token into a donor failure.
        std::this_thread::sleep_for(std::chrono::milliseconds{300});
        Settle();
        BOOST_CHECK(state->Outcomes(7).empty());
    }
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::admitted);
    BOOST_CHECK_EQUAL(FetchCounter("deadlines"), 0);
}

BOOST_AUTO_TEST_CASE(wrong_peer_and_duplicate_answers) {
    StartHost();
    const auto tx{NewTx()};
    Fetch(PEER_A, ShortIdOf(tx), 7);
    // Another connection can't answer for this token.
    SendBody(PEER_B, 7, tx);
    Settle();
    BOOST_CHECK(state->Outcomes(7).empty());
    BOOST_CHECK_EQUAL(FetchCounter("wrong_peer"), 1);
    BOOST_CHECK(!InMempool(tx));
    SendBody(PEER_A, 7, tx);
    SendBody(PEER_A, 7, tx);
    BOOST_REQUIRE(OutcomeArrives(7));
    SendBody(PEER_A, 7, tx);
    Settle();
    BOOST_CHECK_EQUAL(state->Outcomes(7).size(), 1U);
    BOOST_CHECK_EQUAL(FetchCounter("duplicate") +
                          FetchCounter("unsolicited"),
                      2);
}

BOOST_AUTO_TEST_CASE(body_for_another_short_id_is_unbound) {
    StartHost();
    const auto tx{NewTx()};
    const auto other{NewTx()};
    Fetch(PEER_A, ShortIdOf(tx), 7);
    SendBody(PEER_A, 7, other);
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::invalid);
    BOOST_CHECK(outcomes[0].binding == ss::BodyBinding::unbound);
    BOOST_CHECK(!InMempool(other));
}

BOOST_AUTO_TEST_CASE(fetch_from_absent_peer_answered_after_the_call) {
    StartHost();
    const auto tx{NewTx()};
    Fetch(/*peer=*/99, ShortIdOf(tx), 7);
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::not_found);
}

BOOST_AUTO_TEST_CASE(child_waits_for_parent) {
    StartHost();
    const auto parent{NewTx()};
    const auto child{admission_test::SignedChild(wallet, parent, 0, true)};
    Fetch(PEER_A, ShortIdOf(child), 7);
    SendBody(PEER_A, 7, child);
    // The token stays open until the parent appears.
    for (int i{0}; i < 200 && FetchCounter("parent_waits") == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    BOOST_CHECK(state->Outcomes(7).empty());
    AdmitDirectly(parent);
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::admitted);
    BOOST_CHECK(InMempool(child));
}

BOOST_AUTO_TEST_CASE(tip_change_settles_removals_and_tokens) {
    StartHost();
    const auto mined{NewTx()};
    const auto kept{NewTx()};
    AdmitDirectly(mined);
    AdmitDirectly(kept);
    Fetch(PEER_A, 12345, 7);
    Settle();
    const size_t tips_before{state->Count(Index<ss::TipChanged>())};
    CreateAndProcessBlock({CMutableTransaction{*mined}}, wallet.script_pub_key);
    BOOST_REQUIRE(state->WaitFor([&] {
        size_t tips{0};
        for (const auto &event : state->events) {
            tips += std::holds_alternative<ss::TipChanged>(event);
        }
        return tips > tips_before;
    }));
    BOOST_REQUIRE(OutcomeArrives(7));
    Settle();
    const auto changed{state->Position<ss::TipChanged>(
        [&](const ss::TipChanged &t) { return t.context != tip.context; })};
    BOOST_REQUIRE(changed);
    // The token's one outcome follows the reset, so the core can't take it for
    // a failure of the donor.
    BOOST_CHECK_LT(*changed, *OutcomePosition(7));
    BOOST_CHECK_EQUAL(state->Outcomes(7).size(), 1U);

    std::lock_guard lock{state->mutex};
    const auto &settled{std::get<ss::TipChanged>(state->events[*changed])};
    // The transition's removal is covered by the reset: the mined body is simply
    // absent, and no removal arrives for it on either side.
    BOOST_REQUIRE_EQUAL(settled.surviving.size(), 1U);
    BOOST_CHECK(settled.surviving[0].tx->tx_hash() == Bytes32(kept->GetHash()));
    uint64_t last_seq{0};
    for (const auto &event : state->events) {
        BOOST_CHECK(!std::holds_alternative<ss::TxRemoved>(event));
        uint64_t seq{0};
        if (const auto *a{std::get_if<ss::TxAdmitted>(&event)}) seq = a->seq;
        if (const auto *t{std::get_if<ss::TipChanged>(&event)}) seq = t->seq;
        if (seq != 0) {
            BOOST_CHECK_GT(seq, last_seq);
            last_seq = seq;
        }
    }
}

BOOST_AUTO_TEST_CASE(journal_overflow_is_followed_by_a_resync) {
    args.ForceSetArg("-snowstormjournalcap", "2");
    StartHost();
    StallAfterDrain();
    std::vector<CTransactionRef> txs;
    for (int i{0}; i < 5; ++i) {
        txs.push_back(NewTx());
        AdmitDirectly(txs.back());
    }
    state->Open();
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::MempoolResync>(event)) return true;
        }
        return false;
    }));
    Settle();
    const auto overflow{state->Position<ss::JournalOverflowed>(
        [](const ss::JournalOverflowed &) { return true; })};
    const auto resync{state->Position<ss::MempoolResync>(
        [](const ss::MempoolResync &) { return true; })};
    BOOST_REQUIRE(overflow);
    BOOST_CHECK_LT(*overflow, *resync);

    // The resync alone names the whole live set.
    {
        std::lock_guard lock{state->mutex};
        const auto &set{std::get<ss::MempoolResync>(state->events[*resync])};
        BOOST_CHECK(set.context == tip.context);
        BOOST_CHECK_EQUAL(set.entries.size(), txs.size());
    }
    for (const auto &tx : txs) {
        BOOST_CHECK_EQUAL(AdmittedCount(tx), 0U);
    }
    BOOST_CHECK_GE(HostCounter("journal_overflows"), 1);
    BOOST_CHECK_GE(HostCounter("resyncs"), 1);
}

BOOST_AUTO_TEST_CASE(admission_queue_refuses_when_full) {
    // Small enough that the queue is at its least capacity of 4096.
    args.ForceSetArg("-snowstormmaxset", "1024");
    StartHost();
    const auto tx{NewTx()};
    constexpr uint64_t TOKENS{4100};
    {
        std::lock_guard lock{state->mutex};
        for (uint64_t id{1}; id <= TOKENS; ++id) {
            ss::FetchBody fetch;
            fetch.peer = snowstorm::PeerId(PEER_A) + 1;
            fetch.short_id = ShortIdOf(tx);
            fetch.fetch_id = id;
            state->script.push_back(fetch);
        }
    }
    SendCore(PEER_A);
    Settle();
    {
        // With the worker held, tokens beyond the queue are refused for lack of
        // resources, and none is lost.
        LOCK(cs_main);
        for (uint64_t id{1}; id <= TOKENS; ++id) {
            SendBody(PEER_A, id, tx);
        }
        Settle();
    }
    BOOST_REQUIRE(state->WaitFor([&] {
        size_t outcomes{0};
        for (const auto &event : state->events) {
            outcomes += std::holds_alternative<ss::BodyOutcome>(event);
        }
        return outcomes >= TOKENS;
    }));
    Settle();
    size_t refused{0};
    for (uint64_t id{1}; id <= TOKENS; ++id) {
        const auto outcomes{state->Outcomes(id)};
        BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
        if (outcomes[0].status == ss::BodyStatus::refused) {
            BOOST_CHECK(outcomes[0].refusal == ss::RefusalReason::resource);
            ++refused;
        } else {
            BOOST_CHECK(outcomes[0].status == ss::BodyStatus::admitted);
        }
    }
    BOOST_CHECK_GE(refused, 1U);
    BOOST_CHECK_EQUAL(FetchCounter("admission_queue_full"), int64_t(refused));
}

BOOST_AUTO_TEST_CASE(inbox_limits_each_peer_and_the_whole) {
    StartHost();
    constexpr size_t MIB{1024 * 1024};
    StallAfterDrain();
    // Short of a MiB, so that an item's overhead still leaves room for 16.
    const size_t frame{MIB - 1024};
    // 16 of these fit one peer's share, and the 17th doesn't.
    for (int i{0}; i < 17; ++i) {
        SendCore(PEER_A, frame);
    }
    // Another peer isn't charged for that.
    for (int i{0}; i < 16; ++i) {
        SendCore(PEER_B, frame);
    }
    // Eight peers at their share reach the global limit, so a ninth is refused.
    for (NodeId peer{20}; peer < 26; ++peer) {
        for (int i{0}; i < 16; ++i) {
            SendCore(peer, frame);
        }
    }
    SendCore(/*peer=*/30, MIB);
    state->Open();
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("inbox_drops"), 2);
    // Nothing is charged any more, so the same peer gets through again.
    SendCore(PEER_A, MIB);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("inbox_drops"), 2);
}

BOOST_AUTO_TEST_CASE(inbox_counts_more_than_the_payload) {
    StartHost();
    StallAfterDrain();
    // These add up to a sixty-fourth of a peer's share in payload. Each also holds
    // a queue item, which is what has to run out.
    constexpr int FRAMES{1 << 18};
    for (int i{0}; i < FRAMES; ++i) {
        SendCore(PEER_A, 1);
    }
    state->Open();
    Settle();
    const auto drops{HostCounter("inbox_drops")};
    BOOST_CHECK_GT(drops, 0);
    BOOST_CHECK_LT(drops, FRAMES);
}

BOOST_AUTO_TEST_CASE(outbox_limits_each_peer) {
    StartHost();
    constexpr size_t MIB{1024 * 1024};
    // This peer has no connection to write to, so everything stays queued.
    {
        std::lock_guard lock{state->mutex};
        for (int i{0}; i < 10; ++i) {
            ss::Send send;
            send.peer = snowstorm::PeerId(PEER_B) + 1;
            send.bytes.assign(MIB, 1);
            state->script.push_back(std::move(send));
        }
    }
    SendCore(PEER_A);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("outbox_drops"), 2);
    BOOST_CHECK_EQUAL(HostCounter("frames_sent"), 10);
    // The queue goes with the peer, so a disconnect can't strand it.
    host->OnPeerGone(PEER_B);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("peers"), 8);
}

BOOST_AUTO_TEST_CASE(replies_past_a_peers_byte_limit_are_dropped) {
    StartHost();
    const auto send{[&](NodeId peer, ss::Kind kind) {
        // The largest frame, which is the largest honest fallback at any M.
        std::vector<uint8_t> frame(ss::MAX_MESSAGE_BYTES);
        frame[0] = ss::WIRE_VERSION;
        frame[1] = uint8_t(kind);
        DataStream recv{MakeByteSpan(frame)};
        BOOST_CHECK(!host->OnMessage(peer, std::string{node::SNOWSTORM_MSG_CORE}, recv));
        Settle();
    }};
    for (int i{0}; i < 4; ++i) send(PEER_A, ss::Kind::reply);
    BOOST_CHECK_EQUAL(HostCounter("replies_over_limit"), 0);
    send(PEER_A, ss::Kind::reply);
    BOOST_CHECK_EQUAL(HostCounter("replies_over_limit"), 1);
    BOOST_CHECK_EQUAL(HostCounter("reply_bytes_dropped"), ss::MAX_MESSAGE_BYTES);
    // Another peer has its own limit, and a poll isn't a reply.
    send(PEER_B, ss::Kind::reply);
    send(PEER_A, ss::Kind::poll);
    BOOST_CHECK_EQUAL(HostCounter("replies_over_limit"), 1);
}

BOOST_AUTO_TEST_CASE(body_requests_over_the_allowance_wait) {
    StartHost();
    const auto tx{NewTx()};
    // Twice the burst from one peer, with nobody answering yet. Past the allowance,
    // each request has to wait rather than go unanswered.
    constexpr uint64_t REQUESTS{8192};
    for (uint64_t sent{0}; sent < REQUESTS; sent += wire::MAX_GETBODY_ENTRIES) {
        wire::BodyRequest request;
        request.context = uint256{Span<const uint8_t>{tip.context}};
        for (uint64_t i{0}; i < wire::MAX_GETBODY_ENTRIES; ++i) {
            request.entries.push_back({sent + i, ShortIdOf(tx)});
        }
        auto bytes{wire::EncodeBodyRequest(request)};
        DataStream recv{MakeByteSpan(bytes)};
        BOOST_REQUIRE(!host->OnMessage(
            PEER_A, std::string{node::SNOWSTORM_MSG_GETBODY}, recv));
    }
    Settle();
    BOOST_CHECK_LT(FetchCounter("serve_not_found"), int64_t(REQUESTS));
    for (int i{0}; i < 400 && FetchCounter("serve_not_found") < int64_t(REQUESTS); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    BOOST_CHECK_EQUAL(FetchCounter("serve_not_found"), int64_t(REQUESTS));
    BOOST_CHECK_EQUAL(FetchCounter("serve_dropped"), 0);
}

BOOST_AUTO_TEST_CASE(no_mempool_template_while_host_runs) {
    const auto publish{[&] {
        LOCK(cs_main);
        node::PublishChainTipSnapshot(*m_node.chainman, m_node.mempool.get());
    }};
    auto &publisher{node::GetGlobalSnapshotPublisher()};
    publish();
    BOOST_CHECK(publisher.Load()->mining_template.template_valid);
    StartHost();
    node::SetSnowstorm(host.get());
    publish();
    const auto snapshot{publisher.Load()};
    BOOST_CHECK(!snapshot->mining_template.template_valid);
    BOOST_CHECK(snapshot->mining_template_ready);
    // Nothing later fills it in.
    snapshot->EnsureMiningTemplate();
    BOOST_CHECK(!snapshot->mining_template.template_valid);
    node::SetSnowstorm(nullptr);
    publish();
    BOOST_CHECK(publisher.Load()->mining_template.template_valid);
}

BOOST_AUTO_TEST_SUITE_END()
