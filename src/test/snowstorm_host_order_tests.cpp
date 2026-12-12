// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/signing.h>
#include <node/snowstorm_root.h>
#include <lotus_v2/transaction.h>
#include <primitives/v2_outputs.h>
#include <net/snowstorm_net.h>
#include <node/snapshot.h>
#include <node/snowstorm.h>
#include <node/snowstorm_core.h>
#include <node/snowstorm_holding.h>
#include <core_memusage.h>
#include <sync.h>
#include <txmempool.h>
#include <univalue.h>
#include <validation.h>
#include <validationinterface.h>

#include <snowstorm/short_id.h>

#include <test/util/admission.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>
#include <variant>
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
/**
 * Two variants of one version 7 spend of a wallet output through the legacy
 * bridge, each paying `outputs` OP_TRUE outputs: one TxId, so the same inputs
 * and outputs, and two hashes, from two signature modes.
 */
std::pair<CTransactionRef, CTransactionRef>
BridgeVariants(const admission_test::Wallet &wallet, const admission_test::SpendableOutput &spent,
               uint32_t outputs = 1) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(spent.outpoint, CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    const CPubKey pub{wallet.key.GetPubKey()};
    witness.arguments = {std::vector<uint8_t>(64, 0), std::vector<uint8_t>(pub.begin(), pub.end())};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    const Amount each{(spent.amount - 20000 * SATOSHI) / int64_t(outputs)};
    for (uint32_t n{0}; n < outputs; ++n) mtx.vout.push_back(OpTrueOutput(each));
    const CTxOut coin{spent.amount, wallet.script_pub_key};
    const auto signed_in{[&](uint8_t mode) {
        CMutableTransaction copy{mtx};
        const lotus::v2::Transaction v2tx{CTransaction(copy).ToV2Transaction()};
        lotus::v2::Hash message{};
        std::string error;
        BOOST_REQUIRE_MESSAGE(lotus::v2::SigningMessage(v2tx, lotus::v2::DefaultTxProfile,
                                                        GetActiveV2ChainId(), {coin.ToV2Output()},
                                                        0, 0, mode, std::nullopt, message, error),
                              error);
        std::array<uint8_t, 32> secret{};
        std::copy(wallet.key.begin(), wallet.key.end(), secret.begin());
        std::vector<uint8_t> sig;
        BOOST_REQUIRE_MESSAGE(
            lotus::v2::SignBip340Message(secret, message, mode, {}, sig, error), error);
        copy.vin[0].vWitnesses[0].arguments[0] = sig;
        return MakeTransactionRef(std::move(copy));
    }};
    return {signed_in(0), signed_in(1)};
}

/** A version 7 spend of OP_TRUE output `n` of `parent`, to `outputs` OP_TRUE outputs. */
CTransactionRef OpTrueChild(const CTransactionRef &parent, uint32_t n, uint32_t outputs = 1,
                            uint32_t salt = 0) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(COutPoint(parent->GetId(), n), CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    const Amount each{(parent->vout[n].nValue - (20000 + int64_t(salt)) * SATOSHI) /
                      int64_t(outputs)};
    for (uint32_t i{0}; i < outputs; ++i) mtx.vout.push_back(OpTrueOutput(each));
    return MakeTransactionRef(std::move(mtx));
}

struct FakeState {
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<ss::Event> events;
    //! The host's clock at each event, in step with `events`.
    std::vector<snowstorm::Time> times;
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
        m_state->times.push_back(now);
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
    //! Run by the admission worker before each holding step, with no lock held.
    std::function<void()> before_hold;
    //! Run by the admission worker just before a held body's last check, with
    //! cs_main and the mempool lock held.
    std::function<void()> at_commit;
    //! Run once between two steps of moving a named body's room.
    std::function<void()> between_room_steps;
    //! Run by the jobs thread with cs_main held, after a drop offered a winner
    //! to the mempool.
    std::function<void()> at_move_in;
    ss::TipChanged tip;
    static constexpr NodeId PEER_A{10};
    static constexpr NodeId PEER_B{11};

    OrderSetup() {
        g_mempool_policy_for_test.reset();
        admission_test::FundWallet(*this, wallet, 64);
        BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
        // Every case also checks holding against the held set.
        args.ForceSetArg("-snowstormcheckmap", "1");
    }
    ~OrderSetup() {
        if (host) {
            state->Open();
            BOOST_CHECK_EQUAL(Info()["diag"]["map_errors"].getInt<int64_t>(), 0);
            host->Stop();
        }
    }

    //! The estimate the host reads; 0 for none
    std::atomic<double> network_size{0};

    void StartHost() {
        host = node::MakeSnowstormHostWithCore(
            args,
            node::SnowstormDependencies{*m_node.connman, *m_node.peerman,
                                        *m_node.mempool, *m_node.chainman,
                                        *policy,
                                        [this]() -> std::optional<double> {
                                            const double size{network_size.load()};
                                            if (size > 0) return size;
                                            return std::nullopt;
                                        }},
            [this](ss::Config) -> std::unique_ptr<node::SnowstormCore> {
                return std::make_unique<FakeCore>(state);
            },
            [this](node::SnowstormHoldPoint point) {
                if (point == node::SnowstormHoldPoint::STEP && before_hold) before_hold();
                if (point == node::SnowstormHoldPoint::COMMIT && at_commit) at_commit();
                if (point == node::SnowstormHoldPoint::ROOM_STEP && between_room_steps) {
                    between_room_steps();
                }
                if (point == node::SnowstormHoldPoint::MOVE_IN && at_move_in) at_move_in();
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
        // Nine outbound peers. Snowstorm stays off for want of 37, which
        // this scripted core doesn't care about.
        for (NodeId peer{PEER_A}; peer < PEER_A + 9; ++peer) {
            host->OnPeerReady(peer, std::chrono::milliseconds{1}, /*outbound=*/true);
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
        BOOST_REQUIRE_MESSAGE(result.m_result_type !=
                                  MempoolAcceptResult::ResultType::INVALID,
                              result.m_state.ToString());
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
    //! A diagnostic, or zero where this build has none by that name.
    int64_t RoomDiag(const std::string &name) {
        const UniValue info{Info()};
        const UniValue &value{info["diag"][name]};
        return value.isNull() ? 0 : value.getInt<int64_t>();
    }
    /** Have the core name this body HeldEvictable, and wait until it has. */
    void Name(const CTransactionRef &tx) {
        const uint64_t incarnation{WITH_LOCK(
            m_node.mempool->cs,
            return (**m_node.mempool->GetIter(tx->GetId()))->GetEntryId())};
        Settle();
        {
            std::lock_guard lock{state->mutex};
            state->script.push_back(ss::HeldEvictable{
                ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())}, incarnation});
        }
        SendCore(PEER_A);
        Settle();
    }
    /** Have the core name this held body HeldEvictable, and wait until it has. */
    void NameHeld(const CTransactionRef &tx) {
        Settle();
        uint64_t incarnation{0};
        {
            std::lock_guard lock{state->mutex};
            for (const auto &event : state->events) {
                if (const auto *a{std::get_if<ss::TxAdmitted>(&event)};
                    a && a->entry.tx->tx_hash() == Bytes32(tx->GetHash())) {
                    incarnation = a->entry.incarnation;
                }
            }
            BOOST_REQUIRE(incarnation != 0);
            state->script.push_back(ss::HeldEvictable{
                ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())}, incarnation});
        }
        SendCore(PEER_A);
        Settle();
    }
    //! The incarnation the core knows this body by: its mempool entry's, or
    //! the one it was admitted to holding with.
    uint64_t IncarnationOf(const CTransactionRef &tx) {
        if (const auto mempool{WITH_LOCK(
                m_node.mempool->cs, const auto entry{m_node.mempool->GetIter(tx->GetId())};
                return entry ? std::optional{(**entry)->GetEntryId()} : std::nullopt)}) {
            return *mempool;
        }
        uint64_t incarnation{0};
        std::lock_guard lock{state->mutex};
        for (const auto &event : state->events) {
            if (const auto *a{std::get_if<ss::TxAdmitted>(&event)};
                a && a->entry.tx->tx_hash() == Bytes32(tx->GetHash())) {
                incarnation = a->entry.incarnation;
            }
        }
        return incarnation;
    }
    /** Have the core withdraw a naming of this body, and wait until it has. */
    void Withdraw(const CTransactionRef &tx, uint64_t incarnation) {
        Settle();
        {
            std::lock_guard lock{state->mutex};
            state->script.push_back(ss::HeldEvictableWithdrawn{
                ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())}, incarnation});
        }
        SendCore(PEER_A);
        Settle();
    }
    //! The mempool's own count of these bodies' memory.
    int64_t EntryUsage(const std::vector<CTransactionRef> &txs) {
        LOCK(m_node.mempool->cs);
        int64_t usage{0};
        for (const auto &tx : txs) {
            usage += int64_t((**m_node.mempool->GetIter(tx->GetId()))->DynamicMemoryUsage());
        }
        return usage;
    }
    //! Waits for the TipChanged of a new block, and for the owner to finish it.
    //! `tip` is that TipChanged afterwards.
    void NextTip() {
        const auto tips{state->Count(Index<ss::TipChanged>())};
        CreateAndProcessBlock({}, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
        BOOST_REQUIRE(state->WaitFor([&] {
            size_t count{0};
            for (const auto &e : state->events) {
                if (const auto *t{std::get_if<ss::TipChanged>(&e)}) {
                    ++count;
                    tip = *t;
                }
            }
            return count > tips;
        }));
        Settle();
    }

    //! Brings the node to the 37 outbound peers that turn Snowstorm on, and
    //! moves to the tip that does.
    void TurnSnowstormOn() {
        for (NodeId peer{200}; peer < 228; ++peer) {
            host->OnPeerReady(peer, std::chrono::milliseconds{1}, /*outbound=*/true);
        }
        NextTip();
    }

    //! Has the core send `peer` a poll: only the first two bytes matter here.
    void PollPeer(NodeId peer) {
        {
            std::lock_guard lock{state->mutex};
            ss::Send send;
            send.peer = snowstorm::PeerId(peer) + 1;
            send.bytes = {3, uint8_t(ss::Kind::poll), 0, 0};
            state->script.push_back(std::move(send));
        }
        // PEER_B's frame is a poll, which never counts as a reply.
        SendCore(PEER_B);
        Settle();
    }

    //! A core frame of this kind from `peer`, with an abstention's reason last.
    void ReplyFrom(NodeId peer, ss::Kind kind,
                   ss::AbstainReason reason = ss::AbstainReason::behind_epoch) {
        std::vector<uint8_t> frame(kind == ss::Kind::reply_abstain ? 83 : 98, 0);
        frame[0] = 3;
        frame[1] = uint8_t(kind);
        if (kind == ss::Kind::reply_abstain) frame.back() = uint8_t(reason);
        DataStream recv{MakeByteSpan(frame)};
        host->OnMessage(peer, std::string{node::SNOWSTORM_MSG_CORE}, recv);
        Settle();
    }

    //! Freezes `present`, with `absent` as a member this node lacks.
    void FreezeWithAbsent(const CTransactionRef &present, const CTransactionRef &absent) {
        FreezeWithAbsent(present, std::vector<CTransactionRef>{absent});
    }

    //! Freezes `present`, with each of `absent` as a member this node lacks.
    void FreezeWithAbsent(const CTransactionRef &present,
                          const std::vector<CTransactionRef> &absent) {
        ss::Frozen frozen;
        frozen.prefix_root = node::MakeSnowstormCommitment()->empty()->root();
        frozen.overlay_root[0] = 1;
        ss::FrozenEntry have;
        have.key = ss::TxKey{Bytes32(present->GetId()), Bytes32(present->GetHash())};
        have.incarnation = 1;
        have.tx = std::make_shared<const node::SnowstormTxBody>(present);
        frozen.batch.push_back(std::move(have));
        for (const auto &tx : absent) {
            ss::FrozenEntry lack;
            lack.key = ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())};
            frozen.batch.push_back(std::move(lack));
        }
        std::sort(frozen.batch.begin(), frozen.batch.end(),
                  [](const auto &a, const auto &b) { return a.key < b.key; });
        {
            std::lock_guard lock{state->mutex};
            state->script.push_back(std::move(frozen));
        }
        SendCore(PEER_A);
        Settle();
    }

    void SendNotFound(NodeId peer, uint64_t fetch_id) {
        auto bytes{wire::EncodeBodyNotFound(fetch_id)};
        DataStream recv{MakeByteSpan(bytes)};
        BOOST_REQUIRE(!host->OnMessage(peer, std::string{node::SNOWSTORM_MSG_BODY}, recv));
        Settle();
    }

    std::shared_ptr<const TemplateLayer> Overlay() {
        LOCK(m_node.mempool->cs);
        return m_node.mempool->Policy().TemplateOverlay(tip_hash());
    }

    int64_t FrozenCounter(const std::string &name) {
        return Info()["frozen"][name].getInt<int64_t>();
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

    /**
     * A frozen body that stays held, over a mempool parent of the lowest fee
     * rate: its move-in is refused for the mempool's rolling minimum fee,
     * which trimming a cheaper body raised first. Returns {parent, held}.
     */
    std::pair<CTransactionRef, CTransactionRef> FrozenHeldOverCheapestParent() {
        const auto parent{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]},
                                                      2, true, 1)};
        AdmitDirectly(parent);
        AdmitDirectly(admission_test::SignedChild(wallet, parent, 0, true, 30));
        // Wide, so its fee rate is below the minimum the trim leaves.
        const auto held{admission_test::SignedSpend(
            wallet, {{COutPoint(parent->GetId(), 0), parent->vout[0].nValue}}, 4, true, 0)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 900, held).status == ss::BodyStatus::held);
        const auto cheapest{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]},
                                                        3, true, 0)};
        AdmitDirectly(cheapest);
        for (int i{0}; i < 10; ++i) AdmitDirectly(NewTx(40));
        {
            LOCK(m_node.mempool->cs);
            m_node.mempool->TrimToSize(m_node.mempool->DynamicMemoryUsage() - 1);
        }
        BOOST_REQUIRE(!InMempool(cheapest));
        BOOST_REQUIRE(InMempool(parent));
        Freeze({held});
        BOOST_REQUIRE(MempoolReaches([&] { return HostCounter("winners_stay_held") >= 1; }));
        BOOST_REQUIRE(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held).has_value()));
        return {parent, held};
    }

    /** Limit the mempool as an admission would, against this size. */
    void LimitMempoolTo(int64_t size) {
        auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
        const int64_t before{limit};
        limit = size;
        {
            LOCK2(cs_main, m_node.mempool->cs);
            m_node.mempool->LimitSize(m_node.chainman->ActiveChainstate().CoinsTip());
        }
        limit = before;
    }

    /** Two spends of one output, the first in the mempool. */
    std::pair<CTransactionRef, CTransactionRef> Conflict() {
        BOOST_REQUIRE(next_output < wallet.outputs.size());
        const auto output{wallet.outputs[next_output++]};
        // Two outputs share the fee, so an odd salt can give the same transaction.
        auto first{admission_test::SignedSpend(wallet, {output}, 2, true, /*salt=*/2)};
        auto second{admission_test::SignedSpend(wallet, {output}, 2, true, /*salt=*/4)};
        AdmitDirectly(first);
        return {std::move(first), std::move(second)};
    }

    /** Fetch a body and wait for its one outcome, with the journal drained. */
    ss::BodyOutcome FetchAndOutcome(NodeId peer, uint64_t id, const CTransactionRef &tx) {
        Fetch(peer, ShortIdOf(tx), id);
        SendBody(peer, id, tx);
        BOOST_REQUIRE(OutcomeArrives(id));
        Settle();
        const auto outcomes{state->Outcomes(id)};
        BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
        return outcomes[0];
    }

    /** Have the core freeze a batch that extends nothing. */
    void Freeze(const std::vector<CTransactionRef> &batch) {
        ss::Frozen frozen;
        frozen.prefix_root = node::MakeSnowstormCommitment()->empty()->root();
        frozen.overlay_root[0] = 1;
        for (const auto &tx : batch) {
            ss::FrozenEntry entry;
            entry.key = ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())};
            entry.incarnation = 1;
            entry.tx = std::make_shared<const node::SnowstormTxBody>(tx);
            frozen.batch.push_back(std::move(entry));
        }
        {
            std::lock_guard lock{state->mutex};
            state->script.push_back(std::move(frozen));
        }
        SendCore(PEER_A);
        Settle();
    }

    bool MempoolReaches(const std::function<bool()> &pred) {
        const auto deadline{std::chrono::steady_clock::now() + WAIT_LIMIT};
        while (std::chrono::steady_clock::now() < deadline) {
            if (pred()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
        return false;
    }

    /** Positions and incarnations of a body's TxRemoved and TxAdmitted events. */
    struct Stream {
        size_t position;
        bool admission;
        uint64_t incarnation;
        snowstorm::RemovalReason reason;
    };
    std::vector<Stream> StreamOf(const CTransactionRef &tx) {
        const auto hash{Bytes32(tx->GetHash())};
        std::vector<Stream> out;
        std::lock_guard lock{state->mutex};
        for (size_t i{0}; i < state->events.size(); ++i) {
            if (const auto *a{std::get_if<ss::TxAdmitted>(&state->events[i])};
                a && a->entry.tx->tx_hash() == hash) {
                out.push_back({i, true, a->entry.incarnation, {}});
            } else if (const auto *r{std::get_if<ss::TxRemoved>(&state->events[i])};
                       r && r->key.tx_hash == hash) {
                out.push_back({i, false, r->incarnation, r->reason});
            }
        }
        return out;
    }

    BlockHash tip_hash() {
        return WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash());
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

BOOST_AUTO_TEST_CASE(a_voted_out_variant_isnt_exempt_for_its_frozen_held_child) {
    // A held child is linked to its parent TxId's variant in the mempool. With
    // the other variant frozen, that one is a loser: a trim takes it, and the
    // frozen child stays held.
    StartHost();
    const auto [loser, winner]{BridgeVariants(wallet, wallet.outputs[next_output++], 2)};
    AdmitDirectly(loser);
    AdmitDirectly(OpTrueChild(loser, 0));
    // A rival of the mempool child paying exactly the relay fee, a rate below
    // the minimum the trim below leaves, so it can't move in when frozen.
    const auto held_child{[&] {
        CMutableTransaction mtx{*OpTrueChild(loser, 0)};
        const Amount relay_fee{WITH_LOCK(
            cs_main, return V2IndexedRelayFee(CTransaction{mtx}, m_node.chainman->ActiveTip()))};
        mtx.vout[0] = OpTrueOutput(loser->vout[0].nValue - relay_fee);
        return MakeTransactionRef(std::move(mtx));
    }()};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, held_child).status == ss::BodyStatus::held);
    const auto cheapest{
        admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 3, true, 0)};
    AdmitDirectly(cheapest);
    for (int i{0}; i < 10; ++i) AdmitDirectly(NewTx(40));
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->TrimToSize(m_node.mempool->DynamicMemoryUsage() - 1);
    }
    BOOST_REQUIRE(!InMempool(cheapest));
    BOOST_REQUIRE(InMempool(loser));
    Freeze({winner, held_child});
    BOOST_REQUIRE(MempoolReaches([&] { return HostCounter("winners_stay_held") >= 1; }));
    BOOST_REQUIRE(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held_child).has_value()));
    LimitMempoolTo(1);
    Settle();
    BOOST_CHECK(!InMempool(loser));
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held_child).has_value()));
}

BOOST_AUTO_TEST_CASE(a_frozen_variant_keeps_the_losers_children) {
    // §1.5 item 12, variants: the winner of a vote over two variants of one
    // TxId replaces the loser in the mempool where it stood. The loser's
    // children spend the winner's outputs as they spent its own, so they stay,
    // in the mempool and held, and the held one isn't dropped with the loser
    // (N2's exemption).
    StartHost();
    const auto [loser, winner]{BridgeVariants(wallet, wallet.outputs[next_output++], 2)};
    BOOST_REQUIRE(loser->GetId() == winner->GetId());
    AdmitDirectly(loser);
    const auto mempool_child{OpTrueChild(loser, 0)};
    AdmitDirectly(mempool_child);
    const auto other_child{OpTrueChild(loser, 1)};
    AdmitDirectly(other_child);
    // A rival of the mempool child, held under the loser.
    const auto held_child{OpTrueChild(loser, 0, 1, 7)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, held_child).status == ss::BodyStatus::held);
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, winner).status == ss::BodyStatus::held);
    Freeze({winner});
    BOOST_REQUIRE(MempoolReaches([&] {
        LOCK(m_node.mempool->cs);
        const auto entry{m_node.mempool->get(winner->GetId())};
        return entry && entry->GetHash() == winner->GetHash();
    }));
    Settle();
    BOOST_CHECK(InMempool(mempool_child));
    BOOST_CHECK(InMempool(other_child));
    BOOST_CHECK_EQUAL(RoomDiag("variants_relinked"), 1);
    BOOST_CHECK_EQUAL(RoomDiag("variant_held_kept"), 1);
    BOOST_CHECK_EQUAL(HostCounter("losers_removed"), 0);
    {
        LOCK2(cs_main, m_node.mempool->cs);
        BOOST_CHECK(host->FindHeld(*held_child));
        BOOST_CHECK(!host->FindHeld(*winner));
        // The held child is linked to the winner now.
        const auto *held_entry{
            m_node.mempool->FindHeld(node::SnowstormHolding::KeyOf(*held_child))};
        BOOST_REQUIRE(held_entry);
        BOOST_CHECK(held_entry->parents ==
                    std::vector<PoolKey>{node::SnowstormHolding::KeyOf(*winner)});
        m_node.mempool->check(m_node.chainman->ActiveChainstate().CoinsTip(),
                              m_node.chainman->ActiveHeight() + 1);
    }
}

BOOST_AUTO_TEST_CASE(a_replaced_losers_moved_room_stays_in_use_by_its_winner) {
    // The loser's room moved with its parent's naming. The winner takes the
    // loser's entry id, so the record by TxId and entry id is the winner's,
    // and stays in use while it is there.
    StartHost();
    const auto parent{NewTx()};
    AdmitDirectly(parent);
    const auto [loser, winner]{BridgeVariants(
        wallet, admission_test::SpendableOutput{COutPoint(parent->GetId(), 0), parent->vout[0].nValue},
        2)};
    AdmitDirectly(loser);
    const int64_t cone_usage{EntryUsage({parent, loser})};
    Name(parent);
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    BOOST_REQUIRE_EQUAL(RoomDiag("room_moved_present_bytes"), cone_usage);
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    Freeze({winner});
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("variants_relinked") == 1; }));
    Settle();
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), cone_usage);
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), cone_usage);
}

BOOST_AUTO_TEST_CASE(a_variant_swap_keeps_the_mempool_to_its_limit) {
    // The winner can be larger than the loser, so the swap limits the mempool
    // as an addition does: the frozen winner stays, and the rest goes by fee.
    StartHost();
    const auto [loser, winner]{BridgeVariants(wallet, wallet.outputs[next_output++], 2)};
    AdmitDirectly(loser);
    const auto child{OpTrueChild(loser, 0)};
    AdmitDirectly(child);
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, winner).status == ss::BodyStatus::held);
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = 1;
    Freeze({winner});
    const bool swapped{MempoolReaches([&] { return RoomDiag("variants_relinked") == 1; })};
    Settle();
    limit = before;
    BOOST_REQUIRE(swapped);
    BOOST_CHECK(InMempool(winner));
    BOOST_CHECK(!InMempool(child));
}

BOOST_AUTO_TEST_SUITE_END()
