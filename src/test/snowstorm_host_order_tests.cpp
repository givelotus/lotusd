// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/signing.h>
#include <node/snowstorm_root.h>
#include <lotus_v2/transaction.h>
#include <primitives/v2_outputs.h>
#include <net/snowstorm_net.h>
#include <lotus_v2/address.h>
#include <lotus_v2/header.h>
#include <lotus_v2/node_profile.h>
#include <node/miner.h>
#include <node/mining_pool.h>
#include <node/snapshot.h>
#include <node/snowstorm.h>
#include <node/snowstorm_core.h>
#include <node/snowstorm_holding.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <core_memusage.h>
#include <crypto/common.h>
#include <pow/pow.h>
#include <rpc/request.h>
#include <rpc/server.h>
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

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <set>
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
                            uint32_t salt = 0, std::vector<COutPoint> reads = {}) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn in(COutPoint(parent->GetId(), n), CScript(), CTxIn::SEQUENCE_FINAL);
    in.nFlags = 1;
    lotus::v2::BranchWitness witness;
    witness.script = {V2_OP_TRUE};
    in.vWitnesses = {witness};
    mtx.vin.push_back(in);
    mtx.vread = std::move(reads);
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
    //! Run by the jobs thread, with no lock held, before a mempool capture.
    std::function<void()> before_capture;
    ss::TipChanged tip;
    static constexpr NodeId PEER_A{10};
    static constexpr NodeId PEER_B{11};

    explicit OrderSetup(const std::vector<const char *> &extra_args = {})
        : TestChain100Setup(ChainType::REGTEST, extra_args) {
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

    //! The estimate the host reads, and only reports; 0 for none
    std::atomic<double> network_size{0};

    void StartHost() {
        host = node::MakeSnowstormHostWithCore(
            args,
            node::SnowstormDependencies{*m_node.connman, *m_node.peerman,
                                        *m_node.mempool, *m_node.chainman,
                                        *policy,
                                        [this](const BlockHash &, int) -> std::optional<double> {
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
                if (point == node::SnowstormHoldPoint::CAPTURE && before_capture) before_capture();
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
        // Nine outbound peers, announced after the first tip went out, so
        // Snowstorm is off for that tip; this scripted core doesn't care.
        for (NodeId peer{PEER_A}; peer < PEER_A + 9; ++peer) {
            host->OnPeerReady(peer, std::chrono::milliseconds{1}, /*outbound=*/true, /*differences=*/true);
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

    //! Brings the node to the 37 outbound peers of a full sample, and moves to
    //! a tip that is on.
    void TurnSnowstormOn() {
        for (NodeId peer{200}; peer < 228; ++peer) {
            host->OnPeerReady(peer, std::chrono::milliseconds{1}, /*outbound=*/true, /*differences=*/true);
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

    /**
     * Have the core freeze `present`, with `absent` as members this node
     * lacks, on the overlay of root `prefix` (0: none), as root `root`.
     */
    void FreezeOn(uint8_t prefix, uint8_t root,
                  const std::vector<CTransactionRef> &present,
                  const std::vector<CTransactionRef> &absent = {}) {
        ss::Frozen frozen;
        frozen.prefix_root = node::MakeSnowstormCommitment()->empty()->root();
        if (prefix) {
            frozen.prefix_root = {};
            frozen.prefix_root[0] = prefix;
        }
        frozen.overlay_root[0] = root;
        for (const auto &tx : present) {
            ss::FrozenEntry entry;
            entry.key = ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())};
            entry.incarnation = 1;
            entry.tx = std::make_shared<const node::SnowstormTxBody>(tx);
            frozen.batch.push_back(std::move(entry));
        }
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

BOOST_AUTO_TEST_CASE(conflicting_body_is_held_beside_the_mempool) {
    const auto record_usage{[&] {
        return WITH_LOCK(m_node.mempool->cs, return m_node.mempool->Policy().HeldRecordUsage());
    }};
    BOOST_CHECK_EQUAL(record_usage(), 0U);
    StartHost();
    const auto [loser, winner]{Conflict()};
    const auto outcome{FetchAndOutcome(PEER_A, 7, winner)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::held);
    BOOST_CHECK(outcome.body_tx_hash == Bytes32(winner->GetHash()));
    BOOST_CHECK(outcome.conflict_outpoints.empty());
    // The core tracks it, and the mempool doesn't change until a freeze.
    BOOST_CHECK_EQUAL(AdmittedCount(winner), 1U);
    BOOST_CHECK(InMempool(loser));
    BOOST_CHECK(!InMempool(winner));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
    BOOST_CHECK_EQUAL(HostCounter("shadow_size"), 2);
    BOOST_CHECK_EQUAL(HostCounter("loser_jobs"), 0);
    // What holding keeps for the body beside the held set reaches the coins
    // cache's count through the policy.
    BOOST_CHECK_GT(record_usage(), 0U);
    // Held bodies leave only as answers to a body request.
    wire::BodyRequest request;
    request.context = uint256{Span<const uint8_t>{tip.context}};
    request.entries.push_back({9, ShortIdOf(winner)});
    const uint64_t served{uint64_t(FetchCounter("served"))};
    auto bytes{wire::EncodeBodyRequest(request)};
    DataStream recv{MakeByteSpan(bytes)};
    host->OnMessage(PEER_B, std::string{node::SNOWSTORM_MSG_GETBODY}, recv);
    BOOST_CHECK(MempoolReaches(
        [&] { return uint64_t(FetchCounter("served")) == served + 1; }));
}

BOOST_AUTO_TEST_CASE(a_held_body_stays_out_of_what_reads_the_live_pool) {
    // Relay, RPC, the fee floor and validation subscribers read the live pool,
    // and a held body is in the held set only.
    StartHost();
    const auto [loser, winner]{Conflict()};
    struct Observer : CValidationInterface {
        void TransactionAddedToMempool(const CTransactionRef &tx,
                                       std::shared_ptr<const std::vector<Coin>>,
                                       uint64_t) override {
            added.push_back(tx->GetHash());
        }
        std::vector<TxHash> added;
    };
    auto observer{std::make_shared<Observer>()};
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    m_node.validation_signals->RegisterSharedValidationInterface(observer);
    const size_t live{m_node.mempool->size()};
    const size_t usage{m_node.mempool->DynamicMemoryUsage()};
    const CFeeRate min_fee{m_node.mempool->GetMinFee()};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 7, winner).status == ss::BodyStatus::held);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    m_node.validation_signals->UnregisterSharedValidationInterface(observer);
    BOOST_CHECK(observer->added.empty());
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(m_node.mempool->FindHeld(PoolKey::Of(*winner)));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), live);
    BOOST_CHECK(!m_node.mempool->exists(winner->GetId()));
    BOOST_CHECK(!m_node.mempool->info(winner->GetId()).tx);
    for (const auto &info : m_node.mempool->infoAll()) {
        BOOST_CHECK(info.tx->GetId() != winner->GetId());
    }
    BOOST_CHECK(m_node.mempool->GetConflictTx(winner->vin[0].prevout)->GetId() ==
                loser->GetId());
    BOOST_CHECK_EQUAL(m_node.mempool->DynamicMemoryUsage(), usage);
    BOOST_CHECK(m_node.mempool->GetMinFee() == min_fee);
}

BOOST_AUTO_TEST_CASE(a_held_body_pays_only_the_static_relay_floor) {
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 200000)};
    const auto winner{admission_test::SignedSpend(wallet, {output}, 2, true, 4)};
    AdmitDirectly(loser);
    // Congest the mempool: trimming a body that pays more than the winner
    // raises its minimum fee above the winner's rate.
    const auto filler{admission_test::SignedSpend(
        wallet, {wallet.outputs[next_output++]}, 2, true, 100000)};
    AdmitDirectly(filler);
    {
        // One byte under the usage: the lowest-paying body goes, the filler.
        LOCK(m_node.mempool->cs);
        m_node.mempool->TrimToSize(m_node.mempool->DynamicMemoryUsage() - 1);
    }
    BOOST_REQUIRE(!InMempool(filler));
    BOOST_REQUIRE(InMempool(loser));
    const Amount winner_fee{output.amount - winner->GetValueOut()};
    BOOST_REQUIRE_GT(m_node.mempool->GetMinFee().GetFee(winner->GetTotalSize()), winner_fee);
    // Holding's floor is the minimum relay fee, so the winner is still held.
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
}

BOOST_AUTO_TEST_CASE(bad_signature_cannot_enter_or_set_a_mark) {
    StartHost();
    const auto [loser, good]{Conflict()};
    CMutableTransaction forged{*good};
    std::vector<uint8_t> script(forged.vin[0].scriptSig.begin(), forged.vin[0].scriptSig.end());
    script[script.size() / 2] ^= 1;
    forged.vin[0].scriptSig = CScript(script.begin(), script.end());
    const auto tx{MakeTransactionRef(std::move(forged))};
    const auto outcome{FetchAndOutcome(PEER_A, 7, tx)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::invalid);
    BOOST_CHECK(outcome.conflict_outpoints.empty());
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
}

BOOST_AUTO_TEST_CASE(fourth_body_is_refused_for_only_the_full_outpoint) {
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto free_output{wallet.outputs[next_output++]};
    const auto spend{[&](uint32_t salt) {
        return admission_test::SignedSpend(wallet, {output}, 2, true, salt);
    }};
    // Two outputs share the fee, so these salts differ by more than rounding.
    AdmitDirectly(spend(2));
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, spend(4)).status == ss::BodyStatus::held);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 2, spend(6)).status == ss::BodyStatus::held);
    // Over the count, and spending another outpoint it mustn't get marked.
    const auto over{admission_test::SignedSpend(wallet, {output, free_output}, 2, true, 8)};
    const auto outcome{FetchAndOutcome(PEER_A, 3, over)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::hold_limit);
    BOOST_REQUIRE_EQUAL(outcome.conflict_outpoints.size(), 1U);
    BOOST_CHECK(outcome.conflict_outpoints[0].txid == Bytes32(output.outpoint.GetTxId()));
    BOOST_CHECK_EQUAL(outcome.conflict_outpoints[0].index, output.outpoint.GetN());
    BOOST_CHECK(!InMempool(over));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 2);
    BOOST_CHECK_EQUAL(HostCounter("hold_limits"), 1);
    // The same body again takes no other place.
    BOOST_CHECK(FetchAndOutcome(PEER_A, 4, spend(4)).status == ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 2);
    BOOST_CHECK_EQUAL(HostCounter("hold_space_events"), 0);
}

BOOST_AUTO_TEST_CASE(a_spender_leaving_frees_its_place_with_a_room_event) {
    // §1.5 item 11, v5.35: a spender of a listed outpoint leaving the pool
    // answers an outpoint-limit hold_limit with HoldSpaceAvailable, and the
    // fourth body then fits. Another body leaving answers nothing.
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto free_output{wallet.outputs[next_output++]};
    const auto spend{[&](uint32_t salt) {
        return admission_test::SignedSpend(wallet, {output}, 2, true, salt);
    }};
    const auto first{spend(2)};
    AdmitDirectly(first);
    const auto bystander{NewTx()};
    AdmitDirectly(bystander);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, spend(4)).status == ss::BodyStatus::held);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 2, spend(6)).status == ss::BodyStatus::held);
    const auto over{admission_test::SignedSpend(wallet, {output, free_output}, 2, true, 8)};
    const auto refused{FetchAndOutcome(PEER_A, 3, over)};
    BOOST_REQUIRE(refused.refusal == ss::RefusalReason::hold_limit);
    const auto remove{[&](const CTransactionRef &tx) {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*tx, MemPoolRemovalReason::SIZELIMIT);
    }};
    remove(bystander);
    Settle();
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("hold_space_events"), 0);
    remove(first);
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("hold_space_events") == 1; }));
    // The fourth now fits: held, or in the mempool if the mempool's spender
    // was its only conflict there, and never both.
    BOOST_CHECK(FetchAndOutcome(PEER_A, 4, over).status != ss::BodyStatus::refused);
    BOOST_CHECK(InMempool(over) != (HostCounter("held_size") == 3));
}

BOOST_AUTO_TEST_CASE(a_conflict_gone_before_holding_means_ordinary_admission) {
    // Contract v5.16: if the conflict leaves between ordinary admission and the
    // holding set, ordinary admission decides, with no refusal for the race.
    StartHost();
    const auto [loser, body]{Conflict()};
    bool removed{false};
    before_hold = [&] {
        if (removed) return;
        removed = true;
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*loser, MemPoolRemovalReason::MANUAL);
    };
    const auto outcome{FetchAndOutcome(PEER_A, 1, body)};
    BOOST_CHECK(removed);
    BOOST_CHECK(outcome.status == ss::BodyStatus::admitted);
    BOOST_CHECK(InMempool(body));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
    BOOST_CHECK_EQUAL(Info()["diag"]["hold_conversions"].getInt<int64_t>(), 1);
}

BOOST_AUTO_TEST_CASE(a_conflict_held_only_is_still_a_holding_candidate) {
    // §1.5 item 11, entry: the map decides, with no ordinary attempt first. A
    // body whose only conflict is a held body is a holding candidate, though
    // the mempool part alone would take it.
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    AdmitDirectly(loser);
    const auto held{admission_test::SignedSpend(wallet, {output}, 2, true, 4)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, held).status == ss::BodyStatus::held);
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*loser, MemPoolRemovalReason::MANUAL);
    }
    const auto third{admission_test::SignedSpend(wallet, {output}, 2, true, 6)};
    BOOST_CHECK(FetchAndOutcome(PEER_B, 2, third).status == ss::BodyStatus::held);
    BOOST_CHECK(!InMempool(third));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 2);
}

BOOST_AUTO_TEST_CASE(over_the_donor_limit_is_budget_and_another_donor_delivers) {
    // H is then 16, and a donor's share 4.
    args.ForceSetArg("-snowstormmaxset", "64");
    StartHost();
    uint64_t id{1};
    for (int i{0}; i < 4; ++i) {
        const auto [loser, body]{Conflict()};
        BOOST_CHECK(FetchAndOutcome(PEER_A, id++, body).status == ss::BodyStatus::held);
    }
    const auto [loser, body]{Conflict()};
    const uint64_t refused{id++};
    const auto outcome{FetchAndOutcome(PEER_A, refused, body)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK(outcome.conflict_outpoints.empty());
    BOOST_CHECK(outcome.hold_scope == ss::HoldScope::donor);
    // The core backs off only this donor, so another may deliver it at once.
    BOOST_CHECK(FetchAndOutcome(PEER_B, id++, body).status == ss::BodyStatus::held);
}

namespace {
//! Times of the space events the core was given.
std::vector<snowstorm::Time> SpaceEventTimes(FakeState &state) {
    std::lock_guard lock{state.mutex};
    std::vector<snowstorm::Time> out;
    for (size_t i{0}; i < state.events.size(); ++i) {
        if (std::holds_alternative<ss::HoldSpaceAvailable>(state.events[i])) {
            out.push_back(state.times[i]);
        }
    }
    return out;
}
std::optional<snowstorm::Time> OutcomeTime(FakeState &state, uint64_t fetch_id) {
    std::lock_guard lock{state.mutex};
    for (size_t i{0}; i < state.events.size(); ++i) {
        if (const auto *o{std::get_if<ss::BodyOutcome>(&state.events[i])};
            o && o->fetch_id == fetch_id) {
            return state.times[i];
        }
    }
    return std::nullopt;
}
} // namespace

BOOST_AUTO_TEST_CASE(space_event_waits_for_room_at_the_refusing_limit) {
    // Contract v5.15, §1.5 item 11 and the daemon's space-event conformance case:
    // with a hold_budget outstanding and its limit still full, no space event
    // comes however long it waits, and once the limit has room one comes within
    // a second. A clock alone isn't room.
    args.ForceSetArg("-snowstormholdperdonor", "1");
    StartHost();
    const auto [first_loser, first]{Conflict()};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, first).status == ss::BodyStatus::held);
    const auto [second_loser, second]{Conflict()};
    const auto refused{FetchAndOutcome(PEER_A, 2, second)};
    BOOST_CHECK(refused.refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK(refused.hold_scope == ss::HoldScope::donor);
    // The donor's count stays full.
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("hold_space_events"), 0);
    BOOST_CHECK(SpaceEventTimes(*state).empty());
    // The donor's held body leaves holding: its count has room.
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*first_loser, MemPoolRemovalReason::MANUAL);
    }
    AdmitDirectly(first);
    BOOST_REQUIRE(MempoolReaches([&] { return HostCounter("held_size") == 0; }));
    const auto left_at{state->now};
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::HoldSpaceAvailable>(event)) return true;
        }
        return false;
    }));
    const auto times{SpaceEventTimes(*state)};
    BOOST_REQUIRE_EQUAL(times.size(), 1U);
    BOOST_CHECK_LE(times[0] - left_at, 1500000);
}

BOOST_AUTO_TEST_CASE(space_event_waits_for_a_bucket_to_refill_to_the_charge) {
    // A donor's bucket holds a second's worth, here 2 units. A body's ancestry
    // steps, its lookups of itself and its inputs' spenders, take the bucket,
    // and its 2 inputs at the relay floor then need a full one: refused at once.
    args.ForceSetArg("-snowstormholdbudgetrate", "16");
    args.ForceSetArg("-snowstormholdperdonor", "64");
    args.ForceSetArg("-snowstormmaxset", "4096");
    StartHost();
    uint64_t id{1};
    std::optional<uint64_t> refused;
    for (int i{0}; i < 24 && !refused; ++i, ++id) {
        const auto contested{wallet.outputs[next_output++]};
        const auto other{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {contested}, 2, true, 2));
        const auto body{admission_test::SignedSpend(wallet, {contested, other}, 2, true, 4)};
        const auto outcome{FetchAndOutcome(PEER_A, id, body)};
        if (outcome.status == ss::BodyStatus::refused) {
            BOOST_REQUIRE(outcome.refusal == ss::RefusalReason::hold_budget);
            BOOST_CHECK(outcome.hold_scope == ss::HoldScope::donor);
            refused = id;
        }
    }
    BOOST_REQUIRE(refused);
    const auto refused_at{*OutcomeTime(*state, *refused)};
    const int64_t room_at{HostCounter("hold_bucket_room_at")};
    BOOST_CHECK_GT(room_at, refused_at);
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::HoldSpaceAvailable>(event)) return true;
        }
        return false;
    }));
    // Not before the bucket has the charge, and soon after.
    const auto times{SpaceEventTimes(*state)};
    BOOST_CHECK_GE(times[0], room_at);
    BOOST_CHECK_LE(times[0] - room_at, 1500000);
}

int64_t Diag(UniValue info, const std::string &name) {
    return info["diag"][name].getInt<int64_t>();
}

BOOST_AUTO_TEST_CASE(a_long_ancestry_runs_in_paid_steps_and_waits_for_its_bucket) {
    // §1.5 item 11, steps: a donor's bucket of 10 units pays for ten bodies
    // walked a step, and the body waits for it to refill with its progress kept.
    args.ForceSetArg("-snowstormholdbudgetrate", "80");
    args.ForceSetArg("-snowstormfetchtimeoutms", "60000");
    StartHost();
    auto top{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 1, true, 2)};
    AdmitDirectly(top);
    for (int n{0}; n < 30; ++n) {
        top = admission_test::SignedChild(wallet, top, 0, true, 2);
        AdmitDirectly(top);
    }
    const auto loser{admission_test::SignedChild(wallet, top, 0, true, 2)};
    const auto winner{admission_test::SignedChild(wallet, top, 0, true, 4)};
    AdmitDirectly(loser);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    const UniValue info{Info()};
    // 32 walked and a few lookups: four steps or more, and at least two waits.
    BOOST_CHECK_GE(Diag(info, "hold_steps"), 4);
    BOOST_CHECK_GE(Diag(info, "hold_budget_waits"), 2);
    BOOST_CHECK_EQUAL(Diag(info, "hold_progress"), 0);
}

BOOST_AUTO_TEST_CASE(a_wait_past_its_deadline_is_hold_budget_and_keeps_its_progress) {
    // §1.5 item 11, steps: the deadline's hold_budget doesn't end the progress,
    // and a refetch resumes from it.
    args.ForceSetArg("-snowstormholdbudgetrate", "80");
    args.ForceSetArg("-snowstormfetchtimeoutms", "100");
    StartHost();
    auto top{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 1, true, 2)};
    AdmitDirectly(top);
    for (int n{0}; n < 30; ++n) {
        top = admission_test::SignedChild(wallet, top, 0, true, 2);
        AdmitDirectly(top);
    }
    const auto loser{admission_test::SignedChild(wallet, top, 0, true, 2)};
    const auto winner{admission_test::SignedChild(wallet, top, 0, true, 4)};
    AdmitDirectly(loser);
    const auto first{FetchAndOutcome(PEER_A, 1, winner)};
    BOOST_CHECK(first.status == ss::BodyStatus::refused);
    BOOST_CHECK(first.refusal == ss::RefusalReason::hold_budget);
    UniValue info{Info()};
    BOOST_CHECK_EQUAL(Diag(info, "hold_progress"), 1);
    const int64_t steps{Diag(info, "hold_steps")};
    BOOST_CHECK_GE(steps, 1);
    // Each refetch carries it on from where it stopped, until it's held.
    uint64_t id{2};
    ss::BodyOutcome outcome{first};
    for (; id < 400 && outcome.status != ss::BodyStatus::held; ++id) {
        UninterruptibleSleep(std::chrono::milliseconds{50});
        outcome = FetchAndOutcome(PEER_A, id, winner);
    }
    BOOST_CHECK(outcome.status == ss::BodyStatus::held);
    info = Info();
    BOOST_CHECK_EQUAL(Diag(info, "hold_progress"), 0);
    // About 34 units of work, done once over many refetches, not again for each.
    BOOST_CHECK_GT(id, 4U);
    BOOST_CHECK_LE(Diag(info, "hold_step_units"), 50);
}

/** A mempool chain under a fresh output, and two spends of its top output. */
struct LongCandidate {
    CTransactionRef root, loser, winner;
};
/** The chain of `length` and the loser admitted; the winner a holding candidate. */
LongCandidate MakeLongCandidate(OrderSetup &setup, int length) {
    LongCandidate made;
    made.root = admission_test::SignedSpend(
        setup.wallet, {setup.wallet.outputs[setup.next_output++]}, 1, true, 2);
    setup.AdmitDirectly(made.root);
    auto top{made.root};
    for (int n{0}; n < length; ++n) {
        top = admission_test::SignedChild(setup.wallet, top, 0, true, 2);
        setup.AdmitDirectly(top);
    }
    made.loser = admission_test::SignedChild(setup.wallet, top, 0, true, 2);
    setup.AdmitDirectly(made.loser);
    made.winner = admission_test::SignedChild(setup.wallet, top, 0, true, 4);
    return made;
}

/**
 * Fill the mempool part, then holding past its 1/8 with `first_held` first,
 * and set the pool to what both parts use: a step's growth then has no room.
 * Returns the pool's limit before, for the caller to restore.
 */
int64_t FillForHoldingRoom(OrderSetup &setup, uint32_t salt,
                           const std::vector<CTransactionRef> &first_held = {}) {
    for (int i{0}; i < 10; ++i) {
        setup.AdmitDirectly(admission_test::SignedSpend(
            setup.wallet, {setup.wallet.outputs[setup.next_output++]}, 250, true, salt + i));
    }
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(setup.m_node.mempool->cs,
                                 return setup.m_node.mempool->DynamicMemoryUsage()));
    }};
    int64_t held_usage{0};
    uint32_t held{0};
    for (const auto &tx : first_held) {
        BOOST_REQUIRE(setup.FetchAndOutcome(OrderSetup::PEER_A, 500 + held, tx).status ==
                      ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*tx));
        ++held;
    }
    while (held_usage < mempool_usage() / 7 + 20000) {
        const auto output{setup.wallet.outputs[setup.next_output++]};
        setup.AdmitDirectly(admission_test::SignedSpend(setup.wallet, {output}, 2, true, 2));
        const auto body{admission_test::SignedSpend(setup.wallet, {output}, 250, true,
                                                    salt + 100000 + 1000 * held)};
        BOOST_REQUIRE(setup.FetchAndOutcome(OrderSetup::PEER_A, 500 + held, body).status ==
                      ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    auto &limit{const_cast<int64_t &>(setup.m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    return before;
}

/** Send a body whose step finds no room, and wait until `waits` are waiting. */
bool SendToWait(OrderSetup &setup, const CTransactionRef &tx, uint64_t fetch_id, int64_t waits) {
    setup.Fetch(OrderSetup::PEER_A, setup.ShortIdOf(tx), fetch_id);
    setup.SendBody(OrderSetup::PEER_A, fetch_id, tx);
    return setup.MempoolReaches([&] { return setup.RoomDiag("hold_space_waits") >= waits; });
}

/** Wait for the first space wake, within `limit`. */
bool WokeWithin(OrderSetup &setup, std::chrono::seconds limit) {
    const auto deadline{std::chrono::steady_clock::now() + limit};
    while (std::chrono::steady_clock::now() < deadline) {
        if (setup.RoomDiag("hold_space_wakes") >= 1) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return false;
}

void RestoreLimit(OrderSetup &setup, int64_t before) {
    const_cast<int64_t &>(setup.m_node.mempool->m_opts.max_size_bytes) = before;
}

BOOST_AUTO_TEST_CASE(a_body_waiting_for_holdings_room_wakes_when_a_held_body_leaves) {
    // A held body leaving frees holding's room: its mempool parent leaves and
    // takes it, and the room is counted once it has gone.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "20000");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    const auto parent{NewTx(1)};
    AdmitDirectly(parent);
    AdmitDirectly(admission_test::SignedChild(wallet, parent, 0, true, 30));
    const auto held{admission_test::SignedSpend(
        wallet, {{COutPoint(parent->GetId(), 0), parent->vout[0].nValue}}, 250, true, 600000)};
    const int64_t before{FillForHoldingRoom(*this, 300000, {held})};
    const bool waited{SendToWait(*this, candidate.winner, 1000, 1)};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*parent, MemPoolRemovalReason::SIZELIMIT);
    }
    const bool woke{WokeWithin(*this, std::chrono::seconds{8})};
    RestoreLimit(*this, before);
    BOOST_REQUIRE(waited);
    BOOST_CHECK(!WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held).has_value()));
    BOOST_CHECK(woke);
}

BOOST_AUTO_TEST_CASE(a_body_waiting_for_holdings_room_wakes_when_a_held_body_is_named) {
    // A held body named HeldEvictable is evicted first: room to make.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "20000");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    const auto [first, held]{Conflict()};
    const int64_t before{FillForHoldingRoom(*this, 300000, {held})};
    const bool waited{SendToWait(*this, candidate.winner, 1000, 1)};
    NameHeld(held);
    const bool woke{WokeWithin(*this, std::chrono::seconds{8})};
    RestoreLimit(*this, before);
    BOOST_REQUIRE(waited);
    BOOST_CHECK(woke);
}

BOOST_AUTO_TEST_CASE(a_body_waiting_for_holdings_room_wakes_when_a_freeze_makes_losers) {
    // A freeze whose batch has held losers makes them evicted first.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "20000");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    const auto [first, held]{Conflict()};
    const int64_t before{FillForHoldingRoom(*this, 300000, {held})};
    const bool waited{SendToWait(*this, candidate.winner, 1000, 1)};
    Freeze({first});
    const bool woke{WokeWithin(*this, std::chrono::seconds{8})};
    RestoreLimit(*this, before);
    BOOST_REQUIRE(waited);
    BOOST_CHECK(woke);
}

BOOST_AUTO_TEST_CASE(room_for_one_waiter_wakes_only_the_smallest) {
    // Room past the limit for the smallest waiter's need, and not for both,
    // wakes that one: not every waiter at once.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "20000");
    StartHost();
    const auto one{MakeLongCandidate(*this, 40)};
    const auto two{MakeLongCandidate(*this, 40)};
    const auto tiny{NewTx(3)};
    AdmitDirectly(tiny);
    const int64_t before{FillForHoldingRoom(*this, 300000)};
    const bool waited{SendToWait(*this, one.winner, 1000, 1) &&
                      SendToWait(*this, two.winner, 1001, 2)};
    Settle();
    const int64_t smallest{RoomDiag("hold_space_need_min")};
    const int64_t largest{RoomDiag("hold_space_need_max")};
    // Holding is over by the last waiter's need, the largest. With the tiny
    // body gone it has room for the smallest and half the largest.
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    limit += largest + smallest + largest / 2 - EntryUsage({tiny});
    // The woken waiter's steps wait until the count is read: what they do
    // with the room is other events, and this one is the fall's alone.
    std::atomic<bool> gate{true};
    before_hold = [&] {
        while (gate.load()) std::this_thread::sleep_for(std::chrono::milliseconds{5});
    };
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*tiny, MemPoolRemovalReason::SIZELIMIT);
    }
    const bool woke{WokeWithin(*this, std::chrono::seconds{8})};
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    Settle();
    const int64_t wakes{RoomDiag("hold_space_wakes")};
    gate.store(false);
    RestoreLimit(*this, before);
    BOOST_REQUIRE(waited);
    BOOST_REQUIRE_GT(smallest, 0);
    BOOST_CHECK(woke);
    BOOST_CHECK_EQUAL(wakes, 1);
}

BOOST_AUTO_TEST_CASE(room_short_of_a_refused_need_is_no_space_event) {
    // A body refused for holding's room needs its overrun back: less room
    // than that is no event for it.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "1500");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    const auto tiny{NewTx(3)};
    AdmitDirectly(tiny);
    const int64_t before{FillForHoldingRoom(*this, 400000)};
    const auto outcome{FetchAndOutcome(PEER_A, 1000, candidate.winner)};
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::hold_budget);
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    Settle();
    const int64_t need{RoomDiag("hold_refused_need")};
    const size_t events_before{SpaceEventTimes(*state).size()};
    // Room past the limit of half the need.
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    limit += need + need / 2 - EntryUsage({tiny});
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*tiny, MemPoolRemovalReason::SIZELIMIT);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    Settle();
    const size_t events_after{SpaceEventTimes(*state).size()};
    RestoreLimit(*this, before);
    BOOST_REQUIRE_GT(need, 0);
    BOOST_CHECK_EQUAL(events_after, events_before);
}

BOOST_AUTO_TEST_CASE(a_step_that_overfills_holding_waits_then_is_hold_budget_node) {
    // §1.5 item 11, when they don't fit: a walk set, set nodes or a chunk's
    // progress that overfills holding's room makes room as a held body does,
    // and with none to make the body waits, keeping its progress, and at its
    // deadline is answered hold_budget with node scope.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormfetchtimeoutms", "1000");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    // A pool so small that holding's room is a few hundred bytes, far less
    // than a walk of 40 bodies.
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = 2000;
    const auto outcome{FetchAndOutcome(PEER_A, 1, candidate.winner)};
    limit = before;
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK(outcome.hold_scope == ss::HoldScope::node);
    UniValue info{Info()};
    BOOST_CHECK_EQUAL(Diag(info, "hold_progress"), 1);
    // It waited for holding's room, not a bucket, and with no room event
    // never tried again before its deadline.
    BOOST_CHECK_GE(Diag(info, "hold_space_waits"), 1);
    BOOST_CHECK_EQUAL(Diag(info, "hold_space_wakes"), 0);
    // It stopped well short of the walk.
    BOOST_CHECK_LT(Diag(info, "hold_step_units"), 40);
}

BOOST_AUTO_TEST_CASE(a_body_waiting_for_holdings_room_wakes_when_the_mempool_frees_some) {
    // §1.5 item 11: a fall in the mempool part's use is a room event, and a
    // body waiting for holding's room tries again at once.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "20000");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    std::vector<CTransactionRef> fill;
    for (int i{0}; i < 10; ++i) {
        fill.push_back(admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 250,
                                                   true, 300000 + i));
        AdmitDirectly(fill.back());
    }
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()));
    }};
    // Holding past its 1/8, so a step's growth has no room of its own.
    int64_t held_usage{0};
    uint32_t held{0};
    while (held_usage < mempool_usage() / 7 + 20000) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto body{
            admission_test::SignedSpend(wallet, {output}, 250, true, 500000 + 1000 * held)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + held, body).status == ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    // A pool the size of what both parts use.
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    Fetch(PEER_A, ShortIdOf(candidate.winner), 1000);
    SendBody(PEER_A, 1000, candidate.winner);
    const bool waited{MempoolReaches([&] { return RoomDiag("hold_space_waits") >= 1; })};
    const auto waited_at{std::chrono::steady_clock::now()};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        for (const auto &tx : fill) {
            m_node.mempool->removeRecursive(*tx, MemPoolRemovalReason::SIZELIMIT);
        }
    }
    const bool woke{MempoolReaches([&] { return RoomDiag("hold_space_wakes") >= 1; })};
    const auto woke_after{std::chrono::steady_clock::now() - waited_at};
    limit = before;
    BOOST_REQUIRE(waited);
    BOOST_CHECK(woke);
    // Well before the 20 s deadline.
    BOOST_CHECK(woke_after < std::chrono::seconds{10});
}

BOOST_AUTO_TEST_CASE(a_body_refused_for_holdings_room_hears_when_the_mempool_frees_some) {
    // A body answered hold_budget with node scope for holding's room hears of
    // room when the mempool part's use falls, as one waiting here wakes.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormfetchtimeoutms", "1500");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 40)};
    std::vector<CTransactionRef> fill;
    for (int i{0}; i < 10; ++i) {
        fill.push_back(admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 250,
                                                   true, 400000 + i));
        AdmitDirectly(fill.back());
    }
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()));
    }};
    int64_t held_usage{0};
    uint32_t held{0};
    while (held_usage < mempool_usage() / 7 + 20000) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto body{
            admission_test::SignedSpend(wallet, {output}, 250, true, 600000 + 1000 * held)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + held, body).status == ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    const auto outcome{FetchAndOutcome(PEER_A, 1000, candidate.winner)};
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK(outcome.hold_scope == ss::HoldScope::node);
    // Nothing else frees room meanwhile.
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    Settle();
    const size_t events_before{SpaceEventTimes(*state).size()};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        for (const auto &tx : fill) {
            m_node.mempool->removeRecursive(*tx, MemPoolRemovalReason::SIZELIMIT);
        }
    }
    const bool heard{state->WaitFor([&] {
        size_t events{0};
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::HoldSpaceAvailable>(event)) ++events;
        }
        return events > events_before;
    })};
    limit = before;
    BOOST_CHECK(heard);
}

BOOST_AUTO_TEST_CASE(a_walk_set_is_kept_while_its_held_body_uses_it) {
    // §1.5 item 11, walk sets: steps of four units end the walk well before the
    // commit, and the set stays for the held body, then for nothing else.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 10)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, candidate.winner).status == ss::BodyStatus::held);
    const UniValue info{Info()};
    BOOST_CHECK_GE(Diag(info, "hold_steps"), 4);
    BOOST_CHECK_EQUAL(Diag(info, "hold_budget_waits"), 0);
    BOOST_CHECK_EQUAL(Diag(info, "hold_progress"), 0);
    BOOST_CHECK_EQUAL(Diag(info, "hold_walk_sets"), 1);
}

BOOST_AUTO_TEST_CASE(a_body_entering_the_mempool_between_steps_is_not_also_held) {
    // §1.5 item 11, commit: a body the mempool took between steps was admitted,
    // and one key is never in both parts of the pool.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 10)};
    int calls{0};
    bool entered{false};
    before_hold = [&] {
        if (++calls != 3) return;
        LOCK(cs_main);
        {
            LOCK(m_node.mempool->cs);
            m_node.mempool->removeRecursive(*candidate.loser, MemPoolRemovalReason::MANUAL);
        }
        entered = m_node.chainman->ProcessTransaction(candidate.winner).m_result_type ==
                  MempoolAcceptResult::ResultType::VALID;
    };
    const auto outcome{FetchAndOutcome(PEER_A, 1, candidate.winner)};
    BOOST_REQUIRE(entered);
    BOOST_CHECK(outcome.status == ss::BodyStatus::admitted);
    BOOST_CHECK(InMempool(candidate.winner));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
}

BOOST_AUTO_TEST_CASE(a_parent_gone_at_commit_is_not_held) {
    // §1.5 item 11, commit: its chain leaves between steps, so the parent the
    // steps read is gone, and with it the conflict.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    args.ForceSetArg("-snowstormfetchtimeoutms", "200");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 10)};
    int calls{0};
    before_hold = [&] {
        if (++calls != 3) return;
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*candidate.root, MemPoolRemovalReason::MANUAL);
    };
    const auto outcome{FetchAndOutcome(PEER_A, 1, candidate.winner)};
    BOOST_CHECK_GE(calls, 3);
    BOOST_CHECK(outcome.status != ss::BodyStatus::held);
    BOOST_CHECK(!InMempool(candidate.winner));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
}

BOOST_AUTO_TEST_CASE(a_full_set_keeps_the_progress_of_a_body_it_refuses) {
    // §1.5 item 11, progress: a refusal for room isn't for the tip, since an
    // eviction or a drop can make room, so the progress stays.
    args.ForceSetArg("-snowstormmaxset", "64");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    args.ForceSetArg("-snowstormholdstepunits", "4");
    StartHost();
    // H is 16, each held body bidding more than the candidate will.
    for (uint32_t i{0}; i < 16; ++i) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto rich{admission_test::SignedSpend(wallet, {output}, 2, true, 1000 + 2 * i)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + i, rich).status == ss::BodyStatus::held);
    }
    const auto candidate{MakeLongCandidate(*this, 10)};
    const auto refused{FetchAndOutcome(PEER_A, 100, candidate.winner)};
    BOOST_CHECK(refused.refusal == ss::RefusalReason::hold_limit);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 16);
    BOOST_CHECK_EQUAL(Diag(Info(), "hold_progress"), 1);
}

BOOST_AUTO_TEST_CASE(a_freeze_during_a_step_is_a_frozen_conflict_at_commit) {
    // §1.5 item 11, commit: the owner can record a freeze while a step runs,
    // and the last check before insertion sees it.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 10)};
    CMutableTransaction rival_tx{*candidate.winner};
    rival_tx.nLockTime = 1;
    const auto rival{MakeTransactionRef(std::move(rival_tx))};
    int steps{0};
    before_hold = [&] { ++steps; };
    bool frozen{false};
    at_commit = [&] {
        if (frozen) return;
        frozen = true;
        Freeze({rival});
    };
    const auto outcome{FetchAndOutcome(PEER_A, 1, candidate.winner)};
    BOOST_CHECK(frozen);
    BOOST_CHECK_GE(steps, 4);
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::frozen_conflict);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
}

BOOST_AUTO_TEST_CASE(a_tip_between_steps_drops_the_progress) {
    // §1.5 item 11, commit: progress is for its token's tip, and a step after
    // a tip change ends it.
    args.ForceSetArg("-snowstormholdstepunits", "4");
    StartHost();
    const auto candidate{MakeLongCandidate(*this, 10)};
    int calls{0};
    before_hold = [&] {
        if (++calls == 3) CreateAndProcessBlock({}, wallet.script_pub_key);
    };
    Fetch(PEER_A, ShortIdOf(candidate.winner), 1);
    SendBody(PEER_A, 1, candidate.winner);
    BOOST_REQUIRE(OutcomeArrives(1));
    Settle();
    BOOST_CHECK_GE(calls, 3);
    BOOST_CHECK(state->Outcomes(1).at(0).status != ss::BodyStatus::held);
    BOOST_CHECK(MempoolReaches([&] { return Diag(Info(), "hold_progress") == 0; }));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return !host->FindHeld(*candidate.winner)));
}

BOOST_AUTO_TEST_CASE(space_event_waits_for_a_deadline_refusals_parent) {
    // A child refused at its waiting deadline has room when a parent it waited
    // for becomes tracked.
    args.ForceSetArg("-snowstormfetchtimeoutms", "200");
    StartHost();
    const auto parent{NewTx()};
    const auto child{admission_test::SignedChild(wallet, parent, 0, true)};
    Fetch(PEER_A, ShortIdOf(child), 1);
    SendBody(PEER_A, 1, child);
    BOOST_REQUIRE(OutcomeArrives(1));
    BOOST_CHECK(state->Outcomes(1)[0].refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK_EQUAL(HostCounter("wait_refused_deadline"), 1);
    // An unrelated body becoming tracked isn't room.
    AdmitDirectly(NewTx());
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("hold_space_events"), 0);
    AdmitDirectly(parent);
    BOOST_REQUIRE(MempoolReaches([&] { return AdmittedPosition(parent).has_value(); }));
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::HoldSpaceAvailable>(event)) return true;
        }
        return false;
    }));
    const auto tracked_position{*AdmittedPosition(parent)};
    const auto tracked_at{[&] {
        std::lock_guard lock{state->mutex};
        return state->times[tracked_position];
    }()};
    BOOST_CHECK_LE(SpaceEventTimes(*state)[0] - tracked_at, 1500000);
}

BOOST_AUTO_TEST_CASE(space_event_waits_for_a_place_in_the_waiting_set) {
    args.ForceSetArg("-snowstormwaitcap", "1");
    args.ForceSetArg("-snowstormwaitshare", "0");
    args.ForceSetArg("-snowstormfetchtimeoutms", "60000");
    StartHost();
    const auto parent{NewTx()};
    const auto child{admission_test::SignedChild(wallet, parent, 0, true)};
    Fetch(PEER_A, ShortIdOf(child), 1);
    SendBody(PEER_A, 1, child);
    for (int i{0}; i < 200 && FetchCounter("waiting_for_parent") < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    const auto other_parent{NewTx()};
    const auto other{admission_test::SignedChild(wallet, other_parent, 0, true)};
    Fetch(PEER_B, ShortIdOf(other), 2);
    SendBody(PEER_B, 2, other);
    BOOST_REQUIRE(OutcomeArrives(2));
    BOOST_CHECK(state->Outcomes(2)[0].refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK(state->Outcomes(2)[0].hold_scope == ss::HoldScope::node);
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("hold_space_events"), 0);
    // The first child's parent arrives, and its place frees.
    AdmitDirectly(parent);
    BOOST_REQUIRE(OutcomeArrives(1));
    const auto freed_at{*OutcomeTime(*state, 1)};
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &event : state->events) {
            if (std::holds_alternative<ss::HoldSpaceAvailable>(event)) return true;
        }
        return false;
    }));
    BOOST_CHECK_LE(SpaceEventTimes(*state)[0] - freed_at, 1500000);
}

BOOST_AUTO_TEST_CASE(child_of_a_held_body_is_held) {
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto [loser, parent]{Conflict()};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, parent).status == ss::BodyStatus::held);
    const auto child{admission_test::SignedChild(wallet, parent, 0, true)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 2, child).status == ss::BodyStatus::held);
    BOOST_CHECK(!InMempool(child));
    BOOST_CHECK_LT(*AdmittedPosition(parent), *AdmittedPosition(child));
    // §1.5 item 11: there is no depth limit under a held parent.
    CTransactionRef tail{child};
    for (uint32_t i{0}; i < 8; ++i) {
        tail = admission_test::SignedChild(wallet, tail, 0, true);
        BOOST_CHECK(FetchAndOutcome(i % 2 ? PEER_A : PEER_B, 3 + i, tail).status ==
                    ss::BodyStatus::held);
    }
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 10);
    // Each commit protects its held ancestors through the ancestry set it
    // paid for, with no walk of the held chain under the consensus locks.
    BOOST_CHECK_EQUAL(RoomDiag("held_ancestor_visits"), 0);
}

BOOST_AUTO_TEST_CASE(a_held_body_over_a_long_mempool_chain_is_held) {
    // §1.5 item 11: the walk of a mempool parent's ancestry has no cap and
    // never refuses. It costs a unit per ancestor, paid from the buckets.
    args.ForceSetArg("-snowstormholdbudgetrate", "1000000");
    StartHost();
    CTransactionRef tail{NewTx()};
    AdmitDirectly(tail);
    for (int i{0}; i < 1100; ++i) {
        tail = admission_test::SignedChild(wallet, tail, 0, true);
        AdmitDirectly(tail);
    }
    const auto output{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
    const auto body{admission_test::SignedSpend(
        wallet, {output, {COutPoint(tail->GetId(), 0), tail->vout[0].nValue}}, 2, true, 500000)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, body).status == ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
}

BOOST_AUTO_TEST_CASE(child_spending_a_coin_its_held_parent_spends_is_refused) {
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    const auto parent{admission_test::SignedSpend(wallet, {output}, 2, true, 4)};
    AdmitDirectly(loser);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, parent).status == ss::BodyStatus::held);
    const admission_test::SpendableOutput parent_out{COutPoint(parent->GetId(), 0),
                                                     parent->vout[0].nValue};
    const auto child{admission_test::SignedSpend(wallet, {parent_out, output}, 2, true, 6)};
    BOOST_CHECK(FetchAndOutcome(PEER_B, 2, child).status != ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
}

BOOST_AUTO_TEST_CASE(child_of_two_conflicting_held_parents_is_refused) {
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    const auto one{admission_test::SignedSpend(wallet, {output}, 2, true, 4)};
    const auto two{admission_test::SignedSpend(wallet, {output}, 2, true, 6)};
    AdmitDirectly(loser);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, one).status == ss::BodyStatus::held);
    BOOST_CHECK(FetchAndOutcome(PEER_B, 2, two).status == ss::BodyStatus::held);
    const auto child{admission_test::SignedSpend(
        wallet,
        {admission_test::SpendableOutput{COutPoint(one->GetId(), 0), one->vout[0].nValue},
         admission_test::SpendableOutput{COutPoint(two->GetId(), 0), two->vout[0].nValue}},
        2, true, 8)};
    BOOST_CHECK(FetchAndOutcome(PEER_A + 2, 3, child).status != ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 2);
}

BOOST_AUTO_TEST_CASE(a_mempool_ancestor_leaving_takes_its_held_descendants) {
    // §1.5 item 11: an ancestry member that left can't stay in a set, where no
    // lookup would find its conflicts. Held P is a child of mempool M, and held
    // X spends a coin M spends. When M is evicted, a child of P and X must not
    // be held, as no state has M's and X's spends together.
    StartHost();
    const auto coin{wallet.outputs[next_output++]};
    const auto m{admission_test::SignedSpend(wallet, {coin}, 2, true, 2)};
    AdmitDirectly(m);
    const auto x{admission_test::SignedSpend(wallet, {coin}, 2, true, 4)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, x).status == ss::BodyStatus::held);
    const auto other{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {other}, 2, true, 2));
    const auto p{admission_test::SignedSpend(
        wallet, {admission_test::SpendableOutput{COutPoint(m->GetId(), 0), m->vout[0].nValue}, other},
        2, true, 6)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, p).status == ss::BodyStatus::held);
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 2);
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*m, MemPoolRemovalReason::SIZELIMIT);
    }
    // P goes with M.
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("held_size") == 1; }));
    const auto c{admission_test::SignedSpend(
        wallet,
        {admission_test::SpendableOutput{COutPoint(p->GetId(), 0), p->vout[0].nValue},
         admission_test::SpendableOutput{COutPoint(x->GetId(), 0), x->vout[0].nValue}},
        2, true, 8)};
    BOOST_CHECK(FetchAndOutcome(PEER_B, 3, c).status != ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
}

BOOST_AUTO_TEST_CASE(a_mempool_clear_takes_held_bodies_over_live_parents) {
    // Held X has no live parent and stays. Held P is a child of mempool M, and
    // held Q a child of P: both go when the live pool is cleared.
    StartHost();
    const auto coin{wallet.outputs[next_output++]};
    const auto m{admission_test::SignedSpend(wallet, {coin}, 2, true, 2)};
    AdmitDirectly(m);
    const auto x{admission_test::SignedSpend(wallet, {coin}, 2, true, 4)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, x).status == ss::BodyStatus::held);
    const auto other{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {other}, 2, true, 2));
    const auto p{admission_test::SignedSpend(
        wallet, {admission_test::SpendableOutput{COutPoint(m->GetId(), 0), m->vout[0].nValue}, other},
        2, true, 6)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, p).status == ss::BodyStatus::held);
    const auto q{admission_test::SignedSpend(
        wallet, {admission_test::SpendableOutput{COutPoint(p->GetId(), 0), p->vout[0].nValue}},
        2, true, 8)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 3, q).status == ss::BodyStatus::held);
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 3);
    m_node.mempool->clear();
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("held_size") == 1; }));
    LOCK(m_node.mempool->cs);
    BOOST_CHECK_EQUAL(m_node.mempool->HeldCount(), 1U);
    BOOST_CHECK_EQUAL(m_node.mempool->FindHeldByTxId(x->GetId()).size(), 1U);
}

BOOST_AUTO_TEST_CASE(a_deeper_mempool_ancestor_leaving_takes_its_held_descendants) {
    // As above, with M a grandparent: P's mempool parent M2 leaves with M, and
    // P with M2.
    StartHost();
    const auto coin{wallet.outputs[next_output++]};
    const auto m{admission_test::SignedSpend(wallet, {coin}, 2, true, 2)};
    AdmitDirectly(m);
    const auto m2{admission_test::SignedChild(wallet, m, 0, true, 2)};
    AdmitDirectly(m2);
    const auto x{admission_test::SignedSpend(wallet, {coin}, 2, true, 4)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, x).status == ss::BodyStatus::held);
    const auto other{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {other}, 2, true, 2));
    const auto p{admission_test::SignedSpend(
        wallet,
        {admission_test::SpendableOutput{COutPoint(m2->GetId(), 0), m2->vout[0].nValue}, other},
        2, true, 6)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, p).status == ss::BodyStatus::held);
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 2);
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*m, MemPoolRemovalReason::SIZELIMIT);
    }
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("held_size") == 1; }));
    const auto c{admission_test::SignedSpend(
        wallet,
        {admission_test::SpendableOutput{COutPoint(p->GetId(), 0), p->vout[0].nValue},
         admission_test::SpendableOutput{COutPoint(x->GetId(), 0), x->vout[0].nValue}},
        2, true, 8)};
    BOOST_CHECK(FetchAndOutcome(PEER_B, 3, c).status != ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
}

BOOST_AUTO_TEST_CASE(child_spending_what_its_held_parent_builds_on_is_refused) {
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto base{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    AdmitDirectly(base);
    const auto loser{admission_test::SignedChild(wallet, base, 0, true, 2)};
    AdmitDirectly(loser);
    const auto parent{admission_test::SignedChild(wallet, base, 0, true, 4)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, parent).status == ss::BodyStatus::held);
    // Entering would replace `base`, which its own held parent spends.
    const admission_test::SpendableOutput parent_out{COutPoint(parent->GetId(), 0),
                                                     parent->vout[0].nValue};
    const auto child{admission_test::SignedSpend(wallet, {parent_out, output}, 2, true, 6)};
    BOOST_CHECK(FetchAndOutcome(PEER_B, 2, child).status != ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);
}

BOOST_AUTO_TEST_CASE(winner_moved_into_a_full_mempool_stays_there) {
    // A frozen winner is spared by the trim after it moves in, so it
    // stays in the mempool however full.
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    const auto winner{admission_test::SignedSpend(wallet, {output}, 2, true, 0)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> bystanders;
    for (int i{0}; i < 20; ++i) {
        bystanders.push_back(admission_test::SignedSpend(
            wallet, {wallet.outputs[next_output++]}, 2, true, 40));
        AdmitDirectly(bystanders.back());
    }
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    // The mempool takes its limit at construction, and only a full one gets here.
    // Swapping loser for winner frees about 1 KB; the winner pays least, so it
    // would go first.
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()) - 4000;
    Freeze({winner});
    const bool settled{MempoolReaches([&] {
        return HostCounter("winners_moved") + HostCounter("winners_stay_held") +
                   HostCounter("winners_trimmed") >
               0;
    })};
    Settle();
    limit = before;
    BOOST_REQUIRE(settled);
    BOOST_CHECK_EQUAL(HostCounter("winners_trimmed"), 0);
    BOOST_CHECK_EQUAL(HostCounter("winners_moved"), 1);
    BOOST_CHECK(!InMempool(loser));
    BOOST_CHECK(InMempool(winner));
    BOOST_CHECK(!WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*winner).has_value()));
}

BOOST_AUTO_TEST_CASE(winner_moved_into_a_full_mempool_keeps_its_held_children) {
    // A frozen winner moving into a full mempool isn't trimmed: it stays
    // there, and its held children, frozen or not, stay in the pool under it.
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    const auto winner{admission_test::SignedSpend(wallet, {output}, 2, true, 0)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> bystanders;
    for (int i{0}; i < 20; ++i) {
        bystanders.push_back(admission_test::SignedSpend(
            wallet, {wallet.outputs[next_output++]}, 2, true, 40));
        AdmitDirectly(bystanders.back());
    }
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    const auto frozen_child{admission_test::SignedChild(wallet, winner, 0, true)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, frozen_child).status == ss::BodyStatus::held);
    const auto honest_child{admission_test::SignedChild(wallet, winner, 1, true)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_B, 3, honest_child).status == ss::BodyStatus::held);
    const auto in_a_pool{[&](const CTransactionRef &tx) {
        return InMempool(tx) ||
               WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*tx).has_value());
    }};
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()) - 4000;
    Freeze({winner, frozen_child});
    BOOST_CHECK(MempoolReaches([&] { return InMempool(winner); }));
    Settle();
    limit = before;
    BOOST_CHECK_EQUAL(HostCounter("winners_trimmed"), 0);
    BOOST_CHECK(in_a_pool(frozen_child));
    BOOST_CHECK(in_a_pool(honest_child));
    BOOST_CHECK_EQUAL(Info()["diag"]["held_with_mempool_ancestor"].getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(a_winner_moved_into_a_full_mempool_keeps_its_cheapest_parent) {
    // The trim straight after the winner moves in spares its mempool parent,
    // the cheapest body there, and templates still build.
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    const auto parent{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 2,
                                                  true, 1)};
    AdmitDirectly(parent);
    AdmitDirectly(admission_test::SignedChild(wallet, parent, 0, true, 30));
    const auto winner{admission_test::SignedChild(wallet, parent, 0, true, 0)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    for (int i{0}; i < 20; ++i) AdmitDirectly(NewTx(40));
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()) - 4000;
    Freeze({winner});
    BOOST_CHECK(MempoolReaches([&] {
        return HostCounter("winners_moved") + HostCounter("winners_trimmed") +
                   RoomDiag("winners_lost_parent") >= 1;
    }));
    limit = before;
    BOOST_CHECK(InMempool(parent));
    BOOST_CHECK(InMempool(winner));
    BOOST_CHECK_EQUAL(RoomDiag("winners_lost_parent"), 0);
    BOOST_CHECK_NO_THROW(PrepareBlock(GetConfig(), m_node, wallet.script_pub_key));
}

BOOST_AUTO_TEST_CASE(a_winner_gone_as_it_moved_in_is_held_again_without_a_walk) {
    // A frozen winner in no pool after its move-in is held again with the
    // ancestry it had: building it afresh would be a walk of its whole chain
    // in one step of the drop, charged to no one.
    StartHost();
    const auto parent{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 2,
                                                  true, 1)};
    AdmitDirectly(parent);
    AdmitDirectly(admission_test::SignedChild(wallet, parent, 0, true, 30));
    const auto winner{admission_test::SignedChild(wallet, parent, 0, true, 0)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    // Since frozen bodies are exempt from the trim, only this takes one.
    bool removed{false};
    at_move_in = [&] {
        if (removed) return;
        removed = true;
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*winner, MemPoolRemovalReason::SIZELIMIT);
    };
    Freeze({winner});
    BOOST_CHECK(MempoolReaches([&] {
        return HostCounter("winners_moved") + HostCounter("winners_trimmed") +
                   RoomDiag("winners_lost_parent") + RoomDiag("winners_lost_conflict") >= 1;
    }));
    Settle();
    at_move_in = {};
    BOOST_CHECK(removed);
    BOOST_CHECK_EQUAL(HostCounter("winners_trimmed"), 1);
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*winner).has_value()));
    BOOST_CHECK(InMempool(parent));
    BOOST_CHECK_EQUAL(RoomDiag("rehold_walked"), 0);
}

BOOST_AUTO_TEST_CASE(a_winner_gone_as_it_moved_in_takes_back_its_held_child) {
    // The winner's held child stays while the winner moves in and leaves
    // again, and is linked to it once it is held again.
    StartHost();
    const auto parent{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 2,
                                                  true, 1)};
    AdmitDirectly(parent);
    AdmitDirectly(admission_test::SignedChild(wallet, parent, 0, true, 30));
    const auto winner{admission_test::SignedChild(wallet, parent, 0, true, 0)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    const auto child{admission_test::SignedChild(wallet, winner, 0, true, 0)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, child).status == ss::BodyStatus::held);
    bool removed{false};
    at_move_in = [&] {
        if (removed) return;
        removed = true;
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*winner, MemPoolRemovalReason::SIZELIMIT);
    };
    Freeze({winner});
    BOOST_CHECK(MempoolReaches([&] {
        return HostCounter("winners_moved") + HostCounter("winners_trimmed") +
                   RoomDiag("winners_lost_parent") + RoomDiag("winners_lost_conflict") >= 1;
    }));
    Settle();
    at_move_in = {};
    BOOST_REQUIRE(removed);
    BOOST_CHECK_EQUAL(HostCounter("winners_trimmed"), 1);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 2);
    BOOST_CHECK_EQUAL(Info()["diag"]["map_errors"].getInt<int64_t>(), 0);
    LOCK2(cs_main, m_node.mempool->cs);
    BOOST_CHECK(host->FindHeld(*winner));
    BOOST_CHECK(host->FindHeld(*child));
    // The links are the pool's: the winner's to its live parent, the child's
    // to the winner.
    const auto *held_winner{m_node.mempool->FindHeld(node::SnowstormHolding::KeyOf(*winner))};
    const auto *held_child{m_node.mempool->FindHeld(node::SnowstormHolding::KeyOf(*child))};
    BOOST_REQUIRE(held_winner && held_child);
    BOOST_CHECK(held_winner->parents == std::vector<PoolKey>{node::SnowstormHolding::KeyOf(*parent)});
    BOOST_CHECK(held_child->parents == std::vector<PoolKey>{node::SnowstormHolding::KeyOf(*winner)});
    // check() asserts the held set is consistent.
    m_node.mempool->check(m_node.chainman->ActiveChainstate().CoinsTip(),
                          m_node.chainman->ActiveHeight() + 1);
}

BOOST_AUTO_TEST_CASE(a_frozen_held_bodys_cheapest_mempool_parent_survives_a_trim) {
    // A frozen body, and every ancestor of one in the
    // pool, stay until the tip, past the mempool's limit if need be.
    StartHost();
    const auto [parent, held]{FrozenHeldOverCheapestParent()};
    std::vector<CTransactionRef> others;
    for (int i{0}; i < 5; ++i) {
        others.push_back(NewTx(2000));
        AdmitDirectly(others.back());
    }
    LimitMempoolTo(1);
    BOOST_CHECK(InMempool(parent));
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held).has_value()));
    for (const auto &tx : others) BOOST_CHECK(!InMempool(tx));
    BOOST_CHECK_EQUAL(RoomDiag("held_with_mempool_ancestor"), 0);
}

BOOST_AUTO_TEST_CASE(a_frozen_held_bodys_mempool_parent_survives_expiry) {
    StartHost();
    const auto [parent, held]{FrozenHeldOverCheapestParent()};
    const auto other{NewTx(2000)};
    AdmitDirectly(other);
    auto &expiry{const_cast<std::chrono::seconds &>(m_node.mempool->m_opts.expiry)};
    const auto before{expiry};
    expiry = std::chrono::seconds{60};
    SetMockTime(GetTime() + 61);
    LimitMempoolTo(m_node.mempool->m_opts.max_size_bytes);
    SetMockTime(0);
    expiry = before;
    BOOST_CHECK(InMempool(parent));
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held).has_value()));
    BOOST_CHECK(!InMempool(other));
}

BOOST_AUTO_TEST_CASE(a_frozen_mempool_body_survives_a_trim) {
    StartHost();
    const auto frozen{NewTx(0)};
    AdmitDirectly(frozen);
    const auto other{NewTx(2000)};
    AdmitDirectly(other);
    Freeze({frozen});
    LimitMempoolTo(1);
    BOOST_CHECK(InMempool(frozen));
    BOOST_CHECK(!InMempool(other));
}

BOOST_AUTO_TEST_CASE(a_frozen_held_body_stays_when_its_mempool_parent_leaves) {
    // A backstop: removed some other way than trimming or expiry, the parent
    // doesn't take the frozen body with it.
    StartHost();
    const auto [parent, held]{FrozenHeldOverCheapestParent()};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*parent, MemPoolRemovalReason::SIZELIMIT);
    }
    Settle();
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held).has_value()));
    BOOST_CHECK_EQUAL(RoomDiag("frozen_held_kept"), 1);
    BOOST_CHECK_EQUAL(RoomDiag("held_with_mempool_ancestor"), 0);
}

BOOST_AUTO_TEST_CASE(exempt_bodies_past_the_mempools_share_take_holdings_room) {
    // Room the mempool part's exempt bodies use past its own share is lent
    // by holding until the tip: holding's room for new bodies is that much
    // less, and it doesn't refill what its winners leave.
    StartHost();
    std::vector<CTransactionRef> frozen;
    for (int i{0}; i < 10; ++i) {
        frozen.push_back(NewTx(0));
        AdmitDirectly(frozen.back());
    }
    Freeze(frozen);
    const auto [first, rival]{Conflict()};
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()) / 2;
    const auto outcome{FetchAndOutcome(PEER_A, 1, rival)};
    const int64_t over{RoomDiag("room_exempt_over_bytes")};
    limit = before;
    BOOST_CHECK(outcome.status != ss::BodyStatus::held);
    BOOST_CHECK_GT(over, 0);
    BOOST_CHECK_EQUAL(RoomDiag("room_exempt_over_rises"), 1);
    for (const auto &tx : frozen) BOOST_CHECK(InMempool(tx));
}

BOOST_AUTO_TEST_CASE(a_full_mempool_with_nothing_frozen_isnt_scanned_per_admission) {
    // With no frozen body nothing is exempt from a trim, so an admission past
    // the mempool part's share looks at no entries to learn so.
    StartHost();
    for (int i{0}; i < 10; ++i) AdmitDirectly(NewTx(1000));
    std::vector<CTransactionRef> rivals;
    for (int i{0}; i < 3; ++i) rivals.push_back(Conflict().second);
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()) / 2;
    for (int i{0}; i < 3; ++i) {
        FetchAndOutcome(PEER_A, 1 + i, rivals[i]);
        const auto tx{NewTx(3000)};
        WITH_LOCK(cs_main, (void)m_node.chainman->ProcessTransaction(tx));
    }
    const int64_t scans{RoomDiag("room_exempt_scans")};
    const int64_t over{RoomDiag("room_exempt_over_bytes")};
    limit = before;
    BOOST_CHECK_EQUAL(scans, 0);
    BOOST_CHECK_EQUAL(over, 0);
}

BOOST_AUTO_TEST_CASE(a_frozen_body_whose_parent_is_in_no_pool_is_left_out_of_templates) {
    // An input the overlay can't resolve, neither a member nor a coin of the
    // chain, leaves that overlay out; it doesn't break every template.
    StartHost();
    const auto [parent, held]{FrozenHeldOverCheapestParent()};
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*parent, MemPoolRemovalReason::SIZELIMIT);
    }
    Settle();
    BOOST_REQUIRE(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held).has_value()));
    std::shared_ptr<CBlock> block;
    BOOST_CHECK_NO_THROW(block = PrepareBlock(GetConfig(), m_node, wallet.script_pub_key));
    if (block) {
        for (const auto &tx : block->vtx) BOOST_CHECK(tx->GetId() != held->GetId());
    }
    // Left out before the template is built, not after it fails validation.
    BOOST_CHECK_EQUAL(Info()["template"]["invalid"].getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(held_bodies_give_back_room_the_mempool_part_lent) {
    // §1.5 item 11, borrowing: holding used more than its 1/8 while the
    // mempool part was idle. When the mempool part needs its own share back,
    // held bodies leave, lowest fee rate first, and the mempool keeps its own.
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    // Wide held bodies, so holding's share is easy to pass.
    std::vector<CTransactionRef> held;
    for (uint32_t i{0}; i < 24; ++i) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto winner{
            admission_test::SignedSpend(wallet, {output}, 250, true, 500000 + 1000 * i)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + i, winner).status == ss::BodyStatus::held);
        held.push_back(winner);
    }
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 24);
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    // The pool exactly full: the mempool part well within its 7/8, holding
    // over its 1/8, so holding is borrowing.
    const int64_t mempool_usage{
        int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()))};
    int64_t held_usage{0};
    for (const auto &tx : held) held_usage += int64_t(RecursiveDynamicUsage(*tx));
    limit = mempool_usage + held_usage;
    BOOST_REQUIRE_LT(mempool_usage, limit * 7 / 8);
    BOOST_REQUIRE_GT(held_usage, limit / 8);
    const auto arrival{NewTx()};
    AdmitDirectly(arrival);
    limit = before;
    BOOST_CHECK(InMempool(arrival));
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("held_size") < 24; }));
    BOOST_CHECK_GE(Info()["diag"]["held_reclaimed"].getInt<int64_t>(), 1);
}

BOOST_AUTO_TEST_CASE(a_held_body_takes_back_room_the_mempool_part_borrowed) {
    // §1.5 item 11, borrowing: the mempool part uses more than its 7/8, and a
    // held body takes holding's share back from its lowest fee rate, never
    // from the held body's own ancestry.
    StartHost();
    const auto [loser, winner]{Conflict()};
    std::vector<CTransactionRef> cheap;
    for (int i{0}; i < 10; ++i) {
        cheap.push_back(NewTx());
        AdmitDirectly(cheap.back());
    }
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage())) +
            100;
    const auto outcome{FetchAndOutcome(PEER_A, 1, winner)};
    limit = before;
    BOOST_CHECK(outcome.status == ss::BodyStatus::held);
    size_t gone{0};
    for (const auto &tx : cheap) gone += !InMempool(tx);
    BOOST_CHECK_GT(gone, 0U);
    BOOST_CHECK_GT(Info()["diag"]["mempool_reclaimed_bytes"].getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(the_live_pool_trims_to_its_own_memory) {
    // §1.5 item 11: holding keeps nothing for live bodies, so with nothing
    // held the live pool may use the whole budget, measured as the mempool
    // measures itself, and no more.
    StartHost();
    std::vector<CTransactionRef> bodies;
    for (int i{0}; i < 10; ++i) {
        bodies.push_back(NewTx());
        AdmitDirectly(bodies.back());
    }
    const int64_t own{
        int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()))};
    // Room for it all: nothing leaves.
    LimitMempoolTo(own);
    for (const auto &tx : bodies) BOOST_CHECK(InMempool(tx));
    LimitMempoolTo(own - 1);
    size_t gone{0};
    for (const auto &tx : bodies) gone += !InMempool(tx);
    BOOST_CHECK_GT(gone, 0U);
}

BOOST_AUTO_TEST_CASE(naming_a_mempool_body_moves_its_cone_room_in_steps) {
    // §1.5 item 11, holding's room: a mempool body named HeldEvictable moves
    // its room to holding, and its descendants' follow in steps, each body
    // once, however many of its parents the visit reaches it through.
    StartHost();
    const auto [loser, winner]{Conflict()};
    std::vector<CTransactionRef> cone{loser};
    CTransactionRef tail{loser};
    for (int i{0}; i < 300; ++i) {
        tail = admission_test::SignedChild(wallet, tail, 0, true);
        AdmitDirectly(tail);
        cone.push_back(tail);
    }
    const auto other{admission_test::SignedSpend(
        wallet, {{COutPoint(loser->GetId(), 1), loser->vout[1].nValue}}, 2, true)};
    AdmitDirectly(other);
    cone.push_back(other);
    const auto side{admission_test::SignedChild(wallet, other, 0, true)};
    AdmitDirectly(side);
    cone.push_back(side);
    // Reached through two parents.
    const auto joint{admission_test::SignedSpend(
        wallet,
        {{COutPoint(side->GetId(), 0), side->vout[0].nValue},
         {COutPoint(other->GetId(), 1), other->vout[1].nValue}},
        2, true)};
    AdmitDirectly(joint);
    cone.push_back(joint);
    const auto bystander{NewTx()};
    AdmitDirectly(bystander);
    const int64_t cone_usage{EntryUsage(cone)};

    Name(loser);
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), cone_usage);
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), cone_usage);
    // More than one hold of the locks.
    BOOST_CHECK_GE(RoomDiag("room_steps"), 2);
    // Named again, as by a second conflict: nothing moves twice.
    const int64_t steps{RoomDiag("room_steps")};
    Name(loser);
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_steps") > steps; }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), cone_usage);

    // The drop removes the loser, and its room returns to the mempool part.
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    Freeze({winner});
    BOOST_REQUIRE(MempoolReaches([&] { return InMempool(winner); }));
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == 0; }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), 0);
    BOOST_CHECK_EQUAL(RoomDiag("room_grace_bytes"), 0);
    BOOST_CHECK_GE(RoomDiag("room_returns"), 1);
    BOOST_CHECK(InMempool(bystander));
}

BOOST_AUTO_TEST_CASE(a_wide_cone_moves_every_childs_room_though_children_leave_between_steps) {
    // The visit resumes after the child it last took, by key, so a child
    // leaving between steps doesn't shift the next out of the visit.
    StartHost();
    const auto loser{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 250,
                                                 true, 300000)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> cone{loser};
    for (uint32_t i{0}; i < 250; ++i) {
        cone.push_back(admission_test::SignedChild(wallet, loser, i, true, 2));
        AdmitDirectly(cone.back());
    }
    const int64_t cone_usage{EntryUsage(cone)};
    bool once{false};
    between_room_steps = [&] {
        if (once) return;
        once = true;
        // The first child in the mempool's order, visited already.
        LOCK2(cs_main, m_node.mempool->cs);
        const auto entry{m_node.mempool->GetIter(loser->GetId())};
        const auto &children{(**entry)->GetMemPoolChildrenConst()};
        const CTransactionRef first{children.begin()->get()->GetSharedTx()};
        m_node.mempool->removeRecursive(*first, MemPoolRemovalReason::SIZELIMIT);
    };
    Name(loser);
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") >= cone_usage; }));
    between_room_steps = {};
    BOOST_CHECK(once);
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), cone_usage);
}

BOOST_AUTO_TEST_CASE(many_withdrawals_and_a_freeze_lose_no_job) {
    // One return job carries every withdrawal of a call, so a freeze with more
    // named mempool losers than the job queue holds keeps its drop, and each
    // withdrawn body is out of first place at once.
    StartHost();
    const auto fan{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 250,
                                               true, 300000)};
    AdmitDirectly(fan);
    std::vector<CTransactionRef> children;
    for (uint32_t i{0}; i < 250; ++i) {
        children.push_back(admission_test::SignedChild(wallet, fan, i, true, 2));
        AdmitDirectly(children.back());
    }
    const auto [loser, winner]{Conflict()};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    // The jobs thread waits inside the fan's visit while the owner queues.
    std::atomic<bool> entered{false}, release{false};
    // Released however the case ends, so the jobs thread can stop.
    struct Release {
        std::atomic<bool> &release;
        ~Release() { release = true; }
    } releasing{release};
    between_room_steps = [&] {
        if (entered.exchange(true)) return;
        while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    };
    Name(fan);
    BOOST_REQUIRE(MempoolReaches([&] { return entered.load(); }));
    {
        std::lock_guard lock{state->mutex};
        for (size_t i{0}; i < 70; ++i) {
            const auto &tx{children[i]};
            const uint64_t incarnation{WITH_LOCK(
                m_node.mempool->cs,
                return (**m_node.mempool->GetIter(tx->GetId()))->GetEntryId())};
            state->script.push_back(ss::HeldEvictableWithdrawn{
                ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())}, incarnation});
        }
    }
    SendCore(PEER_A);
    Settle();
    Freeze({winner});
    const int64_t withdrawals{RoomDiag("room_withdrawals")};
    const int64_t withdrawals_lost{RoomDiag("room_withdrawals_lost")};
    const int64_t drops_lost{HostCounter("loser_jobs_lost")};
    release = true;
    BOOST_CHECK(MempoolReaches([&] { return InMempool(winner); }));
    between_room_steps = {};
    BOOST_CHECK_EQUAL(withdrawals, 70);
    BOOST_CHECK_EQUAL(withdrawals_lost, 0);
    BOOST_CHECK_EQUAL(drops_lost, 0);
    BOOST_CHECK(!InMempool(loser));
}

BOOST_AUTO_TEST_CASE(a_naming_queued_across_a_change_back_to_its_tip_moves_nothing) {
    // A naming is for its tip's records. A tip that changes and comes back
    // has the same hash and new records, so the move is checked by the
    // owner's count of tips. A disconnect also puts the whole mempool back
    // with new incarnations, which the move checks as well: the count is the
    // check that doesn't depend on that.
    StartHost();
    CreateAndProcessBlock({}, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    const auto fan{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 250,
                                               true, 300000)};
    AdmitDirectly(fan);
    for (uint32_t i{0}; i < 250; ++i) {
        AdmitDirectly(admission_test::SignedChild(wallet, fan, i, true, 2));
    }
    const auto target{NewTx()};
    AdmitDirectly(target);
    Settle();
    std::atomic<bool> entered{false}, release{false};
    // Released however the case ends, so the jobs thread can stop.
    struct Release {
        std::atomic<bool> &release;
        ~Release() { release = true; }
    } releasing{release};
    between_room_steps = [&] {
        if (entered.exchange(true)) return;
        while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    };
    Name(fan);
    BOOST_REQUIRE(MempoolReaches([&] { return entered.load(); }));
    Name(target);
    const auto entry_id{[&] {
        LOCK(m_node.mempool->cs);
        return (**m_node.mempool->GetIter(target->GetId()))->GetEntryId();
    }};
    const uint64_t incarnation{entry_id()};
    CBlockIndex *const block{WITH_LOCK(cs_main, return m_node.chainman->ActiveTip())};
    const auto tips{[&] { return state->Count(Index<ss::TipChanged>()); }};
    size_t seen{tips()};
    {
        BlockValidationState valid;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(valid, block));
    }
    BOOST_REQUIRE(MempoolReaches([&] { return tips() > seen; }));
    Settle();
    seen = tips();
    {
        WITH_LOCK(cs_main, m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(block));
        BlockValidationState valid;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(valid));
    }
    BOOST_REQUIRE(MempoolReaches([&] { return tips() > seen; }));
    Settle();
    BOOST_REQUIRE(tip_hash() == block->GetBlockHash());
    BOOST_REQUIRE(InMempool(target));
    BOOST_CHECK_NE(entry_id(), incarnation);
    release = true;
    BOOST_CHECK(MempoolReaches([&] {
        return RoomDiag("room_visits_stale") >= 2 || RoomDiag("room_moved_bytes") > 0;
    }));
    Settle();
    between_room_steps = {};
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), 0);
    BOOST_CHECK_GE(RoomDiag("room_visits_stale"), 2);
}

BOOST_AUTO_TEST_CASE(a_drop_queued_across_a_change_back_to_its_tip_drops_nothing) {
    // A drop is for its tip's freeze, as a naming is for its records. A tip
    // that changes and comes back has the same hash and no freeze, and the
    // winner held again on it isn't frozen: the drop is checked by the
    // owner's count of tips, so its loser stays.
    StartHost();
    const auto fan{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 250,
                                               true, 300000)};
    AdmitDirectly(fan);
    for (uint32_t i{0}; i < 250; ++i) {
        AdmitDirectly(admission_test::SignedChild(wallet, fan, i, true, 2));
    }
    const auto [loser, winner]{Conflict()};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    std::atomic<bool> entered{false}, release{false};
    // Released however the case ends, so the jobs thread can stop.
    struct Release {
        std::atomic<bool> &release;
        ~Release() { release = true; }
    } releasing{release};
    between_room_steps = [&] {
        if (entered.exchange(true)) return;
        while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds{1});
    };
    // The jobs thread waits inside the fan's visit, so the drop queues.
    Name(fan);
    BOOST_REQUIRE(MempoolReaches([&] { return entered.load(); }));
    const int64_t drops{HostCounter("loser_jobs")};
    Freeze({winner});
    BOOST_REQUIRE_EQUAL(HostCounter("loser_jobs"), drops + 1);
    CBlockIndex *const block{WITH_LOCK(cs_main, return m_node.chainman->ActiveTip())};
    const auto tips{[&] { return state->Count(Index<ss::TipChanged>()); }};
    size_t seen{tips()};
    {
        BlockValidationState valid;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(valid, block));
    }
    BOOST_REQUIRE(MempoolReaches([&] { return tips() > seen; }));
    Settle();
    seen = tips();
    {
        WITH_LOCK(cs_main, m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(block));
        BlockValidationState valid;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(valid));
    }
    BOOST_REQUIRE(MempoolReaches([&] { return tips() > seen; }));
    Settle();
    BOOST_REQUIRE(tip_hash() == block->GetBlockHash());
    // Held again on the tip it came back to, and frozen on none.
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, winner).status == ss::BodyStatus::held);
    BOOST_REQUIRE(InMempool(loser));
    const int64_t stale{HostCounter("loser_jobs_stale")};
    release = true;
    BOOST_CHECK(MempoolReaches([&] {
        return HostCounter("loser_jobs_stale") > stale || !InMempool(loser);
    }));
    Settle();
    between_room_steps = {};
    BOOST_CHECK(InMempool(loser));
    BOOST_CHECK(!InMempool(winner));
    BOOST_CHECK_EQUAL(HostCounter("winners_moved"), 0);
    BOOST_CHECK_GT(HostCounter("loser_jobs_stale"), stale);
}

BOOST_AUTO_TEST_CASE(a_tip_returns_room_a_naming_moved) {
    // §1.5 item 11: every record ends by the tip.
    StartHost();
    const auto [loser, winner]{Conflict()};
    const auto child{admission_test::SignedChild(wallet, loser, 0, true)};
    AdmitDirectly(child);
    const int64_t cone_usage{EntryUsage({loser, child})};
    Name(loser);
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    CreateAndProcessBlock({}, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == 0; }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), 0);
}

BOOST_AUTO_TEST_CASE(room_a_naming_moved_stays_holdings_once_its_bodies_leave) {
    // §1.5 item 11: room moved to holding is a transfer, not a loan. Once the
    // named bodies have left, holding keeps that room against the mempool
    // part's reclaim, which without it would evict a held body.
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    // A wide loser with wide children, so the moved room is large.
    const auto loser_output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {loser_output}, 250, true, 300000)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> cone{loser};
    for (uint32_t i{0}; i < 4; ++i) {
        const auto funding{wallet.outputs[next_output++]};
        cone.push_back(admission_test::SignedSpend(
            wallet, {{COutPoint(loser->GetId(), i), loser->vout[i].nValue}, funding}, 250, true,
            300000 + 1000 * (i + 1)));
        AdmitDirectly(cone.back());
    }
    const int64_t cone_usage{EntryUsage(cone)};
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()));
    }};
    // Holding past its 1/8 of a pool the size of what both parts will then
    // use, by less than the room the naming moves.
    const int64_t rest{mempool_usage() - cone_usage};
    int64_t held_usage{0};
    uint32_t held{0};
    while (held_usage < rest / 7 + cone_usage / 3) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto body{
            admission_test::SignedSpend(wallet, {output}, 250, true, 500000 + 1000 * held)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + held, body).status == ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), held);

    Name(loser);
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    // The named bodies leave by another way than a drop.
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->removeRecursive(*loser, MemPoolRemovalReason::EXPIRY);
    }
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), 0);
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), cone_usage);

    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    BOOST_REQUIRE_GT(held_usage, limit / 8);
    BOOST_REQUIRE_LT(held_usage, limit / 8 + cone_usage * 3 / 4);
    const auto arrival{NewTx()};
    WITH_LOCK(cs_main, (void)m_node.chainman->ProcessTransaction(arrival));
    limit = before;
    BOOST_CHECK_EQUAL(Info()["diag"]["held_reclaimed"].getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), held);
}

BOOST_AUTO_TEST_CASE(a_held_body_evicts_a_voted_out_mempool_body_first) {
    // §1.5 item 11: when holding's room is full, a new held body evicts first
    // the bodies named by HeldEvictable, in the mempool part too, each with its
    // descendants, whatever their fee rate.
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto loser_output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {loser_output}, 250, true, 300000)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> cone{loser};
    for (uint32_t i{0}; i < 4; ++i) {
        const auto funding{wallet.outputs[next_output++]};
        cone.push_back(admission_test::SignedSpend(
            wallet, {{COutPoint(loser->GetId(), i), loser->vout[i].nValue}, funding}, 250, true,
            300000 + 1000 * (i + 1)));
        AdmitDirectly(cone.back());
    }
    const int64_t cone_usage{EntryUsage(cone)};
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()));
    }};
    // Holding past its 1/8 of a pool the size of what both parts use.
    int64_t held_usage{0};
    uint32_t held{0};
    while (held_usage < mempool_usage() / 7 + 20000) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto body{
            admission_test::SignedSpend(wallet, {output}, 250, true, 500000 + 1000 * held)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + held, body).status == ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    Name(loser);
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    // A cheap holding candidate: it can evict no held body by fee rate.
    const auto [first, rival]{Conflict()};
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    const auto outcome{FetchAndOutcome(PEER_A, 1000, rival)};
    limit = before;
    BOOST_CHECK(outcome.status == ss::BodyStatus::held);
    for (const auto &tx : cone) BOOST_CHECK(!InMempool(tx));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), held + 1);
    BOOST_CHECK_GE(RoomDiag("named_mempool_evicted"), 1);
}

BOOST_AUTO_TEST_CASE(a_withdrawn_naming_returns_its_room_and_the_drop_returns_nothing) {
    // §§1.5 item 11, 6.11: a withdrawal ends the naming's record as a drop
    // would, so the drop that later takes the body ends nothing more.
    StartHost();
    const auto [loser, winner]{Conflict()};
    const auto child{admission_test::SignedChild(wallet, loser, 0, true)};
    AdmitDirectly(child);
    const int64_t cone_usage{EntryUsage({loser, child})};
    Name(loser);
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    Withdraw(loser, IncarnationOf(loser));
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == 0; }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), 0);
    BOOST_CHECK_EQUAL(RoomDiag("room_returns"), 1);
    BOOST_CHECK_EQUAL(RoomDiag("room_withdrawals"), 1);
    BOOST_CHECK(InMempool(loser));
    BOOST_CHECK(InMempool(child));

    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    Freeze({winner});
    BOOST_REQUIRE(MempoolReaches([&] { return InMempool(winner); }));
    BOOST_CHECK(!InMempool(loser));
    BOOST_CHECK_EQUAL(RoomDiag("room_returns"), 1);
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), 0);
    BOOST_CHECK_EQUAL(RoomDiag("room_grace_bytes"), 0);
}

BOOST_AUTO_TEST_CASE(a_withdrawal_of_another_incarnation_is_ignored) {
    StartHost();
    const auto [loser, winner]{Conflict()};
    const int64_t usage{EntryUsage({loser})};
    Name(loser);
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == usage; }));
    Withdraw(loser, IncarnationOf(loser) + 1);
    // Anything it queued has run by the time a later naming's visit has.
    const int64_t steps{RoomDiag("room_steps")};
    Name(loser);
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_steps") > steps; }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_bytes"), usage);
    BOOST_CHECK_EQUAL(RoomDiag("room_returns"), 0);
    BOOST_CHECK_EQUAL(RoomDiag("room_withdrawals"), 0);
}

BOOST_AUTO_TEST_CASE(a_body_named_again_after_a_withdrawal_moves_its_room_again) {
    // The return is queued ahead of the second naming's visit, so it takes
    // only the first naming's record.
    StartHost();
    const auto [loser, winner]{Conflict()};
    const auto child{admission_test::SignedChild(wallet, loser, 0, true)};
    AdmitDirectly(child);
    const int64_t cone_usage{EntryUsage({loser, child})};
    Name(loser);
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    Withdraw(loser, IncarnationOf(loser));
    Name(loser);
    BOOST_CHECK(MempoolReaches([&] {
        return RoomDiag("room_returns") == 1 && RoomDiag("room_moved_bytes") == cone_usage;
    }));
    BOOST_CHECK_EQUAL(RoomDiag("room_moved_present_bytes"), cone_usage);
}

BOOST_AUTO_TEST_CASE(a_withdrawn_mempool_body_isnt_evicted_first) {
    // Without its naming the body is one by fee rate: a cheap holding
    // candidate can't evict it.
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto loser_output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {loser_output}, 250, true, 300000)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> cone{loser};
    for (uint32_t i{0}; i < 4; ++i) {
        const auto funding{wallet.outputs[next_output++]};
        cone.push_back(admission_test::SignedSpend(
            wallet, {{COutPoint(loser->GetId(), i), loser->vout[i].nValue}, funding}, 250, true,
            300000 + 1000 * (i + 1)));
        AdmitDirectly(cone.back());
    }
    const int64_t cone_usage{EntryUsage(cone)};
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()));
    }};
    int64_t held_usage{0};
    uint32_t held{0};
    while (held_usage < mempool_usage() / 7 + 20000) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto body{
            admission_test::SignedSpend(wallet, {output}, 250, true, 500000 + 1000 * held)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + held, body).status == ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    Name(loser);
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    Withdraw(loser, IncarnationOf(loser));
    BOOST_REQUIRE(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == 0; }));
    const auto [first, rival]{Conflict()};
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    FetchAndOutcome(PEER_A, 1000, rival);
    limit = before;
    for (const auto &tx : cone) BOOST_CHECK(InMempool(tx));
    BOOST_CHECK_EQUAL(RoomDiag("named_mempool_evicted"), 0);
}

BOOST_AUTO_TEST_CASE(a_voted_out_mempool_body_over_a_frozen_one_stays) {
    // A named mempool body with a frozen descendant in the mempool part
    // is that body's ancestor, and stays with it.
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto loser_output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {loser_output}, 250, true, 300000)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> cone{loser};
    for (uint32_t i{0}; i < 4; ++i) {
        const auto funding{wallet.outputs[next_output++]};
        cone.push_back(admission_test::SignedSpend(
            wallet, {{COutPoint(loser->GetId(), i), loser->vout[i].nValue}, funding}, 250, true,
            300000 + 1000 * (i + 1)));
        AdmitDirectly(cone.back());
    }
    const int64_t cone_usage{EntryUsage(cone)};
    const auto mempool_usage{[&] {
        return int64_t(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->DynamicMemoryUsage()));
    }};
    // Holding past its 1/8 of a pool the size of what both parts use.
    int64_t held_usage{0};
    uint32_t held{0};
    while (held_usage < mempool_usage() / 7 + 20000) {
        const auto output{wallet.outputs[next_output++]};
        AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
        const auto body{
            admission_test::SignedSpend(wallet, {output}, 250, true, 500000 + 1000 * held)};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1 + held, body).status == ss::BodyStatus::held);
        held_usage += int64_t(RecursiveDynamicUsage(*body));
        ++held;
    }
    Name(loser);
    Freeze({cone[1]});
    BOOST_CHECK(MempoolReaches([&] { return RoomDiag("room_moved_bytes") == cone_usage; }));
    // A cheap holding candidate: it can evict no held body by fee rate.
    const auto [first, rival]{Conflict()};
    auto &limit{const_cast<int64_t &>(m_node.mempool->m_opts.max_size_bytes)};
    const int64_t before{limit};
    limit = mempool_usage() + held_usage;
    const auto outcome{FetchAndOutcome(PEER_A, 1000, rival)};
    limit = before;
    BOOST_CHECK(outcome.status != ss::BodyStatus::invalid);
    BOOST_CHECK(InMempool(loser));
    BOOST_CHECK(InMempool(cone[1]));
    BOOST_CHECK_EQUAL(RoomDiag("named_mempool_evicted"), 0);
}

BOOST_AUTO_TEST_CASE(a_held_loser_of_a_frozen_batch_is_evicted_first) {
    // Contract §1.5 item 11 with open item (a): a held body whose rival froze
    // in the mempool can never be mined or move in, so it goes before any
    // body by fee rate, however high its own.
    args.ForceSetArg("-snowstormmaxset", "64");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto frozen{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    AdmitDirectly(frozen);
    const auto loser{admission_test::SignedSpend(wallet, {output}, 2, true, 900000)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, loser).status == ss::BodyStatus::held);
    std::vector<CTransactionRef> cheap;
    for (uint32_t i{0}; i < 15; ++i) {
        const auto [first, second]{Conflict()};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2 + i, second).status == ss::BodyStatus::held);
        cheap.push_back(second);
    }
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 16);
    Freeze({frozen});
    const auto arrival_output{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {arrival_output}, 2, true, 2));
    const auto arrival{admission_test::SignedSpend(wallet, {arrival_output}, 2, true, 100000)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 100, arrival).status == ss::BodyStatus::held);
    // The one eviction is the loser's.
    BOOST_CHECK_EQUAL(HostCounter("hold_evictions"), 1);
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(!host->FindHeld(*loser));
    for (const auto &tx : cheap) BOOST_CHECK(host->FindHeld(*tx));
}

BOOST_AUTO_TEST_CASE(a_withdrawn_held_body_isnt_evicted_first) {
    // §6.11: a held body whose naming the core withdrew goes by fee rate
    // again, so the arrival evicts a cheap body and not it.
    args.ForceSetArg("-snowstormmaxset", "64");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
    const auto named{admission_test::SignedSpend(wallet, {output}, 2, true, 900000)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, named).status == ss::BodyStatus::held);
    std::vector<CTransactionRef> cheap;
    for (uint32_t i{0}; i < 15; ++i) {
        const auto [first, second]{Conflict()};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2 + i, second).status == ss::BodyStatus::held);
        cheap.push_back(second);
    }
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 16);
    NameHeld(named);
    Withdraw(named, IncarnationOf(named));
    BOOST_CHECK_EQUAL(RoomDiag("room_withdrawals"), 1);
    const auto arrival_output{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {arrival_output}, 2, true, 2));
    const auto arrival{admission_test::SignedSpend(wallet, {arrival_output}, 2, true, 100000)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 100, arrival).status == ss::BodyStatus::held);
    BOOST_CHECK_EQUAL(HostCounter("hold_evictions"), 1);
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(host->FindHeld(*named));
    size_t gone{0};
    for (const auto &tx : cheap) gone += !host->FindHeld(*tx);
    BOOST_CHECK_EQUAL(gone, 1U);
}

BOOST_AUTO_TEST_CASE(a_naming_withdrawn_before_the_commit_saves_its_body) {
    // §6.11: the owner can withdraw a naming between a plan and its commit,
    // which plans again by fee rate alone, so the arrival evicts a cheap body.
    args.ForceSetArg("-snowstormmaxset", "64");
    args.ForceSetArg("-snowstormholdperdonor", "100");
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {output}, 2, true, 2));
    const auto named{admission_test::SignedSpend(wallet, {output}, 2, true, 900000)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, named).status == ss::BodyStatus::held);
    std::vector<CTransactionRef> cheap;
    for (uint32_t i{0}; i < 15; ++i) {
        const auto [first, second]{Conflict()};
        BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2 + i, second).status == ss::BodyStatus::held);
        cheap.push_back(second);
    }
    BOOST_REQUIRE_EQUAL(HostCounter("held_size"), 16);
    NameHeld(named);
    const uint64_t incarnation{IncarnationOf(named)};
    bool withdrawn{false};
    at_commit = [&] {
        if (withdrawn) return;
        withdrawn = true;
        Withdraw(named, incarnation);
    };
    const auto arrival_output{wallet.outputs[next_output++]};
    AdmitDirectly(admission_test::SignedSpend(wallet, {arrival_output}, 2, true, 2));
    const auto arrival{admission_test::SignedSpend(wallet, {arrival_output}, 2, true, 100000)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 100, arrival).status == ss::BodyStatus::held);
    at_commit = {};
    BOOST_CHECK(withdrawn);
    BOOST_CHECK_EQUAL(RoomDiag("room_withdrawals"), 1);
    BOOST_CHECK_EQUAL(RoomDiag("plans_redone"), 1);
    BOOST_CHECK_EQUAL(HostCounter("hold_evictions"), 1);
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(host->FindHeld(*named));
    size_t gone{0};
    for (const auto &tx : cheap) gone += !host->FindHeld(*tx);
    BOOST_CHECK_EQUAL(gone, 1U);
}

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

BOOST_AUTO_TEST_CASE(stalled_relay_takes_an_old_body_once) {
    args.ForceSetArg("-snowstormstalledrelaysecs", "30");
    StartHost();
    // The stalled relay goes round exclusive relay, which needs Snowstorm on.
    TurnSnowstormOn();
    const auto tx{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 2, true, 2)};
    AdmitDirectly(tx);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("stalled_relay_bodies"), 0);
    SetMockTime(GetTime() + 31);
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("stalled_relay_bodies") == 1; }));
    // Past the next look.
    UninterruptibleSleep(std::chrono::milliseconds{2500});
    BOOST_CHECK_EQUAL(HostCounter("stalled_relay_bodies"), 1);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(stalled_relay_skips_held_and_frozen_until_a_tip) {
    args.ForceSetArg("-snowstormstalledrelaysecs", "30");
    StartHost();
    // The stalled relay goes round exclusive relay, which needs Snowstorm on.
    TurnSnowstormOn();
    const auto [loser, winner]{Conflict()};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    const auto frozen{admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 2, true, 2)};
    AdmitDirectly(frozen);
    Freeze({frozen});
    Settle();
    SetMockTime(GetTime() + 31);
    // Only the loser: it's in the mempool, not frozen, and whatever its class.
    BOOST_CHECK(MempoolReaches([&] { return HostCounter("stalled_relay_bodies") == 1; }));
    UninterruptibleSleep(std::chrono::milliseconds{2500});
    BOOST_CHECK_EQUAL(HostCounter("stalled_relay_bodies"), 1);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(body_spending_what_it_replaces_is_refused) {
    StartHost();
    const auto [loser, other]{Conflict()};
    // This child of the loser also spends the winner's input, so no state has both.
    const auto child{admission_test::SignedChild(wallet, loser, 0, true)};
    AdmitDirectly(child);
    CMutableTransaction both{*other};
    both.vin.push_back(CTxIn{COutPoint{child->GetId(), 0}});
    const auto output{CTxOut{child->vout[0].nValue, wallet.script_pub_key}};
    both.vout.push_back(output);
    const std::vector<Amount> amounts{other->vout[0].nValue + other->vout[1].nValue,
                                      child->vout[0].nValue};
    admission_test::SignP2PKH(both, wallet, amounts, true);
    const auto tx{MakeTransactionRef(std::move(both))};
    const auto outcome{FetchAndOutcome(PEER_A, 1, tx)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::context);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
}

BOOST_AUTO_TEST_CASE(a_tip_clears_the_set_before_its_mark) {
    StartHost();
    const auto [loser, winner]{Conflict()};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    const auto tips{state->Count(Index<ss::TipChanged>())};
    CreateAndProcessBlock({}, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    BOOST_REQUIRE(state->WaitFor(
        [&] {
            size_t count{0};
            for (const auto &e : state->events) count += std::holds_alternative<ss::TipChanged>(e);
            return count > tips;
        }));
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
    // `surviving` has the mempool only, and the removal is covered by the mark.
    const auto hash{Bytes32(winner->GetHash())};
    std::lock_guard lock{state->mutex};
    bool last{false};
    for (const auto &event : state->events) {
        const auto *changed{std::get_if<ss::TipChanged>(&event)};
        if (!changed) continue;
        last = true;
        for (const auto &entry : changed->surviving) {
            BOOST_CHECK(entry.tx->tx_hash() != hash);
        }
    }
    BOOST_CHECK(last);
}

BOOST_AUTO_TEST_CASE(mempool_admission_of_a_held_key_ends_it_first) {
    StartHost();
    const auto [loser, winner]{Conflict()};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->removeRecursive(*loser, MemPoolRemovalReason::MANUAL);
    }
    AdmitDirectly(winner);
    BOOST_REQUIRE(MempoolReaches([&] { return StreamOf(winner).size() == 3; }));
    const auto stream{StreamOf(winner)};
    BOOST_CHECK(stream[0].admission);
    BOOST_CHECK(!stream[1].admission);
    BOOST_CHECK_EQUAL(stream[1].incarnation, stream[0].incarnation);
    BOOST_CHECK(stream[2].admission);
    BOOST_CHECK_GT(stream[2].incarnation, stream[0].incarnation);
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
    BOOST_CHECK_EQUAL(HostCounter("ghost_removals"), 0);
}

BOOST_AUTO_TEST_CASE(frozen_winner_drops_loser_and_descendants_then_moves_in) {
    StartHost();
    const auto [loser, winner]{Conflict()};
    // A cone wider than one step: a long chain and a fan off the loser.
    std::vector<CTransactionRef> cone{loser};
    CTransactionRef tail{loser};
    for (int i{0}; i < 100; ++i) {
        tail = admission_test::SignedChild(wallet, tail, 0, true);
        AdmitDirectly(tail);
        cone.push_back(tail);
    }
    auto other{admission_test::SignedChild(wallet, loser, 1, true)};
    AdmitDirectly(other);
    cone.push_back(other);
    // Untouched by the drop, and in the mempool throughout.
    const auto bystander{NewTx()};
    AdmitDirectly(bystander);

    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    const auto winner_child{admission_test::SignedChild(wallet, winner, 0, true)};
    BOOST_CHECK(FetchAndOutcome(PEER_A, 2, winner_child).status == ss::BodyStatus::held);

    // However long it's held, nothing moves before a freeze.
    Settle();
    BOOST_CHECK(InMempool(tail));
    BOOST_CHECK_EQUAL(HostCounter("loser_jobs"), 0);

    Freeze({winner});
    BOOST_REQUIRE(MempoolReaches([&] { return InMempool(winner); }));

    for (const auto &tx : cone) {
        BOOST_CHECK(!InMempool(tx));
        // Each journaled as a conflict, children before parents.
        const auto stream{StreamOf(tx)};
        BOOST_REQUIRE(!stream.empty());
        BOOST_CHECK(stream.back().reason == snowstorm::RemovalReason::conflict);
    }
    for (size_t i{1}; i + 1 < cone.size(); ++i) {
        BOOST_CHECK_LT(StreamOf(cone[i]).back().position, StreamOf(cone[i - 1]).back().position);
    }
    BOOST_CHECK(InMempool(bystander));
    // Its child wasn't frozen, so it stays held.
    BOOST_CHECK(!InMempool(winner_child));
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 1);

    // No hold of the locks went over the limit, so this took several.
    const auto removed{HostCounter("losers_removed")};
    BOOST_CHECK_EQUAL(removed, int64_t(cone.size()));
    BOOST_CHECK_LE(HostCounter("loser_step_most"), 64);
    BOOST_CHECK_GE(HostCounter("loser_steps"), removed / 64);

    // The held incarnation ends, then a new one starts, in that order.
    BOOST_REQUIRE(MempoolReaches([&] { return StreamOf(winner).size() == 3; }));
    const auto stream{StreamOf(winner)};
    BOOST_CHECK(stream[0].admission);
    BOOST_CHECK(!stream[1].admission);
    BOOST_CHECK_EQUAL(stream[1].incarnation, stream[0].incarnation);
    BOOST_CHECK(stream[2].admission);
    BOOST_CHECK_GT(stream[2].incarnation, stream[1].incarnation);
    BOOST_CHECK_EQUAL(HostCounter("winners_moved"), 1);
    BOOST_CHECK_EQUAL(HostCounter("winners_stay_held"), 0);
    BOOST_CHECK_EQUAL(HostCounter("ghost_removals"), 0);
    WITH_LOCK(cs_main, m_node.mempool->check(m_node.chainman->ActiveChainstate().CoinsTip(),
                                             m_node.chainman->ActiveHeight() + 1));
}

BOOST_AUTO_TEST_CASE(the_drop_walks_the_pools_links_past_held_children) {
    // §1.5 item 12: the drop finds the cone through the pool's child links,
    // one child at a time, leaves first, in bounded steps. A held child of a
    // cone member isn't walked: it goes with its mempool parent.
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto loser{admission_test::SignedSpend(wallet, {output}, 150, true, 300000)};
    const auto winner{admission_test::SignedSpend(wallet, {output}, 2, true, 4)};
    AdmitDirectly(loser);
    std::vector<CTransactionRef> cone{loser};
    for (uint32_t i{0}; i < 150; ++i) {
        cone.push_back(admission_test::SignedChild(wallet, loser, i, true));
        AdmitDirectly(cone.back());
    }
    const auto mempool_grandchild{admission_test::SignedChild(wallet, cone[5], 0, true, 2)};
    AdmitDirectly(mempool_grandchild);
    cone.push_back(mempool_grandchild);
    const auto held_grandchild{admission_test::SignedChild(wallet, cone[5], 0, true, 4)};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, held_grandchild).status == ss::BodyStatus::held);
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 2, winner).status == ss::BodyStatus::held);
    Freeze({winner});
    BOOST_REQUIRE(MempoolReaches([&] { return InMempool(winner); }));
    for (const auto &tx : cone) BOOST_CHECK(!InMempool(tx));
    BOOST_CHECK(!WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held_grandchild).has_value()));
    BOOST_CHECK_EQUAL(HostCounter("losers_removed"), int64_t(cone.size()));
    BOOST_CHECK_LE(HostCounter("loser_step_most"), 64);
    BOOST_CHECK_GE(HostCounter("loser_steps"), 3);
}

BOOST_AUTO_TEST_CASE(body_conflicting_with_a_frozen_body_is_refused) {
    StartHost();
    const auto output{wallet.outputs[next_output++]};
    const auto frozen{admission_test::SignedSpend(wallet, {output}, 2, true, 2)};
    const auto other{admission_test::SignedSpend(wallet, {output}, 2, true, 4)};
    AdmitDirectly(frozen);
    Settle();
    Freeze({frozen});
    const auto outcome{FetchAndOutcome(PEER_A, 1, other)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::frozen_conflict);
    BOOST_CHECK(outcome.conflict_outpoints.empty());
    BOOST_CHECK_EQUAL(HostCounter("held_size"), 0);
    BOOST_CHECK_EQUAL(HostCounter("penalized"), 0);
}

BOOST_AUTO_TEST_CASE(a_miner_avoids_the_loser_until_the_drop_is_done) {
    StartHost();
    const auto [loser, winner]{Conflict()};
    const auto child{admission_test::SignedChild(wallet, loser, 0, true)};
    AdmitDirectly(child);
    BOOST_CHECK(FetchAndOutcome(PEER_A, 1, winner).status == ss::BodyStatus::held);
    // Ordinary selection before the freeze reads the mempool, the node's own side.
    {
        BOOST_CHECK(!host->RestrictsOrdinarySelection(tip_hash()));
        BOOST_CHECK(!host->SpendsFrozenInput(*loser));
    }
    // cs_main held, so the drop can't start and the loser is still there.
    LOCK(cs_main);
    Freeze({winner});
    BOOST_CHECK(host->RestrictsOrdinarySelection(tip_hash()));
    BOOST_CHECK(host->SpendsFrozenInput(*loser));
    BOOST_CHECK(!host->SpendsFrozenInput(*winner));
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(host->FindHeld(*winner).has_value());
    BOOST_CHECK(host->IsHeldTxId(winner->GetId()));
    BOOST_CHECK(m_node.mempool->exists(loser->GetId()));
}

BOOST_AUTO_TEST_CASE(a_held_loser_of_a_frozen_mempool_body_is_never_mined) {
    // A batch frozen wholly in the mempool posts no drop job, so a held rival
    // of one of its bodies stays held until the tip. A template, from the
    // overlay or the mempool, never takes it.
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    const auto [winner, held_loser]{Conflict()};
    BOOST_REQUIRE(FetchAndOutcome(PEER_A, 1, held_loser).status == ss::BodyStatus::held);
    Freeze({winner});
    BOOST_CHECK(!host->RestrictsOrdinarySelection(tip_hash()));
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return host->FindHeld(*held_loser).has_value()));
    const auto block{PrepareBlock(GetConfig(), m_node, wallet.script_pub_key)};
    bool has_winner{false};
    for (const auto &tx : block->vtx) {
        BOOST_CHECK(tx->GetId() != held_loser->GetId());
        has_winner = has_winner || tx->GetHash() == winner->GetHash();
    }
    BOOST_CHECK(has_winner);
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

namespace {
ss::BodyOutcome ChildRefusedAtItsDeadline(OrderSetup &t) {
    const auto parent{t.NewTx()};
    const auto child{admission_test::SignedChild(t.wallet, parent, 0, true)};
    t.Fetch(OrderSetup::PEER_A, t.ShortIdOf(child), 7);
    t.SendBody(OrderSetup::PEER_A, 7, child);
    BOOST_REQUIRE(t.OutcomeArrives(7));
    const auto outcomes{t.state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK_EQUAL(t.HostCounter("wait_refused_deadline"), 1);
    return outcomes[0];
}
} // namespace

BOOST_AUTO_TEST_CASE(child_past_its_waiting_deadline_is_a_budget_refusal) {
    // Its parent can still arrive, so the refusal mustn't last until the tip.
    args.ForceSetArg("-snowstormfetchtimeoutms", "200");
    StartHost();
    const auto outcome{ChildRefusedAtItsDeadline(*this)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::hold_budget);
}

BOOST_AUTO_TEST_CASE(child_past_its_waiting_deadline_as_context_for_a_control) {
    args.ForceSetArg("-snowstormfetchtimeoutms", "200");
    args.ForceSetArg("-snowstormwaittransient", "0");
    StartHost();
    const auto outcome{ChildRefusedAtItsDeadline(*this)};
    BOOST_CHECK(outcome.status == ss::BodyStatus::refused);
    BOOST_CHECK(outcome.refusal == ss::RefusalReason::context);
}

namespace {
//! Has `peer` deliver a child whose parent nobody has, as fetch `id`.
void SendOrphan(OrderSetup &t, NodeId peer, uint64_t id) {
    const auto parent{t.NewTx()};
    const auto child{admission_test::SignedChild(t.wallet, parent, 0, true)};
    t.Fetch(peer, t.ShortIdOf(child), id);
    t.SendBody(peer, id, child);
}
void WaitForWaiting(OrderSetup &t, int64_t count) {
    for (int i{0}; i < 200 && t.FetchCounter("waiting_for_parent") < count; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(one_donor_can_fill_the_waiting_set) {
    // Review of contract v5.12, M1: with no share per donor, one fills the set.
    args.ForceSetArg("-snowstormwaitcap", "8");
    args.ForceSetArg("-snowstormwaitshare", "0");
    StartHost();
    for (uint64_t id{1}; id <= 8; ++id) SendOrphan(*this, PEER_A, id);
    WaitForWaiting(*this, 8);
    BOOST_CHECK_EQUAL(FetchCounter("waiting_for_parent"), 8);
    SendOrphan(*this, PEER_B, 9);
    BOOST_REQUIRE(OutcomeArrives(9));
    BOOST_CHECK(state->Outcomes(9)[0].refusal == ss::RefusalReason::hold_budget);
    // A full waiting set is the node's: another donor would meet it too.
    BOOST_CHECK(state->Outcomes(9)[0].hold_scope == ss::HoldScope::node);
    BOOST_CHECK_EQUAL(HostCounter("wait_refused_cap"), 1);
}

BOOST_AUTO_TEST_CASE(a_donor_share_leaves_room_for_others) {
    args.ForceSetArg("-snowstormwaitcap", "8");
    args.ForceSetArg("-snowstormwaitshare", "4");
    args.ForceSetArg("-snowstormwaitsharepressure", "0");
    StartHost();
    for (uint64_t id{1}; id <= 3; ++id) SendOrphan(*this, PEER_A, id);
    BOOST_REQUIRE(OutcomeArrives(3));
    BOOST_CHECK(state->Outcomes(3)[0].refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK(state->Outcomes(3)[0].hold_scope == ss::HoldScope::donor);
    BOOST_CHECK_EQUAL(HostCounter("wait_refused_share"), 1);
    BOOST_CHECK_EQUAL(FetchCounter("waiting_for_parent"), 2);
    SendOrphan(*this, PEER_B, 4);
    WaitForWaiting(*this, 3);
    BOOST_CHECK_EQUAL(FetchCounter("waiting_for_parent"), 3);
    BOOST_CHECK(state->Outcomes(4).empty());
}

BOOST_AUTO_TEST_CASE(a_pressure_share_lets_one_donor_use_the_empty_half) {
    args.ForceSetArg("-snowstormwaitcap", "8");
    args.ForceSetArg("-snowstormwaitshare", "4");
    args.ForceSetArg("-snowstormwaitsharepressure", "1");
    StartHost();
    // One donor tries to fill the set: it takes the empty half, then its share
    // of 2 binds, since it already holds 4.
    for (uint64_t id{1}; id <= 6; ++id) SendOrphan(*this, PEER_A, id);
    BOOST_REQUIRE(OutcomeArrives(5));
    BOOST_REQUIRE(OutcomeArrives(6));
    BOOST_CHECK(state->Outcomes(5)[0].refusal == ss::RefusalReason::hold_budget);
    BOOST_CHECK_EQUAL(HostCounter("wait_refused_share"), 2);
    BOOST_CHECK_EQUAL(FetchCounter("waiting_for_parent"), 4);
    // A second donor still finds room.
    SendOrphan(*this, PEER_B, 7);
    SendOrphan(*this, PEER_B, 8);
    WaitForWaiting(*this, 6);
    BOOST_CHECK_EQUAL(FetchCounter("waiting_for_parent"), 6);
    BOOST_CHECK(state->Outcomes(7).empty());
    BOOST_CHECK(state->Outcomes(8).empty());
}

BOOST_AUTO_TEST_CASE(a_child_past_its_deadline_can_charge_its_donor) {
    args.ForceSetArg("-snowstormfetchtimeoutms", "200");
    args.ForceSetArg("-snowstormwaitchargedonor", "1");
    StartHost();
    SendOrphan(*this, PEER_A, 7);
    BOOST_REQUIRE(OutcomeArrives(7));
    const auto outcomes{state->Outcomes(7)};
    BOOST_REQUIRE_EQUAL(outcomes.size(), 1U);
    BOOST_CHECK(outcomes[0].status == ss::BodyStatus::not_found);
    BOOST_CHECK_EQUAL(HostCounter("wait_refused_deadline"), 1);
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
    // All peers together have 200 MB. 190 of these frames fit with their overhead, and
    // the 191st doesn't, whichever peer sends it.
    for (int i{0}; i < 190 - 32; ++i) {
        SendCore(/*peer=*/20 + i / 16, frame);
    }
    SendCore(/*peer=*/40, frame);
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

//! Two nodes 262,000 transactions apart: one peer's reply is 6.39 MB in four
//! messages, and it sends one a second.
BOOST_AUTO_TEST_CASE(a_large_reply_every_second_is_taken) {
    StartHost();
    std::vector<uint8_t> frame(1'598'200);
    frame[0] = ss::WIRE_VERSION_DIFFERENCES;
    frame[1] = uint8_t(ss::Kind::reply);
    for (int second{0}; second < 4; ++second) {
        if (second > 0) std::this_thread::sleep_for(std::chrono::milliseconds{1000});
        for (int i{0}; i < 4; ++i) {
            DataStream recv{MakeByteSpan(frame)};
            BOOST_CHECK(!host->OnMessage(PEER_A, std::string{node::SNOWSTORM_MSG_CORE}, recv));
        }
        Settle();
    }
    BOOST_CHECK_EQUAL(HostCounter("replies_over_limit"), 0);
    BOOST_CHECK_EQUAL(HostCounter("inbox_drops"), 0);
}

// A reply far larger than this node has reason to expect waits until the owner has
// read what came after it. Its bytes stay charged meanwhile, and then it is read.
BOOST_AUTO_TEST_CASE(a_reply_larger_than_expected_waits_for_the_others) {
    StartHost();
    const auto frame_of{[&](NodeId peer, ss::Kind kind, size_t size) {
        std::vector<uint8_t> frame(size);
        frame[0] = ss::WIRE_VERSION_DIFFERENCES;
        frame[1] = uint8_t(kind);
        WriteLE64(&frame[ss::COMMON_HEADER_BYTES - 8], 100 + uint64_t(peer));
        return frame;
    }};
    const auto send{[&](NodeId peer, size_t size) {
        const auto frame{frame_of(peer, ss::Kind::reply, size)};
        DataStream recv{MakeByteSpan(frame)};
        host->OnMessage(peer, std::string{node::SNOWSTORM_MSG_CORE}, recv);
    }};
    // A round of all nine peers.
    {
        std::lock_guard lock{state->mutex};
        for (NodeId peer{PEER_A}; peer < PEER_A + 9; ++peer) {
            state->script.push_back(ss::Send{snowstorm::PeerId(peer) + 1,
                                             frame_of(peer, ss::Kind::poll, 200)});
        }
    }
    SendCore(PEER_A);
    Settle();
    size_t before{0};
    {
        std::lock_guard lock{state->mutex};
        before = state->events.size();
        state->stall_on = Index<ss::WireMessage>();
    }
    SendCore(PEER_A);
    BOOST_REQUIRE(state->WaitFor([&] { return state->stalled; }));
    send(PEER_A, 1'500'000);
    for (NodeId peer{PEER_B}; peer < PEER_A + 5; ++peer) send(peer, 1000);
    state->Open();
    Settle();
    std::vector<snowstorm::PeerId> read;
    {
        std::lock_guard lock{state->mutex};
        for (size_t i{before}; i < state->events.size(); ++i) {
            if (const auto *w{std::get_if<ss::WireMessage>(&state->events[i])}) read.push_back(w->peer);
        }
    }
    // The first is the frame that stalled the owner.
    const auto id{[](NodeId peer) { return snowstorm::PeerId(peer) + 1; }};
    BOOST_CHECK((read == std::vector<snowstorm::PeerId>{id(PEER_A), id(PEER_B), id(PEER_A + 2),
                                                        id(PEER_A + 3), id(PEER_A + 4), id(PEER_A)}));
    BOOST_CHECK_EQUAL(HostCounter("replies_waited"), 1);
    BOOST_CHECK_EQUAL(HostCounter("replies_waiting"), 0);
    // Five of the nine as far away is most of them: nobody waits.
    for (NodeId peer{PEER_B}; peer < PEER_A + 5; ++peer) send(peer, 1'600'000);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("expected_reply_bytes"), 1'500'000);
    BOOST_CHECK_EQUAL(HostCounter("inbox_drops"), 0);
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

// Snowstorm is on for a tip exactly when ss::rounds_may_open held when its
// TipChanged went out: at least the minimum polled peers, which is K (37 here)
// unless -snowstormminpolled lowers it on regtest. It stays so for the whole
// tip. A round polls every pollable peer below 37 and samples 37 from there.
// Off, the host relays ordinarily. The network-size estimate is reported and
// decides nothing.
BOOST_AUTO_TEST_CASE(snowstorm_is_on_or_off_for_each_tip) {
    args.ForceSetArg("-snowstormminpolled", "9");
    StartHost();
    const auto on{[&] { return Info()["host"]["in_rounds"].get_bool(); }};
    const auto exclusive{[&] { return Info()["host"]["exclusive_relay"].get_bool(); }};
    const auto polled{[&] { return Info()["host"]["polled_per_round"].getInt<int>(); }};
    const auto may_open{[&] { return Info()["host"]["rounds_may_open"].get_bool(); }};
    const auto closed{[&] { return Info()["host"]["rounds_closed"].get_str(); }};
    BOOST_CHECK_EQUAL(Info()["host"]["min_polled"].getInt<int>(), 9);
    // The first tip went out before the nine peers: off, and ordinary relay.
    BOOST_CHECK(!on());
    BOOST_CHECK(!exclusive());
    // Nine peers, the minimum: on, whatever the estimate says.
    network_size = 1000;
    NextTip();
    BOOST_CHECK(on());
    BOOST_CHECK(may_open());
    BOOST_CHECK(exclusive());
    BOOST_CHECK_EQUAL(closed(), "");
    BOOST_CHECK_EQUAL(polled(), 9);
    // The estimate is reported as it was sampled for the tip.
    BOOST_CHECK_EQUAL(Info()["host"]["network_size_at_tip"].get_real(), 1000);
    network_size = 0;
    for (NodeId peer{100}; peer < 128; ++peer) {
        host->OnPeerReady(peer, std::chrono::milliseconds{1}, /*outbound=*/true, /*differences=*/true);
    }
    // An inbound peer doesn't count.
    host->OnPeerReady(99, std::chrono::milliseconds{1}, /*outbound=*/false, /*differences=*/true);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 37);
    BOOST_CHECK_EQUAL(polled(), 37);
    host->OnPeerReady(128, std::chrono::milliseconds{1}, /*outbound=*/true, /*differences=*/true);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 38);
    BOOST_CHECK_EQUAL(polled(), 37);
    // Losing peers within the tip keeps it on, but below the minimum (8 of 9)
    // rounds pause, and so does exclusive relay, at once; regaining one
    // resumes both.
    for (NodeId peer{100}; peer <= 128; ++peer) host->OnPeerGone(peer);
    host->OnPeerGone(PEER_A);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 8);
    BOOST_CHECK(on());
    BOOST_CHECK(!may_open());
    BOOST_CHECK(!exclusive());
    BOOST_CHECK_EQUAL(closed(), "polled 8 of minimum 9");
    host->OnPeerReady(PEER_A, std::chrono::milliseconds{1}, /*outbound=*/true, /*differences=*/true);
    Settle();
    BOOST_CHECK(may_open());
    BOOST_CHECK(exclusive());
    // Losing every one within the tip keeps it on, and the next tip turns it off.
    for (NodeId peer{PEER_A}; peer < PEER_A + 9; ++peer) host->OnPeerGone(peer);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 0);
    BOOST_CHECK(on());
    BOOST_CHECK(!may_open());
    NextTip();
    BOOST_CHECK(!on());
    BOOST_CHECK(!exclusive());
    BOOST_CHECK_EQUAL(closed(), "polled 0 of minimum 9");
}

// With the default minimum, K, nine peers are off for every tip, whatever the
// estimate: no estimate can open rounds below K.
BOOST_AUTO_TEST_CASE(below_the_sample_size_no_estimate_opens_rounds) {
    StartHost();
    BOOST_CHECK_EQUAL(Info()["host"]["min_polled"].getInt<int>(), 37);
    for (const double size : {0.0, 1.0, 9.0, 10.0}) {
        network_size = size;
        NextTip();
        BOOST_CHECK(!Info()["host"]["in_rounds"].get_bool());
        BOOST_CHECK(!Info()["host"]["rounds_may_open"].get_bool());
        BOOST_CHECK_EQUAL(Info()["host"]["rounds_closed"].get_str(), "polled 9 of minimum 37");
    }
}

// Only outbound peers may be sampled, since an attacker chooses who connects
// inbound. Inbound peers are still announced, so their polls are answered.
BOOST_AUTO_TEST_CASE(only_outbound_peers_are_pollable) {
    StartHost();
    host->OnPeerReady(40, std::chrono::milliseconds{1}, /*outbound=*/false, /*differences=*/true);
    host->OnPeerReady(41, std::chrono::milliseconds{1}, /*outbound=*/true, /*differences=*/true);
    Settle();
    const auto pollable{[&](NodeId peer) -> std::optional<bool> {
        std::lock_guard lock{state->mutex};
        for (const auto &event : state->events) {
            if (const auto *c{std::get_if<ss::PeerConnected>(&event)};
                c && c->peer == snowstorm::PeerId(peer) + 1) {
                return c->caps.pollable;
            }
        }
        return std::nullopt;
    }};
    BOOST_CHECK(pollable(40) == std::optional<bool>{false});
    BOOST_CHECK(pollable(41) == std::optional<bool>{true});
    BOOST_CHECK_EQUAL(HostCounter("peers"), 11);
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 10);
    // A disconnect lowers the count only for a pollable peer.
    host->OnPeerGone(40);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 10);
    host->OnPeerGone(41);
    Settle();
    BOOST_CHECK_EQUAL(HostCounter("pollable_peers"), 9);
}

// A poll counts as unanswered only once the core's longest round has passed
// with no reply. Polls sent faster than replies come back, as when tips arrive
// quickly, are not silence, however many there are.
BOOST_AUTO_TEST_CASE(polls_outpacing_their_replies_are_no_silence) {
    args.ForceSetArg("-snowstormsilentpolllimit", "1");
    StartHost();
    for (int i{0}; i < 20; ++i) PollPeer(PEER_A);
    BOOST_CHECK_EQUAL(HostCounter("silent_peers_replaced"), 0);
    // Nor do replies of any kind, abstentions included, change that.
    const NodeId answers{PEER_A + 2};
    for (const ss::Kind kind : {ss::Kind::reply, ss::Kind::reply_match, ss::Kind::reply_diff,
                                ss::Kind::reply_abstain, ss::Kind::repair_reply}) {
        PollPeer(answers);
        PollPeer(answers);
        ReplyFrom(answers, kind);
    }
    for (const ss::AbstainReason reason :
         {ss::AbstainReason::resource_limited, ss::AbstainReason::behind_epoch,
          ss::AbstainReason::prefix_mismatch, ss::AbstainReason::tip_mismatch}) {
        PollPeer(answers);
        ReplyFrom(answers, ss::Kind::reply_abstain, reason);
    }
    BOOST_CHECK_EQUAL(HostCounter("silent_peers_replaced"), 0);
}

// The host's own body requests for a frozen absent member's id space.
constexpr uint64_t ABSENT_REQUEST{uint64_t{1} << 63};

// A member frozen by votes that this node lacks is asked of the pollable peers
// one at a time, in PeerId order, and admitted under the node's own policy.
// Until then no overlay containing it fills a template.
BOOST_AUTO_TEST_CASE(a_frozen_absent_member_is_fetched_and_admitted) {
    StartHost();
    const auto present{NewTx()};
    AdmitDirectly(present);
    const auto absent{NewTx()};
    Settle();
    FreezeWithAbsent(present, absent);
    BOOST_CHECK_EQUAL(FrozenCounter("absent"), 1);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_requests"), 1);
    BOOST_CHECK(!Overlay());

    // The first peer has none, the second sends another body: both fail.
    SendNotFound(PEER_A, ABSENT_REQUEST | 1);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_requests"), 2);
    SendBody(PEER_A + 1, ABSENT_REQUEST | 2, NewTx());
    Settle();
    BOOST_CHECK_EQUAL(FrozenCounter("absent_requests"), 3);
    // The third has it.
    SendBody(PEER_A + 2, ABSENT_REQUEST | 3, absent);
    BOOST_REQUIRE(MempoolReaches([&] { return InMempool(absent); }));
    BOOST_REQUIRE(state->WaitFor([&] {
        for (const auto &e : state->events) {
            if (const auto *a{std::get_if<ss::TxAdmitted>(&e)};
                a && a->entry.tx->tx_hash() == Bytes32(absent->GetHash())) {
                return true;
            }
        }
        return false;
    }));
    Settle();
    BOOST_CHECK_EQUAL(FrozenCounter("absent_filled"), 1);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_given_up"), 0);
    const auto overlay{Overlay()};
    BOOST_REQUIRE(overlay);
    BOOST_CHECK_EQUAL(overlay->batch.size(), 2U);
    BOOST_CHECK_EQUAL(overlay->cumulative_size, 2U);
}

// Once every peer present at the freeze has failed, the member stays absent
// until the tip.
BOOST_AUTO_TEST_CASE(a_frozen_absent_member_nobody_serves_stays_absent) {
    StartHost();
    const auto present{NewTx()};
    AdmitDirectly(present);
    const auto absent{NewTx()};
    Settle();
    FreezeWithAbsent(present, absent);
    for (uint64_t i{1}; i <= 9; ++i) SendNotFound(PEER_A + NodeId(i) - 1, ABSENT_REQUEST | i);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_requests"), 9);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_given_up"), 1);
    BOOST_CHECK(!Overlay());
    // A late answer finds nothing to fill.
    SendBody(PEER_A, ABSENT_REQUEST | 1, absent);
    Settle();
    BOOST_CHECK(!InMempool(absent));
    BOOST_CHECK_EQUAL(FrozenCounter("absent_filled"), 0);
}

// A chained burst can freeze a parent and its child that this node both lacks.
// Each is asked for at once, and the child's body can come first, its parent
// still missing. The child waits for that fetch rather than being given up, and
// once the parent is admitted so is the child, and the batch is whole.
//
// This is the whole proof of that path. Through the daemon it can't be staged:
// the core keeps a refused transaction as an absent member only if the refusal
// falls between the node's own cut and the freeze of that same round, which
// the clocks of the node and of its peers decide. Here the core is scripted.
BOOST_AUTO_TEST_CASE(an_absent_child_waits_for_its_absent_parent) {
    StartHost();
    const auto present{NewTx()};
    AdmitDirectly(present);
    const auto parent{NewTx()};
    const auto child{admission_test::SignedChild(wallet, parent, 0, true)};
    Settle();
    FreezeWithAbsent(present, {parent, child});
    BOOST_CHECK_EQUAL(FrozenCounter("absent"), 2);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_requests"), 2);
    // Both are asked of the first peer, in key order.
    const bool parent_first{ss::TxKey{Bytes32(parent->GetId()), Bytes32(parent->GetHash())} <
                            ss::TxKey{Bytes32(child->GetId()), Bytes32(child->GetHash())}};
    const uint64_t parent_request{ABSENT_REQUEST | (parent_first ? 1U : 2U)};
    const uint64_t child_request{ABSENT_REQUEST | (parent_first ? 2U : 1U)};
    SendBody(PEER_A, child_request, child);
    BOOST_REQUIRE(MempoolReaches([&] { return FrozenCounter("absent_parent_waits") == 1; }));
    BOOST_CHECK(!InMempool(child));
    BOOST_CHECK_EQUAL(FrozenCounter("absent_given_up"), 0);
    SendBody(PEER_A, parent_request, parent);
    BOOST_REQUIRE(MempoolReaches([&] { return InMempool(parent) && InMempool(child); }));
    BOOST_REQUIRE(state->WaitFor([&] {
        size_t admitted{0};
        for (const auto &e : state->events) {
            if (const auto *a{std::get_if<ss::TxAdmitted>(&e)};
                a && (a->entry.tx->tx_hash() == Bytes32(parent->GetHash()) ||
                      a->entry.tx->tx_hash() == Bytes32(child->GetHash()))) {
                ++admitted;
            }
        }
        return admitted == 2;
    }));
    Settle();
    BOOST_CHECK_EQUAL(FrozenCounter("absent"), 2);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_filled"), 2);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_given_up"), 0);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_parent_waits"), 1);
    // The first peer asked had both: neither was asked of a second, so neither
    // was absent for longer than one fetch.
    BOOST_CHECK_EQUAL(FrozenCounter("absent_requests"), 2);
    // Every member is in place, so the overlay, with the frozen root, is usable.
    const auto overlay{Overlay()};
    BOOST_REQUIRE(overlay);
    BOOST_CHECK_EQUAL(overlay->batch.size(), 3U);
    BOOST_CHECK_EQUAL(Info()["frozen"]["overlay_root"].get_str(), std::string(62, '0') + "01");
}

// A child whose absent parent is given up is given up with it.
BOOST_AUTO_TEST_CASE(an_absent_child_is_given_up_with_its_parent) {
    StartHost();
    const auto present{NewTx()};
    AdmitDirectly(present);
    const auto parent{NewTx()};
    const auto child{admission_test::SignedChild(wallet, parent, 0, true)};
    Settle();
    FreezeWithAbsent(present, {parent, child});
    const bool parent_first{ss::TxKey{Bytes32(parent->GetId()), Bytes32(parent->GetHash())} <
                            ss::TxKey{Bytes32(child->GetId()), Bytes32(child->GetHash())}};
    SendBody(PEER_A, ABSENT_REQUEST | (parent_first ? 2U : 1U), child);
    BOOST_REQUIRE(MempoolReaches([&] { return FrozenCounter("absent_parent_waits") == 1; }));
    // Nobody has the parent: the first request, then one per remaining peer.
    SendNotFound(PEER_A, ABSENT_REQUEST | (parent_first ? 1U : 2U));
    for (uint64_t i{3}; i <= 10; ++i) SendNotFound(PEER_A + NodeId(i) - 2, ABSENT_REQUEST | i);
    BOOST_CHECK_EQUAL(FrozenCounter("absent_given_up"), 2);
    BOOST_CHECK(!InMempool(child));
    BOOST_CHECK(!Overlay());
}

// A template holds the overlay one behind the newest complete one: a peer
// that has not yet frozen the newest still holds that one, and rebuilds the
// block from it.
BOOST_AUTO_TEST_CASE(a_template_holds_the_overlay_before_the_newest) {
    StartHost();
    const auto a{NewTx()}, b{NewTx()}, c{NewTx()};
    for (const auto &tx : {a, b, c}) AdmitDirectly(tx);
    Settle();
    // Nothing frozen on this tip: no overlay, as before.
    BOOST_CHECK(!Overlay());
    // The tip's only overlay is the one a template holds.
    FreezeOn(0, 1, {a});
    auto overlay{Overlay()};
    BOOST_REQUIRE(overlay);
    BOOST_CHECK_EQUAL(overlay->cumulative_size, 1U);
    BOOST_CHECK(overlay->batch == std::vector<CTransactionRef>{a});
    // Two: the older.
    FreezeOn(1, 2, {b});
    overlay = Overlay();
    BOOST_REQUIRE(overlay);
    BOOST_CHECK_EQUAL(overlay->cumulative_size, 1U);
    BOOST_CHECK(overlay->batch == std::vector<CTransactionRef>{a});
    // Three: the middle one, which holds the first.
    FreezeOn(2, 3, {c});
    overlay = Overlay();
    BOOST_REQUIRE(overlay);
    BOOST_CHECK_EQUAL(overlay->cumulative_size, 2U);
    BOOST_CHECK(overlay->batch == std::vector<CTransactionRef>{b});
}

// A newest overlay with an absent member can't fill a block: the one behind
// is counted from the newest complete one.
BOOST_AUTO_TEST_CASE(an_incomplete_newest_overlay_is_passed_over) {
    StartHost();
    const auto a{NewTx()}, b{NewTx()}, c{NewTx()};
    for (const auto &tx : {a, b, c}) AdmitDirectly(tx);
    const auto absent{NewTx()};
    Settle();
    FreezeOn(0, 1, {a});
    FreezeOn(1, 2, {b});
    FreezeOn(2, 3, {c}, {absent});
    BOOST_CHECK_EQUAL(FrozenCounter("absent"), 1);
    const auto overlay{Overlay()};
    BOOST_REQUIRE(overlay);
    BOOST_CHECK_EQUAL(overlay->cumulative_size, 1U);
    BOOST_CHECK(overlay->batch == std::vector<CTransactionRef>{a});
}

BOOST_AUTO_TEST_CASE(no_mempool_template_while_host_runs) {
    // The published snapshot's template is selected over the mempool without
    // asking the host. While a host runs the block assembler builds every
    // template (node::AssemblerBuildsTemplates), and the snapshot carries none.
    const auto publish{[&] {
        LOCK(cs_main);
        node::PublishChainTipSnapshot(*m_node.chainman, m_node.mempool.get());
    }};
    auto &publisher{node::GetGlobalSnapshotPublisher()};
    publish();
    BOOST_CHECK(!node::AssemblerBuildsTemplates());
    BOOST_CHECK(publisher.Load()->mining_template.template_valid);
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    BOOST_CHECK(node::AssemblerBuildsTemplates());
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

BOOST_AUTO_TEST_CASE(the_pool_assembles_again_for_the_mempool_within_a_share_of_time) {
    using namespace std::chrono_literals;
    using Pool = lotus::v2::node::MiningPoolManager;
    // A cheap build is repeated for every change of the mempool.
    BOOST_CHECK(Pool::AssembleAgainForMempool(0us, 0us));
    BOOST_CHECK(Pool::AssembleAgainForMempool(1us, 49'999us));
    // A dear one only when twenty times its duration has passed.
    BOOST_CHECK(!Pool::AssembleAgainForMempool(0us, 50ms));
    BOOST_CHECK(!Pool::AssembleAgainForMempool(999'999us, 50ms));
    BOOST_CHECK(Pool::AssembleAgainForMempool(1s, 50ms));
    BOOST_CHECK(!Pool::AssembleAgainForMempool(13s, 700ms));
    BOOST_CHECK(Pool::AssembleAgainForMempool(14s, 700ms));
}

BOOST_AUTO_TEST_CASE(a_pool_job_holds_the_frozen_overlay_and_nothing_else) {
    // The pool builds its jobs from a template. While a host runs that
    // template is the block assembler's: the overlay the host froze, without
    // the mempool's other transactions.
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    const auto frozen{NewTx(1000)};
    const auto other{NewTx(1000)};
    AdmitDirectly(frozen);
    AdmitDirectly(other);
    BOOST_REQUIRE(InMempool(frozen));
    BOOST_REQUIRE(InMempool(other));

    const auto pubkey{coinbaseKey.GetPubKey()};
    ArgsManager pool_args;
    pool_args.ForceSetArg(
        "-pooladdress",
        lotus::v2::EncodeKeyHashAddress(
            lotus::v2::AddressNetwork::REGTEST,
            lotus::v2::NativeKeyHash(
                std::span<const uint8_t, 32>(pubkey.data() + 1, 32))));
    lotus::v2::node::MiningPoolManager pool;
    pool.Configure(pool_args, GetConfig());
    const auto job_txs{[&] {
        lotus::v2::node::PoolJob job;
        pool.GetMiningJobJSON(GetConfig(), m_node, "default", &job);
        std::set<TxId> ids;
        for (const auto &tx : *job.template_txs) ids.insert(tx->GetId());
        return ids;
    }};
    // Nothing frozen yet: selection is ordinary.
    BOOST_CHECK(job_txs() == (std::set<TxId>{frozen->GetId(), other->GetId()}));

    const int64_t built{Info()["template"]["frozen"].getInt<int64_t>()};
    Freeze({frozen});
    BOOST_REQUIRE(Overlay());
    // The freeze replaces the template the pool kept, at once.
    BOOST_CHECK(job_txs() == std::set<TxId>{frozen->GetId()});
    BOOST_CHECK_GT(Info()["template"]["frozen"].getInt<int64_t>(), built);
}

namespace {
//! Counts the log lines holding `text` while it lives.
class LogLinesWith {
public:
    explicit LogLinesWith(std::string text) : m_text{std::move(text)} {
        // Lines logged before are written by the logger thread now.
        LogInstance().Flush();
        m_callback = LogInstance().PushBackCallback(
            [this](const std::string &line) {
                if (line.find(m_text) != std::string::npos) ++m_count;
            });
    }
    ~LogLinesWith() { LogInstance().DeleteCallback(m_callback); }
    //! The count since the last call.
    int Take() {
        // Lines are written by the logger thread.
        LogInstance().Flush();
        return m_count.exchange(0);
    }

private:
    const std::string m_text;
    std::atomic<int> m_count{0};
    std::list<std::function<void(const std::string &)>>::iterator m_callback;
};

std::vector<lotus::v2::MonetaryOrdinaryTx>
AccountingOf(const node::CBlockTemplate &built) {
    std::vector<lotus::v2::MonetaryOrdinaryTx> accounting;
    for (size_t i = 1; i < built.entries.size(); ++i) {
        accounting.push_back(
            V2OrdinaryAccounting(*built.entries[i].tx, built.entries[i].fees));
    }
    return accounting;
}
} // namespace

BOOST_AUTO_TEST_CASE(a_template_is_checked_in_full_once_per_tip_and_overlay) {
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    const auto a{NewTx(1000)}, b{NewTx(1000)}, c{NewTx(1000)};
    for (const auto &tx : {a, b, c}) AdmitDirectly(tx);
    FreezeOn(0, 1, {a});
    BOOST_REQUIRE(Overlay());
    LogLinesWith remembered{"already checked on"};
    const auto build{[&](const CTxOut &payout) {
        return node::BlockAssembler{node::BlockFitter(GetConfig()),
                                    m_node.chainman->ActiveChainstate(),
                                    m_node.mempool.get(),
                                    node::BlockAssembler::Options{},
                                    nullptr}
            .CreateNewBlock(payout);
    }};
    const CTxOut anyone{OpTrueOutput(Amount::zero())};
    const CTxOut other{V0LeafOutput(Amount::zero(), CScript() << OP_TRUE)};

    const auto first{build(anyone)};
    BOOST_CHECK_EQUAL(remembered.Take(), 0);
    BOOST_REQUIRE_EQUAL(first->block.vtx.size(), 2U);
    BOOST_CHECK(first->block.vtx[1] == a);
    // Another payee: the transactions are not checked again, and the block
    // differs only in its coinbase and what holds it.
    const auto second{build(other)};
    BOOST_CHECK_EQUAL(remembered.Take(), 1);
    BOOST_REQUIRE_EQUAL(second->block.vtx.size(), 2U);
    BOOST_CHECK(second->block.vtx[1] == a);
    BOOST_CHECK(*first->block.vtx[0] != *second->block.vtx[0]);
    BOOST_CHECK(first->block.hashStateRoot == second->block.hashStateRoot);
    BOOST_CHECK_EQUAL(first->block.nBits, second->block.nBits);

    // What a coinbase or a time can get wrong is still checked on a block
    // whose transactions were.
    const auto check{[&](CBlock block) {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.SetSize(GetSerializeSize(block));
        LOCK(cs_main);
        BlockValidationState state;
        node::TestTemplateValidity(state, m_node.chainman->ActiveChainstate(),
                                   block, m_node.chainman->ActiveTip(),
                                   AccountingOf(*second));
        return state.IsValid() ? std::string{} : state.GetRejectReason();
    }};
    const auto with_coinbase{[&](const std::function<void(CMutableTransaction &)>
                                     &change) {
        CBlock block{second->block};
        CMutableTransaction coinbase{*block.vtx[0]};
        change(coinbase);
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
        return block;
    }};
    BOOST_CHECK_EQUAL(check(second->block), "");
    BOOST_CHECK_EQUAL(check(with_coinbase([&](CMutableTransaction &coinbase) {
                          const auto payees{node::GetCoinbasePayees(
                              nullptr, Params().GetConsensus(),
                              second->block.hashPrevBlock,
                              int(second->block.nHeight) - 1)};
                          node::PayCoinbaseShares(
                              coinbase, other, payees,
                              node::SplitCoinbaseClaim(
                                  payees, CTransaction{coinbase}.GetValueOut() + SATOSHI));
                      })),
                      "bad-cb-amount");
    BOOST_CHECK_EQUAL(check(with_coinbase([&](CMutableTransaction &coinbase) {
                          coinbase.vin = node::CreateCoinbaseShell(
                                             7, second->block.hashPrevBlock,
                                             int(second->block.nHeight) + 1)
                                             .vin;
                      })),
                      "bad-cb-height");
    CBlock early{second->block};
    early.SetBlockTime(
        WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()
                               ->GetMedianTimePast()));
    BOOST_CHECK_EQUAL(check(early), "time-too-old");
    CBlock late{second->block};
    late.SetBlockTime(GetTime() + 3 * 60 * 60);
    BOOST_CHECK_EQUAL(check(late), "time-too-new");
    BOOST_CHECK_EQUAL(remembered.Take(), 5);

    // A freeze on top: the template still holds the overlay before it.
    FreezeOn(1, 2, {b});
    BOOST_CHECK(build(anyone)->block.vtx.at(1) == a);
    BOOST_CHECK_EQUAL(remembered.Take(), 1);
    // Another: the template moves on and is checked in full, once.
    FreezeOn(2, 3, {c});
    BOOST_CHECK_EQUAL(build(anyone)->block.vtx.size(), 3U);
    BOOST_CHECK_EQUAL(remembered.Take(), 0);
    BOOST_CHECK_EQUAL(build(other)->block.vtx.size(), 3U);
    BOOST_CHECK_EQUAL(remembered.Take(), 1);

    // A new tip, with nothing frozen on it: ordinary selection, remembered
    // by the transactions it selected.
    CreateAndProcessBlock({}, GetScriptForDestination(
                                  PKHash(coinbaseKey.GetPubKey())));
    Settle();
    const auto ordinary{build(anyone)};
    BOOST_CHECK_EQUAL(remembered.Take(), 0);
    BOOST_CHECK(build(other)->block.vtx.size() == ordinary->block.vtx.size());
    BOOST_CHECK_EQUAL(remembered.Take(), 1);
}

BOOST_AUTO_TEST_CASE(template_requests_are_served_from_one_cached_template) {
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    m_node.args->ForceSetArg("-gbtwithoutpeers", "1");
    struct Unpeer {
        ArgsManager &args;
        ~Unpeer() { args.ForceSetArg("-gbtwithoutpeers", "0"); }
    } unpeer{*m_node.args};
    SetMockTime(GetTime());
    const auto a{NewTx(1000)}, b{NewTx(1000)}, c{NewTx(1000)};
    for (const auto &tx : {a, b, c}) AdmitDirectly(tx);
    FreezeOn(0, 1, {a});
    BOOST_REQUIRE(Overlay());
    const auto pubkey{coinbaseKey.GetPubKey()};
    const std::string address{lotus::v2::EncodeKeyHashAddress(
        lotus::v2::AddressNetwork::REGTEST,
        lotus::v2::NativeKeyHash(
            std::span<const uint8_t, 32>(pubkey.data() + 1, 32)))};
    const auto call{[&](const std::string &method, UniValue params) {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        return tableRPC.execute(GetConfig(), request);
    }};
    const auto gbt{[&](std::optional<std::string> miner) {
        UniValue options(UniValue::VOBJ);
        if (miner) options.pushKV("mineraddress", *miner);
        UniValue params(UniValue::VARR);
        params.push_back(std::move(options));
        return call("getblocktemplate", std::move(params));
    }};
    // The block a reply describes.
    const auto block_of{[](const UniValue &reply) {
        CBlock block;
        BOOST_REQUIRE(DecodeHexBlockHeader(block,
                                           reply["headerhex"].get_str()));
        CMutableTransaction coinbase;
        BOOST_REQUIRE(
            DecodeHexTx(coinbase, reply["coinbasetxhex"].get_str()));
        block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
        for (const UniValue &entry : reply["transactions"].getValues()) {
            CMutableTransaction tx;
            BOOST_REQUIRE(DecodeHexTx(tx, entry["data"].get_str()));
            block.vtx.push_back(MakeTransactionRef(std::move(tx)));
        }
        return block;
    }};
    LogLinesWith assembling{"CreateNewBlock(): total size"};
    LogLinesWith remembered{"already checked on"};
    // What the block assembler builds now for the same payee and time. It
    // is not counted.
    const auto assembled{[&](const CBlock &served) {
        CTxOut payout{served.vtx[0]->vout[0]};
        payout.nValue = Amount::zero();
        CBlock fresh{node::BlockAssembler{node::BlockFitter(GetConfig()),
                                          m_node.chainman->ActiveChainstate(),
                                          m_node.mempool.get(),
                                          node::BlockAssembler::Options{},
                                          nullptr}
                         .CreateNewBlock(payout)
                         ->block};
        fresh.SetBlockTime(served.GetBlockTime());
        assembling.Take();
        remembered.Take();
        return fresh;
    }};
    const auto same_bytes{[](const CBlock &x, const CBlock &y) {
        DataStream a{}, b{};
        a << x;
        b << y;
        return a.str() == b.str();
    }};
    const UniValue first{gbt(std::nullopt)};
    BOOST_CHECK_EQUAL(assembling.Take(), 1);
    BOOST_CHECK_EQUAL(remembered.Take(), 0);
    const CBlock first_block{block_of(first)};
    BOOST_REQUIRE_EQUAL(first_block.vtx.size(), 2U);
    BOOST_CHECK(first_block.vtx[1]->GetId() == a->GetId());
    BOOST_CHECK(same_bytes(first_block, assembled(first_block)));

    // Again: nothing is assembled, checked or worked out again.
    SetMockTime(GetTime() + 1);
    const UniValue repeat{gbt(std::nullopt)};
    BOOST_CHECK_EQUAL(assembling.Take(), 0);
    BOOST_CHECK_EQUAL(remembered.Take(), 0);
    BOOST_CHECK_EQUAL(repeat["templateid"].getInt<int64_t>(),
                      first["templateid"].getInt<int64_t>());
    const CBlock repeat_block{block_of(repeat)};
    // Only the time moved.
    BOOST_CHECK_EQUAL(repeat_block.GetBlockTime(),
                      first_block.GetBlockTime() + 1);
    BOOST_CHECK(same_bytes(repeat_block, assembled(repeat_block)));

    // Another payee: the coinbase is built for it and checked with the
    // header, and the transactions are not checked again.
    const UniValue paid{gbt(address)};
    BOOST_CHECK_EQUAL(assembling.Take(), 0);
    BOOST_CHECK_EQUAL(remembered.Take(), 1);
    const CBlock paid_block{block_of(paid)};
    BOOST_CHECK(paid_block.vtx[0]->GetHash() != first_block.vtx[0]->GetHash());
    BOOST_CHECK(same_bytes(paid_block, assembled(paid_block)));

    // getrawunsolvedblock: the same template, with this payee.
    UniValue address_param(UniValue::VARR);
    address_param.push_back(address);
    const UniValue unsolved{call("getrawunsolvedblock", address_param)};
    BOOST_CHECK_EQUAL(assembling.Take(), 0);
    BOOST_CHECK_EQUAL(remembered.Take(), 1);
    CBlock unsolved_block;
    BOOST_REQUIRE(
        DecodeHexBlk(unsolved_block, unsolved["blockhex"].get_str()));
    BOOST_CHECK(unsolved_block.vtx[0]->GetHash() == paid_block.vtx[0]->GetHash());
    BOOST_CHECK(same_bytes(unsolved_block, assembled(unsolved_block)));
    BOOST_CHECK(unsolved.exists("target"));

    // A new freeze makes a new template, checked in full once.
    FreezeOn(1, 2, {b});
    FreezeOn(2, 3, {c});
    const UniValue frozen{gbt(std::nullopt)};
    BOOST_CHECK_EQUAL(assembling.Take(), 1);
    BOOST_CHECK_EQUAL(remembered.Take(), 0);
    const CBlock frozen_block{block_of(frozen)};
    BOOST_CHECK_EQUAL(frozen_block.vtx.size(), 3U);
    BOOST_CHECK(same_bytes(frozen_block, assembled(frozen_block)));

    // A block from the cached template is accepted.
    const UniValue to_mine{call("getrawunsolvedblock", address_param)};
    CBlock block;
    BOOST_REQUIRE(DecodeHexBlk(block, to_mine["blockhex"].get_str()));
    while (!CheckProofOfWork(block.GetHash(), block.nBits,
                             Params().GetConsensus())) {
        ++block.nNonce;
    }
    DataStream mined{};
    mined << block;
    UniValue submit(UniValue::VARR);
    submit.push_back(HexStr(mined));
    BOOST_CHECK(call("submitblock", submit).isNull());
    BOOST_CHECK(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()
                                       ->GetBlockHash()) == block.GetHash());

    // A new tip makes a new template.
    Settle();
    const UniValue next{gbt(std::nullopt)};
    BOOST_CHECK_EQUAL(assembling.Take(), 1);
    const CBlock next_block{block_of(next)};
    BOOST_CHECK(next_block.hashPrevBlock == block.GetHash());
    BOOST_CHECK(same_bytes(next_block, assembled(next_block)));
}

// The minimum polled peers is the sample size on every real network: 37 on
// mainnet and 15 on testnet. -snowstormminpolled lowers it on regtest only.
BOOST_AUTO_TEST_CASE(the_minimum_is_the_sample_size_outside_regtest) {
    ArgsManager plain;
    const auto main_params{CreateChainParams(plain, ChainType::MAIN)};
    const auto test_params{CreateChainParams(plain, ChainType::TESTNET)};
    const auto reg_params{CreateChainParams(plain, ChainType::REGTEST)};
    BOOST_CHECK_EQUAL(main_params->SnowstormSampleSize(), 37U);
    BOOST_CHECK_EQUAL(test_params->SnowstormSampleSize(), 15U);
    for (const auto *params : {main_params.get(), test_params.get(), reg_params.get()}) {
        const auto k{node::SnowstormSampleSize(plain, *params)};
        BOOST_REQUIRE(k);
        const auto minimum{node::SnowstormMinPolled(plain, *params, *k)};
        BOOST_REQUIRE(minimum);
        BOOST_CHECK_EQUAL(*minimum, *k);
    }
    BOOST_CHECK_EQUAL(*node::SnowstormMinPolled(plain, *main_params, 37), 37U);
    BOOST_CHECK_EQUAL(*node::SnowstormMinPolled(plain, *test_params, 15), 15U);
    ArgsManager lowered;
    lowered.ForceSetArg("-snowstormminpolled", "15");
    BOOST_CHECK(!node::SnowstormMinPolled(lowered, *main_params, 37));
    BOOST_CHECK(!node::SnowstormMinPolled(lowered, *test_params, 15));
    BOOST_CHECK_EQUAL(*node::SnowstormMinPolled(lowered, *reg_params, 37), 15U);
    for (const char *bad : {"0", "38", "-1"}) {
        ArgsManager out;
        out.ForceSetArg("-snowstormminpolled", bad);
        BOOST_CHECK(!node::SnowstormMinPolled(out, *reg_params, 37));
    }
}

namespace {
/** The TipChanged of the next tip change, once the owner has finished it. */
ss::TipChanged NextTipChanged(OrderSetup &setup, size_t tips_before) {
    ss::TipChanged last;
    BOOST_REQUIRE(setup.state->WaitFor([&] {
        size_t count{0};
        for (const auto &e : setup.state->events) {
            if (const auto *t{std::get_if<ss::TipChanged>(&e)}) {
                ++count;
                last = *t;
            }
        }
        return count > tips_before;
    }));
    setup.Settle();
    return last;
}

/** Has the core freeze each of `layers` in turn, each on the one before. */
void FreezeLayers(OrderSetup &setup, const std::vector<std::vector<CTransactionRef>> &layers) {
    std::array<uint8_t, 32> prefix{node::MakeSnowstormCommitment()->empty()->root()};
    for (size_t j{0}; j < layers.size(); ++j) {
        ss::Frozen frozen;
        frozen.epoch = j + 1;
        frozen.prefix_root = prefix;
        frozen.overlay_root.fill(uint8_t(j + 1));
        for (const auto &tx : layers[j]) {
            ss::FrozenEntry entry;
            entry.key = ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())};
            entry.incarnation = 1;
            entry.tx = std::make_shared<const node::SnowstormTxBody>(tx);
            frozen.batch.push_back(std::move(entry));
        }
        std::sort(frozen.batch.begin(), frozen.batch.end(),
                  [](const auto &a, const auto &b) { return a.key < b.key; });
        prefix = frozen.overlay_root;
        {
            std::lock_guard lock{setup.state->mutex};
            setup.state->script.push_back(std::move(frozen));
        }
        setup.SendCore(OrderSetup::PEER_A);
        setup.Settle();
    }
    BOOST_REQUIRE_EQUAL(setup.FrozenCounter("batches"), int64_t(layers.size()));
}

std::vector<CTransactionRef> joined_txs(std::initializer_list<std::vector<CTransactionRef>> layers) {
    std::vector<CTransactionRef> out;
    for (const auto &layer : layers) out.insert(out.end(), layer.begin(), layer.end());
    return out;
}

std::vector<CMutableTransaction> Mutables(const std::vector<CTransactionRef> &txs) {
    std::vector<CMutableTransaction> out;
    for (const auto &tx : txs) out.emplace_back(*tx);
    return out;
}

/**
 * A fork that fails part way. On the parent P of the tip H, B1 holds `t1`;
 * B2 on B1 has a state root no connection reaches, so it fails as it connects.
 * B1 arrived after H, so with as much work it loses to H. On return the tip is
 * H, with `t1` back in the mempool, and HX on H, holding `x`, is built.
 */
struct FailingFork {
    std::shared_ptr<const CBlock> b2;
    std::shared_ptr<const CBlock> hx;
};
FailingFork BuildFailingFork(OrderSetup &setup, const CTransactionRef &t1, const CTransactionRef &x) {
    auto &chainman{*setup.m_node.chainman};
    auto &active{chainman.ActiveChainstate()};
    const CScript script{GetScriptForDestination(PKHash(setup.coinbaseKey.GetPubKey()))};
    const auto process{[&](const CBlock &block) {
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), true, true, nullptr));
    }};
    const CBlock h{setup.CreateBlock({}, script, active)};
    const CBlock b1{setup.CreateBlock(Mutables({t1}), script, active)};
    process(h);
    process(b1);
    CBlockIndex *h_index{WITH_LOCK(cs_main, return chainman.m_blockman.LookupBlockIndex(h.GetHash()))};
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), h_index);
    // Build B2 on B1, with B1 the tip for a moment.
    BlockValidationState validation;
    BOOST_REQUIRE(active.InvalidateBlock(validation, h_index));
    BOOST_REQUIRE(active.ActivateBestChain(validation));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()), b1.GetHash());
    CBlock b2{setup.CreateBlock({}, script, active)};
    b2.hashStateRoot = uint256::ONE;
    while (!CheckProofOfWork(b2.GetHash(), b2.nBits, chainman.GetConsensus())) ++b2.nNonce;
    WITH_LOCK(cs_main, active.ResetBlockFailureFlags(h_index));
    BOOST_REQUIRE(active.ActivateBestChain(validation));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), h_index);
    BOOST_REQUIRE(setup.MempoolReaches([&] { return setup.InMempool(t1); }));
    const CBlock hx{setup.CreateBlock(Mutables({x}), script, active)};
    return {std::make_shared<const CBlock>(b2), std::make_shared<const CBlock>(hx)};
}

uint64_t EntryIdOf(OrderSetup &setup, const CTransactionRef &tx) {
    LOCK(setup.m_node.mempool->cs);
    return (**setup.m_node.mempool->GetIter(tx->GetId()))->GetEntryId();
}

/**
 * What the failed fork left, which a rule reading the section's removals and
 * the end tip's parent would have taken for a block of t1: B2 failed, t1 left
 * the mempool for B1 and came back, and HX is a child of the section's start
 * with one transaction beside its coinbase, as many as the first layer.
 */
void CheckForkRan(OrderSetup &setup, const FailingFork &fork, const CTransactionRef &t1,
                  uint64_t t1_before, const BlockHash &start) {
    LOCK(cs_main);
    const CBlockIndex *b2{setup.m_node.chainman->m_blockman.LookupBlockIndex(fork.b2->GetHash())};
    BOOST_REQUIRE(b2);
    BOOST_CHECK(b2->nStatus.isInvalid());
    BOOST_CHECK_NE(EntryIdOf(setup, t1), t1_before);
    BOOST_CHECK(fork.hx->hashPrevBlock == start);
    BOOST_CHECK_EQUAL(fork.hx->vtx.size(), 2U);
}
} // namespace

// Contract §11.3 [2026-12-13]: a block of the first frozen layer keeps the
// rest frozen, and the tip says how many layers it consumed and keeps.
BOOST_AUTO_TEST_CASE(a_block_of_the_first_layer_keeps_the_rest) {
    StartHost();
    const auto t1{NewTx()}, t2{NewTx()};
    AdmitDirectly(t1);
    AdmitDirectly(t2);
    Settle();
    FreezeLayers(*this, {{t1}, {t2}});
    const size_t tips{state->Count(Index<ss::TipChanged>())};
    CreateAndProcessBlock(Mutables({t1}), GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    const auto changed{NextTipChanged(*this, tips)};
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 1U);
}

// Contract §11.3 [2026-12-13]: the carry is decided from the connected block
// and the mempool at the mark, never from removals earlier in the section. In
// one section the tip goes to a fork that mines t1, the fork fails, and the tip
// comes back and connects HX, which doesn't hold t1: HX's parent is the start,
// yet nothing is consumed.
BOOST_AUTO_TEST_CASE(a_failed_fork_in_the_section_consumes_nothing) {
    StartHost();
    const auto t1{NewTx()}, t2{NewTx()}, x{NewTx()};
    AdmitDirectly(t1);
    AdmitDirectly(t2);
    const auto fork{BuildFailingFork(*this, t1, x)};
    Settle();
    FreezeLayers(*this, {{t1}, {t2}});
    const size_t tips{state->Count(Index<ss::TipChanged>())};
    const uint64_t t1_before{EntryIdOf(*this, t1)};
    const BlockHash start{WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash())};
    {
        // B2 has more work than H and arrived first, so it is tried first; HX
        // then wins once B2 fails, all in one call.
        LOCK(cs_main);
        BlockValidationState validation;
        bool fresh{false};
        BOOST_REQUIRE(m_node.chainman->AcceptBlock(fork.b2, validation, true, nullptr, &fresh, true));
        BOOST_REQUIRE(m_node.chainman->AcceptBlock(fork.hx, validation, true, nullptr, &fresh, true));
    }
    BlockValidationState validation;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(validation));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash()),
                        fork.hx->GetHash());
    BOOST_CHECK(InMempool(t1));
    CheckForkRan(*this, fork, t1, t1_before, start);
    const auto changed{NextTipChanged(*this, tips)};
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 0U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 0U);
}

// The same failed fork in a section of its own, which ends where it started,
// and HX in the next, both drained together: the first section's removal of t1
// doesn't count for HX.
BOOST_AUTO_TEST_CASE(a_failed_fork_before_the_block_consumes_nothing) {
    StartHost();
    const auto t1{NewTx()}, t2{NewTx()}, x{NewTx()};
    AdmitDirectly(t1);
    AdmitDirectly(t2);
    const auto fork{BuildFailingFork(*this, t1, x)};
    Settle();
    FreezeLayers(*this, {{t1}, {t2}});
    const size_t tips{state->Count(Index<ss::TipChanged>())};
    const uint64_t t1_before{EntryIdOf(*this, t1)};
    StallAfterDrain();
    const CBlockIndex *h{WITH_LOCK(cs_main, return m_node.chainman->ActiveTip())};
    m_node.chainman->ProcessNewBlock(fork.b2, true, true, nullptr);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()), h);
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(fork.hx, true, true, nullptr));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash()),
                        fork.hx->GetHash());
    CheckForkRan(*this, fork, t1, t1_before, h->GetBlockHash());
    state->Open();
    const auto changed{NextTipChanged(*this, tips)};
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 0U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 0U);
}

namespace {
using Step = std::function<void()>;
/**
 * Freeze {t1} then {t2}, overflow the journal with more admissions than it
 * holds, and connect a block of t1, in the order `run` puts the two steps.
 * However the capture and the block fall, the tip changes once and keeps
 * {t2} frozen, as a mark drained in order would.
 */
void CheckCarryAcrossCapture(OrderSetup &setup,
                             const std::function<void(const Step &overflow, const Step &connect)> &run) {
    setup.StartHost();
    const auto t1{setup.NewTx()}, t2{setup.NewTx()};
    setup.AdmitDirectly(t1);
    setup.AdmitDirectly(t2);
    setup.Settle();
    FreezeLayers(setup, {{t1}, {t2}});
    const size_t tips{setup.state->Count(Index<ss::TipChanged>())};
    const int64_t host_tips{setup.HostCounter("tips")};
    const int64_t overflows{setup.HostCounter("journal_overflows")};
    run([&] { for (int i{0}; i < 6; ++i) setup.AdmitDirectly(setup.NewTx()); },
        [&] {
            setup.CreateAndProcessBlock(
                Mutables({t1}), GetScriptForDestination(PKHash(setup.coinbaseKey.GetPubKey())));
        });
    const auto changed{NextTipChanged(setup, tips)};
    BOOST_CHECK_GT(setup.HostCounter("journal_overflows"), overflows);
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 1U);
    // One block, one tip change.
    setup.Settle();
    BOOST_CHECK_EQUAL(setup.state->Count(Index<ss::TipChanged>()), tips + 1);
    BOOST_CHECK_EQUAL(setup.HostCounter("tips"), host_tips + 1);
}
} // namespace

// Contract §11.3 [2026-12-13], across a capture: the journal overflows, the
// owner asks for a capture, and a block of the first layer connects before the
// capture is taken. The capture takes the block's mark with the tip, so the
// carry is decided from it, once.
BOOST_AUTO_TEST_CASE(a_capture_taken_after_a_block_carries_the_rest) {
    args.ForceSetArg("-snowstormjournalcap", "4");
    std::atomic<bool> entered{false}, release{false};
    // Released however the case ends, so the jobs thread can stop.
    struct Release {
        std::atomic<bool> &release;
        ~Release() { release = true; }
    } releasing{release};
    CheckCarryAcrossCapture(*this, [&](const Step &overflow, const Step &connect) {
        before_capture = [&] {
            entered = true;
            while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds{1});
        };
        StallAfterDrain();
        overflow();
        state->Open();
        BOOST_REQUIRE(MempoolReaches([&] { return entered.load(); }));
        connect();
        release = true;
    });
    before_capture = {};
}

// The same with the block connected before the owner reads the overflow: the
// mark waits in the journal for the capture.
BOOST_AUTO_TEST_CASE(a_block_drained_with_an_overflow_carries_the_rest) {
    args.ForceSetArg("-snowstormjournalcap", "4");
    CheckCarryAcrossCapture(*this, [&](const Step &overflow, const Step &connect) {
        StallAfterDrain();
        overflow();
        connect();
        state->Open();
    });
}

namespace {
//! Mining options of this node alone: a block of little more than its
//! coinbase, and a minimum fee rate no test transaction meets.
struct LocalMiningOrderSetup : OrderSetup {
    LocalMiningOrderSetup() : OrderSetup({"-blockmaxsize=1001", "-blockmintxfee=1000"}) {}
};
} // namespace

// Contract §11.3 [2026-12-13]: a layer is kept by the new tip's rules alone,
// so every node keeps the same. This node's own mining options, a block far
// smaller than the tip allows and a minimum fee rate no transaction meets, make
// its miner pass the layer over, yet the layer is kept.
BOOST_FIXTURE_TEST_CASE(this_nodes_mining_options_dont_change_what_is_kept, LocalMiningOrderSetup) {
    StartHost();
    const auto t1{NewTx()}, t2{NewTx()};
    AdmitDirectly(t1);
    AdmitDirectly(t2);
    Settle();
    FreezeLayers(*this, {{t1}, {t2}});
    const size_t tips{state->Count(Index<ss::TipChanged>())};
    CreateAndProcessBlock(Mutables({t1}), GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    const auto changed{NextTipChanged(*this, tips)};
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 1U);
    // The miner of this node does pass it over.
    {
        LOCK(cs_main);
        LOCK(m_node.mempool->cs);
        node::BlockFitter fitter{m_node.chainman->GetConfig()};
        const auto entry{m_node.mempool->GetIter(t2->GetId())};
        BOOST_REQUIRE(entry);
        BOOST_CHECK(fitter.isBelowBlockMinFeeRate((**entry)->GetModifiedFeeRate()));
    }
}

// Contract §11.3 [2026-12-13]: what makes a layer minable on a tip is the
// block size limit the tip gives, the signature-check and script-cost budgets
// that follow from it, and the fee floor, all in node::MinableOnTip. A set the
// fee floor keeps whole is still not minable past the signature-check budget.
BOOST_AUTO_TEST_CASE(a_set_past_the_tips_sigcheck_budget_is_not_minable) {
    const auto t1{NewTx()};
    AdmitDirectly(t1);
    LOCK(cs_main);
    LOCK(m_node.mempool->cs);
    const CBlockIndex *tip{m_node.chainman->ActiveTip()};
    const auto &blockman{m_node.chainman->m_blockman};
    const auto entry{m_node.mempool->GetIter(t1->GetId())};
    BOOST_REQUIRE(entry);
    const Amount fee{(**entry)->GetFee()};
    const auto kept{node::SelectAtFeeFloor(blockman, tip, {{t1.get(), fee}})};
    BOOST_REQUIRE(kept == std::vector<bool>{true});
    const node::OfferedTx real{t1.get(), fee, (**entry)->GetSigChecks()};
    BOOST_CHECK(node::MinableOnTip(blockman, tip).Add(Span{&real, 1}));
    const int64_t budget{int64_t(GetMaxBlockSigChecksCount(blockman.NextBlockSizeLimit(tip).limit))};
    const node::OfferedTx past{t1.get(), fee, budget};
    BOOST_CHECK(!node::MinableOnTip(blockman, tip).Add(Span{&past, 1}));
}

namespace {
//! A block size limit small enough that the fee floor's fullness term shows.
struct SmallBlockOrderSetup : OrderSetup {
    SmallBlockOrderSetup() : OrderSetup({"-regtestblocksizefloor=20000"}) {}
};
} // namespace

// Contract §11.3 [2026-12-13]: a kept layer whose members, with every kept
// layer before it, don't meet the new tip's fee floor is not kept, nor is any
// after it: the block that would hold them couldn't hold them all.
BOOST_FIXTURE_TEST_CASE(a_layer_the_new_tips_fee_floor_trims_is_not_kept, SmallBlockOrderSetup) {
    StartHost();
    const auto t1{NewTx()}, t2{NewTx()};
    std::vector<CTransactionRef> wide;
    for (int i{0}; i < 8; ++i) {
        BOOST_REQUIRE(next_output < wallet.outputs.size());
        wide.push_back(admission_test::SignedSpend(wallet, {wallet.outputs[next_output++]}, 50, true));
    }
    for (const auto &tx : joined_txs({{t1}, {t2}, wide})) AdmitDirectly(tx);
    Settle();
    FreezeLayers(*this, {{t1}, {t2}, wide});
    const size_t tips{state->Count(Index<ss::TipChanged>())};
    CreateAndProcessBlock(Mutables({t1}), GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    const auto changed{NextTipChanged(*this, tips)};
    // On the new tip t2 alone meets the floor, and t2 with the wide layer does not.
    {
        LOCK(cs_main);
        LOCK(m_node.mempool->cs);
        const auto offer{[&](const std::vector<CTransactionRef> &txs) {
            std::vector<std::pair<const CTransaction *, Amount>> offered;
            for (const auto &tx : txs) offered.emplace_back(tx.get(), (**m_node.mempool->GetIter(tx->GetId()))->GetFee());
            const auto kept{node::SelectAtFeeFloor(m_node.chainman->m_blockman,
                                                   m_node.chainman->ActiveTip(), offered)};
            return std::find(kept.begin(), kept.end(), false) == kept.end();
        }};
        BOOST_REQUIRE(offer({t2}));
        BOOST_REQUIRE(!offer(joined_txs({{t2}, wide})));
    }
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 1U);
}


// The connected block's one holder after validation is the tip mark, and the
// carry lets it go: once the tip change is taken, the chainstate holds no
// block and nothing else keeps this one.
BOOST_AUTO_TEST_CASE(nothing_holds_the_connected_block_once_the_tip_is_taken) {
    StartHost();
    const auto t1{NewTx()}, t2{NewTx()};
    AdmitDirectly(t1);
    AdmitDirectly(t2);
    Settle();
    FreezeLayers(*this, {{t1}, {t2}});
    const size_t tips{state->Count(Index<ss::TipChanged>())};
    auto &active{m_node.chainman->ActiveChainstate()};
    auto block{std::make_shared<const CBlock>(
        CreateBlock(Mutables({t1}), GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())), active))};
    const std::weak_ptr<const CBlock> held{block};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(block, true, true, nullptr));
    block.reset();
    BOOST_CHECK(WITH_LOCK(cs_main, return active.m_last_connected == nullptr));
    // The host read the block: it consumed the layer the block holds.
    BOOST_CHECK_EQUAL(NextTipChanged(*this, tips).consumed_epochs, 1U);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK(held.expired());
}

namespace {
//! A signed spend of `in` into `n` equal outputs of the wallet, paying `fee`.
CTransactionRef Spend(const admission_test::Wallet &wallet, const admission_test::SpendableOutput &in, size_t n,
                      Amount fee) {
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(in.outpoint);
    const Amount each{(in.amount - fee) / int64_t(n)};
    for (size_t i{0}; i < n; ++i) tx.vout.emplace_back(each, wallet.script_pub_key);
    admission_test::SignP2PKH(tx, wallet, {in.amount}, true);
    return MakeTransactionRef(std::move(tx));
}

/**
 * Spends of `inputs`, each into its count of outputs, that pay the fee floor
 * of a block on the tip holding all of them, with a tenth to spare: a set the
 * floor keeps whole, so what else limits it shows. Sizes don't depend on fees.
 */
std::vector<CTransactionRef> PayingTheFloor(const admission_test::Wallet &wallet,
                                            const std::vector<std::pair<admission_test::SpendableOutput, size_t>> &inputs,
                                            const CBlockIndex *tip, uint64_t limit) {
    lotus::v2::MonetaryInteger total{0};
    std::vector<uint64_t> costs;
    for (const auto &[in, n] : inputs) {
        costs.push_back(*V2TransactionLinearCost(*Spend(wallet, in, n, Amount::zero())));
        total += costs.back();
    }
    lotus::v2::MonetaryState parent;
    BOOST_REQUIRE(GetV2CommittedMonetaryState(tip->GetBlockHash(), uint64_t(tip->nHeight), parent));
    const auto floor{lotus::v2::FeeFloorFor(lotus::v2::GetDefaultV2MonetaryProfile(), parent, limit, total * 11 / 10)};
    std::vector<CTransactionRef> out;
    for (size_t i{0}; i < inputs.size(); ++i) {
        const Amount fee{(floor.Fee(costs[i]) * 11 / 10 + 1'000).convert_to<int64_t>() * SATOSHI};
        BOOST_REQUIRE(fee < inputs[i].first.amount / 2);
        out.push_back(Spend(wallet, inputs[i].first, inputs[i].second, fee));
    }
    return out;
}
} // namespace

namespace {
//! A block size limit at which a layer can fill a block in a few transactions.
struct CoinbaseRoomSetup : OrderSetup {
    static constexpr uint64_t LIMIT{20'000};
    CoinbaseRoomSetup() : OrderSetup({"-regtestblocksizefloor=20000"}) {}

    //! The bytes a set of transactions takes in a block, framed.
    static uint64_t Framed(const std::vector<CTransactionRef> &txs) {
        uint64_t framed{0};
        for (const auto &tx : txs) framed += BlockFramedTxSize(tx->GetTotalSize());
        return framed;
    }

    //! Transactions of the wallet whose framed sizes sum to at most `target`,
    //! and to within the smallest transaction of it.
    //! They pay the floor of a block holding them all.
    std::vector<CTransactionRef> SizedLayer(uint64_t target) {
        std::vector<std::pair<admission_test::SpendableOutput, size_t>> shape;
        uint64_t framed{0};
        // One spare output for the block of the first layer.
        while (next_output + 1 < wallet.outputs.size()) {
            size_t fits{0};
            uint64_t size{0};
            for (size_t n{40}; n >= 1 && !fits; --n) {
                size = BlockFramedTxSize(Spend(wallet, wallet.outputs[next_output], n, Amount::zero())->GetTotalSize());
                if (framed + size <= target) fits = n;
            }
            if (!fits) break;
            shape.emplace_back(wallet.outputs[next_output++], fits);
            framed += size;
        }
        return PayingTheFloor(wallet, shape, WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()), LIMIT);
    }

    //! The room a minable set has: the limit less the header, the count and
    //! the largest coinbase.
    static uint64_t Room() { return LIMIT - node::BlockFitter::CoinbaseAndHeaderSize(); }

    //! Freezes {t1} and `layer`, mines t1, and returns the tip change.
    ss::TipChanged CarryBehindABlock(const std::vector<CTransactionRef> &layer) {
        const auto t1{NewTx()};
        AdmitDirectly(t1);
        for (const auto &tx : layer) AdmitDirectly(tx);
        Settle();
        FreezeLayers(*this, {{t1}, layer});
        const size_t tips{state->Count(Index<ss::TipChanged>())};
        CreateAndProcessBlock(Mutables({t1}), GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
        const auto changed{NextTipChanged(*this, tips)};
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(m_node.chainman->m_blockman.NextBlockSizeLimit(m_node.chainman->ActiveTip()).limit,
                            LIMIT);
        return changed;
    }

    //! Whether the layer is minable on the tip, from the mempool's entries.
    bool Minable(const std::vector<CTransactionRef> &layer) {
        LOCK(cs_main);
        LOCK(m_node.mempool->cs);
        std::vector<node::OfferedTx> offered;
        for (const auto &tx : layer) {
            const auto entry{m_node.mempool->GetIter(tx->GetId())};
            BOOST_REQUIRE(entry);
            offered.push_back({tx.get(), (**entry)->GetFee(), (**entry)->GetSigChecks()});
        }
        return node::MinableOnTip{m_node.chainman->m_blockman, m_node.chainman->ActiveTip()}.Add(offered);
    }
};

//! A native coinbase like a pool's with many workers: the template's, whose
//! first output pays `payout`, with workers' outputs of `dust` split off that
//! one, and coinbase data, to exactly `bytes`.
CMutableTransaction PaddedCoinbase(CMutableTransaction coinbase, const CScript &payout, size_t bytes, Amount dust) {
    BOOST_REQUIRE_EQUAL(coinbase.nVersion, 7);
    Amount miner{coinbase.vout[0].nValue};
    std::vector<CTxOut> workers;
    const CScript data{node::GetCoinbaseScript(coinbase)};
    const auto with{[&](size_t padding) {
        CMutableTransaction padded{coinbase};
        padded.vout[0] = V0LeafOutput(miner, payout);
        padded.vout.insert(padded.vout.end(), workers.begin(), workers.end());
        node::SetCoinbaseScript(padded, CScript{data} << std::vector<uint8_t>(padding));
        return padded;
    }};
    while (::GetSerializeSize(with(0)) + 400 < bytes) {
        miner -= dust;
        workers.push_back(OpTrueOutput(dust));
    }
    size_t padding{200};
    for (int i{0}; i < 8 && ::GetSerializeSize(with(padding)) != bytes; ++i) {
        padding = size_t(int64_t(padding) + int64_t(bytes) - int64_t(::GetSerializeSize(with(padding))));
    }
    const CMutableTransaction padded{with(padding)};
    BOOST_REQUIRE_EQUAL(::GetSerializeSize(padded), bytes);
    return padded;
}
} // namespace

// The carry and the miner leave room for the largest coinbase consensus
// allows, lotus::v2::MAX_COINBASE_BYTES, since the coinbase's payees are the
// miner's. A layer that would fit beside a coinbase of 1,860 bytes, but not
// beside the largest, is not minable, and the carry doesn't keep it.
BOOST_FIXTURE_TEST_CASE(a_layer_that_fits_only_beside_a_small_coinbase_is_not_kept, CoinbaseRoomSetup) {
    StartHost();
    const auto layer{SizedLayer(Room() + 500)};
    const uint64_t framed{Framed(layer)};
    BOOST_REQUIRE_GT(framed, Room());
    BOOST_REQUIRE_LE(lotus::v2::HEADER_SIZE + BLOCK_TX_COUNT_SIZE + BlockFramedTxSize(1'860) + framed, LIMIT);
    const auto changed{CarryBehindABlock(layer)};
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 0U);
    BOOST_CHECK(!Minable(layer));
}

// A layer that fits beside the largest coinbase is kept, and a block of it
// with a coinbase of exactly MAX_COINBASE_BYTES, paying many workers, is
// valid: the template took the overlay, and no fallback ran.
BOOST_FIXTURE_TEST_CASE(a_kept_layer_is_mined_beside_the_largest_coinbase, CoinbaseRoomSetup) {
    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;
    const auto layer{SizedLayer(Room())};
    const uint64_t framed{Framed(layer)};
    BOOST_REQUIRE_LE(framed, Room());
    BOOST_REQUIRE_GT(framed, Room() - 300);
    const auto changed{CarryBehindABlock(layer)};
    BOOST_CHECK_EQUAL(changed.kept_epochs, 1U);
    BOOST_CHECK(Minable(layer));
    // The core's carried batch: this scripted core sends none, so the layer
    // is frozen on the new tip here, as the carry would leave it.
    FreezeOn(0, 1, layer);
    BOOST_REQUIRE(Overlay());

    const auto counter{[&](const char *name) { return Info()["template"][name].getInt<int64_t>(); }};
    const int64_t used{counter("frozen")}, unusable{counter("unusable")}, invalid{counter("invalid")};
    auto &active{m_node.chainman->ActiveChainstate()};
    const CScript script{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const auto built{node::BlockAssembler{node::BlockFitter(GetConfig()), active, m_node.mempool.get(),
                                          node::BlockAssembler::Options{}, nullptr}
                         .CreateNewBlock(V0LeafOutput(Amount::zero(), script))};
    BOOST_CHECK_EQUAL(counter("frozen"), used + 1);
    BOOST_CHECK_EQUAL(counter("unusable"), unusable);
    BOOST_CHECK_EQUAL(counter("invalid"), invalid);
    CBlock block{built->block};
    BOOST_REQUIRE_EQUAL(block.vtx.size(), layer.size() + 1);

    const CBlockIndex *tip{WITH_LOCK(cs_main, return m_node.chainman->ActiveTip())};
    const Amount dust{int64_t(V2DustLimitAfter(tip->GetBlockHash(), uint64_t(tip->nHeight))) * SATOSHI};
    block.vtx[0] = MakeTransactionRef(
        PaddedCoinbase(CMutableTransaction{*block.vtx[0]}, script, lotus::v2::MAX_COINBASE_BYTES, dust));
    BOOST_CHECK_GT(block.vtx[0]->vout.size(), 100U);
    block.hashMerkleRoot = BlockMerkleRoot(block);
    block.hashStateRoot = ComputeV2BlockStateRoot(block, block.hashPrevBlock, block.nHeight,
                                                  uint64_t(tip->GetMedianTimePast()), false);
    block.SetSize(::GetSerializeSize(block));
    BOOST_CHECK_LE(block.GetSize(), LIMIT);
    BOOST_CHECK_GT(block.GetSize(), LIMIT - 300);
    while (!CheckProofOfWork(block.GetHash(), block.nBits, m_node.chainman->GetConsensus())) ++block.nNonce;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), true, true, nullptr));
    BOOST_CHECK(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash()) == block.GetHash());
}

// A reader of a coin whose spend is already frozen is admitted (both
// ordinarily and through holding), freezes in a later layer, and is mined in
// the same block when a template takes both layers. A rival spend of the same
// coin is still refused as a frozen conflict.
BOOST_AUTO_TEST_CASE(a_reader_of_a_frozen_spend_is_admitted_and_mined_with_it) {
    const CScript script{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const auto bridge{BridgeVariants(wallet, wallet.outputs[next_output++], 8).first};
    CreateAndProcessBlock(Mutables({bridge}), script);
    const COutPoint coin(bridge->GetId(), 0);

    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;

    const auto spend{OpTrueChild(bridge, 0)};
    const auto rival_spend{OpTrueChild(bridge, 0, 1, 1)};
    const auto reader{OpTrueChild(bridge, 1, 1, 0, {coin})};
    const auto base{OpTrueChild(bridge, 2)};
    const auto held_reader{OpTrueChild(bridge, 2, 1, 1, {coin})};
    const auto closer{OpTrueChild(bridge, 3)};

    AdmitDirectly(spend);
    AdmitDirectly(base);
    AdmitDirectly(closer);
    Settle();
    FreezeOn(0, 1, {spend});

    // Spending a frozen input stays a frozen conflict.
    BOOST_CHECK(host->SpendsFrozenInput(*rival_spend));
    const auto conflict{FetchAndOutcome(PEER_A, 1, rival_spend)};
    BOOST_CHECK(conflict.status == ss::BodyStatus::refused);
    BOOST_CHECK(conflict.refusal == ss::RefusalReason::frozen_conflict);

    // Reading a coin spent by a frozen batch is accepted ordinarily and via holding.
    const auto admitted{FetchAndOutcome(PEER_A, 2, reader)};
    BOOST_CHECK(admitted.status == ss::BodyStatus::admitted);
    BOOST_CHECK(InMempool(reader));
    const auto held{FetchAndOutcome(PEER_A, 3, held_reader)};
    BOOST_CHECK(held.status == ss::BodyStatus::held);

    // Layer 2 holds the reader; layer 3 closes so the template takes layers 1..2.
    FreezeOn(1, 2, {reader});
    FreezeOn(2, 3, {closer});
    BOOST_REQUIRE(Overlay());

    const auto counter{[&](const char *name) { return Info()["template"][name].getInt<int64_t>(); }};
    const int64_t used{counter("frozen")}, invalid{counter("invalid")};
    auto &active{m_node.chainman->ActiveChainstate()};
    const auto built{node::BlockAssembler{node::BlockFitter(GetConfig()), active, m_node.mempool.get(),
                                          node::BlockAssembler::Options{}, nullptr}
                         .CreateNewBlock(V0LeafOutput(Amount::zero(), script))};
    BOOST_CHECK_EQUAL(counter("frozen"), used + 1);
    BOOST_CHECK_EQUAL(counter("invalid"), invalid);
    CBlock block{built->block};
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 3U);
    std::set<TxId> in_block{block.vtx[1]->GetId(), block.vtx[2]->GetId()};
    BOOST_CHECK(in_block == (std::set<TxId>{spend->GetId(), reader->GetId()}));

    while (!CheckProofOfWork(block.GetHash(), block.nBits, m_node.chainman->GetConsensus())) ++block.nNonce;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), true, true, nullptr));
    BOOST_CHECK(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash()) == block.GetHash());
    BOOST_CHECK(!InMempool(spend));
    BOOST_CHECK(!InMempool(reader));
    BOOST_CHECK(!WITH_LOCK(cs_main, return active.CoinsTip().HaveCoin(coin)));
}

// A block that mines only up to a read coin's spend evicts the reader before
// carry-over runs: layers before the reader are kept, the reader's own layer
// and later layers are not kept, and a template built on the new tip from the
// carried and re-frozen survivors connects.
BOOST_AUTO_TEST_CASE(a_block_spending_a_read_coin_stops_carry_at_the_readers_layer) {
    const CScript script{GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()))};
    const auto bridge{BridgeVariants(wallet, wallet.outputs[next_output++], 8).first};
    CreateAndProcessBlock(Mutables({bridge}), script);
    const COutPoint coin(bridge->GetId(), 0);

    StartHost();
    node::SetSnowstorm(host.get());
    struct Unset {
        ~Unset() { node::SetSnowstorm(nullptr); }
    } unset;

    const auto spend{OpTrueChild(bridge, 0)};
    const auto before{OpTrueChild(bridge, 1)};
    const auto reader{OpTrueChild(bridge, 2, 1, 0, {coin})};
    const auto companion{OpTrueChild(bridge, 3)};
    const auto after{OpTrueChild(bridge, 4)};
    const auto closer{OpTrueChild(bridge, 5)};

    for (const auto &tx : {spend, before, companion, after, closer}) AdmitDirectly(tx);
    Settle();
    FreezeOn(0, 1, {spend});

    // Admit the reader after the spend froze, then freeze layers 2..4.
    const auto admitted{FetchAndOutcome(PEER_A, 1, reader)};
    BOOST_REQUIRE(admitted.status == ss::BodyStatus::admitted);
    BOOST_REQUIRE(InMempool(reader));
    FreezeOn(1, 2, {before});
    FreezeOn(2, 3, {reader, companion});
    FreezeOn(3, 4, {after});

    const size_t tips{state->Count(Index<ss::TipChanged>())};
    CreateAndProcessBlock(Mutables({spend}), script);
    const auto changed{NextTipChanged(*this, tips)};

    // The dead reader left the mempool before carry-over ran.
    BOOST_CHECK(!InMempool(spend));
    BOOST_CHECK(!InMempool(reader));
    BOOST_CHECK(InMempool(before));
    BOOST_CHECK(InMempool(companion));
    BOOST_CHECK(InMempool(after));

    // Layer 1 was consumed, layer 2 kept, layer 3 (with the dead reader) and layer 4 dropped.
    BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
    BOOST_CHECK_EQUAL(changed.kept_epochs, 1U);
    std::set<snowstorm::TxId> surviving;
    for (const auto &entry : changed.surviving) surviving.insert(entry.tx->txid());
    BOOST_CHECK(surviving.count(Bytes32(spend->GetId())) == 0);
    BOOST_CHECK(surviving.count(Bytes32(reader->GetId())) == 0);
    BOOST_CHECK(surviving.count(Bytes32(before->GetId())) == 1);
    BOOST_CHECK(surviving.count(Bytes32(companion->GetId())) == 1);
    BOOST_CHECK(surviving.count(Bytes32(after->GetId())) == 1);

    // On the new tip: layer 1 carried ({before}), layer 2 re-frozen ({companion, after}),
    // layer 3 ({closer}) so the template takes layers 1..2.
    {
        ss::Frozen carried;
        carried.epoch = 1;
        carried.carried = true;
        carried.prefix_root = node::MakeSnowstormCommitment()->empty()->root();
        carried.overlay_root[0] = 1;
        ss::FrozenEntry entry;
        entry.key = ss::TxKey{Bytes32(before->GetId()), Bytes32(before->GetHash())};
        entry.incarnation = 1;
        entry.tx = std::make_shared<const node::SnowstormTxBody>(before);
        carried.batch.push_back(std::move(entry));
        {
            std::lock_guard lock{state->mutex};
            state->script.push_back(std::move(carried));
        }
        SendCore(PEER_A);
        Settle();
    }
    BOOST_CHECK_EQUAL(FrozenCounter("carried"), 1);
    FreezeOn(1, 2, {companion, after});
    FreezeOn(2, 3, {closer});
    BOOST_REQUIRE(Overlay());

    const auto counter{[&](const char *name) { return Info()["template"][name].getInt<int64_t>(); }};
    const int64_t used{counter("frozen")}, invalid{counter("invalid")};
    auto &active{m_node.chainman->ActiveChainstate()};
    const auto built{node::BlockAssembler{node::BlockFitter(GetConfig()), active, m_node.mempool.get(),
                                          node::BlockAssembler::Options{}, nullptr}
                         .CreateNewBlock(V0LeafOutput(Amount::zero(), script))};
    BOOST_CHECK_EQUAL(counter("frozen"), used + 1);
    BOOST_CHECK_EQUAL(counter("invalid"), invalid);
    CBlock block{built->block};
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 4U);
    std::set<TxId> in_block{block.vtx[1]->GetId(), block.vtx[2]->GetId(), block.vtx[3]->GetId()};
    BOOST_CHECK(in_block == (std::set<TxId>{before->GetId(), companion->GetId(), after->GetId()}));

    while (!CheckProofOfWork(block.GetHash(), block.nBits, m_node.chainman->GetConsensus())) ++block.nNonce;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), true, true, nullptr));
    BOOST_CHECK(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockHash()) == block.GetHash());
    BOOST_CHECK(!InMempool(before));
    BOOST_CHECK(!InMempool(companion));
    BOOST_CHECK(!InMempool(after));
}

namespace {
//! 50,000 more confirmed outputs, from coinbases as they mature.
struct LargeCarrySetup : OrderSetup {
    static constexpr size_t TXS{50'000};
    admission_test::Wallet large{admission_test::MakeWallet()};
    LargeCarrySetup() {
        for (size_t coinbase{1}; large.outputs.size() < TXS; ++coinbase) {
            admission_test::FundWallet(*this, large, 2'500, coinbase);
        }
    }
};
} // namespace

// Times the carry of 50,000 frozen transactions in 1, 4 and 16 layers behind a
// block of one: the longest any other thread waits for cs_main once the block
// is connected, and how long until the tip change is out. Run by name; it
// funds and admits 50,000 transactions.
BOOST_FIXTURE_TEST_CASE(time_the_carry_of_50000_frozen_transactions, LargeCarrySetup,
                        *boost::unit_test::disabled()) {
    StartHost();
    std::vector<std::pair<admission_test::SpendableOutput, size_t>> shape;
    for (size_t i{0}; i < TXS; ++i) shape.emplace_back(large.outputs[i], 1);
    const std::vector<CTransactionRef> all{PayingTheFloor(
        large, shape, WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()),
        WITH_LOCK(cs_main, return m_node.chainman->m_blockman.NextBlockSizeLimit(m_node.chainman->ActiveTip()).limit))};
    for (const auto &tx : all) AdmitDirectly(tx);
    for (const size_t layers : {size_t{1}, size_t{4}, size_t{16}}) {
        const auto t1{NewTx()};
        AdmitDirectly(t1);
        // The scripted core refreezes nothing on a tip, so every run freezes
        // the same 50,000 again behind a new first layer.
        const size_t count{TXS};
        std::vector<std::vector<CTransactionRef>> frozen{{t1}};
        for (size_t j{0}; j < layers; ++j) {
            frozen.emplace_back(all.begin() + count * j / layers, all.begin() + count * (j + 1) / layers);
        }
        Settle();
        const int64_t batches_before{FrozenCounter("batches")};
        {
            // FreezeLayers counts from a fresh tip.
            std::array<uint8_t, 32> prefix{node::MakeSnowstormCommitment()->empty()->root()};
            for (size_t j{0}; j < frozen.size(); ++j) {
                ss::Frozen f;
                f.epoch = j + 1;
                f.prefix_root = prefix;
                f.overlay_root.fill(uint8_t(j + 1));
                for (const auto &tx : frozen[j]) {
                    ss::FrozenEntry entry;
                    entry.key = ss::TxKey{Bytes32(tx->GetId()), Bytes32(tx->GetHash())};
                    entry.incarnation = 1;
                    entry.tx = std::make_shared<const node::SnowstormTxBody>(tx);
                    f.batch.push_back(std::move(entry));
                }
                std::sort(f.batch.begin(), f.batch.end(), [](const auto &a, const auto &b) { return a.key < b.key; });
                prefix = f.overlay_root;
                {
                    std::lock_guard lock{state->mutex};
                    state->script.push_back(std::move(f));
                }
                SendCore(OrderSetup::PEER_A);
                Settle();
            }
        }
        BOOST_REQUIRE_EQUAL(FrozenCounter("batches"), batches_before + int64_t(frozen.size()));
        const size_t tips{state->Count(Index<ss::TipChanged>())};
        const CBlock block{CreateBlock(Mutables({t1}), GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())),
                                       m_node.chainman->ActiveChainstate())};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), true, true, nullptr));
        const auto connected{std::chrono::steady_clock::now()};
        // The longest any thread but the owner waits for cs_main while the
        // tip change is taken.
        std::atomic<bool> sampling{true};
        std::atomic<int64_t> longest_wait_us{0};
        std::thread sampler{[&] {
            while (sampling) {
                const auto asked{std::chrono::steady_clock::now()};
                {
                    LOCK(cs_main);
                }
                const int64_t waited{std::chrono::duration_cast<std::chrono::microseconds>(
                                         std::chrono::steady_clock::now() - asked)
                                         .count()};
                if (waited > longest_wait_us) longest_wait_us = waited;
                std::this_thread::sleep_for(std::chrono::microseconds{50});
            }
        }};
        const auto changed{NextTipChanged(*this, tips)};
        const auto taken{std::chrono::steady_clock::now()};
        sampling = false;
        sampler.join();
        BOOST_CHECK_EQUAL(changed.consumed_epochs, 1U);
        BOOST_CHECK_EQUAL(changed.kept_epochs, layers);
        BOOST_TEST_MESSAGE("carry of " << count << " in " << layers << " layers: longest cs_main wait "
                           << longest_wait_us.load() / 1000.0 << " ms, tip change out after "
                           << std::chrono::duration_cast<std::chrono::microseconds>(taken - connected).count() / 1000.0
                           << " ms");
    }
}

BOOST_AUTO_TEST_SUITE_END()
