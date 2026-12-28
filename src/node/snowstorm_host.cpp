// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm.h>

#include <chain.h>
#include <common/args.h>
#include <logging.h>
#include <node/metrics.h>
#include <node/snowstorm_root.h>
#include <net.h>
#include <net/snowstorm_net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/miner.h>
#include <node/snowstorm_core.h>
#include <node/snowstorm_holding.h>
#include <node/snowstorm_journal.h>
#include <node/snowstorm_policy.h>
#include <protocol.h>
#include <random.h>
#include <sync.h>
#include <txmempool.h>
#include <util/check.h>
#include <util/hasher.h>
#include <util/strencodings.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <snowstorm/short_id.h>
#include <snowstorm/v2/node.h>
#include <snowstorm/v2/reply_order.h>

#include <univalue.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <deque>
#include <future>
#include <map>
#include <cmath>
#include <limits>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <variant>

namespace node {

namespace {

namespace ss = snowstorm::v2;
using snowstorm_policy::AdmissionVerdict;
using Clock = std::chrono::steady_clock;

//! The owner's decision, 2026-12-27: the byte limits on replies fit two nodes that
//! differ by this many transactions, with one such reply from each peer a second.
constexpr double REPLY_DIFFERENCES{262'000};
//! Measured by measure_parts, once the nodes know how far apart they are: 6.37 to
//! 6.39 MB for 262,000. A first reply goes by a rough estimate, and took 5.0 to 7.1.
constexpr double REPLY_BYTES_PER_DIFFERENCE{24.4};
constexpr double REPLY_BYTES{REPLY_DIFFERENCES * REPLY_BYTES_PER_DIFFERENCE};
//! Above this, a peer's unprocessed messages are dropped, and counted.
constexpr size_t MAX_PEER_INBOX_BYTES{16 * 1024 * 1024};
static_assert(MAX_PEER_INBOX_BYTES >= REPLY_BYTES);
//! The same for all peers together, by the same decision. It holds 31 such replies.
constexpr size_t MAX_INBOX_BYTES{200'000'000};
//! A peer's frames waiting for its send buffer to drain. The core treats its
//! messages as lossy, so this drops rather than growing.
constexpr size_t MAX_PEER_OUTBOX_BYTES{8 * 1024 * 1024};
static_assert(MAX_PEER_OUTBOX_BYTES >= REPLY_BYTES);
//! Least capacity of the admission queue. It scales with the set size: a token holds
//! its one body either way, and refusing one marks it rejected until the next tip.
constexpr size_t MIN_ADMISSION_QUEUE{4096};
constexpr size_t MAX_WAITING_FOR_PARENT{4096};
constexpr size_t MAX_INPUTS_WAITED_ON{64};
constexpr size_t MAX_JOB_QUEUE{64};
//! Bytes of core replies taken from one peer, per second and at once. See the
//! reply limit in TakeReplyBytes.
constexpr double REPLY_BYTES_BURST{4.0 * ss::MAX_MESSAGE_BYTES};
static_assert(REPLY_BYTES_BURST >= REPLY_BYTES);
constexpr double REPLY_BYTES_PER_SECOND{REPLY_BYTES};
//! Two honest nodes differ by about what this one admitted in this many seconds.
//! See DECISIONS.md for the measurement.
constexpr double REPLY_LAG_SECONDS{4};
//! Waiting replies stay charged to the receive queue. Past half of it they are
//! read however busy the owner is, so they can't crowd out the other peers'.
constexpr size_t MAX_WAITING_REPLY_BYTES{MAX_INBOX_BYTES / 2};
//! How long the owner reads waiting replies before it looks at its other work.
constexpr snowstorm::Time WAITING_REPLIES_SLICE_US{10000};
constexpr size_t MAX_SCHEDULED_TIMERS{4096};
constexpr size_t LATENCY_SAMPLES{4096};
//! Bodies served to one peer: a burst, and a refill per second. A local limit;
//! not a measured value.
constexpr double SERVE_BURST{4096};
constexpr double SERVE_PER_SECOND{4096};
//! Body requests from one peer waiting for its allowance. Beyond this, they're dropped.
constexpr size_t MAX_SERVE_QUEUE{65536};

//! No limit of our own on how many transactions are agreed on: the mempool's
//! size governs that. This is only what the format's 32-bit counts can hold.
constexpr int64_t DEFAULT_MAX_SET{int64_t(ss::MAX_SET_SIZE)};
constexpr int64_t DEFAULT_IDLE_POLL_MS{1000};
constexpr int64_t DEFAULT_MIN_CUT_MS{0};
constexpr int64_t DEFAULT_FETCH_TIMEOUT_MS{5000};
//! Marks the host's own body requests for frozen absent members, which have no
//! core token. The core's fetch ids never reach this bit.
constexpr uint64_t ABSENT_FETCH_BIT{uint64_t{1} << 63};
//! Tries of an absent member whose parents all came in during its validation
constexpr unsigned MAX_ABSENT_ARRIVED_RETRIES{4};
//! Unanswered polls in a row after which an outbound peer is replaced. A
//! starting value. A poll is unanswered once the core's longest round has
//! passed with no reply of any kind; an abstention, for any reason, is one.
constexpr int64_t DEFAULT_SILENT_POLL_LIMIT{8};

std::array<uint8_t, 32> Bytes32(const uint256 &v) {
    std::array<uint8_t, 32> out;
    std::memcpy(out.data(), v.begin(), 32);
    return out;
}
uint256 ToUint256(const std::array<uint8_t, 32> &v) {
    uint256 out;
    std::memcpy(out.begin(), v.data(), 32);
    return out;
}
std::string Hex(const std::array<uint8_t, 32> &v) {
    return ToUint256(v).GetHex();
}

snowstorm::RemovalReason MapReason(MemPoolRemovalReason why) {
    switch (why) {
        case MemPoolRemovalReason::EXPIRY:
            return snowstorm::RemovalReason::expiry;
        case MemPoolRemovalReason::SIZELIMIT:
            return snowstorm::RemovalReason::trim;
        case MemPoolRemovalReason::CONFLICT:
            return snowstorm::RemovalReason::conflict;
        case MemPoolRemovalReason::REORG:
            return snowstorm::RemovalReason::reorg;
        default:
            return snowstorm::RemovalReason::other;
    }
}

const char *ApiErrorName(ss::ApiError error) {
    switch (error) {
        case ss::ApiError::ok: return "ok";
        case ss::ApiError::invalid_argument: return "invalid_argument";
        case ss::ApiError::overflow: return "overflow";
        case ss::ApiError::capacity: return "capacity";
        case ss::ApiError::nonmonotonic_time: return "nonmonotonic_time";
        case ss::ApiError::host_contract_error: return "host_contract_error";
        case ss::ApiError::stale_event: return "stale_event";
        case ss::ApiError::no_tip: return "no_tip";
        case ss::ApiError::unknown_peer: return "unknown_peer";
        case ss::ApiError::exhausted: return "exhausted";
        case ss::ApiError::infeasible: return "infeasible";
    }
    return "unknown";
}

//! Everything the owner keeps about one body the mempool holds.
struct ShadowEntry {
    CTransactionRef tx;
    uint64_t entry_id{0};
    ss::TxHandle handle;
    //! The core tracks it. False when it didn't fit, or a parent didn't.
    bool forwarded{false};
    snowstorm::ShortId short_id{0};
    snowstorm::Time admitted_at{0};
    //! Resident in the holding set, not the mempool.
    bool held{false};
    //! If held, its first donor.
    NodeId first_donor{-1};
};

//! Contract §11.3 [2026-12-13]: what a new tip takes of the old one's layers
struct Carry {
    //! Layers 1..consumed are exactly the connected block's transactions
    uint32_t consumed{0};
    //! The layers after them the new tip keeps frozen
    uint32_t kept{0};
};

//! Two bodies of one TxId can be tracked at once when one of them is held.
ss::TxKey KeyOfTx(const CTransaction &tx) {
    return ss::TxKey{Bytes32(tx.GetId()), Bytes32(tx.GetHash())};
}

enum class FetchState { REQUESTED, VALIDATING, WAITING_FOR_PARENT };

struct Fetch {
    NodeId peer{-1};
    snowstorm::ShortId short_id{0};
    std::optional<snowstorm::TxHash> expected;
    snowstorm::ShortIdKey key{};
    FetchState state{FetchState::REQUESTED};
    snowstorm::Time deadline{0};
    CTransactionRef tx;
    bool final_attempt{false};
    int retries{0};
    //! Waiting for a script bucket to refill: when to try again
    snowstorm::Time wake_at{0};
    //! Waiting for holding's room: tried again at the next room event
    bool space_wait{false};
    //! By how much holding was over its limit when it began to wait
    size_t space_need{0};
};

//! A member this node froze by votes without its body.
struct AbsentMember {
    //! Peers still to ask, ascending: the pollable ones present at the freeze.
    std::deque<NodeId> to_ask;
    //! The request in flight, or 0
    uint64_t fetch_id{0};
    NodeId asked{-1};
    snowstorm::Time deadline{0};
    //! Every peer failed, or the body was refused: absent until the tip.
    bool given_up{false};
    //! Filled in: the overlays have its body.
    bool filled{false};
    //! Its body, refused for a missing parent that is an absent member still
    //! being fetched, and the donor it came from. It is tried again once those
    //! parents are in, and given up if one is.
    CTransactionRef waiting_body;
    NodeId waiting_donor{-1};
    std::set<snowstorm::TxId> waiting_on;
    //! Tries since a parent was found already in, for the race where it came
    //! in during the attempt.
    unsigned arrived_retries{0};
};

struct PeerState {
    //! Announced to the core as one it may sample.
    bool pollable{false};
    //! Speaks wire version 4, not version 3 only.
    bool differences{false};
    //! A poll has been sent to it, and no reply has come since.
    bool awaiting_reply{false};
    //! When the window that the oldest unanswered poll opened began.
    snowstorm::Time awaiting_since{0};
    //! Windows in a row that passed with a poll outstanding and no reply.
    uint32_t silent_polls{0};
    //! Polls sent within the reply window that no reply has reached, oldest first.
    std::deque<std::pair<snowstorm::PollId, snowstorm::Time>> polls_sent;
    //! Asked to disconnect for staying silent.
    bool replaced{false};
    double reply_allowance{REPLY_BYTES_BURST};
    //! The second of replies being counted, for the peak in getsnowstorminfo.
    snowstorm::Time reply_second_start{0};
    uint64_t reply_second_bytes{0};
    snowstorm::Time reply_refilled_at{0};
    std::deque<CSerializedNetMsg> outbox;
    size_t outbox_bytes{0};
    double serve_allowance{SERVE_BURST};
    std::deque<std::pair<uint256, snowstorm_net::BodyRequestEntry>> serve_queue;
    snowstorm::Time serve_refilled_at{0};
};

struct EvPeerReady {
    NodeId peer;
    int64_t rtt_us;
    bool outbound;
    bool differences;
};
struct EvPeerGone {
    NodeId peer;
};
struct EvWire {
    NodeId peer;
    std::vector<uint8_t> bytes;
};
struct EvBody {
    NodeId peer;
    snowstorm_net::BodyResponse body;
    size_t charged;
};
struct EvServe {
    NodeId peer;
    snowstorm_net::BodyRequest request;
};
/**
 * Whose limit a hold_budget refusal met: one donor's (its per-donor count or
 * bucket, its share of the waiting set, a child's waiting deadline), or the
 * node's (the node-wide script bucket, the mempool ancestor
 * walk's bound, the full waiting set).
 * Another donor can help only with the first.
 */
enum class HoldScope : uint8_t { DONOR, NODE };
/**
 * What gives a hold_budget refusal's limit room again (§1.5 item 11). A space
 * event goes only then: a clock alone isn't room, and a timer would have the
 * core refetch bodies whose limits haven't freed.
 */
enum class HoldRoom : uint8_t {
    //! A body this donor first donated leaves holding.
    DONOR_COUNT,
    //! The short script bucket refills to the refused charge, at `room_at`.
    BUCKET,
    //! A place in the waiting set frees.
    WAITING,
    //! One of `parents`, which a child waited for until its deadline, becomes tracked.
    PARENT,
    //! Holding's room frees: a body leaves or is named, or progress, a walk
    //! set or a set node ends.
    SPACE,
    //! Nothing frees within this tip.
    NONE,
};
struct BudgetLimit {
    HoldScope scope{HoldScope::DONOR};
    HoldRoom room{HoldRoom::NONE};
    NodeId donor{-1};
    //! For BUCKET, on the owner's clock.
    int64_t room_at{0};
    //! For PARENT.
    std::vector<snowstorm::TxId> parents{};
    //! For SPACE, and a refusal for a full room: the bytes holding is short of.
    size_t need{0};
};
struct EvAdmissionDone {
    uint64_t fetch_id;
    AdmissionVerdict verdict;
    //! On REFUSED_HOLD_LIMIT: the outpoints the core may mark.
    std::vector<ss::OutPointKey> conflict_outpoints;
    //! On REFUSED_HOLD_LIMIT: for holding's room, not the outpoint limit.
    bool hold_limit_from_size{false};
    //! On REFUSED_HOLD_BUDGET: whose limit it met, and what gives it room.
    BudgetLimit budget;
};
struct CaptureEntry {
    CTransactionRef tx;
    uint64_t entry_id;
    bool held{false};
    NodeId donor{-1};
};
struct EvCapture {
    BlockHash tip;
    int height;
    std::vector<CaptureEntry> entries;
    //! The block the tip mark the capture took had connected, if it was
    //! for this tip: the carry across it is decided as the mark's would be
    std::shared_ptr<const CBlock> connected;
};
struct EvInfo {
    std::shared_ptr<std::promise<UniValue>> reply;
};
using InboxEvent = std::variant<EvPeerReady, EvPeerGone, EvWire, EvBody, EvServe,
                                EvAdmissionDone, EvCapture, EvInfo>;
struct InboxItem {
    InboxEvent event;
    NodeId charged_peer{-1};
    size_t charged_bytes{0};
    //! When it was queued, on the owner's clock, to measure how far behind it is.
    snowstorm::Time queued_at{0};
};

//! What queueing an item costs besides its payload: the item, and an allocation.
constexpr size_t INBOX_ITEM_OVERHEAD{sizeof(InboxItem) + 64};

struct JobCapture {};
//! Announce these by ordinary relay, which can touch the mempool.
struct JobRelay {
    std::vector<TxId> txids;
};
/**
 * Take the mempool's conflicts with frozen bodies out in steps, then move those
 * bodies in. Rejoins the queue after each step, so other jobs aren't held up.
 */
struct JobDropLoser {
    BlockHash tip;
    //! The owner's tip generation: the same tip again after a change is stale
    uint64_t tip_generation;
    //! The frozen bodies resident only in holding
    std::vector<CTransactionRef> winners;
    //! A mempool body on the way down, and the last of its children visited
    struct Frame {
        SnowstormHolding::Key key;
        uint64_t incarnation;
        std::optional<SnowstormHolding::Key> last_child;
    };
    //! The walk down the conflicts' descendants through the pool's child
    //! links, resumed at each step
    std::vector<Frame> walk;
    //! Winners already through the move into the mempool
    size_t moved{0};
    //! Moved in this step, for ordinary relay once the locks are free
    std::vector<TxId> relay;
};
struct JobStalledRelay {};
/**
 * Move a named mempool body's room, then its descendants', to holding in steps.
 * Rejoins the queue after each step, as the drop does.
 */
struct JobMoveRoom {
    BlockHash tip;
    //! The owner's tip generation: the same tip again after a change is stale
    uint64_t tip_generation;
    SnowstormHolding::Key named;
    uint64_t incarnation;
    //! A body on the way down, and the last of its children visited, by key:
    //! a child that leaves or arrives meanwhile shifts no other
    struct Frame {
        SnowstormHolding::Key key;
        uint64_t incarnation;
        std::optional<SnowstormHolding::Key> last_child;
    };
    std::vector<Frame> stack;
    bool started{false};
};
/**
 * Return withdrawn namings' room (§1.5 item 11), one job for all of a core
 * call's withdrawals. Queued behind the namings' moves, so it ends whatever
 * they recorded, and ahead of any later naming.
 */
struct JobReturnRoom {
    BlockHash tip;
    uint64_t tip_generation;
    //! Each withdrawn body, with the token its withdrawal was recorded under
    std::vector<std::pair<SnowstormHolding::Key, uint64_t>> named;
};
using Job = std::variant<JobCapture, JobRelay, JobDropLoser, JobStalledRelay,
                         JobMoveRoom, JobReturnRoom>;

//! Most mempool entries removed under one hold of the locks.
constexpr size_t LOSER_STEP_LIMIT{64};
//! How long the locks stay free between two holds.
constexpr std::chrono::milliseconds LOSER_STEP_PAUSE{1};
//! Most links followed under one hold: a chain descends before it removes.
constexpr size_t LOSER_STEP_VISITS{4 * LOSER_STEP_LIMIT};
//! Most units of ancestry work in one step, under one hold of the locks: a
//! body walked, a member merged or a spender looked up is one. No larger than a
//! donor's bucket, so every step can be paid for.
constexpr size_t HOLD_STEP_UNITS{256};
//! How often the stalled relay looks, and what one look may do. A pass holds the
//! mempool lock, and a backlog takes more passes rather than a longer one.
constexpr int64_t STALLED_PASS_INTERVAL_US{1000000};
constexpr size_t STALLED_PASS_BODIES{1000};
constexpr size_t STALLED_PASS_VISITS{20000};
//! At most one HoldSpaceAvailable per this many microseconds.
constexpr int64_t HOLD_SPACE_INTERVAL_US{1000000};
//! Outpoints kept for outpoint-limit refusals until a space event answers them.
constexpr size_t MAX_OUTPOINTS_WANTED{4096};
//! Most donors whose held count a space event waits on by name.
constexpr size_t MAX_ROOM_DONORS{1024};
//! Most parents of refused children a space event waits on by TxId.
constexpr size_t MAX_ROOM_PARENTS{4096};

struct AdmissionWork {
    uint64_t fetch_id{0};
    CTransactionRef tx;
    NodeId donor{-1};
    //! The tip its fetch token was issued for
    BlockHash tip;
};

/** The real core. */
class RealCore final : public SnowstormCore {
public:
    explicit RealCore(ss::Config config) : m_node(std::move(config)) {}
    ss::Actions apply(const ss::Event &event, snowstorm::Time now) override {
        return m_node.apply(event, now);
    }
    ss::ApiError last_error() const override { return m_node.last_error(); }
    ss::Stats stats() const override { return m_node.stats(); }
    ss::Counters counters() const override { return m_node.counters(); }

private:
    ss::SnowstormNode m_node;
};

/**
 * The owner of the sans-IO Snowstorm core.
 *
 * One thread owns the core and all state in the "Owner" section below. It holds
 * no daemon lock while it calls the core or executes an action, so a core call
 * can't delay validation or the message handler. It takes cs_main and
 * mempool.cs in one place only: once per tip change, CarryAcross copies what
 * it reads of the tip and of the mempool, linear in the frozen layers, and
 * lets them go before anything else; it holds no Snowstorm mutex then, so it
 * can't take part in a lock cycle. The other threads reach it through a
 * bounded inbox guarded by a strict leaf mutex.
 *
 * Work that needs daemon locks runs on two workers holding no Snowstorm lock:
 * one admits fetched bodies, one takes mempool captures and submits rebuilt
 * blocks. Each finishes by posting to the inbox. Results that depend on a tip
 * carry its generation and are dropped if the tip has moved.
 *
 * Miners and block receivers read a frozen view published atomically, without
 * taking any lock.
 */
class SnowstormHost final : public SnowstormInterface, public MempoolPolicy {
public:
    SnowstormHost(const ArgsManager &args, SnowstormDependencies deps,
                  const SnowstormCoreFactory &factory, SnowstormHoldHook hold_hook);
    ~SnowstormHost() override;

    void Start() override EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_admission_mutex, !m_jobs_mutex);
    // Holding's room in the pool's memory (§1.5 item 11): 1/8 of the budget
    // its own, 7/8 the live pool's, and each may borrow what the other isn't
    // using. Called under the mempool lock.
    size_t SizeLimit(size_t max_size, size_t usage) override;
    size_t SizeLimitNow(size_t max_size) const override;
    size_t HeldRecordUsage() const override;
    // Frozen bodies, and every ancestor in the pool of one, are spared by every
    // eviction until the tip (§1.5 item 11), the mempool's trimming and expiry
    // included: a frozen body has to stay in some pool.
    std::function<bool(const TxId &)> TrimKeep() override;
    void Stop() override EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_admission_mutex, !m_jobs_mutex);
    bool IsOnForTip() const override {
        return m_snowstorm_on.load(std::memory_order_relaxed);
    }
    bool ReconcilesExclusively() const override {
        // Not while rounds are paused within a tip: nothing would spread what
        // is withheld.
        return m_exclusive && IsOnForTip() && m_rounds_open.load(std::memory_order_relaxed);
    }
    void OnPeerReady(NodeId peer, std::chrono::microseconds rtt, bool outbound,
                     bool differences) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    void OnPeerGone(NodeId peer) override EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    std::optional<std::string> OnMessage(NodeId peer, const std::string &type,
                                         DataStream &recv) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    std::shared_ptr<const SnowstormFrozenLayer>
    ChooseTemplate(const BlockHash &tip) const override;
    std::shared_ptr<const SnowstormFrozenLayer>
    LatestFrozen(const BlockHash &tip) const override;
    bool HasFrozen(const BlockHash &tip) const override;
    void CountTemplate(TemplateOutcome outcome) override;
    std::optional<HeldForTemplate> FindHeld(const CTransaction &tx) const override
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    bool IsHeldTxId(const TxId &txid) const override
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    bool RestrictsOrdinarySelection(const BlockHash &tip) const override;
    bool SpendsFrozenInput(const CTransaction &tx) const override;
    bool SpendsFrozenInputLocked(const CTransaction &tx) const
        EXCLUSIVE_LOCKS_REQUIRED(m_frozen_mutex);
    void FillInfo(UniValue &out) override EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    SnowstormMetricValues MetricValues() const override {
        StdLockGuard lock(m_metric_mutex);
        return m_metric_values;
    }

    // MempoolPolicy, through m_policy, under the mempool lock: the journal
    // records membership in commit order.
    void OnTxAdded(const CTransactionRef &tx, uint64_t entry_id) override {
        m_journal->OnTxAdded(tx, entry_id);
    }
    void OnTxRemoved(const CTransactionRef &tx, uint64_t entry_id,
                     MemPoolRemovalReason why) override {
        m_journal->OnTxRemoved(tx, entry_id, why);
    }
    void OnCleared() override { m_journal->OnCleared(); }
    void BeginTipSection() override { m_journal->BeginTipSection(); }
    void EndTipSection(bool changed, const BlockHash &tip, int height,
                       std::shared_ptr<const CBlock> connected) override {
        m_journal->EndTipSection(changed, tip, height, std::move(connected));
    }
    std::shared_ptr<const TemplateLayer>
    TemplateOverlay(const BlockHash &tip) const override {
        return ChooseTemplate(tip);
    }
    std::shared_ptr<const TemplateLayer>
    LatestFrozenOverlay(const BlockHash &tip) const override {
        return LatestFrozen(tip);
    }
    bool AvoidsInputsOf(const CTransaction &tx) const override {
        return SpendsFrozenInput(tx);
    }

private:
    // Inbox: any thread.
    bool Push(InboxEvent event, NodeId charged_peer = -1, size_t bytes = 0,
              bool droppable = false) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    void WakeForJournal() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    snowstorm::Time ClockNow() const;
    //! Frozen bodies and all their ancestors in the pool, by exact key.
    std::set<SnowstormHolding::Key> ExemptKeys() const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Of these held bodies, the frozen ones and their held ancestors.
    std::set<SnowstormHolding::Key> FrozenHeldKept(const std::vector<SnowstormHolding::Key> &held)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    std::shared_ptr<const SnowstormFrozenView> LoadView() const {
        return std::atomic_load(&m_view);
    }
    bool PushJob(Job job) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    // Threads.
    void OwnerThread() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void AdmissionThread() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_admission_mutex);
    void JobThread() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_frozen_mutex);
    void RunCapture() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);

    // Owner.
    ss::ApiError Apply(const ss::Event &event) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void Execute(ss::Actions &actions) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    //! On or off for a new tip, from the peer count and the estimate.
    void UpdateRelayGate() EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Within a tip, follow the peer count: rounds pause or resume, and so does
    //! exclusive relay.
    void UpdateRoundsGate() EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Announce what reconciliation no longer spreads, once exclusive relay ends.
    void AnnounceUnreconciled() EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! The network-size estimate for a tip at `height`, reported only; 0 with
    //! none
    double NetworkSizeNow(const BlockHash &tip, int height) const;
    //! Notes a poll sent to `peer`, and replaces the peer once it has left
    //! -snowstormsilentpolllimit polls in a row unanswered.
    void NotePollSent(NodeId peer, snowstorm::PollId poll_id);
    //! Asks the next peer for an absent member, or gives up when none is left.
    void AskAbsent(const ss::TxKey &key) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    void AbsentFailed(uint64_t fetch_id, bool give_up) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    void HandleAbsentBody(EvBody &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void HandleAbsentVerdict(EvAdmissionDone &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! The absent member of this TxId still being fetched, if any
    const ss::TxKey *AbsentFetching(const snowstorm::TxId &txid) const;
    //! After a missing-parent refusal: waits for absent parents being fetched,
    //! or tries again if they're in. False when a parent is neither.
    bool WaitForAbsentParents(const ss::TxKey &key) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Sends an absent member's body to admission under a new request ID.
    void AdmitAbsentBody(const ss::TxKey &key) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Absent until the tip, with every member waiting for it.
    void GiveUpAbsent(const ss::TxKey &key) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! A filled member's TxId: its waiting children go on.
    void AbsentParentIn(const snowstorm::TxId &txid) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Puts a tracked absent member's body into its overlay and every later one.
    void FillAbsent(const ss::TxKey &key, const ShadowEntry &entry) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Resets a peer's silent count for a reply to a poll sent to it within the
    //! reply window, an abstention included.
    void NoteReply(PeerState &peer, Span<const uint8_t> frame);
    bool TakeReplyBytes(PeerState &peer, Span<const uint8_t> frame);
    //! Gives the core the replies that waited because they were larger than expected.
    void ReadWaitingReplies() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    //! Charges a peer's queued bytes, or gives them back.
    void ChargeInbox(NodeId peer, size_t bytes) EXCLUSIVE_LOCKS_REQUIRED(m_inbox_mutex);
    void ReleaseInbox(NodeId peer, size_t bytes) EXCLUSIVE_LOCKS_REQUIRED(m_inbox_mutex);
    void Handle(EvPeerReady &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void RetryLostLoserJob() EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    void RunStalledRelay() EXCLUSIVE_LOCKS_REQUIRED(!m_frozen_mutex, !m_mempool.cs);
    void Handle(EvPeerGone &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void Handle(EvWire &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void Handle(EvBody &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void Handle(EvServe &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    void ServeQueued(NodeId id, PeerState &peer) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex);
    void Handle(EvAdmissionDone &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void Handle(EvCapture &ev) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void Handle(EvInfo &ev);
    void DrainJournal() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void RequestCapture() EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    void ShadowAdd(const CTransactionRef &tx, uint64_t entry_id, bool held, NodeId donor = -1) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Record an outpoint-limit refusal's listed outpoints, and note a body
    //! leaving the pool that spends one.
    void WantOutpoints(const std::vector<ss::OutPointKey> &listed);
    void OnSpenderLeft(const CTransaction &tx);
    bool ShadowRemove(const CTransactionRef &tx, uint64_t entry_id, bool *forwarded, bool *held,
                      NodeId *donor = nullptr);
    //! A held body left holding: room for the limits that wait on that.
    void OnHeldLeft(NodeId donor);
    //! Remember what gives an outstanding hold_budget refusal room.
    void WantRoom(const BudgetLimit &limit);
    bool ShadowHasTxId(const snowstorm::TxId &txid) const;
    //! Whether a parent of `tx` in the shadow isn't known to the core.
    bool ShadowParentUntracked(const CTransaction &tx) const;
    void HandleHeldEvictable(const ss::HeldEvictable &action) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! Withdrawn mempool bodies whose room is still to return, for one job.
    using Withdrawals = std::vector<std::pair<SnowstormHolding::Key, uint64_t>>;
    void HandleHeldEvictableWithdrawn(const ss::HeldEvictableWithdrawn &action,
                                      Withdrawals &pending);
    //! Queue one return of the room of every body in `pending`.
    void ReturnWithdrawn(Withdrawals &pending) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    //! The journal's hooks, on whichever thread holds the mempool lock.
    void EndHeldBeforeAdmission(const CTransactionRef &tx) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    void ClearHoldingForTip() EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! The live pool is about to be emptied.
    void OnMempoolCleared() EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    void OnMempoolBodyLeft(const CTransactionRef &tx, MemPoolRemovalReason why)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! The TxIds of other bodies in the pool `tx` can't coexist with: other
    //! spenders of its inputs, from the map, and other variants of its TxId.
    std::set<TxId> PoolConflictsOf(const CTransaction &tx) const
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! How a fetched body enters (§1.5 item 11, entry): ordinarily with no
    //! conflict in the pool and no held parent, else as a holding candidate.
    enum class Entry { ORDINARY, HOLDING, IN_MEMPOOL, HELD };
    Entry EntryFor(const CTransaction &tx) const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Ordinary admission, its refusal classified.
    AdmissionVerdict AdmitOrdinarily(const CTransactionRef &tx) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /**
     * One step of deciding a holding candidate, or its commit (§1.5 item 11).
     * `convert` is set, with nothing done, when the body has no conflict left
     * and no held parent: it is then an ordinary admission.
     */
    AdmissionVerdict TryHold(NodeId donor, const CTransactionRef &tx, const BlockHash &token_tip,
                             std::vector<ss::OutPointKey> &listed, bool &from_size,
                             BudgetLimit &budget, bool &convert, bool &more)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    //! The outpoints `tx` spends that a held or mempool body also spends.
    std::vector<COutPoint> SharedWithTracked(const CTransaction &tx) const
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    /** One hold of the locks for a drop (§1.5 item 12). Returns whether it's done. */
    bool RunDropStep(JobDropLoser &job);
    //! Move a frozen winner in by replacing its mempool variant in place,
    //! keeping the variant's children. False if there's no such variant.
    bool ReplaceVariantLocked(const CTransactionRef &winner, const HeldEntry &held)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) LOCKS_EXCLUDED(m_mempool.cs);
    /** One hold of the locks for a named body's room. Returns whether it's done. */
    bool RunMoveRoomStep(JobMoveRoom &job);
    void RunReturnRoom(const JobReturnRoom &job);
    //! The room a named body's naming moved returns to the mempool part.
    void ReturnRoom(const SnowstormHolding::Key &named) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! The named bodies a drop for this winner removes as losers, present or not.
    void ReturnRoomOfLosersTo(const CTransaction &winner) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Holding's room for a new body, and the room it keeps from reclaim.
    size_t HoldingRoom(size_t max_size) const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    size_t HoldingKept(size_t max_size) const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Holding's use: held bodies, and moved bodies still in the mempool part.
    size_t HoldingUsage() const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    void SettleGrace(size_t max_size) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    void PublishRoom() EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Measure how far the mempool part's exempt bodies pass its own share,
    //! given its use: room holding lends it until the tip.
    void UpdateExemptOver(size_t max_size, size_t usage) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Holding's limit less what it uses, once `leaving` bytes leave the
    //! mempool part: below zero, it is over its limit.
    int64_t RoomFree(size_t leaving) const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Room may have grown: a room event if a waiter or a refusal now fits.
    void NoteRoom(size_t leaving = 0) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Evicted ahead of anything else: named by the core at this incarnation,
    //! or a held loser of a frozen batch.
    //! Without `named`, only the second: a withdrawal can't change it.
    bool EvictableFirst(const SnowstormHolding::Key &key, uint64_t incarnation,
                        bool named = true) const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    //! Make room for a step's growth: named bodies, then kept progress by
    //! this body's credit. Whether holding is within `limit` after.
    bool MakeStepRoom(SnowstormHolding::Progress &progress, const SnowstormHolding::Key &key,
                      const std::function<size_t()> &limit)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs, cs_main);
    //! Evict named mempool bodies, with their descendants, until a body of
    //! `usage` fits holding's `limit`, or none is left.
    void EvictNamedMempool(size_t usage, const std::function<size_t()> &limit,
                           const SnowstormHolding::Ancestry *protect)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs, cs_main);
    void ForwardAdmission(ShadowEntry &entry) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    std::vector<ss::AdmittedEntry> BuildLiveSet();
    void ResetTip(const BlockHash &tip, int height, Carry carry = {}) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    /**
     * Contract §11.3 [2026-12-13], from facts of the mark alone: the block it
     * connected on this tip, and the mempool at the mark, which the shadow is
     * once the records it covers are applied. Layers 1..k are consumed when
     * the block's transactions are exactly their members and the mempool holds
     * none of them; nothing is for any other block, a disconnect, a reorg or
     * coalesced marks. The layers after them are kept, from the first, while
     * every member is in the mempool and they are minable on the new tip
     * together with every kept layer before them (node::MinableOnTip).
     */
    //! Takes the connected block and lets it go before it returns.
    Carry CarryAcross(const BlockHash &tip_hash, std::shared_ptr<const CBlock> connected);
    //! Marks a frozen layer's members, and the outpoints they spend, frozen
    void MarkFrozen(const SnowstormFrozenLayer &layer) EXCLUSIVE_LOCKS_REQUIRED(m_frozen_mutex);
    void RepairMembership() EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void HandleFrozen(ss::Frozen &frozen) EXCLUSIVE_LOCKS_REQUIRED(!m_jobs_mutex);
    void HandleMisbehavior(const ss::PeerMisbehaved &action);
    void Register(const ss::FetchBody &fetch,
                  std::map<NodeId, std::vector<snowstorm_net::BodyRequestEntry>> &requests);
    void Complete(uint64_t fetch_id, ss::BodyOutcome outcome) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void CompleteVerdict(uint64_t fetch_id, const Fetch &fetch, AdmissionVerdict verdict,
                         std::vector<ss::OutPointKey> conflict_outpoints = {},
                         bool hold_limit_from_size = false,
                         BudgetLimit budget = {}) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void CompleteStale(const std::vector<uint64_t> &ids) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void EnqueueAdmission(uint64_t fetch_id, Fetch &fetch) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void WakeChildrenOf(const CTransactionRef &tx) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void ForgetParentWaits(uint64_t fetch_id, Fetch &fetch);
    //! Wait for a script bucket with progress kept, or answer at the deadline.
    void WaitForBudget(uint64_t fetch_id, Fetch &fetch, const BudgetLimit &budget)
        EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    //! Try again the bodies waiting for holding's room that `free` bytes fit,
    //! smallest need first, and at least the smallest.
    void WakeSpaceWaits(int64_t free)
        EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    //! A body became evictable first: room for the smallest waiter, and for a
    //! refusal for holding's room, once the pass's events are handled.
    void EvictableRoom() { m_evict_event = true; }
    void WakeBudgetWaits(snowstorm::Time now)
        EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void CheckDeadlines(snowstorm::Time answered_by) EXCLUSIVE_LOCKS_REQUIRED(!m_inbox_mutex, !m_jobs_mutex, !m_admission_mutex);
    void SendFrame(NodeId peer, std::string_view type, std::vector<uint8_t> bytes);
    bool TryPush(NodeId peer, CSerializedNetMsg &msg);
    void FlushOutboxes();
    UniValue BuildInfo() const;
    void SetFrozenView(const BlockHash &tip, int height,
                       std::shared_ptr<const SnowstormFrozenLayer> head);
    //! Tell validation listeners the frozen set went from `before`'s to the
    //! current head's, when that changed it.
    void NotifyFrozenSet(const std::shared_ptr<const SnowstormFrozenLayer> &before);

    // Fixed at construction.
    CConnman &m_connman;
    PeerManager &m_peerman;
    CTxMemPool &m_mempool;
    ChainstateManager &m_chainman;
    SnowstormPolicy &m_policy;
    //! The estimate's source, or unset (SnowstormDependencies::network_size)
    std::function<std::optional<double>(const BlockHash &, int)> m_network_size;
    const SnowstormHoldHook m_hold_hook;
    const snowstorm::Time m_fetch_timeout;
    //! -snowstormsilentpolllimit
    const uint32_t m_silent_poll_limit;
    //! The core's longest round: a poll with no reply after this has timed out.
    snowstorm::Time m_reply_window{0};
    const uint64_t m_max_set;
    //! Bodies waiting for validation at once: one for each the core may ask for.
    size_t m_admission_cap{MIN_ADMISSION_QUEUE};
    uint64_t m_max_body_inputs{0};
    const bool m_exclusive;
    const int64_t m_stalled_relay_s;
    const size_t m_waiting_cap;
    const bool m_waiting_transient;
    //! Each donor's share of the waiting set, as a divisor; 0 for none.
    const size_t m_waiting_share;
    //! Apply the share only while the waiting set is at least half full.
    const bool m_waiting_share_pressure;
    //! Answer a child past its waiting deadline as not found from its donor.
    const bool m_waiting_charge_donor;
    //! Write frames to the socket on the owner thread, as other messages are.
    //! Whether Snowstorm is on for the current tip: ss::rounds_may_open, the
    //! core's own rule, from the pollable peers when its TipChanged was
    //! delivered. Off runs the ordinary policy and relay for the whole tip.
    std::atomic<bool> m_snowstorm_on{false};
    //! The network-size estimate sampled for the current tip, as
    //! getsnowstorminfo reports it. A report only: nothing reads it to decide.
    std::atomic<double> m_tip_network_size{0};
    //! On for the tip and ss::rounds_may_open holds now: rounds may open, as
    //! the core's can_open_round has it. Exclusive relay follows this.
    std::atomic<bool> m_rounds_open{false};
    //! Peers announced to the core as pollable: D.
    size_t m_pollable{0};
    //! Which replies the core gets first.
    ss::ReplyOrder m_reply_order{ss::ReplyOrder::Config{
        .bytes_per_difference = REPLY_BYTES_PER_DIFFERENCE,
        .lag = snowstorm::Time(REPLY_LAG_SECONDS * 1e6),
        .full_bytes = uint64_t(REPLY_BYTES)}};
    //! What the inbox item being handled was charged.
    size_t m_item_charged{0};
    //! K, the core's Config::sample_size: -snowstormsamplesize or the network's.
    size_t m_sample_size{ss::SAMPLE_SIZE};
    //! The fewest peers a round may poll, the core's Config::min_polled as the
    //! host passed it in: K, or -snowstormminpolled on regtest.
    size_t m_min_polled{ss::SAMPLE_SIZE};
    //! For a caller that waits on the owner: when its current pass began (0 when
    //! idle), what it is doing, and the core event it is applying (-1 for none).
    std::atomic<int64_t> m_owner_pass_from{0};
    std::atomic<int> m_owner_phase{0};
    std::atomic<int> m_owner_applying{-1};
    //! The longest core call in the current pass, by event index.
    int64_t m_pass_apply_max_us{0};
    int m_pass_apply_max_kind{-1};
    const Clock::time_point m_epoch{Clock::now()};

    std::unique_ptr<SnowstormJournal> m_journal;

    std::thread m_owner_thread;
    std::thread m_admission_thread;
    std::thread m_job_thread;
    std::atomic<bool> m_stop{false};

    // Inbox. A strict leaf: nothing is acquired while this is held.
    mutable Mutex m_inbox_mutex;
    std::condition_variable m_inbox_cv;
    std::vector<InboxItem> m_inbox GUARDED_BY(m_inbox_mutex);
    std::unordered_map<NodeId, size_t> m_peer_inbox_bytes GUARDED_BY(m_inbox_mutex);
    size_t m_inbox_bytes GUARDED_BY(m_inbox_mutex){0};
    bool m_journal_dirty GUARDED_BY(m_inbox_mutex){false};

    // Worker queues, also leaves.
    Mutex m_admission_mutex;
    std::condition_variable m_admission_cv;
    std::deque<AdmissionWork> m_admission_queue GUARDED_BY(m_admission_mutex);
    std::atomic<uint64_t> m_admission_busy_us{0};
    std::atomic<uint64_t> m_admission_lock_us{0};
    std::atomic<uint64_t> m_admission_count{0};
    //! Holding candidates whose conflict left, admitted ordinarily instead
    std::atomic<uint64_t> m_hold_conversions{0};
    //! Held bodies evicted to give back room borrowed from the live pool,
    //! and live bodies evicted to give back room borrowed from holding
    std::atomic<uint64_t> m_held_reclaimed{0};
    std::atomic<uint64_t> m_mempool_reclaimed_bytes{0};
    //! Live bodies named: visits queued, lost to a full queue, discarded at
    //! a tip, steps run, records returned, and the room now moved
    //! Named mempool bodies evicted for held bodies, and their cones' bytes
    std::atomic<uint64_t> m_named_mempool_evicted{0};
    //! Kept progress evicted by more charged work
    std::atomic<uint64_t> m_progress_evicted{0};
    std::atomic<uint64_t> m_named_mempool_evicted_bytes{0};
    std::atomic<uint64_t> m_room_visits{0};
    std::atomic<uint64_t> m_room_visits_lost{0};
    std::atomic<uint64_t> m_room_visits_stale{0};
    std::atomic<uint64_t> m_room_steps{0};
    std::atomic<uint64_t> m_room_returns{0};
    //! Namings withdrawn, and of the mempool ones, returns lost to a full
    //! queue (the room stays moved until a drop or the tip) or a tip
    std::atomic<uint64_t> m_room_withdrawals{0};
    std::atomic<uint64_t> m_room_withdrawals_lost{0};
    std::atomic<uint64_t> m_room_withdrawals_stale{0};
    std::atomic<uint64_t> m_room_moved_view{0};
    std::atomic<uint64_t> m_room_present_view{0};
    std::atomic<uint64_t> m_room_grace_view{0};
    //! Room moved since the owner last looked: a room event for holding
    std::atomic<bool> m_room_event{false};
    //! Held bodies removed with a live ancestor that left, not for a block
    std::atomic<uint64_t> m_held_with_mempool_ancestor{0};
    //! Frozen held bodies, and their held ancestors, kept when a mempool
    //! ancestor left other than for a block
    std::atomic<uint64_t> m_frozen_held_kept{0};
    //! Trimmed winners not held again, as their rebuilt ancestry conflicts
    std::atomic<uint64_t> m_winners_lost_conflict{0};
    //! Trimmed winners not held again, as a parent went with them
    std::atomic<uint64_t> m_winners_lost_parent{0};
    //! Frozen winners that replaced a mempool variant in place, and the held
    //! descendants that stayed with it
    std::atomic<uint64_t> m_variants_relinked{0};
    std::atomic<uint64_t> m_variant_held_kept{0};
    //! Ancestry steps run, and bodies sent to wait for a bucket with progress kept
    std::atomic<uint64_t> m_hold_steps{0};
    std::atomic<uint64_t> m_hold_budget_waits{0};
    std::atomic<uint64_t> m_hold_step_units{0};
    //! Bodies with kept progress, as of the last admission
    std::atomic<uint64_t> m_hold_progress{0};
    //! Walk sets kept, as of the last admission
    std::atomic<uint64_t> m_hold_walk_sets{0};
    //! Mempool ancestors walked by holding's Insert building an ancestry set
    //! itself, as of the last look
    std::atomic<uint64_t> m_rehold_walked{0};
    //! Held bodies visited for held ancestors, as of the last admission
    std::atomic<uint64_t> m_held_ancestor_visits{0};
    //! Plans made again without the named bodies, as a withdrawal came between
    //! a plan and its commit
    std::atomic<uint64_t> m_plans_redone{0};
    Mutex m_jobs_mutex;
    std::condition_variable m_jobs_cv;
    std::deque<Job> m_jobs GUARDED_BY(m_jobs_mutex);

    // Holding set: beside the mempool and under its lock (§1.5 item 11).
    std::optional<SnowstormHolding> m_holding GUARDED_BY(m_mempool.cs);
    //! A frozen winner the drop step is moving into the mempool. Trimmed there,
    //! it is held again, so its leaving doesn't take its held descendants: they
    //! are kept here, and go only if it can't be held again.
    struct MovingIn {
        SnowstormHolding::Key key;
        std::vector<SnowstormHolding::Key> held_descendants;
    };
    std::optional<MovingIn> m_moving_in GUARDED_BY(m_mempool.cs);
    //! A voted-out mempool body being replaced in place by its frozen variant.
    //! Its children spend the variant's outputs, the same as its own, so its
    //! leaving doesn't take its held descendants.
    std::optional<SnowstormHolding::Key> m_relinking GUARDED_BY(m_mempool.cs);

    // Room moved to holding by HeldEvictable namings of mempool bodies (§1.5
    // item 11, holding's room). Each mempool incarnation moves at most once;
    // each naming records what its visit reached, moved by it or another.
    using EntryRef = std::pair<TxId, uint64_t>;
    struct MovedEntry {
        size_t bytes;
        //! Namings that recorded it
        uint32_t refs;
        bool present;
    };
    struct RoomRecord {
        std::set<EntryRef> entries;
        std::vector<COutPoint> spent;
    };
    std::map<SnowstormHolding::Key, RoomRecord> m_room_records GUARDED_BY(m_mempool.cs);
    std::multimap<COutPoint, SnowstormHolding::Key> m_room_by_outpoint GUARDED_BY(m_mempool.cs);
    std::map<EntryRef, MovedEntry> m_moved GUARDED_BY(m_mempool.cs);
    //! The moved incarnation of each moved body still in the mempool part
    std::map<TxId, uint64_t> m_moved_live GUARDED_BY(m_mempool.cs);
    //! Room moved, and of it what's still in the mempool part
    size_t m_room_moved GUARDED_BY(m_mempool.cs){0};
    size_t m_room_present GUARDED_BY(m_mempool.cs){0};
    //! Room returned while holding was using it: kept from reclaim until
    //! held bodies leave, so a return never evicts
    size_t m_room_grace GUARDED_BY(m_mempool.cs){0};
    //! What the mempool part's exempt bodies use past its own share. Holding
    //! can't reclaim it until the tip, so its room is that much less.
    size_t m_exempt_over GUARDED_BY(m_mempool.cs){0};
    std::atomic<uint64_t> m_exempt_over_view{0};
    //! Times the exempt set was built to find what no trim can take.
    std::atomic<uint64_t> m_exempt_scans{0};
    //! Times frozen bodies first went past the mempool part's share.
    std::atomic<uint64_t> m_exempt_over_rises{0};

    // What the admission thread and the miner need of the owner's frozen state,
    // and which bodies the core offers for eviction. A strict leaf: the owner
    // writes here holding nothing, and the others read under mempool.cs.
    mutable StdMutex m_frozen_mutex;
    BlockHash m_frozen_tip GUARDED_BY(m_frozen_mutex);
    std::unordered_map<COutPoint, SnowstormHolding::Key, SaltedOutpointHasher>
        m_frozen_spends GUARDED_BY(m_frozen_mutex);
    std::set<SnowstormHolding::Key> m_frozen_keys GUARDED_BY(m_frozen_mutex);
    //! The counters /metrics shows, published by the owner at the end of each
    //! pass (with -metrics only). A strict leaf.
    mutable StdMutex m_metric_mutex;
    SnowstormMetricValues m_metric_values GUARDED_BY(m_metric_mutex);
    void PublishMetricValues();
    //! A frozen body wasn't in the mempool, so a conflict with it may be.
    bool m_frozen_outside_mempool GUARDED_BY(m_frozen_mutex){false};
    std::map<SnowstormHolding::Key, uint64_t> m_hold_evictable GUARDED_BY(m_frozen_mutex);
    //! Withdrawn mempool bodies whose room is yet to return, each with its
    //! withdrawal's token: no longer evicted first, from the withdrawal on.
    std::map<SnowstormHolding::Key, uint64_t> m_withdrawn GUARDED_BY(m_frozen_mutex);
    uint64_t m_withdrawal_tokens GUARDED_BY(m_frozen_mutex){0};
    //! Bumped at every withdrawal: a plan made before one is made again.
    uint64_t m_naming_epoch GUARDED_BY(m_frozen_mutex){0};

    // Published.
    std::shared_ptr<const SnowstormFrozenView> m_view;
    std::atomic<uint64_t> m_tip_generation{0};

    // Counters written outside the owner.
    std::atomic<uint64_t> m_inbox_drops{0};
    std::atomic<uint64_t> m_template_frozen{0};
    std::atomic<uint64_t> m_template_no_overlay{0};
    std::atomic<uint64_t> m_template_unusable{0};
    std::atomic<uint64_t> m_template_invalid{0};
    std::atomic<uint64_t> m_hold_evictions{0};
    std::atomic<uint64_t> m_loser_jobs{0};
    std::atomic<uint64_t> m_loser_jobs_stale{0};
    std::atomic<uint64_t> m_loser_jobs_lost{0};
    std::atomic<uint64_t> m_losers_removed{0};
    std::atomic<uint64_t> m_loser_steps{0};
    std::atomic<uint64_t> m_loser_step_most{0};
    std::atomic<uint64_t> m_winners_moved{0};
    std::atomic<uint64_t> m_winners_stay_held{0};
    std::atomic<uint64_t> m_winners_trimmed{0};

    //! Stalled relay. The cursor and its seen set stand for a flag on each body:
    //! entries are walked oldest first, so only the second at the cursor needs one.
    snowstorm::Time m_next_lost_job_retry{0};
    snowstorm::Time m_next_stalled_pass{0};
    std::atomic<bool> m_stalled_pass_queued{false};
    std::atomic<bool> m_stalled_rescan{false};
    int64_t m_stalled_cursor{0};
    uint64_t m_stalled_peers_ready{0};
    std::set<TxId> m_stalled_seen;
    std::atomic<uint64_t> m_stalled_relay_bodies{0};
    std::atomic<uint64_t> m_stalled_relay_announced{0};
    //! The queue was full, so the next freeze looks through all it retained.
    std::atomic<bool> m_loser_job_lost{false};

    // Owner: touched only by the owner thread, after Start().
    std::unique_ptr<SnowstormCore> m_core;
    std::shared_ptr<const ss::CommitmentFunction> m_commitment;
    snowstorm::Time m_last_time{0};
    uint64_t m_core_seq{0};
    bool m_have_tip{false};
    bool m_capture_pending{false};
    BlockHash m_tip;
    int m_tip_height{0};
    snowstorm_policy::TipKeys m_keys{};
    std::set<snowstorm::Time> m_timers;
    std::map<ss::TxKey, ShadowEntry> m_shadow;
    std::unordered_multimap<snowstorm::ShortId, ss::TxKey> m_shadow_by_short;
    uint64_t m_shadow_untracked{0};
    uint64_t m_shadow_held{0};
    //! A refusal for a full set is waiting for a slot to free.
    bool m_hold_limit_outstanding{false};
    //! Outpoints listed by outstanding refusals for the outpoint limit: one of
    //! their spenders leaving the pool frees a place (§1.5 item 11). Past
    //! MAX_OUTPOINTS_WANTED, any spender leaving counts.
    std::unordered_set<COutPoint, SaltedOutpointHasher> m_outpoints_wanted;
    bool m_outpoints_wanted_any{false};
    //! Outstanding hold_budget refusals, by what gives each room (§1.5 item 11).
    //! A space event clears every backoff at the core, so it clears these too.
    struct RoomWanted {
        //! Donors at their held count. Past the bound, any held body leaving counts.
        std::set<NodeId> donors;
        bool any_donor{false};
        //! The earliest time a short bucket has the charge it refused.
        int64_t bucket_at{std::numeric_limits<int64_t>::max()};
        bool waiting{false};
        //! Parents that children refused at their deadline waited for. Past the
        //! bound, any body becoming tracked counts.
        std::set<snowstorm::TxId> parents;
        bool any_parent{false};
        //! Holding's room
        bool space{false};
    } m_room_wanted;
    bool m_hold_space_due{false};
    //! A held body became evictable first since the last pass.
    bool m_evict_event{false};
    snowstorm::Time m_last_hold_space{0};
    bool m_repair_due{false};
    snowstorm::Time m_last_repair{0};
    //! Frozen bodies on this tip, whether or not they're still in the mempool
    std::unordered_map<snowstorm::ShortId, CTransactionRef> m_retained;
    std::shared_ptr<const SnowstormFrozenLayer> m_frozen_head;
    //! In a tip reset: the layers the core keeps are published with the tip,
    //! not one at a time
    bool m_resetting{false};
    std::map<uint64_t, Fetch> m_fetches;
    //! This tip's frozen absent members, and the host's own requests for them
    std::map<ss::TxKey, AbsentMember> m_absent;
    std::map<uint64_t, ss::TxKey> m_absent_by_fetch;
    //! Absent members waiting for an absent parent, by that parent's TxId
    std::map<snowstorm::TxId, std::set<ss::TxKey>> m_absent_waiting;
    uint64_t m_absent_seq{0};
    std::set<std::pair<snowstorm::Time, uint64_t>> m_fetch_deadlines;
    std::map<snowstorm::TxId, std::set<uint64_t>> m_waiting_by_parent;
    //! Fetches waiting for a script bucket, by when to try again
    std::multimap<snowstorm::Time, uint64_t> m_budget_wakes;
    //! Bodies waiting for holding's room, by need, woken by a room event, not
    //! a timer
    std::multimap<size_t, uint64_t> m_space_waits;
    //! Their number, for the mempool's removal hook to read
    std::atomic<size_t> m_space_waiting{0};
    //! Their smallest and largest needs, for getsnowstorminfo
    std::atomic<uint64_t> m_space_need_min{0};
    std::atomic<uint64_t> m_space_need_max{0};
    void PublishSpaceWaits() {
        m_space_waiting.store(m_space_waits.size());
        m_space_need_min.store(m_space_waits.empty() ? 0 : m_space_waits.begin()->first);
        m_space_need_max.store(m_space_waits.empty() ? 0 : m_space_waits.rbegin()->first);
    }
    //! The smallest need of the refusals for holding's room outstanding,
    //! hold_limit for a full room or hold_budget at node scope, for the
    //! removal hook to read; NO_NEED if none is.
    static constexpr size_t NO_NEED{std::numeric_limits<size_t>::max()};
    std::atomic<size_t> m_refused_need{NO_NEED};
    //! Holding's free room at the last room event, for the owner to share out.
    std::atomic<int64_t> m_room_free{0};
    std::atomic<uint64_t> m_hold_space_waits{0};
    std::atomic<uint64_t> m_hold_space_wakes{0};
    size_t m_waiting_count{0};
    std::map<NodeId, size_t> m_waiting_by_donor;
    std::vector<ss::BodyOutcome> m_owed_outcomes;
    std::map<NodeId, PeerState> m_peers;
    std::vector<int64_t> m_latency;
    size_t m_latency_next{0};
    uint64_t m_latency_count{0};

    /**
     * Where the owner's time and the core's traffic go. Owner-thread only, and
     * cheap enough to leave on: the costs of a burst can't be inferred from outside.
     */
    struct WireCount {
        uint64_t frames{0};
        uint64_t bytes{0};
    };
    struct WireCounts {
        //! By wire kind: poll, match, reply, diff, abstain, other.
        std::array<WireCount, 6> kinds;
        //! Abstentions by reason: behind_epoch, prefix_mismatch, resource_limited,
        //! tip_mismatch.
        std::array<uint64_t, 4> abstain{};
    };
    struct ApplyTiming {
        uint64_t calls{0};
        uint64_t total_us{0};
        int64_t max_us{0};
    };
    struct Diagnostics {
        WireCounts sent;
        WireCounts received;
        //! By the index of the core's Event variant, with a last slot for any other.
        std::array<ApplyTiming, 12> apply;
        uint64_t owner_busy_us{0};
        uint64_t inbox_items{0};
        uint64_t inbox_lag_us{0};
        int64_t inbox_lag_max_us{0};
        //! The core frame that took longest to apply.
        int64_t slowest_frame_us{0};
        int slowest_frame_kind{-1};
        uint64_t slowest_frame_bytes{0};
        uint64_t inbox_high_water{0};
        uint64_t admission_queue_high_water{0};
    } m_diag;
    static void CountWire(WireCounts &counts, Span<const uint8_t> frame);
    /**
     * Log each round's final state. For -snowstormtrace. Copying the core's stats
     * costs time in proportion to its bodies, and a burst calls this for every
     * frame, so a look is skipped until 20 times the last look's cost has passed.
     * With a large core the lines are samples of rounds, not every round.
     */
    void TraceRound();
    void TraceRoundLook();
    const bool m_trace;
    //! -snowstormcheckmap: compare holding with the mempool's held set after
    //! each change a worker makes, counting mismatches. For tests.
    const bool m_check_map;
    //! -snowstormholdstepunits: the units of one ancestry step, HOLD_STEP_UNITS
    //! unless a test makes steps small enough to come between.
    const size_t m_hold_step_size;
    std::atomic<uint64_t> m_map_errors{0};
    void CheckMapIfAsked() EXCLUSIVE_LOCKS_REQUIRED(!m_mempool.cs);
    std::chrono::steady_clock::time_point m_trace_next_look{};
    snowstorm::Time m_traced_round{-1};
    std::string m_traced_line;

    struct OwnerCounters {
        uint64_t tokens_registered{0};
        uint64_t tokens_completed{0};
        uint64_t admitted{0};
        uint64_t held{0};
        uint64_t frozen_conflicts{0};
        uint64_t hold_limits{0};
        uint64_t hold_budgets{0};
        uint64_t hold_budgets_node{0};
        uint64_t wait_refused_deadline{0};
        uint64_t wait_refused_inputs{0};
        uint64_t wait_refused_cap{0};
        uint64_t wait_refused_share{0};
        uint64_t hold_space_events{0};
        //! The latest bucket refusal's room time, on the owner's clock.
        int64_t hold_bucket_room_at{0};
        uint64_t replies_over_limit{0};
        uint64_t reply_bytes_dropped{0};
        uint64_t reply_bytes_peak_second{0};
        uint64_t replies_waited{0};
        uint64_t not_found{0};
        uint64_t invalid{0};
        uint64_t unbound{0};
        uint64_t refused{0};
        uint64_t deadlines{0};
        uint64_t bodies_unsolicited{0};
        uint64_t bodies_wrong_peer{0};
        uint64_t bodies_duplicate{0};
        uint64_t bodies_served{0};
        uint64_t serve_not_found{0};
        uint64_t serve_dropped{0};
        uint64_t frames_sent{0};
        uint64_t frames_received{0};
        uint64_t bytes_sent{0};
        uint64_t bytes_received{0};
        uint64_t outbox_drops{0};
        uint64_t admission_queue_full{0};
        uint64_t admission_late{0};
        uint64_t parent_waits{0};
        uint64_t journal_records{0};
        uint64_t covered_by_mark{0};
        uint64_t tips{0};
        //! Tip resets Snowstorm was on for (ss::rounds_may_open), and those it
        //! was off for with a peer to poll: fewer than the minimum
        uint64_t tips_on{0};
        uint64_t tips_refused{0};
        uint64_t captures{0};
        uint64_t resyncs{0};
        uint64_t repairs{0};
        uint64_t ghost_removals{0};
        uint64_t frozen_batches{0};
        //! Contract §11.3 [2026-12-13]: batches kept frozen across a block
        uint64_t carried_batches{0};
        uint64_t frozen_bodies{0};
        //! Outbound peers disconnected for leaving polls unanswered
        uint64_t silent_peers_replaced{0};
        //! Members frozen without a body here
        uint64_t frozen_absent{0};
        //! Requests for them, and how they ended
        uint64_t absent_requests{0};
        uint64_t absent_filled{0};
        uint64_t absent_given_up{0};
        //! Bodies that waited for an absent parent's fetch
        uint64_t absent_parent_waits{0};
        uint64_t prefix_breaks{0};
        uint64_t misbehaved{0};
        uint64_t penalized{0};
        uint64_t anomalies{0};
        uint64_t api_errors{0};
        uint64_t capacity_errors{0};
        uint64_t contract_errors{0};
        ss::ApiError last_error{ss::ApiError::ok};
    } m_counters;
};

ss::Config MakeConfig(const ArgsManager &args, const CChainParams &chainparams,
                      std::shared_ptr<const ss::CommitmentFunction> commitment) {
    ss::Config config;
    config.max_set_size = uint64_t(args.GetIntArg("-snowstormmaxset", DEFAULT_MAX_SET));
    // Init refuses a bad value first, so this throws only for a caller that
    // skipped it.
    const auto sample_size{SnowstormSampleSize(args, chainparams)};
    if (!sample_size) {
        throw std::invalid_argument(util::ErrorString(sample_size).original);
    }
    config.sample_size = *sample_size;
    const auto min_polled{SnowstormMinPolled(args, chainparams, config.sample_size)};
    if (!min_polled) {
        throw std::invalid_argument(util::ErrorString(min_polled).original);
    }
    config.min_polled = *min_polled;
    config.commitment = std::move(commitment);
    config.rng_seed = FastRandomContext().rand64();
    config.auto_cut = true;
    config.idle_poll_interval =
        args.GetIntArg("-snowstormidlepollms", DEFAULT_IDLE_POLL_MS) * 1000;
    config.min_cut_interval =
        args.GetIntArg("-snowstormmincutms", DEFAULT_MIN_CUT_MS) * 1000;
    if (args.IsArgSet("-snowstormcontestedbound")) {
        config.contested_bound = uint32_t(args.GetIntArg("-snowstormcontestedbound", 0));
    }
    return config;
}

SnowstormHost::SnowstormHost(const ArgsManager &args, SnowstormDependencies deps,
                             const SnowstormCoreFactory &factory,
                             SnowstormHoldHook hold_hook)
    : m_connman(deps.connman), m_peerman(deps.peerman), m_mempool(deps.mempool),
      m_chainman(deps.chainman), m_policy(deps.policy),
      m_network_size(std::move(deps.network_size)),
      m_hold_hook(std::move(hold_hook)),
      m_fetch_timeout(args.GetIntArg("-snowstormfetchtimeoutms", DEFAULT_FETCH_TIMEOUT_MS) * 1000),
      m_silent_poll_limit(uint32_t(std::clamp<int64_t>(
          args.GetIntArg("-snowstormsilentpolllimit", DEFAULT_SILENT_POLL_LIMIT), 1,
          std::numeric_limits<uint32_t>::max()))),
      m_max_set(uint64_t(args.GetIntArg("-snowstormmaxset", DEFAULT_MAX_SET))),
      m_exclusive(args.GetBoolArg("-snowstormexclusive", DEFAULT_SNOWSTORM_EXCLUSIVE)),
      m_stalled_relay_s(args.GetIntArg("-snowstormstalledrelaysecs",
                                       DEFAULT_SNOWSTORM_STALLED_RELAY_S)),
      m_waiting_cap(size_t(std::max<int64_t>(
          1, args.GetIntArg("-snowstormwaitcap", int64_t(MAX_WAITING_FOR_PARENT))))),
      m_waiting_transient(args.GetBoolArg("-snowstormwaittransient", true)),
      m_waiting_share(size_t(std::max<int64_t>(0, args.GetIntArg("-snowstormwaitshare", DEFAULT_SNOWSTORM_WAIT_SHARE)))),
      m_waiting_share_pressure(args.GetBoolArg("-snowstormwaitsharepressure", DEFAULT_SNOWSTORM_WAIT_SHARE_PRESSURE)),
      m_waiting_charge_donor(args.GetBoolArg("-snowstormwaitchargedonor", false)),
      m_commitment(MakeSnowstormCommitment()),
      m_trace(args.GetBoolArg("-snowstormtrace", false)),
      m_check_map(args.GetBoolArg("-snowstormcheckmap", false)),
      m_hold_step_size(size_t(std::clamp<int64_t>(
          args.GetIntArg("-snowstormholdstepunits", int64_t(HOLD_STEP_UNITS)), 1,
          int64_t(HOLD_STEP_UNITS)))) {
    ss::Config config{MakeConfig(args, m_chainman.GetParams(), m_commitment)};
    m_sample_size = config.sample_size;
    m_min_polled = config.min_polled;
    m_reply_window = config.max_round_duration;
    ss::Limits limits;
    if (ss::derive_limits(config.max_set_size, 1024,
                          config.max_indexed_inputs, config.max_inputs_per_body,
                          limits, config.sample_size) == ss::ApiError::ok) {
        m_max_body_inputs = limits.max_inputs_per_body;
        m_admission_cap = std::max<size_t>(MIN_ADMISSION_QUEUE, limits.max_pending);
    }
    m_core = factory(std::move(config));
    const int64_t journal_capacity{args.GetIntArg(
        "-snowstormjournalcap", std::max<int64_t>(int64_t(m_max_set) * 2, 65536))};
    m_journal = std::make_unique<SnowstormJournal>(size_t(journal_capacity),
                                                   [this] { WakeForJournal(); });
    {
        SnowstormHolding::Limits limits{SnowstormHolding::LimitsFor(
            std::min<uint64_t>(m_max_set, ss::MAX_WINDOW_SET))};
        limits.max_per_donor = size_t(std::max<int64_t>(
            1, args.GetIntArg("-snowstormholdperdonor", int64_t(limits.max_per_donor))));
        limits.budget_rate = uint64_t(std::max<int64_t>(
            int64_t(limits.donor_rate_divisor),
            args.GetIntArg("-snowstormholdbudgetrate", int64_t(limits.budget_rate))));
        m_holding.emplace(limits, m_mempool);
    }
    m_journal->SetHoldHooks(
        {[this](const CTransactionRef &tx) NO_THREAD_SAFETY_ANALYSIS {
             EndHeldBeforeAdmission(tx);
         },
         [this]() NO_THREAD_SAFETY_ANALYSIS { ClearHoldingForTip(); },
         [this](const CTransactionRef &tx, MemPoolRemovalReason why) NO_THREAD_SAFETY_ANALYSIS {
             OnMempoolBodyLeft(tx, why);
         },
         [this]() NO_THREAD_SAFETY_ANALYSIS { OnMempoolCleared(); }});
    LOCK(m_mempool.cs);
    m_policy.Bind(this);
}

SnowstormHost::~SnowstormHost() {
    Stop();
}

void SnowstormHost::Start() {
    // A failure of the tree store that reaches the top of one of these
    // threads stops the node, and that thread ends.
    const auto stopping = [this](void (SnowstormHost::*body)()) {
        return [this, body] {
            try {
                (this->*body)();
            } catch (const V2StateCacheError &failure) {
                StopOnTreeStoreFailure(m_chainman.GetNotifications(), failure);
            }
        };
    };
    m_owner_thread = std::thread(&util::TraceThread, "snowstorm",
                                 stopping(&SnowstormHost::OwnerThread));
    m_admission_thread = std::thread(&util::TraceThread, "ssadmit",
                                     stopping(&SnowstormHost::AdmissionThread));
    m_job_thread = std::thread(&util::TraceThread, "ssjob",
                               stopping(&SnowstormHost::JobThread));
}

void SnowstormHost::Stop() {
    m_stop.store(true);
    {
        LOCK(m_inbox_mutex);
    }
    m_inbox_cv.notify_all();
    {
        LOCK(m_admission_mutex);
    }
    m_admission_cv.notify_all();
    {
        LOCK(m_jobs_mutex);
    }
    m_jobs_cv.notify_all();
    if (m_owner_thread.joinable()) m_owner_thread.join();
    if (m_admission_thread.joinable()) m_admission_thread.join();
    if (m_job_thread.joinable()) m_job_thread.join();
    {
        LOCK(m_mempool.cs);
        m_policy.Bind(nullptr);
    }
    {
        // Anyone who queued a report after the owner left gets an answer.
        LOCK(m_inbox_mutex);
        for (auto &item : m_inbox) {
            if (auto *info{std::get_if<EvInfo>(&item.event)}) {
                UniValue stopped{UniValue::VOBJ};
                stopped.pushKV("enabled", false);
                info->reply->set_value(std::move(stopped));
            }
        }
        m_inbox.clear();
    }
}

snowstorm::Time SnowstormHost::ClockNow() const {
    return std::chrono::duration_cast<std::chrono::microseconds>(
               Clock::now() - m_epoch)
               .count() +
           1;
}

bool SnowstormHost::Push(InboxEvent event, NodeId charged_peer, size_t bytes,
                         bool droppable) {
    bool notify{false};
    {
        LOCK(m_inbox_mutex);
        if (m_stop.load()) {
            droppable = true;
            bytes = SIZE_MAX;
        }
        if (droppable) {
            // An item costs memory beyond its payload, or tiny frames would hold
            // far more than these limits imply.
            if (bytes != SIZE_MAX) bytes += INBOX_ITEM_OVERHEAD;
            size_t &peer_bytes{m_peer_inbox_bytes[charged_peer]};
            if (bytes > MAX_INBOX_BYTES - std::min(m_inbox_bytes, MAX_INBOX_BYTES) ||
                peer_bytes + std::min(bytes, MAX_INBOX_BYTES) > MAX_PEER_INBOX_BYTES) {
                ++m_inbox_drops;
                if (peer_bytes == 0) m_peer_inbox_bytes.erase(charged_peer);
                return false;
            }
            ChargeInbox(charged_peer, bytes);
        } else {
            bytes = 0;
        }
        notify = m_inbox.empty();
        m_inbox.push_back(InboxItem{std::move(event), charged_peer, bytes, ClockNow()});
    }
    if (notify) m_inbox_cv.notify_one();
    return true;
}

void SnowstormHost::WakeForJournal() {
    {
        LOCK(m_inbox_mutex);
        if (m_journal_dirty) return;
        m_journal_dirty = true;
    }
    m_inbox_cv.notify_one();
}

bool SnowstormHost::PushJob(Job job) {
    {
        LOCK(m_jobs_mutex);
        if (m_jobs.size() >= MAX_JOB_QUEUE) return false;
        m_jobs.push_back(std::move(job));
    }
    m_jobs_cv.notify_one();
    return true;
}

// ---------------------------------------------------------------------------
// Producers: called on daemon threads, possibly holding daemon locks.

void SnowstormHost::OnPeerReady(NodeId peer, std::chrono::microseconds rtt,
                                bool outbound, bool differences) {
    Push(EvPeerReady{peer, std::max<int64_t>(rtt.count(), 1), outbound,
                     differences});
}

void SnowstormHost::OnPeerGone(NodeId peer) {
    Push(EvPeerGone{peer});
}

std::optional<std::string> SnowstormHost::OnMessage(NodeId peer,
                                                    const std::string &type,
                                                    DataStream &recv) {
    const size_t size{recv.size()};
    if (type == SNOWSTORM_MSG_CORE) {
        const auto *data{reinterpret_cast<const uint8_t *>(recv.data())};
        std::vector<uint8_t> bytes(data, data + size);
        recv.clear();
        Push(EvWire{peer, std::move(bytes)}, peer, size, /*droppable=*/true);
        return std::nullopt;
    }
    if (type == SNOWSTORM_MSG_GETBODY) {
        auto request{snowstorm_net::DecodeBodyRequest(recv)};
        if (!request) return "malformed ssgetbody";
        Push(EvServe{peer, std::move(*request)}, peer, size, /*droppable=*/true);
        return std::nullopt;
    }
    if (type == SNOWSTORM_MSG_BODY) {
        auto body{snowstorm_net::DecodeBodyResponse(recv)};
        if (!body) return "malformed ssbody";
        Push(EvBody{peer, std::move(*body), size}, peer, size, /*droppable=*/true);
        return std::nullopt;
    }
    return std::nullopt;
}

std::shared_ptr<const SnowstormFrozenLayer>
SnowstormHost::ChooseTemplate(const BlockHash &tip) const {
    const auto view{LoadView()};
    if (!view || view->tip != tip) return nullptr;
    // An overlay with an absent member, or after one, can't fill a block.
    auto newest{view->head};
    while (newest && !newest->complete) newest = newest->Prev();
    // One behind the newest: a peer that has not yet frozen the newest one
    // still holds the one before, and rebuilds the block from it. The newest
    // is taken only while it is the tip's only one.
    if (newest && newest->Prev()) return newest->Prev();
    return newest;
}

std::shared_ptr<const SnowstormFrozenLayer>
SnowstormHost::LatestFrozen(const BlockHash &tip) const {
    const auto view{LoadView()};
    if (!view || view->tip != tip) return nullptr;
    for (auto layer{view->head}; layer; layer = layer->Prev()) {
        if (layer->complete) return layer;
    }
    return nullptr;
}

bool SnowstormHost::HasFrozen(const BlockHash &tip) const {
    const auto view{LoadView()};
    return view && view->tip == tip && view->head;
}

void SnowstormHost::CountTemplate(TemplateOutcome outcome) {
    switch (outcome) {
        case TemplateOutcome::USED: ++m_template_frozen; break;
        case TemplateOutcome::NO_OVERLAY: ++m_template_no_overlay; break;
        case TemplateOutcome::UNUSABLE: ++m_template_unusable; break;
        case TemplateOutcome::INVALID: ++m_template_invalid; break;
    }
}

void SnowstormHost::FillInfo(UniValue &out) {
    auto reply{std::make_shared<std::promise<UniValue>>()};
    auto future{reply->get_future()};
    Push(EvInfo{reply});
    if (future.wait_for(std::chrono::seconds{30}) != std::future_status::ready) {
        const int64_t from{m_owner_pass_from.load()};
        size_t queued{0};
        {
            LOCK(m_inbox_mutex);
            queued = m_inbox.size();
        }
        LogPrintf("snowstorm: owner did not answer in 30 s: pass running %d ms, phase %d, "
                  "applying event %d, %u items queued\n",
                  from ? (ClockNow() - from) / 1000 : int64_t{-1}, m_owner_phase.load(),
                  m_owner_applying.load(), queued);
        throw std::runtime_error("Snowstorm owner did not answer");
    }
    out = future.get();
}

// ---------------------------------------------------------------------------
// Owner thread.

void SnowstormHost::ChargeInbox(NodeId peer, size_t bytes) {
    m_peer_inbox_bytes[peer] += bytes;
    m_inbox_bytes += bytes;
}

void SnowstormHost::ReleaseInbox(NodeId peer, size_t bytes) {
    if (bytes == 0) return;
    m_inbox_bytes -= bytes;
    auto it{m_peer_inbox_bytes.find(peer)};
    if (it == m_peer_inbox_bytes.end()) return;
    it->second -= std::min(it->second, bytes);
    if (it->second == 0) m_peer_inbox_bytes.erase(it);
}

void SnowstormHost::ReadWaitingReplies() {
    const snowstorm::Time from{ClockNow()};
    while (m_reply_order.waiting_frames() != 0 && !m_stop.load()) {
        const bool idle{WITH_LOCK(m_inbox_mutex, return m_inbox.empty() && !m_journal_dirty)};
        const snowstorm::Time began{ClockNow()};
        const auto reply{m_reply_order.next(
            began, idle, m_reply_order.waiting_bytes() > MAX_WAITING_REPLY_BYTES)};
        if (!reply) return;
        WITH_LOCK(m_inbox_mutex, ReleaseInbox(NodeId(reply->peer) - 1, reply->charged));
        Apply(ss::WireMessage{reply->peer, snowstorm::ByteSpan{reply->frame}});
        const snowstorm::Time now{ClockNow()};
        m_reply_order.took(began, now);
        if (now - from >= WAITING_REPLIES_SLICE_US) return;
    }
}

void SnowstormHost::OwnerThread() {
    RequestCapture();
    while (!m_stop.load()) {
        std::vector<InboxItem> items;
        snowstorm::Time drained_at{0};
        {
            snowstorm::Time wake{ClockNow() + 1000000};
            if (!m_timers.empty()) wake = std::min(wake, *m_timers.begin());
            if (!m_fetch_deadlines.empty()) {
                wake = std::min(wake, m_fetch_deadlines.begin()->first);
            }
            for (const auto &[id, peer] : m_peers) {
                if (!peer.outbox.empty() || !peer.serve_queue.empty()) {
                    wake = std::min(wake, ClockNow() + 20000);
                    break;
                }
            }
            if (m_repair_due) wake = std::min(wake, m_last_repair + 1000000);
            wake = std::min(wake, m_room_wanted.bucket_at);
            if (!m_budget_wakes.empty()) wake = std::min(wake, m_budget_wakes.begin()->first);
            if (m_hold_space_due) {
                wake = std::min(wake, m_last_hold_space + HOLD_SPACE_INTERVAL_US);
            }
            if (m_reply_order.waiting_frames() != 0) wake = 0;
            const auto wake_at{m_epoch + std::chrono::microseconds{wake}};
            WAIT_LOCK(m_inbox_mutex, lock);
            if (m_inbox.empty() && !m_journal_dirty && !m_stop.load()) {
                m_inbox_cv.wait_until(lock, wake_at);
            }
            items.swap(m_inbox);
            drained_at = ClockNow();
            m_journal_dirty = false;
            for (const auto &item : items) {
                ReleaseInbox(item.charged_peer, item.charged_bytes);
            }
        }
        if (m_stop.load()) {
            for (auto &item : items) {
                if (auto *info{std::get_if<EvInfo>(&item.event)}) {
                    UniValue stopped{UniValue::VOBJ};
                    stopped.pushKV("enabled", false);
                    info->reply->set_value(std::move(stopped));
                }
            }
            break;
        }
        const snowstorm::Time busy_from{ClockNow()};
        m_owner_pass_from.store(busy_from);
        m_owner_phase.store(1);
        m_pass_apply_max_us = 0;
        m_pass_apply_max_kind = -1;
        int64_t slowest_item_us{0};
        size_t slowest_item_kind{0};
        m_diag.inbox_high_water = std::max<uint64_t>(m_diag.inbox_high_water, items.size());
        for (auto &item : items) {
            const int64_t lag{ClockNow() - item.queued_at};
            m_diag.inbox_lag_us += uint64_t(std::max<int64_t>(lag, 0));
            m_diag.inbox_lag_max_us = std::max(m_diag.inbox_lag_max_us, lag);
            ++m_diag.inbox_items;
            const snowstorm::Time item_from{ClockNow()};
            m_item_charged = item.charged_bytes;
            std::visit([this](auto &ev) { Handle(ev); }, item.event);
            if (ClockNow() - item_from > slowest_item_us) {
                slowest_item_us = ClockNow() - item_from;
                slowest_item_kind = item.event.index();
            }
        }
        const snowstorm::Time handled_at{ClockNow()};
        m_owner_phase.store(2);
        // Journal entries above a capture wait until it is delivered.
        if (!m_capture_pending) {
            DrainJournal();
        }
        m_owner_phase.store(3);
        CheckDeadlines(drained_at);
        WakeBudgetWaits(ClockNow());
        m_owner_phase.store(4);
        const snowstorm::Time now{ClockNow()};
        // A bucket refills with time: it has room once it holds the refused charge.
        if (now >= m_room_wanted.bucket_at) m_hold_space_due = true;
        // Bodies waiting here for holding's room try again at once; the core
        // hears of room at most once a second.
        if (m_evict_event) {
            // No free room, but something to evict: the smallest waiter tries,
            // and a body refused for holding's room hears of it.
            m_evict_event = false;
            WakeSpaceWaits(-1);
            if (m_hold_limit_outstanding || m_room_wanted.space) m_hold_space_due = true;
        }
        if (m_room_event.exchange(false)) {
            const int64_t free{m_room_free.load()};
            WakeSpaceWaits(free);
            if ((m_hold_limit_outstanding || m_room_wanted.space) &&
                free >= int64_t(std::min<size_t>(m_refused_need.load(), INT64_MAX))) {
                m_hold_space_due = true;
            }
        }
        if (m_hold_space_due && m_have_tip &&
            now >= m_last_hold_space + HOLD_SPACE_INTERVAL_US) {
            m_hold_space_due = false;
            m_hold_limit_outstanding = false;
            m_outpoints_wanted.clear();
            m_outpoints_wanted_any = false;
            m_room_wanted = {};
            m_refused_need.store(NO_NEED);
            m_last_hold_space = now;
            ++m_counters.hold_space_events;
            Apply(ss::HoldSpaceAvailable{});
        }
        // A drop job that didn't fit would otherwise wait for a later freeze, and a
        // tip may be the next thing to come.
        if (m_have_tip && now >= m_next_lost_job_retry && m_loser_job_lost.exchange(false)) {
            m_next_lost_job_retry = now + STALLED_PASS_INTERVAL_US;
            RetryLostLoserJob();
        }
        if (m_stalled_relay_s > 0 && now >= m_next_stalled_pass && ReconcilesExclusively() &&
            !m_stalled_pass_queued.exchange(true)) {
            m_next_stalled_pass = now + STALLED_PASS_INTERVAL_US;
            if (!PushJob(JobStalledRelay{})) m_stalled_pass_queued.store(false);
        }
        if (!m_timers.empty() && *m_timers.begin() <= now) {
            m_timers.erase(m_timers.begin(), m_timers.upper_bound(now));
            Apply(ss::TimerFired{});
        }
        if (m_repair_due && !m_capture_pending && m_have_tip &&
            now >= m_last_repair + 1000000) {
            RepairMembership();
        }
        ReadWaitingReplies();
        m_owner_phase.store(5);
        FlushOutboxes();
        for (auto &[id, peer] : m_peers) {
            if (!peer.serve_queue.empty()) ServeQueued(id, peer);
        }
        const int64_t pass_us{ClockNow() - busy_from};
        m_diag.owner_busy_us += uint64_t(pass_us);
        if (pass_us > 2000000) {
            LogPrintf("snowstorm: owner pass took %d ms: %u items (slowest %d ms, kind %u), "
                      "handling %d ms, longest core call %d ms (event %d)\n",
                      pass_us / 1000, items.size(), slowest_item_us / 1000, slowest_item_kind,
                      (handled_at - busy_from) / 1000, m_pass_apply_max_us / 1000,
                      m_pass_apply_max_kind);
        }
        if (GetNodeMetrics()) PublishMetricValues();
        m_owner_pass_from.store(0);
        m_owner_phase.store(0);
    }
}

void SnowstormHost::PublishMetricValues() {
    SnowstormMetricValues v;
    v.pollable_peers = m_pollable;
    v.polled_per_round =
        ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size));
    v.tips = m_counters.tips;
    v.tips_on = m_counters.tips_on;
    v.tips_refused = m_counters.tips_refused;
    v.network_size_at_tip = m_tip_network_size.load();
    v.rounds_may_open = m_rounds_open.load(std::memory_order_relaxed);
    v.frozen_batches = m_counters.frozen_batches;
    v.frozen_bodies = m_counters.frozen_bodies;
    for (size_t i{0}; i < v.frames_sent.size(); ++i) {
        v.frames_sent[i] = m_diag.sent.kinds[i].frames;
        v.bytes_sent[i] = m_diag.sent.kinds[i].bytes;
        v.frames_received[i] = m_diag.received.kinds[i].frames;
        v.bytes_received[i] = m_diag.received.kinds[i].bytes;
    }
    const ss::Counters c{m_core->counters()};
    static_assert(SnowstormMetricValues::MAX_POLLED == ss::MAX_POLLED_COUNTED);
    v.rounds[0] = c.rounds_succeeded;
    v.rounds[1] = c.rounds_failed_silent;
    v.rounds[2] = c.rounds_failed_abstained;
    v.rounds[3] = c.rounds_failed_other;
    v.run_resets = c.run_resets_polled_change;
    v.contested_bounds = c.contested_bounds_reached;
    v.prefix_isolated_rounds = c.prefix_isolated_rounds;
    v.repairs_started = c.repairs_started;
    v.repairs_completed = c.repairs_completed;
    v.repairs_aborted = c.repair_aborted;
    v.repairs_short_of_reporters = c.repairs_short_of_reporters;
    StdLockGuard lock(m_metric_mutex);
    m_metric_values = v;
}

ss::ApiError SnowstormHost::Apply(const ss::Event &event) {
    m_last_time = std::max(m_last_time, ClockNow());
    const auto apply_from{std::chrono::steady_clock::now()};
    const auto thread_cpu_us{[] {
        timespec ts{};
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
        return int64_t{ts.tv_sec} * 1000000 + ts.tv_nsec / 1000;
    }};
    const int64_t cpu_from{thread_cpu_us()};
    m_owner_applying.store(int(event.index()));
    ss::Actions actions{m_core->apply(event, m_last_time)};
    m_owner_applying.store(-1);
    const int64_t apply_us{std::chrono::duration_cast<std::chrono::microseconds>(
                               std::chrono::steady_clock::now() - apply_from)
                               .count()};
    // A slow call with little CPU was descheduled; with CPU near the wall time,
    // the call itself cost that much.
    if (apply_us > 1000000) {
        const auto *frame{std::get_if<ss::WireMessage>(&event)};
        LogPrintf("snowstorm: core call took %d ms wall, %d ms thread CPU: event %d, "
                  "frame kind %d, %u bytes\n",
                  apply_us / 1000, (thread_cpu_us() - cpu_from) / 1000, int(event.index()),
                  frame && frame->bytes.size() > 1 ? int(frame->bytes[1]) : -1,
                  frame ? frame->bytes.size() : 0);
    }
    if (apply_us > m_pass_apply_max_us) {
        m_pass_apply_max_us = apply_us;
        m_pass_apply_max_kind = int(event.index());
    }
    auto &timing{m_diag.apply[std::min<size_t>(event.index(), m_diag.apply.size() - 1)]};
    ++timing.calls;
    timing.total_us += uint64_t(apply_us);
    timing.max_us = std::max(timing.max_us, apply_us);
    if (const auto *frame{std::get_if<ss::WireMessage>(&event)};
        frame && apply_us > m_diag.slowest_frame_us) {
        m_diag.slowest_frame_us = apply_us;
        m_diag.slowest_frame_kind = frame->bytes.size() > 1 ? int(frame->bytes[1]) : -1;
        m_diag.slowest_frame_bytes = frame->bytes.size();
    }
    const ss::ApiError error{m_core->last_error()};
    if (error != ss::ApiError::ok) {
        ++m_counters.api_errors;
        m_counters.last_error = error;
        if (error == ss::ApiError::capacity) ++m_counters.capacity_errors;
        if (error == ss::ApiError::host_contract_error) ++m_counters.contract_errors;
        LogDebug(BCLog::NET, "snowstorm: core call failed: %s\n", ApiErrorName(error));
    }
    if (m_trace) TraceRound();
    Execute(actions);
    // Outcomes owed for fetches that couldn't start are delivered after the
    // call that asked for them finishes.
    while (!m_owed_outcomes.empty()) {
        auto owed{std::move(m_owed_outcomes)};
        m_owed_outcomes.clear();
        for (auto &outcome : owed) {
            Complete(outcome.fetch_id, outcome);
        }
    }
    return error;
}

void SnowstormHost::Execute(ss::Actions &actions) {
    std::map<NodeId, std::vector<snowstorm_net::BodyRequestEntry>> requests;
    std::vector<std::pair<snowstorm::PeerId, snowstorm::PollId>> polls;
    Withdrawals withdrawn;
    for (auto &action : actions) {
        std::visit(
            [&](auto &a) {
                using T = std::decay_t<decltype(a)>;
                if constexpr (std::is_same_v<T, ss::Send>) {
                    const NodeId to{NodeId(a.peer) - 1};
                    const bool poll{a.bytes.size() >= ss::COMMON_HEADER_BYTES &&
                                    ss::speaks(a.bytes[0]) &&
                                    ss::Kind(a.bytes[1]) == ss::Kind::poll};
                    // The poll ID ends the header every message starts with.
                    const snowstorm::PollId poll_id{
                        poll ? ReadLE64(&a.bytes[ss::COMMON_HEADER_BYTES - 8]) : 0};
                    SendFrame(to, SNOWSTORM_MSG_CORE, std::move(a.bytes));
                    if (!poll) return;
                    NotePollSent(to, poll_id);
                    polls.emplace_back(a.peer, poll_id);
                } else if constexpr (std::is_same_v<T, ss::FetchBody>) {
                    // a.displace only comes with Config.evidence_gate, which is off.
                    Register(a, requests);
                } else if constexpr (std::is_same_v<T, ss::HeldEvictable>) {
                    // A body named again after its withdrawal: the return goes
                    // ahead of its move.
                    if (std::any_of(withdrawn.begin(), withdrawn.end(), [&](const auto &w) {
                            return ss::TxKey{Bytes32(w.first.txid), Bytes32(w.first.hash)} == a.key;
                        })) {
                        ReturnWithdrawn(withdrawn);
                    }
                    HandleHeldEvictable(a);
                } else if constexpr (std::is_same_v<T, ss::HeldEvictableWithdrawn>) {
                    HandleHeldEvictableWithdrawn(a, withdrawn);
                } else if constexpr (std::is_same_v<T, ss::Frozen>) {
                    HandleFrozen(a);
                } else if constexpr (std::is_same_v<T, ss::PeerMisbehaved>) {
                    HandleMisbehavior(a);
                } else if constexpr (std::is_same_v<T, ss::ProtocolAnomaly>) {
                    ++m_counters.anomalies;
                } else if constexpr (std::is_same_v<T, ss::CutReport>) {
                    // Available from the core's stats.
                } else if constexpr (std::is_same_v<T, ss::ScheduleTimer>) {
                    if (m_timers.size() < MAX_SCHEDULED_TIMERS) {
                        m_timers.insert(a.at);
                    } else if (a.at < *m_timers.rbegin()) {
                        // Keep the earliest; a later wake reschedules.
                        m_timers.erase(std::prev(m_timers.end()));
                        m_timers.insert(a.at);
                    }
                }
            },
            action);
    }
    // A round's polls go out together, and last in their call. Fewer than a round
    // has are proof polls, whose few answers never wait.
    if (const size_t round{ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size))};
        round != 0 && polls.size() >= round) {
        m_reply_order.round_opened(std::span{polls}.last(round));
    }
    ReturnWithdrawn(withdrawn);
    for (auto &[peer, entries] : requests) {
        size_t begin{0};
        while (begin < entries.size()) {
            const size_t count{std::min(entries.size() - begin,
                                        snowstorm_net::MAX_GETBODY_ENTRIES)};
            snowstorm_net::BodyRequest request;
            request.context = ToUint256(m_keys.context);
            request.entries.assign(entries.begin() + begin,
                                   entries.begin() + begin + count);
            SendFrame(peer, SNOWSTORM_MSG_GETBODY,
                      snowstorm_net::EncodeBodyRequest(request));
            begin += count;
        }
    }
}

void SnowstormHost::Handle(EvPeerReady &ev) {
    auto [peer, added]{m_peers.try_emplace(ev.peer)};
    if (!added) return;
    // Polls go only to outbound peers. Inbound ones are still announced, so
    // their polls are answered.
    peer->second.pollable = ev.outbound;
    peer->second.differences = ev.differences;
    ss::PeerConnected connected;
    connected.peer = snowstorm::PeerId(ev.peer) + 1;
    connected.caps.protocol_version =
        ev.differences ? ss::WIRE_VERSION_DIFFERENCES : ss::WIRE_VERSION;
    connected.caps.rtt = ev.rtt_us;
    connected.caps.pollable = peer->second.pollable;
    if (Apply(connected) == ss::ApiError::ok && connected.caps.pollable) {
        ++m_pollable;
        UpdateRoundsGate();
    }
}

double SnowstormHost::NetworkSizeNow(const BlockHash &tip, int height) const {
    if (!m_network_size) return 0;
    const auto size{m_network_size(tip, height)};
    return size && *size > 0 ? *size : 0;
}

void SnowstormHost::UpdateRelayGate() {
    // On or off is fixed for a tip, so this runs only as a TipChanged goes out.
    // The core decides by the same rule from the same count and the same
    // minimum, which the host passed in its Config.
    const bool was{ReconcilesExclusively()};
    const bool on{ss::rounds_may_open(ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size)),
                                      uint32_t(m_min_polled))};
    m_snowstorm_on.store(on, std::memory_order_relaxed);
    m_rounds_open.store(on, std::memory_order_relaxed);
    if (was && !ReconcilesExclusively()) AnnounceUnreconciled();
}

void SnowstormHost::UpdateRoundsGate() {
    const bool was{ReconcilesExclusively()};
    m_rounds_open.store(m_snowstorm_on.load(std::memory_order_relaxed) &&
                            ss::rounds_may_open(ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size)),
                                                uint32_t(m_min_polled)),
                        std::memory_order_relaxed);
    if (was && !ReconcilesExclusively()) AnnounceUnreconciled();
}

void SnowstormHost::AnnounceUnreconciled() {
    // These were left to reconciliation, which no longer runs: off for the new
    // tip, or paused within this one. What froze has reached the peers that
    // voted for it, so only the rest needs announcing, and each peer's known
    // filter stops repeats.
    JobRelay relay;
    for (const auto &[_, entry] : m_shadow) {
        // Held bodies only go out in answer to a body request.
        if (entry.held) continue;
        if (m_retained.count(entry.short_id) == 0) relay.txids.push_back(entry.tx->GetId());
    }
    // Pushed even with nothing to announce: the worker wakes the message
    // handler, so peers hear at once that this node no longer reconciles
    // exclusively.
    if (!PushJob(std::move(relay))) {
        LogPrintf("snowstorm: job queue full, not announcing after losing peers\n");
    }
}

void SnowstormHost::Handle(EvPeerGone &ev) {
    const auto gone_peer{m_peers.find(ev.peer)};
    if (gone_peer == m_peers.end()) return;
    if (gone_peer->second.pollable && m_pollable > 0) {
        --m_pollable;
        UpdateRoundsGate();
    }
    m_peers.erase(gone_peer);
    {
        const size_t waiting{m_reply_order.waiting_bytes()};
        m_reply_order.peer_gone(snowstorm::PeerId(ev.peer) + 1);
        LOCK(m_inbox_mutex);
        ReleaseInbox(ev.peer, waiting - m_reply_order.waiting_bytes());
    }
    Apply(ss::PeerDisconnected{snowstorm::PeerId(ev.peer) + 1});
    std::vector<uint64_t> absent_gone;
    for (const auto &[id, key] : m_absent_by_fetch) {
        const auto &member{m_absent.at(key)};
        if (member.asked == ev.peer && member.deadline != 0) absent_gone.push_back(id);
    }
    for (const uint64_t id : absent_gone) AbsentFailed(id, /*give_up=*/false);
    m_room_wanted.donors.erase(ev.peer);
    // The core has cancelled this peer's tokens. Each still gets its one
    // outcome, which it will count as stale.
    std::vector<uint64_t> gone;
    for (const auto &[id, fetch] : m_fetches) {
        if (fetch.peer == ev.peer) gone.push_back(id);
    }
    for (const uint64_t id : gone) {
        ss::BodyOutcome outcome;
        outcome.fetch_id = id;
        outcome.status = ss::BodyStatus::not_found;
        outcome.binding = ss::BodyBinding::unbound;
        Complete(id, outcome);
    }
}

void SnowstormHost::NotePollSent(NodeId id, snowstorm::PollId poll_id) {
    auto peer{m_peers.find(id)};
    if (peer == m_peers.end() || !peer->second.pollable) return;
    PeerState &state{peer->second};
    const snowstorm::Time now{ClockNow()};
    auto &sent{state.polls_sent};
    while (!sent.empty() && now - sent.front().second >= m_reply_window) sent.pop_front();
    sent.emplace_back(poll_id, now);
    if (!state.awaiting_reply) {
        state.awaiting_reply = true;
        state.awaiting_since = now;
        return;
    }
    // A poll sent while an earlier one is still within its time is no
    // silence: when tips come quickly, polls go out faster than replies come
    // back. Each window that passes with no reply counts once.
    if (now - state.awaiting_since < m_reply_window) return;
    ++state.silent_polls;
    state.awaiting_since = now;
    if (state.replaced || state.silent_polls < m_silent_poll_limit) return;
    // It is replaced as a failed outbound peer is: the connection manager
    // opens another outbound connection in its place. The core sees only the
    // disconnect, and later the new peer.
    state.replaced = true;
    ++m_counters.silent_peers_replaced;
    LogDebug(BCLog::NET, "snowstorm: peer=%d left %u polls unanswered, replacing it\n",
             id, state.silent_polls);
    m_connman.ForNode(id, [](CNode *node) {
        node->fDisconnect = true;
        return true;
    });
}

void SnowstormHost::Handle(EvWire &ev) {
    ++m_counters.frames_received;
    m_counters.bytes_received += ev.bytes.size();
    CountWire(m_diag.received, ev.bytes);
    auto peer{m_peers.find(ev.peer)};
    if (peer == m_peers.end()) return;
    if (!TakeReplyBytes(peer->second, ev.bytes)) return;
    NoteReply(peer->second, ev.bytes);
    const snowstorm::PeerId from{snowstorm::PeerId(ev.peer) + 1};
    m_reply_order.arrived(from, ev.bytes);
    if (m_reply_order.expected(from, ev.bytes, ClockNow())) {
        Apply(ss::WireMessage{from, snowstorm::ByteSpan{ev.bytes}});
        return;
    }
    ++m_counters.replies_waited;
    WITH_LOCK(m_inbox_mutex, ChargeInbox(ev.peer, m_item_charged));
    m_reply_order.wait({from, std::move(ev.bytes), m_item_charged});
}

void SnowstormHost::NoteReply(PeerState &state, Span<const uint8_t> frame) {
    // The core matches a reply only to a poll of the round still open, and a
    // slow peer's reply comes after its round closed. So the polls sent are
    // remembered here, for as long as a reply to one is in time. A reply under
    // any other poll ID answers nothing, and leaves the count alone.
    const auto reply{ss::peek_correlation({frame.data(), frame.size()})};
    if (!reply) return;
    auto &sent{state.polls_sent};
    const auto poll{std::find_if(sent.begin(), sent.end(), [&](const auto &entry) {
        return entry.first == reply->poll_id;
    })};
    if (poll == sent.end() || ClockNow() - poll->second >= m_reply_window) return;
    // An abstention is an answer, whatever its reason: a node that is off for
    // its tip abstains, and is still there to poll.
    sent.erase(sent.begin(), poll + 1);
    state.awaiting_reply = false;
    state.silent_polls = 0;
}

bool SnowstormHost::TakeReplyBytes(PeerState &peer, Span<const uint8_t> frame) {
    if (frame.size() < 2 || !ss::speaks(frame[0])) return true;
    switch (ss::Kind(frame[1])) {
        case ss::Kind::reply_match:
        case ss::Kind::reply:
        case ss::Kind::reply_diff:
        case ss::Kind::reply_abstain:
        case ss::Kind::repair_reply:
            break;
        default:
            return true;
    }
    // The limit fits honest replies, and doesn't keep hostile ones cheap. Measured
    // with measure_hostile_replies, the worst reply known takes the owner's thread
    // 84 ms for each MB with 300,000 transactions held, and 154 ms with 1,000,000.
    // One peer at the full rate can take 0.54 s of each second, or 0.98 s. A peer
    // has one poll to answer in a round, and a busy owner opens rounds later. A
    // dropped reply is a late one: the peer loses its slot and isn't punished.
    const snowstorm::Time now{ClockNow()};
    if (now - peer.reply_second_start >= 1000000) {
        peer.reply_second_start = now;
        peer.reply_second_bytes = 0;
    }
    peer.reply_second_bytes += frame.size();
    m_counters.reply_bytes_peak_second =
        std::max(m_counters.reply_bytes_peak_second, peer.reply_second_bytes);
    peer.reply_allowance = std::min(
        REPLY_BYTES_BURST, peer.reply_allowance + REPLY_BYTES_PER_SECOND *
                                                      double(now - peer.reply_refilled_at) / 1e6);
    peer.reply_refilled_at = now;
    if (peer.reply_allowance < double(frame.size())) {
        ++m_counters.replies_over_limit;
        m_counters.reply_bytes_dropped += frame.size();
        return false;
    }
    peer.reply_allowance -= double(frame.size());
    return true;
}

void SnowstormHost::Register(
    const ss::FetchBody &action,
    std::map<NodeId, std::vector<snowstorm_net::BodyRequestEntry>> &requests) {
    const NodeId peer{NodeId(action.peer) - 1};
    ++m_counters.tokens_registered;
    Fetch fetch;
    fetch.peer = peer;
    fetch.short_id = action.short_id;
    fetch.expected = action.expected_tx_hash;
    fetch.key = snowstorm::ShortIdKey{m_keys.k0, m_keys.k1};
    fetch.deadline = ClockNow() + m_fetch_timeout;
    m_fetch_deadlines.emplace(fetch.deadline, action.fetch_id);
    m_fetches.emplace(action.fetch_id, std::move(fetch));
    if (!m_peers.count(peer)) {
        ss::BodyOutcome outcome;
        outcome.fetch_id = action.fetch_id;
        outcome.status = ss::BodyStatus::not_found;
        outcome.binding = ss::BodyBinding::unbound;
        m_owed_outcomes.push_back(outcome);
        return;
    }
    requests[peer].push_back({action.fetch_id, action.short_id});
}

void SnowstormHost::Complete(uint64_t fetch_id, ss::BodyOutcome outcome) {
    auto it{m_fetches.find(fetch_id)};
    if (it == m_fetches.end()) return;
    const NodeId donor{it->second.peer};
    m_fetch_deadlines.erase({it->second.deadline, fetch_id});
    if (it->second.state == FetchState::WAITING_FOR_PARENT) {
        ForgetParentWaits(fetch_id, it->second);
    }
    m_fetches.erase(it);
    ++m_counters.tokens_completed;
    switch (outcome.status) {
        case ss::BodyStatus::admitted: ++m_counters.admitted; break;
        case ss::BodyStatus::held: ++m_counters.held; break;
        case ss::BodyStatus::not_found: ++m_counters.not_found; break;
        case ss::BodyStatus::invalid:
            if (outcome.binding == ss::BodyBinding::unbound) {
                ++m_counters.unbound;
            } else {
                ++m_counters.invalid;
            }
            break;
        case ss::BodyStatus::refused: ++m_counters.refused; break;
    }
    outcome.fetch_id = fetch_id;
    // A stale outcome, of a fetch the tip or the peer's leaving ended, says nothing
    // of the peer.
    if (Apply(outcome) != ss::ApiError::ok || !m_peers.count(donor)) return;
    m_reply_order.fetched(snowstorm::PeerId(donor) + 1,
                          outcome.status != ss::BodyStatus::not_found &&
                              outcome.status != ss::BodyStatus::invalid);
}

void SnowstormHost::CompleteVerdict(uint64_t fetch_id, const Fetch &fetch,
                                    AdmissionVerdict verdict,
                                    std::vector<ss::OutPointKey> conflict_outpoints,
                                    bool hold_limit_from_size, BudgetLimit budget) {
    ss::BodyOutcome outcome;
    outcome.fetch_id = fetch_id;
    outcome.binding = ss::BodyBinding::matched;
    outcome.body_tx_hash = Bytes32(fetch.tx->GetHash());
    switch (verdict) {
        case AdmissionVerdict::ADMITTED:
            outcome.status = ss::BodyStatus::admitted;
            break;
        case AdmissionVerdict::INVALID:
            outcome.status = ss::BodyStatus::invalid;
            // A body failing consensus is no difference in policy or an honest
            // race, and cost script checks under cs_main. Ordinary relay
            // penalizes the same thing.
            ++m_counters.penalized;
            m_peerman.DiscouragePeer(fetch.peer, "snowstorm-invalid-body");
            break;
        case AdmissionVerdict::REFUSED_POLICY:
            outcome.status = ss::BodyStatus::refused;
            outcome.refusal = ss::RefusalReason::policy;
            break;
        case AdmissionVerdict::REFUSED_RESOURCE:
            outcome.status = ss::BodyStatus::refused;
            outcome.refusal = ss::RefusalReason::resource;
            break;
        case AdmissionVerdict::HELD:
            outcome.status = ss::BodyStatus::held;
            break;
        case AdmissionVerdict::REFUSED_FROZEN_CONFLICT:
            ++m_counters.frozen_conflicts;
            outcome.status = ss::BodyStatus::refused;
            outcome.refusal = ss::RefusalReason::frozen_conflict;
            break;
        case AdmissionVerdict::REFUSED_HOLD_LIMIT:
            ++m_counters.hold_limits;
            outcome.status = ss::BodyStatus::refused;
            outcome.refusal = ss::RefusalReason::hold_limit;
            outcome.conflict_outpoints = std::move(conflict_outpoints);
            // A full set frees room; the outpoint limit frees a place when a
            // spender of a listed outpoint leaves the pool.
            if (hold_limit_from_size) {
                m_hold_limit_outstanding = true;
                m_refused_need.store(std::min(m_refused_need.load(), std::max<size_t>(1, budget.need)));
            } else {
                WantOutpoints(outcome.conflict_outpoints);
            }
            break;
        case AdmissionVerdict::REFUSED_HOLD_BUDGET:
        case AdmissionVerdict::WAIT_FOR_BUDGET:
            ++m_counters.hold_budgets;
            if (budget.scope == HoldScope::NODE) ++m_counters.hold_budgets_node;
            outcome.hold_scope = budget.scope == HoldScope::NODE ? ss::HoldScope::node
                                                                 : ss::HoldScope::donor;
            outcome.status = ss::BodyStatus::refused;
            outcome.refusal = ss::RefusalReason::hold_budget;
            WantRoom(budget);
            break;
        case AdmissionVerdict::REFUSED_CONTEXT:
        case AdmissionVerdict::WAIT_FOR_PARENT:
        case AdmissionVerdict::HOLD_CANDIDATE:
            outcome.status = ss::BodyStatus::refused;
            outcome.refusal = ss::RefusalReason::context;
            break;
    }
    // The core keeps a refused ID as its key, so it needs the parsed body's
    // txid on every refusal and may have it on no other row.
    if (outcome.status == ss::BodyStatus::refused) {
        outcome.body_txid = Bytes32(fetch.tx->GetId());
    }
    Complete(fetch_id, outcome);
}

void SnowstormHost::CompleteStale(const std::vector<uint64_t> &ids) {
    // Every one of these tokens is stale once the core has reset, so none can
    // start a retry or charge a donor. Each still gets its one outcome.
    for (const uint64_t id : ids) {
        ss::BodyOutcome outcome;
        outcome.fetch_id = id;
        outcome.status = ss::BodyStatus::not_found;
        outcome.binding = ss::BodyBinding::unbound;
        Complete(id, outcome);
    }
}

void SnowstormHost::EnqueueAdmission(uint64_t fetch_id, Fetch &fetch) {
    bool queued{false};
    {
        LOCK(m_admission_mutex);
        if (m_admission_queue.size() < m_admission_cap) {
            m_admission_queue.push_back(AdmissionWork{fetch_id, fetch.tx, fetch.peer, m_tip});
            m_diag.admission_queue_high_water = std::max<uint64_t>(
                m_diag.admission_queue_high_water, m_admission_queue.size());
            queued = true;
        }
    }
    if (!queued) {
        ++m_counters.admission_queue_full;
        CompleteVerdict(fetch_id, fetch, AdmissionVerdict::REFUSED_RESOURCE);
        return;
    }
    fetch.state = FetchState::VALIDATING;
    m_admission_cv.notify_one();
}

void SnowstormHost::Handle(EvBody &ev) {
    if (ev.body.fetch_id & ABSENT_FETCH_BIT) {
        HandleAbsentBody(ev);
        return;
    }
    auto it{m_fetches.find(ev.body.fetch_id)};
    if (it == m_fetches.end()) {
        ++m_counters.bodies_unsolicited;
        return;
    }
    Fetch &fetch{it->second};
    if (fetch.peer != ev.peer) {
        // Another connection can't answer for this token.
        ++m_counters.bodies_wrong_peer;
        return;
    }
    if (fetch.state != FetchState::REQUESTED) {
        ++m_counters.bodies_duplicate;
        return;
    }
    ss::BodyOutcome outcome;
    outcome.fetch_id = ev.body.fetch_id;
    outcome.binding = ss::BodyBinding::unbound;
    if (ev.body.not_found) {
        outcome.status = ss::BodyStatus::not_found;
        Complete(ev.body.fetch_id, outcome);
        return;
    }
    outcome.status = ss::BodyStatus::invalid;
    if (ev.body.malformed_body) {
        Complete(ev.body.fetch_id, outcome);
        return;
    }
    const snowstorm::TxHash hash{Bytes32(ev.body.tx->GetHash())};
    if (snowstorm::short_id(fetch.key, hash) != fetch.short_id ||
        (fetch.expected && *fetch.expected != hash)) {
        Complete(ev.body.fetch_id, outcome);
        return;
    }
    fetch.tx = ev.body.tx;
    EnqueueAdmission(ev.body.fetch_id, fetch);
}

void SnowstormHost::Handle(EvServe &ev) {
    auto it{m_peers.find(ev.peer)};
    if (it == m_peers.end()) return;
    for (const auto &entry : ev.request.entries) {
        if (it->second.serve_queue.size() >= MAX_SERVE_QUEUE) {
            ++m_counters.serve_dropped;
            continue;
        }
        it->second.serve_queue.push_back({ev.request.context, entry});
    }
    ServeQueued(ev.peer, it->second);
}

void SnowstormHost::ServeQueued(NodeId id, PeerState &peer) {
    const snowstorm::Time now{ClockNow()};
    peer.serve_allowance = std::min(
        SERVE_BURST, peer.serve_allowance + SERVE_PER_SECOND *
                                                double(now - peer.serve_refilled_at) / 1e6);
    peer.serve_refilled_at = now;
    // A request that waits here is late, which a donor's answer may be. One dropped
    // would look like a lie, and mark the body failed until the next tip.
    while (!peer.serve_queue.empty() && peer.serve_allowance >= 1 &&
           peer.outbox_bytes < MAX_PEER_OUTBOX_BYTES / 2) {
        const auto [context, entry]{peer.serve_queue.front()};
        peer.serve_queue.pop_front();
        peer.serve_allowance -= 1;
        CTransactionRef found;
        if (m_have_tip && ToUint256(m_keys.context) == context) {
            const auto range{m_shadow_by_short.equal_range(entry.short_id)};
            for (auto it{range.first}; it != range.second; ++it) {
                auto shadow{m_shadow.find(it->second)};
                if (shadow != m_shadow.end()) {
                    found = shadow->second.tx;
                    break;
                }
            }
            if (!found) {
                auto retained{m_retained.find(entry.short_id)};
                if (retained != m_retained.end()) found = retained->second;
            }
        }
        if (found) {
            ++m_counters.bodies_served;
            SendFrame(id, SNOWSTORM_MSG_BODY,
                      snowstorm_net::EncodeBodyFound(entry.fetch_id, *found));
        } else {
            ++m_counters.serve_not_found;
            SendFrame(id, SNOWSTORM_MSG_BODY,
                      snowstorm_net::EncodeBodyNotFound(entry.fetch_id));
        }
    }
}

void SnowstormHost::ForgetParentWaits(uint64_t fetch_id, Fetch &fetch) {
    fetch.wake_at = 0;
    if (fetch.space_wait) {
        fetch.space_wait = false;
        for (auto [it, end]{m_space_waits.equal_range(fetch.space_need)}; it != end; ++it) {
            if (it->second == fetch_id) {
                m_space_waits.erase(it);
                break;
            }
        }
        PublishSpaceWaits();
    }
    Assume(m_waiting_count > 0);
    --m_waiting_count;
    if (m_room_wanted.waiting) m_hold_space_due = true;
    if (auto donor{m_waiting_by_donor.find(fetch.peer)}; donor != m_waiting_by_donor.end()) {
        if (--donor->second == 0) m_waiting_by_donor.erase(donor);
    }
    const CTransactionRef &tx{fetch.tx};
    if (!tx) return;
    for (const CTxIn &in : tx->vin) {
        auto it{m_waiting_by_parent.find(Bytes32(in.prevout.GetTxId()))};
        if (it == m_waiting_by_parent.end()) continue;
        it->second.erase(fetch_id);
        if (it->second.empty()) m_waiting_by_parent.erase(it);
    }
}

void SnowstormHost::Handle(EvAdmissionDone &ev) {
    if (ev.fetch_id & ABSENT_FETCH_BIT) {
        HandleAbsentVerdict(ev);
        return;
    }
    auto it{m_fetches.find(ev.fetch_id)};
    if (it == m_fetches.end()) {
        // Cancelled by a tip or a disconnect. If it was admitted, the journal
        // reports that, so the core still learns of it.
        ++m_counters.admission_late;
        return;
    }
    Fetch &fetch{it->second};
    if (ev.verdict == AdmissionVerdict::WAIT_FOR_BUDGET) {
        WaitForBudget(ev.fetch_id, fetch, ev.budget);
        return;
    }
    if (ev.verdict != AdmissionVerdict::WAIT_FOR_PARENT) {
        CompleteVerdict(ev.fetch_id, fetch, ev.verdict,
                        std::move(ev.conflict_outpoints), ev.hold_limit_from_size,
                        ev.budget);
        return;
    }
    // A child can arrive before its parent. Reporting that as a refusal would
    // suppress it until the next tip, so the token stays open until a parent
    // appears or its deadline passes, when it gets one last attempt.
    // A context refusal lasts until the tip, though a slow parent can still come:
    // a chained burst of 10,000 then stopped freezing until a block. As a budget
    // refusal, the body is asked for again at the next space event, once there is
    // a place to wait in. -snowstormwaittransient=0
    // restores the context refusal, for comparison.
    if (fetch.final_attempt) {
        ++m_counters.wait_refused_deadline;
        // The donor sent a child whose parent never came. Charging the donor lets
        // the core fetch from another, and costs a donor that keeps doing it.
        if (m_waiting_charge_donor) {
            ss::BodyOutcome outcome;
            outcome.fetch_id = ev.fetch_id;
            outcome.status = ss::BodyStatus::not_found;
            outcome.binding = ss::BodyBinding::unbound;
            Complete(ev.fetch_id, outcome);
            return;
        }
        // Its room is a parent becoming tracked: then a fetch can be held or admitted.
        BudgetLimit budget;
        budget.room = HoldRoom::PARENT;
        for (const CTxIn &in : fetch.tx->vin) {
            const auto parent{Bytes32(in.prevout.GetTxId())};
            if (!ShadowHasTxId(parent)) budget.parents.push_back(parent);
        }
        CompleteVerdict(ev.fetch_id, fetch,
                        m_waiting_transient ? AdmissionVerdict::REFUSED_HOLD_BUDGET
                                                : AdmissionVerdict::REFUSED_CONTEXT,
                        {}, false, budget);
        return;
    }
    if (fetch.tx->vin.size() > MAX_INPUTS_WAITED_ON) {
        ++m_counters.wait_refused_inputs;
        CompleteVerdict(ev.fetch_id, fetch, AdmissionVerdict::REFUSED_CONTEXT);
        return;
    }
    // One donor's children mustn't fill the set for everyone: each gets a share.
    // Under pressure, the share binds only once the set is half full, so a lone
    // honest donor can use the empty half and the other half stays for others.
    if (m_waiting_share > 0 &&
        (!m_waiting_share_pressure || m_waiting_count * 2 >= m_waiting_cap)) {
        const auto donor{m_waiting_by_donor.find(fetch.peer)};
        if (donor != m_waiting_by_donor.end() &&
            donor->second >= std::max<size_t>(1, m_waiting_cap / m_waiting_share)) {
            ++m_counters.wait_refused_share;
            CompleteVerdict(ev.fetch_id, fetch,
                            m_waiting_transient ? AdmissionVerdict::REFUSED_HOLD_BUDGET
                                                : AdmissionVerdict::REFUSED_CONTEXT,
                            {}, false, BudgetLimit{HoldScope::DONOR, HoldRoom::WAITING});
            return;
        }
    }
    if (m_waiting_count >= m_waiting_cap) {
        ++m_counters.wait_refused_cap;
        // See above for the deadline: the set drains as parents arrive. The set
        // is the node's, so another donor wouldn't help.
        CompleteVerdict(ev.fetch_id, fetch,
                        m_waiting_transient ? AdmissionVerdict::REFUSED_HOLD_BUDGET
                                                : AdmissionVerdict::REFUSED_CONTEXT,
                        {}, false, BudgetLimit{HoldScope::NODE, HoldRoom::WAITING});
        return;
    }
    ++m_counters.parent_waits;
    bool parent_arrived{false};
    for (const CTxIn &in : fetch.tx->vin) {
        if (ShadowHasTxId(Bytes32(in.prevout.GetTxId()))) parent_arrived = true;
    }
    // A parent the shadow already holds was admitted after this attempt started.
    if (parent_arrived && ++fetch.retries <= 4) {
        EnqueueAdmission(ev.fetch_id, fetch);
        return;
    }
    fetch.state = FetchState::WAITING_FOR_PARENT;
    ++m_waiting_count;
    ++m_waiting_by_donor[fetch.peer];
    for (const CTxIn &in : fetch.tx->vin) {
        m_waiting_by_parent[Bytes32(in.prevout.GetTxId())].insert(ev.fetch_id);
    }
}

void SnowstormHost::WaitForBudget(uint64_t fetch_id, Fetch &fetch, const BudgetLimit &budget) {
    // §1.5 item 11, steps: a body whose next step a bucket can't pay waits with
    // its progress kept, taking a waiting place as any wait does, and tries
    // again when the bucket has refilled. At its deadline it's answered
    // hold_budget, and the progress stays for a refetch.
    if (fetch.final_attempt) {
        CompleteVerdict(fetch_id, fetch, AdmissionVerdict::REFUSED_HOLD_BUDGET, {}, false, budget);
        return;
    }
    if (m_waiting_share > 0 &&
        (!m_waiting_share_pressure || m_waiting_count * 2 >= m_waiting_cap)) {
        const auto donor{m_waiting_by_donor.find(fetch.peer)};
        if (donor != m_waiting_by_donor.end() &&
            donor->second >= std::max<size_t>(1, m_waiting_cap / m_waiting_share)) {
            ++m_counters.wait_refused_share;
            CompleteVerdict(fetch_id, fetch, AdmissionVerdict::REFUSED_HOLD_BUDGET, {}, false,
                            BudgetLimit{HoldScope::DONOR, HoldRoom::WAITING});
            return;
        }
    }
    if (m_waiting_count >= m_waiting_cap) {
        ++m_counters.wait_refused_cap;
        CompleteVerdict(fetch_id, fetch, AdmissionVerdict::REFUSED_HOLD_BUDGET, {}, false,
                        BudgetLimit{HoldScope::NODE, HoldRoom::WAITING});
        return;
    }
    ++m_hold_budget_waits;
    fetch.state = FetchState::WAITING_FOR_PARENT;
    ++m_waiting_count;
    ++m_waiting_by_donor[fetch.peer];
    if (budget.room == HoldRoom::SPACE) {
        // No timer: holding's room comes back only with a room event, and the
        // fetch deadline ends the wait if none does.
        ++m_hold_space_waits;
        fetch.space_wait = true;
        fetch.space_need = std::max<size_t>(1, budget.need);
        m_space_waits.emplace(fetch.space_need, fetch_id);
        PublishSpaceWaits();
        return;
    }
    fetch.wake_at = std::max<snowstorm::Time>(budget.room_at, ClockNow());
    m_budget_wakes.emplace(fetch.wake_at, fetch_id);
}

void SnowstormHost::WakeSpaceWaits(int64_t free) {
    // Each waiter is charged already: room it can use is room past the limit,
    // and its last overrun says roughly how much its next step takes. Waking
    // only those that fit keeps a small room from waking every waiter at once.
    size_t given{0};
    bool first{true};
    while (!m_space_waits.empty()) {
        const auto [need, id]{*m_space_waits.begin()};
        if (!first && (free < 0 || given + need > size_t(free))) break;
        m_space_waits.erase(m_space_waits.begin());
        PublishSpaceWaits();
        auto fetch{m_fetches.find(id)};
        if (fetch == m_fetches.end() || fetch->second.state != FetchState::WAITING_FOR_PARENT ||
            !fetch->second.space_wait) {
            continue;
        }
        first = false;
        given += need;
        ++m_hold_space_wakes;
        fetch->second.space_wait = false;
        ForgetParentWaits(id, fetch->second);
        fetch->second.state = FetchState::VALIDATING;
        EnqueueAdmission(id, fetch->second);
    }
}

void SnowstormHost::WakeBudgetWaits(snowstorm::Time now) {
    while (!m_budget_wakes.empty() && m_budget_wakes.begin()->first <= now) {
        const auto [at, id]{*m_budget_wakes.begin()};
        m_budget_wakes.erase(m_budget_wakes.begin());
        auto fetch{m_fetches.find(id)};
        if (fetch == m_fetches.end() || fetch->second.state != FetchState::WAITING_FOR_PARENT ||
            fetch->second.wake_at != at) {
            continue;
        }
        ForgetParentWaits(id, fetch->second);
        fetch->second.state = FetchState::VALIDATING;
        EnqueueAdmission(id, fetch->second);
    }
}

void SnowstormHost::WakeChildrenOf(const CTransactionRef &tx) {
    auto it{m_waiting_by_parent.find(Bytes32(tx->GetId()))};
    if (it == m_waiting_by_parent.end()) return;
    const std::set<uint64_t> waiting{it->second};
    for (const uint64_t id : waiting) {
        auto fetch{m_fetches.find(id)};
        if (fetch == m_fetches.end()) continue;
        ForgetParentWaits(id, fetch->second);
        fetch->second.state = FetchState::VALIDATING;
        EnqueueAdmission(id, fetch->second);
    }
}

void SnowstormHost::CheckDeadlines(snowstorm::Time answered_by) {
    // Everything that arrived by `answered_by` has been handled, and later arrivals
    // are still in the inbox. A deadline after it says nothing about the donor, only
    // that this thread was busy: a miss would mark the body failed until the next tip.
    const snowstorm::Time now{ClockNow()};
    while (!m_fetch_deadlines.empty() &&
           m_fetch_deadlines.begin()->first <= answered_by) {
        const uint64_t id{m_fetch_deadlines.begin()->second};
        m_fetch_deadlines.erase(m_fetch_deadlines.begin());
        auto it{m_fetches.find(id)};
        if (it == m_fetches.end()) continue;
        Fetch &fetch{it->second};
        // Validation always reports back, so its result is what ends the token.
        if (fetch.state == FetchState::VALIDATING) {
            fetch.deadline = now + m_fetch_timeout;
            m_fetch_deadlines.emplace(fetch.deadline, id);
            continue;
        }
        if (fetch.state == FetchState::WAITING_FOR_PARENT) {
            ForgetParentWaits(id, fetch);
            fetch.final_attempt = true;
            fetch.state = FetchState::VALIDATING;
            fetch.deadline = now + m_fetch_timeout;
            m_fetch_deadlines.emplace(fetch.deadline, id);
            EnqueueAdmission(id, fetch);
            continue;
        }
        ++m_counters.deadlines;
        ss::BodyOutcome outcome;
        outcome.fetch_id = id;
        outcome.status = ss::BodyStatus::not_found;
        outcome.binding = ss::BodyBinding::unbound;
        Complete(id, outcome);
    }
    std::vector<uint64_t> absent_late;
    for (const auto &[id, key] : m_absent_by_fetch) {
        const auto &member{m_absent.at(key)};
        // Zero while its body is being validated, which always reports back.
        if (member.deadline != 0 && member.deadline <= answered_by) absent_late.push_back(id);
    }
    for (const uint64_t id : absent_late) AbsentFailed(id, /*give_up=*/false);
}

void SnowstormHost::Handle(EvCapture &ev) {
    m_capture_pending = false;
    ++m_counters.captures;
    m_shadow.clear();
    m_shadow_by_short.clear();
    m_shadow_untracked = 0;
    m_shadow_held = 0;
    for (const auto &entry : ev.entries) {
        ShadowAdd(entry.tx, entry.entry_id, entry.held, entry.donor);
    }
    if (ev.tip.IsNull()) return;
    if (!m_have_tip || ev.tip != m_tip) {
        // The capture took the tip's mark, so it carries what the mark would
        // have (§11.3), from the shadow it has just rebuilt.
        const Carry carry{CarryAcross(ev.tip, std::move(ev.connected))};
        ResetTip(ev.tip, ev.height, carry);
        return;
    }
    // Same tip: rejoin the core to this exact membership.
    ++m_counters.resyncs;
    ss::MempoolResync resync;
    resync.context = m_keys.context;
    resync.seq = ++m_core_seq;
    resync.entries = BuildLiveSet();
    Apply(resync);
}

void SnowstormHost::RequestCapture() {
    if (m_capture_pending) return;
    if (PushJob(JobCapture{})) {
        m_capture_pending = true;
    }
}

bool SnowstormHost::ShadowHasTxId(const snowstorm::TxId &txid) const {
    auto it{m_shadow.lower_bound(ss::TxKey{txid, {}})};
    return it != m_shadow.end() && it->first.txid == txid;
}

bool SnowstormHost::ShadowParentUntracked(const CTransaction &tx) const {
    for (const CTxIn &in : tx.vin) {
        const auto parent{Bytes32(in.prevout.GetTxId())};
        for (auto it{m_shadow.lower_bound(ss::TxKey{parent, {}})};
             it != m_shadow.end() && it->first.txid == parent; ++it) {
            if (!it->second.forwarded) return true;
        }
    }
    return false;
}

void SnowstormHost::ShadowAdd(const CTransactionRef &tx, uint64_t entry_id, bool held,
                              NodeId donor) {
    const ss::TxKey key{KeyOfTx(*tx)};
    if (auto old{m_shadow.find(key)}; old != m_shadow.end()) {
        // Every removal is journaled first, so this can only follow a resync.
        bool forwarded{false};
        bool was_held{false};
        ShadowRemove(old->second.tx, old->second.entry_id, &forwarded, &was_held);
    }
    ShadowEntry entry;
    entry.tx = tx;
    entry.entry_id = entry_id;
    entry.handle = std::make_shared<const SnowstormTxBody>(tx);
    entry.admitted_at = ClockNow();
    entry.held = held;
    if (held) entry.first_donor = donor;
    auto it{m_shadow.emplace(key, std::move(entry)).first};
    if (m_have_tip) {
        it->second.short_id = snowstorm::short_id({m_keys.k0, m_keys.k1},
                                                  Bytes32(tx->GetHash()));
        m_shadow_by_short.emplace(it->second.short_id, it->first);
    }
    ++m_shadow_untracked;
    if (held) ++m_shadow_held;
    // A frozen absent member is admitted, by its own request or by any other
    // route: it is now a frozen body like the rest.
    if (const auto absent{m_absent.find(key)}; absent != m_absent.end() && !absent->second.filled) {
        FillAbsent(key, it->second);
    }
}

void SnowstormHost::WantOutpoints(const std::vector<ss::OutPointKey> &listed) {
    if (m_outpoints_wanted_any) return;
    for (const auto &key : listed) {
        if (m_outpoints_wanted.size() >= MAX_OUTPOINTS_WANTED) {
            // Past the bound, any spender leaving the pool counts.
            m_outpoints_wanted.clear();
            m_outpoints_wanted_any = true;
            return;
        }
        m_outpoints_wanted.insert(COutPoint{TxId{ToUint256(key.txid)}, key.index});
    }
}

void SnowstormHost::OnSpenderLeft(const CTransaction &tx) {
    if (m_hold_space_due || (!m_outpoints_wanted_any && m_outpoints_wanted.empty())) return;
    for (const CTxIn &in : tx.vin) {
        if (m_outpoints_wanted_any || m_outpoints_wanted.count(in.prevout)) {
            m_hold_space_due = true;
            return;
        }
    }
}

bool SnowstormHost::ShadowRemove(const CTransactionRef &tx, uint64_t entry_id,
                                 bool *forwarded, bool *held, NodeId *donor) {
    auto it{m_shadow.find(KeyOfTx(*tx))};
    if (it == m_shadow.end() || it->second.entry_id != entry_id) {
        ++m_counters.ghost_removals;
        return false;
    }
    *forwarded = it->second.forwarded;
    *held = it->second.held;
    OnSpenderLeft(*tx);
    if (donor) *donor = it->second.first_donor;
    if (it->second.held) --m_shadow_held;
    if (!it->second.forwarded) --m_shadow_untracked;
    auto range{m_shadow_by_short.equal_range(it->second.short_id)};
    for (auto r{range.first}; r != range.second; ++r) {
        if (r->second == it->first) {
            m_shadow_by_short.erase(r);
            break;
        }
    }
    m_shadow.erase(it);
    return true;
}

void SnowstormHost::OnHeldLeft(NodeId donor) {
    if (m_room_wanted.any_donor || m_room_wanted.donors.count(donor)) m_hold_space_due = true;
}

void SnowstormHost::WantRoom(const BudgetLimit &limit) {
    switch (limit.room) {
        case HoldRoom::DONOR_COUNT:
            // One entry per refused donor, bounded by its peers. Past the bound,
            // any held body leaving is taken as room, which costs a refetch.
            if (m_room_wanted.donors.size() < MAX_ROOM_DONORS) {
                m_room_wanted.donors.insert(limit.donor);
            } else {
                m_room_wanted.any_donor = true;
            }
            break;
        case HoldRoom::BUCKET:
            m_counters.hold_bucket_room_at = limit.room_at;
            m_room_wanted.bucket_at = std::min(m_room_wanted.bucket_at, limit.room_at);
            break;
        case HoldRoom::WAITING: m_room_wanted.waiting = true; break;
        case HoldRoom::PARENT:
            for (const auto &parent : limit.parents) {
                if (m_room_wanted.parents.size() >= MAX_ROOM_PARENTS) {
                    m_room_wanted.any_parent = true;
                    break;
                }
                m_room_wanted.parents.insert(parent);
            }
            // Every parent arrived after the last attempt: room already.
            if (limit.parents.empty()) m_hold_space_due = true;
            break;
        case HoldRoom::SPACE:
            m_room_wanted.space = true;
            m_refused_need.store(std::min(m_refused_need.load(), std::max<size_t>(1, limit.need)));
            break;
        case HoldRoom::NONE: break;
    }
}

void SnowstormHost::ForwardAdmission(ShadowEntry &entry) {
    // The core can't tell an untracked parent from a confirmed one, so a child
    // waits while its in-mempool parent is untracked.
    if (ShadowParentUntracked(*entry.tx)) {
        m_repair_due = true;
        return;
    }
    ss::TxAdmitted admitted;
    admitted.entry = ss::AdmittedEntry{entry.handle, entry.entry_id};
    admitted.seq = ++m_core_seq;
    const ss::ApiError error{Apply(admitted)};
    if (error == ss::ApiError::ok) {
        entry.forwarded = true;
        --m_shadow_untracked;
    } else if (error == ss::ApiError::capacity) {
        m_repair_due = true;
    }
}

std::vector<ss::AdmittedEntry> SnowstormHost::BuildLiveSet() {
    // Oldest first: a parent is admitted before its child, except across a
    // reorg's re-admission, which keeps parents first as well.
    std::vector<ShadowEntry *> ordered;
    ordered.reserve(m_shadow.size());
    for (auto &[txid, entry] : m_shadow) {
        entry.forwarded = false;
        ordered.push_back(&entry);
    }
    std::sort(ordered.begin(), ordered.end(),
              [](const ShadowEntry *a, const ShadowEntry *b) {
                  return a->entry_id < b->entry_id;
              });
    std::vector<ss::AdmittedEntry> live;
    live.reserve(ordered.size());
    for (ShadowEntry *entry : ordered) {
        if (live.size() >= m_max_set) break;
        if (ShadowParentUntracked(*entry->tx)) continue;
        entry->forwarded = true;
        live.push_back(ss::AdmittedEntry{entry->handle, entry->entry_id});
    }
    m_shadow_untracked = m_shadow.size() - live.size();
    m_repair_due = false;
    return live;
}

void SnowstormHost::NotifyFrozenSet(
    const std::shared_ptr<const SnowstormFrozenLayer> &before) {
    ValidationSignals *signals{m_mempool.m_opts.signals};
    if (!signals) return;
    // The set a reader sees: the members of the newest complete layer and of
    // every layer below it (LatestFrozen).
    const auto complete{[](std::shared_ptr<const SnowstormFrozenLayer> layer) {
        while (layer && !layer->complete) layer = layer->Prev();
        return layer;
    }};
    auto from{complete(before)};
    auto to{complete(m_frozen_head)};
    if (from == to) return;
    signals->FrozenSetChanged(std::move(from), std::move(to));
}

void SnowstormHost::SetFrozenView(const BlockHash &tip, int height,
                                  std::shared_ptr<const SnowstormFrozenLayer> head) {
    auto view{std::make_shared<SnowstormFrozenView>()};
    view->tip = tip;
    view->height = height;
    view->tip_generation = m_tip_generation.load();
    view->head = std::move(head);
    std::atomic_store(&m_view, std::shared_ptr<const SnowstormFrozenView>{std::move(view)});
}

Carry SnowstormHost::CarryAcross(const BlockHash &tip_hash, std::shared_ptr<const CBlock> connected) {
    if (!m_have_tip || !connected || connected->hashPrevBlock != m_tip) return {};
    std::vector<const SnowstormFrozenLayer *> layers;
    for (auto layer{m_frozen_head}; layer; layer = layer->Prev()) layers.push_back(layer.get());
    std::reverse(layers.begin(), layers.end());
    std::vector<uint256> in_block;
    in_block.reserve(connected->vtx.size());
    for (size_t i{1}; i < connected->vtx.size(); ++i) in_block.push_back(connected->vtx[i]->GetHash());
    // Taken here and let go here: nothing after the carry holds the block.
    connected.reset();
    std::sort(in_block.begin(), in_block.end());
    Carry carry;
    size_t held{0};
    while (held < in_block.size()) {
        if (carry.consumed == layers.size() || layers[carry.consumed]->absent != 0) return {};
        for (const auto &tx : layers[carry.consumed]->batch) {
            if (!std::binary_search(in_block.begin(), in_block.end(), tx->GetHash()) ||
                m_shadow.count(KeyOfTx(*tx))) {
                return {};
            }
        }
        held += layers[carry.consumed++]->batch.size();
    }
    if (held != in_block.size() || carry.consumed == 0) return {};
    // Under the daemon locks only what the check reads of the tip and of
    // the mempool is copied: the layers after the consumed ones, from the
    // first, while each member is there. The check runs after.
    std::optional<node::MinableOnTip> minable;
    std::vector<node::OfferedTx> offered;
    std::vector<size_t> layer_ends;
    {
        size_t members{0};
        for (size_t j{carry.consumed}; j < layers.size(); ++j) members += layers[j]->batch.size();
        offered.reserve(members);
        layer_ends.reserve(layers.size() - carry.consumed);
    }
    {
        LOCK2(::cs_main, m_mempool.cs);
        const CBlockIndex *tip{m_chainman.m_blockman.LookupBlockIndex(tip_hash)};
        if (!tip) return carry;
        try {
            minable.emplace(m_chainman.m_blockman, tip);
        } catch (const std::runtime_error &) {
            return carry;
        }
        for (size_t j{carry.consumed}; j < layers.size() && layers[j]->absent == 0; ++j) {
            bool whole{true};
            for (const auto &tx : layers[j]->batch) {
                const auto entry{m_mempool.GetIter(tx->GetId())};
                if (!entry || (**entry)->GetTx().GetHash() != tx->GetHash()) {
                    whole = false;
                    break;
                }
                offered.push_back({tx.get(), (**entry)->GetFee(), (**entry)->GetSigChecks()});
            }
            if (!whole) break;
            layer_ends.push_back(offered.size());
        }
    }
    size_t begin{0};
    for (const size_t end : layer_ends) {
        try {
            if (!minable->Add(Span{offered}.subspan(begin, end - begin))) break;
        } catch (const std::runtime_error &) {
            break;
        }
        ++carry.kept;
        begin = end;
    }
    return carry;
}

void SnowstormHost::MarkFrozen(const SnowstormFrozenLayer &layer) {
    for (const CTransactionRef &tx : layer.batch) {
        const auto key{SnowstormHolding::KeyOf(*tx)};
        m_frozen_keys.insert(key);
        m_hold_evictable.erase(key);
        for (const CTxIn &in : tx->vin) {
            if (in.nFlags != 3) m_frozen_spends.emplace(in.prevout, key);
        }
    }
}

void SnowstormHost::ResetTip(const BlockHash &tip, int height, Carry carry) {
    const bool first{!m_have_tip};
    const ss::TipChangeKind kind{!first && height < m_tip_height
                                     ? ss::TipChangeKind::disconnected
                                     : ss::TipChangeKind::connected};
    m_tip_generation.fetch_add(1);
    m_tip = tip;
    m_tip_height = height;
    m_keys = snowstorm_policy::DeriveTipKeys(tip, height);
    m_have_tip = true;
    m_reply_order.round_dropped();
    ++m_counters.tips;
    m_retained.clear();
    const auto frozen_before{std::exchange(m_frozen_head, nullptr)};
    // Absent until the tip: a late answer to one of these finds nothing.
    m_absent.clear();
    m_absent_by_fetch.clear();
    m_absent_waiting.clear();
    // The estimate is sampled once per tip, for getsnowstorminfo only.
    m_tip_network_size = NetworkSizeNow(tip, height);
    // The core decides on or off for this tip from the same count.
    UpdateRelayGate();
    {
        const uint32_t polled{
            ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size))};
        if (m_snowstorm_on.load(std::memory_order_relaxed)) {
            ++m_counters.tips_on;
        } else if (polled != 0) {
            // Peers to poll, but fewer than the minimum (rounds_may_open)
            ++m_counters.tips_refused;
        }
        if (auto *metrics{GetNodeMetrics()}) {
            metrics->snowstorm_tip_polled_peers.Record(polled);
        }
    }
    m_loser_job_lost.store(false);
    m_hold_limit_outstanding = false;
    m_outpoints_wanted.clear();
    m_outpoints_wanted_any = false;
    m_room_wanted = {};
    m_refused_need.store(NO_NEED);
    m_hold_space_due = false;
    m_budget_wakes.clear();
    m_space_waits.clear();
    PublishSpaceWaits();
    m_shadow_by_short.clear();
    const snowstorm::ShortIdKey key{m_keys.k0, m_keys.k1};
    for (auto &[txid, entry] : m_shadow) {
        entry.short_id = snowstorm::short_id(key, Bytes32(entry.tx->GetHash()));
        m_shadow_by_short.emplace(entry.short_id, txid);
    }

    ss::TipChanged changed;
    changed.context = m_keys.context;
    changed.key = key;
    changed.seq = ++m_core_seq;
    changed.kind = kind;
    changed.surviving = BuildLiveSet();
    changed.consumed_epochs = carry.consumed;
    changed.kept_epochs = carry.kept;
    std::vector<uint64_t> stale;
    stale.reserve(m_fetches.size());
    for (const auto &[id, fetch] : m_fetches) {
        stale.push_back(id);
    }
    // The old tip's frozen state stays out until this one's, with the layers
    // the core keeps, replaces it whole.
    m_resetting = true;
    Apply(changed);
    m_resetting = false;
    {
        StdLockGuard frozen_lock(m_frozen_mutex);
        m_frozen_tip = tip;
        m_frozen_spends.clear();
        m_frozen_keys.clear();
        m_frozen_outside_mempool = false;
        m_hold_evictable.clear();
        m_withdrawn.clear();
        for (auto layer{m_frozen_head}; layer; layer = layer->Prev()) {
            MarkFrozen(*layer);
            for (const CTransactionRef &tx : layer->batch) {
                const auto shadow{m_shadow.find(KeyOfTx(*tx))};
                if (shadow != m_shadow.end() && shadow->second.held) m_frozen_outside_mempool = true;
            }
        }
    }
    SetFrozenView(tip, height, m_frozen_head);
    // A body the tip unfroze is due again. Age runs from admission, so it may be
    // due at once.
    m_stalled_rescan.store(true);
    CompleteStale(stale);
    // Once for the tip, after anything the tip change refroze.
    NotifyFrozenSet(frozen_before);
    LogDebug(BCLog::NET, "snowstorm: tip %s height %d, %u surviving\n",
             tip.ToString(), height, m_shadow.size());
}

void SnowstormHost::RepairMembership() {
    m_last_repair = ClockNow();
    m_repair_due = false;
    if (m_shadow_untracked == 0) return;
    ++m_counters.repairs;
    ss::MempoolResync resync;
    resync.context = m_keys.context;
    resync.seq = ++m_core_seq;
    resync.entries = BuildLiveSet();
    Apply(resync);
}

void SnowstormHost::DrainJournal() {
    SnowstormJournal::Drained drained{m_journal->Drain()};
    m_counters.journal_records += drained.records.size();
    if (drained.overflowed) {
        if (m_have_tip) {
            ss::JournalOverflowed overflowed;
            overflowed.context = m_keys.context;
            Apply(overflowed);
        }
        RequestCapture();
        return;
    }
    const auto apply_to_shadow = [&](const SnowstormJournal::Record &record,
                                     bool forward) {
        switch (record.kind) {
            case SnowstormJournal::Kind::ADD: {
                ShadowAdd(record.tx, record.entry_id, record.held, record.donor);
                m_reply_order.admitted(ClockNow());
                if (m_room_wanted.any_parent ||
                    m_room_wanted.parents.count(Bytes32(record.tx->GetId()))) {
                    m_hold_space_due = true;
                }
                if (forward && m_have_tip) {
                    auto it{m_shadow.find(KeyOfTx(*record.tx))};
                    ForwardAdmission(it->second);
                    WakeChildrenOf(record.tx);
                }
                break;
            }
            case SnowstormJournal::Kind::REMOVE: {
                bool forwarded{false};
                bool held{false};
                NodeId donor{-1};
                if (!ShadowRemove(record.tx, record.entry_id, &forwarded, &held, &donor)) break;
                if (m_shadow_untracked > 0) m_repair_due = true;
                if (held) {
                    // Holding's room it frees is noted where it leaves,
                    // under the mempool lock.
                    OnHeldLeft(donor);
                    StdLockGuard frozen_lock(m_frozen_mutex);
                    m_hold_evictable.erase(SnowstormHolding::KeyOf(*record.tx));
                }
                if (forward && m_have_tip && forwarded) {
                    ss::TxRemoved removed;
                    removed.key = ss::TxKey{Bytes32(record.tx->GetId()),
                                            Bytes32(record.tx->GetHash())};
                    removed.incarnation = record.entry_id;
                    removed.reason = MapReason(record.why);
                    removed.seq = ++m_core_seq;
                    Apply(removed);
                }
                break;
            }
            case SnowstormJournal::Kind::CLEAR: {
                // A clear outside a tip transition removes each tracked body. It
                // empties the mempool, and a held body isn't in that.
                std::vector<CTransactionRef> gone;
                std::vector<uint64_t> gone_ids;
                for (const auto &[key, entry] : m_shadow) {
                    if (entry.held) continue;
                    gone.push_back(entry.tx);
                    gone_ids.push_back(entry.entry_id);
                }
                for (size_t i{gone.size()}; i-- > 0;) {
                    bool forwarded{false};
                    bool held{false};
                    if (!ShadowRemove(gone[i], gone_ids[i], &forwarded, &held)) continue;
                    if (!forward || !m_have_tip || !forwarded) continue;
                    ss::TxRemoved removed;
                    removed.key = KeyOfTx(*gone[i]);
                    removed.incarnation = gone_ids[i];
                    removed.reason = snowstorm::RemovalReason::other;
                    removed.seq = ++m_core_seq;
                    Apply(removed);
                }
                break;
            }
        }
    };
    size_t next{0};
    if (drained.mark) {
        for (; next < drained.records.size() &&
               drained.records[next].seq < drained.mark->seq;
             ++next) {
            ++m_counters.covered_by_mark;
            apply_to_shadow(drained.records[next], /*forward=*/false);
        }
        const Carry carry{CarryAcross(drained.mark->hash, std::move(drained.mark->connected))};
        ResetTip(drained.mark->hash, drained.mark->height, carry);
    }
    for (; next < drained.records.size(); ++next) {
        apply_to_shadow(drained.records[next], /*forward=*/true);
    }
}

void SnowstormHost::HandleFrozen(ss::Frozen &frozen) {
    const snowstorm::Time now{ClockNow()};
    // A carried batch was frozen, and counted, on the tip before; it took no
    // rounds on this one.
    if (frozen.carried) {
        ++m_counters.carried_batches;
    } else {
        ++m_counters.frozen_batches;
        m_counters.frozen_bodies += frozen.batch.size();
        if (auto *metrics{GetNodeMetrics()}) {
            const size_t series{SnowstormPolledSeries(frozen.polled)};
            metrics->snowstorm_freeze_rounds.Record(frozen.rounds, series);
            metrics->snowstorm_freeze_seconds.Record(
                uint64_t(std::max<snowstorm::Time>(0, frozen.frozen - frozen.cut)),
                series);
        }
    }
    const std::array<uint8_t, 32> expected_prefix{
        m_frozen_head ? m_frozen_head->overlay_root
                      : m_commitment->empty()->root()};
    if (frozen.prefix_root != expected_prefix) {
        // A batch was missed, so the overlays no longer add up. The next tip
        // starts clean; until then nothing new is published for this tip.
        ++m_counters.prefix_breaks;
        LogPrintf("snowstorm: frozen batch %u does not extend the previous overlay\n",
                  frozen.epoch);
        return;
    }
    auto layer{std::make_shared<SnowstormFrozenLayer>()};
    layer->prev = m_frozen_head;
    layer->epoch = frozen.epoch;
    layer->overlay_root = frozen.overlay_root;
    layer->prefix_root = frozen.prefix_root;
    layer->batch.reserve(frozen.batch.size());
    if (m_latency.size() < LATENCY_SAMPLES) m_latency.resize(LATENCY_SAMPLES);
    std::vector<CTransactionRef> only_held;
    std::vector<ss::TxKey> absent_keys;
    for (const auto &entry : frozen.batch) {
        if (!entry.tx) {
            // A frozen absent member: the node refused it, and its peers froze
            // it. Until its body is admitted it can't be served or mined, and
            // no overlay that contains it can fill a block.
            ++layer->absent;
            layer->absent_keys.emplace(entry.key.txid, entry.key.tx_hash);
            ++m_counters.frozen_absent;
            absent_keys.push_back(entry.key);
            continue;
        }
        const CTransactionRef &tx{SnowstormHandleTx(entry.tx)};
        layer->batch.push_back(tx);
        const auto hash{Bytes32(tx->GetHash())};
        m_retained.emplace(snowstorm::short_id({m_keys.k0, m_keys.k1}, hash), tx);
        auto shadow{m_shadow.find(KeyOfTx(*tx))};
        if (shadow == m_shadow.end()) continue;
        // A carried batch's members were timed when it first froze.
        if (!frozen.carried) {
            m_latency[m_latency_next] = now - shadow->second.admitted_at;
            m_latency_next = (m_latency_next + 1) % LATENCY_SAMPLES;
            ++m_latency_count;
        }
        if (shadow->second.held) only_held.push_back(tx);
    }
    if (m_loser_job_lost.exchange(false)) {
        // The job for an earlier freeze didn't fit, so make it up from here.
        only_held.clear();
        for (const auto &[_, tx] : m_retained) {
            auto shadow{m_shadow.find(KeyOfTx(*tx))};
            if (shadow != m_shadow.end() && shadow->second.held) only_held.push_back(tx);
        }
    }
    layer->cumulative_size =
        (m_frozen_head ? m_frozen_head->cumulative_size : 0) + layer->batch.size();
    layer->complete = layer->absent == 0 && (!m_frozen_head || m_frozen_head->complete);
    if (!m_resetting) {
        // Before the view goes out: a miner that sees this overlay must see this.
        StdLockGuard frozen_lock(m_frozen_mutex);
        m_frozen_tip = m_tip;
        if (!only_held.empty()) m_frozen_outside_mempool = true;
        MarkFrozen(*layer);
    }
    const auto frozen_before{std::exchange(m_frozen_head, std::move(layer))};
    // In a tip reset the reset publishes and notifies once, for every layer.
    if (!m_resetting) {
        SetFrozenView(m_tip, m_tip_height, m_frozen_head);
        NotifyFrozenSet(frozen_before);
    }
    for (const auto &key : absent_keys) {
        AbsentMember &member{m_absent[key]};
        for (const auto &[id, peer] : m_peers) {
            if (peer.pollable) member.to_ask.push_back(id);
        }
        // Admitted after the core froze it, before this was seen.
        if (const auto shadow{m_shadow.find(key)}; shadow != m_shadow.end()) {
            FillAbsent(key, shadow->second);
        } else {
            AskAbsent(key);
        }
    }
    // Held bodies outside the batch may now be losers, evicted first. Which
    // ones takes the mempool lock to see, so any is taken as room.
    if (m_shadow_held > only_held.size()) EvictableRoom();
    if (!only_held.empty()) {
        ++m_loser_jobs;
        if (!PushJob(JobDropLoser{m_tip, m_tip_generation.load(), std::move(only_held), {}, 0, {}})) {
            ++m_loser_jobs_lost;
            m_loser_job_lost.store(true);
        }
    }

}

void SnowstormHost::AskAbsent(const ss::TxKey &key) {
    AbsentMember &member{m_absent.at(key)};
    while (!member.to_ask.empty() && !m_peers.count(member.to_ask.front())) {
        member.to_ask.pop_front();
    }
    if (member.to_ask.empty()) {
        // It stays absent, and so its overlay and every later one stay unusable,
        // until the tip.
        GiveUpAbsent(key);
        return;
    }
    member.asked = member.to_ask.front();
    member.to_ask.pop_front();
    member.fetch_id = ABSENT_FETCH_BIT | ++m_absent_seq;
    member.deadline = ClockNow() + m_fetch_timeout;
    m_absent_by_fetch.emplace(member.fetch_id, key);
    ++m_counters.absent_requests;
    // The body request wire names a short ID only, so the hash is checked on
    // arrival.
    snowstorm_net::BodyRequest request;
    request.context = ToUint256(m_keys.context);
    request.entries.push_back(
        {member.fetch_id, snowstorm::short_id({m_keys.k0, m_keys.k1}, key.tx_hash)});
    SendFrame(member.asked, SNOWSTORM_MSG_GETBODY, snowstorm_net::EncodeBodyRequest(request));
}

void SnowstormHost::AbsentFailed(uint64_t fetch_id, bool give_up) {
    const auto by_fetch{m_absent_by_fetch.find(fetch_id)};
    if (by_fetch == m_absent_by_fetch.end()) return;
    const ss::TxKey key{by_fetch->second};
    m_absent_by_fetch.erase(by_fetch);
    AbsentMember &member{m_absent.at(key)};
    member.fetch_id = 0;
    member.asked = -1;
    member.deadline = 0;
    if (member.filled) return;
    if (give_up) {
        GiveUpAbsent(key);
        return;
    }
    AskAbsent(key);
}

void SnowstormHost::GiveUpAbsent(const ss::TxKey &key) {
    std::vector<ss::TxKey> next{key};
    while (!next.empty()) {
        const ss::TxKey at{next.back()};
        next.pop_back();
        AbsentMember &member{m_absent.at(at)};
        if (member.filled || member.given_up) continue;
        member.given_up = true;
        member.waiting_body.reset();
        member.waiting_on.clear();
        ++m_counters.absent_given_up;
        const auto waiting{m_absent_waiting.find(at.txid)};
        if (waiting == m_absent_waiting.end()) continue;
        // A body waiting for this one can't be admitted without it.
        for (const auto &child : waiting->second) next.push_back(child);
        m_absent_waiting.erase(waiting);
    }
}

const ss::TxKey *SnowstormHost::AbsentFetching(const snowstorm::TxId &txid) const {
    for (auto it{m_absent.lower_bound(ss::TxKey{txid, {}})};
         it != m_absent.end() && it->first.txid == txid; ++it) {
        if (!it->second.filled && !it->second.given_up) return &it->first;
    }
    return nullptr;
}

bool SnowstormHost::WaitForAbsentParents(const ss::TxKey &key) {
    AbsentMember &member{m_absent.at(key)};
    if (!member.waiting_body) return false;
    std::set<snowstorm::TxId> missing;
    for (const CTxIn &in : member.waiting_body->vin) {
        const auto parent{Bytes32(in.prevout.GetTxId())};
        if (ShadowHasTxId(parent)) continue;
        // A parent that's neither in nor being fetched as a frozen member may
        // never come: the refusal stands, as for any other.
        if (!AbsentFetching(parent)) return false;
        missing.insert(parent);
    }
    if (missing.empty()) {
        // Every parent came in while this was being validated.
        if (++member.arrived_retries > MAX_ABSENT_ARRIVED_RETRIES) return false;
        AdmitAbsentBody(key);
        return true;
    }
    ++m_counters.absent_parent_waits;
    member.waiting_on = std::move(missing);
    for (const auto &parent : member.waiting_on) m_absent_waiting[parent].insert(key);
    return true;
}

void SnowstormHost::AdmitAbsentBody(const ss::TxKey &key) {
    AbsentMember &member{m_absent.at(key)};
    member.fetch_id = ABSENT_FETCH_BIT | ++m_absent_seq;
    member.asked = member.waiting_donor;
    // Validation always reports back, so no deadline runs meanwhile.
    member.deadline = 0;
    m_absent_by_fetch.emplace(member.fetch_id, key);
    bool queued{false};
    {
        LOCK(m_admission_mutex);
        if (m_admission_queue.size() < m_admission_cap) {
            m_admission_queue.push_back(
                AdmissionWork{member.fetch_id, member.waiting_body, member.waiting_donor, m_tip});
            queued = true;
        }
    }
    if (!queued) {
        ++m_counters.admission_queue_full;
        AbsentFailed(member.fetch_id, /*give_up=*/true);
        return;
    }
    m_admission_cv.notify_one();
}

void SnowstormHost::AbsentParentIn(const snowstorm::TxId &txid) {
    const auto waiting{m_absent_waiting.find(txid)};
    if (waiting == m_absent_waiting.end()) return;
    const std::set<ss::TxKey> children{std::move(waiting->second)};
    m_absent_waiting.erase(waiting);
    for (const auto &child : children) {
        AbsentMember &member{m_absent.at(child)};
        if (member.filled || member.given_up || !member.waiting_body) continue;
        member.waiting_on.erase(txid);
        if (member.waiting_on.empty()) AdmitAbsentBody(child);
    }
}

void SnowstormHost::HandleAbsentBody(EvBody &ev) {
    const auto by_fetch{m_absent_by_fetch.find(ev.body.fetch_id)};
    if (by_fetch == m_absent_by_fetch.end()) {
        ++m_counters.bodies_unsolicited;
        return;
    }
    AbsentMember &member{m_absent.at(by_fetch->second)};
    if (member.asked != ev.peer || member.deadline == 0) {
        ++m_counters.bodies_wrong_peer;
        return;
    }
    // Not found, unreadable, or another body under the short ID: that peer
    // failed, and the next is asked.
    if (ev.body.not_found || ev.body.malformed_body ||
        Bytes32(ev.body.tx->GetHash()) != by_fetch->second.tx_hash ||
        Bytes32(ev.body.tx->GetId()) != by_fetch->second.txid) {
        AbsentFailed(ev.body.fetch_id, /*give_up=*/false);
        return;
    }
    bool queued{false};
    {
        LOCK(m_admission_mutex);
        if (m_admission_queue.size() < m_admission_cap) {
            m_admission_queue.push_back(
                AdmissionWork{ev.body.fetch_id, ev.body.tx, ev.peer, m_tip});
            queued = true;
        }
    }
    if (!queued) {
        ++m_counters.admission_queue_full;
        AbsentFailed(ev.body.fetch_id, /*give_up=*/true);
        return;
    }
    member.waiting_body = ev.body.tx;
    member.waiting_donor = ev.peer;
    // Validation always reports back, so no deadline runs meanwhile.
    member.deadline = 0;
    m_admission_cv.notify_one();
}

void SnowstormHost::HandleAbsentVerdict(EvAdmissionDone &ev) {
    const auto by_fetch{m_absent_by_fetch.find(ev.fetch_id)};
    if (by_fetch == m_absent_by_fetch.end()) {
        ++m_counters.admission_late;
        return;
    }
    switch (ev.verdict) {
        case AdmissionVerdict::ADMITTED:
        case AdmissionVerdict::HELD:
            // The journal reports the admission, which fills the overlays.
            m_absent_by_fetch.erase(by_fetch);
            return;
        case AdmissionVerdict::WAIT_FOR_PARENT: {
            // A chained burst freezes parents and children together, and their
            // bodies come in any order. A child whose missing parent is an
            // absent member still being fetched waits for it.
            const ss::TxKey key{by_fetch->second};
            m_absent_by_fetch.erase(by_fetch);
            AbsentMember &member{m_absent.at(key)};
            member.fetch_id = 0;
            member.asked = -1;
            if (WaitForAbsentParents(key)) return;
            GiveUpAbsent(key);
            return;
        }
        case AdmissionVerdict::INVALID:
            // As for any body this host asked for.
            ++m_counters.penalized;
            m_peerman.DiscouragePeer(m_absent.at(by_fetch->second).asked,
                                     "snowstorm-invalid-body");
            break;
        default:
            break;
    }
    // Invalid, or refused again by this node's own policy: absent until the tip.
    AbsentFailed(ev.fetch_id, /*give_up=*/true);
}

void SnowstormHost::FillAbsent(const ss::TxKey &key, const ShadowEntry &entry) {
    AbsentMember &member{m_absent.at(key)};
    member.filled = true;
    member.waiting_body.reset();
    member.waiting_on.clear();
    // Members waiting for this one can be admitted now.
    AbsentParentIn(key.txid);
    if (member.fetch_id != 0) {
        m_absent_by_fetch.erase(member.fetch_id);
        member.fetch_id = 0;
        member.deadline = 0;
    }
    const CTransactionRef &tx{entry.tx};
    // Layers are immutable once published, so the one with the member and
    // every later one are copied, with the body in its place.
    std::vector<std::shared_ptr<const SnowstormFrozenLayer>> chain;
    for (auto layer{m_frozen_head}; layer; layer = layer->Prev()) chain.push_back(layer);
    std::reverse(chain.begin(), chain.end());
    size_t from{chain.size()};
    for (size_t i{0}; i < chain.size(); ++i) {
        if (chain[i]->absent > 0 && chain[i]->absent_keys.count({key.txid, key.tx_hash})) {
            from = i;
            break;
        }
    }
    if (from == chain.size()) return;
    std::shared_ptr<const SnowstormFrozenLayer> prev{from ? chain[from - 1] : nullptr};
    for (size_t i{from}; i < chain.size(); ++i) {
        auto copy{std::make_shared<SnowstormFrozenLayer>()};
        copy->prev = prev;
        copy->epoch = chain[i]->epoch;
        copy->overlay_root = chain[i]->overlay_root;
        copy->prefix_root = chain[i]->prefix_root;
        copy->batch = chain[i]->batch;
        copy->absent = chain[i]->absent;
        copy->absent_keys = chain[i]->absent_keys;
        if (i == from) {
            const auto at{std::lower_bound(
                copy->batch.begin(), copy->batch.end(), tx,
                [](const CTransactionRef &a, const CTransactionRef &b) {
                    return std::make_pair(a->GetId(), a->GetHash()) <
                           std::make_pair(b->GetId(), b->GetHash());
                })};
            copy->batch.insert(at, tx);
            copy->absent_keys.erase({key.txid, key.tx_hash});
            --copy->absent;
        }
        copy->cumulative_size = (prev ? prev->cumulative_size : 0) + copy->batch.size();
        copy->complete = copy->absent == 0 && (!prev || prev->complete);
        prev = std::move(copy);
    }
    ++m_counters.absent_filled;
    m_retained.emplace(snowstorm::short_id({m_keys.k0, m_keys.k1}, key.tx_hash), tx);
    {
        StdLockGuard frozen_lock(m_frozen_mutex);
        const auto frozen_key{SnowstormHolding::KeyOf(*tx)};
        m_frozen_keys.insert(frozen_key);
        m_hold_evictable.erase(frozen_key);
        for (const CTxIn &in : tx->vin) {
            if (in.nFlags != 3) m_frozen_spends.emplace(in.prevout, frozen_key);
        }
        if (entry.held) m_frozen_outside_mempool = true;
    }
    const auto frozen_before{std::exchange(m_frozen_head, std::move(prev))};
    SetFrozenView(m_tip, m_tip_height, m_frozen_head);
    NotifyFrozenSet(frozen_before);
    // Its losers are dropped from the mempool now that its inputs are known.
    if (entry.held) {
        ++m_loser_jobs;
        if (!PushJob(JobDropLoser{m_tip, m_tip_generation.load(), {tx}, {}, 0, {}})) {
            ++m_loser_jobs_lost;
            m_loser_job_lost.store(true);
        }
    }
}

void SnowstormHost::HandleHeldEvictable(const ss::HeldEvictable &action) {
    const auto it{m_shadow.find(action.key)};
    if (it == m_shadow.end() || it->second.entry_id != action.incarnation) return;
    if (!it->second.held) {
        // A mempool body's room moves to holding, under the mempool lock the
        // owner doesn't take for work, so on the job thread; its descendants'
        // in steps.
        ++m_room_visits;
        {
            StdLockGuard frozen_lock(m_frozen_mutex);
            m_withdrawn.erase(SnowstormHolding::KeyOf(*it->second.tx));
        }
        if (!PushJob(JobMoveRoom{m_tip, m_tip_generation.load(),
                                 SnowstormHolding::KeyOf(*it->second.tx), action.incarnation, {},
                                 false})) {
            // Its room stays with the mempool part until the tip.
            ++m_room_visits_lost;
        }
        return;
    }
    // A held body evicted first is room for a body waiting or refused for it.
    EvictableRoom();
    StdLockGuard frozen_lock(m_frozen_mutex);
    m_hold_evictable[SnowstormHolding::KeyOf(*it->second.tx)] = action.incarnation;
}

void SnowstormHost::HandleHeldEvictableWithdrawn(const ss::HeldEvictableWithdrawn &action,
                                                 Withdrawals &pending) {
    // A body the host no longer tracks, or another incarnation, was never
    // named by this, and a drop has already ended what it had.
    const auto it{m_shadow.find(action.key)};
    if (it == m_shadow.end() || it->second.entry_id != action.incarnation) return;
    ++m_room_withdrawals;
    const auto key{SnowstormHolding::KeyOf(*it->second.tx)};
    StdLockGuard frozen_lock(m_frozen_mutex);
    ++m_naming_epoch;
    if (!it->second.held) {
        // Out of first place at once; its record ends on the job thread, as a
        // drop would end it, so the drop's own end finds nothing.
        const uint64_t token{++m_withdrawal_tokens};
        m_withdrawn[key] = token;
        pending.emplace_back(key, token);
        return;
    }
    if (auto named{m_hold_evictable.find(key)};
        named != m_hold_evictable.end() && named->second == action.incarnation) {
        m_hold_evictable.erase(named);
    }
}

void SnowstormHost::ReturnWithdrawn(Withdrawals &pending) {
    if (pending.empty()) return;
    const size_t count{pending.size()};
    // A lost job leaves the bodies out of first place, and their room moved
    // until a drop or the tip.
    if (!PushJob(JobReturnRoom{m_tip, m_tip_generation.load(), std::move(pending)})) {
        m_room_withdrawals_lost += count;
    }
    pending.clear();
}

void SnowstormHost::HandleMisbehavior(const ss::PeerMisbehaved &action) {
    ++m_counters.misbehaved;
    // Of what the core reports, only the framing faults are penalized. A body the
    // peer holds and we don't accept can come from different policy or an honest
    // race, and the spec leaves the penalty to the host. CompleteVerdict handles
    // the one that can't.
    switch (action.reason) {
        case ss::Misbehavior::malformed_message:
        case ss::Misbehavior::oversize_or_limit:
        case ss::Misbehavior::count_overflow:
            ++m_counters.penalized;
            m_peerman.DiscouragePeer(NodeId(action.peer) - 1, "snowstorm-protocol");
            break;
        default:
            break;
    }
}

void SnowstormHost::Handle(EvInfo &ev) {
    ev.reply->set_value(BuildInfo());
}

void SnowstormHost::SendFrame(NodeId peer, std::string_view type,
                              std::vector<uint8_t> bytes) {
    auto it{m_peers.find(peer)};
    if (it == m_peers.end()) return;
    PeerState &state{it->second};
    ++m_counters.frames_sent;
    m_counters.bytes_sent += bytes.size();
    if (type == SNOWSTORM_MSG_CORE) CountWire(m_diag.sent, bytes);
    CSerializedNetMsg msg;
    msg.m_type = std::string{type};
    msg.data = std::move(bytes);
    if (state.outbox.empty() && TryPush(peer, msg)) return;
    if (state.outbox_bytes + msg.data.size() > MAX_PEER_OUTBOX_BYTES) {
        ++m_counters.outbox_drops;
        return;
    }
    state.outbox_bytes += msg.data.size();
    state.outbox.push_back(std::move(msg));
}

bool SnowstormHost::TryPush(NodeId peer, CSerializedNetMsg &msg) {
    bool pushed{false};
    m_connman.ForNode(peer, [&](CNode *node) {
        if (node->fDisconnect || node->fPauseSend) return false;
        m_connman.PushMessage(node, std::move(msg));
        pushed = true;
        return true;
    });
    return pushed;
}

void SnowstormHost::FlushOutboxes() {
    for (auto &[id, state] : m_peers) {
        while (!state.outbox.empty()) {
            const size_t size{state.outbox.front().data.size()};
            if (!TryPush(id, state.outbox.front())) break;
            state.outbox_bytes -= size;
            state.outbox.pop_front();
        }
    }
}

// ---------------------------------------------------------------------------
// Workers. Each holds no Snowstorm lock while it works, and reports through the
// inbox.

void SnowstormHost::EndHeldBeforeAdmission(const CTransactionRef &tx) {
    AssertLockHeld(m_mempool.cs);
    const auto key{SnowstormHolding::KeyOf(*tx)};
    const auto body{m_holding->Remove(key)};
    if (body) {
        m_journal->OnHeldRemoved(body->tx, body->entry_id, MemPoolRemovalReason::MANUAL);
        NoteRoom();
    }
}

void SnowstormHost::OnMempoolBodyLeft(const CTransactionRef &tx, MemPoolRemovalReason why) {
    AssertLockHeld(m_mempool.cs);
    const auto key{SnowstormHolding::KeyOf(*tx)};
    // A moved body's room stays holding's until its record returns; it only
    // stops being in use. A loser replaced in place leaves its entry id to its
    // winner, so the record, by TxId and entry id, stays in use for it: one
    // move per incarnation, across the replacement.
    const bool replaced{m_relinking && *m_relinking == key};
    if (const auto live{m_moved_live.find(tx->GetId())};
        !replaced && live != m_moved_live.end()) {
        auto &moved{m_moved.at({live->first, live->second})};
        moved.present = false;
        m_room_present -= moved.bytes;
        m_moved_live.erase(live);
        PublishRoom();
    }
    // A live body that leaves other than for a block takes its held
    // descendants: their inputs no longer resolve, and their ancestry sets
    // would keep a member gone from the pool, whose conflicts no lookup could
    // find (§1.5 item 11, each member that left is redone). For a block, the
    // tip that follows clears the holding set.
    std::vector<SnowstormHolding::Key> held;
    if (replaced) {
        // Replaced by its variant: the descendants are relinked to it.
        m_variant_held_kept += m_holding->HeldDescendantsOf(key).size();
    } else if (why != MemPoolRemovalReason::BLOCK) {
        held = m_holding->HeldDescendantsOf(key);
        // A winner trimmed as it moves in is held again by the drop step.
        if (m_moving_in && m_moving_in->key == key) {
            m_moving_in->held_descendants = std::move(held);
            held.clear();
        }
    }
    const std::set<SnowstormHolding::Key> kept{FrozenHeldKept(held)};
    for (auto it{held.rbegin()}; it != held.rend(); ++it) {
        if (kept.count(*it)) continue;
        if (const auto body{m_holding->Remove(*it)}) {
            ++m_held_with_mempool_ancestor;
            m_journal->OnHeldRemoved(body->tx, body->entry_id, why);
        }
    }
    // A fall in the mempool part's use is room holding may borrow, and so is
    // what its held descendants used.
    NoteRoom(tx->GetTotalSize());
}

void SnowstormHost::OnMempoolCleared() {
    AssertLockHeld(m_mempool.cs);
    // Moved bodies leave with the rest; their records stay to the tip.
    for (const auto &[txid, incarnation] : m_moved_live) {
        m_moved.at({txid, incarnation}).present = false;
    }
    m_moved_live.clear();
    m_room_present = 0;
    PublishRoom();
    // The live pool is still there, about to go. A held body linked to a live
    // parent leaves with it, with its held descendants, as when that parent
    // leaves alone.
    std::set<SnowstormHolding::Key> leaving;
    const auto ordered{m_mempool.HeldOrdered()};
    for (const auto *entry : ordered) {
        for (const auto &parent : entry->parents) {
            if (m_mempool.FindHeld(parent)) continue;
            for (const auto &key : m_holding->HeldDescendantsOf(parent)) leaving.insert(key);
        }
    }
    if (leaving.empty()) return;
    std::vector<SnowstormHolding::Key> held;
    for (const auto *entry : ordered) {
        const auto key{SnowstormHolding::KeyOf(*entry->tx)};
        if (leaving.count(key)) held.push_back(key);
    }
    const std::set<SnowstormHolding::Key> kept{FrozenHeldKept(held)};
    for (auto it{held.rbegin()}; it != held.rend(); ++it) {
        if (kept.count(*it)) continue;
        if (const auto body{m_holding->Remove(*it)}) {
            ++m_held_with_mempool_ancestor;
            m_journal->OnHeldRemoved(body->tx, body->entry_id, MemPoolRemovalReason::MANUAL);
        }
    }
}

std::set<SnowstormHolding::Key>
SnowstormHost::FrozenHeldKept(const std::vector<SnowstormHolding::Key> &held) {
    AssertLockHeld(m_mempool.cs);
    // A frozen held body stays, and so do its held ancestors: it has to stay
    // in some pool until the tip. Trimming and expiry spare its mempool
    // ancestors, so this is only a backstop. Up the links from each, so the
    // order of `held` doesn't matter.
    std::set<SnowstormHolding::Key> kept;
    if (held.empty()) return kept;
    std::vector<SnowstormHolding::Key> work;
    {
        StdLockGuard frozen_lock(m_frozen_mutex);
        for (const auto &key : held) {
            if (m_frozen_keys.count(key)) work.push_back(key);
        }
    }
    while (!work.empty()) {
        const SnowstormHolding::Key key{work.back()};
        work.pop_back();
        if (!kept.insert(key).second) continue;
        if (const auto node{m_holding->FindInPool(key)}) {
            for (const auto &parent : node->parents) {
                if (!kept.count(parent) && m_holding->Find(parent)) work.push_back(parent);
            }
        }
    }
    m_frozen_held_kept += kept.size();
    return kept;
}

void SnowstormHost::ClearHoldingForTip() {
    AssertLockHeld(m_mempool.cs);
    // Every room record ends by the tip, and holding is emptied with it.
    m_room_records.clear();
    m_room_by_outpoint.clear();
    m_moved.clear();
    m_moved_live.clear();
    m_room_moved = 0;
    m_room_present = 0;
    m_room_grace = 0;
    m_exempt_over = 0;
    m_exempt_over_view.store(0);
    PublishRoom();
    for (const auto &body : m_holding->ClearForTip()) {
        m_journal->OnHeldRemoved(body.tx, body.entry_id, MemPoolRemovalReason::REORG);
    }
    m_hold_progress.store(0);
}

std::optional<SnowstormInterface::HeldForTemplate>
SnowstormHost::FindHeld(const CTransaction &tx) const {
    AssertLockHeld(m_mempool.cs);
    const auto *body{m_holding->Find(SnowstormHolding::KeyOf(tx))};
    if (!body) return std::nullopt;
    return HeldForTemplate{body->entry->fee, body->entry->sig_checks};
}

bool SnowstormHost::IsHeldTxId(const TxId &txid) const {
    AssertLockHeld(m_mempool.cs);
    return m_holding->FindByTxId(txid) != nullptr;
}

bool SnowstormHost::RestrictsOrdinarySelection(const BlockHash &tip) const {
    StdLockGuard frozen_lock(m_frozen_mutex);
    return m_frozen_outside_mempool && m_frozen_tip == tip;
}

bool SnowstormHost::SpendsFrozenInput(const CTransaction &tx) const {
    StdLockGuard frozen_lock(m_frozen_mutex);
    return SpendsFrozenInputLocked(tx);
}

bool SnowstormHost::SpendsFrozenInputLocked(const CTransaction &tx) const {
    const auto key{SnowstormHolding::KeyOf(tx)};
    for (const CTxIn &in : tx.vin) {
        if (in.nFlags == 3) continue;
        auto frozen{m_frozen_spends.find(in.prevout)};
        if (frozen != m_frozen_spends.end() && !(frozen->second == key)) return true;
    }
    return false;
}

std::vector<COutPoint> SnowstormHost::SharedWithTracked(const CTransaction &tx) const {
    AssertLockHeld(m_mempool.cs);
    std::vector<COutPoint> shared;
    const auto self{SnowstormHolding::KeyOf(tx)};
    for (const CTxIn &in : tx.vin) {
        if (in.nFlags == 3) continue;
        if (m_holding->SpentByOther(in.prevout, self)) shared.push_back(in.prevout);
    }
    return shared;
}

namespace {
//! Holding's own share of the pool's memory, and the live pool's
size_t HoldingShare(size_t max_size) { return max_size / 8; }
size_t Less(size_t a, size_t b) { return a > b ? a - b : 0; }
} // namespace

bool SnowstormHost::MakeStepRoom(SnowstormHolding::Progress &progress,
                                 const SnowstormHolding::Key &key,
                                 const std::function<size_t()> &limit) {
    AssertLockHeld(m_mempool.cs);
    // What the core voted out goes first, held or in the mempool part.
    EvictNamedMempool(0, limit, progress.set ? &*progress.set : nullptr);
    if (HoldingUsage() <= limit()) return true;
    const auto named{m_holding->PlanShrink(
        Less(limit(), m_room_present),
        [&](const SnowstormHolding::Key &candidate) {
            StdLockGuard frozen_lock(m_frozen_mutex);
            return m_frozen_keys.count(candidate) != 0;
        },
        [&](const SnowstormHolding::Key &candidate, uint64_t incarnation)
            NO_THREAD_SAFETY_ANALYSIS { return EvictableFirst(candidate, incarnation); },
        /*by_fee_rate=*/false)};
    for (const auto &out : named) {
        if (const auto body{m_holding->Remove(out)}) {
            ++m_hold_evictions;
            m_journal->OnHeldRemoved(body->tx, body->entry_id, MemPoolRemovalReason::SIZELIMIT);
        }
    }
    const size_t over{Less(HoldingUsage(), limit())};
    if (over == 0) return true;
    // Then kept progress, by this body's credit, and only if that is enough.
    SnowstormHolding::ProgressCredit credit{SnowstormHolding::CreditOf(progress), key, {}, 0};
    if (m_holding->PlanProgressEvictions(credit, over) < over) return false;
    for (const auto &other : credit.evict) {
        m_holding->EndProgress(other);
        ++m_progress_evicted;
    }
    progress.spent += credit.spent;
    return HoldingUsage() <= limit();
}

bool SnowstormHost::EvictableFirst(const SnowstormHolding::Key &key, uint64_t incarnation,
                                   bool named_too) const {
    AssertLockHeld(m_mempool.cs);
    const auto *body{m_holding->Find(key)};
    StdLockGuard frozen_lock(m_frozen_mutex);
    if (auto named{m_hold_evictable.find(key)};
        named_too && named != m_hold_evictable.end() && named->second == incarnation) {
        return true;
    }
    // A held loser of a frozen batch: it can never be mined or move in.
    return body && SpendsFrozenInputLocked(*body->entry->tx);
}

void SnowstormHost::EvictNamedMempool(size_t usage, const std::function<size_t()> &limit,
                                      const SnowstormHolding::Ancestry *protect) {
    AssertLockHeld(m_mempool.cs);
    std::vector<SnowstormHolding::Key> named;
    named.reserve(m_room_records.size());
    for (const auto &[key, _] : m_room_records) named.push_back(key);
    std::optional<std::set<SnowstormHolding::Key>> exempt;
    for (const auto &key : named) {
        if (HoldingUsage() + usage <= limit() || m_room_present == 0) break;
        if (protect && m_holding->InSet(*protect, key)) continue;
        // Withdrawn, with its record still to end: no longer first.
        if ([&] {
                StdLockGuard frozen_lock(m_frozen_mutex);
                return m_withdrawn.count(key) != 0;
            }()) {
            continue;
        }
        const auto entry{m_mempool.GetIter(key.txid)};
        if (!entry || (**entry)->GetTx().GetHash() != key.hash) continue;
        // A frozen descendant, held or in the mempool part, stays, and so its
        // ancestors do.
        if (!exempt) exempt = ExemptKeys();
        if (exempt->count(key)) continue;
        const size_t before{m_mempool.DynamicMemoryUsage()};
        const CTransactionRef tx{(**entry)->GetSharedTx()};
        m_mempool.removeRecursive(*tx, MemPoolRemovalReason::SIZELIMIT);
        ++m_named_mempool_evicted;
        m_named_mempool_evicted_bytes += Less(before, m_mempool.DynamicMemoryUsage());
    }
}

size_t SnowstormHost::HoldingRoom(size_t max_size) const {
    AssertLockHeld(m_mempool.cs);
    return Less(std::min(max_size, HoldingShare(max_size) + m_room_moved), m_exempt_over);
}

int64_t SnowstormHost::RoomFree(size_t leaving) const {
    AssertLockHeld(m_mempool.cs);
    // The hook runs as the body leaves, still counted in the mempool's use.
    const size_t max_size{size_t(std::max<int64_t>(0, m_mempool.m_opts.max_size_bytes))};
    const size_t mempool_after{Less(m_mempool.DynamicMemoryUsage(), leaving)};
    const size_t limit{
        std::max(HoldingRoom(max_size), Less(max_size, Less(mempool_after, m_room_present)))};
    return int64_t(limit) - int64_t(HoldingUsage());
}

void SnowstormHost::NoteRoom(size_t leaving) {
    AssertLockHeld(m_mempool.cs);
    // A room event only when it fits someone: a waiter once holding is back
    // within its limit, a refusal once the room is the smallest need refused.
    const bool waiting{m_space_waiting.load() > 0};
    const size_t refused{m_refused_need.load()};
    if (!waiting && refused == NO_NEED) return;
    const int64_t free{RoomFree(leaving)};
    if ((waiting && free >= 0) ||
        (refused != NO_NEED && free >= int64_t(std::min<size_t>(refused, INT64_MAX)))) {
        m_room_free.store(free);
        m_room_event.store(true);
    }
}

void SnowstormHost::UpdateExemptOver(size_t max_size, size_t usage) {
    AssertLockHeld(m_mempool.cs);
    // Against the share before this lending, so the two don't chase each other.
    const size_t kept{std::min(max_size, std::min(max_size, HoldingShare(max_size) + m_room_moved) +
                                             m_room_grace)};
    const size_t share{Less(max_size, kept)};
    size_t over{0};
    const size_t own_usage{Less(usage, m_room_present)};
    const bool frozen{[&] {
        StdLockGuard frozen_lock(m_frozen_mutex);
        return !m_frozen_keys.empty();
    }()};
    if (own_usage > share && frozen) {
        // Past its share, what no trim can take: the exempt entries, with
        // their part of the pool's overhead. They are found from the frozen
        // bodies up their links, not by a walk of the pool, and with nothing
        // frozen nothing is exempt.
        const auto exempt{ExemptKeys()};
        ++m_exempt_scans;
        size_t exempt_inner{0};
        for (const auto &key : exempt) {
            const auto entry{m_mempool.GetIter(key.txid)};
            if (entry && (**entry)->GetTx().GetHash() == key.hash) {
                exempt_inner += (**entry)->DynamicMemoryUsage();
            }
        }
        const size_t inner{m_mempool.InnerUsage()};
        const size_t untrimmable{
            inner == 0 ? 0
                       : size_t(std::min<long double>(
                             usage, static_cast<long double>(exempt_inner) * usage / inner))};
        over = Less(untrimmable, share);
    }
    if (over != 0 && m_exempt_over == 0) {
        // Each trim that stops on them raises the mempool's minimum fee, which
        // stays raised until frozen bodies leave at the tip.
        ++m_exempt_over_rises;
        LogPrintf("snowstorm: frozen bodies hold %u bytes past the mempool's share until the "
                  "tip; its minimum fee rises with each trim\n",
                  over);
    }
    if (over != m_exempt_over) {
        m_exempt_over = over;
        m_exempt_over_view.store(over);
    }
}

size_t SnowstormHost::HoldingKept(size_t max_size) const {
    AssertLockHeld(m_mempool.cs);
    return std::min(max_size, HoldingRoom(max_size) + m_room_grace);
}

size_t SnowstormHost::HoldingUsage() const {
    AssertLockHeld(m_mempool.cs);
    return m_holding->Usage() + m_room_present;
}

void SnowstormHost::SettleGrace(size_t max_size) {
    AssertLockHeld(m_mempool.cs);
    // Grace covers only what holding still uses beyond its room.
    const size_t over{Less(HoldingUsage(), HoldingRoom(max_size))};
    if (m_room_grace > over) {
        m_room_grace = over;
        PublishRoom();
    }
}

void SnowstormHost::PublishRoom() {
    AssertLockHeld(m_mempool.cs);
    m_room_moved_view.store(m_room_moved);
    m_room_present_view.store(m_room_present);
    m_room_grace_view.store(m_room_grace);
}

std::set<SnowstormHolding::Key> SnowstormHost::ExemptKeys() const {
    AssertLockHeld(m_mempool.cs);
    std::vector<SnowstormHolding::Key> work;
    {
        StdLockGuard frozen_lock(m_frozen_mutex);
        work.assign(m_frozen_keys.begin(), m_frozen_keys.end());
    }
    // A held frozen child is linked to its parent TxId's variant in the pool,
    // which may be a loser: a variant of a frozen body that isn't that body
    // isn't exempt for the child's sake. The child, held, doesn't go with it.
    // In the mempool the child does, so there the link keeps its parent.
    std::set<TxId> frozen_txids;
    for (const auto &key : work) frozen_txids.insert(key.txid);
    const std::set<SnowstormHolding::Key> frozen(work.begin(), work.end());
    // Up the pool's links from each: exact keys, so a loser a winner
    // replaced isn't exempt for its winner's sake. At most the pool's size.
    std::set<SnowstormHolding::Key> exempt;
    while (!work.empty()) {
        const SnowstormHolding::Key key{work.back()};
        work.pop_back();
        if (!exempt.insert(key).second) continue;
        if (const auto node{m_holding->FindInPool(key)}) {
            for (const auto &parent : node->parents) {
                if (exempt.count(parent)) continue;
                if (node->held && frozen_txids.count(parent.txid) && !frozen.count(parent)) {
                    continue;
                }
                work.push_back(parent);
            }
        }
    }
    return exempt;
}

std::function<bool(const TxId &)> SnowstormHost::TrimKeep() NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    // Built on the first question, once a pass, and only if one is asked.
    auto exempt{std::make_shared<std::optional<std::set<SnowstormHolding::Key>>>()};
    return [this, exempt](const TxId &txid) NO_THREAD_SAFETY_ANALYSIS {
        if (!*exempt) *exempt = ExemptKeys();
        const auto entry{m_mempool.GetIter(txid)};
        return entry && (*exempt)->count(SnowstormHolding::KeyOf((**entry)->GetTx())) != 0;
    };
}

size_t SnowstormHost::SizeLimitNow(size_t max_size) const NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    // The live pool's own share is 7/8 less the room moved to holding, and
    // its use excludes the moved bodies it still keeps: evicting them gains it
    // nothing. The limit is on the mempool's whole use, so they're added back.
    const size_t own{Less(max_size, HoldingKept(max_size))};
    return std::max(own, Less(max_size, HoldingUsage())) + m_room_present;
}

size_t SnowstormHost::HeldRecordUsage() const NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    // Holding's usage less the held set's, which the mempool reports itself.
    return Less(m_holding->Usage(), m_mempool.HeldUsage());
}

size_t SnowstormHost::SizeLimit(size_t max_size, size_t usage) NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    // Holding gives back what it borrowed of the live pool's share, never
    // its own share and never a frozen body: bodies the core named first, then
    // the lowest fee rate, each with its held descendants. Exempt bodies past
    // the mempool part's share hold room of holding's until the tip.
    UpdateExemptOver(max_size, usage);
    SettleGrace(max_size);
    const size_t holding_limit{
        std::max(HoldingKept(max_size), Less(max_size, Less(usage, m_room_present)))};
    if (HoldingUsage() > holding_limit) {
        const auto plan{m_holding->PlanShrink(
            Less(holding_limit, m_room_present),
            [&](const SnowstormHolding::Key &candidate) {
                StdLockGuard frozen_lock(m_frozen_mutex);
                return m_frozen_keys.count(candidate) != 0;
            },
            [&](const SnowstormHolding::Key &candidate, uint64_t incarnation)
                NO_THREAD_SAFETY_ANALYSIS { return EvictableFirst(candidate, incarnation); })};
        for (const auto &key : plan) {
            if (const auto body{m_holding->Remove(key)}) {
                ++m_held_reclaimed;
                m_journal->OnHeldRemoved(body->tx, body->entry_id, MemPoolRemovalReason::SIZELIMIT);
            }
        }
    }
    return SizeLimitNow(max_size);
}

std::set<TxId> SnowstormHost::PoolConflictsOf(const CTransaction &tx) const {
    AssertLockHeld(m_mempool.cs);
    const auto self{SnowstormHolding::KeyOf(tx)};
    std::set<TxId> conflicts;
    for (const CTxIn &in : tx.vin) {
        if (in.nFlags == 3) continue;
        if (const auto spenders{m_holding->SpendersOf(in.prevout)}) {
            for (const auto &spender : *spenders) {
                if (!(spender.key == self)) conflicts.insert(spender.key.txid);
            }
        }
    }
    if (const auto variants{m_holding->Variants(tx.GetId())}) {
        for (const auto &variant : *variants) {
            if (variant.tx->GetHash() != tx.GetHash()) conflicts.insert(tx.GetId());
        }
    }
    return conflicts;
}

SnowstormHost::Entry SnowstormHost::EntryFor(const CTransaction &tx) const {
    AssertLockHeld(m_mempool.cs);
    const auto node{m_holding->FindInPool(SnowstormHolding::KeyOf(tx))};
    if (node && !node->held) return Entry::IN_MEMPOOL;
    const bool candidate{!PoolConflictsOf(tx).empty() || !m_holding->HeldParents(tx).empty()};
    if (candidate) return node ? Entry::HELD : Entry::HOLDING;
    // A held body whose conflict has left moves to the live pool this way.
    return Entry::ORDINARY;
}

AdmissionVerdict SnowstormHost::AdmitOrdinarily(const CTransactionRef &tx) {
    AssertLockHeld(cs_main);
    const MempoolAcceptResult result{m_chainman.ProcessTransaction(tx)};
    if (result.m_result_type != MempoolAcceptResult::ResultType::INVALID) {
        return AdmissionVerdict::ADMITTED;
    }
    bool same_body{false};
    {
        LOCK(m_mempool.cs);
        auto it{m_mempool.mapTx.find(tx->GetId())};
        same_body = it != m_mempool.mapTx.end() && (*it)->GetTx().GetHash() == tx->GetHash();
    }
    return snowstorm_policy::ClassifyFailure(result.m_state.GetResult(),
                                             result.m_state.GetRejectReason(), same_body);
}

AdmissionVerdict SnowstormHost::TryHold(NodeId donor, const CTransactionRef &tx,
                                        const BlockHash &token_tip,
                                        std::vector<ss::OutPointKey> &listed,
                                        bool &from_size, BudgetLimit &budget,
                                        bool &convert, bool &more) {
    budget = BudgetLimit{};
    convert = false;
    more = false;
    budget.donor = donor;
    AssertLockHeld(cs_main);
    LOCK(m_mempool.cs);
    SnowstormHolding &holding{*m_holding};
    const auto key{SnowstormHolding::KeyOf(*tx)};
    // Progress ending, or a walk set or set node freed, is room for holding.
    const size_t usage_before{HoldingUsage()};
    const auto note_room{[&]() EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
        if (HoldingUsage() < usage_before) NoteRoom();
    }};
    struct AtExit {
        std::function<void()> run;
        ~AtExit() { run(); }
    } at_exit{[&]() NO_THREAD_SAFETY_ANALYSIS { note_room(); }};
    // Commit, and every step, is for the tip its token was issued for. After a
    // tip change the progress goes, and the owner answers the token as at any
    // tip change, ignoring this.
    if (m_chainman.ActiveTip()->GetBlockHash() != token_tip) {
        holding.EndProgress(key);
        budget.scope = HoldScope::NODE;
        return AdmissionVerdict::REFUSED_HOLD_BUDGET;
    }
    // It may have entered the pool since the last step. Live, it was admitted,
    // and holding it too would put one key twice in the pool.
    if (const auto node{holding.FindInPool(key)}) {
        return node->held ? AdmissionVerdict::HELD : AdmissionVerdict::ADMITTED;
    }
    // The core takes no body over its limit, so neither does the set.
    if (tx->vin.size() > m_max_body_inputs) return AdmissionVerdict::REFUSED_RESOURCE;

    const std::set<TxId> conflicts{PoolConflictsOf(*tx)};
    for (const TxId &conflict : conflicts) {
        if (m_mempool.isAvalancheFinalizedPreConsensus(conflict)) {
            return AdmissionVerdict::REFUSED_CONTEXT;
        }
    }
    if (conflicts.empty() && holding.HeldParents(*tx).empty()) {
        // Nothing in the way any more: the conflict left between steps, so it is
        // an ordinary admission after all, at the mempool's own floor.
        convert = true;
        return AdmissionVerdict::REFUSED_CONTEXT;
    }

    // Its ancestry, held and live, must be conflict-free: no outpoint spent by
    // two members, which covers a body displacing one of its own ancestors and a
    // coin spent twice within its ancestry. A walk set built here stays while its
    // progress or a held body uses it.
    // One step of the ancestry's work, paid for before it runs, then the locks
    // are released. Progress is kept between steps and across a wait.
    auto &progress{holding.ProgressFor(tx, uint256{token_tip})};
    const size_t max_size{size_t(std::max<int64_t>(0, m_mempool.m_opts.max_size_bytes))};
    UpdateExemptOver(max_size, m_mempool.DynamicMemoryUsage());
    const auto limit_now{[&]() EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
        return std::max(HoldingRoom(max_size),
                        Less(max_size, Less(m_mempool.DynamicMemoryUsage(), m_room_present)));
    }};
    if (progress.stage != SnowstormHolding::Progress::Stage::DONE) {
        // A step whose walk sets, set nodes or progress overfilled holding makes
        // room before the next, as a new held body does, but by nothing's fee
        // rate: the body's fee isn't validated yet. With no room, it waits.
        SettleGrace(max_size);
        if (HoldingUsage() > limit_now() &&
            !MakeStepRoom(progress, key, limit_now)) {
            budget.scope = HoldScope::NODE;
            budget.room = HoldRoom::SPACE;
            budget.need = Less(HoldingUsage(), limit_now());
            return AdmissionVerdict::WAIT_FOR_BUDGET;
        }
        bool node_short{false};
        int64_t room_at{0};
        const size_t charged{
            holding.ChargeSteps(donor, m_hold_step_size, ClockNow(), &node_short, &room_at)};
        if (charged == 0) {
            budget.scope = node_short ? HoldScope::NODE : HoldScope::DONOR;
            budget.room = HoldRoom::BUCKET;
            budget.room_at = room_at;
            return AdmissionVerdict::WAIT_FOR_BUDGET;
        }
        const size_t used{holding.Advance(progress, charged)};
        // A last lookup can run past the step: it's charged all the same.
        holding.AdjustSteps(donor, int64_t(charged) - int64_t(used));
        progress.tokens += used;
        ++m_hold_steps;
        m_hold_step_units += used;
        if (progress.stage != SnowstormHolding::Progress::Stage::DONE) {
            more = true;
            return AdmissionVerdict::HOLD_CANDIDATE;
        }
    }
    // What the steps read may have changed while the locks were released.
    if (!holding.Revalidate(progress)) {
        more = true;
        return AdmissionVerdict::HOLD_CANDIDATE;
    }
    SnowstormHolding::AncestryResult ancestry{holding.ResultOf(progress)};
    using AncestryStatus = SnowstormHolding::AncestryResult::Status;
    if (ancestry.status == AncestryStatus::CONFLICT) return AdmissionVerdict::REFUSED_CONTEXT;
    // Validation sees the chain, the body's live parents and its held
    // ancestors, and nothing else of the pool. A held parent's outputs count
    // only with the held bodies it spends from; a live parent's spends are the
    // live pool's.
    OutsideMempoolArgs validation;
    for (const auto &parent : ancestry.parents) {
        // A loser read before it was replaced is validated against as its winner.
        const auto node{holding.FindInPool(holding.Canon(parent))};
        if (node && !node->held) validation.ancestors.push_back(node->tx);
    }
    // The held ones come from its ancestry set, already paid for.
    ancestry.set->ForEach(0, ancestry.set->size(),
                          [&](const SnowstormHolding::Key &member)
                              NO_THREAD_SAFETY_ANALYSIS {
        const auto node{holding.FindInPool(holding.Canon(member))};
        if (node && node->held) validation.ancestors.push_back(node->tx);
    });

    bool node_short{false};
    int sig_checks{0};
    validation.sig_checks_out = &sig_checks;
    // What the fee is measured against: the relay fee asked of this
    // transaction, as a rate over its size.
    int64_t floor{0};
    try {
        floor = (V2IndexedRelayFee(*tx, m_chainman.ActiveTip()) / SATOSHI) *
                1000 / int64_t(std::max<size_t>(tx->GetTotalSize(), 1));
    } catch (const std::runtime_error &) {
        // Unpriceable: validation below refuses it before any charge.
    }
    const int64_t now_us{ClockNow()};
    int64_t room_at{0};
    validation.charge_scripts = [&](Amount fee, size_t size)
                                    EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
        return holding.ChargeScripts(donor, fee, size, tx->vin.size(), floor, now_us,
                                     &node_short, &room_at);
    };
    const MempoolAcceptResult result{
        ValidateOutsideMempool(m_chainman.ActiveChainstate(), tx, validation)};
    if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
        if (result.m_state.GetRejectReason() == SCRIPT_CHARGE_REJECT_REASON) {
            if (node_short) budget.scope = HoldScope::NODE;
            budget.room = HoldRoom::BUCKET;
            budget.room_at = room_at;
            return AdmissionVerdict::REFUSED_HOLD_BUDGET;
        }
        const AdmissionVerdict verdict{snowstorm_policy::ClassifyFailure(
            result.m_state.GetResult(), result.m_state.GetRejectReason(), false)};
        return verdict == AdmissionVerdict::HOLD_CANDIDATE
                   ? AdmissionVerdict::REFUSED_CONTEXT
                   : verdict;
    }
    const Amount fee{result.m_base_fees.value_or(Amount::zero())};

    // Only now: a body with a bad signature mustn't be able to mark an outpoint.
    const auto to_keys{[](const std::vector<COutPoint> &outpoints) {
        std::vector<ss::OutPointKey> keys;
        keys.reserve(outpoints.size());
        for (const COutPoint &outpoint : outpoints) {
            keys.push_back(ss::OutPointKey{Bytes32(outpoint.GetTxId()), outpoint.GetN()});
        }
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
        return keys;
    }};
    const std::vector<COutPoint> at_limit{holding.OutpointsAtLimit(*tx)};
    if (!at_limit.empty()) {
        listed = to_keys(at_limit);
        return AdmissionVerdict::REFUSED_HOLD_LIMIT;
    }
    // The holding limits apply only after validation (§1.5 item 11, order).
    if (holding.DonorAtLimit(donor)) {
        budget.room = HoldRoom::DONOR_COUNT;
        return AdmissionVerdict::REFUSED_HOLD_BUDGET;
    }
    // Holding's memory limit for this body: its own share, or more while the
    // live pool leaves room unused. Room the live pool borrowed of holding's
    // share is taken back below, from its lowest fee rate.
    // Its memory once held, at most.
    const size_t usage{SnowstormHolding::UsageOf(*tx)};
    // Room moved to holding by namings counts as holding's, and the moved
    // bodies the live pool still keeps use it.
    SettleGrace(max_size);
    // Mempool bodies the core voted out go first, with their descendants: their
    // room is already holding's. Never one of this body's own ancestors.
    if (HoldingUsage() + usage > limit_now()) {
        EvictNamedMempool(usage, limit_now, ancestry.set ? &*ancestry.set : nullptr);
    }
    const size_t holding_limit{limit_now()};
    // Its own ancestors stay: its ancestry set, already paid for, has them.
    const auto own{[&](const SnowstormHolding::Key &member) NO_THREAD_SAFETY_ANALYSIS {
        return holding.InSet(*ancestry.set, member);
    }};
    // The owner records a freeze under the frozen lock, which needs no
    // consensus lock, so one can come at any time, even between the steps of
    // this one. The last check, the evictions and the insertion are
    // under one hold of it: a freeze is either seen here, with nothing changed,
    // or comes after the body is held, as for any held loser. The journal hears
    // of it all after the lock, still under the mempool lock.
    std::vector<HeldEntry> evicted;
    const SnowstormHolding::Body *held{nullptr};
    // A withdrawal between the plan and the lock may have taken a planned body
    // out of first place, so the plan is made again without the named ones:
    // no withdrawal changes that one.
    for (const bool named : {true, false}) {
        const uint64_t naming{[&] {
            StdLockGuard frozen_lock(m_frozen_mutex);
            return m_naming_epoch;
        }()};
        // Kept progress goes only to more charged work: this body's own steps.
        SnowstormHolding::ProgressCredit credit{SnowstormHolding::CreditOf(progress), key, {}, 0};
        const auto plan{holding.PlanRoom(
            tx->GetTotalSize(), fee, own,
            [&](const SnowstormHolding::Key &candidate) {
                StdLockGuard frozen_lock(m_frozen_mutex);
                return m_frozen_keys.count(candidate) != 0;
            },
            [&](const SnowstormHolding::Key &candidate, uint64_t incarnation)
                NO_THREAD_SAFETY_ANALYSIS {
                return EvictableFirst(candidate, incarnation, named);
            },
            Less(holding_limit, m_room_present), usage, &credit)};
        if (!plan) {
            const std::vector<COutPoint> shared{SharedWithTracked(*tx)};
            // A body sharing nothing could not set a mark, and is no candidate.
            if (shared.empty()) return AdmissionVerdict::REFUSED_RESOURCE;
            listed = to_keys(shared);
            from_size = true;
            budget.need = usage;
            return AdmissionVerdict::REFUSED_HOLD_LIMIT;
        }
        if (m_hold_hook) m_hold_hook(SnowstormHoldPoint::COMMIT);
        StdLockGuard frozen_lock(m_frozen_mutex);
        if (SpendsFrozenInputLocked(*tx)) {
            return AdmissionVerdict::REFUSED_FROZEN_CONFLICT;
        }
        if (named && m_naming_epoch != naming) {
            ++m_plans_redone;
            continue;
        }
        for (const auto &key_out : *plan) {
            if (auto removed{holding.Remove(key_out)}) evicted.push_back(std::move(*removed));
        }
        for (const auto &other : credit.evict) {
            holding.EndProgress(other);
            ++m_progress_evicted;
        }
        progress.spent += credit.spent;
        SnowstormHolding::Body body;
        body.first_donor = donor;
        body.ancestry = std::move(ancestry.set);
        body.walk_refs = std::move(ancestry.walk_refs);
        held = holding.Insert(tx, fee, sig_checks, std::move(body), std::move(ancestry.parents));
        break;
    }
    const uint64_t entry_id{held->entry->entry_id};
    for (const auto &removed : evicted) {
        ++m_hold_evictions;
        m_journal->OnHeldRemoved(removed.tx, removed.entry_id, MemPoolRemovalReason::SIZELIMIT);
    }
    m_journal->OnTxHeld(tx, entry_id, donor);
    // Room the live pool borrowed of holding's share comes back from its
    // lowest fee rate, down to its own share at most, never from the body's
    // own ancestry. The pool was over its budget only under this hold.
    const size_t mempool_limit{SizeLimitNow(max_size)};
    if (m_mempool.DynamicMemoryUsage() > mempool_limit) {
        const auto *own{holding.AncestryOf(key)};
        const size_t before{m_mempool.DynamicMemoryUsage()};
        const auto exempt{TrimKeep()};
        m_mempool.TrimToSize(mempool_limit, nullptr,
                             [&](const TxId &txid) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
            const auto entry{m_mempool.GetIter(txid)};
            return (own && entry &&
                    holding.InSet(*own, SnowstormHolding::KeyOf((**entry)->GetTx()))) ||
                   exempt(txid);
        });
        m_mempool_reclaimed_bytes += Less(before, m_mempool.DynamicMemoryUsage());
    }
    return AdmissionVerdict::HELD;
}

void SnowstormHost::AdmissionThread() {
    while (true) {
        AdmissionWork work;
        {
            WAIT_LOCK(m_admission_mutex, lock);
            while (m_admission_queue.empty() && !m_stop.load()) {
                m_admission_cv.wait(lock);
            }
            if (m_stop.load()) return;
            work = std::move(m_admission_queue.front());
            m_admission_queue.pop_front();
        }
        AdmissionVerdict verdict{AdmissionVerdict::REFUSED_CONTEXT};
        std::vector<ss::OutPointKey> listed;
        bool from_size{false};
        BudgetLimit budget;
        bool hold{false};
        const auto started{std::chrono::steady_clock::now()};
        {
            LOCK(cs_main);
            m_admission_lock_us += uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
                                                std::chrono::steady_clock::now() - started)
                                                .count());
            if (m_chainman.IsInitialBlockDownload()) {
                // The refusal above stands.
            } else if (SpendsFrozenInput(*work.tx)) {
                verdict = AdmissionVerdict::REFUSED_FROZEN_CONFLICT;
            } else {
                // One decision (§1.5 item 11, entry): the map says whether the
                // body is a holding candidate, and nothing is refused first.
                const Entry entry{WITH_LOCK(m_mempool.cs, return EntryFor(*work.tx))};
                switch (entry) {
                    case Entry::IN_MEMPOOL: verdict = AdmissionVerdict::ADMITTED; break;
                    case Entry::HELD: verdict = AdmissionVerdict::HELD; break;
                    case Entry::HOLDING: hold = true; break;
                    case Entry::ORDINARY:
                        verdict = AdmitOrdinarily(work.tx);
                        // A conflict that entered between the lookup and the
                        // admission, by a path not taking cs_main, makes it a
                        // holding candidate after all.
                        hold = verdict == AdmissionVerdict::HOLD_CANDIDATE;
                        break;
                }
            }
        }
        if (hold) {
            // Each step takes the locks afresh, so a long ancestry never holds
            // them back to back (§1.5 item 11, steps).
            bool more{true};
            while (more && !m_stop.load()) {
                // A waiter on the locks gets its turn between steps.
                std::this_thread::yield();
                if (m_hold_hook) m_hold_hook(SnowstormHoldPoint::STEP);
                LOCK(cs_main);
                bool convert{false};
                verdict = TryHold(work.donor, work.tx, work.tip, listed, from_size, budget,
                                  convert, more);
                // The conflict left between steps: the commit makes it an
                // ordinary admission, under this same hold, reported as any
                // ordinary admission's result. A conflict back by then, by a
                // path not taking cs_main, gets the context refusal, so this
                // can't repeat.
                if (convert) {
                    ++m_hold_conversions;
                    verdict = AdmitOrdinarily(work.tx);
                    if (verdict == AdmissionVerdict::HOLD_CANDIDATE) {
                        verdict = AdmissionVerdict::REFUSED_CONTEXT;
                    }
                }
            }
            // Progress is kept until the tip, the body's admission or a refusal
            // that lasts until the tip. A transient answer keeps it, and so does
            // a lack of room, which an eviction or a drop can make.
            LOCK(m_mempool.cs);
            const bool transient{verdict == AdmissionVerdict::REFUSED_HOLD_BUDGET ||
                                 verdict == AdmissionVerdict::WAIT_FOR_BUDGET ||
                                 verdict == AdmissionVerdict::WAIT_FOR_PARENT ||
                                 (verdict == AdmissionVerdict::REFUSED_HOLD_LIMIT && from_size)};
            if (!transient) {
                // Progress ending, and the walk sets and set nodes it frees, is
                // room for holding.
                const size_t before{HoldingUsage()};
                m_holding->EndProgress(SnowstormHolding::KeyOf(*work.tx));
                if (HoldingUsage() < before) NoteRoom();
            }
            m_hold_progress.store(m_holding->ProgressCount());
            m_hold_walk_sets.store(m_holding->WalkSetCount());
            m_rehold_walked.store(m_holding->InsertWalked());
            m_held_ancestor_visits.store(m_holding->AncestorVisits());
        }
        m_admission_busy_us += uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(
                                            std::chrono::steady_clock::now() - started)
                                            .count());
        ++m_admission_count;
        // Below the peer floor, a peer that has only ordinary relay may be behind us.
        if (verdict == AdmissionVerdict::ADMITTED && !ReconcilesExclusively()) {
            m_peerman.RelayTransaction(work.tx->GetId());
        }
        CheckMapIfAsked();
        Push(EvAdmissionDone{work.fetch_id, verdict, std::move(listed), from_size, budget});
    }
}

void SnowstormHost::CheckMapIfAsked() {
    if (!m_check_map) return;
    LOCK(m_mempool.cs);
    if (!m_holding->Consistent()) ++m_map_errors;
}

bool SnowstormHost::RunDropStep(JobDropLoser &job) {
    LOCK(cs_main);
    const CBlockIndex *tip{m_chainman.ActiveTip()};
    // The same tip after a change back to it is another tip's freeze.
    if (!tip || tip->GetBlockHash() != job.tip ||
        job.tip_generation != m_tip_generation.load()) {
        ++m_loser_jobs_stale;
        return true;
    }
    {
        LOCK(m_mempool.cs);
        // Leaves first: descend through the pool's child links, one child at a
        // time, to an entry with no child left, remove it, and come back up. The
        // walk carries over, so a step's work doesn't depend on the cone's size,
        // and each body is revalidated by its incarnation when it's on top.
        size_t removed{0};
        size_t visits{0};
        // A mempool variant of a winner isn't a conflict to remove: it is
        // replaced in place as the winner moves in, and its children stay.
        const auto is_variant{[&](const SnowstormHolding::Key &key) {
            return std::any_of(job.winners.begin(), job.winners.end(),
                               [&](const CTransactionRef &winner) {
                                   return winner->GetId() == key.txid &&
                                          winner->GetHash() != key.hash;
                               });
        }};
        const auto push{[&](const SnowstormHolding::Key &key) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
            const auto node{m_holding->FindInPool(key)};
            if (node && !node->held && !is_variant(key)) {
                job.walk.push_back({key, node->incarnation, std::nullopt});
            }
        }};
        while (removed < LOSER_STEP_LIMIT && visits < LOSER_STEP_VISITS) {
            if (job.walk.empty()) {
                for (const CTransactionRef &winner : job.winners) {
                    if (!m_holding->Find(SnowstormHolding::KeyOf(*winner))) continue;
                    for (const CTxIn &in : winner->vin) {
                        if (in.nFlags == 3) continue;
                        if (const auto spender{m_holding->MempoolSpenderOf(in.prevout)}) {
                            push(*spender);
                        }
                    }
                }
                if (job.walk.empty()) break;
            }
            ++visits;
            auto &frame{job.walk.back()};
            const auto node{m_holding->FindInPool(frame.key)};
            if (!node || node->held || node->incarnation != frame.incarnation) {
                job.walk.pop_back();
                continue;
            }
            // The next child in the mempool part. A held child goes with this
            // body by the removal hook, as any held descendant does.
            auto child{m_holding->ChildAfter(frame.key, frame.last_child)};
            while (child) {
                const auto child_node{m_holding->FindInPool(*child)};
                if (child_node && !child_node->held) break;
                frame.last_child = child;
                child = m_holding->ChildAfter(frame.key, frame.last_child);
                ++visits;
            }
            if (child) {
                frame.last_child = child;
                push(*child);
                continue;
            }
            const auto entry{m_mempool.GetIter(frame.key.txid)};
            if (!entry || (**entry)->GetTx().GetHash() != frame.key.hash) {
                job.walk.pop_back();
                continue;
            }
            // A child that arrived behind the visit, before the last one
            // visited in key order, goes first.
            if (const auto &children{(**entry)->GetMemPoolChildrenConst()}; !children.empty()) {
                push(SnowstormHolding::KeyOf(children.begin()->get()->GetTx()));
                continue;
            }
            const TxId txid{frame.key.txid};
            job.walk.pop_back();
            ReturnRoom(SnowstormHolding::KeyOf((**entry)->GetTx()));
            m_mempool.RemoveStaged({*entry}, MemPoolRemovalReason::CONFLICT);
            m_mempool.ClearPrioritisation(txid);
            ++removed;
            ++m_losers_removed;
        }
        ++m_loser_steps;
        m_loser_step_most.store(std::max<uint64_t>(m_loser_step_most.load(), removed));
        if (removed >= LOSER_STEP_LIMIT || visits >= LOSER_STEP_VISITS) return false;

        // Nothing in the mempool conflicts now. Parents before their children, and
        // a parent moved in leaves its child valid against the mempool.
        if (job.moved == 0) {
            // A loser named and gone before the drop reached it returns too.
            for (const CTransactionRef &winner : job.winners) ReturnRoomOfLosersTo(*winner);
            std::stable_sort(job.winners.begin(), job.winners.end(),
                             [&](const CTransactionRef &a, const CTransactionRef &b)
                                 EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
                                 const auto *held_a{m_holding->Find(SnowstormHolding::KeyOf(*a))};
                                 const auto *held_b{m_holding->Find(SnowstormHolding::KeyOf(*b))};
                                 return (held_a ? held_a->entry->entry_id : 0) <
                                        (held_b ? held_b->entry->entry_id : 0);
                             });
        }
    }
    // Admission can write coins out, so it doesn't run under the mempool lock here
    // any more than it does elsewhere.
    for (size_t step{0}; job.moved < job.winners.size() && step < LOSER_STEP_LIMIT;
         ++step, ++job.moved) {
        const CTransactionRef &winner{job.winners[job.moved]};
        const SnowstormHolding::Key key{SnowstormHolding::KeyOf(*winner)};
        // Copies: moving in evicts the held entry.
        std::optional<SnowstormHolding::Body> held;
        std::optional<HeldEntry> entry;
        {
            LOCK(m_mempool.cs);
            if (const auto *body{m_holding->Find(key)}) {
                held = *body;
                held->entry = nullptr;
                entry = *body->entry;
            }
        }
        if (!held) continue;
        if (ReplaceVariantLocked(winner, *entry)) {
            job.relay.push_back(winner->GetId());
            continue;
        }
        // Entering the mempool ends the held incarnation first, by the journal's
        // hook. If it doesn't enter, it stays held, and mining takes it from there.
        {
            LOCK(m_mempool.cs);
            m_moving_in = MovingIn{key, {}};
        }
        const MempoolAcceptResult result{m_chainman.ProcessTransaction(winner)};
        if (m_hold_hook) m_hold_hook(SnowstormHoldPoint::MOVE_IN);
        LOCK(m_mempool.cs);
        const MovingIn moving{std::move(*m_moving_in)};
        m_moving_in.reset();
        if (result.m_result_type == MempoolAcceptResult::ResultType::VALID &&
            m_mempool.exists(winner->GetId())) {
            ++m_winners_moved;
            job.relay.push_back(winner->GetId());
            continue;
        }
        // A full mempool can trim it straight after adding it, with the held copy
        // already ended. A frozen body has to stay in some pool, and its old slot
        // is free: this thread holds cs_main, which admission needs to take it.
        // Held again, it takes back its held children, which stayed.
        if (m_holding->Find(key) || m_mempool.exists(winner->GetId())) {
            ++m_winners_stay_held;
            continue;
        }
        // Its parents may have moved in meanwhile: it links afresh. Its ancestry
        // set stays: moving in changes no key, an ancestor gone took it with it
        // (checked below), and a replaced one is its substitute. Building the
        // set again would be an uncharged walk of the whole chain.
        const NodeId first_donor{held->first_donor};
        // A frozen body is then in no pool. The journal has had its removal;
        // its held descendants go now, as for any live body that leaves.
        const auto lose{[&](std::atomic<uint64_t> &counter, const char *why)
                            EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
            ++counter;
            LogPrintf("snowstorm: frozen winner %s trimmed as it moved in, and %s: it is in "
                      "no pool\n",
                      winner->GetId().ToString(), why);
            // A frozen one stays, with its held ancestors, as in any removal.
            const auto kept{FrozenHeldKept(moving.held_descendants)};
            for (auto it{moving.held_descendants.rbegin()}; it != moving.held_descendants.rend();
                 ++it) {
                if (kept.count(*it)) continue;
                if (const auto body{m_holding->Remove(*it)}) {
                    ++m_held_with_mempool_ancestor;
                    m_journal->OnHeldRemoved(body->tx, body->entry_id,
                                             MemPoolRemovalReason::SIZELIMIT);
                }
            }
            NoteRoom();
        }};
        // The trim may have taken a live parent with it. Held without one, it
        // could never be mined: each input must still be in the pool or the
        // chain.
        const CCoinsViewCache &chain_coins{m_chainman.ActiveChainstate().CoinsTip()};
        const bool resolves{HaveInputs(
            *winner, [&](const COutPoint &prevout)
                         EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs, cs_main) {
                             return m_holding->Variants(prevout.GetTxId()) ||
                                    chain_coins.HaveCoin(prevout);
                         })};
        if (!resolves) {
            lose(m_winners_lost_parent, "a parent went with it");
            continue;
        }
        // With its ancestry kept, it is held as it was.
        const auto *again{
            m_holding->Insert(entry->tx, entry->fee, entry->sig_checks, std::move(*held))};
        if (!again) {
            lose(m_winners_lost_conflict, "its rebuilt ancestry conflicts");
            continue;
        }
        const uint64_t entry_id{again->entry->entry_id};
        m_journal->OnTxHeld(winner, entry_id, first_donor);
        ++m_winners_trimmed;
        m_rehold_walked.store(m_holding->InsertWalked());
    }
    return job.moved >= job.winners.size();
}

bool SnowstormHost::ReplaceVariantLocked(const CTransactionRef &winner,
                                         const HeldEntry &held) {
    AssertLockHeld(cs_main);
    LOCK(m_mempool.cs);
    const auto variant{m_mempool.get(winner->GetId())};
    if (!variant || variant->GetHash() == winner->GetHash()) return false;
    // It has the loser's TxId, so its inputs, outputs and fee, and was checked
    // against this tip's chain and the loser's parents when it was held. The
    // fee floor is the loser's, which the mempool already took. Its children
    // spend its outputs as they spent the loser's: in the mempool they are
    // linked to it again, and in holding the loser stands for it in sets built
    // before (SnowstormHolding::Substitute).
    const auto loser{SnowstormHolding::KeyOf(*variant)};
    const uint64_t loser_incarnation{(**m_mempool.GetIter(winner->GetId()))->GetEntryId()};
    // Subscribers such as Chronik index the addition by the coins it spends,
    // which are the loser's, read while it is still here.
    std::shared_ptr<const std::vector<Coin>> spent_coins;
    if (m_mempool.m_opts.signals && m_mempool.m_opts.signals->HasSpentCoinsSubscribers()) {
        CCoinsViewMemPool pool_view{&m_chainman.ActiveChainstate().CoinsTip(), m_mempool};
        CCoinsViewCache view{&pool_view};
        if (auto coins{GetSpentCoins(winner, view)}) {
            spent_coins = std::make_shared<const std::vector<Coin>>(std::move(*coins));
        }
    }
    ReturnRoom(loser);
    m_relinking = loser;
    const auto replaced{m_mempool.ReplaceVariant(winner, held.sig_checks,
                                                 m_chainman.ActiveHeight(),
                                                 std::move(spent_coins))};
    m_relinking.reset();
    if (!replaced) return false;
    m_holding->Substitute(loser, loser_incarnation, SnowstormHolding::KeyOf(*winner),
                          (**replaced)->GetEntryId());
    ++m_variants_relinked;
    ++m_winners_moved;
    // The winner can be larger than the loser: the mempool keeps to its limit
    // as after any addition, sparing what's frozen.
    m_mempool.LimitSize(m_chainman.ActiveChainstate().CoinsTip());
    return true;
}

bool SnowstormHost::RunMoveRoomStep(JobMoveRoom &job) {
    LOCK(cs_main);
    const CBlockIndex *tip{m_chainman.ActiveTip()};
    // The same tip after a change back to it is another tip's naming.
    if (!tip || tip->GetBlockHash() != job.tip ||
        job.tip_generation != m_tip_generation.load()) {
        ++m_room_visits_stale;
        return true;
    }
    LOCK(m_mempool.cs);
    ++m_room_steps;
    bool moved{false};
    // Records the entry under this naming, and moves its room unless another
    // naming already has. Returns whether the visit goes below it.
    const auto record_entry{[&](const CTxMemPoolEntry &entry, RoomRecord &record)
                                EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
        const EntryRef ref{entry.GetTx().GetId(), entry.GetEntryId()};
        if (!record.entries.insert(ref).second) return false;
        const auto [it, fresh]{m_moved.try_emplace(ref, MovedEntry{entry.DynamicMemoryUsage(), 0, true})};
        ++it->second.refs;
        if (fresh) {
            m_room_moved += it->second.bytes;
            m_room_present += it->second.bytes;
            m_moved_live[ref.first] = ref.second;
            moved = true;
        }
        return true;
    }};
    if (!job.started) {
        job.started = true;
        // The body's own room moves at once, if it's still the incarnation named.
        const auto entry{m_mempool.GetIter(job.named.txid)};
        if (!entry || (**entry)->GetTx().GetHash() != job.named.hash ||
            (**entry)->GetEntryId() != job.incarnation) {
            return true;
        }
        auto [record, fresh]{m_room_records.try_emplace(job.named)};
        if (fresh) {
            for (const CTxIn &in : (**entry)->GetTx().vin) {
                if (in.nFlags == 3) continue;
                record->second.spent.push_back(in.prevout);
                m_room_by_outpoint.emplace(in.prevout, job.named);
            }
        }
        if (record_entry(***entry, record->second)) {
            job.stack.push_back({job.named, job.incarnation, std::nullopt});
        }
    }
    // A record a drop returned meanwhile takes nothing more.
    const auto record{m_room_records.find(job.named)};
    if (record == m_room_records.end()) job.stack.clear();
    // Down through the pool's child links, one child at a time and after the
    // last one taken, each body revalidated by its incarnation as it comes up
    // again. A child arriving behind the visit keeps its room in the mempool
    // part; the drop takes it with the cone all the same.
    size_t visits{0};
    while (!job.stack.empty() && visits < LOSER_STEP_VISITS) {
        ++visits;
        auto &frame{job.stack.back()};
        const auto entry{m_mempool.GetIter(frame.key.txid)};
        if (!entry || (**entry)->GetTx().GetHash() != frame.key.hash ||
            (**entry)->GetEntryId() != frame.incarnation) {
            job.stack.pop_back();
            continue;
        }
        auto child{m_holding->ChildAfter(frame.key, frame.last_child)};
        std::optional<CTxMemPool::txiter> child_entry;
        while (child) {
            frame.last_child = child;
            child_entry = m_mempool.GetIter(child->txid);
            if (child_entry && (**child_entry)->GetTx().GetHash() == child->hash) break;
            // A held child: its room is holding's already.
            child_entry.reset();
            child = m_holding->ChildAfter(frame.key, frame.last_child);
            ++visits;
        }
        if (!child) {
            job.stack.pop_back();
            continue;
        }
        const SnowstormHolding::Key key{*child};
        if (record_entry(***child_entry, record->second)) {
            job.stack.push_back({key, (**child_entry)->GetEntryId(), std::nullopt});
        }
    }
    if (moved) {
        PublishRoom();
        NoteRoom();
    }
    return job.stack.empty();
}

void SnowstormHost::RunReturnRoom(const JobReturnRoom &job) {
    LOCK(cs_main);
    const CBlockIndex *tip{m_chainman.ActiveTip()};
    // The tip returned every record; one there now is a later naming's.
    if (!tip || tip->GetBlockHash() != job.tip ||
        job.tip_generation != m_tip_generation.load()) {
        m_room_withdrawals_stale += job.named.size();
        return;
    }
    LOCK(m_mempool.cs);
    for (const auto &[key, token] : job.named) {
        ReturnRoom(key);
        StdLockGuard frozen_lock(m_frozen_mutex);
        // Withdrawn again since, or named again: that one's own.
        if (auto withdrawn{m_withdrawn.find(key)};
            withdrawn != m_withdrawn.end() && withdrawn->second == token) {
            m_withdrawn.erase(withdrawn);
        }
    }
}

void SnowstormHost::ReturnRoom(const SnowstormHolding::Key &named) {
    AssertLockHeld(m_mempool.cs);
    const auto record{m_room_records.find(named)};
    if (record == m_room_records.end()) return;
    for (const EntryRef &ref : record->second.entries) {
        const auto moved{m_moved.find(ref)};
        if (--moved->second.refs > 0) continue;
        m_room_moved -= moved->second.bytes;
        if (moved->second.present) {
            m_room_present -= moved->second.bytes;
            m_moved_live.erase(ref.first);
        } else {
            // Holding may be using the room this body left: it keeps it from
            // reclaim until held bodies leave.
            m_room_grace += moved->second.bytes;
        }
        m_moved.erase(moved);
    }
    for (const COutPoint &spent : record->second.spent) {
        auto [first, last]{m_room_by_outpoint.equal_range(spent)};
        for (auto it{first}; it != last; ++it) {
            if (it->second == named) {
                m_room_by_outpoint.erase(it);
                break;
            }
        }
    }
    m_room_records.erase(record);
    ++m_room_returns;
    PublishRoom();
}

void SnowstormHost::ReturnRoomOfLosersTo(const CTransaction &winner) {
    AssertLockHeld(m_mempool.cs);
    const auto self{SnowstormHolding::KeyOf(winner)};
    std::vector<SnowstormHolding::Key> losers;
    for (const CTxIn &in : winner.vin) {
        if (in.nFlags == 3) continue;
        auto [first, last]{m_room_by_outpoint.equal_range(in.prevout)};
        for (auto it{first}; it != last; ++it) {
            if (!(it->second == self)) losers.push_back(it->second);
        }
    }
    for (const auto &loser : losers) ReturnRoom(loser);
}

void SnowstormHost::JobThread() {
    while (true) {
        Job job;
        {
            WAIT_LOCK(m_jobs_mutex, lock);
            while (m_jobs.empty() && !m_stop.load()) {
                m_jobs_cv.wait(lock);
            }
            if (m_stop.load()) return;
            job = std::move(m_jobs.front());
            m_jobs.pop_front();
        }
        if (std::holds_alternative<JobCapture>(job)) {
            if (m_hold_hook) m_hold_hook(SnowstormHoldPoint::CAPTURE);
            RunCapture();
        } else if (const auto *relay{std::get_if<JobRelay>(&job)}) {
            for (const TxId &txid : relay->txids) m_peerman.RelayTransaction(txid);
            m_connman.WakeMessageHandler();
        } else if (std::holds_alternative<JobStalledRelay>(job)) {
            RunStalledRelay();
            m_stalled_pass_queued.store(false);
        } else if (auto *drop{std::get_if<JobDropLoser>(&job)}) {
            const bool done{RunDropStep(*drop)};
            CheckMapIfAsked();
            // Ordinary relay takes peer locks, so it waits until both are free.
            if (!ReconcilesExclusively()) {
                for (const TxId &txid : drop->relay) m_peerman.RelayTransaction(txid);
            }
            drop->relay.clear();
            if (!done) {
                UninterruptibleSleep(LOSER_STEP_PAUSE);
                if (!PushJob(std::move(*drop))) {
                    ++m_loser_jobs_lost;
                    m_loser_job_lost.store(true);
                }
            }
        } else if (auto *move{std::get_if<JobMoveRoom>(&job)}) {
            const bool done{RunMoveRoomStep(*move)};
            if (m_room_event.load()) WakeForJournal();
            if (!done) {
                if (m_hold_hook) m_hold_hook(SnowstormHoldPoint::ROOM_STEP);
                UninterruptibleSleep(LOSER_STEP_PAUSE);
                if (!PushJob(std::move(*move))) ++m_room_visits_lost;
            }
        } else if (const auto *ret{std::get_if<JobReturnRoom>(&job)}) {
            RunReturnRoom(*ret);
        }
    }
}

void SnowstormHost::RetryLostLoserJob() {
    std::vector<CTransactionRef> only_held;
    for (const auto &[_, tx] : m_retained) {
        auto shadow{m_shadow.find(KeyOfTx(*tx))};
        if (shadow != m_shadow.end() && shadow->second.held) only_held.push_back(tx);
    }
    if (only_held.empty()) return;
    ++m_loser_jobs;
    if (!PushJob(JobDropLoser{m_tip, m_tip_generation.load(), std::move(only_held), {}, 0, {}})) {
        ++m_loser_jobs_lost;
        m_loser_job_lost.store(true);
    }
}

void SnowstormHost::RunStalledRelay() {
    // A new connection of any kind has heard nothing, so what's old is due for it.
    const uint64_t ready{m_peerman.RelayPeersReady()};
    if (ready != m_stalled_peers_ready) {
        m_stalled_peers_ready = ready;
        m_stalled_rescan.store(true);
    }
    if (m_stalled_rescan.exchange(false)) {
        m_stalled_cursor = 0;
        m_stalled_seen.clear();
    }
    struct ByEntryTime {
        bool operator()(const CTxMemPoolEntryRef &a, int64_t b) const {
            return count_seconds(a->GetTime()) < b;
        }
        bool operator()(int64_t a, const CTxMemPoolEntryRef &b) const {
            return a < count_seconds(b->GetTime());
        }
    };
    const int64_t due_by{GetTime() - m_stalled_relay_s};
    std::vector<TxId> due;
    {
        LOCK(m_mempool.cs);
        StdLockGuard frozen_lock(m_frozen_mutex);
        const auto &by_time{m_mempool.mapTx.get<entry_time>()};
        size_t visits{0};
        for (auto it{by_time.lower_bound(m_stalled_cursor, ByEntryTime{})};
             it != by_time.end() && visits < STALLED_PASS_VISITS &&
             due.size() < STALLED_PASS_BODIES;
             ++it) {
            const int64_t entered{count_seconds((*it)->GetTime())};
            if (entered > due_by) break;
            if (entered != m_stalled_cursor) {
                m_stalled_cursor = entered;
                m_stalled_seen.clear();
            }
            const CTransaction &tx{(*it)->GetTx()};
            if (!m_stalled_seen.insert(tx.GetId()).second) continue;
            ++visits;
            if (m_frozen_keys.count(SnowstormHolding::KeyOf(tx)) == 0) {
                due.push_back(tx.GetId());
            }
        }
    }
    if (due.empty()) return;
    m_stalled_relay_bodies += due.size();
    m_stalled_relay_announced += m_peerman.RelayStalled(due);
}

void SnowstormHost::RunCapture() {
    EvCapture capture;
    {
        LOCK(cs_main);
        const CBlockIndex *tip{m_chainman.ActiveTip()};
        capture.tip = tip ? tip->GetBlockHash() : BlockHash{};
        capture.height = tip ? tip->nHeight : -1;
        LOCK(m_mempool.cs);
        // Holding mempool.cs keeps writers out between these two steps, and no
        // tip section can be open.
        if (auto mark{m_journal->BeginCapture()}; mark && mark->hash == capture.tip) {
            capture.connected = std::move(mark->connected);
        }
        capture.entries.reserve(m_mempool.size());
        for (const auto &entry : m_mempool.mapTx.get<entry_id>()) {
            capture.entries.push_back({entry->GetSharedTx(), entry->GetEntryId()});
        }
        for (const HeldEntry *entry : m_holding->Ordered()) {
            const auto *body{m_holding->Find(SnowstormHolding::KeyOf(*entry->tx))};
            capture.entries.push_back(
                {entry->tx, entry->entry_id, /*held=*/true, body->first_donor});
        }
    }
    Push(std::move(capture));
}

void SnowstormHost::CountWire(WireCounts &counts, Span<const uint8_t> frame) {
    const size_t kind{frame.size() > 1 ? std::min<size_t>(frame[1], 5) : 5};
    ++counts.kinds[kind].frames;
    counts.kinds[kind].bytes += frame.size();
    constexpr size_t REASON_OFFSET{ss::COMMON_HEADER_BYTES};
    if (kind == size_t(ss::Kind::reply_abstain) && frame.size() > REASON_OFFSET &&
        frame[REASON_OFFSET] < counts.abstain.size()) {
        ++counts.abstain[frame[REASON_OFFSET]];
    }
}

void SnowstormHost::TraceRound() {
    const auto look_start{std::chrono::steady_clock::now()};
    if (look_start < m_trace_next_look) return;
    TraceRoundLook();
    const auto now{std::chrono::steady_clock::now()};
    m_trace_next_look = now + 20 * (now - look_start);
}

void SnowstormHost::TraceRoundLook() {
    const ss::Stats stats{m_core->stats()};
    // A round that closed logs its last state seen open, so a reply that closes
    // the round isn't in its line.
    if (!m_traced_line.empty() && (!stats.round.open || stats.round.start != m_traced_round)) {
        LogPrintf("snowstorm-round %s\n", m_traced_line);
        m_traced_line.clear();
    }
    if (!stats.round.open) return;
    m_traced_round = stats.round.start;
    std::string slots;
    for (const auto &slot : stats.round.slots) {
        slots += strprintf("%d:%d:%d:%d,", slot.peer, int(slot.state), int(slot.cause),
                           int(slot.root_match));
    }
    uint64_t open{0}, active{0}, retired{0}, frozen{0}, blocked_conflict{0}, blocked_dep{0},
        effective{0};
    for (const auto &body : stats.bodies) {
        switch (body.body_class) {
            case ss::BodyClass::open: ++open; break;
            case ss::BodyClass::active: ++active; break;
            case ss::BodyClass::retired: ++retired; break;
            case ss::BodyClass::frozen: ++frozen; break;
        }
        blocked_conflict += body.blocked_by_conflict;
        blocked_dep += body.blocked_by_dependency;
        effective += body.effective_in;
    }
    uint64_t in{0}, out{0}, final_in{0}, final_out{0};
    std::string items;
    for (const auto &item : stats.items) {
        (item.preference == ss::Preference::in ? in : out) += 1;
        final_in += item.finality == ss::Finality::final_in;
        final_out += item.finality == ss::Finality::final_out;
        if (stats.items.size() <= 16) {
            items += strprintf("%016x:%s:c%d/%d:run%d:%d:f%d,", uint64_t(item.item),
                               item.preference == ss::Preference::in ? "in" : "out",
                               item.count_in, item.count_out, item.run_length,
                               item.run_score, int(item.finality));
        }
    }
    std::string records;
    if (stats.records.size() <= 16) {
        for (const auto &record : stats.records) {
            records += strprintf("%016x:%d:e%d:d%d:r%d,", uint64_t(record.item), int(record.state),
                                 record.recovery_epoch, record.donors.size(), record.retries);
        }
    }
    m_traced_line = strprintf(
        "t=%d epoch=%d k=%d a=%d pop=%d slots=%s captured=%d duration_us=%d root=%s captured_root=%s "
        "prefix=%s run=%d/%d open=%d active=%d retired=%d frozen=%d effective=%d blocked=%d/%d "
        "items=%d in=%d out=%d final=%d/%d records=%d probation=%d rejected=%d local_rejected=%d "
        "exclusions=%d reference=%d item_detail=%s record_detail=%s",
        stats.round.start, stats.epoch, stats.round.k, stats.round.threshold,
        stats.round.population, slots, stats.round.captured_records, stats.round.duration,
        Hex(stats.working_root).substr(0, 12), Hex(stats.round.captured_root).substr(0, 12),
        Hex(stats.prefix_root).substr(0, 12), stats.root_run_length, stats.root_run_score, open,
        active, retired, frozen, effective, blocked_conflict, blocked_dep, stats.items.size(), in,
        out, final_in, final_out, stats.records.size(), stats.probation.size(),
        stats.rejected.size(), stats.local_rejected.size(), stats.exclusions.size(),
        stats.reference.size(), items, records);
}

UniValue SnowstormHost::BuildInfo() const {
    UniValue info{UniValue::VOBJ};
    info.pushKV("enabled", true);
    const ss::Stats stats{m_core->stats()};
    info.pushKV("tip", m_have_tip ? m_tip.GetHex() : "");
    info.pushKV("height", m_tip_height);
    info.pushKV("tip_generation", m_tip_generation.load());
    info.pushKV("core_tip_generation", stats.tip_generation);
    info.pushKV("epoch", stats.epoch);
    info.pushKV("idle", stats.idle);
    info.pushKV("resync_pending", stats.resync_pending);
    info.pushKV("working_root", Hex(stats.working_root));
    info.pushKV("prefix_root", Hex(stats.prefix_root));
    info.pushKV("root_run_length", stats.root_run_length);
    info.pushKV("root_run_score", stats.root_run_score);
    info.pushKV("adoption_run_length", stats.adoption_run_length);
    info.pushKV("snowstorm_on", stats.snowstorm_on);
    info.pushKV("refused_ids", uint64_t(stats.refused_ids.size()));
    info.pushKV("frozen_absent_members", uint64_t(stats.frozen_absent_members.size()));
    info.pushKV("last_error", ApiErrorName(m_counters.last_error));
    info.pushKV("max_set", m_max_set);

    uint64_t open{0}, active{0}, retired{0}, frozen{0}, incumbent{0};
    for (const auto &body : stats.bodies) {
        switch (body.body_class) {
            case ss::BodyClass::open: ++open; break;
            case ss::BodyClass::active: ++active; break;
            case ss::BodyClass::retired: ++retired; break;
            case ss::BodyClass::frozen: ++frozen; break;
        }
        incumbent += body.incumbent;
    }
    UniValue bodies{UniValue::VOBJ};
    bodies.pushKV("total", uint64_t(stats.bodies.size()));
    bodies.pushKV("open", open);
    bodies.pushKV("active", active);
    bodies.pushKV("retired", retired);
    bodies.pushKV("frozen", frozen);
    bodies.pushKV("incumbent", incumbent);
    info.pushKV("bodies", std::move(bodies));

    UniValue core{UniValue::VOBJ};
    core.pushKV("records", uint64_t(stats.records.size()));
    core.pushKV("items", uint64_t(stats.items.size()));
    core.pushKV("advertised", uint64_t(stats.advertised_ids.size()));
    core.pushKV("exclusions", uint64_t(stats.exclusions.size()));
    core.pushKV("probation", uint64_t(stats.probation.size()));
    core.pushKV("rejected", uint64_t(stats.rejected.size()));
    core.pushKV("local_rejected", uint64_t(stats.local_rejected.size()));
    core.pushKV("requested_bytes", stats.total_requested_bytes);
    core.pushKV("peers", uint64_t(stats.peers.size()));
    core.pushKV("round_open", stats.round.open);
    core.pushKV("round_k", int64_t(stats.round.k));
    core.pushKV("round_threshold", int64_t(stats.round.threshold));
    const auto &c{stats.counters};
    core.pushKV("stale_journal_events", c.stale_journal_events);
    core.pushKV("ghost_removals", c.ghost_removals);
    core.pushKV("stale_body_outcomes", c.stale_body_outcomes);
    core.pushKV("stale_replies", c.stale_replies);
    core.pushKV("unknown_peer_messages", c.unknown_peer_messages);
    core.pushKV("over_capacity_admissions", c.over_capacity_admissions);
    core.pushKV("journal_overflows", c.journal_overflows);
    core.pushKV("resyncs", c.resyncs);
    core.pushKV("cuts_performed", c.cuts_performed);
    core.pushKV("cuts_declined", c.cuts_declined);
    core.pushKV("root_changes", c.root_changes);
    core.pushKV("same_ids_different_root", c.same_ids_different_root);
    core.pushKV("batches_adopted", c.batches_adopted);
    core.pushKV("adoption_proof_polls", c.adoption_proof_polls);
    core.pushKV("adoption_proofs", c.adoption_proofs);
    core.pushKV("adoption_retries", c.adoption_retries);
    core.pushKV("responder_budget_abstentions", c.responder_budget_abstentions);
    core.pushKV("node_budget_abstentions", c.node_budget_abstentions);
    core.pushKV("replies_cut_by_budget", c.replies_cut_by_budget);
    core.pushKV("reply_parts_received", c.reply_parts_received);
    core.pushKV("replies_left_partial", c.replies_left_partial);
    core.pushKV("awaiting_admission_expired", c.awaiting_admission_expired);
    core.pushKV("prefix_isolated_rounds", c.prefix_isolated_rounds);
    core.pushKV("run_resets_polled_change", c.run_resets_polled_change);
    core.pushKV("contested_sets", c.contested_sets);
    core.pushKV("contested_bounds_reached", c.contested_bounds_reached);
    core.pushKV("repairs_started", c.repairs_started);
    core.pushKV("repairs_completed", c.repairs_completed);
    core.pushKV("repairs_aborted", c.repair_aborted);
    core.pushKV("repairs_short_of_reporters", c.repairs_short_of_reporters);
    {
        // Round ends by number polled: only the numbers that occurred
        UniValue rounds{UniValue::VARR};
        for (size_t n{0}; n <= ss::MAX_POLLED_COUNTED; ++n) {
            const uint64_t total{c.rounds_succeeded[n] + c.rounds_failed_silent[n] +
                                 c.rounds_failed_abstained[n] + c.rounds_failed_other[n]};
            if (total == 0) continue;
            UniValue r{UniValue::VOBJ};
            r.pushKV("polled", uint64_t(n));
            r.pushKV("succeeded", c.rounds_succeeded[n]);
            r.pushKV("failed_silent", c.rounds_failed_silent[n]);
            r.pushKV("failed_abstained", c.rounds_failed_abstained[n]);
            r.pushKV("failed_other", c.rounds_failed_other[n]);
            rounds.push_back(std::move(r));
        }
        core.pushKV("rounds", std::move(rounds));
    }
    info.pushKV("core", std::move(core));

    UniValue batches{UniValue::VARR};
    for (const auto &batch : stats.batches) {
        UniValue b{UniValue::VOBJ};
        b.pushKV("epoch", batch.epoch);
        b.pushKV("overlay_root", Hex(batch.overlay_root));
        b.pushKV("prefix_root", Hex(batch.prefix_root));
        b.pushKV("size", batch.size);
        batches.push_back(std::move(b));
    }
    info.pushKV("batches", std::move(batches));

    UniValue host{UniValue::VOBJ};
    const auto &o{m_counters};
    host.pushKV("shadow_size", uint64_t(m_shadow.size()));
    host.pushKV("shadow_untracked", m_shadow_untracked);
    host.pushKV("peers", uint64_t(m_peers.size()));
    host.pushKV("journal_seq", m_journal->Sequence());
    host.pushKV("journal_overflows", m_journal->OverflowCount());
    host.pushKV("journal_records", o.journal_records);
    host.pushKV("covered_by_mark", o.covered_by_mark);
    host.pushKV("tips", o.tips);
    host.pushKV("tips_on", o.tips_on);
    host.pushKV("tips_refused", o.tips_refused);
    host.pushKV("captures", o.captures);
    host.pushKV("resyncs", o.resyncs);
    host.pushKV("repairs", o.repairs);
    host.pushKV("ghost_removals", o.ghost_removals);
    host.pushKV("frames_sent", o.frames_sent);
    host.pushKV("frames_received", o.frames_received);
    host.pushKV("bytes_sent", o.bytes_sent);
    host.pushKV("bytes_received", o.bytes_received);
    host.pushKV("outbox_drops", o.outbox_drops);
    host.pushKV("exclusive_relay", ReconcilesExclusively());
    host.pushKV("silent_poll_limit", uint64_t(m_silent_poll_limit));
    host.pushKV("silent_peers_replaced", o.silent_peers_replaced);
    host.pushKV("in_rounds", m_snowstorm_on.load());
    host.pushKV("pollable_peers", uint64_t(m_pollable));
    host.pushKV("version3_peers",
                uint64_t(std::count_if(m_peers.begin(), m_peers.end(), [](const auto &peer) {
                    return !peer.second.differences;
                })));
    host.pushKV("sample_size", uint64_t(m_sample_size));
    host.pushKV("polled_per_round",
                uint64_t(ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size))));
    host.pushKV("min_polled", uint64_t(m_min_polled));
    host.pushKV("network_size_at_tip", m_tip_network_size.load());
    host.pushKV("rounds_may_open", m_rounds_open.load());
    {
        const uint32_t polled{ss::polled_peers(uint32_t(m_pollable), uint32_t(m_sample_size))};
        host.pushKV("rounds_closed",
                    m_rounds_open.load() ? std::string{}
                    : !m_snowstorm_on.load() && polled >= m_min_polled
                        ? std::string{"off for this tip: it arrived with fewer than the minimum polled peers"}
                        : strprintf("polled %u of minimum %u", polled, m_min_polled));
    }
    host.pushKV("replies_over_limit", m_counters.replies_over_limit);
    host.pushKV("reply_bytes_dropped", m_counters.reply_bytes_dropped);
    host.pushKV("reply_bytes_peak_second", m_counters.reply_bytes_peak_second);
    host.pushKV("replies_waited", m_counters.replies_waited);
    host.pushKV("replies_waiting", uint64_t(m_reply_order.waiting_frames()));
    host.pushKV("expected_reply_bytes", m_reply_order.allowance(ClockNow()));
    host.pushKV("held_size", m_shadow_held);
    host.pushKV("bodies_held", o.held);
    host.pushKV("frozen_conflicts", o.frozen_conflicts);
    host.pushKV("hold_limits", o.hold_limits);
    host.pushKV("hold_budgets", o.hold_budgets);
    host.pushKV("hold_budgets_node", o.hold_budgets_node);
    host.pushKV("wait_refused_deadline", o.wait_refused_deadline);
    host.pushKV("wait_refused_inputs", o.wait_refused_inputs);
    host.pushKV("wait_refused_cap", o.wait_refused_cap);
    host.pushKV("wait_refused_share", o.wait_refused_share);
    host.pushKV("hold_space_events", o.hold_space_events);
    host.pushKV("hold_bucket_room_at", o.hold_bucket_room_at);
    host.pushKV("hold_evictions", m_hold_evictions.load());
    host.pushKV("loser_jobs", m_loser_jobs.load());
    host.pushKV("loser_jobs_stale", m_loser_jobs_stale.load());
    host.pushKV("loser_jobs_lost", m_loser_jobs_lost.load());
    host.pushKV("losers_removed", m_losers_removed.load());
    host.pushKV("loser_steps", m_loser_steps.load());
    host.pushKV("loser_step_most", m_loser_step_most.load());
    host.pushKV("winners_moved", m_winners_moved.load());
    host.pushKV("winners_stay_held", m_winners_stay_held.load());
    host.pushKV("winners_trimmed", m_winners_trimmed.load());
    host.pushKV("stalled_relay_bodies", m_stalled_relay_bodies.load());
    host.pushKV("stalled_relay_announced", m_stalled_relay_announced.load());
    host.pushKV("inbox_drops", m_inbox_drops.load());
    host.pushKV("misbehaved", o.misbehaved);
    host.pushKV("penalized", o.penalized);
    host.pushKV("anomalies", o.anomalies);
    host.pushKV("api_errors", o.api_errors);
    host.pushKV("capacity_errors", o.capacity_errors);
    host.pushKV("contract_errors", o.contract_errors);
    host.pushKV("prefix_breaks", o.prefix_breaks);
    info.pushKV("host", std::move(host));

    const auto wire{[](const WireCounts &counts) {
        static constexpr std::array KINDS{"poll", "match", "reply", "diff", "abstain", "other"};
        static constexpr std::array REASONS{"behind_epoch", "prefix_mismatch",
                                            "resource_limited", "tip_mismatch"};
        UniValue out{UniValue::VOBJ};
        for (size_t i{0}; i < KINDS.size(); ++i) {
            UniValue kind{UniValue::VOBJ};
            kind.pushKV("frames", counts.kinds[i].frames);
            kind.pushKV("bytes", counts.kinds[i].bytes);
            out.pushKV(KINDS[i], std::move(kind));
        }
        for (size_t i{0}; i < REASONS.size(); ++i) {
            out.pushKV(std::string{"abstain_"} + REASONS[i], counts.abstain[i]);
        }
        return out;
    }};
    UniValue diag{UniValue::VOBJ};
    diag.pushKV("sent", wire(m_diag.sent));
    diag.pushKV("received", wire(m_diag.received));
    static constexpr std::array EVENTS{
        "tx_admitted", "tx_removed", "body_outcome", "peer_connected", "peer_disconnected",
        "wire_message", "timer", "cut_request", "tip_changed", "journal_overflowed",
        "mempool_resync", "other"};
    UniValue apply{UniValue::VOBJ};
    for (size_t i{0}; i < m_diag.apply.size(); ++i) {
        UniValue timing{UniValue::VOBJ};
        timing.pushKV("calls", m_diag.apply[i].calls);
        timing.pushKV("total_us", m_diag.apply[i].total_us);
        timing.pushKV("max_us", m_diag.apply[i].max_us);
        apply.pushKV(EVENTS[i], std::move(timing));
    }
    diag.pushKV("apply", std::move(apply));
    diag.pushKV("owner_busy_us", m_diag.owner_busy_us);
    diag.pushKV("inbox_items", m_diag.inbox_items);
    diag.pushKV("inbox_lag_us", m_diag.inbox_lag_us);
    diag.pushKV("inbox_lag_max_us", m_diag.inbox_lag_max_us);
    diag.pushKV("inbox_high_water", m_diag.inbox_high_water);
    diag.pushKV("slowest_frame_us", m_diag.slowest_frame_us);
    diag.pushKV("slowest_frame_kind", m_diag.slowest_frame_kind);
    diag.pushKV("slowest_frame_bytes", m_diag.slowest_frame_bytes);
    diag.pushKV("admission_count", m_admission_count.load());
    diag.pushKV("hold_conversions", m_hold_conversions.load());
    diag.pushKV("held_reclaimed", m_held_reclaimed.load());
    diag.pushKV("mempool_reclaimed_bytes", m_mempool_reclaimed_bytes.load());
    diag.pushKV("named_mempool_evicted", m_named_mempool_evicted.load());
    diag.pushKV("variants_relinked", m_variants_relinked.load());
    diag.pushKV("variant_held_kept", m_variant_held_kept.load());
    diag.pushKV("progress_evicted", m_progress_evicted.load());
    diag.pushKV("named_mempool_evicted_bytes", m_named_mempool_evicted_bytes.load());
    diag.pushKV("room_visits", m_room_visits.load());
    diag.pushKV("room_visits_lost", m_room_visits_lost.load());
    diag.pushKV("room_visits_stale", m_room_visits_stale.load());
    diag.pushKV("room_steps", m_room_steps.load());
    diag.pushKV("room_returns", m_room_returns.load());
    diag.pushKV("room_withdrawals", m_room_withdrawals.load());
    diag.pushKV("room_withdrawals_lost", m_room_withdrawals_lost.load());
    diag.pushKV("room_withdrawals_stale", m_room_withdrawals_stale.load());
    diag.pushKV("room_moved_bytes", m_room_moved_view.load());
    diag.pushKV("room_moved_present_bytes", m_room_present_view.load());
    diag.pushKV("room_grace_bytes", m_room_grace_view.load());
    diag.pushKV("room_exempt_over_bytes", m_exempt_over_view.load());
    diag.pushKV("room_exempt_scans", m_exempt_scans.load());
    diag.pushKV("room_exempt_over_rises", m_exempt_over_rises.load());
    diag.pushKV("mempool_min_fee_per_kb", m_mempool.GetMinFee().GetFeePerK() / SATOSHI);
    diag.pushKV("hold_space_waits", m_hold_space_waits.load());
    diag.pushKV("hold_space_wakes", m_hold_space_wakes.load());
    diag.pushKV("hold_space_need_min", m_space_need_min.load());
    diag.pushKV("hold_space_need_max", m_space_need_max.load());
    const size_t refused_need{m_refused_need.load()};
    diag.pushKV("hold_refused_need", refused_need == NO_NEED ? 0 : uint64_t(refused_need));
    diag.pushKV("frozen_held_kept", m_frozen_held_kept.load());
    diag.pushKV("held_with_mempool_ancestor", m_held_with_mempool_ancestor.load());
    diag.pushKV("winners_lost_conflict", m_winners_lost_conflict.load());
    diag.pushKV("winners_lost_parent", m_winners_lost_parent.load());
    diag.pushKV("hold_steps", m_hold_steps.load());
    diag.pushKV("hold_budget_waits", m_hold_budget_waits.load());
    diag.pushKV("hold_step_units", m_hold_step_units.load());
    diag.pushKV("hold_progress", m_hold_progress.load());
    diag.pushKV("hold_walk_sets", m_hold_walk_sets.load());
    diag.pushKV("rehold_walked", m_rehold_walked.load());
    diag.pushKV("held_ancestor_visits", m_held_ancestor_visits.load());
    diag.pushKV("plans_redone", m_plans_redone.load());
    diag.pushKV("map_errors", m_map_errors.load());
    diag.pushKV("admission_busy_us", m_admission_busy_us.load());
    diag.pushKV("admission_lock_us", m_admission_lock_us.load());
    diag.pushKV("admission_queue_high_water", m_diag.admission_queue_high_water);
    info.pushKV("diag", std::move(diag));

    UniValue fetches{UniValue::VOBJ};
    fetches.pushKV("registered", o.tokens_registered);
    fetches.pushKV("completed", o.tokens_completed);
    fetches.pushKV("live", uint64_t(m_fetches.size()));
    fetches.pushKV("admitted", o.admitted);
    fetches.pushKV("not_found", o.not_found);
    fetches.pushKV("invalid", o.invalid);
    fetches.pushKV("unbound", o.unbound);
    fetches.pushKV("refused", o.refused);
    fetches.pushKV("deadlines", o.deadlines);
    fetches.pushKV("unsolicited", o.bodies_unsolicited);
    fetches.pushKV("wrong_peer", o.bodies_wrong_peer);
    fetches.pushKV("duplicate", o.bodies_duplicate);
    fetches.pushKV("served", o.bodies_served);
    fetches.pushKV("serve_not_found", o.serve_not_found);
    fetches.pushKV("serve_dropped", o.serve_dropped);
    fetches.pushKV("admission_queue_full", o.admission_queue_full);
    fetches.pushKV("admission_late", o.admission_late);
    fetches.pushKV("parent_waits", o.parent_waits);
    fetches.pushKV("waiting_for_parent", uint64_t(m_waiting_count));
    info.pushKV("fetches", std::move(fetches));

    UniValue frozen_info{UniValue::VOBJ};
    frozen_info.pushKV("batches", o.frozen_batches);
    frozen_info.pushKV("carried", o.carried_batches);
    frozen_info.pushKV("bodies", o.frozen_bodies);
    frozen_info.pushKV("absent", o.frozen_absent);
    frozen_info.pushKV("absent_requests", o.absent_requests);
    frozen_info.pushKV("absent_filled", o.absent_filled);
    frozen_info.pushKV("absent_given_up", o.absent_given_up);
    frozen_info.pushKV("absent_parent_waits", o.absent_parent_waits);
    frozen_info.pushKV("overlay_size",
                       m_frozen_head ? m_frozen_head->cumulative_size : uint64_t{0});
    frozen_info.pushKV("overlay_root", m_frozen_head ? Hex(m_frozen_head->overlay_root) : "");
    info.pushKV("frozen", std::move(frozen_info));

    UniValue miner{UniValue::VOBJ};
    miner.pushKV("frozen", m_template_frozen.load());
    miner.pushKV("no_overlay", m_template_no_overlay.load());
    miner.pushKV("unusable", m_template_unusable.load());
    miner.pushKV("invalid", m_template_invalid.load());
    info.pushKV("template", std::move(miner));

    UniValue latency{UniValue::VOBJ};
    const size_t samples{std::min<uint64_t>(m_latency_count, LATENCY_SAMPLES)};
    latency.pushKV("count", m_latency_count);
    if (samples > 0) {
        std::vector<int64_t> sorted(m_latency.begin(), m_latency.begin() + samples);
        std::sort(sorted.begin(), sorted.end());
        latency.pushKV("p50_us", sorted[samples / 2]);
        latency.pushKV("p90_us", sorted[samples * 9 / 10]);
        latency.pushKV("max_us", sorted.back());
    }
    info.pushKV("admit_to_freeze", std::move(latency));
    return info;
}

} // namespace

static_assert(MIN_SNOWSTORM_SAMPLE_SIZE == ss::MIN_SAMPLE_SIZE &&
              ss::valid_sample_size(MAX_SNOWSTORM_SAMPLE_SIZE));

bool SnowstormCompiled() {
    return true;
}

bool SnowstormDecidesTransactions(const ArgsManager &args) {
    return args.GetBoolArg("-snowstorm", DEFAULT_SNOWSTORM);
}

std::unique_ptr<SnowstormInterface> MakeSnowstormHost(const ArgsManager &args,
                                                      SnowstormDependencies deps) {
    return MakeSnowstormHostWithCore(args, deps, [](ss::Config config) {
        return std::make_unique<RealCore>(std::move(config));
    });
}

std::unique_ptr<SnowstormInterface>
MakeSnowstormHostWithCore(const ArgsManager &args, SnowstormDependencies deps,
                          const SnowstormCoreFactory &factory,
                          SnowstormHoldHook hold_hook) {
    return std::make_unique<SnowstormHost>(args, deps, factory, std::move(hold_hook));
}

} // namespace node
