// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_H
#define BITCOIN_NODE_SNOWSTORM_H

#include <common/args.h>
#include <consensus/amount.h>
#include <kernel/chainparams.h>
#include <kernel/mempool_policy.h>
#include <nodeid.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <tinyformat.h>
#include <util/result.h>
#include <util/translation.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

class ArgsManager;
class CConnman;
class CTxMemPool;
class ChainstateManager;
class DataStream;
class PeerManager;
class UniValue;

namespace node {

/** On by default. Off means no thread, no journal, no advertised feature and no
 * messages. */
static constexpr bool DEFAULT_SNOWSTORM{true};
static constexpr bool DEFAULT_SNOWSTORM_EXCLUSIVE{true};
//! -snowstormsamplesize: K, the outbound Snowstorm peers a node polls each
//! round once it has that many; with fewer it polls every one it has
//! (snowstorm::v2::polled_peers) when they are at least the minimum
//! (snowstorm::v2::rounds_may_open, SnowstormMinPolled), and opens no round
//! otherwise. It is this node's own: no message carries
//! it, so nodes may differ. Odd values only, so that no round of K can be a
//! tie. The largest is the last odd size the built-in run table covers. The
//! default is the network's, CChainParams::SnowstormSampleSize.
static constexpr int64_t MIN_SNOWSTORM_SAMPLE_SIZE{7};
static constexpr int64_t MAX_SNOWSTORM_SAMPLE_SIZE{63};
//! A value of -snowstormsamplesize as a sample size, or why it is refused.
inline util::Result<uint32_t> SnowstormSampleSize(int64_t value) {
    if (value < MIN_SNOWSTORM_SAMPLE_SIZE || value > MAX_SNOWSTORM_SAMPLE_SIZE) {
        return util::Error{Untranslated(
            strprintf("-snowstormsamplesize=%d is out of range: it must be "
                      "from %d to %d",
                      value, MIN_SNOWSTORM_SAMPLE_SIZE,
                      MAX_SNOWSTORM_SAMPLE_SIZE))};
    }
    if (value % 2 == 0) {
        return util::Error{Untranslated(
            strprintf("-snowstormsamplesize=%d is even: it must be odd, so "
                      "that no round can be a tie",
                      value))};
    }
    return uint32_t(value);
}
//! The sample size this node runs with: -snowstormsamplesize if set, else the
//! network's; or why the option's value is refused.
inline util::Result<uint32_t> SnowstormSampleSize(const ArgsManager &args,
                                                  const CChainParams &params) {
    return SnowstormSampleSize(args.GetIntArg(
        "-snowstormsamplesize", int64_t(params.SnowstormSampleSize())));
}
//! The fewest peers a round may poll (snowstorm::v2::Config::min_polled): K on
//! every network, so on mainnet (37) and testnet (15) no round polls fewer than
//! K (the owner's second decision of 2026-12-13, "let's just not turn on snowstorm
//! < 15 nodes on testnet, and <37 on mainnet"). -snowstormminpolled lowers it,
//! on regtest only, so tests exercise rounds below K; or why it is refused.
inline util::Result<uint32_t> SnowstormMinPolled(const ArgsManager &args,
                                                 const CChainParams &params,
                                                 uint32_t sample_size) {
    if (!args.IsArgSet("-snowstormminpolled")) return sample_size;
    if (params.GetChainType() != ChainType::REGTEST) {
        return util::Error{Untranslated(
            "-snowstormminpolled is for regtest only: on other networks the "
            "minimum is the sample size")};
    }
    const int64_t value{args.GetIntArg("-snowstormminpolled", int64_t(sample_size))};
    if (value < 1 || value > int64_t(sample_size)) {
        return util::Error{Untranslated(strprintf(
            "-snowstormminpolled=%d is out of range: it must be from 1 to the "
            "sample size, %u",
            value, sample_size))};
    }
    return uint32_t(value);
}
//! A Snowstorm node's connection limit, the default for -maxconnections.
static constexpr int SNOWSTORM_MAX_CONNECTIONS{500};
//! The automatic outbound connections a Snowstorm node aims for: full relay,
//! block relay only and Avalanche together. Polls are drawn from these.
static constexpr int SNOWSTORM_OUTBOUND_TARGET{250};
//! Inbound connections may exceed outbound ones by at most this many.
static constexpr int SNOWSTORM_INBOUND_OVER_OUTBOUND{64};
//! The full-relay outbound connections a Snowstorm node aims for: what is left
//! of SNOWSTORM_OUTBOUND_TARGET after the Avalanche and block-relay-only
//! ones, within the connection limit.
constexpr int SnowstormOutboundFullRelay(int max_connections,
                                         int avalanche_outbound,
                                         int block_relay_only) {
    const int wanted{SNOWSTORM_OUTBOUND_TARGET - avalanche_outbound -
                     block_relay_only};
    const int room{max_connections - avalanche_outbound};
    const int target{wanted < room ? wanted : room};
    return target > 0 ? target : 0;
}
//! Seconds in the mempool before an unfrozen body is relayed despite exclusive
//! mode. An unmeasured placeholder, above most freeze times for a burst.
static constexpr int64_t DEFAULT_SNOWSTORM_STALLED_RELAY_S{30};
//! Each donor's share of the waiting set, as a divisor, binding once the set is
//! half full (-snowstormwaitshare, -snowstormwaitsharepressure).
static constexpr int64_t DEFAULT_SNOWSTORM_WAIT_SHARE{8};
static constexpr bool DEFAULT_SNOWSTORM_WAIT_SHARE_PRESSURE{true};
//! Wire names: those the node lists among its message types (protocol.h).
inline constexpr std::string_view SNOWSTORM_MSG_CORE{NetMsgType::SNOWSTORM};
inline constexpr std::string_view SNOWSTORM_MSG_GETBODY{NetMsgType::SSGETBODY};
inline constexpr std::string_view SNOWSTORM_MSG_BODY{NetMsgType::SSBODY};
inline constexpr std::string_view SNOWSTORM_MSG_STATE{NetMsgType::SSSTATE};
//! ssstate flags, sent whenever they change. A peer that hasn't said is neither.
//! The sender is past initial block download, so it can answer for bodies.
inline constexpr uint8_t SNOWSTORM_STATE_READY{1 << 0};
//! The sender relies on reconciliation, and wants no ordinary announcements.
inline constexpr uint8_t SNOWSTORM_STATE_EXCLUSIVE{1 << 1};

inline bool IsSnowstormMessage(std::string_view type) {
    return type == SNOWSTORM_MSG_CORE || type == SNOWSTORM_MSG_GETBODY ||
           type == SNOWSTORM_MSG_BODY || type == SNOWSTORM_MSG_STATE;
}

/**
 * One sealed batch of a tip's frozen history. Immutable once published, and
 * shared with every later view of the same tip, so publishing a freeze costs
 * one allocation rather than a copy of the cumulative set.
 */
struct SnowstormFrozenLayer final : TemplateLayer {
    //! The batch before this one, or null
    std::shared_ptr<const SnowstormFrozenLayer> Prev() const {
        return std::static_pointer_cast<const SnowstormFrozenLayer>(prev);
    }
    uint64_t epoch{0};
    std::array<uint8_t, 32> overlay_root{};
    std::array<uint8_t, 32> prefix_root{};
    //! Its batch is ascending by (TxId, TxHash).
    //! Members this node froze by votes without having their bodies. The
    //! batch leaves them out, so its root isn't this layer's overlay_root.
    size_t absent{0};
    //! Their keys, as (TxId, TxHash)
    std::set<std::pair<std::array<uint8_t, 32>, std::array<uint8_t, 32>>> absent_keys;
    //! Neither this layer nor any before it has an absent member, so a block
    //! can be built from it.
    bool complete{true};
};

/** What a miner may read about a tip. */
struct SnowstormFrozenView {
    BlockHash tip;
    int height{0};
    uint64_t tip_generation{0};
    //! The newest overlay, or null before the first freeze on this tip
    std::shared_ptr<const SnowstormFrozenLayer> head;
};

/**
 * The host's and the core's counters that /metrics shows, as the owner thread
 * last published them (once per pass, with -metrics only). Each is a copy of
 * the variable getsnowstorminfo reads: nothing is counted twice.
 */
struct SnowstormMetricValues {
    //! Round counts are kept by number polled up to this (63 at most)
    static constexpr size_t MAX_POLLED{63};
    //! D, and min(D, K) (host.pollable_peers, host.polled_per_round)
    uint64_t pollable_peers{0};
    uint64_t polled_per_round{0};
    //! Tip resets, those Snowstorm was on for, and those it was off for with
    //! a peer to poll (host.tips, host.tips_on, host.tips_refused)
    uint64_t tips{0};
    uint64_t tips_on{0};
    uint64_t tips_refused{0};
    //! host.network_size_at_tip (a report only), host.rounds_may_open
    double network_size_at_tip{0};
    bool rounds_may_open{false};
    //! frozen.batches, frozen.bodies
    uint64_t frozen_batches{0};
    uint64_t frozen_bodies{0};
    //! Core frames by wire kind (poll, match, reply, diff, abstain, other):
    //! diag.sent and diag.received
    std::array<uint64_t, 6> frames_sent{};
    std::array<uint64_t, 6> bytes_sent{};
    std::array<uint64_t, 6> frames_received{};
    std::array<uint64_t, 6> bytes_received{};
    //! Round ends by number polled (index), by result: succeeded,
    //! failed_silent, failed_abstained, failed_other (core.rounds)
    std::array<std::array<uint64_t, MAX_POLLED + 1>, 4> rounds{};
    //! core.run_resets_polled_change, core.contested_bounds_reached
    uint64_t run_resets{0};
    uint64_t contested_bounds{0};
    //! core.prefix_isolated_rounds
    uint64_t prefix_isolated_rounds{0};
    //! core.repairs_started, _completed, _aborted, _short_of_reporters
    uint64_t repairs_started{0};
    uint64_t repairs_completed{0};
    uint64_t repairs_aborted{0};
    uint64_t repairs_short_of_reporters{0};
};

/**
 * The daemon's view of the Snowstorm host. Everything here only queues work for
 * the owner thread, or reads immutable published state, and may be called with
 * any lock held: it takes nothing but the host's leaf mutexes and never waits.
 * The exceptions are noted.
 */
class SnowstormInterface {
public:
    virtual ~SnowstormInterface() = default;

    /** Start the owner and workers. It is bound to the policy by construction. */
    virtual void Start() = 0;
    /** Stop every thread and unbind from the policy. Call holding no lock. */
    virtual void Stop() = 0;

    /**
     * Whether a peer that negotiated Snowstorm gets transactions only through
     * it, and no ordinary announcements. Never while this node has too few peers
     * for the core to open a round, or transactions would go nowhere.
     */
    virtual bool ReconcilesExclusively() const = 0;
    /**
     * Whether Snowstorm is on for the current tip: decided as its TipChanged
     * went out, by the core's own rule, and fixed for the tip.
     */
    virtual bool IsOnForTip() const = 0;

    /**
     * A peer that negotiated Snowstorm, is past initial block download and
     * has a measured round trip.
     * Only an outbound one may be sampled: who connects inbound is the
     * connecting side's choice, so an attacker could fill a sample that way.
     * `differences`: it also speaks wire version 4, which the two then use.
     */
    virtual void OnPeerReady(NodeId peer, std::chrono::microseconds rtt,
                             bool outbound, bool differences) = 0;
    //! The connection is gone. Everything it sent earlier is delivered first.
    virtual void OnPeerGone(NodeId peer) = 0;
    /**
     * A Snowstorm wire message from a peer that negotiated the feature. Returns
     * a reason when the peer should be penalized for its framing.
     */
    virtual std::optional<std::string> OnMessage(NodeId peer,
                                                 const std::string &type,
                                                 DataStream &recv) = 0;

    /**
     * The overlay on `tip` a template holds, lock-free: the complete one
     * before the newest complete one, or that one while it is the tip's only
     * one, or none.
     */
    virtual std::shared_ptr<const SnowstormFrozenLayer>
    ChooseTemplate(const BlockHash &tip) const = 0;
    /** The newest complete overlay on `tip` (no lag), for block rebuilds. */
    virtual std::shared_ptr<const SnowstormFrozenLayer>
    LatestFrozen(const BlockHash &tip) const = 0;
    /** Whether a miner on `tip` has any frozen overlay to consider */
    virtual bool HasFrozen(const BlockHash &tip) const = 0;
    virtual void CountTemplate(TemplateOutcome outcome) = 0;

    /** What the holding set recorded of a body on entry. */
    struct HeldForTemplate {
        Amount fee;
        int sig_checks;
    };
    /** That body, if `tx` is one. The caller must hold the mempool lock. */
    virtual std::optional<HeldForTemplate> FindHeld(const CTransaction &tx) const = 0;
    /** Whether `txid` names any body in the holding set. Same lock. */
    virtual bool IsHeldTxId(const TxId &txid) const = 0;
    /**
     * Whether ordinary selection on `tip` must leave out what SpendsFrozenInput
     * names: a frozen body was outside the mempool, so the mempool may hold what
     * conflicts with it. The host's mempool policy answers the same.
     */
    virtual bool RestrictsOrdinarySelection(const BlockHash &tip) const = 0;
    /** Whether `tx` isn't frozen and spends an input of a body that is. */
    virtual bool SpendsFrozenInput(const CTransaction &tx) const = 0;

    /**
     * Fill in the RPC report. Asks the owner and waits for its answer, bounded,
     * so the caller must hold no lock.
     */
    virtual void FillInfo(UniValue &out) = 0;

    /** The counters for /metrics as last published; takes a leaf mutex only. */
    virtual SnowstormMetricValues MetricValues() const = 0;
};

/**
 * The mempool policy of a node started with -snowstorm. The mempool is built
 * before the host, so this starts unbound and answers every call as
 * OrdinaryPolicy does. The host binds itself under the mempool lock once it is
 * built, and unbinds as it stops, and from then on each call is the host's.
 */
class SnowstormPolicy final : public MempoolPolicy {
public:
    //! Under the mempool lock. Null unbinds.
    void Bind(MempoolPolicy *host) { m_host.store(host, std::memory_order_release); }

    void OnTxAdded(const CTransactionRef &tx, uint64_t entry_id) override {
        if (auto *host{Bound()}) host->OnTxAdded(tx, entry_id);
    }
    void OnTxRemoved(const CTransactionRef &tx, uint64_t entry_id,
                     MemPoolRemovalReason why) override {
        if (auto *host{Bound()}) host->OnTxRemoved(tx, entry_id, why);
    }
    void OnCleared() override {
        if (auto *host{Bound()}) host->OnCleared();
    }
    void BeginTipSection() override {
        if (auto *host{Bound()}) host->BeginTipSection();
    }
    void EndTipSection(bool changed, const BlockHash &tip, int height,
                       std::shared_ptr<const CBlock> connected) override {
        if (auto *host{Bound()}) {
            host->EndTipSection(changed, tip, height, std::move(connected));
        }
    }
    size_t SizeLimit(size_t max_size, size_t usage) override {
        auto *host{Bound()};
        return host ? host->SizeLimit(max_size, usage) : max_size;
    }
    size_t SizeLimitNow(size_t max_size) const override {
        auto *host{Bound()};
        return host ? host->SizeLimitNow(max_size) : max_size;
    }
    std::function<bool(const TxId &)> TrimKeep() override {
        auto *host{Bound()};
        return host ? host->TrimKeep() : std::function<bool(const TxId &)>{};
    }
    size_t HeldRecordUsage() const override {
        auto *host{Bound()};
        return host ? host->HeldRecordUsage() : 0;
    }
    std::shared_ptr<const TemplateLayer>
    TemplateOverlay(const BlockHash &tip) const override {
        auto *host{Bound()};
        return host ? host->TemplateOverlay(tip) : nullptr;
    }
    std::shared_ptr<const TemplateLayer>
    LatestFrozenOverlay(const BlockHash &tip) const override {
        auto *host{Bound()};
        return host ? host->LatestFrozenOverlay(tip) : nullptr;
    }
    void CountTemplate(TemplateOutcome outcome) override {
        if (auto *host{Bound()}) host->CountTemplate(outcome);
    }
    bool RestrictsOrdinarySelection(const BlockHash &tip) const override {
        auto *host{Bound()};
        return host && host->RestrictsOrdinarySelection(tip);
    }
    bool AvoidsInputsOf(const CTransaction &tx) const override {
        auto *host{Bound()};
        return host && host->AvoidsInputsOf(tx);
    }

private:
    MempoolPolicy *Bound() const { return m_host.load(std::memory_order_acquire); }
    //! Atomic: CountTemplate may come without the mempool lock.
    std::atomic<MempoolPolicy *> m_host{nullptr};
};

struct SnowstormDependencies {
    CConnman &connman;
    PeerManager &peerman;
    CTxMemPool &mempool;
    ChainstateManager &chainman;
    //! The policy `mempool` was built with
    SnowstormPolicy &policy;
    //! The network-size estimate (net/netsize_gossip.h) for the given tip at
    //! its height, read as that tip arrives. Reported in getsnowstorminfo
    //! only: nothing reads it to decide anything.
    std::function<std::optional<double>(const BlockHash &tip, int height)> network_size;
};

/** Whether this binary contains the Snowstorm host. */
bool SnowstormCompiled();

/**
 * Whether Snowstorm decides between mempool transactions on this node: it is
 * built in and -snowstorm is on (the default on every network). Avalanche
 * then decides no transactions (no pre-consensus voting or mining, no
 * finalizetransaction, no mempool batches), since it could finalize one side
 * of a double spend while Snowstorm freezes the other; it still finalizes
 * blocks.
 */
bool SnowstormDecidesTransactions(const ArgsManager &args);

/**
 * Build the host from -snowstorm* arguments, returning null if the build
 * doesn't include it. It binds to the mempool's policy, so the caller must do
 * this before anything can change the mempool, and clear it with
 * SetSnowstorm(nullptr) after Stop().
 */
std::unique_ptr<SnowstormInterface>
MakeSnowstormHost(const ArgsManager &args, SnowstormDependencies deps);

namespace detail {
inline std::atomic<SnowstormInterface *> g_snowstorm{nullptr};
}
/** The running host, or null: one atomic load at each daemon hook. */
inline SnowstormInterface *GetSnowstorm() noexcept {
    return detail::g_snowstorm.load(std::memory_order_acquire);
}
inline void SetSnowstorm(SnowstormInterface *host) noexcept {
    detail::g_snowstorm.store(host, std::memory_order_release);
}

} // namespace node

#endif // BITCOIN_NODE_SNOWSTORM_H
