// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_H
#define BITCOIN_NODE_SNOWSTORM_H

#include <consensus/amount.h>
#include <nodeid.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <primitives/transaction.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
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

/** Off by default: no thread, no journal, no advertised feature, no messages */
static constexpr bool DEFAULT_SNOWSTORM{false};
static constexpr bool DEFAULT_SNOWSTORM_EXCLUSIVE{true};
//! Wire names. These stay string-typed until the protocol stabilises.
inline constexpr std::string_view SNOWSTORM_MSG_CORE{"snowstorm"};
inline constexpr std::string_view SNOWSTORM_MSG_GETBODY{"ssgetbody"};
inline constexpr std::string_view SNOWSTORM_MSG_BODY{"ssbody"};
inline constexpr std::string_view SNOWSTORM_MSG_STATE{"ssstate"};
//! ssstate flags, sent whenever they change. A peer that hasn't said is neither.
//! The sender is past initial block download, so it can answer for bodies.
inline constexpr uint8_t SNOWSTORM_STATE_READY{1 << 0};
//! The sender relies on reconciliation, and wants no ordinary announcements.
inline constexpr uint8_t SNOWSTORM_STATE_EXCLUSIVE{1 << 1};
//! The sender has enough eligible peers to take part in rounds. A peer that says
//! otherwise isn't sampled, as it wouldn't answer.
inline constexpr uint8_t SNOWSTORM_STATE_ROUNDS{1 << 2};

inline bool IsSnowstormMessage(std::string_view type) {
    return type == SNOWSTORM_MSG_CORE || type == SNOWSTORM_MSG_GETBODY ||
           type == SNOWSTORM_MSG_BODY || type == SNOWSTORM_MSG_STATE;
}

/**
 * One sealed batch of a tip's frozen history. Immutable once published, and
 * shared with every later view of the same tip, so publishing a freeze costs
 * one allocation rather than a copy of the cumulative set.
 */
struct SnowstormFrozenLayer {
    SnowstormFrozenLayer() = default;
    SnowstormFrozenLayer(const SnowstormFrozenLayer &) = delete;
    SnowstormFrozenLayer &operator=(const SnowstormFrozenLayer &) = delete;
    /**
     * Frees the layers only this one kept alive, in a loop. Releasing them by
     * recursion overflows a thread's stack on a long chain, and a chain can be
     * as long as the set: each freeze may hold a single transaction.
     */
    ~SnowstormFrozenLayer() {
        // While this thread unwinds a chain, the layer it is releasing passes
        // its link back here instead of releasing it.
        thread_local std::shared_ptr<const SnowstormFrozenLayer> *t_next{nullptr};
        if (t_next) {
            *t_next = std::move(prev);
            return;
        }
        std::shared_ptr<const SnowstormFrozenLayer> next{std::move(prev)};
        t_next = &next;
        while (next) {
            // Releasing the last reference runs the branch above, which fills
            // `next` again. Another holder keeps the rest alive and ends this.
            [[maybe_unused]] const auto released{std::move(next)};
        }
        t_next = nullptr;
    }

    std::shared_ptr<const SnowstormFrozenLayer> prev;
    uint64_t epoch{0};
    std::array<uint8_t, 32> overlay_root{};
    std::array<uint8_t, 32> prefix_root{};
    //! This batch only, ascending by (TxId, TxHash)
    std::vector<CTransactionRef> batch;
    //! Bodies in this overlay, including earlier batches
    uint64_t cumulative_size{0};
    //! Owner clock at the freeze, for the miner's template lag
    int64_t frozen_at_us{0};
};

/** What a miner or a block receiver may read about a tip. */
struct SnowstormFrozenView {
    BlockHash tip;
    int height{0};
    uint64_t tip_generation{0};
    //! The newest overlay, or null before the first freeze on this tip
    std::shared_ptr<const SnowstormFrozenLayer> head;
};

/** What the block receipt path should do with a sealed header. */
enum class SnowstormReceipt {
    //! The header's root matched an overlay: a worker submits the block.
    HIT,
    //! Held for a bounded time, waiting for its overlay to freeze.
    PARKED,
    //! No overlay matched: use the ordinary fallback.
    MISS,
};

/** The mining outcomes reported to metrics. */
enum class SnowstormTemplate { FROZEN, NO_OVERLAY, UNUSABLE, INVALID };

/**
 * The daemon's view of the Snowstorm host. Everything here only queues work for
 * the owner thread, or reads immutable published state, and may be called with
 * any lock held: it takes nothing but the host's leaf mutexes and never waits.
 * The exceptions are noted.
 */
class SnowstormInterface {
public:
    virtual ~SnowstormInterface() = default;

    /** Start the owner and workers. The sink is installed by construction. */
    virtual void Start() = 0;
    /** Stop every thread and remove the journal. Call holding no lock. */
    virtual void Stop() = 0;

    /**
     * Whether a peer that negotiated Snowstorm gets transactions only through
     * it, and no ordinary announcements. Never while this node has too few peers
     * for the core to open a round, or transactions would go nowhere.
     */
    virtual bool ReconcilesExclusively() const = 0;

    /**
     * Whether this node has enough eligible peers to take part in rounds, which
     * it tells them. Below that it is only an ordinary relay.
     */
    virtual bool TakesPartInRounds() const = 0;

    //! The peer negotiated Snowstorm and has a measured round trip.
    virtual void OnPeerReady(NodeId peer, std::chrono::microseconds rtt) = 0;
    //! The peer said whether it takes part in rounds.
    virtual void OnPeerRounds(NodeId peer, bool takes_part) = 0;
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
     * A sealed header whose proof of work has been checked. Reads the published
     * frozen view without any lock.
     */
    virtual SnowstormReceipt OnSealedHeader(const CBlockHeader &header,
                                            const CTransactionRef &coinbase,
                                            NodeId peer) = 0;

    /**
     * Whether a rebuild of this block is under way, or its header is parked. The
     * ordinary download doesn't request it meanwhile. Bounded by the queues.
     */
    virtual bool IsBlockPending(const BlockHash &hash) const = 0;

    /** The newest overlay on `tip` old enough for a template, lock-free. */
    virtual std::shared_ptr<const SnowstormFrozenLayer>
    ChooseTemplate(const BlockHash &tip) const = 0;
    /** Whether a miner on `tip` has any frozen overlay to consider */
    virtual bool HasFrozen(const BlockHash &tip) const = 0;
    virtual void CountTemplate(SnowstormTemplate outcome) = 0;

    /** What a template needs of a frozen body resident only in the holding set. */
    struct HeldForTemplate {
        Amount fee;
        int sig_checks;
    };
    /** That body, if `tx` is one. The caller must hold the mempool lock. */
    virtual std::optional<HeldForTemplate> FindHeld(const CTransaction &tx) const = 0;
    /** Whether `txid` names any body in the holding set. Same lock. */
    virtual bool IsHeldTxId(const TxId &txid) const = 0;
    /**
     * Whether ordinary selection on `tip` must call SpendsFrozenInput: a frozen
     * body was outside the mempool, so the mempool may hold what conflicts with it.
     */
    virtual bool OrdinarySelectionRestricted(const BlockHash &tip) const = 0;
    /** Whether `tx` isn't frozen and spends an input of a body that is. */
    virtual bool SpendsFrozenInput(const CTransaction &tx) const = 0;

    /**
     * Fill in the RPC report. Asks the owner and waits for its answer, bounded,
     * so the caller must hold no lock.
     */
    virtual void FillInfo(UniValue &out) = 0;
};

struct SnowstormDependencies {
    CConnman &connman;
    PeerManager &peerman;
    CTxMemPool &mempool;
    ChainstateManager &chainman;
};

/** Whether this binary contains the Snowstorm host. */
bool SnowstormCompiled();

/**
 * Build the host from -snowstorm* arguments, returning null if the build
 * doesn't include it. Installs the journal, so the caller must do this before
 * anything can change the mempool, and clear it with SetSnowstorm(nullptr)
 * after Stop().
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
