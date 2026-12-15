// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_NETSIZE_GOSSIP_H
#define BITCOIN_NET_NETSIZE_GOSSIP_H

#include <net/netsize.h>
#include <nodeid.h>
#include <sync.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

class CBlockIndex;

namespace netsize {

/** Blocks of the active chain, from the tip down, whose minima are kept */
static constexpr int WINDOW_BLOCKS{64};
/**
 * A block counts towards the estimate only this many blocks below the tip:
 * the newest minima are still spreading.
 */
static constexpr int SETTLED_DEPTH{3};
/** Fewer settled blocks seen at the tip, with a minimum, than this: no
 * estimate */
static constexpr size_t MIN_ESTIMATE_BLOCKS{16};
/**
 * Claims of one peer whose proofs are checked, per tip. A peer passes on
 * each improvement it learns: the window's minima when it connects, then a
 * few per block (about ln T). A peer that makes keys and sends its claims
 * largest id first could have every one checked and passed on to all peers.
 * Inbound peers share their network group's budget, which outlasts them
 * until the tip changes, so that reconnecting or connecting again from the
 * same group does not renew it.
 */
static constexpr uint32_t MAX_PEER_CHECKS_PER_TIP{2 * WINDOW_BLOCKS};

struct Estimate {
    //! Estimated number of claiming nodes, from the settled blocks seen at
    //! the tip; nullopt unless at least MIN_ESTIMATE_BLOCKS of them have a
    //! minimum and those are more than half of them. The one definition every user
    //! reads: the metric, getnetworkinfo and Snowstorm's gate.
    std::optional<double> size;
    //! Settled blocks seen at the tip with a minimum: the estimate's blocks
    size_t blocks{0};
    //! Settled blocks seen at the tip, with a minimum or not
    size_t seen_at_tip{0};
};

/**
 * The estimate from per-block minima (id fractions in [0, 1)): with fewer
 * than MIN_ESTIMATE_BLOCKS no estimate; else, for the median minimum m,
 * T = ln 2 / -ln(1 - m), the number of uniform ids whose smallest has
 * median m. (For large T this is ln 2 times the median of the per-block
 * 1/min - 1; the median itself would overstate T by 1/ln 2.) A median
 * ignores a few blocks with a false small id.
 */
Estimate EstimateFromMinima(std::vector<double> minima);

enum class ClaimResult {
    //! Smaller than the best known for its block: kept and passed on
    IMPROVED,
    //! Not smaller than the best known: ignored (not checked, no penalty)
    NOT_IMPROVED,
    //! For a block not in the window: dropped silently, not checked
    UNKNOWN_BLOCK,
    //! Its sender had MAX_PEER_CHECKS_PER_TIP claims checked since the tip
    //! changed: ignored, not checked, no penalty
    OVER_BUDGET,
    //! From a peer that was never added (AddPeer): ignored, not checked
    UNKNOWN_PEER,
    //! Its proof is bad: the sender misbehaves
    BAD_PROOF,
};

/**
 * Per block of the window, the smallest valid claim seen; per peer that
 * understands the message, the smallest id it is known to have for each
 * block. A claim goes to a peer only when it is smaller than that, so a
 * node passes on improvements only (about ln T messages per node per
 * block). Claims for the tip itself wait for the next block, so that peers
 * have connected the block when its claims arrive. Memory: WINDOW_BLOCKS
 * claims, and at most WINDOW_BLOCKS ids per peer.
 *
 * The estimate counts only blocks this node saw arrive at the tip: a block
 * that entered the window as the new tip, at the front of the chain this
 * node knows (no better header), while a source (a peer that has delivered a
 * valid claim) was connected. A node learns a block's true minimum only if it
 * was connected while the block's claims were spreading, and for such a block
 * they come from its peers as the next block arrives. Every other block that
 * enters (the window at startup or after initial download, the blocks below a
 * tip reached by a jump or a reorganisation, a block that comes back after a
 * disconnect) was not seen at the tip: its claims went out before this node
 * had it, and its minimum would be this node's alone. That is fixed as the
 * block enters, before any claim for it, so it does not depend on what the
 * block's minimum turns out to be, and no message can change it.
 */
class Gossip {
public:
    using SendFn = std::function<void(NodeId, const Claim &)>;

    /** With `claims` false the node relays others' claims but makes none:
     * it is not counted (Snowstorm off, or not listening, so that no peer
     * could poll it). */
    Gossip(CKey key, SendFn send, bool claims = true);

    /**
     * A peer that understands the message: it is sent the current minima.
     * inbound: the connection's direction, for the peer counts. netgroup:
     * the peer's network group (CNode::nKeyedNetGroup), whose budget an
     * inbound peer's checked claims count against.
     */
    void AddPeer(NodeId peer, bool inbound = false, uint64_t netgroup = 0)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void RemovePeer(NodeId peer) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * The active chain's tip changed: the window follows it, and the node
     * claims each block that entered the window. `at_front`: no header
     * better than the tip was known (see the class comment).
     */
    void OnTip(const CBlockIndex &tip, bool at_front)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** A claim from a peer. Only a peer added with AddPeer is heard: from
     * any other the claim is ignored before anything, its proof included. */
    ClaimResult OnClaim(NodeId from, const Claim &claim)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** The estimate for the window's tip */
    Estimate GetEstimate() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** The estimate for the tip `tip` at `height`, whether or not this
     * gossip has seen that tip yet: the settled blocks are those
     * SETTLED_DEPTH to WINDOW_BLOCKS - 1 below it. For a tip in the window,
     * or one block above the window's tip, the window's blocks below it;
     * for any other tip none (a tip reached by a jump or a reorganisation
     * the gossip has not seen yet). A block entering at a tip is never
     * among that tip's settled blocks, so seeing the tip changes nothing. */
    Estimate GetEstimate(const BlockHash &tip, int height) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether this node makes claims, so counts in the estimate */
    bool Claims() const { return m_claims; }

    struct BlockMinimum {
        BlockHash block;
        int height{0};
        //! nullopt before any claim
        std::optional<arith_uint256> min_id;
        //! The minimum is this node's own claim
        bool own{false};
        //! This node saw it arrive at the tip, so it counts in the estimate
        //! (see the class comment)
        bool seen_at_tip{false};
    };
    /** The window, newest first */
    std::vector<BlockMinimum> GetMinima() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Connected peers that have delivered a claim whose proof checked */
    size_t Sources() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    const Point &PubKey() const { return m_pubkey; }

    //! Claims sent, and received from known peers (getnetworksizeinfo,
    //! /metrics); from any other peer a claim is ignored, not counted
    std::atomic<uint64_t> m_sent{0};
    std::atomic<uint64_t> m_received{0};
    //! Received claims whose proof was checked: m_verified + m_bad_proof
    std::atomic<uint64_t> m_checked{0};
    //! Received claims by what checking them took; they add up to m_received.
    //! Dropped before the proof check: they name a block outside the window,
    //! or improve nothing and come from a peer that has delivered a checked
    //! claim (m_sources), or their sender is over its budget
    //! (MAX_PEER_CHECKS_PER_TIP).
    std::atomic<uint64_t> m_unverified{0};
    //! Proof checked and good: an improvement (unless a better claim or a
    //! window move came meanwhile), or a claim from a peer not yet a source,
    //! which is checked whether or not it improves.
    std::atomic<uint64_t> m_verified{0};
    //! Proof checked and bad: the sender is punished
    std::atomic<uint64_t> m_bad_proof{0};
    //! Times a block's minimum changed: own claims and received ones
    std::atomic<uint64_t> m_minimum_changes{0};
    //! Wall time spent checking received claims' proofs, in nanoseconds
    std::atomic<uint64_t> m_verify_ns{0};
    //! Peers that understand the message, by direction
    std::atomic<uint64_t> m_peers_inbound{0};
    std::atomic<uint64_t> m_peers_outbound{0};

private:
    struct Slot {
        int height{0};
        std::optional<Claim> best;
        arith_uint256 best_id;
        //! BlockMinimum::seen_at_tip; set as the block enters, never after
        bool seen_at_tip{false};
    };

    /** Take a checked claim if it improves its block; true if it did */
    bool Improve(const Claim &claim, const arith_uint256 &id)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** Queue for each peer the minima it lacks (of `only`, or all) */
    void Collect(std::vector<std::pair<NodeId, Claim>> &out,
                 const BlockHash *only, std::optional<NodeId> peer)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void Send(const std::vector<std::pair<NodeId, Claim>> &out);
    /** Take a peer's checked claim for a block in the window; true if it
     * improved the block's minimum (and was queued for the other peers) */
    bool TakeChecked(NodeId from, const Claim &claim, const arith_uint256 &id,
                     std::vector<std::pair<NodeId, Claim>> &out)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** The estimate below `height`, of the window's blocks lower than it */
    Estimate EstimateBelow(int height) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    const CKey m_key;
    const Point m_pubkey;
    const SendFn m_send;
    const bool m_claims;

    mutable Mutex m_mutex;
    int m_tip_height GUARDED_BY(m_mutex){-1};
    BlockHash m_tip GUARDED_BY(m_mutex);
    std::map<BlockHash, Slot> m_window GUARDED_BY(m_mutex);
    std::map<NodeId, std::map<BlockHash, arith_uint256>>
        m_peer_known GUARDED_BY(m_mutex);
    //! Connected peers that have delivered a claim whose proof checked
    std::set<NodeId> m_sources GUARDED_BY(m_mutex);
    //! The peers of m_peer_known that connected to us
    std::set<NodeId> m_peer_inbound GUARDED_BY(m_mutex);
    //! Whose budget a peer's checks count against: an inbound peer's
    //! network group (true, group) or an outbound peer itself (false, id)
    using BudgetKey = std::pair<bool, uint64_t>;
    std::map<NodeId, BudgetKey> m_peer_budget GUARDED_BY(m_mutex);
    //! Claims checked per budget since the tip changed, kept when its
    //! peers disconnect
    std::map<BudgetKey, uint32_t> m_checks GUARDED_BY(m_mutex);
};

namespace detail {
    inline std::atomic<Gossip *> g_gossip{nullptr};
}
/** The node's gossip, or null (tests, or before init): one atomic load */
inline Gossip *GetGossip() noexcept {
    return detail::g_gossip.load(std::memory_order_acquire);
}
inline void SetGossip(Gossip *gossip) noexcept {
    detail::g_gossip.store(gossip, std::memory_order_release);
}

} // namespace netsize

#endif // BITCOIN_NET_NETSIZE_GOSSIP_H
