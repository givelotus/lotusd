// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_HOLDING_H
#define BITCOIN_NODE_SNOWSTORM_HOLDING_H

#include <consensus/amount.h>
#include <crypto/siphash.h>
#include <node/snowstorm_pset.h>
#include <nodeid.h>
#include <primitives/transaction.h>
#include <primitives/txid.h>
#include <txmempool.h>

#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace node {

/**
 * The rules of the bodies a node verified and tracks though its mempool holds a
 * conflict.
 *
 * A node whose mempool holds one side of a double spend has to be able to vote
 * for the other side, which needs that body in hand and known valid. The
 * mempool's held set keeps such bodies beside its live entries, where nothing
 * relays or mines them until they freeze. This class decides what enters and
 * leaves it, and is the only thing that holds or evicts there. It keeps only
 * what those decisions need beyond the mempool's own entry.
 *
 * It has no lock of its own. Every call reads or changes the mempool's held
 * set, so the caller holds the mempool's lock: the host guards this class with
 * it.
 *
 * Nothing here is measured. Every limit is a starting value.
 */
class SnowstormHolding {
public:
    using Key = PoolKey;
    static Key KeyOf(const CTransaction &tx) { return PoolKey::Of(tx); }
    struct KeyLess {
        bool operator()(const Key &a, const Key &b) const { return a < b; }
    };
    //! A treap priority no key's author can choose: salted per node.
    struct KeyPriority {
        uint64_t k0{0}, k1{0};
        uint64_t operator()(const Key &key) const {
            return SipHashUint256(k0, k1, uint256{key.hash});
        }
    };
    /**
     * A body's ancestry: itself and every ancestor in the pool, live and held.
     * Persistent, so a child's set shares its parent's nodes.
     */
    using Ancestry = PersistentSet<Key, KeyLess, KeyPriority>;
    /**
     * A live body's walk set, by its key and incarnation: a body that leaves
     * and comes back has a new incarnation, and so a new set.
     */
    struct WalkRef {
        Key key;
        uint64_t incarnation{0};
        bool operator==(const WalkRef &o) const {
            return key == o.key && incarnation == o.incarnation;
        }
        bool operator<(const WalkRef &o) const {
            return key == o.key ? incarnation < o.incarnation : key < o.key;
        }
    };

    struct Limits {
        //! Holding's room in entries: 1/8 of M
        size_t max_bodies{16};
        //! A cap on holding's memory, on top of the room the host gives each
        //! decision. Unbounded but in tests.
        size_t max_bytes{std::numeric_limits<size_t>::max()};
        //! Bodies held at once for one first donor
        size_t max_per_donor{4};
        //! The outpoint limit: bodies in the pool at once per spent outpoint,
        //! the mempool's included
        size_t max_per_outpoint{3};
        //! Script budget, in units a full-rate input costs one of per second
        uint64_t budget_rate{8000};
        //! A donor's share of the rate, as a divisor
        uint64_t donor_rate_divisor{8};
    };
    /** The limits for a node tracking at most `max_set` bodies. */
    static Limits LimitsFor(uint64_t max_set);

    //! A body in the pool spending an outpoint, live or held.
    struct Spender {
        Key key;
        bool held{false};
        bool operator==(const Spender &o) const {
            return key == o.key && held == o.held;
        }
    };

    //! What a held body's decisions need beside its entry in the mempool.
    struct Body {
        //! Its entry in the held set, which only this class evicts
        const HeldEntry *entry{nullptr};
        NodeId first_donor{-1};
        //! Itself and its ancestors in the pool. Empty if never built.
        std::optional<Ancestry> ancestry;
        //! The walk sets its ancestry used, each holding a reference for it
        std::vector<WalkRef> walk_refs;
    };

    /** What BuildAncestry found for a body not yet in the pool. */
    struct AncestryResult {
        enum class Status {
            //! Conflict-free: `set` is its ancestry.
            OK,
            //! Two members of its ancestry spend one outpoint, or it would
            //! displace one of its ancestors: no state can hold it.
            CONFLICT,
        };
        Status status{Status::OK};
        std::optional<Ancestry> set;
        std::vector<Key> parents;
        //! The walk sets the set used. A body inserted with them takes its own
        //! references.
        std::vector<WalkRef> walk_refs;
        //! Work done: live bodies walked, members merged, spenders tested
        size_t walked{0}, merged{0}, looked_up{0};
    };

    SnowstormHolding(Limits limits, CTxMemPool &mempool);

    const Limits &limits() const { return m_limits; }
    size_t Size() const { return m_bodies.size(); }
    size_t Bytes() const { return m_bytes; }
    /**
     * Holding's memory, measured as the mempool measures its own, so the two
     * share one budget: the held set's, what this class keeps for each body,
     * the nodes of every ancestry set, walk sets and kept progress.
     */
    size_t Usage() const;
    //! Of that, the nodes of ancestry and walk sets, wherever they're shared.
    size_t SetNodeUsage() const { return m_node_bytes.load(); }
    //! Of that, kept progress, besides the set nodes it shares.
    size_t ProgressUsage() const {
        return memusage::DynamicUsage(m_progress) + m_progress_heap;
    }
    //! A new body's memory once held, at most: one parent per input.
    static size_t UsageOf(const CTransaction &tx);
    const Body *Find(const Key &key) const;
    //! Any held body with this TxId. Variants have the same outputs.
    const Body *FindByTxId(const TxId &txid) const;
    //! Whether a held body spends this outpoint now.
    bool Spends(const COutPoint &outpoint) const;

    //! Held bodies whose outputs `tx` spends, through its parent links.
    std::vector<const Body *> HeldParents(const CTransaction &tx) const;
    //! Keys of `tx`'s held ancestors.
    std::set<Key> HeldAncestors(const CTransaction &tx) const;
    //! Bodies HeldAncestors has walked, for tests.
    uint64_t AncestorVisits() const { return m_ancestor_visits; }

    /**
     * Building a body's ancestry in bounded steps (§1.5 item 11, steps, progress
     * and commit), kept between them, keyed by the body's (ID, hash).
     *
     * Its set comes from its held parents' sets, merged only when neither
     * contains the other parent, and from a walk set per live parent, walked
     * once and kept for its siblings. Then every spender of an input of the
     * body, or of a member newly added to the set, is tested for membership
     * (ancestry consistency). Each source is a snapshot, so a step reads nothing
     * that changed under it except through Revalidate.
     */
    struct Progress {
        enum class Stage { SOURCES, VARIANTS, MERGE, LOOKUP, DONE };
        CTransactionRef tx;
        uint256 tip;
        Stage stage{Stage::SOURCES};
        //! Its parents in the pool, their incarnations and whether held, as
        //! each source was read
        std::vector<Key> parents;
        std::vector<uint64_t> incarnations;
        std::vector<bool> held;
        //! Each parent's ancestry: a held parent's set or a live parent's
        //! walk set. Unset until read.
        std::vector<std::optional<Ancestry>> sources;
        //! The next parent, source or added member, by stage
        size_t next{0};
        //! A walk under way for parents[next]
        std::optional<Ancestry> walk;
        std::vector<Key> walk_stack;
        //! A known walk set being copied into the walk, and how far
        std::optional<WalkRef> copying;
        size_t copy_at{0};
        //! The walk sets its sources came from: one reference each, released
        //! when the progress ends or the source is read again
        std::vector<WalkRef> walk_refs;
        //! Choosing variants: the variant of parents[next], and the source
        //! tested against it
        size_t variant_at{0}, source_at{0};
        bool replaced{false};
        bool variants_done{false};
        size_t base{0};
        //! Members of sources[next] read so far, merging
        size_t merge_at{0};
        std::optional<Ancestry> set;
        std::vector<Key> added;
        AncestryResult::Status status{AncestryResult::Status::OK};
        size_t walked{0}, merged{0}, looked_up{0};
        //! Step tokens charged for it since it last started from nothing,
        //! not counting its input charge
        uint64_t tokens{0};
        //! Of `tokens`, what its evictions of others' progress have spent
        uint64_t spent{0};
        //! Kept between steps, and the heap it was last counted at
        bool kept{false};
        size_t heap{0};
    };
    //! Tokens a body's current progress may still spend evicting others'.
    static uint64_t CreditOf(const Progress &progress) {
        return progress.tokens > progress.spent ? progress.tokens - progress.spent : 0;
    }
    /**
     * The eviction credit a body brings to making room, and what it evicts of
     * kept progress with it (§1.5 item 11, kept progress is evictable only by
     * more charged work).
     */
    struct ProgressCredit {
        uint64_t credit{0};
        //! Its own progress, never evicted for it
        Key self;
        //! Out: progress to end, least charged first, and the credit it spends
        std::vector<Key> evict;
        uint64_t spent{0};
    };
    /**
     * Kept progress `credit` may evict to free about `need` bytes: least
     * charged first, each only while the credit left exceeds its tokens, each
     * spending its tokens. Fills `credit.evict` and `credit.spent`, and returns
     * the bytes it frees, not counting set nodes other sets may share.
     */
    size_t PlanProgressEvictions(ProgressCredit &credit, size_t need) const;
    //! The kept progress of this body on this tip, started afresh if none.
    Progress &ProgressFor(const CTransactionRef &tx, const uint256 &tip);
    Progress *FindProgress(const Key &key);
    //! End a body's progress, releasing the walk sets it uses.
    void EndProgress(const Key &key);
    size_t ProgressCount() const { return m_progress.size(); }
    /**
     * Run at most about `units` of work: a body walked, a member merged or a
     * spender looked up is one. Returns the units used.
     */
    size_t Advance(Progress &progress, size_t units);
    /**
     * Whether every parent is still in the pool, with the incarnation and part
     * it had, and no new one has come. If not, the changed sources are read
     * again and the merge and lookups redone, by the next steps.
     */
    bool Revalidate(Progress &progress);
    //! The result of finished progress.
    AncestryResult ResultOf(const Progress &progress) const;
    /**
     * Build an ancestry at once, as Advance with no step limit would. The
     * result holds no reference: a walk set it built goes at once unless
     * something else uses it.
     */
    AncestryResult BuildAncestry(const CTransaction &tx);
    //! Walk sets kept: each goes with the last progress or body using it.
    size_t WalkSetCount() const { return m_walk_sets.size(); }
    //! The references to a walk set, 0 if there is none.
    size_t WalkSetUsers(const WalkRef &ref) const;
    //! A held body's ancestry, if built.
    const Ancestry *AncestryOf(const Key &key) const;

    bool DonorAtLimit(NodeId donor) const;

    /**
     * Charge a body's scripts to its donor and the node before running them.
     * A higher fee rate pays less, down to an eighth at 8x the relay floor, so a
     * flood at the floor can't use up what paying bodies need.
     *
     * @return false, charging nothing, if either bucket can't cover it. Then
     *         node_short says whether the node-wide bucket was the short one,
     *         and room_at_us when every short bucket will have refilled to this
     *         charge. A bucket holds a second's worth, and a charge over that is
     *         capped at it, so it waits for a full bucket.
     */
    bool ChargeScripts(NodeId donor, Amount fee, size_t size, size_t inputs,
                       int64_t floor_sat_per_kb, int64_t now_us,
                       bool *node_short = nullptr, int64_t *room_at_us = nullptr);
    /**
     * Charge a step of ancestry work before it runs: at most `wanted` units,
     * and what both buckets can pay. Returns the units charged, 0 if a bucket
     * is dry, with node_short and room_at_us as for ChargeScripts, room_at_us
     * being when both hold `wanted`.
     */
    size_t ChargeSteps(NodeId donor, size_t wanted, int64_t now_us,
                       bool *node_short = nullptr, int64_t *room_at_us = nullptr);
    //! Give back what a step charged and didn't use, or, negative, charge
    //! what it used beyond its charge.
    void AdjustSteps(NodeId donor, int64_t units);

    /**
     * The outpoints of `tx` at the outpoint limit, ascending: those with that
     * many other bodies in the pool already, held or live. A body that leaves
     * the pool frees its place at once.
     */
    std::vector<COutPoint> OutpointsAtLimit(const CTransaction &tx) const;

    /**
     * What to evict so that a new body of this size and fee rate fits: the lowest
     * fee rate the core named as evictable, then the lowest fee rate of the rest,
     * below its own, with each one's held descendants.
     *
     * @param protect    Never evicted, such as the new body's own ancestors;
     *                   none if unset
     * @param is_frozen  A frozen body stays
     * @param evictable  The core named this body at this incarnation
     * @param limit_usage  Holding's memory limit for this decision
     * @param usage      The new body's memory, `size` (its fee rate's size) if unset
     * @param credit     If given, kept progress it may evict goes after the
     *                   named bodies and before any by fee rate
     * @param by_fee_rate  Whether bodies below its fee rate may go: not for a
     *                   step, whose fee isn't validated yet
     * @return the keys to evict, in removal order, or nothing if it can't fit
     */
    std::optional<std::vector<Key>>
    PlanRoom(size_t size, Amount fee, const std::function<bool(const Key &)> &protect,
             const std::function<bool(const Key &)> &is_frozen,
             const std::function<bool(const Key &, uint64_t)> &evictable,
             size_t limit_usage = std::numeric_limits<size_t>::max(),
             std::optional<size_t> usage = std::nullopt, ProgressCredit *credit = nullptr,
             bool by_fee_rate = true) const;
    //! Bodies PlanRoom's cones have visited, for tests.
    uint64_t PlanVisits() const { return m_plan_visits; }
    //! Mempool ancestors walked by Insert building an ancestry itself, for tests.
    uint64_t InsertWalked() const { return m_insert_walked; }
    /**
     * What to evict to bring holding's memory down to `target`: bodies the
     * core named first, then the lowest fee rate, each with its held
     * descendants, never a frozen one. As much as it can, if not all.
     */
    std::vector<Key> PlanShrink(size_t target, const std::function<bool(const Key &)> &is_frozen,
                                const std::function<bool(const Key &, uint64_t)> &evictable,
                                bool by_fee_rate = true) const;

    /**
     * Hold a body in the mempool's held set, linked to `parents`, its parents
     * in the pool as BuildAncestry chose them. Without a built ancestry, both
     * are built here, and a body whose ancestry conflicts isn't held. Returns
     * it, or nullptr if it isn't held or was held already.
     */
    const Body *Insert(CTransactionRef tx, Amount fee, int sig_checks, Body body,
                       std::optional<std::vector<Key>> parents = std::nullopt);
    //! Evict one body, leaving any child in place: see WithDescendants.
    std::optional<HeldEntry> Remove(const Key &key);
    //! A body's held descendants, itself first, each after its parents among them.
    std::vector<Key> WithDescendants(const Key &key) const;
    /**
     * For PlanRoom: `key`'s held descendants not in `planned`, parents first,
     * or nothing if one of them is kept or has a child in `blocked`. Then the
     * bodies the walk passed on its way to that one are added to `blocked`:
     * each has it below. A planned body's descendants are all planned, so
     * they aren't walked.
     */
    std::optional<std::vector<Key>> PlanCone(const Key &key, const std::set<Key> &planned,
                                             std::set<Key> &blocked,
                                             const std::function<bool(const Key &)> &kept) const;
    //! The held descendants of a body in the pool, held or not, parents first.
    std::vector<Key> HeldDescendantsOf(const Key &key) const;
    /** Evict every body for a new tip, returning them, parents last. */
    std::vector<HeldEntry> ClearForTip();

    /**
     * A voted-out mempool body was replaced in place by its frozen variant,
     * which has its TxId, and so its outputs and its children. Ancestry and
     * walk sets built before still list the loser. Rather than rewrite them
     * under one hold, the loser stands for its winner when they're read, until
     * the next tip clears every set. Each entry is charged to Usage. A set can
     * then list both the loser and its winner, which is harmless: they read as
     * one body.
     *
     * The incarnations are the loser's when replaced and the winner's then. A
     * progress that recorded the loser at that incarnation is still current
     * while the winner is at its own: substitution alone never redoes work.
     */
    void Substitute(const Key &loser, uint64_t loser_incarnation, const Key &winner,
                    uint64_t winner_incarnation);
    //! The body a key stands for: its winner if it was replaced, else itself.
    Key Canon(const Key &key) const;
    //! Whether a set lists this key, or a loser it replaced.
    bool InSet(const Ancestry &set, const Key &key) const;
    size_t Substitutions() const { return m_substituted.size(); }
    /** The held bodies, parents before children. */
    std::vector<const HeldEntry *> Ordered() const;
    /**
     * A body in the pool, live or held, with its incarnation (its entry id) and
     * its parents in the pool, as the mempool links them.
     */
    struct PoolBody {
        CTransactionRef tx;
        bool held{false};
        uint64_t incarnation{0};
        std::vector<Key> parents;
    };
    std::optional<PoolBody> FindInPool(const Key &key) const;
    //! Every body in the pool with this TxId, live first: variants, at most a few.
    std::optional<std::vector<PoolBody>> Variants(const TxId &txid) const;
    /**
     * The parents a body with these inputs links to. For an input naming a TxId
     * with several bodies in the pool, the live one, else the earliest held: a
     * child of a variant pair never has both as parents, though its ancestry
     * set may list a replaced loser beside its winner (Substitute).
     */
    std::vector<Key> ParentLinksFor(const CTransaction &tx) const;
    //! A body's children in the pool, live and held, in key order.
    std::vector<Key> ChildrenOf(const Key &parent) const;
    //! The first child of `parent` after `after`, or the first if none is given.
    std::optional<Key> ChildAfter(const Key &parent, const std::optional<Key> &after) const;

    /**
     * The conflict map (§1.5 item 11): every body in the pool, live and held,
     * that spends this outpoint, from the mempool's two spender indexes. Two
     * bodies conflict exactly when they share an entry.
     */
    std::optional<std::vector<Spender>> SpendersOf(const COutPoint &outpoint) const;
    //! The live spender of an outpoint. The live pool is conflict-free.
    std::optional<Key> MempoolSpenderOf(const COutPoint &outpoint) const;
    //! Whether any body in the pool but `self` spends this outpoint.
    bool SpentByOther(const COutPoint &outpoint, const Key &self) const;
    /**
     * Whether this class and the held set agree: the same bodies, each with
     * its entry, and the counts kept from them. For -snowstormcheckmap.
     */
    bool Consistent() const;

private:
    struct RateKey {
        int64_t rate;
        Key key;
        bool operator<(const RateKey &o) const {
            return rate != o.rate ? rate < o.rate : key < o.key;
        }
    };
    static int64_t RateOf(Amount fee, size_t size);
    //! A held body's memory, the mempool's and this class's.
    size_t UsageOfHeld(const Body &body) const;

    /**
     * The mempool, read and changed under its lock, which every caller holds.
     * The analysis can't follow that lock through this reference, so the
     * accessors below assert it as they run.
     */
    CTxMemPool &m_mempool;
    const HeldEntry *HeldOf(const Key &key) const;
    std::vector<const HeldEntry *> HeldVariants(const TxId &txid) const;
    std::span<const PoolKey> HeldSpenders(const COutPoint &outpoint) const;
    std::vector<PoolKey> HeldChildren(const Key &parent) const;
    CTransactionRef LiveSpender(const COutPoint &outpoint) const;
    std::vector<PoolKey> HeldDescendants(const Key &key) const;
    std::vector<const HeldEntry *> HeldOrdered() const;
    size_t HeldUsage() const;
    //! The live entry with this key, if any.
    std::optional<CTxMemPool::txiter> Live(const Key &key) const;
    //! The live entry with this TxId, if any.
    std::optional<CTxMemPool::txiter> LiveByTxId(const TxId &txid) const;
    const HeldEntry *Hold(CTransactionRef tx, Amount fee, int sig_checks,
                          std::vector<PoolKey> parents);
    std::optional<HeldEntry> Evict(const Key &key);

    const Limits m_limits;
    //! Every set node made by this holding, counted while any set has it.
    //! First, so it outlives them.
    std::atomic<size_t> m_node_bytes{0};
    std::map<Key, Body> m_bodies;
    //! The walk reference vectors of m_bodies
    size_t m_body_refs_heap{0};
    static const size_t BODY_USAGE;
    //! A body's position by fee rate, lowest first.
    std::set<RateKey> m_by_rate;
    KeyPriority m_priority;
    //! A live body's live ancestry, itself included, while a progress or a
    //! held body uses it. It can't change while that incarnation lives within a
    //! tip: an ancestor leaves only with it, or for a block.
    struct WalkSet {
        Ancestry set;
        size_t users{0};
    };
    std::map<WalkRef, WalkSet> m_walk_sets;
    //! Run a progress to the end, holding its references.
    Progress BuildProgress(const CTransaction &tx);
    //! A walk set for this live body as it is now, if one is kept.
    WalkSet *CurrentWalkSet(const Key &key, WalkRef *ref = nullptr);
    void AcquireWalkSet(const WalkRef &ref);
    void ReleaseWalkSet(const WalkRef &ref);
    //! Release every reference a progress holds.
    void ReleaseProgress(Progress &progress);
    std::map<Key, Progress> m_progress;
    //! The vectors of kept progress
    size_t m_progress_heap{0};
    //! Count a kept progress's vectors again after it changed.
    void Recount(Progress &progress);
    size_t AdvanceUncounted(Progress &progress, size_t units);
    bool RevalidateUncounted(Progress &progress);
    std::map<NodeId, size_t> m_per_donor;
    size_t m_bytes{0};

    //! Loser to winner, and each winner's losers: see Substitute.
    struct Substitution {
        Key winner;
        uint64_t loser_incarnation{0};
        uint64_t winner_incarnation{0};
    };
    std::map<Key, Substitution> m_substituted;
    //! Whether a parent recorded at this key, incarnation and held state is
    //! still the body it was, directly or through a substitution.
    bool StillCurrent(const Key &key, uint64_t incarnation, bool held) const;
    std::set<std::pair<Key, Key>> m_substitutes;
    //! Work done, for tests
    mutable uint64_t m_plan_visits{0};
    mutable uint64_t m_ancestor_visits{0};
    uint64_t m_insert_walked{0};

    struct Bucket {
        double tokens{0};
        int64_t updated_us{0};
        bool started{false};
    };
    static double Refill(Bucket &bucket, uint64_t rate, int64_t now_us);
    //! When a bucket at `tokens` will hold `cost`, refilling at `rate` a second.
    static int64_t RoomAt(double tokens, double cost, uint64_t rate, int64_t now_us);
    Bucket m_node_bucket;
    std::map<NodeId, Bucket> m_donor_buckets;
};

} // namespace node

#endif // BITCOIN_NODE_SNOWSTORM_HOLDING_H
