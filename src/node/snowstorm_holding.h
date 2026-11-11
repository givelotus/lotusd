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

    struct Limits {
        //! H: bodies held at once
        size_t max_bodies{16};
        size_t max_bytes{32 * 1024 * 1024};
        //! Bodies held at once for one first donor
        size_t max_per_donor{4};
        //! The outpoint limit: bodies in the pool at once per spent outpoint,
        //! the mempool's included
        size_t max_per_outpoint{3};
        //! Held ancestors above a held body
        int max_depth{3};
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
        int depth{0};
        //! Itself and its ancestors in the pool. Empty if never built.
        std::optional<Ancestry> ancestry;
        //! Live parents whose walk sets its ancestry used
        std::vector<Key> walk_parents;
    };

    /** What BuildAncestry found for a body not yet in the pool. */
    struct AncestryResult {
        enum class Status {
            //! Conflict-free: `set` is its ancestry.
            OK,
            //! Two members of its ancestry spend one outpoint, or it would
            //! displace one of its ancestors: no state can hold it.
            CONFLICT,
            //! A walk of a live parent's ancestry passed the limit.
            WALK_LIMIT,
        };
        Status status{Status::OK};
        std::optional<Ancestry> set;
        std::vector<Key> parents;
        std::vector<Key> walk_parents;
        //! Work done: live bodies walked, members merged, spenders tested
        size_t walked{0}, merged{0}, looked_up{0};
    };

    SnowstormHolding(Limits limits, CTxMemPool &mempool);

    const Limits &limits() const { return m_limits; }
    size_t Size() const { return m_bodies.size(); }
    size_t Bytes() const { return m_bytes; }
    const Body *Find(const Key &key) const;
    //! Any held body with this TxId. Variants have the same outputs.
    const Body *FindByTxId(const TxId &txid) const;
    //! Whether a held body spends this outpoint now.
    bool Spends(const COutPoint &outpoint) const;

    //! Held bodies whose outputs `tx` spends, through its parent links.
    std::vector<const Body *> HeldParents(const CTransaction &tx) const;
    //! Held ancestors above a body with these inputs: 0 if it has no held parent.
    int DepthOf(const CTransaction &tx) const;
    //! Keys of `tx`'s held ancestors.
    std::set<Key> HeldAncestors(const CTransaction &tx) const;

    /**
     * Build the ancestry of a body not in the pool and check it's conflict-free
     * (§1.5 item 11, ancestry consistency). Its set comes from its held parents'
     * sets, merged only when neither contains the other parent, and from a walk
     * set per live parent, built here once with at most `walk_limit` bodies
     * walked and kept for its siblings. Then every spender of an input of the
     * body, or of a member newly added to the set, is tested for membership.
     */
    AncestryResult BuildAncestry(const CTransaction &tx, size_t walk_limit);
    //! Free the walk sets no held body uses.
    void ReleaseUnusedWalkSets();
    size_t WalkSetCount() const { return m_walk_sets.size(); }
    //! A held body's ancestry, if built.
    const Ancestry *AncestryOf(const Key &key) const;
    //! A live body left: its walk set goes with it. Held bodies keep their sets.
    void OnMempoolRemove(const Key &key);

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
     * @param protect    Never evicted, such as the new body's own ancestors
     * @param is_frozen  A frozen body stays
     * @param evictable  The core named this body at this incarnation
     * @return the keys to evict, in removal order, or nothing if it can't fit
     */
    std::optional<std::vector<Key>>
    PlanRoom(size_t size, Amount fee, const std::set<Key> &protect,
             const std::function<bool(const Key &)> &is_frozen,
             const std::function<bool(const Key &, uint64_t)> &evictable) const;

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
    //! The held descendants of a body in the pool, held or not, parents first.
    std::vector<Key> HeldDescendantsOf(const Key &key) const;
    /** Evict every body for a new tip, returning them, parents last. */
    std::vector<HeldEntry> ClearForTip();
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
     * child of a variant pair never has both as parents.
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
    //! The live entry with this key, if any.
    std::optional<CTxMemPool::txiter> Live(const Key &key) const;
    //! The live entry with this TxId, if any.
    std::optional<CTxMemPool::txiter> LiveByTxId(const TxId &txid) const;
    const HeldEntry *Hold(CTransactionRef tx, Amount fee, int sig_checks,
                          std::vector<PoolKey> parents);
    std::optional<HeldEntry> Evict(const Key &key);

    const Limits m_limits;
    std::map<Key, Body> m_bodies;
    //! A body's position by fee rate, lowest first.
    std::set<RateKey> m_by_rate;
    KeyPriority m_priority;
    //! A live body's live ancestry, itself included, while held bodies use it.
    //! It can't change while the body lives within a tip.
    struct WalkSet {
        Ancestry set;
        size_t users{0};
    };
    std::map<Key, WalkSet> m_walk_sets;
    //! The walk set of a live body, walking at most `limit` new bodies.
    const WalkSet *WalkSetOf(const Key &key, size_t limit, size_t &walked);
    std::map<NodeId, size_t> m_per_donor;
    size_t m_bytes{0};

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
