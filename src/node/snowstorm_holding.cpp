// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_holding.h>

#include <random.h>

#include <algorithm>
#include <cmath>
#include <deque>
#include <limits>

namespace node {

namespace {
//! A mint input has no outpoint to spend.
bool SpendsAnOutput(const CTxIn &in) {
    return in.nFlags != 3;
}
//! Most donors the buckets remember. A new donor past this starts a new table:
//! it can only be given a full bucket, and the node-wide one still applies.
constexpr size_t MAX_DONOR_BUCKETS{1024};
} // namespace

SnowstormHolding::Limits SnowstormHolding::LimitsFor(uint64_t max_set) {
    Limits limits;
    limits.max_bodies = std::max<uint64_t>(16, max_set / 64);
    limits.max_per_donor = std::max<size_t>(4, limits.max_bodies / 16);
    return limits;
}

SnowstormHolding::SnowstormHolding(Limits limits, CTxMemPool &mempool)
    : m_mempool(mempool), m_limits(limits),
      m_priority{[] {
          FastRandomContext rng;
          return KeyPriority{rng.rand64(), rng.rand64()};
      }()} {}

const HeldEntry *SnowstormHolding::HeldOf(const Key &key) const NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.FindHeld(key);
}

std::vector<const HeldEntry *> SnowstormHolding::HeldVariants(const TxId &txid) const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.FindHeldByTxId(txid);
}

std::span<const PoolKey> SnowstormHolding::HeldSpenders(const COutPoint &outpoint) const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.HeldSpendersOf(outpoint);
}

std::optional<CTxMemPool::txiter> SnowstormHolding::LiveByTxId(const TxId &txid) const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.GetIter(txid);
}

std::optional<CTxMemPool::txiter> SnowstormHolding::Live(const Key &key) const {
    const auto it{LiveByTxId(key.txid)};
    if (!it || (**it)->GetTx().GetHash() != key.hash) return std::nullopt;
    return it;
}

CTransactionRef SnowstormHolding::LiveSpender(const COutPoint &outpoint) const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.GetConflictTx(outpoint);
}

std::vector<PoolKey> SnowstormHolding::HeldChildren(const Key &parent) const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.HeldChildrenOf(parent);
}

std::vector<PoolKey> SnowstormHolding::HeldDescendants(const Key &key) const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.HeldDescendantsOf(key);
}

std::vector<const HeldEntry *> SnowstormHolding::HeldOrdered() const
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.HeldOrdered();
}

const HeldEntry *SnowstormHolding::Hold(CTransactionRef tx, Amount fee, int sig_checks,
                                        std::vector<PoolKey> parents)
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.Hold(std::move(tx), fee, sig_checks, std::move(parents));
}

std::optional<HeldEntry> SnowstormHolding::Evict(const Key &key) NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.EvictHeld(key);
}

int64_t SnowstormHolding::RateOf(Amount fee, size_t size) {
    return (fee / SATOSHI) * 1000 / int64_t(std::max<size_t>(size, 1));
}

const SnowstormHolding::Body *SnowstormHolding::Find(const Key &key) const {
    auto it{m_bodies.find(key)};
    return it == m_bodies.end() ? nullptr : &it->second;
}

const SnowstormHolding::Body *SnowstormHolding::FindByTxId(const TxId &txid) const {
    auto it{m_bodies.lower_bound(Key{txid, TxHash{}})};
    return it != m_bodies.end() && it->first.txid == txid ? &it->second : nullptr;
}

bool SnowstormHolding::Spends(const COutPoint &outpoint) const {
    return !HeldSpenders(outpoint).empty();
}

namespace {
SnowstormHolding::PoolBody LiveBody(const CTxMemPoolEntry &entry) {
    SnowstormHolding::PoolBody body{entry.GetSharedTx(), /*held=*/false, entry.GetEntryId(), {}};
    for (const auto &parent : entry.GetMemPoolParentsConst()) {
        body.parents.push_back(PoolKey::Of(parent.get()->GetTx()));
    }
    return body;
}
SnowstormHolding::PoolBody HeldBody(const HeldEntry &entry) {
    return {entry.tx, /*held=*/true, entry.entry_id, entry.parents};
}
} // namespace

std::optional<SnowstormHolding::PoolBody> SnowstormHolding::FindInPool(const Key &key) const {
    if (const auto live{Live(key)}) return LiveBody(***live);
    if (const HeldEntry *held{HeldOf(key)}) return HeldBody(*held);
    return std::nullopt;
}

std::optional<std::vector<SnowstormHolding::PoolBody>>
SnowstormHolding::Variants(const TxId &txid) const {
    std::vector<PoolBody> variants;
    if (const auto live{LiveByTxId(txid)}) variants.push_back(LiveBody(***live));
    for (const HeldEntry *held : HeldVariants(txid)) variants.push_back(HeldBody(*held));
    if (variants.empty()) return std::nullopt;
    return variants;
}

std::vector<SnowstormHolding::Key>
SnowstormHolding::ParentLinksFor(const CTransaction &tx) const {
    std::vector<Key> parents;
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        const auto variants{Variants(in.prevout.GetTxId())};
        if (!variants) continue;
        const PoolBody *chosen{nullptr};
        for (const PoolBody &node : *variants) {
            if (!node.held) {
                chosen = &node;
                break;
            }
            if (!chosen || node.incarnation < chosen->incarnation) chosen = &node;
        }
        const Key key{KeyOf(*chosen->tx)};
        if (std::find(parents.begin(), parents.end(), key) == parents.end()) {
            parents.push_back(key);
        }
    }
    return parents;
}

std::vector<SnowstormHolding::Key> SnowstormHolding::ChildrenOf(const Key &parent) const {
    std::vector<Key> children{HeldChildren(parent)};
    if (const auto live{Live(parent)}) {
        for (const auto &child : (**live)->GetMemPoolChildrenConst()) {
            children.push_back(PoolKey::Of(child.get()->GetTx()));
        }
    }
    std::sort(children.begin(), children.end());
    children.erase(std::unique(children.begin(), children.end()), children.end());
    return children;
}

std::optional<SnowstormHolding::Key>
SnowstormHolding::ChildAfter(const Key &parent, const std::optional<Key> &after) const {
    for (const Key &child : ChildrenOf(parent)) {
        if (!after || *after < child) return child;
    }
    return std::nullopt;
}

std::vector<const SnowstormHolding::Body *>
SnowstormHolding::HeldParents(const CTransaction &tx) const {
    const auto node{FindInPool(KeyOf(tx))};
    std::vector<const Body *> parents;
    for (const Key &parent : node ? node->parents : ParentLinksFor(tx)) {
        if (const Body *body{Find(parent)}) parents.push_back(body);
    }
    return parents;
}

int SnowstormHolding::DepthOf(const CTransaction &tx) const {
    int depth{0};
    for (const Body *parent : HeldParents(tx)) {
        depth = std::max(depth, parent->depth + 1);
    }
    return depth;
}

std::set<SnowstormHolding::Key>
SnowstormHolding::HeldAncestors(const CTransaction &tx) const {
    std::set<Key> found;
    std::deque<const CTransaction *> work{&tx};
    while (!work.empty()) {
        const CTransaction *next{work.front()};
        work.pop_front();
        for (const Body *parent : HeldParents(*next)) {
            if (found.insert(KeyOf(*parent->entry->tx)).second) {
                work.push_back(parent->entry->tx.get());
            }
        }
    }
    return found;
}

bool SnowstormHolding::DonorAtLimit(NodeId donor) const {
    auto it{m_per_donor.find(donor)};
    return it != m_per_donor.end() && it->second >= m_limits.max_per_donor;
}

double SnowstormHolding::Refill(Bucket &bucket, uint64_t rate, int64_t now_us) {
    // Holds a second's worth.
    if (!bucket.started) {
        bucket.tokens = double(rate);
        bucket.started = true;
    } else if (now_us > bucket.updated_us) {
        bucket.tokens = std::min(double(rate),
                                 bucket.tokens + double(rate) *
                                                     double(now_us - bucket.updated_us) / 1e6);
    }
    bucket.updated_us = std::max(bucket.updated_us, now_us);
    return bucket.tokens;
}

int64_t SnowstormHolding::RoomAt(double tokens, double cost, uint64_t rate,
                                 int64_t now_us) {
    if (tokens >= cost) return now_us;
    if (rate == 0) return std::numeric_limits<int64_t>::max();
    return now_us + int64_t(std::ceil((cost - tokens) * 1e6 / double(rate)));
}

bool SnowstormHolding::ChargeScripts(NodeId donor, Amount fee, size_t size,
                                     size_t inputs, int64_t floor_sat_per_kb,
                                     int64_t now_us, bool *node_short,
                                     int64_t *room_at_us) {
    const int64_t rate{RateOf(fee, size)};
    const int64_t multiple{
        std::clamp<int64_t>(rate / std::max<int64_t>(floor_sat_per_kb, 1), 1, 8)};
    const double cost{double(std::max<size_t>(inputs, 1)) / double(multiple)};
    const double node_tokens{Refill(m_node_bucket, m_limits.budget_rate, now_us)};
    // A bucket holds a second's worth. A larger charge is capped at that, so it
    // waits for a full bucket rather than never fitting.
    const uint64_t donor_rate{m_limits.budget_rate / m_limits.donor_rate_divisor};
    const double node_cost{std::min(cost, double(m_limits.budget_rate))};
    const double donor_cost{std::min(cost, double(donor_rate))};
    if (m_donor_buckets.size() >= MAX_DONOR_BUCKETS && !m_donor_buckets.count(donor)) {
        m_donor_buckets.clear();
    }
    Bucket &donor_bucket{m_donor_buckets[donor]};
    const double donor_tokens{Refill(donor_bucket, donor_rate, now_us)};
    if (node_tokens < node_cost || donor_tokens < donor_cost) {
        if (node_short) *node_short = node_tokens < node_cost;
        if (room_at_us) {
            *room_at_us =
                std::max(RoomAt(node_tokens, node_cost, m_limits.budget_rate, now_us),
                         RoomAt(donor_tokens, donor_cost, donor_rate, now_us));
        }
        return false;
    }
    m_node_bucket.tokens -= node_cost;
    donor_bucket.tokens -= donor_cost;
    return true;
}

std::vector<COutPoint> SnowstormHolding::OutpointsAtLimit(const CTransaction &tx) const {
    // The same body again, held or live, takes no other place.
    const Key self{KeyOf(tx)};
    std::vector<COutPoint> listed;
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        const auto held{HeldSpenders(in.prevout)};
        size_t others{size_t(std::count_if(held.begin(), held.end(),
                                           [&](const PoolKey &key) { return !(key == self); }))};
        if (const auto live{LiveSpender(in.prevout)}; live && live->GetHash() != tx.GetHash()) {
            ++others;
        }
        if (others >= m_limits.max_per_outpoint) listed.push_back(in.prevout);
    }
    std::sort(listed.begin(), listed.end());
    listed.erase(std::unique(listed.begin(), listed.end()), listed.end());
    return listed;
}

std::optional<std::vector<SnowstormHolding::Key>> SnowstormHolding::PlanRoom(
    size_t size, Amount fee, const std::set<Key> &protect,
    const std::function<bool(const Key &)> &is_frozen,
    const std::function<bool(const Key &, uint64_t)> &evictable) const {
    if (size > m_limits.max_bytes) return std::nullopt;
    std::vector<Key> plan;
    std::set<Key> planned;
    size_t bodies{m_bodies.size()};
    size_t bytes{m_bytes};
    const auto fits{[&] {
        return bodies < m_limits.max_bodies && bytes + size <= m_limits.max_bytes;
    }};
    const auto add{[&](const Key &candidate) {
        const std::vector<Key> cone{WithDescendants(candidate)};
        for (const Key &key : cone) {
            if (protect.count(key) || is_frozen(key)) return false;
        }
        // Children first, so a removal never leaves one without its parent.
        for (auto it{cone.rbegin()}; it != cone.rend(); ++it) {
            if (planned.insert(*it).second) {
                plan.push_back(*it);
                --bodies;
                bytes -= m_bodies.at(*it).entry->tx->GetTotalSize();
            }
        }
        return true;
    }};
    const int64_t own_rate{RateOf(fee, size)};
    for (const bool named : {true, false}) {
        for (const auto &[rate, key] : m_by_rate) {
            if (fits()) break;
            if (!named && rate >= own_rate) break;
            if (planned.count(key)) continue;
            if (named && !evictable(key, m_bodies.at(key).entry->entry_id)) continue;
            add(key);
        }
    }
    if (!fits()) return std::nullopt;
    return plan;
}

const SnowstormHolding::WalkSet *SnowstormHolding::WalkSetOf(const Key &key, size_t limit,
                                                              size_t &walked) {
    if (auto it{m_walk_sets.find(key)}; it != m_walk_sets.end()) return &it->second;
    Ancestry set{m_priority};
    std::vector<Key> stack{key};
    while (!stack.empty()) {
        const Key next{stack.back()};
        stack.pop_back();
        if (!set.insert(next)) continue;
        if (++walked > limit) return nullptr;
        const auto node{FindInPool(next)};
        if (!node) continue;
        for (const Key &parent : node->parents) {
            if (set.contains(parent)) continue;
            // A parent's walk set already holds its whole ancestry.
            if (auto cached{m_walk_sets.find(parent)}; cached != m_walk_sets.end()) {
                cached->second.set.ForEach(0, cached->second.set.size(),
                                           [&](const Key &member) { set.insert(member); });
                continue;
            }
            stack.push_back(parent);
        }
    }
    return &m_walk_sets.emplace(key, WalkSet{std::move(set), 0}).first->second;
}

SnowstormHolding::AncestryResult SnowstormHolding::BuildAncestry(const CTransaction &tx,
                                                                 size_t walk_limit) {
    using Status = AncestryResult::Status;
    AncestryResult result;
    const Key self{KeyOf(tx)};
    result.parents = ParentLinksFor(tx);
    // Each parent's own ancestry: a held parent's set, or a live parent's walk
    // set.
    const auto source_of{[&](const Key &parent) -> const Ancestry * {
        if (const Body *body{Find(parent)}) {
            return body->ancestry ? &*body->ancestry : nullptr;
        }
        const size_t remaining{walk_limit > result.walked ? walk_limit - result.walked : 0};
        const WalkSet *walk{WalkSetOf(parent, remaining, result.walked)};
        return walk ? &walk->set : nullptr;
    }};
    std::vector<const Ancestry *> sources;
    for (const Key &parent : result.parents) {
        const Ancestry *source{source_of(parent)};
        if (!source && !Find(parent)) {
            result.status = Status::WALK_LIMIT;
            return result;
        }
        sources.push_back(source);
    }
    // Variants: an input naming a TxId with several bodies in the pool links to
    // the one already in its ancestry through another input, if any.
    for (size_t i{0}; i < result.parents.size(); ++i) {
        const auto variants{Variants(result.parents[i].txid)};
        if (!variants || variants->size() < 2) continue;
        for (const PoolBody &variant : *variants) {
            const Key candidate{KeyOf(*variant.tx)};
            if (candidate == result.parents[i]) continue;
            const bool in_another{[&] {
                for (size_t j{0}; j < sources.size(); ++j) {
                    if (j != i && sources[j] && sources[j]->contains(candidate)) return true;
                }
                return false;
            }()};
            if (!in_another) continue;
            result.parents[i] = candidate;
            sources[i] = source_of(candidate);
            if (!sources[i] && !variant.held) {
                result.status = Status::WALK_LIMIT;
                return result;
            }
            break;
        }
    }
    for (const Key &parent : result.parents) {
        if (!Find(parent)) result.walk_parents.push_back(parent);
    }
    // Start from the largest, and merge another only when it doesn't nest.
    size_t base{0};
    for (size_t i{0}; i < sources.size(); ++i) {
        if (sources[i] && sources[base] && sources[i]->size() > sources[base]->size()) base = i;
    }
    Ancestry set{m_priority};
    if (!sources.empty() && sources[base]) set = *sources[base];
    std::vector<Key> added;
    for (size_t i{0}; i < sources.size(); ++i) {
        if (i == base) continue;
        if (set.contains(result.parents[i])) continue;
        if (!sources[i]) {
            if (set.insert(result.parents[i])) added.push_back(result.parents[i]);
            continue;
        }
        sources[i]->ForEach(0, sources[i]->size(), [&](const Key &member) {
            ++result.merged;
            if (set.insert(member)) added.push_back(member);
        });
    }
    if (!sources.empty() && !sources[base] && set.insert(result.parents[base])) {
        added.push_back(result.parents[base]);
    }
    set.insert(self);
    added.push_back(self);
    // Exact: two members that conflict were both in one source, checked when
    // its body entered, or one of them is new here and its lookup finds the other.
    for (const Key &member : added) {
        std::optional<PoolBody> node;
        if (!(member == self)) node = FindInPool(member);
        const CTransaction *body{member == self ? &tx : node ? node->tx.get() : nullptr};
        if (!body) continue;
        for (const CTxIn &in : body->vin) {
            if (!SpendsAnOutput(in)) continue;
            const auto spenders{SpendersOf(in.prevout)};
            if (!spenders) continue;
            for (const Spender &spender : *spenders) {
                ++result.looked_up;
                if (!(spender.key == member) && set.contains(spender.key)) {
                    result.status = Status::CONFLICT;
                    return result;
                }
            }
        }
    }
    result.set = std::move(set);
    return result;
}

void SnowstormHolding::ReleaseUnusedWalkSets() {
    for (auto it{m_walk_sets.begin()}; it != m_walk_sets.end();) {
        it = it->second.users == 0 ? m_walk_sets.erase(it) : std::next(it);
    }
}

const SnowstormHolding::Ancestry *SnowstormHolding::AncestryOf(const Key &key) const {
    const Body *body{Find(key)};
    return body && body->ancestry ? &*body->ancestry : nullptr;
}

void SnowstormHolding::OnMempoolRemove(const Key &key) {
    m_walk_sets.erase(key);
}

const SnowstormHolding::Body *SnowstormHolding::Insert(CTransactionRef tx, Amount fee,
                                                       int sig_checks, Body body,
                                                       std::optional<std::vector<Key>> parents) {
    const Key key{KeyOf(*tx)};
    if (m_bodies.count(key)) return nullptr;
    if (!body.ancestry) {
        AncestryResult built{BuildAncestry(*tx, std::numeric_limits<size_t>::max())};
        if (built.status != AncestryResult::Status::OK) return nullptr;
        body.ancestry = std::move(built.set);
        parents = std::move(built.parents);
        body.walk_parents = std::move(built.walk_parents);
    }
    std::vector<PoolKey> links{parents ? std::move(*parents) : ParentLinksFor(*tx)};
    const size_t size{tx->GetTotalSize()};
    body.entry = Hold(std::move(tx), fee, sig_checks, std::move(links));
    if (!body.entry) return nullptr;
    for (const Key &parent : body.walk_parents) {
        if (auto walk{m_walk_sets.find(parent)}; walk != m_walk_sets.end()) ++walk->second.users;
    }
    m_bytes += size;
    ++m_per_donor[body.first_donor];
    m_by_rate.insert(RateKey{RateOf(fee, size), key});
    return &m_bodies.emplace(key, body).first->second;
}

std::optional<HeldEntry> SnowstormHolding::Remove(const Key &key) {
    auto it{m_bodies.find(key)};
    if (it == m_bodies.end()) return std::nullopt;
    const Body body{it->second};
    m_bodies.erase(it);
    for (const Key &parent : body.walk_parents) {
        auto walk{m_walk_sets.find(parent)};
        if (walk != m_walk_sets.end() && --walk->second.users == 0) m_walk_sets.erase(walk);
    }
    const size_t size{body.entry->tx->GetTotalSize()};
    m_bytes -= size;
    if (auto donor{m_per_donor.find(body.first_donor)};
        donor != m_per_donor.end() && --donor->second == 0) {
        m_per_donor.erase(donor);
    }
    m_by_rate.erase(RateKey{RateOf(body.entry->fee, size), key});
    return Evict(key);
}

std::vector<SnowstormHolding::Key>
SnowstormHolding::WithDescendants(const Key &key) const {
    // Callers remove in reverse, children first, so a removal never leaves a
    // body without its parent.
    std::vector<Key> cone{key};
    for (const Key &descendant : HeldDescendants(key)) cone.push_back(descendant);
    return cone;
}

std::vector<SnowstormHolding::Key> SnowstormHolding::HeldDescendantsOf(const Key &key) const {
    return HeldDescendants(key);
}

std::vector<HeldEntry> SnowstormHolding::ClearForTip() {
    std::vector<const HeldEntry *> ordered{HeldOrdered()};
    std::vector<Key> keys;
    keys.reserve(ordered.size());
    for (auto it{ordered.rbegin()}; it != ordered.rend(); ++it) {
        keys.push_back(KeyOf(*(*it)->tx));
    }
    std::vector<HeldEntry> bodies;
    bodies.reserve(keys.size());
    for (const Key &key : keys) {
        if (auto entry{Evict(key)}) bodies.push_back(std::move(*entry));
    }
    m_bodies.clear();
    m_walk_sets.clear();
    m_by_rate.clear();
    m_per_donor.clear();
    m_bytes = 0;
    return bodies;
}

std::vector<const HeldEntry *> SnowstormHolding::Ordered() const {
    return HeldOrdered();
}

std::optional<std::vector<SnowstormHolding::Spender>>
SnowstormHolding::SpendersOf(const COutPoint &outpoint) const {
    std::vector<Spender> spenders;
    if (const auto live{LiveSpender(outpoint)}) spenders.push_back({KeyOf(*live), false});
    for (const PoolKey &held : HeldSpenders(outpoint)) spenders.push_back({held, true});
    if (spenders.empty()) return std::nullopt;
    return spenders;
}

std::optional<SnowstormHolding::Key>
SnowstormHolding::MempoolSpenderOf(const COutPoint &outpoint) const {
    if (const auto live{LiveSpender(outpoint)}) return KeyOf(*live);
    return std::nullopt;
}

bool SnowstormHolding::SpentByOther(const COutPoint &outpoint, const Key &self) const {
    if (const auto live{LiveSpender(outpoint)}; live && !(KeyOf(*live) == self)) return true;
    const auto held{HeldSpenders(outpoint)};
    return std::any_of(held.begin(), held.end(), [&](const PoolKey &key) { return !(key == self); });
}

bool SnowstormHolding::Consistent() const {
    // The same bodies as the held set, each pointing at its entry.
    const std::vector<const HeldEntry *> held{HeldOrdered()};
    if (held.size() != m_bodies.size() || m_by_rate.size() != m_bodies.size()) return false;
    size_t bytes{0};
    std::map<NodeId, size_t> per_donor;
    for (const HeldEntry *entry : held) {
        const Key key{KeyOf(*entry->tx)};
        auto it{m_bodies.find(key)};
        if (it == m_bodies.end() || it->second.entry != entry) return false;
        if (!m_by_rate.count(RateKey{RateOf(entry->fee, entry->tx->GetTotalSize()), key})) {
            return false;
        }
        bytes += entry->tx->GetTotalSize();
        ++per_donor[it->second.first_donor];
    }
    return bytes == m_bytes && per_donor == m_per_donor;
}

} // namespace node
