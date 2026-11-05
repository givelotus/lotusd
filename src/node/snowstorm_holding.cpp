// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_holding.h>

#include <random.h>

#include <algorithm>
#include <cmath>
#include <deque>
#include <limits>
#include <utility>

namespace node {

namespace {
//! A mint input has no outpoint to spend.
bool SpendsAnOutput(const CTxIn &in) {
    return in.nFlags != 3;
}
//! Most donors the buckets remember. A new donor past this starts a new table:
//! it can only be given a full bucket, and the node-wide one still applies.
constexpr size_t MAX_DONOR_BUCKETS{1024};
//! Below every key, to start a range of links.
SnowstormHolding::Key LowestKey() {
    return SnowstormHolding::Key{TxId{uint256{}}, TxHash{uint256{}}};
}
} // namespace

SnowstormHolding::Limits SnowstormHolding::LimitsFor(uint64_t max_set) {
    Limits limits;
    limits.max_bodies = std::max<uint64_t>(16, max_set / 64);
    limits.max_per_donor = std::max<size_t>(4, limits.max_bodies / 16);
    return limits;
}

SnowstormHolding::SnowstormHolding(Limits limits)
    : m_limits(limits),
      m_priority{[] {
          FastRandomContext rng;
          return KeyPriority{rng.rand64(), rng.rand64()};
      }()} {}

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

const std::vector<SnowstormHolding::Node> *SnowstormHolding::Variants(const TxId &txid) const {
    auto it{m_pool.find(txid)};
    return it == m_pool.end() ? nullptr : &it->second;
}

const SnowstormHolding::Node *SnowstormHolding::FindNode(const Key &key) const {
    if (const auto *variants{Variants(key.txid)}) {
        for (const Node &node : *variants) {
            if (node.tx->GetHash() == key.hash) return &node;
        }
    }
    return nullptr;
}

SnowstormHolding::Node *SnowstormHolding::FindNodeMut(const Key &key) {
    return const_cast<Node *>(std::as_const(*this).FindNode(key));
}

std::vector<SnowstormHolding::Key>
SnowstormHolding::ParentLinksFor(const CTransaction &tx) const {
    std::vector<Key> parents;
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        const auto *variants{Variants(in.prevout.GetTxId())};
        if (!variants) continue;
        const Node *chosen{nullptr};
        for (const Node &node : *variants) {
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
    std::vector<Key> children;
    for (auto it{m_links.lower_bound(std::make_pair(parent, LowestKey()))};
         it != m_links.end() && it->first == parent; ++it) {
        children.push_back(it->second);
    }
    return children;
}

std::optional<SnowstormHolding::Key>
SnowstormHolding::ChildAfter(const Key &parent, const std::optional<Key> &after) const {
    auto it{after ? m_links.upper_bound(std::make_pair(parent, *after)) : m_links.lower_bound(std::make_pair(parent, LowestKey()))};
    if (it == m_links.end() || !(it->first == parent)) return std::nullopt;
    return it->second;
}

std::vector<const SnowstormHolding::Body *>
SnowstormHolding::HeldParents(const CTransaction &tx) const {
    const Node *node{FindNode(KeyOf(tx))};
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
            if (found.insert(KeyOf(*parent->tx)).second) {
                work.push_back(parent->tx.get());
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

std::vector<COutPoint> SnowstormHolding::OutpointsAtLimit(
    const CTransaction &tx,
    const std::function<std::optional<TxHash>(const COutPoint &)> &mempool_spender) const {
    std::vector<COutPoint> listed;
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        std::vector<TxHash> seen;
        if (auto it{m_seen.find(in.prevout)}; it != m_seen.end()) seen = it->second;
        if (const auto spender{mempool_spender(in.prevout)};
            spender && std::find(seen.begin(), seen.end(), *spender) == seen.end()) {
            seen.push_back(*spender);
        }
        if (std::find(seen.begin(), seen.end(), tx.GetHash()) == seen.end() &&
            seen.size() >= m_limits.max_per_outpoint) {
            listed.push_back(in.prevout);
        }
    }
    std::sort(listed.begin(), listed.end());
    listed.erase(std::unique(listed.begin(), listed.end()), listed.end());
    return listed;
}

bool SnowstormHolding::OutpointCountHasRoom(const CTransaction &tx) const {
    return m_seen.size() + tx.vin.size() <= m_limits.max_outpoints;
}

void SnowstormHolding::CountOutpoints(
    const CTransaction &tx,
    const std::function<std::optional<TxHash>(const COutPoint &)> &mempool_spender) {
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        std::vector<TxHash> &seen{m_seen[in.prevout]};
        if (const auto spender{mempool_spender(in.prevout)};
            spender && std::find(seen.begin(), seen.end(), *spender) == seen.end()) {
            seen.push_back(*spender);
        }
        if (std::find(seen.begin(), seen.end(), tx.GetHash()) == seen.end()) {
            seen.push_back(tx.GetHash());
        }
    }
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
                bytes -= m_bodies.at(*it).tx->GetTotalSize();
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
            if (named && !evictable(key, m_bodies.at(key).entry_id)) continue;
            add(key);
        }
    }
    if (!fits()) return std::nullopt;
    return plan;
}

void SnowstormHolding::AddNode(const CTransactionRef &tx, bool held, uint64_t incarnation,
                               std::optional<std::vector<Key>> parents) {
    const Key key{KeyOf(*tx)};
    if (FindNode(key)) return;
    Node node{tx, held, incarnation, parents ? std::move(*parents) : ParentLinksFor(*tx)};
    for (const Key &parent : node.parents) m_links.emplace(parent, key);
    // A child can be in the pool before this body: a block's transactions come
    // back in a reorg under children already in the mempool. It links here
    // unless it already links to another variant of this TxId.
    for (uint32_t n{0}; n < tx->vout.size(); ++n) {
        const auto *spenders{SpendersOf(COutPoint{tx->GetId(), n})};
        if (!spenders) continue;
        for (const Spender &spender : *spenders) {
            Node *child{FindNodeMut(spender.key)};
            if (!child) continue;
            const bool linked{std::any_of(child->parents.begin(), child->parents.end(),
                                          [&](const Key &p) { return p.txid == key.txid; })};
            if (linked) continue;
            child->parents.push_back(key);
            m_links.emplace(key, spender.key);
        }
    }
    m_pool[key.txid].push_back(std::move(node));
    ++m_pool_size;
    MapAdd(*tx, held);
}

void SnowstormHolding::RemoveNode(const Key &key) {
    auto variants{m_pool.find(key.txid)};
    if (variants == m_pool.end()) return;
    auto node{std::find_if(variants->second.begin(), variants->second.end(),
                           [&](const Node &n) { return n.tx->GetHash() == key.hash; })};
    if (node == variants->second.end()) return;
    for (const Key &parent : node->parents) m_links.erase({parent, key});
    // Its children stay, with this link gone: a parent leaves for a block, say.
    for (auto it{m_links.lower_bound(std::make_pair(key, LowestKey()))}; it != m_links.end() && it->first == key;) {
        if (Node *child{FindNodeMut(it->second)}) {
            child->parents.erase(std::remove(child->parents.begin(), child->parents.end(), key),
                                 child->parents.end());
        }
        it = m_links.erase(it);
    }
    MapRemove(*node->tx, node->held);
    // Its walk set goes with it. Held bodies keep their own copies.
    if (!node->held) m_walk_sets.erase(key);
    variants->second.erase(node);
    if (variants->second.empty()) m_pool.erase(variants);
    --m_pool_size;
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
        const Node *node{FindNode(next)};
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
    // Each parent's own ancestry: a held parent's set, or a mempool parent's
    // walk set.
    const auto source_of{[&](const Key &parent) -> const Ancestry * {
        const Node *node{FindNode(parent)};
        if (!node) return nullptr;
        if (node->held) {
            const Body *body{Find(parent)};
            return body && body->ancestry ? &*body->ancestry : nullptr;
        }
        const size_t remaining{walk_limit > result.walked ? walk_limit - result.walked : 0};
        const WalkSet *walk{WalkSetOf(parent, remaining, result.walked)};
        return walk ? &walk->set : nullptr;
    }};
    std::vector<const Ancestry *> sources;
    for (const Key &parent : result.parents) {
        const Ancestry *source{source_of(parent)};
        if (!source && !FindNode(parent)->held) {
            result.status = Status::WALK_LIMIT;
            return result;
        }
        sources.push_back(source);
    }
    // Variants: an input naming a TxId with several bodies in the pool links to
    // the one already in its ancestry through another input, if any.
    for (size_t i{0}; i < result.parents.size(); ++i) {
        const auto *variants{Variants(result.parents[i].txid)};
        if (!variants || variants->size() < 2) continue;
        for (const Node &variant : *variants) {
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
        if (!FindNode(parent)->held) result.walk_parents.push_back(parent);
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
        const Node *node{member == self ? nullptr : FindNode(member)};
        const CTransaction *body{member == self ? &tx : node ? node->tx.get() : nullptr};
        if (!body) continue;
        for (const CTxIn &in : body->vin) {
            if (!SpendsAnOutput(in)) continue;
            const auto *spenders{SpendersOf(in.prevout)};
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

bool SnowstormHolding::Insert(Body body) {
    const Key key{KeyOf(*body.tx)};
    const CTransaction &tx{*body.tx};
    if (!body.ancestry) {
        AncestryResult built{BuildAncestry(tx, std::numeric_limits<size_t>::max())};
        if (built.status != AncestryResult::Status::OK) return false;
        body.ancestry = std::move(built.set);
        body.parents = std::move(built.parents);
        body.walk_parents = std::move(built.walk_parents);
    }
    for (const Key &parent : body.walk_parents) {
        if (auto walk{m_walk_sets.find(parent)}; walk != m_walk_sets.end()) ++walk->second.users;
    }
    AddNode(body.tx, /*held=*/true, body.entry_id, body.parents);
    m_bytes += tx.GetTotalSize();
    ++m_per_donor[body.first_donor];
    m_by_rate.insert(RateKey{RateOf(body.fee, tx.GetTotalSize()), key});
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        ++m_spenders[in.prevout];
    }
    m_bodies.emplace(key, std::move(body));
    return true;
}

std::optional<SnowstormHolding::Body> SnowstormHolding::Remove(const Key &key) {
    auto it{m_bodies.find(key)};
    if (it == m_bodies.end()) return std::nullopt;
    Body body{std::move(it->second)};
    m_bodies.erase(it);
    for (const Key &parent : body.walk_parents) {
        auto walk{m_walk_sets.find(parent)};
        if (walk != m_walk_sets.end() && --walk->second.users == 0) m_walk_sets.erase(walk);
    }
    const CTransaction &tx{*body.tx};
    RemoveNode(key);
    m_bytes -= tx.GetTotalSize();
    if (auto donor{m_per_donor.find(body.first_donor)};
        donor != m_per_donor.end() && --donor->second == 0) {
        m_per_donor.erase(donor);
    }
    m_by_rate.erase(RateKey{RateOf(body.fee, tx.GetTotalSize()), key});
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        if (auto spender{m_spenders.find(in.prevout)};
            spender != m_spenders.end() && --spender->second == 0) {
            m_spenders.erase(spender);
        }
    }
    return body;
}

std::vector<SnowstormHolding::Key>
SnowstormHolding::WithDescendants(const Key &key) const {
    // The held cone below the body, then ordered so each comes after its
    // parents in it: a walk by levels can reach a body down a short branch
    // before a parent down a longer one. Callers remove in reverse, children
    // first, so a removal never leaves a body without its parent.
    std::vector<Key> cone{key};
    std::set<Key> seen{key};
    const auto held_children{[&](const Key &parent) {
        std::vector<Key> children;
        for (const Key &child : ChildrenOf(parent)) {
            if (m_bodies.count(child)) children.push_back(child);
        }
        return children;
    }};
    for (size_t next{0}; next < cone.size(); ++next) {
        for (const Key &child : held_children(cone[next])) {
            if (seen.insert(child).second) cone.push_back(child);
        }
    }
    std::map<Key, size_t> waiting;
    for (const Key &member : cone) {
        for (const Key &child : held_children(member)) ++waiting[child];
    }
    std::vector<Key> ordered{key};
    ordered.reserve(cone.size());
    for (size_t next{0}; next < ordered.size(); ++next) {
        for (const Key &child : held_children(ordered[next])) {
            if (--waiting[child] == 0) ordered.push_back(child);
        }
    }
    // Links have no cycles, so this is a backstop: nothing is left out.
    if (ordered.size() < cone.size()) {
        for (const Key &member : cone) {
            if (waiting[member] != 0) ordered.push_back(member);
        }
    }
    return ordered;
}

std::vector<SnowstormHolding::Key> SnowstormHolding::HeldDescendantsOf(const Key &key) const {
    // The held cone below the body, then ordered so each comes after its
    // parents in the cone: a body reached down one branch can have a parent
    // down another, still unvisited.
    std::vector<Key> cone;
    std::set<Key> in_cone;
    for (const Key &child : ChildrenOf(key)) {
        if (m_bodies.count(child) && in_cone.insert(child).second) cone.push_back(child);
    }
    for (size_t next{0}; next < cone.size(); ++next) {
        for (const Key &child : ChildrenOf(cone[next])) {
            if (m_bodies.count(child) && in_cone.insert(child).second) cone.push_back(child);
        }
    }
    std::map<Key, size_t> waiting;
    for (const Key &member : cone) {
        size_t parents{0};
        if (const auto *node{FindNode(member)}) {
            for (const Key &parent : node->parents) parents += in_cone.count(parent);
        }
        waiting[member] = parents;
    }
    std::vector<Key> found;
    found.reserve(cone.size());
    for (const Key &member : cone) {
        if (waiting[member] == 0) found.push_back(member);
    }
    for (size_t next{0}; next < found.size(); ++next) {
        for (const Key &child : ChildrenOf(found[next])) {
            const auto it{waiting.find(child)};
            if (it != waiting.end() && it->second > 0 && --it->second == 0) found.push_back(child);
        }
    }
    // Links and parents agree, so this is a backstop: nothing is left out.
    if (found.size() < cone.size()) {
        for (const Key &member : cone) {
            if (waiting[member] != 0) found.push_back(member);
        }
    }
    return found;
}

std::vector<SnowstormHolding::Body> SnowstormHolding::ClearForTip() {
    std::vector<const Body *> ordered{Ordered()};
    std::vector<Body> bodies;
    bodies.reserve(ordered.size());
    for (auto it{ordered.rbegin()}; it != ordered.rend(); ++it) {
        bodies.push_back(**it);
        RemoveNode(KeyOf(*(*it)->tx));
    }
    m_bodies.clear();
    m_walk_sets.clear();
    m_by_rate.clear();
    m_spenders.clear();
    m_per_donor.clear();
    m_bytes = 0;
    m_seen.clear();
    return bodies;
}

void SnowstormHolding::MapAdd(const CTransaction &tx, bool held) {
    const Spender spender{KeyOf(tx), held};
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        std::vector<Spender> &spenders{m_map[in.prevout]};
        // A body spending one outpoint twice is invalid, and is listed once.
        if (std::find(spenders.begin(), spenders.end(), spender) == spenders.end()) {
            spenders.push_back(spender);
        }
    }
}

void SnowstormHolding::MapRemove(const CTransaction &tx, bool held) {
    const Spender spender{KeyOf(tx), held};
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        auto it{m_map.find(in.prevout)};
        if (it == m_map.end()) continue;
        auto &spenders{it->second};
        spenders.erase(std::remove(spenders.begin(), spenders.end(), spender),
                       spenders.end());
        if (spenders.empty()) m_map.erase(it);
    }
}

const std::vector<SnowstormHolding::Spender> *
SnowstormHolding::SpendersOf(const COutPoint &outpoint) const {
    auto it{m_map.find(outpoint)};
    return it == m_map.end() ? nullptr : &it->second;
}

std::optional<SnowstormHolding::Key>
SnowstormHolding::MempoolSpenderOf(const COutPoint &outpoint) const {
    if (const auto *spenders{SpendersOf(outpoint)}) {
        for (const Spender &spender : *spenders) {
            if (!spender.held) return spender.key;
        }
    }
    return std::nullopt;
}

bool SnowstormHolding::SpentByOther(const COutPoint &outpoint, const Key &self) const {
    if (const auto *spenders{SpendersOf(outpoint)}) {
        for (const Spender &spender : *spenders) {
            if (!(spender.key == self)) return true;
        }
    }
    return false;
}

void SnowstormHolding::OnMempoolAdd(const CTransactionRef &tx, uint64_t entry_id) {
    AddNode(tx, /*held=*/false, entry_id);
}

void SnowstormHolding::OnMempoolRemove(const CTransaction &tx) {
    const Node *node{FindNode(KeyOf(tx))};
    if (node && !node->held) RemoveNode(KeyOf(tx));
}

void SnowstormHolding::OnMempoolClear() {
    std::vector<Key> mempool_part;
    for (const auto &[txid, variants] : m_pool) {
        for (const Node &node : variants) {
            if (!node.held) mempool_part.push_back(KeyOf(*node.tx));
        }
    }
    for (const Key &key : mempool_part) RemoveNode(key);
}

bool SnowstormHolding::MapMatches(const std::vector<CTransactionRef> &mempool) const {
    std::unordered_map<COutPoint, std::vector<Spender>, SaltedOutpointHasher> expected;
    const auto add{[&](const CTransaction &tx, bool held) {
        const Spender spender{KeyOf(tx), held};
        for (const CTxIn &in : tx.vin) {
            if (!SpendsAnOutput(in)) continue;
            auto &spenders{expected[in.prevout]};
            if (std::find(spenders.begin(), spenders.end(), spender) == spenders.end()) {
                spenders.push_back(spender);
            }
        }
    }};
    for (const auto &tx : mempool) add(*tx, false);
    for (const auto &[key, body] : m_bodies) add(*body.tx, true);
    // The pool holds exactly those bodies.
    if (m_pool_size != mempool.size() + m_bodies.size()) return false;
    for (const auto &tx : mempool) {
        const Node *node{FindNode(KeyOf(*tx))};
        if (!node || node->held) return false;
    }
    for (const auto &[key, body] : m_bodies) {
        const Node *node{FindNode(key)};
        if (!node || !node->held || node->incarnation != body.entry_id) return false;
    }
    // Each link joins two bodies in the pool, both ways, through an input, and a
    // body has one parent per TxId it spends from.
    size_t links{0};
    for (const auto &[txid, variants] : m_pool) {
        for (const Node &node : variants) {
            const Key key{KeyOf(*node.tx)};
            std::set<TxId> parent_ids;
            for (const Key &parent : node.parents) {
                ++links;
                if (!FindNode(parent) || !m_links.count({parent, key})) return false;
                if (!parent_ids.insert(parent.txid).second) return false;
                const bool spends{std::any_of(node.tx->vin.begin(), node.tx->vin.end(),
                                              [&](const CTxIn &in) {
                                                  return SpendsAnOutput(in) &&
                                                         in.prevout.GetTxId() == parent.txid;
                                              })};
                if (!spends) return false;
            }
            // A body in the pool with a TxId it spends from is linked to one.
            for (const CTxIn &in : node.tx->vin) {
                if (SpendsAnOutput(in) && Variants(in.prevout.GetTxId()) &&
                    !parent_ids.count(in.prevout.GetTxId())) {
                    return false;
                }
            }
        }
    }
    if (links != m_links.size()) return false;
    if (expected.size() != m_map.size()) return false;
    for (const auto &[outpoint, spenders] : expected) {
        auto it{m_map.find(outpoint)};
        if (it == m_map.end() || it->second.size() != spenders.size()) return false;
        for (const auto &spender : spenders) {
            if (std::find(it->second.begin(), it->second.end(), spender) == it->second.end()) {
                return false;
            }
        }
    }
    return true;
}

std::vector<const SnowstormHolding::Body *> SnowstormHolding::Ordered() const {
    std::vector<const Body *> ordered;
    ordered.reserve(m_bodies.size());
    for (const auto &[_, body] : m_bodies) ordered.push_back(&body);
    // Ids rise with admission, and a child can't enter before its parent.
    std::sort(ordered.begin(), ordered.end(), [](const Body *a, const Body *b) {
        return a->entry_id < b->entry_id;
    });
    return ordered;
}

} // namespace node
