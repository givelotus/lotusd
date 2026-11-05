// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_holding.h>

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

SnowstormHolding::SnowstormHolding(Limits limits) : m_limits(limits) {}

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

std::vector<const SnowstormHolding::Body *>
SnowstormHolding::HeldParents(const CTransaction &tx) const {
    std::vector<const Body *> parents;
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        const Body *parent{FindByTxId(in.prevout.GetTxId())};
        if (parent && std::find(parents.begin(), parents.end(), parent) == parents.end()) {
            parents.push_back(parent);
        }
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

void SnowstormHolding::Insert(Body body) {
    const Key key{KeyOf(*body.tx)};
    const CTransaction &tx{*body.tx};
    MapAdd(tx, /*held=*/true);
    m_bytes += tx.GetTotalSize();
    ++m_per_donor[body.first_donor];
    m_by_rate.insert(RateKey{RateOf(body.fee, tx.GetTotalSize()), key});
    for (const CTxIn &in : tx.vin) {
        if (!SpendsAnOutput(in)) continue;
        ++m_spenders[in.prevout];
        m_children.emplace(in.prevout.GetTxId(), key);
    }
    m_bodies.emplace(key, std::move(body));
}

std::optional<SnowstormHolding::Body> SnowstormHolding::Remove(const Key &key) {
    auto it{m_bodies.find(key)};
    if (it == m_bodies.end()) return std::nullopt;
    Body body{std::move(it->second)};
    m_bodies.erase(it);
    const CTransaction &tx{*body.tx};
    MapRemove(tx, /*held=*/true);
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
        const auto range{m_children.equal_range(in.prevout.GetTxId())};
        for (auto child{range.first}; child != range.second; ++child) {
            if (child->second == key) {
                m_children.erase(child);
                break;
            }
        }
    }
    return body;
}

std::vector<SnowstormHolding::Key>
SnowstormHolding::WithDescendants(const Key &key) const {
    // The cone below the body, then ordered so each comes after its parents
    // in it: a walk by levels can reach a body down a short branch before a
    // parent down a longer one. Callers remove in reverse, children first,
    // so a removal never leaves a body without its parent.
    std::vector<Key> cone{key};
    std::set<Key> seen{key};
    const auto children{[&](const Key &parent) {
        std::vector<Key> found;
        const auto range{m_children.equal_range(parent.txid)};
        for (auto child{range.first}; child != range.second; ++child) {
            found.push_back(child->second);
        }
        return found;
    }};
    for (size_t next{0}; next < cone.size(); ++next) {
        for (const Key &child : children(cone[next])) {
            if (seen.insert(child).second) cone.push_back(child);
        }
    }
    std::map<Key, size_t> waiting;
    for (const Key &member : cone) {
        for (const Key &child : children(member)) ++waiting[child];
    }
    std::vector<Key> ordered{key};
    ordered.reserve(cone.size());
    for (size_t next{0}; next < ordered.size(); ++next) {
        for (const Key &child : children(ordered[next])) {
            if (--waiting[child] == 0) ordered.push_back(child);
        }
    }
    // Spends have no cycles, so this is a backstop: nothing is left out.
    if (ordered.size() < cone.size()) {
        for (const Key &member : cone) {
            if (waiting[member] != 0) ordered.push_back(member);
        }
    }
    return ordered;
}

std::vector<SnowstormHolding::Body> SnowstormHolding::ClearForTip() {
    std::vector<const Body *> ordered{Ordered()};
    std::vector<Body> bodies;
    bodies.reserve(ordered.size());
    for (auto it{ordered.rbegin()}; it != ordered.rend(); ++it) {
        bodies.push_back(**it);
        MapRemove(*(*it)->tx, /*held=*/true);
    }
    m_bodies.clear();
    m_by_rate.clear();
    m_children.clear();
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

void SnowstormHolding::OnMempoolAdd(const CTransaction &tx) {
    MapAdd(tx, /*held=*/false);
}

void SnowstormHolding::OnMempoolRemove(const CTransaction &tx) {
    MapRemove(tx, /*held=*/false);
}

void SnowstormHolding::OnMempoolClear() {
    for (auto it{m_map.begin()}; it != m_map.end();) {
        auto &spenders{it->second};
        spenders.erase(std::remove_if(spenders.begin(), spenders.end(),
                                      [](const Spender &s) { return !s.held; }),
                       spenders.end());
        it = spenders.empty() ? m_map.erase(it) : std::next(it);
    }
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
