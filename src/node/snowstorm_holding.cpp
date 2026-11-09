// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_holding.h>

#include <core_memusage.h>
#include <memusage.h>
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
//! Below every key, to start a range of a winner's losers.
SnowstormHolding::Key LowestKey() {
    return SnowstormHolding::Key{TxId{uint256{}}, TxHash{uint256{}}};
}
} // namespace

SnowstormHolding::Limits SnowstormHolding::LimitsFor(uint64_t max_set) {
    Limits limits;
    // Holding's own room is 1/8 of M, and a first donor's share 1/8 of that.
    limits.max_bodies = std::max<uint64_t>(16, max_set / 8);
    limits.max_per_donor = std::max<size_t>(4, limits.max_bodies / 8);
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

size_t SnowstormHolding::HeldUsage() const NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(m_mempool.cs);
    return m_mempool.HeldUsage();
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

std::set<SnowstormHolding::Key>
SnowstormHolding::HeldAncestors(const CTransaction &tx) const {
    std::set<Key> found;
    std::deque<const CTransaction *> work{&tx};
    while (!work.empty()) {
        const CTransaction *next{work.front()};
        work.pop_front();
        ++m_ancestor_visits;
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

size_t SnowstormHolding::ChargeSteps(NodeId donor, size_t wanted, int64_t now_us,
                                     bool *node_short, int64_t *room_at_us) {
    const uint64_t donor_rate{m_limits.budget_rate / m_limits.donor_rate_divisor};
    // A step is never larger than a bucket.
    wanted = std::min<size_t>(wanted, size_t(donor_rate));
    const double node_tokens{Refill(m_node_bucket, m_limits.budget_rate, now_us)};
    if (m_donor_buckets.size() >= MAX_DONOR_BUCKETS && !m_donor_buckets.count(donor)) {
        m_donor_buckets.clear();
    }
    Bucket &donor_bucket{m_donor_buckets[donor]};
    const double donor_tokens{Refill(donor_bucket, donor_rate, now_us)};
    const size_t units{size_t(std::max(0.0, std::min(node_tokens, donor_tokens)))};
    if (units == 0) {
        if (node_short) *node_short = node_tokens < 1;
        if (room_at_us) {
            *room_at_us =
                std::max(RoomAt(node_tokens, double(wanted), m_limits.budget_rate, now_us),
                         RoomAt(donor_tokens, double(wanted), donor_rate, now_us));
        }
        return 0;
    }
    const size_t charged{std::min(units, wanted)};
    m_node_bucket.tokens -= double(charged);
    donor_bucket.tokens -= double(charged);
    return charged;
}

void SnowstormHolding::AdjustSteps(NodeId donor, int64_t units) {
    const uint64_t donor_rate{m_limits.budget_rate / m_limits.donor_rate_divisor};
    m_node_bucket.tokens = std::min(double(m_limits.budget_rate), m_node_bucket.tokens + double(units));
    if (auto it{m_donor_buckets.find(donor)}; it != m_donor_buckets.end()) {
        it->second.tokens = std::min(double(donor_rate), it->second.tokens + double(units));
    }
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

//! This class's own share of a held body's memory: its nodes in the map of
//! bodies and in the fee-rate order. Its walk references are counted apart.
const size_t SnowstormHolding::BODY_USAGE{
    memusage::MallocUsage(sizeof(std::pair<const PoolKey, SnowstormHolding::Body>) +
                          3 * sizeof(void *)) +
    memusage::MallocUsage(sizeof(SnowstormHolding::RateKey) + 3 * sizeof(void *))};

size_t SnowstormHolding::UsageOf(const CTransaction &tx) {
    // At most one parent link per spending input.
    const size_t inputs{size_t(
        std::count_if(tx.vin.begin(), tx.vin.end(), [](const CTxIn &in) { return SpendsAnOutput(in); }))};
    return CTxMemPool::HeldUsageOf(tx, inputs) + BODY_USAGE;
}

size_t SnowstormHolding::UsageOfHeld(const Body &body) const {
    return CTxMemPool::HeldUsageOf(*body.entry->tx, body.entry->parents.size()) + BODY_USAGE;
}

size_t SnowstormHolding::Usage() const {
    // The held set's indexes are counted per entry as HeldUsageOf estimates
    // them: a node for each spent outpoint, even where held bodies share one,
    // and no bucket array. That may stay a rough, conservative estimate.
    return HeldUsage() + m_bodies.size() * BODY_USAGE + m_body_refs_heap +
           m_node_bytes.load() + memusage::DynamicUsage(m_walk_sets) +
           memusage::DynamicUsage(m_progress) + m_progress_heap +
           memusage::DynamicUsage(m_per_donor) + memusage::DynamicUsage(m_donor_buckets) +
           memusage::DynamicUsage(m_substituted) + memusage::DynamicUsage(m_substitutes);
}

std::optional<std::vector<SnowstormHolding::Key>> SnowstormHolding::PlanRoom(
    size_t size, Amount fee, const std::function<bool(const Key &)> &protect,
    const std::function<bool(const Key &)> &is_frozen,
    const std::function<bool(const Key &, uint64_t)> &evictable, size_t limit_usage,
    std::optional<size_t> usage, ProgressCredit *credit, bool by_fee_rate) const {
    const size_t limit{std::min(limit_usage, m_limits.max_bytes)};
    const size_t need{usage.value_or(size)};
    if (need > limit) return std::nullopt;
    std::vector<Key> plan;
    std::set<Key> planned;
    size_t bodies{m_bodies.size()};
    size_t bytes{Usage()};
    const auto fits{[&] {
        return bodies < m_limits.max_bodies && bytes + need <= limit;
    }};
    // A cone that can't go marks what's above the body that stops it, so no
    // cone is walked again: each body is visited about once a plan.
    std::set<Key> blocked;
    const auto kept{[&](const Key &key) { return (protect && protect(key)) || is_frozen(key); }};
    const auto add{[&](const Key &candidate) {
        const auto cone{PlanCone(candidate, planned, blocked, kept)};
        if (!cone) return false;
        // Children first, so a removal never leaves one without its parent.
        for (auto it{cone->rbegin()}; it != cone->rend(); ++it) {
            if (planned.insert(*it).second) {
                plan.push_back(*it);
                --bodies;
                bytes -= UsageOfHeld(m_bodies.at(*it));
            }
        }
        return true;
    }};
    const int64_t own_rate{RateOf(fee, size)};
    for (const bool named : {true, false}) {
        if (!named && credit && !fits() && bodies < m_limits.max_bodies) {
            // Kept progress, by the credit of charged work, before any body by
            // fee rate: a bid costs nothing unless it wins.
            bytes -= std::min(bytes, PlanProgressEvictions(*credit, bytes + need - limit));
        }
        if (!named && !by_fee_rate) break;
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

size_t SnowstormHolding::PlanProgressEvictions(ProgressCredit &credit, size_t need) const {
    std::vector<std::pair<uint64_t, const Key *>> by_tokens;
    by_tokens.reserve(m_progress.size());
    for (const auto &[key, progress] : m_progress) {
        if (!(key == credit.self)) by_tokens.emplace_back(progress.tokens, &key);
    }
    std::sort(by_tokens.begin(), by_tokens.end(),
              [](const auto &a, const auto &b) {
                  return a.first != b.first ? a.first < b.first : *a.second < *b.second;
              });
    size_t freed{0};
    for (const auto &[tokens, key] : by_tokens) {
        if (freed >= need) break;
        // Least charged first, so once one is too dear, so is every later one.
        if (credit.credit <= tokens) break;
        credit.credit -= tokens;
        credit.spent += tokens;
        credit.evict.push_back(*key);
        // Counted without its set nodes, which other sets may share: it frees
        // at least this, so the plan can take a little more than it needs.
        freed += memusage::IncrementalDynamicUsage(m_progress) + m_progress.at(*key).heap;
    }
    return freed;
}

std::vector<SnowstormHolding::Key>
SnowstormHolding::PlanShrink(size_t target, const std::function<bool(const Key &)> &is_frozen,
                             const std::function<bool(const Key &, uint64_t)> &evictable,
                             bool by_fee_rate) const {
    std::vector<Key> plan;
    std::set<Key> planned;
    size_t usage{Usage()};
    for (const bool named : {true, false}) {
        if (!named && !by_fee_rate) break;
        for (const auto &[rate, key] : m_by_rate) {
            if (usage <= target) return plan;
            if (planned.count(key)) continue;
            if (named && !evictable(key, m_bodies.at(key).entry->entry_id)) continue;
            const std::vector<Key> cone{WithDescendants(key)};
            if (std::any_of(cone.begin(), cone.end(), is_frozen)) continue;
            for (auto it{cone.rbegin()}; it != cone.rend(); ++it) {
                if (planned.insert(*it).second) {
                    plan.push_back(*it);
                    usage -= UsageOfHeld(m_bodies.at(*it));
                }
            }
        }
    }
    return plan;
}

SnowstormHolding::Progress &SnowstormHolding::ProgressFor(const CTransactionRef &tx,
                                                          const uint256 &tip) {
    auto [it, fresh]{m_progress.try_emplace(KeyOf(*tx))};
    if (fresh || it->second.tip != tip) {
        ReleaseProgress(it->second);
        m_progress_heap -= it->second.heap;
        it->second = Progress{};
        it->second.tx = tx;
        it->second.tip = tip;
        it->second.kept = true;
    }
    return it->second;
}

void SnowstormHolding::Recount(Progress &p) {
    if (!p.kept) return;
    const size_t heap{memusage::DynamicUsage(p.parents) + memusage::DynamicUsage(p.incarnations) +
                      memusage::MallocUsage((p.held.capacity() + 7) / 8) +
                      memusage::DynamicUsage(p.sources) + memusage::DynamicUsage(p.walk_stack) +
                      memusage::DynamicUsage(p.walk_refs) + memusage::DynamicUsage(p.added)};
    m_progress_heap = m_progress_heap - p.heap + heap;
    p.heap = heap;
}

SnowstormHolding::Progress *SnowstormHolding::FindProgress(const Key &key) {
    auto it{m_progress.find(key)};
    return it == m_progress.end() ? nullptr : &it->second;
}

void SnowstormHolding::EndProgress(const Key &key) {
    auto it{m_progress.find(key)};
    if (it == m_progress.end()) return;
    ReleaseProgress(it->second);
    m_progress_heap -= it->second.heap;
    m_progress.erase(it);
}

SnowstormHolding::WalkSet *SnowstormHolding::CurrentWalkSet(const Key &key, WalkRef *ref) {
    const auto node{FindInPool(key)};
    if (!node || node->held) return nullptr;
    const WalkRef current{key, node->incarnation};
    auto it{m_walk_sets.find(current)};
    if (it == m_walk_sets.end()) return nullptr;
    if (ref) *ref = current;
    return &it->second;
}

void SnowstormHolding::AcquireWalkSet(const WalkRef &ref) {
    if (auto it{m_walk_sets.find(ref)}; it != m_walk_sets.end()) ++it->second.users;
}

void SnowstormHolding::ReleaseWalkSet(const WalkRef &ref) {
    auto it{m_walk_sets.find(ref)};
    if (it != m_walk_sets.end() && --it->second.users == 0) m_walk_sets.erase(it);
}

void SnowstormHolding::ReleaseProgress(Progress &p) {
    for (const WalkRef &ref : p.walk_refs) ReleaseWalkSet(ref);
    p.walk_refs.clear();
    if (p.copying) ReleaseWalkSet(*p.copying);
    p.copying.reset();
    p.copy_at = 0;
}

size_t SnowstormHolding::WalkSetUsers(const WalkRef &ref) const {
    auto it{m_walk_sets.find(ref)};
    return it == m_walk_sets.end() ? 0 : it->second.users;
}

size_t SnowstormHolding::Advance(Progress &p, size_t units, size_t walk_limit) {
    const size_t used{AdvanceUncounted(p, units, walk_limit)};
    Recount(p);
    return used;
}

size_t SnowstormHolding::AdvanceUncounted(Progress &p, size_t units, size_t walk_limit) {
    using Stage = Progress::Stage;
    using Status = AncestryResult::Status;
    const Key self{KeyOf(*p.tx)};
    size_t used{0};
    const auto finish{[&](Status status) {
        p.status = status;
        p.stage = Stage::DONE;
    }};
    // Start from the largest source, and merge another only when it doesn't nest.
    const auto start_merge{[&] {
        p.stage = Stage::MERGE;
        p.base = 0;
        for (size_t i{0}; i < p.sources.size(); ++i) {
            if (p.sources[i]->size() > p.sources[p.base]->size()) p.base = i;
        }
        p.set.emplace(m_priority, &m_node_bytes);
        if (!p.sources.empty()) p.set = *p.sources[p.base];
        p.added.clear();
        p.next = 0;
        p.merge_at = 0;
    }};
    // Moving on from a finished stage costs nothing, so a step that used its
    // units still finishes what's done.
    const auto stage_finished{[&] {
        switch (p.stage) {
            case Stage::SOURCES: return !p.parents.empty() && p.next >= p.parents.size();
            case Stage::VARIANTS: return p.next >= p.parents.size();
            case Stage::MERGE:
            case Stage::LOOKUP: return p.next >= (p.stage == Stage::MERGE ? p.sources.size()
                                                                          : p.added.size());
            default: return false;
        }
    }};
    while (p.stage != Stage::DONE && (used < units || stage_finished())) {
        switch (p.stage) {
            case Stage::SOURCES: {
                if (p.parents.empty() && p.sources.empty()) {
                    p.parents = ParentLinksFor(*p.tx);
                    p.sources.resize(p.parents.size());
                    p.incarnations.resize(p.parents.size());
                    p.held.resize(p.parents.size());
                }
                if (p.next >= p.parents.size()) {
                    if (p.variants_done) {
                        start_merge();
                    } else {
                        p.stage = Stage::VARIANTS;
                        p.next = 0;
                        p.variant_at = 0;
                        p.source_at = 0;
                        p.replaced = false;
                    }
                    break;
                }
                if (p.sources[p.next]) {
                    ++p.next;
                    break;
                }
                // A loser replaced in place is read as its winner, which is
                // current for it (StillCurrent), so nothing is redone.
                const Key parent{Canon(p.parents[p.next])};
                const auto node{FindInPool(parent)};
                // Reading a source is a unit; a walk counts its bodies instead.
                if (!p.walk) ++used;
                if (!node) {
                    // Gone since the links were read: Revalidate redoes them.
                    Ancestry alone{m_priority, &m_node_bytes};
                    alone.insert(parent);
                    p.sources[p.next] = std::move(alone);
                    ++p.next;
                    break;
                }
                p.incarnations[p.next] = node->incarnation;
                p.held[p.next] = node->held;
                if (node->held) {
                    const Body *body{Find(parent)};
                    Ancestry own{m_priority, &m_node_bytes};
                    if (body && body->ancestry) {
                        own = *body->ancestry;
                    } else {
                        own.insert(parent);
                    }
                    p.sources[p.next] = std::move(own);
                    ++p.next;
                    break;
                }
                WalkRef ref;
                if (const WalkSet *cached{CurrentWalkSet(parent, &ref)}) {
                    AcquireWalkSet(ref);
                    p.walk_refs.push_back(ref);
                    p.sources[p.next] = cached->set;
                    ++p.next;
                    break;
                }
                // A walk of the live parent's ancestry: a unit for each body
                // taken from the stack, and for each member copied from a known
                // walk set, which holds its body's whole ancestry.
                if (!p.walk) {
                    p.walk.emplace(m_priority, &m_node_bytes);
                    p.walk_stack = {parent};
                }
                while (used < units && (p.copying || !p.walk_stack.empty())) {
                    if (p.copying) {
                        // Our reference keeps it.
                        const Ancestry &known{m_walk_sets.at(*p.copying).set};
                        const size_t read{known.ForEach(p.copy_at, units - used,
                                                        [&](const Key &member) {
                                                            p.walk->insert(member);
                                                        })};
                        p.copy_at += read;
                        used += read;
                        p.walked += read;
                        if (p.walked > walk_limit) {
                            finish(Status::WALK_LIMIT);
                            return used;
                        }
                        if (p.copy_at >= known.size()) {
                            ReleaseWalkSet(*p.copying);
                            p.copying.reset();
                            p.copy_at = 0;
                        }
                        continue;
                    }
                    // A loser replaced between steps is walked as its winner,
                    // whose parents it no longer has.
                    const Key next{Canon(p.walk_stack.back())};
                    p.walk_stack.pop_back();
                    ++used;
                    if (p.walk->contains(next)) continue;
                    WalkRef known;
                    if (CurrentWalkSet(next, &known)) {
                        AcquireWalkSet(known);
                        p.copying = known;
                        p.copy_at = 0;
                        continue;
                    }
                    p.walk->insert(next);
                    if (++p.walked > walk_limit) {
                        finish(Status::WALK_LIMIT);
                        return used;
                    }
                    const auto walked{FindInPool(next)};
                    if (!walked) continue;
                    for (const Key &up : walked->parents) {
                        if (!p.walk->contains(up)) p.walk_stack.push_back(up);
                    }
                }
                if (!p.copying && p.walk_stack.empty()) {
                    // Kept for its siblings, under the incarnation the walk began
                    // with. One that changed since is read again after
                    // Revalidate, and its walk is kept for none.
                    const WalkRef walked_ref{parent, p.incarnations[p.next]};
                    const auto now{FindInPool(parent)};
                    if (now && !now->held && now->incarnation == walked_ref.incarnation) {
                        auto it{m_walk_sets.find(walked_ref)};
                        if (it == m_walk_sets.end()) {
                            it = m_walk_sets.emplace(walked_ref, WalkSet{*p.walk, 0}).first;
                        }
                        ++it->second.users;
                        p.walk_refs.push_back(walked_ref);
                    }
                    p.sources[p.next] = std::move(*p.walk);
                    p.walk.reset();
                    ++p.next;
                }
                break;
            }
            case Stage::VARIANTS: {
                // An input naming a TxId with several bodies in the pool links to
                // the one already in its ancestry through another input, if any.
                // One test of a variant against a source is a unit.
                while (used < units && p.next < p.parents.size()) {
                    const auto variants{Variants(p.parents[p.next].txid)};
                    if (!variants || variants->size() < 2 || p.variant_at >= variants->size()) {
                        ++used;
                        ++p.next;
                        p.variant_at = 0;
                        p.source_at = 0;
                        continue;
                    }
                    const Key candidate{KeyOf(*(*variants)[p.variant_at].tx)};
                    if (candidate == p.parents[p.next] || p.source_at >= p.sources.size()) {
                        ++used;
                        ++p.variant_at;
                        p.source_at = 0;
                        continue;
                    }
                    const size_t j{p.source_at++};
                    ++used;
                    if (j == p.next || !p.sources[j] || !InSet(*p.sources[j], candidate)) {
                        continue;
                    }
                    // The old parent's walk set is no longer its source.
                    const Key old{p.parents[p.next]};
                    for (auto ref{p.walk_refs.begin()}; ref != p.walk_refs.end(); ++ref) {
                        if (ref->key == old) {
                            ReleaseWalkSet(*ref);
                            p.walk_refs.erase(ref);
                            break;
                        }
                    }
                    p.parents[p.next] = candidate;
                    p.sources[p.next].reset();
                    p.replaced = true;
                    ++p.next;
                    p.variant_at = 0;
                    p.source_at = 0;
                }
                if (p.next >= p.parents.size()) {
                    p.variants_done = true;
                    if (p.replaced) {
                        p.stage = Stage::SOURCES;
                        p.next = 0;
                    } else {
                        start_merge();
                    }
                }
                break;
            }
            case Stage::MERGE: {
                if (p.next >= p.sources.size()) {
                    p.set->insert(self);
                    p.added.push_back(self);
                    p.stage = Stage::LOOKUP;
                    p.next = 0;
                    break;
                }
                if (p.next == p.base || (p.merge_at == 0 && p.set->contains(p.parents[p.next]))) {
                    ++used;
                    ++p.next;
                    break;
                }
                const Ancestry &source{*p.sources[p.next]};
                const size_t read{source.ForEach(p.merge_at, units - used, [&](const Key &member) {
                    if (p.set->insert(member)) p.added.push_back(member);
                })};
                p.merge_at += read;
                p.merged += read;
                used += read;
                if (p.merge_at >= source.size()) {
                    ++p.next;
                    p.merge_at = 0;
                }
                break;
            }
            case Stage::LOOKUP: {
                if (p.next >= p.added.size()) {
                    finish(Status::OK);
                    break;
                }
                // Exact: two members that conflict were both in one source,
                // checked when its body entered, or one of them is new here and
                // its lookup finds the other.
                const Key member{p.added[p.next++]};
                ++used;
                // A replaced loser is looked up as its winner.
                std::optional<PoolBody> node;
                if (!(member == self)) node = FindInPool(Canon(member));
                const CTransaction *body{member == self ? p.tx.get()
                                                         : node ? node->tx.get() : nullptr};
                if (!body) break;
                for (const CTxIn &in : body->vin) {
                    if (!SpendsAnOutput(in)) continue;
                    const auto spenders{SpendersOf(in.prevout)};
                    if (!spenders) continue;
                    for (const Spender &spender : *spenders) {
                        ++used;
                        ++p.looked_up;
                        if (!(Canon(spender.key) == Canon(member)) &&
                            InSet(*p.set, spender.key)) {
                            finish(Status::CONFLICT);
                            return used;
                        }
                    }
                }
                break;
            }
            case Stage::DONE:
                break;
        }
    }
    return used;
}

bool SnowstormHolding::Revalidate(Progress &p) {
    const bool valid{RevalidateUncounted(p)};
    Recount(p);
    return valid;
}

bool SnowstormHolding::RevalidateUncounted(Progress &p) {
    const std::vector<Key> fresh{ParentLinksFor(*p.tx)};
    bool same{fresh.size() == p.parents.size()};
    for (const Key &link : fresh) {
        const bool listed{std::any_of(p.parents.begin(), p.parents.end(),
                                      [&](const Key &k) { return k.txid == link.txid; })};
        if (!listed) same = false;
    }
    std::vector<bool> keep(p.parents.size(), true);
    for (size_t i{0}; i < p.parents.size(); ++i) {
        if (!StillCurrent(p.parents[i], p.incarnations[i], p.held[i])) {
            keep[i] = false;
            same = false;
        }
    }
    if (same) return true;
    // Read again what changed, keep the other sources, and redo the merge and
    // the lookups.
    std::vector<Key> parents;
    std::vector<std::optional<Ancestry>> sources;
    std::vector<uint64_t> incarnations;
    std::vector<bool> held;
    for (const Key &link : fresh) {
        std::optional<Ancestry> source;
        uint64_t incarnation{0};
        bool was_held{false};
        for (size_t i{0}; i < p.parents.size(); ++i) {
            if (keep[i] && p.parents[i].txid == link.txid) {
                parents.push_back(p.parents[i]);
                source = p.sources[i];
                incarnation = p.incarnations[i];
                was_held = p.held[i];
            }
        }
        if (parents.size() < sources.size() + 1) parents.push_back(link);
        sources.push_back(std::move(source));
        incarnations.push_back(incarnation);
        held.push_back(was_held);
    }
    p.parents = std::move(parents);
    p.sources = std::move(sources);
    p.incarnations = std::move(incarnations);
    p.held = std::move(held);
    // A source no longer kept gives up its walk set.
    std::vector<WalkRef> refs;
    for (const WalkRef &ref : p.walk_refs) {
        bool kept{false};
        for (size_t i{0}; i < p.parents.size(); ++i) {
            kept = kept || (Canon(p.parents[i]) == ref.key && p.incarnations[i] == ref.incarnation &&
                            p.sources[i] && !p.held[i]);
        }
        if (kept) {
            refs.push_back(ref);
        } else {
            ReleaseWalkSet(ref);
        }
    }
    p.walk_refs = std::move(refs);
    if (p.copying) ReleaseWalkSet(*p.copying);
    p.copying.reset();
    p.copy_at = 0;
    p.stage = Progress::Stage::SOURCES;
    p.next = 0;
    p.walk.reset();
    p.walk_stack.clear();
    p.variant_at = 0;
    p.source_at = 0;
    p.replaced = false;
    p.variants_done = false;
    p.set.reset();
    p.added.clear();
    p.merge_at = 0;
    p.status = AncestryResult::Status::OK;
    return false;
}

SnowstormHolding::AncestryResult SnowstormHolding::ResultOf(const Progress &p) const {
    AncestryResult result;
    result.status = p.status;
    if (p.status == AncestryResult::Status::OK) result.set = p.set;
    result.parents = p.parents;
    result.walk_refs = p.walk_refs;
    result.walked = p.walked;
    result.merged = p.merged;
    result.looked_up = p.looked_up;
    return result;
}

SnowstormHolding::Progress SnowstormHolding::BuildProgress(const CTransaction &tx,
                                                           size_t walk_limit) {
    Progress progress;
    // Not owned: the caller's transaction outlives the progress.
    progress.tx = CTransactionRef(CTransactionRef{}, &tx);
    while (progress.stage != Progress::Stage::DONE) {
        Advance(progress, std::numeric_limits<size_t>::max(), walk_limit);
    }
    return progress;
}

SnowstormHolding::AncestryResult SnowstormHolding::BuildAncestry(const CTransaction &tx,
                                                                 size_t walk_limit) {
    Progress progress{BuildProgress(tx, walk_limit)};
    AncestryResult result{ResultOf(progress)};
    ReleaseProgress(progress);
    return result;
}

const SnowstormHolding::Ancestry *SnowstormHolding::AncestryOf(const Key &key) const {
    const Body *body{Find(key)};
    return body && body->ancestry ? &*body->ancestry : nullptr;
}


const SnowstormHolding::Body *SnowstormHolding::Insert(CTransactionRef tx, Amount fee,
                                                       int sig_checks, Body body,
                                                       std::optional<std::vector<Key>> parents) {
    const Key key{KeyOf(*tx)};
    if (m_bodies.count(key)) return nullptr;
    // Built here, the progress's references last until the body has its own.
    std::optional<Progress> built;
    if (!body.ancestry) {
        built = BuildProgress(*tx, std::numeric_limits<size_t>::max());
        AncestryResult result{ResultOf(*built)};
        if (result.status != AncestryResult::Status::OK) {
            ReleaseProgress(*built);
            return nullptr;
        }
        body.ancestry = std::move(result.set);
        parents = std::move(result.parents);
        body.walk_refs = std::move(result.walk_refs);
    }
    std::vector<PoolKey> links;
    if (parents) {
        // Parents read before a replacement link to its winner.
        for (const Key &parent : *parents) {
            const Key canon{Canon(parent)};
            if (std::find(links.begin(), links.end(), canon) == links.end()) {
                links.push_back(canon);
            }
        }
    } else {
        links = ParentLinksFor(*tx);
    }
    const size_t size{tx->GetTotalSize()};
    body.entry = Hold(std::move(tx), fee, sig_checks, std::move(links));
    if (!body.entry) {
        if (built) ReleaseProgress(*built);
        return nullptr;
    }
    // A reference to each walk set still kept; one gone isn't listed.
    body.walk_refs.erase(std::remove_if(body.walk_refs.begin(), body.walk_refs.end(),
                                        [&](const WalkRef &ref) {
                                            auto walk{m_walk_sets.find(ref)};
                                            if (walk == m_walk_sets.end()) return true;
                                            ++walk->second.users;
                                            return false;
                                        }),
                         body.walk_refs.end());
    if (built) ReleaseProgress(*built);
    m_bytes += size;
    ++m_per_donor[body.first_donor];
    m_by_rate.insert(RateKey{RateOf(fee, size), key});
    Body &held{m_bodies.emplace(key, body).first->second};
    m_body_refs_heap += memusage::DynamicUsage(held.walk_refs);
    return &held;
}

std::optional<HeldEntry> SnowstormHolding::Remove(const Key &key) {
    auto it{m_bodies.find(key)};
    if (it == m_bodies.end()) return std::nullopt;
    const Body body{it->second};
    m_body_refs_heap -= memusage::DynamicUsage(it->second.walk_refs);
    m_bodies.erase(it);
    for (const WalkRef &ref : body.walk_refs) ReleaseWalkSet(ref);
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

std::optional<std::vector<SnowstormHolding::Key>>
SnowstormHolding::PlanCone(const Key &key, const std::set<Key> &planned, std::set<Key> &blocked,
                           const std::function<bool(const Key &)> &kept) const {
    if (blocked.count(key)) return std::nullopt;
    const auto held_children{[&](const Key &parent) {
        std::vector<Key> children;
        for (const Key &child : ChildrenOf(parent)) {
            if (m_bodies.count(child) && !planned.count(child)) children.push_back(child);
        }
        return children;
    }};
    // By levels, each body with the one that found it, so the way up from a
    // body that stops the cone is known.
    std::vector<Key> cone{key};
    std::vector<size_t> found_by{std::numeric_limits<size_t>::max()};
    std::set<Key> seen{key};
    for (size_t next{0}; next < cone.size(); ++next) {
        ++m_plan_visits;
        bool stops{kept(cone[next])};
        for (const Key &child : stops ? std::vector<Key>{} : held_children(cone[next])) {
            if (blocked.count(child)) {
                stops = true;
                break;
            }
            if (seen.insert(child).second) {
                cone.push_back(child);
                found_by.push_back(next);
            }
        }
        if (stops) {
            for (size_t at{next}; at != std::numeric_limits<size_t>::max(); at = found_by[at]) {
                if (!blocked.insert(cone[at]).second) break;
            }
            return std::nullopt;
        }
    }
    // Parents first within the cone, as WithDescendants orders it.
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
    if (ordered.size() < cone.size()) {
        for (const Key &member : cone) {
            if (waiting[member] != 0) ordered.push_back(member);
        }
    }
    return ordered;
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
    m_body_refs_heap = 0;
    m_walk_sets.clear();
    m_progress.clear();
    m_progress_heap = 0;
    m_by_rate.clear();
    m_per_donor.clear();
    m_bytes = 0;
    m_substituted.clear();
    m_substitutes.clear();
    return bodies;
}

void SnowstormHolding::Substitute(const Key &loser, uint64_t loser_incarnation,
                                  const Key &winner, uint64_t winner_incarnation) {
    if (loser == winner || m_substituted.count(loser)) return;
    m_substituted[loser] = Substitution{winner, loser_incarnation, winner_incarnation};
    m_substitutes.emplace(winner, loser);
    // A loser that had replaced another passes its own losers on, each keeping
    // the incarnation it was recorded at.
    std::vector<Key> moved;
    for (auto it{m_substitutes.lower_bound({loser, LowestKey()})};
         it != m_substitutes.end() && it->first == loser;) {
        moved.push_back(it->second);
        it = m_substitutes.erase(it);
    }
    for (const Key &key : moved) {
        auto &entry{m_substituted.at(key)};
        entry.winner = winner;
        entry.winner_incarnation = winner_incarnation;
        m_substitutes.emplace(winner, key);
    }
}

SnowstormHolding::Key SnowstormHolding::Canon(const Key &key) const {
    auto it{m_substituted.find(key)};
    return it == m_substituted.end() ? key : it->second.winner;
}

bool SnowstormHolding::StillCurrent(const Key &key, uint64_t incarnation, bool held) const {
    if (const auto node{FindInPool(key)}) {
        return node->incarnation == incarnation && node->held == held &&
               (!node->held || Find(key));
    }
    // Replaced in place: current while the winner is as it was then, and the
    // loser was recorded as it was replaced.
    auto it{m_substituted.find(key)};
    if (it == m_substituted.end() || held || it->second.loser_incarnation != incarnation) {
        return false;
    }
    const auto winner{FindInPool(it->second.winner)};
    return winner && !winner->held && winner->incarnation == it->second.winner_incarnation;
}

bool SnowstormHolding::InSet(const Ancestry &set, const Key &key) const {
    const Key canon{Canon(key)};
    if (set.contains(canon)) return true;
    for (auto it{m_substitutes.lower_bound({canon, LowestKey()})};
         it != m_substitutes.end() && it->first == canon; ++it) {
        if (set.contains(it->second)) return true;
    }
    return false;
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
    if (bytes != m_bytes || per_donor != m_per_donor) return false;
    // Each walk set has exactly the references held by bodies and progress.
    std::map<WalkRef, size_t> users;
    for (const auto &[key, body] : m_bodies) {
        for (const WalkRef &ref : body.walk_refs) ++users[ref];
    }
    for (const auto &[key, progress] : m_progress) {
        for (const WalkRef &ref : progress.walk_refs) ++users[ref];
        if (progress.copying) ++users[*progress.copying];
    }
    if (users.size() != m_walk_sets.size()) return false;
    for (const auto &[ref, walk] : m_walk_sets) {
        auto it{users.find(ref)};
        if (it == users.end() || it->second != walk.users) return false;
    }
    return true;
}

} // namespace node
