// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Journal order, overflow, resync and tip reset (§11). Membership never lags an event: resync
// applies atomically as a diff, and a tip change is a complete reset.
#include "node_impl.h"
#include <snowstorm/short_id.h>
#include <algorithm>
namespace snowstorm::v2 {
namespace {
/** Sorted view of host entries; duplicates and bad handles are the host's contract error. */
struct SortedEntry {
    TxKey key;
    const AdmittedEntry *entry;
    bool operator<(const SortedEntry &other) const noexcept { return key < other.key; }
};
} // namespace
bool SnowstormNode::Impl::journal_stale(JournalSeq seq) {
    if (seq > last_seq_) return false;
    ++counters_.stale_journal_events;
    error_ = ApiError::stale_event;
    return true;
}
void SnowstormNode::Impl::handle(const TxAdmitted &event) {
    if (!has_tip_) { error_ = ApiError::no_tip; return; }
    if (journal_stale(event.seq)) return;
    if (!valid_entry(event.entry)) { error_ = ApiError::host_contract_error; return; }
    const auto result = admit(event.entry);
    if (result == ApiError::ok) last_seq_ = event.seq;
    else error_ = result;
}
void SnowstormNode::Impl::handle(const TxRemoved &event) {
    if (!has_tip_) { error_ = ApiError::no_tip; return; }
    if (journal_stale(event.seq)) return;
    last_seq_ = event.seq;
    const auto found = bodies_.find(event.key);
    if (found == bodies_.end() || !found->live || found->incarnation != event.incarnation) {
        ++counters_.ghost_removals;
        return;
    }
    remove_tracked(&*found);
}
void SnowstormNode::Impl::handle(const JournalOverflowed &event) {
    if (!has_tip_) { error_ = ApiError::no_tip; return; }
    if (event.context != tip_) {
        ++counters_.stale_journal_events;
        error_ = ApiError::stale_event;
        return;
    }
    if (resync_pending_) return;
    resync_pending_ = true;
    ++counters_.journal_overflows;
}
/** §11.2: an atomic diff against R. Everything that can refuse runs before any mutation. */
void SnowstormNode::Impl::handle(const MempoolResync &event) {
    if (!has_tip_) { error_ = ApiError::no_tip; return; }
    if (event.context != tip_ || event.seq < last_seq_) {
        ++counters_.stale_journal_events;
        error_ = ApiError::stale_event;
        return;
    }
    std::vector<SortedEntry> entries;
    entries.reserve(event.entries.size());
    for (const auto &entry : event.entries) {
        if (!valid_entry(entry)) { error_ = ApiError::host_contract_error; return; }
        entries.push_back({{entry.tx->txid(), entry.tx->tx_hash()}, &entry});
    }
    std::sort(entries.begin(), entries.end());
    for (std::size_t i = 1; i < entries.size(); ++i) {
        if (entries[i - 1].key == entries[i].key) { error_ = ApiError::host_contract_error; return; }
    }
    const auto find_entry = [&](const TxKey &key) -> const AdmittedEntry * {
        const auto it = std::lower_bound(entries.begin(), entries.end(), SortedEntry{key, nullptr});
        return it != entries.end() && it->key == key ? it->entry : nullptr;
    };
    unsigned __int128 tracked_after = entries.size();
    unsigned __int128 inputs_after = 0;
    for (const auto &entry : entries) {
        const auto inputs = entry.entry->tx->spent_inputs().size();
        if (inputs > limits_.max_inputs_per_body) { error_ = ApiError::capacity; return; }
        inputs_after += inputs;
    }
    std::vector<BodyPtr> gone;
    for (const auto &body : bodies_) {
        const auto *entry = find_entry(body.key());
        // §7.3: refused IDs count toward M as frozen bodies do.
        if ((body.cls == BodyClass::frozen || body.key_only()) && entry == nullptr) {
            ++tracked_after;
            inputs_after += body.tx->spent_inputs().size();
        }
        if (body.live && (entry == nullptr || entry->incarnation != body.incarnation)) gone.push_back(&body);
    }
    // §§8.5, 12: the first body of a TxId lends its inputs to that TxId's refused IDs with none.
    if (bare_members_ != 0) {
        std::map<TxId, std::size_t> first;
        for (const auto &entry : entries) {
            const auto &tx = *entry.entry->tx;
            if (bodies_.count(TxKey{tx.txid(), tx.tx_hash()}) == 0) first.try_emplace(tx.txid(), tx.spent_inputs().size());
        }
        for (const auto &[txid, count] : first) inputs_after += lent_inputs(txid, count, nullptr);
    }
    if (tracked_after > limits_.max_set_size || inputs_after > limits_.max_indexed_inputs) {
        ++counters_.over_capacity_admissions;
        error_ = ApiError::capacity;
        return;
    }
    defer_recompute_ = true;
    for (const auto body : gone) remove_tracked(body);
    // §8.5 [v5.41]: in admission order, lower incarnation then lower key, so roles go as they would to the
    // same bodies admitted one at a time.
    std::vector<const SortedEntry *> admissions;
    for (const auto &entry : entries) {
        const auto found = bodies_.find(entry.key);
        if (found == bodies_.end() || !found->live) admissions.push_back(&entry);
    }
    std::sort(admissions.begin(), admissions.end(), [](const SortedEntry *a, const SortedEntry *b) {
        if (a->entry->incarnation != b->entry->incarnation) return a->entry->incarnation < b->entry->incarnation;
        return a->key < b->key;
    });
    for (const auto *entry : admissions) (void)admit(*entry->entry);
    defer_recompute_ = false;
    if (recompute_requested_) {
        recompute_requested_ = false;
        recompute_candidate();
    }
    // §11.2: a lost TxAdmitted must not hold a reservation or a veto.
    std::vector<ShortId> absent;
    for (const auto &[id, record] : records_) {
        if (record.state != RecordState::awaiting_admission) continue;
        const auto hash = hashes_.find(id);
        bool present = false;
        const auto range = by_id_.equal_range(id);
        for (auto it = range.first; it != range.second && !present; ++it) {
            present = it->second->live && hash != hashes_.end() && it->second->tx->tx_hash() == hash->second;
        }
        if (!present) absent.push_back(id);
    }
    for (const auto id : absent) end_record(id, true);
    resync_pending_ = false;
    last_seq_ = event.seq;
    ++counters_.resyncs;
}
/** §11.3: identical for connect and disconnect. Connections, reply estimates and the generators
 * survive; everything else on the old tip is discarded. */
void SnowstormNode::Impl::reset_for_tip(const TipChanged &event, bool track) {
    const std::uint64_t previous_size = sketch_.size();
    release_round();
    round_ = detail::Round{};
    adoption_run_ = {};
    memory_ = detail::RoundMemory{};
    next_shape_.reset();
    next_candidate_shape_.reset();
    prefix_cells_ = 0;
    bodies_.clear();
    pending_seeds_.clear();
    role_orphans_.clear();
    by_id_.clear();
    spent_.clear();
    items_.clear();
    records_.clear();
    hashes_.clear();
    tokens_.clear();
    deadlines_.clear();
    probation_.clear();
    rejected_.clear();
    local_rejected_.clear();
    unavailable_.clear();
    prefix_index_.clear();
    std::vector<detail::BatchRecord>{}.swap(batches_);
    std::vector<TxKey>{}.swap(view_members_);
    clear_sketch();
    // Workspace grown on the old tip goes with it, so per-tip state cannot ratchet across heights.
    std::vector<ShortId>{}.swap(reference_ids_);
    std::vector<Cell>{}.swap(reference_cells_);
    std::vector<ShortId>{}.swap(reference_part_);
    for (auto *kept : {&candidate_ranges_, &advertised_ranges_, &reference_ranges_}) *kept = {};
    peeler_ = snowstorm::detail::PeelerEngine(peeler_limits_, peeler_start_);
    std::vector<SignedItem>{}.swap(peel_items_);
    std::vector<DecodeAudit>{}.swap(peel_audits_);
    std::vector<ResidualCell>{}.swap(sizing_cells_);
    std::vector<ResidualTerm>{}.swap(sizing_terms_);
    for (auto &[peer, state] : peers_) {
        state.fault_marks = 0;
        state.refusal_marks = 0;
        state.claims = 0;
        state.over_mark_quota = false;
        state.quota_reported = false;
    }
    has_tip_ = true;
    tip_ = event.context;
    key_ = event.key;
    ++generation_;
    epoch_ = 1;
    epoch_started_.reset();
    epoch_rounds_ = 0;
    last_seq_ = event.seq;
    resync_pending_ = false;
    cut_due_ = false;
    due_from_open_set_ = false;
    clear_cut_window();
    hold_backoff_.clear();
    clear_budget_backoff();
    evictable_.clear();
    clear_conflict_marks();
    clear_repairs();
    repair_failed_.clear();
    for (auto &[peer, timing] : peer_timing_) timing.late_poll_id = 0;
    last_cut_.reset();
    suspended_ = false;
    prefix_view_ = commitment_->empty();
    working_view_ = prefix_view_;
    prefix_root_ = prefix_view_->root();
    working_root_ = prefix_root_;
    working_dirty_ = false;
    root_run_length_ = 0;
    root_run_score_ = 0;
    walk_stale_ = true;
    open_bodies_ = active_bodies_ = retired_bodies_ = frozen_bodies_ = w_bodies_ = indexed_inputs_ = candidate_ids_ = bare_members_ = 0;
    if (track) {
        std::vector<BodyPtr> arrived;
        arrived.reserve(event.surviving.size());
        for (const auto &entry : event.surviving) arrived.push_back(insert_body(entry, short_id(key_, entry.tx->tx_hash()), false));
        arrive_in_order(std::move(arrived));
        cut_due_ = !event.surviving.empty();
    }
    sizing_policy_->on_tip_reset(previous_size, track ? event.surviving.size() : 0);
    candidate_policy_->on_epoch_rollover();
    end_cut_pacing();
}
void SnowstormNode::Impl::handle(const TipChanged &event) {
    if (event.seq <= last_seq_) {
        ++counters_.stale_journal_events;
        error_ = ApiError::stale_event;
        return;
    }
    std::vector<TxKey> keys;
    keys.reserve(event.surviving.size());
    unsigned __int128 inputs = 0;
    bool per_body_ok = true;
    for (const auto &entry : event.surviving) {
        if (!valid_entry(entry)) { error_ = ApiError::host_contract_error; return; }
        keys.push_back({entry.tx->txid(), entry.tx->tx_hash()});
        const auto count = entry.tx->spent_inputs().size();
        inputs += count;
        per_body_ok = per_body_ok && count <= limits_.max_inputs_per_body;
    }
    std::sort(keys.begin(), keys.end());
    if (std::adjacent_find(keys.begin(), keys.end()) != keys.end()) { error_ = ApiError::host_contract_error; return; }
    // §11.3: a tip cannot be refused. Beyond M it moves, tracks none and waits for a resync.
    const bool track = keys.size() <= limits_.max_set_size && per_body_ok && inputs <= limits_.max_indexed_inputs;
    const auto kept = kept_batches(event.consumed_epochs, event.kept_epochs);
    reset_for_tip(event, track);
    // §8.1: on or off for the whole tip, from D now.
    on_ = gate_open();
    if (!track) {
        resync_pending_ = true;
        error_ = ApiError::capacity;
        return;
    }
    // §11.3 [2026-12-13]: only a tip that's on keeps them, since only it can freeze after them.
    if (on_) carry_batches(kept);
    if (config_.auto_cut && on_) perform_cut();
}
std::vector<std::vector<TxKey>> SnowstormNode::Impl::kept_batches(std::uint32_t consumed, std::uint32_t kept) const {
    std::vector<std::vector<TxKey>> out;
    if (consumed == 0 || kept == 0) return out;
    // Each batch's members by the epoch that froze them, in key order, never through IDs that collide.
    // An absent member is one of them: whether its body is there to carry is the live set's to say, in
    // carry_batches, so the host's live set alone decides what is kept.
    std::vector<std::vector<TxKey>> members(batches_.size());
    for (const auto &body : bodies_) {
        if (body.cls == BodyClass::frozen && body.frozen_in >= 1 && body.frozen_in <= members.size()) {
            members[body.frozen_in - 1].push_back(body.key());
        }
    }
    for (std::size_t i = consumed; i < batches_.size() && out.size() < kept; ++i) {
        if (members[i].size() != batches_[i].size) break;
        out.push_back(std::move(members[i]));
    }
    return out;
}
void SnowstormNode::Impl::carry_batches(const std::vector<std::vector<TxKey>> &kept) {
    for (const auto &keys : kept) {
        std::vector<BodyPtr> members;
        std::vector<ShortId> ids;
        for (const auto &key : keys) {
            const auto found = bodies_.find(key);
            // A member that left the pool in the tip change: this batch and every later one start over in U.
            if (found == bodies_.end() || found->cls != BodyClass::open) break;
            members.push_back(&*found);
            ids.push_back(found->id);
        }
        if (members.size() != keys.size()) break;
        // Two members of one ID on this tip: a freeze here holds one body per ID (§8.5), so peers can't hold
        // this batch on it. It and every later one start over in U.
        std::sort(ids.begin(), ids.end());
        if (std::adjacent_find(ids.begin(), ids.end()) != ids.end()) break;
        Frozen frozen;
        frozen.tip = tip_;
        frozen.tip_generation = generation_;
        frozen.epoch = epoch_;
        frozen.prefix_root = prefix_root_;
        frozen.carried = true;
        const auto view = commitment_->apply(prefix_view_, keys, {});
        frozen.overlay_root = view->root();
        frozen.overlay_view = view;
        for (const auto body : members) {
            body->cls = BodyClass::frozen;
            body->incumbent = false;
            body->frozen_in = static_cast<std::uint32_t>(epoch_);
            --open_bodies_;
            ++frozen_bodies_;
            frozen.batch.push_back({body->key(), body->incarnation, body->tx});
        }
        record_batch(std::move(ids), members.size(), frozen.overlay_root, now_);
        prefix_view_ = working_view_ = view;
        prefix_root_ = working_root_ = frozen.overlay_root;
        ++epoch_;
        out_.emplace_back(std::move(frozen));
    }
    if (epoch_ == 1) return;
    // As after a freeze: the next cut is due only with open bodies left, and sizing starts a new epoch.
    cut_due_ = open_bodies_ != 0;
    sizing_policy_->on_epoch_rollover();
    candidate_policy_->on_epoch_rollover();
}
} // namespace snowstorm::v2
