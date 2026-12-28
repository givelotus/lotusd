// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Recovery (§7): discovery rows, records, host outcomes and the FINAL-in wait. A decode alone
// only ever starts a fetch; nothing here inserts into the tracked set.
#include "node_impl.h"
#include <snowstorm/short_id.h>
#include <algorithm>
namespace snowstorm::v2 {
using detail::Item;

bool SnowstormNode::Impl::over_quota(PeerId donor) const {
    const auto peer = peers_.find(donor);
    if (peer == peers_.end()) return true;
    return peer->second.over_mark_quota || peer->second.claims >= limits_.max_donor_claims;
}
bool SnowstormNode::Impl::usable_donor(ShortId id, PeerId peer) const {
    const auto found = peers_.find(peer);
    return found != peers_.end() && found->second.version != 0 && unavailable_.count({peer, id}) == 0;
}
/** §7.2: up to min(D,8) usable donors in discovery order. Registration is uncharged. */
void SnowstormNode::Impl::register_donor(ShortId id, Record &record, PeerId donor) {
    if (!usable_donor(id, donor)) return;
    if (record.donors.size() >= limits_.max_donors_per_id) return;
    if (std::find(record.donors.begin(), record.donors.end(), donor) != record.donors.end()) return;
    record.donors.push_back(donor);
}
void SnowstormNode::Impl::start_fetch(ShortId id, Record &record, PeerId donor) {
    if (next_token_ == UINT64_MAX) {
        error_ = ApiError::exhausted;  // §7.2: nonfatal. The token is not spent.
        return;
    }
    const auto token = next_token_++;
    tokens_[token] = id;
    record.token = token;
    record.has_token = true;
    record.state = RecordState::in_flight;
    record.in_flight = donor;
    FetchBody fetch{donor, id, token, std::nullopt};
    if (const auto hash = hashes_.find(id); hash != hashes_.end()) fetch.expected_tx_hash = hash->second;
    out_.emplace_back(fetch);
}
void SnowstormNode::Impl::create_record(ShortId id, PeerId donor, bool targeted) {
    // §§6.12, 7.2: repair-bound records are kept apart but count toward P.
    if (records_.size() + repair_fetches_.size() >= limits_.max_pending) {
        ++counters_.recovery_records_refused;
        return;
    }
    if (next_token_ == UINT64_MAX) {
        error_ = ApiError::exhausted;
        return;
    }
    with_ref(id, [&] {
        auto &record = records_[id];
        record.first_donor = donor;
        record.recovery_epoch = targeted ? epoch_ : 0;
        record.donors.push_back(donor);
        ++peers_.find(donor)->second.claims;
        if (targeted) fresh_item(id, Preference::out).pending = true;
        start_fetch(id, record, donor);
    });
}
/** §7.1: one frame. A frame can disclose thousands of IDs, and one recompute walks every body, so a
 * recompute per ID would make it cost O(IDs x bodies). Nothing between two discoveries reads W except "is
 * the node idle", so all its IDs take the column for W at the frame's start, and W follows them once. They
 * go in ascending order because rows 3 and 6 read quotas and suspension, which fill as the frame goes. */
void SnowstormNode::Impl::discover_all(std::vector<ShortId> ids, PeerId donor) {
    std::sort(ids.begin(), ids.end());
    // §8.5 [v5.41]: the rows go in ShortId order, but the open bodies row 2 selects are made active at the
    // frame's end in admission order, lower incarnation then lower key, each arriving as it is made active,
    // as the same activations one at a time would, and not in the ShortId order, which a sender can grind
    // per tip. A body made active another way during the frame arrives in that order too.
    std::vector<TxKey> arrivals, arrived;
    std::vector<std::pair<ShortId, std::vector<TxKey>>> activations;
    frame_arrivals_ = &arrivals;
    frame_activations_ = &activations;
    const auto arrive_all = [&] {
        frame_arrivals_ = nullptr;
        frame_activations_ = nullptr;
        // Taken out first, so a second call after a throw finds nothing left to do.
        const auto batch = std::move(activations);
        const auto others = std::move(arrivals);
        activations.clear();
        arrivals.clear();
        constexpr auto ARRIVAL = static_cast<std::size_t>(-1);
        std::vector<std::pair<BodyPtr, std::size_t>> order;
        for (std::size_t i = 0; i < batch.size(); ++i) {
            for (const auto &key : batch[i].second) {
                if (const auto found = bodies_.find(key); found != bodies_.end()) order.emplace_back(&*found, i);
            }
        }
        for (const auto &key : others) {
            if (const auto found = bodies_.find(key); found != bodies_.end()) order.emplace_back(&*found, ARRIVAL);
        }
        std::stable_sort(order.begin(), order.end(), [](const auto &a, const auto &b) {
            if (a.first->incarnation != b.first->incarnation) return a.first->incarnation < b.first->incarnation;
            return a.first->key() < b.first->key();
        });
        std::vector<std::vector<BodyPtr>> made(batch.size());
        for (const auto &[body, index] : order) {
            if (index == ARRIVAL) {
                arrive(body);
            } else if (body->cls == BodyClass::open) {
                make_active(body, Preference::out);
                made[index].push_back(body);
            } else {
                continue;  // An ID the frame named twice.
            }
            arrived.push_back(body->key());
        }
        // A body updates alone only as the frame's one activation: any other is active and not yet walked.
        // A walk that isn't deferred takes every activation's region in, for the same reason.
        if (!defer_recompute_) {
            for (const auto &bodies : made) for (const auto body : bodies) note_pending(body);
        }
        const bool alone = std::count_if(made.begin(), made.end(), [](const auto &bodies) { return !bodies.empty(); }) == 1;
        for (std::size_t i = 0; i < made.size(); ++i) {
            if (!made[i].empty()) finish_activation(batch[i].first, made[i], alone);
        }
    };
    if (detail::discover_batch_disabled.load(std::memory_order_relaxed)) {
        try {
            for (const auto id : ids) discover(id, donor);
            arrive_all();
        } catch (...) {
            // The bodies selected so far are made active and arrive before the throw goes on.
            arrive_all();
            throw;
        }
        // Each activation walked on its own, so one more walk follows every body that arrived.
        if (!arrived.empty()) recompute_around(live_bodies(arrived), false);
        return;
    }
    defer_recompute_ = discovering_ = true;
    conflict_sets_fresh_ = false;
    try {
        for (const auto id : ids) discover(id, donor);
        arrive_all();
    } catch (...) {
        // The bodies selected so far are made active and arrive before the throw goes on. The next walk
        // is a full one.
        arrive_all();
        defer_recompute_ = discovering_ = recompute_requested_ = deferred_full_ = false;
        walk_stale_ = true;
        throw;
    }
    defer_recompute_ = discovering_ = false;
    if (recompute_requested_) {
        recompute_requested_ = false;
        // The frame's activations are pending, so one walk over their regions follows them all.
        if (deferred_full_) recompute_candidate();
        else recompute_around({}, false);
    }
}
void SnowstormNode::Impl::discover_positives(std::span<const SignedItem> items, PeerId donor) {
    std::vector<ShortId> ids;
    ids.reserve(items.size());
    for (const auto &item : items) {
        if (item.sign == Sign::positive) ids.push_back(item.item);
    }
    discover_all(std::move(ids), donor);
}
/** §7.1: the first matching row, tested in order. The idle column is delegated to the seam. */
void SnowstormNode::Impl::discover(ShortId id, PeerId donor) {
    const bool idle = is_idle();
    auto record = records_.find(id);
    // One look at the ID's bodies: a frame may name very many IDs that have none.
    bool settled = false, open = false;
    const auto bodies = by_id_.equal_range(id);
    for (auto it = bodies.first; it != bodies.second; ++it) {
        const auto cls = it->second->cls;
        settled = settled || cls == BodyClass::retired || cls == BodyClass::frozen;
        open = open || cls == BodyClass::open;
    }
    // Row 1.
    if (settled || in_ref(id)) {
        if (record != records_.end() && !over_quota(donor)) register_donor(id, record->second, donor);
        return;
    }
    // Row 2.
    if (open) {
        std::vector<BodyPtr> opened;
        const auto range = by_id_.equal_range(id);
        if (idle && !conflict_sets_fresh_) {
            refresh_conflict_sets();
            conflict_sets_fresh_ = discovering_;
        }
        bool others = false;
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second->cls != BodyClass::open) continue;
            // §7.1: while idle only contested bodies activate, since a cut never selects them.
            if (!idle || it->second->contested) opened.push_back(it->second);
            else others = true;
        }
        if (others) idle_disclosure();
        if (opened.empty()) return;
        if (frame_activations_ != nullptr) {
            // §8.5 [v5.41]: made active at the frame's end, in admission order.
            auto &keys = frame_activations_->emplace_back(id, std::vector<TxKey>{}).second;
            for (const auto body : opened) keys.push_back(body->key());
            return;
        }
        for (const auto body : opened) make_active(body, Preference::out);
        finish_activation(id, opened, true);
        return;
    }
    // Row 3.
    if (over_quota(donor)) {
        ++counters_.donor_quota_refusals;
        return;
    }
    // Row 4.
    if (rejected_.count(id) != 0 || local_rejected_.count(id) != 0 || backed_off(donor, id)) return;
    // Row 5.
    if (record != records_.end() && record->second.recovery_epoch != epoch_) {
        register_donor(id, record->second, donor);
        if (idle) {
            idle_disclosure();
            return;
        }
        if (suspended_ && record->second.state != RecordState::awaiting_admission) return;
        with_ref(id, [&] {
            record->second.recovery_epoch = epoch_;
            fresh_item(id, Preference::out).pending = true;
        });
        return;
    }
    // Row 6.
    if (suspended_) return;
    // Row 7.
    if (probation_.count(id) != 0) {
        if (!usable_donor(id, donor)) return;
        if (record != records_.end()) {
            register_donor(id, record->second, donor);
            return;
        }
        create_record(id, donor, !idle);
        return;
    }
    // Row 8.
    if (record != records_.end()) return;  // Unreachable: a live target outside probation is in Ref.
    if (idle) idle_disclosure();
    create_record(id, donor, !idle);
}
/** §7.1 row 2: what follows the activation of an ID's selected open bodies, once all the frame's are active. */
void SnowstormNode::Impl::finish_activation(ShortId id, const std::vector<BodyPtr> &opened, bool alone) {
    bool conflicting = false;
    for (const auto body : opened) conflicting = conflicting || conflicts_tracked(body) || has_tracked_parent(body);
        // With no walk below, a region walk may still read these bodies as children.
        for (const auto body : opened) body->contributes = choose_bucket_contributor(*body);
    last_call_.reclassified_open_to_active.push_back(id);
    // §8.5: a membership event. An existing Pending item can already prefer IN, a tracked rival
    // makes a conflict set whose flags change even while every member is stored OUT, a bucket can
    // change which body stands, and closure can block a child at once.
    const auto &item = items_.find(id)->second;
    // A FINAL-in member lifts its set's no-record state, which `contested` reads.
    if (item.finality == Finality::final_in) conflict_sets_fresh_ = false;
    if (conflicting || item.preference == Preference::in || item.active_bodies > opened.size()) {
        if (alone && opened.size() == 1 && can_update_alone(opened.front())) update_alone(opened.front());
        else recompute_around(opened, false);
    }
}
void SnowstormNode::Impl::set_deadline(ShortId id, Record &record, Time at) {
    clear_deadline(id, record);
    record.deadline = at;
    deadlines_.emplace(at, id);
}
void SnowstormNode::Impl::clear_deadline(ShortId id, Record &record) {
    if (record.deadline != Record::NO_DEADLINE) deadlines_.erase({record.deadline, id});
    record.deadline = Record::NO_DEADLINE;
}
/** A record has ended: its token is dead, its reservation released. */
void SnowstormNode::Impl::end_record(ShortId id, bool end_item) {
    const auto found = records_.find(id);
    if (found == records_.end()) return;
    // §7.3: a refused ID ends with its record, so its member leaves A and W.
    if (found->second.refused && refused_member(id) != nullptr) {
        bool changed = false;
        drop_refused_member(id, changed);
        // Its erasure left its neighbours pending, and alone it moved nothing else.
        recompute_around({}, false, changed);
    }
    with_ref(id, [&] {
        auto &record = found->second;
        if (record.state == RecordState::in_flight && record.has_token) tokens_.erase(record.token);
        clear_deadline(id, record);
        if (const auto peer = peers_.find(record.first_donor); peer != peers_.end() && peer->second.claims > 0) --peer->second.claims;
        hashes_.erase(id);
        records_.erase(found);
        const auto item = items_.find(id);
        if (item == items_.end()) return;
        item->second.pending = false;
        if (end_item && item->second.active_bodies == 0 && item->second.retired_bodies == 0) items_.erase(item);
    });
}
void SnowstormNode::Impl::abandon_record(ShortId id) {
    anomaly(Anomaly::final_in_wait_abandoned, id);
    end_record(id, true);
}
void SnowstormNode::Impl::enter_final_wait(ShortId id, Record &record) {
    if (record.has_token && record.state == RecordState::in_flight) tokens_.erase(record.token);
    record.has_token = false;
    record.in_flight = 0;
    // §7.5: after the last retry fails the record and its item end.
    if (record.retries > 0 && record.retries >= config_.max_final_in_retries) {
        abandon_record(id);
        return;
    }
    record.state = RecordState::final_in_waiting;
    if (!record.waited) {
        record.waited = true;
        const auto limit = config_.final_in_wait_limit;
        set_deadline(id, record, now_ > INT64_MAX - limit ? INT64_MAX : now_ + limit);
    }
}
/** §§7.3, 7.4: the fetch from `failed` is over. Retry a known usable alternate at once; with no
 * alternate a FINAL-in record waits and any other record ends. A refused ID's refetch instead
 * returns to `refused`, and the next round end tries the next donor. */
void SnowstormNode::Impl::lost_fetch(ShortId id, Record &record, PeerId failed) {
    if (record.has_token) tokens_.erase(record.token);
    record.has_token = false;
    if (record.refused) {
        return_to_refused(record);
        return;
    }
    if (!suspended_) {
        for (const auto donor : record.donors) {
            if (donor != failed && usable_donor(id, donor)) {
                start_fetch(id, record, donor);
                return;
            }
        }
    }
    const auto item = items_.find(id);
    if (item != items_.end() && item->second.finality == Finality::final_in) {
        enter_final_wait(id, record);
    } else {
        end_record(id, true);
    }
}
void SnowstormNode::Impl::charge_mark(PeerId donor, bool fault) {
    const auto found = peers_.find(donor);
    if (found == peers_.end()) return;
    auto &peer = found->second;
    if (fault) ++peer.fault_marks; else ++peer.refusal_marks;
    if (peer.fault_marks + peer.refusal_marks >= limits_.max_donor_failure_marks) peer.over_mark_quota = true;
    if (peer.fault_marks >= limits_.max_donor_failure_marks && !peer.quota_reported) {
        peer.quota_reported = true;
        misbehaved(donor, Misbehavior::failure_quota);
    }
}
/** §12: a new mark charges its donor. Reaching the ceiling suspends rather than evicts. */
bool SnowstormNode::Impl::add_mark(detail::TSet<ShortId> &table, ShortId id, PeerId donor, bool fault) {
    if (table.count(id) != 0) return false;
    // §7.3: hold backoff is stored within the locally rejected limit.
    const auto shared = &table == &local_rejected_ ? backoff_entries() : 0;
    if (table.size() + shared >= limits_.max_failure_marks) {
        suspended_ = true;
        return false;
    }
    table.insert(id);
    charge_mark(donor, fault);
    if (table.size() + shared >= limits_.max_failure_marks) suspended_ = true;
    return true;
}
/** §7.3: a record that can hold a refused ID: a current-epoch target with its item, whether or not
 * W is empty now. A dormant record, or one created while idle, has none, so a refusal ends it. */
bool SnowstormNode::Impl::live_record(ShortId id, const Record &record) const {
    return record.recovery_epoch == epoch_ && items_.count(id) != 0;
}
/** §7.3: the ID moves from P to N. Its hash, donors and item stay, FINAL-in included, so it votes
 * on as before; it never waits and never vetoes. It is held as its key, an active member of its
 * item with the inputs of the first tracked body of its TxId, so it is in A, and in W when IN. A
 * refusal that would pass M ends the record instead. */
void SnowstormNode::Impl::make_refused(ShortId id, Record &record, const TxKey &key) {
    if (record.has_token && record.state == RecordState::in_flight) tokens_.erase(record.token);
    record.has_token = false;
    clear_deadline(id, record);
    record.waited = false;
    hashes_[id] = key.tx_hash;
    if (!record.refused) {
        std::span<const OutPointKey> inputs;
        const auto sibling = bodies_.lower_bound(TxKey{key.txid, TxHash{}});
        if (sibling != bodies_.end() && sibling->tx->txid() == key.txid) inputs = sibling->tx->spent_inputs();
        if (bodies_.size() >= limits_.max_set_size || bodies_.count(key) != 0 || indexed_inputs_ + inputs.size() > limits_.max_indexed_inputs) {
            end_record(id, true);
            return;
        }
        record.refused = true;
        const auto body = insert_body({std::make_shared<detail::KeyOnlyBody>(key, inputs), 0}, id);
        body->live = false;
        make_active(body, Preference::out);
        recompute_around({body}, false);
    }
    return_to_refused(record);
}
/** §7.3: the key-only member that holds a refused ID, if any. */
SnowstormNode::Impl::BodyPtr SnowstormNode::Impl::refused_member(ShortId id) const {
    for (auto it = by_id_.lower_bound(id); it != by_id_.end() && it->first == id; ++it) {
        if (it->second->key_only() && it->second->cls == BodyClass::active) return it->second;
    }
    return nullptr;
}
/** §7.3: a refused ID's member leaves its item, A and W. The item and the record stay for the
 * caller, and W's change is reported through `changed`. */
void SnowstormNode::Impl::drop_refused_member(ShortId id, bool &changed) {
    const auto body = refused_member(id);
    if (body == nullptr) return;
    set_in_w(body, false, changed);
    --active_bodies_;
    with_ref(id, [&] {
        auto &item = items_.find(id)->second;
        if (--item.active_bodies == 0) {
            (void)sketch_.remove(id);
            // With no active body it is blocked by nothing, as a walk would find, and no region holds it now.
            item.blocked = false;
        }
    });
    erase_body(body);
}
void SnowstormNode::Impl::return_to_refused(Record &record) {
    record.state = RecordState::refused;
    record.in_flight = 0;
}
/** §7.6, the one seam: everything that depends on [D6] is this row of §7.3. A later version that
 * adopts replacement would add a host action here, and no other rule consults a refusal. */
void SnowstormNode::Impl::outcome_refused(ShortId id, Record &record, PeerId donor, const TxKey &key) {
    if (live_record(id, record)) make_refused(id, record, key);
    else end_record(id, true);
    add_mark(local_rejected_, id, donor, false);
}
/** §7.3: stored within the locally rejected limit, and not a mark in §12's sense. */
void SnowstormNode::Impl::enter_hold_backoff(ShortId id) {
    if (hold_backoff_.count(id) != 0) return;
    if (backoff_entries() + local_rejected_.size() >= limits_.max_failure_marks) suspended_ = true;
    else if (hold_backoff_.insert(id).second) ++counters_.hold_backoffs;
}
/** §7.3: a donor-scoped hold_budget backs off this (donor, ID) only, so another donor can deliver the
 * body at once. Stored within the locally rejected limit as above. A donor gets at most its mark quota
 * of entries; past that, every ID it discloses backs off until the backoff clears, so one donor can't
 * fill the shared limit and suspend the node. */
void SnowstormNode::Impl::enter_budget_backoff(PeerId donor, ShortId id) {
    const auto peer = peers_.find(donor);
    // A disconnected PeerId never discloses again.
    if (peer == peers_.end() || peer->second.budget_backoff_full || budget_backoff_.count({donor, id}) != 0) return;
    if (peer->second.budget_backoffs >= limits_.max_donor_failure_marks) {
        peer->second.budget_backoff_full = true;
        return;
    }
    if (backoff_entries() + local_rejected_.size() >= limits_.max_failure_marks) {
        suspended_ = true;
        return;
    }
    budget_backoff_.insert({donor, id});
    ++peer->second.budget_backoffs;
    ++counters_.hold_backoffs;
}
bool SnowstormNode::Impl::backed_off(PeerId donor, ShortId id) const {
    if (hold_backoff_.count(id) != 0 || budget_backoff_.count({donor, id}) != 0) return true;
    const auto peer = peers_.find(donor);
    return peer != peers_.end() && peer->second.budget_backoff_full;
}
void SnowstormNode::Impl::clear_budget_backoff() {
    budget_backoff_.clear();
    for (auto &[peer, state] : peers_) {
        state.budget_backoffs = 0;
        state.budget_backoff_full = false;
    }
}
/** §7.3: nonpunitive, and charges no donor. The list was validated before this is called. */
void SnowstormNode::Impl::outcome_hold_limit(ShortId id, Record &record, const TxKey &key, std::span<const OutPointKey> outpoints) {
    enter_hold_backoff(id);
    // §8.5: the refused ID is a tracked spender of its TxId's outpoints before the marks are read.
    if (live_record(id, record)) make_refused(id, record, key);
    else end_record(id, true);
    apply_hold_limit_marks(outpoints);
    recompute_around(spenders_of(outpoints), false);
}
/** §7.3: a transient limit. The ID backs off, and the pair stays in ordinary voting. */
void SnowstormNode::Impl::outcome_hold_budget(ShortId id, Record &record, const TxKey &key, PeerId donor, HoldScope scope) {
    ++counters_.hold_budget_refusals;
    // §7.3: a node-wide limit backs off every donor of the ID, so donors can't each refetch at once.
    if (scope == HoldScope::donor) enter_budget_backoff(donor, id);
    else enter_hold_backoff(id);
    if (live_record(id, record)) make_refused(id, record, key);
    else end_record(id, true);
}
/** §7.3: the outcome's lists. `conflict_outpoints` is required on hold_limit and illegal everywhere
 * else: ascending, unique, nonempty, limited. `hold_scope` is required on hold_budget and illegal
 * everywhere else. */
bool SnowstormNode::Impl::valid_conflict_outpoints(const BodyOutcome &event) const {
    const bool budget = event.status == BodyStatus::refused && event.refusal == RefusalReason::hold_budget;
    if (event.hold_scope.has_value() != budget) return false;
    const bool required = event.status == BodyStatus::refused && event.refusal == RefusalReason::hold_limit;
    const auto &list = event.conflict_outpoints;
    if (!required) return list.empty();
    if (list.empty() || list.size() > limits_.max_inputs_per_body) return false;
    for (std::size_t i = 1; i < list.size(); ++i) {
        if (!(list[i - 1] < list[i])) return false;
    }
    return true;
}
/** §7.3: nonpunitive. Peers that haven't frozen yet disclose this body in good faith. */
void SnowstormNode::Impl::outcome_frozen_conflict(ShortId id) {
    const auto item = items_.find(id);
    if (item != items_.end() && item->second.finality == Finality::final_in) anomaly(Anomaly::final_in_frozen_conflict, id);
    end_record(id, true);
    if (local_rejected_.size() + backoff_entries() >= limits_.max_failure_marks) suspended_ = true;
    else local_rejected_.insert(id);
}
/** §7.3: `body_txid` is required on the refused rows, ignored on not_found and illegal elsewhere. */
bool SnowstormNode::Impl::valid_body_txid(const BodyOutcome &event) {
    if (event.status == BodyStatus::not_found) return true;
    return event.body_txid.has_value() == (event.status == BodyStatus::refused);
}
/** §7.3: clears every backoff, per ID and per (donor, ID). */
void SnowstormNode::Impl::handle(const HoldSpaceAvailable &) {
    hold_backoff_.clear();
    clear_budget_backoff();
}
/** §7.3. A dead token is ignored before any field is read; illegal live values change nothing. */
void SnowstormNode::Impl::handle(const BodyOutcome &event) {
    if (repair_outcome(event)) return;
    const auto token = tokens_.find(event.fetch_id);
    if (token == tokens_.end()) {
        ++counters_.stale_body_outcomes;
        error_ = ApiError::stale_event;
        return;
    }
    const auto status = static_cast<std::uint8_t>(event.status);
    const auto binding = static_cast<std::uint8_t>(event.binding);
    if (status > static_cast<std::uint8_t>(BodyStatus::held) || binding > static_cast<std::uint8_t>(BodyBinding::unbound)) {
        error_ = ApiError::host_contract_error;
        return;
    }
    const auto id = token->second;
    auto &record = records_.find(id)->second;
    const auto donor = record.in_flight;
    const bool matched = event.binding == BodyBinding::matched;
    // §7.3 names no binding for not_found, and a hash is required only on the rows that name one.
    const bool needs_hash = matched && event.status != BodyStatus::not_found;
    const bool legal = event.status == BodyStatus::invalid || event.status == BodyStatus::not_found || matched;
    if (!legal) {
        error_ = ApiError::host_contract_error;
        return;
    }
    if (!valid_conflict_outpoints(event) || !valid_body_txid(event)) {
        error_ = ApiError::host_contract_error;
        return;
    }
    if (needs_hash) {
        if (!event.body_tx_hash || short_id(key_, *event.body_tx_hash) != id) {
            error_ = ApiError::host_contract_error;
            return;
        }
        const auto expected = hashes_.find(id);
        if (expected != hashes_.end() && expected->second != *event.body_tx_hash) {
            error_ = ApiError::host_contract_error;
            return;
        }
    }
    const auto item = items_.find(id);
    const bool was_final_in = item != items_.end() && item->second.finality == Finality::final_in;
    switch (event.status) {
    case BodyStatus::held:
        ++counters_.held_bodies;
        [[fallthrough]];
    case BodyStatus::admitted:
        tokens_.erase(token);
        record.state = RecordState::awaiting_admission;
        record.in_flight = 0;
        hashes_[id] = *event.body_tx_hash;
        {
            const auto limit = config_.awaiting_admission_limit;
            set_deadline(id, record, now_ > INT64_MAX - limit ? INT64_MAX : now_ + limit);
        }
        return;
    case BodyStatus::invalid:
        if (matched) {
            misbehaved(donor, Misbehavior::invalid_body);
            if (was_final_in) anomaly(Anomaly::final_in_consensus_invalid, id);
            end_record(id, true);
            add_mark(rejected_, id, donor, true);
            return;
        }
        [[fallthrough]];
    case BodyStatus::not_found: {
        misbehaved(donor, event.status == BodyStatus::not_found ? Misbehavior::body_not_found : Misbehavior::wrong_body_binding);
        if (unavailable_.size() < limits_.max_failure_marks && unavailable_.insert({donor, id}).second) {
            charge_mark(donor, true);
        }
        if (unavailable_.size() >= limits_.max_failure_marks) suspended_ = true;
        record.donors.erase(std::remove(record.donors.begin(), record.donors.end(), donor), record.donors.end());
        // §7.3: a refused ID stays in Ref, so its failed refetch sets no probation.
        if (!record.refused) with_ref(id, [&] { add_mark(probation_, id, donor, true); });
        lost_fetch(id, record, donor);
        return;
    }
    case BodyStatus::refused: {
        tokens_.erase(token);
        record.has_token = false;
        const TxKey key{*event.body_txid, *event.body_tx_hash};
        if (event.refusal == RefusalReason::hold_limit) {
            outcome_hold_limit(id, record, key, event.conflict_outpoints);
        } else if (event.refusal == RefusalReason::hold_budget) {
            outcome_hold_budget(id, record, key, donor, *event.hold_scope);
        } else if (event.refusal == RefusalReason::frozen_conflict) {
            outcome_frozen_conflict(id);
        } else {
            outcome_refused(id, record, donor, key);
        }
        return;
    }
    }
}
void SnowstormNode::Impl::expire_records() {
    while (!deadlines_.empty() && deadlines_.begin()->first <= now_) {
        const auto id = deadlines_.begin()->second;
        const auto &record = records_.find(id)->second;
        const auto item = items_.find(id);
        const bool final_in = item != items_.end() && item->second.finality == Finality::final_in;
        if (record.state == RecordState::awaiting_admission && !final_in) {
            ++counters_.awaiting_admission_expired;
            end_record(id, true);
        } else {
            abandon_record(id);
        }
    }
}
/** §7.5: at each round end, a waiting record with a usable donor and retries left fetches again.
 * §7.3: a refused ID that isn't locally rejected refetches, with its expected hash, from the
 * first known usable donor with no backoff. */
void SnowstormNode::Impl::retry_waiting_records() {
    if (suspended_) return;
    for (auto &[id, record] : records_) {
        if (record.state == RecordState::refused) {
            if (local_rejected_.count(id) != 0) continue;
            for (const auto donor : record.donors) {
                if (usable_donor(id, donor) && !backed_off(donor, id)) {
                    start_fetch(id, record, donor);
                    break;
                }
            }
            continue;
        }
        if (record.state != RecordState::final_in_waiting || record.retries >= config_.max_final_in_retries) continue;
        for (const auto donor : record.donors) {
            if (usable_donor(id, donor)) {
                ++record.retries;
                start_fetch(id, record, donor);
                break;
            }
        }
    }
}
/** §7.5: a live FINAL-in Pending item vetoes freeze until its own exits. A twin body that joined an
 * awaiting record's item under §7.1 row 2 isn't one of them, so the veto stays. A refused ID never vetoes. */
bool SnowstormNode::Impl::final_in_pending() const {
    for (const auto &[id, item] : items_) {
        if (!item.pending || item.finality != Finality::final_in) continue;
        if (const auto record = records_.find(id); record != records_.end() && record->second.refused) continue;
        return true;
    }
    return false;
}
/** §§5.4, 5.5: a performed cut's return step and a freeze end every refused ID, marks and backoffs
 * kept. At a freeze one in W stays as an absent member, so only its record ends. Each caller replaces
 * W and the items itself, so nothing is recomputed here. */
void SnowstormNode::Impl::end_refused_records(bool keep_in_w) {
    std::vector<ShortId> ended;
    for (const auto &[id, record] : records_) if (record.refused) ended.push_back(id);
    for (const auto id : ended) {
        const auto member = refused_member(id);
        if (member != nullptr && !(keep_in_w && member->in_w)) {
            bool changed = false;
            drop_refused_member(id, changed);
        }
        // The member, if kept, stays as an absent member, and end_record mustn't recompute W here.
        records_.find(id)->second.refused = false;
        end_record(id, true);
    }
}
/** §7.4: a disconnect cancels this peer's in-flight tokens. No mark and no charge is made, and an
 * awaiting record is untouched, because the host still owes its notification. */
void SnowstormNode::Impl::forget_donor(PeerId peer) {
    // §11.6: a PeerId is terminal once disconnected, so its (donor, ID) backoff can't apply again.
    for (auto it = budget_backoff_.lower_bound({peer, ShortId{}}); it != budget_backoff_.end() && it->first == peer;) it = budget_backoff_.erase(it);
    std::vector<ShortId> lost;
    for (auto &[id, record] : records_) {
        record.donors.erase(std::remove(record.donors.begin(), record.donors.end(), peer), record.donors.end());
        if (record.state == RecordState::in_flight && record.in_flight == peer) lost.push_back(id);
    }
    for (const auto id : lost) lost_fetch(id, records_.find(id)->second, peer);
}
/** §5.5 step 3 [D5]: keep token, hash, donors and reservation; leave P and Ref. */
void SnowstormNode::Impl::make_records_dormant() {
    for (auto &[id, record] : records_) {
        // A record that retried and now awaits admission keeps that state's own limit (§7.5).
        if (record.waited && record.state != RecordState::awaiting_admission) clear_deadline(id, record);
        record.waited = false;
    }
}
} // namespace snowstorm::v2
