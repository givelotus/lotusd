// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Bodies and sets: admission (§§5.2, 7.4), removal (§5.3), effective preference (§8.5), the
// epoch cut (§5.4) and freeze (§5.5). Ordinary admission only ever reaches U.
#include "node_impl.h"
#include "node_vote_rules.h"
#include "reference_check.h"
#include "rng.h"
#include <map>
#include <snowstorm/short_id.h>
#include <algorithm>
#include <queue>
#include <set>
#include <unordered_set>
namespace snowstorm::v2 {
using detail::BodyRec;
using detail::Item;

bool SnowstormNode::Impl::valid_entry(const AdmittedEntry &entry) noexcept {
    if (!entry.tx || entry.incarnation == 0) return false;
    const auto inputs = entry.tx->spent_inputs();
    if (inputs.empty()) return false;
    return std::adjacent_find(inputs.begin(), inputs.end(), [](const auto &a, const auto &b) { return !(a < b); }) == inputs.end();
}
SnowstormNode::Impl::BodyPtr SnowstormNode::Impl::insert_body(const AdmittedEntry &entry, ShortId id, bool arrives) {
    const auto [it, inserted] = bodies_.emplace(entry.tx, id, entry.incarnation);
    (void)inserted;
    BodyPtr body = &*it;
    by_id_.emplace(id, body);
    const auto inputs = entry.tx->spent_inputs();
    for (const auto &input : inputs) spent_.emplace(input, body);
    indexed_inputs_ += inputs.size();
    body->admitted = now_;
    ++open_bodies_;
    if (body->key_only() && inputs.empty()) ++bare_members_;
    // Closure reads a new parent for its active children, and a shared or marked outpoint moves the sets.
    if (!spends_alone(body) || has_active_child(body) || bare_members_ != 0) note_pending(body);
    lift_denial_marks(body);
    adopt_inputs(body);
    if (arrives) arrive(body);
    return body;
}
void SnowstormNode::Impl::erase_body(BodyPtr body) {
    // As for an insertion: a body alone on its outpoints, with no active child and no other body of its
    // ID, moves no set, closure or bucket when it goes.
    if (!spends_alone(body) || has_active_child(body) || bare_members_ != 0 || by_id_.count(body->id) > 1) {
        for (const auto other : region_neighbours(body)) note_pending(other);
        for (const auto rival : direct_rivals(body)) role_orphans_.push_back(rival->key());
    }
    pending_seeds_.erase(body->key());
    if (const auto item = items_.find(body->id); item != items_.end() && item->second.adopted == body) item->second.adopted = nullptr;
    const auto range = by_id_.equal_range(body->id);
    for (auto it = range.first; it != range.second; ++it) {
        if (it->second == body) { by_id_.erase(it); break; }
    }
    const auto inputs = body->tx->spent_inputs();
    for (const auto &input : inputs) {
        const auto spent = spent_.equal_range(input);
        for (auto it = spent.first; it != spent.second; ++it) {
            if (it->second == body) { spent_.erase(it); break; }
        }
    }
    indexed_inputs_ -= inputs.size();
    if (body->key_only() && inputs.empty()) --bare_members_;
    bodies_.erase(*body);
}
bool SnowstormNode::Impl::has_body_class(ShortId id, BodyClass cls) const {
    const auto range = by_id_.equal_range(id);
    for (auto it = range.first; it != range.second; ++it) {
        if (it->second->cls == cls) return true;
    }
    return false;
}
bool SnowstormNode::Impl::in_id_a(ShortId id) const {
    const auto item = items_.find(id);
    return item != items_.end() && item->second.active_bodies > 0;
}
/** §5.1: Ref = A ∪ (P \ probation). */
bool SnowstormNode::Impl::in_ref(ShortId id) const {
    if (in_id_a(id)) return true;
    const auto record = records_.find(id);
    return record != records_.end() && record->second.recovery_epoch == epoch_ && probation_.count(id) == 0;
}
void SnowstormNode::Impl::sync_ref(ShortId id, bool before) {
    const bool after = in_ref(id);
    if (before != after) ref_delta(id, after ? Sign::positive : Sign::negative);
}
/** §6.7: one net Ref change is applied exactly once at scheduled indices of every retained reply. */
void SnowstormNode::Impl::ref_delta(ShortId id, Sign sign) {
    reference_ids_valid_ = false;
    reference_ranges_.apply(id, sign);
    if (round_.retained.empty() && reference_cells_.empty()) return;
    const auto powers = item_powers(id);
    if (!reference_cells_.empty()) {
        ScheduleIterator iterator(id, reference_cells_.size() - 1);
        while (const auto index = iterator.next()) (void)cell_add(reference_cells_[static_cast<std::size_t>(*index)], powers, sign);
    }
    // Encode_i(Ref) is subtracted in the residual, so adding to Ref subtracts here.
    const auto residual_sign = sign == Sign::positive ? Sign::negative : Sign::positive;
    for (auto &reply : round_.retained) {
        if (!reply.range.contains(id)) continue;
        ScheduleIterator iterator(id, reply.residual.back().index);
        while (const auto index = iterator.next()) {
            auto &cell = reply.residual[static_cast<std::size_t>(*index)].cell;
            // Counts stay within the wire bound plus M+P, far from the INT32 limits.
            (void)cell_add(cell, powers, residual_sign);
        }
        reply.dirty = true;
    }
}
Item &SnowstormNode::Impl::fresh_item(ShortId id, Preference preference) {
    const auto [it, inserted] = items_.try_emplace(id);
    if (inserted) {
        it->second.lifetime = next_lifetime_++;
        it->second.preference = preference;
    }
    return it->second;
}
void SnowstormNode::Impl::make_active(BodyPtr body, Preference fresh_preference) {
    with_ref(body->id, [&] {
        auto &item = fresh_item(body->id, fresh_preference);
        if (item.active_bodies++ == 0) (void)sketch_.add(body->id);
    });
    body->cls = BodyClass::active;
    --open_bodies_;
    ++active_bodies_;
    report_double_final(body, false);
    if (frame_arrivals_ != nullptr) frame_arrivals_->push_back(body->key());
    else arrive(body);
}
/** §8.5: `conflict_double_final_in` once per unordered pair. A pair exists from the moment its later
 * body is active with its item FINAL-in, and that moment happens once, so nothing is stored. Runs when
 * an active body's item reaches FINAL-in and when a body joins a FINAL-in item. A bucket twin reaches it
 * in the same step, so `reached` makes the lower key of the two report. */
void SnowstormNode::Impl::report_double_final(BodyPtr body, bool reached) {
    const auto is_final_in = [&](BodyPtr of) {
        const auto item = items_.find(of->id);
        return item != items_.end() && item->second.finality == Finality::final_in;
    };
    if (!is_final_in(body)) return;
    std::vector<BodyPtr> others;
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) {
            const auto other = it->second;
            if (other == body || other->cls != BodyClass::active || !is_final_in(other)) continue;
            if (reached && other->id == body->id && other->key() < body->key()) continue;
            others.push_back(other);
        }
    }
    const auto by_key = [](BodyPtr a, BodyPtr b) { return a->key() < b->key(); };
    std::sort(others.begin(), others.end(), by_key);
    others.erase(std::unique(others.begin(), others.end()), others.end());
    for (const auto other : others) {
        const auto first = by_key(body, other) ? body : other;
        anomaly(Anomaly::conflict_double_final_in, first->id, first->key());
    }
}
/** §§3.1, 8.5: whether another key of `body`'s TxId with no inputs on one side satisfies `rival`.
 * Two keys sharing inputs already conflict through them. */
template <typename F> bool SnowstormNode::Impl::txid_rival(BodyPtr body, F &&rival) const {
    if (bare_members_ == 0) return false;
    const auto txid = body->tx->txid();
    const bool bare = body->tx->spent_inputs().empty();
    for (auto it = bodies_.lower_bound(TxKey{txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == txid; ++it) {
        if (&*it != body && (bare || it->tx->spent_inputs().empty()) && rival(&*it)) return true;
    }
    return false;
}
/** §5.5: a frozen spender of one of `inputs`, or, for a key with no inputs on one side, a frozen key
 * of the same TxId, so a variant of an absent member conflicts with O. */
bool SnowstormNode::Impl::conflicts_frozen(const TxId &txid, std::span<const OutPointKey> inputs, BodyPtr self) const {
    for (const auto &input : inputs) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second != self && it->second->cls == BodyClass::frozen) return true;
        }
    }
    if (bare_members_ == 0) return false;
    for (auto it = bodies_.lower_bound(TxKey{txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == txid; ++it) {
        if (&*it != self && it->cls == BodyClass::frozen && (inputs.empty() || it->tx->spent_inputs().empty())) return true;
    }
    return false;
}
/** §§8.5, 12: how many indexed inputs a body of `txid` with `count` inputs would lend to the refused
 * IDs of its TxId that have none yet. An admission counts them against max_indexed_inputs. */
std::uint64_t SnowstormNode::Impl::lent_inputs(const TxId &txid, std::size_t count, BodyPtr self) const {
    if (bare_members_ == 0) return 0;
    std::uint64_t lent = 0;
    for (auto it = bodies_.lower_bound(TxKey{txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == txid; ++it) {
        if (&*it != self && it->key_only() && it->cls != BodyClass::frozen && it->tx->spent_inputs().empty()) lent += count;
    }
    return lent;
}
/** §§3.1, 8.5: once a body of its TxId is tracked, a bare refused ID spends that body's inputs. A
 * frozen absent member has none at the core and keeps conflicting by TxId alone. Admission has
 * already counted these inputs (`lent_inputs`). */
void SnowstormNode::Impl::adopt_inputs(BodyPtr body) {
    if (bare_members_ == 0 || body->key_only()) return;
    const auto txid = body->tx->txid();
    const auto inputs = body->tx->spent_inputs();
    for (auto it = bodies_.lower_bound(TxKey{txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == txid; ++it) {
        if (!it->key_only() || it->cls == BodyClass::frozen || !it->tx->spent_inputs().empty()) continue;
        static_cast<const detail::KeyOnlyBody &>(*it->tx).adopt(inputs);
        for (const auto &input : inputs) spent_.emplace(input, &*it);
        indexed_inputs_ += inputs.size();
        --bare_members_;
        note_pending(&*it);
        lift_denial_marks(&*it);
        gain_outpoints(&*it);
    }
}
/** §§3.1, 5.5: a refused ID that freezes as an absent member gives back the inputs it took, so it
 * conflicts by TxId alone. */
void SnowstormNode::Impl::drop_adopted_inputs(BodyPtr body) {
    const auto inputs = body->tx->spent_inputs();
    if (!body->key_only() || inputs.empty()) return;
    for (const auto &input : inputs) {
        const auto spent = spent_.equal_range(input);
        for (auto it = spent.first; it != spent.second; ++it) {
            if (it->second == body) { spent_.erase(it); break; }
        }
    }
    indexed_inputs_ -= inputs.size();
    static_cast<const detail::KeyOnlyBody &>(*body->tx).drop();
    ++bare_members_;
    walk_stale_ = true;
}
bool SnowstormNode::Impl::conflicts_active(BodyPtr body) const {
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second != body && it->second->cls == BodyClass::active) return true;
        }
    }
    return false;
}
/** §8.5: conflict sets count every tracked spender, so an open or retired rival makes one. */
bool SnowstormNode::Impl::conflicts_tracked(BodyPtr body) const {
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second != body && it->second->cls != BodyClass::frozen) return true;
        }
    }
    return false;
}
/** §8.5: closure reads every in-tip parent, so a body activated beside one can be blocked at once. */
bool SnowstormNode::Impl::has_tracked_parent(BodyPtr body) const {
    for (const auto &input : body->tx->spent_inputs()) {
        const auto it = bodies_.lower_bound(TxKey{input.txid, TxHash{}});
        if (it != bodies_.end() && it->tx->txid() == input.txid) return true;
    }
    return false;
}
/** §8.5: whether this body's arrival or departure can change an active body's constraints. */
bool SnowstormNode::Impl::touches_active(BodyPtr body) const {
    return conflicts_active(body) || has_active_child(body);
}
bool SnowstormNode::Impl::has_active_child(BodyPtr body) const {
    const auto txid = body->tx->txid();
    for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
        if (it->second->cls == BodyClass::active) return true;
    }
    return false;
}

/** §§5.2, 7.4. Everything that can refuse is checked before any mutation. */
ApiError SnowstormNode::Impl::admit(const AdmittedEntry &entry) {
    const bool stale = walk_stale_;
    const TxKey key{entry.tx->txid(), entry.tx->tx_hash()};
    const auto id = short_id(key_, key.tx_hash);
    const auto record_it = records_.find(id);
    const bool hash_matches = [&] {
        if (record_it == records_.end()) return false;
        const auto hash = hashes_.find(id);
        return hash == hashes_.end() || hash->second == key.tx_hash;
    }();
    if (const auto found = bodies_.find(key); found != bodies_.end()) {
        if (found->live) return found->incarnation == entry.incarnation ? ApiError::ok : ApiError::host_contract_error;
        if (found->key_only()) {
            // §§5.2, 7.4 row 1: a refused ID's or an absent member's body takes the key's place, in
            // the same state. A TxId fixes its inputs, so a member that took them indexes nothing.
            const auto inputs = entry.tx->spent_inputs();
            const bool index = found->tx->spent_inputs().empty();
            if (index && (inputs.size() > limits_.max_inputs_per_body ||
                          indexed_inputs_ + inputs.size() + lent_inputs(key.txid, inputs.size(), &*found) > limits_.max_indexed_inputs)) {
                ++counters_.over_capacity_admissions;
                // §7.4: the body won't be tracked, so a refused ID's record ends with its item, and
                // ending a FINAL-in one is a veto exit (§7.5).
                if (found->cls == BodyClass::active) {
                    const auto item = items_.find(id);
                    if (item != items_.end() && item->second.finality == Finality::final_in) abandon_record(id);
                    else end_record(id, true);
                }
                return ApiError::capacity;
            }
            // §7.4: like any body, a refused ID's body with a direct conflict against O_{k-1} (row 1),
            // or one admitted while W is empty (row 2), enters U, and its record is consumed.
            const bool idle = is_idle();
            const bool frozen_conflict = !idle && conflicts_frozen(key.txid, inputs, &*found);
            if (found->cls == BodyClass::active && (idle || frozen_conflict)) {
                if (frozen_conflict) {
                    const auto item = items_.find(id);
                    if (item != items_.end() && item->second.finality == Finality::final_in) anomaly(Anomaly::final_in_frozen_conflict, id, key);
                }
                bool changed = false;
                drop_refused_member(id, changed);
                local_rejected_.erase(id);
                const auto body = insert_body(entry, id);
                open_set_changed();
                end_record(id, true);
                // The member's neighbours are pending from its erasure, and the body is the member's TxId.
                recompute_around({body}, false, changed);
                return ApiError::ok;
            }
            found->tx = entry.tx;
            found->incarnation = entry.incarnation;
            found->live = true;
            found->admitted = now_;
            if (index) {
                for (const auto &input : inputs) spent_.emplace(input, &*found);
                indexed_inputs_ += inputs.size();
                --bare_members_;
                note_pending(&*found);
            }
            local_rejected_.erase(id);
            if (found->cls == BodyClass::active) {
                if (hash_matches) end_record(id, false);
                last_call_.associated_on_admission.push_back(id);
            }
            if (index) {
                lift_denial_marks(&*found);
                gain_outpoints(&*found);
                adopt_inputs(&*found);
                recompute_around({&*found}, false);
            }
            return ApiError::ok;
        }
        // §5.2: archived readmission. Stays frozen and enters no other set.
        found->live = true;
        found->incarnation = entry.incarnation;
        if (hash_matches && record_it->second.recovery_epoch != epoch_) end_record(id, false);
        return ApiError::ok;
    }
    const auto inputs = entry.tx->spent_inputs();
    if (bodies_.size() >= limits_.max_set_size || inputs.size() > limits_.max_inputs_per_body ||
        indexed_inputs_ + inputs.size() + lent_inputs(key.txid, inputs.size(), nullptr) > limits_.max_indexed_inputs) {
        // §7.4: the body will not be tracked, so a record waiting for it ends with its item, unless a
        // joined twin is active and keeps it (§7.1). Ending a FINAL-in record is a veto exit (§7.5).
        ++counters_.over_capacity_admissions;
        if (hash_matches) {
            const auto item = items_.find(id);
            if (item != items_.end() && item->second.finality == Finality::final_in) abandon_record(id);
            else end_record(id, true);
        }
        return ApiError::capacity;
    }
    if (rejected_.count(id) != 0) ++counters_.rejected_id_admissions;
    local_rejected_.erase(id);  // §7.3: independent admission lifts the local mark.
    const bool targeted = record_it != records_.end() && record_it->second.recovery_epoch == epoch_;
    if (targeted && hash_matches && !is_idle()) {
        // §7.4 row 1: the live target receives this body.
        if (conflicts_frozen(key.txid, inputs, nullptr)) {
            const auto item = items_.find(id);
            if (item != items_.end() && item->second.finality == Finality::final_in) anomaly(Anomaly::final_in_frozen_conflict, id, key);
            const auto body = insert_body(entry, id);
            open_set_changed();
            end_record(id, true);
            if (touches_active(body)) recompute_around({body}, stale);
            return ApiError::ok;
        }
        const auto body = insert_body(entry, id);
        // A probation mark ends here: the ID is advertised now, and A is always in Ref.
        const bool before = in_ref(id);
        {
            auto &item = fresh_item(id, Preference::out);
            if (item.active_bodies++ == 0) (void)sketch_.add(id);
            body->cls = BodyClass::active;
            --open_bodies_;
            ++active_bodies_;
            end_record(id, false);
            sync_ref(id, before);
            last_call_.associated_on_admission.push_back(id);
            report_double_final(body, false);
            arrive(body);
            // With no walk below, a region walk may still read this body as a child.
            body->contributes = choose_bucket_contributor(*body);
            // §8.5: a membership event. Any tracked rival makes a conflict set, a bucket can change its body,
            // and a parent stored OUT unmeets an active child's requirement, which can take the child out of W.
            if (item.preference == Preference::in || item.active_bodies > 1 || conflicts_tracked(body) || has_tracked_parent(body) ||
                has_active_child(body)) {
                if (can_update_alone(body)) update_alone(body);
                else recompute_around({body}, stale);
            }
        }
        return ApiError::ok;
    }
    if (repair_admission(entry, id)) return ApiError::ok;
    // §7.4 row 2: everything else enters U.
    const auto body = insert_body(entry, id);
    open_set_changed();
    if (hash_matches) {
        // A dormant record, or a target while idle whose item state is discarded [D9].
        if (!targeted || is_idle()) end_record(id, true);
    }
    // §8.5: conflict sets and parents count every tracked body, so an open one can change W.
    if (touches_active(body)) recompute_around({body}, stale);
    return ApiError::ok;
}
/** §5.3 for the classes that leave the tracked table. */
void SnowstormNode::Impl::remove_tracked(BodyPtr body) {
    const bool stale = walk_stale_;
    const auto id = body->id;
    switch (body->cls) {
    case BodyClass::frozen:
        body->live = false;
        return;
    case BodyClass::open: {
        const bool related = touches_active(body);
        const auto seeds = related ? region_neighbours(body) : std::vector<BodyPtr>{};
        --open_bodies_;
        open_set_changed();
        erase_body(body);
        if (related) recompute_around(seeds, stale);
        return;
    }
    case BodyClass::retired: {
        const bool related = touches_active(body);
        const auto seeds = related ? region_neighbours(body) : std::vector<BodyPtr>{};
        --retired_bodies_;
        erase_body(body);
        const auto item = items_.find(id);
        if (item != items_.end() && --item->second.retired_bodies == 0 && item->second.active_bodies == 0 &&
            !item->second.pending) items_.erase(item);
        if (related) recompute_around(seeds, stale);
        return;
    }
    case BodyClass::active:
        break;
    }
    // A bucket's other body can stand for it once this one is gone.
    const bool related = touches_active(body) || items_.find(id)->second.active_bodies > 1;
    const auto seeds = related ? region_neighbours(body) : std::vector<BodyPtr>{};
    bool changed = false;
    set_in_w(body, false, changed);
    --active_bodies_;
    with_ref(id, [&] {
        const auto item = items_.find(id);
        if (--item->second.active_bodies == 0) {
            (void)sketch_.remove(id);
            // §5.3: the item's lifetime ends with its last active body.
            const bool pending = item->second.pending;
            items_.erase(item);
            if (pending) fresh_item(id, Preference::out).pending = true;
        }
    });
    erase_body(body);
    // One event is one change of W, even when another body takes this one's place in it.
    if (related) recompute_around(seeds, stale, changed);
    else if (changed) candidate_changed();
    if (changed && w_bodies_ == 0) cut_due_ = true;  // §5.3, whatever else is still tracked.
}

void SnowstormNode::Impl::set_in_w(BodyPtr body, bool value, bool &changed) {
    if (body->in_w == value) return;
    body->in_w = value;
    changed = true;
    auto &item = items_.find(body->id)->second;
    if (value) {
        ++w_bodies_;
        if (item.w_bodies++ == 0) ++candidate_ids_;
    } else {
        --w_bodies_;
        if (--item.w_bodies == 0) --candidate_ids_;
    }
}
void SnowstormNode::Impl::clear_root_run() {
    if (root_run_length_ != 0) last_call_.root_run_cleared = true;
    root_run_length_ = 0;
    root_run_score_ = 0;
}
/** §8.6: any change to W clears the run. §5.4: W emptying with bodies around makes a cut due. */
void SnowstormNode::Impl::candidate_changed() {
    working_dirty_ = true;
    ++counters_.root_changes;
    last_call_.candidate_changed = true;
    clear_root_run();
    if (w_bodies_ == 0 && (active_bodies_ != 0 || retired_bodies_ != 0)) cut_due_ = true;
}
SnowstormNode::Impl::BodyPtr SnowstormNode::Impl::conflict_root(BodyPtr body) {
    while (body->set_parent != body) {
        body->set_parent = body->set_parent->set_parent;
        body = body->set_parent;
    }
    return body;
}
/** §8.5: the record for an outpoint, or null with the refusal counted when the table is at its limit. */
detail::OutpointMark *SnowstormNode::Impl::mark_record(const OutPointKey &outpoint) {
    const auto found = marks_.find(outpoint);
    if (found != marks_.end()) return &found->second;
    if (marks_.size() >= limits_.max_indexed_inputs) {
        ++counters_.contested_marks_dropped;
        return nullptr;
    }
    return &marks_[outpoint];
}
bool SnowstormNode::Impl::outpoint_marked(const OutPointKey &outpoint) const {
    const auto found = marks_.find(outpoint);
    return found != marks_.end() && (found->second.bound || found->second.denial);
}
bool SnowstormNode::Impl::spent_by_final_in(const OutPointKey &outpoint) const {
    const auto range = spent_.equal_range(outpoint);
    for (auto it = range.first; it != range.second; ++it) {
        const auto item = items_.find(it->second->id);
        if (item != items_.end() && item->second.finality == Finality::final_in && it->second->cls == BodyClass::active) return true;
    }
    return false;
}
/** §5.1: conflict sets, as components of direct conflict among unfrozen tracked bodies, with one
 * clock per outpoint two of them spend. Membership and each body's contested flag are recomputed. */
void SnowstormNode::Impl::refresh_conflict_sets() { refresh_sets_in(nullptr); }
/** The same refresh over `region` alone, which holds whole conflict sets: every unfrozen spender of each of
 * its outpoints, every key of each of its TxIds and every body of each of its IDs. */
void SnowstormNode::Impl::refresh_sets_in(const std::vector<BodyPtr> *region) {
    if (region == nullptr) detail::conflict_refreshes.fetch_add(1, std::memory_order_relaxed);
    const auto each = [&](auto &&visit) {
        if (region != nullptr) {
            for (const auto body : *region) visit(*body);
        } else {
            for (const auto &body : bodies_) visit(body);
        }
    };
    each([](const detail::BodyRec &body) {
        body.set_parent = &body;
        body.in_conflict_set = false;
        body.set_has_retired = false;
        body.conflict_clock = detail::BodyRec::NO_CLOCK;
        body.contested = false;
    });
    // The earliest clock among a set's outpoints, gathered on the first body of each. A clock goes on
    // counting for an outpoint down to one spender, so that body keeps it.
    std::vector<std::pair<BodyPtr, detail::OutpointMark *>> clocks;
    std::vector<BodyPtr> unrecorded;
    const auto outpoint = [&](auto it) {
        BodyPtr first = nullptr;
        bool shared = false;
        const auto &input = it->first;
        auto next = it;
        for (; next != spent_.end() && next->first == input; ++next) {
            if (next->second->cls == BodyClass::frozen) continue;
            if (first == nullptr) { first = next->second; continue; }
            const auto left = conflict_root(first), right = conflict_root(next->second);
            if (left != right) right->set_parent = left;
            first->in_conflict_set = true;
            next->second->in_conflict_set = true;
            shared = true;
        }
        if (first != nullptr) {
            auto found = marks_.find(input);
            if (shared && found == marks_.end() && marks_.size() < limits_.max_indexed_inputs) found = marks_.try_emplace(input).first;
            if (found != marks_.end()) {
                if (shared && found->second.clock == detail::BodyRec::NO_CLOCK) {
                    found->second.clock = rounds_ended_;
                    found->second.clock_started = now_;
                }
                if (found->second.clock != detail::BodyRec::NO_CLOCK) clocks.emplace_back(first, &found->second);
            } else if (shared) {
                unrecorded.push_back(first);
            }
        }
        return next;
    };
    if (region != nullptr) {
        std::vector<OutPointKey> inputs;
        for (const auto body : *region) {
            for (const auto &input : body->tx->spent_inputs()) inputs.push_back(input);
        }
        std::sort(inputs.begin(), inputs.end());
        inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
        for (const auto &input : inputs) {
            const auto it = spent_.find(input);
            if (it != spent_.end()) (void)outpoint(spent_.lower_bound(input));
        }
    } else {
        for (auto it = spent_.begin(); it != spent_.end();) it = outpoint(it);
    }
    // §§3.1, 8.5: a bare member and the other keys of its TxId form a set, with no clock.
    if (bare_members_ != 0) {
        each([&](const detail::BodyRec &body) {
            if (body.cls == BodyClass::frozen || !body.tx->spent_inputs().empty()) return;
            (void)txid_rival(&body, [&](BodyPtr other) {
                if (other->cls == BodyClass::frozen) return false;
                const auto left = conflict_root(&body), right = conflict_root(other);
                if (left != right) right->set_parent = left;
                body.in_conflict_set = true;
                other->in_conflict_set = true;
                return false;
            });
        });
    }
    struct Shared {
        std::uint64_t clock{detail::BodyRec::NO_CLOCK};
        Time clock_started{std::numeric_limits<Time>::max()};
        bool retired{}, final_in{}, unrecorded{}, counted{};
    };
    std::map<BodyPtr, Shared> sets;
    for (const auto &[body, mark] : clocks) {
        auto &entry = sets[conflict_root(body)];
        entry.clock = std::min(entry.clock, mark->clock);
        // The earliest first start, not the first start of the lowest clock, or a restart could move it.
        entry.clock_started = std::min(entry.clock_started, mark->clock_started);
    }
    for (const auto body : unrecorded) sets[conflict_root(body)].unrecorded = true;
    each([&](const detail::BodyRec &body) {
        if (!body.in_conflict_set) return;
        auto &entry = sets[conflict_root(&body)];
        entry.retired = entry.retired || body.cls == BodyClass::retired;
        entry.final_in = entry.final_in || (body.cls == BodyClass::active && items_.find(body.id)->second.finality == Finality::final_in);
    });
    if (region != nullptr) {
        for (const auto body : *region) {
            if (const auto item = items_.find(body->id); item != items_.end()) item->second.in_conflict = false;
        }
    } else {
        for (auto &item : items_) item.second.in_conflict = false;
    }
    each([&](const detail::BodyRec &body) {
        if (body.cls != BodyClass::frozen && marked_outpoints_ != 0) {
            const auto inputs = body.tx->spent_inputs();
            body.contested = std::any_of(inputs.begin(), inputs.end(), [&](const auto &input) { return outpoint_marked(input); });
        }
        const auto found = sets.find(conflict_root(&body));
        if (found == sets.end()) return;
        auto &entry = found->second;
        body.conflict_clock = entry.clock;
        body.conflict_clock_started = entry.clock_started;
        if (!body.in_conflict_set) return;
        body.set_has_retired = entry.retired;
        // §8.5: with no room for a record, the set is out until the tip or a member's FINAL-in.
        if (entry.unrecorded && !entry.final_in) {
            body.contested = true;
            if (!body.no_record_counted) {
                body.no_record_counted = true;
                if (!entry.counted) ++counters_.contested_marks_dropped;
                entry.counted = true;
            }
        }
        if (body.cls == BodyClass::active) items_.find(body.id)->second.in_conflict = true;
    });
    // §8.5: what the next round ends read, so they needn't scan every mark: each set with a clock, at the
    // round its bound comes due, and each contested FINAL-in body, whose marks lift.
    const std::uint64_t bound = config_.contested_bound != 0 ? config_.contested_bound : DEFAULT_CONTESTED_BOUND;
    std::set<BodyPtr> roots;
    each([&](const detail::BodyRec &body) {
        if (body.cls == BodyClass::frozen) return;
        if (body.cls == BodyClass::active && body.contested && items_.find(body.id)->second.finality == Finality::final_in) lift_candidates_.insert(body.key());
        if (bound == 0 || body.conflict_clock == detail::BodyRec::NO_CLOCK) return;
        const auto root = conflict_root(&body);
        if (roots.insert(root).second) due_sets_.emplace(root->conflict_clock + bound, root->key());
    });
}
/** §8.5: a contested body reaching FINAL-in lifts every mark on the outpoints it spends. Only a body a
 * refresh since the last round end found contested and FINAL-in, or one that reached FINAL-in this round,
 * can have a mark to lift: a set with a FINAL-in member gets no bound bit, and a hold_limit skips its outpoints. */
void SnowstormNode::Impl::lift_marks_on_final_in(std::vector<TxKey> &seeds) {
    const std::vector<TxKey> candidates(lift_candidates_.begin(), lift_candidates_.end());
    lift_candidates_.clear();
    if (marked_outpoints_ == 0) return;
    std::vector<OutPointKey> expected, lifted;
    if (walk_check()) {
        for (const auto &body : bodies_) {
            if (body.cls != BodyClass::active || !body.contested || items_.find(body.id)->second.finality != Finality::final_in) continue;
            for (const auto &input : body.tx->spent_inputs()) {
                const auto found = marks_.find(input);
                if (found != marks_.end() && (found->second.bound || found->second.denial)) expected.push_back(input);
            }
        }
    }
    for (const auto body : live_bodies(candidates)) {
        detail::round_end_scans.fetch_add(1, std::memory_order_relaxed);
        if (body->cls != BodyClass::active || !body->contested) continue;
        if (items_.find(body->id)->second.finality != Finality::final_in) continue;
        for (const auto &input : body->tx->spent_inputs()) {
            const auto found = marks_.find(input);
            if (found == marks_.end() || (!found->second.bound && !found->second.denial)) continue;
            found->second.bound = false;
            found->second.denial = false;
            --marked_outpoints_;
            lifted.push_back(input);
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second; ++it) seeds.push_back(it->second->key());
        }
    }
    if (walk_check()) {
        for (auto *list : {&expected, &lifted}) {
            std::sort(list->begin(), list->end());
            list->erase(std::unique(list->begin(), list->end()), list->end());
        }
        detail::note_reference_check(expected == lifted);
    }
}
/** §8.5: a denial bit lifts when an admission gives its outpoint two tracked spenders. */
void SnowstormNode::Impl::lift_denial_marks(BodyPtr admitted) {
    if (marked_outpoints_ == 0) return;
    bool lifted = false;
    for (const auto &input : admitted->tx->spent_inputs()) {
        const auto found = marks_.find(input);
        if (found == marks_.end() || !found->second.denial) continue;
        const auto range = spent_.equal_range(input);
        if (std::distance(range.first, range.second) < 2) continue;
        auto &mark = found->second;
        mark.denial = false;
        if (!mark.bound) --marked_outpoints_;
        // §8.5: the first lift on a running clock restarts it, once per outpoint per tip. With no
        // clock running, the next refresh starts one and the restart stays unused.
        if (mark.clock != detail::BodyRec::NO_CLOCK && !mark.restarted) {
            mark.clock = rounds_ended_;
            mark.restarted = true;
        }
        lifted = true;
    }
    // Only the admitted body's outpoints changed, and its region holds all their spenders.
    if (lifted) recompute_around({admitted}, false);
}
/** §8.7 step 3: lift for FINAL-in, then mark each set whose clock has reached the bound. The sets come
 * from the due queue that refreshes fill, so a round end reads the sets coming due, not every mark. */
void SnowstormNode::Impl::advance_conflict_clocks(Time logical_end, std::vector<TxKey> &seeds) {
    lift_marks_on_final_in(seeds);
    ++rounds_ended_;
    // Only the round's changes and the lifts move a set: every other set is as the last walk left it.
    if (walk_stale_ || detail::region_walk_disabled.load(std::memory_order_relaxed)) refresh_conflict_sets();
    else refresh_sets_around(seeds);
    // §8.5: zero selects the default bound.
    const std::uint64_t bound = config_.contested_bound != 0 ? config_.contested_bound : DEFAULT_CONTESTED_BOUND;
    std::vector<OutPointKey> expected, marked;
    if (walk_check()) expected = due_by_scan(logical_end, bound);
    // A set with a member that is FINAL-in, or that conflicts with a frozen body, is immune. A body
    // left alone on a clocked outpoint is a set of one here.
    const auto exempt = [&](BodyPtr root) {
        for (const auto body : event_region({root})) {
            detail::round_end_scans.fetch_add(1, std::memory_order_relaxed);
            if (body->cls == BodyClass::frozen || (!body->in_conflict_set && body->conflict_clock == detail::BodyRec::NO_CLOCK)) continue;
            if (conflict_root(body) != root) continue;
            const auto item = items_.find(body->id);
            if (body->cls == BodyClass::active && item != items_.end() && item->second.finality == Finality::final_in) return true;
            if (conflicts_frozen(body->tx->txid(), body->tx->spent_inputs(), body)) return true;
        }
        return false;
    };
    std::vector<TxKey> ripe;
    while (!due_sets_.empty() && due_sets_.begin()->first <= rounds_ended_) {
        ripe.push_back(due_sets_.begin()->second);
        due_sets_.erase(due_sets_.begin());
    }
    std::set<BodyPtr> visited;
    for (const auto start : live_bodies(ripe)) {
        detail::round_end_scans.fetch_add(1, std::memory_order_relaxed);
        if (bound == 0 || start->cls == BodyClass::frozen) continue;
        const auto root = conflict_root(start);
        if (!visited.insert(root).second || root->conflict_clock == detail::BodyRec::NO_CLOCK) continue;
        // A later clock since it was queued, through a restart or a set that split: due later.
        if (rounds_ended_ - root->conflict_clock < bound) {
            due_sets_.emplace(root->conflict_clock + bound, root->key());
            continue;
        }
        // An immune set waits for the walk that changes it, which queues it again.
        if (exempt(root)) continue;
        // §8.5: a floor under the rounds, in time. It adds nothing once they've taken longer.
        if (config_.contested_min_time != 0 && logical_end - root->conflict_clock_started < config_.contested_min_time) {
            due_sets_.emplace(rounds_ended_ + 1, root->key());
            continue;
        }
        // Only an outpoint with a record has a clock, and one under a denial bit has its body out already.
        bool counted = false;
        for (const auto body : event_region({root})) {
            if (body->cls == BodyClass::frozen || conflict_root(body) != root) continue;
            for (const auto &input : body->tx->spent_inputs()) {
                detail::round_end_scans.fetch_add(1, std::memory_order_relaxed);
                const auto found = marks_.find(input);
                if (found == marks_.end()) continue;
                auto &mark = found->second;
                if (mark.clock == detail::BodyRec::NO_CLOCK || mark.bound || mark.denial) continue;
                ++marked_outpoints_;
                mark.bound = true;
                marked.push_back(input);
                const auto range = spent_.equal_range(input);
                for (auto it = range.first; it != range.second; ++it) seeds.push_back(it->second->key());
                if (!counted) {
                    counted = true;
                    ++counters_.contested_sets;
                    ++counters_.contested_bounds_reached;
                }
            }
        }
    }
    if (walk_check()) {
        std::sort(marked.begin(), marked.end());
        marked.erase(std::unique(marked.begin(), marked.end()), marked.end());
        detail::note_reference_check(marked == expected);
    }
}
/** The outpoints the bound marks at this round end, by reading every mark: the reference for the queue. */
std::vector<OutPointKey> SnowstormNode::Impl::due_by_scan(Time logical_end, std::uint64_t bound) {
    std::map<BodyPtr, bool> exempt;
    for (const auto &body : bodies_) {
        if (body.cls == BodyClass::frozen || (!body.in_conflict_set && body.conflict_clock == detail::BodyRec::NO_CLOCK)) continue;
        const auto item = items_.find(body.id);
        const bool final_in = body.cls == BodyClass::active && item != items_.end() && item->second.finality == Finality::final_in;
        auto &entry = exempt[conflict_root(&body)];
        entry = entry || final_in || conflicts_frozen(body.tx->txid(), body.tx->spent_inputs(), &body);
    }
    const auto due = [&](BodyPtr root) {
        if (bound == 0 || exempt[root] || root->conflict_clock == detail::BodyRec::NO_CLOCK || rounds_ended_ - root->conflict_clock < bound) return false;
        return config_.contested_min_time == 0 || logical_end - root->conflict_clock_started >= config_.contested_min_time;
    };
    std::vector<OutPointKey> out;
    for (auto it = spent_.begin(); it != spent_.end();) {
        BodyPtr first = nullptr;
        const auto &input = it->first;
        auto next = it;
        for (; next != spent_.end() && next->first == input; ++next) {
            if (first == nullptr && next->second->cls != BodyClass::frozen) first = next->second;
        }
        it = next;
        if (first == nullptr) continue;
        const auto found = marks_.find(input);
        if (found == marks_.end() || found->second.clock == detail::BodyRec::NO_CLOCK) continue;
        if (found->second.bound || found->second.denial || !due(conflict_root(first))) continue;
        out.push_back(input);
    }
    return out;
}
/** The tracked spenders of `outpoints`, which is every body whose part of W a mark on them moves. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::spenders_of(std::span<const OutPointKey> outpoints) const {
    std::vector<BodyPtr> out;
    for (const auto &outpoint : outpoints) {
        const auto range = spent_.equal_range(outpoint);
        for (auto it = range.first; it != range.second; ++it) out.push_back(it->second);
    }
    return out;
}
/** Whether walks are compared with the full walk. */
bool SnowstormNode::Impl::walk_check() const {
    return detail::reference_cache_check.load(std::memory_order_relaxed);
}
struct SnowstormNode::Impl::WalkSnapshot {
    struct Flags {
        bool in_w, blocked_conflict, blocked_dependency, kept, incumbent, contested, no_record_counted, in_conflict_set, set_has_retired, contributes, selected;
        std::uint64_t conflict_clock;
        Time conflict_clock_started;
        const detail::BodyRec *set_parent;
    };
    std::vector<Flags> flags;
    std::vector<std::pair<ShortId, detail::Item>> items;
    std::vector<std::pair<OutPointKey, detail::OutpointMark>> marks;
    std::uint64_t marked_outpoints;
    Counters counters;
    CallObservation last_call;
    decltype(w_bodies_) w_bodies;
    decltype(candidate_ids_) candidate_ids;
    decltype(working_dirty_) working_dirty;
    decltype(root_run_length_) root_run_length;
    decltype(root_run_score_) root_run_score;
    decltype(cut_due_) cut_due;
    bool walk_stale, deferred_full, defer, requested;
    std::set<TxKey> pending;
    decltype(due_sets_) due_sets;
    decltype(lift_candidates_) lift_candidates;
    std::uint64_t walks, walked, refreshes;
};
std::shared_ptr<const SnowstormNode::Impl::WalkSnapshot> SnowstormNode::Impl::snapshot_walk() const {
    auto s = std::make_shared<WalkSnapshot>();
    s->flags.reserve(bodies_.size());
    for (const auto &b : bodies_) {
        s->flags.push_back({b.in_w, b.blocked_conflict, b.blocked_dependency, b.kept, b.incumbent, b.contested, b.no_record_counted, b.in_conflict_set,
                            b.set_has_retired, b.contributes, b.selected, b.conflict_clock, b.conflict_clock_started, b.set_parent});
    }
    s->items.assign(items_.begin(), items_.end());
    s->marks.assign(marks_.begin(), marks_.end());
    s->marked_outpoints = marked_outpoints_;
    s->counters = counters_;
    s->last_call = last_call_;
    s->w_bodies = w_bodies_;
    s->candidate_ids = candidate_ids_;
    s->working_dirty = working_dirty_;
    s->root_run_length = root_run_length_;
    s->root_run_score = root_run_score_;
    s->cut_due = cut_due_;
    s->walk_stale = walk_stale_;
    s->deferred_full = deferred_full_;
    s->defer = defer_recompute_;
    s->requested = recompute_requested_;
    s->pending = pending_seeds_;
    s->due_sets = due_sets_;
    s->lift_candidates = lift_candidates_;
    s->walks = detail::candidate_walks.load();
    s->walked = detail::candidate_walked_bodies.load();
    s->refreshes = detail::conflict_refreshes.load();
    return s;
}
/** The full walk's result from `start`, the state the checked walk began with, so a region walk is compared
 * with the full walk it stands for. Everything the walks wrote is put back afterwards, and the test
 * counters too, so checking changes nothing a node decides or counts. */
std::vector<std::uint64_t> SnowstormNode::Impl::full_walk_state(const WalkSnapshot &start, bool already_changed) {
    const auto after = snapshot_walk();
    restore_walk(start);
    defer_recompute_ = false;
    checking_walk_ = true;
    recompute_candidate(already_changed);
    checking_walk_ = false;
    auto out = walk_state();
    restore_walk(*after);
    return out;
}
/** §8.5 [v5.41]: a walk with nothing changed since the last leaves everything as it is, so the full walk
 * from the current state is compared with that state. With a walk owed, requested or left in full by a
 * throw inside one, it would compare two states. */
void SnowstormNode::Impl::check_fixed_point() {
    if (checking_walk_ || recompute_requested_ || walk_stale_ || !walk_check()) return;
    const auto now = walk_state();
    detail::note_reference_check(full_walk_state(*snapshot_walk()) == now);
}
/** The full refresh's result from `start`, put back afterwards as full_walk_state does. */
std::vector<std::uint64_t> SnowstormNode::Impl::full_refresh_state(const WalkSnapshot &start) {
    const auto after = snapshot_walk();
    restore_walk(start);
    refresh_conflict_sets();
    auto out = walk_state();
    restore_walk(*after);
    return out;
}
/** Puts back what snapshot_walk() saw. The bodies and items are the same ones: a walk adds or erases none. */
void SnowstormNode::Impl::restore_walk(const WalkSnapshot &s) {
    const auto &flags = s.flags;
    const auto &items = s.items;
    const auto &marks = s.marks;
    std::size_t i = 0;
    for (const auto &b : bodies_) {
        const auto &f = flags[i++];
        b.in_w = f.in_w;
        b.blocked_conflict = f.blocked_conflict;
        b.blocked_dependency = f.blocked_dependency;
        b.kept = f.kept;
        b.incumbent = f.incumbent;
        b.contested = f.contested;
        b.no_record_counted = f.no_record_counted;
        b.in_conflict_set = f.in_conflict_set;
        b.set_has_retired = f.set_has_retired;
        b.contributes = f.contributes;
        b.selected = f.selected;
        b.conflict_clock = f.conflict_clock;
        b.conflict_clock_started = f.conflict_clock_started;
        b.set_parent = f.set_parent;
    }
    i = 0;
    for (auto &entry : items_) entry.second = items[i++].second;
    for (auto it = marks_.begin(); it != marks_.end();) {
        const auto at = std::lower_bound(marks.begin(), marks.end(), it->first, [](const auto &m, const OutPointKey &k) { return m.first < k; });
        if (at == marks.end() || at->first != it->first) {
            it = marks_.erase(it);
            continue;
        }
        it->second = at->second;
        ++it;
    }
    // A record made by the walk being undone is gone above; one it didn't make comes back here.
    for (const auto &[outpoint, mark] : marks) marks_.try_emplace(outpoint, mark);
    marked_outpoints_ = s.marked_outpoints;
    counters_ = s.counters;
    last_call_ = s.last_call;
    w_bodies_ = s.w_bodies;
    candidate_ids_ = s.candidate_ids;
    working_dirty_ = s.working_dirty;
    root_run_length_ = s.root_run_length;
    root_run_score_ = s.root_run_score;
    cut_due_ = s.cut_due;
    walk_stale_ = s.walk_stale;
    deferred_full_ = s.deferred_full;
    defer_recompute_ = s.defer;
    recompute_requested_ = s.requested;
    pending_seeds_ = s.pending;
    due_sets_ = s.due_sets;
    lift_candidates_ = s.lift_candidates;
    detail::candidate_walks = s.walks;
    detail::candidate_walked_bodies = s.walked;
    detail::conflict_refreshes = s.refreshes;
}
/** §11.3: marks and clocks last until the tip. Nothing else clears them but §8.5's two lifts. */
void SnowstormNode::Impl::clear_conflict_marks() {
    marks_.clear();
    marked_outpoints_ = 0;
    due_sets_.clear();
    lift_candidates_.clear();
}
/** §§7.3, 8.5: what a validated hold_limit does to the marks. An outpoint with two tracked spenders
 * is a real conflict set, which the bound covers, and one a live FINAL-in body spends stays clear. */
void SnowstormNode::Impl::apply_hold_limit_marks(std::span<const OutPointKey> outpoints) {
    bool marked = false;
    for (const auto &outpoint : outpoints) {
        if (spent_by_final_in(outpoint)) continue;
        const auto spenders = spent_.equal_range(outpoint);
        if (std::distance(spenders.first, spenders.second) >= 2) continue;
        auto *mark = mark_record(outpoint);
        if (mark == nullptr || mark->denial) continue;
        if (!mark->bound) ++marked_outpoints_;
        mark->denial = true;
        marked = true;
    }
    if (marked) ++counters_.contested_sets;
}
/** §8.5: at round end, an effectively IN bucket follows a substituted root that `a` replies report. */
void SnowstormNode::Impl::update_bucket_adoption(std::vector<TxKey> &seeds) {
    std::vector<Root> votes, reached;
    for (const auto &slot : round_.slots) {
        if (slot.state == SlotState::voted && !slot.root_match) votes.push_back(slot.root_vote);
    }
    if (votes.size() < round_.threshold) return;
    std::sort(votes.begin(), votes.end());
    for (std::size_t i = 0; i < votes.size();) {
        auto j = i;
        while (j < votes.size() && votes[j] == votes[i]) ++j;
        if (j - i >= round_.threshold) reached.push_back(votes[i]);
        i = j;
    }
    if (reached.empty()) return;
    ensure_working_view();
    for (auto &[id, item] : items_) {
        if (item.active_bodies < 2 || item.w_bodies == 0) continue;
        BodyPtr current = nullptr;
        std::vector<BodyPtr> others;
        const auto range = by_id_.equal_range(id);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second->cls != BodyClass::active) continue;
            if (it->second->in_w) current = it->second;
            else if (others.size() < config_.repair_bucket_max) others.push_back(it->second);
        }
        if (current == nullptr) continue;
        for (const auto other : others) {
            const std::array<TxKey, 1> inserted{other->key()}, erased{current->key()};
            const auto substituted = commitment_->apply(working_view_, inserted, erased);
            if (std::binary_search(reached.begin(), reached.end(), substituted->root())) {
                if (item.adopted != other) {
                    seeds.push_back(current->key());
                    seeds.push_back(other->key());
                }
                item.adopted = other;
                break;
            }
        }
    }
}
/** §8.5: a body can stand for its bucket unless its set is contested or a frozen body conflicts with it. */
bool SnowstormNode::Impl::body_eligible(BodyPtr body) const {
    return !body->contested && !conflicts_frozen(body->tx->txid(), body->tx->spent_inputs(), body);
}
/** §8.5: one body per bucket: the adopted body if one is set, otherwise the lower TxKey. */
void SnowstormNode::Impl::choose_bucket_contributors() {
    for (const auto &body : bodies_) {
        if (body.cls == BodyClass::active) body.contributes = choose_bucket_contributor(body);
    }
}
/** One active body's part of that choice. It reads only the bodies of its ID, their sets and their
 * frozen conflicts, so a region holding every body of an ID and their sets decides it. */
bool SnowstormNode::Impl::choose_bucket_contributor(const detail::BodyRec &body) const {
    const auto &item = items_.find(body.id)->second;
    if (item.active_bodies == 1) return true;
    BodyPtr chosen = nullptr;
    const auto range = by_id_.equal_range(body.id);
    for (auto it = range.first; it != range.second; ++it) {
        const auto other = it->second;
        if (other->cls != BodyClass::active || !body_eligible(other)) continue;
        if (other == item.adopted) { chosen = other; break; }
        if (chosen == nullptr || other->key() < chosen->key()) chosen = other;
    }
    return chosen == &body;
}
/** §8.5: a child with an in-tip parent outside O ∪ W. */
bool SnowstormNode::Impl::violates_closure(BodyPtr body) const {
    const TxId *previous = nullptr;
    for (const auto &input : body->tx->spent_inputs()) {
        if (previous != nullptr && *previous == input.txid) continue;
        previous = &input.txid;
        // §3.1: any one body with this TxId in O ∪ W meets the requirement.
        bool tracked = false, met = false;
        for (auto it = bodies_.lower_bound(TxKey{input.txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == input.txid && !met; ++it) {
            tracked = true;
            met = it->cls == BodyClass::frozen || it->kept;
        }
        if (tracked && !met) return true;
    }
    return false;
}
/** The only spender of each input, none of them with a mark or a clock. So no conflict set holds it. */
bool SnowstormNode::Impl::spends_alone(BodyPtr body) const {
    for (const auto &input : body->tx->spent_inputs()) {
        if (spent_.count(input) != 1 || marks_.find(input) != marks_.end()) return false;
    }
    return true;
}
/** Whether a body just made active can skip the walk. Stored OUT with no rival it is no candidate, so W
 * doesn't move, and as it isn't kept it meets no child's requirement that it didn't before. A new body can
 * unmeet one, which marks the walk stale. A tip's restore keeps its own deferred walk. */
bool SnowstormNode::Impl::can_update_alone(BodyPtr body) const {
    if (walk_stale_ || !pending_seeds_.empty() || (defer_recompute_ && !discovering_) || detail::alone_update_disabled.load(std::memory_order_relaxed)) return false;
    const auto &item = items_.find(body->id)->second;
    return item.preference == Preference::out && item.active_bodies == 1 && spends_alone(body);
}
/** What recompute_candidate works out for this one body and its item, and leaves as it is for the rest. */
void SnowstormNode::Impl::update_alone_flags(BodyPtr body) {
    auto &item = items_.find(body->id)->second;
    body->set_parent = body;
    body->in_conflict_set = false;
    body->set_has_retired = false;
    body->conflict_clock = detail::BodyRec::NO_CLOCK;
    body->contested = false;
    body->contributes = true;
    body->kept = false;
    body->blocked_conflict = false;
    body->blocked_dependency = violates_closure(body);
    item.in_conflict = false;
    const bool blocked = body->blocked_dependency && item.w_bodies == 0;
    if (blocked && !item.blocked && item.finality == Finality::none && item.run_side == detail::RunSide::in) {
        item.run_side = detail::RunSide::none;
        item.run_length = 0;
        item.run_score = 0;
    }
    item.blocked = blocked;
}
void SnowstormNode::Impl::update_alone(BodyPtr body) {
    detail::alone_updates.fetch_add(1, std::memory_order_relaxed);
    // With a walk owed anyway, it would be comparing two different states.
    const auto start = recompute_requested_ || !walk_check() ? nullptr : snapshot_walk();
    update_alone_flags(body);
    if (start) detail::note_reference_check(full_walk_state(*start) == walk_state());
    check_fixed_point();
}

/** Everything a walk of W decides, for comparing a shortcut with the full walk. */
std::vector<std::uint64_t> SnowstormNode::Impl::walk_state() const {
    std::vector<std::uint64_t> out{w_bodies_, candidate_ids_, counters_.root_changes, counters_.contested_marks_dropped, marks_.size()};
    for (const auto &other : bodies_) {
        out.push_back(other.incumbent * 128U + other.no_record_counted * 64U + other.in_w * 32U + other.blocked_conflict * 16U + other.blocked_dependency * 8U + other.contested * 4U + other.in_conflict_set * 2U + other.set_has_retired);
        if (other.cls == BodyClass::active) out.push_back(other.contributes * 2U + other.selected);
        out.push_back(other.conflict_clock);
        out.push_back(static_cast<std::uint64_t>(other.conflict_clock_started));
    }
    for (const auto &[id, item] : items_) {
        out.push_back(item.blocked * 2U + item.in_conflict);
        out.push_back(item.count_in);
        out.push_back(item.count_out);
        out.push_back(static_cast<std::uint64_t>(item.preference) * 4U + static_cast<std::uint64_t>(item.finality));
        out.push_back(static_cast<std::uint64_t>(item.run_side));
        out.push_back(item.run_length);
        out.push_back(item.run_score);
    }
    for (const auto &[input, mark] : marks_) {
        out.push_back(mark.clock);
        out.push_back(static_cast<std::uint64_t>(mark.clock_started));
    }
    return out;
}
/** §8.5 [v5.41]: a member's rank, FINAL-in then `count_in - count_out`. A body that isn't active isn't
 * voted on in the epoch, and the simulator resets a body's state as it enters U (sim 6386-6388), so it
 * ranks as neither FINAL-in nor ahead, whatever its ID's item holds. */
std::pair<bool, __int128> SnowstormNode::Impl::conflict_rank(BodyPtr body) const {
    if (body->cls != BodyClass::active) return {false, 0};
    const auto item = items_.find(body->id);
    if (item == items_.end()) return {false, 0};
    return {item->second.finality == Finality::final_in, static_cast<__int128>(item->second.count_in) - item->second.count_out};
}
/** §8.5 [v5.41]: the candidate order: FINAL-in, larger margin, the incumbent, then the body admitted
 * first. A refused ID has no incarnation: a body comes first, and two refused IDs go by key. */
bool SnowstormNode::Impl::ranks_before(BodyPtr a, BodyPtr b) const {
    const auto ra = conflict_rank(a), rb = conflict_rank(b);
    if (ra.first != rb.first) return ra.first;
    if (ra.second != rb.second) return ra.second > rb.second;
    if (a->incumbent != b->incumbent) return a->incumbent;
    if (a->key_only() != b->key_only()) return !a->key_only();
    if (!a->key_only() && a->incarnation != b->incarnation) return a->incarnation < b->incarnation;
    return a->key() < b->key();
}
/** §8.5 [v5.41]: whether a frozen body or another live FINAL-in body conflicts with `body`. That holds it
 * out of the conflict step whatever the step keeps. */
bool SnowstormNode::Impl::held_off(BodyPtr body) const {
    const auto holds = [&](BodyPtr other) {
        if (other->cls == BodyClass::frozen) return true;
        if (other->cls != BodyClass::active) return false;
        const auto item = items_.find(other->id);
        return item != items_.end() && item->second.finality == Finality::final_in;
    };
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) if (it->second != body && holds(it->second)) return true;
    }
    return txid_rival(body, holds);
}
/** §8.5 [v5.41]: the bodies `body` conflicts with directly: another spender of one of its outpoints, or
 * another key of its TxId where one side has no inputs. The simulator's conflicts are pairs
 * (`conflict_partner`, one per slot); a direct conflict is that pair here, so a body spending two
 * outpoints has a pair on each, and three spenders of one outpoint are three pairs. A twin of its ID
 * isn't one: twins share an item, and the bucket's one-body rule chooses between them. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::direct_rivals(BodyPtr body) const {
    std::vector<BodyPtr> out;
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) if (it->second->id != body->id) out.push_back(it->second);
    }
    (void)txid_rival(body, [&](BodyPtr other) {
        if (other->id != body->id) out.push_back(other);
        return false;
    });
    std::sort(out.begin(), out.end(), [](BodyPtr a, BodyPtr b) { return a->key() < b->key(); });
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}
/** §8.5 [v5.41]: whether a body conflicts directly with one that can contest a role: one that isn't frozen.
 * Stats reports a role only then, and only then can its counters move it at a round end. */
bool SnowstormNode::Impl::contests_role(BodyPtr body) const {
    const auto live = [&](BodyPtr other) { return other->id != body->id && other->cls != BodyClass::frozen; };
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) if (live(it->second)) return true;
    }
    return txid_rival(body, live);
}
/** §8.5 [v5.41]: a body that gains outpoints, a refused ID taking the inputs of a body of its TxId or
 * receiving its own body (§3.1), gains direct rivals with no arrival. It arrives against them then, as
 * event 2: it takes the role from incumbent rivals where it could on arrival, and otherwise doesn't hold
 * it against them. */
void SnowstormNode::Impl::gain_outpoints(BodyPtr body) {
    if (body->cls == BodyClass::frozen) return;
    if (!body->incumbent) {
        arrive(body);
        return;
    }
    std::vector<BodyPtr> held;
    for (const auto other : direct_rivals(body)) if (other->incumbent) held.push_back(other);
    if (held.empty()) return;
    if (body->cls == BodyClass::active && holds_in(body) && !held_off(body) && std::none_of(held.begin(), held.end(), [&](BodyPtr other) { return final_in_of(other); })) {
        displace(body, held);
        return;
    }
    body->incumbent = false;
    for (const auto rival : direct_rivals(body)) role_orphans_.push_back(rival->key());
}
/** §8.5 [v5.41]: stored IN for the role: an active body whose item prefers IN and isn't FINAL-out. A body
 * that isn't active counts as stored OUT at margin 0, as `conflict_rank` says. */
bool SnowstormNode::Impl::holds_in(BodyPtr body) const {
    if (body->cls != BodyClass::active) return false;
    const auto item = items_.find(body->id);
    return item != items_.end() && item->second.preference == Preference::in && item->second.finality != Finality::final_out;
}
bool SnowstormNode::Impl::final_in_of(BodyPtr body) const {
    if (body->cls != BodyClass::active) return false;
    const auto item = items_.find(body->id);
    return item != items_.end() && item->second.finality == Finality::final_in;
}
/** §8.5 [v5.41]: the simulator's replacement (sim 4729-4760). `body` takes the role from each incumbent
 * in `held`, and each of those that is active is stored OUT (sim 4754), unless it is FINAL-out or `body` is
 * FINAL-in. The simulator's displaced body is always active; one that isn't has no item of its own here, so
 * an open twin's loss doesn't move the item its active twin holds. */
void SnowstormNode::Impl::displace(BodyPtr body, const std::vector<BodyPtr> &held) {
    const bool winner_final_in = final_in_of(body);
    for (const auto other : held) {
        other->incumbent = false;
        const auto item = items_.find(other->id);
        if (!winner_final_in && other->cls == BodyClass::active && item != items_.end() && item->second.finality != Finality::final_out) item->second.preference = Preference::out;
    }
    body->incumbent = true;
}
/** §8.5 [v5.41]: the simulator's body arrival, for a body tracked or made active. With no incumbent among
 * the bodies it conflicts with directly, it takes the role (sim 6563-6566). An active one stored IN that
 * nothing holds off takes it from those incumbents where none is FINAL-in (sim 6603-6610). */
void SnowstormNode::Impl::arrive(BodyPtr body) {
    if (body->incumbent || body->cls == BodyClass::frozen) return;
    std::vector<BodyPtr> held;
    for (const auto other : direct_rivals(body)) if (other->incumbent) held.push_back(other);
    if (held.empty()) {
        body->incumbent = true;
        return;
    }
    if (body->cls != BodyClass::active || !holds_in(body) || held_off(body)) return;
    for (const auto other : held) if (final_in_of(other)) return;
    displace(body, held);
}
/** §8.5 [v5.41]: a body of `id` holds the role and conflicts directly with an unfrozen body, so its votes
 * can let a rival take over at a round end, even with no active body in its set. */
bool SnowstormNode::Impl::holds_contested_role(ShortId id) const {
    for (auto it = by_id_.lower_bound(id); it != by_id_.end() && it->first == id; ++it) {
        if (it->second->incumbent && contests_role(it->second)) return true;
    }
    return false;
}
/** §8.5 [v5.41]: bodies that arrive in one event arrive in the order the host admitted them, lower
 * incarnation then lower key, so the first seen holds the role as in the simulator. */
void SnowstormNode::Impl::arrive_in_order(std::vector<BodyPtr> bodies) {
    std::sort(bodies.begin(), bodies.end(), [](BodyPtr a, BodyPtr b) {
        if (a->incarnation != b->incarnation) return a->incarnation < b->incarnation;
        return a->key() < b->key();
    });
    for (const auto body : bodies) arrive(body);
}
/** §8.5 [v5.41]: the simulator's round-end replacement condition (sim 8750-8765). An active member stored
 * IN that nothing holds off takes the role from the incumbents it conflicts with directly, where none is
 * FINAL-in and each is stored OUT or has a smaller margin, which stands in for the simulator's `d_in`, and
 * takes it where none of its direct rivals holds it. `held` gets the incumbents it would displace. */
bool SnowstormNode::Impl::takes_role(BodyPtr body, std::vector<BodyPtr> &held) const {
    held.clear();
    if (body->cls != BodyClass::active || body->incumbent || !holds_in(body) || held_off(body)) return false;
    for (const auto other : direct_rivals(body)) if (other->incumbent) held.push_back(other);
    const auto mine = conflict_rank(body).second;
    return std::none_of(held.begin(), held.end(), [&](BodyPtr other) {
        return final_in_of(other) || (holds_in(other) && !(mine > conflict_rank(other).second));
    });
}
/** §8.5 [v5.41]: the order the round end's replacement takes members in: the candidate order without the
 * incumbent, as nothing in it changes while roles move. */
bool SnowstormNode::Impl::takes_before(BodyPtr a, BodyPtr b) const {
    const auto ra = conflict_rank(a), rb = conflict_rank(b);
    if (ra.first != rb.first) return ra.first;
    if (ra.second != rb.second) return ra.second > rb.second;
    if (a->key_only() != b->key_only()) return !a->key_only();
    if (!a->key_only() && a->incarnation != b->incarnation) return a->incarnation < b->incarnation;
    return a->key() < b->key();
}
/** §8.5 [v5.41]: the simulator's round-end replacement, after the tally and before `W`. Members go in the
 * order above, and a move puts the direct rivals of the new incumbent and of each body it displaced back
 * in, until no member takes the role. So the roles that move depend only on the members that could take
 * one when it starts, not on which other bodies were passed in. Returns every body whose role moved. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::replace_incumbents(std::vector<BodyPtr> candidates) {
    const auto order = [this](BodyPtr a, BodyPtr b) { return takes_before(a, b); };
    std::set<BodyPtr, decltype(order)> work(candidates.begin(), candidates.end(), order);
    std::vector<BodyPtr> moved, held;
    while (!work.empty()) {
        const auto body = *work.begin();
        work.erase(work.begin());
        if (!takes_role(body, held)) continue;
        if (held.empty()) body->incumbent = true;
        else displace(body, held);
        moved.push_back(body);
        for (const auto rival : direct_rivals(body)) work.insert(rival);
        for (const auto other : held) {
            moved.push_back(other);
            for (const auto rival : direct_rivals(other)) work.insert(rival);
        }
    }
    std::sort(moved.begin(), moved.end(), [](BodyPtr a, BodyPtr b) { return a->key() < b->key(); });
    moved.erase(std::unique(moved.begin(), moved.end()), moved.end());
    return moved;
}
/** §8.5: the candidates in rank order, each kept unless it conflicts with one already kept, a frozen
 * body or another live FINAL-in body. What it keeps is the conflict step's choice, before closure. */
void SnowstormNode::Impl::keep_candidates(std::vector<BodyPtr> &stored_in) {
    const auto &items = items_;
    const auto item_of = [&](BodyPtr body) -> const Item & { return items.find(body->id)->second; };
    const auto final_in = [&](BodyPtr body) { return item_of(body).finality == Finality::final_in; };
    std::sort(stored_in.begin(), stored_in.end(), [&](BodyPtr a, BodyPtr b) { return ranks_before(a, b); });
    for (const auto body : stored_in) {
        // §8.5: keep each that conflicts with none already kept and with no other live FINAL-in body,
        // kept or not. So two conflicting FINAL-in bodies keep neither, and a third member stays out.
        bool blocked = false;
        for (const auto &input : body->tx->spent_inputs()) {
            if (blocked) break;
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second && !blocked; ++it) {
                const auto other = it->second;
                blocked = other != body && (other->cls == BodyClass::frozen || other->kept || (other->cls == BodyClass::active && final_in(other)));
            }
        }
        blocked = blocked || txid_rival(body, [&](BodyPtr other) {
            return other->cls == BodyClass::frozen || other->kept || (other->cls == BodyClass::active && final_in(other));
        });
        if (blocked) body->blocked_conflict = true;
        else body->kept = true;
        body->selected = body->kept;
    }
}
/** Closure: repeatedly remove a child with an in-tip parent outside O ∪ W [D8]. */
void SnowstormNode::Impl::close_dependencies(std::vector<BodyPtr> work) {
    while (!work.empty()) {
        const auto body = work.back();
        work.pop_back();
        if (!body->kept || !violates_closure(body)) continue;
        body->kept = false;
        body->blocked_dependency = true;
        const auto txid = body->tx->txid();
        for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
            if (it->second->kept) work.push_back(it->second);
        }
    }
}
/** The bodies whose part of W an event can change: the closure of `seeds` over shared unfrozen outpoints,
 * TxIds and IDs. So it holds whole conflict sets and whole buckets, and nothing else. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::event_region(std::vector<BodyPtr> seeds) const {
    std::vector<BodyPtr> out;
    std::unordered_set<BodyPtr> seen;
    std::set<OutPointKey> inputs;
    std::set<TxId> txids;
    std::set<ShortId> ids;
    const auto add = [&](BodyPtr body) {
        if (body->cls != BodyClass::frozen && seen.insert(body).second) out.push_back(body);
    };
    for (const auto body : seeds) add(body);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto body = out[i];
        for (const auto &input : body->tx->spent_inputs()) {
            if (!inputs.insert(input).second) continue;
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second; ++it) add(it->second);
        }
        const auto txid = body->tx->txid();
        if (txids.insert(txid).second) {
            for (auto it = bodies_.lower_bound(TxKey{txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == txid; ++it) add(&*it);
        }
        if (ids.insert(body->id).second) {
            const auto range = by_id_.equal_range(body->id);
            for (auto it = range.first; it != range.second; ++it) add(it->second);
        }
    }
    return out;
}
/** What a departing body leaves behind: the bodies it shared an outpoint, a TxId or an ID with, and its
 * children, gathered before it goes. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::region_neighbours(BodyPtr body) const {
    std::vector<BodyPtr> out;
    for (const auto &input : body->tx->spent_inputs()) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) if (it->second != body) out.push_back(it->second);
    }
    const auto txid = body->tx->txid();
    for (auto it = bodies_.lower_bound(TxKey{txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == txid; ++it) if (&*it != body) out.push_back(&*it);
    const auto range = by_id_.equal_range(body->id);
    for (auto it = range.first; it != range.second; ++it) if (it->second != body) out.push_back(it->second);
    for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) out.push_back(it->second);
    return out;
}
/** A change that a later walk has to take in. A frozen body has no region. */
void SnowstormNode::Impl::note_pending(BodyPtr body) {
    if (body->cls != BodyClass::frozen) pending_seeds_.insert(body->key());
}
/** The bodies still tracked under `keys`, in key order. A key outlives its body when the body is erased,
 * and a round erases some (a refused ID's member at FINAL-out), so seeds kept across mutations are keys. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::live_bodies(const std::vector<TxKey> &keys) const {
    std::vector<BodyPtr> out;
    out.reserve(keys.size());
    for (const auto &key : keys) {
        const auto found = bodies_.find(key);
        if (found != bodies_.end()) out.push_back(&*found);
    }
    std::sort(out.begin(), out.end(), [](BodyPtr a, BodyPtr b) { return a->key() < b->key(); });
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}
/** The pending bodies in key order, and none left pending. */
std::vector<SnowstormNode::Impl::BodyPtr> SnowstormNode::Impl::take_pending() {
    const std::vector<TxKey> keys(pending_seeds_.begin(), pending_seeds_.end());
    pending_seeds_.clear();
    return live_bodies(keys);
}
/** The conflict sets of `seeds` and of the pending bodies, which stay pending for the walk that follows. */
void SnowstormNode::Impl::refresh_sets_around(std::vector<TxKey> seeds) {
    seeds.insert(seeds.end(), pending_seeds_.begin(), pending_seeds_.end());
    auto bodies = live_bodies(seeds);
    if (bodies.empty()) return;
    const auto region = event_region(std::move(bodies));
    detail::candidate_walked_bodies.fetch_add(region.size(), std::memory_order_relaxed);
    refresh_sets_in(&region);
}
/** §8.5: recompute_candidate for one event, over the event's region and the region's descendants. Outside
 * them no set, bucket or parent changed, so the full walk would leave every flag as it is. A walk owed for
 * anything else, or a deferred one, walks all of W instead. */
void SnowstormNode::Impl::recompute_around(std::vector<BodyPtr> seeds, bool stale, bool already_changed) {
    if (defer_recompute_ && !stale && !walk_stale_ && !detail::region_walk_disabled.load(std::memory_order_relaxed)) {
        // The deferred walk takes this region in when it runs.
        for (const auto body : seeds) note_pending(body);
        recompute_requested_ = true;
        if (already_changed) candidate_changed();
        return;
    }
    if (stale || walk_stale_ || defer_recompute_ || detail::region_walk_disabled.load(std::memory_order_relaxed)) {
        recompute_candidate(already_changed);
        return;
    }
    const auto start = walk_check() ? snapshot_walk() : nullptr;
    // Owed in full until this walk finishes, so a throw from here on can't lose the pending regions.
    walk_stale_ = true;
    for (const auto body : take_pending()) seeds.push_back(body);
    if (detail::throw_in_region_walk.exchange(false, std::memory_order_relaxed)) throw std::bad_alloc();
    const auto region = event_region(std::move(seeds));
    // Descendants: closure is the only thing a changed parent moves.
    std::vector<BodyPtr> below;
    {
        std::unordered_set<BodyPtr> seen(region.begin(), region.end());
        std::set<TxId> txids;
        std::vector<BodyPtr> queue(region.begin(), region.end());
        for (std::size_t i = 0; i < queue.size(); ++i) {
            const auto txid = queue[i]->tx->txid();
            if (!txids.insert(txid).second) continue;
            for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
                const auto child = it->second;
                if (child->cls == BodyClass::frozen || !seen.insert(child).second) continue;
                below.push_back(child);
                queue.push_back(child);
            }
        }
    }
    detail::region_walks.fetch_add(1, std::memory_order_relaxed);
    detail::candidate_walked_bodies.fetch_add(region.size() + below.size(), std::memory_order_relaxed);
    refresh_sets_in(&region);
    for (const auto body : region) {
        if (body->cls == BodyClass::active) body->contributes = choose_bucket_contributor(*body);
    }
    std::vector<BodyPtr> stored_in;
    for (const auto body : region) {
        body->kept = false;
        body->selected = false;
        if (body->cls != BodyClass::active) continue;
        body->blocked_conflict = false;
        body->blocked_dependency = false;
        if (!body->contributes || body->contested) continue;
        if (items_.find(body->id)->second.preference == Preference::in) stored_in.push_back(body);
    }
    keep_candidates(stored_in);
    std::vector<BodyPtr> work;
    for (const auto body : stored_in) if (body->kept) work.push_back(body);
    for (const auto body : below) {
        if (body->cls != BodyClass::active) continue;
        body->contributes = choose_bucket_contributor(*body);
        // Its conflict step stands; closure starts again from it.
        body->kept = body->selected;
        body->blocked_dependency = false;
        if (body->selected) body->blocked_conflict = false;
        if (body->kept) work.push_back(body);
    }
    close_dependencies(std::move(work));
    bool changed = already_changed;
    std::set<ShortId> ids;
    const auto finish = [&](BodyPtr body) {
        ids.insert(body->id);
        if (body->cls != BodyClass::active) return;
        set_in_w(body, body->kept, changed);
        const bool removed_by_closure = body->blocked_dependency;
        if (body->blocked_dependency || (!body->kept && body->contributes && violates_closure(body))) body->blocked_dependency = true;
        if (!body->kept && body->in_conflict_set && body->contributes && !removed_by_closure) body->blocked_conflict = true;
        if (body->contested) body->blocked_conflict = false;
    };
    for (const auto body : region) finish(body);
    for (const auto body : below) finish(body);
    for (const auto id : ids) {
        const auto found = items_.find(id);
        if (found == items_.end()) continue;
        auto &item = found->second;
        bool by_closure = false, contested = false, set_blocked = false;
        const auto range = by_id_.equal_range(id);
        for (auto it = range.first; it != range.second; ++it) {
            const auto body = it->second;
            if (body->cls != BodyClass::active) continue;
            by_closure = by_closure || body->blocked_dependency;
            if (body->contested) contested = true;
            else set_blocked = set_blocked || body->blocked_conflict;
        }
        const bool by_conflict = !contested && (item.preference == Preference::in || set_blocked);
        const bool blocked = item.active_bodies > 0 && item.w_bodies == 0 && (by_closure || by_conflict);
        if (blocked && !item.blocked && item.finality == Finality::none && item.run_side == detail::RunSide::in) {
            item.run_side = detail::RunSide::none;
            item.run_length = 0;
            item.run_score = 0;
        }
        item.blocked = blocked;
    }
    walk_stale_ = false;
    if (changed) candidate_changed();
    if (start) detail::note_reference_check(full_walk_state(*start, already_changed) == walk_state());
    check_fixed_point();
}
/** §8.5: W from stored preferences and the derived constraints. It fabricates no FINAL-out and
 * overwrites no terminal decision. The result does not depend on any traversal order. */
void SnowstormNode::Impl::recompute_candidate(bool already_changed) {
    if (defer_recompute_) {
        recompute_requested_ = true;
        deferred_full_ = true;
        if (already_changed) candidate_changed();
        return;
    }
    detail::candidate_walks.fetch_add(1, std::memory_order_relaxed);
    detail::candidate_walked_bodies.fetch_add(bodies_.size(), std::memory_order_relaxed);
    walk_stale_ = true;
    pending_seeds_.clear();
    refresh_conflict_sets();
    choose_bucket_contributors();
    std::vector<BodyPtr> stored_in;
    stored_in.reserve(active_bodies_);
    for (const auto &body : bodies_) {
        body.kept = false;
        body.selected = false;
        if (body.cls != BodyClass::active) continue;
        body.blocked_conflict = false;
        body.blocked_dependency = false;
        if (!body.contributes || body.contested) continue;
        // §8.5 [v5.41]: a stored-OUT member is never a candidate, so a set all stored OUT has none in W.
        if (items_.find(body.id)->second.preference == Preference::in) stored_in.push_back(&body);
    }
    keep_candidates(stored_in);
    // Closure: repeatedly remove a child with an in-tip parent outside O ∪ W [D8].
    std::vector<BodyPtr> work;
    for (const auto body : stored_in) if (body->kept) work.push_back(body);
    close_dependencies(std::move(work));
    const auto violates = [&](BodyPtr body) { return violates_closure(body); };
    bool changed = already_changed;
    std::vector<ShortId> set_blocked, closure_blocked, contested_ids;
    for (const auto &body : bodies_) {
        if (body.cls != BodyClass::active) continue;
        set_in_w(&body, body.kept, changed);
        // §8.5: closure names every child with a parent out of the final O ∪ W, kept or not, whatever
        // its stored preference, contested or not.
        const bool removed_by_closure = body.blocked_dependency;
        if (body.blocked_dependency || (!body.kept && body.contributes && violates(&body))) {
            body.blocked_dependency = true;
            closure_blocked.push_back(body.id);
        }
        // §8.5: every member of a conflict set other than the kept one is blocked.
        if (!body.kept && body.in_conflict_set && body.contributes && !removed_by_closure) body.blocked_conflict = true;
        if (body.contested) {
            // §8.5: effectively OUT but not blocked, and its item goes on gaining evidence, which is how a mark can lift.
            body.blocked_conflict = false;
            contested_ids.push_back(body.id);
            continue;
        }
        if (body.blocked_conflict) set_blocked.push_back(body.id);
    }
    std::sort(set_blocked.begin(), set_blocked.end());
    std::sort(closure_blocked.begin(), closure_blocked.end());
    std::sort(contested_ids.begin(), contested_ids.end());
    // §8.5: activating a constraint clears the nonterminal IN run, and keeps the counters.
    for (auto &[id, item] : items_) {
        // A contested body is exempt from the conflict step only.
        const bool by_closure = std::binary_search(closure_blocked.begin(), closure_blocked.end(), id);
        const bool by_conflict = !std::binary_search(contested_ids.begin(), contested_ids.end(), id) &&
            (item.preference == Preference::in || std::binary_search(set_blocked.begin(), set_blocked.end(), id));
        const bool blocked = item.active_bodies > 0 && item.w_bodies == 0 && (by_closure || by_conflict);
        if (blocked && !item.blocked && item.finality == Finality::none && item.run_side == detail::RunSide::in) {
            item.run_side = detail::RunSide::none;
            item.run_length = 0;
            item.run_score = 0;
        }
        item.blocked = blocked;
    }
    walk_stale_ = false;
    deferred_full_ = false;
    if (changed) candidate_changed();
    check_fixed_point();
}
void SnowstormNode::Impl::clear_sketch() {
    sketch_.clear();
    cached_cells_ = 0;
    sparse_probe_cached_ = false;
}
void SnowstormNode::Impl::ensure_working_view() const {
    if (!working_dirty_) return;
    working_dirty_ = false;
    std::vector<TxKey> desired, inserted, erased;
    desired.reserve(w_bodies_);
    for (const auto &body : bodies_) if (body.in_w) desired.push_back(body.key());
    auto a = view_members_.begin();
    auto b = desired.begin();
    while (a != view_members_.end() || b != desired.end()) {
        if (b == desired.end()) { erased.push_back(*a++); continue; }
        if (a == view_members_.end()) { inserted.push_back(*b++); continue; }
        if (*a < *b) erased.push_back(*a++);
        else if (*b < *a) inserted.push_back(*b++);
        else { ++a; ++b; }
    }
    if (!inserted.empty() || !erased.empty()) {
        working_view_ = commitment_->apply(working_view_, inserted, erased);
        working_root_ = working_view_->root();
    }
    view_members_ = std::move(desired);
}
const Root &SnowstormNode::Impl::working_root() const {
    ensure_working_view();
    return working_root_;
}
void SnowstormNode::Impl::collect_advertised(std::vector<ShortId> &out) const {
    out.clear();
    for (const auto &[id, item] : items_) if (item.active_bodies > 0) out.push_back(id);
}
void SnowstormNode::Impl::collect_candidates(std::vector<ShortId> &out) const {
    out.clear();
    for (const auto &[id, item] : items_) if (item.w_bodies > 0) out.push_back(id);
}
void SnowstormNode::Impl::collect_exclusions(std::vector<ShortId> &out) const {
    out.clear();
    for (const auto &[id, item] : items_) if (item.active_bodies > 0 && item.w_bodies == 0) out.push_back(id);
}
void SnowstormNode::Impl::collect_reference(std::vector<ShortId> &out, const IdRange &range) const {
    out.clear();
    for (auto at = items_.lower_bound(range.first); at != items_.end() && at->first <= range.last; ++at) {
        const auto &[id, item] = *at;
        if (item.active_bodies > 0 || (item.pending && probation_.count(id) == 0)) out.push_back(id);
    }
}
/** §5.4. Declining changes nothing, so an idle cut that was due stays due. */
void SnowstormNode::Impl::perform_cut() {
    if (!is_idle() || resync_pending_) {
        ++counters_.cuts_declined;
        out_.emplace_back(CutReport{epoch_, false, 0, 0});
        return;
    }
    return_step();
    std::uint64_t selected{}, deferred{};
    select_open_bodies(selected, deferred);
    ++counters_.cuts_performed;
    last_cut_ = now_;
    epoch_started_ = now_;
    epoch_rounds_ = 0;
    cut_due_ = false;
    due_from_open_set_ = false;
    last_cut_selected_ = selected;
    out_.emplace_back(CutReport{epoch_, true, selected, deferred});
}
/** §5.4: Kahn's order over open bodies with ties by ascending incarnation. A body whose parent
 * is deferred is never released, which has the same result as visiting it to defer it. */
void SnowstormNode::Impl::select_open_bodies(std::uint64_t &selected, std::uint64_t &deferred) {
    // Ties use the body's key, so a host that repeats an incarnation can't make order depend on addresses.
    // §§5.4, 5.5 [v5.41]: a conflict set's incumbent first, so the rollover selects it IN ahead of incarnation.
    const auto later = [](BodyPtr a, BodyPtr b) {
        if (a->incumbent != b->incumbent) return b->incumbent;
        return a->incarnation != b->incarnation ? a->incarnation > b->incarnation : b->key() < a->key();
    };
    std::priority_queue<BodyPtr, std::vector<BodyPtr>, decltype(later)> ready(later);
    refresh_conflict_sets();
    for (const auto &body : bodies_) {
        body.kept = false;
        if (body.cls != BodyClass::open) continue;
        std::uint32_t waiting{};
        const TxId *previous = nullptr;
        for (const auto &input : body.tx->spent_inputs()) {
            if (previous != nullptr && *previous == input.txid) continue;
            previous = &input.txid;
            // §3.1: one wait per parent TxId, met by any one body with it. An untracked TxId is confirmed.
            bool tracked = false, frozen = false;
            for (auto it = bodies_.lower_bound(TxKey{input.txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == input.txid && !frozen; ++it) {
                tracked = true;
                frozen = it->cls == BodyClass::frozen;
            }
            if (tracked && !frozen) ++waiting;
        }
        body.waiting_parents = waiting;
        if (waiting == 0) ready.push(&body);
    }
    // §5.4 [v5.41]: a rival waits until each open incumbent it conflicts with directly has been visited.
    // An incumbent never released leaves its rivals for after every other body.
    std::map<BodyPtr, std::vector<BodyPtr>> waiting_for_incumbent;
    for (const auto &body : bodies_) {
        if (body.cls == BodyClass::open && body.incumbent) waiting_for_incumbent.try_emplace(&body);
    }
    std::vector<BodyPtr> chosen, second_sides, children;
    for (;;) {
        if (ready.empty()) {
            if (waiting_for_incumbent.empty()) break;
            for (auto &[held, rivals] : waiting_for_incumbent) for (const auto rival : rivals) ready.push(rival);
            waiting_for_incumbent.clear();
            continue;
        }
        const auto body = ready.top();
        ready.pop();
        if (const auto held = waiting_for_incumbent.find(body); held != waiting_for_incumbent.end()) {
            for (const auto rival : held->second) ready.push(rival);
            waiting_for_incumbent.erase(held);
        } else if (!body->incumbent && !waiting_for_incumbent.empty()) {
            const auto rivals = direct_rivals(body);
            const auto first = std::find_if(rivals.begin(), rivals.end(), [&](BodyPtr rival) { return waiting_for_incumbent.count(rival) != 0; });
            if (first != rivals.end()) {
                waiting_for_incumbent[*first].push_back(body);
                continue;
            }
        }
        if (body->contested) continue;  // §5.4 condition 3.
        if (conflicts_frozen(body->tx->txid(), body->tx->spent_inputs(), body)) continue;
        bool blocked = false;
        for (const auto &input : body->tx->spent_inputs()) {
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second && !blocked; ++it) {
                blocked = it->second != body && it->second->kept;
            }
            if (blocked) break;
        }
        if (blocked) {
            // §5.4 [D6]: both sides of a conflict are voted on.
            second_sides.push_back(body);
            continue;
        }
        body->kept = true;
        chosen.push_back(body);
        const auto txid = body->tx->txid();
        // Each child waits once per parent TxId, however many of its outputs it spends. Variants
        // conflict, so at most one body with this TxId is ever chosen and this runs once for it.
        children.clear();
        for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
            if (it->second->cls == BodyClass::open) children.push_back(it->second);
        }
        std::sort(children.begin(), children.end());
        children.erase(std::unique(children.begin(), children.end()), children.end());
        for (const auto child : children) {
            if (--child->waiting_parents == 0) ready.push(child);
        }
    }
    // A cut's selected items start IN because this node chose them.
    for (const auto body : chosen) make_active(body, Preference::in);
    for (const auto body : second_sides) make_active(body, Preference::out);
    selected = chosen.size();
    deferred = open_bodies_;
    recompute_candidate();
}
void SnowstormNode::Impl::record_batch(std::vector<ShortId> ids, std::uint64_t size, const Root &overlay_root, Time cut) {
    detail::BatchRecord batch;
    batch.epoch = epoch_;
    batch.overlay_root = overlay_root;
    batch.prefix_root = prefix_root_;
    // A carry hands them sorted already.
    if (!std::is_sorted(ids.begin(), ids.end())) std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    ids.shrink_to_fit();
    batch.ids = std::move(ids);
    batch.size = size;
    batch.cut = cut;
    batch.frozen = now_;
    batches_.push_back(std::move(batch));
    walk_stale_ = true;
    prefix_index_.emplace(prefix_root_, epoch_);
}
/** §8.3 [v5.44, the owner's decision of 2026-12-13, "majority votes for a different overlay tip root
 * should pull the node forward"]: the evidence of a freeze by adoption. Adoption never creates a
 * freeze: it takes a batch at least `a` polled peers have already frozen, proven by their answering at
 * its prefix. A round in which at least `a` replies report one root R other than this node's, each
 * decoded in full and excluding nothing (as a peer answering from its frozen batch does, §5.6), extends
 * a run on R, scored as a root run is; any other round ends it, and so do a new tip, epoch or number
 * polled and every cut (`return_step`). The run's proof polls end with it, and so does a round end
 * after the round they went out in that adopts nothing (`retry_adoption`). */
void SnowstormNode::Impl::tally_adoption() {
    auto &run = adoption_run_;
    const auto fresh = [&](const Root &root) {
        run = AdoptionRun{};
        run.root = root;
        run.generation = generation_;
        run.epoch = epoch_;
        run.k = round_.k;
        run.threshold = round_.threshold;
    };
    if (run.generation != generation_ || run.epoch != epoch_ || run.k != round_.k) fresh({});
    std::optional<Root> reached;
    std::uint32_t y{};
    if (!detail::batch_adoption_disabled.load(std::memory_order_relaxed) && round_.threshold != 0) {
        const auto &own = working_root();
        std::vector<Root> votes;
        for (const auto &slot : round_.slots) {
            if (slot.state == SlotState::voted && slot.reported_set && slot.root_vote != own) votes.push_back(slot.root_vote);
        }
        std::sort(votes.begin(), votes.end());
        for (std::size_t i = 0; i < votes.size();) {
            auto j = i;
            while (j < votes.size() && votes[j] == votes[i]) ++j;
            // At most one root reaches `a`: `a` is more than half of k (§8.2).
            if (j - i >= round_.threshold) reached = votes[i], y = static_cast<std::uint32_t>(j - i);
            i = j;
        }
    }
    if (!reached || run.root != *reached) fresh(reached.value_or(Root{}));
    if (!reached) return;
    if (run.length < round_max_run_length(*table_, round_.k, RunScope::root)) {
        ++run.length;
        run.score += round_score(*table_, round_.k, y);
    }
}
/** §8.3 [v5.44]: a reply that decoded fully and excluded nothing, reporting another root. It counts
 * towards a run on its root. Its set is kept only as S, and only once: from a reply of the run's root,
 * in a round that can qualify the run, before the run's proof polls, and only a set that is a batch
 * this node could freeze with that root. Any other set is dropped at once; two sets can't both have
 * one root, so the first that passes is the only one. §12: the node holds one S, at most M keys. */
void SnowstormNode::Impl::record_reported(detail::Slot &slot, const std::vector<ShortId> &absent, const std::vector<ShortId> &extra) {
    slot.reported_set = true;
    auto &run = adoption_run_;
    if (run.length == 0 || slot.root_vote != run.root || !run.proofs.empty() || !run.members.empty()) return;
    if (run.generation != generation_ || run.epoch != epoch_ || run.k != round_.k) return;
    const std::uint64_t length = std::min<std::uint64_t>(run.length + 1, round_max_run_length(*table_, round_.k, RunScope::root));
    if (!round_run_qualifies(*table_, round_.k, RunScope::root, length, run.score + round_score(*table_, round_.k, round_.k))) return;
    std::vector<BodyPtr> members;
    if (!adoption_members(absent, extra, members) || !adoptable(members, run.root)) return;
    run.members.reserve(members.size());
    for (const auto body : members) run.members.push_back(body->key());
}
/** §8.3 [v5.44]: the bodies a reply's reported set names: for each ID the node's one active or retired
 * body. False when an ID has none, two, or only a key. */
bool SnowstormNode::Impl::adoption_members(const std::vector<ShortId> &absent, const std::vector<ShortId> &extra, std::vector<BodyPtr> &members) {
    members.clear();
    const auto &a_cap = round_.advertised;
    std::vector<ShortId> kept, ids;
    std::set_difference(a_cap.begin(), a_cap.end(), absent.begin(), absent.end(), std::back_inserter(kept));
    std::set_union(kept.begin(), kept.end(), extra.begin(), extra.end(), std::back_inserter(ids));
    if (ids.empty()) return false;
    for (const auto id : ids) {
        BodyPtr only = nullptr;
        for (auto it = by_id_.lower_bound(id); it != by_id_.end() && it->first == id; ++it) {
            if (it->second->cls != BodyClass::active && it->second->cls != BodyClass::retired) continue;
            if (only != nullptr) return false;  // Two bodies for one ID: not this node's to choose.
            only = it->second;
        }
        if (only == nullptr || only->key_only()) return false;
        members.push_back(only);
    }
    std::sort(members.begin(), members.end(), [](BodyPtr a, BodyPtr b) { return a->key() < b->key(); });
    return true;
}
/** §8.3 [v5.44]: whether the node could freeze `members` as its batch: no two spend one outpoint, none
 * conflicts with an earlier batch, every tracked parent is frozen or a member, and their overlay root,
 * computed from the node's own bodies, is `root`. */
bool SnowstormNode::Impl::adoptable(std::vector<BodyPtr> &members, const Root &root) {
    std::set<TxId> txids;
    for (const auto body : members) txids.insert(body->tx->txid());
    std::set<OutPointKey> spent;
    for (const auto body : members) {
        const auto inputs = body->tx->spent_inputs();
        if (conflicts_frozen(body->tx->txid(), inputs, body)) return false;
        for (const auto &input : inputs) {
            if (!spent.insert(input).second) return false;
            if (txids.count(input.txid) != 0) continue;
            bool tracked = false, frozen = false;
            for (auto it = bodies_.lower_bound(TxKey{input.txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == input.txid; ++it) {
                tracked = true;
                frozen = frozen || it->cls == BodyClass::frozen;
            }
            if (tracked && !frozen) return false;
        }
    }
    ensure_working_view();
    std::vector<TxKey> desired, inserted, erased;
    for (const auto body : members) desired.push_back(body->key());
    std::set_difference(desired.begin(), desired.end(), view_members_.begin(), view_members_.end(), std::back_inserter(inserted));
    std::set_difference(view_members_.begin(), view_members_.end(), desired.begin(), desired.end(), std::back_inserter(erased));
    return commitment_->apply(working_view_, inserted, erased)->root() == root;
}
/** §8.3 [v5.44]: proof polls that went out at an earlier round end and haven't made `a` confirm by
 * this one end the run's attempt: it starts afresh on R, at length 0, so a whole qualifying run comes
 * before the next. An answer missed, lost or refused (resource_limited), or peers that reported R
 * before they froze it, then cost a run's rounds, not the adoption; and no peer below `a` can make the
 * node send proof polls, nor any number of peers more than one set per qualifying run. */
void SnowstormNode::Impl::retry_adoption() {
    auto &run = adoption_run_;
    if (run.proofs.empty()) return;
    ++counters_.adoption_retries;
    const auto root = run.root;
    const auto generation = run.generation;
    const auto epoch = run.epoch;
    const auto k = run.k;
    const auto threshold = run.threshold;
    run = AdoptionRun{};
    run.root = root;
    run.generation = generation;
    run.epoch = epoch;
    run.k = k;
    run.threshold = threshold;
}
/** §8.3 [v5.44]: once the run on R qualifies by the root thresholds, and once per qualifying run, the
 * proof: S, the set one reply of the run reported, as the node's own bodies, must still be a batch it
 * could freeze with root R; then one poll at prefix R and epoch k+1 goes to each peer, still
 * connected, that reported R this round. Same guards as a freeze. */
void SnowstormNode::Impl::send_adoption_proofs() {
    auto &run = adoption_run_;
    if (run.length == 0 || !run.proofs.empty() || run.members.empty() || run.generation != generation_ || run.epoch != epoch_ || run.k != round_.k) return;
    if (is_idle() || resync_pending_ || final_in_pending()) return;
    if (!round_run_qualifies(*table_, round_.k, RunScope::root, run.length, run.score)) return;
    if (next_poll_id_ > UINT64_MAX - MAX_SAMPLE_SIZE) return;
    std::vector<BodyPtr> members;
    members.reserve(run.members.size());
    for (const auto &key : run.members) {
        const auto body = bodies_.find(key);
        if (body == bodies_.end() || (body->cls != BodyClass::active && body->cls != BodyClass::retired) || body->key_only()) {
            run.members.clear();
            return;
        }
        members.push_back(&*body);
    }
    if (!adoptable(members, run.root)) {
        run.members.clear();
        return;
    }
    // The poll's one cell encodes B, this node's A_cap without S: near what a peer that froze S holds at
    // k+1. Such a peer's answer is then a difference from B, small when its set is near B, and a
    // fallback at about the floor otherwise (§6.8 sizes it by the sets' sizes), not one sized to its
    // whole set. A peer idle at k+1 still answers with a MATCH: its root there is R, the poll's.
    std::vector<ShortId> s_ids, beyond;
    s_ids.reserve(members.size());
    for (const auto body : members) s_ids.push_back(body->id);
    std::sort(s_ids.begin(), s_ids.end());
    std::set_difference(round_.advertised.begin(), round_.advertised.end(), s_ids.begin(), s_ids.end(), std::back_inserter(beyond));
    std::vector<Cell> cell(1);
    const SymbolIndex first_index = 0;
    encode_ids(beyond, std::span<const SymbolIndex>(&first_index, 1), cell);
    std::size_t sending = 0;
    for (const auto &slot : round_.slots) sending += slot.state == SlotState::voted && slot.reported_set && slot.root_vote == run.root && peers_.count(slot.peer) != 0;
    run.proofs.reserve(sending);
    const auto put_le = [](Byte *at, std::uint64_t value) {
        for (int i = 0; i < 8; ++i) at[i] = static_cast<Byte>(value >> (8 * i));
    };
    for (const auto &slot : round_.slots) {
        if (slot.state != SlotState::voted || !slot.reported_set || slot.root_vote != run.root) continue;
        if (peers_.count(slot.peer) == 0) continue;  // Gone since it replied.
        AdoptionProof proof;
        proof.peer = slot.peer;
        proof.poll_id = next_poll_id_++;
        put_le(proof.nonce.data(), detail::splitmix64(rng_state_));
        put_le(proof.nonce.data() + 8, detail::splitmix64(rng_state_));
        proof.set_size = beyond.size();
        proof.set_check = basis_check(proof.nonce, beyond);
        Poll poll;
        poll.header = {tip_, run.epoch + 1, run.root, proof.poll_id, peers_.find(slot.peer)->second.version};
        poll.nonce = proof.nonce;
        poll.root = run.root;  // Root R: a peer idle on prefix R matches it.
        poll.set_size = beyond.size();
        poll.mode = PollMode::prefix;
        poll.n = 1;
        poll.cells = cell;
        send_message(proof.peer, poll);
        run.proofs.push_back(proof);
        ++counters_.adoption_proof_polls;
    }
}
/** §8.3 [v5.44]: the answer to a proof poll, once per peer. It confirms only as a vote at prefix R and
 * epoch k+1, the header as sent, consistent with the poll: a match carries the proof of the empty set
 * (a peer idle there); a difference from B, the poll's set, has its set size and its basis check over
 * B without what it wants and with what it reports missing (the check is an XOR over IDs, so B's is
 * kept, not B), within the claim limit; and neither reports R itself. Any other vote is inconsistent
 * with the poll and misbehaviour. An abstention, of any reason, confirms nothing. Returns false for
 * a frame that isn't one. */
bool SnowstormNode::Impl::handle_adoption_proof(PeerId peer, const Correlation &correlation, ByteSpan bytes) {
    auto &run = adoption_run_;
    const auto found = std::find_if(run.proofs.begin(), run.proofs.end(), [&](const auto &proof) {
        return proof.peer == peer && proof.poll_id == correlation.poll_id;
    });
    if (found == run.proofs.end()) return false;
    if (found->answered) {
        ++counters_.duplicate_replies;
        return true;
    }
    found->answered = true;
    const auto parsed = parse(bytes);
    switch (parsed.error) {
    case ParseError::ok: break;
    case ParseError::resource_limit: return true;
    case ParseError::count_overflow: misbehaved(peer, Misbehavior::count_overflow); return true;
    case ParseError::oversize: misbehaved(peer, Misbehavior::oversize_or_limit); return true;
    default: misbehaved(peer, Misbehavior::malformed_message); return true;
    }
    const auto &header = std::visit([](const auto &message) -> const Header & { return message.header; }, *parsed.message);
    if (header.tip_context != tip_ || header.epoch != run.epoch + 1 || header.prefix_root != run.root || header.poll_id != found->poll_id) {
        misbehaved(peer, Misbehavior::inconsistent_reply);
        return true;
    }
    if (std::holds_alternative<ReplyAbstain>(*parsed.message)) return true;
    bool confirms = false;
    const auto differs_by = [&](const std::vector<ShortId> &missing, const std::vector<ShortId> &wanted, std::uint64_t size, std::uint64_t check) {
        return static_cast<std::uint64_t>(missing.size()) + wanted.size() <= limits_.max_outbound_claims && wanted.size() <= found->set_size &&
            size == found->set_size - wanted.size() + missing.size() &&
            (found->set_check ^ basis_check(found->nonce, wanted) ^ basis_check(found->nonce, missing)) == check;
    };
    if (const auto *match = std::get_if<ReplyMatch>(&*parsed.message)) {
        confirms = match->proof == candidate_proof(found->nonce, {});
    } else if (const auto *diff = std::get_if<ReplyDiff>(&*parsed.message)) {
        confirms = diff->root_vote != run.root && differs_by(diff->missing, diff->wanted, diff->set_size, diff->basis_check);
    } else if (const auto *reply = std::get_if<Reply>(&*parsed.message)) {
        confirms = reply->root_vote != run.root;
    } else if (const auto *set = std::get_if<SetReply>(&*parsed.message)) {
        confirms = set->root_vote != run.root &&
            (set->split != 0 || set->set.form != SectionForm::difference || differs_by(set->set.added, set->set.removed, set->set.size, set->set.check));
    }
    if (!confirms) {
        misbehaved(peer, Misbehavior::inconsistent_reply);
        return true;
    }
    {
        ++run.confirmed;
        ++counters_.adoption_proofs;
    }
    return true;
}
/** §8.3 [v5.44]: a freeze by adoption. When at least `a` (of the number polled the run is at) of the
 * peers sent a proof poll answered it, S, as recorded when the polls were sent, freezes in place of W,
 * if it is still a batch the node could freeze with root R from its own bodies. S then becomes W and is
 * frozen by `freeze()` as any batch is: members outside S return to open for the next epoch, FINAL-in
 * ones among them, as item state is per epoch. A retired member returns to active, and a name of it as
 * HeldEvictable is withdrawn. Same guards as a freeze. No item's finality changes. */
bool SnowstormNode::Impl::adopt_batch() {
    const auto &run = adoption_run_;
    if (run.members.empty() || run.confirmed < run.threshold || run.threshold == 0) return false;
    if (run.generation != generation_ || run.epoch != epoch_ || run.k != round_.k) return false;
    if (is_idle() || resync_pending_ || final_in_pending()) return false;
    std::vector<BodyPtr> members;
    for (const auto &key : run.members) {
        const auto body = bodies_.find(key);
        if (body == bodies_.end() || (body->cls != BodyClass::active && body->cls != BodyClass::retired) || body->key_only()) return false;
        members.push_back(&*body);
    }
    const auto root = run.root;
    if (!adoptable(members, root)) return false;
    std::vector<TxKey> desired(run.members);
    bool changed = false;
    for (const auto &body : bodies_) {
        if (body.in_w && !std::binary_search(desired.begin(), desired.end(), body.key())) set_in_w(&body, false, changed);
    }
    for (const auto body : members) {
        if (body->cls == BodyClass::retired) {
            withdraw_evictable(body);
            --retired_bodies_;
            ++active_bodies_;
            body->cls = BodyClass::active;
        }
        set_in_w(body, true, changed);
    }
    working_dirty_ = true;
    ++counters_.batches_adopted;
    freeze();
    return true;
}
/** §5.5: atomic within one call. */
void SnowstormNode::Impl::freeze() {
    ensure_working_view();
    const auto k = epoch_;
    Frozen frozen;
    frozen.tip = tip_;
    frozen.tip_generation = generation_;
    frozen.epoch = k;
    frozen.prefix_root = prefix_root_;
    frozen.overlay_root = working_root_;
    frozen.overlay_view = working_view_;
    frozen.batch.reserve(w_bodies_);
    std::vector<ShortId> ids;
    collect_candidates(ids);
    for (const auto &body : bodies_) {
        if (body.in_w) frozen.batch.push_back({body.key(), body.incarnation, body.key_only() ? nullptr : body.tx});
    }
    record_batch(std::move(ids), frozen.batch.size(), working_root_, epoch_started_.value_or(now_));
    frozen.rounds = epoch_rounds_;
    frozen.cut = batches_.back().cut;
    frozen.frozen = batches_.back().frozen;
    frozen.polled = round_.k;
    // Released first, so no ref_delta runs against replies that are about to go.
    release_round();
    // §5.5: a refused ID ends here. One in E_k stays in O_k as an absent member: its key, no body.
    end_refused_records(true);
    make_records_dormant();
    clear_repairs();
    // §5.5 step 2: the bodies returning to U lose their items, and with them any name. A drop that
    // later takes one as a loser finds its record already ended.
    withdraw_discarded_names();
    for (const auto &body : bodies_) {
        if (body.in_w) {
            drop_adopted_inputs(&body);
            body.cls = BodyClass::frozen;
            body.frozen_in = static_cast<std::uint32_t>(k);
            // §5.4 [v5.41]: a rollover keeps each incumbent that isn't frozen, so a frozen body holds no role.
            body.incumbent = false;
            --active_bodies_;
            ++frozen_bodies_;
        } else if (body.cls == BodyClass::active) {
            --active_bodies_;
            body.cls = BodyClass::open;
            ++open_bodies_;
        } else if (body.cls == BodyClass::retired) {
            --retired_bodies_;
            body.cls = BodyClass::open;
            ++open_bodies_;
        } else continue;
        body.in_w = false;
        body.blocked_conflict = false;
        body.blocked_dependency = false;
    }
    w_bodies_ = 0;
    candidate_ids_ = 0;
    items_.clear();
    clear_sketch();
    clear_root_run();
    adoption_run_ = {};
    prefix_view_ = working_view_;
    prefix_root_ = working_root_;
    view_members_.clear();
    working_dirty_ = false;
    epoch_ = k + 1;
    memory_.duration_valid = false;
    next_shape_.reset();
    next_candidate_shape_.reset();
    prefix_cells_ = 0;
    sizing_policy_->on_epoch_rollover();
    candidate_policy_->on_epoch_rollover();
    end_cut_pacing();
    if (open_bodies_ != 0) cut_due_ = true;
    out_.emplace_back(std::move(frozen));
    if (config_.auto_cut) perform_cut();
}
} // namespace snowstorm::v2
