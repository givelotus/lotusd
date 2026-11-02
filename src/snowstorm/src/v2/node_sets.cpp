// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Bodies and sets: admission (§§5.2, 7.4), removal (§5.3), effective preference (§8.5), the
// epoch cut (§5.4) and freeze (§5.5). Ordinary admission only ever reaches U.
#include "node_impl.h"
#include <snowstorm/short_id.h>
#include <algorithm>
#include <queue>
namespace snowstorm::v2 {
using detail::BodyRec;
using detail::Item;

bool SnowstormNode::Impl::valid_entry(const AdmittedEntry &entry) noexcept {
    if (!entry.tx || entry.incarnation == 0) return false;
    const auto inputs = entry.tx->spent_inputs();
    if (inputs.empty()) return false;
    return std::adjacent_find(inputs.begin(), inputs.end(), [](const auto &a, const auto &b) { return !(a < b); }) == inputs.end();
}
SnowstormNode::Impl::BodyPtr SnowstormNode::Impl::insert_body(const AdmittedEntry &entry, ShortId id) {
    const auto [it, inserted] = bodies_.emplace(entry.tx, id, entry.incarnation);
    (void)inserted;
    BodyPtr body = &*it;
    by_id_.emplace(id, body);
    const auto inputs = entry.tx->spent_inputs();
    for (const auto &input : inputs) spent_.emplace(input, body);
    indexed_inputs_ += inputs.size();
    ++open_bodies_;
    return body;
}
void SnowstormNode::Impl::erase_body(BodyPtr body) {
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
    if (round_.retained.empty()) return;
    const auto powers = item_powers(id);
    // Encode_i(Ref) is subtracted in the residual, so adding to Ref subtracts here.
    const auto residual_sign = sign == Sign::positive ? Sign::negative : Sign::positive;
    for (auto &reply : round_.retained) {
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
}
bool SnowstormNode::Impl::conflicts_frozen(std::span<const OutPointKey> inputs, BodyPtr self) const {
    for (const auto &input : inputs) {
        const auto range = spent_.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second != self && it->second->cls == BodyClass::frozen) return true;
        }
    }
    return false;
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
bool SnowstormNode::Impl::has_active_child(BodyPtr body) const {
    const auto txid = body->tx->txid();
    for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
        if (it->second->cls == BodyClass::active) return true;
    }
    return false;
}

/** §§5.2, 7.4. Everything that can refuse is checked before any mutation. */
ApiError SnowstormNode::Impl::admit(const AdmittedEntry &entry) {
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
        // §5.2: archived readmission. Stays frozen and enters no other set.
        found->live = true;
        found->incarnation = entry.incarnation;
        if (hash_matches && record_it->second.recovery_epoch != epoch_) end_record(id, false);
        return ApiError::ok;
    }
    const auto inputs = entry.tx->spent_inputs();
    if (bodies_.size() >= limits_.max_set_size || inputs.size() > limits_.max_inputs_per_body ||
        indexed_inputs_ + inputs.size() > limits_.max_indexed_inputs) {
        // §7.4: the body will not be tracked, so a record waiting for it ends with its item.
        ++counters_.over_capacity_admissions;
        if (hash_matches) end_record(id, true);
        return ApiError::capacity;
    }
    if (rejected_.count(id) != 0) ++counters_.rejected_id_admissions;
    local_rejected_.erase(id);  // §7.3: independent admission lifts the local mark.
    const bool targeted = record_it != records_.end() && record_it->second.recovery_epoch == epoch_;
    if (targeted && hash_matches && !is_idle()) {
        // §7.4 row 1: the live target receives this body.
        if (conflicts_frozen(inputs, nullptr)) {
            const auto item = items_.find(id);
            if (item != items_.end() && item->second.finality == Finality::final_in) anomaly(Anomaly::final_in_frozen_conflict, id, key);
            insert_body(entry, id);
            open_set_changed();
            end_record(id, true);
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
            if (item.preference == Preference::in) recompute_candidate();
        }
        return ApiError::ok;
    }
    // §7.4 row 2: everything else enters U.
    insert_body(entry, id);
    open_set_changed();
    if (hash_matches) {
        // A dormant record, or a target while idle whose item state is discarded [D9].
        if (!targeted || is_idle()) end_record(id, true);
    }
    return ApiError::ok;
}
/** §5.3 for the classes that leave the tracked table. */
void SnowstormNode::Impl::remove_tracked(BodyPtr body) {
    const auto id = body->id;
    switch (body->cls) {
    case BodyClass::frozen:
        body->live = false;
        return;
    case BodyClass::open:
        --open_bodies_;
        open_set_changed();
        erase_body(body);
        return;
    case BodyClass::retired: {
        --retired_bodies_;
        erase_body(body);
        const auto item = items_.find(id);
        if (item != items_.end() && --item->second.retired_bodies == 0 && item->second.active_bodies == 0 &&
            !item->second.pending) items_.erase(item);
        return;
    }
    case BodyClass::active:
        break;
    }
    const bool related = conflicts_active(body) || has_active_child(body);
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
    if (changed && w_bodies_ == 0) cut_due_ = true;  // §5.3, whatever else is still tracked.
    if (changed) candidate_changed();
    if (related) recompute_candidate();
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
/** §8.5: W from stored preferences and the two derived constraints. It fabricates no FINAL-out
 * and overwrites no terminal decision. The result does not depend on any traversal order. */
void SnowstormNode::Impl::recompute_candidate() {
    if (defer_recompute_) { recompute_requested_ = true; return; }
    std::vector<BodyPtr> stored_in;
    stored_in.reserve(active_bodies_);
    for (const auto &body : bodies_) {
        body.kept = false;
        if (body.cls != BodyClass::active) continue;
        body.blocked_conflict = false;
        body.blocked_dependency = false;
        if (items_.find(body.id)->second.preference == Preference::in) stored_in.push_back(&body);
    }
    const auto &items = items_;
    const auto item_of = [&](BodyPtr body) -> const Item & { return items.find(body->id)->second; };
    const auto final_in = [&](BodyPtr body) { return item_of(body).finality == Finality::final_in; };
    std::sort(stored_in.begin(), stored_in.end(), [&](BodyPtr a, BodyPtr b) {
        const auto &ia = item_of(a);
        const auto &ib = item_of(b);
        const bool fa = ia.finality == Finality::final_in, fb = ib.finality == Finality::final_in;
        if (fa != fb) return fa;
        const auto da = static_cast<__int128>(ia.count_in) - ia.count_out;
        const auto db = static_cast<__int128>(ib.count_in) - ib.count_out;
        if (da != db) return da > db;
        return a->key() < b->key();
    });
    // Two conflicting FINAL-in bodies: report once and keep neither.
    std::vector<BodyPtr> double_final;
    for (const auto body : stored_in) {
        if (!final_in(body)) break;
        bool found = false;
        for (const auto &input : body->tx->spent_inputs()) {
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second; ++it) {
                const auto other = it->second;
                if (other == body || other->cls != BodyClass::active || !final_in(other) || item_of(other).preference != Preference::in) continue;
                found = true;
                auto &mine = items_.find(body->id)->second;
                auto &theirs = items_.find(other->id)->second;
                if (!(mine.double_final_reported && theirs.double_final_reported) && body->key() < other->key()) {
                    anomaly(Anomaly::conflict_double_final_in, body->id, body->key());
                    mine.double_final_reported = true;
                    theirs.double_final_reported = true;
                }
            }
        }
        if (found) double_final.push_back(body);
    }
    std::sort(double_final.begin(), double_final.end());
    for (const auto body : stored_in) {
        bool blocked = std::binary_search(double_final.begin(), double_final.end(), body);
        for (const auto &input : body->tx->spent_inputs()) {
            if (blocked) break;
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second && !blocked; ++it) {
                blocked = it->second != body && (it->second->cls == BodyClass::frozen || it->second->kept);
            }
        }
        if (blocked) body->blocked_conflict = true;
        else body->kept = true;
    }
    // Closure: repeatedly remove a child with an in-tip parent outside O ∪ W [D8].
    std::vector<BodyPtr> work;
    for (const auto body : stored_in) if (body->kept) work.push_back(body);
    const auto violates = [&](BodyPtr body) {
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
    };
    while (!work.empty()) {
        const auto body = work.back();
        work.pop_back();
        if (!body->kept || !violates(body)) continue;
        body->kept = false;
        body->blocked_dependency = true;
        const auto txid = body->tx->txid();
        for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
            if (it->second->kept) work.push_back(it->second);
        }
    }
    bool changed = false;
    for (const auto &body : bodies_) {
        if (body.cls == BodyClass::active) set_in_w(&body, body.kept, changed);
    }
    // §8.5: activating a constraint clears the nonterminal IN run, and keeps the counters.
    for (auto &[id, item] : items_) {
        const bool blocked = item.active_bodies > 0 && item.preference == Preference::in && item.w_bodies == 0;
        if (blocked && !item.blocked && item.finality == Finality::none && item.run_side == detail::RunSide::in) {
            item.run_side = detail::RunSide::none;
            item.run_length = 0;
            item.run_score = 0;
        }
        item.blocked = blocked;
    }
    if (changed) candidate_changed();
}
void SnowstormNode::Impl::clear_sketch() {
    sketch_.clear();
    cached_cells_ = 0;
    sparse_probe_cached_ = false;
}
void SnowstormNode::Impl::ensure_working_view() const {
    if (!working_dirty_) return;
    working_dirty_ = false;
    std::vector<TxHandle> desired, inserted, erased;
    desired.reserve(w_bodies_);
    for (const auto &body : bodies_) if (body.in_w) desired.push_back(body.tx);
    const auto key_of = [](const TxHandle &handle) { return TxKey{handle->txid(), handle->tx_hash()}; };
    auto a = view_members_.begin();
    auto b = desired.begin();
    while (a != view_members_.end() || b != desired.end()) {
        if (b == desired.end()) { erased.push_back(*a++); continue; }
        if (a == view_members_.end()) { inserted.push_back(*b++); continue; }
        const auto ka = key_of(*a), kb = key_of(*b);
        if (ka < kb) erased.push_back(*a++);
        else if (kb < ka) inserted.push_back(*b++);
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
void SnowstormNode::Impl::collect_reference(std::vector<ShortId> &out) const {
    out.clear();
    for (const auto &[id, item] : items_) {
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
    cut_due_ = false;
    due_from_open_set_ = false;
    latched_k_ = 0;
    last_cut_selected_ = selected;
    out_.emplace_back(CutReport{epoch_, true, selected, deferred});
}
/** §5.4: Kahn's order over open bodies with ties by ascending incarnation. A body whose parent
 * is deferred is never released, which has the same result as visiting it to defer it. */
void SnowstormNode::Impl::select_open_bodies(std::uint64_t &selected, std::uint64_t &deferred) {
    // Ties use the body's key, so a host that repeats an incarnation can't make order depend on addresses.
    const auto later = [](BodyPtr a, BodyPtr b) {
        return a->incarnation != b->incarnation ? a->incarnation > b->incarnation : b->key() < a->key();
    };
    std::priority_queue<BodyPtr, std::vector<BodyPtr>, decltype(later)> ready(later);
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
    std::vector<BodyPtr> chosen, children;
    while (!ready.empty()) {
        const auto body = ready.top();
        ready.pop();
        bool blocked = false;
        for (const auto &input : body->tx->spent_inputs()) {
            const auto range = spent_.equal_range(input);
            for (auto it = range.first; it != range.second && !blocked; ++it) {
                blocked = it->second != body && (it->second->cls == BodyClass::frozen || it->second->kept);
            }
            if (blocked) break;
        }
        if (blocked) continue;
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
    for (const auto body : chosen) {
        // A cut's selected items start IN because this node chose them.
        make_active(body, Preference::in);
    }
    bool changed = false;
    for (const auto body : chosen) set_in_w(body, true, changed);
    selected = chosen.size();
    deferred = open_bodies_;
    if (changed) candidate_changed();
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
    detail::BatchRecord batch;
    batch.epoch = k;
    batch.overlay_root = working_root_;
    batch.prefix_root = prefix_root_;
    collect_candidates(batch.ids);
    batch.ids.shrink_to_fit();
    for (const auto &body : bodies_) {
        if (body.in_w) frozen.batch.push_back({body.key(), body.incarnation, body.tx});
    }
    batch.size = frozen.batch.size();
    batches_.push_back(std::move(batch));
    prefix_index_.emplace(prefix_root_, k);
    // Released first, so no ref_delta runs against replies that are about to go.
    release_round();
    make_records_dormant();
    for (const auto &body : bodies_) {
        if (body.in_w) {
            body.cls = BodyClass::frozen;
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
    prefix_view_ = working_view_;
    prefix_root_ = working_root_;
    view_members_.clear();
    working_dirty_ = false;
    epoch_ = k + 1;
    latched_k_ = 0;
    memory_.duration_valid = false;
    next_shape_.reset();
    prefix_cells_ = 0;
    sizing_policy_->on_epoch_rollover();
    if (open_bodies_ != 0) cut_due_ = true;
    out_.emplace_back(std::move(frozen));
    if (config_.auto_cut) perform_cut();
}
} // namespace snowstorm::v2
