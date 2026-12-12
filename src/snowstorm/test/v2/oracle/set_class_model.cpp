// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "set_class_model.h"
#include <algorithm>

namespace snowstorm_v2_oracle::set_class {
void default_idle_behaviour(Model &model, IdleEvent event, const IdleArgs &args) {
    switch (event) {
    case IdleEvent::discovery_open_body:
        model.note_idle_disclosure();
        model.note_due(true);
        return;
    case IdleEvent::discovery_dormant:
        model.note_idle_disclosure();
        model.note_due(true);
        return;
    case IdleEvent::discovery_new: {
        Record record;
        record.recovery_epoch = 0;
        record.donors.push_back(args.donor);
        record.fetch_from = args.donor;
        model.mutable_records().emplace(args.id, std::move(record));
        args.discovery->fetch = true;
        args.discovery->registered = true;
        model.note_idle_disclosure();
        model.note_due(true);
        return;
    }
    case IdleEvent::admission_current_target:
        model.mutable_records().erase(args.id);
        model.mutable_items().erase(args.id);
        return;
    case IdleEvent::return_step:
        // §5.4 v5.32, restored from v5.27 by the owner's rule (Q1 corrected): every active and
        // retired body returns to U and all item state is discarded, FINAL-out included. Live
        // records become dormant, and final_in_waiting records end with their items.
        for (auto &[key, tracked] : model.mutable_bodies()) {
            if (tracked.cls == Class::active || tracked.cls == Class::retired) tracked.cls = Class::open;
        }
        model.mutable_items().clear();
        for (auto it = model.mutable_records().begin(); it != model.mutable_records().end();) {
            if (it->second.state == RecordState::final_wait) {
                it = model.mutable_records().erase(it);
                continue;
            }
            it->second.recovery_epoch = 0;
            it->second.item.reset();
            ++it;
        }
        return;
    }
}

Model::Model(Config config, IdleBehaviour idle) : config_(config), idle_(std::move(idle)), marks_(config.contested_bound, config.max_mark_records, config.contested_min_time) {}
void Model::note_due(bool discovery) {
    if (discovery && !config_.auto_cut) return;
    due_ = true;
}
std::vector<const Tracked *> Model::open_bodies_under(u64 id) const {
    std::vector<const Tracked *> out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::open && t.body.id == id) out.push_back(&t);
    }
    return out;
}
bool Model::id_in_prefix(u64 id) const {
    return std::any_of(bodies_.begin(), bodies_.end(), [&](const auto &e) { return e.second.cls == Class::frozen && e.second.body.id == id; });
}
bool Model::id_retired(u64 id) const {
    return std::any_of(bodies_.begin(), bodies_.end(), [&](const auto &e) { return e.second.cls == Class::retired && e.second.body.id == id; });
}
constraint::Standing Model::standing() const {
    constraint::Standing s;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::active) {
            const auto &item = items_.at(t.body.id);
            s.active.push_back({t.body, item.stored_in, item.finality, item.count_in, item.count_out, contested(key)});
        } else if (t.cls == Class::frozen) {
            s.prefix.push_back(t.body);
        } else {
            s.outside.push_back(t.body);
        }
    }
    return s;
}
constraint::Result Model::evaluate() const {
    const auto s = standing();
    // v5.41 §8.5: candidates go by FINAL-in, margin, the incumbent, then the lower incarnation. A computation of
    // W reads incumbency and changes none of it.
    constraint::Context context;
    context.incumbents = incumbents_.keys();
    return constraint::evaluate(s.active, s.prefix, s.outside, 16, context);
}
std::map<Key, Class> Model::classes() const {
    std::map<Key, Class> out;
    for (const auto &[key, t] : bodies_) out[key] = t.cls;
    return out;
}
void Model::apply_stored_out(const std::vector<Key> &displaced) {
    // v5.41 §8.5: "A displaced body is stored OUT".
    for (const auto &key : displaced) items_.at(bodies_.at(key).body.id).stored_in = false;
}
void Model::arrivals_since(const std::map<Key, Class> &before) {
    // v5.41 §8.5 events 1 and 2: each body tracked, or made active, since `before`.
    std::vector<Key> arrived;
    std::set<Key> made_active, newly_tracked;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::frozen) continue;
        const auto was = before.find(key);
        const bool now_active = t.cls == Class::active;
        if (was == before.end()) {
            arrived.push_back(key);
            newly_tracked.insert(key);
            if (now_active) made_active.insert(key);
        } else if (now_active && was->second != Class::active) {
            arrived.push_back(key);
            made_active.insert(key);
        }
    }
    if (!arrived.empty()) apply_stored_out(incumbents_.arrive(standing(), arrived, made_active, newly_tracked));
}
std::vector<Body> Model::tracked_not_frozen() const {
    std::vector<Body> out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls != Class::frozen) out.push_back(t.body);
    }
    return out;
}
std::vector<Body> Model::live_final_in() const {
    std::vector<Body> out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls != Class::active) continue;
        const auto item = items_.find(t.body.id);
        if (item != items_.end() && item->second.finality == Final::in) out.push_back(t.body);
    }
    return out;
}
bool Model::contested(const Key &key) const {
    const auto it = bodies_.find(key);
    if (it == bodies_.end() || it->second.cls == Class::frozen) return false;
    return marks_.contested(it->second.body) || marks_.contested_with_no_record(all_tracked(), final_or_frozen()).contains(key);
}
std::vector<Body> Model::all_tracked() const {
    std::vector<Body> out;
    for (const auto &[key, t] : bodies_) out.push_back(t.body);
    return out;
}
std::set<Key> Model::final_or_frozen() const {
    std::set<Key> keys;
    for (const auto &body : live_final_in()) keys.insert(body.key);
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::frozen) keys.insert(key);
    }
    return keys;
}
// §8.5's bound needs a set with no frozen or FINAL-in member, so the frozen spenders go in too.
void Model::round_ended(u64 now) {
    // v5.41 §8.5 event 3, after the round's tally, which the caller has applied, and before W is computed.
    apply_stored_out(incumbents_.round_end(standing()));
    marks_.advance_time(now);
    marks_.round_end(all_tracked(), {}, final_or_frozen());
}
void Model::advance_time(u64 now) { marks_.advance_time(now); }
std::set<Key> Model::working() const { return evaluate().working; }
IdSet Model::working_ids() const {
    IdSet out;
    for (const auto &key : working()) out.insert(bodies_.at(key).body.id);
    return out;
}
IdSet Model::advertised() const {
    IdSet out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::active) out.insert(t.body.id);
    }
    return out;
}
IdSet Model::exclusions() const {
    auto out = advertised();
    for (const u64 id : working_ids()) out.erase(id);
    return out;
}
IdSet Model::pending() const {
    IdSet out;
    const auto own = advertised();
    for (const auto &[id, r] : records_) {
        if (r.recovery_epoch == epoch_ && !own.contains(id)) out.insert(id);
    }
    return out;
}
IdSet Model::reference() const {
    auto out = advertised();
    for (const u64 id : pending()) {
        if (!probation_.contains(id)) out.insert(id);
    }
    return out;
}
std::set<Key> Model::open_set() const {
    std::set<Key> out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::open) out.insert(key);
    }
    return out;
}
std::set<Key> Model::retired() const {
    std::set<Key> out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::retired) out.insert(key);
    }
    return out;
}
std::set<Key> Model::frozen_set() const {
    std::set<Key> out;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::frozen) out.insert(key);
    }
    return out;
}
std::optional<Class> Model::class_of(const Key &key) const {
    const auto it = bodies_.find(key);
    if (it == bodies_.end()) return std::nullopt;
    return it->second.cls;
}
void Model::register_donor(Record &record, u64 donor) {
    if (std::find(record.donors.begin(), record.donors.end(), donor) != record.donors.end()) return;
    if (record.donors.size() < config_.max_donors) record.donors.push_back(donor);
}
AdmitEffect Model::admit(const Body &body) {
    const auto before = classes();
    const auto effect = admit_body(body);
    arrivals_since(before);
    const auto it = bodies_.find(body.key);
    if (it != bodies_.end() && it->second.cls != Class::frozen) marks_.admitted(body, tracked_not_frozen());
    return effect;
}
AdmitEffect Model::admit_body(const Body &body) {
    AdmitEffect effect;
    const auto existing = bodies_.find(body.key);
    if (existing != bodies_.end()) {
        auto &t = existing->second;
        if (t.cls == Class::frozen && !t.live) {
            // §5.2: archived readmission marks it live; it enters no other set.
            t.live = true;
            t.body.incarnation = body.incarnation;
            effect.ignored = true;
            return effect;
        }
        if (t.body.incarnation == body.incarnation) {
            effect.ignored = true;
            return effect;
        }
        effect.contract_error = true;
        return effect;
    }
    if (rejected_.contains(body.id) || local_rejected_.contains(body.id)) {
        effect.rejected_id_counted = rejected_.contains(body.id);
        local_rejected_.erase(body.id); // §7.3: until tip reset or independent admission.
    }
    const auto record = records_.find(body.id);
    const bool hash_matches = record != records_.end() && (!record->second.expected || *record->second.expected == body.key.hash);
    const bool current = record != records_.end() && record->second.recovery_epoch == epoch_;
    // §7.4 item 1, W nonempty (v5.32, restored from v5.27).
    if (current && hash_matches && !idle()) {
        bool conflict = false;
        for (const auto &[key, t] : bodies_) {
            conflict = conflict || (t.cls == Class::frozen && directly_conflict(body, t.body));
        }
        effect.record_consumed = true;
        if (conflict) {
            effect.frozen_conflict_anomaly = record->second.item && record->second.item->finality == Final::in;
            records_.erase(record);
            items_.erase(body.id);
            bodies_[body.key] = {body, Class::open, true};
            effect.entered_u = true;
            note_due(false);
            return effect;
        }
        if (!items_.contains(body.id) && record->second.item) items_[body.id] = *record->second.item;
        records_.erase(record);
        bodies_[body.key] = {body, Class::active, true};
        effect.activated = true;
        return effect;
    }
    if (current && hash_matches) {
        // §7.4 item 2: a record targeting the current epoch while W is empty is consumed, and its
        // item state is discarded.
        idle_(*this, IdleEvent::admission_current_target, {body.id, 0, nullptr});
        effect.record_consumed = true;
    } else if (record != records_.end() && hash_matches && !current) {
        records_.erase(record);
        effect.record_consumed = true;
    }
    bodies_[body.key] = {body, Class::open, true};
    effect.entered_u = true;
    note_due(false);
    return effect;
}
void Model::admit_refused_for_capacity(const Body &body) {
    const auto record = records_.find(body.id);
    if (record != records_.end() && (!record->second.expected || *record->second.expected == body.key.hash)) {
        records_.erase(record);
        if (!advertised().contains(body.id)) items_.erase(body.id);
    }
}
bool Model::remove(const Key &key, u64 incarnation) {
    const auto it = bodies_.find(key);
    if (it == bodies_.end() || it->second.body.incarnation != incarnation || !it->second.live) return false;
    auto &t = it->second;
    const u64 id = t.body.id;
    // v5.41 §8.5: an incumbent ends with its body.
    incumbents_.forget({key});
    switch (t.cls) {
    case Class::open:
        bodies_.erase(it);
        note_due(false);
        break;
    case Class::active: {
        const bool had_working = !idle();
        bodies_.erase(it);
        if (!advertised().contains(id)) items_.erase(id);
        if (had_working && idle() && (!advertised().empty() || !retired().empty())) note_due(false);
        break;
    }
    case Class::retired:
        bodies_.erase(it);
        // §8.4 v5.32: removal ends the lifetime. No marker is kept.
        break;
    case Class::frozen:
        t.live = false;
        break;
    }
    return true;
}
Discovery Model::discover(u64 id, u64 donor, bool over_quota) {
    const auto before = classes();
    const auto out = discover_id(id, donor, over_quota);
    // v5.41 §8.5: a body a disclosure makes active arrives.
    arrivals_since(before);
    return out;
}
Discovery Model::discover_id(u64 id, u64 donor, bool over_quota) {
    Discovery out;
    const auto own = advertised();
    const auto record = records_.find(id);
    const bool is_idle = idle();
    // Row 1.
    if (reference().contains(id) || id_retired(id) || id_in_prefix(id)) {
        out.row = Row::one;
        if (record != records_.end() && !over_quota) {
            register_donor(record->second, donor);
            out.registered = true;
        }
        return out;
    }
    // Row 2.
    const auto open = open_bodies_under(id);
    if (!open.empty()) {
        out.row = Row::two;
        if (is_idle) {
            // §7.1 row 2's idle column: a contested open body becomes active and makes no cut due.
            // Any other stays in U, and the idle seam makes a cut due.
            bool other = false, any_contested = false;
            for (const auto *t : open) {
                if (contested(t->body.key)) {
                    bodies_.at(t->body.key).cls = Class::active;
                    any_contested = true;
                } else {
                    other = true;
                }
            }
            if (any_contested) items_[id] = Item{false, 0, 0, Final::none};
            if (other) idle_(*this, IdleEvent::discovery_open_body, {id, donor, &out});
        } else {
            // §7.1 row 2: all open bodies under x, contested ones too: they stay effectively OUT.
            for (const auto *t : open) bodies_.at(t->body.key).cls = Class::active;
            items_[id] = Item{false, 0, 0, Final::none};
        }
        return out;
    }
    // Row 3.
    if (over_quota) {
        out.row = Row::three;
        out.refused = true;
        return out;
    }
    // Row 4.
    if (rejected_.contains(id) || local_rejected_.contains(id) || hold_backoff_.contains(id) || donor_backoff_.contains({id, donor})) {
        out.row = Row::four;
        return out;
    }
    // Row 5.
    if (record != records_.end() && record->second.recovery_epoch != epoch_) {
        out.row = Row::five;
        out.registered = true;
        if (is_idle) {
            register_donor(record->second, donor);
            idle_(*this, IdleEvent::discovery_dormant, {id, donor, &out});
            return out;
        }
        register_donor(record->second, donor);
        if (!suspended_ || record->second.state == RecordState::awaiting) {
            record->second.recovery_epoch = epoch_;
            record->second.item = Item{false, 0, 0, Final::none};
        }
        return out;
    }
    // Row 6.
    if (suspended_) {
        out.row = Row::six;
        return out;
    }
    // Row 7.
    if (probation_.contains(id)) {
        out.row = Row::seven;
        const bool usable = !unavailable_.contains({donor, id});
        if (record == records_.end()) {
            if (records_.size() >= config_.max_records) {
                out.refused = true;
                return out;
            }
            Record created;
            created.recovery_epoch = is_idle ? 0 : epoch_;
            if (!is_idle) created.item = Item{false, 0, 0, Final::none};
            if (usable) {
                created.donors.push_back(donor);
                created.fetch_from = donor;
                out.fetch = true;
                out.registered = true;
            }
            if (usable) records_.emplace(id, std::move(created));
        } else if (usable) {
            register_donor(record->second, donor);
            out.registered = true;
        }
        return out;
    }
    // Row 8.
    out.row = Row::eight;
    if (record != records_.end()) {
        // A current-epoch record outside Ref can only be a probation one, handled above.
        return out;
    }
    if (records_.size() >= config_.max_records) {
        out.refused = true;
        return out;
    }
    if (is_idle) {
        idle_(*this, IdleEvent::discovery_new, {id, donor, &out});
        return out;
    }
    Record created;
    created.recovery_epoch = epoch_;
    created.donors.push_back(donor);
    created.fetch_from = donor;
    created.item = Item{false, 0, 0, Final::none};
    records_.emplace(id, std::move(created));
    out.fetch = true;
    out.registered = true;
    return out;
}
OutcomeEffect Model::outcome(u64 id, u64 donor, Outcome result, const std::optional<Hash32> &hash, std::span<const Outpoint> conflict_outpoints) {
    OutcomeEffect effect;
    const auto it = records_.find(id);
    if (it == records_.end()) return effect;
    auto &record = it->second;
    const bool final_in = record.item && record.item->finality == Final::in;
    const auto end = [&] {
        records_.erase(it);
        effect.record_ended = true;
    };
    switch (result) {
    case Outcome::admitted_matched:
    case Outcome::held_matched: // §7.3: same effect for both, since the core can't tell residency.
        record.state = RecordState::awaiting;
        record.expected = hash;
        record.fetch_from = 0;
        return effect;
    case Outcome::not_found:
    case Outcome::invalid_unbound: {
        effect.punished = true;
        unavailable_.insert({donor, id});
        probation_.insert(id);
        record.donors.erase(std::remove(record.donors.begin(), record.donors.end(), donor), record.donors.end());
        record.fetch_from = 0;
        if (!record.donors.empty()) {
            record.fetch_from = record.donors.front();
            effect.retry_from = record.fetch_from;
            return effect;
        }
        if (final_in) {
            record.state = RecordState::final_wait;
            effect.entered_final_wait = true;
            return effect;
        }
        end();
        return effect;
    }
    case Outcome::invalid_matched:
        effect.punished = true;
        rejected_.insert(id);
        effect.final_in_consensus_invalid = final_in;
        end();
        return effect;
    case Outcome::refused_hold_limit:
    case Outcome::refused_hold_budget:
    case Outcome::refused_hold_budget_donor:
        // §7.3: nonpunitive, charges no donor. Only hold_limit sets marks, on the outpoints it lists. hold_budget's backoff
        // follows hold_scope: on the ID for node, as for hold_limit, and on (donor, ID) for donor.
        if (result == Outcome::refused_hold_limit) marks_.deny(conflict_outpoints, all_tracked(), live_final_in());
        if (result == Outcome::refused_hold_budget_donor) donor_backoff_.insert({id, donor});
        else hold_backoff_.insert(id);
        effect.entered_hold_backoff = true;
        if (final_in) {
            record.state = RecordState::final_wait;
            record.fetch_from = 0;
            record.expected = hash;
            effect.entered_final_wait = true;
            return effect;
        }
        end();
        return effect;
    case Outcome::refused_frozen_conflict:
        // §7.3: the record ends and x is locally rejected, with no charge to any donor.
        local_rejected_.insert(id);
        effect.final_in_frozen_conflict = final_in;
        end();
        return effect;
    case Outcome::refused_matched:
        if (final_in) {
            record.state = RecordState::final_wait;
            record.fetch_from = 0;
            record.expected = hash;
            effect.entered_final_wait = true;
            return effect;
        }
        local_rejected_.insert(id);
        end();
        return effect;
    }
    return effect;
}
std::map<u64, u64> Model::disconnect(u64 peer) {
    std::map<u64, u64> refetched;
    for (auto it = records_.begin(); it != records_.end();) {
        auto &record = it->second;
        record.donors.erase(std::remove(record.donors.begin(), record.donors.end(), peer), record.donors.end());
        if (record.state == RecordState::in_flight && record.fetch_from == peer) {
            record.fetch_from = 0;
            if (!record.donors.empty()) {
                record.fetch_from = record.donors.front();
                refetched[it->first] = record.fetch_from;
            } else if (record.item && record.item->finality == Final::in) {
                record.state = RecordState::final_wait;
            } else {
                it = records_.erase(it);
                continue;
            }
        }
        ++it;
    }
    return refetched;
}
CutEffect Model::cut() {
    CutEffect effect;
    if (!idle() || resync_pending_) return effect;
    // v5.41 §5.4: the return step discards incumbency for every body it returns. At rollover the freeze has
    // already put them in U, keeping it (§5.5 step 2), so none is returned here.
    std::set<Key> returned;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::active || t.cls == Class::retired) returned.insert(key);
    }
    incumbents_.forget(returned);
    idle_(*this, IdleEvent::return_step, {});
    effect.performed = true;
    const auto before_selection = classes();
    std::vector<Body> open, prefix, other;
    for (const auto &[key, t] : bodies_) {
        if (t.cls == Class::open) open.push_back(t.body);
        else if (t.cls == Class::frozen) prefix.push_back(t.body);
        else other.push_back(t.body); // Only if a test's return step keeps a body out of U.
    }
    std::set<Key> contested_open;
    for (const auto &body : open) {
        if (contested(body.key)) contested_open.insert(body.key);
    }
    const auto selection = cut::select(open, prefix, other, contested_open, incumbents_.keys());
    effect.selected = selection.selected.size();
    effect.active_out = selection.active_out.size();
    effect.deferred = selection.deferred.size();
    for (const auto &key : selection.selected) {
        auto &t = bodies_.at(key);
        t.cls = Class::active;
        items_.try_emplace(t.body.id, Item{true, 0, 0, Final::none});
    }
    // §5.4: both sides of a conflict are voted on.
    for (const auto &key : selection.active_out) {
        auto &t = bodies_.at(key);
        t.cls = Class::active;
        items_.try_emplace(t.body.id, Item{false, 0, 0, Final::none});
    }
    // v5.41 §8.5: bodies made active by selection arrive.
    arrivals_since(before_selection);
    due_ = false;
    return effect;
}
FreezeEffect Model::freeze() {
    FreezeEffect effect;
    const auto batch = working();
    effect.batch.assign(batch.begin(), batch.end());
    effect.epoch = epoch_;
    for (auto &[key, t] : bodies_) {
        if (batch.contains(key)) t.cls = Class::frozen;
        else if (t.cls == Class::active || t.cls == Class::retired) t.cls = Class::open;
    }
    // v5.41 §8.5: an incumbent ends "when its body becomes frozen". A freeze keeps every other (§5.5).
    incumbents_.forget(batch);
    for (auto &[id, record] : records_) record.item.reset();
    items_.clear();
    // §5.5 item 4: contested marks and clocks stay.
    batches_.push_back(effect.batch);
    ++epoch_;
    // §5.5 step 2 changes U.
    note_due(false);
    if (config_.auto_cut) effect.cut = cut();
    return effect;
}
void Model::tip(std::span<const Body> surviving) {
    bodies_.clear();
    items_.clear();
    records_.clear();
    probation_.clear();
    rejected_.clear();
    local_rejected_.clear();
    hold_backoff_.clear();
    donor_backoff_.clear();
    marks_.reset();
    incumbents_.clear();
    unavailable_.clear();
    batches_.clear();
    epoch_ = 1;
    due_ = false;
    resync_pending_ = false;
    suspended_ = false;
    for (const auto &body : surviving) bodies_[body.key] = {body, Class::open, true};
    // v5.41 §8.5: the tip's bodies arrive in one event, lower incarnation then lower TxKey.
    arrivals_since({});
    if (config_.auto_cut) cut();
}
Item *Model::item(u64 id) {
    const auto it = items_.find(id);
    if (it != items_.end()) return &it->second;
    const auto r = records_.find(id);
    if (r != records_.end() && r->second.item) return &*r->second.item;
    return nullptr;
}
void Model::final_out(u64 id) {
    const auto r = records_.find(id);
    if (r != records_.end() && !advertised().contains(id)) {
        // §8.4 v5.32: FINAL-out on a Pending item ends the item and its record.
        records_.erase(r);
        return;
    }
    for (auto &[key, t] : bodies_) {
        if (t.cls == Class::active && t.body.id == id) t.cls = Class::retired;
    }
    items_.erase(id);
}
void Model::final_in(u64 id) {
    // §8.4: reaching FINAL-in sets the stored preference to IN, and the counters keep their values.
    if (auto *entry = item(id)) {
        entry->finality = Final::in;
        entry->stored_in = true;
    }
    // §8.5 exit 1: FINAL-in lifts every mark on the outpoints it spends.
    for (const auto &[key, t] : bodies_) {
        if (t.body.id == id && t.cls == Class::active) marks_.lift(t.body);
    }
}
std::optional<u64> Model::final_wait_retry(u64 id, u64 max_retries) {
    const auto it = records_.find(id);
    if (it == records_.end() || it->second.state != RecordState::final_wait) return std::nullopt;
    auto &record = it->second;
    if (record.donors.empty() || record.retries >= max_retries) return std::nullopt;
    ++record.retries;
    record.state = RecordState::in_flight;
    record.fetch_from = record.donors.front();
    return record.fetch_from;
}
void Model::end_record(u64 id) { records_.erase(id); }
bool Model::dependency_closed() const {
    const auto w = working();
    for (const auto &key : w) {
        const auto &child = bodies_.at(key).body;
        for (const auto &[other, t] : bodies_) {
            if (other != key && spends(child, t.body) && !w.contains(other) && t.cls != Class::frozen) return false;
        }
    }
    return true;
}
bool Model::veto() const {
    const auto own = advertised();
    return std::any_of(records_.begin(), records_.end(), [&](const auto &e) {
        return e.second.recovery_epoch == epoch_ && !own.contains(e.first) && e.second.item && e.second.item->finality == Final::in;
    });
}
} // namespace snowstorm_v2_oracle::set_class
