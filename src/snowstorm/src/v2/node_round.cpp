// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Rounds: the latched sample (§8.1), capture (§6.5), timing (§6.9), integer scoring (§§8.2-8.4,
// 8.6) and the ordered round end (§8.7). No float reaches any of these decisions.
#include "node_impl.h"
#include "rng.h"
#include "node_vote_rules.h"

#include <algorithm>
namespace snowstorm::v2 {
namespace {
/** Built-in shape for a probe poll: short, with every index far below any max_cells. */
constexpr std::size_t MAX_PROBE_CELLS = 12;
Time saturating_add(Time a, Time b) noexcept { return a > INT64_MAX - b ? INT64_MAX : a + b; }
} // namespace
Time SnowstormNode::Impl::earliest_round_open() const {
    if (!memory_.has_previous) return 0;
    auto at = memory_.end;
    if (memory_.no_observation) at = std::max(at, saturating_add(memory_.start, memory_.duration));
    // §5.4: a repeated idle cut paces its next round like an idle one, and only that round.
    if (is_idle() || pace_next_round_) at = std::max(at, saturating_add(memory_.start, config_.idle_poll_interval));
    if (catchup_) {
        // §6.11: a node that can't exit slows to the standing interval.
        const bool standing = !catchup_frozen_ && now_ - catchup_entered_ >= config_.catchup_behind_wait;
        at = std::max(at, saturating_add(memory_.start, standing ? config_.catchup_standing_interval : config_.catchup_poll_interval));
    }
    return at;
}
bool SnowstormNode::Impl::can_open_round() const noexcept {
    return has_tip_ && !round_.open && pollable_peers() >= rules::MIN_K && now_ <= INT64_MAX - config_.max_round_duration && next_poll_id_ < UINT64_MAX - MAX_SAMPLE_SIZE;
}
void SnowstormNode::Impl::clear_nonterminal_runs() {
    for (auto &[id, item] : items_) {
        if (item.finality != Finality::none) continue;
        item.run_side = detail::RunSide::none;
        item.run_length = 0;
        item.run_score = 0;
    }
    clear_root_run();
    clear_yield_run();
}
void SnowstormNode::Impl::open_round() {
    pace_next_round_ = false;
    std::vector<PeerId> population;
    for (const auto &[peer, state] : peers_) {
        if (state.compatible && state.pollable) population.push_back(peer);
    }
    const auto d = static_cast<std::uint32_t>(population.size());
    // §8.1: K is raised only where no run exists, and follows D down everywhere else.
    auto k = latched_k_;
    bool lowered = false;
    if (k == 0) {
        k = std::min(d, config_.sample_size);
        // §8.1 (v5.28): after an idle cut, items kept their runs at the old K. A different K clears
        // their nonterminal runs, never the counters.
        lowered = kept_runs_k_ != 0 && k != kept_runs_k_;
    } else if (rules::lowers_k(d, k)) {
        k = d;
        lowered = true;
    }
    const auto threshold = table_->threshold(k);
    const auto n = std::min(d, k);
    auto rng = rng_state_;
    std::vector<std::uint32_t> drawn;
    if (draw_sample(rng, d, n, drawn) != ApiError::ok) {
        error_ = ApiError::invalid_argument;
        return;
    }
    // §6.9: an unmeasured sampled peer takes the upper median of the measured, or its rtt.
    std::vector<Time> measured, estimates;
    for (const auto index : drawn) {
        const auto &state = peers_.find(population[index])->second;
        if (state.estimate) measured.push_back(*state.estimate);
    }
    std::sort(measured.begin(), measured.end());
    for (const auto index : drawn) {
        const auto &state = peers_.find(population[index])->second;
        estimates.push_back(state.estimate ? *state.estimate : measured.empty() ? state.rtt : measured[measured.size() / 2]);
    }
    Time normal{};
    if (normal_round_duration(estimates, threshold, config_.deadline_factor, config_.max_round_duration, normal) != ApiError::ok) {
        error_ = ApiError::invalid_argument;
        return;
    }
    const auto duration = memory_.duration_valid
        ? next_round_duration(memory_.duration, normal, memory_.root_success, memory_.matches, memory_.unanswered, threshold, config_.max_round_duration)
        : normal;
    // §1.4: nothing above changed protocol state, so an overflow here refuses cleanly.
    if (now_ > INT64_MAX - duration) {
        error_ = ApiError::overflow;
        return;
    }
    latched_k_ = k;
    kept_runs_k_ = 0;
    if (lowered) clear_nonterminal_runs();
    rng_state_ = rng;

    auto &round = round_;
    round.open = true;
    ++epoch_rounds_;
    round.population = d;
    round.sampled_all = n == d;
    round.k = k;
    round.threshold = threshold;
    round.start = now_;
    round.duration = duration;
    round.deadline = now_ + duration;
    round.epoch = epoch_;
    round.prefix_root = prefix_root_;
    round.root = working_root();
    round.matches = 0;
    round.prefix_mismatches = 0;
    round.behind_abstentions = 0;
    round.sizing = {};
    round.retained.clear();
    round.capture.clear();
    round.advertised.clear();
    round.candidates.clear();
    // Reserved exactly, so that capacity stays within §12 and never doubles past the limit.
    const auto captured = static_cast<std::size_t>(std::count_if(items_.begin(), items_.end(), [](const auto &entry) {
        return entry.second.active_bodies > 0 || entry.second.pending;
    }));
    round.capture.reserve(captured);
    for (const auto &[id, item] : items_) {
        if (item.active_bodies == 0 && !item.pending) continue;
        round.capture.push_back({id, item.lifetime, 0, 0, item.active_bodies > 0, item.w_bodies > 0});
        if (item.active_bodies > 0) round.advertised.push_back(id);
        if (item.w_bodies > 0) round.candidates.push_back(id);
    }
    round.cumulative = catchup_;
    if (catchup_) add_frozen_to_capture(round);
    // §6.11: a catch-up round is a trial on the yield root, or an ordinary one that counts support.
    round.trial = false;
    round.yield_watch.clear();
    round.yield_support.clear();
    round.yield_lister.clear();
    if (!catchup_) clear_yield_run();
    else if (!open_trial(round)) watch_yield_support(round);
    round.set_size = round.advertised.size();

    // §6.8: the policy's shape, clamped by the caller's rule. No return to probing in an epoch.
    // A cumulative round reads its own bank, so a large first gap leaves the normal one alone.
    auto &shape_slot = round.cumulative ? catchup_shape_ : next_shape_;
    if (!shape_slot) shape_slot = (round.cumulative ? *catchup_sizing_ : *sizing_policy_).next_poll(RoundSizingSummary{}, round.set_size, limits_.max_cells);
    auto shape = *shape_slot;
    if (!round.cumulative && (shape.mode == PollMode::probe || shape.n == 0)) {
        if (prefix_cells_ != 0) shape = {PollMode::prefix, prefix_cells_};
        else shape = {PollMode::probe, 0};
    }
    Poll poll;
    poll.header = {tip_, epoch_, prefix_root_, 1};
    poll.root = round.root;
    poll.set_size = round.set_size;
    poll.mode = shape.mode;
    if (round.cumulative) {
        // §6.11: cells over IDs(O) ∪ A, from nothing retained, so this costs one encoding a round.
        const auto floor = std::min<std::uint64_t>(std::max<std::uint64_t>(config_.sizing.poll_floor_cells, 1), limits_.max_cells);
        const auto cells = std::clamp<std::uint64_t>(std::max<std::uint64_t>(shape.n, round.set_size / 4), floor, limits_.max_cells);
        poll.mode = PollMode::cumulative;
        poll.n = cells;
        std::vector<SymbolIndex> indices(static_cast<std::size_t>(cells));
        for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
        poll.cells.assign(indices.size(), Cell{});
        encode_ids(round.advertised, indices, poll.cells);
    } else if (shape.mode == PollMode::prefix) {
        const auto floor = std::min<std::uint64_t>(std::max<std::uint64_t>(config_.sizing.poll_floor_cells, 1), limits_.max_cells);
        const auto cells = std::clamp<std::uint64_t>(shape.n, floor, limits_.max_cells);
        prefix_cells_ = cells;
        poll.n = cells;
        if (!encode_own_prefix(cells, poll.cells)) {
            // Only a failed reservation reaches here. A round is not worth a partial message.
            round.open = false;
            error_ = ApiError::capacity;
            return;
        }
    } else {
        std::vector<SymbolIndex> indices;
        (void)probe_indices(round.set_size, MAX_PROBE_CELLS, indices);
        poll.n = 0;
        poll.cells.assign(indices.size(), Cell{});
        encode_ids(round.advertised, indices, poll.cells);
    }
    std::size_t size{};
    (void)serialized_size(poll, size);
    Bytes frame(size);
    std::size_t written{};
    (void)serialize(poll, frame, written);
    const auto put_le = [](Byte *at, std::uint64_t value) {
        for (int i = 0; i < 8; ++i) at[i] = static_cast<Byte>(value >> (8 * i));
    };
    round.slots.clear();
    round.slots.reserve(n);
    round.retained.reserve(n);
    for (const auto index : drawn) {
        detail::Slot slot;
        slot.peer = population[index];
        slot.poll_id = next_poll_id_++;
        const auto first = detail::splitmix64(rng_state_);
        const auto second = detail::splitmix64(rng_state_);
        put_le(slot.nonce.data(), first);
        put_le(slot.nonce.data() + 8, second);
        slot.sent = now_;
        put_le(frame.data() + 74, slot.poll_id);
        std::copy(slot.nonce.begin(), slot.nonce.end(), frame.begin() + COMMON_HEADER_BYTES);
        out_.emplace_back(Send{slot.peer, frame});
        round.slots.push_back(slot);
    }
    round.probe_poll_id = 0;
    round.probe_answered = false;
    if (round.cumulative) {
        ++counters_.catchup_rounds;
        send_probe(round.slots.front().peer);
    }
}
/** §6.11: IDs(O) join a catch-up round's capture, advertised and candidate sets. They have no item,
 * so scoring passes over them. */
void SnowstormNode::Impl::add_frozen_to_capture(detail::Round &round) {
    std::vector<ShortId> frozen;
    collect_frozen_ids(frozen);
    std::vector<ShortId> merged;
    const auto merge_into = [&](std::vector<ShortId> &set) {
        merged.clear();
        merged.reserve(set.size() + frozen.size());
        std::set_union(set.begin(), set.end(), frozen.begin(), frozen.end(), std::back_inserter(merged));
        set.swap(merged);
    };
    round.capture.reserve(round.capture.size() + frozen.size());
    for (const auto id : frozen) {
        if (!std::binary_search(round.advertised.begin(), round.advertised.end(), id)) round.capture.push_back({id, 0, 0, 0, true, true});
    }
    merge_into(round.advertised);
    merge_into(round.candidates);
}
void SnowstormNode::Impl::collect_frozen_ids(std::vector<ShortId> &out) const {
    for (const auto &batch : batches_) out.insert(out.end(), batch.ids.begin(), batch.ids.end());
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
}
/** §6.11: mode 1, n 0, m 1 over the ordinary state, in a slot outside K. */
void SnowstormNode::Impl::send_probe(PeerId peer) {
    std::vector<ShortId> advertised;
    collect_advertised(advertised);
    Poll poll;
    poll.header = {tip_, epoch_, prefix_root_, next_poll_id_++};
    const auto first = detail::splitmix64(rng_state_);
    const auto second = detail::splitmix64(rng_state_);
    for (std::size_t i = 0; i < 8; ++i) {
        poll.nonce[i] = static_cast<Byte>(first >> (8 * i));
        poll.nonce[8 + i] = static_cast<Byte>(second >> (8 * i));
    }
    // §6.11: a trial's probe is unchanged, over the ordinary state and its root.
    poll.root = round_.trial ? working_root() : round_.root;
    poll.set_size = advertised.size();
    poll.mode = PollMode::probe;
    const std::vector<SymbolIndex> index{0};
    poll.cells.assign(1, Cell{});
    encode_ids(advertised, index, poll.cells);
    round_.probe_peer = peer;
    round_.probe_poll_id = poll.header.poll_id;
    send_message(peer, poll);
}
/** §6.11, trigger and exit, at round end. Only a round's sampled replies count. */
void SnowstormNode::Impl::clear_catchup_sizing() noexcept {
    catchup_sizing_->on_epoch_rollover();
    catchup_shape_.reset();
}
void SnowstormNode::Impl::update_catchup(Time logical_end) {
    const std::uint32_t allowed = round_.k - round_.threshold;
    if (catchup_) {
        if (round_.probe_answered && (catchup_frozen_ || is_idle())) {
            catchup_ = false;
            clear_catchup_sizing();
            clear_yield_epoch();
        }
        isolated_rounds_ = 0;
        behind_since_.reset();
        return;
    }
    const bool isolated = round_.prefix_mismatches > allowed;
    isolated_rounds_ = isolated ? isolated_rounds_ + 1 : 0;
    if (round_.prefix_mismatches + round_.behind_abstentions > allowed) {
        if (!behind_since_) behind_since_ = logical_end;
    } else {
        behind_since_.reset();
    }
    if (isolated_rounds_ >= 2 || (behind_since_ && logical_end - *behind_since_ >= config_.catchup_behind_wait)) {
        catchup_ = true;
        catchup_frozen_ = false;
        catchup_entered_ = logical_end;
        isolated_rounds_ = 0;
        behind_since_.reset();
    }
}
/** §§8.2-8.4. Terminal outcomes are staged so traversal order cannot pick a winner. */
void SnowstormNode::Impl::score_items() {
    const auto k = round_.k;
    const auto a = round_.threshold;
    const auto top = table_->max_run_length(k, RunScope::item_side);
    const auto bars = vote_thresholds(k, a);
    const auto floor = rules::plurality_floor(config_.conflict_plurality_floor, k, a);
    // §8.2 [D19]: drawn at every full-sample round, whether or not an item uses it.
    const bool coin_zero = round_.sampled_all && detail::bounded(rng_state_, 2) == 0;
    std::vector<std::pair<ShortId, detail::RunSide>> staged;
    for (const auto &record : round_.capture) {
        const auto found = items_.find(record.id);
        if (found == items_.end() || found->second.lifetime != record.lifetime) continue;
        auto &item = found->second;
        if (item.finality != Finality::none) continue;
        if (record.yes != 0 || record.no != 0) last_call_.round_votes_applied.push_back(record.id);
        if (!rules::coin_skips_update(coin_zero, record.yes, record.no, a)) {
            const auto majority = rules::update_majority({item.count_in, item.count_out, item.preference}, record.yes, record.no, k, a, bars, item.in_conflict, floor);
            item.count_in = majority.count_in;
            item.count_out = majority.count_out;
            item.preference = majority.preference;
        }
        const auto [side, support] = rules::round_side(record.yes, record.no, a, bars.final_in_gate, item.blocked);
        if (side == detail::RunSide::none) {
            item.run_side = side;
            item.run_length = 0;
            item.run_score = 0;
            continue;
        }
        if (item.run_side != side) {
            item.run_side = side;
            item.run_length = 0;
            item.run_score = 0;
        }
        if (item.run_length < top) {
            ++item.run_length;
            item.run_score += table_->score(k, support);
        }
        if (rules::final_gate(run_qualifies(*table_, k, RunScope::item_side, item.run_length, item.run_score), side)) staged.emplace_back(record.id, side);
    }
    for (const auto &[id, side] : staged) {
        if (side == detail::RunSide::in) {
            auto &item = items_.find(id)->second;
            item.finality = Finality::final_in;
            item.preference = rules::final_in_preference();
            for (auto it = by_id_.lower_bound(id); it != by_id_.end() && it->first == id; ++it) {
                if (it->second->cls == BodyClass::active) report_double_final(it->second, true);
            }
        } else {
            apply_final_out(id);
        }
    }
}
/** §8.4 (v5.28): a Pending item voted out leaves a marker for its ID until the freeze or the tip, at
 * most P of them, each charged to the record's first donor against its live-record limit. At either
 * cap no marker is kept, the item ends as before, and that is counted. */
void SnowstormNode::Impl::keep_final_out_marker(ShortId id, std::optional<PeerId> donor, const detail::Item &item) {
    const auto peer = donor ? peers_.find(*donor) : peers_.end();
    if (final_out_markers_.size() >= limits_.max_pending || (peer != peers_.end() && peer->second.claims >= limits_.max_donor_claims)) {
        ++counters_.final_out_markers_refused;
        return;
    }
    // §6.11: the counters come back with the delivered body's item if the ID yields.
    final_out_markers_.emplace(id, detail::FinalOutMarker{peer != peers_.end() ? std::optional<PeerId>(*donor) : std::nullopt, item.count_in, item.count_out});
    if (peer != peers_.end()) ++peer->second.claims;
}
void SnowstormNode::Impl::clear_final_out_markers() {
    for (const auto &[id, marker] : final_out_markers_) {
        if (!marker.donor) continue;
        if (const auto peer = peers_.find(*marker.donor); peer != peers_.end() && peer->second.claims > 0) --peer->second.claims;
    }
    final_out_markers_.clear();
}
/** §8.4. A Pending item ends with its record, leaving a marker; an item with bodies retires them. */
void SnowstormNode::Impl::apply_final_out(ShortId id) {
    auto &item = items_.find(id)->second;
    item.finality = Finality::final_out;
    if (item.active_bodies == 0) {
        const auto record = records_.find(id);
        const auto donor = record != records_.end() ? std::optional<PeerId>(record->second.first_donor) : std::nullopt;
        const detail::Item counters = item;
        end_record(id, true);
        keep_final_out_marker(id, donor, counters);
        return;
    }
    std::vector<BodyPtr> moved;
    const auto range = by_id_.equal_range(id);
    for (auto it = range.first; it != range.second; ++it) {
        if (it->second->cls == BodyClass::active) moved.push_back(it->second);
    }
    bool changed = false;
    for (const auto body : moved) {
        set_in_w(body, false, changed);
        evictable_.push_back(HeldEvictable{body->key(), body->incarnation});
        body->named_evictable = true;
    }
    with_ref(id, [&] {
        for (const auto body : moved) {
            body->cls = BodyClass::retired;
            --active_bodies_;
            ++retired_bodies_;
        }
        item.retired_bodies += item.active_bodies;
        item.active_bodies = 0;
        stop_advertising(id);
        // A record bound to another body under this ID cannot stay current without an item.
        if (const auto record = records_.find(id); record != records_.end() && record->second.recovery_epoch == epoch_) {
            record->second.recovery_epoch = 0;
            item.pending = false;
        }
    });
    if (changed) candidate_changed();
}
void SnowstormNode::Impl::release_round() {
    // A tip change and a freeze replace Ref wholesale, after this and without ref_delta.
    invalidate_reference();
    const auto free_vector = [](auto &v) { std::decay_t<decltype(v)>{}.swap(v); };
    round_.open = false;
    free_vector(round_.capture);
    free_vector(round_.advertised);
    free_vector(round_.candidates);
    free_vector(round_.retained);
    free_vector(round_.slots);
}
/** §8.7's one ordered step. */
void SnowstormNode::Impl::end_round(Time logical_end) {
    // 1. Arrival observations are now fixed.
    std::vector<detail::RetainedReply>{}.swap(round_.retained);
    round_.open = false;
    scheduled_at_.reset();  // §8.7 step 8: this call always schedules what comes next.
    clear_cut_window();
    const auto changes_before = counters_.root_changes;
    // 2. Counters, preferences, runs and FINAL for captured live items.
    refresh_conflict_sets();
    score_items();
    // 3. Anomalies are published inside the computation of the current W, after clocks advance.
    advance_conflict_clocks(logical_end);
    update_bucket_adoption();
    recompute_candidate();
    for (const auto &evictable : evictable_) out_.emplace_back(evictable);
    evictable_.clear();
    // 4. A changed W has already cleared the run. Otherwise score the round's root matches.
    const bool changed = counters_.root_changes != changes_before;
    std::uint32_t y{};
    if (!changed && round_.root == working_root()) y = round_.matches;
    const bool success = y >= round_.threshold;
    if (!changed) {
        if (success) {
            if (root_run_length_ < table_->max_run_length(round_.k, RunScope::root)) {
                ++root_run_length_;
                root_run_score_ += table_->score(round_.k, y);
            }
        } else {
            clear_root_run();
        }
    }
    // §6.11: a trial scores its yield matches on the yield run, and may yield here. An ordinary
    // catch-up round settles the candidates the next trial uses.
    const bool trial_success = round_.trial && !changed && round_.matches >= round_.threshold;
    if (round_.trial) end_trial(changed);
    else if (round_.cumulative) settle_yield_candidates();
    if (!success && !round_.trial) start_repair();
    // 5. Sizing and timing.
    std::uint32_t unanswered{};
    bool observed = false;
    for (const auto &slot : round_.slots) {
        if (slot.state == SlotState::unanswered) {
            ++unanswered;
            note_late_record(slot);
        }
        observed = observed || slot.observed;
    }
    if (round_.cumulative) catchup_shape_ = catchup_sizing_->next_poll(round_.sizing, round_.set_size, limits_.max_cells);
    else next_shape_ = sizing_policy_->next_poll(round_.sizing, sketch_.size(), limits_.max_cells);
    memory_.has_previous = true;
    memory_.start = round_.start;
    memory_.duration = round_.duration;
    memory_.end = logical_end;
    memory_.no_observation = !observed;
    memory_.duration_valid = true;
    memory_.root_success = success || trial_success;
    memory_.matches = round_.trial ? round_.matches : y;
    memory_.unanswered = unanswered;
    if (round_.prefix_mismatches > round_.k - round_.threshold) ++counters_.prefix_isolated_rounds;
    // §7.5: waiting records retry at each round end.
    retry_waiting_records();
    // 6. Freeze. Steps 7 and 8 are the timer computed when this call finishes.
    evaluate_freeze();
    update_catchup(logical_end);
    std::vector<detail::CaptureRecord>{}.swap(round_.capture);
    std::vector<ShortId>{}.swap(round_.advertised);
    std::vector<ShortId>{}.swap(round_.candidates);
    std::vector<ShortId>{}.swap(round_.yield_watch);
    std::vector<std::uint32_t>{}.swap(round_.yield_support);
    std::vector<PeerId>{}.swap(round_.yield_lister);
    round_.trial = false;
}
void SnowstormNode::Impl::evaluate_freeze() {
    if (is_idle() || resync_pending_ || final_in_pending()) return;
    if (!run_qualifies(*table_, round_.k, RunScope::root, root_run_length_, root_run_score_)) return;
    freeze();
}
} // namespace snowstorm::v2
