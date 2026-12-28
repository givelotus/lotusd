// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Rounds: the sample (§8.1), capture (§6.5), timing (§6.9), integer scoring (§§8.2-8.4,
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
    return at;
}
bool SnowstormNode::Impl::can_open_round() const noexcept {
    return has_tip_ && on_ && !round_.open && gate_open() && now_ <= INT64_MAX - config_.max_round_duration && next_poll_id_ < UINT64_MAX - MAX_SAMPLE_SIZE;
}
/** §6.1 [v5.46]: a version 4 poll also encodes the candidate set when it isn't the whole advertised set.
 * Each of the two gets at least half of the message when both want more. A shorter prefix is still a
 * prefix. */
void SnowstormNode::Impl::add_candidates(Poll &poll) {
    constexpr std::uint64_t COLD_CANDIDATE_CELLS = 16;
    const auto &candidates = round_.candidates;
    poll.header.version = WIRE_VERSION_DIFFERENCES;
    poll.candidate_count = candidates.size();
    if (poll.candidate_count == poll.set_size) return;
    constexpr std::uint64_t total = (MAX_MESSAGE_BYTES - POLL_V4_HEADER_MAX) / CELL_BYTES;
    const std::uint64_t set_cells = poll.cells.size();
    const std::uint64_t wanted = next_candidate_shape_ && next_candidate_shape_->n != 0 ? next_candidate_shape_->n : COLD_CANDIDATE_CELLS;
    const auto length = std::clamp<std::uint64_t>(wanted, 1, std::min(limits_.max_cells, std::max(total / 2, total - std::min(total, set_cells))));
    if (set_cells > total - length) {
        poll.cells.resize(static_cast<std::size_t>(total - length));
        poll.n = poll.cells.size();
    }
    const auto cells = candidate_cells(candidates, {}, static_cast<std::size_t>(length), nullptr);
    poll.candidate_cells.assign(cells.begin(), cells.end());
}
void SnowstormNode::Impl::open_round() {
    pace_next_round_ = false;
    std::vector<PeerId> population;
    for (const auto &[peer, state] : peers_) {
        if (state.version != 0 && state.pollable) population.push_back(peer);
    }
    const auto d = static_cast<std::uint32_t>(population.size());
    // §8.1 [v5.44]: K of them from K up, every one below it.
    const auto k = polled_peers(d, config_.sample_size);
    const auto threshold = round_threshold(*table_, k);
    const auto n = k;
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
    rng_state_ = rng;
    // §8.6 [v5.44]: a run is scored at one number polled.
    if (runs_k_ != k) {
        bool had_run = root_run_length_ != 0;
        clear_root_run();
        for (auto &[id, item] : items_) {
            had_run = had_run || item.run_length != 0;
            item.run_side = detail::RunSide::none;
            item.run_length = 0;
            item.run_score = 0;
        }
        if (had_run) ++counters_.run_resets_polled_change;
        runs_k_ = k;
    }

    auto &round = round_;
    round.open = true;
    ++epoch_rounds_;
    ++rounds_opened_;
    round.population = d;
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
    round.sizing = {};
    round.candidate_sizing = {};
    round.retained.clear();
    round.progress.clear();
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
    round.set_size = round.advertised.size();

    // §6.8: the policy's shape, clamped by the caller's rule. No return to probing in an epoch.
    if (!next_shape_) next_shape_ = sizing_policy_->next_poll(RoundSizingSummary{}, round.set_size, limits_.max_cells);
    auto shape = *next_shape_;
    if (shape.mode == PollMode::probe || shape.n == 0) {
        if (prefix_cells_ != 0) shape = {PollMode::prefix, prefix_cells_};
        else shape = {PollMode::probe, 0};
    }
    Poll poll;
    poll.header = {tip_, epoch_, prefix_root_, 1};
    poll.root = round.root;
    poll.set_size = round.set_size;
    poll.mode = shape.mode;
    if (shape.mode == PollMode::prefix) {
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
    const auto framed = [](const Poll &message) {
        std::size_t size{};
        (void)serialized_size(message, size);
        Bytes bytes(size);
        std::size_t written{};
        (void)serialize(message, bytes, written);
        return bytes;
    };
    // One poll for each version among the peers drawn: the same set, and in version 4 its candidates too.
    Bytes frame_v3, frame_v4;
    for (const auto index : drawn) {
        const bool differences = peers_.find(population[index])->second.version == WIRE_VERSION_DIFFERENCES;
        auto &frame = differences ? frame_v4 : frame_v3;
        if (!frame.empty()) continue;
        if (!differences) { frame = framed(poll); continue; }
        Poll second = poll;
        add_candidates(second);
        frame = framed(second);
    }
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
        auto &frame = peers_.find(slot.peer)->second.version == WIRE_VERSION_DIFFERENCES ? frame_v4 : frame_v3;
        put_le(frame.data() + 74, slot.poll_id);
        std::copy(slot.nonce.begin(), slot.nonce.end(), frame.begin() + COMMON_HEADER_BYTES);
        out_.emplace_back(Send{slot.peer, frame});
        round.slots.push_back(slot);
    }
}
/** §§8.2-8.4. Terminal outcomes are staged so traversal order cannot pick a winner. */
void SnowstormNode::Impl::score_items(std::vector<TxKey> &seeds) {
    const auto k = round_.k;
    const auto a = round_.threshold;
    const auto top = round_max_run_length(*table_, k, RunScope::item_side);
    const auto bars = vote_thresholds(k, a);
    const auto floor = rules::plurality_floor(config_.conflict_plurality_floor, k, a);
    std::vector<std::pair<ShortId, detail::RunSide>> staged;
    for (const auto &record : round_.capture) {
        const auto found = items_.find(record.id);
        if (found == items_.end() || found->second.lifetime != record.lifetime) continue;
        auto &item = found->second;
        if (item.finality != Finality::none) continue;
        if (record.yes != 0 || record.no != 0) last_call_.round_votes_applied.push_back(record.id);
        const auto majority = rules::update_majority({item.count_in, item.count_out, item.preference}, record.yes, record.no, k, a, bars, item.in_conflict, floor);
        // §8.5: W reads a stored preference, and a conflict set its members' margins as well.
        if (majority.preference != item.preference ||
            ((item.in_conflict || holds_contested_role(record.id)) && (majority.count_in != item.count_in || majority.count_out != item.count_out))) {
            for (auto it = by_id_.lower_bound(record.id); it != by_id_.end() && it->first == record.id; ++it) seeds.push_back(it->second->key());
        }
        item.count_in = majority.count_in;
        item.count_out = majority.count_out;
        item.preference = majority.preference;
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
            item.run_score += round_score(*table_, k, support);
        }
        if (rules::final_gate(round_run_qualifies(*table_, k, RunScope::item_side, item.run_length, item.run_score), side)) staged.emplace_back(record.id, side);
    }
    for (const auto &[id, side] : staged) {
        // By key: FINAL-out erases a refused ID's member before the walk that reads these.
        for (auto it = by_id_.lower_bound(id); it != by_id_.end() && it->first == id; ++it) {
            seeds.push_back(it->second->key());
            // §8.5: its marks lift at this round end if it's contested.
            if (side == detail::RunSide::in) lift_candidates_.insert(it->second->key());
        }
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
/** §8.4. A Pending item ends with its record; an item with bodies retires them. */
void SnowstormNode::Impl::apply_final_out(ShortId id) {
    auto &item = items_.find(id)->second;
    item.finality = Finality::final_out;
    bool changed = false;
    // §8.4: FINAL-out ends a refused ID, and its member has no body to retire.
    if (const auto record = records_.find(id); record != records_.end() && record->second.refused) {
        drop_refused_member(id, changed);
        end_record(id, item.active_bodies == 0);
        if (items_.count(id) == 0 || item.active_bodies == 0) {
            if (changed) candidate_changed();
            return;
        }
    }
    if (item.active_bodies == 0) {
        end_record(id, true);
        return;
    }
    std::vector<BodyPtr> moved;
    const auto range = by_id_.equal_range(id);
    for (auto it = range.first; it != range.second; ++it) {
        if (it->second->cls == BodyClass::active) moved.push_back(it->second);
    }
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
        (void)sketch_.remove(id);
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
    free_vector(round_.progress);
    free_vector(round_.slots);
}
/** §8.7's one ordered step. */
void SnowstormNode::Impl::end_round(Time logical_end) {
    // 1. Arrival observations are now fixed.
    std::vector<detail::RetainedReply>{}.swap(round_.retained);
    counters_.replies_left_partial += static_cast<std::uint64_t>(std::count_if(round_.progress.begin(), round_.progress.end(), [&](const auto &reply) { return round_.slots[reply.slot].state == SlotState::unanswered; }));
    std::vector<detail::ReplyProgress>{}.swap(round_.progress);
    for (auto *kept : {&candidate_ranges_, &advertised_ranges_}) kept->expire();
    round_.open = false;
    scheduled_at_.reset();  // §8.7 step 8: this call always schedules what comes next.
    clear_cut_window();
    const auto changes_before = counters_.root_changes;
    // 2. Counters, preferences, runs and FINAL for captured live items. The sets are current except where a
    // change is still pending, and the walk below takes in the sets of the items whose votes moved W's inputs.
    const bool regional = !walk_stale_ && !detail::region_walk_disabled.load(std::memory_order_relaxed);
    // The regional refresh against the full one from the same state.
    const auto start = regional && walk_check() ? snapshot_walk() : nullptr;
    if (regional) refresh_sets_around({});
    else refresh_conflict_sets();
    if (start) detail::note_reference_check(full_refresh_state(*start) == walk_state());
    // Nothing since the last walk moved W, so the full walk leaves everything as it is.
    check_fixed_point();
    std::vector<TxKey> seeds;
    score_items(seeds);
    // §8.5 [v5.41]: the simulator's round-end replacement, after the tally and before W (sim 8750-8765).
    // The members that can take a role are the seeds, their direct rivals, as an incumbent's votes can be
    // what lets a rival take over, and the rivals of bodies erased since the last round end.
    {
        std::vector<BodyPtr> candidates = live_bodies(role_orphans_);
        role_orphans_.clear();
        for (const auto body : live_bodies(seeds)) {
            candidates.push_back(body);
            for (const auto rival : direct_rivals(body)) candidates.push_back(rival);
        }
        for (const auto body : replace_incumbents(std::move(candidates))) seeds.push_back(body->key());
        // Checked: no active body is left that could take a role, as after a round end over all of them.
        if (walk_check()) {
            std::vector<BodyPtr> held;
            detail::note_reference_check(std::none_of(bodies_.begin(), bodies_.end(), [&](const detail::BodyRec &body) { return takes_role(&body, held); }));
            // And no two direct rivals both hold it.
            detail::note_reference_check(std::none_of(bodies_.begin(), bodies_.end(), [&](const detail::BodyRec &body) {
                if (!body.incumbent) return false;
                const auto rivals = direct_rivals(&body);
                return std::any_of(rivals.begin(), rivals.end(), [](BodyPtr rival) { return rival->incumbent; });
            }));
        }
    }
    // 3. Anomalies are published inside the computation of the current W, after clocks advance.
    advance_conflict_clocks(logical_end, seeds);
    update_bucket_adoption(seeds);
    recompute_around(live_bodies(seeds), false);
    for (const auto &evictable : evictable_) out_.emplace_back(evictable);
    evictable_.clear();
    // 4. A changed W has already cleared the run. Otherwise score the round's root matches.
    const bool changed = counters_.root_changes != changes_before;
    std::uint32_t y{};
    if (!changed && round_.root == working_root()) y = round_.matches;
    const bool success = y >= round_.threshold;
    if (!changed) {
        if (success) {
            if (root_run_length_ < round_max_run_length(*table_, round_.k, RunScope::root)) {
                ++root_run_length_;
                root_run_score_ += round_score(*table_, round_.k, y);
            }
        } else {
            clear_root_run();
        }
    }
    if (!success) start_repair();
    // 5. Sizing and timing.
    std::uint32_t unanswered{};
    std::uint32_t abstained{};
    bool observed = false;
    for (const auto &slot : round_.slots) {
        if (slot.state == SlotState::unanswered) {
            ++unanswered;
            note_late_record(slot);
        }
        if (slot.state == SlotState::terminal &&
            (slot.cause == TerminalCause::abstain_behind_epoch || slot.cause == TerminalCause::abstain_prefix_mismatch ||
             slot.cause == TerminalCause::abstain_resource_limited || slot.cause == TerminalCause::abstain_tip_mismatch)) {
            ++abstained;
        }
        observed = observed || slot.observed;
    }
    {
        // §10, observation only.
        const auto n = std::min<std::size_t>(round_.k, MAX_POLLED_COUNTED);
        auto &by_result = success ? counters_.rounds_succeeded
            : unanswered != 0     ? counters_.rounds_failed_silent
            : abstained != 0      ? counters_.rounds_failed_abstained
                                  : counters_.rounds_failed_other;
        ++by_result[n];
    }
    next_shape_ = sizing_policy_->next_poll(round_.sizing, sketch_.size(), limits_.max_cells);
    next_candidate_shape_ = candidate_policy_->next_poll(round_.candidate_sizing, sketch_.size(), limits_.max_cells);
    memory_.has_previous = true;
    memory_.start = round_.start;
    memory_.duration = round_.duration;
    memory_.end = logical_end;
    memory_.no_observation = !observed;
    memory_.duration_valid = true;
    memory_.root_success = success;
    memory_.matches = y;
    memory_.unanswered = unanswered;
    if (round_.prefix_mismatches > round_.k - round_.threshold) ++counters_.prefix_isolated_rounds;
    // §7.5: waiting records retry at each round end.
    retry_waiting_records();
    // 6. Freeze, of W or else by adoption. Steps 7 and 8 are the timer computed when this call finishes.
    tally_adoption();
    const auto epoch_before = epoch_;
    evaluate_freeze();
    if (epoch_ == epoch_before && !adopt_batch()) {
        retry_adoption();
        send_adoption_proofs();
    }
    std::vector<detail::CaptureRecord>{}.swap(round_.capture);
    std::vector<ShortId>{}.swap(round_.advertised);
    std::vector<ShortId>{}.swap(round_.candidates);
}
void SnowstormNode::Impl::evaluate_freeze() {
    if (is_idle() || resync_pending_ || final_in_pending()) return;
    if (!round_run_qualifies(*table_, round_.k, RunScope::root, root_run_length_, root_run_score_)) return;
    freeze();
}
} // namespace snowstorm::v2
