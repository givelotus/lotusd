// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "vote_model.h"
#include <algorithm>
#include <limits>

namespace snowstorm_v2_oracle::vote {
IdSet Captured::all() const {
    IdSet out = a_cap;
    out.insert(pending.begin(), pending.end());
    return out;
}
Votes votes_for_match(const Captured &capture) {
    Votes out;
    for (const u64 id : capture.all()) out[id] = capture.candidates.contains(id) ? Vote::yes : Vote::no;
    return out;
}
Votes votes_for_asserted(const Captured &capture, const IdSet &asserted) {
    Votes out;
    for (const u64 id : capture.all()) out[id] = asserted.contains(id) ? Vote::yes : Vote::no;
    return out;
}
Votes votes_for_diff(const Captured &capture, std::span<const u64> wanted, std::span<const u64> missing,
                     std::span<const u64> exclusions) {
    const auto b = capture::basis(capture.a_cap, wanted, missing);
    IdSet asserted(b.begin(), b.end());
    for (const u64 id : exclusions) asserted.erase(id);
    return votes_for_asserted(capture, asserted);
}
std::optional<Votes> votes_for_full_reply(const Captured &capture, const IdSet &ref, const IdSet &positives,
                                          const IdSet &negatives, std::span<const u64> exclusions, u64 set_size) {
    IdSet s = ref;
    s.insert(positives.begin(), positives.end());
    for (const u64 id : negatives) s.erase(id);
    if (s.size() != set_size) return std::nullopt;
    for (const u64 id : exclusions) {
        if (s.erase(id) == 0) return std::nullopt;
    }
    return votes_for_asserted(capture, s);
}
Votes votes_for_partial_reply(const Captured &capture, const IdSet &positives, const IdSet &negatives,
                              std::span<const u64> exclusions) {
    const IdSet excluded(exclusions.begin(), exclusions.end());
    Votes out;
    for (const u64 id : capture.all()) {
        if (excluded.contains(id) || negatives.contains(id)) out[id] = Vote::no;
        else if (positives.contains(id)) out[id] = Vote::yes;
        else out[id] = Vote::abstain;
    }
    return out;
}
void ItemState::clear_run() {
    if (final_side != Side::none) return;
    run_side = Side::none;
    run_length = 0;
    run_score = 0;
}
Thresholds thresholds(u32 k, u32 a) {
    return {k <= 8 ? a : a + 1, k / 2 + 1, std::max(a, (5 * k + 5) / 6)};
}
u32 default_contested_bound(u32 k, const RunLaw &root) {
    const auto rounds_at = [&](u32 y) -> std::optional<u64> {
        if (y < root.a) return std::nullopt;
        for (u64 r = 1; r <= root.run_max; ++r) {
            if (root.qualifies(r, r * root.score(y))) return r;
        }
        return std::nullopt;
    };
    auto length = rounds_at(k - k / 5);
    if (!length) length = rounds_at(k);
    return length ? std::max<u32>(30, static_cast<u32>(*length) + 18) : 0;
}
void ItemState::update_counters(u32 k, u32 yes, u32 no, u32 a, RoundContext context) {
    // §8.2 D19: the skip leaves what an ignored round leaves, and only where neither side reached a.
    if (context.coin_skips && yes < a && no < a) return;
    enum class Count { none, in, out } count = Count::none;
    if (context.in_conflict_set) {
        if (2 * u64{yes} > k) count = Count::in;
        else if (2 * u64{no} > k) count = Count::out;
        // §8.2's plurality floor: zero selects K-floor(K/5), and a lower value is raised to a. With y=n no move.
        else if (u64{yes} + no >= (context.plurality_floor == 0 ? k - k / 5 : std::max(context.plurality_floor, a))) {
            if (yes > no) count = Count::in;
            else if (no > yes) count = Count::out;
        }
    } else if (u64{yes} + no >= a) {
        const auto t = thresholds(k, a);
        count = yes >= (stored_in ? t.t_in : t.t_out) ? Count::in : Count::out;
    }
    if (count == Count::in) ++count_in;
    if (count == Count::out) ++count_out;
    // Only an update caps, so a difference above a new cap is clamped at the next update (§8.2).
    if (count != Count::none) {
        const u64 cap = context.in_conflict_set ? CONFLICT_COUNTER_CAP : COUNTER_CAP;
        if (count_in > count_out + cap) count_out = count_in - cap;
        if (count_out > count_in + cap) count_in = count_out - cap;
    }
    if (count_in > count_out) stored_in = true;
    else if (count_out > count_in) stored_in = false;
}
void ItemState::round(u32 k, u32 yes, u32 no, const RunLaw &law, RoundContext context) {
    if (final_side != Side::none) return; // §8.4: immutable, no further updates.
    update_counters(k, yes, no, law.a, context);
    // §8.3: IN at the gate, OUT and the root at a. Below the gate is a round without success.
    const Side success = yes >= thresholds(k, law.a).gate ? Side::in : no >= law.a ? Side::out : Side::none;
    if (success == Side::none) {
        clear_run();
        return;
    }
    const u32 support = success == Side::in ? yes : no;
    if (run_side != success) {
        run_side = success;
        run_length = 0;
        run_score = 0;
    }
    if (run_length < law.run_max) {
        ++run_length;
        run_score += law.score(support);
    }
    if (law.qualifies(run_length, run_score)) {
        final_side = success;
        if (success == Side::in) stored_in = true; // §8.4: the counters keep their values.
    }
}
void RootRun::round(u32 matches, const RunLaw &law) {
    if (matches < law.a) {
        clear();
        return;
    }
    if (length < law.run_max) {
        ++length;
        score += law.score(matches);
    }
}
bool RootRun::qualifies(const RunLaw &law) const { return law.qualifies(length, score); }
void RootRun::clear() {
    length = 0;
    score = 0;
}
void Latch::reset() {
    k = 0;
    relatch = false;
}
void Latch::idle_cut() { relatch = true; }
bool Latch::at_round_start(u32 d) {
    if (d < 7) return false; // §8.1: D<7 opens no round, so nothing latches.
    if (k == 0) {
        k = std::min(d, sample_size);
        relatch = false;
        return false;
    }
    if (relatch) {
        // §8.1, v5.28: the kept runs were counted under the old K, so any change clears them.
        relatch = false;
        const u32 next = std::min(d, sample_size);
        const bool changed = next != k;
        k = next;
        return changed;
    }
    if (d >= k) return false;
    k = d;
    return true;
}
std::int64_t normal_duration(std::vector<std::int64_t> estimates, u32 threshold, u32 factor, std::int64_t cap) {
    std::sort(estimates.begin(), estimates.end());
    const std::int64_t t = estimates.at(threshold - 1);
    // Saturating: an overflowing product is above any cap.
    const std::int64_t product = t > std::numeric_limits<std::int64_t>::max() / factor ? std::numeric_limits<std::int64_t>::max() : t * factor;
    return std::min(cap, std::max<std::int64_t>(1, product));
}
std::int64_t next_duration(std::int64_t previous, std::int64_t normal, bool root_success, u32 matches, u32 unanswered,
                           u32 threshold, std::int64_t cap) {
    const bool grow = !root_success && u64{matches} + unanswered >= threshold;
    if (grow) return previous > cap / 2 ? cap : std::min(cap, previous * 2);
    return std::max(normal, previous / 2);
}
std::vector<std::int64_t> impute(const std::vector<std::optional<std::int64_t>> &measured, const std::vector<std::int64_t> &rtt) {
    std::vector<std::int64_t> known;
    for (const auto &m : measured) {
        if (m) known.push_back(*m);
    }
    std::sort(known.begin(), known.end());
    std::vector<std::int64_t> out(measured.size());
    for (std::size_t i = 0; i < measured.size(); ++i) {
        out[i] = measured[i] ? *measured[i] : known.empty() ? rtt.at(i) : known[known.size() / 2];
    }
    return out;
}
std::int64_t next_round_start(std::int64_t start, std::int64_t duration, std::int64_t ended, bool any_observation,
                              bool idle, std::int64_t idle_interval, std::int64_t catchup_interval) {
    std::int64_t at = ended;
    if (!any_observation) at = std::max(at, start + duration);
    if (idle) at = std::max(at, start + idle_interval);
    if (catchup_interval != 0) at = std::max(at, start + catchup_interval);
    return at;
}
namespace yield {
std::set<u64> candidates(const std::vector<std::set<u64>> &decoded_listings, u32 a, const std::set<u64> &eligible) {
    std::map<u64, u32> support;
    for (const auto &listing : decoded_listings) {
        for (const auto id : listing) {
            if (eligible.contains(id)) ++support[id];
        }
    }
    std::set<u64> out;
    for (const auto &[id, count] : support) {
        if (count >= a) out.insert(id);
    }
    return out;
}
bool trial_round(bool in_catchup, bool live_root_run, bool any_ready, bool yield_root_differs, bool previous_was_failed_trial) {
    return in_catchup && !live_root_run && any_ready && yield_root_differs && !previous_was_failed_trial;
}
void take_in(ItemState &item, u64 cap, bool keep_final_in) {
    if (keep_final_in && item.final_side == Side::in) return;
    item.final_side = Side::none; // Nonfinal first, since clear_run keeps a FINAL item's run.
    item.stored_in = true;
    item.count_in = item.count_out + cap;
    item.clear_run();
}
void take_out(ItemState &item, u64 cap) {
    item.final_side = Side::none;
    item.stored_in = false;
    item.count_out = item.count_in + cap;
    item.clear_run();
}
bool Directions::allows(u64 id, Direction direction) const {
    const auto it = moved.find(id);
    return it == moved.end() || it->second == direction;
}
} // namespace yield
} // namespace snowstorm_v2_oracle::vote
