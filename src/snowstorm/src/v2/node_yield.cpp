// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// §6.11 (v5.29, symmetric from v5.30): yielding to the network. A node in catch-up whose own FINAL-out,
// or FINAL-in on a rival, disagrees with a batch its peers froze drops that verdict, but only on a
// qualifying run of matches on the root the network froze, the evidence a freeze of that root needs.
// Everything here is read from the round machinery at three points: an ordinary catch-up round counts
// support, a trial polls the yield root, and the end of a trial scores the yield run and yields.
#include "node_impl.h"
#include "node_vote_rules.h"
#include <algorithm>
#include <deque>
#include <map>
#include <set>
namespace snowstorm::v2 {
using detail::Item;
namespace {
bool contains(const std::vector<ShortId> &sorted, ShortId id) { return std::binary_search(sorted.begin(), sorted.end(), id); }
} // namespace
/** §6.11 (v5.30): an ID whose tracked body, active, open or retired, directly conflicts with a live
 * FINAL-in body here. */
bool SnowstormNode::Impl::in_rival(ShortId id) const {
    const auto range = by_id_.equal_range(id);
    for (auto it = range.first; it != range.second; ++it) {
        const auto body = it->second;
        if (body->cls == BodyClass::frozen) continue;
        for (const auto &input : body->tx->spent_inputs()) {
            const auto spenders = spent_.equal_range(input);
            for (auto other = spenders.first; other != spenders.second; ++other) {
                const auto rival = other->second;
                if (rival == body || rival->id == id || rival->cls != BodyClass::active) continue;
                if (items_.find(rival->id)->second.finality == Finality::final_in) return true;
            }
        }
    }
    return false;
}
/** §6.11: the kinds a candidate can be: a FINAL-out item, retired or with no body, a marker, or an in-rival. */
bool SnowstormNode::Impl::yield_candidate_kind(ShortId id) const {
    if (final_out_markers_.count(id) != 0) return true;
    if (const auto item = items_.find(id); item != items_.end() && item->second.finality == Finality::final_out) return true;
    return in_rival(id);
}
/** §8.2: the counter cap the item has: the conflict cap while one of its bodies is in a conflict set. */
std::uint64_t SnowstormNode::Impl::item_cap(ShortId id) const {
    const auto range = by_id_.equal_range(id);
    for (auto it = range.first; it != range.second; ++it) {
        if (it->second->cls != BodyClass::frozen && it->second->in_conflict_set) return CONFLICT_COUNTER_CAP;
    }
    return VOTE_COUNTER_CAP;
}
/** §6.11: an ordinary catch-up round counts, for each ID that could be a candidate or a follower, the
 * decoded replies listing it. That's every FINAL-out item, marker and in-rival, every active item
 * stored OUT and not FINAL, and every ID with a body in U: tracked bodies are at most M and markers at
 * most P, so the watch list and its two counts hold at most M+P entries, released at round end (§12,
 * v5.31 C8). */
void SnowstormNode::Impl::watch_yield_support(detail::Round &round) const {
    auto &watch = round.yield_watch;
    watch.clear();
    for (const auto &[id, marker] : final_out_markers_) watch.push_back(id);
    for (const auto &[id, item] : items_) {
        if (item.finality == Finality::final_out || (item.active_bodies > 0 && item.finality == Finality::none && item.preference == Preference::out)) {
            watch.push_back(id);
        } else if (item.active_bodies > 0 && in_rival(id)) {
            watch.push_back(id);
        }
    }
    for (const auto &body : bodies_) {
        if (body.cls == BodyClass::open || (body.cls == BodyClass::retired && in_rival(body.id))) watch.push_back(body.id);
    }
    std::sort(watch.begin(), watch.end());
    watch.erase(std::unique(watch.begin(), watch.end()), watch.end());
    round.yield_support.assign(watch.size(), 0);
    round.yield_lister.assign(watch.size(), 0);
}
/** §6.11: one decoded reply of an ordinary catch-up round lists these IDs, ascending. Q42: for an ID
 * in A_cap that's its assertion, since an asserted member of A_cap is never a committed positive. */
void SnowstormNode::Impl::note_yield_support(PeerId peer, std::span<const ShortId> listed) {
    auto &round = round_;
    if (!round.cumulative || round.trial || round.yield_watch.empty()) return;
    auto at = listed.begin();
    for (std::size_t i = 0; i < round.yield_watch.size() && at != listed.end(); ++i) {
        at = std::lower_bound(at, listed.end(), round.yield_watch[i]);
        if (at == listed.end() || *at != round.yield_watch[i]) continue;
        if (round.yield_support[i]++ == 0 || peer < round.yield_lister[i]) round.yield_lister[i] = peer;
    }
}
/** §6.11, at the end of an ordinary catch-up round: the supported IDs and the candidates among them,
 * recomputed each such round and never accumulated. A candidate with no tracked body gets one yield
 * fetch per tip, from the lowest-numbered peer that listed it, charged to it as a claim. */
void SnowstormNode::Impl::settle_yield_candidates() {
    yield_supported_.clear();
    yield_candidates_.clear();
    const auto &round = round_;
    for (std::size_t i = 0; i < round.yield_watch.size(); ++i) {
        if (round.yield_support[i] < round.threshold) continue;
        const auto id = round.yield_watch[i];
        yield_supported_.push_back(id);
        if (!yield_candidate_kind(id)) continue;
        yield_candidates_.push_back(id);
        if (by_id_.count(id) != 0 || records_.count(id) != 0 || yield_fetched_.count(id) != 0) continue;
        const auto donor = round.yield_lister[i];
        if (over_quota(donor) || yield_fetched_.size() >= limits_.max_set_size + limits_.max_pending) continue;
        create_record(id, donor, false);
        const auto record = records_.find(id);
        if (record == records_.end()) continue;
        record->second.yield_fetch = true;
        yield_fetched_.insert(id);
        ++counters_.yield_fetches;
    }
}
/** §6.11: W_y, the W that §8.5 gives when each ready candidate is taken nonfinal and stored IN (a
 * FINAL-in candidate as it is), each follower stored IN and each unfrozen direct rival of a ready
 * candidate's body nonfinal and stored OUT, over their tracked bodies, a body in U included. Nothing
 * is changed: the rule is worked on taken states, with §8.5's own order, conflict step and closure.
 *
 * v5.31: a candidate is pinned, and left out, when a rival that W_y would take OUT is active and
 * stored IN and an earlier yield in this tip moved it IN (C1). A rival a yield moved IN that is now
 * stored OUT is left as it is (P1). Readiness is a fixpoint (C2): a candidate with no body in W_y is
 * dropped, with its followers and the rival moves only it needed, and W_y is computed again, so
 * after a yield §8.5 gives W_y. A candidate whose yield would add a direction past M+P is refused
 * (C4). Every temporary here holds at most M+P entries and is released at return (C8). */
bool SnowstormNode::Impl::plan_yield(YieldPlan &plan) {
    plan = {};
    if (yield_candidates_.empty()) return false;
    struct Taken {
        Preference preference{Preference::out};
        Finality finality{Finality::none};
        std::uint64_t count_in{}, count_out{};
    };
    const auto actual = [&](ShortId id) {
        Taken t;
        if (const auto item = items_.find(id); item != items_.end()) {
            t = {item->second.preference, item->second.finality, item->second.count_in, item->second.count_out};
        } else if (const auto marker = final_out_markers_.find(id); marker != final_out_markers_.end()) {
            t = {Preference::out, Finality::final_out, marker->second.count_in, marker->second.count_out};
        }
        return t;
    };
    const auto moved = [&](ShortId id, bool in) {
        const auto found = yield_moved_.find(id);
        return found != yield_moved_.end() && found->second == in;
    };
    const auto has_entry = [&](ShortId id) { return yield_moved_.count(id) != 0; };
    // Candidates a yield would move against an earlier yield's direction can't be moved IN (S1).
    std::vector<ShortId> candidates;
    for (const auto id : yield_candidates_) if (!moved(id, false)) candidates.push_back(id);
    // Each unfrozen direct rival of an unfrozen body of `id`, other than a candidate.
    const auto for_each_rival = [&](ShortId id, auto &&visit) {
        const auto range = by_id_.equal_range(id);
        for (auto it = range.first; it != range.second; ++it) {
            const auto body = it->second;
            if (body->cls == BodyClass::frozen) continue;
            for (const auto &input : body->tx->spent_inputs()) {
                const auto spenders = spent_.equal_range(input);
                for (auto other = spenders.first; other != spenders.second; ++other) {
                    const auto rival = other->second;
                    if (rival->id == id || rival->cls == BodyClass::frozen || contains(candidates, rival->id)) continue;
                    visit(rival);
                }
            }
        }
    };
    // C1: pinned candidates stay out of every pass.
    std::vector<ShortId> pool;
    for (const auto id : candidates) {
        bool pinned = false;
        for_each_rival(id, [&](BodyPtr rival) {
            pinned = pinned || (moved(rival->id, true) && rival->cls == BodyClass::active &&
                                items_.find(rival->id)->second.preference == Preference::in);
        });
        if (!pinned) pool.push_back(id);
    }
    // C4: the directions this tip's yields already hold.
    const auto cap_override = detail::yield_direction_cap.load(std::memory_order_relaxed);
    const std::size_t cap = cap_override != 0 ? cap_override : limits_.max_set_size + limits_.max_pending;
    std::size_t held_in{}, held_out{};
    for (const auto &[id, in] : yield_moved_) ++(in ? held_in : held_out);
    std::vector<ShortId> refused;
    std::set<ShortId> dropped_followers;
    std::map<ShortId, Taken> taken;
    std::set<BodyPtr> chosen, activated, kept;  // Candidates' and followers' bodies; those not active now; W_y.
    std::set<ShortId> followers, rivals, in_w_y;
    std::vector<ShortId> ready;
    const auto state = [&](ShortId id) {
        const auto found = taken.find(id);
        return found != taken.end() ? found->second : actual(id);
    };
    for (;;) {
        taken.clear();
        chosen.clear();
        activated.clear();
        kept.clear();
        followers.clear();
        rivals.clear();
        in_w_y.clear();
        ready.clear();
        std::size_t reserved_in = held_in, reserved_out = held_out;
        // Candidates in ascending order, each with the rivals it needs taken OUT. One whose new
        // directions don't fit is refused for this plan.
        std::vector<ShortId> needed;
        for (const auto id : pool) {
            needed.clear();
            for_each_rival(id, [&](BodyPtr rival) {
                // P1: a rival a yield moved IN, now stored OUT, is OUT by its own state.
                if (rival->cls != BodyClass::active || moved(rival->id, true) || rivals.count(rival->id) != 0) return;
                if (std::find(needed.begin(), needed.end(), rival->id) == needed.end()) needed.push_back(rival->id);
            });
            const auto candidate_state = actual(id);
            const std::size_t need_in = candidate_state.finality != Finality::final_in && !has_entry(id) ? 1 : 0;
            const auto need_out = static_cast<std::size_t>(std::count_if(needed.begin(), needed.end(), [&](ShortId r) { return !has_entry(r); }));
            if (reserved_in + need_in > cap || reserved_out + need_out > cap) {
                refused.push_back(id);
                continue;
            }
            reserved_in += need_in;
            reserved_out += need_out;
            ready.push_back(id);
            auto t = candidate_state;
            if (t.finality != Finality::final_in) {
                t.finality = Finality::none;
                t.preference = Preference::in;
                t.count_in = std::max(t.count_in, t.count_out + item_cap(id));
            }
            taken[id] = t;
            for (const auto rival : needed) {
                rivals.insert(rival);
                auto r = actual(rival);
                r.finality = Finality::none;
                r.preference = Preference::out;
                r.count_out = std::max(r.count_out, r.count_in + item_cap(rival));
                taken[rival] = r;
            }
        }
        std::deque<BodyPtr> frontier;
        for (const auto id : ready) {
            const auto range = by_id_.equal_range(id);
            for (auto it = range.first; it != range.second; ++it) {
                const auto body = it->second;
                if (body->cls == BodyClass::frozen) continue;
                chosen.insert(body);
                frontier.push_back(body);
                if (body->cls != BodyClass::active) activated.insert(body);
            }
        }
        // Followers (C6, P3): supported active items stored OUT and not FINAL spending a chosen body's
        // output, and supported bodies in U, whose other in-tip parents are each frozen, chosen, or in W
        // and not a rival taken OUT. Each newly chosen body's children are looked at again, so a child
        // is taken once all its parents are settled: topological order within the pass. A W parent
        // that this pass's W_y doesn't keep fails the closure, and the fixpoint drops that follower.
        const auto parents_settled = [&](BodyPtr body) {
            for (const auto &input : body->tx->spent_inputs()) {
                bool tracked = false, met = false;
                for (auto it = bodies_.lower_bound(TxKey{input.txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == input.txid && !met; ++it) {
                    tracked = true;
                    met = it->cls == BodyClass::frozen || chosen.count(&*it) != 0 || (it->in_w && rivals.count(it->id) == 0);
                }
                if (tracked && !met) return false;
            }
            return true;
        };
        while (!frontier.empty()) {
            const auto parent = frontier.front();
            frontier.pop_front();
            const auto txid = parent->tx->txid();
            for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
                const auto child = it->second;
                if (chosen.count(child) != 0 || child->cls == BodyClass::frozen || child->cls == BodyClass::retired) continue;
                const auto id = child->id;
                if (!contains(yield_supported_, id) || moved(id, false) || contains(candidates, id) || rivals.count(id) != 0 ||
                    dropped_followers.count(id) != 0) {
                    continue;
                }
                if (child->cls == BodyClass::active) {
                    const auto &item = items_.find(id)->second;
                    if (item.finality != Finality::none || item.preference != Preference::out) continue;
                }
                if (!parents_settled(child)) continue;
                const bool fresh = followers.count(id) == 0;
                if (fresh && !has_entry(id) && reserved_in + 1 > cap) continue;  // C4: no room for its direction.
                if (child->cls == BodyClass::active) {
                    const auto range = by_id_.equal_range(id);
                    for (auto b = range.first; b != range.second; ++b) {
                        if (b->second->cls != BodyClass::active || !chosen.insert(b->second).second) continue;
                        frontier.push_back(b->second);
                    }
                } else {
                    chosen.insert(child);
                    activated.insert(child);
                    frontier.push_back(child);
                }
                if (fresh) {
                    followers.insert(id);
                    if (!has_entry(id)) ++reserved_in;
                    auto t = actual(id);
                    t.preference = Preference::in;
                    t.count_in = std::max(t.count_in, t.count_out + item_cap(id));
                    taken[id] = t;
                }
            }
        }
        // §8.5 on the taken states.
        const auto active = [&](BodyPtr body) { return body->cls == BodyClass::active || activated.count(body) != 0; };
        std::map<BodyPtr, bool> set_retired;
        for (const auto &body : bodies_) {
            if (!body.in_conflict_set) continue;
            auto &retired = set_retired[conflict_root(&body)];
            retired = retired || (body.cls == BodyClass::retired && activated.count(&body) == 0);
        }
        const auto eligible = [&](BodyPtr body) { return !body->contested && !conflicts_frozen(body->tx->spent_inputs(), body); };
        const auto contributes = [&](BodyPtr body) {
            BodyPtr chosen_body = nullptr;
            std::uint32_t count{};
            const auto range = by_id_.equal_range(body->id);
            for (auto it = range.first; it != range.second; ++it) if (active(it->second)) ++count;
            if (count == 1) return true;
            const auto item = items_.find(body->id);
            const BodyPtr adopted = item != items_.end() ? item->second.adopted : nullptr;
            for (auto it = range.first; it != range.second; ++it) {
                const auto other = it->second;
                if (!active(other) || !eligible(other)) continue;
                if (other == adopted) { chosen_body = other; break; }
                if (chosen_body == nullptr || other->key() < chosen_body->key()) chosen_body = other;
            }
            return chosen_body == body;
        };
        std::vector<BodyPtr> stored_in;
        for (const auto &body : bodies_) {
            if (!active(&body) || body.contested || !contributes(&body)) continue;
            const bool retired = body.in_conflict_set && set_retired[conflict_root(&body)];
            if (state(body.id).preference == Preference::in || (body.in_conflict_set && !retired)) stored_in.push_back(&body);
        }
        std::sort(stored_in.begin(), stored_in.end(), [&](BodyPtr a, BodyPtr b) {
            const auto ta = state(a->id), tb = state(b->id);
            const bool fa = ta.finality == Finality::final_in, fb = tb.finality == Finality::final_in;
            if (fa != fb) return fa;
            const auto da = static_cast<__int128>(ta.count_in) - ta.count_out;
            const auto db = static_cast<__int128>(tb.count_in) - tb.count_out;
            if (da != db) return da > db;
            return a->key() < b->key();
        });
        for (const auto body : stored_in) {
            bool blocked = false;
            for (const auto &input : body->tx->spent_inputs()) {
                const auto range = spent_.equal_range(input);
                for (auto it = range.first; it != range.second && !blocked; ++it) {
                    const auto other = it->second;
                    blocked = other != body && (other->cls == BodyClass::frozen || kept.count(other) != 0 ||
                                                (active(other) && state(other->id).finality == Finality::final_in));
                }
                if (blocked) break;
            }
            if (!blocked) kept.insert(body);
        }
        const auto violates = [&](BodyPtr body) {
            for (const auto &input : body->tx->spent_inputs()) {
                bool tracked = false, met = false;
                for (auto it = bodies_.lower_bound(TxKey{input.txid, TxHash{}}); it != bodies_.end() && it->tx->txid() == input.txid && !met; ++it) {
                    tracked = true;
                    met = it->cls == BodyClass::frozen || kept.count(&*it) != 0;
                }
                if (tracked && !met) return true;
            }
            return false;
        };
        std::vector<BodyPtr> work(kept.begin(), kept.end());
        while (!work.empty()) {
            const auto body = work.back();
            work.pop_back();
            if (kept.count(body) == 0 || !violates(body)) continue;
            kept.erase(body);
            const auto txid = body->tx->txid();
            for (auto it = spent_.lower_bound(OutPointKey{txid, 0}); it != spent_.end() && it->first.txid == txid; ++it) {
                if (kept.count(it->second) != 0) work.push_back(it->second);
            }
        }
        for (const auto body : kept) in_w_y.insert(body->id);
        // C2: drop each candidate, and each follower, with no body in W_y, and compute again.
        std::vector<ShortId> next;
        for (const auto id : ready) if (in_w_y.count(id) != 0) next.push_back(id);
        bool dropped = next.size() != ready.size();
        for (const auto id : followers) {
            if (in_w_y.count(id) != 0) continue;
            dropped_followers.insert(id);
            dropped = true;
        }
        if (!dropped) break;
        pool.swap(next);
    }
    plan.refused = refused.size();
    if (ready.empty()) return false;
    // The plan: the root, the trial's proof set, and what a yield would change.
    std::vector<TxHandle> inserted, erased;
    for (const auto body : kept) {
        if (!body->in_w) inserted.push_back(body->tx);
    }
    for (const auto &body : bodies_) {
        if (body.in_w && kept.count(&body) == 0) erased.push_back(body.tx);
    }
    const auto key_less = [](const TxHandle &a, const TxHandle &b) { return TxKey{a->txid(), a->tx_hash()} < TxKey{b->txid(), b->tx_hash()}; };
    std::sort(inserted.begin(), inserted.end(), key_less);
    std::sort(erased.begin(), erased.end(), key_less);
    ensure_working_view();
    plan.root = inserted.empty() && erased.empty() ? working_root_ : commitment_->apply(working_view_, inserted, erased)->root();
    collect_frozen_ids(plan.ids);
    std::vector<ShortId> merged;
    std::set_union(plan.ids.begin(), plan.ids.end(), in_w_y.begin(), in_w_y.end(), std::back_inserter(merged));
    plan.ids.swap(merged);
    plan.ready = std::move(ready);
    plan.followers.assign(followers.begin(), followers.end());
    plan.rivals.assign(rivals.begin(), rivals.end());
    for (const auto body : activated) {
        if (contains(plan.ready, body->id) || (kept.count(body) != 0 && contains(plan.followers, body->id))) plan.activate.push_back(body);
    }
    // Actions come out in this order, so it must not depend on addresses (review B3).
    std::sort(plan.activate.begin(), plan.activate.end(), [](BodyPtr a, BodyPtr b) { return a->key() < b->key(); });
    return true;
}
/** §6.11: in catch-up, with no live root run and a yield root other than the working root, a round
 * polls the yield root. The round after a trial without success captures the working root. */
bool SnowstormNode::Impl::open_trial(detail::Round &round) {
    const bool after_failure = trial_failed_;
    trial_failed_ = false;
    // Review B8: W_y reads the conflict sets, contested flags and set roots that §8.5's walk leaves.
    // Events since the last walk can leave them stale, so a walk that's owed runs first, at the
    // refresh point recompute already has, and only then.
    if (catchup_ && !yield_candidates_.empty() && walk_stale_) recompute_candidate();
    YieldPlan plan;
    const bool planned = catchup_ && root_run_length_ == 0 && !after_failure && plan_yield(plan);
    // §12 (v5.31, C4): each round that plans a trial counts the candidates the direction cap refused.
    counters_.yield_moves_refused += plan.refused;
    // C1: with no ready candidate no trial opens, so pinned candidates can't hold the node in trials.
    if (!planned || plan.root == working_root()) {
        clear_yield_run();
        return false;
    }
    // A change to W_y clears the yield run, as §8.6 does the root run.
    if (yield_root_ != plan.root) {
        yield_run_length_ = 0;
        yield_run_score_ = 0;
    }
    yield_root_ = plan.root;
    round.trial = true;
    round.root = plan.root;
    round.candidates = std::move(plan.ids);
    for (auto &record : round.capture) record.candidate = contains(round.candidates, record.id);
    ++counters_.yield_trial_rounds;
    return true;
}
/** §8.7 step 4 for a trial: score its yield matches on the yield run, and yield when it qualifies. */
void SnowstormNode::Impl::end_trial(bool changed) {
    if (changed) {
        clear_yield_run();
        return;
    }
    const auto y = round_.matches;
    if (y < round_.threshold) {
        clear_yield_run();
        trial_failed_ = true;
        return;
    }
    if (yield_run_length_ < table_->max_run_length(round_.k, RunScope::root)) {
        ++yield_run_length_;
        yield_run_score_ += table_->score(round_.k, y);
    }
    if (!run_qualifies(*table_, round_.k, RunScope::root, yield_run_length_, yield_run_score_)) return;
    YieldPlan plan;
    // The run was scored for this root. If the round's votes moved W_y, it no longer counts.
    if (!plan_yield(plan) || plan.root != round_.root) {
        clear_yield_run();
        return;
    }
    apply_yield(plan);
}
/** §6.11: drop the ready candidates' FINAL-out or marker and their FINAL-in direct rivals' FINAL-in,
 * apply both counter rules, activate their bodies, withdraw names, and carry the yield run as the root
 * run when §8.5 then gives W_y. */
void SnowstormNode::Impl::apply_yield(const YieldPlan &plan) {
    const auto take_in = [&](ShortId id, Item &item) {
        if (item.finality == Finality::final_in) return;  // S2: kept, taken IN as it is.
        item.finality = Finality::none;
        item.preference = Preference::in;
        item.count_in = std::max(item.count_in, item.count_out + item_cap(id));
        item.run_side = detail::RunSide::none;
        item.run_length = 0;
        item.run_score = 0;
        yield_moved_[id] = true;
    };
    for (const auto id : plan.ready) {
        if (const auto marker = final_out_markers_.find(id); marker != final_out_markers_.end()) {
            // The marker's item becomes the delivered body's again, with its counters, and its slot returns.
            auto &item = fresh_item(id, Preference::in);
            item.count_in = marker->second.count_in;
            item.count_out = marker->second.count_out;
            if (marker->second.donor) {
                if (const auto peer = peers_.find(*marker->second.donor); peer != peers_.end() && peer->second.claims > 0) --peer->second.claims;
            }
            final_out_markers_.erase(marker);
        }
    }
    for (const auto body : plan.activate) {
        auto &item = fresh_item(body->id, Preference::in);
        if (body->cls == BodyClass::retired) {
            with_ref(body->id, [&] {
                body->cls = BodyClass::active;
                --retired_bodies_;
                ++active_bodies_;
                --item.retired_bodies;
                if (item.active_bodies++ == 0) advertise(body->id);
            });
            report_double_final(body, false);
        } else {
            make_active(body, Preference::in);
        }
        withdraw_evictable(body);
    }
    for (const auto id : plan.ready) take_in(id, items_.find(id)->second);
    for (const auto id : plan.followers) take_in(id, items_.find(id)->second);
    for (const auto id : plan.rivals) {
        auto &item = items_.find(id)->second;
        // v5.30: a FINAL-in rival's FINAL-in is dropped. It isn't named HeldEvictable.
        item.finality = Finality::none;
        item.preference = Preference::out;
        item.count_out = std::max(item.count_out, item.count_in + item_cap(id));
        item.run_side = detail::RunSide::none;
        item.run_length = 0;
        item.run_score = 0;
        yield_moved_[id] = false;
    }
    ++counters_.yields;
    walk_stale_ = true;
    recompute_candidate(true);
    const auto length = yield_run_length_;
    const auto score = yield_run_score_;
    clear_yield_run();
    yield_candidates_.clear();
    yield_supported_.clear();
    // The run was scored for exactly this root, so it becomes the root run (§8.6's exception).
    if (working_root() == plan.root) {
        root_run_length_ = length;
        root_run_score_ = score;
    }
}
/** §§6.11,1.3: a yielded body that was named HeldEvictable is withdrawn, once. */
void SnowstormNode::Impl::withdraw_evictable(BodyPtr body) {
    if (!body->named_evictable) return;
    body->named_evictable = false;
    out_.emplace_back(HeldEvictableWithdrawn{body->key(), body->incarnation});
}
void SnowstormNode::Impl::clear_yield_run() noexcept {
    yield_run_length_ = 0;
    yield_run_score_ = 0;
    yield_root_.reset();
}
/** A freeze, leaving catch-up or a tip: the candidates and the run end. */
void SnowstormNode::Impl::clear_yield_epoch() noexcept {
    clear_yield_run();
    yield_candidates_.clear();
    yield_supported_.clear();
    trial_failed_ = false;
}
} // namespace snowstorm::v2
