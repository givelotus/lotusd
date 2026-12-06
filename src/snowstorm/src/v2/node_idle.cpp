// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// The idle rules marked [SIM] in §§5.4 and 7.1, kept together because the simulation lane may
// change them: what an idle disclosure does, and the return step of a performed cut.
#include "node_impl.h"
#include "node_vote_rules.h"
namespace snowstorm::v2 {
/** §5.4 [D9]: a disclosure while idle affects cut timing, never content. */
void SnowstormNode::Impl::idle_disclosure() {
    ++counters_.idle_disclosures;
    if (config_.auto_cut) cut_due_ = true;
}
/** §5.4: U changed, so a cut is due, and it may pass an earlier empty cut in this round. */
void SnowstormNode::Impl::open_set_changed() {
    end_cut_pacing();
    cut_due_ = true;
    due_from_open_set_ = true;
}
/** §5.4 [D10]: at most one automatic idle cut between round ends, except that a cut which selected
 * nothing doesn't hold back one made due by U changing. The limit is off while no round opens
 * (§8.1: `rounds_may_open` closed). Rollover, tip and requested cuts neither count nor clear the window. */
bool SnowstormNode::Impl::cut_rate_allows() const noexcept {
    if (!round_window_cut_) return true;
    if (!gate_open()) return true;
    return round_window_cut_empty_ && due_from_open_set_;
}
void SnowstormNode::Impl::perform_automatic_cut() {
    const bool counted = gate_open();
    perform_cut();
    note_automatic_cut();
    if (!counted) return;
    round_window_cut_ = true;
    round_window_cut_empty_ = last_cut_selected_ == 0;
}
/** §5.4: compares what this cut selected with the previous automatic idle cut, by W's root. */
void SnowstormNode::Impl::note_automatic_cut() {
    if (last_cut_selected_ == 0) {
        end_cut_pacing();
        return;
    }
    const auto &root = working_root();
    if (repeated_cut_root_ && *repeated_cut_root_ == root) {
        pace_next_round_ = now_ - repeated_cut_start_ >= config_.repeat_cut_hold;
        return;
    }
    // The first cut of a new run of repeats starts the hold.
    pace_next_round_ = false;
    repeated_cut_root_ = root;
    repeated_cut_start_ = now_;
}
/** §5.4: a changed U, a freeze, a rollover, a tip or an empty automatic cut: a round then opens as
 * usual, and the hold starts again with the next cut. A disclosure and a requested cut don't come here. */
void SnowstormNode::Impl::end_cut_pacing() noexcept {
    pace_next_round_ = false;
    repeated_cut_root_.reset();
}
/** Contract review N1: the window clears at every round end and at tip reset. */
void SnowstormNode::Impl::clear_cut_window() noexcept {
    round_window_cut_ = false;
    round_window_cut_empty_ = false;
}
/** §1.3: a body that was named HeldEvictable is withdrawn, once. */
void SnowstormNode::Impl::withdraw_evictable(BodyPtr body) {
    if (!body->named_evictable) return;
    body->named_evictable = false;
    out_.emplace_back(HeldEvictableWithdrawn{body->key(), body->incarnation});
}
/** §§5.4,5.5 (v5.32): every named body whose item a cut or rollover discards is withdrawn, in U,
 * active or retired, so the host returns its moved room as at a drop. The tracked table is in key
 * order, so the withdrawals are too. A body staying in W keeps its item, and none is named. */
void SnowstormNode::Impl::withdraw_discarded_names() {
    for (const auto &body : bodies_) {
        if (body.cls != BodyClass::frozen && !body.in_w) withdraw_evictable(&body);
    }
}
/** §5.4 [D10]: every performed cut first returns active and retired bodies to U and discards
 * item state. Refused IDs end and other records go dormant. W is empty here, so no root run is lost. */
void SnowstormNode::Impl::return_step() {
    // §8.3 [v5.44]: a cut ends the adoption run, as it ends the root run.
    adoption_run_ = {};
    withdraw_discarded_names();
    invalidate_reference();
    clear_repairs();
    end_refused_records(false);
    for (auto it = records_.begin(); it != records_.end();) {
        const auto id = it->first;
        const bool waiting = it->second.state == RecordState::final_in_waiting;
        ++it;
        if (waiting) end_record(id, false);
    }
    // Retained replies stay invariant under the net Ref change of §6.7.
    std::vector<ShortId> reference;
    if (!round_.retained.empty()) collect_reference(reference);
    for (auto &[id, record] : records_) {
        // A record that retried and now awaits admission keeps that state's own limit (§7.5).
        if (record.waited && record.state != RecordState::awaiting_admission) clear_deadline(id, record);
        record.waited = false;
        record.recovery_epoch = 0;
    }
    walk_stale_ = true;
    for (auto &body : bodies_) {
        if (body.cls == BodyClass::active) { --active_bodies_; }
        else if (body.cls == BodyClass::retired) { --retired_bodies_; }
        else continue;
        body.cls = BodyClass::open;
        body.in_w = false;
        // §5.4 [v5.41]: pending the owner's choice of (C) or (A), a returned body loses incumbency with its item.
        body.incumbent = false;
        body.blocked_conflict = false;
        body.blocked_dependency = false;
        ++open_bodies_;
    }
    w_bodies_ = 0;
    candidate_ids_ = 0;
    items_.clear();
    clear_sketch();
    clear_root_run();
    for (const auto id : reference) ref_delta(id, Sign::negative);
}
} // namespace snowstorm::v2
