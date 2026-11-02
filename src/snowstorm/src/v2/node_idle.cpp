// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// The idle rules marked [SIM] in §§5.4 and 7.1, kept together because the simulation lane may
// change them: what an idle disclosure does, and the return step of a performed cut.
#include "node_impl.h"
namespace snowstorm::v2 {
/** §5.4 [D9]: a disclosure while idle affects cut timing, never content. */
void SnowstormNode::Impl::idle_disclosure() {
    ++counters_.idle_disclosures;
    if (config_.auto_cut) cut_due_ = true;
}
/** §5.4 [D10]: every performed cut first returns active and retired bodies to U and discards
 * item state. Records go dormant. W is empty here, so no root run is lost. */
void SnowstormNode::Impl::return_step() {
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
        if (record.waited) clear_deadline(id, record);
        record.waited = false;
        record.recovery_epoch = 0;
    }
    for (auto &body : bodies_) {
        if (body.cls == BodyClass::active) { --active_bodies_; }
        else if (body.cls == BodyClass::retired) { --retired_bodies_; }
        else continue;
        body.cls = BodyClass::open;
        body.in_w = false;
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
