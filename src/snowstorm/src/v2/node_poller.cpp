// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Poller: reply correlation, validation and votes (§§6.5, 6.6), fallback decoding and rescue
// (§6.7). Every vote comes from bytes on the wire. A terminal slot casts no vote and leaves K
// alone. The received cells are immutable: the engine peels a residual it derives from them.
#include "node_vote_rules.h"
#include "../difference_floor.h"
#include <algorithm>
#include <iterator>
#include <utility>
namespace snowstorm::v2 {
using detail::CaptureRecord;
using detail::ids_in;
using detail::Slot;

void SnowstormNode::Impl::resolve_terminal(Slot &slot, TerminalCause cause) {
    slot.state = SlotState::terminal;
    slot.cause = cause;
}
/** §6.9: an unanswered slot becomes its peer's late record, unless a younger record stands. */
void SnowstormNode::Impl::note_late_record(const Slot &slot) {
    const auto peer = peer_timing_.find(slot.peer);
    if (peer == peer_timing_.end()) return;
    auto &state = peer->second;
    if (state.late_poll_id != 0 && now_ - state.late_sent < config_.max_round_duration) return;
    state.late_poll_id = slot.poll_id;
    state.late_sent = slot.sent;
}
void SnowstormNode::Impl::vote(CaptureRecord &record, Slot &slot, rules::ItemVote vote) {
    if (vote == rules::ItemVote::abstain) return;
    if (vote == rules::ItemVote::yes) ++record.yes; else ++record.no;
    slot.observed = true;
}
PeelResult SnowstormNode::Impl::run_peeler(std::span<const ShortId> reference, std::span<const IndexedCell> residual, std::uint64_t claim_limit) {
    PeelResult result;
    // §12 (v5.28, Q40): reserve about two claims per cell plus 16, honest decodes giving about 1.37
    // items a cell, and grow on demand up to the limit. The whole limit is within §12's bounds, so
    // growth never stops a peel for a budget. The engine can't allocate during a run, so a run that
    // fills a reservation below the limit is discarded and the peel runs again from the start with
    // the whole limit (v5.31, C3): at most two attempts, so a hostile poll can't force more. A peel
    // is deterministic in its inputs and the reservation only bounds storage, so the rerun gives
    // what a full reservation would: the same result, claims and order.
    const auto limit = static_cast<std::size_t>(std::min<std::uint64_t>(claim_limit, SIZE_MAX / 4));
    const auto mode = detail::claim_reservation_mode.load(std::memory_order_relaxed);
    std::size_t wanted = mode == 1 ? limit : mode == 2 ? 1 : std::min<std::size_t>(limit, 2 * residual.size() + 16);
    for (;;) {
        const auto current = peeler_.storage();
        PeelerCapacity needed;
        needed.max_symbols = std::max<std::size_t>(current.max_symbols, residual.size());
        needed.max_claims = std::max<std::size_t>(current.max_claims, wanted);
        // A positive claim joins the engine's working reference until the attempt ends.
        needed.max_reference_items = std::max<std::size_t>(current.max_reference_items, reference.size() + needed.max_claims);
        needed.max_symbol_index = limits_.max_symbol_index;
        try {
            peeler_.reserve_storage(needed);
            peel_items_.resize(needed.max_claims);
            peel_audits_.resize(needed.max_claims);
        } catch (const std::bad_alloc &) {
            result = {};
            result.error = Error::capacity;
            return result;
        }
        result = {};
        result.error = peeler_.reset(reference);
        if (result.error == Error::ok) result.error = peeler_.append_residual(residual);
        if (result.error != Error::ok) return result;
        peel_count_ = 0;
        peel_limit_ = claim_limit;
        peel_limit_hit_ = false;
        DecodePolicy policy;
        policy.context = this;
        policy.accept = [](void *context, const DecodeResult &decoded) noexcept -> Error {
            auto &self = *static_cast<Impl *>(context);
            if (decoded.size > self.peel_limit_ - self.peel_count_) {
                self.peel_limit_hit_ = true;
                return Error::capacity;
            }
            self.peel_count_ += decoded.size;
            return Error::ok;
        };
        result = peeler_.run(peel_items_, peel_audits_, policy);
        const auto reserved = peeler_.storage().max_claims;
        // The engine checks its storage before the policy, so a capacity stop with the limit unhit and
        // storage below the limit was the reservation's, not the peel's.
        if (result.error != Error::capacity || peel_limit_hit_ || reserved >= limit) break;
        detail::claim_reservation_regrowths.fetch_add(1, std::memory_order_relaxed);
        wanted = limit;
    }
    // §12: a peel over its claim limit commits nothing. A partial list would let a peer pick which
    // claims this node acts on, and the retained residual can still resolve when Ref changes.
    if (result.error == Error::capacity) {
        result.item_count = 0;
        result.audit_count = 0;
    }
    return result;
}
void SnowstormNode::Impl::commit_decodes(const PeelResult &result, PeerId peer, bool inbound) {
    for (std::size_t i = 0; i < result.audit_count; ++i) last_call_.decodes.push_back({peer, inbound, peel_audits_[i]});
}
void SnowstormNode::Impl::drop_retained(std::size_t slot) {
    auto &retained = round_.retained;
    retained.erase(std::remove_if(retained.begin(), retained.end(), [&](const auto &r) { return r.slot == slot; }), retained.end());
}
/** §6.5: only a correlated frame is parsed. */
void SnowstormNode::Impl::handle_reply(PeerId peer, detail::PeerState &state, const Correlation &correlation, ByteSpan bytes) {
    std::size_t slot_index = round_.slots.size();
    if (round_.open) {
        for (std::size_t i = 0; i < round_.slots.size(); ++i) {
            if (round_.slots[i].peer == peer && round_.slots[i].poll_id == correlation.poll_id) { slot_index = i; break; }
        }
    }
    if (slot_index == round_.slots.size()) {
        // §8.3 [v5.44]: a proof poll's answer is correlated apart from the round's slots.
        if (handle_adoption_proof(peer, correlation, bytes)) return;
        // §6.9: only after no current slot matched. Reads the fixed bytes only, and casts no vote.
        auto &timing = peer_timing_.find(peer)->second;
        if (correlation.kind != Kind::reply_abstain && timing.late_poll_id != 0 && correlation.poll_id == timing.late_poll_id) {
            state.estimate = std::max<Time>(1, now_ - timing.late_sent);
            timing.late_poll_id = 0;
            ++counters_.late_replies;
            return;
        }
        if (correlation.kind == Kind::reply_abstain && abort_repair_on_abstain(peer, correlation.poll_id)) return;
        ++counters_.stale_replies;
        return;
    }
    auto &slot = round_.slots[slot_index];
    if (slot.state != SlotState::unanswered) {
        ++counters_.duplicate_replies;
        return;
    }
    const auto measure = [&] { state.estimate = std::max<Time>(1, now_ - slot.sent); };
    const auto parsed = parse(bytes);
    if (parsed.error != ParseError::ok) {
        measure();
        resolve_terminal(slot, TerminalCause::malformed);
        switch (parsed.error) {
        case ParseError::resource_limit: break;  // Not the sender's fault.
        case ParseError::count_overflow: misbehaved(peer, Misbehavior::count_overflow); break;
        case ParseError::oversize: misbehaved(peer, Misbehavior::oversize_or_limit); break;
        default: misbehaved(peer, Misbehavior::malformed_message); break;
        }
        return;
    }
    const auto header_of = [](const auto &message) -> const Header & { return message.header; };
    const auto &header = std::visit(header_of, *parsed.message);
    if (header.version != state.version || header.tip_context != tip_ || header.epoch != round_.epoch || header.prefix_root != round_.prefix_root || header.poll_id != slot.poll_id) {
        measure();
        resolve_terminal(slot, TerminalCause::header_mismatch);
        misbehaved(peer, Misbehavior::inconsistent_reply);
        return;
    }
    if (const auto *abstain = std::get_if<ReplyAbstain>(&*parsed.message)) {
        // An abstention does not measure transfer of a reply (§6.9).
        switch (abstain->reason) {
        case AbstainReason::behind_epoch: resolve_terminal(slot, TerminalCause::abstain_behind_epoch); break;
        case AbstainReason::prefix_mismatch:
            resolve_terminal(slot, TerminalCause::abstain_prefix_mismatch);
            ++round_.prefix_mismatches;
            break;
        case AbstainReason::resource_limited: resolve_terminal(slot, TerminalCause::abstain_resource_limited); break;
        case AbstainReason::tip_mismatch: resolve_terminal(slot, TerminalCause::abstain_tip_mismatch); break;
        }
        return;
    }
    measure();
    if (const auto *match = std::get_if<ReplyMatch>(&*parsed.message)) {
        handle_match(slot, *match);
    } else if (const auto *diff = std::get_if<ReplyDiff>(&*parsed.message)) {
        handle_diff(slot, *diff);
    } else if (const auto *reply = std::get_if<Reply>(&*parsed.message)) {
        handle_fallback(slot_index, *reply);
    } else if (const auto *set = std::get_if<SetReply>(&*parsed.message)) {
        handle_set_reply(slot_index, *set);
    } else {
        // peek_correlation never reports a POLL; kept total in case of a kind byte mismatch.
        resolve_terminal(slot, TerminalCause::malformed);
        misbehaved(peer, Misbehavior::malformed_message);
    }
}
void SnowstormNode::Impl::handle_match(Slot &slot, const ReplyMatch &reply) {
    if (reply.proof != candidate_proof(slot.nonce, round_.candidates)) {
        resolve_terminal(slot, TerminalCause::invalid_proof);
        misbehaved(slot.peer, Misbehavior::inconsistent_reply);
        return;
    }
    slot.state = SlotState::voted;
    slot.root_match = true;
    slot.observed = true;
    ++round_.matches;
    for (auto &record : round_.capture) vote(record, slot, rules::match_vote(record.candidate));
    ++round_.sizing.match_or_diff_replies;
    sizing_policy_->record(DecodedObservation{0, 0});
    candidate_policy_->record(DecodedObservation{0, 0});
}
/** §§6.6, 6.7 [v5.46]: one section of a version 4 reply, against the set the poll encoded for a difference
 * and against `reference` for a sketch. `mine` is the reference's encoding and `residual` what is left
 * for a sketch that doesn't decode whole. False means the slot is over: the section can't be true. */
bool SnowstormNode::Impl::read_section(const SetSection &section, const Nonce &nonce, std::span<const ShortId> polled, std::span<const ShortId> reference,
                                       std::span<const Cell> mine, Slot &slot, detail::SectionView &view, std::vector<IndexedCell> &residual, bool commit) {
    const auto held = [&](ShortId id) { return std::binary_search(polled.begin(), polled.end(), id); };
    if (section.form == SectionForm::list) {
        view.complete = true;
        view.plus = section.added;
        return true;
    }
    if (section.form == SectionForm::difference) {
        view.complete = true;
        view.reference = polled;
        view.plus = section.added;
        view.minus = section.removed;
        const auto expected = static_cast<unsigned __int128>(polled.size()) + view.plus.size() - view.minus.size();
        if (view.minus.size() > polled.size() || expected != section.size ||
            !std::all_of(view.minus.begin(), view.minus.end(), held) || std::any_of(view.plus.begin(), view.plus.end(), held)) {
            resolve_terminal(slot, TerminalCause::diff_mismatch);
            return false;
        }
        if ((basis_check(nonce, polled) ^ basis_check(nonce, view.plus) ^ basis_check(nonce, view.minus)) != section.check) {
            resolve_terminal(slot, TerminalCause::basis_check_mismatch);
            return false;
        }
        return true;
    }
    view.reference = reference;
    view.cells = section.cells.size();
    residual.resize(section.cells.size());
    bool contradiction = false;
    for (std::size_t i = 0; i < residual.size(); ++i) {
        residual[i] = {i, section.cells[i]};
        if (cell_subtract(residual[i].cell, mine[i]) != Error::ok) contradiction = true;
    }
    PeelResult peeled;
    if (!contradiction) {
        peeled = run_peeler(reference, residual, limits_.max_outbound_claims);
        contradiction = peeled.error != Error::ok && peeled.error != Error::capacity;
    }
    if (contradiction) {
        ++counters_.peel_contradictions;
        resolve_terminal(slot, TerminalCause::inconsistent_reply);
        return false;
    }
    for (std::size_t i = 0; i < peeled.item_count; ++i) (peel_items_[i].sign == Sign::positive ? view.plus : view.minus).push_back(peel_items_[i].item);
    std::sort(view.plus.begin(), view.plus.end());
    std::sort(view.minus.begin(), view.minus.end());
    if (commit) commit_decodes(peeled, slot.peer, false);
    view.complete = peeled.done;
    if (peeled.done && static_cast<unsigned __int128>(reference.size()) + view.plus.size() - view.minus.size() != section.size) {
        ++counters_.reconstruction_mismatches;
        resolve_terminal(slot, TerminalCause::reconstruction_mismatch);
        return false;
    }
    if (!peeled.done) {
        const auto floor = snowstorm::detail::honest_difference_floor(peeled.item_count, std::max<std::uint64_t>(peeled.stuck, 1), Error::ok);
        view.floor = floor ? floor->at_least : 0;
    }
    return true;
}
/** §6.6 [v5.46]: YES for an ID in the sender's candidate set and NO for any other, as for a version 3
 * reply. The candidates settle that alone, so a set too different to decode costs no vote. An ID that
 * the candidates leave in doubt draws NO when it is known to be missing from the set, or else abstains.
 *
 * [v5.47] A message speaks for its own range of IDs, and settles that range when it comes: a reply of
 * several is never put together. Until its ranges cover every ID the slot stays unanswered, so the round
 * waits for the rest, at most to its deadline, and what came counts. An item in a range that didn't come
 * abstains, and none draws two votes, since a message about IDs already read is a duplicate. */
void SnowstormNode::Impl::handle_set_reply(std::size_t slot_index, const SetReply &reply) {
    using Known = detail::SectionWalk::Known;
    auto &slot = round_.slots[slot_index];
    const auto range = id_range(reply.split, reply.part);
    auto progress = std::find_if(round_.progress.begin(), round_.progress.end(), [&](const auto &p) { return p.slot == slot_index; });
    if (reply.root_vote == round_.root || (progress != round_.progress.end() && reply.root_vote != progress->root_vote)) {
        resolve_terminal(slot, TerminalCause::inconsistent_reply);
        misbehaved(slot.peer, Misbehavior::inconsistent_reply);
        return;
    }
    if (progress == round_.progress.end()) {
        progress = round_.progress.emplace(round_.progress.end());
        progress->slot = slot_index;
        progress->root_vote = slot.root_vote = reply.root_vote;
    }
    const auto after = progress->ranges.lower_bound(range.first);
    if ((after != progress->ranges.end() && after->first <= range.last) || (after != progress->ranges.begin() && std::prev(after)->second >= range.first)) {
        ++counters_.duplicate_replies;
        return;
    }
    // A list isn't a claim: as in version 3, one longer than Ref plus every claim could never be valid.
    const auto over = [&](const SetSection &section) {
        const auto most = section.form == SectionForm::list ? limits_.max_set_size + limits_.max_outbound_claims : limits_.max_outbound_claims;
        return section.cells.size() > limits_.max_cells || section.added.size() + section.removed.size() > most;
    };
    if (reply.set.size > MAX_SET_SIZE || over(reply.set) || over(reply.candidates)) {
        resolve_terminal(slot, TerminalCause::over_limit);
        return;
    }
    const auto donor = slot.peer;
    const bool sketched = reply.set.form == SectionForm::sketch;
    const bool same = reply.candidates.form == SectionForm::same;
    if (sketched && !std::exchange(progress->sketched, true)) ++round_.sizing.fallback_replies;
    if (reply.candidates.form == SectionForm::sketch && !std::exchange(progress->candidates_sketched, true)) ++round_.candidate_sizing.fallback_replies;
    const auto voted_for = ids_in(round_.candidates, range), offered = ids_in(round_.advertised, range);
    detail::SectionView set, own;
    std::vector<IndexedCell> residual;
    if (!same) {
        std::span<const Cell> mine;
        if (reply.candidates.form == SectionForm::sketch) mine = candidate_cells(round_.candidates, range, reply.candidates.cells.size(), nullptr, rounds_opened_);
        if (!read_section(reply.candidates, slot.nonce, voted_for, voted_for, mine, slot, own, residual, false)) return;
        residual.clear();
    }
    {
        // §6.7: Encode(Ref) is kept between replies.
        std::span<const Cell> mine;
        std::span<const ShortId> reference;
        if (sketched && reply.split == 0) {
            ensure_reference_cells(reply.set.cells.size());
            mine = std::span<const Cell>(reference_cells_).first(reply.set.cells.size());
            reference = current_reference();
        } else if (sketched) {
            // Only the range is read: every message may change Ref, and a peer may send very many.
            std::uint64_t encoded{};
            collect_reference(reference_part_, range);
            reference = reference_part_;
            mine = reference_ranges_.cells(reference, range, reply.set.cells.size(), static_cast<std::size_t>(limits_.max_cells), encoded);
        }
        if (!read_section(reply.set, slot.nonce, offered, reference, mine, slot, set, residual, true)) return;
    }
    const auto &candidates = same ? set : own;
    if (sketched) {
        if (set.complete) ++counters_.fallback_decoded_full;
        else if (set.plus.empty() && set.minus.empty()) ++counters_.fallback_undecoded;
        else ++counters_.fallback_decoded_partial;
    }
    if (!same && set.complete && candidates.complete) {
        // Every candidate must name a member of the set.
        std::vector<ShortId> kept;
        std::set_difference(own.reference.begin(), own.reference.end(), own.minus.begin(), own.minus.end(), std::back_inserter(kept));
        const auto members = [&](const std::vector<ShortId> &ids) {
            detail::SectionWalk walk(set);
            return std::all_of(ids.begin(), ids.end(), [&](ShortId id) { return walk.at(id) == Known::member; });
        };
        if (!members(kept) || !members(own.plus)) {
            ++counters_.reconstruction_mismatches;
            resolve_terminal(slot, TerminalCause::reconstruction_mismatch);
            return;
        }
    }
    // The capture ascends too, so a small range costs what it holds.
    const auto by_id = [](const CaptureRecord &record, ShortId id) { return record.id < id; };
    detail::SectionWalk in_set(set), in_candidates(candidates);
    for (auto record = std::lower_bound(round_.capture.begin(), round_.capture.end(), range.first, by_id);
         record != round_.capture.end() && record->id <= range.last; ++record) {
        const auto held = in_set.at(record->id), candidate = in_candidates.at(record->id);
        const bool yes = candidate == Known::member;
        const bool no = !yes && (candidate == Known::absent || held == Known::absent);
        vote(*record, slot, no ? rules::ItemVote::no : yes ? rules::ItemVote::yes : rules::ItemVote::abstain);
        if (yes && record->candidate) ++progress->agreeing;
    }
    progress->candidate_size += reply.candidates.size;
    progress->candidates_known = progress->candidates_known && candidates.complete;
    progress->reports = progress->reports && set.complete && candidates.complete && reply.candidates.size == reply.set.size;
    if (progress->reports && adoption_run_.length != 0 && reply.root_vote == adoption_run_.root) {
        // §8.3 [v5.44]: the reported set against A_cap, kept only within the claim limit.
        std::vector<ShortId> kept, reported;
        std::set_difference(set.reference.begin(), set.reference.end(), set.minus.begin(), set.minus.end(), std::back_inserter(kept));
        std::set_union(kept.begin(), kept.end(), set.plus.begin(), set.plus.end(), std::back_inserter(reported));
        std::set_difference(offered.begin(), offered.end(), reported.begin(), reported.end(), std::back_inserter(progress->absent));
        std::set_difference(reported.begin(), reported.end(), offered.begin(), offered.end(), std::back_inserter(progress->extra));
        progress->reports = progress->absent.size() + progress->extra.size() <= limits_.max_outbound_claims;
    }
    const auto observe = [](detail::ReplyProgress::Observed &seen, const SetSection &section, const detail::SectionView &view, std::span<const ShortId> base) {
        seen.complete = seen.complete && view.complete;
        seen.cells += view.cells;
        seen.floor += view.floor;
        seen.difference += view.plus.size() + view.minus.size();
        if (section.form != SectionForm::list) return;
        const auto common = static_cast<std::uint64_t>(std::count_if(view.plus.begin(), view.plus.end(), [&](ShortId id) { return std::binary_search(base.begin(), base.end(), id); }));
        seen.difference += base.size() - 2 * common;
    };
    observe(progress->set, reply.set, set, offered);
    if (!same) {
        progress->own.same = false;
        observe(progress->own, reply.candidates, own, voted_for);
    }
    if (reply.split != 0) {
        ++counters_.reply_parts_received;
        progress->ranges.emplace_hint(after, range.first, range.last);
    }
    progress->covered += static_cast<unsigned __int128>(range.last - range.first) + 1;
    if (progress->covered >> 64 != 0) {
        finish_set_reply(slot, *progress);
        round_.progress.erase(progress);
    }
    // The residual stays invariant against Ref from here on, with its own index per cell. One is kept for
    // a slot, however many messages its reply has (§12).
    const bool room = std::none_of(round_.retained.begin(), round_.retained.end(), [&](const auto &kept) { return kept.slot == slot_index; });
    if (!set.complete && room) round_.retained.push_back({slot_index, donor, std::move(residual), false, range});
    // §6.7: committed positives start fetches. They may mark retained replies dirty. The sender holds its
    // candidates too, and names some that a set not decoded whole leaves out.
    std::vector<ShortId> held;
    if (set.complete) held = set.plus;
    else std::set_union(set.plus.begin(), set.plus.end(), own.plus.begin(), own.plus.end(), std::back_inserter(held));
    discover_all(std::move(held), donor);
}
/** §§6.6, 6.8, 8.3: what only a whole reply tells. */
void SnowstormNode::Impl::finish_set_reply(Slot &slot, const detail::ReplyProgress &progress) {
    slot.state = SlotState::voted;
    if (progress.candidates_known && progress.agreeing == round_.candidates.size() && progress.candidate_size == round_.candidates.size()) {
        ++counters_.same_ids_different_root;
        slot.same_ids = true;
    }
    if (progress.reports) record_reported(slot, progress.absent, progress.extra);
    const auto observe = [](SizingPolicy &policy, RoundSizingSummary &summary, const detail::ReplyProgress::Observed &seen) {
        if (!seen.complete) { policy.record(CensoredFailure{seen.cells, seen.floor}); return; }
        ++(seen.cells != 0 ? summary.decoded_replies : summary.match_or_diff_replies);
        policy.record(DecodedObservation{seen.difference, seen.difference});
    };
    observe(*sizing_policy_, round_.sizing, progress.set);
    if (!progress.own.same) observe(*candidate_policy_, round_.candidate_sizing, progress.own);
}
const std::vector<ShortId> &SnowstormNode::Impl::current_reference() {
    if (!reference_ids_valid_ || detail::reference_cache_disabled.load(std::memory_order_relaxed)) {
        collect_reference(reference_ids_);
        reference_ids_valid_ = true;
    } else if (detail::reference_cache_check.load(std::memory_order_relaxed)) {
        std::vector<ShortId> full;
        collect_reference(full);
        detail::note_reference_check(full == reference_ids_);
    }
    return reference_ids_;
}
/** Encode(Ref) over [0,length), from nothing only when it has to grow. It doubles then, so raising a
 * reply's length step by step can't force a fresh encoding each time. */
void SnowstormNode::Impl::ensure_reference_cells(std::size_t length) {
    const auto &ids = current_reference();
    if (detail::reference_cache_disabled.load(std::memory_order_relaxed)) reference_cells_.clear();
    if (length > reference_cells_.size()) {
        const auto wanted = std::min<std::uint64_t>(std::max<std::uint64_t>(length, 2 * reference_cells_.size()), std::max<std::uint64_t>(length, limits_.max_cells));
        std::vector<SymbolIndex> indices(static_cast<std::size_t>(wanted));
        for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
        reference_cells_.assign(indices.size(), Cell{});
        encode_ids(ids, indices, reference_cells_);
    } else if (detail::reference_cache_check.load(std::memory_order_relaxed) && !reference_cells_.empty()) {
        std::vector<SymbolIndex> indices(reference_cells_.size());
        for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
        std::vector<Cell> full(indices.size());
        encode_ids(ids, indices, full);
        bool equal = true;
        for (std::size_t i = 0; i < full.size(); ++i) {
            equal = equal && full[i].count == reference_cells_[i].count && full[i].s1 == reference_cells_[i].s1 &&
                full[i].s3 == reference_cells_[i].s3 && full[i].s5 == reference_cells_[i].s5;
        }
        detail::reference_cell_checks.fetch_add(1, std::memory_order_relaxed);
        detail::note_reference_check(equal);
    }
}
/** Every Ref change either arrives here through ref_delta or is a bulk event that calls this. */
void SnowstormNode::Impl::invalidate_reference() noexcept {
    reference_ids_valid_ = false;
    reference_cells_.clear();
    reference_ranges_ = {};
}
/** §6.7: retries have a rate. At the end of an apply at least rescue_interval after the last retry,
 * one peel attempt on the next dirty reply in poll order. Changes it causes wait for a later retry. */
void SnowstormNode::Impl::run_rescue() {
    auto &retained = round_.retained;
    if (std::none_of(retained.begin(), retained.end(), [](const auto &reply) { return reply.dirty; })) return;
    if (last_rescue_ && now_ - *last_rescue_ < config_.rescue_interval) {
        ++counters_.rescues_deferred;
        return;
    }
    // Poll order starting after the last one retried, wrapping round.
    std::size_t next = retained.size();
    for (std::size_t i = 0; i < retained.size(); ++i) {
        if (!retained[i].dirty) continue;
        if (next == retained.size()) { next = i; continue; }
        const auto rank = [&](std::size_t slot) { return slot >= round_.rescue_cursor ? slot - round_.rescue_cursor : slot + round_.slots.size(); };
        if (rank(retained[i].slot) < rank(retained[next].slot)) next = i;
    }
    last_rescue_ = now_;
    retained[next].dirty = false;
    const auto reference = ids_in(current_reference(), retained[next].range);
    const auto slot = retained[next].slot;
    const auto donor = retained[next].peer;
    round_.rescue_cursor = slot + 1;
    const auto peeled = run_peeler(reference, retained[next].residual, limits_.max_outbound_claims);
    if (peeled.error != Error::ok && peeled.error != Error::capacity) {
        ++counters_.peel_contradictions;
        return;  // The attempt is discarded and the reply stays for a later change.
    }
    commit_decodes(peeled, donor, false);
    const std::vector<SignedItem> committed(peel_items_.begin(), peel_items_.begin() + static_cast<std::ptrdiff_t>(peeled.item_count));
    if (peeled.done) {
        drop_retained(slot);
        ++counters_.rescue_completions;
    }
    discover_positives(committed, donor);
}
} // namespace snowstorm::v2
