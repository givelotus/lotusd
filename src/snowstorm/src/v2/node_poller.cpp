// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Poller: reply correlation, validation and votes (§§6.5, 6.6), fallback decoding and rescue
// (§6.7). Every vote comes from bytes on the wire. A terminal slot casts no vote and leaves K
// alone. The received cells are immutable: the engine peels a residual it derives from them.
#include "node_vote_rules.h"
#include "../difference_floor.h"
#include <algorithm>
namespace snowstorm::v2 {
using detail::CaptureRecord;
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
    if (header.tip_context != tip_ || header.epoch != round_.epoch || header.prefix_root != round_.prefix_root || header.poll_id != slot.poll_id) {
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
    const auto &reference = current_reference();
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
