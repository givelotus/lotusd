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
    // §6.11: a probe reads only the kind, and for an abstention its reason. It is never parsed.
    if (round_.open && round_.probe_poll_id != 0 && peer == round_.probe_peer && correlation.poll_id == round_.probe_poll_id) {
        round_.probe_answered = correlation.kind != Kind::reply_abstain;
        round_.probe_poll_id = 0;
        return;
    }
    std::size_t slot_index = round_.slots.size();
    if (round_.open) {
        for (std::size_t i = 0; i < round_.slots.size(); ++i) {
            if (round_.slots[i].peer == peer && round_.slots[i].poll_id == correlation.poll_id) { slot_index = i; break; }
        }
    }
    if (slot_index == round_.slots.size()) {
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
        case AbstainReason::behind_epoch:
            resolve_terminal(slot, TerminalCause::abstain_behind_epoch);
            ++round_.behind_abstentions;
            break;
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
    round_sizing().record(DecodedObservation{0, 0});
}
/** §6.6: a captured item votes YES exactly when it is in the asserted candidate set. */
void SnowstormNode::Impl::vote_all(Slot &slot, std::span<const ShortId> asserted) {
    std::size_t agreeing{};
    for (auto &record : round_.capture) {
        const bool yes = std::binary_search(asserted.begin(), asserted.end(), record.id);
        vote(record, slot, rules::asserted_vote(yes));
        if (yes && record.candidate) ++agreeing;
    }
    if (agreeing == round_.candidates.size() && asserted.size() == round_.candidates.size()) {
        ++counters_.same_ids_different_root;
        slot.same_ids = true;
    }
}
void SnowstormNode::Impl::handle_diff(Slot &slot, const ReplyDiff &reply) {
    if (reply.root_vote == round_.root) {
        resolve_terminal(slot, TerminalCause::inconsistent_reply);
        misbehaved(slot.peer, Misbehavior::inconsistent_reply);
        return;
    }
    slot.root_vote = reply.root_vote;
    // set_size needs no limit here: the checked sum below ties it to lists that are limited.
    if (reply.missing.size() + reply.wanted.size() > limits_.max_outbound_claims) {
        resolve_terminal(slot, TerminalCause::over_limit);
        return;
    }
    const auto &a_cap = round_.advertised;
    const auto diff_failed = [&] { resolve_terminal(slot, TerminalCause::diff_mismatch); };
    const auto in_a = [&](ShortId id) { return std::binary_search(a_cap.begin(), a_cap.end(), id); };
    if (!std::all_of(reply.wanted.begin(), reply.wanted.end(), in_a) || std::any_of(reply.missing.begin(), reply.missing.end(), in_a)) {
        diff_failed();
        return;
    }
    const auto expected = static_cast<unsigned __int128>(a_cap.size()) + reply.missing.size() - reply.wanted.size();
    if (expected != reply.set_size) {
        diff_failed();
        return;
    }
    // §6.2: the immutable basis: (A_cap \ wanted) ∪ missing, ascending.
    std::vector<ShortId> without, basis, excluded;
    std::set_difference(a_cap.begin(), a_cap.end(), reply.wanted.begin(), reply.wanted.end(), std::back_inserter(without));
    std::set_union(without.begin(), without.end(), reply.missing.begin(), reply.missing.end(), std::back_inserter(basis));
    if (basis_check(slot.nonce, basis) != reply.basis_check) {
        resolve_terminal(slot, TerminalCause::basis_check_mismatch);
        return;
    }
    if (!decode_exclusions(reply, basis, excluded)) {
        diff_failed();
        return;
    }
    std::vector<ShortId> asserted;
    std::set_difference(basis.begin(), basis.end(), excluded.begin(), excluded.end(), std::back_inserter(asserted));
    slot.state = SlotState::voted;
    vote_all(slot, asserted);
    note_yield_support(slot.peer, asserted);
    ++round_.sizing.match_or_diff_replies;
    const std::uint64_t difference = reply.missing.size() + reply.wanted.size();
    round_sizing().record(DecodedObservation{difference, difference});
    const auto donor = slot.peer;
    discover_all(std::vector<ShortId>(reply.missing.begin(), reply.missing.end()), donor);
}
/** §§6.6, 6.7. */
void SnowstormNode::Impl::handle_fallback(std::size_t slot_index, const Reply &reply) {
    auto &slot = round_.slots[slot_index];
    if (reply.root_vote == round_.root) {
        resolve_terminal(slot, TerminalCause::inconsistent_reply);
        misbehaved(slot.peer, Misbehavior::inconsistent_reply);
        return;
    }
    slot.root_vote = reply.root_vote;
    // Q9 as for a poll. An exclusion list longer than Ref plus every claim could never be valid.
    if (reply.set_size > detail::LARGEST_CONFIGURABLE_M || reply.cells.size() > limits_.max_cells ||
        reply.exclusions.size() > limits_.max_set_size + limits_.max_outbound_claims) {
        resolve_terminal(slot, TerminalCause::over_limit);
        return;
    }
    ++round_.sizing.fallback_replies;
    const auto donor = slot.peer;
    const auto &reference = poller_reference();
    // §6.7: Encode(Ref) is kept between replies. A catch-up round's reference isn't Ref, so it encodes.
    std::vector<Cell> encoded;
    std::span<const Cell> mine;
    if (round_.cumulative) {
        std::vector<SymbolIndex> indices(reply.cells.size());
        for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
        encoded.assign(reply.cells.size(), Cell{});
        encode_ids(reference, indices, encoded);
        mine = encoded;
    } else {
        ensure_reference_cells(reply.cells.size());
        mine = std::span<const Cell>(reference_cells_).first(reply.cells.size());
    }
    std::vector<IndexedCell> residual(reply.cells.size());
    bool contradiction = false;
    for (std::size_t i = 0; i < residual.size(); ++i) {
        residual[i] = {i, reply.cells[i]};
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
        return;
    }
    const auto decoded = std::span<const SignedItem>(peel_items_.data(), peeled.item_count);
    // §10: how the first peel ended. An over-limit peel committed nothing, so it decoded none.
    if (peeled.done) ++counters_.fallback_decoded_full;
    else if (decoded.empty()) ++counters_.fallback_undecoded;
    else ++counters_.fallback_decoded_partial;
    std::vector<ShortId> plus, minus;
    for (const auto &item : decoded) (item.sign == Sign::positive ? plus : minus).push_back(item.item);
    std::sort(plus.begin(), plus.end());
    std::sort(minus.begin(), minus.end());
    const auto in = [](const std::vector<ShortId> &list, ShortId id) { return std::binary_search(list.begin(), list.end(), id); };
    commit_decodes(peeled, donor, false);
    if (peeled.done) {
        // Ŝ = (Ref ∪ D+) \ D-, and every exclusion must name a member of it.
        const auto size = static_cast<unsigned __int128>(reference.size()) + plus.size() - minus.size();
        const auto present = [&](ShortId id) { return in(plus, id) || (in(reference, id) && !in(minus, id)); };
        const bool sane = size == reply.set_size && std::all_of(reply.exclusions.begin(), reply.exclusions.end(), present);
        if (!sane) {
            ++counters_.reconstruction_mismatches;
            resolve_terminal(slot, TerminalCause::reconstruction_mismatch);
        } else {
            slot.state = SlotState::voted;
            std::size_t agreeing{};
            for (auto &record : round_.capture) {
                const bool yes = present(record.id) && !in(reply.exclusions, record.id);
                vote(record, slot, rules::asserted_vote(yes));
                if (yes && record.candidate) ++agreeing;
            }
            if (!round_.yield_watch.empty() && !round_.trial) {
                std::vector<ShortId> listed;
                for (const auto id : round_.yield_watch) if (present(id) && !in(reply.exclusions, id)) listed.push_back(id);
                note_yield_support(donor, listed);
            }
            const auto asserted = static_cast<unsigned __int128>(reply.set_size) - reply.exclusions.size();
            if (agreeing == round_.candidates.size() && asserted == round_.candidates.size()) {
                ++counters_.same_ids_different_root;
                slot.same_ids = true;
            }
            ++round_.sizing.decoded_replies;
            const std::uint64_t count = plus.size() + minus.size();
            round_sizing().record(DecodedObservation{count, count});
        }
    } else {
        slot.state = SlotState::voted;
        // §6.11: a partly decoded reply lists its committed positives, except those it excludes.
        if (!round_.yield_watch.empty() && !round_.trial) {
            std::vector<ShortId> listed;
            for (const auto id : plus) if (!in(reply.exclusions, id)) listed.push_back(id);
            note_yield_support(donor, listed);
        }
        // §6.6: with nothing decoded the reply is undecoded, and all items abstain.
        if (!decoded.empty()) for (auto &record : round_.capture) {
            vote(record, slot, rules::partial_vote(in(reply.exclusions, record.id), in(minus, record.id), in(plus, record.id)));
        }
        const auto floor = snowstorm::detail::honest_difference_floor(peeled.item_count, std::max<std::uint64_t>(peeled.stuck, 1), Error::ok);
        round_sizing().record(CensoredFailure{reply.cells.size(), floor ? floor->at_least : 0});
        // The residual stays invariant against Ref from here on, with its own index per cell.
        round_.retained.push_back({slot_index, donor, std::move(residual), false});
    }
    // §6.7: committed positives start fetches. They may mark retained replies dirty.
    const std::vector<SignedItem> committed(decoded.begin(), decoded.end());
    discover_positives(committed, donor);
}
/** §6.11: a catch-up round decodes against Ref ∪ IDs(O). */
const std::vector<ShortId> &SnowstormNode::Impl::poller_reference() {
    const auto &ref = current_reference();
    if (!round_.cumulative) return ref;
    std::vector<ShortId> frozen;
    collect_frozen_ids(frozen);
    cumulative_reference_.clear();
    cumulative_reference_.reserve(ref.size() + frozen.size());
    std::set_union(ref.begin(), ref.end(), frozen.begin(), frozen.end(), std::back_inserter(cumulative_reference_));
    return cumulative_reference_;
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
    const auto &reference = poller_reference();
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
