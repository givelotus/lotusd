// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Wire version 3's replies, sent and read (§§6.2, 6.4 step 6, 6.6). A reply lists every ID its sender
// votes against, so it grows with that list, and past one message's room there is no answer at all.
// Version 4 (node_poller.cpp, node_responder.cpp) sends differences only. This file goes when version 3
// does.
#include "node_vote_rules.h"
#include "../difference_floor.h"
#include <algorithm>
namespace snowstorm::v2 {
using detail::CaptureRecord;
using detail::Slot;
namespace {
void put_compact(Bytes &out, std::uint64_t value) {
    if (value < 253) { out.push_back(static_cast<Byte>(value)); return; }
    const int width = value <= 0xffff ? 2 : value <= 0xffffffff ? 4 : 8;
    out.push_back(width == 2 ? 253 : width == 4 ? 254 : 255);
    for (int i = 0; i < width; ++i) out.push_back(static_cast<Byte>(value >> (8 * i)));
}
/** §6.2: the sender's payload. `exclusions` is a subset of the ascending `basis`. */
Bytes exclusion_payload(ExclusionEncoding encoding, std::span<const ShortId> basis, std::span<const ShortId> exclusions) {
    Bytes out;
    switch (encoding) {
    case ExclusionEncoding::raw:
        out.reserve(exclusions.size() * 8);
        for (const auto id : exclusions) {
            for (int i = 0; i < 8; ++i) out.push_back(static_cast<Byte>(id >> (8 * i)));
        }
        break;
    case ExclusionEncoding::bitmap: {
        out.assign(basis.size() / 8 + (basis.size() % 8 != 0 ? 1 : 0), 0);
        auto cursor = basis.begin();
        for (const auto id : exclusions) {
            cursor = std::lower_bound(cursor, basis.end(), id);
            const auto rank = static_cast<std::size_t>(cursor - basis.begin());
            out[rank / 8] = static_cast<Byte>(out[rank / 8] | (1u << (rank % 8)));
        }
        break;
    }
    case ExclusionEncoding::rank: {
        auto cursor = basis.begin();
        std::size_t previous{};
        bool first = true;
        for (const auto id : exclusions) {
            cursor = std::lower_bound(cursor, basis.end(), id);
            const auto rank = static_cast<std::size_t>(cursor - basis.begin());
            put_compact(out, first ? rank : rank - previous - 1);
            previous = rank;
            first = false;
        }
        break;
    }
    }
    return out;
}
} // namespace

/** §6.4 step 6. False means the budget can't pay for the cells. */
bool SnowstormNode::Impl::answer_v3(PeerId peer, const detail::PollAnswer &answer) {
    const auto &[poll, state, history, root, raw, exclusions, decoded, complete, fallback, room] = answer;
    if (complete) {
        ReplyDiff diff;
        diff.header = poll.header;
        diff.root_vote = root;
        diff.set_size = raw.size();
        diff.basis_check = basis_check(poll.nonce, raw);
        for (const auto &item : decoded) (item.sign == Sign::positive ? diff.wanted : diff.missing).push_back(item.item);
        std::sort(diff.missing.begin(), diff.missing.end());
        std::sort(diff.wanted.begin(), diff.wanted.end());
        diff.encoding = choose_encoding(raw, exclusions);
        diff.exclusion_count = exclusions.size();
        diff.exclusion_payload = exclusion_payload(diff.encoding, raw, exclusions);
        std::size_t size{};
        if (serialized_size(diff, size) && size <= MAX_MESSAGE_BYTES) {
            send_message(peer, diff);
            refund(state, room);
            return true;
        }
    }
    const auto cells = fallback_length(answer);
    Reply reply;
    reply.header = poll.header;
    reply.root_vote = root;
    reply.set_size = raw.size();
    reply.exclusions.assign(exclusions.begin(), exclusions.end());
    if (!encode_raw(answer, cells, reply.cells)) return false;
    send_message(peer, reply);
    refund(state, room - cells);
    return true;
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
    if (excluded.empty()) {
        std::vector<ShortId> absent(reply.wanted.begin(), reply.wanted.end()), extra(reply.missing.begin(), reply.missing.end());
        std::sort(absent.begin(), absent.end());
        std::sort(extra.begin(), extra.end());
        record_reported(slot, absent, extra);
    }
    ++round_.sizing.match_or_diff_replies;
    const std::uint64_t difference = reply.missing.size() + reply.wanted.size();
    sizing_policy_->record(DecodedObservation{difference, difference});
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
    if (reply.set_size > MAX_SET_SIZE || reply.cells.size() > limits_.max_cells ||
        reply.exclusions.size() > limits_.max_set_size + limits_.max_outbound_claims) {
        resolve_terminal(slot, TerminalCause::over_limit);
        return;
    }
    ++round_.sizing.fallback_replies;
    const auto donor = slot.peer;
    const auto &reference = current_reference();
    // §6.7: Encode(Ref) is kept between replies.
    ensure_reference_cells(reply.cells.size());
    const auto mine = std::span<const Cell>(reference_cells_).first(reply.cells.size());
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
            const auto asserted = static_cast<unsigned __int128>(reply.set_size) - reply.exclusions.size();
            if (agreeing == round_.candidates.size() && asserted == round_.candidates.size()) {
                ++counters_.same_ids_different_root;
                slot.same_ids = true;
            }
            if (reply.exclusions.empty()) {
                // §8.3 [v5.44]: the reported set against A_cap, kept only within the claim limit.
                std::vector<ShortId> reported, kept;
                std::set_difference(reference.begin(), reference.end(), minus.begin(), minus.end(), std::back_inserter(kept));
                std::set_union(kept.begin(), kept.end(), plus.begin(), plus.end(), std::back_inserter(reported));
                const auto &a_cap = round_.advertised;
                std::vector<ShortId> absent, extra;
                std::set_difference(a_cap.begin(), a_cap.end(), reported.begin(), reported.end(), std::back_inserter(absent));
                std::set_difference(reported.begin(), reported.end(), a_cap.begin(), a_cap.end(), std::back_inserter(extra));
                if (absent.size() + extra.size() <= limits_.max_outbound_claims) record_reported(slot, absent, extra);
            }
            ++round_.sizing.decoded_replies;
            const std::uint64_t count = plus.size() + minus.size();
            sizing_policy_->record(DecodedObservation{count, count});
        }
    } else {
        slot.state = SlotState::voted;
        // §6.6: with nothing decoded the reply is undecoded, and all items abstain.
        if (!decoded.empty()) for (auto &record : round_.capture) {
            vote(record, slot, rules::partial_vote(in(reply.exclusions, record.id), in(minus, record.id), in(plus, record.id)));
        }
        const auto floor = snowstorm::detail::honest_difference_floor(peeled.item_count, std::max<std::uint64_t>(peeled.stuck, 1), Error::ok);
        sizing_policy_->record(CensoredFailure{reply.cells.size(), floor ? floor->at_least : 0});
        // The residual stays invariant against Ref from here on, with its own index per cell.
        round_.retained.push_back({slot_index, donor, std::move(residual), false});
    }
    // §6.7: committed positives start fetches. They may mark retained replies dirty.
    const std::vector<SignedItem> committed(decoded.begin(), decoded.end());
    discover_positives(committed, donor);
}
} // namespace snowstorm::v2
