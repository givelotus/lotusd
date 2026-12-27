// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Responder (§6.4), historical service (§5.6), the budget (§12) and cell generation.
//
// Range rules. The engine sees two kinds of range, reached only after the poll has parsed and
// passed the local limit: a prefix [cached,end) with end <= max_cells, and the single probe index
// at or above max_cells that §12 counts, which exists only from M=131071. A probe covers its dense
// part through the prefix, so the cache is [0,cached_cells_) plus at most that one cell.
//
// One extension can be staged. A poll for more than it covers finishes it at the requester's
// charge and goes on. A poll for less is served by the engine's non-mutating encode, charged up
// front, and leaves the staged work alone. So a peer that parks an extension costs others only
// their own cells, and the requester never pays for someone else's larger range.
#include "node_impl.h"
#include <algorithm>
#include <bit>
namespace snowstorm::v2 {
namespace {
constexpr unsigned __int128 MICRO = 1000000;
/** Fresh cells cost about 2 ln(i) schedule hits per item; 2*bit_width bounds that for ids drawn
 * from a keyed hash, which a peer does not choose. */
std::uint64_t fresh_encoding_cost(std::uint64_t items, std::uint64_t cells, std::uint64_t last_index) noexcept {
    const auto cost = static_cast<unsigned __int128>(items) * (1 + 2 * std::bit_width(last_index + 1)) + cells;
    return cost > UINT64_MAX ? UINT64_MAX : static_cast<std::uint64_t>(cost);
}
} // namespace

void SnowstormNode::Impl::send_message(PeerId peer, const Message &message) {
    std::size_t size{};
    if (!serialized_size(message, size)) return;
    Bytes bytes(size);
    std::size_t written{};
    if (serialize(message, bytes, written)) out_.emplace_back(Send{peer, std::move(bytes)});
}
void SnowstormNode::Impl::send_abstain(PeerId peer, const Header &header, AbstainReason reason) {
    send_message(peer, ReplyAbstain{header, reason});
}
unsigned __int128 SnowstormNode::Impl::topped_up(const detail::Bucket &bucket, std::uint64_t rate, std::uint64_t burst) const noexcept {
    if (now_ <= bucket.updated) return bucket.micro;
    const auto gained = static_cast<unsigned __int128>(static_cast<std::uint64_t>(now_ - bucket.updated)) * rate;
    const auto cap = static_cast<unsigned __int128>(burst) * MICRO;
    return bucket.micro >= cap || gained >= cap - bucket.micro ? cap : bucket.micro + gained;
}
/** §12: one poll costs a visit to every advertised ID, so the derived budgets follow the bodies this node
 * tracks once they pass w. A fixed allowance would leave a node with a large set unable to answer anyone. */
void SnowstormNode::Impl::scale_budgets() noexcept {
    const auto &budget = config_.responder_budget;
    const auto c = poll_base_ + std::max<std::uint64_t>(limits_.max_probe_index, bodies_.size()) + 2 * limits_.max_cells;
    peer_rate_ = budget.peer_units_per_second != 0 ? budget.peer_units_per_second : 16 * c;
    peer_burst_ = budget.peer_burst_units != 0 ? budget.peer_burst_units : 4 * c;
    peer_start_ = std::min(peer_burst_, c);
    node_rate_ = budget.node_units_per_second != 0 ? budget.node_units_per_second : std::max<std::uint64_t>(std::uint64_t{1} << 24, 16 * c);
    node_burst_ = budget.node_burst_units != 0 ? budget.node_burst_units : std::max<std::uint64_t>(std::uint64_t{1} << 22, 4 * c);
}
void SnowstormNode::Impl::refill(detail::PeerState &state) {
    scale_budgets();
    const auto top_up = [&](detail::Bucket &bucket, std::uint64_t rate, std::uint64_t burst) {
        if (now_ > bucket.updated) {
            const auto gained = static_cast<unsigned __int128>(static_cast<std::uint64_t>(now_ - bucket.updated)) * rate;
            const auto cap = static_cast<unsigned __int128>(burst) * MICRO;
            bucket.micro = bucket.micro >= cap || gained >= cap - bucket.micro ? cap : bucket.micro + gained;
        }
        bucket.updated = now_;
    };
    top_up(state.budget, peer_rate_, peer_burst_);
    top_up(node_budget_, node_rate_, node_burst_);
}
bool SnowstormNode::Impl::can_pay(const detail::PeerState &state, std::uint64_t units) const noexcept {
    const auto cost = static_cast<unsigned __int128>(units) * MICRO;
    return state.budget.micro >= cost && node_budget_.micro >= cost;
}
void SnowstormNode::Impl::charge(detail::PeerState &state, std::uint64_t units) noexcept {
    const auto cost = static_cast<unsigned __int128>(units) * MICRO;
    state.budget.micro = state.budget.micro > cost ? state.budget.micro - cost : 0;
    node_budget_.micro = node_budget_.micro > cost ? node_budget_.micro - cost : 0;
}
void SnowstormNode::Impl::refund(detail::PeerState &state, std::uint64_t units) noexcept {
    const auto gain = static_cast<unsigned __int128>(units) * MICRO;
    const auto peer_cap = static_cast<unsigned __int128>(peer_burst_) * MICRO;
    const auto node_cap = static_cast<unsigned __int128>(node_burst_) * MICRO;
    state.budget.micro = std::min(peer_cap, state.budget.micro + gain);
    node_budget_.micro = std::min(node_cap, node_budget_.micro + gain);
}
bool SnowstormNode::Impl::reserve_sketch(std::uint64_t cells) {
    const auto have = sketch_.memory().symbol_capacity;
    if (cells <= have) return true;
    const auto grown = std::min<std::uint64_t>(limits_.max_cached_cells, std::max<std::uint64_t>({cells, 2 * have, 16}));
    try {
        sketch_.reserve_symbols(static_cast<std::size_t>(grown));
    } catch (const std::bad_alloc &) {
        return false;
    }
    return true;
}
/** Runs the staged extension to its end, charging work as it runs. False means a bucket could
 * not pay or the engine failed: the poll abstains, and a staged extension stays for a later poll. */
bool SnowstormNode::Impl::run_extension(detail::PeerState &state) {
    for (;;) {
        const auto range = sketch_.extension_range();
        if (!range) return true;
        const auto peer_units = static_cast<std::uint64_t>(std::min<unsigned __int128>(state.budget.micro / MICRO, UINT64_MAX));
        const auto node_units = static_cast<std::uint64_t>(std::min<unsigned __int128>(node_budget_.micro / MICRO, UINT64_MAX));
        const auto budget = std::min(peer_units, node_units);
        if (budget == 0) return false;
        const auto step = sketch_.continue_extension(budget);
        charge(state, step.work);
        if (step.error != Error::ok) {
            sketch_.cancel_extension();
            return false;
        }
        if (step.done) {
            if (range->begin >= limits_.max_cells) sparse_probe_cached_ = true;
            else cached_cells_ = range->end;
            return true;
        }
    }
}
/** §12: makes [0,end) readable with sketch_.encode. A staged extension this poll covers is finished
 * at its charge. One reaching further stays staged, and this poll pays for a fresh encoding. */
bool SnowstormNode::Impl::prepare_prefix(detail::PeerState &state, std::uint64_t end) {
    if (end <= cached_cells_) return true;
    const auto staged = sketch_.extension_range();
    if (staged && staged->begin < limits_.max_cells && staged->end > end) {
        const auto cost = fresh_encoding_cost(sketch_.size(), end, end - 1);
        if (!can_pay(state, cost)) return false;
        charge(state, cost);
        return true;
    }
    if (!run_extension(state)) return false;
    if (end <= cached_cells_) return true;
    if (!reserve_sketch(end + (sparse_probe_cached_ ? 1 : 0))) return false;
    if (sketch_.begin_extension(Range{cached_cells_, end}) != Error::ok) return false;
    return run_extension(state);
}
/** §12: a probe's cells are cached like any other reachable cell, by the same budgeted path. The
 * one index above max_cells is cached on its own, beside the dense prefix. */
bool SnowstormNode::Impl::encode_probe(detail::PeerState &state, std::span<const SymbolIndex> indices, std::vector<Cell> &out) {
    out.assign(indices.size(), Cell{});
    if (indices.empty()) return true;
    const auto first_sparse = std::lower_bound(indices.begin(), indices.end(), limits_.max_cells);
    const std::uint64_t dense_end = first_sparse == indices.begin() ? 0 : *(first_sparse - 1) + 1;
    const bool sparse = first_sparse != indices.end();
    const auto staged = sketch_.extension_range();
    if (staged && staged->begin < limits_.max_cells && staged->end > dense_end) {
        // The staged prefix reaches past this probe. It stays, and this poll pays for a fresh copy.
        const auto cost = fresh_encoding_cost(sketch_.size(), indices.size(), indices.back());
        if (!can_pay(state, cost)) return false;
        charge(state, cost);
        std::vector<ShortId> advertised;
        collect_advertised(advertised);
        encode_ids(advertised, indices, out);
        return true;
    }
    if (dense_end != 0 && !prepare_prefix(state, dense_end)) return false;
    if (sparse && !sparse_probe_cached_) {
        if (!run_extension(state)) return false;
    }
    if (sparse && !sparse_probe_cached_) {
        if (!reserve_sketch(cached_cells_ + 1)) return false;
        if (sketch_.begin_extension(Range{*first_sparse, *first_sparse + 1}) != Error::ok) return false;
        if (!run_extension(state)) return false;
    }
    for (std::size_t i = 0; i < indices.size(); ++i) {
        if (sketch_.encode(Range{indices[i], indices[i] + 1}, std::span(&out[i], 1)) != Error::ok) return false;
    }
    return true;
}
/** Own poll cells are not peer-chosen ranges, but they must not complete a peer's parked
 * extension unbudgeted, and cache_range would. With one staged, encode without caching. */
bool SnowstormNode::Impl::encode_own_prefix(std::uint64_t cells, std::vector<Cell> &out) {
    out.assign(static_cast<std::size_t>(cells), Cell{});
    if (cells > cached_cells_ && staged_end() == 0) {
        if (!reserve_sketch(cells + (sparse_probe_cached_ ? 1 : 0))) return false;
        if (sketch_.cache_range(Range{cached_cells_, cells}) != Error::ok) return false;
        cached_cells_ = cells;
    }
    return sketch_.encode(Range{0, cells}, out) == Error::ok;
}
/** Encode a sorted ID list at ascending indices without any cache. Allocation free. */
void SnowstormNode::Impl::encode_ids(std::span<const ShortId> ids, std::span<const SymbolIndex> indices, std::span<Cell> out) noexcept {
    if (indices.empty()) return;
    const bool dense = indices.back() + 1 == indices.size();
    for (const auto id : ids) {
        const auto powers = item_powers(id);
        ScheduleIterator iterator(id, indices.back());
        while (const auto index = iterator.next()) {
            if (dense) {
                (void)cell_add(out[static_cast<std::size_t>(*index)], powers, Sign::positive);
            } else {
                const auto pos = std::lower_bound(indices.begin(), indices.end(), *index);
                if (pos != indices.end() && *pos == *index) (void)cell_add(out[static_cast<std::size_t>(pos - indices.begin())], powers, Sign::positive);
            }
        }
    }
}
/** §12 [v5.46]: the first `length` cells of the candidate set `ids`. They are kept between calls and moved
 * by the difference between the old list and the new, so a poll costs what changed. A peer can make this
 * node encode the whole list only by asking for a longer prefix than any before. The length doubles, so
 * that ends after a few times. `work` takes the cost of what was encoded. */
std::span<const Cell> SnowstormNode::Impl::candidate_cells(std::span<const ShortId> ids, std::size_t length, std::uint64_t *work) {
    std::vector<ShortId> added, removed;
    if (length <= candidate_cells_.size()) {
        std::set_difference(ids.begin(), ids.end(), encoded_candidates_.begin(), encoded_candidates_.end(), std::back_inserter(added));
        std::set_difference(encoded_candidates_.begin(), encoded_candidates_.end(), ids.begin(), ids.end(), std::back_inserter(removed));
    }
    if (length > candidate_cells_.size() || added.size() + removed.size() > ids.size()) {
        const auto doubled = std::min<std::uint64_t>(limits_.max_cells, 2 * candidate_cells_.size());
        const auto grown = length > candidate_cells_.size() ? std::max<std::uint64_t>(length, doubled) : candidate_cells_.size();
        candidate_cells_.assign(static_cast<std::size_t>(grown), Cell{});
        added.assign(ids.begin(), ids.end());
        removed.clear();
    }
    const auto last = candidate_cells_.size() - 1;
    const auto move = [&](std::span<const ShortId> list, Sign sign) {
        for (const auto id : list) {
            const auto powers = item_powers(id);
            ScheduleIterator iterator(id, last);
            while (const auto index = iterator.next()) (void)cell_add(candidate_cells_[static_cast<std::size_t>(*index)], powers, sign);
        }
    };
    move(added, Sign::positive);
    move(removed, Sign::negative);
    encoded_candidates_.assign(ids.begin(), ids.end());
    if (work != nullptr) *work = fresh_encoding_cost(added.size() + removed.size(), length, last);
    return std::span<const Cell>(candidate_cells_).first(length);
}
/** §6.4 step 6 [v5.46]: the candidates of a version 4 reply, against those the poll encoded. One byte when
 * they are the whole set, or else the shortest of the list, the difference when the poll's cells give it,
 * and a sketch, whose length goes to `cells` and whose cells answer_differences adds once it knows its
 * room. */
SetSection SnowstormNode::Impl::candidate_section(const Poll &poll, detail::PeerState &state, std::span<const ShortId> candidates, bool same, std::uint64_t &cells) {
    SetSection section;
    section.size = candidates.size();
    section.form = same ? SectionForm::same : SectionForm::list;
    if (same) return section;
    section.added.assign(candidates.begin(), candidates.end());
    // A list no longer than a floor of cells isn't worth a peel.
    if (candidates.size() * sizeof(ShortId) <= config_.sizing.fallback_floor_cells * CELL_BYTES) return section;
    // Without cells of its own the poller's candidate set is the set its cells encode, from index 0 when
    // they are a prefix.
    const bool own = !poll.candidate_cells.empty();
    const auto &theirs = own ? poll.candidate_cells : poll.cells;
    cells = std::max<std::uint64_t>(config_.sizing.fallback_floor_cells, sizing_model_->required_symbols(candidates.size() + poll.candidate_count));
    if (own || poll.mode == PollMode::prefix) {
        std::uint64_t work{};
        const auto mine = candidate_cells(candidates, theirs.size(), &work);
        charge(state, work);
        std::vector<IndexedCell> residual(theirs.size());
        std::vector<ResidualCell> empties(residual.size());
        std::vector<ResidualTerm> terms(residual.size());
        FallbackInput input;
        input.poll_cells = input.poll_n = residual.size();
        input.local_set_size = candidates.size();
        input.remote_set_size = poll.candidate_count;
        input.residual_cells = empties;
        input.workspace = terms;
        bool sound = true;
        for (std::size_t i = 0; i < residual.size() && sound; ++i) {
            residual[i] = {i, theirs[i]};
            sound = cell_subtract(residual[i].cell, mine[i]) == Error::ok;
            empties[i] = {i, cell_is_zero(residual[i].cell)};
            if (i != 0) ++(empties[i].empty ? input.zero_residuals : input.nonzero_residuals);
        }
        const auto peeled = sound ? run_peeler(candidates, residual, limits_.max_inbound_claims) : PeelResult{};
        input.decoded_before_stall = peeled.item_count;
        if (sound && peeled.error == Error::ok && peeled.done) {
            cells = std::max<std::uint64_t>(config_.sizing.fallback_floor_cells, sizing_model_->required_symbols(peeled.item_count));
            if (peeled.item_count >= candidates.size()) return section;
            section.form = SectionForm::difference;
            section.check = basis_check(poll.nonce, candidates);
            section.added.clear();
            for (std::size_t i = 0; i < peeled.item_count; ++i) (peel_items_[i].sign == Sign::positive ? section.removed : section.added).push_back(peel_items_[i].item);
            std::sort(section.added.begin(), section.added.end());
            std::sort(section.removed.begin(), section.removed.end());
            return section;
        }
        if (sound) cells = std::max(config_.sizing.fallback_floor_cells, candidate_policy_->fallback_cells(input, limits_.max_cells));
    }
    cells = std::min(cells, limits_.max_cells);
    if (cells * CELL_BYTES < candidates.size() * sizeof(ShortId)) {
        section.form = SectionForm::sketch;
        section.added.clear();
    }
    return section;
}
/** §6.4 step 6 [v5.46]. False means the budget can't pay for the cells. IDs go in whole or not at all: a
 * part that doesn't fit is sent as a sketch, cut to its room. A sketch cut short decodes little, so when
 * the two don't both fit, one goes whole if it can: the candidates first, since they settle every vote,
 * or else the set. When neither can, each has half. So there is always an answer. */
bool SnowstormNode::Impl::answer_differences(PeerId peer, const detail::PollAnswer &answer, SetSection candidates, std::uint64_t candidate_length) {
    constexpr std::uint64_t ROOM = MAX_MESSAGE_BYTES - SET_REPLY_HEADER_MAX;
    const std::uint64_t least = std::min(config_.sizing.fallback_floor_cells * CELL_BYTES, ROOM / 2);
    const auto &poll = answer.poll;
    SetReply reply;
    reply.header = poll.header;
    reply.root_vote = answer.root;
    auto &set = reply.set;
    set.size = answer.raw.size();
    set.form = SectionForm::sketch;
    std::uint64_t set_length{};
    if (answer.complete) {
        set.form = SectionForm::difference;
        set.check = basis_check(poll.nonce, answer.raw);
        for (const auto &item : answer.decoded) (item.sign == Sign::positive ? set.removed : set.added).push_back(item.item);
        std::sort(set.added.begin(), set.added.end());
        std::sort(set.removed.begin(), set.removed.end());
        set_length = sizing_model_->required_symbols(answer.decoded.size());
    } else {
        set_length = fallback_length(answer);
    }
    const auto bytes = [](const SetSection &section, std::uint64_t cells) {
        return section.form == SectionForm::sketch ? cells * CELL_BYTES : (section.added.size() + section.removed.size()) * sizeof(ShortId);
    };
    const auto fit = [](SetSection &section, std::uint64_t &cells, std::uint64_t room) {
        if (section.form != SectionForm::sketch) {
            section.form = SectionForm::sketch;
            section.check = 0;
            section.added.clear();
            section.removed.clear();
        }
        cells = std::min(cells, room / CELL_BYTES);
    };
    const auto set_bytes = bytes(set, set_length), candidate_bytes = bytes(candidates, candidate_length);
    if (set_bytes + candidate_bytes > ROOM) {
        if (candidate_bytes <= ROOM - least) {
            fit(set, set_length, ROOM - candidate_bytes);
        } else if (set_bytes <= ROOM - least) {
            fit(candidates, candidate_length, ROOM - set_bytes);
        } else {
            fit(set, set_length, ROOM / 2);
            fit(candidates, candidate_length, ROOM / 2);
        }
    }
    std::uint64_t sent{};
    if (set.form == SectionForm::sketch) {
        set_length = std::clamp<std::uint64_t>(set_length, 1, limits_.max_cells);
        if (!encode_raw(answer, set_length, set.cells)) return false;
        sent += set_length;
    }
    if (candidates.form == SectionForm::sketch) {
        candidate_length = std::clamp<std::uint64_t>(candidate_length, 1, limits_.max_cells);
        std::vector<ShortId> ids;
        std::set_difference(answer.raw.begin(), answer.raw.end(), answer.exclusions.begin(), answer.exclusions.end(), std::back_inserter(ids));
        std::uint64_t work{};
        const auto cells = candidate_cells(ids, static_cast<std::size_t>(candidate_length), &work);
        charge(answer.state, work);
        candidates.cells.assign(cells.begin(), cells.end());
        sent += candidate_length;
    }
    reply.candidates = std::move(candidates);
    send_message(peer, reply);
    refund(answer.state, answer.room - std::min(answer.room, sent));
    return true;
}
/** §6.8: min(room, max(floor, policy)). The policy gets only facts from this call. */
std::uint64_t SnowstormNode::Impl::fallback_length(const detail::PollAnswer &answer) const {
    const auto wanted = std::max(config_.sizing.fallback_floor_cells, sizing_policy_->fallback_cells(answer.fallback, answer.room));
    return std::clamp<std::uint64_t>(wanted, 1, answer.room);
}
/** The first `length` cells of the selected raw set. False means the budget can't pay for them. */
bool SnowstormNode::Impl::encode_raw(const detail::PollAnswer &answer, std::uint64_t length, std::vector<Cell> &out) {
    out.assign(static_cast<std::size_t>(length), Cell{});
    if (answer.history == nullptr) return prepare_prefix(answer.state, length) && sketch_.encode(Range{0, length}, out) == Error::ok;
    std::vector<SymbolIndex> prefix(static_cast<std::size_t>(length));
    for (std::size_t i = 0; i < prefix.size(); ++i) prefix[i] = i;
    encode_ids(answer.raw, prefix, out);
    return true;
}
/** §6.4 step 3 [D15], the one place that decides which state a prefix root names. False means no
 * state: the caller abstains and no peel or fetch follows. The epoch is only a hint and never
 * selects or rejects. `history` stays null for the active state. */
bool SnowstormNode::Impl::select_state(const Header &header, const detail::BatchRecord *&history) const {
    if (header.prefix_root == prefix_root_) return true;
    const auto found = prefix_index_.find(header.prefix_root);
    if (found == prefix_index_.end()) return false;
    history = &batches_[static_cast<std::size_t>(found->second - 1)];
    return true;
}
/** §6.4, in its stated order. */
void SnowstormNode::Impl::handle_poll(PeerId peer, detail::PeerState &state, ByteSpan bytes) {
    const auto parsed = parse(bytes);
    switch (parsed.error) {
    case ParseError::ok: break;
    case ParseError::resource_limit: return;
    case ParseError::unsupported_version: return;
    case ParseError::count_overflow: misbehaved(peer, Misbehavior::count_overflow); return;
    case ParseError::oversize: misbehaved(peer, Misbehavior::oversize_or_limit); return;
    default: misbehaved(peer, Misbehavior::malformed_message); return;
    }
    const auto &poll = std::get<Poll>(*parsed.message);
    const auto &header = poll.header;
    // Step 2: tip.
    if (!has_tip_ || header.tip_context != tip_) {
        send_abstain(peer, header, AbstainReason::tip_mismatch);
        return;
    }
    // §8.1: a tip that's off answers every other poll so, and is no fixed voter at its peers.
    if (!on_) {
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    // Step 3.
    const detail::BatchRecord *history = nullptr;
    if (!select_state(header, history)) {
        send_abstain(peer, header, header.epoch > epoch_ ? AbstainReason::behind_epoch : AbstainReason::prefix_mismatch);
        return;
    }
    // Step 4: local limits, then the budget, before any proof, peel or encoding work.
    const auto cells_in = static_cast<std::uint64_t>(poll.cells.size());
    std::vector<SymbolIndex> indices;
    // No peer's set exceeds the largest configurable M. A smaller set above this node's M still gets
    // a useful fallback, within the limits on cells and claims (CONTRACT-QUESTIONS Q9).
    bool over_limit = poll.set_size > MAX_SET_SIZE || cells_in > limits_.max_cells || poll.n > limits_.max_cells ||
        poll.candidate_cells.size() > limits_.max_cells;
    if (!over_limit) {
        if (poll.mode == PollMode::probe) {
            // §12 reaches probe indices up to w=min(M,262112), whatever set_size the poller states.
            if (!probe_indices(poll.set_size, poll.cells.size(), indices) || indices.back() > limits_.max_probe_index) over_limit = true;
        } else {
            indices.resize(poll.cells.size());
            for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
        }
    }
    if (over_limit) {
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    const std::uint64_t raw_count = history != nullptr ? history->ids.size() : sketch_.size();
    const std::uint64_t excluded = history != nullptr ? 0 : raw_count - candidate_ids_;
    const bool differences = header.version == WIRE_VERSION_DIFFERENCES;
    const auto room = reply_cell_room(limits_, differences ? 0 : excluded);
    if (room == 0) {
        // §§6.1, 12: version 3 lists the exclusions. More than a message holds can't be sent at all, so
        // this node has no answer for a version 3 poll until its votes change.
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    const auto cost = poll_base_ + raw_count + cells_in + poll.candidate_cells.size() + room;
    refill(state);
    const auto units = static_cast<unsigned __int128>(cost) * MICRO;
    if (state.budget.micro < units || node_budget_.micro < units) {
        if (state.budget.micro < units) ++counters_.responder_budget_abstentions;
        if (node_budget_.micro < units) ++counters_.node_budget_abstentions;
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    charge(state, cost);
    const auto limited = [&] {
        // §12: no cells were sent, so all of the room comes back and the extension work stays.
        refund(state, room);
        ++counters_.responder_budget_abstentions;
        send_abstain(peer, header, AbstainReason::resource_limited);
    };
    // Step 5: root.
    std::vector<ShortId> raw, candidates, exclusions;
    const Root selected_root = history != nullptr ? history->overlay_root : working_root();
    if (poll.root == selected_root) {
        if (history != nullptr) candidates = history->ids;
        else collect_candidates(candidates);
        send_message(peer, ReplyMatch{header, candidate_proof(poll.nonce, candidates)});
        refund(state, room);
        return;
    }
    // Step 6: peel the poll's cells minus the encoding of the selected raw set, once.
    if (history != nullptr) {
        raw = history->ids;
    } else {
        collect_advertised(raw);
        collect_exclusions(exclusions);
    }
    std::vector<Cell> mine;
    if (history != nullptr) {
        mine.assign(indices.size(), Cell{});
        encode_ids(raw, indices, mine);
    } else if (poll.mode == PollMode::prefix) {
        if (!prepare_prefix(state, cells_in)) { limited(); return; }
        mine.assign(indices.size(), Cell{});
        if (sketch_.encode(Range{0, cells_in}, mine) != Error::ok) { limited(); return; }
    } else if (!encode_probe(state, indices, mine)) {
        limited();
        return;
    }
    // Before the set's own peel, whose results the reply and the effects read.
    SetSection candidate_part;
    std::uint64_t candidate_length{};
    if (differences) {
        if (history == nullptr && !exclusions.empty()) collect_candidates(candidates);
        candidate_part = candidate_section(poll, state, exclusions.empty() ? raw : candidates, exclusions.empty(), candidate_length);
    }
    std::vector<IndexedCell> residual(indices.size());
    bool contradiction = false;
    std::uint64_t zero_residuals{}, nonzero_residuals{};
    SymbolIndex bracket{};
    bool bracket_set = false;
    const auto held_sizing = sizing_cells_.size();
    sizing_cells_.resize(indices.size());
    sizing_terms_.resize(indices.size());
    for (std::size_t i = 0; i < indices.size(); ++i) {
        residual[i] = {indices[i], poll.cells[i]};
        if (cell_subtract(residual[i].cell, mine[i]) != Error::ok) contradiction = true;
        const bool empty = cell_is_zero(residual[i].cell);
        sizing_cells_[i] = {indices[i], empty};
        if (indices[i] != 0) { if (empty) ++zero_residuals; else ++nonzero_residuals; }
        if (empty && !bracket_set) { bracket = indices[i]; bracket_set = true; }
    }
    if (!bracket_set && !indices.empty()) bracket = indices.back();
    // §5.6: historical service uses transient workspace and releases it before returning.
    struct ReleaseWorkspace {
        SnowstormNode::Impl &node;
        bool historical;
        PeelerCapacity storage;
        std::size_t items, audits, sizing;
        ~ReleaseWorkspace() {
            if (!historical) return;
            const auto now = node.peeler_.storage();
            if (now.max_symbols != storage.max_symbols || now.max_claims != storage.max_claims ||
                now.max_reference_items != storage.max_reference_items) {
                node.peeler_ = snowstorm::detail::PeelerEngine(node.peeler_limits_, storage);
            }
            node.peel_items_.resize(items);
            node.peel_items_.shrink_to_fit();
            node.peel_audits_.resize(audits);
            node.peel_audits_.shrink_to_fit();
            node.sizing_cells_.resize(sizing);
            node.sizing_cells_.shrink_to_fit();
            node.sizing_terms_.resize(sizing);
            node.sizing_terms_.shrink_to_fit();
        }
    } release{*this, history != nullptr, peeler_.storage(), peel_items_.size(), peel_audits_.size(), held_sizing};
    PeelResult peeled;
    if (!contradiction) {
        peeled = run_peeler(raw, residual, limits_.max_inbound_claims);
        contradiction = peeled.error != Error::ok && peeled.error != Error::capacity;
    }
    if (contradiction) ++counters_.peel_contradictions;
    const auto decoded = contradiction ? std::span<const SignedItem>{} : std::span<const SignedItem>(peel_items_.data(), peeled.item_count);
    const detail::PollAnswer answer{
        poll, state, history, selected_root, raw, exclusions, decoded, !contradiction && peeled.done,
        FallbackInput{
            .mode = poll.mode,
            .poll_cells = cells_in,
            .poll_n = poll.n,
            .local_set_size = raw.size(),
            .remote_set_size = poll.set_size,
            .decoded_before_stall = decoded.size(),
            .zero_residuals = zero_residuals,
            .nonzero_residuals = nonzero_residuals,
            .probe_bracket = bracket,
            .residual_cells = sizing_cells_,
            .workspace = sizing_terms_,
        },
        room};
    if (!(differences ? answer_differences(peer, answer, std::move(candidate_part), candidate_length) : answer_v3(peer, answer))) {
        limited();
        return;
    }
    // Step 7: effects, for the active state only. A historical responder never fetches.
    if (!contradiction && history == nullptr) {
        commit_decodes(peeled, peer, true);
        const std::vector<SignedItem> committed(decoded.begin(), decoded.end());
        discover_positives(committed, peer);
    }
}
} // namespace snowstorm::v2
