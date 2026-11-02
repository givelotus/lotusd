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
void SnowstormNode::Impl::refill(detail::PeerState &state) {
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
/** §6.11: how many batches lead up to the retained overlay with this root, or 0 if none has it. An
 * overlay root is the next epoch's prefix root, so the prefix index serves both, and the first
 * prefix, which no overlay has, is the only entry to skip. */
std::size_t SnowstormNode::Impl::retained_overlay_count(const Root &root) const {
    if (root == prefix_root_) return batches_.size();
    const auto found = prefix_index_.find(root);
    return found == prefix_index_.end() ? 0 : static_cast<std::size_t>(found->second - 1);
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
    // §6.11: mode 2 selects the cumulative state, whatever the prefix. A refusal doesn't restart the interval.
    const bool cumulative = poll.mode == PollMode::cumulative;
    auto &timing = peer_timing_.find(peer)->second;
    if (cumulative && timing.cumulative_served && now_ - *timing.cumulative_served < config_.catchup_serve_interval) {
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    // Step 3.
    const detail::BatchRecord *history = nullptr;
    if (!cumulative && !select_state(header, history)) {
        send_abstain(peer, header, header.epoch > epoch_ ? AbstainReason::behind_epoch : AbstainReason::prefix_mismatch);
        return;
    }
    // Step 4: local limits, then the budget, before any proof, peel or encoding work.
    const auto cells_in = static_cast<std::uint64_t>(poll.cells.size());
    std::vector<SymbolIndex> indices;
    // No peer's set exceeds the largest configurable M. A smaller set above this node's M still gets
    // a useful fallback, within the limits on cells and claims (CONTRACT-QUESTIONS Q9).
    bool over_limit = poll.set_size > detail::LARGEST_CONFIGURABLE_M || cells_in > limits_.max_cells || poll.n > limits_.max_cells;
    if (!over_limit) {
        if (poll.mode == PollMode::probe) {
            // §12 reaches probe indices up to M, whatever set_size the poller states.
            if (!probe_indices(poll.set_size, poll.cells.size(), indices) || indices.back() > limits_.max_set_size) over_limit = true;
        } else {
            indices.resize(poll.cells.size());
            for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
        }
    }
    if (over_limit) {
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    // §12: charged before any work, so the size comes from counts and the sets come after.
    const std::uint64_t raw_count = cumulative ? cumulative_raw_size() : history != nullptr ? history->ids.size() : sketch_.size();
    const std::uint64_t excluded = history != nullptr ? 0 : sketch_.size() - candidate_ids_;
    const auto room = reply_cell_room(limits_, excluded);
    const auto cost = poll_base_ + raw_count + cells_in + room;
    refill(state);
    const auto units = static_cast<unsigned __int128>(cost) * MICRO;
    if (state.budget.micro < units || node_budget_.micro < units) {
        if (state.budget.micro < units) ++counters_.responder_budget_abstentions;
        if (node_budget_.micro < units) ++counters_.node_budget_abstentions;
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    charge(state, cost);
    if (cumulative) timing.cumulative_served = now_;
    std::vector<ShortId> frozen_ids;
    if (cumulative) collect_frozen_ids(frozen_ids);
    std::vector<ShortId> cumulative_raw;
    if (cumulative) {
        std::vector<ShortId> advertised;
        collect_advertised(advertised);
        cumulative_raw.reserve(advertised.size() + frozen_ids.size());
        std::set_union(advertised.begin(), advertised.end(), frozen_ids.begin(), frozen_ids.end(), std::back_inserter(cumulative_raw));
        if (detail::reference_cache_check.load(std::memory_order_relaxed)) detail::note_reference_check(cumulative_raw.size() == raw_count);
    }
    const auto limited = [&] {
        // §12: no cells were sent, so all of the room comes back and the extension work stays.
        refund(state, room);
        ++counters_.responder_budget_abstentions;
        send_abstain(peer, header, AbstainReason::resource_limited);
    };
    // Step 5: root.
    std::vector<ShortId> raw, candidates, exclusions;
    const Root selected_root = history != nullptr ? history->overlay_root : working_root();
    if (cumulative) {
        // §6.11: the working root, or a retained overlay root, each with the proof over its own IDs.
        const auto proof_over = [&](std::vector<ShortId> ids) {
            std::sort(ids.begin(), ids.end());
            ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
            send_message(peer, ReplyMatch{header, candidate_proof(poll.nonce, ids)});
            refund(state, room);
        };
        if (poll.root == selected_root) {
            collect_candidates(candidates);
            candidates.insert(candidates.end(), frozen_ids.begin(), frozen_ids.end());
            proof_over(std::move(candidates));
            return;
        }
        // Found by index. Only the proof's own IDs are then walked, and the poll's charge covers those.
        if (const auto overlays = retained_overlay_count(poll.root); overlays != 0) {
            std::vector<ShortId> prefix;
            for (std::size_t i = 0; i < overlays; ++i) prefix.insert(prefix.end(), batches_[i].ids.begin(), batches_[i].ids.end());
            proof_over(std::move(prefix));
            return;
        }
    } else if (poll.root == selected_root) {
        if (history != nullptr) candidates = history->ids;
        else collect_candidates(candidates);
        send_message(peer, ReplyMatch{header, candidate_proof(poll.nonce, candidates)});
        refund(state, room);
        return;
    }
    // Step 6: peel the poll's cells minus the encoding of the selected raw set, once.
    if (cumulative) {
        raw = cumulative_raw;
        collect_exclusions(exclusions);
    } else if (history != nullptr) {
        raw = history->ids;
    } else {
        collect_advertised(raw);
        collect_exclusions(exclusions);
    }
    std::vector<Cell> mine;
    if (history != nullptr || cumulative) {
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
    } release{*this, history != nullptr || cumulative, peeler_.storage(), peel_items_.size(), peel_audits_.size(), held_sizing};
    PeelResult peeled;
    if (!contradiction) {
        peeled = run_peeler(raw, residual, limits_.max_inbound_claims);
        contradiction = peeled.error != Error::ok && peeled.error != Error::capacity;
    }
    if (contradiction) ++counters_.peel_contradictions;
    const auto decoded = contradiction ? std::span<const SignedItem>{} : std::span<const SignedItem>(peel_items_.data(), peeled.item_count);
    bool replied = false;
    if (!contradiction && peeled.done) {
        ReplyDiff diff;
        diff.header = header;
        diff.root_vote = selected_root;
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
            replied = true;
        }
    }
    if (!replied) {
        // §6.8: min(room, max(floor, policy)). The policy gets only facts from this call.
        const auto remote = poll.set_size;
        FallbackInput input;
        input.mode = poll.mode;
        input.poll_cells = cells_in;
        input.poll_n = poll.n;
        input.local_set_size = raw.size();
        input.remote_set_size = remote;
        input.decoded_before_stall = decoded.size();
        input.zero_residuals = zero_residuals;
        input.nonzero_residuals = nonzero_residuals;
        input.probe_bracket = bracket;
        input.residual_cells = sizing_cells_;
        input.workspace = sizing_terms_;
        const auto wanted = std::max(config_.sizing.fallback_floor_cells, sizing_policy_->fallback_cells(input, room));
        const auto length = std::clamp<std::uint64_t>(wanted, 1, room);
        Reply reply;
        reply.header = header;
        reply.root_vote = selected_root;
        reply.set_size = raw.size();
        reply.exclusions = exclusions;
        reply.cells.assign(static_cast<std::size_t>(length), Cell{});
        if (history != nullptr || cumulative) {
            std::vector<SymbolIndex> prefix(static_cast<std::size_t>(length));
            for (std::size_t i = 0; i < prefix.size(); ++i) prefix[i] = i;
            encode_ids(raw, prefix, reply.cells);
        } else if (!prepare_prefix(state, length) || sketch_.encode(Range{0, length}, reply.cells) != Error::ok) {
            limited();
            return;
        }
        send_message(peer, reply);
        refund(state, room - length);
    }
    // Step 7: effects, for the active state only. A historical responder never fetches.
    if (!contradiction && history == nullptr) {
        commit_decodes(peeled, peer, true);
        const std::vector<SignedItem> committed(decoded.begin(), decoded.end());
        for (const auto &item : committed) {
            if (item.sign == Sign::positive) discover(item.item, peer);
        }
    }
}
} // namespace snowstorm::v2
