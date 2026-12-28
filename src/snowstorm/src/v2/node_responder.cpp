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
#include "../wire_bytes.h"
#include "../occupancy_estimate.h"
#include <algorithm>
#include <bit>
#include <utility>
namespace snowstorm::v2 {
using detail::ids_in;
namespace {
constexpr unsigned __int128 MICRO = 1000000;
/** Fresh cells cost about 2 ln(i) schedule hits per item; 2*bit_width bounds that for ids drawn
 * from a keyed hash, which a peer does not choose. */
std::uint64_t fresh_encoding_cost(std::uint64_t items, std::uint64_t cells, std::uint64_t last_index) noexcept {
    const auto cost = static_cast<unsigned __int128>(items) * (1 + 2 * std::bit_width(last_index + 1)) + cells;
    return cost > UINT64_MAX ? UINT64_MAX : static_cast<std::uint64_t>(cost);
}
void encode_onto(std::span<const ShortId> ids, Sign sign, std::vector<Cell> &cells) noexcept {
    if (cells.empty()) return;
    for (const auto id : ids) {
        const auto powers = item_powers(id);
        ScheduleIterator iterator(id, cells.size() - 1);
        while (const auto index = iterator.next()) (void)cell_add(cells[static_cast<std::size_t>(*index)], powers, sign);
    }
}
/** §6.8 [v5.47]: the size of a difference from its counts. An item is in cell i with probability
 * p=2/(i+2), so with g more items on one side than on the other a count has mean g*p, and variance about
 * D*p*(1-p). Each cell gives one estimate of D, and their mean is off by about sqrt(2/cells). Hostile
 * counts aim it anywhere, and so it only sizes what is sent. 0 with too few cells to say. */
std::uint64_t difference_by_counts(std::span<const IndexedCell> residual) noexcept {
    constexpr std::size_t FEWEST = 64;
    if (residual.size() < FEWEST || residual.front().index != 0) return 0;
    const double gap = residual.front().cell.count;
    double sum{};
    for (const auto &[index, cell] : residual.subspan(1)) {
        const double p = 2.0 / (static_cast<double>(index) + 2.0);
        const double off = static_cast<double>(cell.count) - gap * p;
        sum += off * off / (p * (1 - p));
    }
    const double mean = sum / static_cast<double>(residual.size() - 1);
    return mean < static_cast<double>(snowstorm::detail::MAX_OCCUPANCY_DIFFERENCE) ? static_cast<std::uint64_t>(mean) : snowstorm::detail::MAX_OCCUPANCY_DIFFERENCE;
}
} // namespace

std::uint64_t detail::RangeCells::move_to(std::span<const ShortId> ids, std::uint64_t version) {
    if (version != 0 && version == version_) return 0;
    version_ = version;
    if (std::equal(ids.begin(), ids.end(), ids_.begin(), ids_.end())) return 0;
    std::uint64_t moved{};
    if (!kept_.empty()) {
        std::vector<ShortId> added, removed;
        std::set_difference(ids.begin(), ids.end(), ids_.begin(), ids_.end(), std::back_inserter(added));
        std::set_difference(ids_.begin(), ids_.end(), ids.begin(), ids.end(), std::back_inserter(removed));
        for (auto at = kept_.begin(); at != kept_.end();) {
            const IdRange range{at->first.first, at->first.second};
            const auto in = ids_in(added, range), out = ids_in(removed, range);
            // Encoding what is left from nothing is less work, once it is asked for.
            if (in.size() + out.size() > ids_in(ids, range).size()) { at = kept_.erase(at); continue; }
            encode_onto(in, Sign::positive, at->second.cells);
            encode_onto(out, Sign::negative, at->second.cells);
            moved += in.size() + out.size();
            ++at;
        }
    }
    ids_.assign(ids.begin(), ids.end());
    return moved;
}
void detail::RangeCells::apply(ShortId id, Sign sign) noexcept {
    for (std::uint8_t split = 0; split < 64 && !kept_.empty(); ++split) {
        const auto range = id_range(split, split == 0 ? 0 : id >> (64 - split));
        if (const auto found = kept_.find({range.first, range.last}); found != kept_.end()) encode_onto(std::span(&id, 1), sign, found->second.cells);
    }
}
std::span<const Cell> detail::RangeCells::cells(std::span<const ShortId> ids, const IdRange &range, std::size_t length, std::size_t most, std::uint64_t &work) {
    if (ids.size() < KEEP_FROM && kept_.count({range.first, range.last}) == 0) {
        small_.assign(length, Cell{});
        encode_onto(ids, Sign::positive, small_);
        work += ids.size();
        return small_;
    }
    auto &kept = kept_[{range.first, range.last}];
    kept.read = true;
    if (length > kept.cells.size()) {
        const auto grown = std::max(length, std::min(most, 2 * kept.cells.size()));
        kept.cells.assign(grown, Cell{});
        encode_onto(ids, Sign::positive, kept.cells);
        work += ids.size();
    }
    return std::span<const Cell>(kept.cells).first(length);
}
void detail::RangeCells::expire() {
    std::erase_if(kept_, [](auto &entry) { return !std::exchange(entry.second.read, false); });
    if (!kept_.empty()) return;
    std::vector<ShortId>{}.swap(ids_);
    version_ = 0;
}
std::uint64_t detail::RangeCells::bytes() const noexcept {
    std::uint64_t total = ids_.capacity() * sizeof(ShortId) + small_.capacity() * sizeof(Cell);
    for (const auto &[range, kept] : kept_) total += sizeof(range) + sizeof(kept) + 4 * sizeof(void *) + kept.cells.capacity() * sizeof(Cell);
    return total;
}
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
/** §12 [v5.46]: the first `length` cells of the candidates `ids` in `range`, from what is kept. `work` takes
 * the cost of what was encoded. */
std::span<const Cell> SnowstormNode::Impl::candidate_cells(std::span<const ShortId> ids, const IdRange &range, std::size_t length, std::uint64_t *work, std::uint64_t version) {
    auto encoded = candidate_ranges_.move_to(ids, version);
    const auto cells = candidate_ranges_.cells(ids_in(ids, range), range, length, static_cast<std::size_t>(limits_.max_cells), encoded);
    if (work != nullptr) *work = fresh_encoding_cost(encoded, length, length);
    return cells;
}
/** §6.8 [v5.47]: the cells expected to decode the whole difference, whatever a message holds. From 64
 * cells of a poll on, their counts tell the difference also when none of them is empty, which is where
 * the policy's estimate ends. The caller never sends more than its own set takes to list. */
std::uint64_t SnowstormNode::Impl::cells_wanted(const SizingPolicy &policy, const FallbackInput &input, std::span<const IndexedCell> residual) const {
    const auto most = sizing_model_->required_symbols(snowstorm::detail::MAX_OCCUPANCY_DIFFERENCE);
    const auto by_policy = std::min(most, policy.fallback_cells(input, most));
    const auto by_counts = std::min(most, sizing_model_->required_symbols(difference_by_counts(residual)));
    return std::max({config_.sizing.fallback_floor_cells, by_policy, by_counts});
}
/** §6.4 step 6 [v5.46]: the candidates of a version 4 reply, against those the poll encoded. */
detail::SectionPlan SnowstormNode::Impl::candidate_plan(const Poll &poll, detail::PeerState &state, std::span<const ShortId> candidates) {
    detail::SectionPlan plan;
    plan.ids = candidates;
    plan.cells = std::max<std::uint64_t>(config_.sizing.fallback_floor_cells, sizing_model_->required_symbols(candidates.size() + std::min(poll.candidate_count, MAX_SET_SIZE)));
    // A list no longer than a floor of cells isn't worth a peel.
    if (candidates.size() * sizeof(ShortId) <= config_.sizing.fallback_floor_cells * CELL_BYTES) return plan;
    // Without cells of its own the poller's candidate set is the set its cells encode, from index 0 when
    // they are a prefix.
    const bool own = !poll.candidate_cells.empty();
    const auto &theirs = own ? poll.candidate_cells : poll.cells;
    if (!own && poll.mode != PollMode::prefix) return plan;
    std::uint64_t work{};
    const auto mine = candidate_cells(candidates, {}, theirs.size(), &work);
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
    for (std::size_t i = 0; i < residual.size(); ++i) {
        residual[i] = {i, theirs[i]};
        if (cell_subtract(residual[i].cell, mine[i]) != Error::ok) return plan;
        empties[i] = {i, cell_is_zero(residual[i].cell)};
        if (i != 0) ++(empties[i].empty ? input.zero_residuals : input.nonzero_residuals);
    }
    const auto peeled = run_peeler(candidates, residual, limits_.max_inbound_claims);
    input.decoded_before_stall = peeled.item_count;
    if (peeled.error == Error::ok && peeled.done) {
        plan.known = true;
        for (std::size_t i = 0; i < peeled.item_count; ++i) (peel_items_[i].sign == Sign::positive ? plan.removed : plan.added).push_back(peel_items_[i].item);
        std::sort(plan.added.begin(), plan.added.end());
        std::sort(plan.removed.begin(), plan.removed.end());
        return plan;
    }
    plan.cells = cells_wanted(*candidate_policy_, input, residual);
    return plan;
}
/** §6.4 step 6 [v5.47]. Each set is given in its shortest form: the difference when the poll's cells gave
 * it, a sketch, or a list. When both don't fit one message, the reply comes in several, each about its
 * own range of IDs. A range too large is halved until it fits, and nothing is cut short. All the
 * messages together take no more than listing both sets, so nothing a poll says makes a reply larger
 * than that, and there is no other limit on how many there are.
 *
 * What the peer's budget can't pay for isn't sent. The first range follows from the poll's nonce, so
 * that messages lost to a budget here or at the poller are of other ranges next time. False means that
 * not even one could be paid for. */
bool SnowstormNode::Impl::answer_differences(PeerId peer, const detail::PollAnswer &answer, std::span<const IndexedCell> residual, const detail::SectionPlan &candidates) {
    constexpr std::uint64_t ROOM = MAX_MESSAGE_BYTES - SET_REPLY_HEADER_MAX;
    const auto &poll = answer.poll;
    detail::SectionPlan set;
    set.ids = answer.raw;
    set.known = answer.complete;
    if (answer.complete) {
        for (const auto &item : answer.decoded) (item.sign == Sign::positive ? set.removed : set.added).push_back(item.item);
        std::sort(set.added.begin(), set.added.end());
        std::sort(set.removed.begin(), set.removed.end());
    } else {
        set.cells = cells_wanted(*sizing_policy_, answer.fallback, residual);
    }
    struct Chosen {
        SectionForm form{};
        std::uint64_t cells{}, bytes{};
    };
    const auto choose = [&](const detail::SectionPlan &plan, std::uint8_t split, const IdRange &range) {
        const auto held = ids_in(plan.ids, range).size();
        Chosen list{SectionForm::list, 0, held * sizeof(ShortId)}, other;
        if (plan.known) {
            other = {SectionForm::difference, 0, (ids_in(plan.added, range).size() + ids_in(plan.removed, range).size()) * sizeof(ShortId)};
        } else {
            // A range's share of the difference isn't known. It takes its share of the IDs, or of the
            // list when that is more, and a margin for the spread.
            auto cells = plan.cells;
            if (split != 0) {
                const auto of_list = plan.ids.empty() ? 0 : static_cast<std::uint64_t>(static_cast<unsigned __int128>(plan.cells) * held / plan.ids.size());
                cells = std::max(plan.cells >> split, of_list);
                cells += cells / 16 + 8;
            }
            other = {SectionForm::sketch, cells, cells * CELL_BYTES};
        }
        return other.bytes <= list.bytes ? other : list;
    };
    struct Part {
        std::uint8_t split{};
        std::uint64_t part{};
        Chosen set, candidates;
    };
    std::vector<Part> parts, halves{{}};
    while (!halves.empty()) {
        auto next = halves.back();
        halves.pop_back();
        const auto range = id_range(next.split, next.part);
        next.set = choose(set, next.split, range);
        const auto held = ids_in(set.ids, range).size();
        next.candidates = ids_in(candidates.ids, range).size() == held ? Chosen{SectionForm::same, 0, 0} : choose(candidates, next.split, range);
        const bool fits = next.set.bytes + next.candidates.bytes <= ROOM && std::max(next.set.cells, next.candidates.cells) <= limits_.max_cells;
        if (fits || next.split == 63) { parts.push_back(next); continue; }
        const auto split = static_cast<std::uint8_t>(next.split + 1);
        halves.push_back({split, 2 * next.part + 1, {}, {}});
        halves.push_back({split, 2 * next.part, {}, {}});
    }
    std::rotate(parts.begin(), parts.begin() + static_cast<std::ptrdiff_t>(snowstorm::detail::read_le<std::uint64_t>(ByteSpan(poll.nonce)) % parts.size()), parts.end());

    // §5.6: a historical set is encoded in workspace of its own, for this call only.
    detail::RangeCells historical;
    auto &advertised = answer.history != nullptr ? historical : advertised_ranges_;
    auto &voted = answer.history != nullptr ? historical : candidate_ranges_;
    const auto encode = [&](detail::RangeCells &kept, const detail::SectionPlan &plan, const IdRange &range, std::uint64_t cells, std::vector<Cell> &out) {
        auto encoded = kept.move_to(plan.ids);
        const auto found = kept.cells(ids_in(plan.ids, range), range, static_cast<std::size_t>(cells), static_cast<std::size_t>(limits_.max_cells), encoded);
        out.assign(found.begin(), found.end());
        charge(answer.state, fresh_encoding_cost(encoded, cells, cells));
    };
    const auto fill = [&](SetSection &section, const Chosen &chosen, const detail::SectionPlan &plan, const IdRange &range) {
        const auto ids = ids_in(plan.ids, range);
        const auto copy = [](std::span<const ShortId> from, std::vector<ShortId> &to) { to.assign(from.begin(), from.end()); };
        section.size = ids.size();
        section.form = chosen.form;
        if (chosen.form == SectionForm::list) copy(ids, section.added);
        if (chosen.form != SectionForm::difference) return;
        section.check = basis_check(poll.nonce, ids);
        copy(ids_in(plan.added, range), section.added);
        copy(ids_in(plan.removed, range), section.removed);
    };
    // A cell and a listed ID each cost a unit. The room for one message's cells is paid for already.
    const auto units = [](const Chosen &chosen) { return chosen.form == SectionForm::list ? chosen.bytes / sizeof(ShortId) : chosen.cells; };
    // All are paid for before any is encoded: new encodings are charged too, whatever is left.
    auto paid = answer.room;
    std::size_t payable{}, sent{};
    for (; payable < parts.size(); ++payable) {
        const auto cost = units(parts[payable].set) + units(parts[payable].candidates);
        if (cost > paid) {
            if (!can_pay(answer.state, cost - paid)) break;
            charge(answer.state, cost - paid);
            paid = cost;
        }
        paid -= cost;
    }
    for (const auto &part : std::span(parts).first(payable)) {
        const auto range = id_range(part.split, part.part);
        SetReply reply;
        reply.header = poll.header;
        reply.root_vote = answer.root;
        reply.split = part.split;
        reply.part = part.part;
        fill(reply.set, part.set, set, range);
        fill(reply.candidates, part.candidates, candidates, range);
        if (part.set.form == SectionForm::sketch) {
            // The whole active set has a cache of its own (§12).
            if (part.split != 0) encode(advertised, set, range, part.set.cells, reply.set.cells);
            else if (!encode_raw(answer, part.set.cells, reply.set.cells)) break;
        }
        if (part.candidates.form == SectionForm::sketch) encode(voted, candidates, range, part.candidates.cells, reply.candidates.cells);
        send_message(peer, reply);
        ++sent;
    }
    if (sent == 0) return false;
    if (sent != parts.size()) ++counters_.replies_cut_by_budget;
    refund(answer.state, paid);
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
    detail::SectionPlan candidate_part;
    if (differences) {
        if (history == nullptr && !exclusions.empty()) collect_candidates(candidates);
        candidate_part.ids = raw;
        if (!exclusions.empty()) candidate_part = candidate_plan(poll, state, candidates);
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
    if (!(differences ? answer_differences(peer, answer, residual, candidate_part) : answer_v3(peer, answer))) {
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
