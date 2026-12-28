// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// §6.12 collision repair. A normal round spends one comparison here: nothing in this file holds
// state or bytes until the trigger fires.

#include "node_impl.h"
#include "rng.h"
#include "siphash.h"

#include <snowstorm/short_id.h>

#include <algorithm>
#include <array>

namespace snowstorm::v2 {
namespace {
constexpr std::size_t MAX_RANGES{16}, MAX_REPAIR_FETCHES{8};

std::uint64_t nonce_word(const Nonce &nonce, std::size_t offset) noexcept {
    std::uint64_t value{};
    for (std::size_t i = 0; i < 8; ++i) value |= std::uint64_t{nonce[offset + i]} << (8 * i);
    return value;
}
/** §6.12 step 2: SipHash-2-4_nonce(b || LE64(short_id) || tx_hash), for b in {3, 4}, folded by XOR. */
void fold_body(const Nonce &nonce, ShortId id, const TxHash &hash, Proof &value) noexcept {
    std::array<std::uint8_t, 1 + 8 + 32> message;
    for (std::size_t i = 0; i < 8; ++i) message[1 + i] = static_cast<std::uint8_t>(id >> (8 * i));
    std::copy(hash.begin(), hash.end(), message.begin() + 9);
    const auto k0 = nonce_word(nonce, 0), k1 = nonce_word(nonce, 8);
    for (std::size_t half = 0; half < 2; ++half) {
        message[0] = static_cast<std::uint8_t>(3 + half);
        const auto word = detail::siphash(k0, k1, message.data(), message.size());
        for (std::size_t i = 0; i < 8; ++i) value[half * 8 + i] ^= static_cast<std::uint8_t>(word >> (8 * i));
    }
}
/** §6.12 step 1: split a range by rank in the sorted IDs it holds. Up to `parts` ranges: a single
 * ID becomes a range lo=hi, and larger chunks cover the gaps up to the next chunk. */
void split_by_rank(std::span<const ShortId> ids, RepairRange range, std::size_t parts, std::vector<RepairRange> &out) {
    const auto first = std::lower_bound(ids.begin(), ids.end(), range.lo);
    const auto last = std::upper_bound(first, ids.end(), range.hi);
    const auto count = static_cast<std::size_t>(last - first);
    if (count == 0) return;
    if (count <= parts) {
        for (auto it = first; it != last; ++it) out.push_back({*it, *it});
        return;
    }
    for (std::size_t part = 0; part < parts; ++part) {
        const auto begin = first + static_cast<std::ptrdiff_t>(count * part / parts);
        const auto end = first + static_cast<std::ptrdiff_t>(count * (part + 1) / parts);
        out.push_back({part == 0 ? range.lo : *begin, end == last ? range.hi : *end - 1});
    }
}
} // namespace

void SnowstormNode::Impl::collect_candidate_bodies(const detail::BatchRecord *history, std::vector<BodyPtr> &out) const {
    if (history == nullptr) {
        out.reserve(candidate_ids_);
        for (const auto &[id, body] : by_id_) if (body->in_w) out.push_back(body);
    } else {
        out.reserve(history->ids.size());
        for (const auto id : history->ids) {
            const auto range = by_id_.equal_range(id);
            for (auto it = range.first; it != range.second; ++it) {
                if (it->second->cls == BodyClass::frozen) out.push_back(it->second);
            }
        }
    }
    std::sort(out.begin(), out.end(), [](BodyPtr a, BodyPtr b) { return a->id != b->id ? a->id < b->id : a->key() < b->key(); });
}
/** Count, XOR and, where asked, the hashes of the bodies a range holds. `bodies` is sorted by ID. */
void SnowstormNode::Impl::repair_summary(const Nonce &nonce, std::span<const BodyPtr> bodies, RepairRange range, RepairRangeReply &out, bool list_hashes) const {
    const auto first = std::lower_bound(bodies.begin(), bodies.end(), range.lo, [](BodyPtr body, ShortId id) { return body->id < id; });
    ShortId previous{};
    bool any = false;
    out.count = 0;
    out.xor_value = Proof{};
    for (auto it = first; it != bodies.end() && (*it)->id <= range.hi; ++it) {
        const auto body = *it;
        if (!any || body->id != previous) ++out.count;
        any = true;
        previous = body->id;
        fold_body(nonce, body->id, body->tx->tx_hash(), out.xor_value);
        if (list_hashes && out.hashes.size() < config_.repair_bucket_max) out.hashes.push_back(body->tx->tx_hash());
    }
}
/** §6.12, trigger. Called at a round end without root success. */
void SnowstormNode::Impl::start_repair() {
    std::vector<PeerId> reporters;
    for (const auto &slot : round_.slots) {
        if (slot.same_ids) reporters.push_back(slot.peer);
    }
    const auto required = std::max<std::uint64_t>(2, (std::uint64_t{round_.k} + 7) / 8);
    if (!reporters.empty() && reporters.size() < required) ++counters_.repairs_short_of_reporters;
    if (reporters.size() < required || repairs_.size() >= config_.repair_concurrency) return;
    std::erase_if(reporters, [&](PeerId peer) {
        const auto running = std::any_of(repairs_.begin(), repairs_.end(), [&](const auto &session) { return session.peer == peer; });
        const auto timing = peer_timing_.find(peer);
        if (running || timing == peer_timing_.end()) return true;
        const auto &started = timing->second.repair_started;
        return started.has_value() && now_ - *started < config_.repair_peer_interval;
    });
    if (reporters.empty() || next_poll_id_ == UINT64_MAX) return;
    const auto peer = reporters[static_cast<std::size_t>(detail::bounded(rng_state_, reporters.size()))];
    std::vector<ShortId> ids;
    collect_candidates(ids);
    detail::RepairSession session;
    session.peer = peer;
    split_by_rank(ids, {0, UINT64_MAX}, MAX_RANGES, session.ranges);
    if (session.ranges.empty()) return;
    peer_timing_.find(peer)->second.repair_started = now_;
    ++counters_.repairs_started;
    repairs_.push_back(std::move(session));
    send_repair_request(repairs_.back());
}
void SnowstormNode::Impl::send_repair_request(detail::RepairSession &session) {
    session.poll_id = next_poll_id_++;
    const auto first = detail::splitmix64(rng_state_);
    const auto second = detail::splitmix64(rng_state_);
    for (std::size_t i = 0; i < 8; ++i) {
        session.nonce[i] = static_cast<std::uint8_t>(first >> (8 * i));
        session.nonce[8 + i] = static_cast<std::uint8_t>(second >> (8 * i));
    }
    session.header = Header{tip_, epoch_, prefix_root_, session.poll_id, peers_.find(session.peer)->second.version};
    session.deadline = now_ <= INT64_MAX - config_.max_round_duration ? now_ + config_.max_round_duration : INT64_MAX;
    RepairReq request;
    request.header = session.header;
    request.nonce = session.nonce;
    request.root = working_root();
    request.ranges = session.ranges;
    send_message(session.peer, request);
    ++counters_.repair_polls;
}
/** §6.12, responder. It keeps no state beyond the per-connection interval. */
void SnowstormNode::Impl::handle_repair_request(PeerId peer, detail::PeerState &state, ByteSpan bytes) {
    const auto parsed = parse(bytes);
    switch (parsed.error) {
    case ParseError::ok: break;
    case ParseError::resource_limit: return;
    case ParseError::unsupported_version: return;
    case ParseError::count_overflow: misbehaved(peer, Misbehavior::count_overflow); return;
    case ParseError::oversize: misbehaved(peer, Misbehavior::oversize_or_limit); return;
    default: misbehaved(peer, Misbehavior::malformed_message); return;
    }
    const auto &request = std::get<RepairReq>(*parsed.message);
    const auto &header = request.header;
    if (!has_tip_ || header.tip_context != tip_) {
        send_abstain(peer, header, AbstainReason::tip_mismatch);
        return;
    }
    // §§6.12, 8.1: a tip that's off gives no historical service, and no reply.
    if (!on_) return;
    const detail::BatchRecord *history = nullptr;
    if (!select_state(header, history)) {
        send_abstain(peer, header, header.epoch > epoch_ ? AbstainReason::behind_epoch : AbstainReason::prefix_mismatch);
        return;
    }
    auto &timing = peer_timing_.find(peer)->second;
    const auto limited = timing.repair_served.has_value() && now_ - *timing.repair_served < config_.repair_serve_interval;
    if (limited) {
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    const std::uint64_t held = history != nullptr ? history->ids.size() : candidate_ids_;
    const auto cost = poll_base_ + held + request.ranges.size();
    refill(state);
    if (!can_pay(state, cost)) {
        ++counters_.responder_budget_abstentions;
        send_abstain(peer, header, AbstainReason::resource_limited);
        return;
    }
    charge(state, cost);
    timing.repair_served = now_;
    std::vector<BodyPtr> bodies;
    collect_candidate_bodies(history, bodies);
    RepairReply reply;
    reply.header = header;
    reply.root_vote = history != nullptr ? history->overlay_root : working_root();
    reply.ranges.resize(request.ranges.size());
    for (std::size_t i = 0; i < request.ranges.size(); ++i) {
        const auto range = request.ranges[i];
        repair_summary(request.nonce, bodies, range, reply.ranges[i], range.lo == range.hi);
    }
    send_message(peer, reply);
}
bool SnowstormNode::Impl::abort_repair_on_abstain(PeerId peer, PollId poll_id) {
    for (std::size_t i = 0; i < repairs_.size(); ++i) {
        if (repairs_[i].peer != peer || repairs_[i].poll_id != poll_id) continue;
        ++counters_.repair_aborted;
        end_repair(i);
        return true;
    }
    return false;
}
void SnowstormNode::Impl::end_repair(std::size_t index) {
    repairs_.erase(repairs_.begin() + static_cast<std::ptrdiff_t>(index));
    if (repairs_.empty()) std::vector<detail::RepairSession>{}.swap(repairs_);
}
/** §6.12, steps 2 to 4. Only a correlated frame is parsed, as in §6.5. */
void SnowstormNode::Impl::handle_repair_reply(PeerId peer, ByteSpan bytes) {
    std::size_t index = repairs_.size();
    PollId poll_id{};
    for (std::size_t i = 0; i < 8; ++i) poll_id |= std::uint64_t{bytes[COMMON_HEADER_BYTES - 8 + i]} << (8 * i);
    for (std::size_t i = 0; i < repairs_.size(); ++i) {
        if (repairs_[i].peer == peer && repairs_[i].poll_id == poll_id) { index = i; break; }
    }
    if (index == repairs_.size() || now_ > repairs_[index].deadline) {
        ++counters_.stale_replies;
        return;
    }
    const auto terminal = [&](std::optional<Misbehavior> reason) {
        if (reason) misbehaved(peer, *reason);
        ++counters_.repair_aborted;
        end_repair(index);
    };
    const auto parsed = parse(bytes);
    switch (parsed.error) {
    case ParseError::ok: break;
    case ParseError::resource_limit:
    case ParseError::unsupported_version: terminal(std::nullopt); return;
    case ParseError::count_overflow: terminal(Misbehavior::count_overflow); return;
    case ParseError::oversize: terminal(Misbehavior::oversize_or_limit); return;
    default: terminal(Misbehavior::malformed_message); return;
    }
    const auto &reply = std::get<RepairReply>(*parsed.message);
    auto &session = repairs_[index];
    const auto &header = reply.header;
    if (header.tip_context != session.header.tip_context || header.epoch != session.header.epoch ||
        header.prefix_root != session.header.prefix_root || reply.ranges.size() != session.ranges.size()) {
        terminal(Misbehavior::inconsistent_reply);
        return;
    }
    std::vector<BodyPtr> bodies;
    collect_candidate_bodies(nullptr, bodies);
    std::vector<ShortId> ids;
    ids.reserve(bodies.size());
    for (const auto body : bodies) ids.push_back(body->id);
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    std::vector<RepairRange> differing;
    std::vector<std::pair<ShortId, TxHash>> wanted;
    for (std::size_t i = 0; i < reply.ranges.size(); ++i) {
        const auto range = session.ranges[i];
        const auto &theirs = reply.ranges[i];
        const bool single = range.lo == range.hi;
        if (!single && !theirs.hashes.empty()) {
            terminal(Misbehavior::inconsistent_reply);
            return;
        }
        for (const auto &hash : theirs.hashes) {
            if (short_id(key_, hash) != range.lo) {
                terminal(Misbehavior::inconsistent_reply);
                return;
            }
        }
        RepairRangeReply mine;
        repair_summary(session.nonce, bodies, range, mine, false);
        // A differing count ends the repair: its premise, equal IDs, has failed.
        if (mine.count != theirs.count) {
            terminal(std::nullopt);
            return;
        }
        if (mine.xor_value == theirs.xor_value) continue;
        if (!single) {
            differing.push_back(range);
            continue;
        }
        for (const auto &hash : theirs.hashes) wanted.emplace_back(range.lo, hash);
    }
    for (const auto &[id, hash] : wanted) {
        if (repair_fetches_.size() >= MAX_REPAIR_FETCHES || records_.size() + repair_fetches_.size() >= limits_.max_pending ||
            next_token_ == UINT64_MAX) break;
        const auto key = std::find_if(by_id_.lower_bound(id), by_id_.upper_bound(id), [&, &wanted_hash = hash](const auto &entry) { return entry.second->tx->tx_hash() == wanted_hash; });
        if (key != by_id_.upper_bound(id)) continue;
        if (std::binary_search(repair_failed_.begin(), repair_failed_.end(), hash)) continue;
        const auto already = std::any_of(repair_fetches_.begin(), repair_fetches_.end(), [&, &wanted_hash = hash](const auto &fetch) { return fetch.hash == wanted_hash; });
        if (already) continue;
        detail::RepairFetch fetch;
        fetch.token = next_token_++;
        fetch.id = id;
        fetch.hash = hash;
        fetch.donor = peer;
        fetch.deadline = now_ <= INT64_MAX - config_.awaiting_admission_limit ? now_ + config_.awaiting_admission_limit : INT64_MAX;
        repair_fetches_.push_back(fetch);
        out_.emplace_back(FetchBody{peer, id, fetch.token, hash});
    }
    if (differing.empty()) {
        ++counters_.repairs_completed;
        end_repair(index);
        return;
    }
    // Narrow: about log16(M) requests. Ranges beyond the request limit wait for a later repair.
    std::vector<RepairRange> next;
    const auto share = std::max<std::size_t>(2, MAX_RANGES / differing.size());
    for (const auto range : differing) {
        if (next.size() + share > MAX_RANGES) break;
        split_by_rank(ids, range, share, next);
    }
    if (next.empty() || next_poll_id_ == UINT64_MAX) {
        end_repair(index);
        return;
    }
    session.ranges = std::move(next);
    send_repair_request(session);
}
/** §6.12 step 4: a failure that holds for the tip marks the hash, and an ID's rows in §7.1 stay as they are. */
bool SnowstormNode::Impl::repair_outcome(const BodyOutcome &event) {
    const auto found = std::find_if(repair_fetches_.begin(), repair_fetches_.end(), [&](const auto &fetch) { return fetch.token == event.fetch_id; });
    if (found == repair_fetches_.end()) return false;
    if (found->awaiting_admission) {  // §7.3: a completed token is stale.
        ++counters_.stale_body_outcomes;
        error_ = ApiError::stale_event;
        return true;
    }
    const auto status = static_cast<std::uint8_t>(event.status);
    const auto binding = static_cast<std::uint8_t>(event.binding);
    if (status > static_cast<std::uint8_t>(BodyStatus::held) || binding > static_cast<std::uint8_t>(BodyBinding::unbound)) {
        error_ = ApiError::host_contract_error;
        return true;
    }
    const bool matched = event.binding == BodyBinding::matched;
    if (event.status != BodyStatus::not_found && event.status != BodyStatus::invalid && !matched) {
        error_ = ApiError::host_contract_error;
        return true;
    }
    if (matched && event.status != BodyStatus::not_found && (!event.body_tx_hash || *event.body_tx_hash != found->hash)) {
        error_ = ApiError::host_contract_error;
        return true;
    }
    if (!valid_conflict_outpoints(event) || !valid_body_txid(event)) {
        error_ = ApiError::host_contract_error;
        return true;
    }
    if (event.status == BodyStatus::refused && event.refusal == RefusalReason::hold_limit) {
        apply_hold_limit_marks(event.conflict_outpoints);
        recompute_around(spenders_of(event.conflict_outpoints), false);
    }
    if (event.status == BodyStatus::refused && event.refusal == RefusalReason::hold_budget) ++counters_.hold_budget_refusals;
    if (event.status == BodyStatus::admitted || event.status == BodyStatus::held) {
        if (event.status == BodyStatus::held) ++counters_.held_bodies;
        found->awaiting_admission = true;
        return true;
    }
    const auto hash = found->hash;
    const auto donor = found->donor;
    repair_fetches_.erase(found);
    // Marks key by hash, and only an outcome that holds for the tip makes one, as §7.3's rows for the ID: a bound
    // body that is invalid, or a refusal other than for hold room. A donor without the body or with another is that
    // donor's fault, charged below, and hold room is transient, so a later repair may fetch the hash again.
    const bool for_the_tip = matched && (event.status == BodyStatus::invalid ||
                                         (event.status == BodyStatus::refused && event.refusal != RefusalReason::hold_limit &&
                                          event.refusal != RefusalReason::hold_budget));
    if (for_the_tip && repair_failed_.size() < limits_.max_failure_marks) {
        const auto at = std::lower_bound(repair_failed_.begin(), repair_failed_.end(), hash);
        if (at == repair_failed_.end() || *at != hash) repair_failed_.insert(at, hash);
    }
    if (event.status != BodyStatus::refused && peers_.count(donor) != 0) charge_mark(donor, true);
    return true;
}
/** §6.12 step 5: the body joins the live item as active, sharing its state. */
bool SnowstormNode::Impl::repair_admission(const AdmittedEntry &entry, ShortId id) {
    const auto hash = entry.tx->tx_hash();
    const auto found = std::find_if(repair_fetches_.begin(), repair_fetches_.end(), [&](const auto &fetch) { return fetch.id == id && fetch.hash == hash; });
    if (found == repair_fetches_.end()) return false;
    repair_fetches_.erase(found);
    const auto item = items_.find(id);
    if (is_idle() || item == items_.end() || item->second.active_bodies == 0 || conflicts_frozen(entry.tx->txid(), entry.tx->spent_inputs(), nullptr)) return false;
    const auto body = insert_body(entry, id);
    ++item->second.active_bodies;
    body->cls = BodyClass::active;
    --open_bodies_;
    ++active_bodies_;
    ++counters_.repair_bodies;
    report_double_final(body, false);
    arrive(body);
    recompute_around({body}, false);
    return true;
}
void SnowstormNode::Impl::clear_repairs() {
    std::vector<detail::RepairSession>{}.swap(repairs_);
    std::vector<detail::RepairFetch>{}.swap(repair_fetches_);
}
void SnowstormNode::Impl::expire_repairs() {
    for (std::size_t i = repairs_.size(); i-- > 0;) {
        if (now_ >= repairs_[i].deadline) {
            ++counters_.repair_aborted;
            end_repair(i);
        }
    }
    std::erase_if(repair_fetches_, [&](const auto &fetch) { return now_ >= fetch.deadline; });
}
void SnowstormNode::Impl::forget_repair_peer(PeerId peer) {
    std::erase_if(repairs_, [&](const auto &session) { return session.peer == peer; });
    std::erase_if(repair_fetches_, [&](const auto &fetch) { return fetch.donor == peer && !fetch.awaiting_admission; });
}
} // namespace snowstorm::v2
