// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <snowstorm/v2/reply_order.h>
#include <algorithm>
#include <functional>
#include <limits>
#include <tuple>
namespace snowstorm::v2 {
namespace {
/** The bytes of the whole reply that one message of it implies: its parts are alike. */
std::uint64_t implied_size(ByteSpan frame) noexcept {
    constexpr std::size_t SPLIT_OFFSET = COMMON_HEADER_BYTES + sizeof(Root);
    if (frame[0] != WIRE_VERSION_DIFFERENCES || frame[1] != static_cast<Byte>(Kind::reply) || frame.size() <= SPLIT_OFFSET) return frame.size();
    // Past any size there is, and the shift stays defined.
    return static_cast<std::uint64_t>(frame.size()) << std::min<unsigned>(frame[SPLIT_OFFSET], 40);
}
} // namespace
void ReplyOrder::admitted(Time now) noexcept {
    const auto tick = now / TICK;
    if (admitted_.empty() || admitted_.back().first != tick) {
        while (!admitted_.empty() && (tick - admitted_.front().first) * TICK > config_.lag) {
            admitted_total_ -= admitted_.front().second;
            admitted_.pop_front();
        }
        admitted_.emplace_back(tick, 0);
    }
    ++admitted_.back().second;
    ++admitted_total_;
}
std::uint64_t ReplyOrder::own_allowance(Time now) const noexcept {
    auto recent = admitted_total_;
    for (const auto &[tick, count] : admitted_) {
        if ((now / TICK - tick) * TICK <= config_.lag) break;
        recent -= count;
    }
    const auto bytes = static_cast<double>(recent) * config_.bytes_per_difference + static_cast<double>(config_.floor_bytes);
    return static_cast<std::uint64_t>(std::min(bytes, static_cast<double>(config_.full_bytes)));
}
std::uint64_t ReplyOrder::allowance(Time now) const noexcept {
    return std::max(own_allowance(now), std::min(config_.full_bytes, std::max(most_now_, most_before_)));
}
/** The largest size that more than half of the peers polled reach, those not heard from counting as 0. So less
 * than half of them can't raise it, whatever they send. */
std::uint64_t ReplyOrder::reached_by_most() const {
    std::vector<std::uint64_t> sizes;
    sizes.reserve(round_.size());
    for (const auto &[peer, slot] : round_) sizes.push_back(slot.size);
    if (sizes.empty()) return 0;
    const auto middle = sizes.begin() + static_cast<std::ptrdiff_t>(sizes.size() / 2);
    std::nth_element(sizes.begin(), middle, sizes.end(), std::greater<>{});
    return *middle;
}
void ReplyOrder::round_opened(std::span<const std::pair<PeerId, PollId>> polls) {
    most_before_ = most_now_;
    most_now_ = 0;
    round_.clear();
    for (const auto &[peer, poll] : polls) round_[peer].poll = poll;
}
void ReplyOrder::round_dropped() {
    round_.clear();
    most_now_ = most_before_ = 0;
}
void ReplyOrder::peer_gone(PeerId peer) {
    round_.erase(peer);
    fetches_.erase(peer);
    if (const auto found = waiting_.find(peer); found != waiting_.end()) {
        for (const auto &frame : found->second) waiting_bytes_ -= frame.charged;
        waiting_frames_ -= found->second.size();
        waiting_.erase(found);
    }
}
void ReplyOrder::fetched(PeerId peer, bool real) noexcept {
    constexpr std::uint32_t MEMORY = 100000;
    auto &seen = fetches_[peer];
    ++(real ? seen.real : seen.missing);
    // Older ones fade, so a peer can recover and can't live on its past.
    if (seen.real + seen.missing >= MEMORY) seen = {seen.real / 2, seen.missing / 2};
}
bool ReplyOrder::unproven(PeerId peer) const noexcept {
    // An honest peer asked for 65,532 bodies at once serves a third of them before the rest time out.
    constexpr std::uint32_t ENOUGH = 1000, SHARE = 16;
    const auto found = fetches_.find(peer);
    return found != fetches_.end() && found->second.missing >= ENOUGH && found->second.missing / SHARE > found->second.real;
}
const ReplyOrder::Slot *ReplyOrder::awaited(PeerId peer, ByteSpan frame) const {
    const auto slot = round_.find(peer);
    if (slot == round_.end()) return nullptr;
    const auto reply = peek_correlation(frame);
    return reply && reply->poll_id == slot->second.poll ? &slot->second : nullptr;
}
void ReplyOrder::arrived(PeerId peer, ByteSpan frame) {
    if (awaited(peer, frame) == nullptr) return;
    auto &slot = round_.find(peer)->second;
    slot.came += frame.size();
    const auto size = std::max({slot.size, slot.came, implied_size(frame)});
    if (size == slot.size) return;
    slot.size = size;
    most_now_ = reached_by_most();
}
bool ReplyOrder::expected(PeerId peer, ByteSpan frame, Time now) const {
    const auto *slot = awaited(peer, frame);
    return slot == nullptr || slot->size <= (unproven(peer) ? config_.floor_bytes : allowance(now));
}
void ReplyOrder::wait(Waiting frame) {
    ++waiting_frames_;
    waiting_bytes_ += frame.charged;
    auto &queue = waiting_[frame.peer];
    queue.push_back(std::move(frame));
}
std::optional<ReplyOrder::Waiting> ReplyOrder::next(Time now, bool idle, bool pressed) {
    if (waiting_.empty()) return std::nullopt;
    const bool any = idle || pressed || now >= resume_;
    auto best = waiting_.end();
    std::tuple<int, std::uint64_t> best_rank{};
    for (auto at = waiting_.begin(); at != waiting_.end(); ++at) {
        const auto &frame = at->second.front().frame;
        std::tuple<int, std::uint64_t> rank{0, 0};
        if (!expected(at->first, frame, now)) {
            if (!any) continue;
            rank = {unproven(at->first) ? 2 : 1, round_.find(at->first)->second.read + frame.size()};
        }
        if (best == waiting_.end() || rank < best_rank) { best = at; best_rank = rank; }
    }
    if (best == waiting_.end()) return std::nullopt;
    auto frame = std::move(best->second.front());
    best->second.pop_front();
    if (best->second.empty()) waiting_.erase(best);
    --waiting_frames_;
    waiting_bytes_ -= frame.charged;
    if (awaited(frame.peer, frame.frame) != nullptr) round_.find(frame.peer)->second.read += frame.frame.size();
    return frame;
}
} // namespace snowstorm::v2
