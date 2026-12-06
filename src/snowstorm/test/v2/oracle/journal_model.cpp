// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "journal_model.h"
#include <algorithm>

namespace snowstorm_v2_oracle::journal {
HostJournal::HostJournal(std::size_t capacity, Hash32 context) : capacity_(capacity), context_(context) {}
void HostJournal::admit(const Body &body_in) {
    Body body = body_in;
    body.incarnation = next_incarnation_++;
    live_[body.key] = body;
    const u64 seq = ++seq_;
    if (entries_.size() >= capacity_) {
        overflowed_ = true;
        return;
    }
    entries_.push_back(Admitted{body, seq});
}
void HostJournal::remove(const Key &key) {
    const auto it = live_.find(key);
    if (it == live_.end()) return;
    const u64 incarnation = it->second.incarnation;
    live_.erase(it);
    const u64 seq = ++seq_;
    if (entries_.size() >= capacity_) {
        overflowed_ = true;
        return;
    }
    entries_.push_back(Removed{key, incarnation, seq});
}
void HostJournal::begin_section() {
    in_section_ = true;
    section_mark_ = entries_.size();
}
void HostJournal::end_section(bool tip_changed, const Hash32 &new_context, bool disconnected) {
    in_section_ = false;
    if (!tip_changed) return;
    // Entries of the section are covered by the mark, and so are not forwarded.
    entries_.resize(std::min(entries_.size(), section_mark_));
    context_ = new_context;
    TipSettled mark;
    mark.context = new_context;
    mark.seq = ++seq_;
    mark.disconnected = disconnected;
    // The slot never overflows; a newer mark replaces an unread one.
    tip_slot_ = std::move(mark);
    overflowed_ = false;
    overflow_announced_ = false;
    captured_.reset();
    entries_.clear();
}
void HostJournal::clear_outside_tip() {
    std::vector<Key> keys;
    for (const auto &[key, body] : live_) keys.push_back(key);
    for (const auto &key : keys) remove(key);
}
void HostJournal::capture() {
    Resync resync;
    resync.context = context_;
    resync.seq = seq_;
    for (const auto &[key, body] : live_) resync.entries.push_back(body);
    captured_ = std::move(resync);
    // §1.5 item 6: anything at or below S is covered; anything later is held and delivered after it.
    entries_.clear();
    overflowed_ = false;
}
std::vector<Event> HostJournal::drain() {
    std::vector<Event> out;
    if (tip_slot_) {
        auto mark = std::move(*tip_slot_);
        tip_slot_.reset();
        for (const auto &[key, body] : live_) mark.surviving.push_back(body);
        out.emplace_back(std::move(mark));
        return out;
    }
    if (overflowed_ && !overflow_announced_) {
        overflow_announced_ = true;
        out.emplace_back(Overflowed{context_});
    }
    if (captured_) {
        out.emplace_back(std::move(*captured_));
        captured_.reset();
        overflow_announced_ = false;
    } else if (overflow_announced_) {
        return out;
    }
    while (!entries_.empty() && !in_section_) {
        std::visit([&](auto &entry) { out.emplace_back(std::move(entry)); }, entries_.front());
        entries_.pop_front();
    }
    return out;
}

Result LiveSet::apply(const Event &event) {
    if (const auto *tip = std::get_if<TipSettled>(&event)) {
        if (has_tip_ && tip->seq <= last_) {
            ++stale_;
            return Result::stale;
        }
        has_tip_ = true;
        ++generation_;
        context_ = tip->context;
        last_ = tip->seq;
        live_.clear();
        frozen_.clear();
        archived_not_live_ = 0;
        resync_pending_ = false;
        if (tip->surviving.size() > max_set_size_) {
            // §11.3: moves to the tip, tracks none, sets resync_pending and capacity.
            resync_pending_ = true;
            return Result::capacity;
        }
        for (const auto &body : tip->surviving) live_[body.key] = body;
        return Result::applied;
    }
    if (!has_tip_) return Result::no_tip;
    if (const auto *admitted = std::get_if<Admitted>(&event)) {
        if (admitted->seq <= last_) {
            ++stale_;
            return Result::stale;
        }
        const auto it = live_.find(admitted->body.key);
        if (it != live_.end() && it->second.incarnation == admitted->body.incarnation) {
            last_ = admitted->seq;
            return Result::duplicate;
        }
        if (it != live_.end()) return Result::contract_error;
        const bool archived = frozen_.contains(admitted->body.key);
        if (!archived && live_.size() + archived_not_live_ >= max_set_size_) {
            last_ = admitted->seq;
            return Result::capacity;
        }
        last_ = admitted->seq;
        if (archived && archived_not_live_ > 0) --archived_not_live_;
        live_[admitted->body.key] = admitted->body;
        return Result::applied;
    }
    if (const auto *removed = std::get_if<Removed>(&event)) {
        if (removed->seq <= last_) {
            ++stale_;
            return Result::stale;
        }
        last_ = removed->seq;
        const auto it = live_.find(removed->key);
        if (it == live_.end() || it->second.incarnation != removed->incarnation) {
            ++ghost_;
            return Result::ghost;
        }
        live_.erase(it);
        if (frozen_.contains(removed->key)) ++archived_not_live_;
        return Result::applied;
    }
    if (const auto *overflow = std::get_if<Overflowed>(&event)) {
        if (overflow->context != context_) {
            ++stale_;
            return Result::stale;
        }
        resync_pending_ = true;
        return Result::applied;
    }
    const auto &resync = std::get<Resync>(event);
    if (resync.context != context_ || resync.seq < last_) {
        ++stale_;
        return Result::stale;
    }
    // §11.2: the live bodies after the diff, with archived not-live bodies, within M.
    std::size_t archived = 0;
    {
        std::set<Key> incoming;
        for (const auto &body : resync.entries) incoming.insert(body.key);
        for (const auto &key : frozen_) {
            if (!incoming.contains(key)) ++archived;
        }
        if (incoming.size() + archived > max_set_size_) return Result::capacity;
    }
    live_.clear();
    for (const auto &body : resync.entries) live_[body.key] = body;
    archived_not_live_ = archived;
    last_ = resync.seq;
    resync_pending_ = false;
    return Result::applied;
}
} // namespace snowstorm_v2_oracle::journal
