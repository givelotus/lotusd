// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.27 §10's new Stats fields, read through one adapter. The contract names what is reported, not the
// members, and stats.h doesn't have them yet, so each accessor detects a member under the name below and returns
// nullopt while it's missing. A case then fails with "not reported" instead of failing to compile. When the node lane
// adds the fields under other names, only this file changes.
//
//   Stats::open_backlog             open backlog size
//   Stats::oldest_open_admitted     admitting-event time of the oldest open body, empty with no open body
//   Stats::epoch_started            working epoch's start time
//   Stats::epoch_elapsed            its elapsed time
//   Stats::epoch_rounds             rounds so far in it
//   BatchObservation::duration      a batch's time from its epoch's cut to its freeze
//   Counters::fallback_decoded_full, fallback_decoded_partial, fallback_undecoded, rescue_completions
//   Stats::sizing_digest            SizingModel::digest(), all zero with no table
//   Counters::yield_trial_rounds, yields   v5.29 §§6.11,10 (v5.33 removes yield_fetches)
//   Counters::yield_moves_refused          v5.31 §§6.11,10,12 (C4)
#pragma once
#include <snowstorm/v2/stats.h>
#include <array>
#include <cstdint>
#include <optional>

namespace snowstorm::v2::test::v527 {
template <class S> std::optional<std::uint64_t> open_backlog(const S &s) {
    if constexpr (requires { s.open_backlog; }) return static_cast<std::uint64_t>(s.open_backlog);
    else return std::nullopt;
}
/** Outer empty: not reported. Inner empty: reported, with no open body. */
template <class S> std::optional<std::optional<Time>> oldest_open_admitted(const S &s) {
    if constexpr (requires { s.oldest_open_admitted; }) return std::optional<Time>(s.oldest_open_admitted);
    else return std::nullopt;
}
template <class S> std::optional<Time> epoch_started(const S &s) {
    if constexpr (requires { s.epoch_started; }) return static_cast<Time>(s.epoch_started);
    else return std::nullopt;
}
template <class S> std::optional<Time> epoch_elapsed(const S &s) {
    if constexpr (requires { s.epoch_elapsed; }) return static_cast<Time>(s.epoch_elapsed);
    else return std::nullopt;
}
template <class S> std::optional<std::uint64_t> epoch_rounds(const S &s) {
    if constexpr (requires { s.epoch_rounds; }) return static_cast<std::uint64_t>(s.epoch_rounds);
    else return std::nullopt;
}
template <class B> std::optional<Time> batch_duration(const B &b) {
    if constexpr (requires { b.duration; }) return static_cast<Time>(b.duration);
    else return std::nullopt;
}
struct DecodeOutcomes {
    std::uint64_t full{}, partial{}, none{}, rescues{};
};
template <class S> std::optional<DecodeOutcomes> decode_outcomes(const S &s) {
    if constexpr (requires {
                      s.counters.fallback_decoded_full;
                      s.counters.fallback_decoded_partial;
                      s.counters.fallback_undecoded;
                      s.counters.rescue_completions;
                  }) {
        return DecodeOutcomes{s.counters.fallback_decoded_full, s.counters.fallback_decoded_partial, s.counters.fallback_undecoded,
                              s.counters.rescue_completions};
    } else {
        return std::nullopt;
    }
}
template <class S> std::optional<std::array<Byte, 32>> sizing_digest(const S &s) {
    if constexpr (requires { s.sizing_digest; }) return std::array<Byte, 32>(s.sizing_digest);
    else return std::nullopt;
}
struct YieldCounters {
    std::uint64_t trial_rounds{}, yields{};
};
template <class S> std::optional<YieldCounters> yield_counters(const S &s) {
    if constexpr (requires {
                      s.counters.yield_trial_rounds;
                      s.counters.yields;
                  }) {
        return YieldCounters{s.counters.yield_trial_rounds, s.counters.yields};
    } else {
        return std::nullopt;
    }
}
template <class S> std::optional<std::uint64_t> yield_moves_refused(const S &s) {
    if constexpr (requires { s.counters.yield_moves_refused; }) return static_cast<std::uint64_t>(s.counters.yield_moves_refused);
    else return std::nullopt;
}
} // namespace snowstorm::v2::test::v527
