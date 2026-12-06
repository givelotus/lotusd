// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// PROVISIONAL built-in sizing (§6.8). The policy picks an operating point on a calibration: it
// estimates d_hat, which only ever respects lower bounds, and asks the model for S_q(d_hat); the
// node sends min(room, max(fallback_floor_cells, that)). With no model in Config, the model is the
// uncalibrated profile below, with a zero digest and no q (Q38). A host selects the embedded
// calibration of sizing_calibration.h with calibrated_sizing_model(q). Nothing here can change a
// root, what a decoded reply votes or a REPLY_MATCH.
#include "sizing_builtin.h"
#include <snowstorm/v2/evidence.h>
#include "../difference_floor.h"
#include "../occupancy_estimate.h"
#include <algorithm>
#include <new>
namespace snowstorm::v2 {
SizingModel::~SizingModel() = default;
SizingPolicy::~SizingPolicy() = default;
namespace detail {
namespace {
/** One cell decodes one or two items, and beyond that the rate is about 13/16 cell per item
 * plus a margin. A provisional profile, not a calibration: its digest is zero and it has no q.
 * It is not at or above the porting ledger's daemon q99 at every d: it falls short at d=32 (34
 * against 35) and d=64 (60 against 61). */
class BuiltinSizingModel final : public SizingModel {
public:
    std::uint64_t required_symbols(std::uint64_t d) const noexcept override {
        if (d <= 2) return 1;
        const auto scaled = static_cast<unsigned __int128>(d) * 13 / 16 + 8;
        return scaled > UINT64_MAX ? UINT64_MAX : static_cast<std::uint64_t>(scaled);
    }
    Rational decode_probability(std::uint64_t d, std::uint64_t prefix) const noexcept override {
        // floor(13d/16)+8 is below the embedded calibration's q99 at 53 grid points (d=17..166, by
        // up to 3 cells) and at or above its q90 everywhere, so q90 is the most it can claim.
        return prefix >= required_symbols(d) ? Rational{9, 10} : Rational{0, 1};
    }
    std::array<Byte, 32> digest() const noexcept override { return {}; }
};
constexpr std::uint64_t COLD_PREFIX = 16;
class BuiltinSizingPolicy final : public SizingPolicy {
    struct Sample { std::uint64_t difference{}; bool censored{}; };
    std::shared_ptr<const SizingModel> model_;
    SizingConfig config_;
    std::vector<Sample> active_;
    std::uint64_t prefix_{};
    /** §6.8: the designated first-round history, carried over a tip and rescaled. */
    bool first_round_{true};
    std::optional<std::uint64_t> history_;
    /** Scratch for converting the lent residual to the estimator's type. Grown only to the
     * largest list seen, and counted by the node through workspace_bytes(). */
    mutable std::vector<snowstorm::detail::OccupancyCell> cells_;
public:
    BuiltinSizingPolicy(std::shared_ptr<const SizingModel> model, const SizingConfig &config) : model_(std::move(model)), config_(config) {
        active_.reserve(std::min<std::size_t>(config.max_samples_per_bank, MAX_SAMPLE_SIZE));
    }
    void record(const SizingSample &sample) noexcept override {
        if (active_.size() == active_.capacity()) return;
        if (const auto *decoded = std::get_if<DecodedObservation>(&sample)) {
            active_.push_back({decoded->current_difference, false});
        } else if (const auto *failed = std::get_if<CensoredFailure>(&sample)) {
            active_.push_back({std::max(failed->lower_bound, failed->cells_received), true});
        }
    }
    PollShape next_poll(const RoundSizingSummary &summary, std::uint64_t, std::uint64_t cap) noexcept override {
        const auto clamp = [&](std::uint64_t n) { return std::clamp<std::uint64_t>(n, std::min(config_.poll_floor_cells, cap), cap); };
        if (!active_.empty()) {
            // Upper median, with a censored sample above every uncensored one.
            const auto order = [](const Sample &a, const Sample &b) {
                if (a.censored != b.censored) return b.censored;
                return a.difference < b.difference;
            };
            const auto middle = active_.begin() + static_cast<std::ptrdiff_t>(active_.size() / 2);
            std::nth_element(active_.begin(), middle, active_.end(), order);
            const auto chosen = *middle;
            if (first_round_) {
                history_ = chosen.difference;
                first_round_ = false;
            }
            if (chosen.censored) {
                const auto base = prefix_ == 0 ? COLD_PREFIX : prefix_;
                const auto doubled = base > cap / 2 ? cap : 2 * base;
                prefix_ = clamp(std::max(doubled, model_->required_symbols(chosen.difference)));
            } else {
                prefix_ = clamp(model_->required_symbols(chosen.difference));
            }
            active_.clear();
        } else if (summary.fallback_replies != 0 && summary.decoded_replies == 0 && summary.match_or_diff_replies == 0) {
            const auto base = prefix_ == 0 ? COLD_PREFIX : prefix_;
            prefix_ = clamp(base > cap / 2 ? cap : 2 * base);
        }
        if (prefix_ == 0) return {PollMode::probe, 0};
        return {PollMode::prefix, prefix_};
    }
    std::uint64_t fallback_cells(const FallbackInput &input, std::uint64_t cap) const noexcept override {
        // A forged pattern steers this estimate, which is why the caller caps the result by
        // reply_cell_room (§6.8); it can only change how many cells are sent.
        const auto gap = input.local_set_size > input.remote_set_size ? input.local_set_size - input.remote_set_size
                                                                      : input.remote_set_size - input.local_set_size;
        const auto floor = snowstorm::detail::honest_difference_floor(input.decoded_before_stall, 1, Error::ok);
        // d_hat: the lower bounds first. An estimate from the residual may only raise it, and an
        // empty or all-empty residual is never an upper bound (§6.8).
        auto difference = std::max(gap, floor ? floor->at_least : 3);
        if (!input.residual_cells.empty() && input.workspace.size() >= input.residual_cells.size()) {
            const auto estimated = estimate(input, difference);
            if (estimated) difference = std::max(difference, *estimated);
            else difference = std::max(difference, input.nonzero_residuals > 0 ? 2 * input.poll_cells : 0);
        }
        return std::clamp<std::uint64_t>(model_->required_symbols(difference), 1, std::max<std::uint64_t>(cap, 1));
    }
    void on_epoch_rollover() noexcept override {
        active_.clear();
        prefix_ = 0;
        first_round_ = true;
        history_.reset();
    }
    void on_tip_reset(std::uint64_t previous, std::uint64_t next) noexcept override {
        active_.clear();
        prefix_ = 0;
        first_round_ = true;
        if (history_ && previous != 0) {
            const auto scaled = static_cast<unsigned __int128>(*history_) * next / previous;
            const auto difference = scaled > UINT64_MAX ? UINT64_MAX : static_cast<std::uint64_t>(scaled);
            prefix_ = std::max(config_.poll_floor_cells, model_->required_symbols(difference));
        }
        history_.reset();
    }
private:
    std::optional<std::uint64_t> estimate(const FallbackInput &input, std::uint64_t lower) const noexcept {
        try {
            cells_.resize(input.residual_cells.size());
        } catch (const std::bad_alloc &) {
            return std::nullopt;
        }
        for (std::size_t i = 0; i < cells_.size(); ++i) cells_[i] = {input.residual_cells[i].index, input.residual_cells[i].empty};
        // Field-for-field the same record: both name a log and a probability.
        static_assert(sizeof(ResidualTerm) == sizeof(snowstorm::detail::OccupancyTerm));
        auto terms = std::span(reinterpret_cast<snowstorm::detail::OccupancyTerm *>(input.workspace.data()), input.workspace.size());
        snowstorm::detail::OccupancyConfig config;
        config.lower_bound = std::max<std::uint64_t>(lower, 1);
        config.upper_bound = std::min<std::uint64_t>(snowstorm::detail::MAX_OCCUPANCY_DIFFERENCE,
                                                     std::max(config.lower_bound, input.local_set_size + input.remote_set_size));
        const auto result = snowstorm::detail::estimate_occupancy(cells_, terms, config);
        if (result.status == snowstorm::detail::OccupancyStatus::estimate) return result.value;
        return std::nullopt;
    }
};
} // namespace
std::shared_ptr<const SizingModel> make_builtin_sizing_model() { return std::make_shared<const BuiltinSizingModel>(); }
std::shared_ptr<SizingPolicy> make_builtin_sizing_policy(std::shared_ptr<const SizingModel> model, const SizingConfig &config) {
    return std::make_shared<BuiltinSizingPolicy>(std::move(model), config);
}
} // namespace detail
} // namespace snowstorm::v2
