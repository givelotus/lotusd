// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Measures the §6.8 decoder calibration S_q(d) on this core's own reply peeler and prints the
// embedded table's files. Offline only: the core never runs this; it consults the result.
//
// Rows are independent, so they may be generated in parallel and concatenated in grid order.
// From a clean checkout at the commit that holds this generator, with the build in $B:
//
//   ninja -C $B snowstorm-gen-sizing-table
//   G=$B/src/snowstorm/snowstorm-gen-sizing-table
//   $G grid | xargs -P4 -I{} sh -c "$G row {} > rows/{}.inc"
//   for d in $($G grid); do cat rows/$d.inc; done > src/snowstorm/src/v2/sizing_table_rows.inc
//   $G identity $(git rev-parse HEAD) > src/snowstorm/src/v2/sizing_table_identity.inc
//
// The trials and seed are fixed here and recorded in the identity; `row` and `identity` take
// no other input, so the same commit always produces the same bytes.
#include <snowstorm/schedule.h>
#include <snowstorm/v2/limits.h>
#include <snowstorm/v2/evidence.h>
#include <snowstorm/v2/wire.h>
#include "../peeler_engine.h"
#include "sizing_calibration.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
namespace {
using namespace snowstorm;
using namespace snowstorm::v2;
using namespace snowstorm::v2::detail;
using snowstorm::v2::Limits;
using snowstorm::detail::PeelerEngine;
constexpr std::uint64_t TRIALS = 2000;
constexpr std::uint64_t SEED = 0x736e6f7773746f72;  // "snowstor"
/** The largest configurable M (§6.2), so the node's reply-peel claim limit 2M+P never binds. */
constexpr std::uint64_t CALIBRATION_M = (MAX_MESSAGE_BYTES - 256) / 8;
/** {1..64} and round(64*1.1^k) up to 4096: the grid of the paper's calib_v=2, for comparison. */
std::vector<std::uint64_t> grid() {
    std::vector<std::uint64_t> out;
    for (std::uint64_t d = 1; d <= 64; ++d) out.push_back(d);
    for (int k = 1;; ++k) {
        const auto d = static_cast<std::uint64_t>(std::llround(64.0 * std::pow(1.1, k)));
        if (d > 4096) break;
        if (d > out.back()) out.push_back(d);
    }
    return out;
}
std::uint64_t splitmix(std::uint64_t &state) {
    state += 0x9e3779b97f4a7c15ULL;
    auto z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
Limits calibration_limits() {
    Limits limits;
    if (derive_limits(CALIBRATION_M, MAX_SAMPLE_SIZE, 1024, 0, 0, limits) != ApiError::ok) std::abort();
    return limits;
}
/** One difference: the residual cells [0,n) of `positive` (the peer's extra items) less
 * `negative` (this node's extra items, which are its reference), as a reply leaves them. */
class Trial {
    const Limits limits_;
    PeelerEngine engine_;
    std::vector<SignedItem> items_;
    std::vector<DecodeAudit> audits_;
    std::vector<ShortId> reference_;
    std::vector<IndexedCell> cells_;
    std::uint64_t count_{}, limit_{};
public:
    explicit Trial(const Limits &limits)
        : limits_(limits),
          engine_(PeelerCapacity{static_cast<std::size_t>(limits.max_item_records + limits.max_outbound_claims),
                                 static_cast<std::size_t>(limits.max_cells), static_cast<std::size_t>(limits.max_outbound_claims),
                                 limits.max_symbol_index},
                  PeelerCapacity{0, 0, 0, limits.max_symbol_index}) {}
    void draw(std::uint64_t d, std::uint64_t trial, std::uint64_t max_cells) {
        std::uint64_t state = SEED ^ (d * 0x100000001b3ULL) ^ (trial * 0xc2b2ae3d27d4eb4fULL);
        (void)splitmix(state);
        std::vector<SignedItem> drawn;
        for (;;) {
            drawn.clear();
            while (drawn.size() < d) {
                const auto id = splitmix(state);
                const auto sign = (splitmix(state) & 1) != 0 ? Sign::positive : Sign::negative;
                if (id != 0) drawn.push_back({id, sign});
            }
            // A repeated 64-bit ID is redrawn whole, so every trial has exactly d distinct items.
            auto ids = drawn;
            std::sort(ids.begin(), ids.end(), [](const SignedItem &a, const SignedItem &b) { return a.item < b.item; });
            const auto same = [](const SignedItem &a, const SignedItem &b) { return a.item == b.item; };
            if (std::adjacent_find(ids.begin(), ids.end(), same) == ids.end()) break;
        }
        reference_.clear();
        for (const auto &item : drawn) if (item.sign == Sign::negative) reference_.push_back(item.item);
        std::sort(reference_.begin(), reference_.end());
        cells_.assign(static_cast<std::size_t>(max_cells), IndexedCell{});
        for (std::size_t i = 0; i < cells_.size(); ++i) cells_[i].index = i;
        for (const auto &item : drawn) {
            const auto powers = item_powers(item.item);
            ScheduleIterator iterator(item.item, max_cells - 1);
            while (const auto index = iterator.next()) {
                if (cell_add(cells_[static_cast<std::size_t>(*index)].cell, powers, item.sign) != Error::ok) std::abort();
            }
        }
    }
    /** As SnowstormNode's reply peel: a fresh reset, the residual, and the claim limit. */
    bool decodes(std::uint64_t n) {
        const auto claim_limit = limits_.max_outbound_claims;
        PeelerCapacity needed = engine_.storage();
        needed.max_symbols = std::max<std::size_t>(needed.max_symbols, n);
        needed.max_claims = std::max<std::size_t>(needed.max_claims, static_cast<std::size_t>(std::min<std::uint64_t>(claim_limit, 4 * n + 16)));
        needed.max_reference_items = std::max<std::size_t>(needed.max_reference_items, reference_.size() + needed.max_claims);
        engine_.reserve_storage(needed);
        items_.resize(needed.max_claims);
        audits_.resize(needed.max_claims);
        if (engine_.reset(reference_) != Error::ok) std::abort();
        if (engine_.append_residual(std::span<const IndexedCell>(cells_).first(static_cast<std::size_t>(n))) != Error::ok) std::abort();
        count_ = 0;
        limit_ = claim_limit;
        DecodePolicy policy;
        policy.context = this;
        policy.accept = [](void *context, const DecodeResult &decoded) noexcept -> Error {
            auto &self = *static_cast<Trial *>(context);
            if (decoded.size > self.limit_ - self.count_) return Error::capacity;
            self.count_ += decoded.size;
            return Error::ok;
        };
        const auto result = engine_.run(items_, audits_, policy);
        if (result.error != Error::ok && result.error != Error::capacity) {
            std::fprintf(stderr, "honest cells gave error %d\n", static_cast<int>(result.error));
            std::abort();
        }
        return result.done;
    }
};
/** The trial's first decoding prefix: double until a fresh peel is done, then bisect. */
std::uint64_t first_decoding(Trial &trial, std::uint64_t d, std::uint64_t trial_index, std::uint64_t ceiling) {
    trial.draw(d, trial_index, ceiling);
    std::uint64_t failing = 0, passing = std::min<std::uint64_t>(ceiling, std::max<std::uint64_t>(1, d));
    while (!trial.decodes(passing)) {
        failing = passing;
        if (passing == ceiling) {
            std::fprintf(stderr, "d=%llu trial %llu never decoded within %llu cells\n", static_cast<unsigned long long>(d),
                         static_cast<unsigned long long>(trial_index), static_cast<unsigned long long>(ceiling));
            std::abort();
        }
        passing = std::min(ceiling, 2 * passing);
    }
    while (passing - failing > 1) {
        const auto middle = failing + (passing - failing) / 2;
        (trial.decodes(middle) ? passing : failing) = middle;
    }
    return passing;
}
int row(std::uint64_t d) {
    const auto limits = calibration_limits();
    const auto ceiling = std::min<std::uint64_t>(limits.max_cells, 8 * d + 64);
    Trial trial(limits);
    std::vector<std::uint64_t> lengths;
    lengths.reserve(TRIALS);
    for (std::uint64_t t = 0; t < TRIALS; ++t) lengths.push_back(first_decoding(trial, d, t, ceiling));
    std::sort(lengths.begin(), lengths.end());
    std::printf("%llu,", static_cast<unsigned long long>(d));
    for (const auto q : CALIBRATION_QUANTILES) {
        // The ceil(q*T)-th smallest, 1-based.
        const auto rank = (q * TRIALS + 999) / 1000;
        std::printf("%llu,", static_cast<unsigned long long>(lengths[static_cast<std::size_t>(rank - 1)]));
    }
    std::printf("  // min %llu max %llu\n", static_cast<unsigned long long>(lengths.front()), static_cast<unsigned long long>(lengths.back()));
    return 0;
}
int identity(const char *commit) {
    if (std::strlen(commit) != 40) {
        std::fprintf(stderr, "the generator commit must be 40 hex digits\n");
        return 2;
    }
    const auto limits = calibration_limits();
    std::printf("// Generated by gen_sizing_table.cpp at the commit below (§6.8). Fields in CalibrationIdentity order:\n");
    std::printf("// table version, field reduction (x^64+x^4+x^3+x+1), cell format, cell bytes, schedule law,\n");
    std::printf("// peeler revision, claim limit (2M+P at M=%llu), sign law, trials, quantile convention,\n",
                static_cast<unsigned long long>(CALIBRATION_M));
    std::printf("// quantiles in thousandths, seed, generator commit.\n");
    std::printf("%u, 0x%llx, %u, %u, %u, %u, %llu, %u, %llu, %u, {", CALIBRATION_TABLE_VERSION,
                static_cast<unsigned long long>(CALIBRATION_FIELD_REDUCTION), CALIBRATION_CELL_FORMAT, CALIBRATION_CELL_BYTES,
                CALIBRATION_SCHEDULE_LAW, CALIBRATION_PEELER_REVISION, static_cast<unsigned long long>(limits.max_outbound_claims),
                CALIBRATION_SIGN_LAW, static_cast<unsigned long long>(TRIALS), CALIBRATION_QUANTILE_CONVENTION);
    for (std::size_t i = 0; i < CALIBRATION_COLUMNS; ++i) std::printf("%s%u", i == 0 ? "" : ", ", CALIBRATION_QUANTILES[i]);
    std::printf("}, 0x%llx, \"%s\"\n", static_cast<unsigned long long>(SEED), commit);
    return 0;
}
} // namespace
int main(int argc, char **argv) {
    if (argc == 2 && std::strcmp(argv[1], "grid") == 0) {
        for (const auto d : grid()) std::printf("%llu\n", static_cast<unsigned long long>(d));
        return 0;
    }
    if (argc == 3 && std::strcmp(argv[1], "row") == 0) {
        const auto d = std::strtoull(argv[2], nullptr, 10);
        const auto points = grid();
        if (std::find(points.begin(), points.end(), d) == points.end()) {
            std::fprintf(stderr, "%s is not a grid point\n", argv[2]);
            return 2;
        }
        return row(d);
    }
    if (argc == 3 && std::strcmp(argv[1], "identity") == 0) return identity(argv[2]);
    std::fprintf(stderr, "usage: %s grid | row D | identity COMMIT\n", argv[0]);
    return 2;
}
