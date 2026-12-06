// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "../src/difference_floor.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <snowstorm/peeler.h>
#include <snowstorm/sketch.h>
#include <algorithm>
#include <vector>

namespace {
using namespace snowstorm;
using snowstorm_math_test::Rng;

std::vector<IndexedCell> honest_residual(std::span<const ShortId> plus, std::span<const ShortId> minus, std::size_t cells) {
    std::vector<Cell> left(cells), right(cells);
    BOOST_REQUIRE(encode(plus, {0, cells}, left) == Error::ok);
    BOOST_REQUIRE(encode(minus, {0, cells}, right) == Error::ok);
    std::vector<IndexedCell> result(cells);
    for (std::size_t i = 0; i < cells; ++i) {
        auto residual = left[i];
        BOOST_REQUIRE(cell_subtract(residual, right[i]) == Error::ok);
        result[i] = {i, residual};
    }
    return result;
}
std::vector<ShortId> sorted_ids(Rng &rng, std::size_t count) {
    std::vector<ShortId> ids(count);
    for (auto &id : ids) id = rng.nonzero();
    std::sort(ids.begin(), ids.end());
    return ids;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_floor)

// Honest failed peels: the floor holds for every one, over a range of loads.
BOOST_AUTO_TEST_CASE(floor_holds_for_honest_failed_peels) {
    Rng rng(0xdec00006);
    std::uint64_t failed = 0;
    for (const std::uint64_t d : {3U, 4U, 5U, 6U, 8U, 12U, 16U, 24U, 32U, 64U, 128U, 256U}) {
        for (const std::uint64_t cells : {1U, 2U, 4U, 8U, 16U, 32U, 64U, 128U}) {
            if (cells > 2 * d) continue;
            for (int trial = 0; trial < 300; ++trial) {
                auto all = sorted_ids(rng, d);
                std::vector<ShortId> plus, minus;
                for (const auto id : all) (rng.bounded(2) ? plus : minus).push_back(id);
                const auto residual = honest_residual(plus, minus, cells);
                Peeler peeler({minus.size() + plus.size() + 8, cells, 2 * d + 8, 4095});
                BOOST_REQUIRE(peeler.reset(minus) == Error::ok);
                BOOST_REQUIRE(peeler.append(residual) == Error::ok);
                std::vector<SignedItem> output(2 * d + 8);
                std::vector<DecodeAudit> audit(2 * d + 8);
                const auto result = peeler.run(output, audit);
                const auto floor = detail::honest_difference_floor(result.item_count, result.stuck, result.error);
                // Claims have room for every item, so no honest peel here may stop on an error.
                BOOST_REQUIRE(result.error == Error::ok);
                if (result.done) {
                    BOOST_REQUIRE(!floor.has_value());
                } else {
                    BOOST_REQUIRE(floor.has_value());
                    ++failed;
                    BOOST_REQUIRE_LE(floor->at_least, d);
                }
            }
        }
    }
    BOOST_TEST_MESSAGE("honest failed peels " << failed);
    BOOST_CHECK_GT(failed, 2000U);
}

// An honest peel can stop on an error too. It reports no floor: cells it never tried count as
// stuck, and those may hold one or two items.
BOOST_AUTO_TEST_CASE(honest_peel_stopped_at_its_claim_limit_gives_no_floor) {
    Rng rng(0xdec00008);
    const auto all = sorted_ids(rng, 40);
    const auto residual = honest_residual(all, {}, 128);
    Peeler peeler({8, 128, 4, 4095});
    BOOST_REQUIRE(peeler.reset({}) == Error::ok);
    BOOST_REQUIRE(peeler.append(residual) == Error::ok);
    std::vector<SignedItem> output(4);
    std::vector<DecodeAudit> audit(4);
    const auto result = peeler.run(output, audit);
    BOOST_REQUIRE(result.error == Error::capacity);
    BOOST_CHECK_GT(result.stuck, 0U);
    BOOST_CHECK(!detail::honest_difference_floor(result.item_count, result.stuck, result.error).has_value());
}

// The limit of the helper, as a test: a single forged cell yields floor 3 between two
// identical sets, so this value cannot be trusted against a peer. And it is not exact:
// a true difference far above the floor is common.
BOOST_AUTO_TEST_CASE(floor_is_neither_a_forgery_proof_nor_an_exact_value) {
    Rng rng(0xdec00007);
    Peeler peeler({4, 4, 8, 4095});
    BOOST_REQUIRE(peeler.reset({}) == Error::ok);
    const IndexedCell garbage{0, {7, rng.next(), rng.next(), rng.next()}};
    BOOST_REQUIRE(peeler.append(std::span(&garbage, 1)) == Error::ok);
    std::vector<SignedItem> output(8);
    std::vector<DecodeAudit> audit(8);
    const auto forged = peeler.run(output, audit);
    const auto floor = detail::honest_difference_floor(forged.item_count, forged.stuck, forged.error);
    BOOST_REQUIRE(floor.has_value());
    BOOST_CHECK_EQUAL(floor->at_least, 3U);  // True difference here: zero.

    const auto many = sorted_ids(rng, 1000);
    const auto residual = honest_residual(many, {}, 1);
    Peeler small({8, 1, 16, 4095});
    BOOST_REQUIRE(small.reset({}) == Error::ok);
    BOOST_REQUIRE(small.append(residual) == Error::ok);
    std::vector<SignedItem> few(16);
    std::vector<DecodeAudit> few_audit(16);
    const auto stuck = small.run(few, few_audit);
    const auto low = detail::honest_difference_floor(stuck.item_count, stuck.stuck, stuck.error);
    BOOST_REQUIRE(low.has_value());
    BOOST_CHECK_EQUAL(low->at_least, 3U);  // True difference here: 1000.

    BOOST_CHECK(!detail::honest_difference_floor(5, 0, Error::ok).has_value());
    BOOST_CHECK(!detail::honest_difference_floor(5, 2, Error::inconsistent_symbols).has_value());
    BOOST_CHECK_EQUAL(detail::honest_difference_floor(~std::uint64_t{0}, 1, Error::ok)->at_least, ~std::uint64_t{0});
}

BOOST_AUTO_TEST_SUITE_END()
