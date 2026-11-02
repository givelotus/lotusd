// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Guards against reintroducing defects found in the simulator's decoder, and against
// the unknown-ID cache pollution found there.
#include "../src/sketch_engine.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <snowstorm/gf64.h>
#include <snowstorm/peeler.h>
#include <snowstorm/schedule.h>
#include <snowstorm/setstore.h>
#include <algorithm>
#include <vector>

namespace {
using namespace snowstorm;
using snowstorm_math_test::Rng;

bool in_set(const void *context, ShortId item) noexcept {
    const auto &items = *static_cast<const std::vector<ShortId> *>(context);
    return std::find(items.begin(), items.end(), item) != items.end();
}
std::vector<ShortId> sorted_ids(Rng &rng, std::size_t count) {
    std::vector<ShortId> ids(count);
    for (auto &id : ids) id = rng.nonzero();
    std::sort(ids.begin(), ids.end());
    return ids;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_decoder_guard)

// The simulator's solver skipped a basis row (`if (r == pivot_tr1_bit) continue;`), so
// it rejected about half of solvable inputs. Every x^2+x must solve, to x or x+1.
BOOST_AUTO_TEST_CASE(solver_solves_every_solvable_quadratic) {
    Rng rng(0xdec00001);
    constexpr int TRIALS = 4000000;
    int rejected = 0, wrong = 0;
    for (int trial = 0; trial < TRIALS; ++trial) {
        const auto x = rng.next();
        const auto d = gf64::square(x) ^ x;
        const auto solution = gf64::solve(d);
        rejected += !solution.solvable;
        wrong += solution.solvable && solution.value != x && solution.value != (x ^ 1);
    }
    BOOST_CHECK_EQUAL(rejected, 0);
    BOOST_CHECK_EQUAL(wrong, 0);
    // Each single-bit x too, since a missing basis row is a single-bit defect.
    for (unsigned bit = 0; bit < 64; ++bit) {
        const auto x = std::uint64_t{1} << bit;
        BOOST_REQUIRE(gf64::solve(gf64::square(x) ^ x).solvable);
    }
    // Half the field has trace one. Those have no solution, and solve says so.
    int unsolvable = 0;
    for (int trial = 0; trial < 1000000; ++trial) {
        const auto d = rng.next();
        const auto solution = gf64::solve(d);
        BOOST_REQUIRE_EQUAL(solution.solvable, gf64::trace(d) == 0);
        unsolvable += !solution.solvable;
    }
    BOOST_CHECK_GT(unsolvable, 490000);
    BOOST_CHECK_LT(unsolvable, 510000);
}

// The simulator's classifier tested s5 == s1^2*s3 for count zero, which holds only when
// x^2*y^2*(x+y)=0, so opposite-sign pairs never decoded. All three pair shapes must.
BOOST_AUTO_TEST_CASE(every_signed_pair_is_classified) {
    Rng rng(0xdec00002);
    for (int trial = 0; trial < 300000; ++trial) {
        const auto x = rng.nonzero();
        auto y = rng.nonzero();
        while (y == x) y = rng.nonzero();
        const auto shape = trial % 3;
        const auto sign_x = shape == 2 ? Sign::negative : Sign::positive;
        const auto sign_y = shape == 0 ? Sign::positive : Sign::negative;
        Cell cell{};
        BOOST_REQUIRE(cell_add(cell, x, sign_x) == Error::ok);
        BOOST_REQUIRE(cell_add(cell, y, sign_y) == Error::ok);
        std::vector<ShortId> reference;
        if (sign_x == Sign::negative) reference.push_back(x);
        if (sign_y == Sign::negative) reference.push_back(y);
        // Every schedule includes index 0.
        const auto decoded = decode(cell, 0, {&reference, in_set});
        BOOST_REQUIRE(decoded.kind == DecodeKind::two);
        BOOST_REQUIRE_EQUAL(decoded.size, 2U);
        const auto low = std::min(x, y);
        BOOST_REQUIRE_EQUAL(decoded.items[0].item, low);
        BOOST_REQUIRE_EQUAL(decoded.items[1].item, std::max(x, y));
        BOOST_REQUIRE(decoded.items[0].sign == (low == x ? sign_x : sign_y));
        BOOST_REQUIRE(decoded.items[1].sign == (low == x ? sign_y : sign_x));
    }
}

// Received cells stay immutable and a contradicted claim ends safely. x is claimed from
// index 0, but a zero cell at another index of x's schedule contradicts it.
BOOST_AUTO_TEST_CASE(contradictions_terminate_with_received_cells_intact) {
    Rng rng(0xdec00003);
    for (int trial = 0; trial < 2000; ++trial) {
        const auto x = rng.nonzero();
        ScheduleIterator iterator(x, 4095);
        (void)iterator.next();
        const auto scheduled = iterator.next();
        BOOST_REQUIRE(scheduled.has_value());
        Cell claim{};
        BOOST_REQUIRE(cell_add(claim, x, Sign::positive) == Error::ok);
        Peeler peeler({4, 16, 16, 4095});
        BOOST_REQUIRE(peeler.reset({}) == Error::ok);
        const std::vector<IndexedCell> cells{{0, claim}, {*scheduled, Cell{}}};
        BOOST_REQUIRE(peeler.append(cells) == Error::ok);
        std::vector<SignedItem> output(16);
        std::vector<DecodeAudit> audit(16);
        const auto first = peeler.run(output, audit);
        BOOST_REQUIRE(first.error == Error::inconsistent_symbols);
        BOOST_REQUIRE(!first.done);
        // The claim itself may commit once; the contradiction must not toggle it back.
        BOOST_REQUIRE_LE(first.item_count, 1U);
        BOOST_REQUIRE_EQUAL(peeler.contains(x), first.item_count == 1);
        const auto second = peeler.run(output, audit);
        BOOST_REQUIRE(second.error == Error::inconsistent_symbols);
        BOOST_REQUIRE_EQUAL(second.item_count, 0U);
        BOOST_REQUIRE_EQUAL(peeler.contains(x), first.item_count == 1);
        std::vector<ResidualObservation> observed(4);
        std::size_t written{};
        BOOST_REQUIRE(peeler.observations(observed, written) == Error::ok);
        BOOST_REQUIRE_EQUAL(written, 2U);
        BOOST_REQUIRE_EQUAL(observed[0].raw.s1, claim.s1);
        BOOST_REQUIRE_EQUAL(observed[0].raw.count, claim.count);
        BOOST_REQUIRE(cell_is_zero(observed[1].raw));
    }
}

// Random forged cells always end, and never alter what was received.
BOOST_AUTO_TEST_CASE(random_forged_sessions_terminate_with_received_cells_intact) {
    Rng rng(0xdec00004);
    for (int trial = 0; trial < 5000; ++trial) {
        const auto reference = sorted_ids(rng, rng.bounded(8));
        Peeler peeler({16, 64, 256, 4095});
        BOOST_REQUIRE(peeler.reset(reference) == Error::ok);
        std::vector<IndexedCell> cells;
        const auto count = 1 + rng.bounded(32);
        for (std::uint64_t i = 0; i < count; ++i) {
            const auto id = rng.nonzero();
            Cell cell{};
            if (rng.bounded(3) != 0) BOOST_REQUIRE(cell_add(cell, id, rng.bounded(2) ? Sign::positive : Sign::negative) == Error::ok);
            if (rng.bounded(3) == 0) BOOST_REQUIRE(cell_add(cell, rng.nonzero(), Sign::positive) == Error::ok);
            if (rng.bounded(8) == 0) cell.s3 ^= rng.next();
            cells.push_back({i, cell});
        }
        BOOST_REQUIRE(peeler.append(cells) == Error::ok);
        std::vector<ResidualObservation> before(64), after(64);
        std::size_t before_count{}, after_count{};
        BOOST_REQUIRE(peeler.observations(before, before_count) == Error::ok);
        std::vector<SignedItem> output(256);
        std::vector<DecodeAudit> audit(256);
        (void)peeler.run(output, audit);
        BOOST_REQUIRE(peeler.observations(after, after_count) == Error::ok);
        BOOST_REQUIRE_EQUAL(before_count, after_count);
        for (std::size_t i = 0; i < before_count; ++i) {
            BOOST_REQUIRE_EQUAL(after[i].index, before[i].index);
            BOOST_REQUIRE_EQUAL(after[i].raw.count, before[i].raw.count);
            BOOST_REQUIRE_EQUAL(after[i].raw.s1, before[i].raw.s1);
            BOOST_REQUIRE_EQUAL(after[i].raw.s3, before[i].raw.s3);
            BOOST_REQUIRE_EQUAL(after[i].raw.s5, before[i].raw.s5);
        }
    }
}

// Looking at an unknown candidate must not insert it anywhere that persists. The daemon
// has no ID-keyed schedule cache today, but its per-item arrays are the nearest thing.
// This checks what the engine and store expose. The next test covers state private to a
// peel or decode.
BOOST_AUTO_TEST_CASE(unknown_lookups_do_not_insert) {
    Rng rng(0xdec00005);
    detail::SketchEngine engine(64, 256, (std::uint64_t{1} << 39) - 1);
    std::vector<ShortId> ids;
    for (int i = 0; i < 32; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_REQUIRE(engine.cache_range({0, 128}) == Error::ok);
    const auto memory = engine.memory().requested_bytes();
    SetStore store(64);
    const auto store_bytes = store.stats().state_bytes;
    const auto copy_cells = [&] {
        const auto view = engine.view();
        std::vector<std::uint64_t> flat;
        for (std::size_t i = 0; i < view.indices.size(); ++i) {
            flat.insert(flat.end(), {view.indices[i], static_cast<std::uint64_t>(view.counts[i]),
                                     view.s1[i], view.s3[i], view.s5[i]});
        }
        return flat;
    };
    const auto cells_before = copy_cells();
    const std::vector<ShortId> reference;
    std::vector<SignedItem> output(4);
    std::vector<DecodeAudit> audit(4);
    for (int trial = 0; trial < 1000; ++trial) {
        const auto unknown = rng.nonzero();
        BOOST_REQUIRE(!engine.contains(unknown));
        BOOST_REQUIRE(engine.remove(unknown) == Error::not_found);
        BOOST_REQUIRE(!store.contains(unknown));
        BOOST_REQUIRE(!store.admission_sequence(unknown).has_value());
        (void)schedule_includes(unknown, 1000);
        (void)item_powers(unknown);
        // A forged one-cell reply claiming this ID goes through a real peel.
        Cell forged{};
        BOOST_REQUIRE(cell_add(forged, unknown, Sign::positive) == Error::ok);
        (void)decode(forged, 0, {&reference, in_set});
        Peeler peeler({4, 4, 4, 4095});
        BOOST_REQUIRE(peeler.reset({}) == Error::ok);
        const IndexedCell cell{0, forged};
        BOOST_REQUIRE(peeler.append(std::span(&cell, 1)) == Error::ok);
        (void)peeler.run(output, audit);
    }
    BOOST_CHECK_EQUAL(engine.size(), 32U);
    BOOST_CHECK_EQUAL(engine.memory().requested_bytes(), memory);
    BOOST_CHECK_EQUAL(store.stats().state_bytes, store_bytes);
    BOOST_CHECK(copy_cells() == cells_before);
}

// A cache hidden inside a decode or peel would grow on the heap, and these calls have no other
// reason to allocate. Earlier cases may already have grown it, so the trials far exceed the
// peels before this point, to cross a capacity doubling. This is as far as a black-box test
// reaches: a table reserved in advance and written in place would not be seen, and that would
// take reading the code to find.
BOOST_AUTO_TEST_CASE(unknown_ids_in_a_peel_allocate_nothing) {
    Rng rng(0xdec00009);
    const std::vector<ShortId> reference;
    std::vector<SignedItem> output(4);
    std::vector<DecodeAudit> audit(4);
    Peeler peeler({4, 4, 4, 4095});
    const auto peel_unknown = [&] {
        const auto unknown = rng.nonzero();
        Cell forged{};
        BOOST_REQUIRE(cell_add(forged, unknown, Sign::positive) == Error::ok);
        (void)decode(forged, 0, {&reference, in_set});
        BOOST_REQUIRE(peeler.reset({}) == Error::ok);
        const IndexedCell cell{0, forged};
        BOOST_REQUIRE(peeler.append(std::span(&cell, 1)) == Error::ok);
        (void)peeler.run(output, audit);
    };
    peel_unknown();
    BOOST_REQUIRE_MESSAGE(snowstorm_math_test::heap_probe_sees_allocation(),
                          "no way to observe allocation in this build, so this test proves nothing");
    const auto before = snowstorm_math_test::heap_probe();
    bool clean = true;
    for (int trial = 0; trial < 100000; ++trial) {
        peel_unknown();
        clean = clean && snowstorm_math_test::heap_probe() == before;
    }
    BOOST_CHECK(clean);
}

BOOST_AUTO_TEST_SUITE_END()
