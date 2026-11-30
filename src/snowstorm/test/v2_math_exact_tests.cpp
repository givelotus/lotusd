// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "v2_math_exact_reference.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <vector>

namespace {
using namespace snowstorm_math_test::exact;

/** Slow check of the multiset weights: every ordered run of r rounds, one by one. */
template <typename Model>
std::map<typename Model::Value, Fraction> brute_force(std::uint32_t k, const Fraction &p0, std::uint32_t threshold,
                                                      std::uint32_t r, const Model &model) {
    std::map<typename Model::Value, Fraction> result;
    std::vector<std::uint32_t> run(r, threshold);
    while (true) {
        auto score = model.zero();
        Fraction probability = 1;
        for (const auto y : run) {
            score = model.add(score, y);
            probability *= binomial_mass(k, p0, y);
        }
        result[score] += probability;
        std::size_t digit = 0;
        while (digit < r && ++run[digit] > k) run[digit++] = threshold;
        if (digit == r) return result;
    }
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_exact)

// Hand-checked vectors, independently computed with Python's Fraction. K=9, beta=0 sits
// exactly on the boundary: the tail at 5 is exactly 1/2, which is not below 1/2.
BOOST_AUTO_TEST_CASE(tail_and_threshold_vectors) {
    const Fraction fifth(1, 5);
    struct Vector { std::uint32_t k; Fraction beta; std::uint32_t threshold; Fraction tail; };
    const std::vector<Vector> vectors{
        {3, fifth, 3, Fraction(27, 125)},
        {4, fifth, 3, Fraction(297, 625)},
        {8, fifth, 6, Fraction(123201, 390625)},
        {16, fifth, 11, Fraction(Integer("50177064897"), Integer("152587890625"))},
        {32, fifth, 20, Fraction(Integer("430090911476850997161"), Integer("931322574615478515625"))},
        {8, 0, 5, Fraction(93, 256)},
        {9, 0, 6, Fraction(65, 256)},
        {32, Fraction(1, 4), 21, Fraction(Integer("34356569971077442169189453125"),
                                          Integer("79228162514264337593543950336"))},
    };
    for (const auto &vector : vectors) {
        BOOST_TEST_CONTEXT("k=" << vector.k << " beta=" << vector.beta) {
            BOOST_CHECK_EQUAL(success_threshold(vector.k, vector.beta), vector.threshold);
            BOOST_CHECK(binomial_tail(vector.k, null_probability(vector.beta), vector.threshold) == vector.tail);
        }
    }
    BOOST_CHECK(binomial_tail(9, Fraction(1, 2), 5) == Fraction(1, 2));
}

// The defining property directly, for all K up to the limit: the threshold is the first
// count below 1/2. Tails also sum to one and decrease.
BOOST_AUTO_TEST_CASE(threshold_definition_for_every_k) {
    for (const auto &beta : {Fraction(0), Fraction(1, 10), Fraction(1, 5), Fraction(1, 4), Fraction(3, 10)}) {
        const auto p0 = null_probability(beta);
        for (std::uint32_t k = 3; k <= 128; ++k) {
            const auto threshold = success_threshold(k, beta);
            BOOST_REQUIRE(threshold >= 1 && threshold <= k);
            BOOST_REQUIRE(binomial_tail(k, p0, threshold) < Fraction(1, 2));
            BOOST_REQUIRE(binomial_tail(k, p0, threshold - 1) >= Fraction(1, 2));
            BOOST_REQUIRE(binomial_tail(k, p0, 0) == 1);
        }
    }
}

// Multiset weights against one-by-one enumeration, for both score models.
BOOST_AUTO_TEST_CASE(enumeration_matches_brute_force) {
    for (const std::uint32_t k : {3U, 4U, 8U, 9U}) {
        const Fraction beta(1, 5);
        const auto p0 = null_probability(beta);
        const auto threshold = success_threshold(k, beta);
        const TailProductScore tails{k, p0};
        std::vector<std::int64_t> table(k + 1, 0);
        for (auto y = threshold; y <= k; ++y) table[y] = lattice_score(binomial_tail(k, p0, y), 4);
        const LatticeScore lattice{table};
        for (std::uint32_t r = 1; r <= 5; ++r) {
            const auto mass = power(binomial_tail(k, p0, threshold), r);
            const auto exact_atoms = run_distribution(k, p0, threshold, r, tails);
            const auto exact_brute = brute_force(k, p0, threshold, r, tails);
            BOOST_REQUIRE_EQUAL(exact_atoms.size(), exact_brute.size());
            Fraction total = 0;
            for (const auto &atom : exact_atoms) {
                BOOST_REQUIRE(atom.probability == exact_brute.at(atom.score));
                total += atom.probability;
            }
            BOOST_REQUIRE(total == mass);
            const auto lattice_atoms = run_distribution(k, p0, threshold, r, lattice);
            const auto lattice_brute = brute_force(k, p0, threshold, r, lattice);
            BOOST_REQUIRE_EQUAL(lattice_atoms.size(), lattice_brute.size());
            for (const auto &atom : lattice_atoms) BOOST_REQUIRE(atom.probability == lattice_brute.at(atom.score));
        }
    }
}

// Boundary placement: the chosen score is within budget and the next one down is not.
// This is what a production threshold function, under any score, will have to match.
BOOST_AUTO_TEST_CASE(run_threshold_sits_exactly_on_the_budget_boundary) {
    const Fraction beta(1, 5), b(1, 1000000000);
    for (const std::uint32_t k : {3U, 4U, 8U}) {
        const auto p0 = null_probability(beta);
        const auto threshold = success_threshold(k, beta);
        std::vector<std::int64_t> table(k + 1, 0);
        for (auto y = threshold; y <= k; ++y) table[y] = lattice_score(binomial_tail(k, p0, y), 8);
        const auto check = [&](const auto &model, std::uint32_t r) {
            const auto atoms = run_distribution(k, p0, threshold, r, model);
            BOOST_REQUIRE(!atoms.empty());
            const auto budget = run_budget(b, r);
            const auto chosen = run_threshold(atoms, budget);
            Fraction cumulative = 0;
            std::size_t accepted = 0;
            for (const auto &atom : atoms) {
                if (chosen && !(atom.score < *chosen)) { cumulative += atom.probability; ++accepted; }
            }
            BOOST_REQUIRE(cumulative <= budget);
            if (accepted < atoms.size()) BOOST_REQUIRE(cumulative + atoms[accepted].probability > budget);
            // Atoms are strictly descending, so a single merged score is one atom.
            for (std::size_t i = 1; i < atoms.size(); ++i) BOOST_REQUIRE(atoms[i].score < atoms[i - 1].score);
        };
        for (std::uint32_t r = 3; r <= 8; ++r) {
            check(TailProductScore{k, p0}, r);
            check(LatticeScore{table}, r);
        }
    }
}

// Section 8.3's closed form, which holds under any score: with q the success tail, once
// q^r is within budget every all-success run qualifies, and below that some cannot.
BOOST_AUTO_TEST_CASE(every_success_path_qualifies_exactly_when_total_mass_fits) {
    const Fraction beta(1, 5), b(1, 1000);
    for (const std::uint32_t k : {3U, 4U, 8U}) {
        const auto p0 = null_probability(beta);
        const auto threshold = success_threshold(k, beta);
        const auto q = binomial_tail(k, p0, threshold);
        const TailProductScore model{k, p0};
        for (std::uint32_t r = 3; r <= 12; ++r) {
            const auto atoms = run_distribution(k, p0, threshold, r, model);
            BOOST_REQUIRE(!atoms.empty());
            const auto chosen = run_threshold(atoms, run_budget(b, r));
            const bool all_fit = power(q, r) <= run_budget(b, r);
            const bool lowest_qualifies = chosen && !(atoms.back().score < *chosen);
            BOOST_CHECK_EQUAL(all_fit, lowest_qualifies);
        }
    }
}

// The lattice floor, exactly: 2^n <= (1/t)^(2^s) < 2^(n+1). Includes exact powers of two.
BOOST_AUTO_TEST_CASE(lattice_score_is_an_exact_floor) {
    BOOST_CHECK_EQUAL(lattice_score(Fraction(1), 4), 0);
    BOOST_CHECK_EQUAL(lattice_score(Fraction(1, 2), 0), 1);
    BOOST_CHECK_EQUAL(lattice_score(Fraction(1, 2), 4), 16);
    BOOST_CHECK_EQUAL(lattice_score(Fraction(1, 1024), 3), 80);
    BOOST_CHECK_EQUAL(lattice_score(Fraction(3, 4), 0), 0);      // log2(4/3)=0.415...
    BOOST_CHECK_EQUAL(lattice_score(Fraction(3, 4), 4), 6);      // 16*0.415=6.64
    BOOST_CHECK_EQUAL(lattice_score(Fraction(27, 125), 8), 565); // 256*2.2109=565.99
    const Fraction tail(123201, 390625);
    for (unsigned s = 0; s <= 10; ++s) {
        const auto score = lattice_score(tail, s);
        Integer top = 390625, bottom = 123201;
        for (unsigned i = 0; i < s; ++i) { top *= top; bottom *= bottom; }
        BOOST_REQUIRE((bottom << score) <= top);
        BOOST_REQUIRE((bottom << (score + 1)) > top);
    }
}

BOOST_AUTO_TEST_CASE(enumeration_refuses_what_it_cannot_afford) {
    const Fraction beta(1, 5);
    const auto p0 = null_probability(beta);
    const TailProductScore model{32, p0};
    BOOST_CHECK(run_distribution(32, p0, 20, 72, model).empty());
    BOOST_CHECK(!run_threshold(std::vector<RunAtom<TailProductScore::Value>>{}, Fraction(1)).has_value());
}

// A budget equal to a cumulative probability admits that atom, and any less does not. Every
// comparison above leaves slack, so this is the only test of the boundary itself.
BOOST_AUTO_TEST_CASE(run_threshold_admits_a_budget_met_exactly) {
    const Fraction beta(1, 5);
    constexpr std::uint32_t K = 8;
    const auto p0 = null_probability(beta);
    const auto a = success_threshold(K, beta);
    std::vector<std::int64_t> table(K + 1, 0);
    for (auto y = a; y <= K; ++y) table[y] = lattice_score(binomial_tail(K, p0, y), 4);
    const auto atoms = run_distribution(K, p0, a, 3, LatticeScore{table});
    BOOST_REQUIRE_GE(atoms.size(), 3U);
    Fraction cumulative = 0;
    for (std::size_t i = 0; i < atoms.size(); ++i) {
        cumulative += atoms[i].probability;
        const auto exact = run_threshold(atoms, cumulative);
        BOOST_REQUIRE(exact.has_value());
        BOOST_CHECK_EQUAL(*exact, atoms[i].score);
        // A hair under: the atom falls out.
        const auto under = run_threshold(atoms, cumulative - Fraction(1, Integer(1) << 400));
        if (i == 0) BOOST_CHECK(!under.has_value());
        else BOOST_CHECK_EQUAL(*under, atoms[i - 1].score);
    }
}

// Contract section 8.3's check values at beta_max=1/5 and epsilon=10^-9, by two routes: exact
// fractions over every run, and the rounded integer procedure the contract itself defines.
// The contract's own table says it is from a scratch calculator, so this is the independent
// statement of those numbers. A root run has b=epsilon and an item side b=epsilon/2. If the
// score moves again, these numbers and LatticeScore's table are what change.
BOOST_AUTO_TEST_CASE(section_8_3_check_values) {
    struct Row {
        std::uint32_t k, a;
        std::int64_t score_a, score_k;
        std::uint32_t root_r, item_r;
        std::optional<std::int64_t> root_t3, item_t3, root_t4, item_t4;
    };
    const std::vector<Row> rows{
        {3, 3, 35, 35, 24, 24, {}, {}, {}, {}},
        {8, 6, 26, 94, 42, 44, {}, {}, {}, {}},
        {16, 11, 25, 188, 47, 48, 564, 564, 570, 581},
        {32, 20, 17, 377, 244, 253, 572, 585, 635, 649},
        {64, 39, 16, 754, 1423, 1474, 594, 611, 660, 677},
        {128, 78, 18, 1509, 193, 200, 605, 622, 672, 690},
    };
    const Fraction beta(1, 5), epsilon(1, 1000000000), root_b = epsilon, item_b = epsilon / 2;
    constexpr unsigned S = 4;
    for (const auto &row : rows) {
        BOOST_TEST_CONTEXT("K=" << row.k) {
            const auto p0 = null_probability(beta);
            BOOST_REQUIRE_EQUAL(success_threshold(row.k, beta), row.a);
            std::vector<std::int64_t> table(row.k + 1, 0);
            for (auto y = row.a; y <= row.k; ++y) table[y] = lattice_score(binomial_tail(row.k, p0, y), S);
            BOOST_CHECK_EQUAL(table[row.a], row.score_a);
            BOOST_CHECK_EQUAL(table[row.k], row.score_k);
            const LatticeScore model{table};
            RoundedRuns rounded(row.k, p0, row.a, model);
            for (std::uint32_t r = 1; r <= 4; ++r) {
                rounded.next();
                if (r < 3) continue;
                const auto root = r == 3 ? row.root_t3 : row.root_t4;
                const auto item = r == 3 ? row.item_t3 : row.item_t4;
                BOOST_CHECK(rounded.threshold(root_b) == root);
                BOOST_CHECK(rounded.threshold(item_b) == item);
                // Full enumeration is too slow in exact fractions at K=128.
                if (row.k > 64) continue;
                const auto atoms = run_distribution(row.k, p0, row.a, r, model);
                BOOST_REQUIRE(!atoms.empty());
                BOOST_CHECK(run_threshold(atoms, run_budget(root_b, r)) == root);
                BOOST_CHECK(run_threshold(atoms, run_budget(item_b, r)) == item);
            }
            // R, where every all-success path fits: 2^r*q^r <= 4b. Rounding moves this only
            // for a path total within about 2^-100 of the limit, and the small tables below
            // confirm it through the rounded procedure.
            const auto doubled = 2 * binomial_tail(row.k, p0, row.a);
            for (const auto &[r, b] : {std::pair{row.root_r, root_b}, std::pair{row.item_r, item_b}}) {
                BOOST_CHECK(power(doubled, r) <= 4 * b);
                BOOST_CHECK(power(doubled, r - 1) > 4 * b);
            }
        }
    }
    // K=8 first qualifies at length 6 for both scopes. R by the rounded procedure, for the
    // tables small enough to walk that far.
    {
        const auto p0 = null_probability(beta);
        std::vector<std::int64_t> table(9, 0);
        for (std::uint32_t y = 6; y <= 8; ++y) table[y] = lattice_score(binomial_tail(8, p0, y), S);
        RoundedRuns rounded(8, p0, 6, LatticeScore{table});
        for (std::uint32_t r = 1; r <= 6; ++r) {
            rounded.next();
            if (r < 3) continue;
            const auto expected = r == 6 ? std::optional<std::int64_t>{564} : std::nullopt;
            BOOST_CHECK(rounded.threshold(root_b) == expected);
            BOOST_CHECK(rounded.threshold(item_b) == expected);
        }
    }
    for (const auto &row : rows) {
        if (row.k > 16) continue;
        const auto p0 = null_probability(beta);
        std::vector<std::int64_t> table(row.k + 1, 0);
        for (auto y = row.a; y <= row.k; ++y) table[y] = lattice_score(binomial_tail(row.k, p0, y), S);
        RoundedRuns rounded(row.k, p0, row.a, LatticeScore{table});
        std::optional<std::uint32_t> root_r, item_r;
        for (std::uint32_t r = 1; r <= row.item_r; ++r) {
            rounded.next();
            if (r < 3) continue;
            if (!root_r && rounded.all_paths_fit(root_b)) root_r = r;
            if (!item_r && rounded.all_paths_fit(item_b)) item_r = r;
        }
        BOOST_CHECK(root_r == std::optional<std::uint32_t>{row.root_r});
        BOOST_CHECK(item_r == std::optional<std::uint32_t>{row.item_r});
    }
}

BOOST_AUTO_TEST_SUITE_END()
