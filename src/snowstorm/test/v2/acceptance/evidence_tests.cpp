// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §8.3 run tables (the T13 replacement), §§6.5,6.9,8.2 abstention and timing (T21) and §8.1
// K latching under peer churn (T30). Thresholds and scores come from the second, independently
// written generator in test/v2/oracle/run_table_model; durations from vote_model.
#include "../oracle/capture_model.h"
#include "../oracle/run_table_model.h"
#include "../oracle/vote_model.h"
#include "fixture_v2.h"
#include "round_driver.h"
#include <atomic>
#include <cstdlib>
#include <functional>
#include <new>
#include <type_traits>

using snowstorm::Byte;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using snowstorm::TxHash;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace o = snowstorm_v2_oracle;

// Counts every global allocation in the test binary, to prove run_qualifies makes none.
namespace {
std::atomic<std::uint64_t> g_allocations{};
}
void *operator new(std::size_t size) {
    ++g_allocations;
    if (void *p = std::malloc(size == 0 ? 1 : size)) return p;
    throw std::bad_alloc{};
}
void *operator new[](std::size_t size) {
    ++g_allocations;
    if (void *p = std::malloc(size == 0 ? 1 : size)) return p;
    throw std::bad_alloc{};
}
void operator delete(void *p) noexcept { std::free(p); }
void operator delete[](void *p) noexcept { std::free(p); }
void operator delete(void *p, std::size_t) noexcept { std::free(p); }
void operator delete[](void *p, std::size_t) noexcept { std::free(p); }

namespace {
constexpr std::uint32_t K32 = 32;
constexpr std::uint32_t K37 = 37;
Rational to_rational(ot::Ratio r) { return {r.num, r.den}; }
/** §8.3: an independently generated table for K in 3..max_k, or nullopt when any R or the total
 * work exceeds the feasibility limits. */
std::optional<ot::Table> oracle_table(ot::Ratio beta, ot::Ratio epsilon, std::uint32_t max_k) {
    ot::Table table;
    table.beta = beta;
    table.epsilon = epsilon;
    table.first_k = 3;
    table.last_k = max_k;
    std::uint64_t work = 0;
    for (std::uint32_t k = 3; k <= max_k; ++k) {
        ot::KEntry entry;
        const auto built = ot::build_k(k, beta, epsilon, entry, ot::MAX_WORK - work);
        if (built != ot::Build::ok) return std::nullopt;
        work += entry.work;
        table.entries.push_back(std::move(entry));
    }
    return table;
}
void check_table_equals_oracle(const RunTable &actual, const ot::Table &expected) {
    BOOST_CHECK_EQUAL(actual.max_k(), expected.last_k);
    for (const auto &entry : expected.entries) {
        BOOST_CHECK_EQUAL(actual.threshold(entry.k), entry.a);
        for (std::uint32_t y = 0; y <= entry.k; ++y) {
            const auto wanted = y < entry.a ? 0 : entry.e[y - entry.a];
            BOOST_CHECK_EQUAL(actual.score(entry.k, y), wanted);
        }
        BOOST_CHECK_EQUAL(actual.max_run_length(entry.k, RunScope::root), entry.root.run_max);
        BOOST_CHECK_EQUAL(actual.max_run_length(entry.k, RunScope::item_side), entry.item.run_max);
    }
    const auto digest = ot::digest(expected);
    const auto got = actual.digest();
    BOOST_CHECK(std::equal(digest.begin(), digest.end(), got.begin(), got.end()));
}
/** Boundary values of the score at one length, against the oracle's list. */
void check_boundaries(const RunTable &table, std::uint32_t k, RunScope scope, const ot::ScopeList &list) {
    for (std::uint32_t r = 0; r <= list.run_max + 2; ++r) {
        const auto t = r >= 3 && r <= list.run_max ? list.threshold(r) : std::optional<std::uint64_t>{};
        if (t) {
            BOOST_CHECK(run_qualifies(table, k, scope, r, *t));
            BOOST_CHECK(*t == 0 || !run_qualifies(table, k, scope, r, *t - 1));
            BOOST_CHECK(run_qualifies(table, k, scope, r, *t + 1));
        } else {
            for (const std::uint64_t score_value : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{1} << 40, UINT64_MAX}) {
                BOOST_CHECK(!run_qualifies(table, k, scope, r, score_value));
            }
        }
    }
}
struct CheckRow {
    std::uint32_t k, a;
    std::uint64_t e_a, e_k;
    std::uint32_t r_root, r_item;
    std::uint64_t t3_root, t3_item, t4_root, t4_item;
};
constexpr std::uint64_t NONE = NO_RUN_THRESHOLD;
ov::ItemState stored(bool in) {
    ov::ItemState state;
    state.stored_in = in;
    return state;
}
PeerClaim claim_of(IdSet raw, IdSet candidates) {
    PeerClaim claim;
    claim.raw = std::move(raw);
    claim.candidates = std::move(candidates);
    return claim;
}
/** Connect-time rtt given, and the peers' replies sent with a fixed per-slot delay. */
LinkOptions with_rtt(Time rtt) {
    LinkOptions link;
    link.initial_rtt = rtt;
    return link;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a hard-coded fraction of K, or `<=1/2` for `<1/2`, fails K=3 at beta 0 and K=4.
BOOST_AUTO_TEST_CASE(T13_exact_success_thresholds_and_hand_vectors) {
    const struct {
        std::uint32_t k, a;
    } expected[] = {{3, 3}, {4, 3}, {8, 6}, {16, 11}, {32, 20}, {37, 23}, {64, 39}, {128, 78}};
    for (const auto &row : expected) {
        std::uint32_t a = 999;
        BOOST_REQUIRE(success_threshold(row.k, Rational{1, 5}, a) == ApiError::ok);
        BOOST_CHECK_EQUAL(a, row.a);
        BOOST_CHECK_EQUAL(ot::success_threshold(row.k, BETA), row.a);
    }
    // Beta 0, K=3: Pr[Bin>=2]=1/2 is not below 1/2, so a is 3.
    std::uint32_t a = 999;
    BOOST_REQUIRE(success_threshold(3, Rational{0, 1}, a) == ApiError::ok);
    BOOST_CHECK_EQUAL(a, 3U);
    // Domain: `threshold` is unchanged on failure.
    for (const auto &[k, beta] : std::vector<std::pair<std::uint32_t, Rational>>{
             {2, {1, 5}}, {129, {1, 5}}, {3, {1, 3}}, {3, {2, 5}}, {3, {1, 0}}}) {
        a = 999;
        BOOST_CHECK(success_threshold(k, beta, a) == ApiError::invalid_argument);
        BOOST_CHECK_EQUAL(a, 999U);
    }
    // §8.3's published check values at beta 1/5, epsilon 10^-9 (K=128 needs a table of its own).
    const auto &table = default_run_table();
    BOOST_REQUIRE_EQUAL(table.max_k(), 64U);
    BOOST_CHECK_EQUAL(table.threshold(128), 0U);
    const CheckRow rows[] = {
        {3, 3, 35, 35, 24, 24, NONE, NONE, NONE, NONE},
        {8, 6, 26, 94, 42, 44, NONE, NONE, NONE, NONE},
        {16, 11, 25, 188, 47, 48, 564, 564, 570, 581},
        {32, 20, 17, 377, 244, 253, 572, 585, 635, 649},
        {37, 23, 17, 436, 263, 272, 578, 595, 643, 660},
        {64, 39, 16, 754, 1423, 1474, 594, 611, 660, 677},
    };
    for (const auto &row : rows) {
        BOOST_CHECK_EQUAL(table.threshold(row.k), row.a);
        BOOST_CHECK_EQUAL(table.score(row.k, row.a), row.e_a);
        BOOST_CHECK_EQUAL(table.score(row.k, row.k), row.e_k);
        BOOST_CHECK_EQUAL(table.max_run_length(row.k, RunScope::root), row.r_root);
        BOOST_CHECK_EQUAL(table.max_run_length(row.k, RunScope::item_side), row.r_item);
        const auto at = [&](RunScope scope, std::uint64_t r, std::uint64_t t) {
            if (t == NONE) {
                BOOST_CHECK(!run_qualifies(table, row.k, scope, r, UINT64_MAX));
            } else {
                BOOST_CHECK(run_qualifies(table, row.k, scope, r, t));
                BOOST_CHECK(!run_qualifies(table, row.k, scope, r, t - 1));
            }
        };
        at(RunScope::root, 3, row.t3_root);
        at(RunScope::item_side, 3, row.t3_item);
        at(RunScope::root, 4, row.t4_root);
        at(RunScope::item_side, 4, row.t4_item);
        // No run of length 1 or 2 qualifies at any score.
        for (const auto scope : {RunScope::root, RunScope::item_side}) {
            BOOST_CHECK(!run_qualifies(table, row.k, scope, 0, UINT64_MAX));
            BOOST_CHECK(!run_qualifies(table, row.k, scope, 1, UINT64_MAX));
            BOOST_CHECK(!run_qualifies(table, row.k, scope, 2, UINT64_MAX));
        }
    }
    // K=8: the first qualifying length is 6, at 564 in both scopes.
    for (const auto scope : {RunScope::root, RunScope::item_side}) {
        BOOST_CHECK(!run_qualifies(table, 8, scope, 5, UINT64_MAX));
        BOOST_CHECK(run_qualifies(table, 8, scope, 6, 564));
        BOOST_CHECK(!run_qualifies(table, 8, scope, 6, 563));
    }
    // §8.3: T_4-T_3=63 at K=32, while e'(20)=17: T_r is not monotone against e'(a).
    BOOST_CHECK_EQUAL(table.score(32, 20), 17U);
}

// Mutation: a table list off by one, a root list used for items, or a score computed in floating
// point fails one enumerated path.
BOOST_AUTO_TEST_CASE(T13_exhaustive_run_qualifies_over_support_paths) {
    const auto &table = default_run_table();
    for (std::uint32_t k = 3; k <= 8; ++k) {
        const auto &oracle = entry(k);
        // The oracle against the slow exact recursion, to a length where that is practical.
        std::string why;
        BOOST_REQUIRE_MESSAGE(ot::exact_rational_agrees(oracle, BETA, EPSILON, 8, why), why);
        const std::uint32_t options = k - oracle.a + 1;
        // Every sequence of supports, until there are too many to walk.
        std::uint32_t depth = oracle.root.run_max + 1;
        for (std::uint64_t paths = 1, d = 0; d < depth; ++d) {
            paths *= options;
            if (paths > 600000) {
                depth = static_cast<std::uint32_t>(d);
                break;
            }
        }
        const std::function<void(std::uint32_t, std::uint64_t, std::uint64_t)> walk = [&](std::uint32_t r, std::uint64_t root_score, std::uint64_t item_score) {
            const auto root_length = std::min(r, oracle.root.run_max);
            const auto item_length = std::min(r, oracle.item.run_max);
            BOOST_REQUIRE_EQUAL(run_qualifies(table, k, RunScope::root, root_length, root_score), oracle.root.qualifies(root_length, root_score));
            BOOST_REQUIRE_EQUAL(run_qualifies(table, k, RunScope::item_side, item_length, item_score), oracle.item.qualifies(item_length, item_score));
            if (r == depth) return;
            for (std::uint32_t y = oracle.a; y <= k; ++y) {
                const auto e = oracle.e[y - oracle.a];
                // Length and score stop changing at each scope's own R.
                walk(r + 1, r < oracle.root.run_max ? root_score + e : root_score, r < oracle.item.run_max ? item_score + e : item_score);
            }
        };
        walk(0, 0, 0);
        check_boundaries(table, k, RunScope::root, oracle.root);
        check_boundaries(table, k, RunScope::item_side, oracle.item);
    }
}

// Mutation: dropping one list, excluding R from its list, or a third list shape changes the digest.
BOOST_AUTO_TEST_CASE(T13_table_bytes_separate_root_and_item_lists_inclusive_of_R) {
    const auto expected = oracle_table(BETA, EPSILON, 16);
    BOOST_REQUIRE(expected.has_value());
    RunTable built;
    BOOST_REQUIRE(build_run_table(Rational{1, 5}, Rational{1, 1000000000}, 16, built) == ApiError::ok);
    BOOST_CHECK_EQUAL(built.beta().num, 1U);
    BOOST_CHECK_EQUAL(built.epsilon().den, 1000000000U);
    check_table_equals_oracle(built, *expected);
    for (const auto &row : expected->entries) {
        check_boundaries(built, row.k, RunScope::root, row.root);
        check_boundaries(built, row.k, RunScope::item_side, row.item);
        // At R every all-success path of that length qualifies, including the weakest.
        const auto root_max = row.root.run_max, item_max = row.item.run_max;
        BOOST_CHECK(run_qualifies(built, row.k, RunScope::root, root_max, root_max * row.e.front()));
        BOOST_CHECK(run_qualifies(built, row.k, RunScope::item_side, item_max, item_max * row.e.front()));
        // Beyond R there is no entry.
        BOOST_CHECK(!run_qualifies(built, row.k, RunScope::root, root_max + 1, UINT64_MAX));
        BOOST_CHECK(!run_qualifies(built, row.k, RunScope::item_side, item_max + 1, UINT64_MAX));
    }
    // The canonical layout by hand, from §8.3, for the single smallest table: K=3 alone at these
    // values is first_k=last_k=3, one entry, with the all-NONE lists up to R=24 except T_24.
    ot::Table small;
    small.beta = BETA;
    small.epsilon = EPSILON;
    small.first_k = small.last_k = 3;
    small.entries.push_back(entry(3));
    const auto bytes = ot::canonical_bytes(small);
    const std::string tag = "snowstorm-run-table-1";
    BOOST_REQUIRE_GE(bytes.size(), tag.size());
    BOOST_CHECK(std::equal(tag.begin(), tag.end(), bytes.begin()));
    // tag; s; two u64 pairs; two K; a; one score; R; 22 T; R; 22 T, with Q1's u32 widths.
    BOOST_CHECK_EQUAL(bytes.size(), tag.size() + 4 + 32 + 8 + 4 + 4 + 4 + 22 * 8 + 4 + 22 * 8);
}

// Second generator's digest for K in 3..64 at beta 1/5, epsilon 10^-9. Mutation: any change to the
// table or its canonical layout fails it. The expected value is the one to compare at the
// freeze step. It depends on the field widths in CONTRACT-QUESTIONS Q1.
BOOST_AUTO_TEST_CASE(T13_built_in_table_digest_agrees_with_second_generator) {
    const std::string second_generator = "6efe908bc475bcfe3be04148d44939035bcc278c08a6d5408a9dbf52d82595b2";
    const auto digest = default_run_table().digest();
    BOOST_CHECK_EQUAL(ot::hex(digest), second_generator);
    Config config = default_config(16, 1);
    config.run_table = nullptr;
    SnowstormNode node(std::move(config));
    const auto reported = node.stats().run_table_digest;
    BOOST_CHECK(reported == digest);
}

// Mutation: an extreme parameter accepted with a truncated table, or a non-infeasible error code,
// fails the oracle's comparison.
BOOST_AUTO_TEST_CASE(T13_large_k_and_extreme_epsilon_equal_oracle_or_infeasible) {
    const struct {
        ot::Ratio beta, epsilon;
        std::uint32_t max_k;
    } cases[] = {
        {{1, 5}, {1, 3}, 128},                         // Largest K; about 4.6e8 transitions.
        {{1, 5}, {1, 9223372036854775808ULL}, 16},     // epsilon 2^-63.
        {{0, 1}, {1, 1000000000}, 32},                 // Smallest beta.
        {{333, 1000}, {1, 1000000000000000000ULL}, 16},// Near the top of the beta domain.
        {{228, 1000}, {1, 1000000000}, 4},             // K=4's tail is 0.49952: R is far above 4096.
    };
    bool saw_infeasible = false, saw_feasible = false;
    for (const auto &row : cases) {
        const auto expected = oracle_table(row.beta, row.epsilon, row.max_k);
        RunTable out;
        const auto result = build_run_table(to_rational(row.beta), to_rational(row.epsilon), row.max_k, out);
        if (expected) {
            saw_feasible = true;
            BOOST_REQUIRE(result == ApiError::ok);
            check_table_equals_oracle(out, *expected);
        } else {
            saw_infeasible = true;
            BOOST_CHECK(result == ApiError::infeasible);
            BOOST_CHECK_EQUAL(out.max_k(), 0U); // `out` unchanged.
        }
    }
    BOOST_CHECK(saw_feasible);
    BOOST_CHECK(saw_infeasible);
    // Invalid arguments leave `out` unchanged.
    RunTable out;
    BOOST_CHECK(build_run_table(Rational{1, 3}, Rational{1, 1000}, 8, out) == ApiError::invalid_argument);
    BOOST_CHECK(build_run_table(Rational{1, 5}, Rational{0, 1}, 8, out) == ApiError::invalid_argument);
    BOOST_CHECK(build_run_table(Rational{1, 5}, Rational{1, 1}, 8, out) == ApiError::invalid_argument);
    BOOST_CHECK(build_run_table(Rational{1, 5}, Rational{1, 1000}, 2, out) == ApiError::invalid_argument);
    BOOST_CHECK(build_run_table(Rational{1, 5}, Rational{1, 1000}, 129, out) == ApiError::invalid_argument);
    BOOST_CHECK_EQUAL(out.max_k(), 0U);
}

// Mutation: construction running the generator, or accepting a table for other parameters or
// fewer K, fails the throw checks.
BOOST_AUTO_TEST_CASE(T13_construction_with_uncovered_table_throws) {
    auto small = std::make_shared<RunTable>();
    BOOST_REQUIRE(build_run_table(Rational{1, 5}, Rational{1, 1000000000}, 8, *small) == ApiError::ok);
    {   // Covers fewer K than sample_size.
        auto config = default_config(16, 1);
        config.sample_size = 16;
        config.run_table = small;
        BOOST_CHECK_THROW(SnowstormNode node(std::move(config)), std::invalid_argument);
    }
    {   // Covers exactly sample_size.
        auto config = default_config(16, 1);
        config.sample_size = 8;
        config.run_table = small;
        BOOST_CHECK_NO_THROW(SnowstormNode node(std::move(config)));
    }
    {   // Different beta.
        auto config = default_config(16, 1);
        config.sample_size = 8;
        config.beta_max = {1, 4};
        config.run_table = small;
        BOOST_CHECK_THROW(SnowstormNode node(std::move(config)), std::invalid_argument);
    }
    {   // Different epsilon.
        auto config = default_config(16, 1);
        config.sample_size = 8;
        config.epsilon = {1, 1000};
        config.run_table = small;
        BOOST_CHECK_THROW(SnowstormNode node(std::move(config)), std::invalid_argument);
    }
    {   // An empty table covers no K.
        auto config = default_config(16, 1);
        config.sample_size = 8;
        config.run_table = std::make_shared<RunTable>();
        BOOST_CHECK_THROW(SnowstormNode node(std::move(config)), std::invalid_argument);
    }
    {   // The built-in does not cover K=65, and null selects it.
        auto config = default_config(16, 1);
        config.sample_size = 65;
        BOOST_CHECK_THROW(SnowstormNode node(std::move(config)), std::invalid_argument);
    }
    {   // The built-in does not cover other parameters, and the constructor never generates.
        auto config = default_config(16, 1);
        config.epsilon = {1, 1000};
        BOOST_CHECK_THROW(SnowstormNode node(std::move(config)), std::invalid_argument);
    }
}

// Mutation: a lazily built lookup or a throwing bounds check fails the noexcept, allocation or
// out-of-range checks.
BOOST_AUTO_TEST_CASE(T13_run_qualifies_never_allocates_or_fails) {
    static_assert(noexcept(run_qualifies(std::declval<const RunTable &>(), std::uint32_t{}, RunScope::root, std::uint64_t{}, std::uint64_t{})));
    const auto &table = default_run_table();
    const RunTable empty;
    const std::uint64_t before = g_allocations.load();
    std::uint64_t yes = 0;
    for (const std::uint32_t k : {0U, 1U, 2U, 3U, 4U, 8U, 16U, 32U, 64U, 65U, 128U, 4096U, UINT32_MAX}) {
        for (const auto scope : {RunScope::root, RunScope::item_side}) {
            for (const std::uint64_t length : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{3}, std::uint64_t{4},
                                               std::uint64_t{24}, std::uint64_t{244}, std::uint64_t{245}, std::uint64_t{1474},
                                               std::uint64_t{4096}, std::uint64_t{4097}, UINT64_MAX}) {
                for (const std::uint64_t score_value : {std::uint64_t{0}, std::uint64_t{571}, std::uint64_t{572}, UINT64_MAX - 1, UINT64_MAX}) {
                    yes += run_qualifies(table, k, scope, length, score_value) ? 1 : 0;
                    yes += run_qualifies(empty, k, scope, length, score_value) ? 1 : 0;
                }
            }
        }
    }
    BOOST_CHECK_EQUAL(g_allocations.load(), before);
    BOOST_CHECK_GT(yes, 0U);
    // Outside K, or on the empty table, every answer is false.
    for (const std::uint32_t k : {0U, 2U, 65U, UINT32_MAX}) {
        BOOST_CHECK(!run_qualifies(table, k, RunScope::root, 3, UINT64_MAX));
        BOOST_CHECK_EQUAL(table.threshold(k), 0U);
        BOOST_CHECK_EQUAL(table.score(k, 3), 0U);
        BOOST_CHECK_EQUAL(table.max_run_length(k, RunScope::root), 0U);
    }
    BOOST_CHECK(!run_qualifies(empty, 32, RunScope::root, 3, UINT64_MAX));
    BOOST_CHECK_EQUAL(empty.max_k(), 0U);
}

// Mutation: a wrong rounding in t_in, t_out or the gate fails the hand table. Letting an item succeed
// at a, or the root only at the gate, fails the live arm at K=8, 16 or 32. A fixed count such as
// K/2+1 in the deadline order statistic or the doubling predicate fails the last two arms.
BOOST_AUTO_TEST_CASE(T13_derived_thresholds_are_pinned_and_each_role_uses_its_own) {
    // §8.2's table, by hand. Only K=37 has been simulated, and the rest are the same formula.
    struct Row {
        std::uint32_t k, a, t_in, t_out, gate;
    };
    for (const auto &row : {Row{3, 3, 3, 2, 3}, Row{8, 6, 7, 5, 7}, Row{16, 11, 12, 9, 14}, Row{32, 20, 21, 17, 27},
                            Row{37, 23, 24, 19, 31}, Row{64, 39, 40, 33, 54}}) {
        BOOST_TEST_CONTEXT("K=" << row.k) {
            const auto node = vote_thresholds(row.k, row.a);
            BOOST_CHECK_EQUAL(node.t_in, row.t_in);
            BOOST_CHECK_EQUAL(node.t_out, row.t_out);
            BOOST_CHECK_EQUAL(node.final_in_gate, row.gate);
            const auto model = ov::thresholds(row.k, row.a);
            BOOST_CHECK_EQUAL(model.t_in, row.t_in);
            BOOST_CHECK_EQUAL(model.t_out, row.t_out);
            BOOST_CHECK_EQUAL(model.gate, row.gate);
        }
    }
    for (const std::uint32_t k : {8U, 16U, 32U}) {
        const auto a = threshold(k);
        const auto gate = ov::thresholds(k, a).gate;
        const auto seed = 13100 + k;
        const auto configure = [k](Config &config) { config.sample_size = k; };
        // The root gate at a-1 and a, and the item's IN gate at g-1 and g.
        {
            const auto c = make_body(seed);
            Scripted s(seed, k, 512, {c}, configure, with_rtt(4000000));
            Driver dr(s.host, s.node);
            const auto id = s.host.id_of(s.node, c);
            const auto law = item_law(k), root = root_law(k);
            auto model = ov::ItemState{};
            model.stored_in = true;
            ov::RootRun run;
            auto opened = dr.await();
            BOOST_REQUIRE_EQUAL(opened.round.threshold, a);
            for (const std::uint32_t y : {k, a - 1, gate - 1, gate}) {
                BOOST_TEST_CONTEXT("y=" << y) {
                    dr.answer_match({id}, y, true);
                    model.round(k, y, 0, law);
                    run.round(y, root);
                    const auto after = s.host.stats(s.node);
                    check_item(after, id, model);
                    BOOST_CHECK_EQUAL(after.root_run_length, run.length);
                    BOOST_CHECK_EQUAL(after.root_run_score, run.score);
                    dr.await();
                }
            }
            // By hand: a root success at g-1 and at g, and an item success only at g.
            BOOST_CHECK_EQUAL(run.length, 2U);
            BOOST_CHECK_EQUAL(run.score, score(k, gate - 1) + score(k, gate));
            BOOST_CHECK_EQUAL(model.run_length, 1U);
            BOOST_CHECK_EQUAL(model.run_score, score(k, gate));
        }
        // The deadline order statistic: the a-th smallest estimate, for one sample of all K peers.
        {
            const auto c = make_body(seed + 1000);
            Scripted s(seed + 1000, k, 512, {c}, configure, with_rtt(160000));
            Driver dr(s.host, s.node);
            const auto id = s.host.id_of(s.node, c);
            const auto first = dr.await(120000000, 0);
            const auto polls = dr.polls();
            constexpr Time step = 19000;
            for (std::size_t i = 0; i < polls.size(); ++i) {
                s.host.send_wire(s.node, polls[i].peer, match_reply(polls[i].poll, {id}), static_cast<Time>(i + 1) * step);
            }
            const auto next = dr.await(120000000, 0);
            const auto normal = ov::normal_duration([&] {
                std::vector<std::int64_t> estimates;
                for (std::size_t i = 0; i < polls.size(); ++i) estimates.push_back(static_cast<std::int64_t>(i + 1) * step);
                return estimates;
            }(), a, 4, 16000000);
            BOOST_CHECK_EQUAL(normal, 4 * static_cast<Time>(a) * step);
            BOOST_CHECK_EQUAL(next.round.duration, ov::next_duration(first.round.duration, normal, true, k, 0, a, 16000000));
            BOOST_CHECK_EQUAL(next.round.duration, normal);
        }
        // The doubling predicate, at matches+unanswered of a, and of a-1.
        {
            const auto c = make_body(seed + 2000);
            Scripted s(seed + 2000, k, 512, {c}, configure, with_rtt(1000));
            Driver dr(s.host, s.node);
            auto opened = dr.await(120000000, 0);
            BOOST_REQUIRE_EQUAL(opened.round.duration, 4000);
            const auto keep_unanswered = [&](std::uint32_t unanswered) {
                const auto polls = dr.polls();
                for (std::size_t i = unanswered; i < polls.size(); ++i) dr.send(polls[i], abstain_reply(polls[i].poll, oracle_wire::RESOURCE_LIMITED));
            };
            keep_unanswered(a); // Y=0, U'=a: grows.
            dr.end_round();
            opened = dr.await(120000000, 0);
            BOOST_CHECK_EQUAL(opened.round.duration, 8000);
            keep_unanswered(a - 1); // Y=0, U'=a-1: decays.
            dr.end_round();
            opened = dr.await(120000000, 0);
            BOOST_CHECK_EQUAL(opened.round.duration, 4000);
        }
    }
}

// Mutation: not clamping length and score at R overflows past the table and stops the freeze,
// or changes the observed run.
BOOST_AUTO_TEST_CASE(T13_clamping_at_R_saturates_a_vetoed_root_run) {
    const auto c = make_body(13200);
    Scripted s(13200, 3, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    constexpr std::uint32_t k = 3;
    const auto &oracle = entry(k);
    BOOST_REQUIRE_EQUAL(oracle.root.run_max, 24U);
    s.host.overflow_journal(s.node);
    const auto law = item_law(k);
    auto item = stored(true);
    // A resync veto holds the run open past R: 24 rounds is exactly when K=3 can first qualify.
    for (std::uint32_t round = 1; round <= 40; ++round) {
        auto opened = d.await();
        BOOST_REQUIRE_EQUAL(opened.round.k, k);
        d.answer_match({id});
        item.round(k, k, 0, law);
        const auto after = s.host.stats(s.node);
        const std::uint64_t length = std::min<std::uint32_t>(round, 24);
        BOOST_CHECK_EQUAL(after.root_run_length, length);
        BOOST_CHECK_EQUAL(after.root_run_score, length * 35);
        BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
        check_item(after, id, item);
    }
    BOOST_CHECK(item.final_side == ov::Side::in); // FINAL latched at its first qualifying length.
    s.host.resync(s.node);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_length, 24U);
    d.await();
    d.answer_match({id});
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
}

// Mutation: a terminal slot lowering K, or waiting for a late reply beyond the deadline, fails the
// vote counts, K and slot causes.
BOOST_AUTO_TEST_CASE(T21_terminal_abstention_versus_delayed_reply) {
    const auto c = make_body(21001);
    Scripted s(21001, 32, 512, {c}, sample_32, with_rtt(100000));
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto law = item_law(K32);
    auto model = stored(true);

    // Eleven terminal slots across the abstention reasons, and 21 delayed matches, enough to stay IN.
    const auto opened = d.await(120000000, 0);
    const auto polls = d.polls();
    const std::array<std::pair<std::uint8_t, TerminalCause>, 4> reasons{{
        {oracle_wire::BEHIND_EPOCH, TerminalCause::abstain_behind_epoch},
        {oracle_wire::PREFIX_MISMATCH, TerminalCause::abstain_prefix_mismatch},
        {oracle_wire::RESOURCE_LIMITED, TerminalCause::abstain_resource_limited},
        {oracle_wire::TIP_MISMATCH, TerminalCause::abstain_tip_mismatch},
    }};
    for (std::size_t i = 0; i < 11; ++i) d.send(polls[i], abstain_reply(polls[i].poll, reasons[i % 4].first));
    auto now = s.host.stats(s.node);
    BOOST_CHECK(now.round.open);
    BOOST_CHECK_EQUAL(now.round.k, K32);
    for (const auto &slot : now.round.slots) {
        const auto it = std::find_if(polls.begin(), polls.end(), [&](const PollRecord &p) { return p.peer == slot.peer; });
        const auto index = static_cast<std::size_t>(it - polls.begin());
        if (index < 11) {
            BOOST_CHECK(slot.state == SlotState::terminal);
            BOOST_CHECK(slot.cause == reasons[index % 4].second);
        } else {
            BOOST_CHECK(slot.state == SlotState::unanswered);
        }
    }
    for (std::size_t i = 11; i < 32; ++i) s.host.send_wire(s.node, polls[i].peer, match_reply(polls[i].poll, {id}), 10000 + static_cast<Time>(i));
    s.host.run_for(9000);
    BOOST_CHECK(s.host.stats(s.node).round.open);
    BOOST_CHECK_EQUAL(find_item(s.host.stats(s.node), id)->count_in, 0U);
    s.host.run_for(2000);
    now = s.host.stats(s.node);
    BOOST_CHECK(opened.round.deadline > s.host.now());
    model.round(K32, 21, 0, law);
    check_item(now, id, model);
    BOOST_CHECK_EQUAL(now.latched_k, K32);
    BOOST_CHECK_EQUAL(now.root_run_length, 1U);

    // A reply delayed past the deadline votes nothing.
    const auto second = d.await(120000000, 0);
    const auto second_polls = d.polls();
    const auto beyond = second.round.deadline - s.host.now() + 1;
    for (const auto &poll : second_polls) s.host.send_wire(s.node, poll.peer, match_reply(poll.poll, {id}), beyond);
    // §6.9: an unanswered slot's old reply may match the peer's late record and count there instead.
    const auto stale_or_late = [&] {
        const auto counters = s.host.stats(s.node).counters;
        return counters.stale_replies + counters.late_replies;
    };
    const auto stale_before = stale_or_late();
    s.host.advance_to(second.round.deadline);
    model.round(K32, 0, 0, law);
    check_item(s.host.stats(s.node), id, model);
    s.host.run_for(1);
    now = s.host.stats(s.node);
    check_item(now, id, model);
    BOOST_CHECK_EQUAL(stale_or_late(), stale_before + K32);
    BOOST_CHECK_EQUAL(now.root_run_length, 0U);
    BOOST_CHECK_EQUAL(now.latched_k, K32);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: holding the round open to its deadline after the last reply, or opening the next
// round reentrantly from a message, fails the immediate checks.
BOOST_AUTO_TEST_CASE(T21_no_waiting_after_the_last_reply) {
    const auto c = make_body(21002);
    Scripted s(21002, 32, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto check_ended = [&](const Stats &opened) {
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(!after.round.open);
        BOOST_CHECK_LT(s.host.now(), opened.round.deadline);
        // The next round opens only on TimerFired: this call sent no poll and asked for a timer.
        BOOST_CHECK(sends_in(s.host.last_actions(s.node)).empty());
        const auto &actions = s.host.last_actions(s.node);
        BOOST_CHECK(std::any_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<ScheduleTimer>(a); }));
    };
    auto opened = d.await();
    d.answer_match({id}); // All vote.
    check_ended(opened);
    opened = d.await();
    d.answer_match({id}, 10, true); // Some vote, and the last resolves terminal.
    check_ended(opened);
    opened = d.await();
    d.abstain_all(); // Every slot terminal.
    check_ended(opened);
    // A disconnect can be the last resolution.
    opened = d.await();
    auto polls = d.polls();
    for (std::size_t i = 0; i + 1 < polls.size(); ++i) d.send(polls[i], abstain_reply(polls[i].poll, oracle_wire::RESOURCE_LIMITED));
    BOOST_CHECK(s.host.stats(s.node).round.open);
    s.host.disconnect_peer(s.node, polls.back().peer);
    BOOST_CHECK(!s.host.stats(s.node).round.open);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).latched_k, K32);
}

// Mutation: matching a reply by peer alone admits an old poll_id into a later round, and a second
// arrival upgrading a slot votes after terminal. Both fail here.
BOOST_AUTO_TEST_CASE(T21_old_replies_not_admitted_to_later_rounds) {
    const auto c = make_body(21003);
    Scripted s(21003, 32, 512, {c}, sample_32, with_rtt(100000));
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    d.await(120000000, 0);
    const auto old_polls = d.polls();
    d.end_round();
    d.await(120000000, 0);
    const auto polls = d.polls();
    BOOST_REQUIRE(polls.front().poll.header.poll_id != old_polls.front().poll.header.poll_id);
    auto before = s.host.stats(s.node);
    for (const auto &old : old_polls) d.send(old, match_reply(old.poll, {id}));
    auto after = s.host.stats(s.node);
    // §6.9: each may match its peer's late record, which counts there and not here.
    BOOST_CHECK_EQUAL(after.counters.stale_replies + after.counters.late_replies, before.counters.stale_replies + before.counters.late_replies + K32);
    BOOST_CHECK(after.round.open);
    for (const auto &slot : after.round.slots) BOOST_CHECK(slot.state == SlotState::unanswered);
    BOOST_CHECK(after.last_call.decodes.empty());
    // First correlated arrival resolves the slot: a later valid MATCH does not upgrade an abstention.
    d.send(polls[0], abstain_reply(polls[0].poll, oracle_wire::BEHIND_EPOCH));
    before = s.host.stats(s.node);
    d.send(polls[0], match_reply(polls[0].poll, {id}));
    after = s.host.stats(s.node);
    // §11.5 counts it. Which of the two counters holds a resolved slot's arrival is not pinned.
    BOOST_CHECK_EQUAL(after.counters.duplicate_replies + after.counters.stale_replies,
                      before.counters.duplicate_replies + before.counters.stale_replies + 1);
    const auto slot = std::find_if(after.round.slots.begin(), after.round.slots.end(), [&](const auto &value) { return value.peer == polls[0].peer; });
    BOOST_REQUIRE(slot != after.round.slots.end());
    BOOST_CHECK(slot->state == SlotState::terminal);
    BOOST_CHECK(!slot->root_match);
    d.end_round();
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(find_item(after, id)->count_in, 0U);
    BOOST_CHECK_EQUAL(find_item(after, id)->count_out, 0U);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: reinterpreting a retained reply's abstentions after rescue fails d's counters.
BOOST_AUTO_TEST_CASE(T21_consumed_evidence_not_upgraded_by_rescue) {
    const auto c = make_body(21004), kept = make_body(210041);
    Scripted s(21004, 32, 512, {c, kept}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idk = s.host.id_of(s.node, kept);
    // Find, with the independent peeler, a prefix of a hidden difference that decodes partly.
    std::vector<TxHandle> extras;
    IdSet raw{idc, idk}, extra_ids;
    for (std::uint64_t i = 0; i < 12; ++i) {
        extras.push_back(make_body(210100 + i));
        extra_ids.insert(s.host.id_of(s.node, extras.back()));
        raw.insert(extra_ids.begin(), extra_ids.end());
    }
    BodyRule hold;
    hold.status = BodyStatus::not_found;
    hold.binding = BodyBinding::unbound;
    hold.result_delay = 60000000;
    for (const auto id : extra_ids) rule_all(s.host, s.node, s.peers, id, hold);
    const std::set<std::uint64_t> ref{idc, idk};
    std::optional<std::uint64_t> cells;
    o::capture::Peeled partial;
    for (std::uint64_t m = 1; m <= 64 && !cells; ++m) {
        // peel takes a residual. With ref inside raw, raw minus Encode(ref) is the encoding of the extras.
        const auto residual = snowstorm_oracle::encode(std::set<std::uint64_t>(extra_ids.begin(), extra_ids.end()), 0, m);
        std::vector<std::uint64_t> indices;
        for (std::uint64_t i = 0; i < m; ++i) indices.push_back(i);
        const auto outcome = o::capture::peel(residual, indices, ref);
        if (!outcome.complete && !outcome.contradiction && (!outcome.partial.positive.empty())) {
            cells = m;
            partial = outcome.partial;
        }
    }
    BOOST_REQUIRE(cells.has_value());
    d.await();
    const auto polls = d.polls();
    // 20 peers send the same prefix, asserting c excluded. The first decodes partly, and so votes
    // NO on c and abstains on `kept`. Its positives enter Ref, so the others find nothing new to
    // peel at arrival: they are undecoded and vote nothing.
    IdSet asserted = raw;
    asserted.erase(idc);
    for (std::size_t i = 0; i < 20; ++i) {
        PeerClaim claim = claim_of(raw, asserted);
        claim.root = other_root(polls[i].poll.root);
        d.send(polls[i], fallback_reply(polls[i].poll, claim, *cells));
    }
    for (const auto id : partial.positive) BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id), 1U);
    // Another peer's DIFF discloses the rest. Rescue can now fully decode all 20 retained replies,
    // which can start fetches and adds no observation. If it did add them, c would have a NO
    // majority and `kept` a YES majority.
    PeerClaim full = claim_of(raw, asserted);
    full.root = other_root(polls[20].poll.root);
    d.send(polls[20], diff_reply(polls[20], full));
    for (const auto id : extra_ids) BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id), 1U);
    d.end_round();
    const auto after = s.host.stats(s.node);
    const o::vote::Captured captured{{idc, idk}, {idc, idk}, {}};
    const std::vector<std::uint64_t> exclusions{idc};
    const auto votes = o::vote::votes_for_partial_reply(captured, partial.positive, partial.negative, exclusions);
    BOOST_REQUIRE(votes.at(idc) == o::vote::Vote::no);
    BOOST_REQUIRE(votes.at(idk) == o::vote::Vote::abstain);
    // Two NO on c and one YES on kept: neither reaches a majority of 32.
    BOOST_CHECK_EQUAL(find_item(after, idc)->count_out, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idc)->count_in, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idk)->count_in, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idk)->count_out, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idk)->run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idc)->run_length, 0U);
}

// Mutation: decay computed from the ended round's sample, a fixed growth count or a measurement
// taken from abstentions fails the exact duration sequence.
BOOST_AUTO_TEST_CASE(T21_growth_and_decay_from_the_next_samples_normal_duration) {
    constexpr std::uint32_t k = 8;
    constexpr Time rtt = 1000;
    const auto a = threshold(k);
    const auto c = make_body(21005);
    Scripted s(21005, 32, 512, {c}, [](Config &config) { config.sample_size = k; }, with_rtt(rtt));
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    std::map<PeerId, Time> measured;
    const auto delay_of = [](PeerId peer) { return static_cast<Time>(1000 + 37 * peer); };
    const auto normal_for = [&](const Stats &stats) {
        std::vector<std::optional<std::int64_t>> known;
        std::vector<std::int64_t> rtts;
        for (const auto &slot : stats.round.slots) {
            const auto it = measured.find(slot.peer);
            known.push_back(it == measured.end() ? std::optional<std::int64_t>{} : std::optional<std::int64_t>{it->second});
            rtts.push_back(rtt);
        }
        return ov::normal_duration(ov::impute(known, rtts), a, 4, 16000000);
    };
    struct Step {
        std::uint32_t matches, unanswered; // The rest of the K slots abstain.
    };
    // No more than three successes in a row, so the root run does not reach a freeze at K=8.
    const std::array<Step, 8> script{{{8, 0}, {7, 0}, {5, 3}, {0, 8}, {0, 0}, {0, a}, {0, a - 1}, {a - 1, 1}}};
    auto opened = d.await(120000000, 0);
    BOOST_REQUIRE_EQUAL(opened.round.k, k);
    BOOST_CHECK_EQUAL(opened.round.duration, 4 * rtt);
    for (std::size_t index = 0; index < 64; ++index) {
        const auto &step = script[index % script.size()];
        const auto polls = d.polls();
        BOOST_REQUIRE_EQUAL(polls.size(), k);
        std::vector<std::pair<PeerId, Time>> measured_now;
        for (std::size_t i = 0; i < polls.size(); ++i) {
            if (i < step.matches) {
                s.host.send_wire(s.node, polls[i].peer, match_reply(polls[i].poll, {id}), delay_of(polls[i].peer));
                measured_now.emplace_back(polls[i].peer, delay_of(polls[i].peer));
            } else if (i >= step.matches + step.unanswered) {
                d.send(polls[i], abstain_reply(polls[i].poll, oracle_wire::RESOURCE_LIMITED));
            }
        }
        const auto next_previous = opened;
        const auto next = d.await(120000000, 0);
        for (const auto &[peer, value] : measured_now) measured[peer] = value;
        const bool root_success = step.matches >= a;
        const auto expected = ov::next_duration(next_previous.round.duration, normal_for(next), root_success, step.matches,
                                                step.unanswered, a, 16000000);
        BOOST_CHECK_EQUAL(next.round.duration, expected);
        BOOST_CHECK_LE(next.round.duration, 16000000);
        BOOST_CHECK_EQUAL(next.round.deadline, next.round.start + next.round.duration);
        // A round with no observation holds the next one to its start + duration.
        if (step.matches == 0) BOOST_CHECK_GE(next.round.start, next_previous.round.start + next_previous.round.duration);
        BOOST_CHECK_EQUAL(next.latched_k, k);
        opened = next;
    }
    // A new tip resets to the normal duration of the first sample, with estimates preserved.
    s.host.change_tip(s.node, tip_with({c}, 1));
    const auto after_tip = d.await(120000000, 0);
    BOOST_CHECK_EQUAL(after_tip.round.duration, normal_for(after_tip));
}

// Mutation: unbounded growth, or a normal duration not capped, exceeds max_round_duration.
BOOST_AUTO_TEST_CASE(T21_max_round_duration_bounds_every_round) {
    constexpr Time cap = 100000;
    const auto c = make_body(21006);
    Scripted s(21006, 32, 512, {c}, [](Config &config) {
        config.sample_size = 32;
        config.max_round_duration = cap;
    }, with_rtt(1000));
    Driver d(s.host, s.node);
    const std::array<Time, 8> expected{4000, 8000, 16000, 32000, 64000, 100000, 100000, 100000};
    for (const auto duration : expected) {
        const auto opened = d.await(120000000, 0);
        BOOST_CHECK_EQUAL(opened.round.duration, duration);
        d.end_round();
    }
    // A normal duration above the cap is itself capped.
    const auto high = make_body(210061);
    Scripted t(210061, 32, 512, {high}, [](Config &config) {
        config.sample_size = 32;
        config.max_round_duration = cap;
    }, with_rtt(1000000));
    Driver dt(t.host, t.node);
    BOOST_CHECK_EQUAL(dt.await(120000000, 0).round.duration, cap);
}

// Mutation: reopening at once after an all-abstain round makes a node spin.
BOOST_AUTO_TEST_CASE(T21_all_abstain_rounds_keep_their_spacing) {
    const auto c = make_body(21007);
    Scripted s(21007, 32, 512, {c}, sample_32, with_rtt(1000));
    Driver d(s.host, s.node);
    std::optional<Stats> previous;
    for (unsigned round = 0; round < 50; ++round) {
        const auto opened = d.await(120000000, 0);
        if (previous) {
            BOOST_CHECK_GE(opened.round.start, previous->round.start + previous->round.duration);
            // No match and nothing unanswered: never growth, and no measurement either.
            BOOST_CHECK_EQUAL(opened.round.duration, 4000);
        }
        d.abstain_all();
        BOOST_CHECK(!s.host.stats(s.node).round.open);
        previous = opened;
    }
    BOOST_CHECK_GE(s.host.now(), 49 * 4000);
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(find_item(after, s.host.id_of(s.node, c))->count_in, 0U);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: treating a lost poll as a NO, or as a K reduction, fails the counts or the eventual
// freeze with honest peers behind a 20% lossy link.
BOOST_AUTO_TEST_CASE(T21_lost_messages_abstain_and_settle) {
    const auto c = make_body(21008);
    Host host(21008);
    auto config = default_config(512, 21008);
    const auto node = host.add_node(std::move(config), tip_with({c}));
    auto claim = std::make_shared<PeerClaim>();
    claim->raw = {host.id_of(node, c)};
    claim->candidates = claim->raw;
    claim->root = oracle_root({key_of(c)});
    LinkOptions link;
    link.loss_per_million = 200000;
    for (unsigned i = 0; i < 32; ++i) host.connect_wire(node, honest_peer(claim), link);
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.ledger(node).frozen.empty(); }, 600000000));
    const auto after = host.stats(node);
    BOOST_CHECK_EQUAL(host.ledger(node).frozen.size(), 1U);
    BOOST_CHECK(host.ledger(node).reports.empty());
    BOOST_CHECK(host.traffic().dropped > 0);
    BOOST_CHECK_EQUAL(after.batches.size(), 1U);
    for (const auto &observation : host.observations()) {
        if (observation.after.latched_k != 0) BOOST_CHECK_EQUAL(observation.after.latched_k, K32);
        BOOST_CHECK_LE(observation.after.round.duration, 16000000);
    }
}

// Mutation: a blackout changing a preference or K, or a duration stuck high after healing, fails.
BOOST_AUTO_TEST_CASE(T21_full_blackout_then_heal) {
    const auto c = make_body(21009);
    Host host(21009);
    const auto node = host.add_node(default_config(512, 21009), tip_with({c}));
    const auto id = host.id_of(node, c);
    auto claim = std::make_shared<PeerClaim>();
    claim->raw = {id};
    claim->candidates = claim->raw;
    claim->root = oracle_root({key_of(c)});
    bool blackout = true;
    const auto honest = honest_peer(claim);
    LinkOptions link;
    link.delay = 500;
    link.initial_rtt = 1000;
    for (unsigned i = 0; i < 32; ++i) {
        host.connect_wire(node, [&blackout, honest](const WireInput &input) -> std::vector<WireReply> {
            if (blackout) return {};
            return honest(input);
        }, link);
    }
    Driver d(host, node);
    Time previous = 0;
    for (unsigned round = 0; round < 16; ++round) {
        const auto opened = d.await(120000000, 0);
        // Silent: Y+U'=K>=a, so each duration doubles up to the cap: 4 ms, 8 ms, ..., 16 s.
        const Time expected = round == 0 ? 4000 : std::min<Time>(16000000, 2 * previous);
        BOOST_CHECK_EQUAL(opened.round.duration, expected);
        previous = opened.round.duration;
        BOOST_CHECK_EQUAL(opened.round.k, K32);
        d.end_round();
    }
    BOOST_CHECK_EQUAL(previous, 16000000);
    auto state = host.stats(node);
    BOOST_CHECK_EQUAL(find_item(state, id)->count_in, 0U);
    BOOST_CHECK_EQUAL(find_item(state, id)->count_out, 0U);
    BOOST_CHECK(find_item(state, id)->preference == Preference::in);
    BOOST_CHECK(holds(state.advertised_ids, id));
    BOOST_CHECK_EQUAL(state.root_run_length, 0U);
    BOOST_CHECK(host.ledger(node).reports.empty());
    // Heal. The first answered round has a root success, so duration then decays toward normal.
    blackout = false;
    const auto healed = d.await(120000000, 0);
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.ledger(node).frozen.empty(); }, host.now() + 2 * healed.round.duration));
    // Rollover: the next round has the normal duration, from the measured 500 us.
    const auto rolled = d.await(120000000, 0);
    BOOST_CHECK_EQUAL(rolled.round.duration, 2000);
}

// Mutation: polling at D<3, leaving no timer when D reaches 3, or refusing to serve at D<3 fails.
BOOST_AUTO_TEST_CASE(T21_d_below_three_timers_and_restart_at_three) {
    const auto c = make_body(21010);
    Scripted s(21010, 2, 512, {c}, {}, with_rtt(1000));
    const auto id = s.host.id_of(s.node, c);
    s.host.run_for(60000000);
    auto state = s.host.stats(s.node);
    BOOST_CHECK(!state.round.open);
    BOOST_CHECK_EQUAL(state.latched_k, 0U);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).sends, 0U);
    // Responders still answer below D=3.
    oracle_wire::Poll poll;
    poll.header.tip = default_tip().context;
    poll.header.prefix = oracle_root({});
    poll.header.poll_id = 900;
    poll.root = oracle_root({key_of(c)});
    poll.set_size = 1;
    poll.n = 1;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>{id}, 0, 1);
    s.host.mutable_ledger(s.node).sends = 0;
    s.host.inject(s.node, s.peers[0], oracle_wire::encode(poll));
    BOOST_CHECK_EQUAL(sends_in(s.host.last_actions(s.node)).size(), 1U);

    // Connecting the third peer returns a timer, and polling restarts without another event.
    const auto third = s.host.connect_wire(s.node, silent_peer(), with_rtt(1000));
    const auto &actions = s.host.last_actions(s.node);
    BOOST_CHECK(std::any_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<ScheduleTimer>(a); }));
    Driver d(s.host, s.node);
    const auto opened = d.await(120000000, 0);
    BOOST_CHECK_EQUAL(opened.round.k, 3U);
    BOOST_CHECK_EQUAL(opened.round.slots.size(), 3U);

    // Back to D=2: the open round is not abandoned, and no next round opens.
    s.host.disconnect_peer(s.node, third);
    BOOST_CHECK(s.host.stats(s.node).round.open);
    s.host.run_for(60000000);
    state = s.host.stats(s.node);
    BOOST_CHECK(!state.round.open);
    const auto sends = s.host.ledger(s.node).sends;
    s.host.run_for(60000000);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).sends, sends);

    // An idle cut that is due still schedules a timer at D<3.
    const auto timers = s.host.ledger(s.node).timers.size();
    s.host.remove(s.node, key_of(c));
    BOOST_CHECK(s.host.stats(s.node).idle);
    BOOST_CHECK_GT(s.host.ledger(s.node).timers.size(), timers);
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    s.host.run_for(60000000);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.cuts_performed, cuts + 1);
}

// Mutation: re-latching K=min(D,sample_size) whenever D changes clears the run and fails the
// exact length and score.
BOOST_AUTO_TEST_CASE(T30_toggling_between_rounds_keeps_the_run_up_to_sample_size, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(30001);
    Scripted s(30001, 32, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto a = threshold(K32);
    const auto rootlaw = root_law(K32), itemlaw = item_law(K32);
    ov::RootRun run;
    auto item = stored(true);
    ov::Latch latch{K32};
    std::vector<PeerId> live = s.peers;
    // D toggles among 32, 20, 23, always at or above a=20 and never above sample_size.
    const std::array<std::size_t, 10> populations{32, 20, 23, 20, 32, 25, 20, 28, 20, 21};
    for (const auto population : populations) {
        while (live.size() > population) {
            s.host.disconnect_peer(s.node, live.back());
            live.pop_back();
        }
        while (live.size() < population) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
        const auto opened = d.await();
        BOOST_CHECK(!latch.at_round_start(static_cast<std::uint32_t>(population), [](std::uint32_t k) { return threshold(k); }));
        BOOST_CHECK_EQUAL(opened.round.k, K32);
        BOOST_CHECK_EQUAL(opened.round.threshold, a);
        BOOST_CHECK_EQUAL(opened.round.slots.size(), latch.sampled(static_cast<std::uint32_t>(population)));
        // Exactly a of the sample match and any others abstain: a low score, so no run qualifies.
        d.answer_match({id}, a, true);
        run.round(a, rootlaw);
        item.round(K32, a, 0, itemlaw);
        const auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.latched_k, K32);
        BOOST_CHECK_EQUAL(after.root_run_length, run.length);
        BOOST_CHECK_EQUAL(after.root_run_score, run.score);
        check_item(after, id, item);
    }
    BOOST_CHECK_EQUAL(run.length, populations.size());
    BOOST_CHECK_EQUAL(run.score, populations.size() * score(K32, a));
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);

    // A change during a round does not abandon it. The slot goes terminal, and the rest still count.
    const auto opened = d.await();
    const auto polls = d.polls();
    d.send(polls[0], match_reply(polls[0].poll, {id}));
    s.host.disconnect_peer(s.node, polls[0].peer);
    s.host.disconnect_peer(s.node, polls[1].peer);
    auto now = s.host.stats(s.node);
    BOOST_CHECK(now.round.start == opened.round.start);
    const auto slot = std::find_if(now.round.slots.begin(), now.round.slots.end(), [&](const auto &value) { return value.peer == polls[1].peer; });
    BOOST_REQUIRE(slot != now.round.slots.end());
    BOOST_CHECK(slot->state == SlotState::terminal);
    BOOST_CHECK(slot->cause == TerminalCause::disconnected);
    const auto voted = std::find_if(now.round.slots.begin(), now.round.slots.end(), [&](const auto &value) { return value.peer == polls[0].peer; });
    BOOST_REQUIRE(voted != now.round.slots.end());
    BOOST_CHECK(voted->state == SlotState::voted); // Observations already supplied stand.
    BOOST_CHECK_EQUAL(now.latched_k, K32);
}

// Mutation: K following D upward between rounds fails D above sample_size.
BOOST_AUTO_TEST_CASE(T30_toggling_above_sample_size_keeps_the_run, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(30002);
    Scripted s(30002, 64, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto a = threshold(K32);
    const auto rootlaw = root_law(K32);
    ov::RootRun run;
    std::vector<PeerId> live = s.peers;
    const std::array<std::size_t, 8> populations{64, 33, 64, 40, 70, 33, 100, 32};
    for (const auto population : populations) {
        while (live.size() > population) {
            s.host.disconnect_peer(s.node, live.back());
            live.pop_back();
        }
        while (live.size() < population) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
        const auto opened = d.await();
        BOOST_REQUIRE_EQUAL(opened.round.k, K32);
        BOOST_CHECK_EQUAL(opened.round.population, population);
        BOOST_REQUIRE_EQUAL(opened.round.slots.size(), K32);
        d.answer_match({id}, a, true);
        run.round(a, rootlaw);
        const auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.root_run_length, run.length);
        BOOST_CHECK_EQUAL(after.root_run_score, run.score);
    }
}

// Mutation: lowering K at D<K rather than at D<a clears a run still in reach and fails D=20.
// Mutation: clearing the counters on a K change fails the counter assertions.
BOOST_AUTO_TEST_CASE(T30_k_lowered_only_when_d_below_threshold, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(30003);
    Scripted s(30003, 32, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto a32 = threshold(K32);
    std::vector<PeerId> live = s.peers;
    const auto shrink = [&](std::size_t population) {
        while (live.size() > population) {
            s.host.disconnect_peer(s.node, live.back());
            live.pop_back();
        }
    };
    d.await();
    d.answer_match({id}, a32, true);
    shrink(20); // Exactly a: not lowered.
    auto opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, K32);
    d.answer_match({id}, a32, true);
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.root_run_length, 2U);
    BOOST_CHECK_EQUAL(find_item(after, id)->run_length, 2U);
    BOOST_CHECK_EQUAL(find_item(after, id)->count_in, 2U);

    // D=19 is below a=20, so success is impossible: K=19, at the next round's start.
    shrink(19);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).latched_k, K32); // Not by the disconnect itself.
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, 19U);
    BOOST_CHECK_EQUAL(opened.round.threshold, threshold(19));
    BOOST_CHECK_EQUAL(opened.root_run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(opened, id)->run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(opened, id)->count_in, 2U); // The counters survive a K change.
    BOOST_REQUIRE_EQUAL(threshold(19), 12U);
    d.answer_match({id}, 12, true);
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.root_run_length, 1U);
    BOOST_CHECK_EQUAL(after.root_run_score, score(19, 12));

    // D rises back: K is not raised outside a rollover, a tip or a performed idle cut.
    while (live.size() < 32) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
    for (unsigned round = 0; round < 3; ++round) {
        opened = d.await();
        BOOST_CHECK_EQUAL(opened.round.k, 19U);
        BOOST_CHECK_EQUAL(opened.round.slots.size(), 19U);
        d.answer_match({id}, 12, true);
    }
    BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_length, 4U);
    // D=12 is exactly a(19): not lowered. D=11 is below it: K=11.
    shrink(12);
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, 19U);
    d.answer_match({id}, 12, true);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_length, 5U);
    shrink(11);
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, 11U);
    BOOST_CHECK_EQUAL(opened.root_run_length, 0U);
    BOOST_CHECK_EQUAL(opened.round.threshold, threshold(11));
}

// Mutation: raising K at any round start, on a declined cut, or not raising at each listed point
// fails the checks of each arm.
BOOST_AUTO_TEST_CASE(T30_k_raised_only_at_rollover_tip_or_performed_idle_cut, SNOWSTORM_DESIGN_PENDING) {
    const auto lowered = [](Scripted &s, Driver &d, std::vector<PeerId> &live) {
        while (live.size() > 19) {
            s.host.disconnect_peer(s.node, live.back());
            live.pop_back();
        }
        const auto opened = d.await();
        BOOST_REQUIRE_EQUAL(opened.round.k, 19U);
        d.abstain_all();
        while (live.size() < 32) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
    };
    { // Tip.
        const auto c = make_body(30004);
        Scripted s(30004, 32, 512, {c}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        std::vector<PeerId> live = s.peers;
        d.await();
        d.abstain_all();
        lowered(s, d, live);
        BOOST_CHECK_EQUAL(d.await().round.k, 19U);
        s.host.change_tip(s.node, tip_with({c}, 1));
        BOOST_CHECK_EQUAL(s.host.stats(s.node).latched_k, 0U);
        BOOST_CHECK_EQUAL(d.await().round.k, K32);
    }
    { // Rollover.
        const auto c = make_body(30005);
        Scripted s(30005, 32, 512, {c}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        const auto id = s.host.id_of(s.node, c);
        std::vector<PeerId> live = s.peers;
        d.await();
        d.abstain_all();
        lowered(s, d, live);
        // All 19 match until K=19's run qualifies: at most 8 rounds of e'(19)=224.
        for (unsigned round = 0; round < 8 && frozen_count(s.host, s.node) == 0; ++round) {
            BOOST_CHECK_EQUAL(d.await().round.k, 19U);
            d.answer_match({id});
        }
        BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
        BOOST_CHECK_EQUAL(d.await().round.k, K32);
    }
    { // A performed idle cut raises, and a declined one does not.
        const auto c = make_body(30006);
        Scripted s(30006, 32, 512, {c}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        std::vector<PeerId> live = s.peers;
        d.await();
        d.abstain_all();
        lowered(s, d, live);
        s.host.overflow_journal(s.node);
        s.host.remove(s.node, key_of(c)); // W is empty, so an idle cut is due, and it declines.
        BOOST_CHECK(s.host.stats(s.node).idle);
        const auto cuts = s.host.stats(s.node).counters.cuts_performed;
        BOOST_CHECK_EQUAL(d.await().round.k, 19U);
        BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.cuts_performed, cuts);
        s.host.resync(s.node);
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.cuts_performed == cuts + 1; }, s.host.now() + 120000000));
        BOOST_CHECK_EQUAL(d.await().round.k, K32);
    }
}

// Mutation: scoring with K=n rather than the latched K gives other scores and fails these checks.
BOOST_AUTO_TEST_CASE(T30_scoring_stays_against_latched_k, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(30007);
    Scripted s(30007, 32, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    std::vector<PeerId> live = s.peers;
    d.await();
    d.abstain_all();
    while (live.size() > 25) {
        s.host.disconnect_peer(s.node, live.back());
        live.pop_back();
    }
    // All 25 of 25 match: a score of e'_32(25), not of e'_25(25).
    auto opened = d.await();
    BOOST_REQUIRE_EQUAL(opened.round.slots.size(), 25U);
    BOOST_REQUIRE_EQUAL(opened.round.k, K32);
    d.answer_match({id});
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.root_run_score, score(K32, 25));
    BOOST_CHECK_EQUAL(find_item(after, id)->run_score, score(K32, 25));
    BOOST_REQUIRE_NE(score(K32, 25), score(25, 25));
    // 19 of 25: a majority of K, and no success against a=20, though a(25) is lower.
    BOOST_REQUIRE_LT(threshold(25), 19U + 1);
    opened = d.await();
    d.answer_match({id}, 19, true);
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(after, id)->run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(after, id)->count_in, 2U);
    // 16 of 25 is not strictly more than K/2, though it is more than n/2.
    opened = d.await();
    d.answer_match({id}, 16, true);
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(find_item(after, id)->count_in, 2U);
}

// Mutation: a latch hard-coding 32, or one following D upward or to D below K while a is in reach,
// fails the exact K, length and score at each population of the default sample_size.
BOOST_AUTO_TEST_CASE(T30_default_k37_toggling_keeps_the_run_at_below_and_above_sample_size, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(30008);
    BOOST_REQUIRE_EQUAL(Config{}.sample_size, K37);
    Scripted s(30008, 64, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto a = threshold(K37);
    BOOST_REQUIRE_EQUAL(a, 23U);
    const auto rootlaw = root_law(K37);
    ov::RootRun run;
    ov::Latch latch{K37};
    std::vector<PeerId> live = s.peers;
    // Above K, exactly K, between a and K, K=32, exactly a, and back above.
    const std::array<std::size_t, 12> populations{64, 37, 23, 32, 36, 38, 23, 24, 37, 70, 33, 23};
    for (const auto population : populations) {
        while (live.size() > population) {
            s.host.disconnect_peer(s.node, live.back());
            live.pop_back();
        }
        while (live.size() < population) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
        const auto opened = d.await();
        BOOST_CHECK(!latch.at_round_start(static_cast<std::uint32_t>(population), [](std::uint32_t k) { return threshold(k); }));
        BOOST_REQUIRE_EQUAL(opened.round.k, K37);
        BOOST_CHECK_EQUAL(opened.round.threshold, a);
        BOOST_CHECK_EQUAL(opened.round.population, population);
        BOOST_REQUIRE_EQUAL(opened.round.slots.size(), std::min<std::size_t>(population, K37));
        d.answer_match({id}, a, true);
        run.round(a, rootlaw);
        const auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.latched_k, K37);
        BOOST_CHECK_EQUAL(after.root_run_length, run.length);
        BOOST_CHECK_EQUAL(after.root_run_score, run.score);
    }
    BOOST_CHECK_EQUAL(run.score, populations.size() * score(K37, a));
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
}

// Mutation: lowering at D<37 rather than at D<23 clears a run still in reach and fails D=23.
// Mutation: clearing counters on the change fails count_in, and raising on D's return fails K=22.
BOOST_AUTO_TEST_CASE(T30_default_k37_lowered_only_when_d_below_threshold, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(30009);
    Scripted s(30009, 37, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto a37 = threshold(K37);
    std::vector<PeerId> live = s.peers;
    const auto shrink = [&](std::size_t population) {
        while (live.size() > population) {
            s.host.disconnect_peer(s.node, live.back());
            live.pop_back();
        }
    };
    auto opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, K37);
    d.answer_match({id}, a37, true);
    shrink(32); // K=32 is what a smaller fixture latches, but this latch stays at 37.
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, K37);
    BOOST_CHECK_EQUAL(opened.round.slots.size(), 32U);
    d.answer_match({id}, a37, true);
    shrink(a37); // Exactly a: not lowered.
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, K37);
    d.answer_match({id}, a37, true);
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.root_run_length, 3U);
    BOOST_CHECK_EQUAL(find_item(after, id)->count_in, 3U);
    // One below a: success is impossible, so K=D, at the next round's start.
    const auto below = a37 - 1;
    shrink(below);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).latched_k, K37);
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, below);
    BOOST_CHECK_EQUAL(opened.round.threshold, threshold(below));
    BOOST_CHECK_EQUAL(opened.root_run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(opened, id)->run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(opened, id)->count_in, 3U);
    d.answer_match({id}, threshold(below), true);
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.root_run_length, 1U);
    BOOST_CHECK_EQUAL(after.root_run_score, score(below, threshold(below)));
    // D returns past K=37: no raise without a rollover, a tip or a performed idle cut.
    while (live.size() < 40) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
    opened = d.await();
    BOOST_CHECK_EQUAL(opened.round.k, below);
    BOOST_CHECK_EQUAL(opened.round.slots.size(), below);
    d.abstain_all();
    // A tip raises it to the new default again.
    s.host.change_tip(s.node, tip_with({c}, 1));
    BOOST_CHECK_EQUAL(s.host.stats(s.node).latched_k, 0U);
    BOOST_CHECK_EQUAL(d.await().round.k, K37);
}

BOOST_AUTO_TEST_SUITE_END()
