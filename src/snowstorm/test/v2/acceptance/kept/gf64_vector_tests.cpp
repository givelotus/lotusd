// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Contract v5.27 retirement map, "GF(2^64) known-answer vectors": fixed vectors that two generators independent of
// the core agree on (test/v2/vectors/gen_gf64_a.py and gen_gf64_b.c, compared by check_gf64_vectors.sh). The
// core must reproduce every one. A disagreement is a core failure: the vectors are not adjusted to the core.
#include "fixture.h"
#include "gf64_vectors.h"
#include <snowstorm/gf64.h>
#include <snowstorm/peeler.h>
#include <bit>
#include <charconv>
#include <map>
#include <set>
#include <sstream>
#include <string>

using namespace snowstorm_test;
namespace gv = snowstorm::v2::test::gf64_vectors;

namespace {
std::vector<std::string> words(std::string_view line) {
    std::istringstream in{std::string(line)};
    std::vector<std::string> out;
    for (std::string w; in >> w;) out.push_back(w);
    return out;
}
std::uint64_t hex(const std::string &w) {
    std::uint64_t v{};
    const auto [end, ec] = std::from_chars(w.data(), w.data() + w.size(), v, 16);
    if (ec != std::errc{} || end != w.data() + w.size()) throw std::runtime_error("bad hex " + w);
    return v;
}
long long dec(const std::string &w) { return std::stoll(w); }
std::vector<std::vector<std::string>> lines_of(std::string_view kind) {
    std::vector<std::vector<std::string>> out;
    for (const auto line : gv::LINES) {
        auto w = words(line);
        if (!w.empty() && w[0] == kind) out.push_back(std::move(w));
    }
    return out;
}
/** "x+" or "x-" into an item and sign. */
std::pair<std::uint64_t, int> signed_item(const std::string &w) {
    return {hex(w.substr(0, w.size() - 1)), w.back() == '+' ? 1 : -1};
}
std::string kind_name(snowstorm::DecodeKind kind) {
    switch (kind) {
    case snowstorm::DecodeKind::zero: return "zero";
    case snowstorm::DecodeKind::one: return "one";
    case snowstorm::DecodeKind::two: return "two";
    case snowstorm::DecodeKind::undecodable: return "undecodable";
    }
    return "?";
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// The vector set keeps what the retirement map lists: trace-0 inputs with roots, trace-1 inputs, every single bit
// including 58 and 63, pair cells at counts -2, 0 and +2, negative count-0 cells, and full, partial and failed peels.
BOOST_AUTO_TEST_CASE(T1_gf64_vector_set_covers_the_listed_cases) {
    std::map<std::string, std::size_t> count;
    for (const auto line : gv::LINES) ++count[words(line)[0]];
    BOOST_CHECK_EQUAL(count["MUL"], 69U);
    BOOST_CHECK_EQUAL(count["INV"], 25U);
    BOOST_CHECK_EQUAL(count["SOLVE"], 107U);
    BOOST_CHECK_EQUAL(count["PAIR"], 16U);
    BOOST_CHECK_EQUAL(count["DEC"], 48U);
    BOOST_CHECK_EQUAL(count["PEEL"], 14U);
    std::set<unsigned> bits;
    std::size_t roots = 0, rejected = 0;
    for (const auto &w : lines_of("SOLVE")) {
        const auto d = hex(w[1]);
        if (std::has_single_bit(d)) bits.insert(static_cast<unsigned>(std::countr_zero(d)));
        (w[3] == "none" ? rejected : roots) += 1;
    }
    BOOST_CHECK_EQUAL(bits.size(), 64U);
    BOOST_CHECK_GE(roots, 32U + 1U);
    BOOST_CHECK_GE(rejected, 8U + 2U);
    std::set<long long> pair_counts;
    std::size_t negative_count_zero = 0;
    for (const auto &w : lines_of("DEC")) {
        if (w.back() == "undecodable" && dec(w[2]) == 0) ++negative_count_zero;
        if (std::find(w.begin(), w.end(), "two") != w.end()) pair_counts.insert(dec(w[2]));
    }
    BOOST_CHECK((pair_counts == std::set<long long>{-2, 0, 2}));
    BOOST_CHECK_GE(negative_count_zero, 6U);
    std::set<std::string> peel;
    for (const auto &w : lines_of("PEEL")) {
        const auto at = std::find_if(w.begin(), w.end(), [](const std::string &s) { return s == "done" || s == "stuck"; });
        peel.insert(*at == "done" ? "full" : (dec(*(at + 1)) == 0 ? "none" : "partial"));
    }
    BOOST_CHECK((peel == std::set<std::string>{"full", "partial", "none"}));
}

// §2 multiply on the dispatched, portable and every available backend, both operand orders. Mutation: a wrong
// reduction constant or a dropped carry fails a product, the 1<<63 squares first.
BOOST_AUTO_TEST_CASE(T1_gf64_vectors_multiply) {
    using snowstorm::gf64::Backend;
    for (const auto &w : lines_of("MUL")) {
        const auto a = hex(w[1]), b = hex(w[2]), p = hex(w[3]);
        BOOST_CHECK_MESSAGE(snowstorm::gf64::mul(a, b) == p, "mul " << w[1] << " " << w[2]);
        BOOST_CHECK_MESSAGE(snowstorm::gf64::mul(b, a) == p, "mul " << w[2] << " " << w[1]);
        BOOST_CHECK_MESSAGE(snowstorm::gf64::mul_portable(a, b) == p, "mul_portable " << w[1] << " " << w[2]);
        if (a == b) BOOST_CHECK_MESSAGE(snowstorm::gf64::square(a) == p, "square " << w[1]);
        for (const auto backend : {Backend::portable, Backend::pmull, Backend::pclmul}) {
            if (!snowstorm::gf64::backend_available(backend)) continue;
            std::uint64_t out{};
            BOOST_REQUIRE(snowstorm::gf64::mul_backend(backend, a, b, out) == snowstorm::Error::ok);
            BOOST_CHECK_MESSAGE(out == p, "backend " << static_cast<int>(backend) << " " << w[1] << " " << w[2]);
        }
    }
}

// §2 inverse, and zero's typed error. Mutation: an Itoh-Tsujii chain one square short fails every inverse.
BOOST_AUTO_TEST_CASE(T1_gf64_vectors_inverse) {
    for (const auto &w : lines_of("INV")) {
        const auto result = snowstorm::gf64::inv(hex(w[1]));
        if (w[2] == "none") {
            BOOST_CHECK(result.error == snowstorm::Error::zero_inverse);
        } else {
            BOOST_CHECK(result.error == snowstorm::Error::ok);
            BOOST_CHECK_MESSAGE(result.value == hex(w[2]), "inv " << w[1]);
        }
    }
}

// §2 trace and solve. The contract doesn't say which of the two roots solve returns, so the check takes either of
// the vector's least root r and r^1. Every trace-1 input is rejected. Mutation: the simulator's FH L322 table, which
// skips pivot row 61, rejects about half the trace-0 inputs here, and a half-trace solver returns non-roots.
BOOST_AUTO_TEST_CASE(T1_gf64_vectors_trace_and_solve) {
    for (const auto &w : lines_of("SOLVE")) {
        const auto d = hex(w[1]);
        BOOST_CHECK_MESSAGE(snowstorm::gf64::trace(d) == dec(w[2]), "trace " << w[1]);
        const auto result = snowstorm::gf64::solve(d);
        if (w[3] == "none") {
            BOOST_CHECK_MESSAGE(!result.solvable, "solve accepted trace-1 " << w[1]);
        } else {
            const auto root = hex(w[3]);
            BOOST_CHECK_MESSAGE(result.solvable, "solve rejected trace-0 " << w[1]);
            BOOST_CHECK_MESSAGE(result.value == root || result.value == (root ^ 1), "solve root " << w[1]);
        }
    }
}

// §§2,4.1 pair recovery from s1 and s3. Mutation: a wrong delta, or roots not ordered, fails the root check.
BOOST_AUTO_TEST_CASE(T1_gf64_vectors_solve_pair) {
    for (const auto &w : lines_of("PAIR")) {
        const auto result = snowstorm::gf64::solve_pair(hex(w[1]), hex(w[2]));
        if (w[3] == "none") {
            BOOST_CHECK_MESSAGE(!result.solvable, "pair " << w[1]);
        } else {
            BOOST_CHECK_MESSAGE(result.solvable, "pair " << w[1]);
            BOOST_CHECK_MESSAGE(result.roots[0] == hex(w[3]) && result.roots[1] == hex(w[4]), "pair roots " << w[1]);
        }
    }
}

// §4.1 cell decode: zero, singles with each reference sign and a bad s5, schedule inclusion, pairs at counts -2, 0
// (each orientation) and +2, a wrong sign sum, count-0 cells with the legacy s5 = s1^2*s3 that must be
// undecodable, a trace-1 pair cell, and a pair with one root outside the index. Mutation: the simulator's FH L930
// c=0 test accepts the legacy cells, and skipping the s5 check in the c=0 path does the same.
BOOST_AUTO_TEST_CASE(T2_gf64_vectors_cell_decode) {
    for (const auto &w : lines_of("DEC")) {
        const auto index = static_cast<snowstorm::SymbolIndex>(dec(w[1]));
        const snowstorm::Cell cell{static_cast<std::int32_t>(dec(w[2])), hex(w[3]), hex(w[4]), hex(w[5])};
        const auto nref = static_cast<std::size_t>(dec(w[6]));
        IdSet refs;
        for (std::size_t i = 0; i < nref; ++i) refs.insert(hex(w[7 + i]));
        const auto &kind = w[7 + nref];
        const auto result = snowstorm::decode(cell, index, reference(refs));
        BOOST_CHECK_MESSAGE(kind_name(result.kind) == kind,
                            "decode " << w[3] << " at " << w[1] << ": " << kind_name(result.kind) << " for " << kind);
        if (kind_name(result.kind) != kind) continue;
        const std::size_t items = kind == "one" ? 1 : kind == "two" ? 2 : 0;
        BOOST_REQUIRE_EQUAL(result.size, items);
        for (std::size_t i = 0; i < items; ++i) {
            const auto [item, sign] = signed_item(w[8 + nref + i]);
            BOOST_CHECK_EQUAL(result.items[i].item, item);
            BOOST_CHECK_EQUAL(static_cast<int>(result.items[i].sign), sign);
        }
    }
}

// §4.4 peel outcomes: the reference L, residual cells R minus L over [0,m) from the independent oracle encoder, and
// the generators' recovered items and completion. Full, partial and failed peels are all present. Mutation: a peeler
// that stops after singletons, or subtracts an item twice, misses items in the full cases.
BOOST_AUTO_TEST_CASE(T5_gf64_vectors_peel_outcomes) {
    for (const auto &w : lines_of("PEEL")) {
        const auto d = static_cast<std::size_t>(dec(w[1]));
        const auto m = static_cast<std::size_t>(dec(w[2]));
        std::size_t at = 3;
        BOOST_REQUIRE(w[at] == "L");
        IdSet local, remote;
        for (++at; w[at] != "R"; ++at) local.insert(hex(w[at]));
        for (++at; w[at] != "done" && w[at] != "stuck"; ++at) remote.insert(hex(w[at]));
        const bool done = w[at] == "done";
        const auto found = static_cast<std::size_t>(dec(w[at + 1]));
        std::map<std::uint64_t, int> expected;
        for (std::size_t i = 0; i < found; ++i) expected.emplace(signed_item(w[at + 2 + i]));
        const auto a = snowstorm_oracle::encode(remote, 0, m);
        const auto b = snowstorm_oracle::encode(local, 0, m);
        std::vector<snowstorm::IndexedCell> residuals;
        for (std::size_t i = 0; i < m; ++i) residuals.push_back({i, to_core(snowstorm_oracle::subtract(a[i], b[i]))});
        const auto claims = 2 * (d + local.size()) + 8;
        snowstorm::Peeler peeler({local.size() + remote.size() + 4, m, claims, m - 1});
        BOOST_REQUIRE(peeler.reset(sorted_ids(local)) == snowstorm::Error::ok);
        BOOST_REQUIRE(peeler.append(residuals) == snowstorm::Error::ok);
        std::vector<snowstorm::SignedItem> output(claims);
        std::vector<snowstorm::DecodeAudit> audit(claims);
        const auto result = peeler.run(output, audit);
        BOOST_CHECK(result.error == snowstorm::Error::ok);
        BOOST_CHECK_MESSAGE(result.done == done, "peel d=" << d << " m=" << m << " done " << result.done);
        std::map<std::uint64_t, int> actual;
        for (std::size_t i = 0; i < result.item_count; ++i) actual.emplace(output[i].item, static_cast<int>(output[i].sign));
        BOOST_CHECK_MESSAGE(actual == expected, "peel d=" << d << " m=" << m << ": " << actual.size() << " items for " << expected.size());
    }
}

BOOST_AUTO_TEST_SUITE_END()
