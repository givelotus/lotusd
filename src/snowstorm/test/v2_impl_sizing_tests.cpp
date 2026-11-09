// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// White-box tests of the §6.8 decoder calibration: the embedded table, its identity and digest,
// and the lookups a calibrated model makes.
#include <boost/test/unit_test.hpp>
#include "../src/v2/sizing_builtin.h"
#include "../src/v2/sizing_calibration.h"
#include "../src/v2/sizing_trial.h"
#include <cstdio>
#include <string>
#include <vector>
namespace snowstorm::v2 {
namespace {
using namespace detail;
std::string hex(const std::array<Byte, 32> &bytes) {
    std::string out;
    char buffer[3];
    for (const auto b : bytes) { std::snprintf(buffer, sizeof(buffer), "%02x", b); out += buffer; }
    return out;
}
/** The shipped table's contents digest. Regenerating the table changes it, and so must this. */
constexpr const char *PINNED_DIGEST = "ebcd701b72ab3dd5208d1ef932f17dd10d71288c9ebfab583357093137a52466";
CalibrationIdentity running_identity() {
    CalibrationIdentity identity;
    identity.table_version = CALIBRATION_TABLE_VERSION;
    identity.field_reduction = CALIBRATION_FIELD_REDUCTION;
    identity.cell_format = CALIBRATION_CELL_FORMAT;
    identity.cell_bytes = CALIBRATION_CELL_BYTES;
    identity.schedule_law = CALIBRATION_SCHEDULE_LAW;
    identity.peeler_revision = CALIBRATION_PEELER_REVISION;
    identity.claim_limit = 1000;
    identity.sign_law = CALIBRATION_SIGN_LAW;
    identity.trials = 10;
    identity.quantile_convention = CALIBRATION_QUANTILE_CONVENTION;
    identity.quantiles = CALIBRATION_QUANTILES;
    identity.seed = 1;
    identity.generator_commit = "0123456789abcdef0123456789abcdef01234567";
    return identity;
}
std::vector<CalibrationRow> small_rows() {
    return {{1, {1, 1, 1, 1, 1}}, {4, {3, 4, 5, 6, 8}}, {10, {8, 9, 10, 11, 14}}};
}
} // namespace
BOOST_AUTO_TEST_SUITE(snowstorm_impl_sizing)

BOOST_AUTO_TEST_CASE(embedded_table_matches_the_running_decoder_and_its_pinned_digest) {
    const auto table = CalibrationTable::builtin();
    BOOST_REQUIRE(table);
    BOOST_CHECK(calibration_matches_running(table->identity()));
    BOOST_CHECK_EQUAL(hex(table->digest()), PINNED_DIGEST);
    BOOST_CHECK_EQUAL(hex(calibration_digest(table->identity(), table->rows())), PINNED_DIGEST);
    BOOST_CHECK_EQUAL(table->identity().trials, 2000u);
    BOOST_CHECK_EQUAL(table->rows().front().difference, 1u);
    BOOST_CHECK_EQUAL(table->rows().back().difference, 3855u);
    BOOST_CHECK_EQUAL(table->rows().size(), 107u);
    // The claim limit the generator ran with never binds on the grid.
    BOOST_CHECK_GE(table->identity().claim_limit, table->rows().back().difference);
}

/** The identity names the peeler by a hand-set revision. This ties it to the code: the generator's
 * own trials, run on the peeler built here with the pinned seed and trial count, must give the
 * embedded rows exactly for d up to 16. A decode change without a new revision and table fails. */
BOOST_AUTO_TEST_CASE(the_running_peeler_regenerates_the_embedded_small_rows_exactly) {
    const auto table = CalibrationTable::builtin();
    BOOST_REQUIRE(table);
    BOOST_REQUIRE_EQUAL(table->identity().trials, calibration::TRIALS);
    BOOST_REQUIRE_EQUAL(table->identity().seed, calibration::SEED);
    BOOST_REQUIRE_EQUAL(table->identity().claim_limit, calibration::calibration_limits().max_outbound_claims);
    for (std::uint64_t d = 1; d <= 16; ++d) {
        const auto &embedded = table->rows()[static_cast<std::size_t>(d - 1)];
        BOOST_REQUIRE_EQUAL(embedded.difference, d);
        const auto measured = calibration::measure_row(d);
        for (std::size_t c = 0; c < CALIBRATION_COLUMNS; ++c) {
            BOOST_CHECK_MESSAGE(measured.row.symbols[c] == embedded.symbols[c],
                                "d=" << d << " q=" << CALIBRATION_QUANTILES[c] << ": measured " << measured.row.symbols[c]
                                     << ", embedded " << embedded.symbols[c]);
        }
    }
}

BOOST_AUTO_TEST_CASE(a_table_is_used_only_on_an_exact_identity) {
    const auto rows = small_rows();
    BOOST_REQUIRE(CalibrationTable::make(running_identity(), rows));
    const auto refused = [&](auto change) {
        auto identity = running_identity();
        change(identity);
        return !CalibrationTable::make(identity, rows);
    };
    BOOST_CHECK(refused([](CalibrationIdentity &i) { ++i.table_version; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.field_reduction = 0x1d; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { ++i.cell_format; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.cell_bytes = 32; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { ++i.schedule_law; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { ++i.peeler_revision; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { ++i.sign_law; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.trials = 0; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { ++i.quantile_convention; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.quantiles[2] = 800; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.generator_commit = ""; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.generator_commit = "0123456789ABCDEF0123456789abcdef01234567"; }));
    BOOST_CHECK(refused([](CalibrationIdentity &i) { i.claim_limit = 9; }));
}

BOOST_AUTO_TEST_CASE(malformed_rows_are_refused) {
    const auto identity = running_identity();
    auto rows = small_rows();
    rows[0].difference = 2;
    BOOST_CHECK(!CalibrationTable::make(identity, rows));
    rows = small_rows();
    rows[2].difference = 4;
    BOOST_CHECK(!CalibrationTable::make(identity, rows));
    rows = small_rows();
    rows[1].symbols = {3, 4, 6, 5, 8};
    BOOST_CHECK(!CalibrationTable::make(identity, rows));
    rows = small_rows();
    rows[0].symbols[0] = 0;
    BOOST_CHECK(!CalibrationTable::make(identity, rows));
    BOOST_CHECK(!CalibrationTable::make(identity, {}));
}

BOOST_AUTO_TEST_CASE(a_column_that_dips_is_looked_up_by_its_running_maximum) {
    auto rows = small_rows();
    rows[2].symbols[0] = 2;
    const auto table = CalibrationTable::make(running_identity(), rows);
    BOOST_REQUIRE(table);
    BOOST_CHECK_EQUAL(table->rows()[2].symbols[0], 2u);
    BOOST_CHECK_EQUAL(table->symbols(0, 10), 3u);
    BOOST_CHECK_EQUAL(table->symbols(0, 20), 6u);
    BOOST_CHECK(table->digest() == calibration_digest(running_identity(), rows));
}

BOOST_AUTO_TEST_CASE(the_digest_covers_every_identity_field_and_row) {
    const auto rows = small_rows();
    const auto base = calibration_digest(running_identity(), rows);
    auto identity = running_identity();
    identity.seed = 2;
    BOOST_CHECK(calibration_digest(identity, rows) != base);
    identity = running_identity();
    identity.claim_limit = 1001;
    BOOST_CHECK(calibration_digest(identity, rows) != base);
    identity = running_identity();
    identity.generator_commit = "1123456789abcdef0123456789abcdef01234567";
    BOOST_CHECK(calibration_digest(identity, rows) != base);
    auto changed = rows;
    changed[1].symbols[2] = 6;
    BOOST_CHECK(calibration_digest(running_identity(), changed) != base);
}

BOOST_AUTO_TEST_CASE(lookups_round_up_to_the_grid_and_scale_above_it) {
    const auto table = CalibrationTable::make(running_identity(), small_rows());
    BOOST_REQUIRE(table);
    BOOST_CHECK_EQUAL(table->symbols(2, 0), 1u);
    BOOST_CHECK_EQUAL(table->symbols(2, 1), 1u);
    BOOST_CHECK_EQUAL(table->symbols(2, 2), 5u);
    BOOST_CHECK_EQUAL(table->symbols(2, 4), 5u);
    BOOST_CHECK_EQUAL(table->symbols(2, 5), 10u);
    BOOST_CHECK_EQUAL(table->symbols(2, 10), 10u);
    BOOST_CHECK_EQUAL(table->symbols(2, 11), 11u);
    BOOST_CHECK_EQUAL(table->symbols(4, 15), 21u);
    BOOST_CHECK_EQUAL(table->symbols(4, UINT64_MAX), UINT64_MAX);
}

BOOST_AUTO_TEST_CASE(quantiles_are_chosen_from_the_calibrated_five_only) {
    BOOST_CHECK_EQUAL(calibration_column({1, 2}), 0u);
    BOOST_CHECK_EQUAL(calibration_column({3, 4}), 1u);
    BOOST_CHECK_EQUAL(calibration_column({9, 10}), 2u);
    BOOST_CHECK_EQUAL(calibration_column({900, 1000}), 2u);
    BOOST_CHECK_EQUAL(calibration_column({19, 20}), 3u);
    BOOST_CHECK_EQUAL(calibration_column({99, 100}), 4u);
    BOOST_CHECK_EQUAL(calibration_column({8, 10}), CALIBRATION_COLUMNS);
    BOOST_CHECK_EQUAL(calibration_column({1, 1}), CALIBRATION_COLUMNS);
    BOOST_CHECK_EQUAL(calibration_column({0, 1}), CALIBRATION_COLUMNS);
    BOOST_CHECK_EQUAL(calibration_column({9, 0}), CALIBRATION_COLUMNS);
}

BOOST_AUTO_TEST_CASE(a_calibrated_model_reports_the_table_digest_whatever_its_quantile) {
    const auto table = CalibrationTable::make(running_identity(), small_rows());
    const auto q50 = make_calibrated_sizing_model(table, 0);
    const auto q90 = make_calibrated_sizing_model(table, 2);
    BOOST_REQUIRE(q50 && q90);
    BOOST_CHECK(q50->digest() == table->digest());
    BOOST_CHECK(q90->digest() == table->digest());
    BOOST_CHECK_EQUAL(q50->required_symbols(4), 3u);
    BOOST_CHECK_EQUAL(q90->required_symbols(4), 5u);
    BOOST_CHECK_EQUAL(q90->required_symbols(0), 1u);
    const auto p = q90->decode_probability(4, 6);
    BOOST_CHECK_EQUAL(p.num, 950u);
    BOOST_CHECK_EQUAL(p.den, 1000u);
    BOOST_CHECK_EQUAL(q90->decode_probability(4, 2).num, 0u);
    BOOST_CHECK(!make_calibrated_sizing_model(table, CALIBRATION_COLUMNS));
    BOOST_CHECK(!make_calibrated_sizing_model(nullptr, 2));
    // The uncalibrated model has no table.
    BOOST_CHECK((make_builtin_sizing_model()->digest() == std::array<Byte, 32>{}));
}

BOOST_AUTO_TEST_CASE(a_fallback_never_goes_below_the_lower_bounds_for_an_empty_residual) {
    const auto table = CalibrationTable::builtin();
    BOOST_REQUIRE(table);
    const auto model = make_calibrated_sizing_model(table, 2);
    const auto policy = make_builtin_sizing_policy(model, SizingConfig{});
    // An all-empty lent residual, with a set-size gap of 40: the gap stands.
    std::vector<ResidualCell> cells;
    for (SymbolIndex i = 0; i < 64; ++i) cells.push_back({i, true});
    std::vector<ResidualTerm> terms(cells.size());
    FallbackInput input;
    input.poll_cells = 64;
    input.local_set_size = 100;
    input.remote_set_size = 60;
    input.zero_residuals = 63;
    input.residual_cells = cells;
    input.workspace = terms;
    BOOST_CHECK_EQUAL(policy->fallback_cells(input, 100000), model->required_symbols(40));
    // With equal sizes, the honest floor of three still stands.
    input.remote_set_size = 100;
    BOOST_CHECK_EQUAL(policy->fallback_cells(input, 100000), model->required_symbols(3));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace snowstorm::v2
