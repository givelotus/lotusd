// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// C16a: MAX_MONEY is 2^62 atoms, and two amounts of MAX_MONEY add to one past
// INT64_MAX. Every sum of native amounts is checked and rejects rather than
// wrapping. These cases reach each sum at 2^62 and next to INT64_MAX; the
// sanitizer builds catch any sum that still overflows.

#include <avalanche/proof.h>
#include <avalanche/treasury.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/script.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(money_range_tests, BasicTestingSetup)

namespace {
const Amount INT64_MAX_AMOUNT =
    std::numeric_limits<int64_t>::max() * SATOSHI;

CMutableTransaction Spend(const std::vector<COutPoint> &prevouts,
                          const std::vector<Amount> &values) {
    CMutableTransaction tx;
    tx.nVersion = 1;
    for (const COutPoint &prevout : prevouts) {
        tx.vin.emplace_back(prevout, CScript() << std::vector<uint8_t>(100, 1));
    }
    for (const Amount value : values) {
        tx.vout.emplace_back(value, CScript() << OP_TRUE);
    }
    return tx;
}

COutPoint RandomOutPoint() {
    return COutPoint(TxId(GetRandHash()), 0);
}

std::string RegularRejectReason(const CMutableTransaction &tx) {
    TxValidationState state;
    CheckRegularTransaction(CTransaction(tx), state);
    return state.GetRejectReason();
}
} // namespace

BOOST_AUTO_TEST_CASE(max_money_is_two_to_the_62) {
    BOOST_CHECK_EQUAL(MAX_MONEY / SATOSHI, int64_t{1} << 62);
    BOOST_CHECK(MoneyRange(MAX_MONEY));
    BOOST_CHECK(!MoneyRange(MAX_MONEY + SATOSHI));
    // The sum that every checked addition guards.
    BOOST_CHECK(!MAX_MONEY.CheckedAdd(MAX_MONEY));
    BOOST_CHECK(MAX_MONEY.CheckedAdd(MAX_MONEY - SATOSHI) ==
                INT64_MAX_AMOUNT);
    BOOST_CHECK(!INT64_MAX_AMOUNT.CheckedAdd(SATOSHI));
}

BOOST_AUTO_TEST_CASE(output_sum_is_checked) {
    const COutPoint prevout = RandomOutPoint();
    BOOST_CHECK_EQUAL(RegularRejectReason(Spend({prevout}, {MAX_MONEY})), "");
    BOOST_CHECK_EQUAL(
        RegularRejectReason(Spend({prevout}, {MAX_MONEY, MAX_MONEY})),
        "bad-txns-txouttotal-toolarge");
    BOOST_CHECK_EQUAL(
        RegularRejectReason(Spend({prevout}, {MAX_MONEY, SATOSHI})),
        "bad-txns-txouttotal-toolarge");
    BOOST_CHECK_EQUAL(
        RegularRejectReason(Spend({prevout}, {INT64_MAX_AMOUNT})),
        "bad-txns-vout-toolarge");

    // GetValueOut throws instead of wrapping.
    BOOST_CHECK_THROW(
        CTransaction(Spend({prevout}, {MAX_MONEY, MAX_MONEY})).GetValueOut(),
        std::runtime_error);
    BOOST_CHECK(CTransaction(Spend({prevout}, {MAX_MONEY - SATOSHI, SATOSHI}))
                    .GetValueOut() == MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(input_sum_is_checked) {
    CCoinsView base;
    CCoinsViewCache view(&base);
    const CScript script = CScript() << OP_TRUE;
    const COutPoint a = RandomOutPoint(), b = RandomOutPoint();
    view.AddCoin(a, Coin(CTxOut(MAX_MONEY, script), 1, false), false);
    view.AddCoin(b, Coin(CTxOut(MAX_MONEY, script), 1, false), false);

    Amount fee;
    TxValidationState state;
    BOOST_CHECK(Consensus::CheckTxInputs(
        CTransaction(Spend({a}, {MAX_MONEY - SATOSHI})), state, view, 200,
        fee));
    BOOST_CHECK(fee == SATOSHI);

    state = TxValidationState{};
    BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(Spend({a, b}, {SATOSHI})),
                                          state, view, 200, fee));
    BOOST_CHECK_EQUAL(state.GetRejectReason(),
                      "bad-txns-inputvalues-outofrange");
}

BOOST_AUTO_TEST_CASE(treasury_output_sum_is_checked) {
    const CScript script = CScript() << OP_TRUE;
    BOOST_CHECK(avalanche::IsValidTreasuryOutputs({CTxOut(MAX_MONEY, script)}));
    BOOST_CHECK(!avalanche::IsValidTreasuryOutputs(
        {CTxOut(MAX_MONEY, script), CTxOut(MAX_MONEY, script)}));
    BOOST_CHECK(!avalanche::IsValidTreasuryOutputs(
        {CTxOut(MAX_MONEY, script), CTxOut(SATOSHI, script)}));
}

BOOST_AUTO_TEST_CASE(proof_score_saturates) {
    // One point per 10^6 atoms; MAX_MONEY's score saturates at uint32_t's max.
    BOOST_CHECK(avalanche::PROOF_SCORE_UNIT == 1'000'000 * SATOSHI);
    BOOST_CHECK_EQUAL(avalanche::Proof::amountToScore(MAX_MONEY),
                      std::numeric_limits<uint32_t>::max());
    BOOST_CHECK_EQUAL(avalanche::Proof::amountToScore(INT64_MAX_AMOUNT),
                      avalanche::Proof::amountToScore(MAX_MONEY));
    BOOST_CHECK_EQUAL(avalanche::Proof::amountToScore(
                          avalanche::PROOF_SCORE_UNIT - SATOSHI),
                      0U);
}

BOOST_AUTO_TEST_SUITE_END()
