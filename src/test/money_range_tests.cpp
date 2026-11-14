// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MAX_MONEY is 2^62 atoms, and two amounts of MAX_MONEY add to one past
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
#include <lotus_v2/commitment.h>
#include <lotus_v2/transaction.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/script.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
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

// C16a: every amount, native or token, is in MoneyRange. A V2 output
// spendable by OP_1 (0x4e).
lotus::v2::Output V2Output(uint64_t value, uint8_t flags,
                           const lotus::v2::Hash32 &token = {}) {
    lotus::v2::Output out;
    out.flags = flags;
    out.value = value;
    out.token_id = token;
    out.branches = {lotus::v2::BranchLeaf(std::vector<uint8_t>{0x4e})};
    if ((flags & 0x02) == 0) {
        out.paths = {{0}};
    }
    return out;
}

lotus::v2::Input V2Spend(const COutPoint &prevout) {
    lotus::v2::Input in;
    in.flags = 1;
    std::memcpy(in.prev_txid.data(), prevout.GetTxId().begin(), 32);
    in.prev_index = prevout.GetN();
    in.sequence = UINT32_MAX;
    in.witnesses = {lotus::v2::BranchWitness{{0x4e}, {}, {}}};
    return in;
}

lotus::v2::Input V2Mint(const lotus::v2::Hash32 &token) {
    lotus::v2::Input in;
    in.flags = 3;
    in.prev_txid = token;
    in.sequence = UINT32_MAX;
    in.witnesses = {lotus::v2::BranchWitness{{0x4e}, {}, {}}};
    return in;
}

CMutableTransaction V2Tx(std::vector<lotus::v2::Input> inputs,
                         std::vector<lotus::v2::Output> outputs) {
    lotus::v2::Transaction tx;
    tx.inputs = std::move(inputs);
    tx.outputs = std::move(outputs);
    return CMutableTransaction::FromV2Transaction(tx);
}

const uint64_t MAX_ATOMS = uint64_t(MAX_MONEY / SATOSHI);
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

BOOST_AUTO_TEST_CASE(v2_output_amounts_are_in_money_range) {
    const COutPoint prevout = RandomOutPoint();
    lotus::v2::Hash32 token{};
    token.fill(0x5a);
    const auto native_in = V2Spend(prevout);
    // A token amount is limited exactly as a native one.
    BOOST_CHECK_EQUAL(
        RegularRejectReason(V2Tx({native_in}, {V2Output(MAX_ATOMS, 1, token)})),
        "");
    BOOST_CHECK_EQUAL(RegularRejectReason(V2Tx(
                          {native_in}, {V2Output(MAX_ATOMS + 1, 1, token)})),
                      "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(RegularRejectReason(V2Tx(
                          {native_in}, {V2Output(MAX_ATOMS + 1, 3, token)})),
                      "bad-txns-vout-toolarge");
    // The largest wire amount a CTxOut can hold.
    BOOST_CHECK_EQUAL(
        RegularRejectReason(V2Tx(
            {native_in},
            {V2Output(uint64_t(std::numeric_limits<int64_t>::max()), 1,
                      token)})),
        "bad-txns-vout-toolarge");
    // Native outputs, spendable or IS_BURN, keep the same limit.
    BOOST_CHECK_EQUAL(
        RegularRejectReason(V2Tx({native_in}, {V2Output(MAX_ATOMS + 1, 0)})),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        RegularRejectReason(V2Tx({native_in}, {V2Output(MAX_ATOMS + 1, 2)})),
        "bad-txns-vout-toolarge");
    // Token outputs are not part of the native output sum: two of
    // MAX_MONEY are valid here, and conservation sums them in 128 bits.
    BOOST_CHECK_EQUAL(
        RegularRejectReason(V2Tx({native_in}, {V2Output(MAX_ATOMS, 1, token),
                                                V2Output(MAX_ATOMS, 1, token)})),
        "");
}

BOOST_AUTO_TEST_CASE(v2_mint_amount_is_in_money_range) {
    CCoinsView base;
    CCoinsViewCache view(&base);
    lotus::v2::Hash32 token{};
    token.fill(0x5a);
    const COutPoint fee_coin = RandomOutPoint();
    view.AddCoin(fee_coin,
                 Coin(CTxOut::FromV2Output(V2Output(100000, 0)), 1, false),
                 false);
    const COutPoint token_a = RandomOutPoint(), token_b = RandomOutPoint();
    view.AddCoin(
        token_a,
        Coin(CTxOut::FromV2Output(V2Output(MAX_ATOMS, 1, token)), 1, false),
        false);
    view.AddCoin(
        token_b,
        Coin(CTxOut::FromV2Output(V2Output(MAX_ATOMS, 1, token)), 1, false),
        false);
    auto inputs_reason = [&](const CMutableTransaction &tx) {
        Amount fee;
        TxValidationState state;
        Consensus::CheckTxInputs(CTransaction(tx), state, view, 200, fee);
        return state.GetRejectReason();
    };
    // A mint of exactly MAX_MONEY is valid.
    BOOST_CHECK_EQUAL(inputs_reason(V2Tx({V2Spend(fee_coin), V2Mint(token)},
                                         {V2Output(MAX_ATOMS, 1, token)})),
                      "");
    // Two outputs of MAX_MONEY mint 2^63: each output is in range, the mint
    // amount is not.
    BOOST_CHECK_EQUAL(
        inputs_reason(V2Tx({V2Spend(fee_coin), V2Mint(token)},
                           {V2Output(MAX_ATOMS, 1, token),
                            V2Output(MAX_ATOMS, 1, token)})),
        "bad-txns-mint-toolarge");
    // A transfer whose token sums pass 2^63 (and a mint on top of them
    // of MAX_MONEY) is checked in 128 bits and is valid.
    BOOST_CHECK_EQUAL(
        inputs_reason(V2Tx({V2Spend(fee_coin), V2Spend(token_a),
                            V2Spend(token_b)},
                           {V2Output(MAX_ATOMS, 1, token),
                            V2Output(MAX_ATOMS, 1, token)})),
        "");
    BOOST_CHECK_EQUAL(
        inputs_reason(V2Tx({V2Spend(fee_coin), V2Spend(token_a),
                            V2Spend(token_b), V2Mint(token)},
                           {V2Output(MAX_ATOMS, 1, token),
                            V2Output(MAX_ATOMS, 1, token),
                            V2Output(MAX_ATOMS, 1, token)})),
        "");
    BOOST_CHECK_EQUAL(
        inputs_reason(V2Tx({V2Spend(fee_coin), V2Spend(token_a),
                            V2Spend(token_b), V2Mint(token)},
                           {V2Output(MAX_ATOMS, 1, token),
                            V2Output(MAX_ATOMS, 1, token),
                            V2Output(MAX_ATOMS, 1, token),
                            V2Output(1, 1, token)})),
        "bad-txns-mint-toolarge");
}

BOOST_AUTO_TEST_SUITE_END()
