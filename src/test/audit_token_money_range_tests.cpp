// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Every amount, native or token, spendable or burned, is at most MAX_MONEY
// (2^62 atoms): the context-free transaction check refuses an output above
// it as bad-txns-vout-toolarge (consensus rule C16a).

#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <lotus_v2/output.h>
#include <lotus_v2/transaction.h>
#include <primitives/transaction.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <string>

BOOST_FIXTURE_TEST_SUITE(audit_token_money_range_tests, BasicTestingSetup)

namespace {
constexpr uint8_t HAS_TOKEN = 0x01;
constexpr uint8_t IS_BURN = 0x02;

/** A version 7 transaction with one ordinary input and one output. */
CMutableTransaction OneOutput(uint8_t flags, Amount value) {
    CMutableTransaction tx;
    tx.nVersion = 7;
    CTxIn in;
    in.prevout = COutPoint(TxId(uint256::ONE), 0);
    in.nFlags = 1;
    // OP_TRUE on path 0.
    in.vWitnesses.push_back(lotus::v2::BranchWitness{{0x4e}, {}, {}});
    tx.vin.push_back(in);
    CTxOut out;
    out.nFlags = flags;
    out.nValue = value;
    if (flags & HAS_TOKEN) {
        out.tokenId = uint256::ONE;
    }
    // A version 7 output has at least one branch; a spendable one a path.
    out.vBranches.push_back(lotus::v2::Hash32{});
    if (!(flags & IS_BURN)) {
        out.vPaths.push_back({0});
    }
    tx.vout.push_back(out);
    return tx;
}

std::string Refusal(const CMutableTransaction &tx) {
    TxValidationState state;
    if (CheckRegularTransaction(CTransaction(tx), state)) {
        return "";
    }
    return state.GetRejectReason();
}
} // namespace

BOOST_AUTO_TEST_CASE(native_amount_limit) {
    BOOST_CHECK_EQUAL(Refusal(OneOutput(0, MAX_MONEY)), "");
    BOOST_CHECK_EQUAL(Refusal(OneOutput(0, MAX_MONEY + SATOSHI)),
                      "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(Refusal(OneOutput(IS_BURN, MAX_MONEY + SATOSHI)),
                      "bad-txns-vout-toolarge");
}

// KNOWN FAILURE (node is wrong): the check skips token outputs before the
// limit, so a token output of any amount up to INT64_MAX passes. The fix is
// on no release line (lost commit bfc08225ab). Remove expected_failures when
// it is ported.
BOOST_AUTO_TEST_CASE(token_amount_limit,
                     *boost::unit_test::expected_failures(3)) {
    BOOST_CHECK_EQUAL(Refusal(OneOutput(HAS_TOKEN, MAX_MONEY)), "");
    BOOST_CHECK_EQUAL(Refusal(OneOutput(HAS_TOKEN, MAX_MONEY + SATOSHI)),
                      "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        Refusal(OneOutput(HAS_TOKEN | IS_BURN, MAX_MONEY + SATOSHI)),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        Refusal(OneOutput(HAS_TOKEN, int64_t{INT64_MAX} * SATOSHI)),
        "bad-txns-vout-toolarge");
}

BOOST_AUTO_TEST_SUITE_END()
