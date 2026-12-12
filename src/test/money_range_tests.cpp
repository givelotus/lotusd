// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Every amount, native or token, spendable or burned, is at most MAX_MONEY
// (2^62 atoms): an output above it is refused as bad-txns-vout-toolarge
// (consensus rule C16a). Within one transaction the inputs of one asset
// total at most MAX_MONEY, and so do its outputs, minted amounts included
// (C14).

#include <chainparams.h>
#include <coins.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <lotus_v2/output.h>
#include <lotus_v2/transaction.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(money_range_tests, BasicTestingSetup)

namespace {
constexpr uint8_t HAS_TOKEN = 0x01;
constexpr uint8_t IS_BURN = 0x02;
uint256 TokenId(uint8_t first_byte) {
    uint256 id;
    *id.begin() = first_byte;
    return id;
}
const uint256 TOKEN_A{TokenId(0xaa)};
const uint256 TOKEN_B{TokenId(0xbb)};

/** A version 7 output: native, or of `token` when `flags` has HAS_TOKEN. */
CTxOut Output(uint8_t flags, Amount value, const uint256 &token = TOKEN_A) {
    CTxOut out;
    out.nFlags = flags;
    out.nValue = value;
    if (flags & HAS_TOKEN) {
        out.tokenId = token;
    }
    // A version 7 output has at least one branch; a spendable one a path.
    out.vBranches.push_back(lotus::v2::Hash32{1});
    if (!(flags & IS_BURN)) {
        out.vPaths.push_back({0});
    }
    return out;
}

/** An input of a version 7 transaction; flags 1 spends, flags 3 mints. */
CTxIn Input(const COutPoint &prevout, uint8_t flags = 1) {
    CTxIn in;
    in.prevout = prevout;
    in.nFlags = flags;
    // OP_TRUE on path 0.
    in.vWitnesses.push_back(lotus::v2::BranchWitness{{0x4e}, {}, {}});
    return in;
}

/** A version 7 transaction with one ordinary input and the given outputs. */
CMutableTransaction Spend(std::vector<CTxOut> outputs) {
    CMutableTransaction tx;
    tx.nVersion = 7;
    tx.vin.push_back(Input(COutPoint(TxId(uint256::ONE), 0)));
    tx.vout = std::move(outputs);
    return tx;
}

CMutableTransaction OneOutput(uint8_t flags, Amount value) {
    return Spend({Output(flags, value)});
}

std::string Refusal(const CMutableTransaction &tx) {
    TxValidationState state;
    if (CheckRegularTransaction(CTransaction(tx), state)) {
        return "";
    }
    return state.GetRejectReason();
}

/**
 * The refusal of the input check (the per-asset totals, C14) for a
 * transaction that spends coins of the outputs `spent`, mints each token of
 * `mints` and creates `created`. Empty when the check passes.
 */
std::string InputsRefusal(const std::vector<CTxOut> &spent,
                          const std::vector<CTxOut> &created,
                          const std::vector<uint256> &mints = {}) {
    CCoinsView base;
    CCoinsViewCache view(&base);
    CMutableTransaction tx;
    tx.nVersion = 7;
    uint8_t next_coin = 1;
    for (const CTxOut &coin : spent) {
        uint256 id;
        *id.begin() = next_coin++;
        const COutPoint outpoint{TxId(id), 0};
        view.AddCoin(outpoint, Coin(coin, 10, false, 0, 1'000'000ULL), false);
        tx.vin.push_back(Input(outpoint));
    }
    for (const uint256 &token : mints) {
        tx.vin.push_back(Input(COutPoint{TxId(token), 0}, 3));
    }
    tx.vout = created;
    TxValidationState state;
    Amount fee = Amount::zero();
    const bool ok =
        Consensus::CheckTxInputs(CTransaction(tx), state, view, 100, fee);
    BOOST_CHECK_EQUAL(ok, state.GetRejectReason().empty());
    return state.GetRejectReason();
}

/**
 * The refusal of the context-free block check for a block of a coinbase and
 * `tx`. Empty when the block passes.
 */
std::string BlockRefusal(const CMutableTransaction &tx) {
    const GlobalConfig config;
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].scriptSig.resize(10);
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 42 * SATOSHI;

    CBlock block;
    block.nHeaderVersion = 2;
    block.vtx = {MakeTransactionRef(coinbase), MakeTransactionRef(tx)};
    block.SetSize(::GetSerializeSize(block));
    BlockValidationState state;
    const bool ok = CheckBlock(
        block, state, config.GetChainParams().GetConsensus(),
        BlockValidationOptions(config).withCheckPoW(false).withCheckMerkleRoot(
            false));
    BOOST_CHECK_EQUAL(ok, state.GetRejectReason().empty());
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

BOOST_AUTO_TEST_CASE(token_amount_limit) {
    BOOST_CHECK_EQUAL(Refusal(OneOutput(HAS_TOKEN, MAX_MONEY)), "");
    BOOST_CHECK_EQUAL(Refusal(OneOutput(HAS_TOKEN, MAX_MONEY + SATOSHI)),
                      "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        Refusal(OneOutput(HAS_TOKEN | IS_BURN, MAX_MONEY + SATOSHI)),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        Refusal(OneOutput(HAS_TOKEN, int64_t{INT64_MAX} * SATOSHI)),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(Refusal(OneOutput(HAS_TOKEN, -SATOSHI)),
                      "bad-txns-vout-negative");
    // A token amount is not native value: the native total of this
    // transaction is MAX_MONEY, not twice that.
    BOOST_CHECK_EQUAL(
        Refusal(Spend({Output(0, MAX_MONEY), Output(HAS_TOKEN, MAX_MONEY)})),
        "");
}

// The input check decides a single output's amount with the same function,
// so it gives the same answer when it is asked alone.
BOOST_AUTO_TEST_CASE(token_amount_limit_in_the_input_check) {
    const CTxOut fee = Output(0, 1000 * SATOSHI);
    BOOST_CHECK_EQUAL(InputsRefusal({fee}, {Output(HAS_TOKEN, MAX_MONEY)},
                                    {TOKEN_A}),
                      "");
    BOOST_CHECK_EQUAL(
        InputsRefusal({fee}, {Output(HAS_TOKEN, MAX_MONEY + SATOSHI)},
                      {TOKEN_A}),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        InputsRefusal({fee}, {Output(HAS_TOKEN | IS_BURN, MAX_MONEY + SATOSHI)},
                      {TOKEN_A}),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        InputsRefusal({fee}, {Output(HAS_TOKEN, -SATOSHI)}, {TOKEN_A}),
        "bad-txns-vout-negative");
}

// A mint creates the amount by which a token's outputs exceed its inputs.
// The outputs of one token total at most MAX_MONEY, so no mint is larger.
BOOST_AUTO_TEST_CASE(mint_amount_limit) {
    const CTxOut fee = Output(0, 1000 * SATOSHI);
    const CTxOut max = Output(HAS_TOKEN, MAX_MONEY);
    const CTxOut one = Output(HAS_TOKEN, SATOSHI);
    // A mint of exactly MAX_MONEY, in one output or in two.
    BOOST_CHECK_EQUAL(InputsRefusal({fee}, {max}, {TOKEN_A}), "");
    BOOST_CHECK_EQUAL(
        InputsRefusal({fee}, {Output(HAS_TOKEN, MAX_MONEY - SATOSHI), one},
                      {TOKEN_A}),
        "");
    // A mint of MAX_MONEY + 1 and one of twice MAX_MONEY: each output is in
    // range, the minted amount is not.
    BOOST_CHECK_EQUAL(InputsRefusal({fee}, {max, one}, {TOKEN_A}),
                      "bad-txns-txouttotal-toolarge");
    BOOST_CHECK_EQUAL(InputsRefusal({fee}, {max, max}, {TOKEN_A}),
                      "bad-txns-txouttotal-toolarge");
    // A burned output counts in the minted amount.
    BOOST_CHECK_EQUAL(
        InputsRefusal({fee}, {max, Output(HAS_TOKEN | IS_BURN, SATOSHI)},
                      {TOKEN_A}),
        "bad-txns-txouttotal-toolarge");
    // Spending MAX_MONEY of the token does not make room to mint above it.
    BOOST_CHECK_EQUAL(InputsRefusal({fee, max}, {max, one}, {TOKEN_A}),
                      "bad-txns-txouttotal-toolarge");
}

// C14: the inputs of one asset total at most MAX_MONEY, and so do its
// outputs. The limit is per asset.
BOOST_AUTO_TEST_CASE(per_asset_totals_limit) {
    const CTxOut fee = Output(0, 1000 * SATOSHI);
    const CTxOut max = Output(HAS_TOKEN, MAX_MONEY);
    const CTxOut one = Output(HAS_TOKEN, SATOSHI);
    const CTxOut max_b = Output(HAS_TOKEN, MAX_MONEY, TOKEN_B);

    // Token inputs.
    BOOST_CHECK_EQUAL(InputsRefusal({fee, max}, {max}), "");
    BOOST_CHECK_EQUAL(InputsRefusal({fee, max, one}, {max}),
                      "bad-txns-inputvalues-outofrange");
    BOOST_CHECK_EQUAL(InputsRefusal({fee, max, max}, {max}),
                      "bad-txns-inputvalues-outofrange");
    // Token outputs, with the inputs in range.
    BOOST_CHECK_EQUAL(InputsRefusal({fee, max}, {max, one}),
                      "bad-txns-txouttotal-toolarge");
    // MAX_MONEY of each of two tokens, beside MAX_MONEY of native value.
    BOOST_CHECK_EQUAL(InputsRefusal({Output(0, MAX_MONEY), max, max_b},
                                    {Output(0, MAX_MONEY), max, max_b}),
                      "");

    // Native inputs.
    BOOST_CHECK_EQUAL(InputsRefusal({Output(0, MAX_MONEY), Output(0, SATOSHI)},
                                    {Output(0, MAX_MONEY)}),
                      "bad-txns-inputvalues-outofrange");
    // Native outputs: each in range, their total not. This one is decided
    // before any input is resolved.
    BOOST_CHECK_EQUAL(
        Refusal(Spend({Output(0, MAX_MONEY), Output(0, SATOSHI)})),
        "bad-txns-txouttotal-toolarge");
    BOOST_CHECK_EQUAL(
        Refusal(Spend({Output(0, MAX_MONEY), Output(IS_BURN, SATOSHI)})),
        "bad-txns-txouttotal-toolarge");
}

// The rule holds for a block as it does for the mempool: block validation
// runs the same transaction check, before any input is resolved.
BOOST_AUTO_TEST_CASE(block_with_an_amount_above_the_limit_is_refused) {
    BOOST_CHECK_EQUAL(BlockRefusal(OneOutput(HAS_TOKEN, MAX_MONEY)), "");
    BOOST_CHECK_EQUAL(BlockRefusal(OneOutput(HAS_TOKEN, MAX_MONEY + SATOSHI)),
                      "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(
        BlockRefusal(OneOutput(HAS_TOKEN | IS_BURN, MAX_MONEY + SATOSHI)),
        "bad-txns-vout-toolarge");
    BOOST_CHECK_EQUAL(BlockRefusal(OneOutput(0, MAX_MONEY + SATOSHI)),
                      "bad-txns-vout-toolarge");
}

BOOST_AUTO_TEST_SUITE_END()
