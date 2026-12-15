// Copyright (c) 2026 The Lotusia Stewardship
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blockindex.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/activation.h>
#include <consensus/params.h>
#include <consensus/split_marker.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <undo.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(split_marker_tests, BasicTestingSetup)

namespace {

// The marker script bytes, exactly as written in ADR 004.
const std::string MARKER_SCRIPT_HEX =
    "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac";

// A P2PKH output script that is not the marker. Bare OP_TRUE would be
// nonstandard in this lineage, so every output here uses a standard shape.
const CScript OTHER_P2PKH =
    CScript() << OP_DUP << OP_HASH160 << std::vector<uint8_t>(20, 0x00)
              << OP_EQUALVERIFY << OP_CHECKSIG;

// The every-height value checks run in CheckTransactionCommon, and the
// gated shape rules (presence, position, value, the coinbase ban) run in
// ContextualCheckTransaction, which enforces MIN_TX_SIZE. Pad the scriptSig
// so every transaction built here passes it, and use a non-null prevout so
// the transaction is not a coinbase.
CMutableTransaction BuildTx(const std::vector<CTxOut> &vout) {
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(COutPoint(TxId(uint256S(
                                "1234123412341234123412341234123412341234123"
                                "412341234123412341234")),
                            0),
                            CScript() << std::vector<uint8_t>(64, 0x00)));
    mtx.vout = vout;
    return mtx;
}

CMutableTransaction BuildCoinbaseTx(const std::vector<CTxOut> &vout) {
    CMutableTransaction mtx;
    mtx.vin.push_back(
        CTxIn(COutPoint(), CScript() << std::vector<uint8_t>(64, 0x00)));
    mtx.vout = vout;
    return mtx;
}

CTxOut MarkerOutput() { return CTxOut(SPLIT_MARKER_VALUE, SplitMarkerScript()); }

CTxOut NormalOutput() { return CTxOut(100 * SATOSHI, OTHER_P2PKH); }

// The gate used by the presence tests, in MTP terms.
constexpr int64_t SPLIT_MARKER_GATE = 1000;

} // namespace

BOOST_AUTO_TEST_CASE(marker_script_is_the_adr_template) {
    BOOST_CHECK_EQUAL(HexStr(SplitMarkerScript()), MARKER_SCRIPT_HEX);
    BOOST_CHECK(IsSplitMarkerScript(SplitMarkerScript()));

    // The marker output is the template with exactly -2 satoshis; anything
    // else carrying the script is not the marker.
    BOOST_CHECK(IsSplitMarkerOutput(MarkerOutput()));
    BOOST_CHECK(!IsSplitMarkerOutput(
        CTxOut(SPLIT_MARKER_VALUE + SATOSHI, SplitMarkerScript())));
    BOOST_CHECK(
        !IsSplitMarkerOutput(CTxOut(SPLIT_MARKER_VALUE, OTHER_P2PKH)));
}

BOOST_AUTO_TEST_CASE(marker_appended_is_value_neutral) {
    // A transaction ending with the marker passes the shape rules, and the
    // marker is excluded from the output sum: GetValueOut must not throw on
    // the -2 output and must return the sum of the other outputs alone.
    CMutableTransaction mtx = BuildTx({NormalOutput(), MarkerOutput()});
    CTransaction tx{mtx};

    TxValidationState state;
    BOOST_CHECK(CheckRegularTransaction(tx, state));
    BOOST_CHECK_EQUAL(tx.GetValueOut(), 100 * SATOSHI);

    // A transaction that is only the marker sums to zero.
    CMutableTransaction marker_only = BuildTx({MarkerOutput()});
    BOOST_CHECK_EQUAL(CTransaction{marker_only}.GetValueOut(),
                      Amount::zero());
}

BOOST_AUTO_TEST_CASE(marker_is_never_a_coin) {
    CCoinsView dummy;
    CCoinsViewCache view(&dummy);

    CMutableTransaction mtx = BuildTx({NormalOutput(), MarkerOutput()});
    CTransaction tx{mtx};
    const TxId txid = tx.GetId();

    AddCoins(view, tx, 100);

    // The marker output never enters the UTXO set; the normal output does.
    BOOST_CHECK(!view.GetCoin(COutPoint(txid, 1)).has_value());
    BOOST_CHECK(!view.HaveCoin(COutPoint(txid, 1)));
    const auto normal = view.GetCoin(COutPoint(txid, 0));
    BOOST_CHECK(normal.has_value());
    BOOST_CHECK_EQUAL(normal->GetTxOut().nValue, 100 * SATOSHI);
}

BOOST_AUTO_TEST_CASE(marker_at_another_index_is_shape_gated) {
    // First of two outputs: the marker script may only be the last output,
    // but the shape rules activate at the gate. Below it the misplaced
    // template output is just an ordinary output and every transaction-level
    // check passes; from the gate the same transaction is rejected.
    CMutableTransaction mtx = BuildTx({MarkerOutput(), NormalOutput()});
    CTransaction tx{mtx};

    TxValidationState state;
    BOOST_CHECK(CheckRegularTransaction(tx, state));

    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;

    TxValidationState state_pre;
    BOOST_CHECK(ContextualCheckTransaction(params, tx, state_pre, 100,
                                           SPLIT_MARKER_GATE - 1));

    TxValidationState state_post;
    BOOST_CHECK(!ContextualCheckTransaction(params, tx, state_post, 101,
                                            SPLIT_MARKER_GATE));
    BOOST_CHECK_EQUAL(state_post.GetRejectReason(),
                      "bad-txns-split-marker");
}

BOOST_AUTO_TEST_CASE(two_markers_are_shape_gated) {
    // Any marker script but the compliant last output is a shape violation
    // from the gate: a second marker makes the first one misplaced, whatever
    // order they come in.
    CMutableTransaction mtx =
        BuildTx({NormalOutput(), MarkerOutput(), MarkerOutput()});
    CTransaction tx{mtx};
    CMutableTransaction double_marker = BuildTx({MarkerOutput(), MarkerOutput()});
    CTransaction tx2{double_marker};

    for (const CTransaction *shape_tx : {&tx, &tx2}) {
        TxValidationState state;
        BOOST_CHECK(CheckRegularTransaction(*shape_tx, state));

        Consensus::Params params;
        params.secondKingsActivationTime = SPLIT_MARKER_GATE;

        TxValidationState state_pre;
        BOOST_CHECK(ContextualCheckTransaction(params, *shape_tx, state_pre,
                                               100, SPLIT_MARKER_GATE - 1));

        TxValidationState state_post;
        BOOST_CHECK(!ContextualCheckTransaction(params, *shape_tx, state_post,
                                                101, SPLIT_MARKER_GATE));
        BOOST_CHECK_EQUAL(state_post.GetRejectReason(),
                          "bad-txns-split-marker");
    }
}

BOOST_AUTO_TEST_CASE(negative_two_with_another_script_is_plain_negative) {
    // -2 at the last position with any other script is just a negative
    // output: bad-txns-vout-negative stays for every other negative case.
    CMutableTransaction mtx = BuildTx({NormalOutput(),
                                       CTxOut(SPLIT_MARKER_VALUE, OTHER_P2PKH)});
    CTransaction tx{mtx};

    TxValidationState state;
    BOOST_CHECK(!CheckRegularTransaction(tx, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-negative");

    CMutableTransaction op_true = BuildTx({NormalOutput(),
                                           CTxOut(SPLIT_MARKER_VALUE, OTHER_P2PKH)});
    CTransaction tx2{op_true};
    TxValidationState state2;
    BOOST_CHECK(!CheckRegularTransaction(tx2, state2));
    BOOST_CHECK_EQUAL(state2.GetRejectReason(), "bad-txns-vout-negative");
}

BOOST_AUTO_TEST_CASE(minus_one_is_rejected) {
    // CTxOut::SetNull() uses -1: a marker-shaped output with -1 is not the
    // marker template, so the every-height negative check names it, and a
    // plain output with -1 is a negative output the same way.
    CMutableTransaction mtx =
        BuildTx({NormalOutput(), CTxOut(-SATOSHI, SplitMarkerScript())});
    CTransaction tx{mtx};

    TxValidationState state;
    BOOST_CHECK(!CheckRegularTransaction(tx, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-negative");

    CMutableTransaction plain = BuildTx({NormalOutput(), CTxOut(-SATOSHI, OTHER_P2PKH)});
    CTransaction tx2{plain};
    TxValidationState state2;
    BOOST_CHECK(!CheckRegularTransaction(tx2, state2));
    BOOST_CHECK_EQUAL(state2.GetRejectReason(), "bad-txns-vout-negative");
}

BOOST_AUTO_TEST_CASE(marker_script_with_another_value_is_rejected) {
    // A marker-script output with any value but exactly -2 is not the
    // marker: negative wrong values trip the every-height negative check,
    // and positive wrong values pass the transaction-level checks only to
    // fail the gated shape rule.
    CMutableTransaction negative = BuildTx(
        {NormalOutput(), CTxOut(SPLIT_MARKER_VALUE + SATOSHI, SplitMarkerScript())});
    CTransaction tx{negative};
    CMutableTransaction deeper = BuildTx(
        {NormalOutput(), CTxOut(SPLIT_MARKER_VALUE - SATOSHI, SplitMarkerScript())});
    CTransaction tx2{deeper};
    CMutableTransaction positive = BuildTx(
        {NormalOutput(), CTxOut(SPLIT_MARKER_VALUE + 1000 * SATOSHI, SplitMarkerScript())});
    CTransaction tx3{positive};

    for (const CTransaction *wrong_value : {&tx, &tx2}) {
        TxValidationState state;
        BOOST_CHECK(!CheckRegularTransaction(*wrong_value, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-negative");
    }

    // The positive squatter: accepted below the gate, rejected from it.
    TxValidationState state;
    BOOST_CHECK(CheckRegularTransaction(tx3, state));

    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;
    TxValidationState state_pre;
    BOOST_CHECK(ContextualCheckTransaction(params, tx3, state_pre, 100,
                                           SPLIT_MARKER_GATE - 1));
    TxValidationState state_post;
    BOOST_CHECK(!ContextualCheckTransaction(params, tx3, state_post, 101,
                                            SPLIT_MARKER_GATE));
    BOOST_CHECK_EQUAL(state_post.GetRejectReason(), "bad-txns-split-marker");
}

BOOST_AUTO_TEST_CASE(marker_is_exempt_from_the_dust_test) {
    // ConnectBlock enforces IsStandardTx at the zero fee rate, where -2 is
    // dust; standardness is consensus on this lineage, so the marker must be
    // exempt or our own blocks reject our own transactions.
    std::string reason;
    CMutableTransaction mtx = BuildTx({NormalOutput(), MarkerOutput()});
    BOOST_CHECK(IsStandardTx(CTransaction{mtx}, MAX_OP_RETURN_RELAY, true,
                             CFeeRate(Amount::zero()), reason));

    // The exemption is what carries the standardness: the same value under
    // another script is still dust.
    CMutableTransaction other = BuildTx(
        {NormalOutput(), CTxOut(SPLIT_MARKER_VALUE, OTHER_P2PKH)});
    BOOST_CHECK(!IsStandardTx(CTransaction{other}, MAX_OP_RETURN_RELAY, true,
                              CFeeRate(Amount::zero()), reason));
    BOOST_CHECK_EQUAL(reason, "dust");
}

BOOST_AUTO_TEST_CASE(marker_presence_is_gated) {
    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;

    CMutableTransaction no_marker = BuildTx({NormalOutput()});
    CTransaction tx{no_marker};
    CMutableTransaction with_marker = BuildTx({NormalOutput(), MarkerOutput()});
    CTransaction marker_tx{with_marker};

    // Before the gate, a transaction without the marker is accepted.
    TxValidationState state;
    BOOST_CHECK(ContextualCheckTransaction(params, tx, state, 100,
                                           SPLIT_MARKER_GATE - 1));
    // One MTP below the gate is still before it.
    BOOST_CHECK(ContextualCheckTransaction(params, tx, state, 101,
                                           SPLIT_MARKER_GATE - 1));

    // At the gate, a transaction without the marker is rejected.
    TxValidationState state_after;
    BOOST_CHECK(!ContextualCheckTransaction(params, tx, state_after, 101,
                                            SPLIT_MARKER_GATE));
    BOOST_CHECK_EQUAL(state_after.GetRejectReason(),
                      "bad-txns-split-marker-missing");

    // At the gate, a transaction with the marker is accepted.
    BOOST_CHECK(ContextualCheckTransaction(params, marker_tx, state, 101,
                                           SPLIT_MARKER_GATE));
}

BOOST_AUTO_TEST_CASE(coinbase_is_exempt_from_marker_presence) {
    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;

    // A coinbase without the marker is accepted after the gate.
    CMutableTransaction cb = BuildCoinbaseTx({NormalOutput()});
    CTransaction coinbase{cb};

    TxValidationState state;
    BOOST_CHECK(ContextualCheckTransaction(params, coinbase, state, 101,
                                           SPLIT_MARKER_GATE));
}

BOOST_AUTO_TEST_CASE(coinbase_never_carries_the_marker_script) {
    // The coinbase ban activates with the gate: below it a coinbase carrying
    // the template output is just a coinbase with an ordinary output, and
    // from the gate the marker script anywhere in a coinbase — compliant
    // trailing form, wrong position, any value — is rejected outright.
    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;

    const std::vector<std::vector<CTxOut>> shapes{
        {NormalOutput(), MarkerOutput()},                 // trailing form
        {MarkerOutput(), NormalOutput()},                 // misplaced
        {CTxOut(50 * SATOSHI, SplitMarkerScript())},      // positive value
    };
    for (const auto &vout : shapes) {
        CMutableTransaction cb = BuildCoinbaseTx(vout);
        CTransaction coinbase{cb};

        TxValidationState state_pre;
        BOOST_CHECK(ContextualCheckTransaction(params, coinbase, state_pre,
                                               100, SPLIT_MARKER_GATE - 1));

        TxValidationState state_post;
        BOOST_CHECK(!ContextualCheckTransaction(params, coinbase, state_post,
                                                101, SPLIT_MARKER_GATE));
        BOOST_CHECK_EQUAL(state_post.GetRejectReason(),
                          "bad-txns-split-marker");
    }
}

BOOST_AUTO_TEST_CASE(marker_only_tx_is_accepted) {
    // A transaction whose only output is the marker sums to zero and is a
    // valid transaction at the transaction level, below the gate and from
    // it: the marker output is excluded from the value sum, so nothing
    // throws and nothing is out of range.
    CMutableTransaction marker_only = BuildTx({MarkerOutput()});
    CTransaction tx{marker_only};

    TxValidationState state;
    BOOST_CHECK(CheckRegularTransaction(tx, state));
    BOOST_CHECK_EQUAL(tx.GetValueOut(), Amount::zero());

    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;

    TxValidationState state_pre;
    BOOST_CHECK(ContextualCheckTransaction(params, tx, state_pre, 100,
                                           SPLIT_MARKER_GATE - 1));
    TxValidationState state_post;
    BOOST_CHECK(ContextualCheckTransaction(params, tx, state_post, 101,
                                           SPLIT_MARKER_GATE));
}

BOOST_AUTO_TEST_CASE(undo_mirror_skip) {
    // A marker-bearing block disconnects cleanly: ApplyBlockUndo mirrors
    // the AddCoin skip (the marker output was never a coin, so the revert
    // must not try to spend it), and the restored coin set is identical to
    // the pre-block set.
    CCoinsView dummy;
    CCoinsViewCache view(&dummy);

    const int HEIGHT = 100;

    // The pre-block coin A, spent by tx1.
    const CTxOut coin_a_out(1000 * SATOSHI, OTHER_P2PKH);
    const COutPoint coin_a_outpoint(
        TxId(uint256S("aaaabbbbccccdddd000011112222333344445555666677778888"
                      "9999aaaabbbb")),
        0);

    CMutableTransaction cb_mtx = BuildCoinbaseTx({coin_a_out});
    CTransaction coinbase{cb_mtx};

    // tx1 spends A and creates B; tx2 spends B, creates C and the marker.
    CMutableTransaction mtx1 = BuildTx({CTxOut(900 * SATOSHI, OTHER_P2PKH)});
    mtx1.vin[0].prevout = coin_a_outpoint;
    CTransaction tx1{mtx1};
    const COutPoint b_outpoint(tx1.GetId(), 0);

    CMutableTransaction mtx2 =
        BuildTx({CTxOut(890 * SATOSHI, OTHER_P2PKH), MarkerOutput()});
    mtx2.vin[0].prevout = b_outpoint;
    CTransaction tx2{mtx2};
    const COutPoint c_outpoint(tx2.GetId(), 0);
    const COutPoint marker_outpoint(tx2.GetId(), 1);

    CBlock block;
    block.vtx = {MakeTransactionRef(cb_mtx), MakeTransactionRef(mtx1),
                 MakeTransactionRef(mtx2)};

    CBlockIndex pindex;
    pindex.nHeight = HEIGHT;

    // The view as ConnectBlock left it: A spent (removed), B created and
    // spent within the block (removed), the coinbase output and C present,
    // and the marker never added.
    view.AddCoin(c_outpoint, Coin(block.vtx[2]->vout[0], HEIGHT, false),
                 true);
    view.AddCoin(COutPoint(coinbase.GetId(), 0),
                 Coin(coin_a_out, HEIGHT, true), true);

    CBlockUndo undo;
    CTxUndo undo1;
    undo1.vprevout.push_back(Coin(coin_a_out, HEIGHT - 1, false));
    CTxUndo undo2;
    // B was created by tx1 inside this block, so its pre-tx2 coin carries
    // the block height.
    undo2.vprevout.push_back(
        Coin(block.vtx[1]->vout[0], HEIGHT, false));
    undo.vtxundo.push_back(undo1);
    undo.vtxundo.push_back(undo2);

    const DisconnectResult res =
        ApplyBlockUndo(std::move(undo), block, &pindex, view);
    BOOST_CHECK_EQUAL(res, DisconnectResult::OK);

    // The coin set is identical to the pre-block set: A restored with its
    // pre-block metadata; the coinbase output and every created output
    // removed; the marker output skipped (it was never a coin).
    const auto coin_a = view.GetCoin(coin_a_outpoint);
    BOOST_CHECK(coin_a.has_value());
    BOOST_CHECK_EQUAL(coin_a->GetHeight(), HEIGHT - 1);
    BOOST_CHECK(!coin_a->IsCoinBase());
    BOOST_CHECK_EQUAL(coin_a->GetTxOut().nValue, coin_a_out.nValue);
    BOOST_CHECK(!view.HaveCoin(COutPoint(coinbase.GetId(), 0)));
    BOOST_CHECK(!view.HaveCoin(b_outpoint));
    BOOST_CHECK(!view.HaveCoin(c_outpoint));
    BOOST_CHECK(!view.HaveCoin(marker_outpoint));

    // Re-applying an equivalent undo (ApplyBlockUndo consumes its undo by
    // move, so rebuild it) overwrites the restored coins with identical
    // data: the result is UNCLEAN (the overwrite detector), never FAILED,
    // and the coin set is still identical — the marker contributes nothing
    // on either pass.
    CBlockUndo undo_again;
    CTxUndo redo1;
    redo1.vprevout.push_back(Coin(coin_a_out, HEIGHT - 1, false));
    CTxUndo redo2;
    redo2.vprevout.push_back(Coin(block.vtx[1]->vout[0], HEIGHT, false));
    undo_again.vtxundo.push_back(redo1);
    undo_again.vtxundo.push_back(redo2);

    const DisconnectResult res2 =
        ApplyBlockUndo(std::move(undo_again), block, &pindex, view);
    BOOST_CHECK(res2 != DisconnectResult::FAILED);
    const auto coin_a2 = view.GetCoin(coin_a_outpoint);
    BOOST_CHECK(coin_a2.has_value());
    BOOST_CHECK_EQUAL(coin_a2->GetHeight(), HEIGHT - 1);
    BOOST_CHECK(!view.HaveCoin(marker_outpoint));
}

BOOST_AUTO_TEST_CASE(is_second_kings_enabled_override) {
    // The -secondkingsactivationtime argument overrides the chain params
    // around a fixed MTP.
    Consensus::Params params;
    params.secondKingsActivationTime = SPLIT_MARKER_GATE;

    gArgs.ForceSetArg("-secondkingsactivationtime",
                      std::to_string(SPLIT_MARKER_GATE + 4000));
    BOOST_CHECK(!IsSecondKingsEnabled(params, SPLIT_MARKER_GATE + 3999));
    BOOST_CHECK(IsSecondKingsEnabled(params, SPLIT_MARKER_GATE + 4000));
    // The override alone decides: an MTP the params gate would call
    // enabled stays disabled under a later override.
    BOOST_CHECK(!IsSecondKingsEnabled(params, SPLIT_MARKER_GATE + 3000));

    // Remove the override so the global gate returns to the chain default
    // and every other suite keeps its params-driven behavior regardless of
    // suite order (this tree's test fixtures never clear forced args).
    gArgs.ClearForcedArg("-secondkingsactivationtime");
    BOOST_CHECK(IsSecondKingsEnabled(params, SPLIT_MARKER_GATE));
    BOOST_CHECK(!IsSecondKingsEnabled(params, SPLIT_MARKER_GATE - 1));
}

BOOST_AUTO_TEST_SUITE_END()
