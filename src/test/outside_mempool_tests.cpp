// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <policy/fees.h>
#include <addresstype.h>
#include <script/solver.h>
#include <txmempool.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <optional>

namespace {
struct OutsideSetup : TestChain100Setup {
    //! Coinbases 1 to 10 mature too.
    OutsideSetup() { mineBlocks(10); }

    CScript Script() const {
        return GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    }
    //! Spends the payout of `parent`, paying `fee`: output 1 of a Lotus
    //! coinbase, output 0 of anything else.
    CTransactionRef Spend(const CTransactionRef &parent, Amount fee,
                          bool submit) {
        const uint32_t n = parent->IsCoinBase() ? 1 : 0;
        return MakeTransactionRef(CreateValidMempoolTransaction(
            parent, /*input_vout=*/n, /*input_height=*/1, coinbaseKey,
            Script(), parent->vout[n].nValue - fee, submit));
    }
    MempoolAcceptResult Outside(const CTransactionRef &tx,
                                const OutsideMempoolArgs &args = {}) {
        LOCK(cs_main);
        return ValidateOutsideMempool(m_node.chainman->ActiveChainstate(), tx,
                                      args);
    }
    MempoolAcceptResult Accept(const CTransactionRef &tx) {
        LOCK(cs_main);
        return m_node.chainman->ProcessTransaction(tx, /*test_accept=*/true);
    }
    size_t PoolSize() {
        LOCK(m_node.mempool->cs);
        return m_node.mempool->size();
    }
};

using Result = MempoolAcceptResult::ResultType;
} // namespace

BOOST_FIXTURE_TEST_SUITE(outside_mempool_tests, OutsideSetup)

BOOST_AUTO_TEST_CASE(a_body_validates_whatever_it_conflicts_with_in_the_pool) {
    const auto coinbase{m_coinbase_txns[0]};
    const auto in_pool{Spend(coinbase, 10000 * SATOSHI, /*submit=*/true)};
    const auto rival{Spend(coinbase, 20000 * SATOSHI, /*submit=*/false)};
    BOOST_REQUIRE(in_pool->GetId() != rival->GetId());

    const auto ordinary{Accept(rival)};
    BOOST_CHECK(ordinary.m_result_type == Result::INVALID);
    BOOST_CHECK_EQUAL(ordinary.m_state.GetRejectReason(),
                      "txn-mempool-conflict");

    const size_t before{PoolSize()};
    const auto outside{Outside(rival)};
    BOOST_CHECK_MESSAGE(outside.m_result_type == Result::VALID,
                        outside.m_state.GetRejectReason());
    BOOST_CHECK(outside.m_base_fees == 20000 * SATOSHI);
    // It is added nowhere.
    BOOST_CHECK_EQUAL(PoolSize(), before);
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(!m_node.mempool->exists(rival->GetId()));
    BOOST_CHECK(m_node.mempool->exists(in_pool->GetId()));
}

BOOST_AUTO_TEST_CASE(inputs_resolve_to_the_chain_and_the_given_ancestors) {
    // A parent nowhere in the pool resolves only when it is given.
    const auto parent{Spend(m_coinbase_txns[1], 10000 * SATOSHI, false)};
    const auto child{Spend(parent, 10000 * SATOSHI, false)};
    BOOST_CHECK(Outside(child).m_result_type == Result::INVALID);
    OutsideMempoolArgs args;
    args.ancestors = {parent};
    const auto with_parent{Outside(child, args)};
    BOOST_CHECK_MESSAGE(with_parent.m_result_type == Result::VALID,
                        with_parent.m_state.GetRejectReason());

    // A parent in the mempool isn't seen unless it is given too.
    const auto pool_parent{Spend(m_coinbase_txns[2], 10000 * SATOSHI, true)};
    const auto pool_child{Spend(pool_parent, 10000 * SATOSHI, false)};
    BOOST_CHECK(Accept(pool_child).m_result_type == Result::VALID);
    BOOST_CHECK(Outside(pool_child).m_result_type == Result::INVALID);
    args.ancestors = {pool_parent};
    BOOST_CHECK(Outside(pool_child, args).m_result_type == Result::VALID);
}

BOOST_AUTO_TEST_CASE(the_caller_is_asked_to_pay_before_any_script_runs) {
    const auto tx{Spend(m_coinbase_txns[3], 10000 * SATOSHI, false)};
    std::optional<Amount> asked_fee;
    size_t asked_size{0};
    OutsideMempoolArgs args;
    args.charge_scripts = [&](Amount fee, size_t size) {
        asked_fee = fee;
        asked_size = size;
        return false;
    };
    const auto refused{Outside(tx, args)};
    BOOST_CHECK(refused.m_result_type == Result::INVALID);
    BOOST_CHECK_EQUAL(refused.m_state.GetRejectReason(),
                      SCRIPT_CHARGE_REJECT_REASON);
    BOOST_REQUIRE(asked_fee);
    BOOST_CHECK(*asked_fee == 10000 * SATOSHI);
    BOOST_CHECK_EQUAL(asked_size, tx->GetTotalSize());

    int sig_checks{-1};
    args.charge_scripts = [](Amount, size_t) { return true; };
    args.sig_checks_out = &sig_checks;
    BOOST_CHECK(Outside(tx, args).m_result_type == Result::VALID);
    BOOST_CHECK_EQUAL(sig_checks, 1);

    // A script that fails is still refused.
    CMutableTransaction bad{*tx};
    // Inside the signature's r value: still well formed, no longer valid.
    bad.vin[0].scriptSig[10] ^= 1;
    args.charge_scripts = {};
    const auto failed{Outside(MakeTransactionRef(bad), args)};
    BOOST_CHECK(failed.m_result_type == Result::INVALID);
    BOOST_CHECK(failed.m_state.GetResult() == TxValidationResult::TX_CONSENSUS);
    // Refusing to pay stops it before that script runs: the refusal is the
    // charge's, not the script's.
    bool asked{false};
    args.charge_scripts = [&](Amount, size_t) {
        asked = true;
        return false;
    };
    const auto unpaid{Outside(MakeTransactionRef(bad), args)};
    BOOST_CHECK(asked);
    BOOST_CHECK_EQUAL(unpaid.m_state.GetRejectReason(), SCRIPT_CHARGE_REJECT_REASON);
}

BOOST_AUTO_TEST_CASE(a_stale_ancestor_cant_revive_a_coin_the_chain_spent) {
    // The parent and a spend of its output are mined. A rival spend given
    // the parent as an ancestor must not find that output unspent.
    const auto parent{CreateValidMempoolTransaction(
        m_coinbase_txns[6], 0, 1, coinbaseKey, Script(),
        m_coinbase_txns[6]->vout[1].nValue - 10000 * SATOSHI, /*submit=*/false)};
    const auto parent_ref{MakeTransactionRef(parent)};
    const auto mined_spend{CreateValidMempoolTransaction(
        parent_ref, 0, 1, coinbaseKey, Script(),
        parent.vout[0].nValue - 10000 * SATOSHI, /*submit=*/false)};
    CreateAndProcessBlock({parent, mined_spend}, Script());
    const auto rival{Spend(parent_ref, 20000 * SATOSHI, /*submit=*/false)};
    OutsideMempoolArgs args;
    args.ancestors = {parent_ref};
    const auto stale{Outside(rival, args)};
    BOOST_CHECK(stale.m_result_type == Result::INVALID);
    BOOST_CHECK_EQUAL(stale.m_state.GetRejectReason(), "bad-txns-inputs-missingorspent");

    // A confirmed ancestor with an output unspent doesn't count either: the
    // chain's coin is what resolves.
    const auto unspent_parent{CreateValidMempoolTransaction(
        m_coinbase_txns[7], 0, 1, coinbaseKey, Script(),
        m_coinbase_txns[7]->vout[1].nValue - 10000 * SATOSHI, /*submit=*/false)};
    CreateAndProcessBlock({unspent_parent}, Script());
    args.ancestors = {MakeTransactionRef(unspent_parent)};
    const auto spend{Spend(MakeTransactionRef(unspent_parent), 10000 * SATOSHI, false)};
    BOOST_CHECK(Outside(spend, args).m_result_type == Result::VALID);

    // An ancestor whose own parent is given after it still counts.
    const auto first{Spend(m_coinbase_txns[8], 10000 * SATOSHI, false)};
    const auto second{Spend(first, 10000 * SATOSHI, false)};
    const auto third{Spend(second, 10000 * SATOSHI, false)};
    args.ancestors = {second, first};
    const auto chained{Outside(third, args)};
    BOOST_CHECK_MESSAGE(chained.m_result_type == Result::VALID,
                        chained.m_state.GetRejectReason());
}

BOOST_AUTO_TEST_CASE(the_fee_floor_is_the_static_minimum_relay_fee) {
    MockMempoolMinFee(CFeeRate(10000 * SATOSHI));
    // About 2.6 sat/B: above the minimum relay fee, below the pool's minimum.
    const auto tx{Spend(m_coinbase_txns[4], 500 * SATOSHI, false)};
    const auto ordinary{Accept(tx)};
    BOOST_CHECK(ordinary.m_result_type == Result::INVALID);
    BOOST_CHECK_EQUAL(ordinary.m_state.GetRejectReason(),
                      "mempool min fee not met");
    const auto outside{Outside(tx)};
    BOOST_CHECK_MESSAGE(outside.m_result_type == Result::VALID,
                        outside.m_state.GetRejectReason());

    // Below the static floor is refused there too.
    const auto free_tx{Spend(m_coinbase_txns[5], 10 * SATOSHI, false)};
    BOOST_CHECK(Outside(free_tx).m_result_type == Result::INVALID);
}

BOOST_AUTO_TEST_SUITE_END()
