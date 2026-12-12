// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <optional>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(v2_fee_definition_tests, TestChain100Setup)

// A transaction's fee is its native inputs less all of its native outputs.
// The value on a burn output is an output: it is destroyed, it is not fee,
// and it buys the transaction's coins no lifespan. Every place that records
// a coin (the coins database, the state tree a block commits, a template
// built ahead of its coinbase) takes the fee and the coin's terms from the
// same functions, so they agree on a transaction that burns value.
BOOST_AUTO_TEST_CASE(burned_value_is_not_fee_anywhere) {
    auto &chainman = *Assert(m_node.chainman);
    const std::vector<uint8_t> program{0x4e}; // Native OP_1.
    const CScript destination(program.begin(), program.end());
    m_coinbase_version = 7;
    const CBlock funding = CreateAndProcessBlock({}, destination,
                                                 &chainman.ActiveChainstate());
    const COutPoint prevout(funding.vtx[0]->GetId(), 0);
    const Amount funded = funding.vtx[0]->vout[0].nValue;
    mineBlocks(100);

    const int64_t fee_atoms = 20'000;
    const int64_t burn_atoms = 500'000;
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    mtx.nV2Lock = 0;
    CTxIn input(prevout);
    input.nFlags = 1;
    input.nPathIndex = 0;
    lotus::v2::BranchWitness witness;
    witness.script = program;
    input.vWitnesses = {witness};
    mtx.vin.push_back(std::move(input));
    lotus::v2::Output pay;
    pay.branches = {lotus::v2::BranchLeaf(program)};
    pay.paths = {{0}};
    pay.value = (funded / SATOSHI - fee_atoms - burn_atoms) / 2;
    mtx.vout.push_back(CTxOut::FromV2Output(pay));
    pay.value = funded / SATOSHI - fee_atoms - burn_atoms - pay.value;
    mtx.vout.push_back(CTxOut::FromV2Output(pay));
    lotus::v2::Output burn;
    burn.flags = 0x02; // IS_BURN
    burn.value = burn_atoms;
    burn.branches = {lotus::v2::BranchLeaf(program)};
    mtx.vout.push_back(CTxOut::FromV2Output(burn));
    const CTransaction tx{mtx};

    // The definition: two coins, a burn that is not one, and a fee that
    // leaves the burn out.
    BOOST_CHECK(tx.vout[0].CreatesCoin());
    BOOST_CHECK(tx.vout[1].CreatesCoin());
    BOOST_CHECK(!tx.vout[2].CreatesCoin());
    BOOST_CHECK_EQUAL(tx.CoinOutputCount(), 2U);
    BOOST_CHECK_EQUAL(TransactionFee(tx, funded), fee_atoms * SATOSHI);

    const CBlockIndex *parent =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    const uint64_t height = uint64_t(parent->nHeight) + 1;
    const lotus::v2::CoinTerms terms =
        CoinTermsOf(tx, height, fee_atoms * SATOSHI,
                    V2RentRateAfter(parent->GetBlockHash(),
                                    uint64_t(parent->nHeight)));
    BOOST_CHECK_EQUAL(terms.fee_per_output, uint64_t(fee_atoms / 2));
    BOOST_CHECK_EQUAL(terms.expiration_height,
                      height + lotus::v2::UtxoLifespan().min_blocks +
                          uint64_t(fee_atoms / 2));

    // The fee the state tree derives from the parent's tree is that fee.
    const auto parent_root = GetV2BlockUtxoRoot(parent->GetBlockHash());
    const V2OutputFinder in_parent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        if (auto found = lotus::v2::SmtFind(parent_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };
    BOOST_CHECK_EQUAL(V2TransactionFee(tx, in_parent), fee_atoms * SATOSHI);

    const CBlock block = CreateAndProcessBlock({mtx}, destination,
                                               &chainman.ActiveChainstate());
    const CBlockIndex *tip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    BOOST_REQUIRE_EQUAL(tip->GetBlockHash(), block.GetHash());
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 2U);
    BOOST_CHECK(!block.hashStateRoot.IsNull());

    // The whole block, and a template of its transactions other than the
    // coinbase, commit the root the header carries.
    const uint64_t parent_mtp = uint64_t(parent->GetMedianTimePast());
    BOOST_CHECK_EQUAL(ComputeV2BlockStateRoot(block, parent->GetBlockHash(),
                                              height, parent_mtp, false),
                      block.hashStateRoot);
    BOOST_CHECK_EQUAL(
        ComputeV2StateRootFromTemplate(
            BuildV2TemplateBaseState(
                std::span<const CTransactionRef>{block.vtx}.subspan(1),
                parent->GetBlockHash(), height, parent_mtp),
            block.nBits),
        block.hashStateRoot);

    // The coins database and the committed tree hold the same records.
    const auto tip_root = GetV2BlockUtxoRoot(tip->GetBlockHash());
    for (uint32_t n = 0; n < 2; ++n) {
        const COutPoint outpoint(tx.GetId(), n);
        const auto db_coin = WITH_LOCK(
            cs_main,
            return chainman.ActiveChainstate().CoinsTip().GetCoin(outpoint));
        BOOST_REQUIRE(db_coin.has_value());
        lotus::v2::Outpoint op{};
        std::memcpy(op.tx_id.data(), tx.GetId().begin(), 32);
        op.index = n;
        const auto tree_coin = lotus::v2::SmtFind(tip_root, op);
        BOOST_REQUIRE(tree_coin != nullptr);
        BOOST_CHECK_EQUAL(db_coin->GetFeePerOutput(), terms.fee_per_output);
        BOOST_CHECK_EQUAL(tree_coin->fee_per_output, terms.fee_per_output);
        BOOST_CHECK_EQUAL(db_coin->GetExpirationHeight(),
                          terms.expiration_height);
        BOOST_CHECK_EQUAL(tree_coin->expiration_height,
                          terms.expiration_height);
    }
    // The burn output is a coin in neither.
    const COutPoint burned(tx.GetId(), 2);
    BOOST_CHECK(!WITH_LOCK(
        cs_main,
        return chainman.ActiveChainstate().CoinsTip().HaveCoin(burned)));
    lotus::v2::Outpoint burned_op{};
    std::memcpy(burned_op.tx_id.data(), tx.GetId().begin(), 32);
    burned_op.index = 2;
    BOOST_CHECK(lotus::v2::SmtFind(tip_root, burned_op) == nullptr);
}

BOOST_AUTO_TEST_SUITE_END()
