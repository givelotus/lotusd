// Copyright (c) 2011-2019 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <avalanche/treasury.h>
#include <node/miner.h>

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <common/system.h>
#include <config.h>
#include <consensus/activation.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <node/blockfitter.h>
#include <pow/pow.h>
#include <policy/policy.h>
#include <primitives/v2_outputs.h>
#include <addresstype.h>
#include <script/solver.h>
#include <timedata.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <validation.h>

#include <test/util/mining.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>
#include <stdexcept>

#include <memory>

using node::BlockAssembler;
using node::BlockFitter;
using node::CBlockTemplate;
using node::CBlockTemplateEntry;
using util::ToString;

namespace avalanche {
namespace {
    struct AvalancheTest {
        static void setFinalizationTip(Processor &p,
                                       const CBlockIndex *pindex) {
            LOCK(p.cs_finalizationTip);
            p.finalizationTip = pindex;
        }
    };
} // namespace
} // namespace avalanche

namespace miner_tests {
struct MinerTestingSetup : public AvalancheTestingSetup {
    bool m_preconsensus{false};

    // The miner's own minimum (-blockmintxfee), for the assembler and for the
    // mempool's finalized set alike. Every transaction of a block pays the
    // consensus fee floor, 3.7 satoshis for each unit of its cost and so at
    // least 7.4 satoshis a byte, so the default minimum of 1 satoshi a byte
    // excludes nothing a block could hold. This one is
    // above the floor: a transaction can pay the floor and still be one the
    // miner leaves out unless it is prioritised.
    const CFeeRate m_block_min_fee_rate{20000 * SATOSHI};

    static std::vector<const char *>
    WithBlockMinFee(std::vector<const char *> args) {
        args.push_back("-blockmintxfee=0.02");
        return args;
    }

    MinerTestingSetup(const std::vector<const char *> &extra_args = {})
        : AvalancheTestingSetup(ChainType::REGTEST,
                                WithBlockMinFee(extra_args)) {}

    void TestPackageSelection(const CChainParams &chainparams,
                              const CScript &scriptPubKey,
                              const std::vector<CTransactionRef> &txFirst)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_node.mempool->cs);
    void TestBasicMining(const CChainParams &chainparams,
                         const CScript &scriptPubKey,
                         const std::vector<CTransactionRef> &txFirst,
                         int baseheight)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_node.mempool->cs);
    void TestPrioritisedMining(const CChainParams &chainparams,
                               const CScript &scriptPubKey,
                               const std::vector<CTransactionRef> &txFirst)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_node.mempool->cs);
    void CreateNewBlock_validity();
    bool TestSequenceLocks(const CTransaction &tx)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_node.mempool->cs) {
        CCoinsViewMemPool view_mempool(
            &m_node.chainman->ActiveChainstate().CoinsTip(), *m_node.mempool);
        CBlockIndex *tip{m_node.chainman->ActiveChain().Tip()};
        const std::optional<LockPoints> lock_points{
            CalculateLockPointsAtTip(tip, view_mempool, tx)};
        return lock_points.has_value() &&
               CheckSequenceLocksAtTip(tip, *lock_points);
    }
    BlockAssembler AssemblerForTest(const CChainParams &params);

    // These tests move the tip's height to exercise height-dependent rules. A
    // child's history root commits exactly as many ancestors as its height, so
    // the tip's recorded frontier has to follow the height it claims.
    void RecordTipHistoryFrontierForItsHeight() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        ChainstateManager &chainman = *Assert(m_node.chainman);
        CBlockIndex *tip = Assert(chainman.ActiveTip());
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
            tip->GetBlockHash(), tip->nHeight, coins, monetary));
        lotus::v2::HeaderHistoryFrontier frontier;
        BOOST_REQUIRE(chainman.ActiveChainstate().m_header_history_tree.GetFrontierAt(
            tip->nHeight, frontier));
        // The tip's own coinbase coins stay beside its tree. They were
        // created at the height the tip had when it was connected.
        std::vector<lotus::v2::Coin> pending;
        BOOST_REQUIRE(GetV2BlockPendingCoinbase(tip->GetBlockHash(), pending));
        for (lotus::v2::Coin &coin : pending) {
            coin.creation_height = uint64_t(tip->nHeight);
        }
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
            tip->GetBlockHash(), coins, monetary, frontier, pending,
            tip->nBits));
    }

    void AddUnchecked(CTxMemPoolEntryRef entry)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_node.mempool->cs) {
        AssertLockHeld(cs_main);
        AssertLockHeld(m_node.mempool->cs);

        ChainstateManager &chainman = *Assert(m_node.chainman);
        const Consensus::Params &params = chainman.GetConsensus();
        const CBlockIndex &tip = *Assert(chainman.ActiveTip());

        m_node.mempool->addUnchecked(entry);
        if (m_preconsensus) {
            std::vector<TxId> dummy;
            m_node.mempool->setAvalancheFinalized(
                entry, params, tip, chainman.ActiveChainstate(), dummy);
        }
    }
};

struct MinerTestingSetupNoCheckpoints : public MinerTestingSetup {
    MinerTestingSetupNoCheckpoints() : MinerTestingSetup({"-checkpoints=0"}) {}
};

struct PreconsensusMinerTestingSetupNoCheckpoints : public MinerTestingSetup {
    PreconsensusMinerTestingSetupNoCheckpoints()
        // Startup refuses pre-consensus while Snowstorm is on.
        : MinerTestingSetup({"-checkpoints=0", "-snowstorm=0",
                             "-avalanchepreconsensus=1",
                             "-avalanchepreconsensusmining=1"}) {
        m_preconsensus = true;
    }
};

struct PreconsensusAvalancheTestChain100Setup : public AvalancheTestChain100Setup {
    PreconsensusAvalancheTestChain100Setup()
        : AvalancheTestChain100Setup(
              ChainType::REGTEST,
              {"-snowstorm=0", "-avalanchepreconsensus=1",
               "-avalanchepreconsensusmining=1"}) {}
};

} // namespace miner_tests

BOOST_FIXTURE_TEST_SUITE(miner_tests, MinerTestingSetup)

static CFeeRate blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE_PER_KB);

BlockAssembler MinerTestingSetup::AssemblerForTest(const CChainParams &params) {
    BlockFitter::Options fitter_options;
    fitter_options.blockMinFeeRate = m_block_min_fee_rate;
    BlockAssembler::Options assembler_options;
    assembler_options.add_finalized_txs = m_preconsensus;
    // Legacy coinbases: these tests spend them with legacy transactions.
    assembler_options.coinbase_version = 2;
    return BlockAssembler{
        BlockFitter(fitter_options), m_node.chainman->ActiveChainstate(),
        m_node.mempool.get(), assembler_options, m_node.avalanche.get()};
}

constexpr int MINER_FIXTURE_BLOCKS = 110;

static CBlockIndex CreateBlockIndex(int nHeight, CBlockIndex *active_chain_tip)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    CBlockIndex index;
    index.nHeight = nHeight;
    index.pprev = active_chain_tip;
    return index;
}

// Test suite for feerate transaction selection.
// Implemented as an additional function, rather than a separate test case,
// to allow reusing the blockchain created in CreateNewBlock_validity.
void MinerTestingSetup::TestPackageSelection(
    const CChainParams &chainparams, const CScript &scriptPubKey,
    const std::vector<CTransactionRef> &txFirst) {
    // Test the ancestor feerate transaction selection.
    TestMemPoolEntryHelper entry;

    // Test that a medium fee transaction will be selected before a higher fee
    // transaction when the high-fee tx has a low fee parent.
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vout.resize(1);
    tx.vout[0].nValue = int64_t(5000000000LL - 10000) * SATOSHI;
    tx.vout.emplace_back(Amount::zero(),
                         CScript() << OP_RETURN << std::vector<uint8_t>(80));
    // This tx has a low fee: 10000 satoshis. Every transaction of a block
    // pays the fee floor, about 7.4 satoshis a byte, so the low fee is one
    // a block can still hold.
    // Save this txid for later use.
    TxId parentTxId = tx.GetId();
    AddUnchecked(entry.Fee(10000 * SATOSHI).Time(GetTime()).FromTx(tx));

    // This tx has a medium fee: 100000 satoshis.
    tx.vin[0].prevout = COutPoint(txFirst[1]->GetId(), 0);
    tx.vout[0].nValue = int64_t(5000000000LL - 100000) * SATOSHI;
    TxId mediumFeeTxId = tx.GetId();
    AddUnchecked(entry.Fee(100000 * SATOSHI).Time(GetTime()).FromTx(tx));

    // This tx has a high fee, but depends on the first transaction.
    tx.vin[0].prevout = COutPoint(parentTxId, 0);
    // 500k satoshi fee.
    tx.vout[0].nValue = int64_t(5000000000LL - 10000 - 500000) * SATOSHI;
    TxId highFeeTxId = tx.GetId();
    AddUnchecked(entry.Fee(500000 * SATOSHI).Time(GetTime()).FromTx(tx));

    std::unique_ptr<CBlockTemplate> pblocktemplate =
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);

    // CTOR applies from genesis in this development chain.
    std::vector<TxId> txids = {mediumFeeTxId, parentTxId, highFeeTxId};
    std::sort(txids.begin(), txids.end());
    BOOST_CHECK(pblocktemplate->block.vtx[1]->GetId() == txids[0]);
    BOOST_CHECK(pblocktemplate->block.vtx[2]->GetId() == txids[1]);
    BOOST_CHECK(pblocktemplate->block.vtx[3]->GetId() == txids[2]);

    // Test that a tranactions with ancestor below the block min tx fee doesn't
    // get included
    tx.vin[0].prevout = COutPoint(highFeeTxId, 0);
    // 0 fee.
    tx.vout[0].nValue = int64_t(5000000000LL - 10000 - 500000) * SATOSHI;
    TxId freeTxId = tx.GetId();
    AddUnchecked(entry.Fee(Amount::zero()).FromTx(tx));
    BOOST_CHECK(!m_node.mempool->isAvalancheFinalizedPreConsensus(freeTxId));

    // Add a child transaction with high fee.
    Amount feeToUse = 500000 * SATOSHI;

    tx.vin[0].prevout = COutPoint(freeTxId, 0);
    tx.vout[0].nValue =
        int64_t(5000000000LL - 10000 - 500000) * SATOSHI - feeToUse;
    TxId highFeeDecendantTxId = tx.GetId();
    AddUnchecked(entry.Fee(feeToUse).FromTx(tx));
    BOOST_CHECK(!m_node.mempool->isAvalancheFinalizedPreConsensus(
        highFeeDecendantTxId));
    pblocktemplate = AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);

    // Verify that the free tx and its high fee descendant tx didn't get
    // selected.
    for (const auto &txn : pblocktemplate->block.vtx) {
        BOOST_CHECK(txn->GetId() != freeTxId);
        BOOST_CHECK(txn->GetId() != highFeeDecendantTxId);
    }
}

void MinerTestingSetup::TestBasicMining(
    const CChainParams &chainparams, const CScript &scriptPubKey,
    const std::vector<CTransactionRef> &txFirst, int baseheight) {
    CMutableTransaction tx;
    TestMemPoolEntryHelper entry;
    entry.nFee = 11 * SATOSHI;
    entry.nHeight = 11;

    // Just to make sure we can still make simple blocks.
    auto pblocktemplate =
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);
    BOOST_CHECK(pblocktemplate);

    // What the fixture's coinbases claim. Each block issues a little less
    // than the one before, so each coinbase has its own value. The declared
    // fees below must match the real ones, since a coin's expiry follows its
    // transaction's fee.
    const auto coinbase_value = [&](size_t i) {
        return txFirst[i]->vout[0].nValue;
    };
    const Amount BLOCKSUBSIDY = coinbase_value(0);
    // The transactions below carry a 9,000 byte output, and a block holds a
    // transaction only if it pays the fee floor, about 7.4 satoshis a byte.
    // The low fee is above that and above the miner's own minimum: the
    // assembler leaves out a transaction below either, and these cases need
    // theirs in the template.
    const Amount LOWFEE = 50 * CENT;
    const Amount HIGHFEE = COIN;
    const Amount HIGHERFEE = 4 * COIN;

    // block size > limit
    tx.vin.resize(1);
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vout.resize(1);
    tx.vout[0].nValue = BLOCKSUBSIDY;
    tx.vout.emplace_back(Amount::zero(),
                         CScript() << OP_RETURN << std::vector<uint8_t>(9000));
    for (unsigned int i = 0; i < 128; ++i) {
        tx.vout[0].nValue -= LOWFEE;
        const TxId txid = tx.GetId();
        AddUnchecked(entry.Fee(LOWFEE).Time(GetTime()).FromTx(tx));
        tx.vin[0].prevout = COutPoint(txid, 0);
    }

    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Orphan in mempool, template creation fails. Note that finalizing it will
    // finalize the parent, so we skip this test when preconsensus is enabled
    if (!m_preconsensus) {
        AddUnchecked(entry.Fee(LOWFEE).Time(GetTime()).FromTx(tx));
        BOOST_CHECK_EXCEPTION(
            AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey),
            std::runtime_error, HasReason("bad-txns-inputs-missingorspent"));
    }
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Child with higher priority than parent.
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    tx.vin[0].prevout = COutPoint(txFirst[1]->GetId(), 0);
    tx.vout[0].nValue = coinbase_value(1) - HIGHFEE;
    TxId txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    tx.vin[0].prevout = COutPoint(txid, 0);
    tx.vin.resize(2);
    tx.vin[1].scriptSig = (CScript() << OP_TRUE);
    tx.vin[1].prevout = COutPoint(txFirst[0]->GetId(), 0);
    // First txn output + fresh coinbase - new txn fee.
    tx.vout[0].nValue = tx.vout[0].nValue + BLOCKSUBSIDY - HIGHERFEE;
    txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHERFEE).Time(GetTime()).FromTx(tx));
    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Coinbase in mempool, template creation fails.
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint();
    tx.vin[0].scriptSig = CScript() << OP_0 << OP_1;
    tx.vout[0].nValue = Amount::zero();
    txid = tx.GetId();
    // Give it a fee so it'll get mined.
    AddUnchecked(entry.Fee(LOWFEE).Time(GetTime()).FromTx(tx));
    // Should throw bad-tx-coinbase
    BOOST_CHECK_EXCEPTION(
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey),
        std::runtime_error, HasReason("bad-tx-coinbase"));
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Double spend txn pair in mempool, template creation fails.
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    tx.vout[0].nValue = BLOCKSUBSIDY - HIGHFEE;
    tx.vout[0].scriptPubKey = (CScript() << OP_TRUE);
    txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    tx.vout[0].scriptPubKey = (CScript() << OP_2);
    txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    BOOST_CHECK_EXCEPTION(
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey),
        std::runtime_error, HasReason("bad-txns-inputs-missingorspent"));
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Subsidy changing.
    int nHeight = m_node.chainman->ActiveHeight();
    // These made-up blocks have no recorded V2 state, and a block can't be built
    // on a parent with no history frontier. Install one of the right size.
    // The made-up blocks have no time, so their median-time-past falls to
    // zero; a tree's times never decrease, so every leaf of this made-up
    // frontier, the real blocks' included, has time zero and no work.
    lotus::v2::HeaderHistoryFrontier fake_frontier{};
    const auto extend_fake_frontier = [&](const BlockHash &hash) {
        lotus::v2::Hash256 hash_v2{};
        std::memcpy(hash_v2.data(), hash.begin(), 32);
        fake_frontier = lotus::v2::AppendHeaderToFrontier(
                            GetActiveV2ChainId(), fake_frontier, hash_v2,
                            lotus::v2::HistoryWork{}, 0)
                            .value();
    };
    for (int h = 0; h <= nHeight; ++h) {
        extend_fake_frontier(
            m_node.chainman->ActiveChain()[h]->GetBlockHash());
    }
    std::shared_ptr<const lotus::v2::SmtNode> fake_parent_utxo;
    lotus::v2::MonetaryState fake_monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(m_node.chainman->ActiveTip()->GetBlockHash(),
                                          fake_parent_utxo, fake_monetary));
    const auto install_fake_tip_state = [&] {
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
            m_node.chainman->ActiveTip()->GetBlockHash(), {}, fake_monetary,
            fake_frontier, {},
            m_node.chainman->GetParams().GenesisBlock().nBits));
    };
    // Create an actual 209999-long block chain (without valid blocks).
    while (m_node.chainman->ActiveHeight() < 209999) {
        CBlockIndex *prev = m_node.chainman->ActiveTip();
        CBlockIndex *next = new CBlockIndex();
        next->phashBlock = new BlockHash(m_rng.rand256());
        m_node.chainman->ActiveChainstate().CoinsTip().SetBestBlock(
            next->GetBlockHash());
        next->pprev = prev;
        next->nHeight = prev->nHeight + 1;
        next->BuildSkip();
        m_node.chainman->ActiveChain().SetTip(*next);
        if (m_node.chainman->ActiveHeight() < 209999) {
            extend_fake_frontier(next->GetBlockHash());
        }
    }
    install_fake_tip_state();
    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));
    // Extend to a 210000-long block chain.
    extend_fake_frontier(m_node.chainman->ActiveTip()->GetBlockHash());
    while (m_node.chainman->ActiveHeight() < 210000) {
        CBlockIndex *prev = m_node.chainman->ActiveTip();
        CBlockIndex *next = new CBlockIndex();
        next->phashBlock = new BlockHash(m_rng.rand256());
        m_node.chainman->ActiveChainstate().CoinsTip().SetBestBlock(
            next->GetBlockHash());
        next->pprev = prev;
        next->nHeight = prev->nHeight + 1;
        next->BuildSkip();
        m_node.chainman->ActiveChain().SetTip(*next);
    }
    install_fake_tip_state();

    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));

    // An invalid legacy P2SH redeem script must fail template self-validation
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    tx.vout[0].nValue = BLOCKSUBSIDY - LOWFEE;
    CScript script = CScript() << OP_0;
    tx.vout[0].scriptPubKey = GetScriptForDestination(ScriptHash(script));
    txid = tx.GetId();
    AddUnchecked(entry.Fee(LOWFEE).Time(GetTime()).FromTx(tx));
    tx.vin[0].prevout = COutPoint(txid, 0);
    tx.vin[0].scriptSig =
        CScript() << std::vector<uint8_t>(script.begin(), script.end());
    tx.vout[0].nValue -= LOWFEE;
    txid = tx.GetId();
    AddUnchecked(entry.Fee(LOWFEE).Time(GetTime()).FromTx(tx));
    // Should throw blk-bad-inputs
    BOOST_CHECK_EXCEPTION(
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey),
        std::runtime_error,
        HasReason(
            "mandatory-script-verify-flag-failed (Script evaluated without "
            "error but finished with a false/empty top stack element)"));
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Delete the dummy blocks again.
    while (m_node.chainman->ActiveHeight() > nHeight) {
        CBlockIndex *del = m_node.chainman->ActiveTip();
        m_node.chainman->ActiveChain().SetTip(*Assert(del->pprev));
        m_node.chainman->ActiveChainstate().CoinsTip().SetBestBlock(
            del->pprev->GetBlockHash());
        delete del->phashBlock;
        delete del;
    }

    // non-final txs in mempool
    SetMockTime(m_node.chainman->ActiveTip()->GetMedianTimePast() + 1);
    const uint32_t flags{LOCKTIME_VERIFY_SEQUENCE};
    // height map
    std::vector<int> prevheights;

    // Relative height locked.
    tx.nVersion = 2;
    tx.vin.resize(1);
    prevheights.resize(1);
    // Only 1 transaction.
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    // txFirst[0] is the 2nd block
    tx.vin[0].nSequence = m_node.chainman->ActiveHeight() + 1;
    prevheights[0] = baseheight + 1;
    tx.vout.resize(1);
    tx.vout[0].nValue = BLOCKSUBSIDY - HIGHFEE;
    tx.vout[0].scriptPubKey = (CScript() << OP_TRUE);
    tx.vout.emplace_back(Amount::zero(),
                         CScript() << OP_RETURN << std::vector<uint8_t>(80));
    tx.nLockTime = 0;
    txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));

    const Consensus::Params &params = chainparams.GetConsensus();

    {
        // Locktime passes.
        TxValidationState state;
        BOOST_CHECK(ContextualCheckTransactionForCurrentBlock(
            *Assert(m_node.chainman->ActiveTip()), params, CTransaction{tx},
            state));
    }

    // Sequence locks fail.
    BOOST_CHECK(!TestSequenceLocks(CTransaction{tx}));

    // Sequence locks pass on 2nd block.
    BOOST_CHECK(
        SequenceLocks(CTransaction{tx}, flags, prevheights,
                      CreateBlockIndex(m_node.chainman->ActiveHeight() + 2,
                                       m_node.chainman->ActiveTip())));

    // Relative time locked.
    tx.vin[0].prevout = COutPoint(txFirst[1]->GetId(), 0);
    tx.vout[0].nValue = coinbase_value(1) - HIGHFEE;
    // txFirst[1] is the 3rd block.
    tx.vin[0].nSequence =
        CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG |
        (((m_node.chainman->ActiveTip()->GetMedianTimePast() + 1 -
           m_node.chainman->ActiveChain()[1]->GetMedianTimePast()) >>
          CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) +
         1);
    prevheights[0] = baseheight + 2;
    txid = tx.GetId();
    AddUnchecked(entry.Time(GetTime()).FromTx(tx));

    {
        // Locktime passes.
        TxValidationState state;
        BOOST_CHECK(ContextualCheckTransactionForCurrentBlock(
            *Assert(m_node.chainman->ActiveTip()), params, CTransaction{tx},
            state));
    }

    // Sequence locks fail.
    BOOST_CHECK(!TestSequenceLocks(CTransaction{tx}));

    // Sequence locks pass 512 seconds later
    const int SEQUENCE_LOCK_TIME = 512;
    for (int i = 0; i < CBlockIndex::nMedianTimeSpan; ++i) {
        // Trick the MedianTimePast
        m_node.chainman->ActiveTip()
            ->GetAncestor(m_node.chainman->ActiveHeight() - i)
            ->nTime += SEQUENCE_LOCK_TIME;
    }

    BOOST_CHECK(
        SequenceLocks(CTransaction(tx), flags, prevheights,
                      CreateBlockIndex(m_node.chainman->ActiveHeight() + 1,
                                       m_node.chainman->ActiveTip())));

    for (int i = 0; i < CBlockIndex::nMedianTimeSpan; i++) {
        CBlockIndex *ancestor{
            Assert(m_node.chainman->ActiveChain().Tip()->GetAncestor(
                m_node.chainman->ActiveHeight() - i))};
        // Undo tricked MTP.
        ancestor->nTime -= SEQUENCE_LOCK_TIME;
    }

    // Absolute height locked.
    tx.vin[0].prevout = COutPoint(txFirst[2]->GetId(), 0);
    tx.vout[0].nValue = coinbase_value(2) - HIGHFEE;
    tx.vin[0].nSequence = CTxIn::SEQUENCE_FINAL - 1;
    prevheights[0] = baseheight + 3;
    tx.nLockTime = m_node.chainman->ActiveHeight() + 1;
    txid = tx.GetId();
    auto height_locked_entry = entry.Time(GetTime()).FromTx(tx);
    AddUnchecked(height_locked_entry);

    {
        // Locktime fails.
        TxValidationState state;
        BOOST_CHECK(!ContextualCheckTransactionForCurrentBlock(
            *Assert(m_node.chainman->ActiveTip()), params, CTransaction{tx},
            state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-nonfinal");
    }

    // Sequence locks pass.
    BOOST_CHECK(TestSequenceLocks(CTransaction{tx}));

    {
        // Locktime passes on 2nd block.
        TxValidationState state;
        int64_t nMedianTimePast =
            m_node.chainman->ActiveTip()->GetMedianTimePast();
        BOOST_CHECK(ContextualCheckTransaction(
            params, CTransaction{tx}, state,
            m_node.chainman->ActiveHeight() + 2, nMedianTimePast));
    }

    // Absolute time locked.
    tx.vin[0].prevout = COutPoint(txFirst[3]->GetId(), 0);
    tx.vout[0].nValue = coinbase_value(3) - HIGHFEE;
    tx.nLockTime = m_node.chainman->ActiveTip()->GetMedianTimePast();
    prevheights.resize(1);
    prevheights[0] = baseheight + 4;
    txid = tx.GetId();
    auto time_locked_entry = entry.Time(GetTime()).FromTx(tx);
    AddUnchecked(time_locked_entry);

    {
        // Locktime fails.
        TxValidationState state;
        BOOST_CHECK(!ContextualCheckTransactionForCurrentBlock(
            *Assert(m_node.chainman->ActiveTip()), params, CTransaction{tx},
            state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-nonfinal");
    }

    // Sequence locks pass.
    BOOST_CHECK(TestSequenceLocks(CTransaction{tx}));

    {
        // Locktime passes 1 second later.
        TxValidationState state;
        int64_t nMedianTimePast =
            m_node.chainman->ActiveTip()->GetMedianTimePast() + 1;
        BOOST_CHECK(ContextualCheckTransaction(
            params, CTransaction{tx}, state,
            m_node.chainman->ActiveHeight() + 1, nMedianTimePast));
    }

    // mempool-dependent transactions (not added)
    tx.vin[0].prevout = COutPoint(txid, 0);
    prevheights[0] = m_node.chainman->ActiveHeight() + 1;
    tx.nLockTime = 0;
    tx.vin[0].nSequence = 0;

    {
        // Locktime passes.
        TxValidationState state;
        BOOST_CHECK(ContextualCheckTransactionForCurrentBlock(
            *Assert(m_node.chainman->ActiveTip()), params, CTransaction{tx},
            state));
    }

    // Sequence locks pass.
    BOOST_CHECK(TestSequenceLocks(CTransaction{tx}));
    tx.vin[0].nSequence = 1;
    // Sequence locks fail.
    BOOST_CHECK(!TestSequenceLocks(CTransaction{tx}));
    tx.vin[0].nSequence = CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG;
    // Sequence locks pass.
    BOOST_CHECK(TestSequenceLocks(CTransaction{tx}));
    tx.vin[0].nSequence = CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | 1;
    // Sequence locks fail.
    BOOST_CHECK(!TestSequenceLocks(CTransaction{tx}));

    // BIP68 applies from genesis in this development chain. The deliberately
    // unchecked mempool entries must fail template self-validation here.
    BOOST_CHECK_EXCEPTION(
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey),
        std::runtime_error, HasReason("bad-txns-nonfinal"));
    // However if we advance height by 1 and time by SEQUENCE_LOCK_TIME, all of
    // them should be mined.
    for (int i = 0; i < CBlockIndex::nMedianTimeSpan; i++) {
        CBlockIndex *ancestor{
            Assert(m_node.chainman->ActiveChain().Tip()->GetAncestor(
                m_node.chainman->ActiveHeight() - i))};
        // Trick the MedianTimePast.
        ancestor->nTime += SEQUENCE_LOCK_TIME;
    }
    m_node.chainman->ActiveTip()->nHeight++;
    RecordTipHistoryFrontierForItsHeight();
    SetMockTime(m_node.chainman->ActiveTip()->GetMedianTimePast() + 1);

    for (auto &mempool_entry : {height_locked_entry, time_locked_entry}) {
        std::vector<TxId> dummy;
        BOOST_CHECK(m_node.mempool->setAvalancheFinalized(
            mempool_entry, chainparams.GetConsensus(),
            *Assert(m_node.chainman->ActiveTip()),
            m_node.chainman->ActiveChainstate(), dummy));
    }

    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));
    BOOST_CHECK_EQUAL(pblocktemplate->block.vtx.size(), 5UL);
}

void MinerTestingSetup::TestPrioritisedMining(
    const CChainParams &chainparams, const CScript &scriptPubKey,
    const std::vector<CTransactionRef> &txFirst) {
    TestMemPoolEntryHelper entry;

    auto finalizePrioritizedTx =
        [&](const CMutableTransaction &tx, const Amount &fee,
            const Amount &delta) NO_THREAD_SAFETY_ANALYSIS {
            const TxId txid = tx.GetId();
            auto pool_entry = entry.Fee(fee).Time(GetTime()).FromTx(tx);

            m_node.mempool->addUnchecked(pool_entry);
            m_node.mempool->PrioritiseTransaction(txid, delta);

            ChainstateManager &chainman = *Assert(m_node.chainman);
            const CBlockIndex &tip = *Assert(chainman.ActiveTip());

            if (m_preconsensus) {
                std::vector<TxId> dummy;
                m_node.mempool->setAvalancheFinalized(
                    pool_entry, chainparams.GetConsensus(), tip,
                    chainman.ActiveChainstate(), dummy);
            }

            return txid;
        };

    // Every transaction of a block pays the consensus fee floor, and
    // prioritisation does not stand in for it: a transaction with no fee can
    // be in no block. The transactions this test calls free pay the floor
    // and less than the miner's own minimum (m_block_min_fee_rate). Without
    // a prioritisation the assembler leaves them out.
    const Amount FLOORFEE = 2500 * SATOSHI;
    const Amount LOWFEE = 100000 * SATOSHI;
    const Amount MEDIUMFEE = 1000000 * SATOSHI;

    // Test that a tx below min fee but prioritised is included
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint{txFirst[0]->GetId(), 0};
    tx.vin[0].scriptSig = (CScript() << OP_TRUE);
    tx.vout.resize(1);
    const Amount fiveBillion = int64_t(5000000000) * SATOSHI;
    tx.vout.emplace_back(Amount::zero(),
                         CScript() << OP_RETURN << std::vector<uint8_t>(80));
    BOOST_CHECK(m_block_min_fee_rate.GetFee(::GetSerializeSize(tx)) >
                FLOORFEE);
    BOOST_CHECK(m_block_min_fee_rate.GetFee(::GetSerializeSize(tx)) < LOWFEE);
    // Below the miner's minimum.
    tx.vout[0].nValue = fiveBillion;
    const TxId hashFreePrioritisedTx =
        finalizePrioritizedTx(tx, FLOORFEE, 5 * COIN);

    // This tx has a low fee, one the miner's minimum admits.
    tx.vin[0].prevout = COutPoint{txFirst[1]->GetId(), 0};
    tx.vout[0].nValue = fiveBillion - LOWFEE;
    // save this txid for later use
    const TxId hashParentTx =
        finalizePrioritizedTx(tx, LOWFEE, Amount::zero());

    // This tx has a medium fee.
    tx.vin[0].prevout = COutPoint{txFirst[2]->GetId(), 0};
    tx.vout[0].nValue = fiveBillion - MEDIUMFEE;
    const TxId hashMediumFeeTx =
        finalizePrioritizedTx(tx, MEDIUMFEE, -5 * COIN);
    BOOST_CHECK(
        !m_node.mempool->isAvalancheFinalizedPreConsensus(hashMediumFeeTx));

    // This tx is below the miner's minimum, but is prioritised
    tx.vin[0].prevout = COutPoint{hashParentTx, 0};
    tx.vout[0].nValue = fiveBillion - LOWFEE - FLOORFEE;
    const TxId hashPrioritisedChild =
        finalizePrioritizedTx(tx, FLOORFEE, 2 * COIN);

    // Test that transaction selection properly updates ancestor fee
    // calculations as prioritised parents get included in a block. Create a
    // transaction with two prioritised ancestors, each included by itself:
    // FreeParent <- FreeChild <- FreeGrandchild. When FreeParent is added, a
    // modified entry will be created for FreeChild + FreeGrandchild
    // FreeParent's prioritisation should not be included in that entry.
    // When FreeChild is included, FreeChild's prioritisation should also not be
    // included.
    tx.vin[0].prevout = COutPoint{txFirst[3]->GetId(), 0};
    // Below the miner's minimum.
    tx.vout[0].nValue = fiveBillion;
    const TxId hashFreeParent =
        finalizePrioritizedTx(tx, FLOORFEE, 10 * COIN);

    tx.vin[0].prevout = COutPoint{hashFreeParent, 0};
    // Below the miner's minimum.
    tx.vout[0].nValue = fiveBillion - FLOORFEE;
    const TxId hashFreeChild =
        finalizePrioritizedTx(tx, FLOORFEE, 1 * COIN);

    tx.vin[0].prevout = COutPoint{hashFreeChild, 0};
    // Below the miner's minimum.
    tx.vout[0].nValue = fiveBillion - 2 * FLOORFEE;
    const TxId hashFreeGrandchild =
        finalizePrioritizedTx(tx, FLOORFEE, Amount::zero());
    BOOST_CHECK(
        !m_node.mempool->isAvalancheFinalizedPreConsensus(hashFreeGrandchild));

    auto pblocktemplate =
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);
    BOOST_REQUIRE_EQUAL(pblocktemplate->block.vtx.size(), 6U);
    std::vector<TxId> txids = {hashFreeParent, hashFreePrioritisedTx,
                               hashFreeChild, hashParentTx,
                               hashPrioritisedChild};
    std::sort(txids.begin(), txids.end());
    BOOST_CHECK(pblocktemplate->block.vtx[1]->GetId() == txids[0]);
    BOOST_CHECK(pblocktemplate->block.vtx[2]->GetId() == txids[1]);
    BOOST_CHECK(pblocktemplate->block.vtx[3]->GetId() == txids[2]);
    BOOST_CHECK(pblocktemplate->block.vtx[4]->GetId() == txids[3]);
    BOOST_CHECK(pblocktemplate->block.vtx[5]->GetId() == txids[4]);
    for (size_t i = 0; i < pblocktemplate->block.vtx.size(); ++i) {
        // The FreeParent and FreeChild's prioritisations should not impact the
        // child.
        BOOST_CHECK(pblocktemplate->block.vtx[i]->GetId() !=
                    hashFreeGrandchild);
        // De-prioritised transaction should not be included.
        BOOST_CHECK(pblocktemplate->block.vtx[i]->GetId() != hashMediumFeeTx);
    }
}

// NOTE: These tests rely on CreateNewBlock doing its own self-validation!
void MinerTestingSetup::CreateNewBlock_validity() {
    // Note that by default, these tests run with size accounting enabled.
    GlobalConfig config;
    const CChainParams &chainparams = config.GetChainParams();
    const CScript scriptPubKey = (CScript() << OP_TRUE); // Legacy OP_TRUE funding.
    std::unique_ptr<CBlockTemplate> pblocktemplate;

    // Simple block creation, nothing special yet:
    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));

    // Build a spendable chain under the current development consensus rules.
    // Historical mainnet nonces no longer satisfy the 120-second ASERT target.
    int baseheight = 0;
    std::vector<CTransactionRef> txFirst;
    for (int i = 0; i < MINER_FIXTURE_BLOCKS; ++i) {
        pblocktemplate = AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);
        CBlock &block = pblocktemplate->block;
        {
            LOCK(cs_main);
            // The inherited legacy fixture spends these empty scripts with
            // OP_TRUE scriptSig, leaving exactly one stack item.
            CMutableTransaction coinbase(*block.vtx[0]);
            coinbase.vout[0].scriptPubKey = CScript();
            block.vtx[0] = MakeTransactionRef(std::move(coinbase));
            createCoinbaseAndMerkleRoot(&block, m_node.chainman->ActiveTip());
            if (i == 0) {
                baseheight = m_node.chainman->ActiveHeight();
            }
            if (txFirst.size() < 4) {
                txFirst.push_back(block.vtx[0]);
            }
        }
        while (!CheckProofOfWork(block.GetHash(), block.nBits,
                                 chainparams.GetConsensus())) {
            ++block.nNonce;
        }
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(
            CheckBlock(block, state, chainparams.GetConsensus(),
                       BlockValidationOptions(config)),
            state.ToString());
        BOOST_REQUIRE(Assert(m_node.chainman)
                          ->ProcessNewBlock(std::make_shared<const CBlock>(block),
                                            true, true, nullptr));
    }

    LOCK(cs_main);
    LOCK(m_node.mempool->cs);

    // Finalize tip->pprev rather than the tip to avoid transient state:
    // TestBasicMining mutates tip->nHeight, which would break GetAncestor on
    // the finalized index.
    CBlockIndex *finalized = m_node.chainman->ActiveTip()->pprev;
    BOOST_CHECK(m_node.chainman->ActiveChainstate().AvalancheFinalizeBlock(
        finalized, *Assert(m_node.avalanche)));
    avalanche::AvalancheTest::setFinalizationTip(*m_node.avalanche, finalized);

    TestBasicMining(chainparams, scriptPubKey, txFirst, baseheight);

    m_node.chainman->ActiveTip()->nHeight--;
    RecordTipHistoryFrontierForItsHeight();
    SetMockTime(0);
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    TestPackageSelection(chainparams, scriptPubKey, txFirst);

    m_node.chainman->ActiveChain().Tip()->nHeight--;
    RecordTipHistoryFrontierForItsHeight();
    SetMockTime(0);
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    TestPrioritisedMining(chainparams, scriptPubKey, txFirst);
}

BOOST_FIXTURE_TEST_CASE(CreateNewBlock_validity_no_preconsensus,
                        MinerTestingSetupNoCheckpoints) {
    CreateNewBlock_validity();
}
BOOST_FIXTURE_TEST_CASE(CreateNewBlock_validity_preconsensus,
                        PreconsensusMinerTestingSetupNoCheckpoints) {
    CreateNewBlock_validity();
}

static void CheckBlockMaxSize(const Config &config, const CTxMemPool &mempool,
                              Chainstate &active_chainstate, uint64_t size,
                              uint64_t expected) {
    gArgs.ForceSetArg("-blockmaxsize", ToString(size));

    BlockAssembler ba{config, active_chainstate, &mempool};
    BOOST_CHECK_EQUAL(ba.GetMaxGeneratedBlockSize(), expected);
}

BOOST_AUTO_TEST_CASE(BlockAssembler_construction) {
    GlobalConfig config;

    // We are working on a fake chain and need to protect ourselves.
    LOCK(cs_main);

    const CTxMemPool &mempool = *m_node.mempool;
    Chainstate &active_chainstate = m_node.chainman->ActiveChainstate();

    // A fitter starts from the chain's floor and keeps COINBASE_RESERVED_SIZE
    // bytes below it. -blockmaxsize asks for less and never gets more.
    CheckBlockMaxSize(config, mempool, active_chainstate, 0, 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate, 1000, 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate, 1001, 1001);
    CheckBlockMaxSize(config, mempool, active_chainstate, 12345, 12345);
    CheckBlockMaxSize(config, mempool, active_chainstate, ONE_MEGABYTE,
                      ONE_MEGABYTE);

    CheckBlockMaxSize(config, mempool, active_chainstate,
                      DEFAULT_MAX_BLOCK_SIZE - 1001,
                      DEFAULT_MAX_BLOCK_SIZE - 1001);
    CheckBlockMaxSize(config, mempool, active_chainstate,
                      DEFAULT_MAX_BLOCK_SIZE - 1000,
                      DEFAULT_MAX_BLOCK_SIZE - 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate,
                      DEFAULT_MAX_BLOCK_SIZE - 999,
                      DEFAULT_MAX_BLOCK_SIZE - 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate,
                      DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_BLOCK_SIZE - 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate,
                      100 * DEFAULT_MAX_BLOCK_SIZE,
                      DEFAULT_MAX_BLOCK_SIZE - 1000);

    // Without -blockmaxsize a block is built up to the limit.
    {
        gArgs.ClearForcedArg("-blockmaxsize");
        BlockAssembler ba{config, m_node.chainman->ActiveChainstate(),
                          m_node.mempool.get()};
        BOOST_CHECK_EQUAL(ba.GetMaxGeneratedBlockSize(),
                          DEFAULT_MAX_BLOCK_SIZE - 1000);
    }

    // The limit is the one of the block being built.
    {
        node::BlockFitter fitter{config};
        fitter.setBlockSizeLimit(4 * DEFAULT_MAX_BLOCK_SIZE);
        BOOST_CHECK_EQUAL(fitter.getMaxGeneratedBlockSize(),
                          4 * DEFAULT_MAX_BLOCK_SIZE - 1000);
        gArgs.ForceSetArg("-blockmaxsize", "5000000");
        node::BlockFitter small{config};
        small.setBlockSizeLimit(4 * DEFAULT_MAX_BLOCK_SIZE);
        BOOST_CHECK_EQUAL(small.getMaxGeneratedBlockSize(), 5'000'000U);
        gArgs.ClearForcedArg("-blockmaxsize");
    }
}

BOOST_AUTO_TEST_CASE(TestCBlockTemplateEntry) {
    CTransactionRef txRef = MakeTransactionRef();
    CBlockTemplateEntry txEntry(txRef, 1 * SATOSHI, 10);
    BOOST_CHECK_MESSAGE(txEntry.tx == txRef, "Transactions did not match");
    BOOST_CHECK_EQUAL(txEntry.fees, 1 * SATOSHI);
    BOOST_CHECK_EQUAL(txEntry.sigChecks, 10);
}


BOOST_FIXTURE_TEST_CASE(speculative_overlay_does_not_validate_unchecked_scripts, TestChain100Setup) {
    CMutableTransaction bad;
    bad.nVersion = 2;
    bad.vin.emplace_back(COutPoint(m_coinbase_txns[0]->GetId(), 0), CScript() << OP_FALSE);
    bad.vout.emplace_back(m_coinbase_txns[0]->vout[0].nValue - 1000 * SATOSHI,
                          CScript() << OP_TRUE);
    while (::GetSerializeSize(bad) < MIN_TX_SIZE) bad.vout[0].scriptPubKey << OP_NOP;
    const auto unchecked = MakeTransactionRef(bad);
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->SyncMerklixOverlayToTip(m_node.chainman->ActiveTip()->GetBlockHash(),
            101, m_node.chainman->ActiveTip()->GetMedianTimePast());
        m_node.mempool->addUnchecked(TestMemPoolEntryHelper().Fee(1000 * SATOSHI).FromTx(unchecked));
    }
    auto block = CreateBlock({bad}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()),
                             m_node.chainman->ActiveChainstate());
    block.vtx[1] = unchecked; // Compact reconstruction can reuse the exact mempool object.
    m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), true, true, nullptr);
    { LOCK(cs_main);
      const auto *index = m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash());
      BOOST_REQUIRE(index);
      BOOST_CHECK(index->nStatus.isInvalid()); }
    BOOST_CHECK_EQUAL(m_node.chainman->ActiveHeight(), 100);
}

BOOST_FIXTURE_TEST_CASE(native_coinbase_requires_explicit_output_policies,
                        TestChain100Setup) {
    node::BlockAssembler::Options options;
    options.coinbase_version = 7;
    const CScript legacy =
        GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    auto assembler = [&] {
        return node::BlockAssembler(node::BlockFitter(GetConfig()),
                                    m_node.chainman->ActiveChainstate(),
                                    m_node.mempool.get(), options);
    };
    BOOST_CHECK_THROW(assembler().CreateNewBlock(legacy),
                      std::invalid_argument);
    const auto block = assembler().CreateNewBlock(OpTrueOutput(Amount::zero()));
    BOOST_REQUIRE(block);
    BOOST_CHECK(!block->block.vtx[0]->vout[0].IsLegacy());

    CMutableTransaction coinbase = node::CreateCoinbaseShell(
        7, m_node.chainman->ActiveTip()->GetBlockHash(),
        m_node.chainman->ActiveTip()->nHeight + 1);
    coinbase.vout = {OpTrueOutput(10 * SATOSHI)};
    const auto original = coinbase.vout;
    // Covers a legacy miner/staker/treasury payout mixed into a native
    // coinbase.
    BOOST_CHECK_THROW(
        node::SetCoinbaseOutputs(
            coinbase, {OpTrueOutput(5 * SATOSHI), CTxOut(5 * SATOSHI, legacy)}),
        std::invalid_argument);
    BOOST_CHECK(coinbase.vout == original);
    options.coinbase_version = 2;
    const auto old = assembler().CreateNewBlock(legacy);
    BOOST_REQUIRE(old);
    BOOST_CHECK(old->block.vtx[0]->vout[0].IsLegacy());
}

BOOST_FIXTURE_TEST_CASE(template_root_is_checked_from_selected_transactions, TestChain100Setup) {
    node::BlockAssembler::Options options;
    options.test_block_validity = false;
    const auto block_template =
        node::BlockAssembler(node::BlockFitter(GetConfig()),
                             m_node.chainman->ActiveChainstate(),
                             m_node.mempool.get(), options)
            .CreateNewBlock(OpTrueOutput(Amount::zero()));
    BOOST_REQUIRE(block_template);
    BOOST_CHECK(block_template->block.hashMerkleRoot == BlockMerkleRoot(block_template->block));
    BOOST_CHECK(!block_template->block.m_checked_merkle_root);
}

// A coinbase output must be the same after a wire round trip as in the
// miner's memory: legacy inputs spending it are verified against its
// scriptPubKey, so a script known only to the miner splits the miner from
// every peer.
BOOST_FIXTURE_TEST_CASE(coinbase_outputs_survive_wire_round_trip,
                        TestChain100Setup) {
    for (const uint32_t version : {2U, 7U}) {
        node::BlockAssembler::Options options;
        options.test_block_validity = false;
        options.coinbase_version = version;
        const CScript payout =
            GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
        const auto block_template =
            node::BlockAssembler(node::BlockFitter(GetConfig()),
                                 m_node.chainman->ActiveChainstate(),
                                 m_node.mempool.get(), options)
                .CreateNewBlock(version == 7
                                    ? V0LeafOutput(Amount::zero(), payout)
                                    : CTxOut(Amount::zero(), payout));
        BOOST_REQUIRE(block_template);
        const CTransaction &coinbase = *block_template->block.vtx[0];
        BOOST_CHECK_EQUAL(uint32_t(coinbase.nVersion), version);

        DataStream ss{};
        ss << coinbase;
        const CTransaction decoded(deserialize, ss);
        BOOST_CHECK_EQUAL(decoded.GetId(), coinbase.GetId());
        BOOST_CHECK_EQUAL(decoded.GetHash(), coinbase.GetHash());
        BOOST_REQUIRE_EQUAL(decoded.vout.size(), coinbase.vout.size());
        // A legacy coinbase pays the script itself, a V2 coinbase the V0-leaf
        // V2 output over it.
        BOOST_CHECK(CoinbaseOutputPaysScript(coinbase.vout[0], payout));
        BOOST_CHECK_EQUAL(coinbase.vout[0].IsLegacy(), version != 7);
        for (size_t i = 0; i < coinbase.vout.size(); ++i) {
            BOOST_CHECK(decoded.vout[i].scriptPubKey ==
                        coinbase.vout[i].scriptPubKey);
            BOOST_CHECK(decoded.vout[i] == coinbase.vout[i]);
        }
    }
}

// The coinbase version selects the coinbase form: a V2 coinbase commits to
// the parent block and height in its input, a legacy coinbase has a null
// prevout and the BIP34 height in its scriptSig. Both are valid on regtest.
BOOST_FIXTURE_TEST_CASE(coinbase_version_selects_coinbase_form,
                        TestChain100Setup) {
    for (const uint32_t version : {1U, 2U, 7U}) {
        m_coinbase_version = version;
        const CBlock block =
            CreateAndProcessBlock({}, CScript() << OP_TRUE);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                          block.GetHash());
        const CTransaction &coinbase = *block.vtx[0];
        BOOST_CHECK_EQUAL(uint32_t(coinbase.nVersion), version);
        if (version == 7) {
            BOOST_CHECK_EQUAL(coinbase.vin[0].nFlags, 2);
            BOOST_CHECK(coinbase.vin[0].prevout ==
                        COutPoint(TxId(block.hashPrevBlock),
                                  uint32_t(block.nHeight)));
        } else {
            BOOST_CHECK_EQUAL(coinbase.vin[0].nFlags, 0);
            BOOST_CHECK(coinbase.vin[0].prevout.IsNull());
            const CScript height = CScript() << int(block.nHeight);
            BOOST_CHECK(std::equal(height.begin(), height.end(),
                                   coinbase.vin[0].scriptSig.begin()));
        }
    }
}

namespace {
struct TestNetMinerSetup : public TestingSetup {
    TestNetMinerSetup() : TestingSetup(ChainType::TESTNET) {}
};

// Build a block on the tip, then give it a coinbase of the given version with
// the same outputs, and check it.
std::string ValidateWithCoinbaseVersion(node::NodeContext &node,
                                        uint32_t version) {
    std::shared_ptr<CBlock> block =
        PrepareBlock(GetConfig(), node, CScript() << OP_TRUE);
    LOCK(cs_main);
    CBlockIndex *tip = node.chainman->ActiveTip();
    // The same payees: the miner's OP_TRUE and the default treasury slate.
    std::vector<CScript> payees{CScript() << OP_TRUE};
    for (const auto &[script, weight] :
         node.chainman->GetConsensus().defaultTreasuryOutputs) {
        payees.push_back(script);
    }
    std::vector<CTxOut> outputs;
    for (const CTxOut &out : block->vtx[0]->vout) {
        const auto payee =
            std::find_if(payees.begin(), payees.end(), [&](const CScript &s) {
                return CoinbaseOutputPaysScript(out, s);
            });
        BOOST_REQUIRE(payee != payees.end());
        outputs.push_back(version == 7 ? V0LeafOutput(out.nValue, *payee)
                                       : CTxOut(out.nValue, *payee));
    }
    CMutableTransaction coinbase = node::CreateCoinbaseShell(
        version, tip->GetBlockHash(), tip->nHeight + 1);
    node::SetCoinbaseOutputs(coinbase, outputs);
    node::PadCoinbaseToMinSize(coinbase);
    block->vtx[0] = MakeTransactionRef(coinbase);
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    block->hashStateRoot = ComputeV2BlockStateRoot(
        *block, block->hashPrevBlock, block->nHeight,
        uint64_t(tip->GetMedianTimePast()), false);
    block->SetSize(::GetSerializeSize(*block));
    BlockValidationState state;
    const bool ok = TestBlockValidity(
        state, GetConfig().GetChainParams(),
        node.chainman->ActiveChainstate(), *block, tip, GetAdjustedTime,
        BlockValidationOptions(GetConfig()).withCheckPoW(false));
    return ok ? "valid" : state.GetRejectReason();
}
} // namespace

// Off regtest every coinbase after genesis is a V2 coinbase: a legacy one is
// rejected, and the assembler refuses to build one.
BOOST_FIXTURE_TEST_CASE(legacy_coinbase_rejected_off_regtest,
                        TestNetMinerSetup) {
    BOOST_CHECK_EQUAL(ValidateWithCoinbaseVersion(m_node, 7), "valid");
    // A legacy coinbase is a legacy transaction, and no transaction but a
    // version 7 one is valid here.
    BOOST_CHECK_EQUAL(ValidateWithCoinbaseVersion(m_node, 2),
                      "bad-txns-version");
    BOOST_CHECK_EQUAL(ValidateWithCoinbaseVersion(m_node, 1),
                      "bad-txns-version");
    node::BlockAssembler::Options options;
    options.coinbase_version = 2;
    BOOST_CHECK_THROW(PrepareBlock(GetConfig(), m_node, CScript() << OP_TRUE,
                                   options),
                      std::runtime_error);
}

// Version 3 is not a transaction version at all: such a coinbase has no
// serialization (bad-txns-version), so no block can contain it.
BOOST_FIXTURE_TEST_CASE(coinbase_version_other_than_1_2_7_rejected,
                        TestChain100Setup) {
    BOOST_CHECK_EQUAL(ValidateWithCoinbaseVersion(m_node, 2), "valid");
    BOOST_CHECK_EQUAL(ValidateWithCoinbaseVersion(m_node, 7), "valid");
    BOOST_CHECK_EXCEPTION(ValidateWithCoinbaseVersion(m_node, 3),
                          std::ios_base::failure,
                          HasReason("bad-txns-version"));
}

BOOST_FIXTURE_TEST_CASE(finalized_template_after_deferred_remove_readd_matches_own_root, PreconsensusAvalancheTestChain100Setup) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    auto *tip = m_node.chainman->ActiveTip();
    avalanche::AvalancheTest::setFinalizationTip(*m_node.avalanche, tip);
    BOOST_REQUIRE(m_node.avalanche->isPreconsensusActivated(tip));
    TestMemPoolEntryHelper helper;
    std::vector<CTransactionRef> txs;
    pool.SyncMerklixOverlayToTip(tip->GetBlockHash(), tip->nHeight + 1,
                                tip->GetMedianTimePast());
    for (uint32_t i = 0; i < 3; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{uint256{uint8_t(i + 1)}}, 0);
        tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
        while (::GetSerializeSize(tx) < MIN_TX_SIZE) tx.vout[0].scriptPubKey << OP_NOP;
        txs.push_back(MakeTransactionRef(tx));
        pool.addUnchecked(helper.Fee(10'000 * SATOSHI).FromTx(txs.back()));
    }
    (void)pool.GetMerklixOverlay();
    {
        CTxMemPool::ScopedSnapshotDefer defer(pool);
        pool.removeRecursive(*txs[0], MemPoolRemovalReason::MANUAL);
        pool.addUnchecked(helper.Fee(10'000 * SATOSHI).FromTx(txs[0]));
    }
    for (size_t i = 0; i < 2; ++i) {
        std::vector<TxId> finalized;
        BOOST_REQUIRE(pool.setAvalancheFinalized(*pool.mapTx.find(txs[i]->GetId()),
            m_node.chainman->GetConsensus(), *tip,
            m_node.chainman->ActiveChainstate(), finalized));
    }
    node::BlockAssembler::Options options;
    options.add_finalized_txs = true;
    options.test_block_validity = false;
    const auto block_template =
        node::BlockAssembler(node::BlockFitter(config),
                             m_node.chainman->ActiveChainstate(), &pool,
                             options, m_node.avalanche.get())
            .CreateNewBlock(OpTrueOutput(Amount::zero()));
    BOOST_REQUIRE(block_template);
    BOOST_CHECK_EQUAL(block_template->block.vtx.size(), 3U);
    BOOST_CHECK(block_template->block.hashMerkleRoot == BlockMerkleRoot(block_template->block));
}

// A genesis snapshot deliberately has no spendable outputs. Use a non-genesis
// parent so the full builder resolves fees against the same authenticated base.
BOOST_FIXTURE_TEST_CASE(CreateNewBlock_1000tx_MerklixOverlay, TestChain100Setup) {
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear(/*include_finalized_txs=*/true);
    TestMemPoolEntryHelper entry;

    CBlockIndex *tip = m_node.chainman->ActiveTip();
    BOOST_REQUIRE(tip != nullptr);

    // Create a funding transaction with 800 spendable outputs in CoinsTip()
    // and in the tip's V2 block state snapshot.
    CMutableTransaction fundTx;
    fundTx.nVersion = 2;
    fundTx.vin.resize(1);
    fundTx.vin[0].prevout = COutPoint(TxId{FastRandomContext().rand256()}, 0);
    fundTx.vin[0].scriptSig = CScript() << int64_t(1) << OP_TRUE;
    fundTx.vout.resize(800);
    for (size_t i = 0; i < 800; ++i) {
        fundTx.vout[i].nValue = 100000 * SATOSHI;
        fundTx.vout[i].scriptPubKey = CScript() << OP_TRUE;
    }
    CTransactionRef fundRef = MakeTransactionRef(std::move(fundTx));
    AddCoins(m_node.chainman->ActiveChainstate().CoinsTip(), *fundRef, 1);

    CBlock syntheticTipBlock;
    syntheticTipBlock.nHeaderVersion = lotus::v2::kHeaderVersion;
    syntheticTipBlock.nHeight = tip->nHeight;
    syntheticTipBlock.nBits = tip->nBits;
    syntheticTipBlock.SetBlockTime(tip->GetBlockTime());
    CMutableTransaction dummyCb;
    dummyCb.nVersion = 2;
    dummyCb.vin.resize(1);
    dummyCb.vin[0].scriptSig = CScript() << int64_t(tip->nHeight) << OP_0;
    dummyCb.vout.emplace_back(200 * SATOSHI, CScript() << OP_TRUE);
    syntheticTipBlock.vtx.push_back(MakeTransactionRef(std::move(dummyCb)));
    syntheticTipBlock.vtx.push_back(fundRef);
    // This test explicitly installs synthetic funding state. Its synthetic
    // header must commit that state, just like every RecordV2BlockState caller.
    const BlockHash synthetic_parent =
        tip->pprev ? tip->pprev->GetBlockHash() : BlockHash{};
    // The parent's median-time-past is part of the history the block commits.
    const uint64_t synthetic_parent_mtp =
        tip->pprev ? uint64_t(tip->pprev->GetMedianTimePast()) : 0;
    syntheticTipBlock.hashStateRoot = ComputeV2BlockStateRoot(
        syntheticTipBlock, synthetic_parent, uint64_t(tip->nHeight),
        synthetic_parent_mtp, false);
    BOOST_REQUIRE(!syntheticTipBlock.hashStateRoot.IsNull());
    RecordV2BlockState(syntheticTipBlock, tip->GetBlockHash(), synthetic_parent,
                       uint64_t(tip->nHeight), synthetic_parent_mtp);

    const uint64_t nextHeight = uint64_t(tip->nHeight + 1);
    const uint64_t nextMtp = uint64_t(tip->GetMedianTimePast());
    m_node.mempool->ConnectBlockReset(tip->GetBlockHash(), nextHeight, nextMtp);

    // Add 800 root transactions + 200 child transactions = 1,000 mempool txs
    std::vector<CTransactionRef> rootTxs;
    rootTxs.reserve(800);
    for (uint32_t i = 0; i < 800; ++i) {
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(fundRef->GetId(), i);
        tx.vin[0].scriptSig =
            CScript() << int64_t(i + 1) << std::vector<uint8_t>(48, 0x42);
        tx.vout.emplace_back(90000 * SATOSHI, CScript() << OP_TRUE);
        CTransactionRef txRef = MakeTransactionRef(std::move(tx));
        m_node.mempool->addUnchecked(entry.Fee(10000 * SATOSHI).FromTx(txRef));
        rootTxs.push_back(txRef);
    }
    for (uint32_t i = 0; i < 200; ++i) {
        CMutableTransaction child;
        child.nVersion = 2;
        child.vin.resize(1);
        child.vin[0].prevout = COutPoint(rootTxs[i]->GetId(), 0);
        child.vin[0].scriptSig =
            CScript() << int64_t(1000 + i) << std::vector<uint8_t>(48, 0x43);
        child.vout.emplace_back(80000 * SATOSHI, CScript() << OP_TRUE);
        CTransactionRef childRef = MakeTransactionRef(std::move(child));
        m_node.mempool->addUnchecked(entry.Fee(10000 * SATOSHI).FromTx(childRef));
    }

    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 1000U);
    BOOST_REQUIRE_EQUAL(
        m_node.mempool->GetMerklixOverlay().GetSpeculativeOverlay().GetTxCount(),
        1000U);

    BlockFitter::Options fitterOpts;
    fitterOpts.blockMinFeeRate = blockMinFeeRate;
    BlockAssembler::Options asmOpts;
    asmOpts.test_block_validity = false;
    asmOpts.add_finalized_txs = false;

    const auto t0 = SteadyClock::now();
    auto pblocktemplate = BlockAssembler{BlockFitter(fitterOpts),
                                         m_node.chainman->ActiveChainstate(),
                                         m_node.mempool.get(), asmOpts}
                              .CreateNewBlock(OpTrueOutput(Amount::zero()));
    const auto t1 = SteadyClock::now();
    const double create_new_block_ms = Ticks<MillisecondsDouble>(t1 - t0);

    BOOST_REQUIRE(pblocktemplate != nullptr);
    const CBlock &block = pblocktemplate->block;
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 1001U);

    // Verify strict CTOR ordering on block.vtx[1..1000]
    for (size_t i = 2; i < block.vtx.size(); ++i) {
        BOOST_CHECK(block.vtx[i - 1]->GetId() < block.vtx[i]->GetId());
    }

    // Time O(1) overlay root extraction vs O(N log N) from-scratch computation
    const auto &spec =
        m_node.mempool->GetMerklixOverlay().GetSpeculativeOverlay();
    const auto t_ov0 = SteadyClock::now();
    const uint256 ov_merkle =
        ComputeV2TxRootFromSubtreeA(*block.vtx[0], spec.GetSubtreeARoot());
    const uint256 ov_state =
        ComputeV2StateRootFromOverlay(spec, block.nBits);
    const auto t_ov1 = SteadyClock::now();
    const double overlay_roots_ms = Ticks<MillisecondsDouble>(t_ov1 - t_ov0);

    const auto t_full0 = SteadyClock::now();
    const uint256 expected_merkle = BlockMerkleRoot(block);
    const uint256 expected_state = ComputeV2BlockStateRoot(
        block, tip->GetBlockHash(), nextHeight, nextMtp, false);
    const auto t_full1 = SteadyClock::now();
    const double full_roots_ms = Ticks<MillisecondsDouble>(t_full1 - t_full0);

    BOOST_CHECK_EQUAL(block.hashMerkleRoot, expected_merkle);
    BOOST_CHECK_EQUAL(block.hashStateRoot, expected_state);
    BOOST_CHECK_EQUAL(ov_merkle, expected_merkle);
    BOOST_CHECK_EQUAL(ov_state, expected_state);

    BOOST_TEST_MESSAGE(strprintf(
        "1000-tx CreateNewBlock: %.3f ms | O(1) Overlay Roots: %.4f ms vs "
        "From-Scratch Roots: %.3f ms (%.1fx speedup)",
        create_new_block_ms, overlay_roots_ms, full_roots_ms,
        overlay_roots_ms > 0.0 ? (full_roots_ms / overlay_roots_ms) : 0.0));
}

// On mainnet, with no Avalanche winners, the template's coinbase pays the
// miner and a quarter of its claim to the network's default treasury payee.
BOOST_FIXTURE_TEST_CASE(mainnet_template_pays_miner_and_default_treasury,
                        TestingSetup) {
    BOOST_REQUIRE(Params().GetChainType() == ChainType::MAIN);
    const CScript minerScript = CScript() << OP_TRUE;
    Chainstate &chainstate = m_node.chainman->ActiveChainstate();
    const auto tmpl =
        node::BlockAssembler(GetConfig(), chainstate, m_node.mempool.get())
            .CreateNewBlock(V0LeafOutput(Amount::zero(), minerScript));
    BOOST_REQUIRE(tmpl);
    const CTransaction &coinbase = *tmpl->block.vtx[0];
    BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 2U);
    BOOST_CHECK(CoinbaseOutputPaysScript(coinbase.vout[0], minerScript));
    BOOST_CHECK(CoinbaseOutputPaysScript(
        coinbase.vout[1], Params().GetConsensus().defaultPoolFeeScript));
    BOOST_CHECK(coinbase.vout[1].nValue ==
                GetTreasuryRewardsAmount(coinbase.GetValueOut()));
}

// One rule says whether a template is handed out during initial sync, for
// getblocktemplate, getrawunsolvedblock and the pool alike: on a test chain
// it is, elsewhere only once initial sync is over.
BOOST_AUTO_TEST_CASE(template_during_initial_sync) {
    for (const auto &chain : {ChainType::MAIN, ChainType::TESTNET,
                              ChainType::REGTEST}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        BOOST_CHECK(node::MayHandOutBlockTemplate(*params, false));
        BOOST_CHECK_EQUAL(node::MayHandOutBlockTemplate(*params, true),
                          chain != ChainType::MAIN);
    }
}

BOOST_AUTO_TEST_SUITE_END()
