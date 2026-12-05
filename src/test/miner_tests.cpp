// Copyright (c) 2011-2019 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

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
#include <minerfund.h>
#include <node/blockfitter.h>
#include <policy/policy.h>
#include <pow/pow.h>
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

    MinerTestingSetup(const std::vector<const char *> &extra_args = {})
        : AvalancheTestingSetup(ChainType::MAIN, extra_args) {}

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
        : MinerTestingSetup({"-checkpoints=0", "-avalanchepreconsensus=1",
                             "-avalanchepreconsensusmining=1"}) {
        m_preconsensus = true;
    }
};

struct PreconsensusAvalancheTestChain100Setup : public AvalancheTestChain100Setup {
    PreconsensusAvalancheTestChain100Setup()
        : AvalancheTestChain100Setup(
              ChainType::REGTEST,
              {"-avalanchepreconsensus=1", "-avalanchepreconsensusmining=1"}) {}
};

} // namespace miner_tests

BOOST_FIXTURE_TEST_SUITE(miner_tests, MinerTestingSetup)

static CFeeRate blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE_PER_KB);

BlockAssembler MinerTestingSetup::AssemblerForTest(const CChainParams &params) {
    BlockFitter::Options fitter_options;
    fitter_options.blockMinFeeRate = blockMinFeeRate;
    BlockAssembler::Options assembler_options;
    assembler_options.add_finalized_txs = m_preconsensus;
    return BlockAssembler{
        BlockFitter(fitter_options), m_node.chainman->ActiveChainstate(),
        m_node.mempool.get(), assembler_options, m_node.avalanche.get()};
}

constexpr static struct {
    uint8_t extranonce;
    uint32_t nonce;
} blockinfo[] = {
    {3, 0xf3c64e2e},  {2, 0xb42356a},   {3, 0xc78d8376},  {2, 0x4195b888},
    {2, 0x1f5b2b8a},  {2, 0xb6db2e1c},  {10, 0x37ef611b}, {2, 0x8629b812},
    {9, 0x6cf7d84f},  {2, 0x9d01973b},  {4, 0xc473e930},  {8, 0xa13d6600},
    {7, 0x45cdc5a9},  {4, 0x65f87fb7},  {6, 0x99a3055c},  {2, 0x79ce29b},
    {6, 0x7f450317},  {2, 0xa661dc67},  {5, 0xfeb4d19},   {3, 0xc74e421d},
    {2, 0x9ae81d51},  {12, 0xcb34e057}, {4, 0x651e0cd3},  {2, 0x317be70f},
    {2, 0x8e380b30},  {4, 0x8522982f},  {2, 0x18adbf5d},  {2, 0x9ad8554d},
    {2, 0x84f00245},  {4, 0xcaa5d1b7},  {5, 0x7bda0b64},  {2, 0x475dc06f},
    {5, 0xeab34b01},  {3, 0xa1a06ad4},  {7, 0x1c07203c},  {3, 0x4b746623},
    {5, 0x24ed800f},  {2, 0x27933c67},  {7, 0xe2f2aa06},  {2, 0x41adf043},
    {4, 0xd1e9303e},  {2, 0x3a59f2a7},  {2, 0x8b42a9cf},  {4, 0x7f338921},
    {4, 0x653b1e83},  {2, 0x72055b1f},  {5, 0xdab10292},  {3, 0xd5c1a602},
    {5, 0xb106a82},   {6, 0xb87ba034},  {4, 0x5d8a017d},  {5, 0x1ce90172},
    {2, 0xde33c649},  {2, 0x50bc65cc},  {4, 0xfb7a06d},   {2, 0x61ed1a7},
    {2, 0x5c9ff53c},  {3, 0x5103265e},  {2, 0xb5415335},  {4, 0xe269c5ae},
    {2, 0x56a3a752},  {3, 0x1a0ba7e0},  {4, 0x6d9c4226},  {8, 0xa3081e26},
    {2, 0x5c30013e},  {4, 0xf5080bb},   {8, 0xf7369428},  {3, 0x5c4f490a},
    {5, 0x93d3ba78},  {2, 0x2bb9e6fb},  {4, 0x63eea086},  {5, 0xb9aad07c},
    {2, 0xb3e30785},  {3, 0x514ae719},  {2, 0xdca43e8e},  {24, 0x829204b},
    {3, 0x44916514},  {3, 0x3d4b424},   {6, 0xc01ed13d},  {4, 0x9817df48},
    {11, 0xc88a8633}, {2, 0x6ef6e2b7},  {5, 0x647e9e06},  {5, 0x20114026},
    {2, 0xf0db452e},  {2, 0x1458359a},  {2, 0xd0511173},  {2, 0x6d3839e8},
    {5, 0xd74df0b5},  {2, 0x3ee72a1a},  {2, 0x4f40845b},  {2, 0x9da001f},
    {2, 0xa166af17},  {2, 0x5f8f4844},  {3, 0x80979524},  {4, 0x733c3300},
    {4, 0x1fb1f335},  {2, 0x6be73784},  {7, 0x5922441d},  {2, 0x4b22809e},
    {5, 0x26ff3010},  {2, 0x1551a5e3},  {4, 0x32fe9b8d},  {2, 0xe4f3b5fa},
    {7, 0x3e04ca1b},  {2, 0x506507ab},  {3, 0x35daf151},  {2, 0xfb086507},
    {9, 0x6bb071d},   {5, 0x69f7c00f},
};

// In Logos, half of the block subsidy goes to the miner.
const Amount MINERREWARD = SUBSIDY / 2;
const uint64_t MINERREWARD_INT = MINERREWARD / SATOSHI;
const Amount LOWFEE = 10'000 * SATOSHI;
const Amount HIGHFEE = 10 * LOTUS;
const Amount HIGHERFEE = 4 * LOTUS;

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

    // Padding so txs are not undersize
    std::vector<uint8_t> padData(100);

    // Test that a medium fee transaction will be selected before a higher fee
    // transaction when the high-fee tx has a low fee parent.
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vout.resize(2);
    tx.vout[0].nValue = int64_t(MINERREWARD_INT - 1000) * SATOSHI;
    tx.vout[1].nValue = Amount::zero();
    tx.vout[1].scriptPubKey = CScript() << OP_RETURN << padData;
    // This tx has a low fee: 1000 satoshis.
    // Save this txid for later use.
    TxId parentTxId = tx.GetId();
    AddUnchecked(entry.Fee(1000 * SATOSHI).Time(GetTime()).FromTx(tx));

    // This tx has a medium fee: 10000 satoshis.
    tx.vin[0].prevout = COutPoint(txFirst[1]->GetId(), 0);
    tx.vout[0].nValue = int64_t(MINERREWARD_INT - 10000) * SATOSHI;
    TxId mediumFeeTxId = tx.GetId();
    AddUnchecked(entry.Fee(10000 * SATOSHI).Time(GetTime()).FromTx(tx));

    // This tx has a high fee, but depends on the first transaction.
    tx.vin[0].prevout = COutPoint(parentTxId, 0);
    // 50k satoshi fee.
    tx.vout[0].nValue = int64_t(MINERREWARD_INT - 1000 - 50000) * SATOSHI;
    TxId highFeeTxId = tx.GetId();
    AddUnchecked(entry.Fee(50000 * SATOSHI).Time(GetTime()).FromTx(tx));

    std::unique_ptr<CBlockTemplate> pblocktemplate =
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);

    // CTOR is always enforced from genesis in Lotus.
    std::vector<TxId> txids = {mediumFeeTxId, parentTxId, highFeeTxId};
    std::sort(txids.begin(), txids.end());
    BOOST_REQUIRE_EQUAL(pblocktemplate->block.vtx.size(), 4U);
    BOOST_CHECK(pblocktemplate->block.vtx[1]->GetId() == txids[0]);
    BOOST_CHECK(pblocktemplate->block.vtx[2]->GetId() == txids[1]);
    BOOST_CHECK(pblocktemplate->block.vtx[3]->GetId() == txids[2]);

    // Test that a tranactions with ancestor below the block min tx fee doesn't
    // get included
    tx.vin[0].prevout = COutPoint(highFeeTxId, 0);
    // 0 fee.
    tx.vout[0].nValue = int64_t(MINERREWARD_INT - 1000 - 50000) * SATOSHI;
    TxId freeTxId = tx.GetId();
    AddUnchecked(entry.Fee(Amount::zero()).FromTx(tx));
    BOOST_CHECK(!m_node.mempool->isAvalancheFinalizedPreConsensus(freeTxId));

    // Add a child transaction with high fee.
    Amount feeToUse = 50000 * SATOSHI;

    tx.vin[0].prevout = COutPoint(freeTxId, 0);
    tx.vout[0].nValue =
        int64_t(MINERREWARD_INT - 1000 - 50000) * SATOSHI - feeToUse;
    TxId highFeeDecendantTxId = tx.GetId();
    AddUnchecked(entry.Fee(feeToUse).FromTx(tx));
    BOOST_CHECK(!m_node.mempool->isAvalancheFinalizedPreConsensus(
        highFeeDecendantTxId));
    pblocktemplate = AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);

    // Under preconsensus (addFinalizedTxs), the free tx and its high fee
    // descendant tx don't get finalized/selected. Under addTxs (001 nlogn
    // package accumulation), their package fee rate exceeds blockMinFeeRate so
    // they are selected.
    if (m_preconsensus) {
        for (const auto &txn : pblocktemplate->block.vtx) {
            BOOST_CHECK(txn->GetId() != freeTxId);
            BOOST_CHECK(txn->GetId() != highFeeDecendantTxId);
        }
    } else {
        BOOST_CHECK_EQUAL(pblocktemplate->block.vtx.size(), 6U);
    }

    if (m_preconsensus) {
        return;
    }

    // Once a parent is included, charge only the child's remaining resources.
    // Both paid transactions must fit with exactly one byte of spare capacity.
    // The large outputs also make the derived sigcheck budget exceed the
    // coinbase reservation; this test isolates block-size accounting.
    m_node.mempool->clear(/*include_finalized_txs=*/true);
    tx.vout.emplace_back(Amount::zero(),
                         CScript() << OP_RETURN << std::vector<uint8_t>(8000));
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vout[0].nValue = txFirst[0]->vout[0].nValue - 20000 * SATOSHI;
    const auto fittingParent = MakeTransactionRef(tx);
    AddUnchecked(entry.Fee(20000 * SATOSHI).FromTx(tx));
    tx.vin[0].prevout = COutPoint(fittingParent->GetId(), 0);
    tx.vout[0].nValue -= 10000 * SATOSHI;
    const auto fittingChild = MakeTransactionRef(tx);
    AddUnchecked(entry.Fee(10000 * SATOSHI).FromTx(tx));

    BlockFitter::Options fitter_options;
    fitter_options.blockMinFeeRate = blockMinFeeRate;
    fitter_options.nMaxGeneratedBlockSize =
        BlockFitter::COINBASE_RESERVED_SIZE +
        ::GetSerializeSize(*fittingParent) + ::GetSerializeSize(*fittingChild) + 1;
    BlockAssembler::Options assembler_options;
    assembler_options.add_finalized_txs = false;
    auto constrained_assembler = BlockAssembler{
        BlockFitter(fitter_options), m_node.chainman->ActiveChainstate(),
        m_node.mempool.get(), assembler_options, m_node.avalanche.get()};
    pblocktemplate = constrained_assembler.CreateNewBlock(scriptPubKey);
    BOOST_CHECK_EQUAL(pblocktemplate->block.vtx.size(), 3U);
    const auto &selected = pblocktemplate->block.vtx;
    BOOST_CHECK(std::any_of(selected.begin(), selected.end(), [&](const auto &txref) {
        return txref->GetId() == fittingChild->GetId();
    }));

    // The same live-resource rule applies at the sigcheck boundary. Leave one
    // sigcheck spare; the parent must not be charged again for its child.
    m_node.mempool->clear(/*include_finalized_txs=*/true);
    AddUnchecked(entry.Fee(20000 * SATOSHI).SigChecks(1).FromTx(fittingParent));
    const auto childSigChecks =
        GetMaxBlockSigChecksCount(fitter_options.nMaxGeneratedBlockSize) -
        BlockFitter::COINBASE_RESERVED_SIGCHECKS - 2;
    AddUnchecked(entry.Fee(10000 * SATOSHI)
                     .SigChecks(childSigChecks)
                     .FromTx(fittingChild));
    auto sigcheck_assembler = BlockAssembler{
        BlockFitter(fitter_options), m_node.chainman->ActiveChainstate(),
        m_node.mempool.get(), assembler_options, m_node.avalanche.get()};
    BOOST_CHECK_EQUAL(sigcheck_assembler.CreateNewBlock(scriptPubKey)
                          ->block.vtx.size(),
                      3U);

    // A layered diamond has exponentially many ancestry paths but only a
    // linear number of direct edges. Multiple inputs spending one parent
    // must also release the child exactly once, not leave it blocked.
    m_node.mempool->clear(/*include_finalized_txs=*/true);
    auto addSplit = [&](const std::vector<COutPoint> &inputs, Amount value,
                        Amount fee = 10000 * SATOSHI, size_t padding = 100) NO_THREAD_SAFETY_ANALYSIS {
        CMutableTransaction split;
        for (const auto &prevout : inputs) {
            CTxIn input;
            input.prevout = prevout;
            input.scriptSig = CScript() << OP_1;
            split.vin.push_back(input);
        }
        const int64_t available = (value - fee) / SATOSHI;
        split.vout.emplace_back((available / 2) * SATOSHI, CScript() << OP_TRUE);
        split.vout.emplace_back((available - available / 2) * SATOSHI,
                                CScript() << OP_TRUE);
        split.vout.emplace_back(Amount::zero(),
                                CScript() << OP_RETURN << std::vector<uint8_t>(padding));
        const auto result = MakeTransactionRef(split);
        AddUnchecked(entry.Fee(fee).SigChecks(0).FromTx(result));
        return result;
    };
    const auto root = addSplit({COutPoint(txFirst[0]->GetId(), 0)},
                               txFirst[0]->vout[0].nValue);
    auto left = addSplit({COutPoint(root->GetId(), 0)}, root->vout[0].nValue);
    auto right = addSplit({COutPoint(root->GetId(), 1)}, root->vout[1].nValue);
    for (int layer = 0; layer < 10; ++layer) {
        const auto nextLeft = addSplit(
            {COutPoint(left->GetId(), 0), COutPoint(right->GetId(), 0)},
            left->vout[0].nValue + right->vout[0].nValue);
        const auto nextRight = addSplit(
            {COutPoint(left->GetId(), 1), COutPoint(right->GetId(), 1)},
            left->vout[1].nValue + right->vout[1].nValue);
        left = nextLeft;
        right = nextRight;
    }
    const auto repeatedParent = addSplit(
        {COutPoint(left->GetId(), 0), COutPoint(left->GetId(), 1)},
        left->vout[0].nValue + left->vout[1].nValue);
    const auto diamond = AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);
    BOOST_CHECK_EQUAL(diamond->block.vtx.size(), 25U);
    BOOST_CHECK(std::any_of(diamond->block.vtx.begin(), diamond->block.vtx.end(),
                           [&](const auto &txref) {
                               return txref->GetId() == repeatedParent->GetId();
                           }));

    // Newly ready siblings compete by their own modified fee rate, not by
    // the parent's child-container iteration order. Only one child fits.
    m_node.mempool->clear(/*include_finalized_txs=*/true);
    const auto siblingParent = addSplit({COutPoint(txFirst[0]->GetId(), 0)},
                                        txFirst[0]->vout[0].nValue, 20000 * SATOSHI, 8000);
    const auto lowerFee = addSplit({COutPoint(siblingParent->GetId(), 0)},
                                   siblingParent->vout[0].nValue, 30000 * SATOSHI, 8000);
    const auto higherFee = addSplit({COutPoint(siblingParent->GetId(), 1)},
                                    siblingParent->vout[1].nValue, 50000 * SATOSHI, 8000);
    fitter_options.nMaxGeneratedBlockSize =
        BlockFitter::COINBASE_RESERVED_SIZE +
        ::GetSerializeSize(*siblingParent) + ::GetSerializeSize(*higherFee) + 1;
    auto sibling_assembler = BlockAssembler{
        BlockFitter(fitter_options), m_node.chainman->ActiveChainstate(),
        m_node.mempool.get(), assembler_options, m_node.avalanche.get()};
    const auto siblings = sibling_assembler.CreateNewBlock(scriptPubKey);
    BOOST_CHECK_EQUAL(siblings->block.vtx.size(), 3U);
    BOOST_CHECK(std::any_of(siblings->block.vtx.begin(), siblings->block.vtx.end(),
                           [&](const auto &txref) {
                               return txref->GetId() == higherFee->GetId();
                           }));
    BOOST_CHECK(std::none_of(siblings->block.vtx.begin(), siblings->block.vtx.end(),
                            [&](const auto &txref) {
                                return txref->GetId() == lowerFee->GetId();
                            }));

    // A high-fee child must not bypass a nonfinal parent.
    m_node.mempool->clear(/*include_finalized_txs=*/true);
    CMutableTransaction lockedParent(*siblingParent);
    lockedParent.nLockTime = m_node.chainman->ActiveTip()->nHeight + 1;
    lockedParent.vin[0].nSequence = 0;
    const auto locked = MakeTransactionRef(lockedParent);
    AddUnchecked(entry.Fee(20000 * SATOSHI).SigChecks(0).FromTx(locked));
    addSplit({COutPoint(locked->GetId(), 0)}, locked->vout[0].nValue,
             50000 * SATOSHI, 8000);
    BOOST_CHECK_EQUAL(AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey)
                          ->block.vtx.size(),
                      1U);
}

static void TestCoinbaseMessageEB(uint64_t eb, std::string cbmsg,
                                  const CTxMemPool &mempool,
                                  const ChainstateManager &chainman) {
    GlobalConfig config;
    config.SetMaxBlockSize(eb);

    CScript scriptPubKey =
        CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909"
                              "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112"
                              "de5c384df7ba0b8d578a4c702b6bf11d5f")
                  << OP_CHECKSIG;

    std::unique_ptr<CBlockTemplate> pblocktemplate =
        BlockAssembler{config, chainman.ActiveChainstate(), &mempool}
            .CreateNewBlock(scriptPubKey);

    CBlock *pblock = &pblocktemplate->block;

    CBlockIndex *active_chain_tip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    createCoinbaseAndMerkleRoot(pblock, active_chain_tip,
                                config.GetMaxBlockSize());

    unsigned int nHeight = active_chain_tip->nHeight + 1;
    std::vector<uint8_t> vec(cbmsg.begin(), cbmsg.end());
    BOOST_CHECK(pblock->vtx[0]->vin[0].scriptSig ==
                (CScript() << COINBASE_PREFIX
                           << nHeight
                           << vec));
}

// Coinbase scriptSig has to contains the correct EB value
// converted to MB, rounded down to the first decimal
BOOST_AUTO_TEST_CASE(CheckCoinbase_EB) {
    TestCoinbaseMessageEB(1000001, "/EB1.0/", *m_node.mempool,
                          *m_node.chainman);
    TestCoinbaseMessageEB(2000000, "/EB2.0/", *m_node.mempool,
                          *m_node.chainman);
    TestCoinbaseMessageEB(8000000, "/EB8.0/", *m_node.mempool,
                          *m_node.chainman);
    TestCoinbaseMessageEB(8320000, "/EB8.3/", *m_node.mempool,
                          *m_node.chainman);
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

    // block size > limit
    tx.vin.resize(1);
    tx.vin[0].scriptSig = CScript();
    tx.vin[0].scriptSig << OP_1;
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);

    tx.vout.resize(1);
    tx.vout[0].nValue = MINERREWARD;
    // 18 * (520char + DROP) + OP_1 = 9433 bytes
    std::vector<uint8_t> vchData(520);
    for (unsigned int i = 0; i < 18; ++i) {
        tx.vout[0].scriptPubKey << vchData << OP_DROP;
    }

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
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vin[0].prevout = COutPoint(txFirst[1]->GetId(), 0);
    tx.vout[0].nValue = MINERREWARD - HIGHFEE;
    TxId txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    tx.vin[0].prevout = COutPoint(txid, 0);
    tx.vin.resize(2);
    tx.vin[1].scriptSig = CScript() << OP_1;
    tx.vin[1].prevout = COutPoint(txFirst[0]->GetId(), 0);
    // First txn output + fresh coinbase - new txn fee.
    tx.vout[0].nValue = tx.vout[0].nValue + MINERREWARD - HIGHERFEE;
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
    std::vector<uint8_t> padData(100);
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vout.resize(2);
    tx.vout[0].nValue = MINERREWARD - HIGHFEE;
    tx.vout[0].scriptPubKey = CScript() << OP_1;
    tx.vout[1].nValue = Amount::zero();
    tx.vout[1].scriptPubKey = CScript() << OP_RETURN << padData;
    txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    tx.vout[0].scriptPubKey = CScript() << OP_2;
    txid = tx.GetId();
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    BOOST_CHECK_EXCEPTION(
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey),
        std::runtime_error, HasReason("bad-txns-inputs-missingorspent"));
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    // Subsidy changing.
    int nHeight = m_node.chainman->ActiveHeight();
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
    }
    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));
    // Extend to a 210000-long block chain.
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

    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));

    // Invalid p2sh txn in mempool, template creation fails
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vout[0].nValue = MINERREWARD - LOWFEE;
    CScript script = CScript() << OP_0;
    tx.vout[0].scriptPubKey = GetScriptForDestination(ScriptHash(script));
    txid = tx.GetId();
    AddUnchecked(entry.Fee(LOWFEE).Time(GetTime()).FromTx(tx));
    tx.vin[0].prevout = COutPoint(txid, 0);
    tx.vin[0].scriptSig = CScript()
                          << std::vector<uint8_t>(script.begin(), script.end());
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
    const uint32_t flags{0};
    // height map
    std::vector<int> prevheights;

    // Relative height locked.
    tx.nVersion = 2;
    tx.vin.resize(1);
    prevheights.resize(1);
    // Only 1 transaction.
    tx.vin[0].prevout = COutPoint(txFirst[0]->GetId(), 0);
    tx.vin[0].scriptSig = CScript() << OP_1;
    // TODO: These tests seem to be broken regarding MTP, enforcing BIP68 from
    // genesis makes relative locktime fail when creating a block.
    // Now, we just make the tx sequence BIP68 compliant before adding it to
    // the mempool and rely only on TestSequenceLocks for now.
    // This test is a mess, we're using tx to both do tests on the tx itself
    // and for adding txs to the mempool.
    tx.vin[0].nSequence = m_node.chainman->ActiveHeight() - 1;
    prevheights[0] = baseheight + 1;
    tx.vout[0].nValue = MINERREWARD - HIGHFEE;
    tx.vout[0].scriptPubKey = CScript() << OP_1;
    tx.nLockTime = 0;
    AddUnchecked(entry.Fee(HIGHFEE).Time(GetTime()).FromTx(tx));
    // txFirst[0] is the 2nd block
    tx.vin[0].nSequence = m_node.chainman->ActiveHeight() + 1;
    txid = tx.GetId();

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
    // TODO: These tests seem to be broken, enforcing BIP68 from genesis
    // makes relative locktime fail when creating a block.
    // We only rely on TestSequenceLocks for now.
    tx.vin[0].nSequence = 0;
    prevheights[0] = baseheight + 2;
    AddUnchecked(entry.Time(GetTime()).FromTx(tx));
    // txFirst[1] is the 3rd block.
    tx.vin[0].nSequence =
        CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG |
        (((m_node.chainman->ActiveTip()->GetMedianTimePast() + 1 -
           m_node.chainman->ActiveChain()[1]->GetMedianTimePast()) >>
          CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) +
         1);
    txid = tx.GetId();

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

    pblocktemplate = AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);
    BOOST_CHECK(pblocktemplate);

    // None of the of the absolute height/time locked tx should have made it
    // into the template because we still check IsFinalTx in CreateNewBlock, but
    // relative locked txs will if inconsistently added to g_mempool. For now
    // these will still generate a valid template until BIP68 soft fork.
    BOOST_CHECK_EQUAL(pblocktemplate->block.vtx.size(), 3UL);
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

    // Padding so txs are not undersize
    std::vector<uint8_t> padData(100);

    // Test that a tx below min fee but prioritised is included
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint{txFirst[0]->GetId(), 0};
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vout.resize(2);
    const int64_t fiveBillion = MINERREWARD_INT;
    // 0 fee
    tx.vout[0].nValue = fiveBillion * SATOSHI;
    tx.vout[1].nValue = Amount::zero();
    tx.vout[1].scriptPubKey = CScript() << OP_RETURN << padData;
    const TxId hashFreePrioritisedTx =
        finalizePrioritizedTx(tx, Amount::zero(), 5 * COIN);

    // This tx has a low fee: 1000 satoshis
    tx.vin[0].prevout = COutPoint{txFirst[1]->GetId(), 0};
    tx.vout[0].nValue = (fiveBillion - 1000) * SATOSHI;
    // save this txid for later use
    const TxId hashParentTx =
        finalizePrioritizedTx(tx, 1000 * SATOSHI, Amount::zero());

    // This tx has a medium fee: 10000 satoshis
    tx.vin[0].prevout = COutPoint{txFirst[2]->GetId(), 0};
    tx.vout[0].nValue = (fiveBillion - 10000) * SATOSHI;
    const TxId hashMediumFeeTx =
        finalizePrioritizedTx(tx, 10000 * SATOSHI, -5 * COIN);
    BOOST_CHECK(
        !m_node.mempool->isAvalancheFinalizedPreConsensus(hashMediumFeeTx));

    // This tx also has a low fee, but is prioritised
    tx.vin[0].prevout = COutPoint{hashParentTx, 0};
    // 1000 satoshi fee
    tx.vout[0].nValue = (fiveBillion - 1000 - 1000) * SATOSHI;
    const TxId hashPrioritisedChild =
        finalizePrioritizedTx(tx, 1000 * SATOSHI, 2 * COIN);

    // Test that transaction selection properly updates ancestor fee
    // calculations as prioritised parents get included in a block. Create a
    // transaction with two prioritised ancestors, each included by itself:
    // FreeParent <- FreeChild <- FreeGrandchild. When FreeParent is added, a
    // modified entry will be created for FreeChild + FreeGrandchild
    // FreeParent's prioritisation should not be included in that entry.
    // When FreeChild is included, FreeChild's prioritisation should also not be
    // included.
    tx.vin[0].prevout = COutPoint{txFirst[3]->GetId(), 0};
    // 0 fee
    tx.vout[0].nValue = fiveBillion * SATOSHI;
    const TxId hashFreeParent =
        finalizePrioritizedTx(tx, Amount::zero(), 10 * COIN);

    tx.vin[0].prevout = COutPoint{hashFreeParent, 0};
    // 0 fee
    tx.vout[0].nValue = fiveBillion * SATOSHI;
    const TxId hashFreeChild =
        finalizePrioritizedTx(tx, Amount::zero(), 1 * COIN);

    tx.vin[0].prevout = COutPoint{hashFreeChild, 0};
    // 0 fee
    tx.vout[0].nValue = fiveBillion * SATOSHI;
    const TxId hashFreeGrandchild =
        finalizePrioritizedTx(tx, Amount::zero(), Amount::zero());
    BOOST_CHECK(
        !m_node.mempool->isAvalancheFinalizedPreConsensus(hashFreeGrandchild));

    auto pblocktemplate =
        AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey);
    std::vector<TxId> txids = {hashFreeParent, hashFreePrioritisedTx,
                               hashFreeChild, hashParentTx,
                               hashPrioritisedChild};
    if (!m_preconsensus) {
        txids.push_back(hashFreeGrandchild);
    }
    BOOST_REQUIRE_EQUAL(pblocktemplate->block.vtx.size(), txids.size() + 1);
    std::sort(txids.begin(), txids.end());
    for (size_t i = 0; i < txids.size(); ++i) {
        BOOST_CHECK(pblocktemplate->block.vtx[i + 1]->GetId() == txids[i]);
    }
    for (size_t i = 0; i < pblocktemplate->block.vtx.size(); ++i) {
        if (m_preconsensus) {
            // The FreeParent and FreeChild's prioritisations should not impact
            // the child under preconsensus finalization.
            BOOST_CHECK(pblocktemplate->block.vtx[i]->GetId() !=
                        hashFreeGrandchild);
        }
        // De-prioritised transaction should not be included.
        BOOST_CHECK(pblocktemplate->block.vtx[i]->GetId() != hashMediumFeeTx);
    }
}

// NOTE: These tests rely on CreateNewBlock doing its own self-validation!
void MinerTestingSetup::CreateNewBlock_validity() {
    // Note that by default, these tests run with size accounting enabled.
    GlobalConfig config;
    const CChainParams &chainparams = config.GetChainParams();
    CScript scriptPubKey =
        CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909"
                              "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112"
                              "de5c384df7ba0b8d578a4c702b6bf11d5f")
                  << OP_CHECKSIG;
    std::unique_ptr<CBlockTemplate> pblocktemplate;

    // Simple block creation, nothing special yet:
    BOOST_CHECK(pblocktemplate =
                    AssemblerForTest(chainparams).CreateNewBlock(scriptPubKey));

    // We can't make transactions until we have inputs.
    // Therefore, load 110 blocks :)
    static_assert(std::size(blockinfo) == 110,
                  "Should have 110 blocks to import");
    int baseheight = 0;
    std::vector<CTransactionRef> txFirst;
    for (const auto &bi : blockinfo) {
        // pointer for convenience
        CBlock *pblock = &pblocktemplate->block;
        {
            LOCK(cs_main);
            pblock->nVersion = 1;
            pblock->nTime =
                m_node.chainman->ActiveTip()->GetMedianTimePast() + 1;
            CMutableTransaction txCoinbase(*pblock->vtx[0]);
            txCoinbase.nVersion = 1;
            int nHeight = m_node.chainman->ActiveHeight() + 1;
            // Make sure coinbase is BIP34 compliant
            txCoinbase.vin[0].scriptSig = CScript() << COINBASE_PREFIX
                                                    << nHeight
                                                    << OP_0;
            txCoinbase.vin[0].scriptSig.push_back(bi.extranonce);
            txCoinbase.vin[0].scriptSig.resize(100);
            txCoinbase.vout[0].scriptPubKey = CScript();
            pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
            if (txFirst.size() == 0) {
                baseheight = m_node.chainman->ActiveHeight();
            }
            if (txFirst.size() < 4) {
                txFirst.push_back(pblock->vtx[0]);
            }
            pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
            pblock->nBits = GetNextWorkRequired(
                m_node.chainman->ActiveTip(), pblock, chainparams);
            pblock->nNonce = bi.nonce;
        }
        std::shared_ptr<const CBlock> shared_pblock =
            std::make_shared<const CBlock>(*pblock);
        BOOST_CHECK(Assert(m_node.chainman)
                        ->ProcessNewBlock(shared_pblock, true, true, nullptr));
        pblock->hashPrevBlock = pblock->GetHash();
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
    SetMockTime(0);
    m_node.mempool->clear(/*include_finalized_txs=*/true);

    TestPackageSelection(chainparams, scriptPubKey, txFirst);

    m_node.chainman->ActiveChain().Tip()->nHeight--;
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

    // Test around historical 1MB (plus one byte because that's mandatory)
    config.SetMaxBlockSize(ONE_MEGABYTE + 1);
    CheckBlockMaxSize(config, mempool, active_chainstate, 0, 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate, 1000, 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate, 1001, 1001);
    CheckBlockMaxSize(config, mempool, active_chainstate, 12345, 12345);

    CheckBlockMaxSize(config, mempool, active_chainstate, ONE_MEGABYTE - 1001,
                      ONE_MEGABYTE - 1001);
    CheckBlockMaxSize(config, mempool, active_chainstate, ONE_MEGABYTE - 1000,
                      ONE_MEGABYTE - 1000);
    CheckBlockMaxSize(config, mempool, active_chainstate, ONE_MEGABYTE - 999,
                      ONE_MEGABYTE - 999);
    CheckBlockMaxSize(config, mempool, active_chainstate, ONE_MEGABYTE,
                      ONE_MEGABYTE - 999);

    // Test around default cap
    config.SetMaxBlockSize(DEFAULT_MAX_BLOCK_SIZE);

    // Now we can use the default max block size.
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

    // If the parameter is not specified, we use
    // DEFAULT_MAX_GENERATED_BLOCK_SIZE
    {
        gArgs.ClearForcedArg("-blockmaxsize");
        BlockAssembler ba{config, m_node.chainman->ActiveChainstate(),
                          m_node.mempool.get()};
        BOOST_CHECK_EQUAL(ba.GetMaxGeneratedBlockSize(),
                          DEFAULT_MAX_GENERATED_BLOCK_SIZE);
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
    // A Lotus coinbase pays out in output 1.
    bad.vin.emplace_back(COutPoint(m_coinbase_txns[0]->GetId(), 1), CScript() << OP_FALSE);
    bad.vout.emplace_back(m_coinbase_txns[0]->vout[1].nValue - 1000 * SATOSHI,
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

BOOST_FIXTURE_TEST_CASE(template_root_is_checked_from_selected_transactions, TestChain100Setup) {
    node::BlockAssembler::Options options;
    options.test_block_validity = false;
    const auto block_template = node::BlockAssembler(
        node::BlockFitter(GetConfig()), m_node.chainman->ActiveChainstate(),
        m_node.mempool.get(), options).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block_template);
    BOOST_CHECK(block_template->block.hashMerkleRoot == BlockMerkleRoot(block_template->block));
    BOOST_CHECK(!block_template->block.m_checked_merkle_root);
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
        pool.addUnchecked(helper.Fee(1000 * SATOSHI).FromTx(txs.back()));
    }
    (void)pool.GetMerklixOverlay();
    {
        CTxMemPool::ScopedSnapshotDefer defer(pool);
        pool.removeRecursive(*txs[0], MemPoolRemovalReason::MANUAL);
        pool.addUnchecked(helper.Fee(1000 * SATOSHI).FromTx(txs[0]));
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
    const auto block_template = node::BlockAssembler(
        node::BlockFitter(config), m_node.chainman->ActiveChainstate(),
        &pool, options, m_node.avalanche.get()).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block_template);
    BOOST_CHECK_EQUAL(block_template->block.vtx.size(), 3U);
    BOOST_CHECK(block_template->block.hashMerkleRoot == BlockMerkleRoot(block_template->block));
}

BOOST_AUTO_TEST_SUITE_END()
