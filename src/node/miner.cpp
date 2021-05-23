// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2020-2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>

#include <node/metrics.h>

#include <avalanche/avalanche.h>
#include <avalanche/processor.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <config.h>
#include <consensus/activation.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <feerate.h>
#include <logging.h>
#include <logging/values.h>
#include <minerfund.h>
#include <policy/block/stakingrewards.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <pow/pow.h>
#include <primitives/transaction.h>
#include <timedata.h>
#include <util/moneystr.h>
#include <validation.h>

#include <algorithm>
#include <queue>
#include <unordered_set>

namespace node {
int64_t UpdateTime(CBlockHeader *pblock, const CChainParams &chainParams,
                   const CBlockIndex *pindexPrev, int64_t adjustedTime) {
    int64_t nOldTime = pblock->GetBlockTime();
    int64_t nNewTime{
        std::max<int64_t>(pindexPrev->GetMedianTimePast() + 1, adjustedTime)};

    if (nOldTime < nNewTime) {
        pblock->SetBlockTime(nNewTime);
    }

    // Updating time can change work required on testnet:
    if (chainParams.GetConsensus().fPowAllowMinDifficultyBlocks) {
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, chainParams);
    }

    return nNewTime - nOldTime;
}

Amount GetBlockRewardFromFees(Amount nFees) {
    // 50% of fees get burned.
    return nFees / 2;
}

void ApplyArgsManOptions(const ArgsManager &args,
                         BlockAssembler::Options &options) {
    options.fPrintPriority =
        args.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    options.add_finalized_txs = args.GetBoolArg(
        "-avalanchepreconsensusmining", DEFAULT_AVALANCHE_MINING_PRECONSENSUS);
}

static BlockAssembler::Options ConfiguredOptions(const Config &config) {
    BlockAssembler::Options options;
    ApplyArgsManOptions(gArgs, options);
    options.enableMinerFund = config.EnableMinerFund();
    return options;
}

BlockAssembler::BlockAssembler(const BlockFitter &fitter,
                               Chainstate &chainstate,
                               const CTxMemPool *mempool,
                               const Options &options,
                               const avalanche::Processor *avalanche)
    : blockFitter(fitter), chainParams(chainstate.m_chainman.GetParams()),
      m_mempool(mempool), m_chainstate(chainstate), m_avalanche(avalanche),
      fPrintPriority{options.fPrintPriority},
      test_block_validity{options.test_block_validity},
      add_finalized_txs{avalanche && options.add_finalized_txs},
      enableMinerFund{options.enableMinerFund} {}

BlockAssembler::BlockAssembler(const BlockFitter &fitter,
                               Chainstate &chainstate,
                               const CTxMemPool *mempool,
                               const avalanche::Processor *avalanche)
    : BlockAssembler(fitter, chainstate, mempool,
                     ConfiguredOptions(chainstate.m_chainman.GetConfig()),
                     avalanche) {}

BlockAssembler::BlockAssembler(const Config &config, Chainstate &chainstate,
                               const CTxMemPool *mempool,
                               const avalanche::Processor *avalanche,
                               const CBlockIndex *pindexPrev)
    : BlockAssembler(BlockFitter(config), chainstate, mempool,
                     ConfiguredOptions(config), avalanche) {
    if (pindexPrev) {
        nHeight = pindexPrev->nHeight + 1;
        m_lock_time_cutoff = pindexPrev->GetMedianTimePast();
    }
}

std::optional<int64_t> BlockAssembler::m_last_block_num_txs{std::nullopt};
std::optional<int64_t> BlockAssembler::m_last_block_size{std::nullopt};

bool BlockAssembler::addPolicyOverlay(const CTxMemPool &mempool,
                                      const BlockHash &tip) {
    AssertLockHeld(mempool.cs);
    MempoolPolicy &policy{mempool.Policy()};
    auto overlay{policy.TemplateOverlay(tip)};
    if (!overlay) {
        policy.CountTemplate(TemplateOutcome::NO_OVERLAY);
        return false;
    }
    // A set can hold a child without its parent, or may have lost a member.
    // Older overlays are prefixes of this one, so a few attempts cover the
    // usual case of a recent bad batch.
    static constexpr int MAX_OVERLAYS_TRIED{8};
    for (int attempt{0}; overlay && attempt < MAX_OVERLAYS_TRIED;
         overlay = overlay->prev, ++attempt) {
        std::vector<CBlockTemplateEntry> selected;
        selected.reserve(overlay->cumulative_size);
        std::unordered_set<TxId, SaltedTxIdHasher> members;
        members.reserve(overlay->cumulative_size);
        auto fitter = blockFitter;
        bool usable{true};
        for (auto layer{overlay}; layer && usable; layer = layer->prev) {
            for (const CTransactionRef &tx : layer->batch) {
                const auto it = mempool.mapTx.find(tx->GetId());
                // A member may be resident only in the held set, while the
                // live pool still has the conflict it is about to drop.
                if (const HeldEntry *held{mempool.FindHeld(PoolKey::Of(*tx))}) {
                    if (fitter.isBelowBlockMinFeeRate(CFeeRate(
                            held->fee, tx->GetTotalSize())) ||
                        !fitter.testTxFits(tx->GetTotalSize(), held->sig_checks) ||
                        !CheckTx(*tx)) {
                        usable = false;
                        break;
                    }
                    fitter.addTx(tx->GetTotalSize(), held->sig_checks, held->fee);
                    selected.emplace_back(tx, held->fee, held->sig_checks);
                    members.insert(tx->GetId());
                    continue;
                }
                if (it == mempool.mapTx.end() ||
                    (*it)->GetTx().GetHash() != tx->GetHash() ||
                    fitter.isBelowBlockMinFeeRate((*it)->GetModifiedFeeRate()) ||
                    !fitter.testTxFits(tx->GetTotalSize(), (*it)->GetSigChecks()) ||
                    !CheckTx(*tx)) {
                    usable = false;
                    break;
                }
                fitter.addTx(tx->GetTotalSize(), (*it)->GetSigChecks(),
                             (*it)->GetFee());
                selected.emplace_back(tx, (*it)->GetFee(), (*it)->GetSigChecks());
                members.insert(tx->GetId());
            }
        }
        for (const auto &entry : selected) {
            if (!usable) {
                break;
            }
            // Each input spends a member or a coin of the chain. One that
            // spends neither, a parent in a pool outside the overlay or one
            // gone from every pool, leaves this overlay out rather than
            // making every template fail its validity check.
            for (const CTxIn &in : entry.tx->vin) {
                if (!members.count(in.prevout.GetTxId()) &&
                    !m_chainstate.CoinsTip().HaveCoin(in.prevout)) {
                    usable = false;
                    break;
                }
            }
        }
        if (usable) {
            blockFitter = fitter;
            pblocktemplate->entries.insert(pblocktemplate->entries.end(),
                                           selected.begin(), selected.end());
            return true;
        }
    }
    policy.CountTemplate(TemplateOutcome::UNUSABLE);
    return false;
}

std::unique_ptr<CBlockTemplate>
BlockAssembler::CreateNewBlock(const CScript &scriptPubKeyIn) {
    const auto time_start{SteadyClock::now()};

    blockFitter.resetBlock();

    pblocktemplate.reset(new CBlockTemplate());
    if (!pblocktemplate.get()) {
        return nullptr;
    }

    // Pointer for convenience.
    CBlock *const pblock = &pblocktemplate->block;

    // Add dummy coinbase tx as first transaction.  It is updated at the end.
    pblocktemplate->entries.emplace_back(CTransactionRef(), -SATOSHI, -1);

    LOCK(::cs_main);
    CBlockIndex *pindexPrev = m_chainstate.m_chain.Tip();
    assert(pindexPrev != nullptr);
    nHeight = pindexPrev->nHeight + 1;

    const Consensus::Params &consensusParams = chainParams.GetConsensus();

    // Version must always be 1
    pblock->nHeaderVersion = 1;
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainParams.MineBlocksOnDemand()) {
        pblock->nHeaderVersion =
            gArgs.GetIntArg("-blockversion", pblock->nHeaderVersion);
    }

    // Fill in header.
    pblock->hashPrevBlock = pindexPrev->GetBlockHash();
    pblock->SetBlockTime(TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime()));
    UpdateTime(pblock, chainParams, pindexPrev,
               TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime()));
    pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, chainParams);
    pblock->nNonce = 0;
    pblock->nHeight = nHeight;
    if (nHeight % EPOCH_NUM_BLOCKS == 0) { // new epoch started
        pblock->hashEpochBlock = pblock->hashPrevBlock;
    } else {
        pblock->hashEpochBlock = pindexPrev->hashEpochBlock;
    }
    pblock->hashExtendedMetadata = SerializeHash(pblock->vMetadata);
    m_lock_time_cutoff = pindexPrev->GetMedianTimePast();

    bool shouldAddFinalizedTxs =
        m_avalanche && add_finalized_txs &&
        m_avalanche->isPreconsensusActivated(pindexPrev);

    bool use_speculative_overlay = false;
    m_used_policy_overlay = false;

    if (m_mempool) {
        LOCK(m_mempool->cs);
        m_mempool->SyncMerklixOverlayToTip(
            pindexPrev->GetBlockHash(), uint64_t(nHeight),
            uint64_t(pindexPrev->GetMedianTimePast()));
        const auto &spec_overlay =
            m_mempool->GetMerklixOverlay().GetSpeculativeOverlay();
        const bool avoid_policy_inputs{
            m_mempool->Policy().RestrictsOrdinarySelection(pindexPrev->GetBlockHash())};
        m_used_policy_overlay =
            !shouldAddFinalizedTxs && !m_skip_policy_overlay &&
            addPolicyOverlay(*m_mempool, pindexPrev->GetBlockHash());
        if (!m_used_policy_overlay && !avoid_policy_inputs && !shouldAddFinalizedTxs &&
            !fPrintPriority &&
            m_mempool->mapDeltas.empty() && !spec_overlay.HasDoubleSpends() &&
            spec_overlay.GetTxCount() > 0 &&
            spec_overlay.GetTxCount() == m_mempool->size() &&
            blockFitter.testTxFits(m_mempool->GetTotalTxSize(),
                                   spec_overlay.GetTotalSigChecks())) {
            bool all_overlay_txs_eligible = true;
            // Bulk reuse must satisfy the same fee and cumulative resource
            // limits as individual selection, without mutating its counters
            // until every overlay transaction has qualified.
            auto overlay_fitter = blockFitter;
            for (const auto &[_, oentry] : spec_overlay.GetOrderedTxs()) {
                const auto tx = std::static_pointer_cast<const CTransaction>(
                    oentry.tx_ref);
                if (!tx) {
                    all_overlay_txs_eligible = false;
                    break;
                }
                const auto entry = m_mempool->mapTx.find(tx->GetId());
                if (entry == m_mempool->mapTx.end() ||
                    (*entry)->GetFee() != oentry.fee_sats * SATOSHI ||
                    (*entry)->GetSigChecks() != oentry.sigchecks ||
                    overlay_fitter.isBelowBlockMinFeeRate(
                        (*entry)->GetModifiedFeeRate()) ||
                    !overlay_fitter.testTxFits(tx->GetTotalSize(),
                                              oentry.sigchecks) ||
                    !CheckTx(*tx)) {
                    all_overlay_txs_eligible = false;
                    break;
                }
                overlay_fitter.addTx(tx->GetTotalSize(), oentry.sigchecks,
                                    oentry.fee_sats * SATOSHI);
            }
            if (all_overlay_txs_eligible) {
                use_speculative_overlay = true;
                pblocktemplate->entries.reserve(spec_overlay.GetTxCount() + 1);
                for (const auto &[_, oentry] : spec_overlay.GetOrderedTxs()) {
                    auto tx = std::static_pointer_cast<const CTransaction>(
                        oentry.tx_ref);
                    const Amount fee = oentry.fee_sats * SATOSHI;
                    pblocktemplate->entries.emplace_back(tx, fee,
                                                         oentry.sigchecks);
                    blockFitter.addTx(tx->GetTotalSize(), oentry.sigchecks,
                                      fee);
                }
            }
        }
        if (!use_speculative_overlay && !m_used_policy_overlay) {
            if (shouldAddFinalizedTxs) {
                addFinalizedTxs(*m_mempool);
            } else {
                addTxs(*m_mempool, avoid_policy_inputs);
            }
        }
    }

    // Canonical ordering is naturally enforced when using the radix tree or
    // the CTOR-sorted Merklix speculative overlay.
    if (!shouldAddFinalizedTxs && !use_speculative_overlay) {
        // We make sure transaction are canonically ordered.
        std::sort(std::begin(pblocktemplate->entries) + 1,
                  std::end(pblocktemplate->entries),
                  [](const CBlockTemplateEntry &a, const CBlockTemplateEntry &b)
                      -> bool { return a.tx->GetId() < b.tx->GetId(); });
    }

    // Copy all the transactions refs into the block
    pblock->vtx.reserve(pblocktemplate->entries.size());
    for (const CBlockTemplateEntry &entry : pblocktemplate->entries) {
        pblock->vtx.push_back(entry.tx);
    }

    const auto time_1{SteadyClock::now()};
    const Amount amountFeeReward = GetBlockRewardFromFees(blockFitter.nFees);

    m_last_block_num_txs = blockFitter.nBlockTx;
    m_last_block_size = blockFitter.nBlockSize;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout = COutPoint();
    coinbaseTx.vin[0].scriptSig = CScript() << OP_0 << OP_0;
    coinbaseTx.vout.resize(2);
    coinbaseTx.vout[0].scriptPubKey = CScript() << OP_RETURN << COINBASE_PREFIX
                                                << nHeight;
    coinbaseTx.vout[0].nValue = Amount::zero();
    coinbaseTx.vout[1].scriptPubKey = scriptPubKeyIn;
    coinbaseTx.vout[1].nValue =
        amountFeeReward + GetBlockSubsidy(pblock->nBits, consensusParams);

    const Amount blockReward = coinbaseTx.vout[1].nValue;
    const std::vector<CTxOut> requiredOutputs = GetMinerFundRequiredOutputs(
        consensusParams, enableMinerFund, pindexPrev, blockReward);
    for (const CTxOut &requiredOutput : requiredOutputs) {
        coinbaseTx.vout[1].nValue -= requiredOutput.nValue;
        coinbaseTx.vout.push_back(requiredOutput);
    }

    std::vector<CScript> stakingRewardsPayoutScripts;
    if (m_avalanche && IsStakingRewardsActivated(consensusParams, pindexPrev) &&
        m_avalanche->getStakingRewardWinners(pindexPrev->GetBlockHash(),
                                             stakingRewardsPayoutScripts)) {
        const Amount stakingRewards = GetStakingRewardsAmount(blockReward);
        coinbaseTx.vout[1].nValue -= stakingRewards;
        coinbaseTx.vout.emplace_back(stakingRewards,
                                     stakingRewardsPayoutScripts[0]);
    }

    // Make sure the coinbase is big enough.
    uint64_t coinbaseSize = ::GetSerializeSize(coinbaseTx);
    if (coinbaseSize < MIN_TX_SIZE) {
        coinbaseTx.vin[0].scriptSig
            << std::vector<uint8_t>(MIN_TX_SIZE - coinbaseSize - 1);
    }

    pblocktemplate->entries[0].tx = MakeTransactionRef(coinbaseTx);
    pblocktemplate->entries[0].fees = -1 * blockFitter.nFees;
    pblock->vtx[0] = pblocktemplate->entries[0].tx;

    // The Lotus header and its metadata, then the transactions.
    uint64_t nSerializeSize =
        ::GetSerializeSize(pblock->GetBlockHeader()) +
        ::GetSerializeSize(pblock->vMetadata) +
        GetSizeOfCompactSize(pblock->vtx.size()) +
        pblock->vtx[0]->GetTotalSize() +
        (blockFitter.nBlockSize - BlockFitter::COINBASE_RESERVED_SIZE);

    LogInfoEvent(
        BCLog::ALL, "block_template_created",
        "CreateNewBlock(): total size: {bytes} txs: {count} fees: {amount_sats} sigChecks {sig_checks}")
        .Field(BCLog::LogField::Bytes, nSerializeSize)
        .Field(BCLog::LogField::Count, blockFitter.nBlockTx)
        .Field(BCLog::LogField::AmountSats, blockFitter.nFees / SATOSHI)
        .Field(BCLog::LogField::SigChecks, blockFitter.nBlockSigChecks);

    // The selected ordered transaction vector is the only source of this root.
    // An overlay count cannot prove transaction identity or mutation freedom.
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
    // Fill in size
    pblock->SetSize(nSerializeSize);
    pblocktemplate->entries[0].sigChecks = 0;

    BlockValidationState state;
    if (test_block_validity &&
        !TestBlockValidity(
            state, chainParams, m_chainstate, *pblock, pindexPrev,
            GetAdjustedTime,
            BlockValidationOptions(blockFitter.getMaxGeneratedBlockSize())
                .withMinerFund(enableMinerFund)
                .withCheckPoW(false)
                .withCheckMerkleRoot(false))) {
        if (m_used_policy_overlay) {
            // The overlay never decides validity. Mine without it.
            m_mempool->Policy().CountTemplate(TemplateOutcome::INVALID);
            m_used_policy_overlay = false;
            // For this template only: the next may use an overlay again.
            m_skip_policy_overlay = true;
            struct Reset {
                bool &skip;
                ~Reset() { skip = false; }
            } reset{m_skip_policy_overlay};
            return CreateNewBlock(scriptPubKeyIn);
        }
        throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s",
                                           __func__, state.ToString()));
    }
    if (m_used_policy_overlay) {
        m_mempool->Policy().CountTemplate(TemplateOutcome::USED);
    }
    const auto time_2{SteadyClock::now()};
    if (auto *metrics{GetNodeMetrics()}) {
        metrics->block_template_seconds.RecordDuration(time_1 - time_start, 0);
        metrics->block_template_seconds.RecordDuration(time_2 - time_1, 1);
        metrics->block_template_seconds.RecordDuration(time_2 - time_start, 2);
    }

    LogDebug(
        BCLog::BENCH,
        "CreateNewBlock() addTxs: %.2fms, validity: %.2fms (total %.2fms)\n",
        Ticks<MillisecondsDouble>(time_1 - time_start),
        Ticks<MillisecondsDouble>(time_2 - time_1),
        Ticks<MillisecondsDouble>(time_2 - time_start));

    return std::move(pblocktemplate);
}

void BlockAssembler::AddToBlock(const CTxMemPoolEntryRef &entry) {
    pblocktemplate->entries.emplace_back(entry->GetSharedTx(), entry->GetFee(),
                                         entry->GetSigChecks());

    blockFitter.addTx(entry->GetTxSize(), entry->GetSigChecks(),
                      entry->GetFee());

    if (fPrintPriority) {
        LogInfoEvent(BCLog::ALL, "mining_transaction_fee_rate",
                     "fee rate {fee_rate} txid {txid}")
            .Field(BCLog::LogField::FeeRate,
                   CFeeRate(entry->GetModifiedFee(), entry->GetTxSize()))
            .Field(BCLog::LogField::TxId, entry->GetTx().GetId());
    }
}

bool BlockAssembler::CheckTx(const CTransaction &tx) const {
    TxValidationState state;
    return ContextualCheckTransaction(chainParams.GetConsensus(), tx, state,
                                      nHeight, m_lock_time_cutoff);
}

/**
 * Build a dependency snapshot and select the highest-feerate ready transaction.
 * Each transaction is queued at most once and each direct-parent edge is
 * updated once: expected O(n + m + n log n) time and O(n + m) space for n
 * entries and m dependency edges. Hash lookups use the salted transaction ID
 * hasher. This is not an assertion of a speedup over upstream's assembler.
 */
void BlockAssembler::addTxs(const CTxMemPool &mempool, bool avoid_policy_inputs) {
    const MempoolPolicy *policy{avoid_policy_inputs ? &mempool.Policy() : nullptr};
    struct SnapshotEntry {
        CTxMemPoolEntryRef entry;
        size_t missingParents;
        std::vector<size_t> children;
    };
    std::vector<SnapshotEntry> snapshot;
    snapshot.reserve(mempool.mapTx.size());
    std::unordered_map<TxId, size_t, SaltedTxIdHasher> locations;
    locations.reserve(mempool.mapTx.size());
    for (const auto &entry : mempool.mapTx.get<entry_id>()) {
        locations.emplace(entry->GetTx().GetId(), snapshot.size());
        snapshot.push_back({entry, entry->GetMemPoolParentsConst().size(), {}});
    }
    // Parent sets deduplicate multiple inputs spending one parent, and a
    // shared ancestor is represented only by its direct dependency edges.
    for (size_t child = 0; child < snapshot.size(); ++child) {
        for (const auto &parent : snapshot[child].entry->GetMemPoolParentsConst()) {
            const auto position = locations.find(parent.get()->GetTx().GetId());
            assert(position != locations.end());
            snapshot[position->second].children.push_back(child);
        }
    }
    auto lowerPriority = [&snapshot](size_t a, size_t b) {
        return CompareTxMemPoolEntryByModifiedFeeRate{}(snapshot[b].entry,
                                                       snapshot[a].entry);
    };
    std::priority_queue<size_t, std::vector<size_t>, decltype(lowerPriority)>
        ready(lowerPriority);
    for (size_t i = 0; i < snapshot.size(); ++i) {
        if (snapshot[i].missingParents == 0) {
            ready.push(i);
        }
    }

    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t consecutiveFailures = 0;
    while (!ready.empty()) {
        const size_t index = ready.top();
        ready.pop();
        const auto &entry = snapshot[index].entry;
        // An input the policy avoids, such as one a decided rival spends. Its
        // children then never lose their last missing parent, so they stay out
        // as well.
        if (policy && policy->AvoidsInputsOf(entry->GetTx())) {
            continue;
        }
        // Individual modified fees preserve the existing no-CPFP policy:
        // already selected ancestors cannot subsidize a free descendant.
        if (blockFitter.isBelowBlockMinFeeRate(entry->GetModifiedFeeRate())) {
            // All remaining ready entries have no higher fee rate, and their
            // descendants cannot become ready without including them.
            break;
        }
        // Recheck this transaction's actual resources against the live block;
        // ancestors are already included and must not be charged twice.
        if (!blockFitter.testTxFits(entry->GetTxSize(), entry->GetSigChecks())) {
            ++consecutiveFailures;
            if (consecutiveFailures > MAX_CONSECUTIVE_FAILURES &&
                blockFitter.nBlockSize >
                    blockFitter.getMaxGeneratedBlockSize() - 1000) {
                break;
            }
            continue;
        }
        if (!CheckTx(entry->GetTx())) {
            continue;
        }
        consecutiveFailures = 0;
        AddToBlock(entry);
        // Only successful inclusion releases children. A nonfinal, low-fee,
        // or non-fitting ancestor therefore also excludes its descendants.
        for (const size_t child : snapshot[index].children) {
            assert(snapshot[child].missingParents > 0);
            if (--snapshot[child].missingParents == 0) {
                ready.push(child);
            }
        }
    }
}

/**
 * addFinalizedTxs fills the template with the finalized transactons. The radix
 * tree is making sure it's all ready to go and already sorted so there is no
 * check to do anymore.
 */
void BlockAssembler::addFinalizedTxs(const CTxMemPool &mempool) {
    AssertLockHeld(mempool.cs);

    mempool.finalizedTxs.forEachLeaf(
        [this, &mempool](const CTxMemPoolEntryRef &entry) {
            // A tx can be added if it exists in the mempool. Otherwise this
            // means that a block connected but is not yet finalized containing
            // this tx.
            if (mempool.exists(entry->GetTx().GetId())) {
                AddToBlock(entry);
            }
            return true;
        });
}
} // namespace node
