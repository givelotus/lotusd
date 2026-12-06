// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2020-2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>

#include <node/metrics.h>
#include <primitives/v2_outputs.h>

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
#include <policy/block/treasury.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <pow/pow.h>
#include <primitives/transaction.h>
#include <timedata.h>
#include <util/moneystr.h>
#include <validation.h>
#include <versionbits.h>

#include <algorithm>
#include <queue>
#include <stdexcept>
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

void ApplyArgsManOptions(const ArgsManager &args,
                         BlockAssembler::Options &options) {
    options.fPrintPriority =
        args.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    options.add_finalized_txs = args.GetBoolArg(
        "-avalanchepreconsensusmining", DEFAULT_AVALANCHE_MINING_PRECONSENSUS);
    options.coinbase_version = uint32_t(
        args.GetIntArg("-coinbaseversion", DEFAULT_COINBASE_VERSION));
}

CMutableTransaction CreateCoinbaseShell(uint32_t version,
                                        const BlockHash &prev_block,
                                        int nHeight) {
    CMutableTransaction coinbase;
    coinbase.nVersion = version;
    coinbase.vin.resize(1);
    if (version == 7) {
        CTxIn &in = coinbase.vin[0];
        in.prevout =
            COutPoint(TxId(prev_block), static_cast<uint32_t>(nHeight));
        in.nFlags = 2;
    }
    SetCoinbaseScript(coinbase, CScript() << nHeight << OP_0);
    return coinbase;
}

void SetCoinbaseOutputs(CMutableTransaction &coinbase,
                        const std::vector<CTxOut> &outputs) {
    std::vector<CTxOut> canonical;
    canonical.reserve(outputs.size());
    for (const CTxOut &out : outputs) {
        if (coinbase.nVersion == 7) {
            if (out.IsLegacy()) {
                throw std::invalid_argument(
                    "Native coinbase requires explicit native outputs; "
                    "legacy payout configuration is unsupported");
            }
            // Reward splitting changes amounts. Rebuild canonical native wire
            // bytes from the explicit policy, never from a legacy script.
            canonical.push_back(CTxOut::FromV2Output(out.ToV2Output()));
        } else {
            if (!out.IsLegacy()) {
                throw std::invalid_argument(
                    "Legacy coinbase cannot contain a native payout");
            }
            canonical.push_back(out);
        }
    }
    coinbase.vout = std::move(canonical);
}

template <typename Tx> static CScript CoinbaseScriptOf(const Tx &coinbase) {
    const CTxIn &in = coinbase.vin[0];
    if (coinbase.nVersion == 7) {
        return CScript(in.vCoinbaseData.begin(), in.vCoinbaseData.end());
    }
    return in.scriptSig;
}

CScript GetCoinbaseScript(const CTransaction &coinbase) {
    return CoinbaseScriptOf(coinbase);
}

CScript GetCoinbaseScript(const CMutableTransaction &coinbase) {
    return CoinbaseScriptOf(coinbase);
}

void SetCoinbaseScript(CMutableTransaction &coinbase, const CScript &script) {
    CTxIn &in = coinbase.vin.at(0);
    if (coinbase.nVersion == 7) {
        in.fHasCoinbaseData = !script.empty();
        in.vCoinbaseData.assign(script.begin(), script.end());
    } else {
        in.scriptSig = script;
    }
}

void PadCoinbaseToMinSize(CMutableTransaction &coinbase) {
    const uint64_t size = ::GetSerializeSize(coinbase);
    if (size >= MIN_TX_SIZE) {
        return;
    }
    const std::vector<uint8_t> padding(MIN_TX_SIZE - size - 1);
    SetCoinbaseScript(coinbase, GetCoinbaseScript(coinbase) << padding);
}

static BlockAssembler::Options ConfiguredOptions() {
    BlockAssembler::Options options;
    ApplyArgsManOptions(gArgs, options);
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
      coinbase_version{options.coinbase_version} {}

BlockAssembler::BlockAssembler(const BlockFitter &fitter,
                               Chainstate &chainstate,
                               const CTxMemPool *mempool,
                               const avalanche::Processor *avalanche)
    : BlockAssembler(fitter, chainstate, mempool, ConfiguredOptions(),
                     avalanche) {}

BlockAssembler::BlockAssembler(const Config &config, Chainstate &chainstate,
                               const CTxMemPool *mempool,
                               const avalanche::Processor *avalanche,
                               const CBlockIndex *pindexPrev)
    : BlockAssembler(BlockFitter(config), chainstate, mempool, avalanche) {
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
    if (coinbase_version == 7) {
        throw std::invalid_argument(
            "Native coinbase requires an explicit native payout; "
            "legacy script destinations are unsupported");
    }
    return CreateNewBlock(CTxOut(Amount::zero(), scriptPubKeyIn));
}

std::unique_ptr<CBlockTemplate>
BlockAssembler::CreateNewBlock(const CTxOut &payout) {
    if ((coinbase_version == 7) == payout.IsLegacy()) {
        throw std::invalid_argument(
            "Coinbase payout kind does not match its transaction version");
    }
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

    pblock->nHeaderVersion = lotus::v2::kHeaderVersion;
    // -regtest only: allow overriding block.nHeaderVersion with
    // -blockversion=N to test forking scenarios
    if (chainParams.MineBlocksOnDemand()) {
        pblock->nHeaderVersion =
            gArgs.GetIntArg("-blockversion", pblock->nHeaderVersion);
    }

    pblock->hashPrevBlock = pindexPrev->GetBlockHash();
    pblock->SetBlockTime(
        TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime()));
    UpdateTime(pblock, chainParams, pindexPrev,
               TicksSinceEpoch<std::chrono::seconds>(GetAdjustedTime()));
    pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, chainParams);
    pblock->nNonce = 0;
    pblock->nHeight = uint64_t(nHeight);
    pblock->hashStateRoot = pindexPrev->hashStateRoot;
    m_lock_time_cutoff = pindexPrev->GetMedianTimePast();

    bool shouldAddFinalizedTxs =
        m_avalanche && add_finalized_txs &&
        m_avalanche->isPreconsensusActivated(pindexPrev);

    avalanche::MempoolBatchAnnouncement finalized_batch;
    const bool has_finalized_batch =
        m_avalanche &&
        m_avalanche->getFinalizedBatchForBlock(pindexPrev->GetBlockHash(),
                                               finalized_batch);

    bool use_speculative_overlay = false;
    m_used_policy_overlay = false;
    std::optional<lotus::v2::MempoolOverlayLayer> selected_overlay;

    if (m_mempool) {
        LOCK(m_mempool->cs);
        m_mempool->SyncMerklixOverlayToTip(
            pindexPrev->GetBlockHash(), uint64_t(nHeight),
            uint64_t(pindexPrev->GetMedianTimePast()));
        const auto &overlay_mgr = m_mempool->GetMerklixOverlay();
        const auto &spec_overlay = overlay_mgr.GetSpeculativeOverlay();
        const auto &frozen_epochs = overlay_mgr.GetFrozenEpochs();
        const bool avoid_policy_inputs{
            m_mempool->Policy().RestrictsOrdinarySelection(pindexPrev->GetBlockHash())};
        m_used_policy_overlay =
            !shouldAddFinalizedTxs && !m_skip_policy_overlay &&
            addPolicyOverlay(*m_mempool, pindexPrev->GetBlockHash());

        auto try_use_overlay_layer =
            [&](const lotus::v2::MempoolOverlayLayer &layer)
                EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) -> bool {
            if (m_used_policy_overlay || avoid_policy_inputs ||
                layer.GetTxCount() == 0) {
                return false;
            }
            // Bulk reuse must satisfy the same fee and cumulative resource
            // limits as individual selection, without mutating its counters
            // until every overlay transaction has qualified.
            auto overlay_fitter = blockFitter;
            for (const auto &[_, oentry] : layer.GetOrderedTxs()) {
                const auto tx = std::static_pointer_cast<const CTransaction>(
                    oentry.tx_ref);
                if (!tx) {
                    return false;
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
                    return false;
                }
                overlay_fitter.addTx(tx->GetTotalSize(), oentry.sigchecks,
                                    oentry.fee_sats * SATOSHI);
            }
            selected_overlay.emplace(layer);
            use_speculative_overlay = true;
            pblocktemplate->entries.reserve(layer.GetTxCount() + 1);
            for (const auto &[_, oentry] : layer.GetOrderedTxs()) {
                auto tx = std::static_pointer_cast<const CTransaction>(
                    oentry.tx_ref);
                const Amount fee = oentry.fee_sats * SATOSHI;
                pblocktemplate->entries.emplace_back(tx, fee,
                                                     oentry.sigchecks);
                blockFitter.addTx(tx->GetTotalSize(), oentry.sigchecks, fee);
            }
            return true;
        };

        if (has_finalized_batch) {
            lotus::v2::Hash fin_sub_a{};
            std::memcpy(fin_sub_a.data(),
                        finalized_batch.subtree_a_root.begin(), 32);
            for (auto it = frozen_epochs.rbegin(); it != frozen_epochs.rend();
                 ++it) {
                if (it->GetSubtreeARoot() == fin_sub_a &&
                    try_use_overlay_layer(*it)) {
                    break;
                }
            }
            if (!use_speculative_overlay &&
                spec_overlay.GetSubtreeARoot() == fin_sub_a) {
                try_use_overlay_layer(spec_overlay);
            }
        }

        if (!use_speculative_overlay && !shouldAddFinalizedTxs) {
            for (auto it = frozen_epochs.rbegin(); it != frozen_epochs.rend();
                 ++it) {
                if (try_use_overlay_layer(*it)) {
                    break;
                }
            }
        }
        if (!use_speculative_overlay && !m_used_policy_overlay &&
            !avoid_policy_inputs && !shouldAddFinalizedTxs &&
            spec_overlay.GetTxCount() > 0 &&
            spec_overlay.GetTxCount() == m_mempool->size()) {
            try_use_overlay_layer(spec_overlay);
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
        // We make sure transactions are canonically ordered.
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

    m_last_block_num_txs = blockFitter.nBlockTx;
    m_last_block_size = blockFitter.nBlockSize;

    // Create coinbase transaction.
    // On a profile that pays by the committed monetary state this is the
    // bootstrap payment plus the tail of the parent's state.
    const Amount blockSubsidy = GetBlockSubsidy(pindexPrev, consensusParams);
    if (!IsCoinbaseVersion(coinbase_version) ||
        (coinbase_version != 7 && !consensusParams.allowLegacyCoinbase)) {
        throw std::runtime_error(strprintf(
            "%s: coinbase version %u is not allowed on this network",
            __func__, coinbase_version));
    }
    CMutableTransaction coinbaseTx = CreateCoinbaseShell(
        coinbase_version, pindexPrev->GetBlockHash(), nHeight);
    coinbaseTx.vout.resize(1);
    coinbaseTx.vout[0] = payout;
    coinbaseTx.vout[0].nValue = blockFitter.nFees + blockSubsidy;

    const Amount blockReward = coinbaseTx.vout[0].nValue;

    const auto whitelisted = GetMinerFundWhitelist(consensusParams);
    if (!whitelisted.empty()) {
        const Amount fund =
            GetMinerFundAmount(consensusParams, blockReward, pindexPrev);
        coinbaseTx.vout[0].nValue -= fund;
        coinbaseTx.vout.emplace_back(
            fund, GetScriptForDestination(*whitelisted.begin()));
    }

    if (m_avalanche && m_avalanche->isQuorumEstablished()) {
        std::vector<CScript> stakingRewardsPayoutScripts;
        if (IsStakingRewardsActivated(consensusParams, pindexPrev) &&
            m_avalanche->getStakingRewardWinners(pindexPrev->GetBlockHash(),
                                                 stakingRewardsPayoutScripts)) {
            const Amount stakingRewards = GetStakingRewardsAmount(blockSubsidy);
            coinbaseTx.vout[0].nValue -= stakingRewards;
            coinbaseTx.vout.emplace_back(stakingRewards,
                                         stakingRewardsPayoutScripts[0]);
        }

        std::vector<CTxOut> treasuryOutputs;
        if (IsTreasuryActivated(consensusParams, pindexPrev) &&
            m_avalanche->getTreasuryRewardWinner(pindexPrev->GetBlockHash(),
                                                 treasuryOutputs) &&
            !treasuryOutputs.empty()) {
            const Amount treasuryRewards =
                GetTreasuryRewardsAmount(blockSubsidy);
            Amount totalTreasuryOut = Amount::zero();
            for (const auto &out : treasuryOutputs) {
                totalTreasuryOut += out.nValue;
            }
            if (totalTreasuryOut < treasuryRewards) {
                treasuryOutputs[0].nValue +=
                    (treasuryRewards - totalTreasuryOut);
                totalTreasuryOut = treasuryRewards;
            }
            coinbaseTx.vout[0].nValue -= totalTreasuryOut;
            for (const auto &out : treasuryOutputs) {
                coinbaseTx.vout.push_back(out);
            }
        }
    }

    SetCoinbaseOutputs(coinbaseTx, std::vector<CTxOut>(coinbaseTx.vout));

    // Make sure the coinbase is big enough.
    PadCoinbaseToMinSize(coinbaseTx);

    if (V2IssuanceGovernsCoinbase()) {
        // The coinbase may not collect every fee: half of the fees burn, and
        // the block's own byte charge and burn floor come out of the claim.
        // Its size is final here, so the largest valid claim is known. The
        // other outputs keep their amounts and the miner's output takes the
        // rest.
        std::vector<lotus::v2::MonetaryOrdinaryTx> accounting;
        accounting.reserve(pblocktemplate->entries.size());
        for (size_t i = 1; i < pblocktemplate->entries.size(); ++i) {
            const CBlockTemplateEntry &entry = pblocktemplate->entries[i];
            accounting.push_back(V2OrdinaryAccounting(*entry.tx, entry.fees));
        }
        pblock->vtx[0] = MakeTransactionRef(coinbaseTx);
        // Price every transaction of the template against the coins it
        // spends: outputs of the template or coins of the parent's state.
        std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                           lotus::v2::OutpointHasher>
            template_created;
        for (const auto &ptx : pblock->vtx) {
            lotus::v2::Hash id{};
            std::memcpy(id.data(), ptx->GetId().begin(), 32);
            for (size_t j = 0; j < ptx->vout.size(); ++j) {
                template_created.emplace(lotus::v2::Outpoint{id, uint32_t(j)},
                                         ptx->vout[j].ToV2Output());
            }
        }
        const auto parent_utxo_root =
            GetV2BlockUtxoRoot(pindexPrev->GetBlockHash(), nullptr);
        const V2OutputFinder find_spent =
            [&](const lotus::v2::Outpoint &op)
            -> std::optional<lotus::v2::Output> {
            const auto created = template_created.find(op);
            if (created != template_created.end()) {
                return created->second;
            }
            if (auto found = lotus::v2::SmtFind(parent_utxo_root, op)) {
                return found->output;
            }
            return std::nullopt;
        };
        std::vector<uint64_t> linear_costs;
        linear_costs.reserve(pblock->vtx.size());
        for (const auto &ptx : pblock->vtx) {
            const std::optional<uint64_t> linear = V2TransactionLinearCost(
                *ptx, V2ResolveSpentOutputs(*ptx, find_spent));
            if (!linear) {
                throw std::runtime_error(strprintf(
                    "%s: transaction %s cannot be priced", __func__,
                    ptx->GetId().ToString()));
            }
            linear_costs.push_back(*linear);
        }
        const V2BlockCost cost = ComputeV2BlockCost(*pblock, linear_costs);
        const lotus::v2::MonetaryProfile &profile =
            lotus::v2::GetDefaultV2MonetaryProfile();
        lotus::v2::MonetaryState parent_state;
        if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                         uint64_t(pindexPrev->nHeight),
                                         parent_state)) {
            throw std::runtime_error(strprintf(
                "%s: parent monetary state is unavailable", __func__));
        }
        lotus::v2::MonetaryInteger max_claim = 0;
        try {
            lotus::v2::MonetaryFeeContext fee;
            fee.enforce_own_cost = cost.own;
            if (lotus::v2::UsesSubsidyIndex(profile)) {
                const uint64_t ancestor_height =
                    lotus::v2::FeeIndexAncestorHeight(uint64_t(nHeight),
                                                      COINBASE_MATURITY);
                const CBlockIndex *ancestor =
                    pindexPrev->GetAncestor(int(ancestor_height));
                lotus::v2::MonetaryState ancestor_state;
                if (ancestor == nullptr ||
                    !GetV2CommittedMonetaryState(ancestor->GetBlockHash(),
                                                 ancestor_height,
                                                 ancestor_state)) {
                    throw std::runtime_error(strprintf(
                        "%s: fee index ancestor state is unavailable",
                        __func__));
                }
                fee.byte_fee_index =
                    lotus::v2::SubsidyIndex(profile, ancestor_state);
            }
            max_claim = lotus::v2::CoinbaseAllowanceFor(
                            profile, parent_state, accounting,
                            cost.coinbase_bytes, /*tx_frame_prefix_bytes=*/0,
                            cost.block, /*expired_swept_count=*/0,
                            lotus::v2::UsesSubsidyIndex(profile) ? &fee
                                                                 : nullptr)
                            .max_claim;
        } catch (const std::invalid_argument &failure) {
            throw std::runtime_error(strprintf(
                "%s: no valid coinbase for this template: %s", __func__,
                failure.what()));
        }
        lotus::v2::MonetaryInteger others = 0;
        for (size_t i = 1; i < coinbaseTx.vout.size(); ++i) {
            if ((coinbaseTx.vout[i].nFlags & 0x01) == 0) {
                others += coinbaseTx.vout[i].nValue / SATOSHI;
            }
        }
        if (max_claim < others || max_claim - others > MAX_MONEY / SATOSHI) {
            throw std::runtime_error(strprintf(
                "%s: coinbase allowance does not cover the reward outputs",
                __func__));
        }
        coinbaseTx.vout[0].nValue =
            (max_claim - others).convert_to<int64_t>() * SATOSHI;
        // A native output's script is the encoding of the whole output, its
        // value included, so it follows the new amount.
        if (!coinbaseTx.vout[0].IsLegacy() &&
            !coinbaseTx.vout[0].scriptPubKey.empty()) {
            coinbaseTx.vout[0].scriptPubKey =
                CTxOut::V2ScriptPubKey(coinbaseTx.vout[0].ToV2Output());
        }
    }

    pblocktemplate->entries[0].tx = MakeTransactionRef(coinbaseTx);
    pblocktemplate->entries[0].fees = -1 * blockFitter.nFees;
    pblock->vtx[0] = pblocktemplate->entries[0].tx;

    uint64_t nSerializeSize = GetSerializeSize(*pblock);

    LogInfoEvent(
        BCLog::ALL, "block_template_created",
        "CreateNewBlock(): total size: {bytes} txs: {count} fees: {amount_sats} sigChecks {sig_checks}")
        .Field(BCLog::LogField::Bytes, nSerializeSize)
        .Field(BCLog::LogField::Count, blockFitter.nBlockTx)
        .Field(BCLog::LogField::AmountSats, blockFitter.nFees / SATOSHI)
        .Field(BCLog::LogField::SigChecks, blockFitter.nBlockSigChecks);

    // Fill in size and roots.
    pblock->SetSize(nSerializeSize);
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
    if (use_speculative_overlay && selected_overlay.has_value()) {
        pblock->hashStateRoot = ComputeV2StateRootFromOverlay(
            *pblock->vtx[0], *selected_overlay, pblock->nBits, uint64_t(nHeight),
            uint64_t(pindexPrev->GetMedianTimePast()), false);
    } else {
        pblock->hashStateRoot = ComputeV2BlockStateRoot(
            *pblock, pindexPrev->GetBlockHash(), uint64_t(nHeight),
            uint64_t(pindexPrev->GetMedianTimePast()), false);
    }
    pblocktemplate->entries[0].sigChecks = 0;

    BlockValidationState state;
    const uint64_t validity_max_block_size =
        use_speculative_overlay
            ? std::max<uint64_t>(blockFitter.getMaxGeneratedBlockSize(),
                                 nSerializeSize)
            : blockFitter.getMaxGeneratedBlockSize();
    if (test_block_validity &&
        !TestBlockValidity(
            state, chainParams, m_chainstate, *pblock, pindexPrev,
            GetAdjustedTime,
            BlockValidationOptions(validity_max_block_size)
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
            return CreateNewBlock(payout);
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
 * addTxs includes transactions paying a fee by ensuring that
 * the partial ordering of transactions is maintained.  That is to say
 * children come after parents, despite having a potentially larger fee.
 */
void BlockAssembler::addTxs(const CTxMemPool &mempool, bool avoid_policy_inputs) {
    const MempoolPolicy *policy{avoid_policy_inputs ? &mempool.Policy() : nullptr};
    // mapped_value is the number of mempool parents that are still needed for
    // the entry. We decrement this count each time we add a parent of the entry
    // to the block.
    std::unordered_map<CTxMemPoolEntryRef, size_t> missingParentCount;
    missingParentCount.reserve(mempool.size() / 2);

    // set of children we skipped because we have not yet added their parents
    std::unordered_set<CTxMemPoolEntryRef> skippedChildren;

    auto hasMissingParents =
        [&missingParentCount](const CTxMemPoolEntryRef &entry)
            EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
                // If we've added any of this tx's parents already, then
                // missingParentCount will have the current count
                if (auto pcIt = missingParentCount.find(entry);
                    pcIt != missingParentCount.end()) {
                    // when pcIt->second reaches 0, we have added all of this
                    // tx's parents
                    return pcIt->second != 0;
                }
                return !entry->GetMemPoolParentsConst().empty();
            };

    // Limit the number of attempts to add transactions to the block when it is
    // close to full; this is just a simple heuristic to finish quickly if the
    // mempool has a lot of entries.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t nConsecutiveFailed = 0;

    // Transactions where a parent has been added and need to be checked for
    // inclusion.
    std::queue<CTxMemPoolEntryRef> backlog;
    auto mi = mempool.mapTx.get<modified_feerate>().begin();

    auto nextEntry = [&backlog, &mi](bool &isFromBacklog) {
        if (backlog.empty()) {
            return *mi++;
        }

        CTxMemPoolEntryRef entry = std::move(backlog.front());
        backlog.pop();

        isFromBacklog = true;

        return entry;
    };

    while (!backlog.empty() ||
           mi != mempool.mapTx.get<modified_feerate>().end()) {
        // Get a new or old transaction in mapTx to evaluate.
        bool isFromBacklog = false;
        const CTxMemPoolEntryRef &entry = nextEntry(isFromBacklog);

        // An input the policy avoids, such as one a decided rival spends. Its
        // children then never lose their last missing parent, so they stay out
        // as well.
        if (policy && policy->AvoidsInputsOf(entry->GetTx())) {
            continue;
        }

        if (blockFitter.isBelowBlockMinFeeRate(entry->GetModifiedFeeRate())) {
            // Since the txs are sorted by fee, bail early if there is none that
            // can be included in the block anymore.
            break;
        }

        // Check whether all of this tx's parents are already in the block. If
        // not, pass on it until later.
        //
        // If it's from the backlog, then we know all parents are already in
        // the block.
        if (!isFromBacklog && hasMissingParents(entry)) {
            skippedChildren.insert(entry);
            continue;
        }

        // Check whether the tx will exceed the block limits.
        if (!blockFitter.testTxFits(entry->GetTxSize(),
                                    entry->GetSigChecks())) {
            ++nConsecutiveFailed;
            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES &&
                blockFitter.nBlockSize >
                    blockFitter.getMaxGeneratedBlockSize() - 1000) {
                // Give up if we're close to full and haven't succeeded in a
                // while.
                break;
            }
            continue;
        }

        // Test transaction finality (locktime)
        if (!CheckTx(entry->GetTx())) {
            continue;
        }

        // This transaction will make it in; reset the failed counter.
        nConsecutiveFailed = 0;

        // Tx can be added.
        AddToBlock(entry);

        // This tx's children may now be candidates for addition if they have
        // higher scores than the tx at the cursor. We can only process a
        // child once all of that tx's parents have been added, though. To
        // avoid O(n^2) checking of dependencies, we store and decrement the
        // number of mempool parents for each child. Although this code
        // ends up taking O(n) time to process a single tx with n children,
        // that's okay because the amount of time taken is proportional to the
        // tx's byte size and fee paid.
        for (const auto &child : entry->GetMemPoolChildrenConst()) {
            // Remember this tx has missing parents.
            // Create the map entry if it doesn't exist already, and init with
            // the number of parents.
            const auto &[parentCount, _] = missingParentCount.try_emplace(
                child, child.get()->GetMemPoolParentsConst().size());
            // We just added one parent, so decrement the counter and check if
            // we have any missing parent remaining.
            const bool allParentsAdded = --parentCount->second == 0;

            // If all parents have been added to the block, and if this child
            // has been previously skipped due to missing parents, enqueue it
            // (if it hasn't been skipped it will come up in a later iteration)
            if (allParentsAdded && skippedChildren.count(child) > 0) {
                backlog.push(child);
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
