// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2020-2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>

#include <node/metrics.h>
#include <node/snapshot.h>
#include <node/snowstorm.h>
#include <primitives/v2_outputs.h>

#include <avalanche/avalanche.h>
#include <avalanche/processor.h>
#include <avalanche/treasury.h>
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
#include <lotus_v2/commitment.h>
#include <lotus_v2/node_profile.h>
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

    // Regtest lets a block that is late enough use the minimum difficulty,
    // so there a new time can change the work required.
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

CoinbasePayees GetCoinbasePayees(const avalanche::Processor *avalanche,
                                 const Consensus::Params &params,
                                 const BlockHash &prev_block,
                                 int prev_height) {
    CoinbasePayees payees;
    payees.dustLimit =
        int64_t(V2DustLimitAfter(prev_block, uint64_t(prev_height))) * SATOSHI;
    std::vector<CScript> winners;
    if (avalanche != nullptr && avalanche->isQuorumEstablished() &&
        gArgs.GetBoolArg("-avalanchestakingrewards",
                         params.enableStakingRewards) &&
        avalanche->getStakingRewardWinners(prev_block, winners) &&
        !winners.empty()) {
        payees.staking = winners[0];
    }
    payees.treasurySlate = GetTreasurySlate(avalanche, params, prev_block);
    return payees;
}

CoinbaseShares SplitCoinbaseClaim(const CoinbasePayees &payees, Amount claim) {
    const Amount dust = payees.dustLimit;
    CoinbaseShares shares;
    if (payees.staking) {
        const Amount staking = GetStakingRewardsAmount(claim);
        shares.staking = staking < dust ? Amount::zero() : staking;
    }
    shares.treasury = avalanche::ScaleTreasuryOutputs(
        payees.treasurySlate, GetTreasuryRewardsAmount(claim), dust);
    shares.miner = claim - shares.staking;
    for (const CTxOut &out : shares.treasury) {
        shares.miner -= out.nValue;
    }
    return shares;
}

void PayCoinbaseShares(CMutableTransaction &coinbase,
                       const CTxOut &miner_payout,
                       const CoinbasePayees &payees,
                       const CoinbaseShares &shares) {
    const bool native = coinbase.nVersion == 7;
    const auto payeeOutput = [native](Amount value, const CScript &script) {
        return native ? V0LeafOutput(value, script) : CTxOut(value, script);
    };
    std::vector<CTxOut> outputs;
    outputs.push_back(miner_payout);
    outputs[0].nValue = shares.miner;
    if (native && shares.miner < payees.dustLimit) {
        // Too little for a spendable output to carry: claim nothing for the
        // miner. A coinbase still needs an output, so it holds an empty burn.
        outputs[0] = V0LeafOutput(Amount::zero(), CScript() << OP_RETURN);
    }
    if (shares.staking > Amount::zero()) {
        outputs.push_back(payeeOutput(shares.staking, *payees.staking));
    }
    for (const CTxOut &out : shares.treasury) {
        outputs.push_back(payeeOutput(out.nValue, out.scriptPubKey));
    }
    SetCoinbaseOutputs(coinbase, outputs);
    PadCoinbaseToMinSize(coinbase);
}

bool MayHandOutBlockTemplate(const CChainParams &chainparams,
                             bool in_initial_sync) {
    return !in_initial_sync || chainparams.IsTestChain();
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

bool AssemblerBuildsTemplates() {
    return GetSnowstorm() != nullptr;
}

TemplatePolicyState TemplatePolicyStateOn(const CTxMemPool &mempool,
                                          const BlockHash &tip) {
    const MempoolPolicy &policy{mempool.Policy()};
    return {policy.TemplateOverlay(tip), policy.LatestFrozenOverlay(tip),
            policy.RestrictsOrdinarySelection(tip)};
}

namespace {
//! The block TestTemplateValidity last checked in full, by what makes its
//! transactions after the coinbase valid or not.
struct CheckedTransactions {
    BlockHash prev;
    uint32_t bits{0};
    uint32_t header_version{0};
    std::vector<uint256> tx_hashes;
    //! The block's size without its coinbase's frame.
    uint64_t size_without_coinbase{0};

    static CheckedTransactions Of(const CBlock &block) {
        CheckedTransactions checked;
        checked.prev = block.hashPrevBlock;
        checked.bits = block.nBits;
        checked.header_version = uint32_t(block.nHeaderVersion);
        checked.tx_hashes.reserve(block.vtx.size() - 1);
        for (size_t i = 1; i < block.vtx.size(); ++i) {
            checked.tx_hashes.push_back(block.vtx[i]->GetHash());
        }
        checked.size_without_coinbase =
            block.GetSize() -
            BlockFramedTxSize(::GetSerializeSize(*block.vtx[0]));
        return checked;
    }
    bool operator==(const CheckedTransactions &) const = default;
};
std::optional<CheckedTransactions> g_checked_transactions GUARDED_BY(cs_main);
} // namespace

bool TestTemplateValidity(
    BlockValidationState &state, Chainstate &chainstate, const CBlock &block,
    CBlockIndex *pindexPrev,
    const std::vector<lotus::v2::MonetaryOrdinaryTx> &accounting) {
    AssertLockHeld(cs_main);
    const CChainParams &params{chainstate.m_chainman.GetParams()};
    CheckedTransactions offered{CheckedTransactions::Of(block)};
    if (g_checked_transactions == offered) {
        LogDebug(BCLog::BENCH,
                 "TestTemplateValidity(): %u transactions already checked on "
                 "%s, checking the header and coinbase\n",
                 offered.tx_hashes.size(), offered.prev.ToString());
        std::vector<std::optional<uint64_t>> costs;
        costs.reserve(block.vtx.size());
        for (const CTransactionRef &tx : block.vtx) {
            costs.push_back(V2TransactionLinearCost(*tx));
        }
        return TestBlockHeaderAndCoinbase(state, params, chainstate, block,
                                          pindexPrev, GetAdjustedTime,
                                          accounting, costs);
    }
    if (!TestBlockValidity(state, params, chainstate, block, pindexPrev,
                           GetAdjustedTime,
                           BlockValidationOptions()
                               .withCheckPoW(false)
                               .withCheckMerkleRoot(false))) {
        return false;
    }
    g_checked_transactions = std::move(offered);
    return true;
}

MiningTemplateSnapshot MiningTemplateOf(const CBlockTemplate &built,
                                        const CBlockIndex &prev,
                                        uint64_t template_id) {
    const CBlock &block{built.block};
    MiningTemplateSnapshot tmpl{};
    tmpl.template_id = template_id;
    tmpl.prev_block_hash = block.hashPrevBlock;
    tmpl.next_height = int(block.nHeight);
    tmpl.nHeaderVersion = block.nHeaderVersion;
    tmpl.nBits = block.nBits;
    tmpl.parent_mtp = prev.GetMedianTimePast();
    tmpl.min_time = tmpl.parent_mtp + 1;
    // The coinbase claims what the block's rule entitles it to.
    for (const CTxOut &out : block.vtx.at(0)->vout) {
        tmpl.block_reward += out.nValue;
    }
    std::vector<lotus::v2::TxIdentityPair> id_pairs;
    const size_t count{block.vtx.size() - 1};
    id_pairs.reserve(count);
    tmpl.non_coinbase_txs.reserve(count);
    tmpl.tx_fees.reserve(count);
    tmpl.tx_sigchecks.reserve(count);
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const CTransactionRef &tx{block.vtx[i]};
        tmpl.non_coinbase_txs.push_back(tx);
        tmpl.tx_fees.push_back(built.entries.at(i).fees);
        tmpl.tx_sigchecks.push_back(built.entries.at(i).sigChecks);
        tmpl.total_fees += built.entries.at(i).fees;
        tmpl.total_sigchecks += built.entries.at(i).sigChecks;
        tmpl.non_cb_serialized_size += BlockFramedTxSize(tx->GetTotalSize());
        lotus::v2::TxIdentityPair pair{};
        std::memcpy(pair.tx_hash.data(), tx->GetHash().begin(), 32);
        std::memcpy(pair.tx_id.data(), tx->GetId().begin(), 32);
        id_pairs.push_back(pair);
    }
    tmpl.subtree_a_root = lotus::v2::TransactionSubtreeARoot(id_pairs);
    tmpl.template_valid = true;
    return tmpl;
}

std::optional<int64_t> BlockAssembler::m_last_block_num_txs{std::nullopt};
std::optional<int64_t> BlockAssembler::m_last_block_size{std::nullopt};

bool BlockAssembler::addPolicyOverlay(const CTxMemPool &mempool,
                                      const CBlockIndex *pindexPrev) {
    AssertLockHeld(mempool.cs);
    MempoolPolicy &policy{mempool.Policy()};
    auto overlay{policy.TemplateOverlay(pindexPrev->GetBlockHash())};
    if (!overlay) {
        policy.CountTemplate(TemplateOutcome::NO_OVERLAY);
        return false;
    }
    // A set can hold a child without its parent, or may have lost a member.
    // Older overlays are prefixes of this one, so a few attempts cover the
    // usual case of a recent bad batch.
    static constexpr int MAX_OVERLAYS_TRIED{8};
    // More can be frozen than one block holds, by its size or by the fee
    // floor, which rises with it. Then the newest overlay that fits fills the
    // block, and its later layers wait for the next.
    const auto newest_that_fits = [&](decltype(overlay) newest)
                                      EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
        std::vector<decltype(overlay)> layers;
        for (auto layer{std::move(newest)}; layer; layer = layer->prev) layers.push_back(layer);
        auto fitter = blockFitter;
        MinableOnTip minable{m_chainstate.m_blockman, pindexPrev};
        decltype(overlay) fits;
        for (auto layer{layers.rbegin()}; layer != layers.rend(); ++layer) {
            std::vector<OfferedTx> offered;
            offered.reserve((*layer)->batch.size());
            for (const CTransactionRef &tx : (*layer)->batch) {
                int64_t sig_checks{0};
                Amount fee{Amount::zero()};
                if (const HeldEntry *held{mempool.FindHeld(PoolKey::Of(*tx))}) {
                    sig_checks = held->sig_checks;
                    fee = held->fee;
                } else if (const auto it{mempool.mapTx.find(tx->GetId())}; it != mempool.mapTx.end()) {
                    sig_checks = (*it)->GetSigChecks();
                    fee = (*it)->GetFee();
                }
                const auto cost{BlockFitter::ScriptCost(*tx)};
                if (!fitter.testTxFits(tx->GetTotalSize(), sig_checks, cost)) return fits;
                fitter.addTx(tx->GetTotalSize(), sig_checks, cost, fee);
                offered.push_back({tx.get(), fee, sig_checks});
            }
            if (!minable.Add(offered)) return fits;
            fits = *layer;
        }
        return fits;
    };
    bool measured{false};
    const auto measure = [&](decltype(overlay) newest) EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
        measured = true;
        overlay = newest_that_fits(std::move(newest));
    };
    for (int attempt{0}; overlay && attempt < MAX_OVERLAYS_TRIED; ++attempt) {
        const auto current{overlay};
        overlay = current->prev;
        bool too_large{false};
        std::vector<CBlockTemplateEntry> selected;
        selected.reserve(current->cumulative_size);
        std::unordered_set<TxId, SaltedTxIdHasher> members;
        members.reserve(current->cumulative_size);
        auto fitter = blockFitter;
        bool usable{true};
        for (auto layer{current}; layer && usable; layer = layer->prev) {
            for (const CTransactionRef &tx : layer->batch) {
                const auto it = mempool.mapTx.find(tx->GetId());
                // A member may be resident only in the held set, while the
                // live pool still has the conflict it is about to drop.
                if (const HeldEntry *held{mempool.FindHeld(PoolKey::Of(*tx))}) {
                    too_large = !fitter.testTxFits(tx->GetTotalSize(), held->sig_checks,
                                                   BlockFitter::ScriptCost(*tx));
                    if (too_large ||
                        fitter.isBelowBlockMinFeeRate(CFeeRate(
                            held->fee, tx->GetTotalSize())) ||
                        !CheckTx(*tx)) {
                        usable = false;
                        break;
                    }
                    fitter.addTx(tx->GetTotalSize(), held->sig_checks,
                                 BlockFitter::ScriptCost(*tx), held->fee);
                    selected.emplace_back(tx, held->fee, held->sig_checks);
                    members.insert(tx->GetId());
                    continue;
                }
                if (it == mempool.mapTx.end() ||
                    (*it)->GetTx().GetHash() != tx->GetHash() ||
                    fitter.isBelowBlockMinFeeRate((*it)->GetModifiedFeeRate()) ||
                    (too_large = !fitter.testTxFits(tx->GetTotalSize(), (*it)->GetSigChecks(),
                                                    BlockFitter::ScriptCost(*tx))) ||
                    !CheckTx(*tx)) {
                    usable = false;
                    break;
                }
                fitter.addTx(tx->GetTotalSize(), (*it)->GetSigChecks(),
                             BlockFitter::ScriptCost(*tx), (*it)->GetFee());
                selected.emplace_back(tx, (*it)->GetFee(), (*it)->GetSigChecks());
                members.insert(tx->GetId());
            }
        }
        if (too_large && !measured) {
            measure(current);
            --attempt;
            continue;
        }
        for (const auto &entry : selected) {
            if (!usable) {
                break;
            }
            // Each input that spends a coin spends a member or a coin of the
            // chain. One that spends neither, a parent in a pool outside the
            // overlay or one gone from every pool, leaves this overlay out
            // rather than making every template fail its validity check.
            usable = HaveInputs(
                *entry.tx,
                [&](const COutPoint &outpoint) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                    return members.count(outpoint.GetTxId()) ||
                           m_chainstate.CoinsTip().HaveCoin(outpoint);
                });
        }
        if (!usable) continue;
        // The overlay is the template as it is, in block order: nothing of
        // it is trimmed. One that isn't minable on the tip as a whole gives
        // way to the one before it.
        std::sort(selected.begin(), selected.end(),
                  [](const CBlockTemplateEntry &a, const CBlockTemplateEntry &b) {
                      return a.tx->GetId() < b.tx->GetId();
                  });
        // Each member met this node's own limits above. The tip's rules are
        // the ones a carry keeps a layer by.
        std::vector<OfferedTx> offered;
        offered.reserve(selected.size());
        for (const auto &entry : selected) {
            offered.push_back({entry.tx.get(), entry.fees, entry.sigChecks});
        }
        if (!MinableOnTip{m_chainstate.m_blockman, pindexPrev}.Add(offered)) {
            if (!measured) {
                measure(current);
                --attempt;
            }
            continue;
        }
        blockFitter = fitter;
        pblocktemplate->entries.insert(pblocktemplate->entries.end(),
                                       selected.begin(), selected.end());
        return true;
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
    blockFitter.setBlockSizeLimit(
        m_chainstate.m_blockman.NextBlockSizeLimit(pindexPrev).limit);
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
            addPolicyOverlay(*m_mempool, pindexPrev);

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
                                              oentry.sigchecks,
                                              BlockFitter::ScriptCost(*tx)) ||
                    !CheckTx(*tx)) {
                    return false;
                }
                overlay_fitter.addTx(tx->GetTotalSize(), oentry.sigchecks,
                                    BlockFitter::ScriptCost(*tx),
                                    oentry.fee_sats * SATOSHI);
            }
            // The overlay's state root is over all of its transactions, so
            // it is used only if the block can hold them all at the fee
            // floor.
            std::vector<std::pair<const CTransaction *, Amount>> offered;
            offered.reserve(layer.GetTxCount());
            for (const auto &[_, oentry] : layer.GetOrderedTxs()) {
                offered.emplace_back(
                    static_cast<const CTransaction *>(oentry.tx_ref.get()),
                    oentry.fee_sats * SATOSHI);
            }
            const std::vector<bool> held =
                SelectAtFeeFloor(pindexPrev, offered);
            if (std::find(held.begin(), held.end(), false) != held.end()) {
                return false;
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
                blockFitter.addTx(tx->GetTotalSize(), oentry.sigchecks,
                                  BlockFitter::ScriptCost(*tx), fee);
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
    if (!shouldAddFinalizedTxs && !use_speculative_overlay &&
        !m_used_policy_overlay) {
        // We make sure transactions are canonically ordered.
        std::sort(std::begin(pblocktemplate->entries) + 1,
                  std::end(pblocktemplate->entries),
                  [](const CBlockTemplateEntry &a, const CBlockTemplateEntry &b)
                      -> bool { return a.tx->GetId() < b.tx->GetId(); });
    }

    // The fee floor: every transaction of the block pays for its cost at a
    // rate that the block's whole cost fixes. A speculative overlay was
    // taken only if all of it meets the floor together. This runs on the
    // ordered template, so that among transactions paying the same rate
    // every assembler keeps the same ones. A frozen overlay was taken only
    // if all of it meets the floor.
    if (!use_speculative_overlay && !m_used_policy_overlay) {
        TrimToFeeFloor(pindexPrev);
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
    // The bootstrap payment plus the tail of the parent's state.
    const Amount blockSubsidy = GetBlockSubsidy(pindexPrev, consensusParams);
    // INHERITED-FORMAT-ONLY: the block assembler builds version 1 or 2
    // coinbases where allowLegacyTransactions is set. It builds version 7
    // only.
    if (!IsCoinbaseVersion(coinbase_version) ||
        (coinbase_version != 7 && !consensusParams.allowLegacyTransactions)) {
        throw std::runtime_error(strprintf(
            "%s: coinbase version %u is not allowed on this network",
            __func__, coinbase_version));
    }
    CMutableTransaction coinbaseTx = CreateCoinbaseShell(
        coinbase_version, pindexPrev->GetBlockHash(), nHeight);
    // The coinbase claims the subsidy and the fees, and the claim is split
    // between the miner, the staking reward winner and the treasury. The
    // payees fix the coinbase's outputs before the claim is known, because
    // an output's size doesn't depend on its value.
    const CoinbasePayees payees = GetCoinbasePayees(
        m_avalanche, consensusParams, pindexPrev->GetBlockHash(),
        pindexPrev->nHeight);
    Amount coinbaseClaim = blockFitter.nFees + blockSubsidy;
    PayCoinbaseShares(coinbaseTx, payout, payees,
                      SplitCoinbaseClaim(payees, coinbaseClaim));

    // The coinbase may not collect every fee: half of the fees burn.
    // The other outputs keep their amounts and the miner's output takes
    // the rest.
    std::vector<lotus::v2::MonetaryOrdinaryTx> accounting;
    accounting.reserve(pblocktemplate->entries.size());
    for (size_t i = 1; i < pblocktemplate->entries.size(); ++i) {
        const CBlockTemplateEntry &entry = pblocktemplate->entries[i];
        accounting.push_back(V2OrdinaryAccounting(*entry.tx, entry.fees));
        accounting.back().cost =
            V2TransactionLinearCost(*entry.tx).value_or(0);
    }
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    lotus::v2::MonetaryState parent_state;
    if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                     uint64_t(pindexPrev->nHeight),
                                     parent_state)) {
        throw std::runtime_error(strprintf(
            "%s: parent monetary state is unavailable", __func__));
    }
    // The claim is the subsidy plus the unburned half of the fees. The
    // transactions were chosen to meet the fee floor together
    // (SelectAtFeeFloor), which this checks again.
    lotus::v2::MonetaryInteger max_claim = 0;
    try {
        max_claim = lotus::v2::CoinbaseAllowanceFor(
                        profile, parent_state, accounting,
                        GetSerializeSize(coinbaseTx),
                        m_chainstate.m_blockman
                            .NextBlockSizeLimit(pindexPrev)
                            .limit)
                        .max_claim;
    } catch (const std::invalid_argument &failure) {
        // Only a transaction that is invalid in this block (a fee below
        // its token burn or the fee floor) or a sum out of range reaches
        // this.
        throw std::runtime_error(strprintf(
            "%s: template holds an invalid transaction: %s", __func__,
            failure.what()));
    }
    if (max_claim > MAX_MONEY / SATOSHI) {
        throw std::runtime_error(strprintf(
            "%s: coinbase allowance is out of range", __func__));
    }
    coinbaseClaim = max_claim.convert_to<int64_t>() * SATOSHI;
    PayCoinbaseShares(coinbaseTx, payout, payees,
                      SplitCoinbaseClaim(payees, coinbaseClaim));

    if (GetSerializeSize(coinbaseTx) > lotus::v2::MAX_COINBASE_BYTES) {
        throw std::runtime_error(strprintf(
            "%s: coinbase of %d bytes with %d outputs is over the maximum "
            "coinbase size of %d bytes",
            __func__, GetSerializeSize(coinbaseTx), coinbaseTx.vout.size(),
            lotus::v2::MAX_COINBASE_BYTES));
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
        pblock->hashStateRoot =
            ComputeV2StateRootFromOverlay(*selected_overlay, pblock->nBits);
    } else {
        pblock->hashStateRoot = ComputeV2BlockStateRoot(
            *pblock, pindexPrev->GetBlockHash(), uint64_t(nHeight),
            uint64_t(pindexPrev->GetMedianTimePast()), false);
    }
    pblocktemplate->entries[0].sigChecks = 0;

    BlockValidationState state;
    if (test_block_validity &&
        !TestTemplateValidity(state, m_chainstate, *pblock, pindexPrev,
                              accounting)) {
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
                      BlockFitter::ScriptCost(entry->GetTx()),
                      entry->GetFee());

    if (fPrintPriority) {
        LogInfoEvent(BCLog::ALL, "mining_transaction_fee_rate",
                     "fee rate {fee_rate} txid {txid}")
            .Field(BCLog::LogField::FeeRate,
                   CFeeRate(entry->GetModifiedFee(), entry->GetTxSize()))
            .Field(BCLog::LogField::TxId, entry->GetTx().GetId());
    }
}

namespace {
lotus::v2::FeeFloorCandidate FeeFloorCandidateOf(const CTransaction &tx,
                                                 Amount fee,
                                                 uint64_t dust_limit) {
    // A transaction that cannot be priced, or whose fee does not cover its
    // token burn, is in no valid block: it is offered at a cost no fee meets.
    const std::optional<uint64_t> cost = V2TransactionLinearCost(tx);
    const Amount beyond_burn = fee - TokenOutputBurn(tx, dust_limit);
    if (!cost || beyond_burn < Amount::zero()) {
        return {std::numeric_limits<uint64_t>::max(), 0};
    }
    return {*cost, uint64_t(beyond_burn / SATOSHI)};
}

lotus::v2::MonetaryState ParentMonetaryState(const CBlockIndex *pindexPrev) {
    lotus::v2::MonetaryState parent;
    if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                     uint64_t(pindexPrev->nHeight), parent)) {
        throw std::runtime_error("parent monetary state is unavailable");
    }
    return parent;
}

// The tip's own limits: no -blockmaxsize, no minimum fee rate.
BlockFitter::Options TipOnlyOptions(uint64_t block_size_limit) {
    BlockFitter::Options options;
    options.nBlockSizeLimit = block_size_limit;
    options.blockMinFeeRate = CFeeRate(Amount::zero());
    return options;
}
} // namespace

std::vector<bool> SelectForFeeFloor(
    const lotus::v2::MonetaryState &parent, uint64_t block_size_limit,
    uint64_t dust_limit,
    const std::vector<std::pair<const CTransaction *, Amount>> &txs) {
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    std::vector<lotus::v2::FeeFloorCandidate> candidates;
    candidates.reserve(txs.size());
    for (const auto &[tx, fee] : txs) {
        candidates.push_back(FeeFloorCandidateOf(*tx, fee, dust_limit));
    }
    std::vector<bool> kept;
    try {
        kept = lotus::v2::SelectAtFeeFloor(profile, parent, block_size_limit,
                                           candidates);
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(
            strprintf("%s: %s", __func__, failure.what()));
    }
    // A transaction that spends an output of a dropped one cannot stay.
    // Dropping more only lowers the floor for the rest.
    std::unordered_set<TxId, SaltedTxIdHasher> dropped;
    for (size_t i = 0; i < kept.size(); ++i) {
        if (!kept[i]) {
            dropped.insert(txs[i].first->GetId());
        }
    }
    for (bool changed = !dropped.empty(); changed;) {
        changed = false;
        for (size_t i = 0; i < kept.size(); ++i) {
            if (!kept[i]) {
                continue;
            }
            for (const CTxIn &in : txs[i].first->vin) {
                if (dropped.count(in.prevout.GetTxId())) {
                    kept[i] = false;
                    dropped.insert(txs[i].first->GetId());
                    changed = true;
                    break;
                }
            }
        }
    }
    return kept;
}

std::vector<bool> BlockAssembler::SelectAtFeeFloor(
    const CBlockIndex *pindexPrev,
    const std::vector<std::pair<const CTransaction *, Amount>> &txs) const {
    return node::SelectAtFeeFloor(m_chainstate.m_blockman, pindexPrev, txs);
}

MinableOnTip::MinableOnTip(const BlockManager &blockman,
                           const CBlockIndex *pindexPrev)
    : m_fitter{TipOnlyOptions(blockman.NextBlockSizeLimit(pindexPrev).limit)},
      m_parent{ParentMonetaryState(pindexPrev)},
      m_block_size_limit{blockman.NextBlockSizeLimit(pindexPrev).limit},
      m_dust_limit{V2DustLimitAfter(pindexPrev->GetBlockHash(),
                                    uint64_t(pindexPrev->nHeight))} {}

bool MinableOnTip::Add(Span<const OfferedTx> txs) {
    if (!m_minable) return false;
    for (const OfferedTx &offer : txs) {
        const uint64_t size{offer.tx->GetTotalSize()};
        const uint64_t script_cost{BlockFitter::ScriptCost(*offer.tx)};
        if (!m_fitter.testTxFits(size, offer.sig_checks, script_cost)) {
            return m_minable = false;
        }
        m_fitter.addTx(size, offer.sig_checks, script_cost, offer.fee);
        m_floor.Add(FeeFloorCandidateOf(*offer.tx, offer.fee, m_dust_limit));
    }
    try {
        m_minable = m_floor.AllKept(lotus::v2::GetDefaultV2MonetaryProfile(),
                                    m_parent, m_block_size_limit);
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(
            strprintf("%s: %s", __func__, failure.what()));
    }
    return m_minable;
}

std::vector<bool> SelectAtFeeFloor(
    const BlockManager &blockman, const CBlockIndex *pindexPrev,
    const std::vector<std::pair<const CTransaction *, Amount>> &txs) {
    lotus::v2::MonetaryState parent;
    if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                     uint64_t(pindexPrev->nHeight), parent)) {
        throw std::runtime_error(strprintf(
            "%s: parent monetary state is unavailable", __func__));
    }
    return SelectForFeeFloor(
        parent, blockman.NextBlockSizeLimit(pindexPrev).limit,
        V2DustLimitAfter(pindexPrev->GetBlockHash(),
                         uint64_t(pindexPrev->nHeight)),
        txs);
}

void BlockAssembler::TrimToFeeFloor(const CBlockIndex *pindexPrev) {
    auto &entries = pblocktemplate->entries;
    std::vector<std::pair<const CTransaction *, Amount>> offered;
    offered.reserve(entries.size() - 1);
    for (size_t i = 1; i < entries.size(); ++i) {
        offered.emplace_back(entries[i].tx.get(), entries[i].fees);
    }
    const std::vector<bool> kept = SelectAtFeeFloor(pindexPrev, offered);
    if (std::find(kept.begin(), kept.end(), false) == kept.end()) {
        return;
    }
    std::vector<CBlockTemplateEntry> remaining;
    remaining.reserve(entries.size());
    remaining.push_back(entries[0]);
    for (size_t i = 1; i < entries.size(); ++i) {
        const CBlockTemplateEntry &entry = entries[i];
        if (kept[i - 1]) {
            remaining.push_back(entry);
            continue;
        }
        blockFitter.removeTxUnchecked(entry.tx->GetTotalSize(), entry.sigChecks,
                                      BlockFitter::ScriptCost(*entry.tx),
                                      entry.fees);
    }
    entries = std::move(remaining);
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
                                    entry->GetSigChecks(),
                                    BlockFitter::ScriptCost(entry->GetTx()))) {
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
