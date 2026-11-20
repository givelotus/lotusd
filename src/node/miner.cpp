// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2020-2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>

#include <node/metrics.h>
#include <node/v2_fee_context.h>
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
#include <deploymentstatus.h>
#include <feerate.h>
#include <logging.h>
#include <logging/values.h>
#include <lotus_v2/block_cost.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/node_profile.h>
#include <policy/block/stakingrewards.h>
#include <policy/block/treasury.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <pow/pow.h>
#include <primitives/transaction.h>
#include <timedata.h>
#include <undo.h>
#include <util/moneystr.h>
#include <validation.h>
#include <versionbits.h>

#include <algorithm>
#include <map>
#include <set>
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

void FitCoinbaseToClaimLimit(CMutableTransaction &coinbase, size_t payee_index,
                             std::span<const CTransactionRef> transactions,
                             std::span<const Amount> tx_fees, uint32_t nBits,
                             const lotus::v2::MonetaryState &parent_mon_state,
                             size_t expired_swept_count) {
    Amount limit;
    try {
        limit = V2CoinbaseClaimOf(CTransaction(coinbase), transactions,
                                  tx_fees, nBits, parent_mon_state,
                                  expired_swept_count)
                    .limit;
    } catch (const std::invalid_argument &error) {
        throw std::runtime_error(strprintf(
            "%s: no coinbase satisfies the block (%s)", __func__, error.what()));
    }
    const Amount claimed = CTransaction(coinbase).GetValueOut();
    if (claimed <= limit) {
        return;
    }
    const Amount excess = claimed - limit;
    if (payee_index >= coinbase.vout.size() ||
        coinbase.vout[payee_index].nValue < excess) {
        throw std::runtime_error(strprintf(
            "%s: the coinbase can't leave its required underclaim", __func__));
    }
    coinbase.vout[payee_index].nValue -= excess;
    SetCoinbaseOutputs(coinbase, std::vector<CTxOut>(coinbase.vout));
}

CoinbaseShares PayCoinbaseShares(CMutableTransaction &coinbase,
                                 const CTxOut &minerPayout,
                                 const CoinbasePayees &payees,
                                 std::span<const CTransactionRef> transactions,
                                 std::span<const Amount> tx_fees, uint32_t nBits,
                                 const lotus::v2::MonetaryState &parent_mon_state,
                                 size_t expired_swept_count) {
    const CMutableTransaction shell = coinbase;
    const Amount dust = int64_t(NodeV2MonetaryProfile().dust_limit) * SATOSHI;
    // Avalanche names payees by script. A native coinbase pays each one the
    // version 0 leaf output for its script, which the staking and treasury
    // rules accept (CoinbaseOutputPaysScript).
    const auto payeeOutput = [&shell](Amount value, const CScript &script) {
        return shell.nVersion == 7 ? V0LeafOutput(value, script)
                                   : CTxOut(value, script);
    };

    // An output's size doesn't depend on its value, so the claim depends only
    // on which outputs the coinbase has. Start with every payee present and
    // drop the shares that come out below dust; a smaller coinbase has a
    // larger basis, so repeat until the outputs settle.
    bool payStaking = payees.staking.has_value();
    std::vector<CTxOut> treasuryShape = payees.treasurySlate;
    CoinbaseShares shares;
    for (int round = 0;; ++round) {
        std::vector<CTxOut> outputs{minerPayout};
        if (payStaking) {
            outputs.push_back(payeeOutput(dust, *payees.staking));
        }
        for (const CTxOut &out : treasuryShape) {
            outputs.push_back(payeeOutput(dust, out.scriptPubKey));
        }
        coinbase = shell;
        SetCoinbaseOutputs(coinbase, outputs);
        PadCoinbaseToMinSize(coinbase);
        try {
            shares.claim =
                V2CoinbaseClaimOf(CTransaction(coinbase), transactions,
                                  tx_fees, nBits, parent_mon_state,
                                  expired_swept_count);
        } catch (const std::invalid_argument &error) {
            throw std::runtime_error(strprintf(
                "%s: no coinbase satisfies the block (%s)", __func__,
                error.what()));
        }

        const Amount staking =
            GetStakingRewardsAmount(shares.claim.share_basis);
        const bool stakingFits = payees.staking.has_value() && staking >= dust;
        std::vector<CTxOut> treasury = avalanche::ScaleTreasuryOutputs(
            payees.treasurySlate,
            GetTreasuryRewardsAmount(shares.claim.share_basis), dust);
        const bool settled =
            stakingFits == payStaking &&
            treasury.size() == treasuryShape.size() &&
            std::equal(treasury.begin(), treasury.end(), treasuryShape.begin(),
                       [](const CTxOut &a, const CTxOut &b) {
                           return a.scriptPubKey == b.scriptPubKey;
                       });
        if (!settled) {
            if (round >= 2) {
                throw std::runtime_error(strprintf(
                    "%s: the coinbase payouts don't settle", __func__));
            }
            payStaking = stakingFits;
            treasuryShape = std::move(treasury);
            continue;
        }

        shares.staking = payStaking ? staking : Amount::zero();
        shares.treasury = std::move(treasury);
        Amount paid = shares.staking;
        for (const CTxOut &out : shares.treasury) {
            paid += out.nValue;
        }
        if (paid > shares.claim.limit) {
            throw std::runtime_error(
                strprintf("%s: the shares exceed the claim", __func__));
        }
        shares.miner = shares.claim.limit - paid;

        outputs[0].nValue = shares.miner;
        size_t i = 1;
        if (payStaking) {
            outputs[i++].nValue = shares.staking;
        }
        for (const CTxOut &out : shares.treasury) {
            outputs[i++] = payeeOutput(out.nValue, out.scriptPubKey);
        }
        coinbase = shell;
        SetCoinbaseOutputs(coinbase, outputs);
        PadCoinbaseToMinSize(coinbase);
        return shares;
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
                               const avalanche::Processor *avalanche)
    : BlockAssembler(BlockFitter(config), chainstate, mempool, avalanche) {}

std::optional<int64_t> BlockAssembler::m_last_block_num_txs{std::nullopt};
std::optional<int64_t> BlockAssembler::m_last_block_size{std::nullopt};

std::unique_ptr<CBlockTemplate>
BlockAssembler::CreateNewBlock(const CScript &scriptPubKeyIn) {
    if (coinbase_version == 7) {
        throw std::invalid_argument(
            "Native coinbase requires an explicit native payout; "
            "legacy script destinations are unsupported");
    }
    return CreateNewBlock(CTxOut(Amount::zero(), scriptPubKeyIn));
}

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
                        !CheckTx(*tx, held->fee)) {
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
                    !CheckTx(*tx, (*it)->GetFee())) {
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
                if (in.nFlags != 3 && !members.count(in.prevout.GetTxId()) &&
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

void BlockAssembler::BuildIndexedTemplate(const CTxOut &payout,
                                          CBlockIndex &parent) {
    const auto &params = chainParams.GetConsensus();
    if (!chainParams.MineBlocksOnDemand() || coinbase_version != 7) {
        throw std::runtime_error(
            "Indexed mining requires on-demand mining and a native coinbase");
    }
    if (m_avalanche && m_avalanche->isQuorumEstablished()) {
        throw std::runtime_error(
            "Indexed mining does not support Avalanche mining policies");
    }

    auto &block = pblocktemplate->block;
    std::shared_ptr<const lotus::v2::SmtNode> parent_root;
    lotus::v2::MonetaryState parent_state;
    if (!GetV2BlockStateSnapshot(parent.GetBlockHash(), parent_root,
                                 parent_state)) {
        throw V2StateCacheError("Indexed mining parent state is unavailable");
    }
    const auto fee_context = GetV2FeeContext(
        parent, lotus::v2::SmtRoot(parent_root), parent_state, COINBASE_MATURITY);
    const Amount dust = int64_t(NodeV2MonetaryProfile().dust_limit) * SATOSHI;

    CMutableTransaction coinbase =
        CreateCoinbaseShell(7, parent.GetBlockHash(), nHeight);
    CTxOut miner_output = payout;
    miner_output.nValue = dust;
    SetCoinbaseOutputs(coinbase, {miner_output});
    PadCoinbaseToMinSize(coinbase);
    block.vtx.push_back(MakeTransactionRef(coinbase));

    CBlockUndo undo;
    std::vector<Amount> fees;
    const auto price = [&] {
        return PriceV2Block(block, undo, fees, parent, NodeV2VmProfile(),
                            NodeV2VmCost());
    };
    const auto expired = [&] {
        return V2BlockExpiredSweep(parent_root, block.vtx, nHeight);
    };
    const auto claim = [&](const V2IndexedBlockPricing &pricing,
                           size_t swept_count) {
        return V2CoinbaseClaimOf(*block.vtx.front(),
                                 std::span(block.vtx).subspan(1), fees,
                                 block.nBits, parent_state, swept_count,
                                 &pricing);
    };

    if (m_mempool) {
        LOCK(m_mempool->cs);
        // Bound the search and repeated exact burn quotes on this private path.
        constexpr size_t MAX_CANDIDATES = 64;
        constexpr size_t MAX_ORDINARY = 16;
        std::vector<CTxMemPoolEntryRef> pending;
        const auto &by_fee = m_mempool->mapTx.get<modified_feerate>();
        for (const auto &entry : by_fee) {
            if (pending.size() == MAX_CANDIDATES ||
                blockFitter.isBelowBlockMinFeeRate(entry->GetModifiedFeeRate())) {
                break;
            }
            pending.push_back(entry);
        }

        const auto price_tx = [](const CTransaction &tx,
                                 const std::vector<lotus::v2::Coin> &resolved) {
            return lotus::v2::PriceP05Transaction(
                tx.ToV2Transaction(), lotus::v2::DefaultTxProfile,
                GetActiveV2ChainId(), resolved, NodeV2VmProfile(), NodeV2VmCost());
        };
        std::vector<lotus::v2::P05PricedTransaction> trial_prices{
            price_tx(*block.vtx.front(), {})};

        CBlockIndex candidate(block.GetBlockHeader());
        candidate.pprev = &parent;
        const int lock_flags =
            DeploymentActiveAfter(&parent, params, Consensus::DEPLOYMENT_CSV)
                ? LOCKTIME_VERIFY_SEQUENCE
                : 0;
        auto &base_coins = m_chainstate.CoinsTip();
        struct SelectedTx {
            size_t body_index;
            uint64_t fee_share;
        };
        std::map<TxId, SelectedTx> selected;
        std::set<COutPoint> spent;
        bool added;
        do {
            added = false;
            std::erase_if(pending, [&](const CTxMemPoolEntryRef &entry) {
                if (fees.size() == MAX_ORDINARY) {
                    return true;
                }
                const CTransaction &tx = entry->GetTx();
                TxValidationState state;
                if (tx.nVersion != 7 || tx.IsCoinBase() ||
                    V2NativeOutputBelowMinimum(tx) ||
                    !blockFitter.testTxFits(entry->GetTxSize(),
                                            entry->GetSigChecks()) ||
                    !ContextualCheckTransaction(params, tx, state, nHeight,
                                                m_lock_time_cutoff)) {
                    return true;
                }

                CTxUndo tx_undo;
                tx_undo.vprevout.resize(tx.vin.size());
                std::vector<int> heights(tx.vin.size());
                std::set<COutPoint> inputs;
                for (size_t i = 0; i < tx.vin.size(); ++i) {
                    const auto &input = tx.vin[i];
                    if (input.nFlags == 3) continue;
                    const auto &outpoint = input.prevout;
                    if (spent.contains(outpoint) ||
                        !inputs.insert(outpoint).second) {
                        return true;
                    }

                    std::optional<Coin> coin = base_coins.GetCoin(outpoint);
                    if (auto it = selected.find(outpoint.GetTxId());
                        it != selected.end()) {
                        const auto &outputs = block.vtx[it->second.body_index]->vout;
                        if (outpoint.GetN() >= outputs.size() ||
                            outputs[outpoint.GetN()].scriptPubKey.IsUnspendable() ||
                            (outputs[outpoint.GetN()].nFlags &
                             lotus::v2::OUTPUT_FLAG_IS_BURN) != 0) {
                            return true;
                        }
                        coin.emplace(outputs[outpoint.GetN()], nHeight, false,
                                     it->second.fee_share);
                    }
                    // A mempool parent may qualify later in this pass.
                    if (!coin) return false;
                    if (coin->GetTxOut().IsLegacy()) return true;
                    heights[i] = coin->GetHeight();
                    tx_undo.vprevout[i] = std::move(*coin);
                }

                Amount fee;
                if (!Consensus::CheckTxInputsFromSpentCoins(
                        tx, tx_undo.vprevout, state, nHeight, fee) ||
                    fee != entry->GetFee() ||
                    !SequenceLocks(tx, lock_flags, heights, candidate)) {
                    return true;
                }
                const auto total_fee = blockFitter.nFees.CheckedAdd(fee);
                if (!total_fee || !MoneyRange(*total_fee)) return true;

                block.vtx.push_back(entry->GetSharedTx());
                fees.push_back(fee);
                bool affordable = false;
                try {
                    auto resolved = V2ResolvedSpendCoins(tx, tx_undo.vprevout,
                                                        parent);
                    trial_prices.push_back(price_tx(tx, resolved));
                    const V2IndexedBlockPricing pricing{fee_context.byte_index,
                                                        trial_prices};
                    affordable = claim(pricing, expired().size()).limit >= dust;
                } catch (const std::invalid_argument &) {
                    // Indexed floor, concentration, or invalid witness cost.
                }
                if (!affordable) {
                    block.vtx.pop_back();
                    fees.pop_back();
                    if (trial_prices.size() > block.vtx.size()) {
                        trial_prices.pop_back();
                    }
                    return true;
                }

                undo.vtxundo.push_back(std::move(tx_undo));
                spent.merge(inputs);
                selected.emplace(
                    tx.GetId(), SelectedTx{block.vtx.size() - 1,
                                           V2FeePerSpendableOutput(tx, fee)});
                AddToBlock(entry);
                added = true;
                return true;
            });
        } while (added && !pending.empty());

        // Validation consumes CTOR body order. Align the fees and undo to the
        // same order even when a child sorts before its selected parent.
        auto &entries = pblocktemplate->entries;
        std::sort(entries.begin() + 1, entries.end(),
                  [](const auto &a, const auto &b) {
                      return a.tx->GetId() < b.tx->GetId();
                  });
        auto unordered_undo = std::move(undo.vtxundo);
        undo.vtxundo.clear();
        for (size_t i = 1; i < entries.size(); ++i) {
            block.vtx[i] = entries[i].tx;
            fees[i - 1] = entries[i].fees;
            const auto index = selected.at(entries[i].tx->GetId()).body_index;
            undo.vtxundo.push_back(std::move(unordered_undo[index - 1]));
        }
    }

    const auto swept = expired();
    const auto prices = price();
    const V2IndexedBlockPricing pricing{fee_context.byte_index, prices};
    auto &shares = pblocktemplate->coinbaseShares;
    shares.claim = claim(pricing, swept.size());
    shares.miner = shares.claim.limit;
    if (shares.miner < dust) {
        throw std::runtime_error("Indexed coinbase claim is below the payout dust limit");
    }
    miner_output.nValue = shares.miner;
    SetCoinbaseOutputs(coinbase, {miner_output});
    block.vtx.front() = MakeTransactionRef(std::move(coinbase));
    auto &coinbase_entry = pblocktemplate->entries.front();
    coinbase_entry.tx = block.vtx.front();
    coinbase_entry.fees = -blockFitter.nFees;
    coinbase_entry.sigChecks = 0;

    Amount expiry_burn = Amount::zero();
    for (const auto &coin : swept) {
        if (coin.output.HasToken()) continue;
        const auto next = expiry_burn.CheckedAdd(int64_t(coin.output.value) * SATOSHI);
        if (!next || !MoneyRange(*next)) {
            throw std::runtime_error("Indexed mining expired value out of range");
        }
        expiry_burn = *next;
    }
    // Price the final payout shape and compute the same monetary transition
    // validation will carry into the state root.
    const auto final_prices = price();
    const V2IndexedBlockPricing final_pricing{fee_context.byte_index, final_prices};
    const auto transition = V2BlockMonetaryTransition(
        block, parent_state, fees, swept.size(), expiry_burn, &final_pricing);
    block.SetSize(GetSerializeSize(block));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    block.hashStateRoot = ComputeV2BlockStateRoot(
        block, parent.GetBlockHash(), nHeight, m_lock_time_cutoff,
        V2BlockMonetaryCarryForward{parent_state, transition.state,
                                     std::span<const Amount>(fees)});
    if (block.hashStateRoot.IsNull()) {
        throw V2StateCacheError("Indexed mining parent history unavailable");
    }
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

    if (consensusParams.enableV2IndexedFee) {
        BuildIndexedTemplate(payout, *pindexPrev);
        BlockValidationState state;
        if (test_block_validity &&
            !TestBlockValidity(
                state, chainParams, m_chainstate, *pblock, pindexPrev,
                GetAdjustedTime,
                BlockValidationOptions(blockFitter.getMaxGeneratedBlockSize())
                    .withCheckPoW(false)
                    .withCheckMerkleRoot(false))) {
            throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s",
                                               __func__, state.ToString()));
        }
        m_last_block_num_txs = blockFitter.nBlockTx;
        m_last_block_size = blockFitter.nBlockSize;
        return std::move(pblocktemplate);
    }

    bool shouldAddFinalizedTxs =
        m_avalanche && add_finalized_txs &&
        m_avalanche->isPreconsensusActivated(pindexPrev);

    avalanche::MempoolBatchAnnouncement finalized_batch;
    const bool has_finalized_batch =
        m_avalanche &&
        m_avalanche->getFinalizedBatchForBlock(pindexPrev->GetBlockHash(),
                                               finalized_batch);

    bool use_speculative_overlay = false;
    std::optional<lotus::v2::MempoolOverlayLayer> selected_overlay;

    if (m_mempool) {
        LOCK(m_mempool->cs);
        m_mempool->SyncMerklixOverlayToTip(
            pindexPrev->GetBlockHash(), uint64_t(nHeight),
            uint64_t(pindexPrev->GetMedianTimePast()));
        const auto &overlay_mgr = m_mempool->GetMerklixOverlay();
        const auto &spec_overlay = overlay_mgr.GetSpeculativeOverlay();
        const auto &frozen_epochs = overlay_mgr.GetFrozenEpochs();

        m_used_policy_overlay =
            !shouldAddFinalizedTxs && !has_finalized_batch &&
            !m_skip_policy_overlay &&
            addPolicyOverlay(*m_mempool, pindexPrev->GetBlockHash());

        auto try_use_overlay_layer =
            [&](const lotus::v2::MempoolOverlayLayer &layer)
                EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) -> bool {
            if (layer.GetTxCount() == 0) {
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
                    !CheckTx(*tx, (*entry)->GetFee())) {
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

        // These precomputed sets can hold a loser the drop hasn't reached.
        const bool avoid_policy_inputs{
            m_mempool->Policy().RestrictsOrdinarySelection(
                pindexPrev->GetBlockHash())};
        if (!use_speculative_overlay && !shouldAddFinalizedTxs &&
            !m_used_policy_overlay && !avoid_policy_inputs) {
            for (auto it = frozen_epochs.rbegin(); it != frozen_epochs.rend();
                 ++it) {
                if (try_use_overlay_layer(*it)) {
                    break;
                }
            }
        }

        if (!use_speculative_overlay && !shouldAddFinalizedTxs &&
            !m_used_policy_overlay && !avoid_policy_inputs &&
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
    if (!IsCoinbaseVersion(coinbase_version) ||
        (coinbase_version != 7 && !consensusParams.allowLegacyCoinbase)) {
        throw std::runtime_error(strprintf(
            "%s: coinbase version %u is not allowed on this network",
            __func__, coinbase_version));
    }
    CMutableTransaction coinbaseTx = CreateCoinbaseShell(
        coinbase_version, pindexPrev->GetBlockHash(), nHeight);

    CoinbasePayees payees;
    if (m_avalanche && m_avalanche->isQuorumEstablished()) {
        std::vector<CScript> stakingRewardsPayoutScripts;
        if (IsStakingRewardsActivated(consensusParams, pindexPrev) &&
            m_avalanche->getStakingRewardWinners(pindexPrev->GetBlockHash(),
                                                 stakingRewardsPayoutScripts) &&
            !stakingRewardsPayoutScripts.empty()) {
            payees.staking = stakingRewardsPayoutScripts[0];
        }
        if (IsTreasuryActivated(consensusParams, pindexPrev)) {
            m_avalanche->getTreasuryRewardWinner(pindexPrev->GetBlockHash(),
                                                 payees.treasurySlate);
        }
    }

    {
        std::vector<Amount> tx_fees;
        tx_fees.reserve(pblock->vtx.size() - 1);
        for (size_t i = 1; i < pblocktemplate->entries.size(); ++i) {
            tx_fees.push_back(pblocktemplate->entries[i].fees);
        }
        std::shared_ptr<const lotus::v2::SmtNode> parent_utxo_root;
        lotus::v2::MonetaryState parent_mon_state;
        if (!GetV2BlockStateSnapshot(pindexPrev->GetBlockHash(),
                                     parent_utxo_root, parent_mon_state)) {
            throw std::runtime_error(strprintf(
                "%s: native state of the parent is unavailable", __func__));
        }
        const auto transactions = std::span(pblock->vtx).subspan(1);
        pblocktemplate->coinbaseShares = PayCoinbaseShares(
            coinbaseTx, payout, payees, transactions, tx_fees, pblock->nBits,
            parent_mon_state,
            V2BlockExpiredSweep(parent_utxo_root, transactions, nHeight)
                .size());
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

bool BlockAssembler::CheckTx(const CTransaction &tx, Amount fee) const {
    // The mempool refuses a transaction below the consensus fee floor, but one
    // that reaches the template by another path must not make it invalid.
    if (fee < V2OrdinaryFeeFloor(tx)) {
        return false;
    }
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

        // Move the entry out before pop() destroys it.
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
        if (!CheckTx(entry->GetTx(), entry->GetFee())) {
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

    // A finalized transaction below the consensus fee floor stays out, and so
    // do its finalized descendants.
    std::unordered_set<TxId, SaltedTxIdHasher> excluded;
    mempool.finalizedTxs.forEachLeaf([&](const CTxMemPoolEntryRef &entry) {
        if (entry->GetFee() < V2OrdinaryFeeFloor(entry->GetTx())) {
            excluded.insert(entry->GetTx().GetId());
        }
        return true;
    });
    for (bool grew = !excluded.empty(); grew;) {
        grew = false;
        mempool.finalizedTxs.forEachLeaf([&](const CTxMemPoolEntryRef &entry) {
            if (excluded.count(entry->GetTx().GetId())) {
                return true;
            }
            for (const CTxIn &in : entry->GetTx().vin) {
                if (excluded.count(in.prevout.GetTxId())) {
                    excluded.insert(entry->GetTx().GetId());
                    grew = true;
                    break;
                }
            }
            return true;
        });
    }

    mempool.finalizedTxs.forEachLeaf(
        [this, &mempool, &excluded](const CTxMemPoolEntryRef &entry) {
            // A tx can be added if it exists in the mempool. Otherwise this
            // means that a block connected but is not yet finalized containing
            // this tx.
            if (mempool.exists(entry->GetTx().GetId()) &&
                !excluded.count(entry->GetTx().GetId())) {
                AddToBlock(entry);
            }
            return true;
        });
}
} // namespace node
