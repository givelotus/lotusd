// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2020-2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>

#include <node/context.h>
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
#include <util/thread.h>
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

TemplatePolicyState TemplatePolicyStateOn(const CTxMemPool &mempool,
                                          const BlockHash &tip) {
    const MempoolPolicy &policy{mempool.Policy()};
    return {policy.TemplateOverlay(tip), policy.LatestFrozenOverlay(tip),
            policy.RestrictsOrdinarySelection(tip),
            policy.TemplateHoldsOverlayOnly(tip)};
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
    tmpl.block_size_limit = built.block_size_limit;
    tmpl.template_valid = true;
    return tmpl;
}

TemplateBuilder::TemplateBuilder(ChainstateManager &chainman,
                                 const CTxMemPool &mempool,
                                 const avalanche::Processor *avalanche,
                                 SnapshotPublisher &publisher)
    : m_chainman(chainman), m_mempool(mempool), m_avalanche(avalanche),
      m_publisher(publisher) {}

TemplateBuilder::~TemplateBuilder() { Stop(); }

void TemplateBuilder::Start() {
    if (m_thread.joinable()) return;
    m_thread = std::thread(&util::TraceThread, "tmplbuild", [this] { Run(); });
}

void TemplateBuilder::Stop() {
    {
        std::lock_guard lock(m_mutex);
        m_stop = true;
    }
    m_cv.notify_all();
    if (m_thread.joinable()) m_thread.join();
}

bool TemplateBuilder::BuildAgain(std::chrono::microseconds since_built,
                                 std::chrono::microseconds build_took) {
    // Building holds the chain lock: for a change of the mempool alone, at
    // most a twentieth of the time goes to it.
    static constexpr int BUILD_SHARE{20};
    return since_built >= BUILD_SHARE * build_took;
}

TemplateBuilder::Key TemplateBuilder::CurrentKey() const {
    const CBlockIndex *tip{
        WITH_LOCK(g_best_block_mutex, return g_best_block)};
    if (!tip) tip = WITH_LOCK(::cs_main, return m_chainman.ActiveTip());
    Key key;
    if (!tip) return key;
    key.tip = tip->GetBlockHash();
    // Before the policy: a transaction counted here is one the build sees.
    key.transactions_updated = m_mempool.GetTransactionsUpdated();
    key.policy = TemplatePolicyStateOn(m_mempool, key.tip);
    return key;
}

bool TemplateBuilder::Serves(const PreparedTemplate *prepared, const Key &key,
                             Want want) {
    if (!prepared || key.tip.IsNull() ||
        prepared->tmpl->prev_block_hash != key.tip ||
        !(prepared->policy == key.policy)) {
        return false;
    }
    if (key.policy.overlay_only ||
        prepared->transactions_updated == key.transactions_updated) {
        return true;
    }
    // The mempool changed and the template holds it.
    if (want == Want::CURRENT) return false;
    // A request waits for a build this cheap rather than take an older
    // template; the thread alone waits its share of the time.
    static constexpr std::chrono::milliseconds CHEAP_BUILD{50};
    if (want == Want::REQUEST && prepared->build_took < CHEAP_BUILD) {
        return false;
    }
    return !BuildAgain(std::chrono::duration_cast<std::chrono::microseconds>(
                           std::chrono::steady_clock::now() -
                           prepared->built_at),
                       prepared->build_took);
}

bool TemplateBuilder::Build(const Key &key) {
    BlockAssembler::Options options;
    ApplyArgsManOptions(gArgs, options);
    // A request pays its own payee: this coinbase is only the one the
    // template is checked with.
    const CTxOut payout{options.coinbase_version == 7
                            ? OpTrueOutput(Amount::zero())
                            : CTxOut(Amount::zero(), CScript() << OP_TRUE)};
    const auto started{std::chrono::steady_clock::now()};
    auto next{std::make_shared<PreparedTemplate>()};
    try {
        const std::unique_ptr<CBlockTemplate> built{
            BlockAssembler{BlockFitter(m_chainman.GetConfig()),
                           m_chainman.ActiveChainstate(), &m_mempool, options,
                           m_avalanche}
                .CreateNewBlock(payout)};
        const CBlockIndex *prev{WITH_LOCK(
            ::cs_main, return m_chainman.m_blockman.LookupBlockIndex(
                           built->block.hashPrevBlock))};
        if (!prev) throw std::runtime_error("template parent is unknown");
        auto tmpl{std::make_shared<MiningTemplateSnapshot>(
            MiningTemplateOf(*built, *prev, m_publisher.AllocateTemplateId()))};
        tmpl->transactions_updated = key.transactions_updated;
        tmpl->EnsureRoots();
        // CreateNewBlock checked it as a block.
        tmpl->validated = true;
        m_publisher.RecordMiningTemplate(*tmpl);
        next->tmpl = std::move(tmpl);
        next->prev = prev;
    } catch (const std::exception &e) {
        std::lock_guard lock(m_mutex);
        m_last_error = e.what();
        ++m_builds;
        m_cv.notify_all();
        return false;
    }
    next->policy = key.policy;
    next->transactions_updated = key.transactions_updated;
    next->built_at = std::chrono::steady_clock::now();
    next->build_took = std::chrono::duration_cast<std::chrono::microseconds>(
        next->built_at - started);
    {
        std::lock_guard lock(m_mutex);
        m_prepared = std::move(next);
        m_last_error.clear();
        ++m_builds;
    }
    m_cv.notify_all();
    return true;
}

void TemplateBuilder::Run() {
    // How often the tip, the policy and the mempool are looked at when
    // nobody asks.
    static constexpr std::chrono::milliseconds POLL{5};
    // After a failed build, the next is tried this much later unless asked.
    static constexpr std::chrono::milliseconds RETRY{250};
    bool failed{false};
    while (true) {
        bool asked;
        bool current;
        {
            std::unique_lock lock(m_mutex);
            m_cv.wait_for(lock, failed ? RETRY : POLL,
                          [&] { return m_stop || m_wanted; });
            if (m_stop) return;
            asked = m_wanted;
            current = m_current_wanted;
            m_wanted = false;
            m_current_wanted = false;
        }
        // Nobody mines during initial sync: no template is built for every
        // block it connects, unless asked for.
        if (!asked && !MayHandOutBlockTemplate(
                          m_chainman.GetParams(),
                          m_chainman.IsInitialBlockDownload())) {
            continue;
        }
        const Key key{CurrentKey()};
        if (key.tip.IsNull()) continue;
        std::shared_ptr<const PreparedTemplate> prepared;
        {
            std::lock_guard lock(m_mutex);
            prepared = m_prepared;
        }
        if (Serves(prepared.get(), key,
                   current ? Want::CURRENT
                           : asked ? Want::REQUEST : Want::THREAD)) {
            failed = false;
            continue;
        }
        std::lock_guard build_lock(m_build_mutex);
        failed = !Build(key);
    }
}

std::shared_ptr<const PreparedTemplate> TemplateBuilder::Get(bool current) {
    const auto deadline{std::chrono::steady_clock::now() +
                        std::chrono::seconds(60)};
    while (true) {
        const Key key{CurrentKey()};
        std::shared_ptr<const PreparedTemplate> prepared;
        uint64_t builds;
        {
            std::lock_guard lock(m_mutex);
            prepared = m_prepared;
            builds = m_builds;
        }
        if (Serves(prepared.get(), key,
                   current ? Want::CURRENT : Want::REQUEST)) {
            return prepared;
        }
        if (!m_thread.joinable()) {
            std::lock_guard build_lock(m_build_mutex);
            if (!Build(key)) {
                std::lock_guard lock(m_mutex);
                throw std::runtime_error(m_last_error);
            }
            continue;
        }
        std::unique_lock lock(m_mutex);
        m_wanted = true;
        m_current_wanted = m_current_wanted || current;
        m_cv.notify_all();
        m_cv.wait_until(lock,
                        std::min(deadline, std::chrono::steady_clock::now() +
                                               std::chrono::milliseconds(250)),
                        [&] { return m_stop || m_builds != builds; });
        if (m_stop) throw std::runtime_error("shutting down");
        if (m_builds != builds && !m_last_error.empty()) {
            throw std::runtime_error(m_last_error);
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("no block template was built in time");
        }
    }
}

TemplateBuilder &TemplateBuilderOf(NodeContext &node) {
    static GlobalMutex g_lazy_builder_mutex;
    LOCK(g_lazy_builder_mutex);
    if (!node.template_builder) {
        node.template_builder = std::make_unique<TemplateBuilder>(
            *Assert(node.chainman), *Assert(node.mempool), node.avalanche.get(),
            node.snapshot_publisher ? *node.snapshot_publisher
                                    : GetGlobalSnapshotPublisher());
    }
    return *node.template_builder;
}

TemplateBlock BlockFromTemplate(const PreparedTemplate &prepared,
                                const CTxOut &payout,
                                uint32_t coinbase_version,
                                const avalanche::Processor *avalanche,
                                const CChainParams &chainparams,
                                int64_t adjusted_time) {
    const MiningTemplateSnapshot &tmpl{*prepared.tmpl};
    const Consensus::Params &params{chainparams.GetConsensus()};
    // INHERITED-FORMAT-ONLY: versions 1 and 2 where allowLegacyTransactions
    // is set.
    if (!IsCoinbaseVersion(coinbase_version) ||
        (coinbase_version != 7 && !params.allowLegacyTransactions)) {
        throw std::runtime_error(
            strprintf("coinbase version %u is not allowed on this network",
                      coinbase_version));
    }
    if ((coinbase_version == 7) == payout.IsLegacy()) {
        throw std::invalid_argument(
            "Coinbase payout kind does not match its transaction version");
    }
    TemplateBlock out;
    CMutableTransaction coinbase{CreateCoinbaseShell(
        coinbase_version, tmpl.prev_block_hash, tmpl.next_height)};
    // The claim does not depend on the coinbase: its size is only bounded.
    out.payees = GetCoinbasePayees(avalanche, params, tmpl.prev_block_hash,
                                   tmpl.next_height - 1);
    out.shares = SplitCoinbaseClaim(out.payees, tmpl.block_reward);
    PayCoinbaseShares(coinbase, payout, out.payees, out.shares);
    if (GetSerializeSize(coinbase) > lotus::v2::MAX_COINBASE_BYTES) {
        throw std::runtime_error(strprintf(
            "coinbase of %d bytes with %d outputs is over the maximum "
            "coinbase size of %d bytes",
            GetSerializeSize(coinbase), coinbase.vout.size(),
            lotus::v2::MAX_COINBASE_BYTES));
    }
    CBlock &block{out.block};
    block.nHeaderVersion = tmpl.nHeaderVersion;
    block.hashPrevBlock = tmpl.prev_block_hash;
    block.nHeight = uint64_t(tmpl.next_height);
    block.nBits = tmpl.nBits;
    block.nNonce = 0;
    block.SetBlockTime(std::max<int64_t>(tmpl.min_time, adjusted_time));
    // Regtest lets a late block use the minimum difficulty.
    if (params.fPowAllowMinDifficultyBlocks) {
        block.nBits = GetNextWorkRequired(prepared.prev, &block, chainparams);
    }
    block.vtx.reserve(1 + tmpl.non_coinbase_txs.size());
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
    block.vtx.insert(block.vtx.end(), tmpl.non_coinbase_txs.begin(),
                     tmpl.non_coinbase_txs.end());
    tmpl.EnsureRoots();
    block.hashMerkleRoot =
        ComputeV2TxRootFromSubtreeA(*block.vtx[0], tmpl.subtree_a_root);
    block.hashStateRoot =
        ComputeV2StateRootFromTemplate(tmpl.v2_base_state, block.nBits);
    block.SetSize(GetSerializeSize(block));
    return out;
}

std::optional<int64_t> BlockAssembler::m_last_block_num_txs{std::nullopt};
std::optional<int64_t> BlockAssembler::m_last_block_size{std::nullopt};

bool BlockAssembler::addPolicyOverlay(const CTxMemPool &mempool,
                                      const CBlockIndex *pindexPrev) {
    AssertLockHeld(mempool.cs);
    const BlockHash tip{pindexPrev->GetBlockHash()};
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
                        !fitter.testTxFits(tx->GetTotalSize(), held->sig_checks,
                                           BlockFitter::ScriptCost(*tx)) ||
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
                    !fitter.testTxFits(tx->GetTotalSize(), (*it)->GetSigChecks(),
                                       BlockFitter::ScriptCost(*tx)) ||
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
            // The block holds the layer whole or not at all: one the fee
            // floor would cut matches no peer's frozen set. An older layer
            // is a subset, which only lowers the floor.
            std::vector<std::pair<const CTransaction *, Amount>> offered;
            offered.reserve(selected.size());
            for (const auto &entry : selected) {
                offered.emplace_back(entry.tx.get(), entry.fees);
            }
            const std::vector<bool> kept{SelectAtFeeFloor(pindexPrev, offered)};
            usable = std::find(kept.begin(), kept.end(), false) == kept.end();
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
    pblocktemplate->block_size_limit =
        m_chainstate.m_blockman.NextBlockSizeLimit(pindexPrev).limit;
    blockFitter.setBlockSizeLimit(pblocktemplate->block_size_limit);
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
        // With Snowstorm on for the tip a block holds what the nodes froze,
        // or, without a usable overlay, nothing but its coinbase.
        const bool overlay_only{
            m_mempool->Policy().TemplateHoldsOverlayOnly(pindexPrev->GetBlockHash())};
        m_used_policy_overlay =
            !shouldAddFinalizedTxs && !m_skip_policy_overlay &&
            addPolicyOverlay(*m_mempool, pindexPrev);

        auto try_use_overlay_layer =
            [&](const lotus::v2::MempoolOverlayLayer &layer)
                EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) -> bool {
            if (m_used_policy_overlay || overlay_only || avoid_policy_inputs ||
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

        if (!use_speculative_overlay && !m_used_policy_overlay &&
            !overlay_only) {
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

    // The fee floor: every transaction of the block pays for its cost at a
    // rate that the block's whole cost fixes. A speculative overlay was
    // taken only if all of it meets the floor together. This runs on the
    // ordered template, so that among transactions paying the same rate
    // every assembler keeps the same ones.
    if (!use_speculative_overlay) {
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
        !TestBlockValidity(
            state, chainParams, m_chainstate, *pblock, pindexPrev,
            GetAdjustedTime,
            BlockValidationOptions()
                .withCheckPoW(false)
                .withCheckMerkleRoot(false))) {
        if (m_used_policy_overlay) {
            // The overlay never decides validity. Mine without it: an
            // ordinary selection, or the coinbase alone where only an overlay
            // may fill the block.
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

std::vector<bool> SelectForFeeFloor(
    const lotus::v2::MonetaryState &parent, uint64_t block_size_limit,
    uint64_t dust_limit,
    const std::vector<std::pair<const CTransaction *, Amount>> &txs) {
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    std::vector<lotus::v2::FeeFloorCandidate> candidates;
    candidates.reserve(txs.size());
    for (const auto &[tx, fee] : txs) {
        // A transaction that cannot be priced, or whose fee does not cover
        // its token burn, is in no valid block: it is offered at a cost no
        // fee meets.
        const std::optional<uint64_t> cost = V2TransactionLinearCost(*tx);
        const Amount beyond_burn = fee - TokenOutputBurn(*tx, dust_limit);
        if (!cost || beyond_burn < Amount::zero()) {
            candidates.push_back({std::numeric_limits<uint64_t>::max(), 0});
            continue;
        }
        candidates.push_back({*cost, uint64_t(beyond_burn / SATOSHI)});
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
    lotus::v2::MonetaryState parent;
    if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                     uint64_t(pindexPrev->nHeight), parent)) {
        throw std::runtime_error(strprintf(
            "%s: parent monetary state is unavailable", __func__));
    }
    return SelectForFeeFloor(
        parent, m_chainstate.m_blockman.NextBlockSizeLimit(pindexPrev).limit,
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
