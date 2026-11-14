// Copyright (c) 2024-2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <avalanche/treasury.h>

#include <primitives/v2_outputs.h>

#include <avalanche/processor.h>
#include <blockindex.h>
#include <cashaddrenc.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/params.h>
#include <key_io.h>
#include <logging.h>
#include <lotus_v2/node_profile.h>
#include <lotus_v2/vendor/blake3/blake3.h>
#include <primitives/block.h>
#include <script/script.h>
#include <script/standard.h>
#include <streams.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <set>

namespace avalanche {

namespace {

CTxDestination TryDecodeAnyDestination(const std::string &addrStr) {
    // 1. Try active chainparams first
    CTxDestination dest = DecodeDestination(addrStr, Params());
    if (IsValidDestination(dest)) {
        return dest;
    }

    // 2. If addrStr has an explicit prefix:payload, try CashAddr decoding with
    // that prefix directly (supports lotus:, ecash:, bitcoincash:, bchreg:, etc.)
    const size_t colonPos = addrStr.find(':');
    if (colonPos != std::string::npos && colonPos > 0) {
        const std::string prefix = ToLower(addrStr.substr(0, colonPos));
        const CashAddrContent content = DecodeCashAddrContent(addrStr, prefix);
        dest = DecodeCashAddrDestination(content);
        if (IsValidDestination(dest)) {
            return dest;
        }
    } else {
        // Prefixless CashAddr: try common prefixes
        for (const char *prefix : {"lotus", "ecash", "bitcoincash", "bchreg",
                                   "ecregtest", "bchtest", "ectest"}) {
            const CashAddrContent content =
                DecodeCashAddrContent(addrStr, prefix);
            dest = DecodeCashAddrDestination(content);
            if (IsValidDestination(dest)) {
                return dest;
            }
        }
    }

    // 3. Try Mainnet / Testnet / Regtest chainparams (both ecash and bitcoincash)
    for (const ChainType ct :
         {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        for (const bool ecashOpt : {false, true}) {
            CChainParams::ChainOptions opts{};
            opts.ecash = ecashOpt;
            std::unique_ptr<const CChainParams> cp;
            switch (ct) {
                case ChainType::MAIN:
                    cp = CChainParams::Main(opts);
                    break;
                case ChainType::TESTNET:
                    cp = CChainParams::TestNet(opts);
                    break;
                case ChainType::REGTEST:
                    cp = CChainParams::RegTest(opts);
                    break;
            }
            if (cp) {
                dest = DecodeDestination(addrStr, *cp);
                if (IsValidDestination(dest)) {
                    return dest;
                }
            }
        }
    }

    return CNoDestination{};
}

} // namespace

bool IsValidTreasuryOutputs(const std::vector<CTxOut> &outputs,
                            std::optional<Amount> expectedTotalReward) {
    if (outputs.empty() || outputs.size() > MAX_TREASURY_OUTPUTS) {
        return false;
    }
    if (expectedTotalReward.has_value() &&
        (!MoneyRange(*expectedTotalReward) ||
         *expectedTotalReward <= Amount::zero())) {
        return false;
    }

    Amount sum = Amount::zero();
    for (const CTxOut &out : outputs) {
        if (!MoneyRange(out.nValue) || out.nValue <= Amount::zero()) {
            return false;
        }
        if (out.scriptPubKey.empty() ||
            out.scriptPubKey.size() > MAX_SCRIPT_SIZE) {
            return false;
        }
        const std::optional<Amount> next = sum.CheckedAdd(out.nValue);
        if (!next || !MoneyRange(*next)) {
            return false;
        }
        sum = *next;
    }

    if (expectedTotalReward.has_value() && sum != *expectedTotalReward) {
        return false;
    }
    return true;
}

std::vector<CTxOut> ComputeProportionalTreasuryOutputs(
    const std::vector<std::pair<CScript, uint32_t>> &templateEntries,
    Amount totalTreasuryReward) {
    if (templateEntries.empty() ||
        templateEntries.size() > MAX_TREASURY_OUTPUTS ||
        !MoneyRange(totalTreasuryReward) ||
        totalTreasuryReward <= Amount::zero()) {
        return {};
    }

    uint64_t totalWeight = 0;
    for (const auto &[script, weight] : templateEntries) {
        if (script.empty() || script.size() > MAX_SCRIPT_SIZE || weight == 0) {
            return {};
        }
        totalWeight += weight;
    }
    if (totalWeight == 0) {
        return {};
    }

    const int64_t totalSats = totalTreasuryReward / SATOSHI;
    if (totalSats < static_cast<int64_t>(templateEntries.size())) {
        return {};
    }

    std::vector<CTxOut> outputs;
    outputs.reserve(templateEntries.size());

    int64_t allocatedSats = 0;
    for (const auto &[script, weight] : templateEntries) {
        const int64_t shareSats = static_cast<int64_t>(
            (static_cast<__uint128_t>(totalSats) * weight) / totalWeight);
        allocatedSats += shareSats;
        outputs.emplace_back(shareSats * SATOSHI, script);
    }

    const int64_t remainderSats = totalSats - allocatedSats;
    outputs[0].nValue += remainderSats * SATOSHI;

    if (!IsValidTreasuryOutputs(outputs, totalTreasuryReward)) {
        return {};
    }
    return outputs;
}

std::vector<CTxOut> ScaleTreasuryOutputs(const std::vector<CTxOut> &slate,
                                         Amount share, Amount dustLimit) {
    if (!IsValidTreasuryOutputs(slate) || !MoneyRange(share) ||
        share <= Amount::zero()) {
        return {};
    }
    // A valid slate's values are positive and sum within MAX_MONEY.
    __uint128_t total = 0;
    for (const CTxOut &out : slate) {
        total += static_cast<uint64_t>(out.nValue / SATOSHI);
    }
    const auto shareAtoms = static_cast<__uint128_t>(share / SATOSHI);

    std::vector<CTxOut> scaled;
    scaled.reserve(slate.size());
    int64_t allocated = 0;
    for (const CTxOut &out : slate) {
        const auto atoms = static_cast<int64_t>(
            shareAtoms * static_cast<uint64_t>(out.nValue / SATOSHI) / total);
        allocated += atoms;
        scaled.emplace_back(atoms * SATOSHI, out.scriptPubKey);
    }
    scaled[0].nValue += share - allocated * SATOSHI;

    std::vector<CTxOut> kept;
    Amount folded = Amount::zero();
    for (CTxOut &out : scaled) {
        if (out.nValue < dustLimit) {
            folded += out.nValue;
        } else {
            kept.push_back(std::move(out));
        }
    }
    if (kept.empty()) {
        return {};
    }
    kept[0].nValue += folded;
    return kept;
}

bool ParseTreasuryAddressEntry(const std::string &entry, CScript &scriptOut,
                               uint32_t &weightOut) {
    const std::string trimmed = util::TrimString(entry);
    if (trimmed.empty()) {
        return false;
    }

    std::string targetStr = trimmed;
    weightOut = DEFAULT_TREASURY_OUTPUT_WEIGHT;

    const size_t lastColon = trimmed.rfind(':');
    if (lastColon != std::string::npos && lastColon > 0 &&
        lastColon + 1 < trimmed.size()) {
        const std::string suffix = trimmed.substr(lastColon + 1);
        const bool allDigits =
            !suffix.empty() && suffix.size() <= 10 &&
            std::all_of(suffix.begin(), suffix.end(),
                        [](char c) { return c >= '0' && c <= '9'; });
        if (allDigits) {
            uint64_t parsedWeight = 0;
            for (char c : suffix) {
                parsedWeight = parsedWeight * 10 + static_cast<uint64_t>(c - '0');
            }
            if (parsedWeight == 0 ||
                parsedWeight > std::numeric_limits<uint32_t>::max()) {
                return false;
            }
            weightOut = static_cast<uint32_t>(parsedWeight);
            targetStr = util::TrimString(trimmed.substr(0, lastColon));
            if (targetStr.empty()) {
                return false;
            }
        }
    }

    const CTxDestination dest = TryDecodeAnyDestination(targetStr);
    if (IsValidDestination(dest)) {
        scriptOut = GetScriptForDestination(dest);
        return !scriptOut.empty() && scriptOut.size() <= MAX_SCRIPT_SIZE;
    }

    if (IsHex(targetStr) && (targetStr.size() % 2 == 0)) {
        const std::vector<uint8_t> raw = ParseHex(targetStr);
        scriptOut = CScript(raw.begin(), raw.end());
        return !scriptOut.empty() && scriptOut.size() <= MAX_SCRIPT_SIZE;
    }

    return false;
}

TreasuryContenderId
TreasuryContenderId::ComputeId(const BlockHash &prevblockhash,
                               const std::vector<CTxOut> &outputs) {
    static constexpr const char *kDomainTag = "lotus.v2.ava.treasury_contender";
    uint8_t key[BLAKE3_KEY_LEN]{};
    std::memcpy(key, kDomainTag,
                std::min(std::strlen(kDomainTag), size_t(BLAKE3_KEY_LEN)));

    DataStream ss{};
    ss << prevblockhash;
    WriteCompactSize(ss, outputs.size());
    for (const CTxOut &out : outputs) {
        ss << out;
    }

    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, key);
    blake3_hasher_update(&hasher, UCharCast(ss.data()), ss.size());

    uint256 result;
    blake3_hasher_finalize(&hasher, result.begin(), BLAKE3_OUT_LEN);
    return TreasuryContenderId(result);
}

void TreasuryContenderCache::eraseTrackedBlock(const BlockHash &blockhash) {
    auto &mwHashView = manualWinners.get<by_treasury_prevblockhash>();
    auto [mwBegin, mwEnd] = mwHashView.equal_range(blockhash);
    mwHashView.erase(mwBegin, mwEnd);

    auto &cHashView = contenders.get<by_treasury_prevblockhash>();
    auto [cBegin, cEnd] = cHashView.equal_range(blockhash);
    cHashView.erase(cBegin, cEnd);

    m_blockOrder.erase(
        std::remove(m_blockOrder.begin(), m_blockOrder.end(), blockhash),
        m_blockOrder.end());
    m_talliedBlocks.erase(blockhash);
}

void TreasuryContenderCache::trackBlockInOrder(const BlockHash &prevblockhash,
                                               size_t maxTrackedBlocks) {
    if (std::find(m_blockOrder.begin(), m_blockOrder.end(), prevblockhash) !=
        m_blockOrder.end()) {
        return;
    }
    while (maxTrackedBlocks > 0 && m_blockOrder.size() >= maxTrackedBlocks) {
        const BlockHash oldest = m_blockOrder.front();
        m_blockOrder.pop_front();
        eraseTrackedBlock(oldest);
    }
    m_blockOrder.push_back(prevblockhash);
}

void TreasuryContenderCache::cleanupBounded(size_t maxTrackedBlocks) {
    while (m_blockOrder.size() > maxTrackedBlocks) {
        const BlockHash oldest = m_blockOrder.front();
        m_blockOrder.pop_front();
        eraseTrackedBlock(oldest);
    }
}

void TreasuryContenderCache::cleanup(const int requestedMinHeight) {
    std::set<BlockHash> hashesToErase;
    auto &mwHeightView = manualWinners.get<by_treasury_blockheight>();
    for (auto it = mwHeightView.begin();
         it != mwHeightView.lower_bound(requestedMinHeight); ++it) {
        hashesToErase.insert(it->prevblockhash);
    }

    auto &cHeightView = contenders.get<by_treasury_blockheight>();
    for (auto it = cHeightView.begin();
         it != cHeightView.lower_bound(requestedMinHeight); ++it) {
        hashesToErase.insert(it->prevblockhash);
    }

    for (const auto &blockhash : hashesToErase) {
        eraseTrackedBlock(blockhash);
    }
    cleanupBounded(MAX_TRACKED_TREASURY_BLOCKS);
}

void TreasuryContenderCache::cleanup(const BlockHash &keepBlockHash) {
    for (auto it = manualWinners.begin(); it != manualWinners.end();) {
        if (it->prevblockhash != keepBlockHash) {
            it = manualWinners.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = contenders.begin(); it != contenders.end();) {
        if (it->prevblockhash != keepBlockHash) {
            it = contenders.erase(it);
        } else {
            ++it;
        }
    }
    m_blockOrder.erase(
        std::remove_if(m_blockOrder.begin(), m_blockOrder.end(),
                       [&](const BlockHash &h) { return h != keepBlockHash; }),
        m_blockOrder.end());
    std::erase_if(m_talliedBlocks,
                  [&](const BlockHash &h) { return h != keepBlockHash; });
}

bool TreasuryContenderCache::add(const CBlockIndex *pindex,
                                 const std::vector<CTxOut> &outputs,
                                 uint8_t status) {
    if (!pindex) {
        return false;
    }
    return add(pindex->GetBlockHash(), pindex->nHeight, outputs, status);
}

bool TreasuryContenderCache::add(const BlockHash &prevblockhash,
                                 int blockheight,
                                 const std::vector<CTxOut> &outputs,
                                 uint8_t status) {
    if (prevblockhash.IsNull() || !IsValidTreasuryOutputs(outputs)) {
        return false;
    }
    trackBlockInOrder(prevblockhash, MAX_TRACKED_TREASURY_BLOCKS);
    return contenders
        .emplace(prevblockhash, blockheight, outputs, status)
        .second;
}

bool TreasuryContenderCache::setWinner(const CBlockIndex *pindex,
                                       const std::vector<CTxOut> &outputs) {
    if (!pindex) {
        return false;
    }
    return setWinner(pindex->GetBlockHash(), pindex->nHeight, outputs);
}

bool TreasuryContenderCache::setWinner(const BlockHash &prevblockhash,
                                       int blockheight,
                                       const std::vector<CTxOut> &outputs) {
    if (prevblockhash.IsNull() || !IsValidTreasuryOutputs(outputs)) {
        return false;
    }
    trackBlockInOrder(prevblockhash, MAX_TRACKED_TREASURY_BLOCKS);
    auto &view = manualWinners.get<by_treasury_prevblockhash>();
    auto it = view.find(prevblockhash);
    if (it == view.end()) {
        return manualWinners
            .emplace(prevblockhash, blockheight, outputs)
            .second;
    }
    return manualWinners.replace(
        it, ManualTreasuryWinner(prevblockhash, blockheight, outputs));
}

bool TreasuryContenderCache::accept(const TreasuryContenderId &contenderId) {
    auto &view = contenders.get<by_treasurycontenderid>();
    auto it = view.find(contenderId);
    if (it == view.end()) {
        return false;
    }
    return contenders.modify(it, [](TreasuryContenderEntry &entry) {
        entry.status |= TreasuryContenderStatus::TREASURY_ACCEPTED;
    });
}

bool TreasuryContenderCache::finalize(const TreasuryContenderId &contenderId) {
    auto &view = contenders.get<by_treasurycontenderid>();
    auto it = view.find(contenderId);
    if (it == view.end()) {
        return false;
    }
    return contenders.modify(it, [](TreasuryContenderEntry &entry) {
        entry.status |= TreasuryContenderStatus::TREASURY_ACCEPTED |
                        TreasuryContenderStatus::TREASURY_IN_WINNER_SET;
        entry.status &= ~TreasuryContenderStatus::TREASURY_LOCAL_WINNER;
    });
}

bool TreasuryContenderCache::reject(const TreasuryContenderId &contenderId) {
    auto &view = contenders.get<by_treasurycontenderid>();
    auto it = view.find(contenderId);
    if (it == view.end()) {
        return false;
    }
    return contenders.modify(it, [](TreasuryContenderEntry &entry) {
        entry.status &= ~TreasuryContenderStatus::TREASURY_ACCEPTED;
    });
}

std::optional<TreasuryContenderEntry> TreasuryContenderCache::getContender(
    const TreasuryContenderId &contenderId) const {
    auto &view = contenders.get<by_treasurycontenderid>();
    auto it = view.find(contenderId);
    if (it == view.end()) {
        return std::nullopt;
    }
    return *it;
}

bool TreasuryContenderCache::getOutputs(const TreasuryContenderId &contenderId,
                                        std::vector<CTxOut> &outputs) const {
    auto entry = getContender(contenderId);
    if (!entry) {
        return false;
    }
    outputs = entry->outputs;
    return true;
}

int TreasuryContenderCache::getVoteStatus(
    const TreasuryContenderId &contenderId, BlockHash &prevblockhashout) const {
    auto &view = contenders.get<by_treasurycontenderid>();
    auto it = view.find(contenderId);
    if (it == view.end()) {
        return -1;
    }

    prevblockhashout = it->prevblockhash;
    // Like a stake contender, a treasury contender is pending until we know
    // our own winner for its block, to avoid convergence issues.
    if (!hasTally(it->prevblockhash) &&
        manualWinners.get<by_treasury_prevblockhash>().count(
            it->prevblockhash) == 0) {
        return -2;
    }
    if (it->isAccepted()) {
        return 0;
    }

    auto &mwView = manualWinners.get<by_treasury_prevblockhash>();
    auto mwIt = mwView.find(it->prevblockhash);
    if (mwIt != manualWinners.end() && mwIt->outputs == it->outputs) {
        return 0;
    }

    return 1;
}

size_t TreasuryContenderCache::getPollableContenders(
    const BlockHash &prevblockhash, size_t maxPollable,
    std::vector<TreasuryContenderId> &pollableContenders) const {
    std::vector<const TreasuryContenderEntry *> ranked;
    auto &view = contenders.get<by_treasury_prevblockhash>();
    auto [begin, end] = view.equal_range(prevblockhash);
    for (auto it = begin; it != end; ++it) {
        ranked.push_back(&(*it));
    }

    // Accepted contenders first, then by stake, like stake contenders.
    std::sort(ranked.begin(), ranked.end(),
              [](const TreasuryContenderEntry *lhs,
                 const TreasuryContenderEntry *rhs) {
                  if (lhs->isAccepted() != rhs->isAccepted()) {
                      return lhs->isAccepted();
                  }
                  if (lhs->score != rhs->score) {
                      return lhs->score > rhs->score;
                  }
                  return lhs->getTreasuryContenderId() <
                         rhs->getTreasuryContenderId();
              });

    const size_t numPollable = std::min(ranked.size(), maxPollable);
    pollableContenders.clear();
    pollableContenders.reserve(numPollable);
    for (size_t i = 0; i < numPollable; ++i) {
        pollableContenders.push_back(ranked[i]->getTreasuryContenderId());
    }
    return pollableContenders.size();
}

bool TreasuryContenderCache::setTally(
    const BlockHash &prevblockhash, int blockheight,
    const std::vector<std::pair<std::vector<CTxOut>, uint64_t>> &slates,
    size_t maxPollable, std::vector<TreasuryContenderId> &pollableContenders) {
    pollableContenders.clear();
    if (prevblockhash.IsNull()) {
        return false;
    }
    trackBlockInOrder(prevblockhash, MAX_TRACKED_TREASURY_BLOCKS);

    auto &view = contenders.get<by_treasurycontenderid>();
    for (const auto &[outputs, score] : slates) {
        if (!IsValidTreasuryOutputs(outputs)) {
            continue;
        }
        auto it = view.find(TreasuryContenderId(prevblockhash, outputs));
        if (it == view.end()) {
            it = view.emplace(prevblockhash, blockheight, outputs).first;
        }
        view.modify(it, [&](TreasuryContenderEntry &entry) {
            entry.blockheight = blockheight;
            entry.score = score;
        });
    }

    // The slate with the most stake wins; the lowest id breaks a tie.
    const TreasuryContenderEntry *winner = nullptr;
    auto &blockView = contenders.get<by_treasury_prevblockhash>();
    auto [begin, end] = blockView.equal_range(prevblockhash);
    for (auto it = begin; it != end; ++it) {
        if (it->score == 0) {
            continue;
        }
        if (!winner || it->score > winner->score ||
            (it->score == winner->score &&
             it->getTreasuryContenderId() < winner->getTreasuryContenderId())) {
            winner = &(*it);
        }
    }
    if (!winner) {
        return false;
    }

    // Like a local staking reward winner, the local treasury winner is in the
    // winner set before polling confirms it.
    view.modify(view.find(winner->getTreasuryContenderId()),
                [](TreasuryContenderEntry &entry) {
                    entry.status |=
                        TreasuryContenderStatus::TREASURY_ACCEPTED |
                        TreasuryContenderStatus::TREASURY_IN_WINNER_SET |
                        TreasuryContenderStatus::TREASURY_LOCAL_WINNER;
                });
    m_talliedBlocks.insert(prevblockhash);
    getPollableContenders(prevblockhash, maxPollable, pollableContenders);
    return true;
}

bool TreasuryContenderCache::getWinners(
    const BlockHash &prevblockhash,
    std::vector<std::vector<CTxOut>> &winners) const {
    winners.clear();
    if (prevblockhash.IsNull()) {
        return false;
    }

    auto &mwView = manualWinners.get<by_treasury_prevblockhash>();
    auto mwIt = mwView.find(prevblockhash);
    if (mwIt != manualWinners.end() && !mwIt->outputs.empty()) {
        winners.push_back(mwIt->outputs);
    }

    std::vector<const TreasuryContenderEntry *> winnerSet;
    auto &view = contenders.get<by_treasury_prevblockhash>();
    auto [begin, end] = view.equal_range(prevblockhash);
    for (auto it = begin; it != end; ++it) {
        if (it->isInWinnerSet()) {
            winnerSet.push_back(&(*it));
        }
    }

    std::sort(winnerSet.begin(), winnerSet.end(),
              [](const TreasuryContenderEntry *lhs,
                 const TreasuryContenderEntry *rhs) {
                  // A winner finalized by polling is preferred over our own
                  // tally's pick.
                  if (lhs->isLocalWinner() != rhs->isLocalWinner()) {
                      return rhs->isLocalWinner();
                  }
                  if (lhs->isAccepted() != rhs->isAccepted()) {
                      return lhs->isAccepted();
                  }
                  if (lhs->score != rhs->score) {
                      return lhs->score > rhs->score;
                  }
                  return lhs->getTreasuryContenderId() <
                         rhs->getTreasuryContenderId();
              });
    for (const TreasuryContenderEntry *entry : winnerSet) {
        winners.push_back(entry->outputs);
    }

    return !winners.empty();
}

bool TreasuryContenderCache::getWinner(const BlockHash &prevblockhash,
                                       std::vector<CTxOut> &outputs) const {
    outputs.clear();
    std::vector<std::vector<CTxOut>> winners;
    if (!getWinners(prevblockhash, winners)) {
        return false;
    }
    outputs = std::move(winners.front());
    return true;
}

} // namespace avalanche

bool TreasuryPolicy::operator()(BlockPolicyValidationState &state) {
    if (!m_blockIndex.pprev || !m_avalanche.isQuorumEstablished() ||
        !IsTreasuryActivated(m_consensusParams, m_blockIndex.pprev)) {
        return true;
    }

    std::vector<std::vector<CTxOut>> winners;
    if (!m_avalanche.getTreasuryRewardWinners(
            m_blockIndex.pprev->GetBlockHash(), winners)) {
        LogDebug(BCLog::AVALANCHE, "Treasury for block %s: not ready yet\n",
                 m_blockIndex.GetBlockHash().ToString());
        return true;
    }

    const Amount treasuryShare = GetTreasuryRewardsAmount(m_shareBasis);
    const Amount dustLimit =
        int64_t(NodeV2MonetaryProfile().dust_limit) * SATOSHI;
    const auto &coinbaseOutputs = m_block.vtx[0]->vout;
    auto paysWinner = [&](const std::vector<CTxOut> &slate) {
        const std::vector<CTxOut> winnerOutputs =
            avalanche::ScaleTreasuryOutputs(slate, treasuryShare, dustLimit);
        if (winnerOutputs.empty()) {
            // The share is too small for any output: it stays with the miner.
            return true;
        }
        Amount matchedValue = Amount::zero();
        std::vector<bool> used(coinbaseOutputs.size(), false);
        for (const CTxOut &expected : winnerOutputs) {
            bool found = false;
            for (size_t i = 0; i < coinbaseOutputs.size(); ++i) {
                if (used[i] || !CoinbaseOutputPaysScript(coinbaseOutputs[i],
                                                         expected.scriptPubKey) ||
                    coinbaseOutputs[i].nValue < expected.nValue) {
                    continue;
                }
                used[i] = true;
                // Policy total: saturate rather than overflow.
                matchedValue =
                    matchedValue.CheckedAdd(coinbaseOutputs[i].nValue)
                        .value_or(MAX_MONEY);
                found = true;
                break;
            }
            if (!found) {
                return false;
            }
        }
        return matchedValue >= treasuryShare;
    };

    for (size_t i = 0; i < winners.size(); ++i) {
        if (paysWinner(winners[i])) {
            if (i > 0) {
                LogDebug(BCLog::AVALANCHE,
                         "Treasury for block %s: pays an alternative winner\n",
                         m_blockIndex.GetBlockHash().ToString());
            }
            return true;
        }
    }

    LogPrintf("Block %s violates treasury reward policy: it does not pay a "
              "treasury winner\n",
              m_blockIndex.GetBlockHash().ToString());
    return state.Invalid(
        BlockPolicyValidationResult::POLICY_VIOLATION, "bad-cb-treasury-reward",
        strprintf("Block %s violates treasury reward policy",
                  m_blockIndex.GetBlockHash().ToString()));
}

bool IsTreasuryActivated(const Consensus::Params &params,
                         const CBlockIndex *pprev) {
    if (pprev == nullptr) {
        return false;
    }

    if (gArgs.IsArgSet("-avalanchetreasury")) {
        return gArgs.GetBoolArg("-avalanchetreasury", true);
    }
    if (gArgs.IsArgSet("-avalanchestakingrewards")) {
        return gArgs.GetBoolArg("-avalanchestakingrewards", true);
    }

    return avalanche::DEFAULT_AVALANCHE_TREASURY;
}

Amount GetTreasuryRewardsAmount(const Amount &shareBasis) {
    return avalanche::TREASURY_REWARD_RATIO * shareBasis / 100;
}
