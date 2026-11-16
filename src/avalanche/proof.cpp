// Copyright (c) 2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <avalanche/proof.h>

#include <avalanche/validation.h>
#include <coins.h>
#include <common/args.h>
#include <hash.h>
#include <lotus_v2/address.h>
#include <lotus_v2/signing.h>
#include <policy/policy.h>
#include <script/standard.h>
#include <streams.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <tinyformat.h>

#include <limits>
#include <numeric>
#include <span>
#include <unordered_set>
#include <variant>

namespace avalanche {

StakeCommitment::StakeCommitment(int64_t expirationTime,
                                 const CPubKey &master) {
    HashWriter ss{};
    ss << expirationTime;
    ss << master;
    const uint256 &hash = ss.GetHash();
    std::memcpy(m_data.data(), hash.data(), sizeof(m_data));
}

void Stake::computeStakeId() {
    HashWriter ss{};
    ss << *this;
    stakeid = StakeId(ss.GetHash());
}

uint256 Stake::getHash(const StakeCommitment &commitment) const {
    HashWriter ss{};
    ss << commitment;
    ss << *this;
    return ss.GetHash();
}

bool SignedStake::verify(const StakeCommitment &commitment) const {
    return stake.getPubkey().VerifySchnorr(stake.getHash(commitment), sig);
}

bool Proof::FromHex(Proof &proof, const std::string &hexProof,
                    bilingual_str &errorOut) {
    if (!IsHex(hexProof)) {
        errorOut = _("Proof must be an hexadecimal string.");
        return false;
    }

    DataStream ss{ParseHex(hexProof)};

    try {
        ss >> proof;
    } catch (std::exception &e) {
        errorOut = strprintf(_("Proof has invalid format: %s"), e.what());
        return false;
    }

    return true;
}

std::string Proof::ToHex() const {
    DataStream ss{};
    ss << *this;
    return HexStr(ss);
}

void Proof::computeProofId() {
    HashWriter ss{};
    ss << sequence;
    ss << expirationTime;
    ss << payoutScriptPubKey;
    ss << treasuryPayouts;

    WriteCompactSize(ss, stakes.size());
    for (const SignedStake &s : stakes) {
        ss << s.getStake();
    }

    limitedProofId = LimitedProofId(ss.GetHash());
    proofid = limitedProofId.computeProofId(master);
}

void Proof::computeScore() {
    score = amountToScore(getStakedAmount());
}

uint32_t Proof::amountToScore(Amount amount) {
    // One score point per PROOF_SCORE_UNIT. Dividing without multiplying
    // first cannot overflow, and a clamped amount's score fits in uint32_t.
    static_assert(MAX_MONEY / PROOF_SCORE_UNIT <=
                  std::numeric_limits<uint32_t>::max());
    return MoneyClamp(amount) / PROOF_SCORE_UNIT;
}

Amount Proof::getStakedAmount() const {
    // Saturate at MAX_MONEY: a running total and a stake, both clamped, can
    // add to 2^63, one past the signed 64-bit range.
    return std::accumulate(
        stakes.begin(), stakes.end(), Amount::zero(),
        [](Amount total, const SignedStake &ss) {
            const Amount stake = MoneyClamp(ss.getStake().getAmount());
            return stake >= MAX_MONEY - total ? MAX_MONEY : total + stake;
        });
}

static bool IsStandardPayoutScript(const CScript &scriptPubKey) {
    // Check the script's standardness against the default max OP_RETURN size,
    // so that a proof's validity is not affected by a local relay policy
    // parameter (see -datacarriersize config option)
    TxoutType scriptType;
    return IsStandard(scriptPubKey, MAX_OP_RETURN_RELAY, scriptType);
}

bool Proof::verify(const Amount &stakeUtxoDustThreshold,
                   ProofValidationState &state) const {
    if (stakes.empty()) {
        return state.Invalid(ProofValidationResult::NO_STAKE, "no-stake");
    }

    if (stakes.size() > AVALANCHE_MAX_PROOF_STAKES) {
        return state.Invalid(
            ProofValidationResult::TOO_MANY_UTXOS, "too-many-utxos",
            strprintf("%u > %u", stakes.size(), AVALANCHE_MAX_PROOF_STAKES));
    }

    if (!IsStandardPayoutScript(payoutScriptPubKey)) {
        return state.Invalid(ProofValidationResult::INVALID_PAYOUT_SCRIPT,
                             "payout-script-non-standard");
    }

    if (treasuryPayouts.size() > AVALANCHE_MAX_PROOF_TREASURY_PAYOUTS) {
        return state.Invalid(ProofValidationResult::INVALID_TREASURY_PAYOUT,
                             "too-many-treasury-payouts",
                             strprintf("%u > %u", treasuryPayouts.size(),
                                       AVALANCHE_MAX_PROOF_TREASURY_PAYOUTS));
    }
    for (const TreasuryPayout &payout : treasuryPayouts) {
        if (payout.weight == 0) {
            return state.Invalid(ProofValidationResult::INVALID_TREASURY_PAYOUT,
                                 "treasury-payout-zero-weight");
        }
        if (!IsStandardPayoutScript(payout.scriptPubKey)) {
            return state.Invalid(ProofValidationResult::INVALID_TREASURY_PAYOUT,
                                 "treasury-payout-script-non-standard");
        }
    }

    const StakeCommitment stakeCommitment = getStakeCommitment();

    StakeId prevId = uint256::ZERO;
    std::unordered_set<COutPoint, SaltedOutpointHasher> utxos;
    utxos.reserve(stakes.size());

    lotus::v2::BatchSigCollector collector;
    collector.Reserve(1 + stakes.size());

    bool batch_ready = collector.AddLegacySchnorr(
        std::span<const uint8_t>{master.data(), master.size()},
        std::span<const uint8_t>{signature.data(), signature.size()},
        limitedProofId.begin());

    for (const SignedStake &ss : stakes) {
        const Stake &s = ss.getStake();
        if (s.getAmount() < stakeUtxoDustThreshold || s.getId() < prevId ||
            !utxos.insert(s.getUTXO()).second) {
            batch_ready = false;
            break;
        }
        prevId = s.getId();

        if (batch_ready) {
            const CPubKey &pubkey = s.getPubkey();
            const SchnorrSig &sig = ss.getSignature();
            const uint256 stakeHash = s.getHash(stakeCommitment);
            if (!collector.AddLegacySchnorr(
                    std::span<const uint8_t>{pubkey.data(), pubkey.size()},
                    std::span<const uint8_t>{sig.data(), sig.size()},
                    stakeHash.begin())) {
                batch_ready = false;
                break;
            }
        }
    }

    if (batch_ready && collector.VerifyAll()) {
        return true;
    }

    // Fallback path on invalid proof: evaluate in exact consensus/test order
    // (master signature first, then per-stake dust -> ordering -> duplicate ->
    // stake signature) so the first failing condition is reported identically.
    if (!master.VerifySchnorr(limitedProofId, signature)) {
        return state.Invalid(ProofValidationResult::INVALID_PROOF_SIGNATURE,
                             "invalid-proof-signature");
    }

    prevId = uint256::ZERO;
    utxos.clear();
    for (const SignedStake &ss : stakes) {
        const Stake &s = ss.getStake();
        if (s.getAmount() < stakeUtxoDustThreshold) {
            return state.Invalid(ProofValidationResult::DUST_THRESHOLD,
                                 "amount-below-dust-threshold",
                                 strprintf("%s < %s", s.getAmount().ToString(),
                                           stakeUtxoDustThreshold.ToString()));
        }

        if (s.getId() < prevId) {
            return state.Invalid(ProofValidationResult::WRONG_STAKE_ORDERING,
                                 "wrong-stake-ordering");
        }
        prevId = s.getId();

        if (!utxos.insert(s.getUTXO()).second) {
            return state.Invalid(ProofValidationResult::DUPLICATE_STAKE,
                                 "duplicated-stake");
        }

        if (!ss.verify(stakeCommitment)) {
            return state.Invalid(
                ProofValidationResult::INVALID_STAKE_SIGNATURE,
                "invalid-stake-signature",
                strprintf("TxId: %s", s.getUTXO().GetTxId().ToString()));
        }
    }

    return true;
}

bool Proof::verifyUtxos(const Amount &stakeUtxoDustThreshold,
                        const ChainstateManager &chainman,
                        ProofValidationState &state) const {
    AssertLockHeld(cs_main);
    (void)stakeUtxoDustThreshold;

    const CBlockIndex *activeTip = chainman.ActiveTip();
    const int64_t tipMedianTimePast =
        activeTip ? activeTip->GetMedianTimePast() : 0;
    if (expirationTime > 0 && tipMedianTimePast >= expirationTime) {
        return state.Invalid(ProofValidationResult::EXPIRED, "expired-proof");
    }

    const int64_t activeHeight = chainman.ActiveHeight();
    const int64_t stakeUtxoMinConfirmations =
        gArgs.GetIntArg("-avaproofstakeutxoconfirmations",
                        AVALANCHE_DEFAULT_STAKE_UTXO_CONFIRMATIONS);

    for (const SignedStake &ss : stakes) {
        const Stake &s = ss.getStake();
        const COutPoint &utxo = s.getUTXO();

        auto coin{chainman.ActiveChainstate().CoinsTip().GetCoin(utxo)};
        if (!coin) {
            // The coins are not in the UTXO set.
            return state.Invalid(ProofValidationResult::MISSING_UTXO,
                                 "utxo-missing-or-spent");
        }

        if (s.isCoinbase() != coin->IsCoinBase()) {
            return state.Invalid(
                ProofValidationResult::COINBASE_MISMATCH, "coinbase-mismatch",
                strprintf("expected %s, found %s",
                          s.isCoinbase() ? "true" : "false",
                          coin->IsCoinBase() ? "true" : "false"));
        }

        if (s.getHeight() != coin->GetHeight()) {
            return state.Invalid(ProofValidationResult::HEIGHT_MISMATCH,
                                 "height-mismatch",
                                 strprintf("expected %u, found %u",
                                           s.getHeight(), coin->GetHeight()));
        }

        const CTxOut &out = coin->GetTxOut();
        if (s.getAmount() != out.nValue) {
            // Wrong amount.
            return state.Invalid(
                ProofValidationResult::AMOUNT_MISMATCH, "amount-mismatch",
                strprintf("expected %s, found %s", s.getAmount().ToString(),
                          out.nValue.ToString()));
        }

        // Only a plain native coin whose single branch is the keyhash leaf
        // of the stake key can be staked: the lock of that key's type-1
        // address. Legacy outputs and every other native lock cannot.
        const CPubKey &pubkey = s.getPubkey();
        if (out.IsLegacy() || out.nFlags != 0 || !out.tokenId.IsNull() ||
            !out.stateRoot.IsNull() || out.vBranches.size() != 1 ||
            out.vPaths != std::vector<std::vector<uint8_t>>{{0}} ||
            !pubkey.IsCompressed()) {
            return state.Invalid(
                ProofValidationResult::DESTINATION_NOT_SUPPORTED,
                "destination-type-not-supported");
        }

        const lotus::v2::Hash32 stakeLock =
            lotus::v2::KeyHashRoot(lotus::v2::NativeKeyHash(
                std::span<const uint8_t, 32>(pubkey.data() + 1, 32)));
        if (out.vBranches[0] != stakeLock) {
            // Locked to another key or script.
            return state.Invalid(ProofValidationResult::DESTINATION_MISMATCH,
                                 "destination-mismatch");
        }

        if ((s.getHeight() + stakeUtxoMinConfirmations - 1) > activeHeight) {
            return state.Invalid(
                ProofValidationResult::IMMATURE_UTXO, "immature-utxo",
                strprintf("TxId: %s, block height: %d, chaintip height: %d",
                          s.getUTXO().GetTxId().ToString(), s.getHeight(),
                          activeHeight));
        }
    }

    return true;
}

bool Proof::verify(const Amount &stakeUtxoDustThreshold,
                   const ChainstateManager &chainman,
                   ProofValidationState &state) const {
    AssertLockHeld(cs_main);
    if (!verify(stakeUtxoDustThreshold, state)) {
        // state is set by verify.
        return false;
    }

    return verifyUtxos(stakeUtxoDustThreshold, chainman, state);
}

} // namespace avalanche
