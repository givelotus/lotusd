// Copyright (c) 2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_AVALANCHE_TEST_UTIL_H
#define BITCOIN_AVALANCHE_TEST_UTIL_H

#include <avalanche/proof.h>
#include <avalanche/proofbuilder.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/script.h>

#include <cstdint>
#include <vector>

class Chainstate;

namespace avalanche {

constexpr uint32_t MIN_VALID_PROOF_SCORE =
    PROOF_DUST_THRESHOLD / PROOF_SCORE_UNIT;

const CScript UNSPENDABLE_ECREG_PAYOUT_SCRIPT =
    CScript() << OP_DUP << OP_HASH160 << std::vector<uint8_t>(20, 0)
              << OP_EQUALVERIFY << OP_CHECKSIG;

ProofRef buildRandomProof(Chainstate &active_chainstate, uint32_t score,
                          int height = 100,
                          const CKey &masterKey = CKey::MakeCompressedKey(),
                          std::vector<TreasuryPayout> treasuryPayouts = {});

bool hasDustStake(const ProofRef &proof);

/**
 * A native output locked to the keyhash leaf of pubkey, the only lock a stake
 * signed by pubkey can name.
 */
CTxOut NativeStakeOutput(const Amount &amount, const CPubKey &pubkey);

struct TestProofBuilder {
    static LimitedProofId getReverseOrderLimitedProofId(ProofBuilder &pb);
    static ProofRef buildWithReversedOrderStakes(ProofBuilder &pb);
    static LimitedProofId getDuplicatedStakeLimitedProofId(ProofBuilder &pb);
    static ProofRef buildDuplicatedStakes(ProofBuilder &pb);
};

} // namespace avalanche

#endif // BITCOIN_AVALANCHE_TEST_UTIL_H
