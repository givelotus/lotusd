// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_POLICY_H
#define BITCOIN_NODE_SNOWSTORM_POLICY_H

#include <consensus/validation.h>
#include <primitives/blockhash.h>

#include <array>
#include <cstdint>
#include <string>

/** Pure rules of the Snowstorm host, kept apart so that a table test covers them. */
namespace node::snowstorm_policy {

enum class AdmissionVerdict {
    ADMITTED,
    //! The matched body itself fails consensus.
    INVALID,
    REFUSED_POLICY,
    REFUSED_RESOURCE,
    REFUSED_CONTEXT,
    //! A parent may still arrive. Keep the token open and try again.
    WAIT_FOR_PARENT,
};

/**
 * Classify a failed admission of a body already matched to its short ID.
 * A refusal never says the body is invalid: only consensus failure does, so
 * nothing else can get it rejected for the rest of the tip.
 *
 * @param same_body_resident the mempool holds this exact (TxId, TxHash)
 */
AdmissionVerdict ClassifyFailure(TxValidationResult result,
                                 const std::string &reject_reason,
                                 bool same_body_resident);

/** Everything a tip contributes to the core: its context and short ID key. */
struct TipKeys {
    std::array<uint8_t, 32> context;
    uint64_t k0{0};
    uint64_t k1{0};
};
/**
 * Derive both from the tip's hash and height under their own domain tags, so
 * Snowstorm short IDs share nothing with any other short ID on this tip.
 */
TipKeys DeriveTipKeys(const BlockHash &tip, int height);

} // namespace node::snowstorm_policy

#endif // BITCOIN_NODE_SNOWSTORM_POLICY_H
