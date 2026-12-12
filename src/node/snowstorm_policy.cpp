// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_policy.h>

#include <crypto/common.h>
#include <crypto/sha256.h>

#include <algorithm>
#include <string_view>

namespace node::snowstorm_policy {

AdmissionVerdict ClassifyFailure(TxValidationResult result,
                                 const std::string &reject_reason,
                                 bool same_body_resident) {
    switch (result) {
        case TxValidationResult::TX_CONSENSUS:
            return AdmissionVerdict::INVALID;
        case TxValidationResult::TX_MISSING_INPUTS:
        case TxValidationResult::TX_CHILD_BEFORE_PARENT:
            return AdmissionVerdict::WAIT_FOR_PARENT;
        case TxValidationResult::TX_DUPLICATE:
            if (same_body_resident) return AdmissionVerdict::ADMITTED;
            // The same TxId with another body is a variant, which conflicts.
            return reject_reason == "txn-already-in-mempool"
                       ? AdmissionVerdict::HOLD_CANDIDATE
                       : AdmissionVerdict::REFUSED_CONTEXT;
        case TxValidationResult::TX_PREMATURE_SPEND:
            return AdmissionVerdict::REFUSED_CONTEXT;
        case TxValidationResult::TX_CONFLICT:
            // Nothing can displace a body avalanche has finalized.
            return reject_reason == "finalized-tx-conflict"
                       ? AdmissionVerdict::REFUSED_CONTEXT
                       : AdmissionVerdict::HOLD_CANDIDATE;
        case TxValidationResult::TX_MEMPOOL_POLICY:
            if (reject_reason == "mempool full" ||
                reject_reason == "mempool min fee not met") {
                return AdmissionVerdict::REFUSED_RESOURCE;
            }
            return AdmissionVerdict::REFUSED_POLICY;
        case TxValidationResult::TX_AVALANCHE_RECONSIDERABLE:
            // The mempool's ordinary conflict test reports this result.
            return reject_reason == "txn-mempool-conflict"
                       ? AdmissionVerdict::HOLD_CANDIDATE
                       : AdmissionVerdict::REFUSED_POLICY;
        case TxValidationResult::TX_INPUTS_NOT_STANDARD:
        case TxValidationResult::TX_NOT_STANDARD:
        case TxValidationResult::TX_PACKAGE_RECONSIDERABLE:
            return AdmissionVerdict::REFUSED_POLICY;
        case TxValidationResult::TX_NO_MEMPOOL:
        case TxValidationResult::TX_UNKNOWN:
        case TxValidationResult::TX_RESULT_UNSET:
            return AdmissionVerdict::REFUSED_RESOURCE;
    }
    return AdmissionVerdict::REFUSED_RESOURCE;
}

namespace {
void TaggedDigest(std::string_view tag, const BlockHash &tip, int height,
                  uint8_t (&out)[CSHA256::OUTPUT_SIZE]) {
    uint8_t height_le[8];
    WriteLE64(height_le, uint64_t(int64_t(height)));
    CSHA256()
        .Write(reinterpret_cast<const uint8_t *>(tag.data()), tag.size())
        .Write(tip.begin(), 32)
        .Write(height_le, sizeof(height_le))
        .Finalize(out);
}
} // namespace

TipKeys DeriveTipKeys(const BlockHash &tip, int height) {
    TipKeys keys;
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    TaggedDigest("eCash/snowstorm/context", tip, height, digest);
    std::copy(digest, digest + 32, keys.context.begin());
    TaggedDigest("eCash/snowstorm/short-id-key", tip, height, digest);
    keys.k0 = ReadLE64(digest);
    keys.k1 = ReadLE64(digest + 8);
    return keys;
}

} // namespace node::snowstorm_policy
