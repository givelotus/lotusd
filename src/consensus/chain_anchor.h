// Copyright (c) 2026 The Lotusia Stewardship
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CHAIN_ANCHOR_H
#define BITCOIN_CONSENSUS_CHAIN_ANCHOR_H

#include <atomic>
#include <cstdint>

#include <script/sighashtype.h>
#include <uint256.h>

/**
 * The chain anchor (ADR 004, rule 2): the block hash of the validating
 * chain's block at the anchor height (params.chainAnchorHeight), appended to
 * every signature preimage while the rules are active.
 *
 * The anchor is a runtime value, never a compiled constant: it is read from
 * this chain's block index (with cs_main held) at startup and whenever the
 * active tip first covers the anchor height, so verbatim adoption of this
 * code on another chain commits that chain's own block. A node that has not
 * yet observed the anchor block simply reports no anchor, and every gated
 * signature hash fails until it is available.
 *
 * Rules 2 (anchor) and 3 (the SIGHASH_NONE / SIGHASH_SINGLE refusal) ride the
 * 2nd Kings activation (IsSecondKingsEnabled), not the ADR 003
 * replay-protection gate: the replay-protection flag follows its own
 * -replayprotectionactivationtime override, while these rules follow the 2nd
 * Kings instant. On the default parameters the two instants coincide.
 *
 * This module is read-mostly state consumed from script threads without
 * cs_main, so it is stored in atomics and written only by validation while
 * seeding (see SeedChainAnchor in validation.h/cpp). The values are
 * write-once in practice: the anchor block at a fixed height cannot change.
 */

/** The seeded anchor block hash, or a null uint256 when not yet observed. */
uint256 GetChainAnchorBlockHash();

/** Whether the anchor rules are active at the last observed chain tip. */
bool IsChainAnchorRuleActive();

/**
 * The refusal every signing surface must report for a disallowed signature
 * hash type while the chain-anchor rules are active (ADR 004, rule 3). One
 * shared string so wallet, RPC and lotus-tx errors name the same rule.
 */
constexpr const char CHAIN_ANCHOR_SIGHASH_REFUSAL[] =
    "SIGHASH_NONE and SIGHASH_SINGLE are refused by the chain anchor rule: "
    "signatures must use SIGHASH_ALL while the split marker rules are active";

/**
 * The refusal signing surfaces must report when a signature is requested
 * under the chain-anchor rules (ADR 004, rule 2) before the anchor block has
 * been observed: the signature must fail rather than commit a zero anchor.
 */
constexpr const char CHAIN_ANCHOR_UNOBSERVED_REFUSAL[] =
    "The chain anchor rule is active, but this chain's anchor block has not "
    "been observed yet, so no gated signature exists; refusing to sign";

/**
 * Whether a signature with this sighash type must be refused right now under
 * the chain-anchor rules (ADR 004, rule 3): SIGHASH_NONE and SIGHASH_SINGLE
 * are refused, with or without ANYONECANPAY, while the rules are active.
 * Signing surfaces call this beside the sighash dispatch so the refusal
 * carries a clear error instead of a failed signature.
 */
inline bool ChainAnchorRuleRefusesSigHash(SigHashType sigHashType) {
    if (!IsChainAnchorRuleActive()) {
        return false;
    }
    const BaseSigHashType baseType = sigHashType.getBaseType();
    return baseType == BaseSigHashType::NONE ||
           baseType == BaseSigHashType::SINGLE;
}

/** Store the anchor block hash (cs_main held; called from validation). */
void SetChainAnchorBlockHash(const uint256 &anchor);

/** Store whether the anchor rules are active at the current tip. */
void SetChainAnchorRuleActive(bool active);

#endif // BITCOIN_CONSENSUS_CHAIN_ANCHOR_H
