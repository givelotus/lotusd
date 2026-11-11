// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef LOTUS_V2_MULTISIG_H
#define LOTUS_V2_MULTISIG_H

#include "header.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace lotus::v2 {

/**
 * Native m-of-n wallet policy, version 1 ("xpimulti").
 *
 * This is a wallet convention built only from existing VM opcodes. It adds no
 * opcode, address type or consensus rule. The policy is one branch root, so
 * it is paid and displayed as an ordinary type-0 (explicit root) address:
 * flags=0, branches=[root], paths=[[0]].
 *
 * The root commits to one leaf for every m-key subset of the sorted keys. A
 * leaf for signers k_1 < ... < k_m (ascending x-only bytes) is
 *
 *     PUSH32 k_1 CHECKSIGVERIFY ... PUSH32 k_{m-1} CHECKSIGVERIFY
 *     PUSH32 k_m CHECKSIG
 *
 * and its argument vector is [sig_m, ..., sig_1]: the last argument is on
 * top of the stack, so signer position i (0-based) is argument m-1-i. A
 * one-key leaf is exactly the direct-key program `20 <key> bb`.
 *
 * Leaves are combined by the compiler's `sorted-leaves-largest-power-split-v1`
 * recipe: leaf hashes sorted by little-endian value, then split so that the
 * left part holds the largest power of two below the count. BranchNode sorts
 * its two children, so the root depends only on the threshold and key set.
 *
 * A spend reveals one leaf, so the signer set is fixed when the transaction
 * template is created; it is part of TxID.
 */
constexpr size_t MAX_MULTISIG_KEYS = 16;
// C(16, 8) = 12870 is the largest subset count for 16 keys; this bound keeps
// every proof at most 14 siblings, far inside the 64-sibling profile limit.
constexpr size_t MAX_MULTISIG_LEAVES = 12870;

using XOnlyKey = std::array<uint8_t, 32>;

struct MultisigPolicy {
    uint8_t threshold{};
    // Strictly ascending by bytes, all valid BIP340 x-only points.
    std::vector<XOnlyKey> keys;
    bool operator==(const MultisigPolicy &) const = default;
};

struct MultisigSpend {
    std::vector<uint8_t> script;
    std::vector<Hash> siblings;    // Bottom-up, for BranchProofRoot.
    std::vector<XOnlyKey> signers; // Ascending; signers.size() == threshold.
};

struct SortedBranchTree {
    Hash root{};
    // proofs[i] is the bottom-up sibling list of the i-th input leaf.
    std::vector<std::vector<Hash>> proofs;
};

// Requires 1 <= threshold <= keys.size() <= MAX_MULTISIG_KEYS, distinct valid
// x-only points and at most MAX_MULTISIG_LEAVES subsets. Sorts the keys.
bool MakeMultisigPolicy(size_t threshold, std::vector<XOnlyKey> keys,
                        MultisigPolicy &out, std::string &error);
bool IsValidXOnlyKey(std::span<const uint8_t> key);

// The compiler's tree recipe. Duplicate leaves reject.
bool BuildSortedBranchTree(std::span<const Hash> leaves, SortedBranchTree &out,
                           std::string &error);

std::vector<uint8_t> MultisigLeafScript(std::span<const XOnlyKey> signers);
// Parses exactly the canonical leaf form above (ascending, distinct, valid
// keys); nullopt for anything else.
std::optional<std::vector<XOnlyKey>>
ParseMultisigLeafScript(std::span<const uint8_t> script);
inline size_t MultisigArgumentIndex(size_t threshold, size_t position) {
    return threshold - 1 - position;
}

bool MultisigRoot(const MultisigPolicy &policy, Hash &root, std::string &error);
// `signers` must be exactly `threshold` distinct policy keys (any order).
bool MultisigSpendFor(const MultisigPolicy &policy,
                      std::span<const XOnlyKey> signers, MultisigSpend &out,
                      std::string &error);
// The first `threshold` keys in ascending order: a deterministic default
// signer set, used for fee estimation and when no signer set is requested.
std::vector<XOnlyKey> DefaultMultisigSigners(const MultisigPolicy &policy);

} // namespace lotus::v2
#endif
