// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "multisig.h"

#include "commitment.h"

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>

#include <algorithm>
#include <numeric>

namespace lotus::v2 {
namespace {
    constexpr uint8_t OP_PUSH32 = 0x20;
    constexpr uint8_t OP_CHECKSIG = 0xbb;
    constexpr uint8_t OP_CHECKSIGVERIFY = 0xbc;

    bool Fail(std::string &error, const char *message) {
        error = message;
        return false;
    }

    // Little-endian integer order, as the compiler's compareLE.
    bool LessLE(const Hash &a, const Hash &b) {
        for (size_t i = a.size(); i-- > 0;) {
            if (a[i] != b[i]) return a[i] < b[i];
        }
        return false;
    }

    size_t Choose(size_t n, size_t k) {
        size_t result = 1;
        for (size_t i = 1; i <= k; ++i) {
            result = result * (n - k + i) / i;
        }
        return result;
    }

    struct Node {
        Hash hash;
        size_t index; // Position of the leaf in the caller's input order.
    };

    Hash Build(std::span<const Node> items,
               std::vector<std::vector<Hash>> &proofs) {
        if (items.size() == 1) return items[0].hash;
        size_t k = 1;
        while (k * 2 < items.size())
            k *= 2;
        const Hash left = Build(items.first(k), proofs);
        const Hash right = Build(items.subspan(k), proofs);
        for (const auto &item : items.first(k))
            proofs[item.index].push_back(right);
        for (const auto &item : items.subspan(k))
            proofs[item.index].push_back(left);
        return BranchNode(left, right);
    }

    // Calls visit(subset) for every k-subset of [0, n) in lexicographic
    // order of indices.
    template <typename F> void ForEachSubset(size_t n, size_t k, F visit) {
        std::vector<size_t> index(k);
        std::iota(index.begin(), index.end(), 0);
        while (true) {
            visit(std::span<const size_t>(index));
            size_t i = k;
            while (i > 0 && index[i - 1] == n - k + (i - 1))
                --i;
            if (i == 0) return;
            ++index[i - 1];
            for (size_t j = i; j < k; ++j)
                index[j] = index[j - 1] + 1;
        }
    }
} // namespace

bool IsValidXOnlyKey(std::span<const uint8_t> key) {
    if (key.size() != 32) return false;
    secp256k1_xonly_pubkey parsed;
    return secp256k1_xonly_pubkey_parse(secp256k1_context_static, &parsed,
                                        key.data()) == 1;
}

bool MakeMultisigPolicy(size_t threshold, std::vector<XOnlyKey> keys,
                        MultisigPolicy &out, std::string &error) {
    if (keys.empty() || keys.size() > MAX_MULTISIG_KEYS)
        return Fail(error, "native multisig requires 1 to 16 keys");
    if (threshold < 1 || threshold > keys.size())
        return Fail(error,
                    "native multisig threshold must be between 1 and the "
                    "number of keys");
    for (const auto &key : keys) {
        if (!IsValidXOnlyKey(key))
            return Fail(error, "native multisig key is not a valid x-only "
                               "public key");
    }
    std::sort(keys.begin(), keys.end());
    if (std::adjacent_find(keys.begin(), keys.end()) != keys.end())
        return Fail(error, "native multisig keys must be distinct x-only keys");
    if (Choose(keys.size(), threshold) > MAX_MULTISIG_LEAVES)
        return Fail(error, "native multisig has too many signer subsets");
    out.threshold = uint8_t(threshold);
    out.keys = std::move(keys);
    error.clear();
    return true;
}

bool BuildSortedBranchTree(std::span<const Hash> leaves, SortedBranchTree &out,
                           std::string &error) {
    if (leaves.empty()) return Fail(error, "empty branch tree");
    std::vector<Node> sorted;
    sorted.reserve(leaves.size());
    for (size_t i = 0; i < leaves.size(); ++i)
        sorted.push_back({leaves[i], i});
    std::sort(sorted.begin(), sorted.end(), [](const Node &a, const Node &b) {
        return LessLE(a.hash, b.hash);
    });
    for (size_t i = 1; i < sorted.size(); ++i) {
        if (sorted[i - 1].hash == sorted[i].hash)
            return Fail(error, "duplicate branch leaf");
    }
    SortedBranchTree tree;
    tree.proofs.resize(leaves.size());
    tree.root = Build(sorted, tree.proofs);
    out = std::move(tree);
    error.clear();
    return true;
}

std::vector<uint8_t> MultisigLeafScript(std::span<const XOnlyKey> signers) {
    std::vector<uint8_t> script;
    script.reserve(signers.size() * 34);
    for (size_t i = 0; i < signers.size(); ++i) {
        script.push_back(OP_PUSH32);
        script.insert(script.end(), signers[i].begin(), signers[i].end());
        script.push_back(i + 1 == signers.size() ? OP_CHECKSIG
                                                 : OP_CHECKSIGVERIFY);
    }
    return script;
}

std::optional<std::vector<XOnlyKey>>
ParseMultisigLeafScript(std::span<const uint8_t> script) {
    if (script.empty() || script.size() % 34 != 0 ||
        script.size() / 34 > MAX_MULTISIG_KEYS)
        return std::nullopt;
    const size_t count = script.size() / 34;
    std::vector<XOnlyKey> signers(count);
    for (size_t i = 0; i < count; ++i) {
        const auto part = script.subspan(i * 34, 34);
        const uint8_t expected =
            i + 1 == count ? OP_CHECKSIG : OP_CHECKSIGVERIFY;
        if (part[0] != OP_PUSH32 || part[33] != expected) return std::nullopt;
        std::copy(part.begin() + 1, part.begin() + 33, signers[i].begin());
        if (!IsValidXOnlyKey(signers[i])) return std::nullopt;
        if (i > 0 && !(signers[i - 1] < signers[i])) return std::nullopt;
    }
    return signers;
}

namespace {
    bool Leaves(const MultisigPolicy &policy, std::vector<Hash> &leaves,
                std::vector<std::vector<XOnlyKey>> &subsets,
                std::string &error) {
        MultisigPolicy checked;
        if (!MakeMultisigPolicy(policy.threshold, policy.keys, checked, error))
            return false;
        if (checked != policy)
            return Fail(error, "native multisig policy is not canonical");
        ForEachSubset(policy.keys.size(), policy.threshold,
                      [&](std::span<const size_t> index) {
                          std::vector<XOnlyKey> subset;
                          subset.reserve(index.size());
                          for (size_t i : index)
                              subset.push_back(policy.keys[i]);
                          leaves.push_back(
                              BranchLeaf(MultisigLeafScript(subset)));
                          subsets.push_back(std::move(subset));
                      });
        return true;
    }
} // namespace

bool MultisigRoot(const MultisigPolicy &policy, Hash &root,
                  std::string &error) {
    std::vector<Hash> leaves;
    std::vector<std::vector<XOnlyKey>> subsets;
    SortedBranchTree tree;
    if (!Leaves(policy, leaves, subsets, error) ||
        !BuildSortedBranchTree(leaves, tree, error))
        return false;
    root = tree.root;
    return true;
}

bool MultisigSpendFor(const MultisigPolicy &policy,
                      std::span<const XOnlyKey> signers, MultisigSpend &out,
                      std::string &error) {
    std::vector<XOnlyKey> wanted(signers.begin(), signers.end());
    std::sort(wanted.begin(), wanted.end());
    if (wanted.size() != policy.threshold ||
        std::adjacent_find(wanted.begin(), wanted.end()) != wanted.end())
        return Fail(error, "native multisig signer set must name exactly "
                           "threshold distinct keys");
    for (const auto &key : wanted) {
        if (!std::binary_search(policy.keys.begin(), policy.keys.end(), key))
            return Fail(error, "native multisig signer is not a policy key");
    }
    std::vector<Hash> leaves;
    std::vector<std::vector<XOnlyKey>> subsets;
    SortedBranchTree tree;
    if (!Leaves(policy, leaves, subsets, error) ||
        !BuildSortedBranchTree(leaves, tree, error))
        return false;
    for (size_t i = 0; i < subsets.size(); ++i) {
        if (subsets[i] == wanted) {
            out.script = MultisigLeafScript(wanted);
            out.siblings = tree.proofs[i];
            out.signers = std::move(wanted);
            error.clear();
            return true;
        }
    }
    return Fail(error, "native multisig signer subset not found");
}

std::vector<XOnlyKey> DefaultMultisigSigners(const MultisigPolicy &policy) {
    return {policy.keys.begin(), policy.keys.begin() + policy.threshold};
}

} // namespace lotus::v2
