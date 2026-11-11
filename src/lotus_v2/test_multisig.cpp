// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "multisig.h"

#include "commitment.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>

using namespace lotus::v2;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition))                                                      \
            throw std::runtime_error("check failed: " #condition);             \
    } while (false)

namespace {
std::vector<uint8_t> Hex(const char *text) {
    auto digit = [](char c) -> uint8_t {
        return c <= '9' ? c - '0' : c - 'a' + 10;
    };
    std::vector<uint8_t> result;
    for (size_t i = 0; text[i]; i += 2)
        result.push_back(uint8_t(digit(text[i]) * 16 + digit(text[i + 1])));
    return result;
}
template <typename T> T Fixed(const char *text) {
    const auto bytes = Hex(text);
    T result{};
    CHECK(bytes.size() == result.size());
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}

// x-only public keys of the scalars 1, 2 and 3.
const XOnlyKey K1 = Fixed<XOnlyKey>(
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
const XOnlyKey K2 = Fixed<XOnlyKey>(
    "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
const XOnlyKey K3 = Fixed<XOnlyKey>(
    "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");

// The compiler's own five-method tree (tools/lotus-v2-compiler, contract with
// methods m1..m5 over keys 3G and the gallery's second key). Its scripts and
// root are copied from compileContract output, so this checks the C++ tree
// recipe against the compiler, not against itself.
void CompilerTreeRecipe() {
    const char *scripts[] = {
        "20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9bc4"
        "e",
        "20e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13bc4"
        "e",
        "4e7d20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f"
        "9bc7a20e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd"
        "13bc79794e",
        "7a20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9b"
        "c4e7d20e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd"
        "13bc79794e",
        "7a20e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13b"
        "c7a20e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
        "bc794e",
    };
    std::vector<Hash> leaves;
    for (const char *script : scripts)
        leaves.push_back(BranchLeaf(Hex(script)));
    SortedBranchTree tree;
    std::string error;
    CHECK(BuildSortedBranchTree(leaves, tree, error));
    CHECK(tree.root ==
          Fixed<Hash>("d56c3cab92e0da1a7986c3750926998313035e949d6031ea5e2dfb5"
                      "5f35d9fc6"));
    // Compiler proof for m5 is the single sibling a3a2...; m1 has three.
    CHECK(tree.proofs[4].size() == 1);
    CHECK(tree.proofs[4][0] ==
          Fixed<Hash>("a3a28a3c6f612843c7d956d0d37ea36f7bc9615aa5e4071b40df201"
                      "ae2fc8160"));
    CHECK(tree.proofs[0].size() == 3);
    CHECK(tree.proofs[0][2] ==
          Fixed<Hash>("0e52ac5a4d8901eff12eb7eb9482917c8f838bb59ed61c5d210420e"
                      "4601ef5fc"));
    for (size_t i = 0; i < leaves.size(); ++i)
        CHECK(BranchProofRoot(leaves[i], tree.proofs[i]) == tree.root);
    leaves.push_back(leaves[0]);
    CHECK(!BuildSortedBranchTree(leaves, tree, error));
    CHECK(!BuildSortedBranchTree({}, tree, error));
}

// Roots computed by test/functional/test_framework/xpimulti.py, an
// independent Python implementation of the written policy rules.
void IndependentRoots() {
    std::string error;
    MultisigPolicy policy;
    Hash root;
    CHECK(MakeMultisigPolicy(2, {K3, K1, K2}, policy, error));
    CHECK(policy.keys == std::vector<XOnlyKey>({K1, K2, K3}));
    CHECK(MultisigRoot(policy, root, error));
    CHECK(root ==
          Fixed<Hash>("7bd92a43e942c64ddccc8074cc4c7d36f8fff92bf65f9701e914394"
                      "a3bf66318"));
    MultisigSpend spend;
    CHECK(
        MultisigSpendFor(policy, std::vector<XOnlyKey>{K3, K2}, spend, error));
    CHECK(spend.signers == std::vector<XOnlyKey>({K2, K3}));
    CHECK(spend.siblings.size() == 1);
    CHECK(spend.siblings[0] ==
          Fixed<Hash>("1d1469211be4add0a97b6d6b19b82fff26d7764cb3bb34ff60be30d"
                      "6013ed76d"));
    CHECK(BranchProofRoot(BranchLeaf(spend.script), spend.siblings) == root);
    CHECK(MakeMultisigPolicy(3, {K1, K2, K3}, policy, error));
    CHECK(MultisigRoot(policy, root, error));
    CHECK(root ==
          Fixed<Hash>("7fe56d9c29bee93ab01aad529d63a569d76d4bc048d2661411b76e3"
                      "35862dd98"));
    CHECK(MakeMultisigPolicy(1, {K1, K2, K3}, policy, error));
    CHECK(MultisigRoot(policy, root, error));
    CHECK(root ==
          Fixed<Hash>("41bb681c49b26f174c2e77151e56067acba7048cfe42130c27da0bc"
                      "1a0ba0067"));
}

void EverySubsetReachesRoot() {
    std::string error;
    MultisigPolicy policy;
    CHECK(MakeMultisigPolicy(2, {K1, K2, K3}, policy, error));
    Hash root;
    CHECK(MultisigRoot(policy, root, error));
    const std::vector<std::vector<XOnlyKey>> subsets{
        {K1, K2}, {K1, K3}, {K2, K3}};
    for (const auto &subset : subsets) {
        MultisigSpend spend;
        CHECK(MultisigSpendFor(policy, subset, spend, error));
        CHECK(BranchProofRoot(BranchLeaf(spend.script), spend.siblings) ==
              root);
        const auto parsed = ParseMultisigLeafScript(spend.script);
        CHECK(parsed && *parsed == subset);
    }
    CHECK(DefaultMultisigSigners(policy) == subsets[0]);
    // One-key leaves are the direct-key program.
    std::vector<uint8_t> direct{0x20};
    direct.insert(direct.end(), K1.begin(), K1.end());
    direct.push_back(0xbb);
    CHECK(MultisigLeafScript(std::vector<XOnlyKey>{K1}) == direct);
    CHECK(MultisigArgumentIndex(2, 0) == 1 && MultisigArgumentIndex(2, 1) == 0);
}

void Rejections() {
    std::string error;
    MultisigPolicy policy;
    CHECK(!MakeMultisigPolicy(0, {K1, K2}, policy, error));
    CHECK(!MakeMultisigPolicy(3, {K1, K2}, policy, error));
    CHECK(!MakeMultisigPolicy(1, {}, policy, error));
    CHECK(!MakeMultisigPolicy(2, {K1, K1}, policy, error));
    XOnlyKey invalid{};
    invalid.fill(0xff); // Above the field size: not an x coordinate.
    CHECK(!IsValidXOnlyKey(invalid));
    CHECK(!MakeMultisigPolicy(1, {K1, invalid}, policy, error));
    std::vector<XOnlyKey> seventeen(17, K1);
    CHECK(!MakeMultisigPolicy(1, seventeen, policy, error));

    CHECK(MakeMultisigPolicy(2, {K1, K2, K3}, policy, error));
    MultisigSpend spend;
    CHECK(!MultisigSpendFor(policy, std::vector<XOnlyKey>{K1}, spend, error));
    CHECK(
        !MultisigSpendFor(policy, std::vector<XOnlyKey>{K1, K1}, spend, error));
    CHECK(!MultisigSpendFor(policy, std::vector<XOnlyKey>{K1, invalid}, spend,
                            error));
    // A noncanonical (unsorted) policy object is refused, not reinterpreted.
    MultisigPolicy unsorted{2, {K3, K1, K2}};
    Hash root;
    CHECK(!MultisigRoot(unsorted, root, error));

    // Leaf parsing accepts only the canonical form.
    auto script = MultisigLeafScript(std::vector<XOnlyKey>{K1, K2});
    CHECK(ParseMultisigLeafScript(script));
    auto swapped = MultisigLeafScript(std::vector<XOnlyKey>{K2, K1});
    CHECK(!ParseMultisigLeafScript(swapped));
    auto bad = script;
    bad.back() = 0xbc; // Ends in CHECKSIGVERIFY: final stack would be empty.
    CHECK(!ParseMultisigLeafScript(bad));
    bad = script;
    bad[33] = 0xbb; // CHECKSIG before the last key.
    CHECK(!ParseMultisigLeafScript(bad));
    bad = script;
    bad.push_back(0x4e);
    CHECK(!ParseMultisigLeafScript(bad));
    CHECK(!ParseMultisigLeafScript({}));
}
} // namespace

int main() {
    try {
        CompilerTreeRecipe();
        IndependentRoots();
        EverySubsetReachesRoot();
        Rejections();
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
    std::cout << "lotus_v2 multisig tests passed\n";
    return 0;
}
