#include "commitment.h"
#include "tagged_hash.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace lotus::v2;

namespace {
void Check(bool condition, const char *message) {
    if (!condition) {
        std::cerr << "V2 commitment: " << message << '\n';
        std::exit(1);
    }
}

std::string Hex(const Hash &hash) {
    constexpr char chars[] = "0123456789abcdef";
    std::string result;
    for (uint8_t byte : hash) {
        result.push_back(chars[byte >> 4]);
        result.push_back(chars[byte & 15]);
    }
    return result;
}
} // namespace

int main() {
    // Constants from generate_commitment_vectors.py, Python blake3 1.0.11.
    const std::array<uint8_t, 1> script_a{0x51};
    const std::array<uint8_t, 1> script_b{0x52};
    const Hash a = BranchLeaf(script_a);
    const Hash b = BranchLeaf(script_b);
    Check(Hex(a) == "106f23ac5ac1916f3f28e37eed7453a79ef5732e244eb145296d4777f8223181",
          "branch leaf domain and Bytes prefix");
    Check(Hex(b) == "97db3db7ccafa59ba4e4bc32c43a2b64bba550ee4b2a5901973e80e6452db09b",
          "second branch leaf");
    Check(Hex(BranchLeaf(std::vector<uint8_t>(253, 0x51))) ==
              "73452992e81037ddce13aa6c9f3ced3ea3f58fb17c8796b2690e8360b7c42a0c",
          "CompactSize 253 boundary");
    Check(Hex(BranchNode(a, b)) ==
              "b7d845066370b63bf91b72bab6e9f5d55fecbfedfe6772fbe1634e91cfa31e11",
          "branch node little-endian sorted children");
    Check(BranchNode(a, b) == BranchNode(b, a), "branch pair commutes");
    Check(BranchProofRoot(a, {}) == a, "zero-sibling branch proof");
    Check(BranchProofRoot(a, std::array<Hash, 1>{b}) == BranchNode(a, b),
          "bottom-up branch proof");

    const std::array<uint8_t, 1> one{1};
    const std::array<uint8_t, 3> output{1, 2, 3};
    Check(Hex(InputCoreLeaf(one)) ==
              "202e97647f48e82f46b5b94ea952a84246ec8116e0c483cd0fde563dc39a21ad",
          "core input leaf");
    Check(Hex(InputFullLeaf(one)) ==
              "677cd54d98d867d6414a9213403409b3641d4533f4e395dbe692beda5ecebe93",
          "full input leaf domain separation");
    Check(Hex(OutputLeaf(output)) ==
              "31c09ec89dbd69c5e44f94e32c378d5c81e1e2772e168e5334a52d0584cc0d95",
          "output leaf Bytes prefix");
    Check(Hex(CoinEntryLeaf({})) ==
              "d6728e97b9fca975692db93946e9e5a77a625ff7b4ab0414d1748d2c2a57264a",
          "mint coin entry is Bytes(empty)");
    Check(OutputLeaf(output) != CoinEntryLeaf(output), "output and coin domains differ");
    const Hash own_input = TaggedHash(HashDomain::OwnInput, one);
    const Hash sighash = TaggedHash(HashDomain::Sighash, one);
    Check(Hex(own_input) == "ac15fff013c1fd904d743c6bc67f640665ea65a286c248ba8fa718f9b5a15b13",
          "independent own-input tag vector");
    Check(Hex(sighash) == "abf71cbe3f6a4fcb2e71dd0e1c2cf33b3ee61988fc45a0be778e2bccee77a705",
          "independent sighash tag vector");
    Check(own_input != sighash && own_input != InputCoreLeaf(one),
          "signing domains remain separated from each other and input core");

    const char *indexed_expected[] = {
        "4fa4129afeea4e81b7bde07d14c2cf2b440ef522dcc4149100e4de94b3cfa7a7",
        "202e97647f48e82f46b5b94ea952a84246ec8116e0c483cd0fde563dc39a21ad",
        "cedf5a40d44d82312145b791c7ef04ec192bbdc3a3f7bb0ff3f2845c838dba94",
        "adc057483efc326ef3514ecd63a3ecb6a0572ae181081443130f70947bc36340",
        "8154dd08767b76d731b50fcded0bd002f8932ed326483a9968b6a74893442615",
        "785b655381c7cc8b043f0bdeb5cc7d543e901d6c86746ecf263d435eea076e43",
    };
    std::vector<Hash> leaves;
    for (unsigned i = 1; i <= 5; ++i) {
        const std::array<uint8_t, 1> value{static_cast<uint8_t>(i)};
        leaves.push_back(InputCoreLeaf(value));
    }
    for (size_t n = 0; n <= leaves.size(); ++n) {
        Check(Hex(IndexedTreeRoot(std::span(leaves).first(n))) == indexed_expected[n],
              "independent indexed root at every count 0..5");
    }
    Check(IndexedNode(0, leaves[0], leaves[1]) != IndexedNode(0, leaves[1], leaves[0]),
          "indexed sibling order matters");
    Check(IndexedNode(0, leaves[0], leaves[1]) != IndexedNode(1, leaves[0], leaves[1]),
          "indexed layer domain matters");
    std::array<Hash, 2> proof_for_last{Hash{}, IndexedNode(0, leaves[0], leaves[1])};
    Hash proof_root;
    Check(IndexedProofRoot(leaves[2], 2, 3, proof_for_last, proof_root) &&
              proof_root == IndexedTreeRoot(std::span(leaves).first(3)),
          "odd-tail indexed proof");
    proof_for_last[0] = leaves[1];
    proof_root.fill(0xa5);
    Check(!IndexedProofRoot(leaves[2], 2, 3, proof_for_last, proof_root) && proof_root[0] == 0xa5,
          "reject nonzero padding and preserve failure output");
    proof_for_last[0] = Hash{};
    Check(!IndexedProofRoot(leaves[2], 3, 3, proof_for_last, proof_root),
          "reject out-of-range proof index");
    Check(!IndexedProofRoot(leaves[2], 2, 3, std::span(proof_for_last).first(1), proof_root),
          "reject missing proof sibling");
    Check(!IndexedProofRoot(leaves[2], 0, 1, proof_for_last, proof_root),
          "reject excess proof sibling");

    // Exercise the public uint32 count domain without allocating billions of
    // leaves. Ceil(width / 2) must not wrap at the first level.
    const uint32_t maximum_count = std::numeric_limits<uint32_t>::max();
    std::array<Hash, 32> maximum_proof{};
    proof_root.fill(0xa5);
    Check(!IndexedProofRoot(leaves[0], 0, maximum_count,
                            std::span(maximum_proof).first(1), proof_root) &&
              proof_root[0] == 0xa5,
          "maximum count rejects a truncated proof without changing output");
    Hash maximum_expected = leaves[0];
    for (uint16_t layer = 0; layer < maximum_proof.size(); ++layer) {
        maximum_expected = IndexedNode(layer, maximum_expected, maximum_proof[layer]);
    }
    Check(IndexedProofRoot(leaves[0], 0, maximum_count, maximum_proof, proof_root) &&
              proof_root == maximum_expected,
          "maximum count consumes all 32 proof levels");

    ChainId chain;
    TxHeaderCore header;
    for (unsigned i = 0; i < 32; ++i) chain[i] = i;
    for (unsigned i = 0; i < 16; ++i) header[i] = i + 32;
    const Hash inputs = IndexedTreeRoot(std::span(leaves).first(3));
    const Hash outputs = IndexedTreeRoot(std::array<Hash, 1>{OutputLeaf(output)});
    Check(Hex(TransactionId(chain, header, inputs, outputs)) ==
              "cd9db90d18669806ffa069c192be455f347931a577f8aeee90c7b01f6df25ee5",
          "112-byte TxID preimage");
    Check(Hex(TransactionHash(chain, header, inputs, outputs)) ==
              "0811be4aafefc5ffee8a4244ee67611fa001298e87dbfb9e115f094af7e920f4",
          "112-byte TxHash preimage and domain separation");
    const char *tx_expected[] = {
        "c701d968ee534e12d9b8c9101bd98198f034aa0cca451d78d9d8e7886d893303",
        "3c05bc6469a02824390c6db775b272a0b87d3f184fb074898693b3e97f2339d8",
        "63bae99ac9f17e0ddd4cde736d4375820a6ba6ad0bd61d2620908a799c7d59f7",
        "a3c4e662f7d13d613237656fb7900ae3ac801ce73086c7d68b595a4ec7a591ea",
        "e957fe7e423ce9eb640b598767ef01e9565857c101011f5cc7218d8888813142",
        "5c32b1de3808955f07b0c3a33ca63d7104db46a0ca198bf45e7f7230e5f2402a",
    };
    std::vector<TxIdentityPair> txs;
    for (uint8_t i = 1; i <= 5; ++i) {
        TxIdentityPair pair{};
        pair.tx_hash.fill(i);
        pair.tx_id.fill(i + 16);
        txs.push_back(pair);
    }
    for (size_t n = 0; n <= txs.size(); ++n) {
        Hash root;
        Check(TransactionRoot(std::span(txs).first(n), root) && Hex(root) == tx_expected[n],
              "independent Merklix transaction root 0..5");
    }
    Hash original;
    TransactionRoot(std::span(txs).first(3), original);
    std::swap(txs[1], txs[2]);
    Hash subtree_reordered;
    Check(TransactionRoot(std::span(txs).first(3), subtree_reordered) &&
              subtree_reordered == original,
          "non-coinbase Subtree A is TxID-keyed and order-independent");
    std::swap(txs[1], txs[2]);
    std::swap(txs[0], txs[1]);
    Hash reordered;
    TransactionRoot(std::span(txs).first(3), reordered);
    Check(reordered != original, "coinbase leaf position is distinguished from Subtree A");
    std::vector<TxIdentityPair> dup_txs = {txs[0], txs[1], txs[1]};
    Hash untouched;
    untouched.fill(0xa5);
    Check(!TransactionRoot(dup_txs, untouched) && untouched[0] == 0xa5,
          "reject duplicate TxID in TransactionRoot");
    std::cout << "V2 commitment vectors and proof boundaries passed\n";
}
