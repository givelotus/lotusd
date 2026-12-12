#include "sparse_state.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string>

using namespace lotus::v2;

namespace {
void Check(bool condition, const char *message) {
    if (!condition) {
        std::cerr << "V2 sparse state: " << message << '\n';
        std::exit(1);
    }
}

std::string Hex(const uint8_t *data, size_t size) {
    constexpr char chars[] = "0123456789abcdef";
    std::string result;
    for (size_t i = 0; i < size; ++i) {
        result.push_back(chars[data[i] >> 4]);
        result.push_back(chars[data[i] & 15]);
    }
    return result;
}
std::string Hex(const Hash &hash) { return Hex(hash.data(), hash.size()); }

Coin MakeCoin(uint32_t index) {
    Coin coin;
    for (unsigned i = 0; i < 32; ++i) coin.outpoint.tx_id[i] = i;
    coin.outpoint.index = index;
    coin.output.flags = 0;
    coin.output.value = 1000;
    Hash branch;
    branch.fill(0x11);
    coin.output.branches = {branch};
    coin.output.paths = {{0}};
    coin.creation_height = 7;
    coin.creation_parent_mtp = 1234;
    coin.coinbase = true;
    return coin;
}
} // namespace

int main() {
    // Constants generated independently by generate_sparse_vectors.py with
    // Python blake3 1.0.11 and a separate scalar tree implementation.
    const Coin c0 = MakeCoin(0);
    const Coin c47 = MakeCoin(48); // OutpointKey shares low 228 bits with c0.
    const Coin c1 = MakeCoin(1); // Opposite key bit 224 from c0.
    const Coin c2 = MakeCoin(2); // Shares bit 224 with c0 and c47, not bit 225.
    {
        // A coin carrying nonzero lifespan provenance, byte for byte. Its
        // expiry is its creation height 7, the least lifespan of 262,980
        // blocks and one block for each of the 250,000 atoms of fee share.
        Coin paid = MakeCoin(5);
        paid.coinbase = false;
        paid.fee_per_output = 250000;
        std::vector<uint8_t> bytes;
        Check(EncodeCoin(paid, bytes) && Hex(bytes.data(), bytes.size()) ==
                  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f05000000"
                  "2d00e803000000000000011111111111111111111111111111111111111111111111111111111111111111010100"
                  "0700000000000000d20400000000000000" "02" "90d0030000000000" "dbd3070000000000",
              "canonical coin with fee provenance");
        Check(ComputeUtxoExpirationHeight(paid) == 512987, "provenance expiry");
        Coin decoded;
        Check(DecodeCoinBytes(bytes, decoded) && decoded.fee_per_output == 250000 &&
                  decoded.expiration_height == 512987,
              "provenance decodes");
        Hash leaf;
        Check(UtxoLeaf(paid, leaf) &&
                  Hex(leaf) == "0177d60b9e43277d940bb11732767fccbc75878f096ccd2d9119a9641b1ffa47",
              "provenance coin leaf");
        std::vector<uint8_t> v1 = bytes;
        v1[v1.size() - 17] = 1;
        Check(!DecodeCoinBytes(v1, decoded), "encoding version 1 rejects");
        std::vector<uint8_t> zero_expiry = bytes;
        std::fill(zero_expiry.end() - 8, zero_expiry.end(), 0);
        Check(!DecodeCoinBytes(zero_expiry, decoded), "zero expiration height rejects");
    }
    Check(Hex(OutpointKey(c0.outpoint)) ==
              "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
          "outpoint key vector");
    std::vector<uint8_t> encoded;
    Check(EncodeCoin(c0, encoded) && Hex(encoded.data(), encoded.size()) ==
              "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000000"
              "2d00e803000000000000011111111111111111111111111111111111111111111111111111111111111111010100"
              "0700000000000000d2040000000000000102000000000000000007cd400100000000",
          "canonical Coin bytes including output length and metadata");
    Coin largest = MakeCoin(4);
    largest.output.flags = 1;
    largest.output.token_id[0] = 1;
    largest.output.branches.clear();
    largest.output.paths.clear();
    // The most an output holds: four branches and six paths. The longest
    // six distinct paths over four branches are the one of four, the four of
    // three and one of two.
    for (uint8_t i = 0; i < 4; ++i) {
        Hash branch{};
        branch[0] = i;
        largest.output.branches.push_back(branch);
    }
    // The longest MAX_OUTPUT_PATHS paths over four branches: all four, each
    // three of them, and one pair.
    largest.output.paths = {{0, 1}, {0, 1, 2}, {0, 1, 2, 3}, {0, 1, 3},
                            {0, 2, 3}, {1, 2, 3}};
    Check(largest.output.paths.size() == MAX_OUTPUT_PATHS, "largest output paths");
    // MAX_COIN_BYTES also covers coins holding a legacy output; a native
    // coin is at most MAX_NATIVE_COIN_BYTES: 266 bytes stateless and 298
    // with a state root.
    Check(EncodeCoin(largest, encoded) &&
              encoded.size() == MAX_NATIVE_STATELESS_COIN_BYTES &&
              MAX_NATIVE_STATELESS_COIN_BYTES == 266,
          "maximum stateless native Coin is exactly 266 bytes");
    largest.output.flags = 5;
    largest.output.state_root[0] = 1;
    Check(EncodeCoin(largest, encoded) &&
              encoded.size() == MAX_NATIVE_COIN_BYTES &&
              MAX_NATIVE_COIN_BYTES == 298 &&
              MAX_NATIVE_COIN_BYTES < MAX_COIN_BYTES,
          "maximum native Coin is exactly 298 bytes");
    {
        Coin round;
        Check(DecodeCoinBytes(encoded, round) && round.output == largest.output,
              "HAS_STATE Coin round-trips");
    }
    Hash leaf;
    Check(UtxoLeaf(c0, leaf) && Hex(leaf) ==
              "4e3fda06ff6910baf51d507ca6b76afea90353ee1dbcf940131ecc575f42a02c",
          "keyed leaf and Bytes(Coin) vector");
    Check(Hex(EmptyUtxoRoot()) ==
              "3763010e14d6c5ed4943d1046982fc73ad0bdc317eff69999efc1dca78dfc90d",
          "empty UTXO root domain");
    Hash bounded;
    bounded.fill(0xa5);
    Check(!UtxoNode(256, Hash{}, leaf, leaf, bounded) && bounded[0] == 0xa5,
          "reject depth 256 without changing output");
    Hash dirty_prefix{};
    dirty_prefix[28] = 0x10; // Bit 228.
    Check(!UtxoNode(228, dirty_prefix, leaf, leaf, bounded) && bounded[0] == 0xa5,
          "reject a prefix bit at or above the split depth");

    UtxoSet set;
    const Hash empty = set.Root();
    Check(empty == EmptyUtxoRoot(), "empty model root");
    const CoinProof empty_absence = set.Prove(c0.outpoint);
    Check(empty_absence.presence == ProofPresence::Empty &&
              VerifyCoinProof(c0.outpoint, empty_absence, empty),
          "absence mode 0 at empty root");
    Check(set.Insert(c0) && set.Root() == leaf, "single leaf collapses to leaf hash");
    Check(!set.Insert(c0) && set.Size() == 1 && set.Root() == leaf,
          "duplicate outpoint cannot overwrite");
    Coin invalid = MakeCoin(3);
    invalid.output.flags = 2;
    invalid.output.paths.clear();
    Check(!set.Insert(invalid), "burn output never enters UTXO set");
    const CoinProof singleton_member = set.Prove(c0.outpoint);
    Check(singleton_member.presence == ProofPresence::Present &&
              VerifyCoinProof(c0.outpoint, singleton_member, set.Root()),
          "membership mode 1 at single leaf");
    const CoinProof singleton_absence = set.Prove(c47.outpoint);
    Check(singleton_absence.presence == ProofPresence::OtherLeaf &&
              VerifyCoinProof(c47.outpoint, singleton_absence, set.Root()),
          "absence mode 2 at single leaf");

    Check(set.Insert(c47) && Hex(set.Root()) ==
              "6e5e91a1cf357ff3b4f5f49dd60c789383d8fdb7a757a37534af74493d52a953",
          "outputs of one transaction: one node at their split, bit 228");
    {
        Hash leaf47, pair;
        Check(UtxoLeaf(c47, leaf47) &&
                  UtxoNode(228, KeyPrefix(OutpointKey(c0.outpoint), 228), leaf47, leaf, pair) &&
                  pair == set.Root(),
              "two-coin root is UtxoNode(228, prefix, left, right)");
    }
    const CoinProof divergent_top = set.Prove(c1.outpoint);
    Check(divergent_top.presence == ProofPresence::Divergent && divergent_top.node &&
              divergent_top.node->depth == 228 && divergent_top.bitmap == Hash{} &&
              divergent_top.siblings.empty() &&
              VerifyCoinProof(c1.outpoint, divergent_top, set.Root()),
          "absence mode 3 at a top node the query leaves at bit 224");
    Check(set.Insert(c1) && Hex(set.Root()) ==
              "4ff594f5ebf57dbd3ef9933455bf957f05d2de9adbaef54fb93f51826320e866",
          "three-coin root with branch directions");
    const CoinProof divergent = set.Prove(c2.outpoint);
    Check(divergent.presence == ProofPresence::Divergent && divergent.node &&
              divergent.node->depth == 228 && divergent.siblings.size() == 1 &&
              VerifyCoinProof(c2.outpoint, divergent, set.Root()),
          "absence mode 3 below a split, leaving the node's prefix at bit 225");
    {
        auto Rejects = [&](CoinProof proof, const char *what) {
            Check(!VerifyCoinProof(c2.outpoint, proof, set.Root()), what);
        };
        CoinProof bad = divergent;
        bad.node->left = EmptyUtxoRoot();
        Rejects(bad, "reject an empty child in a divergent node");
        bad = divergent;
        bad.node->prefix[31] |= 0x80;
        Rejects(bad, "reject a divergent prefix bit at or above its depth");
        bad = divergent;
        bad.node->depth = 224;
        bad.node->prefix = KeyPrefix(bad.node->prefix, 224);
        Rejects(bad, "reject a divergent node above the last split (d < k)");
        bad = divergent;
        bad.node->prefix = KeyPrefix(OutpointKey(c2.outpoint), 228);
        Rejects(bad, "reject a divergent prefix the query agrees with");
        bad = divergent;
        bad.coin = c0;
        Rejects(bad, "reject a divergent proof that also carries a coin");
        bad = divergent;
        bad.presence = ProofPresence::Empty;
        bad.node.reset();
        Rejects(bad, "reject presence 0 with a non-zero bitmap");
        bad = divergent;
        bad.presence = static_cast<ProofPresence>(4);
        Rejects(bad, "reject an unknown presence");
        Check(!VerifyCoinProof(c2.outpoint, CoinProof{}, set.Root()),
              "reject presence 0 for a non-empty tree");
    }
    const Hash original = set.Root();
    UtxoSet reverse;
    Check(reverse.Insert(c1) && reverse.Insert(c47) && reverse.Insert(c0) &&
              reverse.Root() == original,
          "insertion order does not affect root");
    for (const Coin *coin : {&c0, &c47, &c1}) {
        const CoinProof proof = set.Prove(coin->outpoint);
        Check(proof.presence == ProofPresence::Present &&
                  VerifyCoinProof(coin->outpoint, proof, original),
              "membership proof for each branch direction");
    }
    bool checked_prefix_absence = false;
    for (uint32_t index = 3; index < 100; ++index) {
        const Outpoint query = MakeCoin(index).outpoint;
        const CoinProof proof = set.Prove(query);
        if (proof.presence != ProofPresence::OtherLeaf || proof.bitmap == Hash{}) continue;
        Check(VerifyCoinProof(query, proof, original), "non-root prefix absence proof");
        CoinProof wrong_prefix = proof;
        wrong_prefix.coin->outpoint = c0.outpoint == proof.coin->outpoint
                                          ? c1.outpoint : c0.outpoint;
        if ((OutpointKey(wrong_prefix.coin->outpoint)[28] & 1) !=
            (OutpointKey(query)[28] & 1)) {
            Check(!VerifyCoinProof(query, wrong_prefix, original),
                  "reject wrong-prefix absence leaf");
            checked_prefix_absence = true;
            break;
        }
    }
    Check(checked_prefix_absence, "exercised wrong-prefix absence rejection");
    CoinProof tampered = set.Prove(c47.outpoint);
    Check(!tampered.siblings.empty(), "nonempty sibling path");
    std::reverse(tampered.siblings.begin(), tampered.siblings.end());
    if (tampered.siblings.size() > 1) {
        Check(!VerifyCoinProof(c47.outpoint, tampered, original),
              "reject reordered deepest-first siblings");
    }
    tampered = set.Prove(c47.outpoint);
    tampered.siblings.pop_back();
    Check(!VerifyCoinProof(c47.outpoint, tampered, original), "reject truncated sibling list");
    tampered = set.Prove(c47.outpoint);
    tampered.siblings.push_back(leaf);
    Check(!VerifyCoinProof(c47.outpoint, tampered, original), "reject trailing sibling");
    tampered = set.Prove(c47.outpoint);
    tampered.siblings[0] = EmptyUtxoRoot();
    Check(!VerifyCoinProof(c47.outpoint, tampered, original),
          "reject explicit empty-root sibling");
    tampered = set.Prove(c47.outpoint);
    tampered.bitmap.fill(0);
    Check(!VerifyCoinProof(c47.outpoint, tampered, original), "reject mismatched bitmap");
    tampered = set.Prove(c47.outpoint);
    tampered.presence = ProofPresence::OtherLeaf;
    Check(!VerifyCoinProof(c47.outpoint, tampered, original), "reject wrong presence mode");

    Coin metadata = c0;
    metadata.creation_height++;
    UtxoSet changed;
    Check(changed.Insert(metadata) && changed.Insert(c47) && changed.Insert(c1) &&
              Hex(changed.Root()) == "9a9c8c9a78b9fa5f627cc555b43eba8f8987b5f4e2672147b870dbe0ec3566f6",
          "coin metadata changes authenticated root");
    Check(set.Erase(c1.outpoint) && Hex(set.Root()) ==
              "6e5e91a1cf357ff3b4f5f49dd60c789383d8fdb7a757a37534af74493d52a953",
          "delete promotes the remaining node unchanged");
    Check(set.Erase(c47.outpoint) && set.Root() == leaf, "delete collapses to single leaf");
    Check(set.Erase(c0.outpoint) && set.Root() == empty, "delete restores initial empty root");
    Check(!set.Erase(c0.outpoint), "cannot delete absent outpoint");

    MonetaryState money;
    money.bootstrap_reserve = 11;
    money.tail_subsidy = 22;
    for (unsigned i = 0; i < 32; ++i) money.prev_work[i] = i;
    money.ref_work_acc[0] = 33;
    const auto monetary = EncodeMonetaryState(money);
    Check(Hex(monetary.data(), monetary.size()) ==
              "0b00000000000000000000000000000016000000000000000001020304050607"
              "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2100000000000000"
              "00000000000000000000000000000000000000000000000000000000",
          "exact 92-byte monetary record");
    ChainId chain;
    for (unsigned i = 0; i < 32; ++i) chain[i] = i + 32;
    const Hash state = StateRoot(chain, 9, original, money);
    {
        // Shared with tools/lotus-v2-reference/tests/test_utxo_proof.py:
        // coin 0's proof cut after the top split, ending at the real node of
        // the twenty even coins. It folds to the true root; only the rule that
        // the query leaves the node's prefix rejects it.
        UtxoSet forty;
        for (uint32_t i = 0; i < 40; ++i) {
            Coin c = MakeCoin(0);
            c.outpoint.tx_id.fill(0);
            c.outpoint.tx_id[0] = uint8_t(i);
            c.outpoint.tx_id[1] = 0x5a;
            c.output.value = 1000 + i;
            Check(forty.Insert(c), "forty-coin fixture");
        }
        Check(Hex(forty.Root()) == "5c1d760f8104a0511c147d634fa5597a9e87ebcf842fc59ca7750263ae5b8fdb",
              "forty-coin root");
        Outpoint q{};
        q.tx_id[1] = 0x5a;
        auto FromHex = [](const char *hex) {
            Hash h{};
            for (size_t i = 0; i < 32; ++i) h[i] = uint8_t(std::stoi(std::string(hex + 2 * i, 2), nullptr, 16));
            return h;
        };
        CoinProof forged;
        forged.presence = ProofPresence::Divergent;
        forged.node = UtxoProofNode{1, Hash{},
                                    FromHex("e96098f96eb64a442a3ee4588773c7f4d8057b5ddf7077fb9af5274960530dd3"),
                                    FromHex("81353257948897786c07e1aa4cb8c6ff5e49b9bcf9e0c0591be88dc708fa56fb")};
        forged.bitmap[0] = 1;
        forged.siblings = {FromHex("27108ec01b23d4c94ea0d6c3822242bd42291ccc7de2d57c63b416d5dee51bf2")};
        const CoinProof honest = forty.Prove(q);
        Check(honest.presence == ProofPresence::Present && VerifyCoinProof(q, honest, forty.Root()),
              "forty-coin member proof");
        Check(honest.siblings.back() == forged.siblings[0], "forgery reuses the top sibling");
        Check(!VerifyCoinProof(q, forged, forty.Root()), "a member is not absent below its top split");
    }
    // The state root is hashed in two steps: a core over the coin root and
    // the monetary record, then the chain, height, core and history root.
    // Both values agree with the reference model's two hashes on the same
    // inputs: the root of the three coins above and the record above.
    Check(Hex(StateCore(original, money)) ==
              "8ee17228e9332158dc890398eda8e2338d68fad3951a673cc34e204a3814afae",
          "state core vector");
    Check(Hex(state) == "c5e8e81c976642a70bd6fe0057cfea13cbe8351f777345491d930214c53e9f6d",
          "state root vector");
    money.ref_work_acc[0]++;
    Check(StateRoot(chain, 9, original, money) != state, "monetary mutation changes state root");
    money.ref_work_acc[0]--;
    Check(StateRoot(chain, 9, original, money) == state, "monetary undo restores state root");
    Check(StateRoot(chain, 10, original, money) != state, "height binds state root");
    std::cout << "V2 sparse UTXO and state vectors passed\n";
}
