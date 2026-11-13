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

Coin SpreadCoin(uint32_t n) {
    Coin coin = MakeCoin(n % 3);
    // Spread keys over the whole tree rather than only the low bits.
    uint32_t x = n * 2654435761u + 0x9e3779b9u;
    for (unsigned i = 0; i < 8; ++i) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        coin.outpoint.tx_id[i] = uint8_t(x);
    }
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
    for (uint8_t i = 0; i < 16; ++i) {
        Hash branch{};
        branch[0] = i;
        largest.output.branches.push_back(branch);
    }
    for (int omitted = 15; omitted >= 0; --omitted) {
        if (omitted == 0) continue;
        std::vector<uint8_t> path;
        for (uint8_t i = 0; i < 16; ++i) {
            if (i != omitted) path.push_back(i);
        }
        largest.output.paths.push_back(std::move(path));
    }
    std::vector<uint8_t> full_path;
    for (uint8_t i = 0; i < 16; ++i) full_path.push_back(i);
    largest.output.paths.push_back(std::move(full_path));
    std::sort(largest.output.paths.begin(), largest.output.paths.end());
    // MAX_COIN_BYTES is larger (internal legacy state coins); V2 outputs top
    // out at 885 bytes stateless and 917 bytes with a state root.
    Check(EncodeCoin(largest, encoded) && encoded.size() == 885,
          "maximum stateless V2 Coin is exactly 885 bytes");
    largest.output.flags = 5;
    largest.output.state_root[0] = 1;
    Check(EncodeCoin(largest, encoded) && encoded.size() == 917 &&
              encoded.size() <= MAX_COIN_BYTES,
          "maximum valid V2 Coin is exactly 917 bytes");
    {
        Coin round;
        Check(DecodeCoinBytes(encoded, round) && round.output == largest.output,
              "HAS_STATE Coin round-trips");
    }
    Hash leaf;
    Check(UtxoLeaf(c0, leaf) && Hex(leaf) ==
              "927c546dbc432596769cd2ff7261757a5536c17560c60f5ba4dd9ac5bb5d1ab6",
          "keyed leaf and Bytes(Coin) vector");
    Check(Hex(EmptyUtxoRoot()) ==
              "8006a077938a575c157a0d537fea697a65538c100ce5c6a8ad750e7226418e7c",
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
              "76355be594a6e23bc54c209092d9c0cad35e7f2d60dc9c8721500e4488cc9538",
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
              "10cacfc00bcc3e3e3fce5f6cfac823b2a2aac5c5100907fd10d050ae49038fe2",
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
              Hex(changed.Root()) == "e34019d8b0b64d55078b469a35ae4d202c55f1d758fc5d7a82ca692a8def7e61",
          "coin metadata changes authenticated root");
    Check(set.Erase(c1.outpoint) && Hex(set.Root()) ==
              "76355be594a6e23bc54c209092d9c0cad35e7f2d60dc9c8721500e4488cc9538",
          "delete promotes the remaining node unchanged");
    Check(set.Erase(c47.outpoint) && set.Root() == leaf, "delete collapses to single leaf");
    Check(set.Erase(c0.outpoint) && set.Root() == empty, "delete restores initial empty root");
    Check(!set.Erase(c0.outpoint), "cannot delete absent outpoint");

    MonetaryState money;
    money.bootstrap_reserve = 11;
    money.tail_subsidy = 22;
    for (unsigned i = 0; i < 32; ++i) money.prev_work[i] = i;
    money.ema_block_cost = 33;
    const auto monetary = EncodeMonetaryState(money);
    Check(Hex(monetary.data(), monetary.size()) ==
              "0b000000000000001600000000000000000102030405060708090a0b0c0d0e0f"
              "101112131415161718191a1b1c1d1e1f2100000000000000",
          "exact 56-byte monetary envelope");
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
        Check(Hex(forty.Root()) == "ae0b64b01c51be326ab018f8f8c86d7713c6e4b554a4917d3b13ef1e88354f22",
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
                                    FromHex("eb744290b6e453c36c518e3810612b6cbbcbdde014663a3f7ebdcd07e78db6b1"),
                                    FromHex("6b95a2196abd2f69fd90e35615201d38529777f19fa0e4e3705ee567dc68d7a2")};
        forged.bitmap[0] = 1;
        forged.siblings = {FromHex("33f8742dfff8c703cc99f46688849edc2838e07c0e64b77525a22f0db15dc4ae")};
        const CoinProof honest = forty.Prove(q);
        Check(honest.presence == ProofPresence::Present && VerifyCoinProof(q, honest, forty.Root()),
              "forty-coin member proof");
        Check(honest.siblings.back() == forged.siblings[0], "forgery reuses the top sibling");
        Check(!VerifyCoinProof(q, forged, forty.Root()), "a member is not absent below its top split");
    }
    Check(Hex(state) == "63b02c15dd5b211939b9717df6da7913cf75de39342f3f8bae573112024591e0",
          "130-byte state envelope vector");
    money.ema_block_cost++;
    Check(StateRoot(chain, 9, original, money) != state, "monetary mutation changes state root");
    money.ema_block_cost--;
    Check(StateRoot(chain, 9, original, money) == state, "monetary undo restores state root");
    Check(StateRoot(chain, 10, original, money) != state, "height binds state root");
    {
        // Keyed lookup: two outpoints with the same key cannot coexist, and
        // lookups by the outpoint that does not occupy the key miss.
        UtxoSet keyed;
        const Coin holder = MakeCoin(5);
        Coin twin = MakeCoin(5 ^ 1);
        twin.outpoint.tx_id[28] ^= 1; // index 4 xor 1 in byte 28: same key.
        Check(OutpointKey(twin.outpoint) == OutpointKey(holder.outpoint) &&
                  twin.outpoint != holder.outpoint,
              "constructed distinct outpoints with one key");
        Check(keyed.Insert(holder) && !keyed.Insert(twin) && keyed.Size() == 1,
              "occupied key rejects a different outpoint");
        Check(keyed.Find(twin.outpoint) == nullptr && keyed.Find(holder.outpoint) != nullptr,
              "find checks the outpoint, not only the key");
        Check(!keyed.Erase(twin.outpoint) && keyed.Size() == 1 &&
                  keyed.Find(holder.outpoint) != nullptr,
              "erase checks the outpoint, not only the key");
    }
    {
        // Many coins, inserted and erased in different orders, give the same
        // root and lookups as a set built directly from the survivors.
        constexpr uint32_t kCoins = 4000;
        UtxoSet forward, backward;
        for (uint32_t n = 0; n < kCoins; ++n) Check(forward.Insert(SpreadCoin(n)), "insert spread coin");
        for (uint32_t n = kCoins; n-- > 0;) Check(backward.Insert(SpreadCoin(n)), "insert spread coin backward");
        Check(forward.Size() == kCoins && forward.Root() == backward.Root(),
              "large set root independent of insertion order");
        for (uint32_t n = 0; n < kCoins; n += 3) {
            Check(forward.Erase(SpreadCoin(n).outpoint), "erase spread coin");
        }
        for (uint32_t n = kCoins; n-- > 0;) {
            if (n % 3 == 0) Check(backward.Erase(SpreadCoin(n).outpoint), "erase spread coin backward");
        }
        UtxoSet survivors;
        for (uint32_t n = 0; n < kCoins; ++n) {
            if (n % 3 != 0) survivors.Insert(SpreadCoin(n));
        }
        Check(forward.Root() == survivors.Root() && backward.Root() == survivors.Root(),
              "erasures in any order match the surviving set");
        for (uint32_t n = 0; n < kCoins; ++n) {
            const Coin *found = forward.Find(SpreadCoin(n).outpoint);
            Check((n % 3 == 0) == (found == nullptr), "find after erasures");
            if (found) Check(found->outpoint == SpreadCoin(n).outpoint, "found coin matches");
        }
        Check(!forward.Erase(SpreadCoin(0).outpoint), "erased coin stays absent");
        const Coin back = SpreadCoin(0);
        Check(forward.Insert(back) && forward.Find(back.outpoint) != nullptr,
              "erased outpoint can be inserted again");
    }
    std::cout << "V2 sparse UTXO and state vectors passed\n";
}
