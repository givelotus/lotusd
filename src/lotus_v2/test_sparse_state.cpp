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
    largest.output.paths = {{0, 1},    {0, 1, 2}, {0, 1, 2, 3},
                            {0, 1, 3}, {0, 2, 3}, {1, 2, 3}};
    std::sort(largest.output.paths.begin(), largest.output.paths.end());
    // MAX_COIN_BYTES is larger (internal legacy state coins). The largest
    // output is 195 bytes stateless and 227 with a state root; a coin adds
    // its 36-byte outpoint, one length byte and 34 bytes of provenance.
    Check(EncodeCoin(largest, encoded) && encoded.size() == 266,
          "maximum stateless Coin is exactly 266 bytes");
    largest.output.flags = 5;
    largest.output.state_root[0] = 1;
    Check(EncodeCoin(largest, encoded) && encoded.size() == 298 &&
              encoded.size() <= MAX_COIN_BYTES,
          "maximum valid Coin is exactly 298 bytes");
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
    Check(!UtxoNode(256, leaf, leaf, bounded) && bounded[0] == 0xa5,
          "reject depth 256 without changing output");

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
              "453cf262fd2a3413cdcfea213da93b7a0e27b8e6006f01e0e15a83d0f8a604e2",
          "shared-prefix two-coin root");
    const CoinProof empty_branch = set.Prove(c1.outpoint);
    Check(empty_branch.presence == ProofPresence::Empty &&
              VerifyCoinProof(c1.outpoint, empty_branch, set.Root()),
          "absence mode 0 with nonempty interior sibling");
    Check(set.Insert(c1) && Hex(set.Root()) ==
              "9bc534d62c1d1ee4b5ac61c56f835ad5d0abff4d09b33e8afdef3b4e9000f114",
          "three-coin root with branch directions");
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
    for (uint32_t index = 2; index < 100; ++index) {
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
              Hex(changed.Root()) == "34a40d071ab9f7177a2cb441058a950234d7ce93428568755f917f853cf63c9d",
          "coin metadata changes authenticated root");
    Check(set.Erase(c1.outpoint) && Hex(set.Root()) ==
              "453cf262fd2a3413cdcfea213da93b7a0e27b8e6006f01e0e15a83d0f8a604e2",
          "delete restores shared-prefix two-coin root");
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
    // The state root is hashed in two steps: a core over the coin root and
    // the monetary record, then the chain, height, core and history root.
    // Both values are from the reference model (state_core and
    // state_root_from_core) on the same inputs.
    Check(Hex(StateCore(original, money)) ==
              "e735842e44b0fd56c64c14c3458ca9ee57339123179359756742d5a086adead1",
          "state core vector");
    Check(Hex(state) == "128ccee94538002da3836f3478cb5079d5c2486dab41e9f7315f4c5138fb74f4",
          "state root vector");
    money.ref_work_acc[0]++;
    Check(StateRoot(chain, 9, original, money) != state, "monetary mutation changes state root");
    money.ref_work_acc[0]--;
    Check(StateRoot(chain, 9, original, money) == state, "monetary undo restores state root");
    Check(StateRoot(chain, 10, original, money) != state, "height binds state root");
    std::cout << "V2 sparse UTXO and state vectors passed\n";
}
