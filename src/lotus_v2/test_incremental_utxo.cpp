#include "incremental_utxo.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

using namespace lotus::v2;

namespace {
void Check(bool condition, const char *message) {
    if (!condition) {
        std::cerr << "V2 incremental UTXO: " << message << '\n';
        std::exit(1);
    }
}

Coin MakeCoin(uint32_t index) {
    Coin coin;
    for (unsigned i = 0; i < 32; ++i) coin.outpoint.tx_id[i] = i;
    coin.outpoint.index = index;
    coin.output.flags = 0;
    coin.output.value = 1000 + index;
    Hash branch;
    branch.fill(0x11);
    coin.output.branches = {branch};
    coin.output.paths = {{0}};
    coin.creation_height = index + 7;
    coin.creation_parent_mtp = index + 1234;
    coin.coinbase = index % 2 == 0;
    return coin;
}

void CheckProof(const IncrementalUtxoSet &incremental, const UtxoSet &scalar,
                const Outpoint &query) {
    const CoinProof fast = incremental.Prove(query);
    const CoinProof slow = scalar.Prove(query);
    Check(fast.presence == slow.presence, "presence agrees with scalar");
    Check(fast.bitmap == slow.bitmap, "bitmap agrees with scalar");
    Check(fast.siblings == slow.siblings, "bottom-up siblings agree with scalar");
    Check(fast.coin.has_value() == slow.coin.has_value(), "terminal coin presence agrees");
    Check(fast.node == slow.node, "divergent terminal node agrees with scalar");
    if (fast.coin) {
        std::vector<uint8_t> fast_bytes, slow_bytes;
        Check(EncodeCoin(*fast.coin, fast_bytes) && EncodeCoin(*slow.coin, slow_bytes) &&
                  fast_bytes == slow_bytes,
              "terminal coin bytes agree with scalar");
    }
    Check(VerifyCoinProof(query, fast, incremental.Root()), "incremental proof verifies");
}

// UtxoSet as it was before its index: every lookup scans the whole set, and
// erase keeps the order of the rest. The indexed UtxoSet must answer every
// operation the same and hold the same coins.
class LinearUtxoSet {
public:
    bool Insert(const Coin &coin) {
        Hash ignored;
        if (!UtxoLeaf(coin, ignored)) return false;
        const Hash key = OutpointKey(coin.outpoint);
        for (const Coin &existing : coins_) {
            if (existing.outpoint == coin.outpoint || OutpointKey(existing.outpoint) == key) {
                return false;
            }
        }
        Coin stored = coin;
        if (stored.expiration_height == 0) {
            stored.expiration_height = ComputeUtxoExpirationHeight(
                stored.creation_height, stored.coinbase, stored.fee_per_output);
        }
        coins_.push_back(std::move(stored));
        return true;
    }
    bool Erase(const Outpoint &outpoint) {
        auto it = std::find_if(coins_.begin(), coins_.end(),
                               [&](const Coin &coin) { return coin.outpoint == outpoint; });
        if (it == coins_.end()) return false;
        coins_.erase(it);
        return true;
    }
    const Coin *Find(const Outpoint &outpoint) const {
        auto it = std::find_if(coins_.begin(), coins_.end(),
                               [&](const Coin &coin) { return coin.outpoint == outpoint; });
        return it == coins_.end() ? nullptr : &(*it);
    }
    const std::vector<Coin> &Coins() const { return coins_; }

private:
    std::vector<Coin> coins_;
};

std::vector<std::vector<uint8_t>> SortedEncodings(const std::vector<Coin> &coins) {
    std::vector<std::vector<uint8_t>> out;
    for (const Coin &coin : coins) {
        std::vector<uint8_t> bytes;
        Check(EncodeCoin(coin, bytes), "held coin encodes");
        out.push_back(std::move(bytes));
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool SameCoin(const Coin *a, const Coin *b) {
    if (!a || !b) return a == b;
    std::vector<uint8_t> x, y;
    return EncodeCoin(*a, x) && EncodeCoin(*b, y) && x == y;
}

// Random inserts, duplicate inserts, erases of held and absent coins, copies
// and finds, on the indexed set, the linear one and the incremental tree.
void CompareWithLinear(uint64_t seed) {
    uint64_t rng = seed;
    auto Next = [&]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };
    UtxoSet indexed;
    LinearUtxoSet linear;
    IncrementalUtxoSet incremental;
    std::vector<Outpoint> seen;
    auto RandomCoin = [&]() {
        Coin coin = MakeCoin(static_cast<uint32_t>(Next()));
        for (auto &byte : coin.outpoint.tx_id) byte = static_cast<uint8_t>(Next());
        coin.outpoint.index = static_cast<uint32_t>(Next() % 3);
        if (!seen.empty() && Next() % 4 == 0) {
            // Another output of a transaction seen before, or the very same one.
            coin.outpoint = seen[Next() % seen.size()];
            if (Next() % 2) coin.outpoint.index ^= 1;
        }
        coin.expiration_height = Next() % 2 ? 0 : 5000 + Next() % 100;
        if (Next() % 50 == 0) coin.output.paths.clear(); // Malformed.
        return coin;
    };
    for (unsigned step = 0; step < 3000; ++step) {
        const uint64_t choice = Next() % 10;
        if (choice < 6 || seen.empty()) {
            const Coin coin = RandomCoin();
            const bool added = linear.Insert(coin);
            Check(indexed.Insert(coin) == added, "insert agrees with the linear set");
            Check(incremental.Insert(coin) == added, "insert agrees with the tree");
            seen.push_back(coin.outpoint);
        } else if (choice < 9) {
            Outpoint target = seen[Next() % seen.size()];
            if (Next() % 5 == 0) target.index += 7; // Most likely absent.
            const bool erased = linear.Erase(target);
            Check(indexed.Erase(target) == erased, "erase agrees with the linear set");
            Check(incremental.Erase(target) == erased, "erase agrees with the tree");
        } else {
            // A copy answers as the original does, and changes on its own.
            UtxoSet copy = indexed;
            Check(copy.Root() == indexed.Root(), "a copy has the same root");
            if (!linear.Coins().empty()) {
                const Outpoint gone = linear.Coins()[Next() % linear.Coins().size()].outpoint;
                Check(copy.Erase(gone) && !copy.Find(gone) && indexed.Find(gone),
                      "a copy erases on its own");
            }
        }
        Check(indexed.Size() == linear.Coins().size(), "size agrees with the linear set");
        for (int probe = 0; probe < 4; ++probe) {
            Outpoint query = seen[Next() % seen.size()];
            if (probe == 3) query.index += 11;
            Check(SameCoin(indexed.Find(query), linear.Find(query)),
                  "find agrees with the linear set");
        }
        if (step % 50 == 0 || step + 1 == 3000) {
            Check(SortedEncodings(indexed.Coins()) == SortedEncodings(linear.Coins()),
                  "the indexed set holds the linear set's coins");
            UtxoSet in_linear_order;
            for (const Coin &coin : linear.Coins()) {
                Check(in_linear_order.Insert(coin), "linear coins reinsert");
            }
            Check(indexed.Root() == in_linear_order.Root(),
                  "root agrees with the linear set's");
            Check(indexed.Root() == incremental.Root(), "root agrees with the tree");
        }
    }
}

void CheckState(const IncrementalUtxoSet &incremental, const UtxoSet &scalar,
                const std::vector<Coin> &coins, uint32_t absent_index) {
    Check(incremental.Root() == scalar.Root(), "root agrees with scalar");
    Check(incremental.Size() == scalar.Size(), "size agrees with scalar");
    for (const Coin &coin : coins) CheckProof(incremental, scalar, coin.outpoint);
    CheckProof(incremental, scalar, MakeCoin(absent_index).outpoint);
}
} // namespace

int main() {
    IncrementalUtxoSet incremental;
    UtxoSet scalar;
    std::vector<Coin> fixtures{MakeCoin(0), MakeCoin(47), MakeCoin(1)};
    CheckState(incremental, scalar, {}, 0);
    for (size_t i = 0; i < fixtures.size(); ++i) {
        Check(incremental.Insert(fixtures[i]) && scalar.Insert(fixtures[i]),
              "insert shared-prefix fixture");
        CheckState(incremental, scalar,
                   std::vector<Coin>(fixtures.begin(), fixtures.begin() + i + 1), 200);
    }
    const Hash fixture_root = incremental.Root();
    Check(!incremental.Insert(fixtures[0]) && incremental.Root() == fixture_root &&
              incremental.Size() == fixtures.size(),
          "duplicate cannot overwrite root or size");
    Coin burn = MakeCoin(201);
    burn.output.flags = 2;
    burn.output.paths.clear();
    Check(!incremental.Insert(burn) && incremental.Root() == fixture_root,
          "burn output rejects without mutation");
    Coin malformed = MakeCoin(202);
    malformed.output.paths.clear();
    Check(!incremental.Insert(malformed) && incremental.Root() == fixture_root,
          "malformed output rejects without mutation");
    Check(!incremental.Erase(MakeCoin(203).outpoint) && incremental.Root() == fixture_root,
          "missing deletion leaves root unchanged");
    for (auto it = fixtures.rbegin(); it != fixtures.rend(); ++it) {
        Check(incremental.Erase(it->outpoint) && scalar.Erase(it->outpoint),
              "delete shared-prefix fixture");
        Check(incremental.Root() == scalar.Root(), "delete collapses like scalar");
    }
    Check(incremental.Root() == EmptyUtxoRoot(), "deletion restores empty root");

    // Deterministic randomized sequence stresses path-local splits, partial
    // empty sibling chains, proof order, and reverse-order undo.
    uint64_t rng = 0x7a6d43bc53a49e27ULL;
    auto Next = [&]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };
    std::vector<Coin> coins;
    std::vector<Hash> roots{incremental.Root()};
    for (unsigned n = 0; n < 96; ++n) {
        const uint32_t index = static_cast<uint32_t>(Next());
        Coin coin = MakeCoin(index);
        Check(incremental.Insert(coin) && scalar.Insert(coin), "random insert");
        coins.push_back(coin);
        roots.push_back(incremental.Root());
        Check(incremental.Root() == scalar.Root(), "random insert root agreement");
        if (n % 8 == 0) {
            CheckProof(incremental, scalar, coins[n / 2].outpoint);
            CheckProof(incremental, scalar, MakeCoin(index ^ 0x80000000U).outpoint);
        }
    }
    const Hash final_root = incremental.Root();
    IncrementalUtxoSet reversed;
    for (auto it = coins.rbegin(); it != coins.rend(); ++it) {
        Check(reversed.Insert(*it), "reverse-order insert");
    }
    Check(reversed.Root() == final_root, "root independent of insertion order");
    for (size_t n = coins.size(); n > 0; --n) {
        Check(incremental.Erase(coins[n - 1].outpoint) &&
                  scalar.Erase(coins[n - 1].outpoint),
              "reverse undo deletion");
        Check(incremental.Root() == scalar.Root() && incremental.Root() == roots[n - 1],
              "reverse undo restores exact recorded root");
        if (n % 11 == 0) {
            CheckProof(incremental, scalar, coins[n - 1].outpoint);
        }
    }
    Check(incremental.Root() == EmptyUtxoRoot() && incremental.Size() == 0,
          "full undo restores initial tree");
    for (const Coin &coin : coins) Check(incremental.Insert(coin), "reinsert after undo");
    Check(incremental.Root() == final_root, "reinsert restores final root");

    // Mix inserts and deletes from a nonempty tree to exercise repeated
    // collapse/re-expansion and absent proofs at changing roots.
    UtxoSet mixed_scalar;
    IncrementalUtxoSet mixed_incremental;
    std::vector<Coin> active;
    uint32_t next_index = 100000;
    for (unsigned step = 0; step < 240; ++step) {
        if (active.empty() || (Next() & 3) != 0) {
            Coin coin = MakeCoin(next_index++);
            Check(mixed_scalar.Insert(coin) && mixed_incremental.Insert(coin),
                  "mixed insert");
            active.push_back(coin);
        } else {
            const size_t index = Next() % active.size();
            const Outpoint spent = active[index].outpoint;
            Check(mixed_scalar.Erase(spent) && mixed_incremental.Erase(spent),
                  "mixed delete");
            active.erase(active.begin() + index);
            CheckProof(mixed_incremental, mixed_scalar, spent);
        }
        Check(mixed_incremental.Root() == mixed_scalar.Root() &&
                  mixed_incremental.Size() == active.size(),
              "mixed root and size agree");
        if (!active.empty()) {
            CheckProof(mixed_incremental, mixed_scalar, active[Next() % active.size()].outpoint);
        }
        CheckProof(mixed_incremental, mixed_scalar, MakeCoin(next_index + 1000).outpoint);
    }
    // Keys from many transactions: random txids, more outputs of a txid, and
    // txids sharing a prefix of random length with another, so splits fall at
    // every depth and absent keys leave a node's prefix above its split.
    UtxoSet wide_scalar;
    IncrementalUtxoSet wide;
    std::vector<Coin> wide_coins;
    auto RandomOutpoint = [&]() {
        Outpoint point;
        for (auto &byte : point.tx_id) byte = static_cast<uint8_t>(Next());
        point.index = static_cast<uint32_t>(Next() >> (Next() % 64 ? 60 : 32));
        if (!wide_coins.empty() && Next() % 3 != 0) {
            const Outpoint &near = wide_coins[Next() % wide_coins.size()].outpoint;
            const unsigned keep = Next() % 3 == 0 ? 32 : static_cast<unsigned>(Next() % 33);
            std::copy_n(near.tx_id.begin(), keep, point.tx_id.begin());
            if (keep < 32 && Next() % 2) point.tx_id[keep] ^= uint8_t(1u << (Next() % 8));
        }
        return point;
    };
    for (unsigned step = 0; step < 600; ++step) {
        if (!wide_coins.empty() && Next() % 4 == 0) {
            const size_t index = Next() % wide_coins.size();
            const Outpoint spent = wide_coins[index].outpoint;
            Check(wide_scalar.Erase(spent) && wide.Erase(spent), "wide delete");
            wide_coins.erase(wide_coins.begin() + index);
            CheckProof(wide, wide_scalar, spent);
        } else {
            Coin coin = MakeCoin(0);
            coin.outpoint = RandomOutpoint();
            const bool added = wide_scalar.Insert(coin);
            Check(wide.Insert(coin) == added, "wide insert agrees on key collisions");
            if (added) wide_coins.push_back(coin);
        }
        Check(wide.Root() == wide_scalar.Root() && wide.Size() == wide_coins.size(),
              "wide root and size agree");
        if (!wide_coins.empty()) {
            CheckProof(wide, wide_scalar, wide_coins[Next() % wide_coins.size()].outpoint);
        }
        CheckProof(wide, wide_scalar, RandomOutpoint());
    }
    for (const uint64_t seed : {0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL,
                                0x5be0cd19137e2179ULL}) {
        CompareWithLinear(seed);
    }
    std::cout << "V2 incremental UTXO differential cases passed\n";
}
