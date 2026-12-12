#include "incremental_utxo.h"

#include <cassert>
#include <utility>
#include <vector>


namespace lotus::v2 {
namespace {
bool KeyBit(const Hash &key, unsigned depth) {
    assert(depth < 256);
    return (key[depth / 8] >> (depth % 8)) & 1;
}

void SetBit(Hash &bitmap, unsigned depth) {
    assert(depth < 256);
    bitmap[depth / 8] |= uint8_t{1} << (depth % 8);
}
} // namespace

// A leaf holds one coin (depth UTXO_LEAF_DEPTH). An interior node splits at
// `depth` into two non-empty children; `key` is a key from its subtree, so its
// bits below `depth` are the subtree's common prefix.
struct IncrementalUtxoSet::Node {
    Hash digest{};
    Hash key{};
    uint16_t depth{UTXO_LEAF_DEPTH};
    std::unique_ptr<Coin> coin;
    std::array<std::unique_ptr<Node>, 2> child;

    bool IsLeaf() const { return coin != nullptr; }
    UtxoSubtree Subtree() const { return {digest, key, depth}; }
    void Refresh() {
        key = child[0]->key;
        digest = UtxoJoin(depth, key, child[0]->Subtree(), child[1]->Subtree());
    }
};

IncrementalUtxoSet::IncrementalUtxoSet() = default;
IncrementalUtxoSet::~IncrementalUtxoSet() = default;
IncrementalUtxoSet::IncrementalUtxoSet(IncrementalUtxoSet &&other) noexcept
    : root_(std::move(other.root_)), size_(other.size_) {
    other.size_ = 0;
}
IncrementalUtxoSet &
IncrementalUtxoSet::operator=(IncrementalUtxoSet &&other) noexcept {
    if (this != &other) {
        root_ = std::move(other.root_);
        size_ = other.size_;
        other.size_ = 0;
    }
    return *this;
}

std::unique_ptr<IncrementalUtxoSet::Node>
IncrementalUtxoSet::MakeLeaf(const Coin &coin, const Hash &key,
                             const Hash &leaf_hash) {
    auto node = std::make_unique<Node>();
    node->digest = leaf_hash;
    node->key = key;
    node->coin = std::make_unique<Coin>(coin);
    return node;
}

bool IncrementalUtxoSet::InsertAt(std::unique_ptr<Node> &node,
                                  const Coin &coin, const Hash &key,
                                  const Hash &leaf_hash) {
    if (!node) {
        node = MakeLeaf(coin, key, leaf_hash);
        return true;
    }
    const unsigned split = FirstDifferentBit(key, node->key);
    // Same-key different-outpoint collision and identical outpoints both
    // reject before any mutation. No merge or overwrite is possible.
    if (split == 256) return false;
    if (split < node->depth) {
        // The new key leaves this subtree's prefix: a new node splits above
        // it. Allocate before moving so a failure leaves the tree intact.
        auto added = MakeLeaf(coin, key, leaf_hash);
        auto parent = std::make_unique<Node>();
        parent->depth = static_cast<uint16_t>(split);
        const unsigned added_bit = KeyBit(key, split);
        parent->child[added_bit] = std::move(added);
        parent->child[1 - added_bit] = std::move(node);
        parent->Refresh();
        node = std::move(parent);
        return true;
    }
    if (!InsertAt(node->child[KeyBit(key, node->depth)], coin, key, leaf_hash)) return false;
    node->Refresh();
    return true;
}

bool IncrementalUtxoSet::EraseAt(std::unique_ptr<Node> &node,
                                 const Outpoint &outpoint, const Hash &key) {
    if (!node) return false;
    if (node->IsLeaf()) {
        if (node->key != key || node->coin->outpoint != outpoint) return false;
        node.reset();
        return true;
    }
    if (FirstDifferentBit(key, node->key) < node->depth) return false;
    const unsigned bit = KeyBit(key, node->depth);
    if (!EraseAt(node->child[bit], outpoint, key)) return false;
    if (!node->child[bit]) {
        // A node left with one child is replaced by that child, unchanged.
        auto survivor = std::move(node->child[1 - bit]);
        node = std::move(survivor);
    } else {
        node->Refresh();
    }
    return true;
}

bool IncrementalUtxoSet::Insert(const Coin &coin) {
    Hash leaf_hash;
    if (!UtxoLeaf(coin, leaf_hash)) return false; // Includes output validation and burn pruning.
    const Hash key = OutpointKey(coin.outpoint);
    if (!InsertAt(root_, coin, key, leaf_hash)) return false;
    ++size_;
    return true;
}

bool IncrementalUtxoSet::Erase(const Outpoint &outpoint) {
    if (!EraseAt(root_, outpoint, OutpointKey(outpoint))) return false;
    --size_;
    return true;
}

Hash IncrementalUtxoSet::Root() const {
    if (!root_) return EmptyUtxoRoot();
    const UtxoSubtree top = root_->Subtree();
    return UtxoTopRoot(&top);
}

CoinProof IncrementalUtxoSet::Prove(const Outpoint &query) const {
    CoinProof proof;
    const Hash key = OutpointKey(query);
    const Node *node = root_.get();
    std::vector<std::pair<unsigned, Hash>> ancestors;
    bool diverged = false;
    while (node && !node->IsLeaf()) {
        const unsigned split = FirstDifferentBit(key, node->key);
        if (split < node->depth) {
            UtxoDivergence(proof, split, node->Subtree(), node->child[0]->Subtree(),
                           node->child[1]->Subtree());
            diverged = true;
            break;
        }
        const unsigned bit = KeyBit(key, node->depth);
        ancestors.emplace_back(node->depth,
                               UtxoSubtreeRoot(node->depth + 1, node->child[1 - bit]->Subtree()));
        node = node->child[bit].get();
    }
    if (!diverged) {
        if (!node) {
            proof.presence = ProofPresence::Empty;
        } else {
            proof.presence = node->coin->outpoint == query
                                 ? ProofPresence::Present : ProofPresence::OtherLeaf;
            proof.coin = *node->coin;
        }
    }
    for (auto it = ancestors.rbegin(); it != ancestors.rend(); ++it) {
        SetBit(proof.bitmap, it->first);
        proof.siblings.push_back(it->second);
    }
    return proof;
}

} // namespace lotus::v2
