// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_PSET_H
#define BITCOIN_NODE_SNOWSTORM_PSET_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace node {

/**
 * A persistent ordered set: inserting returns a new set and leaves the old one
 * as it was, sharing every node off the inserted key's path. So a held body's
 * ancestry set is its parent's plus a few keys, at O(log n) a key, and many
 * bodies over one ancestry share its nodes.
 *
 * A treap: each key has a priority from `Priority`, which the caller salts,
 * so that nobody choosing keys can unbalance it. `Less` orders keys.
 */
template <typename K, typename Less, typename Priority>
class PersistentSet {
    struct Node {
        K key;
        uint64_t priority;
        std::shared_ptr<const Node> left, right;
        size_t size;
    };
    using Ptr = std::shared_ptr<const Node>;

    static size_t SizeOf(const Ptr &n) { return n ? n->size : 0; }
    static Ptr Make(const K &key, uint64_t priority, Ptr left, Ptr right) {
        const size_t size{1 + SizeOf(left) + SizeOf(right)};
        return std::make_shared<const Node>(
            Node{key, priority, std::move(left), std::move(right), size});
    }
    //! Split into keys below `key` and keys above it; `key` itself is absent.
    static void Split(const Ptr &n, const K &key, Ptr &below, Ptr &above) {
        if (!n) {
            below = above = nullptr;
            return;
        }
        if (Less{}(n->key, key)) {
            Ptr right_below;
            Split(n->right, key, right_below, above);
            below = Make(n->key, n->priority, n->left, std::move(right_below));
        } else {
            Ptr left_above;
            Split(n->left, key, below, left_above);
            above = Make(n->key, n->priority, std::move(left_above), n->right);
        }
    }
    static Ptr Insert(const Ptr &n, const K &key, uint64_t priority) {
        if (!n || priority > n->priority) {
            Ptr below, above;
            Split(n, key, below, above);
            return Make(key, priority, std::move(below), std::move(above));
        }
        if (Less{}(key, n->key)) {
            return Make(n->key, n->priority, Insert(n->left, key, priority), n->right);
        }
        return Make(n->key, n->priority, n->left, Insert(n->right, key, priority));
    }

    Ptr m_root;
    Priority m_priority;

public:
    explicit PersistentSet(Priority priority = {}) : m_priority(std::move(priority)) {}

    size_t size() const { return SizeOf(m_root); }
    bool empty() const { return !m_root; }

    bool contains(const K &key) const {
        const Node *n{m_root.get()};
        while (n) {
            if (Less{}(key, n->key)) {
                n = n->left.get();
            } else if (Less{}(n->key, key)) {
                n = n->right.get();
            } else {
                return true;
            }
        }
        return false;
    }

    //! Add `key`, returning whether it was new. Other copies don't change.
    bool insert(const K &key) {
        if (contains(key)) return false;
        m_root = Insert(m_root, key, m_priority(key));
        return true;
    }

    /**
     * Visit keys in order from the `skip`th, at most `limit` of them, so a
     * large set can be read in bounded steps. Returns how many were visited.
     */
    template <typename F>
    size_t ForEach(size_t skip, size_t limit, F &&visit) const {
        size_t visited{0};
        std::vector<const Node *> stack;
        const Node *n{m_root.get()};
        // Descend to the `skip`th key by subtree sizes.
        while (n) {
            const size_t left{SizeOf(n->left)};
            if (skip < left) {
                stack.push_back(n);
                n = n->left.get();
            } else if (skip == left) {
                stack.push_back(n);
                break;
            } else {
                skip -= left + 1;
                n = n->right.get();
            }
        }
        while (!stack.empty() && visited < limit) {
            const Node *at{stack.back()};
            stack.pop_back();
            visit(at->key);
            ++visited;
            for (const Node *r{at->right.get()}; r; r = r->left.get()) {
                stack.push_back(r);
            }
        }
        return visited;
    }

    //! Whether both are the same set object, sharing a root.
    bool SameAs(const PersistentSet &o) const { return m_root == o.m_root; }
};

} // namespace node

#endif // BITCOIN_NODE_SNOWSTORM_PSET_H
