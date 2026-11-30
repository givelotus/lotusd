// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_PSET_H
#define BITCOIN_NODE_SNOWSTORM_PSET_H

#include <memusage.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace node {

/**
 * Allocates as std::allocator does, adding what each allocation costs the
 * heap to a counter, if given, and taking it off again when freed.
 */
template <typename T> struct CountingAllocator {
    using value_type = T;
    std::atomic<size_t> *bytes{nullptr};

    explicit CountingAllocator(std::atomic<size_t> *counter) : bytes(counter) {}
    template <typename U>
    CountingAllocator(const CountingAllocator<U> &other) : bytes(other.bytes) {}

    T *allocate(size_t n) {
        T *p{std::allocator<T>{}.allocate(n)};
        if (bytes) *bytes += memusage::MallocUsage(n * sizeof(T));
        return p;
    }
    void deallocate(T *p, size_t n) {
        if (bytes) *bytes -= memusage::MallocUsage(n * sizeof(T));
        std::allocator<T>{}.deallocate(p, n);
    }
    template <typename U> bool operator==(const CountingAllocator<U> &o) const {
        return bytes == o.bytes;
    }
};

/**
 * A persistent ordered set: inserting returns a new set and leaves the old one
 * as it was, sharing every node off the inserted key's path. So a held body's
 * ancestry set is its parent's plus a few keys, at O(log n) a key, and many
 * bodies over one ancestry share its nodes.
 *
 * A treap: each key has a priority from `Priority`, which the caller salts,
 * so that nobody choosing keys can unbalance it. `Less` orders keys.
 *
 * Given a counter, every set made from this one counts its nodes' memory
 * there, however many sets share them, until the last of them frees it.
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
    Ptr Make(const K &key, uint64_t priority, Ptr left, Ptr right) const {
        const size_t size{1 + SizeOf(left) + SizeOf(right)};
        return std::allocate_shared<const Node>(
            CountingAllocator<Node>{m_count},
            Node{key, priority, std::move(left), std::move(right), size});
    }
    //! Split into keys below `key` and keys above it; `key` itself is absent.
    void Split(const Ptr &n, const K &key, Ptr &below, Ptr &above) const {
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
    Ptr Insert(const Ptr &n, const K &key, uint64_t priority) const {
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
    std::atomic<size_t> *m_count{nullptr};

public:
    explicit PersistentSet(Priority priority = {}, std::atomic<size_t> *count = nullptr)
        : m_priority(std::move(priority)), m_count(count) {}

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
