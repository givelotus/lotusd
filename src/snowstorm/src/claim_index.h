// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/types.h>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <vector>
namespace snowstorm::detail {
/** The IDs one peel has claimed, each with the reference change it has not yet applied.
 *
 * A peer chooses these IDs, so a hash table would need a secret to keep its worst case, and a
 * sorted vector costs a memmove per claim. This is a crit-bit tree in a reserved array: a lookup or
 * insert visits at most 64 branches whatever the IDs are, nothing moves, nothing allocates after
 * reserve(), and clearing is O(1). Walks are in ID order. */
class ClaimIndex {
public:
    enum class Pending : std::uint32_t { none, add, remove };
    struct Node {
        std::uint64_t key;    ///< A leaf's ID, or a branch's bit number.
        std::uint32_t left;   ///< LEAF on a leaf.
        std::uint32_t right;  ///< A leaf's Pending value.
    };
    void reserve(std::size_t claims) { nodes_.reserve(2 * claims + 2); }
    void clear() noexcept { nodes_.clear(); leaves_ = 0; pending_ = false; }
    std::size_t size() const noexcept { return leaves_; }
    bool has_pending() const noexcept { return pending_; }
    std::size_t capacity() const noexcept { return nodes_.capacity(); }
    bool contains(ShortId item) const noexcept { return find(item) != nullptr; }
    /** Pending::none also for an ID that was never claimed. */
    Pending pending(ShortId item) const noexcept {
        const auto *leaf = find(item);
        return leaf == nullptr ? Pending::none : static_cast<Pending>(leaf->right);
    }
    /** Requires room for one more leaf, as reserve() promised. */
    void insert(ShortId item, Pending change) noexcept {
        if (change != Pending::none) pending_ = true;
        if (nodes_.empty()) {
            nodes_.push_back({item, LEAF, static_cast<std::uint32_t>(change)});
            leaves_ = 1;
            root_ = 0;
            return;
        }
        auto at = root_;
        while (nodes_[at].left != LEAF) at = child(at, item);
        if (nodes_[at].key == item) {
            nodes_[at].right = static_cast<std::uint32_t>(change);
            return;
        }
        const auto bit = static_cast<std::uint64_t>(63 - std::countl_zero(nodes_[at].key ^ item));
        const auto leaf = static_cast<std::uint32_t>(nodes_.size());
        nodes_.push_back({item, LEAF, static_cast<std::uint32_t>(change)});
        const auto branch = static_cast<std::uint32_t>(nodes_.size());
        // The new branch sits above the first node testing a lower bit.
        auto *link = &root_;
        while (nodes_[*link].left != LEAF && nodes_[*link].key > bit) {
            auto &node = nodes_[*link];
            link = ((item >> node.key) & 1) != 0 ? &node.right : &node.left;
        }
        const auto below = *link;
        nodes_.push_back(((item >> bit) & 1) != 0 ? Node{bit, below, leaf} : Node{bit, leaf, below});
        *link = branch;
        ++leaves_;
    }
    /** Visit leaves with a pending change, ascending or descending by ID. */
    template <typename Visit> void walk_pending(bool ascending, Visit &&visit) const noexcept {
        if (nodes_.empty()) return;
        std::array<std::uint32_t, 65> stack;
        std::size_t depth = 0;
        stack[depth++] = root_;
        while (depth != 0) {
            const auto &node = nodes_[stack[--depth]];
            if (node.left == LEAF) {
                if (static_cast<Pending>(node.right) != Pending::none) visit(node.key, static_cast<Pending>(node.right));
                continue;
            }
            stack[depth++] = ascending ? node.right : node.left;
            stack[depth++] = ascending ? node.left : node.right;
        }
    }
    void clear_pending() noexcept {
        for (auto &node : nodes_) if (node.left == LEAF) node.right = static_cast<std::uint32_t>(Pending::none);
        pending_ = false;
    }
private:
    static constexpr std::uint32_t LEAF = UINT32_MAX;
    std::uint32_t child(std::uint32_t at, ShortId item) const noexcept {
        const auto &node = nodes_[at];
        return ((item >> node.key) & 1) != 0 ? node.right : node.left;
    }
    const Node *find(ShortId item) const noexcept {
        if (nodes_.empty()) return nullptr;
        auto at = root_;
        while (nodes_[at].left != LEAF) at = child(at, item);
        return nodes_[at].key == item ? &nodes_[at] : nullptr;
    }
    std::vector<Node> nodes_;
    std::size_t leaves_{};
    std::uint32_t root_{};
    bool pending_{};
};
} // namespace snowstorm::detail
