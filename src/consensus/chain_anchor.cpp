// Copyright (c) 2026 The Lotusia Stewardship
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/chain_anchor.h>

#include <atomic>
#include <cstring>

namespace {

// The anchor is published once and never changes (the block at a fixed
// height cannot change once observed), so a plain acquire/release
// publication flag over four relaxed words is race-free without needing a
// 32-byte atomic type or libatomic.
std::atomic<uint64_t> g_anchorWords[4] = {{0}, {0}, {0}, {0}};
std::atomic<bool> g_anchorPublished{false};
std::atomic<bool> g_chainAnchorRuleActive{false};

uint64_t LoadWord(const uint8_t *data, size_t offset) {
    uint64_t word;
    std::memcpy(&word, data + offset, sizeof(word));
    return word;
}

} // namespace

uint256 GetChainAnchorBlockHash() {
    uint256 anchor;
    if (!g_anchorPublished.load(std::memory_order_acquire)) {
        // Not observed yet: return the null hash. Signature hashing fails
        // while the anchor is unset rather than falling back to zero.
        return anchor;
    }
    uint8_t *data = anchor.begin();
    for (size_t i = 0; i < 4; ++i) {
        uint64_t word = g_anchorWords[i].load(std::memory_order_relaxed);
        std::memcpy(data + i * sizeof(word), &word, sizeof(word));
    }
    return anchor;
}

bool IsChainAnchorRuleActive() {
    return g_chainAnchorRuleActive.load(std::memory_order_acquire);
}

void SetChainAnchorBlockHash(const uint256 &anchor) {
    const uint8_t *data = anchor.begin();
    for (size_t i = 0; i < 4; ++i) {
        g_anchorWords[i].store(LoadWord(data, i * sizeof(uint64_t)),
                               std::memory_order_relaxed);
    }
    g_anchorPublished.store(true, std::memory_order_release);
}

void SetChainAnchorRuleActive(bool active) {
    g_chainAnchorRuleActive.store(active, std::memory_order_release);
}
