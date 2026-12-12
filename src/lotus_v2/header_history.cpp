// Copyright (c) 2026 The Lotus developers
#include "header_history.h"

#include <algorithm>
#include <bit>
#include <cstring>

namespace lotus::v2 {
namespace {

void PutLE64(uint8_t *dst, uint64_t val) noexcept {
    for (unsigned i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>((val >> (8 * i)) & 0xFFu);
    }
}

uint64_t ReadLE64(const uint8_t *src) noexcept {
    uint64_t val = 0;
    for (unsigned i = 0; i < 8; ++i) {
        val |= static_cast<uint64_t>(src[i]) << (8 * i);
    }
    return val;
}

void PutNode(uint8_t *dst, const HistoryNode &node) noexcept {
    std::memcpy(dst, node.hash.data(), 32);
    std::memcpy(dst + 32, node.w.data(), 32);
    PutLE64(dst + 64, node.mtp);
}

HistoryNode ReadNode(const uint8_t *src) noexcept {
    HistoryNode node;
    std::memcpy(node.hash.data(), src, 32);
    std::memcpy(node.w.data(), src + 32, 32);
    node.mtp = ReadLE64(src + 64);
    return node;
}

unsigned ComputeTreeDepth(uint64_t total_count) noexcept {
    if (total_count <= 1) {
        return 0;
    }
    if ((total_count & (total_count - 1)) == 0) {
        return static_cast<unsigned>(std::countr_zero(total_count));
    }
    return static_cast<unsigned>(64 - std::countl_zero(total_count));
}

// Commits the leaf count on top of the tree's top node. Without this, a
// proof's count is unauthenticated: a leaf whose path crosses only complete
// subtrees verifies against the same top under many different counts.
Hash256 BindCountToTop(std::span<const uint8_t, 32> chain_id, uint64_t count,
                       const HistoryNode &top) {
    std::array<uint8_t, 32 + 1 + 8 + HISTORY_NODE_BYTES> payload{};
    std::memcpy(payload.data(), chain_id.data(), 32);
    payload[32] = 0x02;
    PutLE64(payload.data() + 33, count);
    PutNode(payload.data() + 41, top);
    return TaggedHash(HashDomain::HeaderHistory, payload);
}

// Walks from a complete node at (level, index) to the top of the tree of
// total_count leaves, checking each sibling against the tree's shape. Adds
// the work of every left sibling to left_work.
bool ClimbToTop(std::span<const uint8_t, 32> chain_id, unsigned level,
                uint64_t index, HistoryNode cur, uint64_t total_count,
                const std::vector<HistoryNode> &siblings, HistoryNode &top,
                HistoryWork &left_work) {
    const unsigned depth = ComputeTreeDepth(total_count);
    if (level > depth || siblings.size() != depth - level ||
        (level < 64 ? ((index + 1) << level) : 0) > total_count ||
        (level < 64 && ((index + 1) << level) >> level != index + 1)) {
        return false;
    }
    left_work = HistoryWork{};
    for (unsigned k = level; k < depth; ++k) {
        const uint64_t idx = index >> (k - level);
        const HistoryNode &sibling = siblings[k - level];
        std::optional<HistoryNode> parent;
        if ((idx & 1ULL) == 0) {
            const uint64_t right_start = (idx + 1ULL) << k;
            if (right_start >= total_count) {
                if (!sibling.IsEmpty()) {
                    return false;
                }
                parent = HeaderInternalNode(chain_id, static_cast<uint8_t>(k),
                                            cur, nullptr);
            } else {
                if (sibling.hash == NULL_HASH) {
                    return false;
                }
                parent = HeaderInternalNode(chain_id, static_cast<uint8_t>(k),
                                            cur, &sibling);
            }
        } else {
            if (sibling.hash == NULL_HASH ||
                !AddHistoryWork(left_work, sibling.w, left_work)) {
                return false;
            }
            parent = HeaderInternalNode(chain_id, static_cast<uint8_t>(k),
                                        sibling, &cur);
        }
        if (!parent) {
            return false;
        }
        cur = *parent;
    }
    top = cur;
    return true;
}

} // namespace

bool AddHistoryWork(const HistoryWork &a, const HistoryWork &b,
                    HistoryWork &out) noexcept {
    HistoryWork sum{};
    unsigned carry = 0;
    for (size_t i = 0; i < sum.size(); ++i) {
        const unsigned v = unsigned(a[i]) + unsigned(b[i]) + carry;
        sum[i] = static_cast<uint8_t>(v & 0xFFu);
        carry = v >> 8;
    }
    if (carry != 0) {
        return false;
    }
    out = sum;
    return true;
}

Hash256 HeaderLeafHash(std::span<const uint8_t, 32> chain_id, uint64_t height,
                       const Hash256 &block_hash) {
    std::array<uint8_t, 32 + 1 + 8 + 32> payload{};
    std::memcpy(payload.data(), chain_id.data(), 32);
    payload[32] = 0x00;
    PutLE64(payload.data() + 33, height);
    std::memcpy(payload.data() + 41, block_hash.data(), 32);
    return TaggedHash(HashDomain::HeaderHistory, payload);
}

HistoryNode HeaderLeafNode(std::span<const uint8_t, 32> chain_id,
                           uint64_t height, const Hash256 &block_hash,
                           const HistoryWork &w, uint64_t mtp) {
    return {HeaderLeafHash(chain_id, height, block_hash), w, mtp};
}

std::optional<HistoryNode>
HeaderInternalNode(std::span<const uint8_t, 32> chain_id, uint8_t level,
                   const HistoryNode &left, const HistoryNode *right) {
    HistoryNode node;
    node.w = left.w;
    node.mtp = left.mtp;
    if (right != nullptr) {
        if (left.mtp > right->mtp ||
            !AddHistoryWork(left.w, right->w, node.w)) {
            return std::nullopt;
        }
        node.mtp = right->mtp;
    }
    std::array<uint8_t, 32 + 1 + 1 + 2 * HISTORY_NODE_BYTES> payload{};
    std::memcpy(payload.data(), chain_id.data(), 32);
    payload[32] = 0x01;
    payload[33] = level;
    PutNode(payload.data() + 34, left);
    if (right != nullptr) {
        PutNode(payload.data() + 34 + HISTORY_NODE_BYTES, *right);
    }
    node.hash = TaggedHash(HashDomain::HeaderHistory, payload);
    return node;
}

std::optional<HeaderHistoryFrontier>
AppendHeaderToFrontier(std::span<const uint8_t, 32> chain_id,
                       const HeaderHistoryFrontier &prev,
                       const Hash256 &block_hash, const HistoryWork &w,
                       uint64_t mtp) {
    HeaderHistoryFrontier next = prev;
    const uint64_t height = prev.count;
    if (height == UINT64_MAX) {
        return std::nullopt;
    }
    HistoryNode cur = HeaderLeafNode(chain_id, height, block_hash, w, mtp);
    for (uint8_t k = 0; k < 64; ++k) {
        if (((height >> k) & 1ULL) != 0) {
            const auto parent =
                HeaderInternalNode(chain_id, k, next.peaks[k], &cur);
            if (!parent) {
                return std::nullopt;
            }
            cur = *parent;
            next.peaks[k] = HistoryNode{};
        } else {
            next.peaks[k] = cur;
            break;
        }
    }
    next.count = height + 1;
    // The peaks of a frontier are joined, right to left, into the top node.
    // An append that leaves peaks which cannot be joined (their times out
    // of order, or their work past 2^256) is as invalid as one that fails a
    // merge above.
    if (!HeaderHistoryTop(chain_id, next)) {
        return std::nullopt;
    }
    return next;
}

std::optional<HistoryNode>
HeaderHistoryTop(std::span<const uint8_t, 32> chain_id,
                 const HeaderHistoryFrontier &frontier) {
    if (frontier.count == 0) {
        return std::nullopt;
    }
    const unsigned k0 = static_cast<unsigned>(std::countr_zero(frontier.count));
    const unsigned L =
        static_cast<unsigned>(63 - std::countl_zero(frontier.count));
    if (k0 == L) {
        return frontier.peaks[L];
    }
    std::optional<HistoryNode> acc = HeaderInternalNode(
        chain_id, static_cast<uint8_t>(k0), frontier.peaks[k0], nullptr);
    for (unsigned k = k0 + 1; acc && k <= L; ++k) {
        if (((frontier.count >> k) & 1ULL) != 0) {
            const HistoryNode right = *acc;
            acc = HeaderInternalNode(chain_id, static_cast<uint8_t>(k),
                                     frontier.peaks[k], &right);
        } else {
            const HistoryNode left = *acc;
            acc = HeaderInternalNode(chain_id, static_cast<uint8_t>(k), left,
                                     nullptr);
        }
    }
    return acc;
}

std::optional<Hash256>
HeaderHistoryRoot(std::span<const uint8_t, 32> chain_id,
                  const HeaderHistoryFrontier &frontier) {
    if (frontier.count == 0) {
        return Hash256{};
    }
    const auto top = HeaderHistoryTop(chain_id, frontier);
    if (!top) {
        return std::nullopt;
    }
    return BindCountToTop(chain_id, frontier.count, *top);
}

bool VerifyHeaderInclusionProof(std::span<const uint8_t, 32> chain_id,
                                const HeaderInclusionProof &proof,
                                const Hash256 &expected_root,
                                HistoryWork &prefix_work_out,
                                HistoryWork &total_work_out) {
    if (proof.total_count == 0 || proof.leaf_height >= proof.total_count) {
        return false;
    }
    HistoryNode top;
    HistoryWork prefix;
    if (!ClimbToTop(chain_id, 0, proof.leaf_height,
                    HeaderLeafNode(chain_id, proof.leaf_height,
                                   proof.block_hash, proof.w, proof.mtp),
                    proof.total_count, proof.siblings, top, prefix) ||
        BindCountToTop(chain_id, proof.total_count, top) != expected_root) {
        return false;
    }
    prefix_work_out = prefix;
    total_work_out = top.w;
    return true;
}

bool VerifyHeaderInclusionProof(std::span<const uint8_t, 32> chain_id,
                                const HeaderInclusionProof &proof,
                                const Hash256 &expected_root) {
    HistoryWork prefix, total;
    return VerifyHeaderInclusionProof(chain_id, proof, expected_root, prefix,
                                      total);
}

bool VerifyHeaderNodeProof(std::span<const uint8_t, 32> chain_id,
                           const HeaderNodeProof &proof,
                           const Hash256 &expected_root) {
    if (proof.total_count == 0 || proof.level >= 64 ||
        proof.node.hash == NULL_HASH) {
        return false;
    }
    HistoryNode top;
    HistoryWork left;
    return ClimbToTop(chain_id, proof.level, proof.index, proof.node,
                      proof.total_count, proof.siblings, top, left) &&
           BindCountToTop(chain_id, proof.total_count, top) == expected_root;
}

bool VerifyHistoryPrefix(std::span<const uint8_t, 32> chain_id,
                         const HeaderInclusionProof &proof,
                         const Hash256 &committed_root) {
    const uint64_t h = proof.leaf_height;
    HeaderHistoryFrontier frontier;
    frontier.count = h;
    for (unsigned k = 0; k < 64; ++k) {
        if (((h >> k) & 1ULL) == 0) {
            continue;
        }
        // Where bit k of h is set, leaf h is in the right half of its
        // ancestor at level k + 1, and the left half is the complete
        // subtree that is peak k of the tree over leaves 0 to h - 1.
        if (k >= proof.siblings.size()) {
            return false;
        }
        frontier.peaks[k] = proof.siblings[k];
    }
    const auto root = HeaderHistoryRoot(chain_id, frontier);
    return root && *root == committed_root;
}

bool VerifyHistoryWindow(std::span<const uint8_t, 32> chain_id,
                         const HeaderInclusionProof &leaf,
                         const HeaderNodeProof &left_neighbour, uint8_t level,
                         const Hash256 &expected_root, uint64_t &begin_out,
                         HistoryWork &work_out) {
    const uint64_t h = leaf.leaf_height;
    if (level >= 64 || (h >> level) == 0 ||
        left_neighbour.level != level ||
        left_neighbour.index != (h >> level) - 1 ||
        left_neighbour.total_count != leaf.total_count ||
        !VerifyHeaderInclusionProof(chain_id, leaf, expected_root) ||
        !VerifyHeaderNodeProof(chain_id, left_neighbour, expected_root)) {
        return false;
    }
    // The leaves from the left edge of h's level-i ancestor up to h are
    // under h's left siblings below that level.
    HistoryWork sum = left_neighbour.node.w;
    for (unsigned k = 0; k < level && k < leaf.siblings.size(); ++k) {
        if (((h >> k) & 1ULL) != 0 &&
            !AddHistoryWork(sum, leaf.siblings[k].w, sum)) {
            return false;
        }
    }
    begin_out = ((h >> level) - 1) << level;
    work_out = sum;
    return true;
}

std::vector<uint8_t> EncodeHeaderHistoryFrontier(
    const HeaderHistoryFrontier &frontier) {
    const unsigned active_peaks =
        static_cast<unsigned>(std::popcount(frontier.count));
    std::vector<uint8_t> out(8 + static_cast<size_t>(active_peaks) *
                                     HISTORY_NODE_BYTES);
    PutLE64(out.data(), frontier.count);
    size_t offset = 8;
    for (unsigned k = 0; k < 64; ++k) {
        if (((frontier.count >> k) & 1ULL) != 0) {
            PutNode(out.data() + offset, frontier.peaks[k]);
            offset += HISTORY_NODE_BYTES;
        }
    }
    return out;
}

bool DecodeHeaderHistoryFrontier(std::span<const uint8_t> bytes,
                                 HeaderHistoryFrontier &out) {
    if (bytes.size() < 8) {
        return false;
    }
    const uint64_t count = ReadLE64(bytes.data());
    const unsigned active_peaks = static_cast<unsigned>(std::popcount(count));
    if (bytes.size() !=
        8 + static_cast<size_t>(active_peaks) * HISTORY_NODE_BYTES) {
        return false;
    }
    HeaderHistoryFrontier decoded{};
    decoded.count = count;
    size_t offset = 8;
    for (unsigned k = 0; k < 64; ++k) {
        if (((count >> k) & 1ULL) != 0) {
            decoded.peaks[k] = ReadNode(bytes.data() + offset);
            offset += HISTORY_NODE_BYTES;
        }
    }
    out = decoded;
    return true;
}

std::vector<uint8_t> EncodeHeaderInclusionProof(
    const HeaderInclusionProof &proof) {
    const uint8_t num_siblings = static_cast<uint8_t>(
        std::min<size_t>(proof.siblings.size(), 64));
    std::vector<uint8_t> out(8 + 8 + 32 + 32 + 8 + 1 +
                             static_cast<size_t>(num_siblings) *
                                 HISTORY_NODE_BYTES);
    PutLE64(out.data(), proof.leaf_height);
    PutLE64(out.data() + 8, proof.total_count);
    std::memcpy(out.data() + 16, proof.block_hash.data(), 32);
    std::memcpy(out.data() + 48, proof.w.data(), 32);
    PutLE64(out.data() + 80, proof.mtp);
    out[88] = num_siblings;
    size_t offset = 89;
    for (uint8_t i = 0; i < num_siblings; ++i) {
        PutNode(out.data() + offset, proof.siblings[i]);
        offset += HISTORY_NODE_BYTES;
    }
    return out;
}

bool DecodeHeaderInclusionProof(std::span<const uint8_t> bytes,
                                HeaderInclusionProof &out) {
    if (bytes.size() < 89) {
        return false;
    }
    const uint8_t num_siblings = bytes[88];
    if (num_siblings > 64 ||
        bytes.size() !=
            89 + static_cast<size_t>(num_siblings) * HISTORY_NODE_BYTES) {
        return false;
    }
    HeaderInclusionProof decoded{};
    decoded.leaf_height = ReadLE64(bytes.data());
    decoded.total_count = ReadLE64(bytes.data() + 8);
    std::memcpy(decoded.block_hash.data(), bytes.data() + 16, 32);
    std::memcpy(decoded.w.data(), bytes.data() + 48, 32);
    decoded.mtp = ReadLE64(bytes.data() + 80);
    decoded.siblings.resize(num_siblings);
    size_t offset = 89;
    for (uint8_t i = 0; i < num_siblings; ++i) {
        decoded.siblings[i] = ReadNode(bytes.data() + offset);
        offset += HISTORY_NODE_BYTES;
    }
    out = std::move(decoded);
    return true;
}

void HeaderHistoryTree::Clear() {
    m_frontier = HeaderHistoryFrontier{};
    m_block_hashes.clear();
    for (auto &lvl : m_levels) {
        lvl.clear();
    }
}

bool HeaderHistoryTree::GetFrontierAt(uint64_t target_count,
                                      HeaderHistoryFrontier &out) const {
    if (target_count > m_frontier.count) {
        return false;
    }
    HeaderHistoryFrontier f{};
    f.count = target_count;
    for (unsigned k = 0; k < 64; ++k) {
        if (((target_count >> k) & 1ULL) != 0) {
            const uint64_t idx = (target_count >> k) - 1;
            if (idx >= m_levels[k].size()) {
                return false;
            }
            f.peaks[k] = m_levels[k][static_cast<size_t>(idx)];
        }
    }
    out = f;
    return true;
}

bool HeaderHistoryTree::Append(std::span<const uint8_t, 32> chain_id,
                               const Hash256 &block_hash, const HistoryWork &w,
                               uint64_t mtp) {
    const auto next =
        AppendHeaderToFrontier(chain_id, m_frontier, block_hash, w, mtp);
    if (!next) {
        return false;
    }
    // Store the leaf and every complete node the append finished: the same
    // merges AppendHeaderToFrontier just made.
    const uint64_t height = m_frontier.count;
    m_block_hashes.push_back(block_hash);
    HistoryNode cur = HeaderLeafNode(chain_id, height, block_hash, w, mtp);
    m_levels[0].push_back(cur);
    for (uint8_t k = 0; k < 63 && ((height >> k) & 1ULL) != 0; ++k) {
        cur = *HeaderInternalNode(chain_id, k, m_frontier.peaks[k], &cur);
        m_levels[k + 1].push_back(cur);
    }
    m_frontier = *next;
    return true;
}

bool HeaderHistoryTree::PopBack() {
    if (m_frontier.count == 0) {
        return false;
    }
    const uint64_t new_count = m_frontier.count - 1;
    m_block_hashes.pop_back();
    for (unsigned k = 0; k < 64; ++k) {
        const uint64_t expected_size = new_count >> k;
        while (m_levels[k].size() > expected_size) {
            m_levels[k].pop_back();
        }
    }
    HeaderHistoryFrontier restored{};
    if (!GetFrontierAt(new_count, restored)) {
        return false;
    }
    m_frontier = restored;
    return true;
}

Hash256 HeaderHistoryTree::GetRoot(
    std::span<const uint8_t, 32> chain_id) const {
    return HeaderHistoryRoot(chain_id, m_frontier).value_or(Hash256{});
}

Hash256 HeaderHistoryTree::GetRootAt(std::span<const uint8_t, 32> chain_id,
                                     uint64_t target_count) const {
    HeaderHistoryFrontier f{};
    if (!GetFrontierAt(target_count, f)) {
        return Hash256{};
    }
    return HeaderHistoryRoot(chain_id, f).value_or(Hash256{});
}

Hash256 HeaderHistoryTree::GetLeafBlockHash(uint64_t height) const {
    if (height >= m_block_hashes.size()) {
        return Hash256{};
    }
    return m_block_hashes[static_cast<size_t>(height)];
}

bool HeaderHistoryTree::SiblingAt(std::span<const uint8_t, 32> chain_id,
                                  unsigned level, uint64_t index,
                                  uint64_t target_count,
                                  HistoryNode &out) const {
    const uint64_t sib_idx = index ^ 1ULL;
    const uint64_t complete_count = target_count >> level;
    if (sib_idx < complete_count) {
        if (sib_idx >= m_levels[level].size()) {
            return false;
        }
        out = m_levels[level][static_cast<size_t>(sib_idx)];
        return true;
    }
    out = HistoryNode{};
    const uint64_t rem = target_count & ((1ULL << level) - 1ULL);
    if (sib_idx > complete_count || rem == 0) {
        return true;
    }
    // The partial right edge: the leaves past the last complete node of this
    // level, padded up to this level's height. It is the join of the peaks
    // below this level, exactly as HeaderHistoryTop joins all of them.
    const unsigned k0 = static_cast<unsigned>(std::countr_zero(target_count));
    const uint64_t idx0 = (target_count >> k0) - 1;
    if (idx0 >= m_levels[k0].size()) {
        return false;
    }
    std::optional<HistoryNode> acc =
        HeaderInternalNode(chain_id, static_cast<uint8_t>(k0),
                           m_levels[k0][static_cast<size_t>(idx0)], nullptr);
    for (unsigned k = k0 + 1; acc && k < level; ++k) {
        if (((target_count >> k) & 1ULL) != 0) {
            const uint64_t idx = (target_count >> k) - 1;
            if (idx >= m_levels[k].size()) {
                return false;
            }
            const HistoryNode right = *acc;
            acc = HeaderInternalNode(chain_id, static_cast<uint8_t>(k),
                                     m_levels[k][static_cast<size_t>(idx)],
                                     &right);
        } else {
            const HistoryNode left = *acc;
            acc = HeaderInternalNode(chain_id, static_cast<uint8_t>(k), left,
                                     nullptr);
        }
    }
    if (!acc) {
        return false;
    }
    out = *acc;
    return true;
}

bool HeaderHistoryTree::BuildInclusionProof(
    std::span<const uint8_t, 32> chain_id, uint64_t height,
    HeaderInclusionProof &out) const {
    return BuildInclusionProofAt(chain_id, height, m_frontier.count, out);
}

bool HeaderHistoryTree::BuildInclusionProofAt(
    std::span<const uint8_t, 32> chain_id, uint64_t height,
    uint64_t target_count, HeaderInclusionProof &out) const {
    if (target_count == 0 || target_count > m_frontier.count ||
        height >= target_count) {
        return false;
    }
    const unsigned depth = ComputeTreeDepth(target_count);
    HeaderInclusionProof proof{};
    proof.leaf_height = height;
    proof.total_count = target_count;
    proof.block_hash = m_block_hashes[static_cast<size_t>(height)];
    proof.w = m_levels[0][static_cast<size_t>(height)].w;
    proof.mtp = m_levels[0][static_cast<size_t>(height)].mtp;
    proof.siblings.resize(depth);
    for (unsigned k = 0; k < depth; ++k) {
        if (!SiblingAt(chain_id, k, height >> k, target_count,
                       proof.siblings[k])) {
            return false;
        }
    }
    out = std::move(proof);
    return true;
}

bool HeaderHistoryTree::BuildNodeProofAt(std::span<const uint8_t, 32> chain_id,
                                         uint8_t level, uint64_t index,
                                         uint64_t target_count,
                                         HeaderNodeProof &out) const {
    const unsigned depth = ComputeTreeDepth(target_count);
    if (target_count == 0 || target_count > m_frontier.count ||
        level > depth || level >= 64 ||
        index >= (target_count >> level)) {
        return false;
    }
    HeaderNodeProof proof{};
    proof.level = level;
    proof.index = index;
    proof.total_count = target_count;
    proof.node = m_levels[level][static_cast<size_t>(index)];
    proof.siblings.resize(depth - level);
    for (unsigned k = level; k < depth; ++k) {
        if (!SiblingAt(chain_id, k, index >> (k - level), target_count,
                       proof.siblings[k - level])) {
            return false;
        }
    }
    out = std::move(proof);
    return true;
}

} // namespace lotus::v2
