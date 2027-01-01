// Included once inside vm.cpp's private namespace: the cost pass shares the
// exact scanner/structured instruction boundaries used by execution.
//
// Persistent 32-ary stack of element size bounds. Small stacks (<= 32 items)
// stay completely inline in `tail` with zero heap allocations. Larger stacks
// share immutable tree nodes allocated from a per-pass chunk arena, so
// branching (IF, ENUMERATE, COND_BREAK) copies only the small tail, merging
// skips identical shared subtrees in O(1), and computed PICK/ROLL read the
// cached max or replace the tree with a single uniform node in O(1).
struct SizeNodeHeader {
    uint32_t max_val = 0;
    bool uniform = false;
};
struct SizeLeafNode : SizeNodeHeader {
    std::array<uint32_t, 32> vals{};
};
struct SizeBranchNode : SizeNodeHeader {
    std::array<const SizeNodeHeader *, 32> children{};
};
template <typename T, size_t ChunkSize = 64>
struct SizeChunkArena {
    struct Chunk {
        std::array<T, ChunkSize> items{};
    };
    std::vector<std::unique_ptr<Chunk>> chunks;
    size_t used = ChunkSize;
    T *Alloc() {
        if (used == ChunkSize) {
            chunks.push_back(std::make_unique<Chunk>());
            used = 0;
        }
        return &chunks.back()->items[used++];
    }
};
struct SizeArena {
    SizeChunkArena<SizeLeafNode> leaves;
    SizeChunkArena<SizeBranchNode> branches;
    SizeChunkArena<SizeNodeHeader> uniforms;
    const SizeNodeHeader *MakeUniform(uint32_t v) {
        SizeNodeHeader *u = uniforms.Alloc();
        u->max_val = v;
        u->uniform = true;
        return u;
    }
    SizeLeafNode *AllocLeaf() { return leaves.Alloc(); }
    SizeBranchNode *AllocBranch() { return branches.Alloc(); }
};
struct SizeStack {
    size_t len = 0;
    int root_level = 0;
    uint8_t tail_len = 0;
    const SizeNodeHeader *root = nullptr;
    std::array<uint32_t, 32> tail;
    std::array<uint32_t, 32> tail_pmax;

    SizeStack() = default;
    SizeStack(const SizeStack &o)
        : len(o.len), root_level(o.root_level), tail_len(o.tail_len),
          root(o.root) {
        if (tail_len > 0) {
            std::memcpy(tail.data(), o.tail.data(),
                        tail_len * sizeof(uint32_t));
            std::memcpy(tail_pmax.data(), o.tail_pmax.data(),
                        tail_len * sizeof(uint32_t));
        }
    }
    SizeStack &operator=(const SizeStack &o) {
        if (this != &o) {
            len = o.len;
            root_level = o.root_level;
            tail_len = o.tail_len;
            root = o.root;
            if (tail_len > 0) {
                std::memcpy(tail.data(), o.tail.data(),
                            tail_len * sizeof(uint32_t));
                std::memcpy(tail_pmax.data(), o.tail_pmax.data(),
                            tail_len * sizeof(uint32_t));
            }
        }
        return *this;
    }

    size_t size() const { return len; }
    bool empty() const { return len == 0; }
    size_t TreeBlocks() const { return (len - tail_len) >> 5; }

    static const SizeNodeHeader *BuildLeftSpine(const SizeNodeHeader *leaf,
                                                int level, SizeArena &arena) {
        const SizeNodeHeader *cur = leaf;
        for (int lvl = 1; lvl <= level; ++lvl) {
            SizeBranchNode *b = arena.AllocBranch();
            b->uniform = false;
            b->children.fill(nullptr);
            b->children[0] = cur;
            b->max_val = cur->max_val;
            cur = b;
        }
        return cur;
    }
    static const SizeNodeHeader *InsertBlock(const SizeNodeHeader *node,
                                             int level, size_t target_block,
                                             const SizeNodeHeader *leaf,
                                             SizeArena &arena) {
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t c = target_block / child_cap;
        const size_t sub_target = target_block % child_cap;
        SizeBranchNode *out = arena.AllocBranch();
        out->uniform = false;
        if (node->uniform) {
            out->children.fill(nullptr);
            for (size_t k = 0; k < c; ++k) out->children[k] = node;
            out->children[c] =
                sub_target == 0
                    ? BuildLeftSpine(leaf, level - 1, arena)
                    : InsertBlock(node, level - 1, sub_target, leaf, arena);
        } else {
            const auto *b = static_cast<const SizeBranchNode *>(node);
            out->children = b->children;
            out->children[c] =
                sub_target == 0
                    ? BuildLeftSpine(leaf, level - 1, arena)
                    : InsertBlock(b->children[c], level - 1, sub_target, leaf,
                                  arena);
        }
        out->max_val = std::max(node->max_val, leaf->max_val);
        return out;
    }
    static const SizeNodeHeader *RemoveLastBlock(const SizeNodeHeader *node,
                                                 int level,
                                                 size_t active_blocks,
                                                 SizeArena &arena) {
        if (node->uniform) return node;
        const auto *b = static_cast<const SizeBranchNode *>(node);
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t last_c = (active_blocks - 1) / child_cap;
        const size_t last_c_blocks = active_blocks - last_c * child_cap;
        SizeBranchNode *out = arena.AllocBranch();
        out->uniform = false;
        out->children = b->children;
        if (last_c_blocks == 1) {
            out->children[last_c] = nullptr;
        } else {
            out->children[last_c] = RemoveLastBlock(
                b->children[last_c], level - 1, last_c_blocks, arena);
        }
        uint32_t m = 0;
        for (size_t k = 0; k <= last_c; ++k) {
            if (out->children[k]) m = std::max(m, out->children[k]->max_val);
        }
        out->max_val = m;
        return out;
    }

    void FlushTail(SizeArena &arena) {
        SizeLeafNode *leaf = arena.AllocLeaf();
        leaf->uniform = false;
        leaf->max_val = tail_pmax[31];
        leaf->vals = tail;
        const size_t old_blocks = (len - 32) >> 5;
        if (old_blocks == 0) {
            root = leaf;
            root_level = 0;
        } else if (old_blocks == (size_t(1) << (5 * root_level))) {
            SizeBranchNode *parent = arena.AllocBranch();
            parent->uniform = false;
            parent->children.fill(nullptr);
            parent->children[0] = root;
            parent->children[1] = BuildLeftSpine(leaf, root_level, arena);
            parent->max_val = std::max(root->max_val, leaf->max_val);
            root = parent;
            ++root_level;
        } else {
            root = InsertBlock(root, root_level, old_blocks, leaf, arena);
        }
        tail_len = 0;
    }

    void Push(uint32_t v, SizeArena &arena) {
        if (tail_len == 32) FlushTail(arena);
        tail[tail_len] = v;
        tail_pmax[tail_len] =
            tail_len > 0 ? std::max(tail_pmax[tail_len - 1], v) : v;
        ++tail_len;
        ++len;
    }
    uint32_t Pop(SizeArena &arena) {
        if (tail_len == 0) {
            const size_t tree_blocks = len >> 5;
            size_t rem = tree_blocks - 1;
            const SizeNodeHeader *cur = root;
            for (int lvl = root_level; lvl > 0; --lvl) {
                if (cur->uniform) break;
                const size_t child_cap = size_t(1) << (5 * (lvl - 1));
                cur = static_cast<const SizeBranchNode *>(cur)
                          ->children[rem / child_cap];
                rem %= child_cap;
            }
            if (cur->uniform) {
                tail.fill(cur->max_val);
                tail_pmax.fill(cur->max_val);
            } else {
                tail = static_cast<const SizeLeafNode *>(cur)->vals;
                uint32_t m = 0;
                for (size_t k = 0; k < 32; ++k) {
                    m = std::max(m, tail[k]);
                    tail_pmax[k] = m;
                }
            }
            if (tree_blocks == 1) {
                root = nullptr;
                root_level = 0;
            } else {
                root = RemoveLastBlock(root, root_level, tree_blocks, arena);
                while (root_level > 0 &&
                       (tree_blocks - 1) <=
                           (size_t(1) << (5 * (root_level - 1)))) {
                    if (!root->uniform) {
                        root = static_cast<const SizeBranchNode *>(root)
                                   ->children[0];
                    }
                    --root_level;
                }
            }
            tail_len = 32;
        }
        --tail_len;
        --len;
        return tail[tail_len];
    }
    uint32_t Get(size_t idx) const {
        const size_t tree_len = len - tail_len;
        if (idx >= tree_len) return tail[idx - tree_len];
        size_t block = idx >> 5;
        const SizeNodeHeader *cur = root;
        for (int lvl = root_level; lvl > 0; --lvl) {
            if (cur->uniform) return cur->max_val;
            const size_t child_cap = size_t(1) << (5 * (lvl - 1));
            cur = static_cast<const SizeBranchNode *>(cur)
                      ->children[block / child_cap];
            block %= child_cap;
        }
        if (cur->uniform) return cur->max_val;
        return static_cast<const SizeLeafNode *>(cur)->vals[idx & 31];
    }
    uint32_t Back() const {
        return tail_len > 0 ? tail[tail_len - 1] : Get(len - 1);
    }
    uint32_t MaxElement() const {
        uint32_t m = root ? root->max_val : 0;
        if (tail_len > 0) m = std::max(m, tail_pmax[tail_len - 1]);
        return m;
    }
    void FillAll(uint32_t v, SizeArena &arena) {
        if (TreeBlocks() > 0) root = arena.MakeUniform(v);
        for (size_t k = 0; k < tail_len; ++k) {
            tail[k] = v;
            tail_pmax[k] = v;
        }
    }
    void Erase(size_t idx, SizeArena &arena) {
        const size_t tree_len = len - tail_len;
        if (idx >= tree_len) {
            const size_t pos = idx - tree_len;
            for (size_t k = pos + 1; k < tail_len; ++k) tail[k - 1] = tail[k];
            --tail_len;
            --len;
            uint32_t m = pos > 0 ? tail_pmax[pos - 1] : 0;
            for (size_t k = pos; k < tail_len; ++k) {
                m = std::max(m, tail[k]);
                tail_pmax[k] = m;
            }
            return;
        }
        if (tail_len == 0) {
            // Bring the last block into the tail, which then gives the tree
            // its new last item.
            Push(Pop(arena), arena);
            Erase(idx, arena);
            return;
        }
        root = EraseAppend(root, root_level, tree_len >> 5, idx, tail[0],
                           arena);
        --len;
        --tail_len;
        uint32_t m = 0;
        for (size_t k = 0; k < tail_len; ++k) {
            tail[k] = tail[k + 1];
            m = std::max(m, tail[k]);
            tail_pmax[k] = m;
        }
    }
    static uint32_t First(const SizeNodeHeader *node, int level) {
        for (; level > 0 && !node->uniform; --level)
            node = static_cast<const SizeBranchNode *>(node)->children[0];
        return node->uniform ? node->max_val
                             : static_cast<const SizeLeafNode *>(node)->vals[0];
    }
    // The node of `blocks` full blocks without its item `idx`, the later items
    // one place down and `last` after them. Works a block at a time and keeps
    // every node that does not change, so that a ROLL deep in a tall stack
    // does not cost a pop and a push for each item above it.
    static const SizeNodeHeader *EraseAppend(const SizeNodeHeader *node,
                                             int level, size_t blocks,
                                             size_t idx, uint32_t last,
                                             SizeArena &arena) {
        if (node->uniform && node->max_val == last) return node;
        if (level == 0) {
            std::array<uint32_t, 32> vals;
            if (node->uniform)
                vals.fill(node->max_val);
            else
                vals = static_cast<const SizeLeafNode *>(node)->vals;
            std::copy(vals.begin() + idx + 1, vals.end(), vals.begin() + idx);
            vals[31] = last;
            if (!node->uniform &&
                vals == static_cast<const SizeLeafNode *>(node)->vals)
                return node;
            SizeLeafNode *out = arena.AllocLeaf();
            out->uniform = false;
            out->vals = vals;
            out->max_val = *std::max_element(vals.begin(), vals.end());
            return out;
        }
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t num_children = (blocks + child_cap - 1) / child_cap;
        std::array<const SizeNodeHeader *, 32> children{};
        if (node->uniform)
            std::fill_n(children.begin(), num_children, node);
        else
            children = static_cast<const SizeBranchNode *>(node)->children;
        const size_t child_items = child_cap * 32;
        bool changed = false;
        size_t at = idx % child_items;
        for (size_t c = idx / child_items; c < num_children; ++c, at = 0) {
            const uint32_t next = c + 1 < num_children
                                      ? First(children[c + 1], level - 1)
                                      : last;
            const SizeNodeHeader *child = EraseAppend(
                children[c], level - 1,
                std::min(child_cap, blocks - c * child_cap), at, next, arena);
            changed |= child != children[c];
            children[c] = child;
        }
        if (!changed) return node;
        SizeBranchNode *out = arena.AllocBranch();
        out->uniform = false;
        out->children = children;
        uint32_t m = 0;
        for (size_t c = 0; c < num_children; ++c)
            m = std::max(m, children[c]->max_val);
        out->max_val = m;
        return out;
    }

    static const SizeNodeHeader *MergeNode(const SizeNodeHeader *a,
                                           const SizeNodeHeader *b, int level,
                                           size_t blocks, SizeArena &arena) {
        if (a == b) return a;
        if (a->uniform && a->max_val >= b->max_val) return a;
        if (b->uniform && b->max_val >= a->max_val) return b;
        if (level == 0) {
            std::array<uint32_t, 32> vals;
            bool is_a = !a->uniform, is_b = !b->uniform;
            uint32_t m = 0;
            for (size_t k = 0; k < 32; ++k) {
                const uint32_t va =
                    a->uniform ? a->max_val
                               : static_cast<const SizeLeafNode *>(a)->vals[k];
                const uint32_t vb =
                    b->uniform ? b->max_val
                               : static_cast<const SizeLeafNode *>(b)->vals[k];
                vals[k] = std::max(va, vb);
                is_a &= vals[k] == va;
                is_b &= vals[k] == vb;
                m = std::max(m, vals[k]);
            }
            if (is_a) return a;
            if (is_b) return b;
            SizeLeafNode *out = arena.AllocLeaf();
            out->uniform = false;
            out->vals = vals;
            out->max_val = m;
            return out;
        }
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t num_children = (blocks + child_cap - 1) / child_cap;
        std::array<const SizeNodeHeader *, 32> children{};
        bool is_a = !a->uniform, is_b = !b->uniform;
        uint32_t m = 0;
        for (size_t c = 0; c < num_children; ++c) {
            const size_t sub_blocks =
                std::min(child_cap, blocks - c * child_cap);
            const SizeNodeHeader *ca =
                a->uniform
                    ? a
                    : static_cast<const SizeBranchNode *>(a)->children[c];
            const SizeNodeHeader *cb =
                b->uniform
                    ? b
                    : static_cast<const SizeBranchNode *>(b)->children[c];
            children[c] = MergeNode(ca, cb, level - 1, sub_blocks, arena);
            is_a &= children[c] == ca;
            is_b &= children[c] == cb;
            m = std::max(m, children[c]->max_val);
        }
        if (is_a) return a;
        if (is_b) return b;
        SizeBranchNode *out = arena.AllocBranch();
        out->uniform = false;
        out->children = children;
        out->max_val = m;
        return out;
    }
    static const SizeNodeHeader *WidenNode(const SizeNodeHeader *entry,
                                           const SizeNodeHeader *joined,
                                           int level, size_t blocks,
                                           uint32_t limit, SizeArena &arena) {
        if (entry == joined) return entry;
        if (entry->uniform && joined->max_val <= entry->max_val) return entry;
        if (entry->uniform && joined->uniform) {
            return joined->max_val > entry->max_val ? arena.MakeUniform(limit)
                                                    : entry;
        }
        if (level == 0) {
            std::array<uint32_t, 32> vals;
            bool changed = false;
            uint32_t m = 0;
            for (size_t k = 0; k < 32; ++k) {
                const uint32_t ve =
                    entry->uniform
                        ? entry->max_val
                        : static_cast<const SizeLeafNode *>(entry)->vals[k];
                const uint32_t vj =
                    joined->uniform
                        ? joined->max_val
                        : static_cast<const SizeLeafNode *>(joined)->vals[k];
                const uint32_t vw = vj > ve ? limit : ve;
                changed |= (vw != ve);
                vals[k] = vw;
                m = std::max(m, vw);
            }
            if (!changed) return entry;
            SizeLeafNode *out = arena.AllocLeaf();
            out->uniform = false;
            out->vals = vals;
            out->max_val = m;
            return out;
        }
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t num_children = (blocks + child_cap - 1) / child_cap;
        std::array<const SizeNodeHeader *, 32> children{};
        bool changed = false;
        uint32_t m = 0;
        for (size_t c = 0; c < num_children; ++c) {
            const size_t sub_blocks =
                std::min(child_cap, blocks - c * child_cap);
            const SizeNodeHeader *ce =
                entry->uniform
                    ? entry
                    : static_cast<const SizeBranchNode *>(entry)->children[c];
            const SizeNodeHeader *cj =
                joined->uniform
                    ? joined
                    : static_cast<const SizeBranchNode *>(joined)->children[c];
            children[c] =
                WidenNode(ce, cj, level - 1, sub_blocks, limit, arena);
            changed |= (children[c] != ce);
            m = std::max(m, children[c]->max_val);
        }
        if (!changed) return entry;
        SizeBranchNode *out = arena.AllocBranch();
        out->uniform = false;
        out->children = children;
        out->max_val = m;
        return out;
    }
    static bool NodesEqual(const SizeNodeHeader *a, const SizeNodeHeader *b,
                           int level, size_t blocks) {
        if (a == b) return true;
        if (a->max_val != b->max_val) return false;
        if (a->uniform && b->uniform) return true;
        if (level == 0) {
            for (size_t k = 0; k < 32; ++k) {
                const uint32_t va =
                    a->uniform ? a->max_val
                               : static_cast<const SizeLeafNode *>(a)->vals[k];
                const uint32_t vb =
                    b->uniform ? b->max_val
                               : static_cast<const SizeLeafNode *>(b)->vals[k];
                if (va != vb) return false;
            }
            return true;
        }
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t num_children = (blocks + child_cap - 1) / child_cap;
        for (size_t c = 0; c < num_children; ++c) {
            const size_t sub_blocks =
                std::min(child_cap, blocks - c * child_cap);
            const SizeNodeHeader *ca =
                a->uniform
                    ? a
                    : static_cast<const SizeBranchNode *>(a)->children[c];
            const SizeNodeHeader *cb =
                b->uniform
                    ? b
                    : static_cast<const SizeBranchNode *>(b)->children[c];
            if (!NodesEqual(ca, cb, level - 1, sub_blocks)) return false;
        }
        return true;
    }
    static bool NodesLeq(const SizeNodeHeader *a, const SizeNodeHeader *b,
                         int level, size_t blocks) {
        if (a == b) return true;
        if (b->uniform && a->max_val <= b->max_val) return true;
        if (a->max_val > b->max_val) return false;
        if (level == 0) {
            for (size_t k = 0; k < 32; ++k) {
                const uint32_t va =
                    a->uniform ? a->max_val
                               : static_cast<const SizeLeafNode *>(a)->vals[k];
                const uint32_t vb =
                    b->uniform ? b->max_val
                               : static_cast<const SizeLeafNode *>(b)->vals[k];
                if (va > vb) return false;
            }
            return true;
        }
        const size_t child_cap = size_t(1) << (5 * (level - 1));
        const size_t num_children = (blocks + child_cap - 1) / child_cap;
        for (size_t c = 0; c < num_children; ++c) {
            const size_t sub_blocks =
                std::min(child_cap, blocks - c * child_cap);
            const SizeNodeHeader *ca =
                a->uniform
                    ? a
                    : static_cast<const SizeBranchNode *>(a)->children[c];
            const SizeNodeHeader *cb =
                b->uniform
                    ? b
                    : static_cast<const SizeBranchNode *>(b)->children[c];
            if (!NodesLeq(ca, cb, level - 1, sub_blocks)) return false;
        }
        return true;
    }

    static void MergeMax(SizeStack &a, const SizeStack &b, SizeArena &arena) {
        const SizeStack *bp = &b;
        SizeStack b_copy;
        if (a.tail_len != b.tail_len) {
            if (a.tail_len == 32) a.FlushTail(arena);
            if (b.tail_len == 32) {
                b_copy = b;
                b_copy.FlushTail(arena);
                bp = &b_copy;
            }
        }
        uint32_t m = 0;
        for (size_t k = 0; k < a.tail_len; ++k) {
            a.tail[k] = std::max(a.tail[k], bp->tail[k]);
            m = std::max(m, a.tail[k]);
            a.tail_pmax[k] = m;
        }
        const size_t blocks = a.TreeBlocks();
        if (blocks > 0) {
            a.root = MergeNode(a.root, bp->root, a.root_level, blocks, arena);
        }
    }
    static SizeStack Widen(const SizeStack &entry, const SizeStack &joined,
                           uint32_t limit, SizeArena &arena) {
        SizeStack out = entry;
        const SizeStack *jp = &joined;
        SizeStack j_copy;
        if (out.tail_len != joined.tail_len) {
            if (out.tail_len == 32) out.FlushTail(arena);
            if (joined.tail_len == 32) {
                j_copy = joined;
                j_copy.FlushTail(arena);
                jp = &j_copy;
            }
        }
        uint32_t m = 0;
        for (size_t k = 0; k < out.tail_len; ++k) {
            if (jp->tail[k] > out.tail[k]) out.tail[k] = limit;
            m = std::max(m, out.tail[k]);
            out.tail_pmax[k] = m;
        }
        const size_t blocks = out.TreeBlocks();
        if (blocks > 0) {
            out.root = WidenNode(out.root, jp->root, out.root_level, blocks,
                                 limit, arena);
        }
        return out;
    }
    static bool Equals(const SizeStack &a, const SizeStack &b,
                       SizeArena &arena) {
        if (a.len != b.len) return false;
        const SizeStack *ap = &a, *bp = &b;
        SizeStack a_copy, b_copy;
        if (a.tail_len != b.tail_len) {
            if (a.tail_len == 32) {
                a_copy = a;
                a_copy.FlushTail(arena);
                ap = &a_copy;
            }
            if (b.tail_len == 32) {
                b_copy = b;
                b_copy.FlushTail(arena);
                bp = &b_copy;
            }
        }
        for (size_t k = 0; k < ap->tail_len; ++k) {
            if (ap->tail[k] != bp->tail[k]) return false;
        }
        const size_t blocks = ap->TreeBlocks();
        return blocks == 0 ||
               NodesEqual(ap->root, bp->root, ap->root_level, blocks);
    }
    static bool Leq(const SizeStack &a, const SizeStack &b, SizeArena &arena) {
        if (a.len != b.len) return false;
        const SizeStack *ap = &a, *bp = &b;
        SizeStack a_copy, b_copy;
        if (a.tail_len != b.tail_len) {
            if (a.tail_len == 32) {
                a_copy = a;
                a_copy.FlushTail(arena);
                ap = &a_copy;
            }
            if (b.tail_len == 32) {
                b_copy = b;
                b_copy.FlushTail(arena);
                bp = &b_copy;
            }
        }
        for (size_t k = 0; k < ap->tail_len; ++k) {
            if (ap->tail[k] > bp->tail[k]) return false;
        }
        const size_t blocks = ap->TreeBlocks();
        return blocks == 0 ||
               NodesLeq(ap->root, bp->root, ap->root_level, blocks);
    }
};
struct SizeState {
    bool known = true;
    SizeStack main;
    SizeStack alt;
};
struct SizeCharge {
    VmCostUnits cost = 0;
    VmCostUnits worst = 0;
    std::optional<SizeState> state;
    std::array<std::optional<SizeState>, 3> exits;
};
SizeState UnknownSizes() {
    SizeState s;
    s.known = false;
    return s;
}
// `a` is taken by value so that a caller done with it can move it in and
// have it merged in place.
std::optional<SizeState> MergeSizes(std::optional<SizeState> a,
                                    const std::optional<SizeState> &b,
                                    SizeArena &arena) {
    if (!a) return b;
    if (!b) return a;
    if (!a->known || !b->known || a->main.size() != b->main.size() ||
        a->alt.size() != b->alt.size())
        return UnknownSizes();
    SizeStack::MergeMax(a->main, b->main, arena);
    SizeStack::MergeMax(a->alt, b->alt, arena);
    return a;
}
bool SameHeight(const SizeState &a, const SizeState &b) {
    return a.known && b.known && a.main.size() == b.main.size() &&
           a.alt.size() == b.alt.size();
}
// What the size pass keeps of an enclosing loop's entry state: a BREAK
// compares only the stack heights with it.
struct SizeHeight {
    bool known = false;
    size_t main = 0, alt = 0;
};
SizeHeight HeightOf(const SizeState &state) {
    return {state.known, state.main.size(), state.alt.size()};
}
bool SameHeight(const SizeState &a, const SizeHeight &b) {
    return a.known && b.known && a.main.size() == b.main && a.alt.size() == b.alt;
}
bool SameSizes(const SizeState &a, const SizeState &b, SizeArena &arena) {
    return a.known == b.known && SizeStack::Equals(a.main, b.main, arena) &&
           SizeStack::Equals(a.alt, b.alt, arena);
}
VmCostUnits CostAdd(VmCostUnits a, VmCostUnits b,
                    const VmCostProfile &profile) {
    (void)profile;
    VmCostUnits result;
    if (__builtin_add_overflow(a, b, &result))
        throw VmFailure("static cost u128 overflow");
    return result;
}
VmCostUnits CostMul(VmCostUnits a, VmCostUnits b,
                    const VmCostProfile &profile) {
    (void)profile;
    VmCostUnits result;
    if (__builtin_mul_overflow(a, b, &result))
        throw VmFailure("static cost u128 overflow");
    return result;
}
VmCostUnits RawAdd(VmCostUnits a, VmCostUnits b) {
    VmCostUnits result;
    return __builtin_add_overflow(a, b, &result) ? ~VmCostUnits(0) : result;
}
VmCostUnits RawMul(VmCostUnits a, VmCostUnits b) {
    VmCostUnits result;
    return __builtin_mul_overflow(a, b, &result) ? ~VmCostUnits(0) : result;
}
// Approved P05 prices that are not per-opcode table entries. Each signature
// profile has two prices. The plain form (CHECKSIG, CHECKDATASIG,
// CHECKMULTISIG) reports its answer, so it is checked when it runs, one
// signature at a time. The VERIFY form (CHECKSIGVERIFY, CHECKDATASIGVERIFY,
// CHECKMULTISIGVERIFY) fails the script instead, so its check is left to the
// collector: BIP340 and Ed25519 are verified together, the two ECDSA
// profiles one by one, in parallel, after the scripts.
//
// A price is 1.5 times the measured time in units of the reference hash, and
// it covers the costliest batch the charge can be checked in. That is a batch
// of one: a block, or a mempool acceptance, may hold a single deferred
// signature. Calibrated from benchmark build 9409 on c2d-highcpu-32 (AMD EPYC
// Milan, SMT off, 7 runs, cost unit 201.1 ns):
// - BIP340: worst measured 307 (1-of-1) and 4,849 (16-of-16) -> 320.
// - secp256k1 ECDSA: worst measured 317 (1-of-1) and 5,003 (16-of-16) -> 330.
// - P-256: worst measured 845 (1-of-1) and 13,342 (16-of-16) -> 870.
// - Ed25519: 49,400 inline and 41,000 deferred (batch equation shares
//   doublings of [S]B and [h]A even for one signature).
constexpr VmCostUnits APPROVED_SIG_BIP340 = 320;
constexpr VmCostUnits APPROVED_SIG_BIP340_VERIFY = 320;
constexpr VmCostUnits APPROVED_SIG_P256 = 870;
constexpr VmCostUnits APPROVED_SIG_P256_VERIFY = 870;
constexpr VmCostUnits APPROVED_SIG_ED25519 = 49'400;
constexpr VmCostUnits APPROVED_SIG_ED25519_VERIFY = 41'000;
constexpr VmCostUnits APPROVED_SIG_ECDSA_K1 = 330;
constexpr VmCostUnits APPROVED_SIG_ECDSA_K1_VERIFY = 330;
// BLS_G1_MSM (f7) and BLS_PAIRING_CHECK (f8): a fixed charge plus one per
// term or pair, the count read from the constant pushed just before the
// opcode, and the most an instruction takes when it is not a constant.
// Pairing base/pair updated from benchmark build 9409 on c2d-highcpu-32 (AMD
// EPYC Milan, SMT off, 7 runs, cost unit 201.1 ns): max k=8 pairing measured
// 23,400 against 23,500 at 3,500 + 2,500*k; 3,600 + 2,600*k gives ~4.5%
// headroom across k=1..16. Every point is decoded and subgroup-checked inside
// these times.
constexpr VmCostUnits APPROVED_BLS_MSM_BASE = 300;
constexpr VmCostUnits APPROVED_BLS_MSM_TERM = 1'300;
constexpr VmCostUnits APPROVED_BLS_PAIRING_BASE = 3'600;
constexpr VmCostUnits APPROVED_BLS_PAIRING_PAIR = 2'600;
// ML-DSA (profiles 4 to 6) is not batched: both forms check inline and
// cost the same. Calibrated from benchmark build 9409 on c2d-highcpu-32 (AMD
// EPYC Milan, SMT off, 7 runs, cost unit 201.1 ns): ML-DSA-44 worst measured
// 701 (1-of-1), 11,162 (16-of-16), and 11,836 (17-of-17) -> 730; ML-DSA-65
// (1,150) and ML-DSA-87 (2,000) both passed cleanly.
constexpr VmCostUnits APPROVED_SIG_MLDSA44 = 730;
constexpr VmCostUnits APPROVED_SIG_MLDSA44_VERIFY = APPROVED_SIG_MLDSA44;
constexpr VmCostUnits APPROVED_SIG_MLDSA65 = 1'150;
constexpr VmCostUnits APPROVED_SIG_MLDSA65_VERIFY = APPROVED_SIG_MLDSA65;
constexpr VmCostUnits APPROVED_SIG_MLDSA87 = 2'000;
constexpr VmCostUnits APPROVED_SIG_MLDSA87_VERIFY = APPROVED_SIG_MLDSA87;
// Linear depth surcharge for ROLL (0x7e) under approved pricing: moving an
// item from depth d shifts d stack handles. Depths below 32 pay 0; depth 980
// pays 30 cu per ROLL (calibrated from benchmark build 9409 on c2d-highcpu-32).
constexpr VmCostUnits RollDepthCost(size_t depth) {
    return VmCostUnits(depth / 32);
}
// SHRINCS verification pricing constants for CHECKDATASIG(VERIFY) and
// CHECKDATAMULTISIG(VERIFY) algorithms 7..9 (BIP 363, empty context).
// Calibrated with test_vm_cost_work shrincs (stateless 2,292..3,190,
// projected worst digits 4,336..6,035; stateful depth 255 785..937).
constexpr VmCostUnits APPROVED_SHRINCS_STATELESS = 8'000;
constexpr VmCostUnits APPROVED_SHRINCS_STATEFUL = 800;
constexpr VmCostUnits APPROVED_SHRINCS_LEVEL = 2;
constexpr VmCostUnits APPROVED_SHRINCS_MESSAGE_PER_KIB = 5;
constexpr VmCostUnits APPROVED_MERKLE_BASE = 3;
constexpr std::array<VmCostUnits, 4> APPROVED_MERKLE_STEP{2, 2, 2, 4};
constexpr VmCostUnits APPROVED_WOTS_PK_BASE = 4;
constexpr size_t WOTS_PK_FALLBACK_STEPS = 34 * 255 + 18;
// Per-signature SHRINCS cost (algorithms 7 either, 8 stateful only, 9
// stateless only; BIP 363 context fixed to empty):
//   V + ceil(5 * m / 1024)
// where V = 8,000 when alg is 7 or 9 and signature bound L >= 5,777, else
// 800 + 2 * min(255, (L - 532) / 16) (0 below 532).
VmCostUnits ApprovedShrincsUnitCost(Int algorithm, size_t sig_bound,
                                    size_t msg_bound) {
    const bool stateless =
        algorithm != 8 && sig_bound >= SHRINCS_SL_SIG_SIZE;
    VmCostUnits cost;
    if (stateless) {
        cost = APPROVED_SHRINCS_STATELESS;
    } else {
        const size_t depth =
            std::min<size_t>(255, sig_bound >= 532 ? (sig_bound - 532) / 16 : 0);
        cost = APPROVED_SHRINCS_STATEFUL +
               APPROVED_SHRINCS_LEVEL * VmCostUnits(depth);
    }
    const VmCostUnits hashed =
        APPROVED_SHRINCS_MESSAGE_PER_KIB * VmCostUnits(msg_bound);
    return cost + hashed / 1024 + (hashed % 1024 != 0);
}
// CHECKDATASIG (verify = false) or CHECKDATASIGVERIFY (verify = true).
// `operands` are byte bounds in pop order: algorithm, key, message, signature.
VmCostUnits ApprovedCheckDataSigCost(const std::optional<Int> &selector,
                                     bool verify,
                                     std::span<const size_t> operands = {}) {
    constexpr std::array<VmCostUnits, 7> plain{
        APPROVED_SIG_BIP340, APPROVED_SIG_P256, APPROVED_SIG_ED25519,
        APPROVED_SIG_ECDSA_K1, APPROVED_SIG_MLDSA44, APPROVED_SIG_MLDSA65,
        APPROVED_SIG_MLDSA87};
    constexpr std::array<VmCostUnits, 7> verifying{
        APPROVED_SIG_BIP340_VERIFY, APPROVED_SIG_P256_VERIFY,
        APPROVED_SIG_ED25519_VERIFY, APPROVED_SIG_ECDSA_K1_VERIFY,
        APPROVED_SIG_MLDSA44_VERIFY, APPROVED_SIG_MLDSA65_VERIFY,
        APPROVED_SIG_MLDSA87_VERIFY};
    const auto &table = verify ? verifying : plain;
    if (selector && *selector >= 0 && *selector <= 6)
        return table[size_t(*selector)];
    if (selector && *selector >= 7 && *selector <= 9) {
        const size_t msg =
            operands.size() > 2 ? operands[2] : VM_HARD_ELEMENT_BYTES;
        const size_t sig =
            operands.size() > 3 ? operands[3] : VM_HARD_ELEMENT_BYTES;
        return ApprovedShrincsUnitCost(*selector, sig, msg);
    }
    // A nonconstant selector pays the most expensive profile.
    return *std::max_element(table.begin(), table.end());
}
constexpr bool IsCheckMultisig(VmOpcode op) { return op == 0xc4 || op == 0xc5; }
constexpr bool IsCheckDataSig(VmOpcode op) { return op == 0xbd || op == 0xc6; }
constexpr bool IsCheckDataMultisig(VmOpcode op) {
    return op == VM_CHECKDATAMULTISIG || op == VM_CHECKDATAMULTISIGVERIFY;
}
// CHECKDATAMULTISIG's price depends on two constants, its algorithm and its
// signature count m; its selector carries both: 128 x algorithm + m, where
// an algorithm that is not a known profile (0 to 9) is 10 and an m that is
// not a count the opcode accepts (1 to 64) is 0.
Int DataMultisigSelector(const std::optional<Int> &algorithm,
                         const std::optional<Int> &m) {
    const Int a = algorithm && *algorithm >= 0 && *algorithm <= 9 ? *algorithm
                                                                  : 10;
    const Int count =
        m && *m >= 1 && *m <= Int(VM_CHECKMULTISIG_MAX_KEYS) ? *m : 0;
    return 128 * a + count;
}
// The profile a selector names, if any, and the signatures it pays for: m,
// or the most one instruction checks when m is not a constant.
std::optional<Int> DataMultisigAlgorithm(const std::optional<Int> &selector) {
    if (!selector || *selector < 0 || *selector / 128 > 9) return std::nullopt;
    return *selector / 128;
}
VmCostUnits DataMultisigRepeats(const std::optional<Int> &selector) {
    const Int m = selector && *selector >= 0 ? *selector % 128 : 0;
    return m >= 1 && m <= Int(VM_CHECKMULTISIG_MAX_KEYS)
               ? VmCostUnits(m)
               : VmCostUnits(VM_CHECKMULTISIG_MAX_KEYS);
}
// CHECKDATAMULTISIG(VERIFY): CHECKDATASIG(VERIFY)'s price for the algorithm,
// once per signature. For SHRINCS (algorithms 7 to 9), uses max_i bound(sig_i)
// across the m signatures (or VM_HARD_ELEMENT_BYTES when unknown).
// Pop order in `operands` is: alg, n, m, key_n..key_1, message, sig_m..sig_1,
// bitfield (length n + m + 5), so bitfield is at len-1, sigs at
// [len-1-m .. len-2], and message at len-2-m.
VmCostUnits ApprovedCheckDataMultisigCost(const std::optional<Int> &selector,
                                          bool verify,
                                          std::span<const size_t> operands) {
    const auto alg = DataMultisigAlgorithm(selector);
    const VmCostUnits m = DataMultisigRepeats(selector);
    if (alg && *alg >= 7 && *alg <= 9) {
        size_t msg = VM_HARD_ELEMENT_BYTES;
        size_t max_sig = VM_HARD_ELEMENT_BYTES;
        if (operands.size() >= size_t(m) + 5) {
            msg = operands[operands.size() - 2 - size_t(m)];
            max_sig = 0;
            for (size_t i = operands.size() - 1 - size_t(m);
                 i < operands.size() - 1; ++i) {
                max_sig = std::max(max_sig, operands[i]);
            }
        }
        return RawMul(ApprovedShrincsUnitCost(*alg, max_sig, msg), m);
    }
    return RawMul(ApprovedCheckDataSigCost(alg, verify), m);
}
constexpr bool IsBlsCounted(VmOpcode op) { return op == 0xf7 || op == 0xf8; }
// The term or pair count that prices a BLS opcode: the constant when it is
// one the opcode accepts, otherwise the most it accepts.
VmCostUnits BlsCount(VmOpcode op, const std::optional<Int> &selector) {
    const size_t cap =
        op == 0xf7 ? VM_BLS_MSM_MAX_TERMS : VM_BLS_PAIRING_MAX_PAIRS;
    return selector && *selector >= 1 && *selector <= Int(cap)
               ? VmCostUnits(*selector)
               : VmCostUnits(cap);
}
VmCostUnits OpCost(VmOpcode op, std::span<const size_t> operands,
                   std::span<const size_t> results,
                   const VmCostProfile &profile, bool enforce = true,
                   const std::optional<Int> &selector = std::nullopt) {
    const auto &formula = IsVmExt2(op) ? profile.ext_opcode[op & 0xff]
                                       : profile.opcode[op & 0xff];
    if (profile.approved_pricing && !IsVmExt2(op)) {
        if (IsCheckDataSig(op))
            return ApprovedCheckDataSigCost(selector, op == 0xc6, operands);
        // CHECKDATAMULTISIG(VERIFY): CHECKDATASIG(VERIFY)'s price for the
        // algorithm, once per signature.
        if (IsCheckDataMultisig(op))
            return ApprovedCheckDataMultisigCost(
                selector, op == VM_CHECKDATAMULTISIGVERIFY, operands);
        if (op == 0xb5) return APPROVED_WOTS_PK_BASE;
        if (op == 0xb6 || op == 0xc0 || op == 0xc1) return APPROVED_MERKLE_BASE;
        if (op == 0xf7)
            return APPROVED_BLS_MSM_BASE +
                   APPROVED_BLS_MSM_TERM * BlsCount(op, selector);
        if (op == 0xf8)
            return APPROVED_BLS_PAIRING_BASE +
                   APPROVED_BLS_PAIRING_PAIR * BlsCount(op, selector);
    }
    // CHECKMULTISIG and CHECKMULTISIGVERIFY pay their base once per
    // signature. `selector` is the signature count m; without a constant
    // count they pay for the most signatures one instruction can check.
    const VmCostUnits repeats =
        IsBlsCounted(op)          ? BlsCount(op, selector)
        : IsCheckDataMultisig(op) ? DataMultisigRepeats(selector)
        : !IsCheckMultisig(op)    ? 1
        : selector && *selector >= 1 &&
              *selector <= Int(VM_CHECKMULTISIG_MAX_KEYS)
            ? VmCostUnits(*selector)
            : VmCostUnits(VM_CHECKMULTISIG_MAX_KEYS);
    auto add = [&](VmCostUnits a, VmCostUnits b) {
        return enforce ? CostAdd(a, b, profile) : RawAdd(a, b);
    };
    auto mul = [&](VmCostUnits a, VmCostUnits b) {
        return enforce ? CostMul(a, b, profile) : RawMul(a, b);
    };
    VmCostUnits sized = 0;
    for (size_t bound : operands)
        sized = add(sized, mul(formula.per_operand_byte, bound));
    for (size_t bound : results)
        sized = add(sized, mul(formula.per_result_byte, bound));
    if (profile.approved_pricing) {
        // Coefficients are per KiB; a started unit is charged whole.
        sized = sized / 1024 + (sized % 1024 != 0);
    }
    return add(mul(formula.base, repeats), sized);
}
VmCostUnits WotsPkStepCost(const std::optional<WotsPkParams> &p,
                           const VmCostProfile &schedule, bool enforce = true) {
    if (schedule.approved_pricing) return 2;
    const std::array<size_t, 1> block{64}, digest{32};
    if (p)
        return OpCost(p->hash_alg == 1 ? 0xba : 0xb8, block, digest, schedule,
                      enforce);
    return std::max(OpCost(0xb8, block, digest, schedule, enforce),
                    OpCost(0xba, block, digest, schedule, enforce));
}
VmCostUnits WotsPkExtraCost(const std::optional<WotsPkParams> &p,
                            const VmCostProfile &schedule,
                            bool enforce = true) {
    const size_t steps =
        p ? (p->s_max + p->c_T + (p->mode == 1 ? 1 : 0))
          : WOTS_PK_FALLBACK_STEPS;
    const VmCostUnits step_cost = WotsPkStepCost(p, schedule, enforce);
    return enforce ? CostMul(step_cost, steps, schedule)
                   : RawMul(step_cost, steps);
}
VmCostUnits TweakMerkleStepCost(const std::optional<TweakMerkleParams> &p,
                                const VmCostProfile &schedule,
                                bool enforce = true) {
    if (schedule.approved_pricing) return (p && p->n == 16) ? 2 : 4;
    const std::array<size_t, 1> digest{32};
    if (p) {
        const std::array<size_t, 1> preimage{p->n == 32 ? size_t(128)
                                                        : size_t(64)};
        return OpCost(p->hash_alg == 1 ? 0xba : 0xb8, preimage, digest,
                      schedule, enforce);
    }
    const std::array<size_t, 1> preimage{128};
    return std::max(OpCost(0xb8, preimage, digest, schedule, enforce),
                    OpCost(0xba, preimage, digest, schedule, enforce));
}
VmCostUnits WorstOpCost(VmOpcode op, size_t limit,
                        const VmCostProfile &profile,
                        const std::optional<Int> &selector = std::nullopt) {
    std::vector<size_t> operands(6, limit);
    if (op == 0xeb) // ENFORCEOUTPUT: claim, template, value, 16 roots,
                    // state root and output index
        operands.assign(21, limit);
    if (op == 0xc3) { // STATEHASH: 64 items, the count and their framing
        operands.assign(VM_STATEHASH_MAX_ITEMS + 1, limit);
        operands.push_back(CompactSizeBytes(VM_STATEHASH_MAX_ITEMS) +
                           VM_STATEHASH_MAX_ITEMS * CompactSizeBytes(limit));
    }
    if (IsCheckMultisig(op)) // counts, keys, signatures, bitfield
        operands.assign(2 * VM_CHECKMULTISIG_MAX_KEYS + 3, limit);
    if (IsCheckDataMultisig(op)) // algorithm, counts, keys, message,
                                 // signatures, bitfield
        operands.assign(2 * VM_CHECKMULTISIG_MAX_KEYS + 5, limit);
    if (op == 0xf7) // count, then a point and a scalar per term
        operands.assign(2 * VM_BLS_MSM_MAX_TERMS + 1, limit);
    if (op == 0xf8) // count, then two points per pair
        operands.assign(2 * VM_BLS_PAIRING_MAX_PAIRS + 1, limit);
    if (op == 0xa0 || op == 0xa1 || op == 0xa2 || op == 0xb2 || op == 0xb3 ||
        op == 0xb4) {
        const size_t max_limbs = std::max<size_t>(
            1, (std::min<size_t>(limit, VM_MAX_NUMERIC_BYTES) + 15) / 16);
        const size_t quad = max_limbs * max_limbs;
        if (quad > 1) operands.push_back((quad - 1) * 16);
    }
    if (op == VM_MULMOD || op == VM_MODEXP || op == VM_MODINV) {
        const size_t l = NumericLimbs(limit);
        operands.push_back(
            op == VM_MULMOD   ? MulModSurcharge(l, l, l)
            : op == VM_MODEXP ? ModExpSurcharge(
                                    l, l, 8 * std::min<size_t>(limit, VM_MAX_NUMERIC_BYTES))
                              : ModInvSurcharge(l, l));
    }
    std::array<size_t, 4> results;
    results.fill(limit);
    return OpCost(op, operands, results, profile, false, selector);
}
void CheckCostProfile(const VmCostProfile &cost, const VmProfile &vm_profile) {
    if (!cost.max_invocation_cost || !cost.structural_byte_cost)
        throw VmFailure("invalid explicit cost profile",
                        VmStatus::OperationalError);
    // EMITLOG never executes on-chain (the scan rejects it) and EXT2 is a
    // prefix; neither needs a one-byte cost.
    for (unsigned op = 0; op <= 255; ++op)
        if (GenesisAssigned(uint8_t(op)) && op != OP_EMITLOG &&
            op != VM_EXT2_PREFIX && !cost.opcode[op].base)
            throw VmFailure("missing assigned opcode cost", true);
    for (unsigned selector = 0; selector <= 255; ++selector)
        if (GenesisAssignedExt(uint8_t(selector)) &&
            !cost.ext_opcode[selector].base)
            throw VmFailure("missing assigned opcode cost", true);
    for (const auto &[op, sizes] : cost.field_sizes) {
        if (op != 0xdb && op != 0xdc && op != 0xe6 && op != 0xe7 && op != 0xf0)
            throw VmFailure("invalid field-size opcode",
                            VmStatus::OperationalError);
        for (size_t size : sizes)
            if (size > vm_profile.max_element_bytes)
                throw VmFailure("invalid field-size bound",
                                VmStatus::OperationalError);
    }
}
// Field-size hints lower static charges below MAX_ELEMENT_BYTES, so they must
// never be smaller than the field the instruction can actually push. With an
// execution context, check every non-empty hint against the authenticated
// transaction outputs and resolved coins before charging. Indexed hints
// (complete outputs) need one entry per output/input. Path hints are indexed
// by path slot: the maximum must cover every path (non-constant selector),
// and an in-range entry must cover that slot on every input or output.
// Empty hints are ignored here; ApplyDerivedFieldSizes fills them.
void CheckFieldSizesAgainstContext(const VmCostProfile &cost,
                                   const VmExecutionContext &ctx) {
    auto output_size = [](const Output &output) {
        size_t size = 0;
        std::string error;
        if (!OutputSerializedSize(output, size, error))
            throw VmFailure("field-size output encoding",
                            VmStatus::OperationalError);
        return size;
    };
    auto coin = [&](size_t i) -> const Output * {
        return i < ctx.resolved.size() && ctx.resolved[i] ? &*ctx.resolved[i]
                                                          : nullptr;
    };
    for (const auto &[op, sizes] : cost.field_sizes) {
        if (sizes.empty() || op == 0xf0) continue; // f0 uses the script length
        if (op == 0xe7 || op == 0xdc) {
            const size_t count =
                op == 0xe7 ? ctx.tx.outputs.size() : ctx.tx.inputs.size();
            if (sizes.size() != count)
                throw VmFailure("field-size hint count",
                                VmStatus::OperationalError);
            for (size_t i = 0; i < count; ++i) {
                const Output *field =
                    op == 0xe7 ? &ctx.tx.outputs[i] : coin(i);
                if (field && sizes[i] < output_size(*field))
                    throw VmFailure("field-size hint below authenticated field",
                                    VmStatus::OperationalError);
            }
        } else {
            const size_t widest =
                *std::max_element(sizes.begin(), sizes.end());
            auto too_small = [&](const Output &output) {
                for (size_t slot = 0; slot < output.paths.size(); ++slot) {
                    const size_t encoded = PathSerializedSize(output.paths[slot]);
                    if (widest < encoded ||
                        (slot < sizes.size() && sizes[slot] < encoded))
                        return true;
                }
                return false;
            };
            if (op == 0xe6) {
                for (const auto &output : ctx.tx.outputs)
                    if (too_small(output))
                        throw VmFailure(
                            "field-size hint below authenticated field",
                            VmStatus::OperationalError);
            } else {
                for (size_t i = 0; i < ctx.tx.inputs.size(); ++i)
                    if (const Output *field = coin(i))
                        if (too_small(*field))
                            throw VmFailure(
                                "field-size hint below authenticated field",
                                VmStatus::OperationalError);
            }
        }
    }
}
// Reject a caller hint below the authenticated field, then fill any absent
// vector from that field. A larger hint is left in place and only overcharges.
void ApplyDerivedFieldSizes(VmCostProfile &cost, const VmExecutionContext &ctx) {
    CheckFieldSizesAgainstContext(cost, ctx);
    std::map<uint8_t, std::vector<size_t>> derived;
    std::string error;
    if (!DeriveFieldSizes(ctx, derived, error))
        throw VmFailure("field-size output encoding",
                        VmStatus::OperationalError);
    for (auto &[op, sizes] : derived) {
        if (sizes.empty()) continue;
        const auto found = cost.field_sizes.find(op);
        if (found == cost.field_sizes.end() || found->second.empty())
            cost.field_sizes[op] = std::move(sizes);
    }
}
std::optional<Int> LiteralValue(const Instruction *previous) {
    if (!previous) return std::nullopt;
    const auto op = previous->op;
    if ((op >= 1 && op <= 0x4c) && previous->data.size() == VM_MIN_NUMERIC_BYTES)
        return Numeric(previous->data);
    if (op == 0) return 0;
    if (op == 0x4d) return -1;
    if (op >= 0x4e && op <= 0x5d) return Int(op - 0x4d);
    return std::nullopt;
}

class SizePass {
    const std::vector<Instruction> &code;
    const VmCostProfile &schedule;
    const PreparedVmTransaction *prepared;
    size_t script_length;
    uint16_t input_count;
    uint16_t output_count;
    size_t limit;
    size_t max_stack_items;
    mutable SizeArena arena;
    VmCostUnits ScanCost(VmOpcode op) const {
        // A flat charge per transaction output, identical to the meter.
        return op == 0xeb ? CostMul(schedule.opcode[0xeb].per_tx_output,
                                    output_count, schedule)
                          : 0;
    }
    // `previous` is the instruction just before `op`, when the caller has
    // it: under approved pricing a constant selector pushed there fixes the
    // signature profile or the Merkle hash.
    // CHECKMULTISIG's counts, when they are constants: `<m> <n> c4`, the two
    // instructions just before it, with 1 <= m <= n <= 64 (CHECKMULTISIGVERIFY,
    // c5, alike). `previous` is the instruction before the opcode. Two adjacent pushes always run
    // one after the other, so these are the values it pops.
    std::optional<std::pair<Int, Int>>
    MultisigCounts(const Instruction *previous) const {
        if (!previous || previous == code.data()) return std::nullopt;
        const auto n = LiteralValue(previous), m = LiteralValue(previous - 1);
        if (!n || !m || *n < 1 || *n > Int(VM_CHECKMULTISIG_MAX_KEYS) ||
            *m < 1 || *m > *n)
            return std::nullopt;
        return std::pair<Int, Int>{*m, *n};
    }
    // CHECKDATAMULTISIG's constants: `<m> <n> <algorithm> fd`, the three
    // instructions just before it (CHECKDATAMULTISIGVERIFY, fe, alike). The
    // counts are read only when the algorithm is a constant too, as they
    // are then the two instructions before it.
    std::optional<Int> DataMultisigConstantAlgorithm(
        const Instruction *previous) const {
        return LiteralValue(previous);
    }
    std::optional<std::pair<Int, Int>>
    DataMultisigCounts(const Instruction *previous) const {
        if (!previous || previous == code.data() ||
            !LiteralValue(previous))
            return std::nullopt;
        return MultisigCounts(previous - 1);
    }
    // The constant that sets the price of `op`: the signature count of
    // CHECKMULTISIG or CHECKMULTISIGVERIFY, the algorithm and signature
    // count of CHECKDATAMULTISIG(VERIFY) (DataMultisigSelector), or under
    // approved pricing the selector pushed just before.
    std::optional<Int> PriceSelector(VmOpcode op,
                                     const Instruction *previous) const {
        if (IsCheckMultisig(op)) {
            const auto counts = MultisigCounts(previous);
            return counts ? std::optional<Int>(counts->first) : std::nullopt;
        }
        if (IsCheckDataMultisig(op)) {
            const auto counts = DataMultisigCounts(previous);
            return DataMultisigSelector(
                DataMultisigConstantAlgorithm(previous),
                counts ? std::optional<Int>(counts->first) : std::nullopt);
        }
        // The count of a BLS opcode prices it under every schedule.
        if (IsBlsCounted(op)) return LiteralValue(previous);
        return schedule.approved_pricing ? LiteralValue(previous)
                                         : std::nullopt;
    }
    VmCostUnits Worst(VmOpcode op, const Instruction *previous = nullptr) const {
        const std::optional<Int> selector = PriceSelector(op, previous);
        VmCostUnits cost =
            CostAdd(WorstOpCost(op, limit, schedule, selector), ScanCost(op),
                    schedule);
        if (op == 0xb5) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeWotsPkParams(*lit) : std::nullopt;
            cost = CostAdd(cost, WotsPkExtraCost(p, schedule, true), schedule);
        } else if (op == 0xb6) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeTweakMerkleParams(*lit) : std::nullopt;
            const size_t n = p ? p->n : 16;
            const size_t leaf_step = (!p || p->hash_leaf) ? 1 : 0;
            const size_t steps = std::min<size_t>(255, limit / n) + leaf_step;
            cost = CostAdd(
                cost,
                CostMul(TweakMerkleStepCost(p, schedule, true), steps,
                        schedule),
                schedule);
        } else if (op == 0xc0 || op == 0xc1) {
            const size_t steps =
                op == 0xc0 ? (schedule.approved_pricing
                                  ? std::min<size_t>(64, limit / 32)
                                  : 64)
                           : std::min<size_t>(256, limit / 32);
            cost = CostAdd(cost,
                           CostMul(MerkleStepCost(selector), steps, schedule),
                           schedule);
        } else if (op == 0x7e && schedule.approved_pricing) {
            cost = CostAdd(cost, RollDepthCost(max_stack_items), schedule);
        }
        return cost;
    }
    VmCostUnits MerkleStepCost(std::optional<Int> selector) const {
        if (schedule.approved_pricing) {
            if (selector && *selector >= 0 && *selector <= 3)
                return APPROVED_MERKLE_STEP[size_t(*selector)];
            return *std::max_element(APPROVED_MERKLE_STEP.begin(),
                                     APPROVED_MERKLE_STEP.end());
        }
        // Tagged nodes include their domain prefix and marker; 96 bytes is a
        // conservative bound for both branch and indexed-node preimages.
        const std::array<size_t, 1> tagged{96}, pair{64};
        const std::array<size_t, 1> digest{32};
        const std::array<VmCostUnits, 4> cost{
            OpCost(0xba, tagged, digest, schedule),
            OpCost(0xba, pair, digest, schedule),
            OpCost(0xb8, pair, digest, schedule),
            OpCost(0xb9, pair, digest, schedule)};
        if (selector && *selector >= 0 && *selector <= 3)
            return cost[size_t(*selector)];
        // The profile has no frozen ordering relation among its algorithms.
        // Taking all four preserves a bound even for unusual draft schedules.
        return *std::max_element(cost.begin(), cost.end());
    }
    struct TransferResult {
        SizeState state;
        VmCostUnits cost;
    };
    TransferResult Transfer(const Instruction &ins, SizeState state,
                            const Instruction *previous) const {
        const VmOpcode op = ins.op;
        if (!state.known) return {UnknownSizes(), Worst(op, previous)};
        auto &main = state.main;
        auto &alt = state.alt;
        std::vector<size_t> operands, results;
        size_t proof_bound = 0;
        size_t roll_depth = 0;
        auto pop = [&]() -> size_t {
            if (main.empty()) throw std::out_of_range("abstract underflow");
            size_t value = main.Pop(arena);
            operands.push_back(value);
            return value;
        };
        auto push = [&](size_t value) {
            value = std::min(value, limit);
            main.Push(uint32_t(value), arena);
            results.push_back(value);
        };
        try {
            if (op >= 1 && op <= 0x4c)
                push(ins.data.size());
            else if (op == 0 || (op >= 0x4d && op <= 0x5d))
                push(16);
            else if (op == 0x60 || op == 0x66) {
            } else if (op == 0x70)
                alt.Push(uint32_t(pop()), arena);
            else if (op == 0x71) {
                if (alt.empty())
                    throw std::out_of_range("abstract alt underflow");
                size_t value = alt.Pop(arena);
                operands.push_back(value);
                push(value);
            } else if (op == 0x72) {
                pop();
                pop();
            } else if (op >= 0x73 && op <= 0x75) {
                const size_t count = op == 0x74 ? 3 : 2;
                const size_t offset = op == 0x75 ? 4 : count;
                if (main.size() < offset)
                    throw std::out_of_range("abstract underflow");
                const size_t base = main.size() - offset;
                std::array<uint32_t, 3> copied;
                for (size_t k = 0; k < count; ++k)
                    copied[k] = main.Get(base + k);
                for (size_t k = 0; k < count; ++k) push(copied[k]);
            } else if (op == 0x76 || op == 0x77) {
                const size_t count = op == 0x76 ? 6 : 4;
                if (main.size() < count)
                    throw std::out_of_range("abstract underflow");
                std::array<uint32_t, 6> top;
                for (size_t k = count; k-- > 0;) top[k] = main.Pop(arena);
                for (size_t k = 0; k < count; ++k) operands.push_back(top[k]);
                std::rotate(top.begin(), top.begin() + 2, top.begin() + count);
                for (size_t k = 0; k < count; ++k) main.Push(top[k], arena);
            } else if (op == 0x78)
                push(16);
            else if (op == 0x79)
                pop();
            else if (op == 0x7a) {
                if (main.empty()) throw std::out_of_range("abstract underflow");
                const size_t top = main.Back();
                operands.push_back(top);
                push(top);
            } else if (op == 0x7b) {
                if (main.size() < 2)
                    throw std::out_of_range("abstract underflow");
                operands.push_back(main.Get(main.size() - 2));
                main.Erase(main.size() - 2, arena);
            } else if (op == 0x7c) {
                if (main.size() < 2)
                    throw std::out_of_range("abstract underflow");
                const size_t second = main.Get(main.size() - 2);
                operands.push_back(second);
                push(second);
            } else if (op == 0x7d || op == 0x7e) {
                pop();
                const auto literal = LiteralValue(previous);
                if (literal && *literal >= 0 && *literal < Int(main.size())) {
                    const size_t index = size_t(*literal);
                    roll_depth = index;
                    const size_t pos = main.size() - 1 - index;
                    const size_t selected = main.Get(pos);
                    operands.push_back(selected);
                    if (op == 0x7d)
                        push(selected);
                    else {
                        main.Erase(pos, arena);
                        push(selected);
                    }
                } else {
                    roll_depth = main.empty() ? 0 : main.size() - 1;
                    const size_t largest =
                        main.empty() ? limit : size_t(main.MaxElement());
                    operands.push_back(largest);
                    if (op == 0x7d)
                        push(largest);
                    else
                        main.FillAll(uint32_t(largest), arena);
                }
            } else if (op == 0x7f || op == 0x80 || op == 0x81) {
                const size_t count = op == 0x7f ? 3 : 2;
                if (main.size() < count)
                    throw std::out_of_range("abstract underflow");
                std::array<uint32_t, 3> top;
                for (size_t k = count; k-- > 0;) top[k] = main.Pop(arena);
                for (size_t k = 0; k < count; ++k) operands.push_back(top[k]);
                if (op == 0x7f) {
                    std::rotate(top.begin(), top.begin() + 1, top.begin() + 3);
                    for (size_t k = 0; k < 3; ++k) main.Push(top[k], arena);
                } else if (op == 0x80) {
                    main.Push(top[1], arena);
                    main.Push(top[0], arena);
                } else {
                    main.Push(top[1], arena);
                    main.Push(top[0], arena);
                    push(top[1]);
                }
            } else if (op == 0x88) {
                size_t b = pop(), a = pop();
                push(a > limit - std::min(b, limit) ? limit : a + b);
            } else if (op == 0x89) {
                pop();
                size_t value = pop();
                push(value);
                push(value);
            } else if (op == 0x8a) {
                pop();
                pop();
                auto width = LiteralValue(previous);
                push(width && *width >= 0 && *width <= Int(limit)
                         ? size_t(*width)
                         : limit);
            } else if (op == 0x8b) {
                size_t a = pop();
                push(std::clamp<size_t>(a, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == 0x8c) {
                if (main.empty()) throw std::out_of_range("abstract underflow");
                operands.push_back(main.Back());
                push(16);
            } else if (op == 0x8d)
                push(pop());
            else if (op == 0x8e || op == 0x8f || op == 0x90 || op == 0x93) {
                size_t b = pop(), a = pop();
                push(std::max(a, b));
                if (op == 0x93) push(std::max(a, b));
            } else if (op == 0x91 || op == 0x92) {
                pop();
                pop();
                if (op == 0x91) push(16);
            } else if (op == 0x94) {
                pop();
                push(pop());
            } else if (op == VM_MULMOD) { // a b m -> (a*b) mod m
                const size_t m = pop(), b = pop(), a = pop();
                operands.push_back(MulModSurcharge(
                    NumericLimbs(a), NumericLimbs(b), NumericLimbs(m)));
                push(std::clamp<size_t>(m, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == VM_MODEXP) { // base m e -> base^e mod m
                const size_t e = pop(), m = pop(), b = pop();
                // A constant exponent just before is priced at its bit
                // length; otherwise at every bit its size allows.
                const auto literal = LiteralValue(previous);
                size_t bits = 8 * std::min<size_t>(e, VM_MAX_NUMERIC_BYTES);
                if (literal) {
                    bits = 0;
                    for (Int v = *literal; v > 0; v >>= 1) ++bits;
                }
                operands.push_back(
                    ModExpSurcharge(NumericLimbs(b), NumericLimbs(m), bits));
                push(std::clamp<size_t>(m, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == VM_MODINV) { // a m -> a^-1 mod m
                const size_t m = pop(), a = pop();
                operands.push_back(ModInvSurcharge(NumericLimbs(a), NumericLimbs(m)));
                push(std::clamp<size_t>(m, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == 0x97) { // POPCOUNT: bytes -> N(count)
                pop();
                push(VM_MIN_NUMERIC_BYTES);
            } else if (op == 0x95) { // SLICE: bytes N(off) N(len) -> bytes[off:off+len]
                pop(); // len
                pop(); // off
                const size_t bytes_bound = pop();
                const auto length = LiteralValue(previous);
                if (length && *length >= 0 && *length <= Int(limit))
                    push(std::min<size_t>(size_t(*length), bytes_bound));
                else
                    push(bytes_bound);
            } else if (op == 0x96) { // SPLICE: bytes repl N(off) N(len) -> bytes'
                pop(); // len
                pop(); // off
                const size_t repl_bound = pop();
                const size_t bytes_bound = pop();
                const auto length = LiteralValue(previous);
                size_t reduced = bytes_bound;
                if (length && *length >= 0 && *length <= Int(limit)) {
                    const size_t cut = size_t(*length);
                    reduced = bytes_bound > cut ? bytes_bound - cut : 0;
                }
                push(reduced > limit - std::min(repl_bound, limit)
                         ? limit
                         : reduced + repl_bound);
            } else if (op == 0xf3 || op == 0xf4) {
                pop();
                pop();
            } else if ((op >= 0x98 && op <= 0x9d) || op == 0xb3 || op == 0xb4) {
                size_t a = pop();
                const size_t clamped_a =
                    std::clamp<size_t>(a, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                if (op == 0xb3 || op == 0xb4) {
                    const size_t limbs = std::max<size_t>(
                        1, ( std::min<size_t>(a, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                    if (limbs > 1) operands.push_back((limbs * limbs - 1) * 16);
                }
                if (op == 0x9c || op == 0x9d || op == 0xb3)
                    push(16);
                else
                    push(clamped_a);
            } else if ((op >= 0x9e && op <= 0xae)) {
                size_t b = pop(), a = pop();
                const size_t clamped_a =
                    std::clamp<size_t>(a, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                const size_t clamped_b =
                    std::clamp<size_t>(b, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                if (op == 0xa0 || op == 0xa1 || op == 0xa2) {
                    const size_t limbs_a = std::max<size_t>(
                        1, (std::min<size_t>(a, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                    const size_t limbs_b = std::max<size_t>(
                        1, (std::min<size_t>(b, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                    const size_t quad = limbs_a * limbs_b;
                    if (quad > 1) operands.push_back((quad - 1) * 16);
                }
                if (op == 0xa0)
                    // A product is as wide as it needs to be, up to the sum
                    // of its operands' widths, and a later instruction is
                    // charged by that width.
                    push(std::min<size_t>(VM_MAX_MUL_BYTES,
                                          clamped_a + clamped_b));
                else if (op == 0xa3)
                    push(clamped_a);
                else if (op == 0x9e || op == 0x9f || op == 0xa1 || op == 0xa2 ||
                         op == 0xad || op == 0xae)
                    push(std::max(clamped_a, clamped_b));
                else if (op != 0xa7)
                    push(16);
            } else if (op == 0xaf || op == 0xb0 || op == 0xb1) {
                pop();
                size_t b = pop(), a = pop();
                if (op == 0xaf)
                    push(16);
                else {
                    push(std::clamp<size_t>(std::max(a, b), VM_MIN_NUMERIC_BYTES,
                                            VM_MAX_NUMERIC_BYTES));
                    push(16);
                }
            } else if (op == 0xb2) {
                size_t b = pop(), a = pop();
                const size_t limbs_a = std::max<size_t>(
                    1, (std::min<size_t>(a, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                const size_t limbs_b = std::max<size_t>(
                    1, (std::min<size_t>(b, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                const size_t quad = limbs_a * limbs_b;
                if (quad > 1) operands.push_back((quad - 1) * 16);
                const size_t w = std::clamp<size_t>(
                    std::max(a, b), VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                push(w);
                push(w);
            } else if (op == 0xb5) { // WOTS_PK: sig msg pk_seed adrs_base N(params) -> pk_out
                for (size_t i = 0; i < 5; ++i) pop();
                const auto lit = LiteralValue(previous);
                const auto p = lit ? DecodeWotsPkParams(*lit) : std::nullopt;
                push(p ? p->n : 32);
            } else if (op == 0xb6) { // TWEAK_MERKLE: leaf auth_path pk_seed adrs_base N(params) -> root
                for (size_t i = 0; i < 5; ++i) {
                    const size_t operand = pop();
                    if (i == 3) proof_bound = operand;
                }
                const auto lit = LiteralValue(previous);
                const auto p =
                    lit ? DecodeTweakMerkleParams(*lit) : std::nullopt;
                push(p ? p->n : 32);
            } else if (op == 0x84 || (op >= 0xb7 && op <= 0xba) ||
                       (op >= 0xbe && op <= 0xc2) || op == 0xc7 || op == 0xce ||
                       op == 0xcf || op == 0xd2 || op == 0xd7 || op == 0xd9 ||
                       op == 0xe2 || op == 0xe4 || op == 0xee || op == 0xef ||
                       op == 0xf2) {
                size_t arity = 1;
                if (op == 0xbf || op == 0xd9 || op == 0xe4) arity = 2;
                if (op == 0xc0) arity = 3;
                if (op == 0xc1 || op == 0xc7) arity = 4;
                if (op == 0xce || op == 0xcf || op == 0xf2) arity = 0;
                for (size_t i = 0; i < arity; ++i) {
                    const size_t operand = pop();
                    if ((op == 0xc0 || op == 0xc1) && i == 1)
                        proof_bound = operand;
                }
                push(32);
            } else if (op == 0xbb || op == 0xbc) {
                pop();
                pop();
                if (op == 0xbb) push(16);
            } else if (IsCheckDataSig(op)) {
                // CHECKDATASIG pushes its Boolean; CHECKDATASIGVERIFY
                // pushes nothing.
                pop();
                pop();
                pop();
                pop();
                if (op == 0xbd) push(16);
            } else if (IsCheckDataMultisig(op)) {
                const auto counts = DataMultisigCounts(previous);
                if (!counts) return {UnknownSizes(), Worst(op, previous)};
                // N(algorithm), N(n), N(m), n keys, the message, m
                // signatures and the bitfield; then the Boolean of
                // CHECKDATAMULTISIG, nothing for CHECKDATAMULTISIGVERIFY.
                for (Int k = 0; k < counts->first + counts->second + 5; ++k)
                    pop();
                if (op == VM_CHECKDATAMULTISIG) push(16);
            } else if (IsCheckMultisig(op)) {
                const auto counts = MultisigCounts(previous);
                if (!counts) return {UnknownSizes(), Worst(op)};
                // n, m, n keys, m signatures and the bitfield; then the
                // Boolean of CHECKMULTISIG, nothing for CHECKMULTISIGVERIFY.
                for (Int k = 0; k < counts->first + counts->second + 3; ++k)
                    pop();
                if (op == 0xc4) push(16);
            } else if (IsBlsCounted(op)) {
                // N(k), then 2k operands; a 48-byte point or a Boolean out.
                const auto k = LiteralValue(previous);
                const size_t cap = op == 0xf7 ? VM_BLS_MSM_MAX_TERMS
                                              : VM_BLS_PAIRING_MAX_PAIRS;
                if (!k || *k < 1 || *k > Int(cap))
                    return {UnknownSizes(), Worst(op, previous)};
                for (Int j = 0; j < 2 * *k + 1; ++j) pop();
                push(op == 0xf7 ? 48 : 16);
            } else if (op == 0xdd) {
                pop();
                pop();
                push(16);
            } else if (op == 0xeb) { // ENFORCEOUTPUT
                // Exact only for `<template push> <claim push> eb`; the
                // template then fixes how many operands are popped.
                const Instruction *self = &ins;
                std::optional<OutputTemplate> parsed;
                if (previous && previous == self - 1 &&
                    self - code.data() >= 2 && previous->op <= 0x5d) {
                    const Instruction &pushed = *(self - 2);
                    OutputTemplate t;
                    std::string error;
                    if (pushed.op >= 1 && pushed.op <= 0x4c &&
                        ParseOutputTemplate(pushed.data, t, error))
                        parsed = std::move(t);
                }
                if (!parsed) return {UnknownSizes(), Worst(op)};
                pop(); // claim
                pop(); // template
                if (parsed->value_mode == OutputTemplate::VALUE_FROM_STACK)
                    pop();
                for (uint16_t m = parsed->branch_stack_mask; m;
                     m &= uint16_t(m - 1))
                    pop();
                if (parsed->state_mode == OutputTemplate::STATE_STACK) pop();
                if (parsed->output_mode == OutputTemplate::OUTPUT_STACK) pop();
            } else if (op == 0xc3) { // STATEHASH
                const auto k = LiteralValue(previous);
                if (!k || *k < 0 || *k > Int(VM_STATEHASH_MAX_ITEMS))
                    return {UnknownSizes(), Worst(op)};
                pop();
                size_t framing = CompactSizeBytes(uint64_t(*k));
                for (Int i = 0; i < *k; ++i)
                    framing += CompactSizeBytes(pop());
                operands.push_back(framing);
                push(32);
            } else if (op == 0xdf) { // INPUTWITNESSARG
                pop();
                pop();
                pop();
                // Any argument of any witness: the element limit.
                push(limit);
            } else if (op == 0x86) { // READCOIN: j field -> item
                // A literal field just before fixes the item's size; any
                // other field is bounded by the element limit (field 10,
                // the coin's output, and a legacy coin's wire).
                const auto field = LiteralValue(previous);
                pop();
                pop();
                size_t size = limit;
                if (field) {
                    const Int f = *field;
                    if (f == 0 || f == 1 || f == 4 || f == 9 || f == 12)
                        size = 16;
                    else if (f == 2 || f == 3 || (f >= 5 && f <= 8) || f == 11)
                        size = 32;
                }
                push(size);
            } else if (op == 0xec) { // TXTOKENBALANCE
                pop();
                push(16);
                push(16);
            } else if (op == 0xed) { // STATEVERIFY: Hash32 ->
                // Pops the expected root (charged at its slot's bound) and
                // pushes nothing; every other item keeps its bound. It fails
                // unless that root is exactly 32 bytes.
                pop();
            } else if (op == 0xdb || op == 0xdc || op == 0xe6 || op == 0xe7 ||
                       op == 0xf0) {
                const auto literal = LiteralValue(previous);
                if (op != 0xf0) {
                    pop();
                    if (op == 0xdb || op == 0xe6) pop();
                }
                size_t size = limit;
                if (op == 0xf0)
                    size = script_length;
                else {
                    auto found = schedule.field_sizes.find(op);
                    if (found != schedule.field_sizes.end() &&
                        !found->second.empty()) {
                        // Top operand pushed immediately before the read.
                        // Complete outputs use the input/output index; path
                        // reads (db/e6) use the path slot.
                        if (literal && *literal >= 0 &&
                            *literal < Int(found->second.size()))
                            size = found->second[size_t(*literal)];
                        else
                            size = prepared ? prepared->MaxFieldBound(op) :
                                *std::max_element(found->second.begin(), found->second.end());
                    } else if (prepared && prepared->MaxFieldBound(op) > 0) {
                        size_t exact = 0;
                        // Compared before it is narrowed: an index of 2^64
                        // names no output, and is not index 0.
                        if (literal && *literal >= 0 &&
                            *literal <= Int(UINT16_MAX) &&
                            prepared->TryGetFieldSizeAt(op, size_t(*literal),
                                                        exact)) {
                            size = exact;
                        } else {
                            size = prepared->MaxFieldBound(op);
                        }
                    }
                }
                push(size);
            } else if ((op >= 0xc8 && op <= 0xcd) || op == 0xd0 || op == 0xd1 ||
                       op == 0xd3 || op == 0xd4 || op == 0xd5 || op == 0xd6 ||
                       op == 0xd8 || op == 0xda || op == 0xe0 || op == 0xe1 ||
                       op == 0xe3 || op == 0xe5 || op == 0xe8 || op == 0xe9 ||
                       op == 0xea || op == 0xf1 || op == 0xde || op == 0xf5 ||
                       op == 0xf6 || op == 0x85) {
                if (op == 0xd1 || op == 0xd3 || op == 0xd4 || op == 0xd5 ||
                    op == 0xd6 || op == 0xd8 || op == 0xda || op == 0xde ||
                    op == 0xe0 ||
                    op == 0xe1 || op == 0xe3 || op == 0xe5)
                    pop();
                if (op == 0xe8 || op == 0xe9 || op == 0xea) {
                    pop();
                    pop();
                }
                push(16);
            } else
                return {UnknownSizes(), Worst(op)};
        } catch (const std::out_of_range &) {
            return {UnknownSizes(), Worst(op, previous)};
        }
        VmCostUnits charged = CostAdd(
            OpCost(op, operands, results, schedule, true,
                   IsCheckDataSig(op) || IsCheckMultisig(op) ||
                           IsCheckDataMultisig(op) || IsBlsCounted(op)
                       ? PriceSelector(op, previous)
                       : std::nullopt),
            ScanCost(op), schedule);
        if (op == 0xb5) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeWotsPkParams(*lit) : std::nullopt;
            charged =
                CostAdd(charged, WotsPkExtraCost(p, schedule, true), schedule);
        } else if (op == 0xb6) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeTweakMerkleParams(*lit) : std::nullopt;
            const size_t n = p ? p->n : 16;
            const size_t leaf_step = (!p || p->hash_leaf) ? 1 : 0;
            const size_t steps =
                std::min<size_t>(255, proof_bound / n) + leaf_step;
            charged = CostAdd(
                charged,
                CostMul(TweakMerkleStepCost(p, schedule, true), steps,
                        schedule),
                schedule);
        } else if (op == 0xc0 || op == 0xc1) {
            const size_t cap = op == 0xc0 ? 64 : 256;
            charged = CostAdd(
                charged,
                CostMul(MerkleStepCost(LiteralValue(previous)),
                        std::min(cap, proof_bound / 32), schedule),
                schedule);
        } else if (op == 0x7e && schedule.approved_pricing) {
            charged = CostAdd(charged, RollDepthCost(roll_depth), schedule);
        }
        return {std::move(state), charged};
    }
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
    // Record the entry bounds of instruction `i`, merged with earlier visits.
    void ProbeEntry(size_t i, const SizeState &entry) const {
        if (!vm_size_probe) return;
        auto &bounds = vm_size_probe->bounds;
        if (bounds.size() < code.size()) bounds.resize(code.size());
        auto to_vec = [](const SizeStack &s) {
            std::vector<size_t> out(s.size());
            for (size_t k = 0; k < s.size(); ++k) out[k] = s.Get(k);
            return out;
        };
        std::vector<size_t> emain = to_vec(entry.main);
        std::vector<size_t> ealt = to_vec(entry.alt);
        if (!bounds[i]) {
            bounds[i] = VmSizeProbe::Bounds{entry.known, std::move(emain),
                                            std::move(ealt)};
            return;
        }
        auto &prev = *bounds[i];
        if (!prev.known || !entry.known || prev.main.size() != emain.size() ||
            prev.alt.size() != ealt.size()) {
            prev = VmSizeProbe::Bounds{false, {}, {}};
            return;
        }
        for (size_t k = 0; k < prev.main.size(); ++k)
            prev.main[k] = std::max(prev.main[k], emain[k]);
        for (size_t k = 0; k < prev.alt.size(); ++k)
            prev.alt[k] = std::max(prev.alt[k], ealt[k]);
    }
    // A loop body charged in the unknown state makes no claim about sizes.
    void ProbeForget(size_t begin, size_t end) const {
        if (!vm_size_probe) return;
        auto &bounds = vm_size_probe->bounds;
        for (size_t i = begin; i < end && i < bounds.size(); ++i)
            bounds[i] = VmSizeProbe::Bounds{};
    }
#endif
    // Analyze calls itself for each nested branch and loop, and 64 branches must
    // fit the 512 KiB stack of a macOS thread. So the arms' results are on the
    // heap, and what a loop (at most two nest) or a plain opcode needs is in a
    // function of its own.

    // Pops one item from `state` and returns its size bound.
    [[gnu::noinline]] size_t PopSize(SizeState &state) const {
        if (!state.known || state.main.empty()) {
            state = UnknownSizes();
            return limit;
        }
        const size_t bound = state.main.Back();
        state.main.Pop(arena);
        return bound;
    }
    // Joins the states after the two arms of a branch into `out`.
    [[gnu::noinline]] void MergeArms(SizeCharge &out, SizeCharge &left,
                                     const SizeCharge &right) const {
        if (out.state)
            out.state = MergeSizes(std::move(left.state), right.state, arena);
        for (size_t d = 1; d <= 2; ++d)
            out.exits[d] = MergeSizes(
                std::move(out.exits[d]),
                MergeSizes(std::move(left.exits[d]), right.exits[d], arena),
                arena);
    }
    // Prices the loop at `i`, entered in the state `starting`: its share goes to
    // `part` and `worst`, and `out` gets the states after it.
    [[gnu::noinline]] void AnalyzeLoop(size_t i, SizeState &starting,
                                       const Instruction *previous,
                                       const std::vector<SizeHeight> &entries,
                                       SizeCharge &out, VmCostUnits &part,
                                       VmCostUnits &worst) const {
        const auto &ins = code[i];
        const VmOpcode op = ins.op;
        // Keep the numeric minimum even for an empty item in
        // an untaken arm. The approved price includes one KiB
        // unit for the count, as it did with a fixed 16 bytes.
        const size_t count_size =
            starting.known && !starting.main.empty()
                ? std::clamp<size_t>(starting.main.Back(),
                                     VM_MIN_NUMERIC_BYTES,
                                     VM_MAX_NUMERIC_BYTES)
                : VM_MAX_NUMERIC_BYTES;
        SizeState entry = std::move(starting);
        if (entry.known && !entry.main.empty())
            entry.main.Pop(arena);
        else
            entry = UnknownSizes();
        SizeState body_start = entry;
        if (body_start.known) body_start.main.Push(16, arena);
        auto inner_entries = entries;
        inner_entries.push_back(HeightOf(entry));
        auto body = Analyze(i + 1, ins.peer, body_start, inner_entries);
        auto joined = MergeSizes(body.state, body.exits[1], arena);
        SizeState post = UnknownSizes();
        if (joined && SameHeight(*joined, entry)) {
            SizeState widened;
            widened.known = true;
            widened.main = SizeStack::Widen(entry.main, joined->main,
                                            uint32_t(limit), arena);
            widened.alt = SizeStack::Widen(entry.alt, joined->alt,
                                           uint32_t(limit), arena);
            // The walk is a function of its starting state alone, so
            // when no bound grew the second walk is the first.
            SizeCharge second;
            if (SameSizes(widened, entry, arena)) {
                second = std::move(body);
            } else {
                SizeState second_start = widened;
                second_start.main.Push(16, arena);
                second = Analyze(i + 1, ins.peer,
                                 std::move(second_start), inner_entries);
            }
            auto second_joined =
                MergeSizes(second.state, second.exits[1], arena);
            bool stable =
                second_joined && SameHeight(*second_joined, widened);
            if (stable) {
                stable =
                    SizeStack::Leq(second_joined->main, widened.main,
                                   arena) &&
                    SizeStack::Leq(second_joined->alt, widened.alt,
                                   arena);
            }
            if (stable) {
                body = std::move(second);
                post = *MergeSizes(entry, second_joined, arena);
            } else {
                body = std::move(second);
                body.cost = body.worst;
                for (auto &exit_state : body.exits)
                    if (exit_state) exit_state = UnknownSizes();
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
                ProbeForget(i + 1, ins.peer);
#endif
            }
        } else if (!joined) {
            auto merged = MergeSizes(entry, body.exits[1], arena);
            post = merged ? *merged : UnknownSizes();
        } else {
            body.cost = body.worst;
            for (auto &exit_state : body.exits)
                if (exit_state) exit_state = UnknownSizes();
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
            ProbeForget(i + 1, ins.peer);
#endif
        }
        const size_t bound = LoopBound(previous);
        const std::array<size_t, 1> loop_operand{count_size};
        part = OpCost(op, loop_operand, {}, schedule);
        VmCostUnits iter = CostAdd(OpCost(0x6a, {}, {}, schedule),
                                   body.cost, schedule);
        part = CostAdd(part, CostMul(bound, iter, schedule), schedule);
        worst = RawAdd(
            Worst(op),
            RawMul(bound, RawAdd(OpCost(0x6a, {}, {}, schedule, false),
                                 body.worst)));
        if (out.state) out.state = std::move(post);
        for (size_t d = 2; d <= 2; ++d)
            out.exits[d - 1] = MergeSizes(std::move(out.exits[d - 1]),
                                          body.exits[d], arena);
    }
    // The same for an opcode that is not a branch or a loop.
    [[gnu::noinline]] void AnalyzeStep(size_t i, SizeState &starting,
                                       const Instruction *previous,
                                       const std::vector<SizeHeight> &entries,
                                       SizeCharge &out, VmCostUnits &part,
                                       VmCostUnits &worst) const {
        const auto &ins = code[i];
        const VmOpcode op = ins.op;
        if (op == 0x6b || op == 0x6d) {
            // BREAK pops N(depth) and always exits, so nothing
            // after it in this sequence is reachable. COND_BREAK
            // also pops Boolean(cond) beneath the depth and falls
            // through when it is false. Either way the exit state
            // is recorded for every depth the instruction can name.
            const size_t popped = op == 0x6b ? 1 : 2;
            // The depth is charged at the bound of the stack entry
            // it is popped from, and the condition likewise.
            const size_t depth_bound =
                starting.known && !starting.main.empty()
                    ? size_t(starting.main.Back())
                    : limit;
            const size_t cond_bound =
                starting.known && starting.main.size() >= 2
                    ? size_t(starting.main.Get(starting.main.size() - 2))
                    : limit;
            // Pop in place: `starting` becomes the state after.
            if (starting.known && starting.main.size() >= popped) {
                for (size_t k = 0; k < popped; ++k)
                    starting.main.Pop(arena);
            } else {
                starting = UnknownSizes();
            }
            const SizeState &after = starting;
            const auto literal = LiteralValue(previous);
            const bool only_one =
                literal && *literal == 1 && !entries.empty();
            for (size_t depth = 1; depth <= entries.size(); ++depth) {
                if (only_one && depth != 1) continue;
                if (SameHeight(after, entries[entries.size() - depth]))
                    out.exits[depth] = MergeSizes(
                        std::move(out.exits[depth]), after, arena);
                else
                    out.exits[depth] = MergeSizes(
                        std::move(out.exits[depth]), UnknownSizes(),
                        arena);
            }
            if (op == 0x6b) {
                const std::array<size_t, 1> operand{depth_bound};
                part = OpCost(op, operand, {}, schedule);
                out.state = std::nullopt;
            } else {
                const std::array<size_t, 2> operands{depth_bound,
                                                     cond_bound};
                part = OpCost(op, operands, {}, schedule);
            }
        } else if (op == 0x65) {
            const size_t bound =
                starting.known && !starting.main.empty()
                    ? size_t(starting.main.Back())
                    : limit;
            if (starting.known && !starting.main.empty())
                starting.main.Pop(arena);
            else
                starting = UnknownSizes();
            const std::array<size_t, 1> operand{bound};
            part = OpCost(op, operand, {}, schedule);
        } else {
            auto changed = Transfer(ins, std::move(starting), previous);
            part = changed.cost;
            starting = std::move(changed.state);
        }
        worst = Worst(op, previous);
    }
    // Pricing must take time linear in the script, as its charge is: the
    // state is worked on in place and moved, never copied per instruction,
    // and a loop body is walked a second time only when its first walk
    // widened a bound.
    SizeCharge Analyze(size_t begin, size_t end, SizeState state,
                       const std::vector<SizeHeight> &entries) const {
        SizeCharge out;
        out.state = std::move(state);
        const Instruction *previous = nullptr;
        // After a BREAK nothing in this sequence is reachable; the rest is
        // priced from the unknown state and its state is not kept.
        SizeState unreachable;
        for (size_t i = begin; i < end; ++i) {
            const auto &ins = code[i];
            const VmOpcode op = ins.op;
            if (!out.state) unreachable = UnknownSizes();
            SizeState &starting = out.state ? *out.state : unreachable;
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
            ProbeEntry(i, starting);
#endif
            VmCostUnits part = 0, worst = 0;
            if (op == 0x61 || op == 0x62) {
                // Popped in place: `starting` becomes the state of both arms.
                const size_t condition = PopSize(starting);
                const bool has_else = ins.peer != ins.end;
                const std::unique_ptr<SizeCharge> left(new SizeCharge(
                    Analyze(i + 1, ins.peer, starting, entries)));
                std::unique_ptr<SizeCharge> right;
                if (has_else) {
                    right.reset(new SizeCharge(Analyze(
                        ins.peer + 1, ins.end, std::move(starting), entries)));
                } else {
                    right = std::make_unique<SizeCharge>();
                    right->state = std::move(starting);
                }
                const std::array<size_t, 1> condition_bound{condition};
                part = CostAdd(OpCost(op, condition_bound, {}, schedule),
                               OpCost(0x64, {}, {}, schedule), schedule);
                if (has_else)
                    part =
                        CostAdd(part, OpCost(0x63, {}, {}, schedule), schedule);
                part = CostAdd(part, std::max(left->cost, right->cost), schedule);
                worst =
                    RawAdd(Worst(op), OpCost(0x64, {}, {}, schedule, false));
                if (has_else)
                    worst =
                        RawAdd(worst, OpCost(0x63, {}, {}, schedule, false));
                worst = RawAdd(worst, std::max(left->worst, right->worst));
                MergeArms(out, *left, *right);
                i = ins.end;
                previous = nullptr;
            } else if (op == 0x69) {
                AnalyzeLoop(i, starting, previous, entries, out, part, worst);
                i = ins.peer;
                previous = nullptr;
            } else {
                AnalyzeStep(i, starting, previous, entries, out, part, worst);
                previous = &ins;
            }
            out.cost = CostAdd(out.cost, part, schedule);
            out.worst = RawAdd(out.worst, worst);
        }
        return out;
    }

    // Static iteration bound of ENUMERATE. `TXINPUTCOUNT ENUMERATE` and
    // `TXOUTPUTCOUNT ENUMERATE` (the count opcode immediately before, in the
    // same sequence) are bounded by min(256, count), keeping the precision of
    // the retired fused loop headers (I-7). Otherwise a literal bound is
    // used, and failing that the maximum 256.
    size_t LoopBound(const Instruction *previous) const {
        if (previous && previous->op == 0xc9)
            return std::min<size_t>(256, input_count);
        if (previous && previous->op == 0xca)
            return std::min<size_t>(256, output_count);
        const auto lit = LiteralValue(previous);
        return lit && *lit >= 0 && *lit <= 256 ? size_t(*lit) : 256;
    }

public:
    SizePass(const std::vector<Instruction> &code, const VmProfile &vm,
             const VmCostProfile &schedule, size_t script_length,
             uint16_t input_count, uint16_t output_count,
             const PreparedVmTransaction *prepared = nullptr)
        : code(code), schedule(schedule), prepared(prepared), script_length(script_length),
          input_count(input_count), output_count(output_count),
          limit(vm.max_element_bytes), max_stack_items(vm.max_stack_items) {}
    VmCostUnits Charge(const std::vector<VmBytes> &arguments, bool mint) const {
        SizeState initial;
        for (const auto &arg : arguments)
            initial.main.Push(
                uint32_t(std::min<size_t>(arg.size(), UINT32_MAX)), arena);
        if (mint) initial.main.Push(16, arena);
        return Analyze(0, code.size(), std::move(initial), {}).cost;
    }
};
