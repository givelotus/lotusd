// Copyright (c) 2015-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/merkle.h>
#include <hash.h>

#include <algorithm>
#include <cassert>

uint256 ComputeMerkleRoot(std::vector<uint256> hashes, size_t &num_layers) {
    if (hashes.size() == 0) {
        num_layers = 0;
        return uint256();
    }
    num_layers = 1;
    while (hashes.size() > 1) {
        num_layers++;
        if (hashes.size() & 1) {
            hashes.push_back(uint256());
        }
        SHA256D64(hashes[0].begin(), hashes[0].begin(), hashes.size() / 2);
        hashes.resize(hashes.size() / 2);
    }
    return hashes[0];
}

uint256 BlockMerkleLeaf(const CTransaction &tx) {
    HashWriter leaf_hash{};
    leaf_hash << tx.GetHash();
    leaf_hash << tx.GetId();
    return leaf_hash.GetHash();
}

uint256 BlockMerkleRoot(const CBlock &block) {
    std::vector<uint256> leaves;
    leaves.resize(block.vtx.size());
    size_t num_layers;
    for (size_t i = 0; i < block.vtx.size(); i++) {
        leaves[i] = BlockMerkleLeaf(*block.vtx[i]);
    }
    return ComputeMerkleRoot(std::move(leaves), num_layers);
}

uint256 TxInputsMerkleRoot(Span<const CTxIn> vin, size_t &num_layers) {
    std::vector<uint256> leaves;
    leaves.resize(vin.size());
    for (size_t i = 0; i < vin.size(); i++) {
        HashWriter leaf_hash{};
        leaf_hash << vin[i].prevout;
        leaf_hash << vin[i].nSequence;
        leaves[i] = leaf_hash.GetHash();
    }
    return ComputeMerkleRoot(std::move(leaves), num_layers);
}

uint256 TxOutputsMerkleRoot(Span<const CTxOut> vout, size_t &num_layers) {
    std::vector<uint256> leaves;
    leaves.resize(vout.size());
    for (size_t i = 0; i < vout.size(); i++) {
        leaves[i] = SerializeHash(vout[i]);
    }
    return ComputeMerkleRoot(std::move(leaves), num_layers);
}

uint256 ComputeMerkleRootChunked(size_t n,
                                 const std::function<uint256(size_t)> &leaf,
                                 bool *mutated, size_t chunk_leaves,
                                 const MerkleTaskRunner &run) {
    assert(chunk_leaves > 0 && (chunk_leaves & (chunk_leaves - 1)) == 0);
    // Padding an odd level with a null hash leaves no duplicated subtree to
    // detect.
    if (mutated) {
        *mutated = false;
    }
    size_t num_layers;
    const size_t n_chunks{(n + chunk_leaves - 1) / chunk_leaves};
    if (n_chunks <= 1) {
        std::vector<uint256> hashes;
        hashes.reserve((n + 1) & ~size_t{1});
        for (size_t i = 0; i < n; ++i) {
            hashes.push_back(leaf(i));
        }
        return ComputeMerkleRoot(std::move(hashes), num_layers);
    }
    std::vector<uint256> roots(n_chunks);
    run(n_chunks, [&](size_t c) {
        const size_t begin{c * chunk_leaves};
        const size_t end{std::min(n, begin + chunk_leaves)};
        std::vector<uint256> hashes;
        hashes.reserve(((end - begin) + 1) & ~size_t{1});
        for (size_t i = begin; i < end; ++i) {
            hashes.push_back(leaf(i));
        }
        size_t chunk_layers;
        uint256 root{ComputeMerkleRoot(std::move(hashes), chunk_layers)};
        // Only the last chunk can be partial. ComputeMerkleRoot stops once
        // its level has one node, after ceil(log2(size)) levels. Every
        // earlier chunk is full, so in the whole tree each remaining level
        // below the chunk's height has an odd number of nodes and this node
        // is paired with a null hash.
        size_t levels_done{0};
        while ((size_t{1} << levels_done) < end - begin) {
            ++levels_done;
        }
        size_t chunk_height{0};
        while ((size_t{1} << chunk_height) < chunk_leaves) {
            ++chunk_height;
        }
        for (size_t l = levels_done; l < chunk_height; ++l) {
            uint256 pair[2]{root, uint256()};
            SHA256D64(root.begin(), pair[0].begin(), 1);
        }
        roots[c] = root;
    });
    return ComputeMerkleRoot(std::move(roots), num_layers);
}

uint256 BlockMerkleRootParallel(const CBlock &block, bool *mutated,
                                size_t n_tasks, const MerkleTaskRunner &run) {
    const size_t n{block.vtx.size()};
    // The smallest power of two giving at most n_tasks subtrees.
    size_t chunk{1};
    while (chunk * std::max<size_t>(n_tasks, 1) < n) {
        chunk <<= 1;
    }
    return ComputeMerkleRootChunked(
        n, [&](size_t i) -> uint256 { return BlockMerkleLeaf(*block.vtx[i]); },
        mutated, chunk, run);
}
