// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// BIP 363 (SHRINCS) v0.2.0 signature verifier (bitcoin/bips PR #2407 commit
// 0e04c857ad30c1fd26f7875e1981f64cf35f0c91).

#include "shrincs.h"

#include <crypto/sha256.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>

namespace lotus::v2 {
namespace {

constexpr size_t N = 16;

// Stateful parameters (FXMSS + WOTS+C)
constexpr uint8_t FXMSS_HEIGHT = 255;
constexpr uint32_t FXMSS_INDEX_BITS = 32;
constexpr size_t WOTS_C_CHAIN_COUNT = 32;
constexpr size_t WOTS_C_CHAINS_SIZE = WOTS_C_CHAIN_COUNT * N; // 512
constexpr uint32_t WOTS_C_CONSTANT_SUM = 240;

// Stateless parameters (custom-parameter SLH-DSA)
constexpr size_t WOTS_TW_CHAIN_COUNT1 = 32;
constexpr size_t WOTS_TW_CHAIN_COUNT2 = 3;
constexpr size_t WOTS_TW_CHAIN_COUNT =
    WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2; // 35
constexpr size_t WOTS_TW_CHAINS_SIZE = WOTS_TW_CHAIN_COUNT * N; // 560
constexpr size_t SPHX_LAYER_COUNT = 5;
constexpr size_t SPHX_XMSS_HEIGHT = 9;
constexpr size_t SPHX_FORS_HEIGHT = 13;
constexpr size_t SPHX_FORS_COUNT = 10;
constexpr size_t SPHX_XMSS_SIG_SIZE =
    WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT; // 704
constexpr size_t FORS_DIGEST_SIZE = 17;         // ceil(10 * 13 / 8)
constexpr size_t FORS_SIG_SIZE =
    N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1); // 2240
constexpr uint64_t SPHX_TREE_INDEX_MASK = (uint64_t{1} << 36) - 1;
constexpr uint32_t SPHX_LEAF_INDEX_MASK = (uint32_t{1} << 9) - 1;

// ADRS type flags
constexpr uint8_t SL_WOTS_TW_HASH = 0;
constexpr uint8_t SL_WOTS_TW_PK = 1;
constexpr uint8_t SL_XMSS_TREE = 2;
constexpr uint8_t SL_FORS_TREE = 3;
constexpr uint8_t SL_FORS_ROOTS = 4;
constexpr uint8_t SF_WOTS_C_HASH = 16;
constexpr uint8_t SF_WOTS_C_PK = 17;
constexpr uint8_t SF_FXMSS_TREE = 18;
constexpr uint8_t SF_WOTS_C_GRIND = 22;

using Node16 = std::array<uint8_t, N>;
using Adrs22 = std::array<uint8_t, 22>;

inline void WriteBE32(uint8_t *out, uint32_t v) {
    out[0] = uint8_t(v >> 24);
    out[1] = uint8_t(v >> 16);
    out[2] = uint8_t(v >> 8);
    out[3] = uint8_t(v);
}

inline void WriteBE64(uint8_t *out, uint64_t v) {
    out[0] = uint8_t(v >> 56);
    out[1] = uint8_t(v >> 48);
    out[2] = uint8_t(v >> 40);
    out[3] = uint8_t(v >> 32);
    out[4] = uint8_t(v >> 24);
    out[5] = uint8_t(v >> 16);
    out[6] = uint8_t(v >> 8);
    out[7] = uint8_t(v);
}

inline uint64_t ReadBE(const uint8_t *in, size_t len) {
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        v = (v << 8) | uint64_t(in[i]);
    }
    return v;
}

inline Adrs22 PackAdrs(uint8_t height, uint64_t index, uint8_t type,
                       uint32_t w1 = 0, uint32_t w2 = 0, uint32_t w3 = 0) {
    Adrs22 a{};
    a[0] = height;
    WriteBE64(a.data() + 1, index);
    a[9] = type;
    WriteBE32(a.data() + 10, w1);
    WriteBE32(a.data() + 14, w2);
    WriteBE32(a.data() + 18, w3);
    return a;
}

// Pre-absorbed SHA-256 midstate of `pk_seed(16) || 0^48` (one 64-byte block).
inline CSHA256 MakeSeedMidstate(const uint8_t *pk_seed) {
    uint8_t block[64]{};
    std::memcpy(block, pk_seed, N);
    CSHA256 h;
    h.Write(block, sizeof(block));
    return h;
}

inline Node16 TweakedHash(const CSHA256 &midstate, const Adrs22 &adrs,
                          const uint8_t *data, size_t len) {
    CSHA256 h = midstate;
    h.Write(adrs.data(), adrs.size());
    h.Write(data, len);
    uint8_t full[CSHA256::OUTPUT_SIZE];
    h.Finalize(full);
    Node16 out{};
    std::memcpy(out.data(), full, N);
    return out;
}

inline Node16 HashPair(const CSHA256 &midstate, const Adrs22 &adrs,
                       const uint8_t *left, const uint8_t *right) {
    CSHA256 h = midstate;
    h.Write(adrs.data(), adrs.size());
    h.Write(left, N);
    h.Write(right, N);
    uint8_t full[CSHA256::OUTPUT_SIZE];
    h.Finalize(full);
    Node16 out{};
    std::memcpy(out.data(), full, N);
    return out;
}

// H_grind(pk_seed, WotsCGrind(h, i), digest(32), counter(2))
inline Node16 HashGrind(const CSHA256 &midstate, uint8_t leaf_height,
                        uint64_t leaf_index, const uint8_t *digest32,
                        const uint8_t *counter2) {
    uint8_t prefix[10];
    prefix[0] = leaf_height;
    WriteBE64(prefix + 1, leaf_index);
    prefix[9] = SF_WOTS_C_GRIND;
    static constexpr uint8_t zeros8[8]{};

    CSHA256 h = midstate;
    h.Write(prefix, sizeof(prefix));
    h.Write(digest32, 32);
    h.Write(zeros8, sizeof(zeros8));
    h.Write(counter2, 2);
    uint8_t full[CSHA256::OUTPUT_SIZE];
    h.Finalize(full);
    Node16 out{};
    std::memcpy(out.data(), full, N);
    return out;
}

inline void Base2b4(const uint8_t *x, size_t num_bytes, uint8_t *out) {
    for (size_t i = 0; i < num_bytes; ++i) {
        out[2 * i] = uint8_t(x[i] >> 4);
        out[2 * i + 1] = uint8_t(x[i] & 0x0f);
    }
}

// base_2b(message_digest, b=13, out_len=10) for FORS (SPHX_FORS_COUNT=10,
// SPHX_FORS_HEIGHT=13, message_digest is 17 bytes = 136 >= 130 bits).
inline void Base2bFors(const uint8_t *x, std::array<uint32_t, SPHX_FORS_COUNT> &out) {
    size_t j = 0;
    uint32_t bits = 0;
    uint32_t total = 0;
    for (size_t k = 0; k < SPHX_FORS_COUNT; ++k) {
        while (bits < SPHX_FORS_HEIGHT) {
            total = (total << 8) | uint32_t(x[j++]);
            bits += 8;
        }
        bits -= SPHX_FORS_HEIGHT;
        out[k] = total >> bits;
        total &= (uint32_t{1} << bits) - 1;
    }
}

// The fields of a stateful signature whose length, indicator and leaf index
// BIP 363's shrincs_verify accepts; nullopt for any other operand.
struct StatefulFraming {
    uint8_t leaf_height;
    uint32_t leaf_depth;
    uint32_t leaf_index;
    size_t fxmss_offset;
};

std::optional<StatefulFraming>
ParseStateful(std::span<const uint8_t> signature) {
    if (signature.size() < SHRINCS_SF_SIG_MIN_SIZE ||
        signature.size() > SHRINCS_SF_SIG_MAX_SIZE) {
        return std::nullopt;
    }
    const uint8_t leaf_height = signature[0];
    if (leaf_height >= FXMSS_HEIGHT) return std::nullopt;
    const uint32_t leaf_depth = uint32_t(FXMSS_HEIGHT) - uint32_t(leaf_height);
    const size_t leaf_index_size =
        (std::min<uint32_t>(leaf_depth, FXMSS_INDEX_BITS) + 7) / 8;
    const uint32_t leaf_index =
        uint32_t(ReadBE(signature.data() + 17, leaf_index_size));
    // At the index width or deeper every encoded index fits.
    if (leaf_depth < FXMSS_INDEX_BITS &&
        uint64_t(leaf_index) >= (uint64_t{1} << leaf_depth)) {
        return std::nullopt;
    }
    const size_t fxmss_offset = 17 + leaf_index_size;
    if (signature.size() - fxmss_offset !=
        2 + WOTS_C_CHAINS_SIZE + size_t(leaf_depth) * N) {
        return std::nullopt;
    }
    return StatefulFraming{leaf_height, leaf_depth, leaf_index, fxmss_offset};
}

bool VerifyStateful(std::span<const uint8_t> message,
                    std::span<const uint8_t> signature,
                    std::span<const uint8_t> ctx, const uint8_t *pk_seed,
                    const uint8_t *sl_root, const uint8_t *sf_root,
                    size_t &chain_steps) {
    const auto framing = ParseStateful(signature);
    if (!framing) return false;
    const uint8_t leaf_height = framing->leaf_height;
    const uint32_t leaf_depth = framing->leaf_depth;
    const uint32_t leaf_index = framing->leaf_index;
    const size_t fxmss_offset = framing->fxmss_offset;

    const uint8_t *R = signature.data() + 1;
    const uint8_t *fxmss_sig = signature.data() + fxmss_offset;

    // leaf = u8(leaf_height) || be64(leaf_index)
    uint8_t leaf_tag[9];
    leaf_tag[0] = leaf_height;
    WriteBE64(leaf_tag + 1, uint64_t(leaf_index));

    // bound_message = 0x00 || u8(len(ctx)) || ctx || sl_root || message
    const uint8_t ctx_hdr[2] = {0x00, uint8_t(ctx.size())};

    // inner = sha256(R || pk_seed || sf_root || leaf || bound_message)
    uint8_t inner[CSHA256::OUTPUT_SIZE];
    {
        CSHA256 h;
        h.Write(R, N);
        h.Write(pk_seed, N);
        h.Write(sf_root, N);
        h.Write(leaf_tag, sizeof(leaf_tag));
        h.Write(ctx_hdr, sizeof(ctx_hdr));
        if (!ctx.empty()) h.Write(ctx.data(), ctx.size());
        h.Write(sl_root, N);
        if (!message.empty()) h.Write(message.data(), message.size());
        h.Finalize(inner);
    }

    // message_digest = sha256(R || pk_seed || inner || leaf)
    uint8_t message_digest[CSHA256::OUTPUT_SIZE];
    {
        CSHA256 h;
        h.Write(R, N);
        h.Write(pk_seed, N);
        h.Write(inner, sizeof(inner));
        h.Write(leaf_tag, sizeof(leaf_tag));
        h.Finalize(message_digest);
    }

    const CSHA256 midstate = MakeSeedMidstate(pk_seed);

    // WOTS+C constant-sum check
    const Node16 grind =
        HashGrind(midstate, leaf_height, uint64_t(leaf_index), message_digest,
                  fxmss_sig);
    uint8_t indexes[WOTS_C_CHAIN_COUNT];
    Base2b4(grind.data(), N, indexes);
    uint32_t sum = 0;
    for (uint8_t idx : indexes) sum += idx;
    if (sum != WOTS_C_CONSTANT_SUM) {
        return false;
    }

    // WOTS+C chain iteration
    uint8_t wots_pk[WOTS_C_CHAINS_SIZE];
    Adrs22 adrs = PackAdrs(leaf_height, uint64_t(leaf_index), SF_WOTS_C_HASH);
    for (uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        Node16 cur{};
        std::memcpy(cur.data(), fxmss_sig + 2 + i * N, N);
        WriteBE32(adrs.data() + 14, i);
        chain_steps += 15 - indexes[i];
        for (uint32_t j = indexes[i]; j < 15; ++j) {
            WriteBE32(adrs.data() + 18, j);
            cur = TweakedHash(midstate, adrs, cur.data(), N);
        }
        std::memcpy(wots_pk + i * N, cur.data(), N);
    }

    // T_sf(pk_seed, WotsCPk(leaf_height, leaf_index), wots_pk)
    Node16 node = TweakedHash(
        midstate, PackAdrs(leaf_height, uint64_t(leaf_index), SF_WOTS_C_PK),
        wots_pk, sizeof(wots_pk));

    // FXMSS Merkle walk
    const uint8_t *auth = fxmss_sig + 2 + WOTS_C_CHAINS_SIZE;
    for (uint32_t level = 0; level < leaf_depth; ++level) {
        // leaf_index has 32 bits, so every ancestor above level 31 is 0. A
        // shift by the level itself would be undefined from level 64 on.
        const uint64_t ancestor_index =
            level < FXMSS_INDEX_BITS ? uint64_t(leaf_index) >> level : 0;
        const Adrs22 parent = PackAdrs(uint8_t(leaf_height + level + 1),
                                       ancestor_index >> 1, SF_FXMSS_TREE);
        const uint8_t *sibling = auth + size_t(level) * N;
        if ((ancestor_index & 1) == 0) {
            node = HashPair(midstate, parent, node.data(), sibling);
        } else {
            node = HashPair(midstate, parent, sibling, node.data());
        }
    }

    return std::memcmp(node.data(), sf_root, N) == 0;
}

Node16 WotsTwPubkeyFromSig(const CSHA256 &midstate, const uint8_t *sig,
                           const Node16 &message, uint8_t layer,
                           uint64_t tree_address, uint32_t keypair_index,
                           size_t &chain_steps) {
    uint8_t indexes[WOTS_TW_CHAIN_COUNT];
    Base2b4(message.data(), N, indexes);
    uint32_t sum = 0;
    for (size_t i = 0; i < WOTS_TW_CHAIN_COUNT1; ++i) sum += indexes[i];
    const uint32_t checksum = uint32_t(WOTS_TW_CHAIN_COUNT1 * 15) - sum;
    for (size_t i = 0; i < WOTS_TW_CHAIN_COUNT2; ++i) {
        indexes[WOTS_TW_CHAIN_COUNT - 1 - i] =
            uint8_t((checksum >> (4 * i)) & 0x0f);
    }

    uint8_t wots_pk[WOTS_TW_CHAINS_SIZE];
    Adrs22 adrs =
        PackAdrs(layer, tree_address, SL_WOTS_TW_HASH, keypair_index);
    for (uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        Node16 cur{};
        std::memcpy(cur.data(), sig + i * N, N);
        WriteBE32(adrs.data() + 14, i);
        chain_steps += 15 - indexes[i];
        for (uint32_t j = indexes[i]; j < 15; ++j) {
            WriteBE32(adrs.data() + 18, j);
            cur = TweakedHash(midstate, adrs, cur.data(), N);
        }
        std::memcpy(wots_pk + i * N, cur.data(), N);
    }

    return TweakedHash(
        midstate, PackAdrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index),
        wots_pk, sizeof(wots_pk));
}

Node16 XmssPubkeyFromSig(const CSHA256 &midstate, uint32_t keypair_index,
                         const uint8_t *sig, const Node16 &message,
                         uint8_t layer, uint64_t tree_address,
                         size_t &chain_steps) {
    Node16 node = WotsTwPubkeyFromSig(midstate, sig, message, layer,
                                      tree_address, keypair_index, chain_steps);
    const uint8_t *auth = sig + WOTS_TW_CHAINS_SIZE;
    for (uint32_t k = 0; k < SPHX_XMSS_HEIGHT; ++k) {
        const Adrs22 parent = PackAdrs(layer, tree_address, SL_XMSS_TREE, 0,
                                       k + 1, keypair_index >> (k + 1));
        const uint8_t *sibling = auth + size_t(k) * N;
        if (((keypair_index >> k) & 1) == 1) {
            node = HashPair(midstate, parent, sibling, node.data());
        } else {
            node = HashPair(midstate, parent, node.data(), sibling);
        }
    }
    return node;
}

Node16 ForsPubkeyFromSig(const CSHA256 &midstate, const uint8_t *sig,
                         const uint8_t *fors_digest, uint8_t layer,
                         uint64_t tree_address, uint32_t keypair_index) {
    std::array<uint32_t, SPHX_FORS_COUNT> index_set{};
    Base2bFors(fors_digest, index_set);

    uint8_t roots[SPHX_FORS_COUNT * N];
    constexpr size_t tree_sig_stride = N * (SPHX_FORS_HEIGHT + 1);
    for (uint32_t i = 0; i < SPHX_FORS_COUNT; ++i) {
        const uint8_t *tree_sig = sig + size_t(i) * tree_sig_stride;
        const uint32_t tree_index =
            (i << SPHX_FORS_HEIGHT) + index_set[i];
        Adrs22 adrs = PackAdrs(layer, tree_address, SL_FORS_TREE,
                               keypair_index, 0, tree_index);
        Node16 node = TweakedHash(midstate, adrs, tree_sig, N);
        for (uint32_t j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            WriteBE32(adrs.data() + 14, j + 1);
            WriteBE32(adrs.data() + 18, tree_index >> (j + 1));
            const uint8_t *sibling = tree_sig + size_t(j + 1) * N;
            if (((tree_index >> j) & 1) == 1) {
                node = HashPair(midstate, adrs, sibling, node.data());
            } else {
                node = HashPair(midstate, adrs, node.data(), sibling);
            }
        }
        std::memcpy(roots + size_t(i) * N, node.data(), N);
    }

    return TweakedHash(
        midstate, PackAdrs(layer, tree_address, SL_FORS_ROOTS, keypair_index),
        roots, sizeof(roots));
}

bool VerifyStateless(std::span<const uint8_t> message,
                     std::span<const uint8_t> signature,
                     std::span<const uint8_t> ctx, const uint8_t *pk_seed,
                     const uint8_t *sl_root, const uint8_t *sf_root,
                     size_t &chain_steps) {
    if (signature.size() != SHRINCS_SL_SIG_SIZE) {
        return false;
    }

    const uint8_t *R = signature.data() + 1;
    const uint8_t *fors_sig = R + N;
    const uint8_t *ht_sig = fors_sig + FORS_SIG_SIZE;

    // contextualized_msg = 0x00 || u8(len(ctx)) || ctx || sf_root || message
    const uint8_t ctx_hdr[2] = {0x00, uint8_t(ctx.size())};
    static constexpr uint8_t zeros4[4]{};

    uint8_t inner[CSHA256::OUTPUT_SIZE];
    {
        CSHA256 h;
        h.Write(R, N);
        h.Write(pk_seed, N);
        h.Write(sl_root, N);
        h.Write(ctx_hdr, sizeof(ctx_hdr));
        if (!ctx.empty()) h.Write(ctx.data(), ctx.size());
        h.Write(sf_root, N);
        if (!message.empty()) h.Write(message.data(), message.size());
        h.Finalize(inner);
    }

    uint8_t digest[CSHA256::OUTPUT_SIZE];
    {
        CSHA256 h;
        h.Write(R, N);
        h.Write(pk_seed, N);
        h.Write(inner, sizeof(inner));
        h.Write(zeros4, sizeof(zeros4));
        h.Finalize(digest);
    }

    const uint8_t *fors_digest = digest;
    uint64_t tree_index = ReadBE(digest + FORS_DIGEST_SIZE, 5) & SPHX_TREE_INDEX_MASK;
    uint32_t leaf_index = uint32_t(ReadBE(digest + FORS_DIGEST_SIZE + 5, 2)) & SPHX_LEAF_INDEX_MASK;

    const CSHA256 midstate = MakeSeedMidstate(pk_seed);

    Node16 cur =
        ForsPubkeyFromSig(midstate, fors_sig, fors_digest, 0, tree_index, leaf_index);

    for (uint8_t j = 0; j < SPHX_LAYER_COUNT; ++j) {
        const uint8_t *layer_sig = ht_sig + size_t(j) * SPHX_XMSS_SIG_SIZE;
        cur = XmssPubkeyFromSig(midstate, leaf_index, layer_sig, cur, j,
                                tree_index, chain_steps);
        leaf_index = uint32_t(tree_index & SPHX_LEAF_INDEX_MASK);
        tree_index >>= SPHX_XMSS_HEIGHT;
    }

    return std::memcmp(cur.data(), sl_root, N) == 0;
}

bool VerifyShrincsSignatureImpl(std::span<const uint8_t> message,
                                std::span<const uint8_t> signature,
                                std::span<const uint8_t> ctx,
                                std::span<const uint8_t> pubkey, uint8_t mode,
                                size_t &chain_steps) {
    if (mode > SHRINCS_MODE_STATELESS || pubkey.size() != SHRINCS_PUBKEY_SIZE ||
        ctx.size() > SHRINCS_CTX_MAX_SIZE || signature.empty()) {
        return false;
    }
    const uint8_t *pk_seed = pubkey.data();
    const uint8_t *sl_root = pubkey.data() + N;
    const uint8_t *sf_root = pubkey.data() + 2 * N;

    const uint8_t indicator = signature[0];
    if (indicator == FXMSS_HEIGHT) {
        if (mode == SHRINCS_MODE_STATEFUL) return false;
        return VerifyStateless(message, signature, ctx, pk_seed, sl_root,
                               sf_root, chain_steps);
    }
    if (mode == SHRINCS_MODE_STATELESS) return false;
    return VerifyStateful(message, signature, ctx, pk_seed, sl_root, sf_root,
                          chain_steps);
}

} // namespace

bool CheckShrincsSignatureFraming(std::span<const uint8_t> signature,
                                  uint8_t mode) {
    if (mode > SHRINCS_MODE_STATELESS || signature.empty()) {
        return false;
    }
    if (signature[0] == FXMSS_HEIGHT) {
        return mode != SHRINCS_MODE_STATEFUL &&
               signature.size() == SHRINCS_SL_SIG_SIZE;
    }
    return mode != SHRINCS_MODE_STATELESS && ParseStateful(signature).has_value();
}

bool VerifyShrincsSignature(std::span<const uint8_t> message,
                            std::span<const uint8_t> signature,
                            std::span<const uint8_t> ctx,
                            std::span<const uint8_t> pubkey, uint8_t mode,
                            size_t *chain_steps) {
    size_t steps = 0;
    const bool verified =
        VerifyShrincsSignatureImpl(message, signature, ctx, pubkey, mode, steps);
    if (chain_steps) *chain_steps = steps;
    return verified;
}

} // namespace lotus::v2
