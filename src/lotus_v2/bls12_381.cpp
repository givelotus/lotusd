// Copyright (c) 2026 The Lotus developers
#include "bls12_381.h"

#include <blst.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <vector>

namespace lotus::v2::bls12_381 {
namespace {

// r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001,
// little-endian.
constexpr std::array<uint8_t, SCALAR_BYTES> GROUP_ORDER_LE{
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe,
    0xff, 0x02, 0xa4, 0xbd, 0x53, 0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8,
    0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73};

bool ScalarBelowOrder(std::span<const uint8_t> s) {
    for (size_t i = SCALAR_BYTES; i > 0; --i)
        if (s[i - 1] != GROUP_ORDER_LE[i - 1])
            return s[i - 1] < GROUP_ORDER_LE[i - 1];
    return false; // equal to r
}

bool AllZero(std::span<const uint8_t> s) {
    return std::all_of(s.begin(), s.end(), [](uint8_t b) { return b == 0; });
}

// blst's decoder already refuses a missing compression flag, any flag or
// coordinate bit set beside the infinity flag, a coordinate >= p and an x
// with no point on the curve. The subgroup check is ours to make.
bool DecodeG1(std::span<const uint8_t> bytes, blst_p1_affine &out) {
    if (bytes.size() != G1_BYTES) return false;
    if (blst_p1_uncompress(&out, bytes.data()) != BLST_SUCCESS) return false;
    return blst_p1_affine_is_inf(&out) || blst_p1_affine_in_g1(&out);
}
bool DecodeG2(std::span<const uint8_t> bytes, blst_p2_affine &out) {
    if (bytes.size() != G2_BYTES) return false;
    if (blst_p2_uncompress(&out, bytes.data()) != BLST_SUCCESS) return false;
    return blst_p2_affine_is_inf(&out) || blst_p2_affine_in_g2(&out);
}

} // namespace

bool IsValidG1(std::span<const uint8_t> bytes) {
    blst_p1_affine p;
    return DecodeG1(bytes, p);
}
bool IsValidG2(std::span<const uint8_t> bytes) {
    blst_p2_affine p;
    return DecodeG2(bytes, p);
}
bool IsValidScalar(std::span<const uint8_t> bytes) {
    return bytes.size() == SCALAR_BYTES && ScalarBelowOrder(bytes);
}

bool G1MultiScalarMul(std::span<const MsmTerm> terms, G1Bytes &result,
                      std::string &error) {
    // Every term is decoded and checked before any arithmetic, so a
    // malformed term anywhere is refused whatever the others hold.
    std::vector<blst_p1_affine> points;
    std::vector<const uint8_t *> scalars;
    points.reserve(terms.size());
    scalars.reserve(terms.size());
    for (const auto &term : terms) {
        blst_p1_affine point;
        if (!DecodeG1(term.point, point)) {
            error = "BLS_G1_MSM point encoding";
            return false;
        }
        if (!IsValidScalar(term.scalar)) {
            error = "BLS_G1_MSM scalar encoding";
            return false;
        }
        // The identity and a zero scalar add nothing. Leaving them out keeps
        // blst's bucket method away from the identity, which it does not
        // need to handle.
        if (blst_p1_affine_is_inf(&point) || AllZero(term.scalar)) continue;
        points.push_back(point);
        scalars.push_back(term.scalar.data());
    }
    blst_p1 sum;
    std::memset(&sum, 0, sizeof(sum)); // the point at infinity
    if (points.size() == 1) {
        blst_p1 p;
        blst_p1_from_affine(&p, &points[0]);
        blst_p1_mult(&sum, &p, scalars[0], 255);
    } else if (points.size() > 1) {
        std::vector<const blst_p1_affine *> point_ptrs;
        point_ptrs.reserve(points.size());
        for (const auto &p : points) point_ptrs.push_back(&p);
        const size_t scratch_bytes =
            blst_p1s_mult_pippenger_scratch_sizeof(points.size());
        std::vector<limb_t> scratch(scratch_bytes / sizeof(limb_t) + 1);
        blst_p1s_mult_pippenger(&sum, point_ptrs.data(), points.size(),
                                scalars.data(), 255, scratch.data());
    }
    blst_p1_compress(result.data(), &sum);
    return true;
}

bool PairingProductIsOne(std::span<const PairingTerm> terms, bool &is_one,
                         std::string &error) {
    std::vector<blst_p1_affine> g1;
    std::vector<blst_p2_affine> g2;
    g1.reserve(terms.size());
    g2.reserve(terms.size());
    for (const auto &term : terms) {
        blst_p1_affine p;
        blst_p2_affine q;
        if (!DecodeG1(term.g1, p)) {
            error = "BLS_PAIRING_CHECK G1 point encoding";
            return false;
        }
        if (!DecodeG2(term.g2, q)) {
            error = "BLS_PAIRING_CHECK G2 point encoding";
            return false;
        }
        // e(O, Q) = e(P, O) = 1.
        if (blst_p1_affine_is_inf(&p) || blst_p2_affine_is_inf(&q)) continue;
        g1.push_back(p);
        g2.push_back(q);
    }
    if (g1.empty()) {
        is_one = true;
        return true;
    }
    std::vector<const blst_p1_affine *> ps;
    std::vector<const blst_p2_affine *> qs;
    for (size_t i = 0; i < g1.size(); ++i) {
        ps.push_back(&g1[i]);
        qs.push_back(&g2[i]);
    }
    blst_fp12 loop, value;
    blst_miller_loop_n(&loop, qs.data(), ps.data(), g1.size());
    blst_final_exp(&value, &loop);
    is_one = blst_fp12_is_one(&value);
    return true;
}

} // namespace lotus::v2::bls12_381
