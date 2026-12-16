// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// The VM's wide arithmetic against an independent big-number library
// (OpenSSL BIGNUM), in process, on operands of 16 to 1,024 bytes drawn from
// patterns that stress carries, borrows and the quotient-digit correction of
// long division: limbs of all ones, all zeros, a lone top bit, and values one
// away from a power of two. Each case runs the opcode on witness arguments
// and compares the result bytes; a case the oracle says must fail is run as
// `op DROP.. TRUE`, so an opcode that accepts it shows as a success.
//
// Review tool, not part of the default test run. Exits nonzero on the first
// disagreement and prints the operands.
#include "vm.h"

#include <openssl/bn.h>

#include <span.h>

#include <cstdio>
#include <cstdlib>
#include <optional>
#include <random>
#include <string>
#include <vector>

void GetStrongRandBytes(Span<uint8_t> bytes) noexcept {
    std::fill(bytes.begin(), bytes.end(), uint8_t{0x5c});
}

using namespace lotus::v2;

namespace {
constexpr VmProfile PROFILE{10000, 65535, 8192, 1000, 1000, 65536, 64, 100000000};
std::mt19937_64 rng(0x4c6f747573ULL);
BN_CTX *ctx = BN_CTX_new();
size_t checked = 0;

struct Num {
    BIGNUM *n;
    Num() : n(BN_new()) {}
    Num(const Num &o) : n(BN_dup(o.n)) {}
    Num &operator=(const Num &o) {
        BN_copy(n, o.n);
        return *this;
    }
    ~Num() { BN_free(n); }
};

// Two's-complement little-endian bytes to a signed value.
Num FromSigned(const VmBytes &bytes) {
    Num out;
    if (bytes.empty()) {
        BN_zero(out.n);
        return out;
    }
    BN_lebin2bn(bytes.data(), int(bytes.size()), out.n);
    if (bytes.back() & 0x80) {
        Num modulus;
        BN_one(modulus.n);
        BN_lshift(modulus.n, modulus.n, int(8 * bytes.size()));
        BN_sub(out.n, out.n, modulus.n);
    }
    return out;
}
Num FromUnsigned(const VmBytes &bytes) {
    Num out;
    BN_zero(out.n);
    if (!bytes.empty()) BN_lebin2bn(bytes.data(), int(bytes.size()), out.n);
    return out;
}
// A signed value in exactly `width` bytes, or nothing when it does not fit.
std::optional<VmBytes> ToSigned(const Num &value, size_t width) {
    Num limit;
    BN_one(limit.n);
    if (width == 0) {
        if (BN_is_zero(value.n)) return VmBytes{};
        return std::nullopt;
    }
    BN_lshift(limit.n, limit.n, int(8 * width - 1)); // 2^(8w-1)
    Num neg_limit(limit);
    BN_set_negative(neg_limit.n, 1);
    if (BN_cmp(value.n, limit.n) >= 0 || BN_cmp(value.n, neg_limit.n) < 0)
        return std::nullopt;
    Num encoded(value);
    if (BN_is_negative(value.n)) {
        Num modulus;
        BN_one(modulus.n);
        BN_lshift(modulus.n, modulus.n, int(8 * width));
        BN_add(encoded.n, encoded.n, modulus.n);
    }
    VmBytes out(width);
    BN_bn2lebinpad(encoded.n, out.data(), int(width));
    return out;
}
VmBytes ToUnsigned(const Num &value, size_t width) {
    VmBytes out(width);
    BN_bn2lebinpad(value.n, out.data(), int(width));
    return out;
}
size_t MinimalSignedWidth(const Num &value) {
    for (size_t width = 1;; ++width)
        if (ToSigned(value, width)) return width;
}

VmBytes Operand(size_t width) {
    VmBytes out(width);
    // BIN2NUM is also given an empty operand; it has no byte to set.
    if (width == 0) return out;
    switch (rng() % 9) {
    case 0:
        break; // zero
    case 1:
        std::fill(out.begin(), out.end(), 0xff); // minus one
        break;
    case 2:
        out.back() = 0x80; // the minimum
        break;
    case 3:
        std::fill(out.begin(), out.end(), 0xff); // the maximum
        out.back() = 0x7f;
        break;
    case 4: { // limbs that are all ones, all zeros or a lone top bit
        for (size_t i = 0; i < width; i += 8) {
            const uint64_t pick = rng() % 4;
            for (size_t j = i; j < std::min(width, i + 8); ++j)
                out[j] = pick == 0 ? 0xff : pick == 1 ? 0x00 : 0;
            if (pick == 2 && i + 7 < width) out[i + 7] = 0x80;
            if (pick == 3) out[i] = 1;
        }
        break;
    }
    case 5: { // a small value
        const uint64_t v = rng() % 1000;
        for (size_t i = 0; i < 8 && i < width; ++i) out[i] = uint8_t(v >> (8 * i));
        if (rng() & 1) {
            // negate
            unsigned carry = 1;
            for (auto &b : out) {
                const unsigned x = unsigned(uint8_t(~b)) + carry;
                b = uint8_t(x);
                carry = x >> 8;
            }
        }
        break;
    }
    case 6: { // only the low part is set
        const size_t live = 1 + rng() % width;
        for (size_t i = 0; i < live; ++i) out[i] = uint8_t(rng());
        break;
    }
    default:
        for (auto &b : out) b = uint8_t(rng());
    }
    return out;
}
size_t Width() {
    static const size_t edges[] = {16, 17, 23, 24, 25, 31, 32, 33, 40, 48,
                                   64, 127, 128, 129, 256, 511, 512, 513,
                                   1016, 1023, 1024};
    if (rng() % 3 == 0) return 16 + rng() % (1024 - 16 + 1);
    return edges[rng() % (sizeof(edges) / sizeof(edges[0]))];
}

std::string Hex(const VmBytes &bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out.empty() ? "-" : out;
}
void PushData(VmBytes &script, const VmBytes &data) {
    if (data.empty() || data.size() > 75) {
        script.push_back(0x4c);
        if (data.size() < 253) {
            script.push_back(uint8_t(data.size()));
        } else {
            script.push_back(253);
            script.push_back(uint8_t(data.size()));
            script.push_back(uint8_t(data.size() >> 8));
        }
    } else {
        script.push_back(uint8_t(data.size()));
    }
    script.insert(script.end(), data.begin(), data.end());
}

// `expected` lists the results from the bottom of the stack up; nothing
// means the opcode must reject.
void Check(uint8_t op, const std::vector<VmBytes> &args,
           const std::optional<std::vector<VmBytes>> &expected,
           size_t results_when_invalid = 1) {
    VmBytes script{op};
    if (expected) {
        for (size_t i = expected->size(); i-- > 0;) {
            PushData(script, (*expected)[i]);
            script.push_back(0x92); // EQUALVERIFY
        }
    } else {
        script.insert(script.end(), results_when_invalid, 0x79);
    }
    script.push_back(0x4e);
    const VmResult result = EvaluateVm(script, args, PROFILE);
    const bool ok = result.status == VmStatus::Success;
    ++checked;
    if (ok == bool(expected)) return;
    std::printf("DISAGREE op %02x: VM %s (%s), oracle expects %s\n", op,
                ok ? "accepts" : "rejects", result.error.c_str(),
                expected ? "these results" : "rejection");
    for (const auto &arg : args) std::printf("  arg %s\n", Hex(arg).c_str());
    if (expected)
        for (const auto &e : *expected) std::printf("  expect %s\n", Hex(e).c_str());
    std::exit(1);
}
std::optional<std::vector<VmBytes>> One(std::optional<VmBytes> value) {
    if (!value) return std::nullopt;
    return std::vector<VmBytes>{*value};
}
VmBytes Bool(bool b) {
    VmBytes out(16);
    out[0] = b;
    return out;
}
} // namespace

int main(int argc, char **argv) {
    const size_t rounds = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 20000;
    for (size_t round = 0; round < rounds; ++round) {
        const VmBytes raw_a = Operand(Width());
        const VmBytes raw_b = rng() % 4 ? Operand(Width()) : Operand(raw_a.size());
        const Num a = FromSigned(raw_a), b = FromSigned(raw_b);
        const size_t width = std::max(raw_a.size(), raw_b.size());
        Num r, q;

        // Unary: 1ADD 1SUB NEGATE ABS, results keep the operand's width.
        Num one;
        BN_one(one.n);
        BN_add(r.n, a.n, one.n);
        Check(0x98, {raw_a}, One(ToSigned(r, raw_a.size())));
        BN_sub(r.n, a.n, one.n);
        Check(0x99, {raw_a}, One(ToSigned(r, raw_a.size())));
        r = a;
        BN_set_negative(r.n, !BN_is_negative(a.n) && !BN_is_zero(a.n));
        Check(0x9a, {raw_a}, One(ToSigned(r, raw_a.size())));
        r = a;
        BN_set_negative(r.n, 0);
        Check(0x9b, {raw_a}, One(ToSigned(r, raw_a.size())));
        Check(0x9d, {raw_a}, One(Bool(!BN_is_zero(a.n))));

        // ADD SUB at the wider operand's width.
        BN_add(r.n, a.n, b.n);
        Check(0x9e, {raw_a, raw_b}, One(ToSigned(r, width)));
        BN_sub(r.n, a.n, b.n);
        Check(0x9f, {raw_a, raw_b}, One(ToSigned(r, width)));

        // MUL: as wide as the product needs, at least the wider operand,
        // at most 2,048 bytes.
        BN_mul(r.n, a.n, b.n, ctx);
        {
            const size_t out = std::max(width, MinimalSignedWidth(r));
            Check(0xa0, {raw_a, raw_b},
                  out > 2048 ? std::nullopt : One(ToSigned(r, out)));
        }

        // DIV MOD truncate toward zero; the remainder takes the dividend's
        // sign; both reject a zero divisor and a quotient that does not fit.
        if (BN_is_zero(b.n)) {
            Check(0xa1, {raw_a, raw_b}, std::nullopt);
            Check(0xa2, {raw_a, raw_b}, std::nullopt);
        } else {
            BN_div(q.n, r.n, a.n, b.n, ctx);
            const bool fits = bool(ToSigned(q, width));
            Check(0xa1, {raw_a, raw_b},
                  fits ? One(ToSigned(q, width)) : std::nullopt);
            Check(0xa2, {raw_a, raw_b},
                  fits ? One(ToSigned(r, width)) : std::nullopt);
        }

        // Comparisons.
        const int cmp = BN_cmp(a.n, b.n);
        Check(0xa6, {raw_a, raw_b}, One(Bool(cmp == 0)));
        Check(0xa8, {raw_a, raw_b}, One(Bool(cmp != 0)));
        Check(0xa9, {raw_a, raw_b}, One(Bool(cmp < 0)));
        Check(0xaa, {raw_a, raw_b}, One(Bool(cmp > 0)));
        Check(0xab, {raw_a, raw_b}, One(Bool(cmp <= 0)));
        Check(0xac, {raw_a, raw_b}, One(Bool(cmp >= 0)));
        Check(0xad, {raw_a, raw_b}, One(ToSigned(cmp <= 0 ? a : b, width)));
        Check(0xae, {raw_a, raw_b}, One(ToSigned(cmp >= 0 ? a : b, width)));

        // MULPOW2: a * 2^k, or the magnitude shifted right for negative k
        // with the sign kept, in the width of a.
        {
            const int64_t span = int64_t(8 * raw_a.size());
            const int64_t k =
                int64_t(rng() % uint64_t(2 * span + 9)) - span - 4;
            VmBytes raw_k(16);
            const __int128_t wide_k = k;
            for (int i = 0; i < 16; ++i)
                raw_k[i] = uint8_t(__uint128_t(wide_k) >> (8 * i));
            std::optional<VmBytes> expect;
            if (k >= span) {
                expect = BN_is_zero(a.n) ? std::optional<VmBytes>(VmBytes(raw_a.size()))
                                         : std::nullopt;
            } else if (k >= 0) {
                BN_lshift(r.n, a.n, int(k));
                expect = ToSigned(r, raw_a.size());
            } else if (k > -span) {
                Num mag(a);
                BN_set_negative(mag.n, 0);
                BN_rshift(r.n, mag.n, int(-k));
                if (!BN_is_zero(r.n)) BN_set_negative(r.n, BN_is_negative(a.n));
                expect = ToSigned(r, raw_a.size());
            } else {
                expect = VmBytes(raw_a.size());
            }
            Check(0xa3, {raw_a, raw_k}, One(expect));
        }

        // SQRT: floor of the root of a nonnegative value, in a's width.
        if (BN_is_negative(a.n)) {
            Check(0xb4, {raw_a}, std::nullopt);
        } else {
            // Newton from above with the library's own arithmetic.
            Num x(a), y;
            if (!BN_is_zero(a.n)) {
                BN_one(x.n);
                BN_lshift(x.n, x.n, (BN_num_bits(a.n) + 1) / 2);
                for (;;) {
                    BN_div(y.n, nullptr, a.n, x.n, ctx);
                    BN_add(y.n, y.n, x.n);
                    BN_rshift1(y.n, y.n);
                    if (BN_cmp(y.n, x.n) >= 0) break;
                    x = y;
                }
            }
            // Confirm x^2 <= a < (x+1)^2 before trusting it.
            Num sq, next;
            BN_sqr(sq.n, x.n, ctx);
            BN_add(next.n, x.n, one.n);
            BN_sqr(next.n, next.n, ctx);
            if (BN_cmp(sq.n, a.n) > 0 || BN_cmp(next.n, a.n) <= 0) {
                std::printf("oracle root wrong\n");
                return 2;
            }
            Check(0xb4, {raw_a}, One(ToSigned(x, raw_a.size())));
        }

        // LOG: floor(log2(a) * 2^64) by the squaring recurrence.
        if (BN_is_negative(a.n) || BN_is_zero(a.n)) {
            Check(0xb3, {raw_a}, std::nullopt);
        } else {
            const int e = BN_num_bits(a.n) - 1;
            const int k = std::max(127, e);
            Num z, t, top;
            BN_lshift(z.n, a.n, k - e);
            BN_one(top.n);
            BN_lshift(top.n, top.n, k + 1);
            Num result;
            BN_set_word(result.n, static_cast<BN_ULONG>(e));
            for (int i = 0; i < 64; ++i) {
                BN_sqr(t.n, z.n, ctx);
                BN_rshift(t.n, t.n, k);
                const bool bit = BN_cmp(t.n, top.n) >= 0;
                if (bit) BN_rshift1(t.n, t.n);
                z = t;
                BN_lshift1(result.n, result.n);
                if (bit) BN_add(result.n, result.n, one.n);
            }
            Check(0xb3, {raw_a}, One(ToSigned(result, 16)));
        }

        // Unsigned limb operations: ADDCARRY SUBCARRY MUL128_WIDE.
        {
            const Num ua = FromUnsigned(raw_a), ub = FromUnsigned(raw_b);
            const bool carry_in = rng() & 1;
            Num modulus;
            BN_one(modulus.n);
            BN_lshift(modulus.n, modulus.n, int(8 * width));
            BN_add(r.n, ua.n, ub.n);
            if (carry_in) BN_add(r.n, r.n, one.n);
            bool carry = BN_cmp(r.n, modulus.n) >= 0;
            if (carry) BN_sub(r.n, r.n, modulus.n);
            Check(0xb0, {raw_a, raw_b, Bool(carry_in)},
                  std::vector<VmBytes>{ToUnsigned(r, width), Bool(carry)}, 2);
            BN_sub(r.n, ua.n, ub.n);
            if (carry_in) BN_sub(r.n, r.n, one.n);
            carry = BN_is_negative(r.n);
            if (carry) BN_add(r.n, r.n, modulus.n);
            Check(0xb1, {raw_a, raw_b, Bool(carry_in)},
                  std::vector<VmBytes>{ToUnsigned(r, width), Bool(carry)}, 2);
            BN_mul(r.n, ua.n, ub.n, ctx);
            Num low, high;
            BN_div(high.n, low.n, r.n, modulus.n, ctx);
            Check(0xb2, {raw_a, raw_b},
                  std::vector<VmBytes>{ToUnsigned(high, width),
                                       ToUnsigned(low, width)},
                  2);
        }

        // BIN2NUM: the shortest encoding, never under 16 bytes.
        {
            const VmBytes raw = Operand(rng() % 1025);
            const Num v = FromSigned(raw);
            const size_t out = std::max<size_t>(16, MinimalSignedWidth(v));
            Check(0x8b, {raw}, One(ToSigned(v, out)));
        }
        // NUM2BIN: a in exactly `w` bytes.
        {
            const size_t w = rng() % 3 ? rng() % 1100 : rng() % 8193;
            VmBytes raw_w(16);
            raw_w[0] = uint8_t(w);
            raw_w[1] = uint8_t(w >> 8);
            Check(0x8a, {raw_a, raw_w}, One(ToSigned(a, w)));
        }

        // Modular arithmetic: MULMOD (0x83), MODEXP (0xf9), MODINV (0xfa).
        {
            static constexpr size_t mod_widths[] = {16, 32, 48, 64, 128, 256};
            const size_t m_width =
                mod_widths[rng() % (sizeof(mod_widths) / sizeof(mod_widths[0]))];
            VmBytes raw_m = Operand(m_width);
            if (rng() % 3 != 0) {
                raw_m.back() &= 0x7f; // bias toward positive moduli
            }
            const Num m = FromSigned(raw_m);
            const bool m_positive = !BN_is_negative(m.n) && !BN_is_zero(m.n);

            // MULMOD: a b m -> (a * b) mod m in [0, m), encoded in m_width bytes.
            if (!m_positive) {
                Check(0x83, {raw_a, raw_b, raw_m}, std::nullopt);
            } else {
                Num prod, rem;
                BN_mul(prod.n, a.n, b.n, ctx);
                BN_nnmod(rem.n, prod.n, m.n, ctx);
                Check(0x83, {raw_a, raw_b, raw_m}, One(ToSigned(rem, m_width)));
            }

            // MODEXP: base m e -> (base ^ e) mod m in [0, m).
            const size_t e_width =
                (rng() % 4 == 0) ? 16 : (16 + (rng() % 4) * 16);
            VmBytes raw_e = Operand(e_width);
            if (rng() % 3 != 0) {
                raw_e.back() &= 0x7f; // bias toward non-negative exponents
            }
            const Num e = FromSigned(raw_e);
            if (!m_positive || BN_is_negative(e.n)) {
                Check(0xf9, {raw_a, raw_m, raw_e}, std::nullopt);
            } else {
                Num base, res;
                BN_nnmod(base.n, a.n, m.n, ctx);
                if (BN_is_one(m.n)) {
                    BN_zero(res.n);
                } else {
                    BN_mod_exp(res.n, base.n, e.n, m.n, ctx);
                }
                Check(0xf9, {raw_a, raw_m, raw_e}, One(ToSigned(res, m_width)));
            }

            // MODINV: a m -> a^(-1) mod m in [0, m).
            if (!m_positive) {
                Check(0xfa, {raw_a, raw_m}, std::nullopt);
            } else if (BN_is_one(m.n)) {
                Num zero;
                BN_zero(zero.n);
                Check(0xfa, {raw_a, raw_m}, One(ToSigned(zero, m_width)));
            } else {
                Num aa, inv;
                BN_nnmod(aa.n, a.n, m.n, ctx);
                if (BN_mod_inverse(inv.n, aa.n, m.n, ctx) == nullptr) {
                    Check(0xfa, {raw_a, raw_m}, std::nullopt);
                } else {
                    Check(0xfa, {raw_a, raw_m}, One(ToSigned(inv, m_width)));
                }
            }
        }
    }
    std::printf("%zu cases agree\n", checked);
    return 0;
}
