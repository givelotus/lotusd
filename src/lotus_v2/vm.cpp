#include "vm.h"

#include "bls12_381.h"
#include "commitment.h"
#include "field_size.h"
#include "output_template.h"
#include "shrincs.h"
#include "tagged_hash.h"
#include "vm_simulation.h"
#include "batch_randomizers.h"
#include "crypto/sha256.h"
#include "mldsa.h"
#include "vendor/blake3/blake3.h"

#include <crypto/sha3.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <limits>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>
#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#endif

namespace lotus::v2 {
namespace {
    using Int = __int128_t;
    using UInt = __uint128_t;
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
    VmCryptoFault vm_crypto_fault = VmCryptoFault::None;
    VmSizeProbe *vm_size_probe = nullptr;
#define VM_TEST_CRYPTO_FAIL(name) (vm_crypto_fault == VmCryptoFault::name)
#else
#define VM_TEST_CRYPTO_FAIL(name) false
#endif
    struct VmFailure : std::runtime_error {
        VmStatus status;
        VmFailure(const char *message, bool unsupported = false)
            : std::runtime_error(message),
              status(unsupported ? VmStatus::Unsupported : VmStatus::Invalid) {}
        VmFailure(const char *message, VmStatus kind)
            : std::runtime_error(message), status(kind) {}
    };
    size_t CheckArgumentBytes(const std::vector<VmBytes> &arguments,
                              const VmProfile &profile) {
        size_t bytes = 0;
        for (const auto &arg : arguments) {
            if (arg.size() > profile.max_element_bytes ||
                arg.size() > profile.max_vm_bytes - bytes)
                throw VmFailure("argument byte limit");
            bytes += arg.size();
        }
        return bytes;
    }
    struct Instruction {
        VmOpcode op;
        VmBytes data;
        size_t peer = 0; // IF: ELSE or ENDIF; ELSE/loop: closing marker
        size_t end = 0;  // IF: ENDIF
    };

    // Genesis allocation for C_account, byte for byte the P03 registry
    // (docs/lotus/tools/opcodes.json, sha256 recorded in
    // vm_test/opcode_coverage.json): 247 assigned bytes, 9 OP_SUCCESS_N.
    // This is a pre-genesis reallocation (67/68 retired, new bytes added);
    // after genesis, only unassigned bytes may become assigned (soft fork).
    // 0x6c (EMITLOG) counts as assigned but the scan rejects it on-chain, and
    // 0xff (EXT2) is the two-byte prefix handled by the scan.
    bool GenesisAssigned(uint8_t op) {
        return op <= 0x5d || (op >= 0x60 && op <= 0x66) ||
               (op >= 0x69 && op <= 0x6d) || (op >= 0x70 && op <= 0x81) ||
               op == 0x83 || op == 0x85 || op == 0x86 ||
               (op >= 0x88 && op <= 0x97) ||
               (op >= 0x98 && op <= 0xdf) || (op >= 0xe0 && op <= 0xef) ||
               op >= 0xf0;
    }
    constexpr uint8_t OP_EMITLOG = 0x6c;
    // Current enforcement allocation. A future activated view may add bytes.
    bool Assigned(uint8_t op) {
        return GenesisAssigned(op);
    }
    // Two-byte `ff xx` opcodes. None is assigned at genesis, so every pair is
    // OP_SUCCESS_EXT_xx. Assigning one is a soft fork under P03's contract.
    bool GenesisAssignedExt(uint8_t) { return false; }
    bool AssignedExt(uint8_t selector) { return GenesisAssignedExt(selector); }

    size_t PushLength(std::span<const uint8_t> script, size_t &pos,
                      const VmProfile &profile) {
        if (pos >= script.size()) throw VmFailure("truncated PUSHDATA length");
        const uint8_t first = script[pos++];
        uint64_t length = first;
        if (first >= 253) {
            const unsigned width = first == 253 ? 2 : first == 254 ? 4 : 8;
            if (script.size() - pos < width)
                throw VmFailure("truncated CompactSize");
            length = 0;
            for (unsigned i = 0; i < width; ++i)
                length |= uint64_t(script[pos++]) << (8 * i);
            if ((first == 253 && length < 253) ||
                (first == 254 && length <= 65535) ||
                (first == 255 && length <= UINT32_MAX))
                throw VmFailure("nonminimal CompactSize");
        }
        if (length > profile.max_element_bytes ||
            length > std::numeric_limits<size_t>::max() ||
            (length > 0 && length <= 75))
            throw VmFailure("invalid PUSHDATA length");
        return size_t(length);
    }

    // Scan never interprets control flow and stops before inspecting the suffix
    // of a success byte. When no success is present, it also gives full
    // instruction boundaries to the structural decoder.
    bool Scan(std::span<const uint8_t> script, const VmProfile &profile,
              std::vector<Instruction> &instructions, bool genesis = false,
              bool simulation = false) {
        size_t pos = 0;
        while (pos < script.size()) {
            uint8_t op = script[pos++];
            if (op == VM_EXT2_PREFIX) {
                // The selector is never parsed as a push or a one-byte opcode.
                if (pos == script.size()) throw VmFailure("truncated EXT2");
                const uint8_t selector = script[pos++];
                if (!(genesis ? GenesisAssignedExt(selector)
                              : AssignedExt(selector)))
                    return true;
                instructions.push_back(Instruction{VmExt2(selector), {}, 0, 0});
                continue;
            }
            // EMITLOG is simulation-only and permanently invalid on-chain. It
            // rejects as soon as the scan reaches it, so a later success byte,
            // a skipped arm or an earlier RETURN cannot hide it.
            // Only the simulation evaluator executes it.
            if (op == OP_EMITLOG && !simulation)
                throw VmFailure("EMITLOG is invalid on-chain");
            if (!(genesis ? GenesisAssigned(op) : Assigned(op))) return true;
            size_t len = 0;
            if (op >= 1 && op <= 75) {
                len = op;
                if (len > profile.max_element_bytes)
                    throw VmFailure("fixed push exceeds element cap");
            } else if (op == 0x4c) {
                len = PushLength(script, pos, profile);
            }
            if (len > script.size() - pos) throw VmFailure("truncated push");
            Instruction ins{op, {}, 0, 0};
            if (len || op == 0x4c)
                ins.data.assign(script.begin() + pos,
                                script.begin() + pos + len);
            pos += len;
            instructions.push_back(std::move(ins));
        }
        return false;
    }

    void Structure(std::vector<Instruction> &code, const VmProfile &profile) {
        struct Frame {
            VmOpcode op;
            size_t start;
            bool has_else;
        };
        std::vector<Frame> frames;
        size_t loop_depth = 0;
        for (size_t i = 0; i < code.size(); ++i) {
            const VmOpcode op = code[i].op;
            if (op == 0x61 || op == 0x62 || op == 0x69) {
                if (op == 0x69 && ++loop_depth > 2)
                    throw VmFailure("loop nesting exceeds two");
                if (frames.size() >= profile.max_ast_depth)
                    throw VmFailure("AST depth exceeded");
                frames.push_back({op, i, false});
            } else if (op == 0x63) {
                if (frames.empty() || frames.back().op > 0x62 ||
                    frames.back().has_else)
                    throw VmFailure("unmatched ELSE");
                code[frames.back().start].peer = i;
                frames.back().has_else = true;
            } else if (op == 0x64) {
                if (frames.empty() || frames.back().op > 0x62)
                    throw VmFailure("unmatched ENDIF");
                Frame frame = frames.back();
                frames.pop_back();
                code[frame.start].end = i;
                if (frame.has_else)
                    code[code[frame.start].peer].peer = i;
                else
                    code[frame.start].peer = i;
            } else if (op == 0x6a) {
                if (frames.empty() || frames.back().op != 0x69)
                    throw VmFailure("unmatched ENDENUMERATE");
                code[frames.back().start].peer = i;
                frames.pop_back();
                --loop_depth;
            }
        }
        if (!frames.empty()) throw VmFailure("unclosed structure");
    }

    uint64_t SwarPopcount64(uint64_t x) {
        x -= (x >> 1) & 0x5555555555555555ULL;
        x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
        x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
        return (x * 0x0101010101010101ULL) >> 56;
    }

    uint64_t PopcountBytes(std::span<const uint8_t> data) {
        uint64_t count = 0;
        const uint8_t *p = data.data();
        size_t n = data.size();
        while (n >= 8) {
            uint64_t word;
            std::memcpy(&word, p, 8);
            count += SwarPopcount64(word);
            p += 8;
            n -= 8;
        }
        if (n > 0) {
            uint64_t tail = 0;
            std::memcpy(&tail, p, n);
            count += SwarPopcount64(tail);
        }
        return count;
    }

    void SimdInvertInPlace(uint8_t *dst, size_t len) {
        size_t i = 0;
#if defined(__aarch64__) || defined(_M_ARM64)
        for (; i + 16 <= len; i += 16)
            vst1q_u8(dst + i, vmvnq_u8(vld1q_u8(dst + i)));
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
        const __m128i ones = _mm_set1_epi8(-1);
        for (; i + 16 <= len; i += 16) {
            __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i *>(dst + i));
            _mm_storeu_si128(reinterpret_cast<__m128i *>(dst + i), _mm_xor_si128(v, ones));
        }
#endif
        for (; i < len; ++i) dst[i] ^= 0xff;
    }

    VmBytes SimdBitwiseBinOp(uint8_t op, const VmBytes &a, const VmBytes &b) {
        const size_t min_len = std::min(a.size(), b.size());
        const size_t max_len = std::max(a.size(), b.size());
        if (op == 0x8e) {
            // AND with zero-padding: high bytes min_len..max_len-1 remain 0.
            VmBytes out(max_len, 0);
            size_t i = 0;
#if defined(__aarch64__) || defined(_M_ARM64)
            for (; i + 16 <= min_len; i += 16)
                vst1q_u8(out.data() + i,
                         vandq_u8(vld1q_u8(a.data() + i), vld1q_u8(b.data() + i)));
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
            for (; i + 16 <= min_len; i += 16) {
                __m128i va = _mm_loadu_si128(reinterpret_cast<const __m128i *>(a.data() + i));
                __m128i vb = _mm_loadu_si128(reinterpret_cast<const __m128i *>(b.data() + i));
                _mm_storeu_si128(reinterpret_cast<__m128i *>(out.data() + i),
                                 _mm_and_si128(va, vb));
            }
#endif
            for (; i < min_len; ++i) out[i] = a[i] & b[i];
            return out;
        }
        // OR (0x8f) and XOR (0x90) with zero-padding: copy longer, combine prefix.
        VmBytes out = (a.size() >= b.size()) ? a : b;
        const uint8_t *shorter = (a.size() >= b.size()) ? b.data() : a.data();
        size_t i = 0;
        if (op == 0x8f) {
#if defined(__aarch64__) || defined(_M_ARM64)
            for (; i + 16 <= min_len; i += 16)
                vst1q_u8(out.data() + i,
                         vorrq_u8(vld1q_u8(out.data() + i), vld1q_u8(shorter + i)));
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
            for (; i + 16 <= min_len; i += 16) {
                __m128i vo = _mm_loadu_si128(reinterpret_cast<const __m128i *>(out.data() + i));
                __m128i vs = _mm_loadu_si128(reinterpret_cast<const __m128i *>(shorter + i));
                _mm_storeu_si128(reinterpret_cast<__m128i *>(out.data() + i),
                                 _mm_or_si128(vo, vs));
            }
#endif
            for (; i < min_len; ++i) out[i] |= shorter[i];
        } else {
#if defined(__aarch64__) || defined(_M_ARM64)
            for (; i + 16 <= min_len; i += 16)
                vst1q_u8(out.data() + i,
                         veorq_u8(vld1q_u8(out.data() + i), vld1q_u8(shorter + i)));
#elif defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
            for (; i + 16 <= min_len; i += 16) {
                __m128i vo = _mm_loadu_si128(reinterpret_cast<const __m128i *>(out.data() + i));
                __m128i vs = _mm_loadu_si128(reinterpret_cast<const __m128i *>(shorter + i));
                _mm_storeu_si128(reinterpret_cast<__m128i *>(out.data() + i),
                                 _mm_xor_si128(vo, vs));
            }
#endif
            for (; i < min_len; ++i) out[i] ^= shorter[i];
        }
        return out;
    }

    using Mag = std::vector<uint64_t>;

    void TrimMag(Mag &m) {
        while (!m.empty() && m.back() == 0) m.pop_back();
    }

    size_t BitLengthMag(const Mag &m) {
        if (m.empty()) return 0;
        return (m.size() - 1) * 64 + (64 - unsigned(__builtin_clzll(m.back())));
    }

    int CompareMag(const Mag &a, const Mag &b) {
        if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
        for (size_t i = a.size(); i > 0; --i)
            if (a[i - 1] != b[i - 1]) return a[i - 1] < b[i - 1] ? -1 : 1;
        return 0;
    }

    Mag AddMag(const Mag &a, const Mag &b) {
        const size_t n = std::max(a.size(), b.size());
        Mag out(n, 0);
        UInt carry = 0;
        for (size_t i = 0; i < n; ++i) {
            const UInt sum = (i < a.size() ? UInt(a[i]) : 0) +
                             (i < b.size() ? UInt(b[i]) : 0) + carry;
            out[i] = uint64_t(sum);
            carry = sum >> 64;
        }
        if (carry) out.push_back(uint64_t(carry));
        TrimMag(out);
        return out;
    }

    Mag SubMag(const Mag &a, const Mag &b) {
        Mag out(a.size(), 0);
        UInt borrow = 0;
        for (size_t i = 0; i < a.size(); ++i) {
            const UInt sub = (i < b.size() ? UInt(b[i]) : 0) + borrow;
            out[i] = a[i] - uint64_t(sub);
            borrow = (UInt(a[i]) < sub) ? 1 : 0;
        }
        TrimMag(out);
        return out;
    }

    Mag MulMag(const Mag &a, const Mag &b) {
        if (a.empty() || b.empty()) return {};
        Mag out(a.size() + b.size(), 0);
        for (size_t i = 0; i < a.size(); ++i) {
            UInt carry = 0;
            const UInt ai = a[i];
            for (size_t j = 0; j < b.size(); ++j) {
                const UInt cur = UInt(out[i + j]) + ai * UInt(b[j]) + carry;
                out[i + j] = uint64_t(cur);
                carry = cur >> 64;
            }
            out[i + b.size()] = uint64_t(UInt(out[i + b.size()]) + carry);
        }
        TrimMag(out);
        return out;
    }

    Mag ShlMag(const Mag &a, size_t bits) {
        if (a.empty() || bits == 0) return a;
        const size_t word_shift = bits / 64;
        const unsigned bit_shift = unsigned(bits % 64);
        Mag out(a.size() + word_shift + 1, 0);
        if (bit_shift == 0) {
            for (size_t i = 0; i < a.size(); ++i) out[i + word_shift] = a[i];
        } else {
            uint64_t carry = 0;
            for (size_t i = 0; i < a.size(); ++i) {
                out[i + word_shift] = (a[i] << bit_shift) | carry;
                carry = a[i] >> (64 - bit_shift);
            }
            out[a.size() + word_shift] = carry;
        }
        TrimMag(out);
        return out;
    }

    Mag ShrMag(const Mag &a, size_t bits) {
        if (a.empty()) return {};
        const size_t word_shift = bits / 64;
        if (word_shift >= a.size()) return {};
        const unsigned bit_shift = unsigned(bits % 64);
        Mag out(a.size() - word_shift, 0);
        if (bit_shift == 0) {
            for (size_t i = 0; i < out.size(); ++i) out[i] = a[i + word_shift];
        } else {
            for (size_t i = 0; i < out.size(); ++i) {
                out[i] = a[i + word_shift] >> bit_shift;
                if (i + word_shift + 1 < a.size())
                    out[i] |= a[i + word_shift + 1] << (64 - bit_shift);
            }
        }
        TrimMag(out);
        return out;
    }

    // Knuth Algorithm D in base 2^64 using __uint128_t.
    std::pair<Mag, Mag> DivModMag(const Mag &u, const Mag &v) {
        if (v.empty()) throw VmFailure("invalid division");
        const int cmp = CompareMag(u, v);
        if (cmp < 0) return {{}, u};
        if (cmp == 0) return {{1}, {}};
        if (u.size() <= 2 && v.size() <= 2) {
            const UInt u128 = UInt(u[0]) | (u.size() > 1 ? (UInt(u[1]) << 64) : 0);
            const UInt v128 = UInt(v[0]) | (v.size() > 1 ? (UInt(v[1]) << 64) : 0);
            const UInt q128 = u128 / v128, r128 = u128 % v128;
            Mag q{uint64_t(q128), uint64_t(q128 >> 64)};
            Mag r{uint64_t(r128), uint64_t(r128 >> 64)};
            TrimMag(q);
            TrimMag(r);
            return {std::move(q), std::move(r)};
        }
        if (v.size() == 1) {
            const uint64_t d = v[0];
            Mag q(u.size(), 0);
            UInt rem = 0;
            for (size_t i = u.size(); i > 0; --i) {
                const UInt cur = (rem << 64) | u[i - 1];
                q[i - 1] = uint64_t(cur / d);
                rem = cur % d;
            }
            TrimMag(q);
            Mag r;
            if (rem) r.push_back(uint64_t(rem));
            return {std::move(q), std::move(r)};
        }
        const size_t n = v.size();
        const size_t m = u.size() - n;
        const unsigned shift = unsigned(__builtin_clzll(v.back()));
        Mag vn = ShlMag(v, shift);
        Mag un = ShlMag(u, shift);
        un.resize(u.size() + 1, 0);
        Mag q(m + 1, 0);
        const UInt base = UInt(1) << 64;
        for (size_t jj = m + 1; jj > 0; --jj) {
            const size_t j = jj - 1;
            const UInt num = (UInt(un[j + n]) << 64) | un[j + n - 1];
            UInt qhat = num / vn[n - 1];
            UInt rhat = num % vn[n - 1];
            if (qhat >= base) {
                qhat = base - 1;
                rhat = num - qhat * vn[n - 1];
            }
            while (rhat < base &&
                   qhat * UInt(vn[n - 2]) > ((rhat << 64) | un[j + n - 2])) {
                --qhat;
                rhat += vn[n - 1];
            }
            UInt borrow = 0;
            for (size_t i = 0; i < n; ++i) {
                const UInt p = qhat * UInt(vn[i]) + borrow;
                borrow = p >> 64;
                const uint64_t p_lo = uint64_t(p);
                if (un[j + i] < p_lo) ++borrow;
                un[j + i] -= p_lo;
            }
            const bool negative = UInt(un[j + n]) < borrow;
            un[j + n] -= uint64_t(borrow);
            if (negative) {
                --qhat;
                UInt carry = 0;
                for (size_t i = 0; i < n; ++i) {
                    const UInt sum = UInt(un[j + i]) + vn[i] + carry;
                    un[j + i] = uint64_t(sum);
                    carry = sum >> 64;
                }
                un[j + n] += uint64_t(carry);
            }
            q[j] = uint64_t(qhat);
        }
        un.resize(n);
        Mag r = ShrMag(un, shift);
        TrimMag(q);
        TrimMag(r);
        return {std::move(q), std::move(r)};
    }

    Mag MagFromUnsignedBytes(std::span<const uint8_t> bytes) {
        Mag out((bytes.size() + 7) / 8, 0);
        for (size_t i = 0; i < bytes.size(); ++i)
            out[i / 8] |= uint64_t(bytes[i]) << (8 * (i % 8));
        TrimMag(out);
        return out;
    }

    VmBytes MagToUnsignedBytes(const Mag &m, size_t width) {
        VmBytes out(width, 0);
        for (size_t i = 0; i < width; ++i) {
            const size_t limb = i / 8;
            if (limb < m.size())
                out[i] = uint8_t((m[limb] >> (8 * (i % 8))) & 0xff);
        }
        return out;
    }

    struct BigInt {
        bool neg = false;
        Mag limbs;

        bool IsZero() const { return limbs.empty(); }

        void Normalize() {
            TrimMag(limbs);
            if (limbs.empty()) neg = false;
        }

        static BigInt FromInt(Int v) {
            BigInt out;
            if (v == 0) return out;
            out.neg = v < 0;
            const UInt mag = v < 0 ? UInt(-(v + 1)) + 1 : UInt(v);
            out.limbs.push_back(uint64_t(mag));
            if (mag >> 64) out.limbs.push_back(uint64_t(mag >> 64));
            out.Normalize();
            return out;
        }

        static BigInt FromSignedBytes(std::span<const uint8_t> bytes) {
            BigInt out;
            if (bytes.empty()) return out;
            const bool negative = (bytes.back() & 0x80) != 0;
            if (!negative) {
                out.limbs = MagFromUnsignedBytes(bytes);
                return out;
            }
            out.neg = true;
            out.limbs.assign((bytes.size() + 7) / 8, 0);
            uint16_t carry = 1;
            for (size_t i = 0; i < bytes.size(); ++i) {
                const uint16_t inv = uint16_t(uint8_t(~bytes[i])) + carry;
                out.limbs[i / 8] |= uint64_t(uint8_t(inv)) << (8 * (i % 8));
                carry = inv >> 8;
            }
            if (carry) {
                const size_t top_byte = bytes.size();
                if (top_byte / 8 >= out.limbs.size()) out.limbs.push_back(0);
                out.limbs[top_byte / 8] |= uint64_t(1) << (8 * (top_byte % 8));
            }
            out.Normalize();
            return out;
        }

        size_t MinimalSignedWidth() const {
            if (IsZero()) return 1;
            if (!neg) return BitLengthMag(limbs) / 8 + 1;
            const Mag minus_one = SubMag(limbs, {1});
            return BitLengthMag(minus_one) / 8 + 1;
        }

        VmBytes ToSignedBytes(size_t width, const char *overflow_msg = "int128 overflow") const {
            if (width == 0) {
                if (!IsZero()) throw VmFailure(overflow_msg);
                return {};
            }
            if (MinimalSignedWidth() > width) throw VmFailure(overflow_msg);
            if (!neg) return MagToUnsignedBytes(limbs, width);
            VmBytes out(width, 0xff);
            uint16_t carry = 1;
            for (size_t i = 0; i < width; ++i) {
                const size_t limb = i / 8;
                const uint8_t mag_byte =
                    limb < limbs.size() ? uint8_t((limbs[limb] >> (8 * (i % 8))) & 0xff) : 0;
                const uint16_t tc = uint16_t(uint8_t(~mag_byte)) + carry;
                out[i] = uint8_t(tc & 0xff);
                carry = tc >> 8;
            }
            return out;
        }

        Int ToClampedInt128() const {
            const UInt sign = UInt(1) << 127;
            const Int min_val = -Int(sign - 1) - 1;
            const Int max_val = Int(sign - 1);
            if (IsZero()) return 0;
            if (limbs.size() > 2) return neg ? min_val : max_val;
            const UInt mag = UInt(limbs[0]) | (limbs.size() > 1 ? (UInt(limbs[1]) << 64) : 0);
            if (!neg) return mag >= sign ? max_val : Int(mag);
            if (mag > sign) return min_val;
            if (mag == sign) return min_val;
            return -Int(mag);
        }
    };

    int CompareBig(const BigInt &a, const BigInt &b) {
        if (a.neg != b.neg) return a.neg ? -1 : 1;
        const int cmp = CompareMag(a.limbs, b.limbs);
        return a.neg ? -cmp : cmp;
    }

    BigInt AddBig(const BigInt &a, const BigInt &b) {
        if (a.IsZero()) return b;
        if (b.IsZero()) return a;
        BigInt out;
        if (a.neg == b.neg) {
            out.neg = a.neg;
            out.limbs = AddMag(a.limbs, b.limbs);
        } else {
            const int cmp = CompareMag(a.limbs, b.limbs);
            if (cmp == 0) return out;
            if (cmp > 0) {
                out.neg = a.neg;
                out.limbs = SubMag(a.limbs, b.limbs);
            } else {
                out.neg = b.neg;
                out.limbs = SubMag(b.limbs, a.limbs);
            }
        }
        out.Normalize();
        return out;
    }

    BigInt NegBig(BigInt a) {
        if (!a.IsZero()) a.neg = !a.neg;
        return a;
    }

    BigInt SubBig(const BigInt &a, const BigInt &b) {
        return AddBig(a, NegBig(b));
    }

    BigInt MulBig(const BigInt &a, const BigInt &b) {
        BigInt out;
        if (a.IsZero() || b.IsZero()) return out;
        out.neg = a.neg != b.neg;
        out.limbs = MulMag(a.limbs, b.limbs);
        out.Normalize();
        return out;
    }

    std::pair<BigInt, BigInt> DivModBig(const BigInt &a, const BigInt &b) {
        if (b.IsZero()) throw VmFailure("invalid division");
        auto [q_mag, r_mag] = DivModMag(a.limbs, b.limbs);
        BigInt q{a.neg != b.neg, std::move(q_mag)};
        BigInt r{a.neg, std::move(r_mag)};
        q.Normalize();
        r.Normalize();
        return {std::move(q), std::move(r)};
    }

    BigInt NumericBig(const VmBytes &bytes) {
        if (bytes.size() < VM_MIN_NUMERIC_BYTES || bytes.size() > VM_MAX_NUMERIC_BYTES)
            throw VmFailure("operand is not N");
        return BigInt::FromSignedBytes(bytes);
    }

    Int Numeric(const VmBytes &bytes) {
        return NumericBig(bytes).ToClampedInt128();
    }

    // Modular arithmetic: MULMOD (83) a b m, MODEXP (f9) base m e and
    // MODINV (fa) a m. The modulus is a positive N; every result is the
    // residue in [0, m), whatever the operands' signs, at the modulus's
    // width.
    constexpr uint8_t VM_MULMOD = 0x83, VM_MODEXP = 0xf9, VM_MODINV = 0xfa;
    // 16-byte limbs, as MUL's surcharge counts them.
    size_t NumericLimbs(size_t bytes) {
        return std::max<size_t>(
            1, (std::min<size_t>(bytes, VM_MAX_NUMERIC_BYTES) + 15) / 16);
    }
    // Each surcharge is an operand of 16 bytes per limb product of work.
    // Dividing by m costs one 128-bit division and its correction, about
    // 16 limb products, per quotient limb: QuotientLimbs(lx, lm) =
    // max(1, lx - lm + 1) when m's value fills its width.
    size_t QuotientLimbs(size_t lx, size_t lm) {
        return lx >= lm ? lx - lm + 1 : 1;
    }
    // MULMOD: the product of |a| and |b|, its division by m, the quotient
    // limbs, plus 80 per limb of m for the division's own work and the
    // sign's correction. The magnitudes are multiplied before any
    // reduction, so a narrow negative operand stays narrow (its residue
    // would be as wide as m). A small modulus in a wide container leaves
    // la + lb quotient limbs; 80 per limb of m covers the difference.
    size_t MulModSurcharge(size_t la, size_t lb, size_t lm) {
        return (la * lb + (la + lb) * lm +
                16 * (QuotientLimbs(la, lm) + QuotientLimbs(lb, lm)) +
                80 * lm) *
               16;
    }
    // MODEXP: reducing the base, 16 per limb of it for quotient limbs (the
    // price cannot see how much of m's width its value fills, and a small
    // modulus in a wide container leaves lb of them), the 80 per limb of m
    // that MULMOD pays for its fixed work, then for each exponent bit one
    // squaring and at most one multiply, each a product of two m-wide
    // residues and its division by m (8 limb products per m limb squared,
    // calibrated from benchmark build 9409 on c2d-highcpu-32), plus a fixed
    // 96 for the step's own work.
    size_t ModExpSurcharge(size_t lb, size_t lm, size_t exponent_bits) {
        return (lb * lm + 16 * lb + 80 * lm +
                exponent_bits * (96 + 8 * lm * lm)) *
               16;
    }
    // MODINV: reducing a, then extended Euclid. Its steps number at most
    // about 1.44 x 128 per limb of m, each a division and a multiply of
    // m-wide numbers: 4,800 per limb for the steps and 320 per limb squared
    // for their arithmetic (test_vm_cost_work modular, Fibonacci operands).
    size_t ModInvSurcharge(size_t la, size_t lm) {
        return (la * lm + 4800 * lm + 320 * lm * lm) * 16;
    }
    Mag ModulusMag(const BigInt &m) {
        if (m.neg || m.IsZero()) throw VmFailure("modulus must be positive");
        return m.limbs;
    }
    Mag ResidueMag(const BigInt &x, const Mag &m) {
        Mag r = DivModMag(x.limbs, m).second;
        if (x.neg && !r.empty()) r = SubMag(m, r);
        return r;
    }
    Mag MulModMag(const Mag &a, const Mag &b, const Mag &m) {
        if (a.empty() || b.empty()) return {};
        return DivModMag(MulMag(a, b), m).second;
    }
    constexpr size_t VM_STATEHASH_MAX_ITEMS = 64;
    // CHECKMULTISIG (c4): the most public keys one instruction names. The
    // bitfield is then at most 8 bytes.
    constexpr size_t VM_CHECKMULTISIG_MAX_KEYS = 64;
    // CHECKDATAMULTISIG (fd) and CHECKDATAMULTISIGVERIFY (fe): CHECKMULTISIG's
    // key selection over one CHECKDATASIG profile, with its count limits.
    constexpr uint8_t VM_CHECKDATAMULTISIG = 0xfd,
                      VM_CHECKDATAMULTISIGVERIFY = 0xfe;
    // BLS_G1_MSM (f7) and BLS_PAIRING_CHECK (f8): the most terms and pairs
    // one instruction takes.
    constexpr size_t VM_BLS_MSM_MAX_TERMS = 64;
    constexpr size_t VM_BLS_PAIRING_MAX_PAIRS = 16;
    size_t CompactSizeBytes(uint64_t value) {
        return value < 253 ? 1 : value <= 0xffff ? 3 : value <= 0xffffffff ? 5 : 9;
    }
    // CS(k) plus CS(len) for every item: the STATEHASH preimage bytes that
    // are not item payload.
    size_t StateHashFramingBytes(const std::vector<VmBytes> &items) {
        size_t total = CompactSizeBytes(items.size());
        for (const auto &item : items) total += CompactSizeBytes(item.size());
        return total;
    }
    VmBytes Number(Int number) {
        UInt value = UInt(number);
        VmBytes bytes(16);
        for (size_t i = 0; i < 16; ++i) {
            bytes[i] = uint8_t(value & 255);
            value >>= 8;
        }
        return bytes;
    }
    bool Boolean(const VmBytes &value) {
        const Int n = Numeric(value);
        if (value.size() != 16 || (n != 0 && n != 1))
            throw VmFailure("noncanonical Boolean");
        return n == 1;
    }
    VmBytes Sha256(std::span<const uint8_t> value) {
        VmBytes out(32);
        unsigned int len = 0;
        if (VM_TEST_CRYPTO_FAIL(Digest) ||
            !EVP_Digest(value.data(), value.size(), out.data(), &len,
                        EVP_sha256(), nullptr) ||
            len != 32)
            throw VmFailure("SHA256 failure", VmStatus::OperationalError);
        return out;
    }
    // Ethereum's Keccak-256: the SHA3-256 sponge with Keccak's own padding.
    VmBytes Keccak256Digest(std::span<const uint8_t> value) {
        VmBytes out(32);
        ::Keccak256 hasher;
        hasher.Write(Span<const uint8_t>{value.data(), value.size()});
        hasher.Finalize(Span<uint8_t>{out.data(), out.size()});
        return out;
    }
    VmBytes Blake3(std::span<const uint8_t> value) {
        VmBytes out(32);
        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, value.data(), value.size());
        blake3_hasher_finalize(&hasher, out.data(), out.size());
        return out;
    }
    bool LessHashLittleEndian(const Hash &a, const Hash &b) {
        for (size_t i = 32; i > 0; --i)
            if (a[i - 1] != b[i - 1]) return a[i - 1] < b[i - 1];
        return false;
    }
    Hash MerkleStep(uint8_t algorithm, bool indexed, uint16_t layer,
                    const Hash &left, const Hash &right) {
        if (algorithm == 0)
            return indexed ? IndexedNode(layer, left, right)
                           : BranchNode(left, right);
        std::array<uint8_t, 64> pair{};
        std::copy(left.begin(), left.end(), pair.begin());
        std::copy(right.begin(), right.end(), pair.begin() + 32);
        VmBytes digest = algorithm == 1 ? Blake3(pair) : Sha256(pair);
        if (algorithm == 3) digest = Sha256(digest);
        Hash result{};
        std::copy(digest.begin(), digest.end(), result.begin());
        return result;
    }

    Hash SmtNodeHash(uint8_t level, const Hash &left, const Hash &right) {
        std::array<uint8_t, 66> preimage;
        preimage[0] = 0x01;
        preimage[1] = level;
        std::memcpy(preimage.data() + 2, left.data(), 32);
        std::memcpy(preimage.data() + 34, right.data(), 32);
        return TaggedHash(HashDomain::SmtNode, preimage);
    }

    const std::array<Hash, 256> &EmptySmtNodes() {
        static const std::array<Hash, 256> table = []() {
            std::array<Hash, 256> t{};
            t[0].fill(0);
            for (size_t s = 0; s < 255; ++s) {
                t[s + 1] = SmtNodeHash(uint8_t(s), t[s], t[s]);
            }
            return t;
        }();
        return table;
    }

    // Carry input of ADDCARRY/SUBCARRY must be canonical N(0) or N(1).
    UInt CarryInput(const VmBytes &bytes) {
        const Int value = Numeric(bytes);
        if (bytes.size() != 16 || (value != 0 && value != 1))
            throw VmFailure("carry is not N(0)/N(1)");
        return UInt(value);
    }
    // Exact 256-bit product from 64-bit limbs; no host integer wider than
    // 128 bits and no reliance on wrapping signed arithmetic.
    void WideMultiply(UInt a, UInt b, UInt &high, UInt &low) {
        const UInt mask = (UInt(1) << 64) - 1;
        const UInt a0 = a & mask, a1 = a >> 64, b0 = b & mask, b1 = b >> 64;
        const UInt p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
        const UInt middle = (p00 >> 64) + (p01 & mask) + (p10 & mask);
        low = (p00 & mask) | (middle << 64);
        high = p11 + (p01 >> 64) + (p10 >> 64) + (middle >> 64);
    }
    // P03 LOG2_Q64: e=bit_length(x)-1, k=max(127, e), z=x<<(k-e) normalized into
    // [2^k, 2^(k+1)), then 64 rounds of squaring recurrence.
    Int Log2Q64(const BigInt &x) {
        if (x.neg || x.IsZero()) throw VmFailure("LOG requires x>0");
        const size_t bits = BitLengthMag(x.limbs);
        const size_t e = bits - 1;
        UInt f = 0;
        if (e <= 127) {
            Mag z_mag = ShlMag(x.limbs, 127 - e);
            UInt z = (z_mag.empty() ? UInt(0) : UInt(z_mag[0])) |
                     (z_mag.size() > 1 ? (UInt(z_mag[1]) << 64) : UInt(0));
            for (unsigned round = 0; round < 64; ++round) {
                UInt high, low;
                WideMultiply(z, z, high, low);
                const bool bit = (high >> 127) != 0; // t >= 2^128
                z = bit ? high                        // floor(t/2) = floor(z*z/2^128)
                        : (high << 1) | (low >> 127); // t, fits since high < 2^127
                f = (f << 1) | UInt(bit);
            }
        } else {
            const size_t k = e;
            Mag z = x.limbs;
            for (unsigned round = 0; round < 64; ++round) {
                Mag t = ShrMag(MulMag(z, z), k);
                const bool bit = BitLengthMag(t) >= k + 2;
                z = bit ? ShrMag(t, 1) : std::move(t);
                f = (f << 1) | UInt(bit);
            }
        }
        return Int((UInt(e) << 64) | f);
    }
    BigInt IntegerSqrt(const BigInt &x) {
        if (x.neg) throw VmFailure("SQRT requires x>=0");
        if (x.IsZero()) return {};
        const size_t bits = BitLengthMag(x.limbs);
        BigInt g;
        g.limbs = ShlMag({1}, (bits + 1) / 2);
        for (;;) {
            auto [q, rem] = DivModMag(x.limbs, g.limbs);
            (void)rem;
            Mag sum = AddMag(g.limbs, q);
            Mag next = ShrMag(sum, 1);
            if (CompareMag(next, g.limbs) >= 0) break;
            g.limbs = std::move(next);
        }
        g.Normalize();
        return g;
    }

    // Big-endian 32-byte scalar comparison helpers for ECDSA r||s ranges.
    using Scalar32 = std::array<uint8_t, 32>;
    constexpr Scalar32 SECP256K1_ORDER{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48,
        0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41};
    constexpr Scalar32 SECP256K1_HALF_ORDER{
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4,
        0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0};
    constexpr Scalar32 P256_ORDER{
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
        0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
    constexpr Scalar32 P256_HALF_ORDER{
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b,
        0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8};
    // 1 <= r < n and 1 <= s <= floor(n/2), both 32-byte big-endian.
    bool StrictLowSRange(std::span<const uint8_t> signature,
                         const Scalar32 &order, const Scalar32 &half) {
        const uint8_t *r = signature.data(), *s = signature.data() + 32;
        const Scalar32 zero{};
        return std::memcmp(r, zero.data(), 32) != 0 &&
               std::memcmp(r, order.data(), 32) < 0 &&
               std::memcmp(s, zero.data(), 32) != 0 &&
               std::memcmp(s, half.data(), 32) <= 0;
    }
    void DerInteger(VmBytes &out, const uint8_t *value) {
        size_t start = 0;
        while (start < 31 && value[start] == 0) ++start;
        const bool pad = (value[start] & 0x80) != 0;
        out.push_back(0x02);
        out.push_back(uint8_t(32 - start + (pad ? 1 : 0)));
        if (pad) out.push_back(0);
        out.insert(out.end(), value + start, value + 32);
    }

    struct PkeyDeleter {
        void operator()(EVP_PKEY *key) const { EVP_PKEY_free(key); }
    };
    struct PkeyCtxDeleter {
        void operator()(EVP_PKEY_CTX *ctx) const { EVP_PKEY_CTX_free(ctx); }
    };
    using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
    using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;

    struct BnCtxDeleter {
        void operator()(BN_CTX *ctx) const { BN_CTX_free(ctx); }
    };
    // Whether the x of a compressed P-256 key is a point's: x < p and
    // x^3 - 3x + b is a square mod p (Euler's criterion; it is never zero on
    // this curve, whose order is odd). Either parity of y is then a point.
    // Decided here, so that a key off the curve is a malformed key whatever
    // the provider's import says; a failure of the arithmetic itself is
    // operational.
    bool P256XOnCurve(std::span<const uint8_t, 32> x_bytes) {
        static constexpr uint8_t P[32] = {
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        static constexpr uint8_t B[32] = {
            0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd,
            0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
            0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b};
        std::unique_ptr<BN_CTX, BnCtxDeleter> ctx(BN_CTX_new());
        if (!ctx)
            throw VmFailure("CHECKDATASIG P-256 arithmetic unavailable",
                            VmStatus::OperationalError);
        BN_CTX_start(ctx.get());
        BIGNUM *p = BN_CTX_get(ctx.get()), *b = BN_CTX_get(ctx.get()),
               *x = BN_CTX_get(ctx.get()), *rhs = BN_CTX_get(ctx.get()),
               *t = BN_CTX_get(ctx.get()), *e = BN_CTX_get(ctx.get());
        const bool ok =
            e && BN_bin2bn(P, 32, p) && BN_bin2bn(B, 32, b) &&
            BN_bin2bn(x_bytes.data(), 32, x);
        if (!ok) {
            BN_CTX_end(ctx.get());
            throw VmFailure("CHECKDATASIG P-256 arithmetic unavailable",
                            VmStatus::OperationalError);
        }
        if (BN_cmp(x, p) >= 0) {
            BN_CTX_end(ctx.get());
            return false;
        }
        // rhs = x^3 - 3x + b mod p; e = (p - 1) / 2; t = rhs^e mod p.
        const bool computed =
            BN_mod_sqr(t, x, p, ctx.get()) &&
            BN_mod_mul(rhs, t, x, p, ctx.get()) &&
            BN_set_word(t, 3) && BN_mod_mul(t, t, x, p, ctx.get()) &&
            BN_mod_sub(rhs, rhs, t, p, ctx.get()) &&
            BN_mod_add(rhs, rhs, b, p, ctx.get()) && BN_copy(e, p) &&
            BN_sub_word(e, 1) && BN_rshift1(e, e) &&
            BN_mod_exp(t, rhs, e, p, ctx.get());
        if (!computed) {
            BN_CTX_end(ctx.get());
            throw VmFailure("CHECKDATASIG P-256 arithmetic unavailable",
                            VmStatus::OperationalError);
        }
        const bool square = BN_is_one(t) || BN_is_zero(rhs);
        BN_CTX_end(ctx.get());
        return square;
    }

    // The signature profiles of CHECKDATASIG and CHECKDATASIGVERIFY (P03).
    // Each profile has a key check and a signature check. A key that is not
    // well formed for the profile is a script error in both forms, and the
    // key check runs before the signature is looked at. A signature check
    // only answers whether the signature verifies: an operand of any size
    // other than the profile's (64 bytes; 2,420 for ML-DSA-44, 3,309 for
    // ML-DSA-65, 4,627 for ML-DSA-87), the empty one included, does not,
    // and costs no cryptography.

    // Profiles 4, 5 and 6: ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204),
    // pure, empty context. Every key of the parameter set's size decodes
    // (pkDecode cannot fail), so the key check is its size.
    MlDsaParams MlDsaProfile(uint8_t algorithm) {
        return algorithm == 4   ? MlDsaParams::MlDsa44
               : algorithm == 5 ? MlDsaParams::MlDsa65
                                : MlDsaParams::MlDsa87;
    }
    void CheckMlDsaKey(uint8_t algorithm, std::span<const uint8_t> key) {
        if (key.size() != MlDsaPublicKeyBytes(MlDsaProfile(algorithm)))
            throw VmFailure("CHECKDATASIG ML-DSA key encoding");
    }
    size_t DataSignatureBytes(uint8_t algorithm) {
        return algorithm >= 4 ? MlDsaSignatureBytes(MlDsaProfile(algorithm))
                              : 64;
    }
    // The size of a profile's public key: 32 (x-only), 33 (SEC1 compressed
    // P-256), 32 (Ed25519), 33 (SEC1 compressed secp256k1), 1,312, 1,952
    // and 2,592 (ML-DSA-44, -65 and -87). CHECKDATAMULTISIG checks only this size for a key
    // the bitfield does not select.
    size_t DataKeyBytes(uint8_t algorithm) {
        constexpr std::array<size_t, 4> classical{32, 33, 32, 33};
        return algorithm >= 4 ? MlDsaPublicKeyBytes(MlDsaProfile(algorithm))
                              : classical[algorithm];
    }

    // Profile 1: SEC1-compressed P-256 key. Whether it is a point is decided
    // by the node's own curve check; the curve's cofactor is one, so every
    // point it accepts is a valid public key.
    void CheckP256Key(std::span<const uint8_t> key) {
        if (key.size() != 33 || (key[0] != 0x02 && key[0] != 0x03) ||
            !P256XOnCurve(key.subspan<1, 32>()))
            throw VmFailure("CHECKDATASIG P-256 key encoding");
    }
    // Profile 1 signature: r||s, strict low-S, over the already-computed
    // digest `message`, which is not hashed again. `key` has passed
    // CheckP256Key.
    bool VerifyP256Signature(std::span<const uint8_t> key,
                             std::span<const uint8_t> signature,
                             std::span<const uint8_t> message) {
        if (signature.size() != 64 ||
            !StrictLowSRange(signature, P256_ORDER, P256_HALF_ORDER))
            return false;
        char group[] = "prime256v1";
        VmBytes point(key.begin(), key.end());
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group,
                                             0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                              point.data(), point.size()),
            OSSL_PARAM_construct_end()};
        PkeyCtxPtr import(
            VM_TEST_CRYPTO_FAIL(P256Context)
                ? nullptr
                : EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
        EVP_PKEY *raw = nullptr;
        if (!import || EVP_PKEY_fromdata_init(import.get()) != 1)
            throw VmFailure("CHECKDATASIG P-256 provider unavailable",
                            VmStatus::OperationalError);
        // The key is a point (CheckP256Key). An import or key check that
        // still fails is the provider's failure, not the key's.
        if (EVP_PKEY_fromdata(import.get(), &raw, EVP_PKEY_PUBLIC_KEY,
                              params) != 1)
            throw VmFailure("CHECKDATASIG P-256 key import failed",
                            VmStatus::OperationalError);
        PkeyPtr pkey(raw);
        PkeyCtxPtr check(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(),
                                                    nullptr));
        if (!check || EVP_PKEY_public_check(check.get()) != 1)
            throw VmFailure("CHECKDATASIG P-256 check failed",
                            VmStatus::OperationalError);
        VmBytes der{0x30, 0};
        DerInteger(der, signature.data());
        DerInteger(der, signature.data() + 32);
        der[1] = uint8_t(der.size() - 2);
        PkeyCtxPtr verify(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(),
                                                     nullptr));
        if (!verify || EVP_PKEY_verify_init(verify.get()) != 1)
            throw VmFailure("CHECKDATASIG P-256 verifier unavailable",
                            VmStatus::OperationalError);
        const int verified =
            VM_TEST_CRYPTO_FAIL(P256Verify)
                ? -1
                : EVP_PKEY_verify(verify.get(), der.data(), der.size(),
                                  message.data(), message.size());
        if (verified < 0)
            throw VmFailure("CHECKDATASIG P-256 verification failed",
                            VmStatus::OperationalError);
        return verified == 1;
    }
    // Profile 3: SEC1-compressed secp256k1 key.
    secp256k1_pubkey ParseSecp256k1Key(std::span<const uint8_t> key) {
        secp256k1_pubkey parsed;
        if (key.size() != 33 || (key[0] != 0x02 && key[0] != 0x03) ||
            !secp256k1_ec_pubkey_parse(secp256k1_context_static, &parsed,
                                       key.data(), key.size()))
            throw VmFailure("CHECKDATASIG secp256k1 key encoding");
        return parsed;
    }
    // Profile 3 signature: strict low-S r||s over the digest `message`.
    bool VerifySecp256k1Signature(const secp256k1_pubkey &parsed,
                                  std::span<const uint8_t> signature,
                                  std::span<const uint8_t> message) {
        if (signature.size() != 64 ||
            !StrictLowSRange(signature, SECP256K1_ORDER, SECP256K1_HALF_ORDER))
            return false;
        secp256k1_ecdsa_signature sig;
        if (!secp256k1_ecdsa_signature_parse_compact(secp256k1_context_static,
                                                     &sig, signature.data()))
            return false;
        return secp256k1_ecdsa_verify(secp256k1_context_static, &sig,
                                      message.data(), &parsed) == 1;
    }
    // Profile 0: 32-byte x-only key.
    secp256k1_xonly_pubkey ParseDataXOnlyKey(std::span<const uint8_t> key) {
        secp256k1_xonly_pubkey parsed;
        if (key.size() != 32 ||
            !secp256k1_xonly_pubkey_parse(secp256k1_context_static, &parsed,
                                          key.data()))
            throw VmFailure("CHECKDATASIG x-only key encoding");
        return parsed;
    }
    // Profile 0 signature: BIP340 over the exact 32 message bytes.
    bool VerifyDataBip340Signature(const secp256k1_xonly_pubkey &parsed,
                                   std::span<const uint8_t> signature,
                                   std::span<const uint8_t> message) {
        return signature.size() == 64 &&
               secp256k1_schnorrsig_verify(secp256k1_context_static,
                                           signature.data(), message.data(),
                                           message.size(), &parsed) == 1;
    }

    // Profile 2: strict prime-subgroup Ed25519. This is not a library's
    // default (cofactored) verifier. Points use RFC 8032 canonical decoding;
    // S must be < L; A and R must be non-identity and satisfy [L]P = identity;
    // the accepted equation is the uncofactored [S]B = R + [h]A with
    // h = SHA512(R || A || message).
    struct EdBn {
        BIGNUM *n;
        EdBn() : n(VM_TEST_CRYPTO_FAIL(EdAllocation) ? nullptr : BN_new()) {
            if (!n)
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
        }
        explicit EdBn(BIGNUM *owned) : n(owned) {
            if (!n)
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
        }
        ~EdBn() { BN_free(n); }
        EdBn(const EdBn &) = delete;
        EdBn &operator=(const EdBn &) = delete;
        EdBn(EdBn &&other) noexcept : n(other.n) { other.n = nullptr; }
        EdBn &operator=(EdBn &&other) noexcept {
            if (this != &other) {
                BN_free(n);
                n = other.n;
                other.n = nullptr;
            }
            return *this;
        }
    };
    struct EdPoint {
        EdBn x, y, z, t;
    };
    struct Ed25519 {
        BN_CTX *ctx;
        EdBn p, l, d, d2, i, exp, bx, by;
        explicit Ed25519()
            : ctx(BN_CTX_new()), p(Hex("7fffffffffffffffffffffffffffffff"
                                       "ffffffffffffffffffffffffffffffed")),
              l(Hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")),
              d(Hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")),
              d2(),
              i(Hex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0")),
              exp(Hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe")),
              bx(Hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")),
              by(Hex("6666666666666666666666666666666666666666666666666666666666666658")) {
            if (!ctx)
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
            Require(BN_mod_add(d2.n, d.n, d.n, p.n, ctx) == 1);
        }
        ~Ed25519() { BN_CTX_free(ctx); }
        Ed25519(const Ed25519 &) = delete;
        Ed25519 &operator=(const Ed25519 &) = delete;
        static EdBn Hex(const char *digits) {
            BIGNUM *value = nullptr;
            if (BN_hex2bn(&value, digits) <= 0)
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
            return EdBn(value);
        }
        void Require(bool ok) const {
            if (!ok)
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
        }
        EdBn Mod(const BIGNUM *a, const BIGNUM *b) {
            EdBn out;
            Require(BN_mod_mul(out.n, a, b, p.n, ctx) == 1);
            return out;
        }
        EdBn Add(const BIGNUM *a, const BIGNUM *b) {
            EdBn out;
            Require(BN_mod_add(out.n, a, b, p.n, ctx) == 1);
            return out;
        }
        EdBn Sub(const BIGNUM *a, const BIGNUM *b) {
            EdBn out;
            Require(BN_mod_sub(out.n, a, b, p.n, ctx) == 1);
            return out;
        }
        EdBn Inv(const BIGNUM *a) {
            EdBn out;
            if (!BN_mod_inverse(out.n, a, p.n, ctx))
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
            return out;
        }
        // RFC 8032 square root of u/v for p ≡ 5 (mod 8); nullopt-as-false.
        bool SqrtRatio(const BIGNUM *u, const BIGNUM *v, EdBn &root) {
            EdBn ratio = Mod(u, Inv(v).n);
            Require(BN_mod_exp(root.n, ratio.n, exp.n, p.n, ctx) == 1);
            EdBn vx2 = Mod(v, Mod(root.n, root.n).n);
            if (BN_cmp(vx2.n, u) == 0) return true;
            EdBn neg;
            Require(BN_mod_sub(neg.n, p.n, u, p.n, ctx) == 1);
            if (BN_cmp(vx2.n, neg.n) != 0) return false;
            EdBn adjusted = Mod(root.n, i.n);
            Require(BN_copy(root.n, adjusted.n) != nullptr);
            return true;
        }
        bool Decode(std::span<const uint8_t> bytes, EdPoint &out) {
            if (!BN_lebin2bn(bytes.data(), int(bytes.size()), out.y.n))
                throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                                VmStatus::OperationalError);
            const int sign = BN_is_bit_set(out.y.n, 255);
            if (sign) BN_clear_bit(out.y.n, 255);
            if (BN_cmp(out.y.n, p.n) >= 0) return false;
            EdBn y2 = Mod(out.y.n, out.y.n);
            EdBn one;
            Require(BN_one(one.n) == 1);
            EdBn u = Sub(y2.n, one.n);
            EdBn v = Add(Mod(d.n, y2.n).n, one.n);
            if (!SqrtRatio(u.n, v.n, out.x)) return false;
            if (BN_is_zero(out.x.n) && sign) return false;
            if (BN_is_odd(out.x.n) != sign) {
                Require(BN_mod_sub(out.x.n, p.n, out.x.n, p.n, ctx) == 1);
            }
            Require(BN_one(out.z.n) == 1);
            out.t = Mod(out.x.n, out.y.n);
            return true;
        }
        EdPoint Identity() {
            EdPoint id;
            BN_zero(id.x.n);
            Require(BN_one(id.y.n) == 1 && BN_one(id.z.n) == 1);
            BN_zero(id.t.n);
            return id;
        }
        bool IsIdentity(const EdPoint &point) {
            return BN_is_zero(point.x.n) && BN_cmp(point.y.n, point.z.n) == 0;
        }
        bool Equal(const EdPoint &a, const EdPoint &b) {
            EdBn ax_bz = Mod(a.x.n, b.z.n);
            EdBn bx_az = Mod(b.x.n, a.z.n);
            if (BN_cmp(ax_bz.n, bx_az.n) != 0) return false;
            EdBn ay_bz = Mod(a.y.n, b.z.n);
            EdBn by_az = Mod(b.y.n, a.z.n);
            return BN_cmp(ay_bz.n, by_az.n) == 0;
        }
        // RFC 8032 §5.1.4 complete extended twisted Edwards addition.
        EdPoint Combine(const EdPoint &p1, const EdPoint &p2) {
            EdBn a = Mod(Sub(p1.y.n, p1.x.n).n, Sub(p2.y.n, p2.x.n).n);
            EdBn b = Mod(Add(p1.y.n, p1.x.n).n, Add(p2.y.n, p2.x.n).n);
            EdBn c = Mod(Mod(p1.t.n, d2.n).n, p2.t.n);
            EdBn z1z2 = Mod(p1.z.n, p2.z.n);
            EdBn d_val = Add(z1z2.n, z1z2.n);
            EdBn e = Sub(b.n, a.n);
            EdBn f = Sub(d_val.n, c.n);
            EdBn g = Add(d_val.n, c.n);
            EdBn h = Add(b.n, a.n);
            EdPoint out;
            out.x = Mod(e.n, f.n);
            out.y = Mod(g.n, h.n);
            out.t = Mod(e.n, h.n);
            out.z = Mod(f.n, g.n);
            return out;
        }
        EdPoint Scale(const BIGNUM *scalar, const EdPoint &base) {
            EdPoint result = Identity();
            EdPoint acc;
            Require(BN_copy(acc.x.n, base.x.n) && BN_copy(acc.y.n, base.y.n) &&
                    BN_copy(acc.z.n, base.z.n) && BN_copy(acc.t.n, base.t.n));
            for (int bit = 0, nbits = BN_num_bits(scalar); bit < nbits; ++bit) {
                if (BN_is_bit_set(scalar, bit)) result = Combine(result, acc);
                acc = Combine(acc, acc);
            }
            return result;
        }
        bool InPrimeSubgroup(const EdPoint &point) {
            if (IsIdentity(point)) return false;
            return IsIdentity(Scale(l.n, point));
        }
    };
    // The base point B.
    EdPoint Ed25519Base(Ed25519 &curve) {
        EdPoint base;
        if (!BN_copy(base.x.n, curve.bx.n) || !BN_copy(base.y.n, curve.by.n) ||
            BN_one(base.z.n) != 1)
            throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                            VmStatus::OperationalError);
        base.t = curve.Mod(base.x.n, base.y.n);
        return base;
    }
    // Profile 2 key: a canonical RFC 8032 point encoding. A key that decodes
    // but is not in the prime-order subgroup is well formed; no signature
    // verifies under it.
    void CheckEd25519Key(Ed25519 &curve, std::span<const uint8_t> key,
                         EdPoint &point) {
        if (key.size() != 32 || !curve.Decode(key, point))
            throw VmFailure("CHECKDATASIG Ed25519 key encoding");
    }
    // Everything the strict rule asks of one signature except its equation:
    // a canonical R, S < L, A and R in the prime-order subgroup (neither the
    // identity), and h = SHA512(R || A || message) mod L. False when any of
    // them fails, so the signature does not verify. `public_key` is `key`
    // decoded by CheckEd25519Key.
    struct Ed25519Terms {
        EdPoint commitment;
        EdBn scalar, challenge;
    };
    bool Ed25519Prepare(Ed25519 &curve, const EdPoint &public_key,
                        std::span<const uint8_t> key,
                        std::span<const uint8_t> signature,
                        std::span<const uint8_t> message, Ed25519Terms &out) {
        if (signature.size() != 64 ||
            !curve.Decode(std::span(signature.data(), 32), out.commitment))
            return false;
        if (!BN_lebin2bn(signature.data() + 32, 32, out.scalar.n))
            throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                            VmStatus::OperationalError);
        if (BN_cmp(out.scalar.n, curve.l.n) >= 0 ||
            !curve.InPrimeSubgroup(public_key) ||
            !curve.InPrimeSubgroup(out.commitment))
            return false;
        std::array<uint8_t, 64> digest{};
        unsigned int len = 0;
        std::array<uint8_t, 96> preimage{};
        std::copy_n(signature.begin(), 32, preimage.begin());
        std::copy_n(key.begin(), 32, preimage.begin() + 32);
        std::copy(message.begin(), message.end(), preimage.begin() + 64);
        if (VM_TEST_CRYPTO_FAIL(Digest) ||
            !EVP_Digest(preimage.data(), preimage.size(), digest.data(), &len,
                        EVP_sha512(), nullptr) ||
            len != 64)
            throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                            VmStatus::OperationalError);
        if (!BN_lebin2bn(digest.data(), 64, out.challenge.n) ||
            BN_mod(out.challenge.n, out.challenge.n, curve.l.n, curve.ctx) != 1)
            throw VmFailure("CHECKDATASIG Ed25519 arithmetic",
                            VmStatus::OperationalError);
        return true;
    }
    // Profile 2 signature, checked alone: the uncofactored [S]B = R + [h]A.
    bool VerifyEd25519Signature(Ed25519 &curve, const EdPoint &public_key,
                                std::span<const uint8_t> key,
                                std::span<const uint8_t> signature,
                                std::span<const uint8_t> message) {
        Ed25519Terms terms;
        if (!Ed25519Prepare(curve, public_key, key, signature, message, terms))
            return false;
        EdPoint left = curve.Scale(terms.scalar.n, Ed25519Base(curve));
        EdPoint right = curve.Combine(
            terms.commitment, curve.Scale(terms.challenge.n, public_key));
        return curve.Equal(left, right);
    }
    // Profile 2 signatures checked together. Each one first passes every
    // check of Ed25519Prepare on its own, exactly as when it is checked
    // alone; only the equations are combined. With weights z_i (z_0 = 1,
    // the others drawn in [1, 2^128] after the batch is fixed) the batch
    // holds when
    //     [sum z_i S_i mod L] B = sum [z_i] R_i + sum [z_i h_i mod L] A_i.
    // Every point is then in the prime-order subgroup, a cyclic group of
    // prime order L > 2^252, so each E_i = [S_i]B - R_i - [h_i]A_i is a
    // multiple of B. If every E_i is the identity (every signature verifies
    // alone) the sum is too: a valid batch is never refused. One bad
    // signature cannot cancel alone. For multiple failures choose a
    // nonidentity E_j with j > 0. Fixing the other weights, at most one value
    // of z_j mod L makes the sum the identity, and the 2^128 values z_j is
    // drawn from are distinct mod L, so an invalid batch passes with
    // probability at most 2^-128. This is the bound of BIP340 batch
    // verification. A refused batch says nothing about which signature
    // failed: callers check each signature alone to find it.
    bool VerifyEd25519Batch(std::span<const DeferredSigItem *const> items) {
        if (items.empty()) return true;
        Ed25519 curve;
        const auto weights =
            GenerateBatchRandomizers(items.size(), "Lotus/ed25519-batch");
        struct Term {
            EdPoint point;
            EdBn scalar;
        };
        std::vector<Term> terms;
        terms.reserve(2 * items.size() + 1);
        EdBn sum;
        BN_zero(sum.n);
        for (size_t i = 0; i < items.size(); ++i) {
            const DeferredSigItem &item = *items[i];
            const std::span<const uint8_t> key(item.key.data(), item.key_size);
            const std::span<const uint8_t> signature(item.sig.data(), 64);
            const std::span<const uint8_t> message(item.msg.data(), 32);
            EdPoint public_key;
            if (key.size() != 32 || !curve.Decode(key, public_key))
                return false;
            Ed25519Terms prepared;
            if (!Ed25519Prepare(curve, public_key, key, signature, message,
                                prepared))
                return false;
            EdBn weight;
            if (i == 0) {
                curve.Require(BN_one(weight.n) == 1);
            } else {
                const auto z = Ed25519BatchWeight(weights.data() + 32 * i);
                curve.Require(BN_bin2bn(z.data(), z.size(), weight.n) != nullptr);
            }
            EdBn zs, zh;
            curve.Require(BN_mod_mul(zs.n, weight.n, prepared.scalar.n,
                                     curve.l.n, curve.ctx) == 1 &&
                          BN_mod_add(sum.n, sum.n, zs.n, curve.l.n,
                                     curve.ctx) == 1 &&
                          BN_mod_mul(zh.n, weight.n, prepared.challenge.n,
                                     curve.l.n, curve.ctx) == 1);
            terms.push_back({std::move(prepared.commitment), std::move(weight)});
            terms.push_back({std::move(public_key), std::move(zh)});
        }
        // -[sum]B = [L - sum]B, since B has order L.
        EdBn negated;
        curve.Require(BN_mod_sub(negated.n, curve.l.n, sum.n, curve.l.n,
                                 curve.ctx) == 1);
        terms.push_back({Ed25519Base(curve), std::move(negated)});
        // Straus: one shared run of doublings over the widest scalar.
        int bits = 0;
        for (const auto &term : terms)
            bits = std::max(bits, BN_num_bits(term.scalar.n));
        EdPoint total = curve.Identity();
        for (int bit = bits - 1; bit >= 0; --bit) {
            total = curve.Combine(total, total);
            for (const auto &term : terms)
                if (BN_is_bit_set(term.scalar.n, bit))
                    total = curve.Combine(total, term.point);
        }
        return curve.IsIdentity(total);
    }

    // Verifies data signatures CHECKDATASIGVERIFY left to the batch: profile
    // 2 together (VerifyEd25519Batch), profiles 1 and 3 one by one. True
    // only when every one verifies. A failure of the arithmetic counts as a
    // failed check; the caller then checks each script alone.
    // CHECKSHRINCSVERIFY's deferred checks: each signature alone, as there
    // is no batch equation. True only when every one verifies.
    bool VerifyDeferredShrincsSignatures(
        std::span<const DeferredShrincsItem> items) {
        for (const DeferredShrincsItem &item : items)
            if (!item.msg || !item.sig || !item.ctx ||
                !VerifyShrincsSignature(*item.msg, *item.sig, *item.ctx,
                                        item.pubkey, item.mode))
                return false;
        return true;
    }
    bool VerifyDeferredDataSignatures(std::span<const DeferredSigItem> items) {
        try {
            std::vector<const DeferredSigItem *> ed25519;
            for (const DeferredSigItem &item : items) {
                const std::span<const uint8_t> key(item.key.data(),
                                                   item.key_size);
                const std::span<const uint8_t> signature(item.sig.data(), 64);
                const std::span<const uint8_t> message(item.msg.data(), 32);
                switch (item.algorithm) {
                    case 1:
                        // The VM has found the key on the curve; an import
                        // that fails is a failed check.
                        if (!VerifyP256Signature(key, signature, message))
                            return false;
                        break;
                    case 2:
                        ed25519.push_back(&item);
                        break;
                    case 3: {
                        secp256k1_pubkey parsed;
                        std::copy(item.parsed_key.begin(),
                                  item.parsed_key.end(), parsed.data);
                        if (!VerifySecp256k1Signature(parsed, signature,
                                                      message))
                            return false;
                        break;
                    }
                    default:
                        return false;
                }
            }
            return VerifyEd25519Batch(ed25519);
        } catch (const VmFailure &) {
            return false;
        } catch (const std::bad_alloc &) {
            return false;
        }
    }

    struct WotsPkParams {
        uint8_t hash_alg = 0;   // 0 = SHA-256, 1 = BLAKE3
        uint8_t n = 16;         // 16 or 32
        uint8_t b = 4;          // 2, 4, or 8
        uint16_t w = 16;        // 1 << b
        uint8_t mode = 0;       // 0 = WOTS-TW, 1 = WOTS+C, 2 = Plain WOTS
        uint8_t adrs_mode = 0;  // 0 = untweaked (iff mode == 2), 1 = tweaked
        uint32_t target_sum = 0;
        size_t len1 = 0;
        size_t len2 = 0;
        size_t L = 0;
        size_t s_max = 0;
        size_t c_T = 0;
    };

    std::optional<WotsPkParams> DecodeWotsPkParams(Int raw) {
        if (raw < 0 || raw >= (Int(1) << 25)) return std::nullopt;
        const uint32_t v = uint32_t(raw);
        const uint8_t hash_alg = uint8_t(v & 0x3u);
        if (hash_alg > 1) return std::nullopt;
        const uint8_t n_code = uint8_t((v >> 2) & 0x1u);
        const uint8_t n = n_code ? 32 : 16;
        const uint8_t w_code = uint8_t((v >> 3) & 0x3u);
        if (w_code > 2) return std::nullopt;
        const uint8_t b = uint8_t(2u << w_code);
        const uint16_t w = uint16_t(1u << b);
        const uint8_t mode = uint8_t((v >> 5) & 0x3u);
        if (mode > 2) return std::nullopt;
        const uint8_t adrs_mode = uint8_t((v >> 7) & 0x3u);
        if (adrs_mode > 1) return std::nullopt;
        if ((adrs_mode == 0) != (mode == 2)) return std::nullopt;
        if (mode == 2 && n_code != 1) return std::nullopt;
        const uint32_t target_sum = (v >> 9) & 0xffffu;
        const size_t len1 = (8u * n) / b;
        size_t len2 = 0;
        if (mode != 1) {
            const size_t max_cs = len1 * size_t(w - 1);
            const unsigned bits = std::bit_width(max_cs);
            len2 = (bits + b - 1) / b;
        }
        const size_t L = len1 + len2;
        const size_t max_sum = L * size_t(w - 1);
        if (mode == 1) {
            if (target_sum < 1 || target_sum > max_sum - 1) return std::nullopt;
        } else {
            if (target_sum != 0) return std::nullopt;
        }
        const size_t s_max = mode == 1 ? (max_sum - target_sum) : max_sum;
        const size_t c_T = (22u + L * n + 9u + 63u) / 64u;
        return WotsPkParams{hash_alg, n,    b,    w,     mode, adrs_mode,
                            target_sum, len1, len2, L, s_max, c_T};
    }

    struct TweakMerkleParams {
        uint8_t hash_alg = 0;   // 0 = SHA-256, 1 = BLAKE3
        uint8_t n = 16;         // 16 or 32
        uint8_t adrs_mode = 0;  // 0 = FXMSS prefix-update, 1 = XMSS/FORS payload-update
        bool hash_leaf = false;
    };

    std::optional<TweakMerkleParams> DecodeTweakMerkleParams(Int raw) {
        if (raw < 0 || raw > 31) return std::nullopt;
        const uint32_t v = uint32_t(raw);
        const uint8_t hash_alg = uint8_t(v & 0x3u);
        if (hash_alg > 1) return std::nullopt;
        const uint8_t n = ((v >> 2) & 0x1u) ? 32 : 16;
        const uint8_t adrs_mode = uint8_t((v >> 3) & 0x1u);
        const bool hash_leaf = ((v >> 4) & 0x1u) != 0;
        return TweakMerkleParams{hash_alg, n, adrs_mode, hash_leaf};
    }

    std::vector<uint16_t> Base2b(std::span<const uint8_t> x, uint8_t b,
                                 size_t out_len) {
        std::vector<uint16_t> out;
        out.reserve(out_len);
        if (b == 8) {
            for (uint8_t byte : x) out.push_back(byte);
        } else if (b == 4) {
            for (uint8_t byte : x) {
                out.push_back(uint16_t((byte >> 4) & 0xfu));
                out.push_back(uint16_t(byte & 0xfu));
            }
        } else { // b == 2
            for (uint8_t byte : x) {
                out.push_back(uint16_t((byte >> 6) & 0x3u));
                out.push_back(uint16_t((byte >> 4) & 0x3u));
                out.push_back(uint16_t((byte >> 2) & 0x3u));
                out.push_back(uint16_t(byte & 0x3u));
            }
        }
        return out;
    }

    // Pre-compress Block 0 (seed_pad, 64 bytes) for BLAKE3 so subsequent
    // tweaked hash steps never re-compress the 64-byte seed prefix. Callers
    // always absorb >= 38 bytes after this midstate.
    blake3_hasher InitBlake3SeedMidstate(const std::array<uint8_t, 64> &seed_pad) {
        blake3_hasher mid;
        blake3_hasher_init(&mid);
        blake3_hasher_update(&mid, seed_pad.data(), seed_pad.size());
        const uint8_t dummy = 0;
        blake3_hasher_update(&mid, &dummy, 1);
        mid.chunk.buf_len = 0;
        mid.chunk.buf[0] = 0;
        return mid;
    }

#include "vm_cost.inc"

    class Machine {
        const std::vector<Instruction> &code;
        const VmProfile &profile;
        const VmCostProfile &cost_profile;
        uint16_t input_count;
        uint16_t output_count;
        const VmExecutionContext *context;
        const PreparedSigningContext *prepared_signing;
        BatchSigCollector *batch_sigs;
        // A script may use the same large operand for several deferred
        // checks. Keep one immutable copy per distinct value per invocation.
        using Operand = std::shared_ptr<const VmBytes>;
        struct OperandLess {
            bool operator()(const Operand &a, const Operand &b) const {
                return *a < *b;
            }
        };
        std::set<Operand, OperandLess> shrincs_operands;
        Operand ShareOperand(const VmBytes &value) {
            return *shrincs_operands.insert(
                std::make_shared<const VmBytes>(value)).first;
        }
        // Set only by the simulation evaluator (vm_simulation.h).
        detail::VmSimulationHooks *const simulation;
        std::span<const uint8_t> active_script;
        std::optional<Hash> cached_txid;
        std::optional<VmAssetTotalsMap> local_asset_totals;
        // Effects of this invocation, committed by the caller on success.
        DeferredRecords staged_effects;
        size_t mint_count;
        std::vector<VmBytes> stack;
        std::vector<VmBytes> alternate;
        size_t bytes = 0;
        size_t steps = 0;
        VmCostUnits executed_cost = 0;
        bool tracking_step = false;
        // The signature algorithm CHECKDATASIG ran with, which sets its price.
        std::optional<Int> step_selector;
        std::vector<size_t> step_operands;
        std::vector<size_t> step_results;

        void Charge(VmCostUnits delta) {
            executed_cost = RawAdd(executed_cost, delta);
        }
        VmCostUnits MerkleStepCost(Int selector) const {
            if (cost_profile.approved_pricing)
                return selector >= 0 && selector <= 3
                           ? APPROVED_MERKLE_STEP[size_t(selector)]
                           : *std::max_element(APPROVED_MERKLE_STEP.begin(),
                                               APPROVED_MERKLE_STEP.end());
            const std::array<size_t, 1> tagged{96}, pair{64};
            const std::array<size_t, 1> digest{32};
            const std::array<VmCostUnits, 4> cost{
                OpCost(0xba, tagged, digest, cost_profile, false),
                OpCost(0xba, pair, digest, cost_profile, false),
                OpCost(0xb8, pair, digest, cost_profile, false),
                OpCost(0xb9, pair, digest, cost_profile, false)};
            if (selector >= 0 && selector <= 3) return cost[size_t(selector)];
            return *std::max_element(cost.begin(), cost.end());
        }

        VmBytes Pop() {
            if (stack.empty()) throw VmFailure("stack underflow");
            VmBytes value = std::move(stack.back());
            bytes -= value.size();
            stack.pop_back();
            if (tracking_step) step_operands.push_back(value.size());
            return value;
        }
        void Push(VmBytes value, bool to_alt = false) {
            auto &target = to_alt ? alternate : stack;
            const size_t cap =
                to_alt ? profile.max_altstack_items : profile.max_stack_items;
            if (value.size() > profile.max_element_bytes ||
                target.size() >= cap ||
                value.size() > profile.max_vm_bytes - bytes)
                throw VmFailure("stack bound exceeded");
            if (tracking_step && !to_alt) step_results.push_back(value.size());
            bytes += value.size();
            target.push_back(std::move(value));
        }
        void Require(size_t n) const {
            if (stack.size() < n) throw VmFailure("stack underflow");
        }
        void Tick() {
            if (++steps > profile.max_steps)
                throw VmFailure("step bound exceeded",
                                VmStatus::OperationalError);
        }
        size_t Index(Int value, size_t bound) const {
            if (value < 0 || value >= Int(bound))
                throw VmFailure("introspection index out of range");
            return size_t(value);
        }
        const VmExecutionContext &Context() const {
            if (!context)
                throw VmFailure("introspection needs authenticated context",
                                true);
            return *context;
        }
        const Output &CoinAt(Int index) const {
            const auto &ctx = Context();
            const size_t i = Index(index, ctx.tx.inputs.size());
            if (!ctx.tx.inputs[i].SpendsCoin() || !ctx.resolved[i])
                throw VmFailure("UTXO read at nonspend input");
            return *ctx.resolved[i];
        }
        // READCOIN: field `field` of read coin `index`.
        VmBytes ReadCoinField(Int index, Int field) const {
            const auto &ctx = Context();
            const size_t j = Index(index, ctx.tx.reads.size());
            if (!ctx.reads || ctx.reads->size() != ctx.tx.reads.size() ||
                !(*ctx.reads)[j])
                throw VmFailure("read coin unavailable",
                                VmStatus::OperationalError);
            const Output &coin = *(*ctx.reads)[j];
            const ReadInput &read = ctx.tx.reads[j];
            switch (field) {
            case 0: return Number(coin.flags);
            case 1: return Number(coin.value);
            case 2:
                return coin.HasToken()
                           ? VmBytes(coin.token_id.begin(), coin.token_id.end())
                           : VmBytes(32);
            case 3:
                return coin.HasState() ? VmBytes(coin.state_root.begin(),
                                                 coin.state_root.end())
                                       : VmBytes(32);
            case 4: return Number(coin.branches.size());
            case 5: case 6: case 7: case 8: {
                const auto &root =
                    coin.branches[Index(field - 5, coin.branches.size())];
                return VmBytes(root.begin(), root.end());
            }
            case 9: return Number(coin.paths.size());
            case 10: {
                VmBytes encoded;
                std::string error;
                if (!EncodeCoinOutput(coin, encoded, error))
                    throw VmFailure("coin encoding unavailable",
                                    VmStatus::OperationalError);
                return encoded;
            }
            case 11:
                return VmBytes(read.prev_txid.begin(), read.prev_txid.end());
            case 12: return Number(read.prev_index);
            default: throw VmFailure("read coin field");
            }
        }
        const Input &InputAt(Int index) const {
            const auto &tx = Context().tx;
            return tx.inputs[Index(index, tx.inputs.size())];
        }
        const Output &OutputAt(Int index) const {
            const auto &ctx = Context();
            return ctx.tx.outputs[Index(index, ctx.tx.outputs.size())];
        }
        VmBytes PathBytes(const std::vector<uint8_t> &path) const {
            if (path.size() > MAX_OUTPUT_BRANCHES)
                throw VmFailure("path width");
            VmBytes encoded{uint8_t(path.size())};
            encoded.insert(encoded.end(), path.begin(), path.end());
            return encoded;
        }
        VmBytes OutputBytes(const Output &output) const {
            VmBytes encoded;
            std::string error;
            if (!EncodeOutput(output, encoded, error))
                throw VmFailure("output encoding unavailable",
                                VmStatus::OperationalError);
            return encoded;
        }
        bool ExclusiveBranch(const Output &output, const VmBytes &root) const {
            if (!RequiresBranch(output, root)) return false;
            for (const auto &path : output.paths)
                if (path.size() == 1 &&
                    std::equal(root.begin(), root.end(),
                               output.branches[path.front()].begin()))
                    return true;
            return false;
        }
        bool ContinuesBranch(const Output &output, const VmBytes &new_root) const {
            const auto &ctx = Context();
            if (ctx.tx.inputs[ctx.input_index].flags != 1)
                throw VmFailure("continuation requires spend");
            if (new_root.size() != 32)
                throw VmFailure("continuation root width");
            if (output.IsBurn()) return false;
            const auto &coin = *ctx.resolved[ctx.input_index];
            const auto &input = ctx.tx.inputs[ctx.input_index];
            const size_t branch_index =
                coin.paths[input.path_index][ctx.witness_index];
            if (output.paths != coin.paths ||
                output.branches.size() != coin.branches.size())
                return false;
            for (size_t i = 0; i < coin.branches.size(); ++i) {
                if (i == branch_index) {
                    if (!std::equal(new_root.begin(), new_root.end(),
                                    output.branches[i].begin()))
                        return false;
                } else if (output.branches[i] != coin.branches[i]) {
                    return false;
                }
            }
            return true;
        }
        bool RequiresBranch(const Output &output, const VmBytes &root) const {
            if (root.size() != 32 || output.IsBurn() || output.paths.empty())
                return false;
            for (const auto &path : output.paths) {
                bool found = false;
                for (const auto branch_index : path) {
                    if (branch_index < output.branches.size() &&
                        std::equal(root.begin(), root.end(),
                                   output.branches[branch_index].begin()))
                        found = true;
                }
                if (!found) return false;
            }
            return true;
        }
        // The one transaction-signature rule (P01), shared by CHECKSIG,
        // CHECKSIGVERIFY, CHECKMULTISIG and CHECKMULTISIGVERIFY. A key that
        // is not a 32-byte x-only point is a script error, checked before
        // the signature. The signature verifies only if it is 64 bytes (mode
        // 00) or 65 bytes ending in mode 01 or 02, which only a spend may
        // use (mode 02 needs the paired output), and passes BIP340 over the
        // mode's message. Any other operand, the empty one included, is
        // False without a cryptographic check. `deferrable` says the caller
        // rejects the script on False, so the check may be left to the
        // batch collector (Deferred).
        enum class SigCheck { Valid, False, Deferred, Assumed };
        SigCheck CheckTransactionSignature(const VmBytes &key,
                                           const VmBytes &signature,
                                           bool deferrable) {
            if (!context)
                throw VmFailure("CHECKSIG needs authenticated context", true);
            secp256k1_xonly_pubkey parsed;
            if (key.size() != 32 ||
                !secp256k1_xonly_pubkey_parse(secp256k1_context_static,
                                              &parsed, key.data()))
                throw VmFailure("CHECKSIG key encoding");
            const uint8_t mode =
                signature.size() == 65 ? signature.back() : 0;
            const bool mint =
                context->tx.inputs[context->input_index].flags == 3;
            if ((signature.size() != 64 && signature.size() != 65) ||
                (signature.size() == 65 && (mode == 0 || mode > 2)) ||
                (mode && mint) ||
                (mode == 2 &&
                 context->input_index >= context->tx.outputs.size()))
                return SigCheck::False;
            Hash message;
            std::string error;
            if (!SigningMessage(*prepared_signing, context->input_index,
                                context->witness_index, mode,
                                context->positive_delta, message, error))
                throw VmFailure("CHECKSIG message unavailable",
                                VmStatus::OperationalError);
            if (simulation && simulation->AssumeSignatures()) {
                simulation->SigningRequest(false, mode, key, message);
                return SigCheck::Assumed;
            }
            if (batch_sigs && deferrable) {
                batch_sigs->AddParsed(std::span<const uint8_t, 32>(key.data(), 32),
                                      parsed.data, signature, message);
                return SigCheck::Deferred;
            }
            const auto *verifier = context->signature_verifier;
            if (verifier && verifier->verify_bip340)
                return verifier->verify_bip340(verifier->opaque, key, signature,
                                               message, mint) ==
                               SignatureStatus::Valid
                           ? SigCheck::Valid
                           : SigCheck::False;
            // The key is parsed above; the 64-byte prefix is the signature.
            return secp256k1_schnorrsig_verify(secp256k1_context_static,
                                               signature.data(), message.data(),
                                               message.size(), &parsed) == 1
                       ? SigCheck::Valid
                       : SigCheck::False;
        }
        // CHECKDATASIG and CHECKDATASIGVERIFY after their algorithm and
        // message checks: the profile's key check (a script error), then
        // whether the signature verifies. `deferrable` (CHECKDATASIGVERIFY)
        // lets a profile 1 to 3 check go to the batch collector; the answer
        // is then true and the batch rejects the transaction if it was not.
        // ML-DSA (profiles 4 to 6) is always checked here, inline.
        bool CheckDataSignature(uint8_t algorithm, const VmBytes &key,
                                const VmBytes &message,
                                const VmBytes &signature, bool deferrable) {
            std::optional<secp256k1_xonly_pubkey> xonly;
            std::optional<secp256k1_pubkey> k1;
            std::optional<Ed25519> curve;
            EdPoint ed_key;
            switch (algorithm) {
                case 0:
                    xonly = ParseDataXOnlyKey(key);
                    break;
                case 1:
                    CheckP256Key(key);
                    break;
                case 2:
                    curve.emplace();
                    CheckEd25519Key(*curve, key, ed_key);
                    break;
                case 3:
                    k1 = ParseSecp256k1Key(key);
                    break;
                default:
                    CheckMlDsaKey(algorithm, key);
                    break;
            }
            if (signature.size() != DataSignatureBytes(algorithm)) return false;
            if (simulation && simulation->AssumeSignatures()) {
                Hash digest;
                std::copy(message.begin(), message.end(), digest.begin());
                simulation->SigningRequest(true, algorithm, key, digest);
                return true;
            }
            // ML-DSA is not batched and is checked inline in both forms.
            if (deferrable && batch_sigs && algorithm <= 3) {
                Hash digest;
                std::copy(message.begin(), message.end(), digest.begin());
                if (algorithm == 0) {
                    batch_sigs->AddParsed(
                        std::span<const uint8_t, 32>(key.data(), 32),
                        xonly->data, signature, digest);
                    return true;
                }
                DeferredSigItem item;
                item.algorithm = algorithm;
                item.key_size = uint8_t(key.size());
                std::copy(key.begin(), key.end(), item.key.begin());
                if (k1)
                    std::copy(std::begin(k1->data), std::end(k1->data),
                              item.parsed_key.begin());
                std::copy(signature.begin(), signature.end(), item.sig.begin());
                item.msg = digest;
                batch_sigs->AddDeferred(item, VerifyDeferredDataSignatures);
                return true;
            }
            switch (algorithm) {
                case 0:
                    return VerifyDataBip340Signature(*xonly, signature, message);
                case 1:
                    return VerifyP256Signature(key, signature, message);
                case 2:
                    return VerifyEd25519Signature(*curve, ed_key, key,
                                                  signature, message);
                case 3:
                    return VerifySecp256k1Signature(*k1, signature, message);
                default:
                    return MlDsaVerify(MlDsaProfile(algorithm), key, message,
                                       {}, signature);
            }
        }
        // CHECKSHRINCS and CHECKSHRINCSVERIFY after their operand checks:
        // whether the signature verifies under BIP 363. `deferrable`
        // (CHECKSHRINCSVERIFY) leaves a well-framed signature to the
        // collector, which checks it after the scripts; the answer is then
        // true and the collector rejects the transaction if it was not.
        bool CheckShrincsSignature(uint8_t mode, const VmBytes &pubkey,
                                   const VmBytes &shrincs_ctx,
                                   const VmBytes &message,
                                   const VmBytes &signature, bool deferrable) {
            if (!CheckShrincsSignatureFraming(signature, mode)) return false;
            if (simulation && simulation->AssumeSignatures()) {
                simulation->ShrincsSigningRequest(mode, pubkey, message,
                                                  shrincs_ctx);
                return true;
            }
            if (deferrable && batch_sigs) {
                DeferredShrincsItem item;
                item.mode = mode;
                std::copy(pubkey.begin(), pubkey.end(), item.pubkey.begin());
                item.ctx = ShareOperand(shrincs_ctx);
                item.msg = ShareOperand(message);
                item.sig = ShareOperand(signature);
                batch_sigs->AddShrincsDeferred(std::move(item),
                                               VerifyDeferredShrincsSignatures);
                return true;
            }
            return VerifyShrincsSignature(message, signature, shrincs_ctx,
                                          pubkey, mode);
        }
        // 0=continue; positive value exits that many active loops.
        unsigned Execute(size_t begin, size_t end, unsigned active_loops) {
            for (size_t i = begin; i < end; ++i) {
                Tick();
                const auto &ins = code[i];
                const VmOpcode op = ins.op;
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
                if (vm_size_probe) {
                    VmSizeProbe::Actual seen{i, uint16_t(op), {}, {}};
                    for (const auto &item : stack)
                        seen.main.push_back(item.size());
                    for (const auto &item : alternate)
                        seen.alt.push_back(item.size());
                    vm_size_probe->actual.push_back(std::move(seen));
                }
#endif
                if (op == 0x61 || op == 0x62) {
                    VmBytes cond_bytes = Pop();
                    const std::array<size_t, 1> cond_op{cond_bytes.size()};
                    Charge(OpCost(op, cond_op, {}, cost_profile, false));
                    if (ins.peer != ins.end) {
                        Charge(OpCost(0x63, {}, {}, cost_profile, false));
                    }
                    Charge(OpCost(0x64, {}, {}, cost_profile, false));
                    bool condition = Boolean(cond_bytes);
                    if (op == 0x62) condition = !condition;
                    size_t branch_begin = condition ? i + 1 : ins.peer + 1;
                    size_t branch_end = condition ? ins.peer : ins.end;
                    unsigned signal =
                        Execute(branch_begin, branch_end, active_loops);
                    if (signal) return signal;
                    i = ins.end;
                    continue;
                }
                if (op == 0x69) {
                    VmBytes bound_bytes = Pop();
                    const Int bound = Numeric(bound_bytes);
                    if (bound < 0 || bound > 256)
                        throw VmFailure("loop bound");
                    const std::array<size_t, 1> loop_op{bound_bytes.size()};
                    Charge(OpCost(op, loop_op, {}, cost_profile, false));
                    for (size_t index = 0; index < size_t(bound); ++index) {
                        Tick();
                        Push(Number(index));
                        Charge(OpCost(0x6a, {}, {}, cost_profile, false));
                        unsigned signal =
                            Execute(i + 1, ins.peer, active_loops + 1);
                        if (signal) {
                            if (signal > 1) return signal - 1;
                            break;
                        }
                    }
                    i = ins.peer;
                    continue;
                }
                step_operands.clear();
                step_results.clear();
                step_selector.reset();
                tracking_step = true;
                if (op >= 1 && op <= 0x4c) {
                    Push(ins.data);
                    tracking_step = false;
                    Charge(OpCost(op, step_operands, step_results, cost_profile,
                                  false));
                    continue;
                }
                if (op == 0) {
                    Push(Number(0));
                    tracking_step = false;
                    Charge(OpCost(op, step_operands, step_results, cost_profile,
                                  false));
                    continue;
                }
                if (op >= 0x4d && op <= 0x5d) {
                    Push(Number(op == 0x4d ? -1 : op - 0x4d));
                    tracking_step = false;
                    Charge(OpCost(op, step_operands, step_results, cost_profile,
                                  false));
                    continue;
                }
                switch (op) {
                    case 0x60:
                        break;
                    case 0x65:
                        if (!Boolean(Pop())) throw VmFailure("VERIFY false");
                        break;
                    case 0x66:
                        throw VmFailure("RETURN");
                    case 0x6b: {
                        // N(depth) BREAK: always exits `depth` enclosing
                        // loops.
                        const Int depth = Numeric(Pop());
                        if (depth < 1 || depth > active_loops)
                            throw VmFailure("BREAK depth");
                        tracking_step = false;
                        Charge(OpCost(op, step_operands, step_results,
                                      cost_profile, false));
                        return unsigned(depth);
                    }
                    case 0x6d: {
                        // Boolean(cond) N(depth) COND_BREAK: the depth is
                        // popped and range-checked first, so a bad depth
                        // fails whatever the condition is. N(1) exits
                        // `depth` enclosing loops; N(0) continues.
                        const Int depth = Numeric(Pop());
                        if (depth < 1 || depth > active_loops)
                            throw VmFailure("COND_BREAK depth");
                        if (!Boolean(Pop())) break;
                        tracking_step = false;
                        Charge(OpCost(op, step_operands, step_results,
                                      cost_profile, false));
                        return unsigned(depth);
                    }
                    case 0x70:
                        Push(Pop(), true);
                        break;
                    case 0x71: {
                        if (alternate.empty())
                            throw VmFailure("alternate underflow");
                        VmBytes value = std::move(alternate.back());
                        bytes -= value.size();
                        alternate.pop_back();
                        step_operands.push_back(value.size());
                        Push(std::move(value));
                        break;
                    }
                    case 0x72:
                        Require(2);
                        Pop();
                        Pop();
                        break;
                    case 0x73: {
                        Require(2);
                        auto a = stack[stack.size() - 2];
                        auto b = stack.back();
                        Push(std::move(a));
                        Push(std::move(b));
                        break;
                    }
                    case 0x74: {
                        Require(3);
                        auto a = stack[stack.size() - 3];
                        auto b = stack[stack.size() - 2];
                        auto c = stack.back();
                        Push(std::move(a));
                        Push(std::move(b));
                        Push(std::move(c));
                        break;
                    }
                    case 0x75: {
                        Require(4);
                        auto a = stack[stack.size() - 4];
                        auto b = stack[stack.size() - 3];
                        Push(std::move(a));
                        Push(std::move(b));
                        break;
                    }
                    case 0x76:
                        Require(6);
                        for (auto it = stack.end() - 6; it != stack.end(); ++it)
                            step_operands.push_back(it->size());
                        std::rotate(stack.end() - 6, stack.end() - 4,
                                    stack.end());
                        break;
                    case 0x77:
                        Require(4);
                        for (auto it = stack.end() - 4; it != stack.end(); ++it)
                            step_operands.push_back(it->size());
                        std::rotate(stack.end() - 4, stack.end() - 2,
                                    stack.end());
                        break;
                    case 0x78:
                        Push(Number(stack.size()));
                        break;
                    case 0x79:
                        Pop();
                        break;
                    case 0x7a:
                        Require(1);
                        step_operands.push_back(stack.back().size());
                        Push(stack.back());
                        break;
                    case 0x7b: {
                        Require(2);
                        auto top = Pop();
                        Pop();
                        Push(std::move(top));
                        step_operands.erase(step_operands.begin());
                        step_results.pop_back();
                        break;
                    }
                    case 0x7c:
                        Require(2);
                        step_operands.push_back(stack[stack.size() - 2].size());
                        Push(stack[stack.size() - 2]);
                        break;
                    case 0x7d: {
                        const Int index = Numeric(Pop());
                        if (index < 0 || index >= Int(stack.size()))
                            throw VmFailure("PICK index");
                        const auto &picked =
                            stack[stack.size() - 1 - size_t(index)];
                        step_operands.push_back(picked.size());
                        Push(picked);
                        break;
                    }
                    case 0x7e: {
                        const Int index = Numeric(Pop());
                        if (index < 0 || index >= Int(stack.size()))
                            throw VmFailure("ROLL index");
                        auto item = stack.end() - 1 - size_t(index);
                        step_operands.push_back(item->size());
                        if (i > begin && LiteralValue(&code[i - 1])) {
                            step_results.push_back(item->size());
                        }
                        std::rotate(item, item + 1, stack.end());
                        if (cost_profile.approved_pricing) {
                            Charge(RollDepthCost(size_t(index)));
                        }
                        break;
                    }
                    case 0x7f:
                        Require(3);
                        for (auto it = stack.end() - 3; it != stack.end(); ++it)
                            step_operands.push_back(it->size());
                        std::rotate(stack.end() - 3, stack.end() - 2,
                                    stack.end());
                        break;
                    case 0x80:
                        Require(2);
                        step_operands.push_back(stack[stack.size() - 2].size());
                        step_operands.push_back(stack[stack.size() - 1].size());
                        std::swap(stack[stack.size() - 1],
                                  stack[stack.size() - 2]);
                        break;
                    case 0x81: {
                        Require(2);
                        step_operands.push_back(stack[stack.size() - 2].size());
                        step_operands.push_back(stack[stack.size() - 1].size());
                        auto top = stack.back();
                        std::swap(stack[stack.size() - 1],
                                  stack[stack.size() - 2]);
                        Push(std::move(top));
                        break;
                    }
                    case 0x88: {
                        auto b = Pop(), a = Pop();
                        if (a.size() > profile.max_element_bytes - b.size())
                            throw VmFailure("CAT element bound");
                        a.insert(a.end(), b.begin(), b.end());
                        Push(std::move(a));
                        break;
                    }
                    case 0x89: {
                        const Int offset = Numeric(Pop());
                        auto value = Pop();
                        if (offset < 0 || offset > Int(value.size()))
                            throw VmFailure("SPLIT index");
                        const size_t position = size_t(offset);
                        VmBytes right(value.begin() + position, value.end());
                        value.resize(position);
                        Push(std::move(value));
                        Push(std::move(right));
                        break;
                    }
                    case 0x8a: {
                        const Int width = Numeric(Pop());
                        const BigInt value = NumericBig(Pop());
                        if (width < 0 || width > Int(profile.max_element_bytes))
                            throw VmFailure("NUM2BIN width");
                        Push(value.ToSignedBytes(size_t(width), "NUM2BIN overflow"));
                        break;
                    }
                    case 0x8b: {
                        auto encoded = Pop();
                        if (encoded.size() > VM_MAX_NUMERIC_BYTES)
                            throw VmFailure("BIN2NUM width");
                        const BigInt value = BigInt::FromSignedBytes(encoded);
                        const size_t out_width =
                            std::max<size_t>(VM_MIN_NUMERIC_BYTES, value.MinimalSignedWidth());
                        Push(value.ToSignedBytes(out_width));
                        break;
                    }
                    case 0x8c:
                        Require(1);
                        step_operands.push_back(stack.back().size());
                        Push(Number(stack.back().size()));
                        break;
                    case 0x8d: {
                        auto value = Pop();
                        SimdInvertInPlace(value.data(), value.size());
                        Push(std::move(value));
                        break;
                    }
                    case 0x8e:
                    case 0x8f:
                    case 0x90: {
                        auto b = Pop(), a = Pop();
                        Push(SimdBitwiseBinOp(uint8_t(op), a, b));
                        break;
                    }
                    case 0x91:
                    case 0x92: {
                        auto b = Pop(), a = Pop();
                        Push(Number(a == b));
                        if (op == 0x92) {
                            if (!Boolean(Pop()))
                                throw VmFailure("EQUALVERIFY false");
                            step_operands.pop_back();
                            step_results.pop_back();
                        }
                        break;
                    }
                    case 0x93: {
                        auto b = Pop(), a = Pop();
                        bool a_smaller = a.size() < b.size();
                        for (size_t j = std::max(a.size(), b.size()); j > 0; --j) {
                            const uint8_t ab = j <= a.size() ? a[j - 1] : 0;
                            const uint8_t bb = j <= b.size() ? b[j - 1] : 0;
                            if (ab != bb) {
                                a_smaller = ab < bb;
                                break;
                            }
                        }
                        if (a_smaller) {
                            Push(std::move(a));
                            Push(std::move(b));
                        } else {
                            Push(std::move(b));
                            Push(std::move(a));
                        }
                        break;
                    }
                    case 0x94: {
                        const Int shift = Numeric(Pop());
                        auto value = Pop();
                        const Int bits = Int(value.size()) * 8;
                        VmBytes result(value.size());
                        if (shift > -bits && shift < bits) {
                            const size_t distance = size_t(shift < 0 ? -shift : shift);
                            const size_t whole = distance / 8;
                            const unsigned remain = unsigned(distance % 8);
                            for (size_t j = 0; j < value.size(); ++j) {
                                if (shift >= 0) {
                                    if (j < whole) continue;
                                    const size_t source = j - whole;
                                    result[j] = uint8_t(value[source] << remain);
                                    if (remain && source)
                                        result[j] |= uint8_t(value[source - 1] >>
                                                             (8 - remain));
                                } else {
                                    if (whole > value.size() - j - 1) continue;
                                    const size_t source = j + whole;
                                    result[j] = uint8_t(value[source] >> remain);
                                    if (remain && source + 1 < value.size())
                                        result[j] |= uint8_t(value[source + 1] <<
                                                             (8 - remain));
                                }
                            }
                        }
                        Push(std::move(result));
                        break;
                    }
                    case 0x95: { // SLICE: bytes N(off) N(len) -> bytes[off:off+len]
                        const Int length = Numeric(Pop());
                        const Int offset = Numeric(Pop());
                        auto value = Pop();
                        if (offset < 0 || length < 0 ||
                            offset > Int(value.size()) ||
                            length > Int(value.size()) - offset)
                            throw VmFailure("SLICE bounds");
                        const size_t pos = size_t(offset);
                        const size_t count = size_t(length);
                        VmBytes result(value.begin() + pos,
                                       value.begin() + pos + count);
                        Push(std::move(result));
                        break;
                    }
                    case 0x96: { // SPLICE: bytes repl N(off) N(len) -> bytes'
                        const Int length = Numeric(Pop());
                        const Int offset = Numeric(Pop());
                        auto repl = Pop();
                        auto value = Pop();
                        if (offset < 0 || length < 0 ||
                            offset > Int(value.size()) ||
                            length > Int(value.size()) - offset)
                            throw VmFailure("SPLICE bounds");
                        const size_t pos = size_t(offset);
                        const size_t count = size_t(length);
                        const size_t remaining = value.size() - count;
                        if (remaining > profile.max_element_bytes - repl.size())
                            throw VmFailure("SPLICE element bound");
                        VmBytes result;
                        result.reserve(remaining + repl.size());
                        result.insert(result.end(), value.begin(),
                                      value.begin() + pos);
                        result.insert(result.end(), repl.begin(), repl.end());
                        result.insert(result.end(), value.begin() + pos + count,
                                      value.end());
                        Push(std::move(result));
                        break;
                    }
                    case 0x97: { // POPCOUNT: bytes -> N(number of set bits)
                        const auto value = Pop();
                        Push(Number(Int(PopcountBytes(value))));
                        break;
                    }
                    case 0x98:
                    case 0x99:
                    case 0x9a:
                    case 0x9b:
                    case 0x9c:
                    case 0x9d: {
                        const auto raw_a = Pop();
                        if (op == 0x9c) {
                            const bool b = Boolean(raw_a);
                            Push(Number(!b));
                            break;
                        }
                        const BigInt a = NumericBig(raw_a);
                        if (op == 0x9d) {
                            Push(Number(!a.IsZero()));
                            break;
                        }
                        const size_t width = raw_a.size();
                        BigInt out;
                        if (op == 0x98) out = AddBig(a, BigInt::FromInt(1));
                        if (op == 0x99) out = SubBig(a, BigInt::FromInt(1));
                        if (op == 0x9a) out = NegBig(a);
                        if (op == 0x9b) out = a.neg ? NegBig(a) : a;
                        Push(out.ToSignedBytes(width));
                        break;
                    }
                    case 0x83: { // MULMOD
                        const auto raw_m = Pop(), raw_b = Pop(), raw_a = Pop();
                        step_operands.push_back(MulModSurcharge(
                            NumericLimbs(raw_a.size()), NumericLimbs(raw_b.size()),
                            NumericLimbs(raw_m.size())));
                        const BigInt m = NumericBig(raw_m), b = NumericBig(raw_b),
                                     a = NumericBig(raw_a);
                        const Mag mod = ModulusMag(m);
                        // (|a| * |b|) mod m, then m minus it when exactly one
                        // operand is negative: the residue of a * b.
                        Mag r = MulModMag(a.limbs, b.limbs, mod);
                        if (a.neg != b.neg && !r.empty()) r = SubMag(mod, r);
                        BigInt out{false, std::move(r)};
                        out.Normalize();
                        Push(out.ToSignedBytes(raw_m.size()));
                        break;
                    }
                    case 0xf9: { // MODEXP
                        const auto raw_e = Pop(), raw_m = Pop(), raw_b = Pop();
                        const BigInt e = NumericBig(raw_e), m = NumericBig(raw_m),
                                     b = NumericBig(raw_b);
                        if (e.neg) throw VmFailure("negative exponent");
                        const size_t bits = BitLengthMag(e.limbs);
                        step_operands.push_back(ModExpSurcharge(
                            NumericLimbs(raw_b.size()), NumericLimbs(raw_m.size()),
                            bits));
                        const Mag mod = ModulusMag(m);
                        const Mag base = ResidueMag(b, mod);
                        // 1 mod m, which is 0 when m is 1: 0^0 mod m is 1 mod m.
                        Mag acc = DivModMag(Mag{1}, mod).second;
                        for (size_t i = bits; i > 0; --i) {
                            acc = MulModMag(acc, acc, mod);
                            if ((e.limbs[(i - 1) / 64] >> ((i - 1) % 64)) & 1)
                                acc = MulModMag(acc, base, mod);
                        }
                        BigInt out{false, std::move(acc)};
                        out.Normalize();
                        Push(out.ToSignedBytes(raw_m.size()));
                        break;
                    }
                    case 0xfa: { // MODINV
                        const auto raw_m = Pop(), raw_a = Pop();
                        step_operands.push_back(ModInvSurcharge(
                            NumericLimbs(raw_a.size()), NumericLimbs(raw_m.size())));
                        const BigInt m = NumericBig(raw_m), a = NumericBig(raw_a);
                        const Mag mod = ModulusMag(m);
                        // Extended Euclid on (m, a mod m); t is the
                        // coefficient of a.
                        BigInt r{false, mod}, next_r{false, ResidueMag(a, mod)};
                        BigInt t, next_t = BigInt::FromInt(1);
                        next_r.Normalize();
                        while (!next_r.IsZero()) {
                            auto [q, rem] = DivModBig(r, next_r);
                            BigInt new_t = SubBig(t, MulBig(q, next_t));
                            t = std::move(next_t);
                            next_t = std::move(new_t);
                            r = std::move(next_r);
                            next_r = std::move(rem);
                        }
                        if (CompareMag(r.limbs, Mag{1}) > 0)
                            throw VmFailure("no modular inverse");
                        BigInt out{false, ResidueMag(t, mod)};
                        out.Normalize();
                        Push(out.ToSignedBytes(raw_m.size()));
                        break;
                    }
                    case 0x9e:
                    case 0x9f:
                    case 0xa0:
                    case 0xa1:
                    case 0xa2:
                    case 0xa3:
                    case 0xa4:
                    case 0xa5:
                    case 0xa6:
                    case 0xa7:
                    case 0xa8:
                    case 0xa9:
                    case 0xaa:
                    case 0xab:
                    case 0xac:
                    case 0xad:
                    case 0xae: {
                        const auto raw_b = Pop(), raw_a = Pop();
                        if (op == 0xa0 || op == 0xa1 || op == 0xa2) {
                            const size_t limbs_a = std::max<size_t>(
                                1, (std::min<size_t>(raw_a.size(),
                                                     VM_MAX_NUMERIC_BYTES) +
                                    15) /
                                       16);
                            const size_t limbs_b = std::max<size_t>(
                                1, (std::min<size_t>(raw_b.size(),
                                                     VM_MAX_NUMERIC_BYTES) +
                                    15) /
                                       16);
                            const size_t quad = limbs_a * limbs_b;
                            if (quad > 1)
                                step_operands.push_back((quad - 1) * 16);
                        }
                        if (op == 0xa4 || op == 0xa5) {
                            const bool b = Boolean(raw_b), a = Boolean(raw_a);
                            Push(Number(op == 0xa4 ? (a && b) : (a || b)));
                            break;
                        }
                        const BigInt b = NumericBig(raw_b), a = NumericBig(raw_a);
                        if (op >= 0xa6 && op <= 0xac) {
                            const int cmp = CompareBig(a, b);
                            bool flag = false;
                            if (op == 0xa6 || op == 0xa7) flag = (cmp == 0);
                            if (op == 0xa8) flag = (cmp != 0);
                            if (op == 0xa9) flag = (cmp < 0);
                            if (op == 0xaa) flag = (cmp > 0);
                            if (op == 0xab) flag = (cmp <= 0);
                            if (op == 0xac) flag = (cmp >= 0);
                            Push(Number(flag));
                            if (op == 0xa7) {
                                if (!Boolean(Pop()))
                                    throw VmFailure("NUMEQUALVERIFY false");
                                step_operands.pop_back();
                                step_results.pop_back();
                            }
                            break;
                        }
                        const size_t width = std::max(raw_a.size(), raw_b.size());
                        if (op == 0x9e) {
                            Push(AddBig(a, b).ToSignedBytes(width));
                            break;
                        }
                        if (op == 0x9f) {
                            Push(SubBig(a, b).ToSignedBytes(width));
                            break;
                        }
                        if (op == 0xa0) {
                            const BigInt prod = MulBig(a, b);
                            const size_t out_width = std::max(width, prod.MinimalSignedWidth());
                            if (out_width > VM_MAX_MUL_BYTES)
                                throw VmFailure("int128 overflow");
                            Push(prod.ToSignedBytes(out_width));
                            break;
                        }
                        if (op == 0xa1 || op == 0xa2) {
                            auto [q, r] = DivModBig(a, b);
                            (void)q.ToSignedBytes(width, "invalid division");
                            Push((op == 0xa1 ? q : r).ToSignedBytes(width, "invalid division"));
                            break;
                        }
                        if (op == 0xa3) {
                            const size_t a_width = raw_a.size();
                            const Int shift = b.ToClampedInt128();
                            const Int max_bits = Int(a_width) * 8;
                            BigInt out;
                            if (shift >= max_bits) {
                                if (!a.IsZero()) throw VmFailure("MULPOW2 overflow");
                            } else if (shift >= 0) {
                                out.neg = a.neg;
                                out.limbs = ShlMag(a.limbs, size_t(shift));
                                out.Normalize();
                            } else if (shift > -max_bits) {
                                out.neg = a.neg;
                                out.limbs = ShrMag(a.limbs, size_t(-shift));
                                out.Normalize();
                            }
                            Push(out.ToSignedBytes(a_width, "MULPOW2 overflow"));
                            break;
                        }
                        if (op == 0xad) {
                            Push((CompareBig(a, b) <= 0 ? a : b).ToSignedBytes(width));
                            break;
                        }
                        if (op == 0xae) {
                            Push((CompareBig(a, b) >= 0 ? a : b).ToSignedBytes(width));
                            break;
                        }
                        break;
                    }
                    case 0xaf: {
                        const BigInt high = NumericBig(Pop());
                        const BigInt low = NumericBig(Pop());
                        const BigInt value = NumericBig(Pop());
                        Push(Number(CompareBig(low, value) <= 0 && CompareBig(value, high) < 0));
                        break;
                    }
                    case 0xb0:
                    case 0xb1: {
                        const UInt carry = CarryInput(Pop());
                        const auto raw_b = Pop(), raw_a = Pop();
                        if (raw_a.size() > VM_MAX_NUMERIC_BYTES ||
                            raw_b.size() > VM_MAX_NUMERIC_BYTES)
                            throw VmFailure("operand is not U");
                        const size_t width = std::max<size_t>(
                            VM_MIN_NUMERIC_BYTES, std::max(raw_a.size(), raw_b.size()));
                        VmBytes out(width, 0);
                        bool flag = false;
                        if (op == 0xb0) {
                            uint16_t c = uint16_t(carry);
                            for (size_t j = 0; j < width; ++j) {
                                const uint16_t aj = j < raw_a.size() ? raw_a[j] : 0;
                                const uint16_t bj = j < raw_b.size() ? raw_b[j] : 0;
                                const uint16_t s = aj + bj + c;
                                out[j] = uint8_t(s & 0xff);
                                c = s >> 8;
                            }
                            flag = (c != 0);
                        } else {
                            int16_t b_in = int16_t(carry);
                            for (size_t j = 0; j < width; ++j) {
                                const int16_t aj = j < raw_a.size() ? raw_a[j] : 0;
                                const int16_t bj = j < raw_b.size() ? raw_b[j] : 0;
                                const int16_t d = aj - bj - b_in;
                                out[j] = uint8_t(d & 0xff);
                                b_in = d < 0 ? 1 : 0;
                            }
                            flag = (b_in != 0);
                        }
                        Push(std::move(out));
                        Push(Number(flag));
                        break;
                    }
                    case 0xb2: {
                        const auto raw_b = Pop(), raw_a = Pop();
                        if (raw_a.size() > VM_MAX_NUMERIC_BYTES ||
                            raw_b.size() > VM_MAX_NUMERIC_BYTES)
                            throw VmFailure("operand is not U");
                        const size_t limbs_a = std::max<size_t>(
                            1, (raw_a.size() + 15) / 16);
                        const size_t limbs_b = std::max<size_t>(
                            1, (raw_b.size() + 15) / 16);
                        const size_t quad = limbs_a * limbs_b;
                        if (quad > 1) step_operands.push_back((quad - 1) * 16);
                        const size_t width = std::max<size_t>(
                            VM_MIN_NUMERIC_BYTES, std::max(raw_a.size(), raw_b.size()));
                        const Mag prod =
                            MulMag(MagFromUnsignedBytes(raw_a), MagFromUnsignedBytes(raw_b));
                        const VmBytes full = MagToUnsignedBytes(prod, 2 * width);
                        VmBytes low(full.begin(), full.begin() + width);
                        VmBytes high(full.begin() + width, full.end());
                        Push(std::move(high));
                        Push(std::move(low));
                        break;
                    }
                    case 0xb3: {
                        const auto raw_a = Pop();
                        const size_t limbs = std::max<size_t>(
                            1, (std::min<size_t>(raw_a.size(),
                                                 VM_MAX_NUMERIC_BYTES) +
                                15) /
                                   16);
                        if (limbs > 1)
                            step_operands.push_back((limbs * limbs - 1) * 16);
                        Push(Number(Log2Q64(NumericBig(raw_a))));
                        break;
                    }
                    case 0xb4: {
                        const auto raw_a = Pop();
                        const size_t limbs = std::max<size_t>(
                            1, (std::min<size_t>(raw_a.size(),
                                                 VM_MAX_NUMERIC_BYTES) +
                                15) /
                                   16);
                        if (limbs > 1)
                            step_operands.push_back((limbs * limbs - 1) * 16);
                        const BigInt root = IntegerSqrt(NumericBig(raw_a));
                        Push(root.ToSignedBytes(raw_a.size()));
                        break;
                    }
                    case 0xbd:   // CHECKDATASIG
                    case 0xc6: { // CHECKDATASIGVERIFY
                        // signature message key N(algorithm)
                        const Int algorithm = Numeric(Pop());
                        const auto key = Pop();
                        const auto message = Pop();
                        const auto signature = Pop();
                        if (algorithm < 0 || algorithm > 6)
                            throw VmFailure("CHECKDATASIG algorithm");
                        step_selector = algorithm;
                        if (message.size() != 32)
                            throw VmFailure("CHECKDATASIG message width");
                        const bool verified =
                            CheckDataSignature(uint8_t(algorithm), key,
                                               message, signature, op == 0xc6);
                        if (op == 0xbd)
                            Push(Number(verified));
                        else if (!verified)
                            throw VmFailure("CHECKDATASIGVERIFY false");
                        break;
                    }
                    case 0xfb:   // CHECKSHRINCS
                    case 0xfc: { // CHECKSHRINCSVERIFY
                        // signature message context public_key N(mode)
                        const Int mode = Numeric(Pop());
                        const auto pubkey = Pop();
                        const auto shrincs_ctx = Pop();
                        const auto message = Pop();
                        const auto signature = Pop();
                        if (mode < 0 || mode > 2)
                            throw VmFailure("CHECKSHRINCS mode");
                        step_selector = mode;
                        if (pubkey.size() != SHRINCS_PUBKEY_SIZE)
                            throw VmFailure("CHECKSHRINCS key width");
                        if (shrincs_ctx.size() > SHRINCS_CTX_MAX_SIZE)
                            throw VmFailure("CHECKSHRINCS context width");
                        const bool verified = CheckShrincsSignature(
                            uint8_t(mode), pubkey, shrincs_ctx, message,
                            signature, op == 0xfc);
                        if (op == 0xfb)
                            Push(Number(verified));
                        else if (!verified)
                            throw VmFailure("CHECKSHRINCSVERIFY false");
                        break;
                    }
                    case 0xb5: { // WOTS_PK: sig msg pk_seed adrs_base N(params) -> pk_out
                        const Int raw_params = Numeric(Pop());
                        const VmBytes adrs_base = Pop();
                        const VmBytes pk_seed = Pop();
                        const VmBytes msg = Pop();
                        const VmBytes sig = Pop();
                        const auto decoded = DecodeWotsPkParams(raw_params);
                        if (!decoded) throw VmFailure("WOTS_PK parameters");
                        const WotsPkParams &p = *decoded;
                        if (p.mode == 2) {
                            if (!pk_seed.empty() || !adrs_base.empty() ||
                                msg.size() != 32 || sig.size() != p.L * 32)
                                throw VmFailure("WOTS_PK input framing");
                        } else {
                            if (pk_seed.size() != p.n || adrs_base.size() != 22)
                                throw VmFailure("WOTS_PK input framing");
                            for (size_t i = 14; i < 22; ++i)
                                if (adrs_base[i] != 0)
                                    throw VmFailure("WOTS_PK adrs tail");
                            if (p.mode == 0) {
                                if (adrs_base[9] > 254 || msg.size() != p.n ||
                                    sig.size() != p.L * p.n)
                                    throw VmFailure("WOTS_PK input framing");
                            } else {
                                if (adrs_base[9] > 249 || msg.size() != 32 ||
                                    sig.size() != 2 + p.L * p.n)
                                    throw VmFailure("WOTS_PK input framing");
                            }
                        }

                        CSHA256 sha_mid;
                        blake3_hasher b3_mid{};
                        if (p.mode != 2) {
                            std::array<uint8_t, 64> seed_pad{};
                            std::memcpy(seed_pad.data(), pk_seed.data(), p.n);
                            if (p.hash_alg == 0) {
                                sha_mid.Write(seed_pad.data(), seed_pad.size());
                            } else {
                                b3_mid = InitBlake3SeedMidstate(seed_pad);
                            }
                        }
                        auto hash_mid = [&](const uint8_t *data, size_t len,
                                            uint8_t *out32) {
                            if (p.hash_alg == 0) {
                                CSHA256 h = sha_mid;
                                h.Write(data, len);
                                h.Finalize(out32);
                            } else {
                                blake3_hasher h = b3_mid;
                                blake3_hasher_update(&h, data, len);
                                blake3_hasher_finalize(&h, out32, p.n);
                            }
                        };
                        auto hash_plain = [&](const uint8_t *data, size_t len,
                                              uint8_t *out32) {
                            if (p.hash_alg == 0) {
                                CSHA256 h;
                                h.Write(data, len);
                                h.Finalize(out32);
                            } else {
                                blake3_hasher h;
                                blake3_hasher_init(&h);
                                blake3_hasher_update(&h, data, len);
                                blake3_hasher_finalize(&h, out32, 32);
                            }
                        };

                        std::vector<uint16_t> indexes;
                        if (p.mode == 1) {
                            std::array<uint8_t, 52> grind{};
                            std::memcpy(grind.data(), adrs_base.data(), 9);
                            grind[9] = uint8_t(adrs_base[9] + 6);
                            std::memcpy(grind.data() + 10, msg.data(), 32);
                            // bytes 42..49 are zero
                            grind[50] = sig[0];
                            grind[51] = sig[1];
                            uint8_t hashed[32];
                            hash_mid(grind.data(), grind.size(), hashed);
                            indexes = Base2b(
                                std::span<const uint8_t>(hashed, p.n), p.b, p.L);
                            size_t idx_sum = 0;
                            for (uint16_t d : indexes) idx_sum += d;
                            if (idx_sum != p.target_sum)
                                throw VmFailure("WOTS_PK constant-sum mismatch");
                        } else {
                            indexes = Base2b(msg, p.b, p.len1);
                            size_t msg_sum = 0;
                            for (uint16_t d : indexes) msg_sum += d;
                            const size_t cs =
                                p.len1 * size_t(p.w - 1) - msg_sum;
                            indexes.resize(p.L);
                            const uint16_t mask = uint16_t(p.w - 1);
                            for (size_t i = 0; i < p.len2; ++i)
                                indexes[p.len1 + p.len2 - 1 - i] =
                                    uint16_t((cs >> (p.b * i)) & mask);
                        }

                        const size_t sig_offset = p.mode == 1 ? 2 : 0;
                        VmBytes tips(p.L * p.n);
                        size_t actual_steps = 0;
                        if (p.mode == 2) {
                            for (size_t i = 0; i < p.L; ++i) {
                                uint8_t node[32];
                                std::memcpy(node,
                                            sig.data() + sig_offset + i * 32,
                                            32);
                                for (uint32_t j = indexes[i];
                                     j < uint32_t(p.w - 1); ++j) {
                                    uint8_t next[32];
                                    hash_plain(node, 32, next);
                                    std::memcpy(node, next, 32);
                                    ++actual_steps;
                                }
                                std::memcpy(tips.data() + i * 32, node, 32);
                            }
                        } else {
                            std::array<uint8_t, 22 + 32> step_buf{};
                            std::memcpy(step_buf.data(), adrs_base.data(), 22);
                            const size_t step_len = 22 + p.n;
                            for (size_t i = 0; i < p.L; ++i) {
                                std::memcpy(step_buf.data() + 22,
                                            sig.data() + sig_offset + i * p.n,
                                            p.n);
                                step_buf[14] = uint8_t(i >> 24);
                                step_buf[15] = uint8_t(i >> 16);
                                step_buf[16] = uint8_t(i >> 8);
                                step_buf[17] = uint8_t(i);
                                for (uint32_t j = indexes[i];
                                     j < uint32_t(p.w - 1); ++j) {
                                    step_buf[18] = uint8_t(j >> 24);
                                    step_buf[19] = uint8_t(j >> 16);
                                    step_buf[20] = uint8_t(j >> 8);
                                    step_buf[21] = uint8_t(j);
                                    uint8_t next[32];
                                    hash_mid(step_buf.data(), step_len, next);
                                    std::memcpy(step_buf.data() + 22, next, p.n);
                                    ++actual_steps;
                                }
                                std::memcpy(tips.data() + i * p.n,
                                            step_buf.data() + 22, p.n);
                            }
                        }

                        VmBytes pk_out(p.n);
                        uint8_t digest[32];
                        if (p.mode == 2) {
                            hash_plain(tips.data(), tips.size(), digest);
                        } else {
                            std::array<uint8_t, 22> pk_adrs{};
                            std::memcpy(pk_adrs.data(), adrs_base.data(), 22);
                            pk_adrs[9] = uint8_t(adrs_base[9] + 1);
                            std::memset(pk_adrs.data() + 14, 0, 8);
                            if (p.hash_alg == 0) {
                                CSHA256 h = sha_mid;
                                h.Write(pk_adrs.data(), pk_adrs.size());
                                h.Write(tips.data(), tips.size());
                                h.Finalize(digest);
                            } else {
                                blake3_hasher h = b3_mid;
                                blake3_hasher_update(&h, pk_adrs.data(),
                                                     pk_adrs.size());
                                blake3_hasher_update(&h, tips.data(),
                                                     tips.size());
                                blake3_hasher_finalize(&h, digest, p.n);
                            }
                        }
                        std::memcpy(pk_out.data(), digest, p.n);
                        Push(std::move(pk_out));
                        const size_t exec_steps =
                            actual_steps + p.c_T + (p.mode == 1 ? 1 : 0);
                        Charge(RawMul(WotsPkStepCost(p, cost_profile, false),
                                      exec_steps));
                        break;
                    }
                    case 0xb6: { // TWEAK_MERKLE: leaf auth_path pk_seed adrs_base N(params) -> root
                        const Int raw_params = Numeric(Pop());
                        const VmBytes adrs_base = Pop();
                        const VmBytes pk_seed = Pop();
                        const VmBytes auth_path = Pop();
                        const VmBytes leaf = Pop();
                        const auto decoded = DecodeTweakMerkleParams(raw_params);
                        if (!decoded) throw VmFailure("TWEAK_MERKLE parameters");
                        const TweakMerkleParams &p = *decoded;
                        if (leaf.size() != p.n || pk_seed.size() != p.n ||
                            adrs_base.size() != 22 ||
                            auth_path.size() % p.n != 0)
                            throw VmFailure("TWEAK_MERKLE input framing");
                        const size_t k = auth_path.size() / p.n;
                        if (k > 255) throw VmFailure("TWEAK_MERKLE depth");
                        uint64_t start_height = 0;
                        uint64_t start_index = 0;
                        if (p.adrs_mode == 0) {
                            start_height = adrs_base[0];
                            for (size_t i = 0; i < 8; ++i)
                                start_index =
                                    (start_index << 8) | adrs_base[1 + i];
                            if (start_height + k > 255)
                                throw VmFailure("TWEAK_MERKLE height overflow");
                        } else {
                            for (size_t i = 0; i < 4; ++i) {
                                start_height =
                                    (start_height << 8) | adrs_base[14 + i];
                                start_index =
                                    (start_index << 8) | adrs_base[18 + i];
                            }
                            if (start_height + k > UINT32_MAX)
                                throw VmFailure("TWEAK_MERKLE height overflow");
                        }

                        std::array<uint8_t, 64> seed_pad{};
                        std::memcpy(seed_pad.data(), pk_seed.data(), p.n);
                        CSHA256 sha_mid;
                        blake3_hasher b3_mid{};
                        if (p.hash_alg == 0) {
                            sha_mid.Write(seed_pad.data(), seed_pad.size());
                        } else {
                            b3_mid = InitBlake3SeedMidstate(seed_pad);
                        }
                        auto hash_mid = [&](const uint8_t *data, size_t len,
                                            uint8_t *out32) {
                            if (p.hash_alg == 0) {
                                CSHA256 h = sha_mid;
                                h.Write(data, len);
                                h.Finalize(out32);
                            } else {
                                blake3_hasher h = b3_mid;
                                blake3_hasher_update(&h, data, len);
                                blake3_hasher_finalize(&h, out32, p.n);
                            }
                        };

                        std::array<uint8_t, 32> node{};
                        std::memcpy(node.data(), leaf.data(), p.n);
                        std::array<uint8_t, 22 + 64> buf{};
                        std::memcpy(buf.data(), adrs_base.data(), 22);
                        if (p.hash_leaf) {
                            std::memcpy(buf.data() + 22, node.data(), p.n);
                            uint8_t next[32];
                            hash_mid(buf.data(), 22 + p.n, next);
                            std::memcpy(node.data(), next, p.n);
                        }
                        for (size_t j = 0; j < k; ++j) {
                            const uint8_t *sibling = auth_path.data() + j * p.n;
                            const bool right =
                                (j < 64) && (((start_index >> j) & 1u) != 0);
                            const uint64_t h_next = start_height + j + 1;
                            const uint64_t idx_next =
                                (j + 1 < 64) ? (start_index >> (j + 1)) : 0;
                            if (p.adrs_mode == 0) {
                                buf[0] = uint8_t(h_next);
                                for (size_t b = 0; b < 8; ++b)
                                    buf[1 + b] =
                                        uint8_t(idx_next >> (56 - 8 * b));
                            } else {
                                for (size_t b = 0; b < 4; ++b) {
                                    buf[14 + b] =
                                        uint8_t(h_next >> (24 - 8 * b));
                                    buf[18 + b] =
                                        uint8_t(idx_next >> (24 - 8 * b));
                                }
                            }
                            if (right) {
                                std::memcpy(buf.data() + 22, sibling, p.n);
                                std::memcpy(buf.data() + 22 + p.n, node.data(),
                                            p.n);
                            } else {
                                std::memcpy(buf.data() + 22, node.data(), p.n);
                                std::memcpy(buf.data() + 22 + p.n, sibling,
                                            p.n);
                            }
                            uint8_t next[32];
                            hash_mid(buf.data(), 22 + 2 * p.n, next);
                            std::memcpy(node.data(), next, p.n);
                        }
                        Push(VmBytes(node.begin(), node.begin() + p.n));
                        Charge(RawMul(
                            TweakMerkleStepCost(p, cost_profile, false),
                            k + (p.hash_leaf ? 1 : 0)));
                        break;
                    }
                    case 0xb8:
                    case 0xb9: {
                        VmBytes digest = Sha256(Pop());
                        if (op == 0xb9) digest = Sha256(digest);
                        Push(std::move(digest));
                        break;
                    }
                    case 0xb7: // KECCAK256
                        Push(Keccak256Digest(Pop()));
                        break;
                    case 0xba:
                        Push(Blake3(Pop()));
                        break;
                    case 0xbe: {
                        VmBytes script = Pop();
                        Hash leaf = BranchLeaf(script);
                        Push(VmBytes(leaf.begin(), leaf.end()));
                        break;
                    }
                    case 0xbf: {
                        auto b = Pop(), a = Pop();
                        if (a.size() != 32 || b.size() != 32)
                            throw VmFailure("NODEHASH width");
                        Hash ah{}, bh{};
                        std::copy(a.begin(), a.end(), ah.begin());
                        std::copy(b.begin(), b.end(), bh.begin());
                        Hash node = BranchNode(ah, bh);
                        Push(VmBytes(node.begin(), node.end()));
                        break;
                    }
                    case 0xc0:
                    case 0xc1: {
                        const Int selected = Numeric(Pop());
                        if (selected < 0 || selected > 3)
                            throw VmFailure("Merkle hash selector");
                        const auto proof = Pop();
                        const bool indexed = op == 0xc1;
                        VmBytes key;
                        if (indexed) key = Pop();
                        const auto leaf = Pop();
                        if (leaf.size() != 32 || proof.size() % 32 ||
                            (!indexed && proof.size() / 32 > 64) ||
                            (indexed && (key.empty() || key.size() > 32 ||
                                         proof.size() / 32 > 8 * key.size())))
                            throw VmFailure("Merkle proof framing");
                        Hash acc{};
                        std::copy(leaf.begin(), leaf.end(), acc.begin());
                        for (size_t layer = 0; layer < proof.size() / 32;
                             ++layer) {
                            Hash sibling{};
                            std::copy_n(proof.begin() + 32 * layer, 32,
                                        sibling.begin());
                            const bool right = indexed
                                ? ((key[layer / 8] >> (layer % 8)) & 1)
                                : LessHashLittleEndian(sibling, acc);
                            const Hash &left = right ? sibling : acc;
                            const Hash &other = right ? acc : sibling;
                            acc = MerkleStep(uint8_t(selected), indexed,
                                             uint16_t(layer), left, other);
                        }
                        Push(VmBytes(acc.begin(), acc.end()));
                        Charge(RawMul(MerkleStepCost(selected),
                                      proof.size() / 32));
                        break;
                    }
                    case 0xc2: {
                        const Int selected = Numeric(Pop());
                        if (selected < 0 || selected > 2)
                            throw VmFailure("SIGHASH mode");
                        const auto &ctx = Context();
                        if ((selected &&
                             ctx.tx.inputs[ctx.input_index].flags == 3) ||
                            (selected == 2 &&
                             ctx.input_index >= ctx.tx.outputs.size()))
                            throw VmFailure("SIGHASH invocation mode");
                        Hash message;
                        std::string error;
                        if (!SigningMessage(*prepared_signing, ctx.input_index,
                                            ctx.witness_index, uint8_t(selected),
                                            ctx.positive_delta, message, error))
                            throw VmFailure("SIGHASH message unavailable",
                                            VmStatus::OperationalError);
                        Push(VmBytes(message.begin(), message.end()));
                        break;
                    }
                    case 0xbb:   // CHECKSIG
                    case 0xbc: { // CHECKSIGVERIFY
                        auto key = Pop(), signature = Pop();
                        // CHECKSIGVERIFY's check may go to the batch. So may
                        // a CHECKSIG that is the script's last instruction:
                        // its result is the final stack, and false fails
                        // the script there as surely as the batch does. The
                        // result, the error class and the charge are those
                        // of any CHECKSIG.
                        const SigCheck checked = CheckTransactionSignature(
                            key, signature,
                            op == 0xbc || i + 1 == code.size());
                        if (op == 0xbc) {
                            if (checked == SigCheck::False)
                                throw VmFailure("CHECKSIGVERIFY false");
                        } else {
                            Push(Number(checked == SigCheck::False ? 0 : 1));
                        }
                        break;
                    }
                    case 0xc4:   // CHECKMULTISIG
                    case 0xc5: { // CHECKMULTISIGVERIFY
                        // bitfield sig_1..sig_m key_1..key_n N(m) N(n).
                        // Bit i of the bitfield (byte i/8, bit i%8) selects
                        // key_(i+1); the signatures answer the selected keys
                        // in ascending key order. Each pair goes through
                        // CHECKSIG's own check. CHECKMULTISIG pushes true
                        // when all m verify and false otherwise;
                        // CHECKMULTISIGVERIFY pushes nothing and fails the
                        // script unless all m verify, so its checks may go
                        // to the batch.
                        const Int n = Numeric(Pop());
                        const Int m = Numeric(Pop());
                        if (n < 1 || n > Int(VM_CHECKMULTISIG_MAX_KEYS) ||
                            m < 1 || m > n)
                            throw VmFailure("CHECKMULTISIG counts");
                        step_selector = m;
                        Require(size_t(n) + size_t(m) + 1);
                        std::vector<VmBytes> keys(static_cast<size_t>(n));
                        for (size_t k = keys.size(); k-- > 0;) keys[k] = Pop();
                        std::vector<VmBytes> signatures(static_cast<size_t>(m));
                        for (size_t k = signatures.size(); k-- > 0;)
                            signatures[k] = Pop();
                        const VmBytes bitfield = Pop();
                        for (const auto &key : keys)
                            if (key.size() != 32)
                                throw VmFailure("CHECKMULTISIG key width");
                        if (bitfield.size() != (keys.size() + 7) / 8)
                            throw VmFailure("CHECKMULTISIG bitfield width");
                        size_t selected = 0;
                        for (size_t bit = 0; bit < 8 * bitfield.size(); ++bit) {
                            if (!((bitfield[bit / 8] >> (bit % 8)) & 1))
                                continue;
                            if (bit >= keys.size())
                                throw VmFailure("CHECKMULTISIG bitfield range");
                            ++selected;
                        }
                        if (selected != signatures.size())
                            throw VmFailure("CHECKMULTISIG bitfield count");
                        // Every selected pair is checked, so a malformed
                        // selected key is a script error even after a
                        // signature that does not verify. As for CHECKSIG,
                        // a CHECKMULTISIG that is the script's last
                        // instruction may leave its checks to the batch:
                        // its result is the final stack.
                        const bool deferrable =
                            op == 0xc5 || i + 1 == code.size();
                        bool result = true;
                        size_t next = 0;
                        for (size_t k = 0; k < keys.size(); ++k) {
                            if (!((bitfield[k / 8] >> (k % 8)) & 1)) continue;
                            if (CheckTransactionSignature(
                                    keys[k], signatures[next++], deferrable) ==
                                SigCheck::False)
                                result = false;
                        }
                        if (op == 0xc4)
                            Push(Number(result ? 1 : 0));
                        else if (!result)
                            throw VmFailure("CHECKMULTISIGVERIFY false");
                        break;
                    }
                    case 0xfd:   // CHECKDATAMULTISIG
                    case 0xfe: { // CHECKDATAMULTISIGVERIFY
                        // bitfield sig_1..sig_m message key_1..key_n N(m)
                        // N(n) N(algorithm): CHECKMULTISIG's operands with
                        // the message between signatures and keys, as
                        // CHECKDATASIG places it, and its algorithm on top.
                        // The bitfield selects keys as for CHECKMULTISIG; a
                        // key it does not select is only checked for the
                        // profile's key size. Each selected pair goes
                        // through CHECKDATASIG's own checks: a malformed
                        // selected key is a script error, a signature that
                        // does not verify (of any size) is false.
                        const Int algorithm = Numeric(Pop());
                        const Int n = Numeric(Pop());
                        const Int m = Numeric(Pop());
                        if (algorithm < 0 || algorithm > 6)
                            throw VmFailure("CHECKDATAMULTISIG algorithm");
                        if (n < 1 || n > Int(VM_CHECKMULTISIG_MAX_KEYS) ||
                            m < 1 || m > n)
                            throw VmFailure("CHECKDATAMULTISIG counts");
                        step_selector = DataMultisigSelector(algorithm, m);
                        Require(size_t(n) + size_t(m) + 2);
                        std::vector<VmBytes> keys(static_cast<size_t>(n));
                        for (size_t k = keys.size(); k-- > 0;) keys[k] = Pop();
                        const VmBytes message = Pop();
                        std::vector<VmBytes> signatures(static_cast<size_t>(m));
                        for (size_t k = signatures.size(); k-- > 0;)
                            signatures[k] = Pop();
                        const VmBytes bitfield = Pop();
                        if (message.size() != 32)
                            throw VmFailure("CHECKDATAMULTISIG message width");
                        const size_t key_bytes =
                            DataKeyBytes(uint8_t(algorithm));
                        for (const auto &key : keys)
                            if (key.size() != key_bytes)
                                throw VmFailure("CHECKDATAMULTISIG key width");
                        if (bitfield.size() != (keys.size() + 7) / 8)
                            throw VmFailure(
                                "CHECKDATAMULTISIG bitfield width");
                        size_t selected = 0;
                        for (size_t bit = 0; bit < 8 * bitfield.size(); ++bit) {
                            if (!((bitfield[bit / 8] >> (bit % 8)) & 1))
                                continue;
                            if (bit >= keys.size())
                                throw VmFailure(
                                    "CHECKDATAMULTISIG bitfield range");
                            ++selected;
                        }
                        if (selected != signatures.size())
                            throw VmFailure("CHECKDATAMULTISIG bitfield count");
                        // Every selected pair is checked, so a malformed
                        // selected key is a script error even after a
                        // signature that does not verify. Only the VERIFY
                        // form defers, as CHECKDATASIGVERIFY does: BIP340
                        // and Ed25519 to the batch, the ECDSA profiles to
                        // the deferred checks, ML-DSA never.
                        const bool deferrable =
                            op == VM_CHECKDATAMULTISIGVERIFY;
                        bool result = true;
                        size_t next = 0;
                        for (size_t k = 0; k < keys.size(); ++k) {
                            if (!((bitfield[k / 8] >> (k % 8)) & 1)) continue;
                            if (!CheckDataSignature(uint8_t(algorithm), keys[k],
                                                    message, signatures[next++],
                                                    deferrable))
                                result = false;
                        }
                        if (op == VM_CHECKDATAMULTISIG)
                            Push(Number(result ? 1 : 0));
                        else if (!result)
                            throw VmFailure("CHECKDATAMULTISIGVERIFY false");
                        break;
                    }
                    case 0xc3: { // STATEHASH: item_1..item_k N(k) -> Hash32
                        const Int k = Numeric(Pop());
                        if (k < 0 || k > Int(VM_STATEHASH_MAX_ITEMS))
                            throw VmFailure("STATEHASH item count");
                        Require(size_t(k));
                        std::vector<VmBytes> items(static_cast<size_t>(k));
                        for (size_t i = size_t(k); i-- > 0;) items[i] = Pop();
                        // Charge the CompactSize framing on top of the items.
                        if (tracking_step)
                            step_operands.push_back(
                                StateHashFramingBytes(items));
                        const Hash digest = ContractStateHash(items);
                        Push(VmBytes(digest.begin(), digest.end()));
                        break;
                    }
                    case 0xc7: { // SMT_ROOT: leaf32 key32 mask32 siblings -> root32
                        const auto siblings = Pop();
                        const auto mask = Pop();
                        const auto key = Pop();
                        const auto leaf = Pop();
                        if (leaf.size() != 32 || key.size() != 32 ||
                            mask.size() != 32)
                            throw VmFailure("SMT_ROOT operand width");
                        size_t popcount = 0;
                        for (uint8_t byte : mask)
                            popcount += std::popcount(byte);
                        if (siblings.size() != 32 * popcount)
                            throw VmFailure("SMT_ROOT sibling length");
                        const auto &empty = EmptySmtNodes();
                        Hash acc{};
                        std::copy(leaf.begin(), leaf.end(), acc.begin());
                        size_t sib_offset = 0;
                        for (size_t s = 0; s < 256; ++s) {
                            const bool key_bit =
                                ((key[s / 8] >> (s % 8)) & 1) != 0;
                            const bool mask_bit =
                                ((mask[s / 8] >> (s % 8)) & 1) != 0;
                            Hash sibling;
                            if (mask_bit) {
                                std::memcpy(sibling.data(),
                                            siblings.data() + sib_offset, 32);
                                sib_offset += 32;
                                if (sibling == empty[s])
                                    throw VmFailure(
                                        "SMT_ROOT non-canonical empty sibling");
                            } else {
                                sibling = empty[s];
                            }
                            const Hash &left = key_bit ? sibling : acc;
                            const Hash &right = key_bit ? acc : sibling;
                            acc = SmtNodeHash(uint8_t(s), left, right);
                        }
                        Push(VmBytes(acc.begin(), acc.end()));
                        break;
                    }
                    case 0xc8:
                        Context();
                        Push(Number(7));
                        break;
                    case 0xc9:
                        Push(Number(input_count));
                        break;
                    case 0xca:
                        Push(Number(output_count));
                        break;
                    case 0xcb: {
                        Context();
                        Push(Number(mint_count));
                        break;
                    }
                    case 0xcc:
                        Push(Number(Context().tx.lock >> 8));
                        break;
                    case 0xcd:
                        Push(Number(Context().tx.lock & 255));
                        break;
                    case 0xce: {
                        const auto &ctx = Context();
                        (void)ctx;
                        if (!cached_txid)
                            cached_txid = prepared_signing->Identities().txid;
                        Push(VmBytes(cached_txid->begin(), cached_txid->end()));
                        break;
                    }
                    case 0xcf: {
                        const auto &chain = Context().chain_id;
                        Push(VmBytes(chain.begin(), chain.end()));
                        break;
                    }
                    case 0xd0:
                        Push(Number(Context().input_index));
                        break;
                    case 0x85: // TXREADCOUNT
                        Push(Number(Context().tx.reads.size()));
                        break;
                    case 0x86: { // READCOIN: j field -> item
                        const Int field = Numeric(Pop());
                        const Int index = Numeric(Pop());
                        Push(ReadCoinField(index, field));
                        break;
                    }
                    case 0xd1: {
                        const auto &tx = Context().tx;
                        const size_t i =
                            Index(Numeric(Pop()), tx.inputs.size());
                        Push(Number(tx.inputs[i].flags));
                        break;
                    }
                    case 0xd2: {
                        const auto &input = InputAt(Numeric(Pop()));
                        Push(VmBytes(input.prev_txid.begin(),
                                     input.prev_txid.end()));
                        break;
                    }
                    case 0xd3:
                        Push(Number(InputAt(Numeric(Pop())).prev_index));
                        break;
                    case 0xd4:
                        Push(Number(InputAt(Numeric(Pop())).sequence));
                        break;
                    case 0xd5: {
                        const auto &input = InputAt(Numeric(Pop()));
                        if (input.flags != 1)
                            throw VmFailure("path index at nonspend input");
                        Push(Number(input.path_index));
                        break;
                    }
                    case 0xd6:
                        Push(Number(CoinAt(Numeric(Pop())).value));
                        break;
                    case 0xd7: {
                        const auto &coin = CoinAt(Numeric(Pop()));
                        Push(coin.HasToken() ? VmBytes(coin.token_id.begin(),
                                                       coin.token_id.end())
                                             : VmBytes(32));
                        break;
                    }
                    case 0xd8:
                        Push(Number(CoinAt(Numeric(Pop())).branches.size()));
                        break;
                    case 0xd9: {
                        const Int branch = Numeric(Pop());
                        const auto &coin = CoinAt(Numeric(Pop()));
                        const auto &root =
                            coin.branches[Index(branch, coin.branches.size())];
                        Push(VmBytes(root.begin(), root.end()));
                        break;
                    }
                    case 0xda:
                        Push(Number(CoinAt(Numeric(Pop())).paths.size()));
                        break;
                    case 0xdb: {
                        const Int path = Numeric(Pop());
                        const auto &coin = CoinAt(Numeric(Pop()));
                        Push(PathBytes(
                            coin.paths[Index(path, coin.paths.size())]));
                        break;
                    }
                    case 0xdc: {
                        // The coin's wire: a legacy coin has its
                        // LegacyCoinWire (EncodeCoinOutput).
                        VmBytes encoded;
                        std::string error;
                        if (!EncodeCoinOutput(CoinAt(Numeric(Pop())), encoded,
                                              error))
                            throw VmFailure("coin encoding unavailable",
                                            VmStatus::OperationalError);
                        Push(std::move(encoded));
                        break;
                    }
                    case 0xdd: {
                        auto root = Pop();
                        const auto &coin = CoinAt(Numeric(Pop()));
                        Push(Number(RequiresBranch(coin, root)));
                        break;
                    }
                    case 0xdf: { // INPUTWITNESSARG: i w a -> bytes
                        const Int a = Numeric(Pop());
                        const Int w = Numeric(Pop());
                        const auto &input = InputAt(Numeric(Pop()));
                        // Any input's arguments are readable (plan I-12).
                        // A spend has one witness per path slot; a mint has
                        // exactly witness 0; a coinbase has none.
                        if (input.flags == 2)
                            throw VmFailure("witness argument at coinbase input");
                        if (input.flags == 3 && w != 0)
                            throw VmFailure("introspection index out of range");
                        const auto &witness =
                            input.witnesses[Index(w, input.witnesses.size())];
                        Push(witness.arguments[Index(
                            a, witness.arguments.size())]);
                        break;
                    }
                    case 0xde: // UTXOFLAGS
                        Push(Number(CoinAt(Numeric(Pop())).flags));
                        break;
                    case 0xe0:
                        Push(Number(OutputAt(Numeric(Pop())).flags));
                        break;
                    case 0xe1:
                        Push(Number(OutputAt(Numeric(Pop())).value));
                        break;
                    case 0xe2: {
                        const auto &output = OutputAt(Numeric(Pop()));
                        Push(output.HasToken()
                                 ? VmBytes(output.token_id.begin(),
                                           output.token_id.end())
                                 : VmBytes(32));
                        break;
                    }
                    case 0xe3:
                        Push(Number(OutputAt(Numeric(Pop())).branches.size()));
                        break;
                    case 0xe4: {
                        const Int branch = Numeric(Pop());
                        const auto &output = OutputAt(Numeric(Pop()));
                        const auto &root = output.branches[
                            Index(branch, output.branches.size())];
                        Push(VmBytes(root.begin(), root.end()));
                        break;
                    }
                    case 0xe5:
                        Push(Number(OutputAt(Numeric(Pop())).paths.size()));
                        break;
                    case 0xe6: {
                        const Int path = Numeric(Pop());
                        const auto &output = OutputAt(Numeric(Pop()));
                        Push(PathBytes(output.paths[
                            Index(path, output.paths.size())]));
                        break;
                    }
                    case 0xe7:
                        Push(OutputBytes(OutputAt(Numeric(Pop()))));
                        break;
                    case 0xe8: {
                        auto root = Pop();
                        const auto &output = OutputAt(Numeric(Pop()));
                        Push(Number(RequiresBranch(output, root)));
                        break;
                    }
                    case 0xe9: {
                        auto root = Pop();
                        const auto &output = OutputAt(Numeric(Pop()));
                        if (root.size() != 32)
                            throw VmFailure("exclusive root width");
                        Push(Number(ExclusiveBranch(output, root)));
                        break;
                    }
                    case 0xea: {
                        auto root = Pop();
                        const auto &output = OutputAt(Numeric(Pop()));
                        Push(Number(ContinuesBranch(output, root)));
                        break;
                    }
                    case 0x6c: { // EMITLOG (simulation only)
                        if (!simulation)
                            throw VmFailure("EMITLOG is invalid on-chain");
                        const Int k = Numeric(Pop());
                        if (k < 0 || k > Int(VM_EMITLOG_MAX_ITEMS))
                            throw VmFailure("EMITLOG item count");
                        Require(size_t(k));
                        std::vector<VmBytes> items(static_cast<size_t>(k));
                        for (size_t n = items.size(); n-- > 0;)
                            items[n] = Pop();
                        simulation->EmitLog(uint32_t(i), std::move(items));
                        break;
                    }
                    case 0xeb: { // ENFORCEOUTPUT
                        const Int claim = Numeric(Pop());
                        const VmBytes template_bytes = Pop();
                        const auto &ctx = Context();
                        if (!ctx.effects)
                            throw VmFailure(
                                "ENFORCEOUTPUT without transaction effects",
                                true);
                        if (claim < 0 || claim > Int(UINT64_MAX))
                            throw VmFailure("ENFORCEOUTPUT claim range");
                        OutputTemplate t;
                        std::string error;
                        if (!ParseOutputTemplate(template_bytes, t, error))
                            throw VmFailure(error.c_str());
                        const auto &input = ctx.tx.inputs[ctx.input_index];
                        const bool mint = input.flags == 3;
                        if (mint &&
                            t.paths_mode == OutputTemplate::PATHS_INHERIT)
                            throw VmFailure("template inherit in mint");
                        uint64_t expected_value = t.value;
                        std::vector<VmBytes> popped; // reported by simulation
                        if (t.value_mode == OutputTemplate::VALUE_FROM_STACK) {
                            VmBytes raw = Pop();
                            const Int value = Numeric(raw);
                            popped.push_back(std::move(raw));
                            if (value < 0 || value > Int(UINT64_MAX))
                                throw VmFailure("ENFORCEOUTPUT value range");
                            expected_value = uint64_t(value);
                        }
                        // (slot, root) pins; stack roots pop highest slot
                        // first, so scripts push them in ascending order.
                        std::vector<std::pair<size_t, Hash32>> pins;
                        for (size_t slot = 0, k = 0; slot < 16; ++slot)
                            if ((t.branch_mask >> slot) & 1)
                                pins.emplace_back(slot, t.branches[k++]);
                        for (size_t slot = 16; slot-- > 0;) {
                            if (!((t.branch_stack_mask >> slot) & 1)) continue;
                            const VmBytes root = Pop();
                            if (root.size() != 32)
                                throw VmFailure("ENFORCEOUTPUT root width");
                            Hash32 pinned;
                            std::copy(root.begin(), root.end(), pinned.begin());
                            pins.emplace_back(slot, pinned);
                            popped.push_back(root);
                        }
                        Hash32 expected_state = t.state_root;
                        if (t.state_mode == OutputTemplate::STATE_STACK) {
                            const VmBytes root = Pop();
                            if (root.size() != 32)
                                throw VmFailure("ENFORCEOUTPUT state width");
                            std::copy(root.begin(), root.end(),
                                      expected_state.begin());
                            if (expected_state == Hash32{})
                                throw VmFailure("ENFORCEOUTPUT zero state");
                            popped.push_back(root);
                        }
                        const auto &outputs = ctx.tx.outputs;
                        size_t first = 0, last = outputs.size();
                        if (t.output_mode == OutputTemplate::OUTPUT_TEMPLATE) {
                            if (t.output_index >= outputs.size())
                                throw VmFailure(
                                    "introspection index out of range");
                            first = t.output_index;
                            last = first + 1;
                        } else if (t.output_mode ==
                                   OutputTemplate::OUTPUT_STACK) {
                            VmBytes raw = Pop();
                            first = Index(Numeric(raw), outputs.size());
                            popped.push_back(std::move(raw));
                            last = first + 1;
                        }
                        const Output *coin =
                            mint ? nullptr : &CoinAt(Int(ctx.input_index));
                        const Hash32 self_root =
                            mint ? input.prev_txid
                                 : coin->branches[coin->paths[input.path_index]
                                                             [ctx.witness_index]];
                        auto matches = [&](const Output &out) {
                            if (out.IsBurn() != t.burn) return false;
                            switch (t.value_mode) {
                            case OutputTemplate::VALUE_EXACT:
                            case OutputTemplate::VALUE_FROM_STACK:
                                if (out.value != expected_value) return false;
                                break;
                            case OutputTemplate::VALUE_MIN:
                                if (out.value < expected_value) return false;
                                break;
                            }
                            switch (t.token_mode) {
                            case OutputTemplate::TOKEN_NATIVE:
                                if (out.HasToken()) return false;
                                break;
                            case OutputTemplate::TOKEN_EXACT:
                                if (t.token_id == Hash32{}
                                        ? out.HasToken()
                                        : (!out.HasToken() ||
                                           out.token_id != t.token_id))
                                    return false;
                                break;
                            case OutputTemplate::TOKEN_SELF:
                                if (!out.HasToken() ||
                                    out.token_id != self_root)
                                    return false;
                                break;
                            }
                            if (t.branch_count &&
                                out.branches.size() != t.branch_count)
                                return false;
                            for (const auto &[slot, root] : pins)
                                if (slot >= out.branches.size() ||
                                    out.branches[slot] != root)
                                    return false;
                            switch (t.paths_mode) {
                            case OutputTemplate::OMIT:
                                // A burn has no paths, so pinned roots are
                                // compared by slot only.
                                if (!t.burn)
                                    for (const auto &pin : pins)
                                        if (!RequiresBranch(
                                                out, VmBytes(pin.second.begin(),
                                                             pin.second.end())))
                                            return false;
                                break;
                            case OutputTemplate::PATHS_EXPLICIT:
                                if (out.paths != t.paths) return false;
                                break;
                            case OutputTemplate::PATHS_INHERIT: {
                                if (out.paths != coin->paths ||
                                    out.branches.size() != coin->branches.size())
                                    return false;
                                if (!t.wildcard) {
                                    for (size_t i = 0; i < out.branches.size();
                                         ++i) {
                                        const bool pinned = std::any_of(
                                            pins.begin(), pins.end(),
                                            [&](const auto &pin) {
                                                return pin.first == i;
                                            });
                                        if (!pinned &&
                                            out.branches[i] != coin->branches[i])
                                            return false;
                                    }
                                }
                                break;
                            }
                            }
                            if (t.state_mode == OutputTemplate::STATE_NONE)
                                return !out.HasState();
                            return out.HasState() &&
                                   out.state_root == expected_state;
                        };
                        // A flat charge per transaction output, the same
                        // as the static charge: it covers the scan and the
                        // claim's phase-2 edges (one per matching output).
                        Charge(RawMul(cost_profile.opcode[0xeb].per_tx_output,
                                      output_count));
                        // The match mask: every output in range the
                        // template matches. Phase 2 assigns the claim.
                        std::vector<uint16_t> matched;
                        for (size_t j = first; j < last; ++j)
                            if (matches(outputs[j]))
                                matched.push_back(uint16_t(j));
                        if (matched.empty() && simulation &&
                            t.output_mode == OutputTemplate::OUTPUT_ANY) {
                            // Constructive matching: a draft built from the
                            // template, with placeholders for free slots.
                            Output draft;
                            std::vector<uint8_t> placeholders;
                            draft.value =
                                t.value_mode == OutputTemplate::OMIT
                                    ? uint64_t(claim)
                                    : expected_value;
                            if (t.token_mode == OutputTemplate::TOKEN_SELF ||
                                (t.token_mode == OutputTemplate::TOKEN_EXACT &&
                                 t.token_id != Hash32{})) {
                                draft.flags |= OUTPUT_FLAG_HAS_TOKEN;
                                draft.token_id =
                                    t.token_mode == OutputTemplate::TOKEN_SELF
                                        ? self_root
                                        : t.token_id;
                            }
                            const bool inherit =
                                t.paths_mode == OutputTemplate::PATHS_INHERIT;
                            size_t count = t.branch_count;
                            if (inherit) count = coin->branches.size();
                            if (!count) {
                                count = 1;
                                for (const auto &pin : pins)
                                    count = std::max(count, pin.first + 1);
                            }
                            draft.branches.resize(count);
                            for (size_t slot = 0; slot < count; ++slot) {
                                const auto pin = std::find_if(
                                    pins.begin(), pins.end(),
                                    [&](const auto &p) {
                                        return p.first == slot;
                                    });
                                if (pin != pins.end()) {
                                    draft.branches[slot] = pin->second;
                                } else if (inherit && !t.wildcard) {
                                    draft.branches[slot] = coin->branches[slot];
                                } else {
                                    const std::array<uint8_t, 3> id{
                                        uint8_t(outputs.size()),
                                        uint8_t(outputs.size() >> 8),
                                        uint8_t(slot)};
                                    draft.branches[slot] = TaggedHash(
                                        HashDomain::SimPlaceholder, id);
                                    placeholders.push_back(uint8_t(slot));
                                }
                            }
                            if (t.burn) {
                                draft.flags |= OUTPUT_FLAG_IS_BURN;
                            } else if (t.paths_mode ==
                                       OutputTemplate::PATHS_EXPLICIT) {
                                draft.paths = t.paths;
                            } else if (inherit) {
                                draft.paths = coin->paths;
                            } else {
                                draft.paths.emplace_back();
                                for (size_t slot = 0; slot < count; ++slot)
                                    draft.paths.back().push_back(
                                        uint8_t(slot));
                            }
                            if (t.state_mode != OutputTemplate::STATE_NONE) {
                                draft.flags |= OUTPUT_FLAG_HAS_STATE;
                                draft.state_root = expected_state;
                            }
                            if (!matches(draft))
                                throw VmFailure(
                                    "ENFORCEOUTPUT draft cannot match template");
                            const size_t found = simulation->AppendDraft(
                                std::move(draft), template_bytes,
                                std::move(popped), uint64_t(claim),
                                std::move(placeholders));
                            output_count = uint16_t(outputs.size());
                            matched = {uint16_t(found)}; // the draft
                        }
                        if (matched.empty())
                            throw VmFailure("ENFORCEOUTPUT no matching output");
                        // Order-free records (I-11): the claim and its match
                        // mask; nothing is consumed or pushed. A
                        // state-constraining template authorizes every
                        // output it matches (each carries exactly the
                        // expected root).
                        const uint16_t witness = uint16_t(ctx.witness_index);
                        if (t.state_mode != OutputTemplate::STATE_NONE)
                            staged_effects.Add(kStateAuthorizationKind, witness,
                                               StateAuthorization{matched});
                        staged_effects.Add(
                            kOutputClaimsKind, witness,
                            OutputClaim{uint64_t(claim), std::move(matched)});
                        break;
                    }
                    case 0xec: { // TXTOKENBALANCE: asset -> N(in) N(out)
                        const VmBytes asset = Pop();
                        const auto &ctx = Context();
                        if (asset.size() != 32)
                            throw VmFailure("token balance asset width");
                        const VmAssetTotalsMap *totals = nullptr;
                        if (ctx.prepared) {
                            totals = &ctx.prepared->AssetTotals();
                        } else {
                            if (!local_asset_totals) {
                                std::string error;
                                local_asset_totals.emplace();
                                if (!ComputeVmAssetTotals(ctx.tx, ctx.resolved,
                                                          *local_asset_totals,
                                                          error))
                                    throw VmFailure("asset sum overflow");
                            }
                            totals = &*local_asset_totals;
                        }
                        Hash32 key;
                        std::copy(asset.begin(), asset.end(), key.begin());
                        const auto found = totals->find(key);
                        const VmAssetTotals value =
                            found == totals->end() ? VmAssetTotals{}
                                                   : found->second;
                        Push(Number(Int(value.inputs)));
                        Push(Number(Int(value.outputs)));
                        break;
                    }
                    case 0xed: { // STATEVERIFY: Hash32 ->
                        const VmBytes root = Pop();
                        const auto &ctx = Context();
                        if (ctx.tx.inputs[ctx.input_index].flags != 1)
                            throw VmFailure("STATEVERIFY requires spend");
                        if (root.size() != 32)
                            throw VmFailure("STATEVERIFY root width");
                        const auto &coin = CoinAt(Int(ctx.input_index));
                        if (!coin.HasState())
                            throw VmFailure("STATEVERIFY coin lacks state");
                        if (!std::equal(root.begin(), root.end(),
                                        coin.state_root.begin()))
                            throw VmFailure("STATEVERIFY mismatch");
                        break;
                    }
                    case 0xee: { // UTXOSTATEROOT: zeros without HAS_STATE
                        const auto &coin = CoinAt(Numeric(Pop()));
                        Push(coin.HasState() ? VmBytes(coin.state_root.begin(),
                                                       coin.state_root.end())
                                             : VmBytes(32));
                        break;
                    }
                    case 0xef: { // OUTPUTSTATEROOT: zeros without HAS_STATE
                        const auto &output = OutputAt(Numeric(Pop()));
                        Push(output.HasState()
                                 ? VmBytes(output.state_root.begin(),
                                           output.state_root.end())
                                 : VmBytes(32));
                        break;
                    }
                    case 0xf0:
                        Context();
                        Push(VmBytes(active_script.begin(), active_script.end()));
                        break;
                    case 0xf1:
                        Push(Number(
                            Context().tx.inputs[Context().input_index].flags));
                        break;
                    case 0xf2: {
                        const auto &ctx = Context();
                        const auto &input = ctx.tx.inputs[ctx.input_index];
                        const Hash &root =
                            input.flags == 3
                                ? input.prev_txid
                                : ctx.resolved[ctx.input_index]->branches
                                      [ctx.resolved[ctx.input_index]
                                           ->paths[input.path_index]
                                                  [ctx.witness_index]];
                        Push(VmBytes(root.begin(), root.end()));
                        break;
                    }
                    case 0xf3: {
                        const Int bound = Numeric(Pop());
                        const Int kind = Numeric(Pop());
                        const uint64_t lock = Context().tx.lock;
                        if ((kind != 1 && kind != 2) || bound < 0 ||
                            bound > Int((uint64_t(1) << 56) - 1) ||
                            uint8_t(lock) != uint8_t(kind) ||
                            (lock >> 8) < uint64_t(bound))
                            throw VmFailure("absolute lock unsatisfied");
                        break;
                    }
                    case 0xf4: {
                        const Int bound = Numeric(Pop());
                        const Int kind = Numeric(Pop());
                        const auto &ctx = Context();
                        const auto &input = ctx.tx.inputs[ctx.input_index];
                        const uint32_t sequence = input.sequence;
                        const bool time_kind = (sequence & (uint32_t(1) << 22)) != 0;
                        if (input.flags != 1 || (kind != 1 && kind != 2) ||
                            bound < 0 || bound > 65535 ||
                            sequence == UINT32_MAX ||
                            time_kind != (kind == 2) ||
                            (sequence & 65535) < uint32_t(bound))
                            throw VmFailure("relative lock unsatisfied");
                        break;
                    }
                    case 0xf5: { // ACTIVEBRANCHINDEX: -1 for a mint
                        const auto &ctx = Context();
                        const auto &input = ctx.tx.inputs[ctx.input_index];
                        if (input.flags == 3) {
                            Push(Number(-1));
                            break;
                        }
                        const auto &coin = CoinAt(Int(ctx.input_index));
                        Push(Number(
                            coin.paths[input.path_index][ctx.witness_index]));
                        break;
                    }
                    case 0xf7: { // BLS_G1_MSM: p_1 s_1 .. p_k s_k N(k) -> G1
                        const Int k = Numeric(Pop());
                        if (k < 1 || k > Int(VM_BLS_MSM_MAX_TERMS))
                            throw VmFailure("BLS_G1_MSM count");
                        step_selector = k;
                        Require(2 * size_t(k));
                        std::vector<VmBytes> items(2 * size_t(k));
                        for (size_t j = items.size(); j-- > 0;) items[j] = Pop();
                        std::vector<bls12_381::MsmTerm> terms;
                        terms.reserve(size_t(k));
                        for (size_t j = 0; j < items.size(); j += 2)
                            terms.push_back({items[j], items[j + 1]});
                        bls12_381::G1Bytes sum;
                        std::string error;
                        if (!bls12_381::G1MultiScalarMul(terms, sum, error))
                            throw VmFailure(error.c_str());
                        Push(VmBytes(sum.begin(), sum.end()));
                        break;
                    }
                    case 0xf8: { // BLS_PAIRING_CHECK: g1_1 g2_1 .. N(k) -> Boolean
                        const Int k = Numeric(Pop());
                        if (k < 1 || k > Int(VM_BLS_PAIRING_MAX_PAIRS))
                            throw VmFailure("BLS_PAIRING_CHECK count");
                        step_selector = k;
                        Require(2 * size_t(k));
                        std::vector<VmBytes> items(2 * size_t(k));
                        for (size_t j = items.size(); j-- > 0;) items[j] = Pop();
                        std::vector<bls12_381::PairingTerm> pairs;
                        pairs.reserve(size_t(k));
                        for (size_t j = 0; j < items.size(); j += 2)
                            pairs.push_back({items[j], items[j + 1]});
                        bool is_one = false;
                        std::string error;
                        if (!bls12_381::PairingProductIsOne(pairs, is_one, error))
                            throw VmFailure(error.c_str());
                        Push(Number(is_one ? 1 : 0));
                        break;
                    }
                    case 0xf6: { // ACTIVEWITNESSINDEX: 0 for a mint
                        const auto &ctx = Context();
                        Push(Number(ctx.tx.inputs[ctx.input_index].flags == 3
                                        ? 0
                                        : ctx.witness_index));
                        break;
                    }
                    default:
                        throw VmFailure("assigned opcode not implemented",
                                        true);
                }
                tracking_step = false;
                Charge(OpCost(op, step_operands, step_results, cost_profile,
                              false, step_selector));
            }
            return 0;
        }

    public:
        Machine(const std::vector<Instruction> &code,
                std::span<const uint8_t> script, const VmProfile &profile,
                const VmCostProfile &cost_profile,
                uint16_t input_count, uint16_t output_count,
                const std::vector<VmBytes> &arguments,
                const VmExecutionContext *context,
                const PreparedSigningContext *prepared_signing,
                BatchSigCollector *batch_sigs,
                detail::VmSimulationHooks *simulation)
            : code(code), profile(profile), cost_profile(cost_profile),
              input_count(input_count), output_count(output_count),
              context(context), prepared_signing(prepared_signing),
              batch_sigs(batch_sigs), simulation(simulation),
              active_script(script),
              mint_count(context && context->prepared ? context->prepared->MintCount() :
                         context ? std::count_if(
                                       context->tx.inputs.begin(),
                                       context->tx.inputs.end(),
                                       [](const Input &input) {
                                           return input.flags == 3;
                                       })
                                 : 0) {
            for (const auto &arg : arguments)
                Push(arg);
            if (context &&
                context->tx.inputs[context->input_index].flags == 3) {
                UInt delta = 0;
                for (size_t i = 0; i < 16; ++i)
                    delta |= UInt((*context->positive_delta)[i]) << (8 * i);
                if (delta > (UInt(1) << 127) - 1)
                    throw VmFailure("mint delta exceeds N");
                Push(Number(Int(delta)));
            }
        }
        std::vector<VmBytes> Run() {
            if (Execute(0, code.size(), 0))
                throw VmFailure("BREAK escaped top level");
            if (!alternate.empty() || stack.size() != 1 ||
                !Boolean(stack.front()))
                throw VmFailure("unclean final stack");
            return stack;
        }
        VmCostUnits ExecutedCost() const { return executed_cost; }
        const DeferredRecords &StagedEffects() const {
            return staged_effects;
        }
    };
} // namespace
bool ValidateVmCostProfile(const VmProfile &vm, const VmCostProfile &cost, std::string &error) {
    try {
        if (!vm.max_script_bytes || !vm.max_element_bytes ||
            vm.max_element_bytes > VM_HARD_ELEMENT_BYTES ||
            !vm.max_stack_items || !vm.max_altstack_items || !vm.max_vm_bytes ||
            !vm.max_ast_depth || !vm.max_steps)
            throw VmFailure("invalid explicit VM profile",
                            VmStatus::OperationalError);
        CheckCostProfile(cost, vm);
        error.clear();
        return true;
    } catch (const std::exception &e) {
        error = e.what();
        return false;
    }
}


#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
namespace { VmPreparationCounts preparation_counts; }
VmPreparationCounts VmPreparationWorkCounts() { return preparation_counts; }
void SetVmCryptoFault(VmCryptoFault fault) {
    vm_crypto_fault = fault;
}
void SetVmSizeProbe(VmSizeProbe *probe) { vm_size_probe = probe; }
#define VM_COUNT_PREPARATION(field) (++preparation_counts.field)
#else
#define VM_COUNT_PREPARATION(field) ((void)0)
#endif

bool PreparedVmTransaction::TryGetFieldSizeAt(uint8_t op, size_t idx,
                                              size_t &out_size) const {
    std::string err;
    if (op == 0xe7) {
        if (idx >= tx_.outputs.size()) return false;
        return OutputSerializedSize(tx_.outputs[idx], out_size, err);
    }
    if (op == 0xe6) {
        bool found = false;
        size_t best = 0;
        for (const auto &output : tx_.outputs) {
            if (idx < output.paths.size()) {
                found = true;
                best = std::max(best, PathSerializedSize(output.paths[idx]));
            }
        }
        if (!found) return false;
        out_size = best;
        return true;
    }
    return false;
}

bool AddVmAssetTotal(VmAssetTotalsMap &totals, const Output &output,
                     bool input, std::string &error) {
    auto &entry = totals[output.HasToken() ? output.token_id : Hash32{}];
    __uint128_t &sum = input ? entry.inputs : entry.outputs;
    if (sum > ~__uint128_t{0} - output.value) {
        error = "asset sum overflow";
        return false;
    }
    sum += output.value;
    return true;
}

bool ComputeVmAssetTotals(const Transaction &tx, const ResolvedCoins &resolved,
                          VmAssetTotalsMap &totals, std::string &error) {
    totals.clear();
    for (size_t i = 0; i < tx.inputs.size() && i < resolved.size(); ++i) {
        if (!tx.inputs[i].SpendsCoin() || !resolved[i]) continue;
        if (!AddVmAssetTotal(totals, *resolved[i], true, error)) return false;
    }
    for (const Output &output : tx.outputs)
        if (!AddVmAssetTotal(totals, output, false, error)) return false;
    return true;
}

SigningPreparationStatus PreparedVmTransaction::PrepareChecked(
    const Transaction &tx, const TxProfile &profile, const ChainId &chain,
    const ResolvedCoins &coins, const VmCostProfile &cost, std::string &error,
    const IdentityDigests *precomputed_identities) {
    try {
        ready_ = false;
        tx_ = tx;
        return PrepareStoredChecked(profile, chain, coins, cost, error,
                                    precomputed_identities);
    } catch (const std::exception &exception) {
        ready_ = false;
        error = exception.what();
        return SigningPreparationStatus::OperationalError;
    }
}

SigningPreparationStatus PreparedVmTransaction::PrepareChecked(
    Transaction &&tx, const TxProfile &profile, const ChainId &chain,
    const ResolvedCoins &coins, const VmCostProfile &cost, std::string &error,
    const IdentityDigests *precomputed_identities) {
    try {
        ready_ = false;
        tx_ = std::move(tx);
        return PrepareStoredChecked(profile, chain, coins, cost, error,
                                    precomputed_identities);
    } catch (const std::exception &exception) {
        error = exception.what();
        return SigningPreparationStatus::OperationalError;
    }
}

SigningPreparationStatus PreparedVmTransaction::PrepareStoredChecked(
    const TxProfile &profile, const ChainId &chain, const ResolvedCoins &coins,
    const VmCostProfile &cost, std::string &error,
    const IdentityDigests *precomputed_identities) {
    try {
        profile_ = profile;
        chain_ = chain;
        reads_.clear();
        if (!tx_.reads.empty() &&
            coins.size() == tx_.inputs.size() + tx_.reads.size()) {
            coins_.assign(coins.begin(), coins.begin() + tx_.inputs.size());
            reads_.assign(coins.begin() + tx_.inputs.size(), coins.end());
        } else {
            coins_ = coins;
        }
        cost_ = cost;
        mint_count_ =
            std::count_if(tx_.inputs.begin(), tx_.inputs.end(),
                          [](const Input &input) { return input.flags == 3; });
        VM_COUNT_PREPARATION(signing);
        const auto signing_status = PrepareSigningContextChecked(
            tx_, profile_, chain_, coins_, signing_, error,
            precomputed_identities);
        if (signing_status != SigningPreparationStatus::Ready)
            return signing_status;
        if (!ComputeVmAssetTotals(tx_, coins_, asset_totals_, error))
            return SigningPreparationStatus::InvalidWitness;
        const auto context = Invocation(0, 0);
        try {
            VM_COUNT_PREPARATION(field_sizes);
            max_field_bound_ = 0;
            field_maxima_.fill(0);
            const VmProfile hard_profile{1, 1, VM_HARD_ELEMENT_BYTES, 1, 1, 1,
                                         1, 1};
            CheckCostProfile(cost_, hard_profile);
            if (cost_.field_sizes.empty()) {
                size_t max_e6 = 0, max_e7 = 0;
                std::string sz_err;
                for (const Output &output : tx_.outputs) {
                    size_t sz = 0;
                    if (!OutputSerializedSize(output, sz, sz_err)) {
                        throw VmFailure("field-size output encoding",
                                        VmStatus::OperationalError);
                    }
                    max_e7 = std::max(max_e7, sz);
                    for (const auto &path : output.paths) {
                        max_e6 = std::max(max_e6, PathSerializedSize(path));
                    }
                }
                field_maxima_[0xe6] = max_e6;
                field_maxima_[0xe7] = max_e7;
            } else {
                for (const auto &[op, sizes] : cost_.field_sizes) {
                    (void)op;
                    for (auto size : sizes)
                        max_field_bound_ = std::max(max_field_bound_, size);
                }
                ApplyDerivedFieldSizes(cost_, context);
                for (const auto &[op, sizes] : cost_.field_sizes) {
                    size_t maximum = 0;
                    for (auto size : sizes)
                        maximum = std::max(maximum, size);
                    field_maxima_[op] = maximum;
                }
            }
        } catch (const VmFailure &failure) {
            error = failure.what();
            return failure.status == VmStatus::Unsupported
                       ? SigningPreparationStatus::Unsupported
                       : SigningPreparationStatus::OperationalError;
        }
        ready_ = true;
        error.clear();
        return SigningPreparationStatus::Ready;
    } catch (const std::exception &exception) {
        error = exception.what();
        return SigningPreparationStatus::OperationalError;
    }
}

bool PreparedVmTransaction::Prepare(
    const Transaction &tx, const TxProfile &profile, const ChainId &chain,
    const ResolvedCoins &coins, const VmCostProfile &cost, std::string &error) {
    return PrepareChecked(tx, profile, chain, coins, cost, error) ==
           SigningPreparationStatus::Ready;
}

VmResult EvaluateVmImpl(std::span<const uint8_t> script,
                        const std::vector<VmBytes> &arguments,
                        const VmProfile &profile, uint16_t input_count,
                        uint16_t output_count,
                        const VmExecutionContext *context,
                        const VmCostProfile *cost_profile,
                        VmCostUnits *charged_cost,
                        BatchSigCollector *batch_sigs,
                        detail::VmSimulationHooks *simulation = nullptr) {
    try {
        if (!profile.max_script_bytes || !profile.max_element_bytes ||
            profile.max_element_bytes > VM_HARD_ELEMENT_BYTES ||
            !profile.max_stack_items || !profile.max_altstack_items ||
            !profile.max_vm_bytes || !profile.max_ast_depth ||
            !profile.max_steps)
            throw VmFailure("invalid explicit VM profile",
                            VmStatus::OperationalError);
        if (script.size() > profile.max_script_bytes ||
            arguments.size() > profile.max_arguments)
            throw VmFailure("invocation framing limit");
        const size_t bytes = CheckArgumentBytes(arguments, profile);
        if (arguments.size() > profile.max_stack_items)
            throw VmFailure("argument count exceeds stack cap");

        // Copy so a derived size cannot shrink a caller hint, and so the
        // caller's profile is left unchanged. Charging below reads this copy.
        std::optional<VmCostProfile> authenticated_cost;
        if (context && context->prepared && !context->prepared->Owns(*context))
            throw VmFailure("prepared transaction ownership mismatch",
                            VmStatus::OperationalError);
        const bool cached_cost = context && context->prepared &&
            cost_profile == &context->prepared->Cost();
        if (cached_cost) {
            if (context->prepared->MaxFieldBound() > profile.max_element_bytes)
                throw VmFailure("invalid field-size bound",
                                VmStatus::OperationalError);
        } else if (cost_profile) {
            CheckCostProfile(*cost_profile, profile);
        }
        if (cost_profile && context &&
            (!context->prepared || cost_profile != &context->prepared->Cost())) {
            authenticated_cost = *cost_profile;
            VM_COUNT_PREPARATION(field_sizes);
            ApplyDerivedFieldSizes(*authenticated_cost, *context);
            cost_profile = &*authenticated_cost;
        }
        VmCostProfile default_unit_cost;
        if (!cost_profile) {
            default_unit_cost.max_invocation_cost = ~VmCostUnits(0);
            default_unit_cost.structural_byte_cost = 1;
            for (auto &f : default_unit_cost.opcode) {
                f = {1, 1, 1};
            }
        }
        const VmCostProfile &exec_cost_profile =
            cost_profile ? *cost_profile : default_unit_cost;
        std::optional<PreparedSigningContext> local_signing;
        const PreparedSigningContext *prepared_signing = nullptr;
        if (context) {
            if (context->input_index >= context->tx.inputs.size())
                throw VmFailure("invocation input index",
                                VmStatus::OperationalError);
            const auto &input = context->tx.inputs[context->input_index];
            if (input.flags == 3) {
                if (!context->positive_delta ||
                    arguments.size() >= profile.max_stack_items ||
                    profile.max_element_bytes < 16 ||
                    profile.max_vm_bytes - bytes < 16)
                    throw VmFailure("mint initial stack bound");
                UInt delta = 0;
                for (size_t i = 0; i < 16; ++i)
                    delta |= UInt((*context->positive_delta)[i]) << (8 * i);
                if (delta == 0 || delta > (UInt(1) << 127) - 1)
                    throw VmFailure("mint delta is not positive N");
            }
            if (context->witness_index >= input.witnesses.size())
                throw VmFailure("invocation witness index",
                                VmStatus::OperationalError);
            const auto &witness = input.witnesses[context->witness_index];
            if (!std::equal(script.begin(), script.end(),
                            witness.script.begin(), witness.script.end()) ||
                arguments != witness.arguments)
                throw VmFailure("invocation bytes disagree with witness",
                                VmStatus::OperationalError);
            std::string error;
            if (context->prepared) {
                prepared_signing = &context->prepared->Signing();
            } else {
                local_signing.emplace();
                VM_COUNT_PREPARATION(signing);
                const auto preparation = PrepareSigningContextChecked(
                    context->tx, context->tx_profile, context->chain_id,
                    context->resolved, *local_signing, error);
                if (preparation != SigningPreparationStatus::Ready)
                    throw VmFailure(
                        "invocation membership/context invalid",
                        preparation == SigningPreparationStatus::InvalidWitness
                            ? VmStatus::Invalid
                            : VmStatus::OperationalError);
                prepared_signing = &*local_signing;
            }
            if (!ValidateSigningInvocation(
                    *prepared_signing, context->input_index,
                    context->witness_index, context->positive_delta, error))
                throw VmFailure("invocation membership/context invalid",
                                VmStatus::OperationalError);
        }
        std::vector<Instruction> code;
        code.reserve(8);
        const VmCostUnits exec_structural =
            RawMul(script.size(), exec_cost_profile.structural_byte_cost);
        if (Scan(script, profile, code, false, simulation != nullptr)) {
            if (cost_profile) {
                const auto cost =
                    CostMul(script.size(), cost_profile->structural_byte_cost,
                            *cost_profile);
                if (cost > cost_profile->max_invocation_cost)
                    throw VmFailure("static cost cap exceeded");
                *charged_cost = cost;
            }
            return {VmStatus::AutomaticSuccess, {}, {}, exec_structural};
        }
        Structure(code, profile);
        if (cost_profile) {
            const auto structural =
                CostMul(script.size(), cost_profile->structural_byte_cost,
                        *cost_profile);
            const auto instructions =
                SizePass(code, profile, *cost_profile, script.size(),
                         input_count, output_count,
                         cached_cost ? context->prepared : nullptr)
                    .Charge(
                        arguments,
                        context &&
                            context->tx.inputs[context->input_index].flags ==
                                3);
            const auto cost = CostAdd(structural, instructions, *cost_profile);
            if (cost > cost_profile->max_invocation_cost)
                throw VmFailure("static cost cap exceeded");
            *charged_cost = cost;
        }
        BatchSigCollector *target_sigs =
            batch_sigs ? batch_sigs : (context ? context->batch_sigs : nullptr);
        BatchSigCollector staged_sigs;
        Machine machine(code, script, profile, exec_cost_profile, input_count,
                        output_count, arguments, context, prepared_signing,
                        target_sigs ? &staged_sigs : nullptr, simulation);
        try {
            auto final_stack = machine.Run();
            if (target_sigs) {
                target_sigs->Merge(std::move(staged_sigs));
            }
            if (context && context->effects)
                context->effects->Merge(machine.StagedEffects());
            const VmCostUnits executed =
                RawAdd(exec_structural, machine.ExecutedCost());
            return {VmStatus::Success, {}, std::move(final_stack), executed};
        } catch (const VmFailure &failure) {
            const VmCostUnits executed =
                RawAdd(exec_structural, machine.ExecutedCost());
            return {failure.status, failure.what(), {}, executed};
        }
    } catch (const VmFailure &failure) {
        return {failure.status, failure.what(), {}};
    } catch (const std::exception &failure) {
        return {VmStatus::OperationalError, failure.what(), {}};
    }
}
VmResult EvaluateVm(std::span<const uint8_t> script,
                    const std::vector<VmBytes> &arguments,
                    const VmProfile &profile, uint16_t input_count,
                    uint16_t output_count, BatchSigCollector *batch_sigs) {
    return EvaluateVmImpl(script, arguments, profile, input_count, output_count,
                          nullptr, nullptr, nullptr, batch_sigs);
}
VmResult EvaluateVmWithContext(std::span<const uint8_t> script,
                               const std::vector<VmBytes> &arguments,
                               const VmProfile &profile,
                               const VmExecutionContext &context,
                               BatchSigCollector *batch_sigs) {
    if (context.tx.inputs.size() > UINT16_MAX ||
        context.tx.outputs.size() > UINT16_MAX)
        return {VmStatus::Invalid, "transaction count width", {}};
    return EvaluateVmImpl(
        script, arguments, profile, uint16_t(context.tx.inputs.size()),
        uint16_t(context.tx.outputs.size()), &context, nullptr, nullptr,
        batch_sigs);
}
VmChargedResult EvaluateVmCharged(std::span<const uint8_t> script,
                                  const std::vector<VmBytes> &arguments,
                                  const VmProfile &profile,
                                  const VmCostProfile &cost_profile,
                                  uint16_t input_count, uint16_t output_count,
                                  const VmExecutionContext *context,
                                  BatchSigCollector *batch_sigs) {
    if (context) {
        if (context->tx.inputs.size() > UINT16_MAX ||
            context->tx.outputs.size() > UINT16_MAX)
            return {{VmStatus::Invalid, "transaction count width", {}},
                    0,
                    0,
                    false};
        input_count = uint16_t(context->tx.inputs.size());
        output_count = uint16_t(context->tx.outputs.size());
    }
    VmCostUnits cost = 0;
    auto invocation =
        EvaluateVmImpl(script, arguments, profile, input_count, output_count,
                       context, &cost_profile, &cost, batch_sigs);
    return {std::move(invocation), cost, cost, cost != 0};
}
VmCostProfile ApprovedVmCostProfile(VmCostUnits max_invocation_cost) {
    VmCostProfile c{};
    c.approved_pricing = true;
    c.max_invocation_cost = max_invocation_cost;
    c.structural_byte_cost = 1;
    // Dispatch, releasing the operands and copying the result.
    for (auto &op : c.opcode) op = {1, 1, 1};
    for (uint8_t op : {0x98, 0x99, 0x9a, 0x9b, 0x9e, 0x9f, 0xad, 0xae})
        c.opcode[op] = {2, 20, 20}; // numeric, additive
    for (uint8_t op : {0x9c, 0x9d, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
                       0xab, 0xac, 0xaf})
        c.opcode[op] = {2, 25, 1}; // numeric, comparing
    c.opcode[0xeb] = {2, 0, 0, 1}; // ENFORCEOUTPUT, plus 1 per tx output
    c.opcode[0x88] = {1, 0, 1};    // CAT
    c.opcode[0x8a] = {2, 25, 4};   // NUM2BIN
    c.opcode[0x8b] = {2, 17, 17};  // BIN2NUM
    c.opcode[0x94] = {1, 11, 1};   // RAWLEFTBITSHIFT
    c.opcode[0x95] = {1, 0, 1};    // SLICE
    c.opcode[0x96] = {1, 0, 1};    // SPLICE
    // POPCOUNT (97): 64-bit SWAR popcount; 6 cu/KiB leaves >2x headroom on
    // x86-64 baseline (-m64 without -mpopcnt) from benchmark build 9409.
    c.opcode[0x97] = {1, 6, 0};    // POPCOUNT
    // KECCAK256: 9.2 to 10.5 H_ref per KiB of input on the M5 Max of
    // 2026-12-15 (test_vm_cost_work primitive, under load); the base covers
    // the one permutation of a message shorter than the 136-byte rate.
    c.opcode[0xb7] = {3, 16, 0};   // KECCAK256
    c.opcode[0x83] = {3, 3, 1};    // MULMOD (operands include the surcharge)
    c.opcode[0xf9] = {3, 3, 1};    // MODEXP (operands include the surcharge)
    c.opcode[0xfa] = {3, 4, 1};    // MODINV (operands include the surcharge)
    c.opcode[0xa0] = {2, 7, 7};    // MUL (operands include the limb surcharge)
    c.opcode[0xa1] = {2, 24, 24};  // DIV
    c.opcode[0xa2] = {2, 24, 24};  // MOD
    c.opcode[0xa3] = {2, 25, 25};  // MULPOW2
    c.opcode[0xb0] = {2, 9, 9};    // ADDCARRY
    c.opcode[0xb1] = {2, 9, 9};    // SUBCARRY
    c.opcode[0xb2] = {2, 8, 8};    // MUL128_WIDE
    c.opcode[0xb3] = {3, 175, 1};  // LOG
    c.opcode[0xb4] = {4, 34, 1};   // SQRT
    c.opcode[0xb5] = {uint64_t(APPROVED_WOTS_PK_BASE), 0, 0}; // WOTS_PK
    c.opcode[0xb6] = {uint64_t(APPROVED_MERKLE_BASE), 0, 0};  // TWEAK_MERKLE
    c.opcode[0xb8] = {3, 5, 0};    // SHA256
    c.opcode[0xb9] = {4, 5, 0};    // HASH256
    c.opcode[0xba] = {2, 11, 0};   // BLAKE3
    c.opcode[0xbe] = {2, 14, 0};   // LEAFHASH
    c.opcode[0xbf] = {3, 0, 0};    // NODEHASH
    c.opcode[0xc2] = {4, 0, 1};    // SIGHASH
    c.opcode[0xc3] = {2, 11, 0};   // STATEHASH
    // One charge per signature check, key parsing and preimage included:
    // a plain form checks at once, a VERIFY form in the batch.
    c.opcode[0xbb] = {uint64_t(APPROVED_SIG_BIP340), 0, 0}; // CHECKSIG
    c.opcode[0xbc] = {uint64_t(APPROVED_SIG_BIP340_VERIFY), 0, 0};
    // CHECKMULTISIG and CHECKMULTISIGVERIFY: this price for each of their
    // m signatures.
    c.opcode[0xc4] = {uint64_t(APPROVED_SIG_BIP340), 0, 0};
    c.opcode[0xc5] = {uint64_t(APPROVED_SIG_BIP340_VERIFY), 0, 0};
    // CHECKDATASIG, CHECKDATASIGVERIFY and the Merkle opcodes are priced by
    // selector; these entries only mark the opcodes as priced.
    c.opcode[0xbd] = {uint64_t(APPROVED_SIG_ED25519), 0, 0};
    c.opcode[0xc6] = {uint64_t(APPROVED_SIG_ED25519_VERIFY), 0, 0};
    // CHECKDATAMULTISIG and CHECKDATAMULTISIGVERIFY: CHECKDATASIG's price
    // for their algorithm, once per signature (ApprovedCheckDataSigCost).
    c.opcode[0xfd] = {uint64_t(APPROVED_SIG_ED25519), 0, 0};
    c.opcode[0xfe] = {uint64_t(APPROVED_SIG_ED25519_VERIFY), 0, 0};
    c.opcode[0xc0] = {uint64_t(APPROVED_MERKLE_BASE), 0, 0};
    c.opcode[0xc1] = {uint64_t(APPROVED_MERKLE_BASE), 0, 0};
    c.opcode[0xc7] = {515, 0, 0};  // SMT_ROOT (3 + 2 * 256)
    // BLS_G1_MSM and BLS_PAIRING_CHECK are priced by their counts; these
    // entries only mark the opcodes as priced.
    c.opcode[0xf7] = {uint64_t(APPROVED_BLS_MSM_TERM), 0, 0};
    c.opcode[0xf8] = {uint64_t(APPROVED_BLS_PAIRING_PAIR), 0, 0};
    // CHECKSHRINCS and CHECKSHRINCSVERIFY are priced by their mode and
    // operand bounds (ApprovedCheckShrincsCost); these entries only mark the
    // opcodes as priced.
    c.opcode[0xfb] = {uint64_t(APPROVED_SHRINCS_STATELESS), 0, 0};
    c.opcode[0xfc] = {uint64_t(APPROVED_SHRINCS_STATELESS), 0, 0};
    return c;
}
bool TransactionStaticInvocationCost(const Transaction &tx,
                                     const TxProfile &tx_profile,
                                     const VmProfile &profile,
                                     const VmCostProfile &cost_profile,
                                     VmCostUnits &total, std::string &error) {
    total = 0;
    try {
        if (tx.inputs.size() > UINT16_MAX || tx.outputs.size() > UINT16_MAX)
            throw VmFailure("transaction count width");
        CheckCostProfile(cost_profile, profile);
        // Field sizes come from the transaction's own outputs. No spent coin
        // is consulted, so the context carries none.
        VmCostProfile cost = cost_profile;
        const ChainId unused_chain{};
        const ResolvedCoins no_coins(tx.inputs.size());
        const VmExecutionContext context{tx,       tx_profile, unused_chain,
                                         no_coins, 0,          0,
                                         std::nullopt};
        ApplyDerivedFieldSizes(cost, context);
        // A read input runs no script: its 41 bytes pay for finding its
        // coin, as a spend's bytes pay for finding the coin it spends.
        for (const Input &input : tx.inputs) {
            if (input.flags != 1 && input.flags != 3) continue;
            for (const auto &witness : input.witnesses) {
                const VmCostUnits structural = CostMul(
                    witness.script.size(), cost.structural_byte_cost, cost);
                if (witness.script.empty() && input.flags == 1) {
                    total = CostAdd(total, cost.opcode[0xbb].base, cost);
                    continue;
                }
                VmCostUnits charge = structural;
                try {
                    if (witness.script.size() > profile.max_script_bytes ||
                        witness.arguments.size() > profile.max_arguments)
                        throw VmFailure("invocation framing limit");
                    // More arguments than the stack holds (counting a
                    // mint's delta) never run: the VM refuses them before
                    // it prices the script. Refuse them before pricing
                    // here too, so that they cannot make the size pass
                    // track a stack no execution can have.
                    if (witness.arguments.size() + (input.flags == 3) >
                        profile.max_stack_items)
                        throw VmFailure("argument count exceeds stack cap");
                    const size_t bytes =
                        CheckArgumentBytes(witness.arguments, profile);
                    if (input.flags == 3 &&
                        (profile.max_element_bytes < 16 ||
                         profile.max_vm_bytes - bytes < 16))
                        throw VmFailure("mint initial stack bound");
                    std::vector<Instruction> code;
                    if (!Scan(witness.script, profile, code, false, false)) {
                        Structure(code, profile);
                        charge = CostAdd(
                            structural,
                            SizePass(code, profile, cost,
                                     witness.script.size(),
                                     uint16_t(tx.inputs.size()),
                                     uint16_t(tx.outputs.size()))
                                .Charge(witness.arguments, input.flags == 3),
                            cost);
                    }
                    if (charge > cost.max_invocation_cost)
                        throw VmFailure("static cost cap exceeded");
                } catch (const VmFailure &) {
                    // Not a script the VM will run: it pays for its bytes.
                    charge = structural;
                }
                total = CostAdd(total, charge, cost);
            }
        }
        return true;
    } catch (const std::exception &failure) {
        error = failure.what();
        return false;
    }
}
VmOpcodeClass ClassifyVmOpcode(uint8_t op) {
    if (op == VM_EXT2_PREFIX) return VmOpcodeClass::Ext2Prefix;
    if (op == OP_EMITLOG) return VmOpcodeClass::SimulationOnly;
    return Assigned(op) ? VmOpcodeClass::Assigned : VmOpcodeClass::Success;
}
bool IsVmExt2Assigned(uint8_t selector) { return AssignedExt(selector); }
bool VmScriptRevealsReservedOpcode(std::span<const uint8_t> script) {
    // The scan with the largest element any profile allows, so that only a
    // reserved byte, never a profile limit, decides.
    constexpr VmProfile scan_profile{SIZE_MAX, SIZE_MAX, VM_HARD_ELEMENT_BYTES,
                                     SIZE_MAX, SIZE_MAX, SIZE_MAX, SIZE_MAX,
                                     SIZE_MAX};
    std::vector<Instruction> instructions;
    try {
        return Scan(script, scan_profile, instructions);
    } catch (const VmFailure &) {
        return false;
    }
}
Hash VmProfileDigest(const VmProfile &vm, const VmCostProfile &cost) {
    std::vector<uint8_t> out;
    auto le = [&](__uint128_t v, size_t width) {
        for (size_t i = 0; i < width; ++i) out.push_back(uint8_t(v >> (8 * i)));
    };
    for (size_t v : {vm.max_script_bytes, vm.max_arguments,
                     vm.max_element_bytes, vm.max_stack_items,
                     vm.max_altstack_items, vm.max_vm_bytes, vm.max_ast_depth,
                     vm.max_steps})
        le(v, 8);
    le(cost.max_invocation_cost, 16);
    le(cost.structural_byte_cost, 8);
    for (const auto *table : {&cost.opcode, &cost.ext_opcode})
        for (const auto &op : *table) {
            le(op.base, 8);
            le(op.per_operand_byte, 8);
            le(op.per_result_byte, 8);
            le(op.per_tx_output, 8);
        }
    le(cost.field_sizes.size(), 8);
    for (const auto &[op, sizes] : cost.field_sizes) {
        le(op, 1);
        le(sizes.size(), 8);
        for (size_t size : sizes) le(size, 8);
    }
    // Appended only for the approved schedule, so the digest of every
    // earlier profile is unchanged.
    if (cost.approved_pricing) le(1, 1);
    return TaggedHash(HashDomain::VmProfile, out);
}
namespace detail {
    VmResult EvaluateVmSimulationInvocation(
        std::span<const uint8_t> script, const std::vector<VmBytes> &arguments,
        const VmProfile &profile, const VmExecutionContext &context,
        VmSimulationHooks &hooks) {
        if (context.tx.inputs.size() > UINT16_MAX ||
            context.tx.outputs.size() > UINT16_MAX)
            return {VmStatus::Invalid, "transaction count width", {}};
        return EvaluateVmImpl(script, arguments, profile,
                              uint16_t(context.tx.inputs.size()),
                              uint16_t(context.tx.outputs.size()), &context,
                              nullptr, nullptr, nullptr, &hooks);
    }
} // namespace detail
} // namespace lotus::v2
