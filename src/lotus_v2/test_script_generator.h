// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A random script generator for tests of the static cost pass. It writes
// scripts over every assigned opcode, mostly with well-formed operands so
// that most scripts run to the end. Shared by the unit test that checks the
// metered work against the charge and by the VM test that checks the size
// bounds the pass tracks against the sizes execution sees.

#ifndef LOTUS_V2_TEST_SCRIPT_GENERATOR_H
#define LOTUS_V2_TEST_SCRIPT_GENERATOR_H

#include "vm.h"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <random>
#include <vector>

namespace lotus::v2::test_scripts {
using Bytes = std::vector<uint8_t>;

// The state root of every coin a generated script spends, so that
// STATEVERIFY can be given the root it checks against.
inline Bytes StateRoot() { return Bytes(32, 0x5a); }

struct Token {
    // 0x100 marks a data push of `data`; anything else is an opcode byte.
    uint16_t op;
    Bytes data;
};

inline void AppendPush(Bytes &script, const Bytes &data) {
    if (data.size() >= 1 && data.size() <= 75) {
        script.push_back(uint8_t(data.size()));
    } else {
        script.push_back(0x4c);
        if (data.size() < 253) {
            script.push_back(uint8_t(data.size()));
        } else {
            script.push_back(253);
            script.push_back(uint8_t(data.size() & 255));
            script.push_back(uint8_t(data.size() >> 8));
        }
    }
    script.insert(script.end(), data.begin(), data.end());
}

inline Bytes Assemble(const std::vector<Token> &tokens) {
    Bytes script;
    for (const Token &token : tokens) {
        if (token.op == 0x100) {
            AppendPush(script, token.data);
        } else {
            script.push_back(uint8_t(token.op));
            // The second byte of a two-byte opcode travels in `data`.
            script.insert(script.end(), token.data.begin(), token.data.end());
        }
    }
    return script;
}

inline Bytes Number(int64_t value, size_t width = 16) {
    Bytes out(width, value < 0 ? 0xff : 0x00);
    for (size_t i = 0; i < 8 && i < width; ++i) {
        out[i] = uint8_t(uint64_t(value) >> (8 * i));
    }
    return out;
}

enum Kind { NUM, BOOL, BYTES };

// Opcodes the typed generator gives well-formed operands, so that most of
// the scripts it writes run to the end.
inline const uint8_t kTyped[] = {
    0x98, 0x99, 0x9a, 0x9b, 0x9d, 0xb3, 0xb4, 0x8b, 0x9c, 0x9e, 0x9f, 0xa0,
    0xa0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa6, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
    0xae, 0xa4, 0xa5, 0xaf, 0xb0, 0xb1, 0xb2, 0x88, 0x89, 0x8a, 0x8c, 0x8d,
    0x8e, 0x8f, 0x90, 0x91, 0x93, 0x94, 0x95, 0x96, 0x97, 0xb5, 0xb6, 0x84, 0xb7, 0xb8,
    0xb9, 0xba, 0xbe, 0x83, 0xf9, 0xfa,
    0xc3, 0x7a, 0x7c, 0x80, 0x7f, 0x81, 0x73, 0x74, 0x7d, 0x7e, 0x70, 0x78,
    0x7b, 0x79, 0xc0, 0xc1, 0xc7, 0xf7, 0xf8, 0xbd, 0xc6, 0xc4, 0xc5, 0xfd,
    0xfe, 0x61,
    0x69, 0x6d,
    0x6b, 0x65, 0x92,
    0xa7, 0x75, 0x76, 0x77, 0x72, 0xc9, 0xca,
    // Reads of the transaction and of the coins it spends.
    0xdb, 0xdc, 0xe6, 0xe7, 0xdf, 0xf0, 0xec, 0xc8, 0xcb, 0xcc, 0xcd, 0xd0,
    0xf1, 0xf5, 0xf6, 0xd1, 0xd3, 0xd4, 0xd5, 0xd6, 0xd8, 0xda, 0xde, 0xe0,
    0xe1, 0xe3, 0xe5, 0xe8, 0xe9, 0xea,
    // State: the spent coin's root, checked directly or behind STATEHASH.
    0xed, 0xee, 0xef};

struct Generator {
    std::mt19937_64 &rng;
    const std::vector<uint16_t> &assigned;
    std::vector<Token> out;
    std::vector<Kind> stack;
    int loops = 0;

    size_t Pick(size_t n) { return size_t(rng() % n); }
    void Emit(uint16_t op) {
        if (op > 0xff) {
            out.push_back({VM_EXT2_PREFIX, {uint8_t(op & 0xff)}});
        } else {
            out.push_back({op, {}});
        }
    }
    void Data(Bytes data) { out.push_back({0x100, std::move(data)}); }

    Bytes NumberValue() {
        static const size_t widths[] = {16, 16, 16,  16,  17,  24,   32,
                                        48, 64, 128, 256, 512, 1000, 1024};
        const size_t n = widths[Pick(14)];
        Bytes b(n);
        switch (Pick(6)) {
            case 0:
                break;
            case 1:
                b[0] = uint8_t(1 + Pick(9));
                break;
            case 2:
                std::fill(b.begin(), b.end(), 0xff);
                b[0] = uint8_t(0x100 - (1 + Pick(5)));
                break;
            case 3:
                for (auto &c : b) c = uint8_t(rng());
                b[n - 1] = uint8_t((b[n - 1] & 0x3f) | 0x20);
                break;
            case 4:
                b[Pick(n)] = uint8_t(1 + Pick(120));
                break;
            default:
                for (auto &c : b) c = uint8_t(rng());
        }
        return b;
    }
    Bytes BytesValue() {
        static const size_t widths[] = {0,  1,  15,  16,  31,  32,   33,   64,
                                        65, 75, 200, 255, 256, 1024, 1025, 3000,
                                        4096};
        // Every push opcode is used: lengths 1 to 75 each have their own.
        Bytes b(Pick(3) ? widths[Pick(17)] : 1 + Pick(75));
        for (auto &c : b) c = uint8_t(rng());
        return b;
    }
    void PushKind(Kind kind) {
        if (kind == NUM) {
            if (Pick(8) == 0) {
                Emit(uint16_t(0x4d + Pick(17)));
            } else {
                Data(NumberValue());
            }
        } else if (kind == BOOL) {
            Emit(Pick(2) ? 0x4e : 0x00);
        } else {
            Data(BytesValue());
        }
        stack.push_back(kind);
    }
    // Leave operands of these kinds on top, reusing what is there when it
    // fits, then account for the opcode consuming them.
    void Need(std::initializer_list<Kind> want) {
        const std::vector<Kind> kinds(want);
        bool have = false;
        if (stack.size() >= kinds.size() && Pick(3)) {
            have = true;
            for (size_t i = 0; i < kinds.size(); ++i) {
                const Kind present = stack[stack.size() - kinds.size() + i];
                have &= present == kinds[i] || kinds[i] == BYTES;
            }
        }
        if (!have) {
            for (Kind kind : kinds) PushKind(kind);
        }
        for (size_t i = 0; i < kinds.size(); ++i) stack.pop_back();
        // A no-op between a literal and its consumer makes the operand one
        // the charge cannot read as a constant.
        if (Pick(10) == 0) Emit(0x60);
    }
    void Small(int lo, int hi) {
        Data(Number(lo + int(Pick(size_t(hi - lo + 1))), Pick(6) ? 16 : 32));
    }
    // An index operand: mostly one that names something the transaction has.
    void Index() {
        if (Pick(8) == 0) {
            Small(0, 40);
        } else if (Pick(4) == 0) {
            Small(0, 2);
            Emit(0x60);
        } else {
            Emit(Pick(2) ? 0x00 : 0x4e);
        }
    }
    void Fill(size_t depth) {
        while (stack.size() < depth) PushKind(BYTES);
    }

    void Step(int depth) {
        // One time in six, any assigned opcode at all, over whatever the
        // stack holds: every opcode is reached, most of these fail.
        if (Pick(6) == 0) {
            const size_t operands = Pick(4);
            for (size_t i = 0; i < operands; ++i) {
                if (Pick(2)) {
                    Index();
                } else {
                    PushKind(Kind(Pick(3)));
                    stack.pop_back();
                }
            }
            Emit(assigned[Pick(assigned.size())]);
            stack.clear();
            return;
        }
        const uint8_t op = kTyped[Pick(sizeof(kTyped))];
        switch (op) {
            case 0x98: case 0x99: case 0x9a: case 0x9b: case 0xb4:
                Need({NUM}); Emit(op); stack.push_back(NUM); break;
            case 0x9d:
                Need({NUM}); Emit(op); stack.push_back(BOOL); break;
            case 0xb3: // ABS 1ADD LOG, so that the operand is positive
                Need({NUM}); Emit(0x9b); Emit(0x98); Emit(op);
                stack.push_back(NUM); break;
            case 0x8b:
                Need({BYTES}); Emit(op); stack.push_back(NUM); break;
            case 0x9c:
                Need({BOOL}); Emit(op); stack.push_back(BOOL); break;
            case 0x9e: case 0x9f: case 0xa0: case 0xa1: case 0xa2: case 0xad:
            case 0xae:
                Need({NUM, NUM}); Emit(op); stack.push_back(NUM); break;
            case 0xa3:
                Need({NUM}); Small(-70, 70); Emit(op); stack.push_back(NUM);
                break;
            case 0xa6: case 0xa8: case 0xa9: case 0xaa: case 0xab: case 0xac:
                Need({NUM, NUM}); Emit(op); stack.push_back(BOOL); break;
            case 0xa7:
                Need({NUM}); Emit(0x7a); Emit(op); break;
            case 0xa4: case 0xa5:
                Need({BOOL, BOOL}); Emit(op); stack.push_back(BOOL); break;
            case 0xaf:
                Need({NUM, NUM, NUM}); Emit(op); stack.push_back(BOOL); break;
            case 0x83: case 0xf9: // MULMOD, MODEXP
                Need({NUM, NUM, NUM}); Emit(op); stack.push_back(NUM); break;
            case 0xfa: // MODINV
                Need({NUM, NUM}); Emit(op); stack.push_back(NUM); break;
            case 0xb0: case 0xb1:
                Need({NUM, NUM, BOOL}); Emit(op); stack.push_back(NUM);
                stack.push_back(BOOL); break;
            case 0xb2:
                Need({NUM, NUM}); Emit(op); stack.push_back(NUM);
                stack.push_back(NUM); break;
            case 0x88:
                Need({BYTES, BYTES}); Emit(op); stack.push_back(BYTES); break;
            case 0x89:
                Need({BYTES}); Small(0, 1); Emit(op); stack.push_back(BYTES);
                stack.push_back(BYTES); break;
            case 0x8a:
                Need({NUM}); Small(1000, 1100); Emit(op);
                stack.push_back(BYTES); break;
            case 0x8c:
                Need({BYTES}); Emit(op); stack.push_back(BYTES);
                stack.push_back(NUM); break;
            case 0x8d:
                Need({BYTES}); Emit(op); stack.push_back(BYTES); break;
            case 0x8e: case 0x8f: case 0x90:
                Need({BYTES, BYTES}); Emit(op); stack.push_back(BYTES); break;
            case 0x91:
                Need({BYTES, BYTES}); Emit(op); stack.push_back(BOOL); break;
            case 0x92:
                Need({BYTES}); Emit(0x7a); Emit(op); break;
            case 0x93:
                Need({BYTES, BYTES}); Emit(op); stack.push_back(BYTES);
                stack.push_back(BYTES); break;
            case 0x94:
                Need({BYTES}); Small(-20, 20); Emit(op);
                stack.push_back(BYTES); break;
            case 0x95:
                Need({BYTES}); Small(0, 4);
                if (Pick(2)) {
                    Small(0, 16);
                } else {
                    Small(0, 16);
                    Emit(0x60);
                }
                Emit(op); stack.push_back(BYTES); break;
            case 0x96:
                Need({BYTES, BYTES}); Small(0, 4);
                if (Pick(2)) {
                    Small(0, 16);
                } else {
                    Small(0, 16);
                    Emit(0x60);
                }
                Emit(op); stack.push_back(BYTES); break;
            case 0x84: case 0xb7: case 0xb8: case 0xb9: case 0xba: case 0xbe:
                Need({BYTES}); Emit(op); stack.push_back(BYTES); break;
            case 0x97: // POPCOUNT pushes a number
                Need({BYTES}); Emit(op); stack.push_back(NUM); break;
            case 0xc3: { // STATEHASH over k items
                const int k = int(Pick(4));
                for (int i = 0; i < k; ++i) PushKind(BYTES);
                for (int i = 0; i < k; ++i) stack.pop_back();
                if (Pick(4)) {
                    Emit(uint16_t(k ? 0x4d + k : 0));
                } else {
                    Small(k, k);
                    Emit(0x60);
                }
                Emit(op); stack.push_back(BYTES); break;
            }
            case 0x7a:
                Fill(1); Emit(op); stack.push_back(stack.back()); break;
            case 0x7c:
                Fill(2); Emit(op); stack.push_back(stack[stack.size() - 2]);
                break;
            case 0x80:
                Fill(2); Emit(op);
                std::swap(stack[stack.size() - 1], stack[stack.size() - 2]);
                break;
            case 0x7f:
                Fill(3); Emit(op);
                std::rotate(stack.end() - 3, stack.end() - 2, stack.end());
                break;
            case 0x81: {
                Fill(2); Emit(op);
                const Kind top = stack.back();
                std::swap(stack[stack.size() - 1], stack[stack.size() - 2]);
                stack.push_back(top); break;
            }
            case 0x73:
                Fill(2); Emit(op);
                stack.push_back(stack[stack.size() - 2]);
                stack.push_back(stack[stack.size() - 2]); break;
            case 0x74:
                Fill(3); Emit(op);
                for (int i = 0; i < 3; ++i)
                    stack.push_back(stack[stack.size() - 3]);
                break;
            case 0x75:
                Fill(4); Emit(op);
                stack.push_back(stack[stack.size() - 4]);
                stack.push_back(stack[stack.size() - 4]); break;
            case 0x76:
                Fill(6); Emit(op);
                std::rotate(stack.end() - 6, stack.end() - 4, stack.end());
                break;
            case 0x77:
                Fill(4); Emit(op);
                std::rotate(stack.end() - 4, stack.end() - 2, stack.end());
                break;
            case 0x72:
                Fill(2); Emit(op); stack.pop_back(); stack.pop_back(); break;
            case 0x7d: case 0x7e: { // PICK, ROLL
                Fill(3);
                const size_t i = Pick(stack.size());
                Data(Number(int64_t(i)));
                if (Pick(3) == 0) Emit(0x60);
                Emit(op);
                const Kind kind = stack[stack.size() - 1 - i];
                if (op == 0x7e) stack.erase(stack.end() - 1 - i);
                stack.push_back(kind); break;
            }
            case 0x70: // TOALTSTACK ... FROMALTSTACK
                Fill(1); Emit(0x70);
                if (Pick(2)) {
                    Emit(0x71);
                } else {
                    const Kind kind = stack.back();
                    stack.pop_back();
                    Step(depth);
                    Emit(0x71);
                    stack.push_back(kind);
                }
                break;
            case 0x78:
                Emit(op); stack.push_back(NUM); break;
            case 0x7b:
                Fill(2); Emit(op); stack.erase(stack.end() - 2); break;
            case 0x79:
                Fill(1); Emit(op); stack.pop_back(); break;
            case 0xc9: case 0xca: case 0xc8: case 0xcb: case 0xcc: case 0xcd:
            case 0xd0: case 0xf1: case 0xf5: case 0xf6:
                Emit(op); stack.push_back(NUM); break;
            case 0xd1: case 0xd3: case 0xd4: case 0xd5: case 0xd6: case 0xd8:
            case 0xda: case 0xde: case 0xe0: case 0xe1: case 0xe3: case 0xe5:
                Index(); Emit(op); stack.push_back(NUM); break;
            case 0xe8: case 0xe9: case 0xea:
                Index(); Index(); Emit(op); stack.push_back(NUM); break;
            case 0xdc: case 0xe7: // a whole coin or output
                Index(); Emit(op); stack.push_back(BYTES); break;
            case 0xdb: case 0xe6: // one path of a coin or output
                Index(); Index(); Emit(op); stack.push_back(BYTES); break;
            case 0xdf: // an argument of any witness of any input
                Index(); Index(); Index(); Emit(op); stack.push_back(BYTES);
                break;
            case 0xf0:
                Emit(op); stack.push_back(BYTES); break;
            case 0xec:
                Data(Bytes(32, uint8_t(Pick(2)))); Emit(op);
                stack.push_back(NUM); stack.push_back(NUM); break;
            case 0xed: // STATEVERIFY: mostly the coin's root, else any item
                if (Pick(4)) {
                    Data(StateRoot());
                } else {
                    Need({BYTES});
                }
                Emit(op);
                break;
            case 0xee: case 0xef: // a coin's or an output's state root
                Index(); Emit(op); stack.push_back(BYTES); break;
            case 0xc0: case 0xc1: { // Merkle proofs
                Data(Bytes(32, uint8_t(rng())));
                if (op == 0xc1) Data(Bytes(1 + Pick(32), uint8_t(rng())));
                Bytes proof(32 * Pick(op == 0xc1 ? 9 : 65));
                for (auto &c : proof) c = uint8_t(rng());
                Data(std::move(proof));
                if (Pick(3)) {
                    Emit(uint16_t(Pick(4) ? 0x4d + Pick(4) : 0));
                } else {
                    Small(0, 3);
                    Emit(0x60);
                }
                Emit(op); stack.push_back(BYTES); break;
            }
            case 0xb5: { // WOTS_PK: sig msg pk_seed adrs_base N(params) -> pk_out
                const uint32_t hash_alg = uint32_t(Pick(2));
                const uint32_t n_code = uint32_t(Pick(2));
                const size_t n = n_code ? 32 : 16;
                // Tweaked WOTS-TW (b=4, mode=0, adrs_mode=1): L=35 (n=16) or 67 (n=32)
                const size_t L = n_code ? 67 : 35;
                const uint32_t params =
                    hash_alg | (n_code << 2) | (1u << 3) | (0u << 5) | (1u << 7);
                Data(Bytes(L * n, uint8_t(rng())));
                Data(Bytes(n, uint8_t(rng())));
                Data(Bytes(n, uint8_t(rng())));
                Bytes adrs(22, 0);
                adrs[9] = 0;
                Data(std::move(adrs));
                Bytes num(16, 0);
                num[0] = uint8_t(params & 0xff);
                num[1] = uint8_t((params >> 8) & 0xff);
                Data(std::move(num));
                if (!Pick(4)) Emit(0x60);
                Emit(op);
                stack.push_back(BYTES);
                break;
            }
            case 0xb6: { // TWEAK_MERKLE: leaf auth_path pk_seed adrs_base N(params) -> root
                const uint32_t hash_alg = uint32_t(Pick(2));
                const uint32_t n_code = uint32_t(Pick(2));
                const uint32_t adrs_mode = uint32_t(Pick(2));
                const uint32_t hash_leaf = uint32_t(Pick(2));
                const size_t n = n_code ? 32 : 16;
                const uint32_t params = hash_alg | (n_code << 2) |
                                        (adrs_mode << 3) | (hash_leaf << 4);
                const size_t k = Pick(5);
                Data(Bytes(n, uint8_t(rng())));
                Data(Bytes(k * n, uint8_t(rng())));
                Data(Bytes(n, uint8_t(rng())));
                Data(Bytes(22, 0));
                Bytes num(16, 0);
                num[0] = uint8_t(params & 0xff);
                Data(std::move(num));
                if (!Pick(4)) Emit(0x60);
                Emit(op);
                stack.push_back(BYTES);
                break;
            }
            case 0xf7: case 0xf8: { // BLS_G1_MSM, BLS_PAIRING_CHECK
                // Generator points and small scalars, now and then a
                // malformed operand; the count is a literal or follows a NOP.
                static const Bytes g1 = {
                    0x97, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95,
                    0x63, 0x8c, 0x4f, 0xa9, 0xac, 0x0f, 0xc3, 0x68, 0x8c, 0x4f,
                    0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b,
                    0xac, 0x58, 0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef,
                    0xfb, 0x3a, 0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb};
                const size_t k = 1 + Pick(3);
                for (size_t j = 0; j < k; ++j) {
                    Bytes point = g1;
                    if (Pick(8) == 0) point[0] ^= 0x40;
                    Data(point);
                    if (op == 0xf7) {
                        Bytes scalar(32, 0);
                        scalar[0] = uint8_t(1 + Pick(200));
                        Data(std::move(scalar));
                    } else {
                        Bytes inf(96, 0); // the point at infinity, or not
                        inf[0] = Pick(4) ? 0xc0 : 0x80;
                        Data(std::move(inf));
                    }
                }
                Small(int(k), int(k));
                if (Pick(2)) Emit(0x60);
                Emit(op);
                stack.push_back(op == 0xf7 ? BYTES : BOOL);
                break;
            }
            case 0xc7: { // SMT_ROOT
                Data(Bytes(32, uint8_t(rng())));
                Data(Bytes(32, uint8_t(rng())));
                Bytes mask(32, 0);
                const size_t bits = Pick(5);
                size_t count = 0;
                for (size_t k = 0; k < bits; ++k) {
                    const size_t bit = Pick(256);
                    if (!((mask[bit / 8] >> (bit % 8)) & 1)) {
                        mask[bit / 8] |= uint8_t(1u << (bit % 8));
                        ++count;
                    }
                }
                Data(std::move(mask));
                Bytes siblings(32 * count, 0x42);
                Data(std::move(siblings));
                Emit(op); stack.push_back(BYTES); break;
            }
            case 0xbd:   // CHECKDATASIG under classical and SHRINCS algorithms
            case 0xc6: { // CHECKDATASIGVERIFY, which pushes nothing
                static constexpr int kAlgs[] = {0, 1, 2, 3, 7, 8, 9};
                const int algorithm = kAlgs[Pick(7)];
                Data({});
                Data(Bytes(algorithm >= 7 ? Pick(65) : 32, 9));
                const size_t key_len = algorithm >= 7
                                           ? 48
                                           : (algorithm == 0 || algorithm == 2 ? 32 : 33);
                Data(Bytes(key_len, 2));
                if (Pick(3)) {
                    Emit(uint16_t(algorithm ? 0x4d + algorithm : 0));
                } else {
                    Small(algorithm, algorithm);
                    Emit(0x60);
                }
                Emit(op);
                if (op == 0xbd) stack.push_back(BOOL);
                break;
            }
            case 0xc4:   // CHECKMULTISIG: bitfield, m signatures, n keys
            case 0xc5: { // CHECKMULTISIGVERIFY, which pushes nothing
                const size_t n = 1 + Pick(9), m = 1 + Pick(n);
                Bytes bitfield((n + 7) / 8);
                for (size_t k = 0; k < m; ++k)
                    bitfield[k / 8] |= uint8_t(1u << (k % 8));
                Data(std::move(bitfield));
                for (size_t k = 0; k < m; ++k)
                    Data(Bytes(Pick(2) ? 64 : 0, uint8_t(rng())));
                for (size_t k = 0; k < n; ++k) Data(Bytes(32, uint8_t(rng())));
                if (Pick(4)) {
                    Emit(uint16_t(0x4d + m));
                    Emit(uint16_t(0x4d + n));
                } else {
                    // Counts that are not constants: priced for 64 signatures.
                    Small(int(m), int(m));
                    Small(int(n), int(n));
                    Emit(0x60);
                }
                Emit(op);
                if (op == 0xc4) stack.push_back(BOOL);
                break;
            }
            case 0xfd:   // CHECKDATAMULTISIG: bitfield, m signatures,
            case 0xfe: { // the message, n keys; VERIFY pushes nothing
                static constexpr int kAlgs[] = {0, 1, 2, 3, 7, 8, 9};
                const int algorithm = kAlgs[Pick(7)];
                const size_t n = 1 + Pick(5), m = 1 + Pick(n);
                Bytes bitfield((n + 7) / 8);
                for (size_t k = 0; k < m; ++k)
                    bitfield[k / 8] |= uint8_t(1u << (k % 8));
                Data(std::move(bitfield));
                for (size_t k = 0; k < m; ++k)
                    Data(Bytes(Pick(2) ? 64 : 0, uint8_t(rng())));
                Data(Bytes(algorithm >= 7 ? Pick(65) : 32, 9));
                const size_t key_len = algorithm >= 7
                                           ? 48
                                           : (algorithm == 0 || algorithm == 2 ? 32 : 33);
                for (size_t k = 0; k < n; ++k) Data(Bytes(key_len, 2));
                if (Pick(4)) {
                    Emit(uint16_t(0x4d + m));
                    Emit(uint16_t(0x4d + n));
                    Emit(uint16_t(algorithm ? 0x4d + algorithm : 0));
                } else {
                    // Constants that are not: priced for 64 signatures.
                    Small(int(m), int(m));
                    Small(int(n), int(n));
                    Small(algorithm, algorithm);
                    Emit(0x60);
                }
                Emit(op);
                if (op == 0xfd) stack.push_back(BOOL);
                break;
            }
            case 0x65:
                Emit(0x4e); Emit(op); break;
            case 0x61: { // IF / NOTIF ... ELSE ... ENDIF
                if (depth > 3) break;
                if (Pick(2) && !stack.empty() && stack.back() == BOOL) {
                    stack.pop_back();
                } else {
                    Emit(Pick(2) ? 0x4e : 0x00);
                }
                Emit(uint16_t(0x61 + Pick(2)));
                const auto saved = stack;
                for (size_t n = Pick(4); n > 0; --n) Step(depth + 1);
                while (stack.size() > saved.size()) {
                    Emit(0x79);
                    stack.pop_back();
                }
                if (stack.size() == saved.size() && Pick(2)) {
                    Emit(0x63);
                    for (size_t n = Pick(4); n > 0; --n) Step(depth + 1);
                    while (stack.size() > saved.size()) {
                        Emit(0x79);
                        stack.pop_back();
                    }
                }
                Emit(0x64);
                if (stack.size() != saved.size()) stack.clear();
                break;
            }
            case 0x69: { // a counted loop
                if (loops >= 2 || depth > 3) break;
                switch (Pick(4)) {
                    case 0: Emit(0xc9); break;
                    case 1: Emit(0xca); break;
                    case 2: Emit(uint16_t(0x4d + 1 + Pick(4))); break;
                    default: Small(1, 3); Emit(0x60);
                }
                Emit(0x69);
                ++loops;
                const auto saved = stack;
                if (Pick(3)) {
                    Emit(0x79);
                } else {
                    stack.push_back(NUM);
                }
                for (size_t n = Pick(5); n > 0; --n) Step(depth + 1);
                if (Pick(4)) {
                    while (stack.size() > saved.size()) {
                        Emit(0x79);
                        stack.pop_back();
                    }
                }
                Emit(0x6a);
                --loops;
                if (stack.size() != saved.size()) stack.clear();
                break;
            }
            case 0x6d: // COND_BREAK, with a depth of any width
                if (!loops) break;
                Emit(Pick(2) ? 0x4e : 0x00);
                if (Pick(2)) {
                    Emit(0x4e);
                } else {
                    Data(Number(1, Pick(2) ? 16 : 1024));
                }
                Emit(op); break;
            case 0x6b:
                if (!loops || Pick(3)) break;
                Emit(0x4e); Emit(op); break;
        }
    }
};
} // namespace lotus::v2::test_scripts

#endif // LOTUS_V2_TEST_SCRIPT_GENERATOR_H
