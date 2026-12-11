// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A script is charged before it runs, from its bytes alone. That is only
// safe if the charge bounds the work: whatever a script does when it runs,
// the work the VM meters must never exceed what the script was charged. This
// test generates scripts over every assigned opcode, runs each one inside a
// transaction, and fails if the meter ever passes the charge.

#include <consensus/consensus.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/vm.h>
#include <node/blockfitter.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace lotus::v2;

namespace {
using Bytes = std::vector<uint8_t>;

// The launch networks' VM limits and prices.
const VmProfile kProfile{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
const VmCostUnits kInvocationCap = 1000000;

struct Token {
    // 0x100 marks a data push of `data`; anything else is an opcode byte.
    uint16_t op;
    Bytes data;
};

void AppendPush(Bytes &script, const Bytes &data) {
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

Bytes Assemble(const std::vector<Token> &tokens) {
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

Bytes Number(int64_t value, size_t width = 16) {
    Bytes out(width, value < 0 ? 0xff : 0x00);
    for (size_t i = 0; i < 8 && i < width; ++i) {
        out[i] = uint8_t(uint64_t(value) >> (8 * i));
    }
    return out;
}

enum Kind { NUM, BOOL, BYTES };

// Opcodes the typed generator gives well-formed operands, so that most of
// the scripts it writes run to the end.
const uint8_t kTyped[] = {
    0x98, 0x99, 0x9a, 0x9b, 0x9d, 0xb3, 0xb4, 0x8b, 0x9c, 0x9e, 0x9f, 0xa0,
    0xa0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa6, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
    0xae, 0xa4, 0xa5, 0xaf, 0xb0, 0xb1, 0xb2, 0x88, 0x89, 0x8a, 0x8c, 0x8d,
    0x8e, 0x8f, 0x90, 0x91, 0x93, 0x94, 0xb8, 0xb9, 0xba, 0xbe, 0xc3, 0x7a,
    0x7c, 0x80, 0x7f, 0x81, 0x73, 0x74, 0x7d, 0x7e, 0x70, 0x78, 0x7b, 0x79,
    0xc0, 0xc1, 0xbd, 0x61, 0x69, 0x6d, 0x6b, 0x65, 0x92, 0xa7, 0x75, 0x76,
    0x77, 0x72, 0xc9, 0xca,
    // Reads of the transaction and of the coins it spends.
    0xdb, 0xdc, 0xe6, 0xe7, 0xdf, 0xf0, 0xec, 0xc8, 0xcb, 0xcc, 0xcd, 0xd0,
    0xf1, 0xf5, 0xf6, 0xd1, 0xd3, 0xd4, 0xd5, 0xd6, 0xd8, 0xda, 0xde, 0xe0,
    0xe1, 0xe3, 0xe5, 0xe8, 0xe9, 0xea};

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
            case 0xb8: case 0xb9: case 0xba: case 0xbe:
                Need({BYTES}); Emit(op); stack.push_back(BYTES); break;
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
            case 0xbd: { // CHECKDATASIG under each of its four algorithms
                const int algorithm = int(Pick(4));
                Data({});
                Data(Bytes(32, 9));
                Data(Bytes(algorithm == 0 || algorithm == 2 ? 32 : 33, 2));
                if (Pick(3)) {
                    Emit(uint16_t(algorithm ? 0x4d + algorithm : 0));
                } else {
                    Small(algorithm, algorithm);
                    Emit(0x60);
                }
                Emit(op); stack.push_back(BOOL); break;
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

Output CoinFor(const Bytes &script) {
    Output coin;
    coin.value = 100000;
    coin.branches = {BranchLeaf(script), Hash32{}};
    coin.paths = {{0}, {0, 1}};
    return coin;
}

struct Outcome {
    bool charged = false;
    bool completed = false;
    VmCostUnits charge = 0;
    VmCostUnits metered = 0;
    // What the transaction is charged for all of its scripts, and what its
    // scripts were charged one by one when they ran.
    bool priced = false;
    VmCostUnits transaction_charge = 0;
    VmCostUnits sum_of_charges = 0;
};

// Run `script` as the first input of a two-input, two-output transaction.
Outcome Run(const Bytes &script, const std::vector<Bytes> &arguments) {
    static const VmCostProfile cost = ApprovedVmCostProfile(kInvocationCap);
    const Bytes other{0x79, 0x4e}; // DROP 1
    Transaction tx;
    tx.inputs.resize(2);
    for (size_t i = 0; i < 2; ++i) {
        tx.inputs[i].prev_txid.fill(uint8_t(i + 1));
        tx.inputs[i].flags = 1;
        tx.inputs[i].sequence = UINT32_MAX;
        tx.inputs[i].witnesses.resize(1);
    }
    tx.inputs[0].witnesses[0].script = script;
    tx.inputs[0].witnesses[0].arguments = arguments;
    tx.inputs[1].witnesses[0].script = other;
    tx.inputs[1].witnesses[0].arguments = {Bytes(700, 7)};
    Output small;
    small.value = 1000;
    small.branches = {BranchLeaf(other)};
    small.paths = {{0}};
    Output wide = small;
    wide.value = 2000;
    Hash32 third{};
    third.fill(5);
    wide.branches = {BranchLeaf(script), BranchLeaf(other), third};
    wide.paths = {{0}, {0, 1, 2}, {1, 2}};
    tx.outputs = {small, wide};
    const ResolvedCoins coins{CoinFor(script), CoinFor(other)};

    Outcome outcome;
    std::string error;
    PreparedVmTransaction prepared;
    if (!prepared.Prepare(tx, DefaultTxProfile, ChainId{}, coins, cost,
                          error)) {
        BOOST_ERROR("the test transaction did not prepare: " << error);
        return outcome;
    }
    bool all_charged = true;
    for (size_t i = 0; i < 2; ++i) {
        VmExecutionContext context = prepared.Invocation(i, 0);
        DeferredRecords records;
        context.effects = &records;
        const VmChargedResult result = EvaluateVmCharged(
            tx.inputs[i].witnesses[0].script,
            tx.inputs[i].witnesses[0].arguments, kProfile, prepared.Cost(), 2,
            2, &context);
        all_charged &= result.charged;
        outcome.sum_of_charges += result.accounting_cost;
        if (i == 0) {
            outcome.charged = result.charged;
            outcome.charge = result.accounting_cost;
            outcome.metered = result.invocation.executed_cost;
            outcome.completed =
                result.invocation.status == VmStatus::Success ||
                result.invocation.error == "unclean final stack";
        }
    }
    VmCostUnits total = 0;
    outcome.priced = all_charged && TransactionStaticInvocationCost(
                                        tx, DefaultTxProfile, kProfile, cost,
                                        total, error);
    outcome.transaction_charge = total;
    return outcome;
}

std::string Describe(const std::vector<Token> &tokens) {
    std::string text;
    for (const Token &token : tokens) {
        if (token.op == 0x100) {
            text += "push" + std::to_string(token.data.size()) + " ";
        } else if (token.op == VM_EXT2_PREFIX && !token.data.empty()) {
            text += strprintf("ff%02x ", token.data[0]);
        } else {
            text += strprintf("%02x ", token.op);
        }
    }
    return text;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(lotus_v2_static_cost_bound_tests, BasicTestingSetup)

// The cases an audit found, each of which ran more work than it was charged
// for before the charge was corrected.
BOOST_AUTO_TEST_CASE(known_underpriced_scripts_are_now_bounded) {
    const auto check = [](const std::vector<Token> &tokens,
                          const std::string &what) {
        const Outcome outcome = Run(Assemble(tokens), {});
        BOOST_CHECK_MESSAGE(!outcome.charged ||
                                outcome.metered <= outcome.charge,
                            what << ": metered " << uint64_t(outcome.metered)
                                 << " charged " << uint64_t(outcome.charge));
        return outcome;
    };
    const Token n16{0x100, Number(3)};
    Bytes large = Number(0);
    large[15] = 0x01; // 2^120
    // A product of two 16-byte numbers is 32 bytes wide; the next
    // instruction is charged for 32.
    const Outcome product = check(
        {{0x100, large}, {0x100, large}, {0xa0, {}}, n16, {0xab, {}}},
        "MUL then a comparison");
    BOOST_CHECK(product.completed);
    // Squaring six times grows 16 bytes to 1,024. A loop over the result
    // used to be charged as if it were still 16 bytes; it is now charged
    // more than an invocation may cost, and does not run.
    std::vector<Token> grow{{0x100, large}};
    for (int i = 0; i < 6; ++i) {
        grow.push_back({0x7a, {}});
        grow.push_back({0xa0, {}});
    }
    for (int i = 0; i < 2; ++i) {
        grow.push_back({0x100, Number(256)});
        grow.push_back({0x69, {}});
        grow.push_back({0x79, {}});
    }
    grow.push_back({0x7a, {}});
    grow.push_back({0xb3, {}});
    grow.push_back({0x79, {}});
    grow.push_back({0x6a, {}});
    grow.push_back({0x6a, {}});
    const Outcome grown = Run(Assemble(grow), {});
    BOOST_CHECK(!grown.completed);
    BOOST_CHECK_EQUAL(uint64_t(grown.metered), 0U);
    // A break whose depth is a 1,024-byte number.
    check({{0x4e, {}}, {0x69, {}}, {0x79, {}}, {0x4e, {}},
           {0x100, Number(1, 1024)}, {0x6d, {}}, {0x6a, {}}, {0x4e, {}}},
          "COND_BREAK with a wide depth");
    // A signature check under each algorithm is metered at that
    // algorithm's price, not at the dearest one.
    for (int algorithm = 0; algorithm < 4; ++algorithm) {
        const Outcome sig = check(
            {{0x100, {}},
             {0x100, Bytes(32, 9)},
             {0x100, Bytes(algorithm == 0 || algorithm == 2 ? 32 : 33, 2)},
             {0x100, Number(algorithm)},
             {0xbd, {}}},
            strprintf("CHECKDATASIG algorithm %d", algorithm));
        BOOST_CHECK(sig.charged);
    }
}

// One charge: what a transaction is charged for its scripts is the sum of
// what each script is charged when it runs, whatever the scripts read.
BOOST_AUTO_TEST_CASE(the_transaction_charge_is_the_sum_of_its_scripts) {
    // Read argument 0 of the other input's witness and hash it.
    const Outcome outcome =
        Run(Assemble({{0x4e, {}}, {0x00, {}}, {0x00, {}}, {0xdf, {}},
                      {0xba, {}}, {0x79, {}}, {0x4e, {}}}),
            {});
    BOOST_REQUIRE(outcome.priced);
    BOOST_CHECK(outcome.completed);
    BOOST_CHECK_EQUAL(uint64_t(outcome.transaction_charge),
                      uint64_t(outcome.sum_of_charges));
}

BOOST_AUTO_TEST_CASE(metered_work_never_exceeds_the_static_charge) {
    // Every assigned opcode, one-byte and two-byte.
    std::vector<uint16_t> assigned;
    for (unsigned op = 0; op < 256; ++op) {
        if (op != VM_EXT2_PREFIX &&
            ClassifyVmOpcode(uint8_t(op)) == VmOpcodeClass::Assigned) {
            assigned.push_back(uint16_t(op));
        }
        if (IsVmExt2Assigned(uint8_t(op))) {
            assigned.push_back(uint16_t(0x100 | op));
        }
    }
    BOOST_REQUIRE_GT(assigned.size(), 150U);

    // A fixed seed and a fixed count: the same scripts on every run.
    std::mt19937_64 rng(20261211);
    const size_t kScripts = 40000;
    std::set<uint16_t> charged_with, completed_with;
    size_t charged = 0, completed = 0, over_cap = 0, priced = 0, failures = 0;
    for (size_t n = 0; n < kScripts; ++n) {
        Generator generator{rng, assigned, {}, {}, 0};
        for (size_t steps = 1 + generator.Pick(12); steps > 0; --steps) {
            generator.Step(0);
        }
        const Bytes script = Assemble(generator.out);
        if (script.size() > kProfile.max_script_bytes) continue;
        std::vector<Bytes> arguments;
        for (size_t k = generator.Pick(3); k > 0; --k) {
            arguments.push_back(Bytes(generator.Pick(2) ? 16 : 300, 1));
        }
        const Outcome outcome = Run(script, arguments);
        if (!outcome.charged) {
            ++over_cap;
            continue;
        }
        ++charged;
        completed += outcome.completed;
        for (const Token &token : generator.out) {
            const uint16_t op =
                token.op == 0x100
                    ? uint16_t(token.data.size() <= 75 ? token.data.size()
                                                       : 0x4c)
                    : token.op == VM_EXT2_PREFIX && !token.data.empty()
                          ? uint16_t(0x100 | token.data[0])
                          : token.op;
            charged_with.insert(op);
            if (outcome.completed) completed_with.insert(op);
        }
        // The property. It holds for a script that fails part way too: the
        // work done before the failure was charged for.
        if (outcome.metered > outcome.charge) {
            if (++failures <= 10) {
                BOOST_ERROR("metered " << uint64_t(outcome.metered)
                                       << " exceeds the charge "
                                       << uint64_t(outcome.charge) << ": "
                                       << Describe(generator.out));
            }
        }
        // And the transaction is charged what its scripts are.
        if (outcome.priced) {
            ++priced;
            if (outcome.transaction_charge != outcome.sum_of_charges &&
                ++failures <= 10) {
                BOOST_ERROR("transaction charged "
                            << uint64_t(outcome.transaction_charge)
                            << ", its scripts "
                            << uint64_t(outcome.sum_of_charges) << ": "
                            << Describe(generator.out));
            }
        }
    }
    BOOST_CHECK_EQUAL(failures, 0U);
    BOOST_TEST_MESSAGE("scripts charged " << charged << ", completed "
                                          << completed << ", refused before "
                                          << "running " << over_cap
                                          << ", priced as transactions "
                                          << priced);
    BOOST_CHECK_GT(completed, kScripts / 4);
    BOOST_CHECK_GT(priced, kScripts / 2);
    // No opcode is left out: each assigned opcode was in a script that was
    // charged and run.
    for (uint16_t op : assigned) {
        BOOST_CHECK_MESSAGE(charged_with.count(op),
                            strprintf("opcode %03x was never run", op));
    }
    BOOST_TEST_MESSAGE("opcodes in a script that ran to the end: "
                       << completed_with.size() << " of " << assigned.size());
}

// The budget for a block's scripts follows the maximum block size, as the
// signature-check budget does, and the block assembler keeps within it.
BOOST_AUTO_TEST_CASE(block_script_cost_budget) {
    BOOST_CHECK_EQUAL(GetMaxBlockScriptCost(DEFAULT_MAX_BLOCK_SIZE),
                      64'000'000U);
    BOOST_CHECK_EQUAL(GetMaxBlockScriptCost(1'000'000), 2'000'000U);
    BOOST_CHECK_EQUAL(GetMaxBlockScriptCost(UINT64_MAX), UINT64_MAX);
    // A block of the maximum size holding nothing but signature checks at
    // the most the signature-check budget allows is within it.
    BOOST_CHECK_LT(GetMaxBlockSigChecksCount(DEFAULT_MAX_BLOCK_SIZE) * 210,
                   GetMaxBlockScriptCost(DEFAULT_MAX_BLOCK_SIZE));

    ::node::BlockFitter::Options options;
    options.nExcessiveBlockSize = DEFAULT_MAX_BLOCK_SIZE;
    options.nMaxGeneratedBlockSize = 2'000'000;
    ::node::BlockFitter fitter(options);
    const uint64_t budget = GetMaxBlockScriptCost(2'000'000);
    BOOST_CHECK(fitter.testTxFits(100, 0, budget - 1));
    BOOST_CHECK(!fitter.testTxFits(100, 0, budget));
    fitter.addTx(100, 0, budget - 1000, Amount::zero());
    BOOST_CHECK(fitter.testTxFits(100, 0, 999));
    BOOST_CHECK(!fitter.testTxFits(100, 0, 1000));
    BOOST_CHECK(!fitter.testTxFits(100, 0, UINT64_MAX));
    fitter.removeTxUnchecked(100, 0, budget - 1000, Amount::zero());
    BOOST_CHECK(fitter.testTxFits(100, 0, 1000));
    fitter.addTx(100, 0, 5000, Amount::zero());
    fitter.resetBlock();
    BOOST_CHECK_EQUAL(fitter.nBlockScriptCost, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
