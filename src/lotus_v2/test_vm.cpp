#include "vm.h"

#include "field_size.h"
#include "mldsa.h"
#include "tagged_hash.h"
#include "test_script_generator.h"
#include "crypto/sha256.h"
#include "vendor/blake3/blake3.h"

#include <algorithm>
#include <cstring>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <type_traits>

using namespace lotus::v2;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition))                                                      \
            throw std::runtime_error("check failed: " #condition);             \
    } while (false)

namespace {
// A script is charged before it runs, from its bytes, and that charge is all
// it pays; so the work metered while it runs must never pass the charge.
// Every script this file runs is held to that. A run with prices is checked
// as it is, and a run without prices and without a transaction is repeated at
// the launch prices. A breach is printed where it happens and fails the run
// at its end.
std::set<std::string> charge_breaches;
size_t charged_runs = 0;
VmChargedResult HeldToItsCharge(std::span<const uint8_t> script,
                                VmChargedResult run) {
    if (!run.charged) return run;
    ++charged_runs;
    if (run.invocation.executed_cost > run.accounting_cost) {
        std::string hex;
        for (const uint8_t byte : script) {
            hex += "0123456789abcdef"[byte >> 4];
            hex += "0123456789abcdef"[byte & 15];
        }
        const std::string breach =
            "metered " + std::to_string(uint64_t(run.invocation.executed_cost)) +
            ", charged " + std::to_string(uint64_t(run.accounting_cost)) +
            ", " + (run.invocation.status == VmStatus::Success
                        ? std::string("succeeded")
                        : "failed (" + run.invocation.error + ")") +
            ": " + hex;
        if (charge_breaches.insert(breach).second)
            std::cerr << "metered work exceeds the static charge: " << breach
                      << "\n";
    }
    return run;
}
VmChargedResult
ChargedAndHeld(std::span<const uint8_t> script,
               const std::vector<VmBytes> &arguments, const VmProfile &profile,
               const VmCostProfile &cost_profile, uint16_t input_count = 0,
               uint16_t output_count = 0,
               const VmExecutionContext *context = nullptr,
               BatchSigCollector *batch_sigs = nullptr) {
    return HeldToItsCharge(script,
                           EvaluateVmCharged(script, arguments, profile,
                                             cost_profile, input_count,
                                             output_count, context, batch_sigs));
}
VmResult RunAndHeld(std::span<const uint8_t> script,
                    const std::vector<VmBytes> &arguments,
                    const VmProfile &profile, uint16_t input_count = 0,
                    uint16_t output_count = 0,
                    BatchSigCollector *batch_sigs = nullptr) {
    static const VmCostProfile launch = ApprovedVmCostProfile(1'000'000);
    HeldToItsCharge(script, EvaluateVmCharged(script, arguments, profile,
                                              launch, input_count,
                                              output_count));
    return EvaluateVm(script, arguments, profile, input_count, output_count,
                      batch_sigs);
}
#define EvaluateVmCharged ChargedAndHeld
#define EvaluateVm RunAndHeld

const VmProfile PROFILE{512, 8, 128, 16, 8, 256, 8, 100000};
VmBytes Hex(std::string hex) {
    hex.erase(std::remove(hex.begin(), hex.end(), ' '), hex.end());
    CHECK(hex.size() % 2 == 0);
    auto digit = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::runtime_error("hex");
    };
    VmBytes out;
    for (size_t i = 0; i < hex.size(); i += 2)
        out.push_back((digit(hex[i]) << 4) | digit(hex[i + 1]));
    return out;
}
VmBytes Number(uint8_t n) {
    VmBytes out(16);
    out[0] = n;
    return out;
}
void Expect(const std::string &hex, VmStatus status,
            const std::vector<VmBytes> &args = {},
            const VmProfile &profile = PROFILE, uint16_t inputs = 0,
            uint16_t outputs = 0) {
    auto result = EvaluateVm(Hex(hex), args, profile, inputs, outputs);
    if (result.status != status)
        throw std::runtime_error(hex + ": " + result.error);
    if (status == VmStatus::Success)
        CHECK(result.final_stack == std::vector<VmBytes>{Number(1)});
}
void FramingAndSuccess() {
    Expect("66615e4c", VmStatus::AutomaticSuccess);
    Expect("614e635e64", VmStatus::AutomaticSuccess);
    Expect("5e4cfd", VmStatus::AutomaticSuccess);
    Expect("015e4e91", VmStatus::Invalid); // success byte is push payload
    for (const auto &bad : {"0244", "4cfd01005e", "4c015e5e", "4cfd", "4c4b",
                            "0064", "616a64", "4e69610069646a", "0069006900696a6a6a"})
        Expect(bad, VmStatus::Invalid);
    Expect("bd", VmStatus::Invalid); // CHECKDATASIG underflows; not success
}
// EXT2 (`ff xx`) framing: every pair is OP_SUCCESS_EXT at genesis, a lone
// trailing prefix is malformed framing, and the selector is never a push.
void Ext2Framing() {
    for (const auto &success :
         {"ff00", "ff4c", "ffff", "ff4e", "4eff00", "0061ff0064", "66ff4c",
          "87 ff", "ff004cfd"}) {
        std::string hex(success);
        hex.erase(std::remove(hex.begin(), hex.end(), ' '), hex.end());
        Expect(hex, VmStatus::AutomaticSuccess);
    }
    for (unsigned selector = 0; selector < 256; ++selector) {
        VmBytes script{0xff, uint8_t(selector)};
        CHECK(EvaluateVm(script, {}, PROFILE).status ==
              VmStatus::AutomaticSuccess);
    }
    for (const auto &bad : {"ff", "4eff", "66ff", "0061ff"})
        Expect(bad, VmStatus::Invalid);
    CHECK(EvaluateVm(Hex("ff"), {}, PROFILE).error == "truncated EXT2");
    // A push payload byte ff is data, not an EXT2 prefix.
    Expect("01ff794e", VmStatus::Success);
    Expect("01ff", VmStatus::Invalid);
    // A malformed push before the prefix still rejects.
    Expect("4cfdff00", VmStatus::Invalid);
    // Structural charge only, like a single-byte success opcode.
    VmCostProfile schedule;
    schedule.max_invocation_cost = 1000;
    schedule.structural_byte_cost = 1;
    for (auto &op : schedule.opcode) op = {1, 1, 1};
    const auto charged =
        EvaluateVmCharged(Hex("ff4c00"), {}, PROFILE, schedule);
    CHECK(charged.charged && charged.accounting_cost == 3 &&
          charged.invocation.status == VmStatus::AutomaticSuccess);
    CHECK(VmExt2(0x12) == 0xff12 && IsVmExt2(VmExt2(0)) && !IsVmExt2(0xff));
}
// The P03 registry (docs/lotus/tools/opcodes.json) leaves exactly these
// 10 single-byte OP_SUCCESS_N; check_opcode_coverage.py checks the registry
// itself against vm_test/opcode_coverage.json. 0x6d is COND_BREAK, not one
// of them.
const std::vector<uint8_t> REGISTRY_SUCCESS_BYTES{
    0x5e, 0x5f, 0x67, 0x68, 0x6e, 0x6f, 0x82, 0x87, 0xfb, 0xfc};
void RegistryAllocation() {
    CHECK(REGISTRY_SUCCESS_BYTES.size() == 10);
    // Relay policy: the scan reports a reserved byte wherever an instruction
    // starts, skipped arms included, and never inside a push payload.
    for (uint8_t b : REGISTRY_SUCCESS_BYTES)
        CHECK(VmScriptRevealsReservedOpcode(VmBytes{0x4e, b}));
    CHECK(!VmScriptRevealsReservedOpcode(Hex("4e")));
    CHECK(!VmScriptRevealsReservedOpcode(Hex("01fe 79 4e")));     // payload
    CHECK(VmScriptRevealsReservedOpcode(Hex("00 61 87 64 4e")));  // skipped arm
    CHECK(VmScriptRevealsReservedOpcode(Hex("4e 66 87")));        // after RETURN
    CHECK(VmScriptRevealsReservedOpcode(Hex("ff00")));            // unassigned pair
    CHECK(VmScriptRevealsReservedOpcode(Hex("ff ff")));
    CHECK(!VmScriptRevealsReservedOpcode(Hex("ff")));             // truncated: consensus
    CHECK(!VmScriptRevealsReservedOpcode(Hex("05 0102")));        // truncated push
    CHECK(!VmScriptRevealsReservedOpcode(Hex("6c fe")));          // EMITLOG rejects first
    CHECK(!VmScriptRevealsReservedOpcode(Hex("97 84 b7 4e")));    // now assigned
    CHECK(VmScriptRevealsReservedOpcode(Hex("fb")));              // unassigned
    CHECK(VmScriptRevealsReservedOpcode(Hex("fc")));              // unassigned
    for (unsigned b = 0; b < 255; ++b) { // ff: see Ext2Framing
        const bool success =
            std::find(REGISTRY_SUCCESS_BYTES.begin(),
                      REGISTRY_SUCCESS_BYTES.end(),
                      b) != REGISTRY_SUCCESS_BYTES.end();
        // Suffix 4c would be a truncated push if the byte were assigned.
        const auto result = EvaluateVm(VmBytes{uint8_t(b), 0x4c}, {}, PROFILE);
        CHECK((result.status == VmStatus::AutomaticSuccess) == success);
    }
    // Retired fused loop headers are OP_SUCCESS_103/104.
    Expect("674c", VmStatus::AutomaticSuccess);
    Expect("68", VmStatus::AutomaticSuccess);
    Expect("4e69 67 6a", VmStatus::AutomaticSuccess);
    // EMITLOG rejects wherever the scan reaches it: alone, before a success
    // byte, in a skipped arm, after RETURN, inside a loop.
    for (const auto &bad : {"6c", "6cfe", "6cff00", "00616c644e", "666c",
                            "4e6c", "00696c6a4e", "0061 4e 63 6c 64 4e"}) {
        const auto result = EvaluateVm(Hex(bad), {}, PROFILE);
        CHECK(result.status == VmStatus::Invalid &&
              result.error == "EMITLOG is invalid on-chain");
    }
    Expect("876c", VmStatus::AutomaticSuccess); // success scanned first
    Expect("ff006c", VmStatus::AutomaticSuccess);
    Expect("016c794e", VmStatus::Success);     // push payload is data
    // Newly registered bytes are assigned: never success. Without an
    // authenticated context (or before their semantics land) they are
    // Unsupported; three index operands are supplied for the readers.
    // STATEHASH (c3) is context-free and covered by StateHashAndVerify.
    for (uint8_t b : {0xde, 0xdf, 0xeb, 0xec, 0xed, 0xee, 0xef, 0xf5, 0xf6})
        CHECK(EvaluateVm(VmBytes{b, 0x4e}, {Number(0), Number(0), Number(0)},
                         PROFILE)
                  .status == VmStatus::Unsupported);
    // Cost profiles need a base for every executable assigned byte, but not
    // for EMITLOG or the EXT2 prefix.
    VmCostProfile schedule;
    schedule.max_invocation_cost = 1000;
    schedule.structural_byte_cost = 1;
    for (auto &op : schedule.opcode) op = {1, 1, 1};
    schedule.opcode[0x6c] = {};
    schedule.opcode[0xff] = {};
    std::string error;
    CHECK(ValidateVmCostProfile(PROFILE, schedule, error));
    schedule.opcode[0xc3] = {};
    CHECK(!ValidateVmCostProfile(PROFILE, schedule, error) &&
          error == "missing assigned opcode cost");
}
void ControlAndArithmetic() {
    for (const auto &valid :
         {"4d4e9e00a6", "00696a4e", "4e69614e6b646a4e",
          "c96979c969794f6b6a666a4e",
          "4e7a91", "4c004c00914e91"})
        Expect(valid, VmStatus::Success, {}, PROFILE, 1);
    Expect("006179634e64", VmStatus::Success);
    Expect("00614e6b634e64", VmStatus::Success); // BREAK in skipped arm
    Expect("00696b6a4e", VmStatus::Success); // BREAK in zero-iteration loop
    Expect("4e614e6b634e64", VmStatus::Invalid); // executed outside loop
    Expect("00616b", VmStatus::Invalid); // still requires complete syntax
    Expect("006b6a", VmStatus::Invalid);
    Expect("61", VmStatus::Invalid, {Number(2)});
    Expect("4e6b", VmStatus::Invalid);
    VmBytes max(16, 255);
    max[15] = 127;
    Expect("98", VmStatus::Invalid, {max});
    Expect("4e4e", VmStatus::Invalid);
    VmProfile one_stack = PROFILE;
    one_stack.max_stack_items = 1;
    Expect("4e7a91", VmStatus::Invalid, {}, one_stack);
    VmProfile one_step = PROFILE;
    one_step.max_steps = 1;
    Expect("4e", VmStatus::Success, {}, one_step);
    Expect("4e4e91", VmStatus::OperationalError, {}, one_step);
}
void StackOpcodes() {
    auto check = [](std::initializer_list<uint8_t> initial, uint8_t op,
                    std::initializer_list<uint8_t> expected) {
        VmBytes script;
        for (uint8_t n : initial) script.push_back(0x4d + n);
        script.push_back(op);
        for (auto it = expected.end(); it != expected.begin();) {
            script.push_back(0x4d + *--it);
            script.push_back(0x92); // EQUALVERIFY consumes one result
        }
        script.push_back(0x4e);
        CHECK(EvaluateVm(script, {}, PROFILE).status == VmStatus::Success);
    };
    check({1, 2}, 0x72, {});
    check({1, 2}, 0x73, {1, 2, 1, 2});
    check({1, 2, 3}, 0x74, {1, 2, 3, 1, 2, 3});
    check({1, 2, 3, 4}, 0x75, {1, 2, 3, 4, 1, 2});
    check({1, 2, 3, 4, 5, 6}, 0x76, {3, 4, 5, 6, 1, 2});
    check({1, 2, 3, 4}, 0x77, {3, 4, 1, 2});
    check({1, 2}, 0x78, {1, 2, 2});
    check({1, 2}, 0x79, {1});
    check({1, 2}, 0x7a, {1, 2, 2});
    check({1, 2}, 0x7b, {2});
    check({1, 2}, 0x7c, {1, 2, 1});
    check({1, 2, 1}, 0x7d, {1, 2, 1});
    check({1, 2, 3, 2}, 0x7e, {2, 3, 1});
    check({1, 2, 3}, 0x7f, {2, 3, 1});
    check({1, 2}, 0x80, {2, 1});
    check({1, 2}, 0x81, {2, 1, 2});
    Expect("4e4d7d", VmStatus::Invalid); // negative PICK index
    Expect("4e4f7d", VmStatus::Invalid); // out-of-range PICK index
    Expect("4e4f7e", VmStatus::Invalid); // out-of-range ROLL index
}
void ByteOpcodes() {
    auto check = [](uint8_t opcode, const std::vector<VmBytes> &arguments,
                    const std::vector<VmBytes> &expected) {
        VmBytes script{opcode};
        for (auto it = expected.rbegin(); it != expected.rend(); ++it) {
            if (it->empty())
                script.insert(script.end(), {0x4c, 0x00});
            else {
                CHECK(it->size() <= 75);
                script.push_back(uint8_t(it->size()));
                script.insert(script.end(), it->begin(), it->end());
            }
            script.push_back(0x92);
        }
        script.push_back(0x4e);
        auto result = EvaluateVm(script, arguments, PROFILE);
        CHECK(result.status == VmStatus::Success);
    };
    check(0x89, {Hex("616263"), Number(1)}, {Hex("61"), Hex("6263")});
    check(0x89, {Hex("616263"), Number(0)}, {{}, Hex("616263")});
    check(0x89, {Hex("616263"), Number(3)}, {Hex("616263"), {}});
    CHECK(EvaluateVm(Hex("89"), {Hex("61"), Number(2)}, PROFILE).status ==
          VmStatus::Invalid);
    VmBytes negative128(16, 0xff);
    negative128[0] = 0x80;
    VmBytes negative32768(16, 0xff);
    negative32768[0] = 0;
    negative32768[1] = 0x80;
    check(0x8a, {Number(127), Number(1)}, {Hex("7f")});
    check(0x8a, {negative128, Number(1)}, {Hex("80")});
    check(0x8a, {Number(0), Number(0)}, {{}});
    CHECK(EvaluateVm(Hex("8a"), {Number(128), Number(1)}, PROFILE).status ==
          VmStatus::Invalid);
    check(0x8b, {Hex("80")}, {negative128});
    check(0x8b, {Hex("0080")}, {negative32768});
    check(0x8b, {{}}, {Number(0)});
    check(0x8b, {VmBytes(17, 0)}, {Number(0)});
    check(0x8b, {VmBytes(17, 1)}, {VmBytes(17, 1)});
    check(0x8d, {Hex("0055ff")}, {Hex("ffaa00")});
    check(0x8e, {Hex("f00f"), Hex("cc33")}, {Hex("c003")});
    check(0x8f, {Hex("f00f"), Hex("cc33")}, {Hex("fc3f")});
    check(0x90, {Hex("f00f"), Hex("cc33")}, {Hex("3c3c")});
    check(0x8e, {Hex("00"), Hex("0000")}, {Hex("0000")});
    check(0x8e, {Hex("ff"), Hex("55aa")}, {Hex("5500")});
    check(0x8f, {Hex("ff"), Hex("55aa")}, {Hex("ffaa")});
    check(0x90, {Hex("ff"), Hex("55aa")}, {Hex("aaaa")});
    check(0x93, {Hex("02"), Hex("01")}, {Hex("01"), Hex("02")});
    check(0x93, {Hex("0100"), Hex("01")}, {Hex("01"), Hex("0100")});
    check(0x94, {Hex("8101"), Number(1)}, {Hex("0203")});
    check(0x94, {Hex("8101"), VmBytes(16, 0xff)}, {Hex("c000")});
    check(0x94, {Hex("8101"), Number(16)}, {Hex("0000")});
    VmBytes minimum(16, 0);
    minimum.back() = 0x80;
    check(0x94, {Hex("8101"), minimum}, {Hex("0000")});
}
void BlsOpcodes() {
    const VmProfile full{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
    auto push = [](VmBytes &s, const VmBytes &data) {
        if (data.size() <= 75) {
            s.push_back(uint8_t(data.size()));
        } else {
            s.push_back(0x4c);
            s.push_back(uint8_t(data.size()));
        }
        s.insert(s.end(), data.begin(), data.end());
    };
    auto scalar = [](uint8_t v) {
        VmBytes s(32, 0);
        s[0] = v;
        return s;
    };
    const VmBytes g1 = Hex("97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb");
    const VmBytes g2 = Hex("93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8");
    VmBytes inf1(48, 0), inf2(96, 0);
    inf1[0] = inf2[0] = 0xc0;
    VmBytes g1_neg = g1;
    g1_neg[0] ^= 0x20;
    // MSM: 2*G + 3*G == 5*G, and G + (-G) is the point at infinity.
    {
        VmBytes s;
        push(s, g1);
        push(s, scalar(2));
        push(s, g1);
        push(s, scalar(3));
        s.push_back(0x4f); // 2
        s.push_back(0xf7);
        push(s, g1);
        push(s, scalar(5));
        s.push_back(0x4e); // 1
        s.push_back(0xf7);
        s.push_back(0x91); // EQUAL
        const auto r = EvaluateVmCharged(s, {}, full, approved);
        CHECK(r.invocation.status == VmStatus::Success);
        CHECK(r.invocation.final_stack == std::vector<VmBytes>{Number(1)});
    }
    {
        VmBytes s;
        push(s, g1);
        push(s, scalar(1));
        push(s, g1_neg);
        push(s, scalar(1));
        s.push_back(0x4f);
        s.push_back(0xf7);
        push(s, inf1);
        s.push_back(0x91);
        CHECK(EvaluateVm(s, {}, full).final_stack == std::vector<VmBytes>{Number(1)});
    }
    // XOR with one byte 0x20 negates a point: the shorter operand is padded
    // at its end, so only the first byte (the sign flag) changes.
    {
        VmBytes s;
        push(s, g1);
        push(s, Hex("20"));
        s.push_back(0x90); // XOR
        push(s, g1_neg);
        s.push_back(0x91);
        CHECK(EvaluateVm(s, {}, full).final_stack == std::vector<VmBytes>{Number(1)});
    }
    // Malformed operands are script errors: a count out of range, a point
    // outside the subgroup, a scalar not below r, a 31-byte scalar, a G2
    // point in a G1 slot, too few items.
    auto invalid = [&](const std::vector<VmBytes> &args, uint8_t op) {
        VmBytes s{op, 0x79, 0x4e};
        const auto r = EvaluateVm(s, args, full);
        CHECK(r.status == VmStatus::Invalid);
    };
    VmBytes r_le = Hex("01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73");
    const VmBytes not_in_g1 = Hex("800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004");
    invalid({g1, scalar(1), Number(0)}, 0xf7);
    invalid({g1, scalar(1), Number(65)}, 0xf7);
    invalid({not_in_g1, scalar(1), Number(1)}, 0xf7);
    invalid({not_in_g1, g2, Number(1)}, 0xf8);
    invalid({g1, r_le, Number(1)}, 0xf7);
    invalid({g1, VmBytes(31, 0), Number(1)}, 0xf7);
    invalid({g2, scalar(1), Number(1)}, 0xf7);
    invalid({scalar(1), Number(1)}, 0xf7);
    invalid({g1, g2, Number(17)}, 0xf8);
    invalid({g2, g1, Number(1)}, 0xf8);
    invalid({g1, g2, g1, Number(2)}, 0xf8);
    // Pairing: e(G, G2) != 1; e(G, G2) e(-G, G2) == 1; infinity anywhere
    // contributes 1.
    auto pairing = [&](const std::vector<VmBytes> &args, uint8_t k,
                       bool expected) {
        VmBytes s;
        s.push_back(uint8_t(0x4d + k));
        s.push_back(0xf8);
        if (!expected) s.push_back(0x9c); // NOT
        const auto r = EvaluateVm(s, args, full);
        if (r.status != VmStatus::Success)
            throw std::runtime_error("pairing: " + r.error);
        return true;
    };
    CHECK(pairing({g1, g2}, 1, false));
    CHECK(pairing({g1, g2, g1_neg, g2}, 2, true));
    CHECK(pairing({inf1, g2}, 1, true));
    CHECK(pairing({g1, inf2}, 1, true));
    CHECK(pairing({g1, g2, inf1, inf2, g1_neg, g2}, 3, true));
    // A Groth16 proof (tools/lotus-compiler/examples/gallery/bls12-381 in
    // the lotus repository) checked in one invocation:
    // e(-A, B) e(alpha, beta) e(IC0 + y IC1, gamma) e(C, delta) == 1.
    auto groth16 = [&](const VmBytes &y, bool literal_counts,
                       bool expect_false = false) {
        VmBytes s;
        push(s, Hex("82f35132b4a41da11e4975ea643063003cb07c689fb04292cba3583bbd227d74219b96feabd8eb31055e8093d7865232"));
        push(s, Hex("b72c32b39e20ccc72aa5c8f3ce44abfead99aa82a827ef88fa97bc3cdf438c4b02f1f484c30da93140d8fe8ffa58458c0ae8cf808100aa4079a8d4693f0054bd848b70376c37915490521ff6350a2d25d5c3272eb7daceff6c06c7212f2d235e"));
        push(s, Hex("8d2c64bb76321675338a965400c7c83fdc685d388262ad96cec29712516a2face9a12aed4e27f0e5c94888d0b7c41949"));
        push(s, Hex("8507cdcb54a73a298637a4e446ba57961bab687b57710b472ee8f63be749033b8a9f9eaea241c5bbaf31f998a95a978e0a64d90a38b17ad9197a6eee8bcc0bfc316a8dbd7f462b057aa738093c219d503be3361656e1156ddfa1302366130610"));
        push(s, Hex("b92e986d28397f3102fa98caba38203fcb1d75e9ddbe0b600580df8f16f044ef90ec32d4be05342bd6df6e1285e0ee01"));
        push(s, scalar(1));
        push(s, Hex("a0fc2659574ce6b1f03121f20d96583d5354096457b40f46a7a22c6bb23c76f50a5aa402cc749d6cb3e0f92501659147"));
        push(s, y);
        s.push_back(0x4f);
        if (!literal_counts) s.push_back(0x60); // NOP: the count is not a literal
        s.push_back(0xf7);
        push(s, Hex("8574ae566b31788568c5a752428186bb4bdd1b308822f610b1b667c675f808e6e6fde9604cc659f2d028015a7f6648de131919803ca810f8012bf29ee63a632065f79a2a1cc1c1e322d869d9696f06cfd275d6d59ce2641f8b9ef6143e23b935"));
        push(s, Hex("b8a86a5f9b322f8848f217faebce7539f2e0aca3e86ae7fbf92a0ef77c150e38e5afe11c9a7348dd05f9e14397f4ca69"));
        push(s, Hex("a809cba9a7b17ee813702c124ab1848483028662a88e9cda17010a3ba899a07fcd755cad48c55e1eb1f0322b14776b660d4270bbe5e631ee12996711951263b113fd348719b8e9b102a08779c2c5a0967f8642ef81dcf7097a6fbc4e3eaeeb54"));
        s.push_back(0x51); // 4
        if (!literal_counts) s.push_back(0x60);
        s.push_back(0xf8);
        if (expect_false) s.push_back(0x9c);
        return EvaluateVmCharged(s, {}, full, approved);
    };
    const VmBytes y = Hex("2300000000000000000000000000000000000000000000000000000000000000");
    const auto ok = groth16(y, true);
    CHECK(ok.invocation.status == VmStatus::Success);
    CHECK(ok.invocation.final_stack == std::vector<VmBytes>{Number(1)});
    VmBytes wrong_y = y;
    wrong_y[0] ^= 1;
    const auto bad = groth16(wrong_y, true, true); // pushes false; NOT
    CHECK(bad.invocation.status == VmStatus::Success);
    // The charge: the count literals fix the BLS prices; without them each
    // opcode pays for its most terms or pairs.
    const auto unpriced = groth16(y, false);
    CHECK(unpriced.invocation.status == VmStatus::Success);
    CHECK(unpriced.accounting_cost >= ok.accounting_cost +
                                          (64 - 2) * 1'300 + (16 - 4) * 2'600);
    CHECK(ok.accounting_cost < 20'000);
    CHECK(ok.invocation.executed_cost <= ok.accounting_cost);
}
void SliceSpliceAndSmtRoot() {
    auto check_eq = [&](uint8_t op, const std::vector<VmBytes> &args,
                        const VmBytes &expected) {
        VmBytes script{op};
        if (expected.empty()) {
            script.push_back(0x4c);
            script.push_back(0x00);
        } else if (expected.size() <= 75) {
            script.push_back(uint8_t(expected.size()));
        } else {
            script.push_back(0x4c);
            if (expected.size() < 253) {
                script.push_back(uint8_t(expected.size()));
            } else {
                script.push_back(253);
                script.push_back(uint8_t(expected.size() & 0xff));
                script.push_back(uint8_t(expected.size() >> 8));
            }
        }
        script.insert(script.end(), expected.begin(), expected.end());
        script.push_back(0x91); // EQUAL
        const auto res = EvaluateVm(script, args, PROFILE);
        CHECK(res.status == VmStatus::Success);
    };
    auto expect_invalid = [&](uint8_t op, const std::vector<VmBytes> &args) {
        const auto res = EvaluateVm(VmBytes{op, 0x79, 0x4e}, args, PROFILE);
        CHECK(res.status == VmStatus::Invalid);
    };
    const VmBytes neg1(16, 0xff);
    VmBytes max_i128(16, 0xff);
    max_i128.back() = 0x7f;

    // SLICE (0x95): bytes N(off) N(len) -> bytes[off:off+len]
    check_eq(0x95, {Hex("001122334455"), Number(1), Number(3)}, Hex("112233"));
    check_eq(0x95, {Hex("001122334455"), Number(0), Number(0)}, {});
    check_eq(0x95, {Hex("001122334455"), Number(6), Number(0)}, {});
    check_eq(0x95, {Hex("001122334455"), Number(0), Number(6)}, Hex("001122334455"));
    check_eq(0x95, {{}, Number(0), Number(0)}, {});
    expect_invalid(0x95, {Hex("0011"), neg1, Number(1)});
    expect_invalid(0x95, {Hex("0011"), Number(0), neg1});
    expect_invalid(0x95, {Hex("0011"), Number(1), Number(2)});
    expect_invalid(0x95, {Hex("0011"), Number(3), Number(0)});
    expect_invalid(0x95, {Hex("0011"), max_i128, Number(1)});
    expect_invalid(0x95, {Hex("0011"), Number(1), max_i128});

    // SPLICE (0x96): bytes repl N(off) N(len) -> bytes[0:off] || repl || bytes[off+len:]
    check_eq(0x96, {Hex("00112233"), Hex("aabb"), Number(1), Number(2)}, Hex("00aabb33"));
    check_eq(0x96, {Hex("00112233"), Hex("aa"), Number(1), Number(2)}, Hex("00aa33"));
    check_eq(0x96, {Hex("00112233"), Hex("aabbcc"), Number(1), Number(2)}, Hex("00aabbcc33"));
    check_eq(0x96, {Hex("0011"), Hex("aa"), Number(0), Number(0)}, Hex("aa0011"));
    check_eq(0x96, {Hex("0011"), Hex("aa"), Number(2), Number(0)}, Hex("0011aa"));
    check_eq(0x96, {Hex("001122"), {}, Number(1), Number(1)}, Hex("0022"));
    expect_invalid(0x96, {Hex("0011"), Hex("aa"), neg1, Number(1)});
    expect_invalid(0x96, {Hex("0011"), Hex("aa"), Number(0), neg1});
    expect_invalid(0x96, {Hex("0011"), Hex("aa"), Number(1), Number(2)});
    expect_invalid(0x96, {Hex("0011"), Hex("aa"), Number(3), Number(0)});
    expect_invalid(0x96, {Hex("0011"), Hex("aa"), max_i128, Number(1)});
    expect_invalid(0x96, {Hex("0011"), Hex("aa"), Number(1), max_i128});

    // SPLICE MAX_ELEMENT_BYTES boundary (8192 allowed, 8193 rejected)
    const VmProfile full_profile{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    {
        const VmBytes base(8190, 0x11);
        const VmBytes repl(4, 0x22);
        // 8190 - 2 + 4 = 8192 -> OK
        const auto ok = EvaluateVm(VmBytes{0x96, 0x79, 0x4e},
                                   {base, repl, Number(10), Number(2)}, full_profile);
        CHECK(ok.status == VmStatus::Success);
        // 8190 - 1 + 4 = 8193 -> Invalid
        const auto bad = EvaluateVm(VmBytes{0x96, 0x79, 0x4e},
                                    {base, repl, Number(10), Number(1)}, full_profile);
        CHECK(bad.status == VmStatus::Invalid);
    }

    // Static cost & loop-widening checks for SLICE and SPLICE
    {
        const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
        const VmBytes big(4096, 0xaa);
        // Literal len=4 immediately before SLICE: bound = min(4, 4096) = 4.
        // Script: 00 (off=0) 51 (len=4) 95 (SLICE) 79 (DROP) 4e (TRUE)
        const VmBytes slice_lit = Hex("005195794e");
        // Non-literal len (NOP between literal and SLICE): bound = 4096.
        const VmBytes slice_nonlit = Hex("00516095794e");
        const auto c_lit = EvaluateVmCharged(slice_lit, {big}, full_profile, approved);
        const auto c_nonlit = EvaluateVmCharged(slice_nonlit, {big}, full_profile, approved);
        CHECK(c_lit.invocation.status == VmStatus::Success);
        CHECK(c_nonlit.invocation.status == VmStatus::Success);
        // Literal SLICE result bound is 4 B (1 cu sized), non-literal is 4096 B (4 cu sized),
        // plus DROP charges 1 cu/KiB on the result bound too -> c_nonlit > c_lit.
        CHECK(c_nonlit.accounting_cost > c_lit.accounting_cost);

        // Fixed-width SPLICE inside ENUMERATE keeps bound constant (no widening to 8192).
        // Stack enters loop with [state(32 B)].
        // Loop 4 times: drop index (79), push repl(4 B), push off(0), push len(4), SPLICE (96)
        const VmBytes loop_const = Hex("5169 79 0401020304 00 51 96 6a 79 4e");
        // Non-literal len (NOP before SPLICE) widens state to 8192 in loop!
        const VmBytes loop_widen = Hex("5169 79 0401020304 00 51 60 96 6a 79 4e");
        const auto l_const = EvaluateVmCharged(loop_const, {VmBytes(32, 0x55)},
                                               full_profile, approved);
        const auto l_widen = EvaluateVmCharged(loop_widen, {VmBytes(32, 0x55)},
                                               full_profile, approved);
        CHECK(l_const.invocation.status == VmStatus::Success);
        CHECK(l_widen.invocation.status == VmStatus::Success);
        // In loop_const, state stays 32 B (1 cu/KiB); in loop_widen, it widens to 8192 B (8 cu/KiB).
        CHECK(l_widen.accounting_cost > l_const.accounting_cost + 20);
    }

    // SMT_ROOT (0xc7)
    auto smt_node = [](uint8_t s, const Hash &l, const Hash &r) {
        std::array<uint8_t, 66> pre;
        pre[0] = 0x01;
        pre[1] = s;
        std::memcpy(pre.data() + 2, l.data(), 32);
        std::memcpy(pre.data() + 34, r.data(), 32);
        return TaggedHash(HashDomain::SmtNode, pre);
    };
    std::array<Hash, 256> empty{};
    empty[0].fill(0);
    for (size_t s = 0; s < 255; ++s)
        empty[s + 1] = smt_node(uint8_t(s), empty[s], empty[s]);

    // 1. All-zero leaf, key, mask, empty siblings -> empty tree root
    const Hash empty_root = smt_node(255, empty[255], empty[255]);
    {
        auto to_hex = [](const Hash &h) {
            constexpr char d[] = "0123456789abcdef";
            std::string s;
            s.reserve(64);
            for (uint8_t b : h) {
                s.push_back(d[b >> 4]);
                s.push_back(d[b & 15]);
            }
            return s;
        };
        CHECK(to_hex(empty[0]) ==
              "0000000000000000000000000000000000000000000000000000000000000000");
        CHECK(to_hex(empty[1]) ==
              "dc37ef4b4569d400dc8893bda9040c09eaa13b751bee1a09d3207dcf840280b3");
        CHECK(to_hex(empty[2]) ==
              "0f900348a08184815f7079b601d99869f9320f117a246e00c8d59b2393892fbc");
        CHECK(to_hex(empty[3]) ==
              "61ae2e9cbc271bb73bb8751bb660e3a37c4a702ca794adc22fc9f44b304b484f");
        CHECK(to_hex(empty[255]) ==
              "970b74f52a696c07089ba38e8522d976d5596355a0cbb0ff79cd86151117af84");
        CHECK(to_hex(empty_root) ==
              "4c14224b42b7826b8cbe563cd6f8e5947dab0bcabfd15d899014d8b282eabec9");
        // Verify loop-widening & underflow static costs at launch limit (8192)
        const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
        CHECK(EvaluateVmCharged(Hex("95"), {}, full_profile, approved)
                  .accounting_cost == 34);
        CHECK(EvaluateVmCharged(Hex("96"), {}, full_profile, approved)
                  .accounting_cost == 34);
        CHECK(EvaluateVmCharged(
                  Hex("51697910aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa005d966a"),
                  {VmBytes(256, 0)}, full_profile, approved)
                  .accounting_cost == 72);
        CHECK(EvaluateVmCharged(
                  Hex("51697910aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa005d98966a"),
                  {VmBytes(256, 0)}, full_profile, approved)
                  .accounting_cost == 113);
        CHECK(EvaluateVmCharged(
                  Hex("51697910aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0055966a"),
                  {VmBytes(256, 0)}, full_profile, approved)
                  .accounting_cost == 100);
        const VmBytes zero32(32, 0);
        const VmBytes expected(empty_root.begin(), empty_root.end());
        check_eq(0xc7, {zero32, zero32, zero32, {}}, expected);
    }

    // 2. Single-sibling proof at s=0 and s=255 with key_bit=0 and key_bit=1
    {
        Hash leaf{}, sib0{}, sib255{};
        leaf.fill(0x11);
        sib0.fill(0x22);
        sib255.fill(0x33);
        VmBytes key(32, 0);
        key[0] = 0x01;   // s=0 -> key_bit=1 (acc right, sib0 left)
        key[31] = 0x00;  // s=255 -> key_bit=0 (acc left, sib255 right)
        VmBytes mask(32, 0);
        mask[0] = 0x01;  // s=0
        mask[31] = 0x80; // s=255
        VmBytes siblings;
        siblings.insert(siblings.end(), sib0.begin(), sib0.end());
        siblings.insert(siblings.end(), sib255.begin(), sib255.end());

        Hash acc = leaf;
        for (size_t s = 0; s < 256; ++s) {
            const bool kb = ((key[s / 8] >> (s % 8)) & 1) != 0;
            Hash sib = empty[s];
            if (s == 0) sib = sib0;
            if (s == 255) sib = sib255;
            acc = smt_node(uint8_t(s), kb ? sib : acc, kb ? acc : sib);
        }
        check_eq(0xc7,
                 {VmBytes(leaf.begin(), leaf.end()), key, mask, siblings},
                 VmBytes(acc.begin(), acc.end()));
    }

    // 3. Full 256-sibling proof (8,192 B == MAX_ELEMENT_BYTES) succeeds
    {
        Hash leaf{};
        leaf.fill(0xab);
        VmBytes key(32, 0x5a);
        VmBytes mask(32, 0xff);
        VmBytes siblings(256 * 32, 0);
        Hash acc = leaf;
        for (size_t s = 0; s < 256; ++s) {
            Hash sib{};
            sib.fill(uint8_t((s + 1) & 0xff));
            sib[0] ^= 0x80; // guarantee != empty[s]
            std::memcpy(siblings.data() + s * 32, sib.data(), 32);
            const bool kb = ((key[s / 8] >> (s % 8)) & 1) != 0;
            acc = smt_node(uint8_t(s), kb ? sib : acc, kb ? acc : sib);
        }
        VmBytes script{0xc7, 32};
        script.insert(script.end(), acc.begin(), acc.end());
        script.push_back(0x91);
        const auto res = EvaluateVm(script,
                                    {VmBytes(leaf.begin(), leaf.end()), key, mask, siblings},
                                    full_profile);
        CHECK(res.status == VmStatus::Success);
    }

    // 4. Non-canonical empty sibling rejection at s=0, s=1, s=255
    for (size_t s : {size_t(0), size_t(1), size_t(255)}) {
        VmBytes mask(32, 0);
        mask[s / 8] = uint8_t(1u << (s % 8));
        VmBytes sib(empty[s].begin(), empty[s].end());
        expect_invalid(0xc7, {VmBytes(32, 1), VmBytes(32, 0), mask, sib});
    }

    // 5. Truncated / trailing siblings & bad operand lengths
    {
        VmBytes mask1(32, 0);
        mask1[0] = 0x01;
        expect_invalid(0xc7, {VmBytes(32, 0), VmBytes(32, 0), mask1, VmBytes(31, 1)});
        expect_invalid(0xc7, {VmBytes(32, 0), VmBytes(32, 0), mask1, VmBytes(33, 1)});
        expect_invalid(0xc7, {VmBytes(32, 0), VmBytes(32, 0), mask1, {}});
        expect_invalid(0xc7, {VmBytes(32, 0), VmBytes(32, 0), VmBytes(32, 0), VmBytes(32, 1)});
        expect_invalid(0xc7, {VmBytes(31, 0), VmBytes(32, 0), VmBytes(32, 0), {}});
        expect_invalid(0xc7, {VmBytes(33, 0), VmBytes(32, 0), VmBytes(32, 0), {}});
        expect_invalid(0xc7, {VmBytes(32, 0), VmBytes(31, 0), VmBytes(32, 0), {}});
        expect_invalid(0xc7, {VmBytes(32, 0), VmBytes(32, 0), VmBytes(31, 0), {}});
    }

    // 6. SMT_ROOT fixed cost = 515 cu, result bound = 32
    {
        const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
        // Script: c7 79 4e (3 structural bytes)
        // c7: 515 cu; 79 (DROP on 32 B): 1 + ceil(32/1024) = 2 cu; 4e (OP_1 on 16 B): 1 + ceil(16/1024) = 2 cu
        // Total = 3 + 515 + 2 + 2 = 522 cu!
        const auto charged = EvaluateVmCharged(
            Hex("c7794e"),
            {VmBytes(32, 0), VmBytes(32, 0), VmBytes(32, 0), {}},
            full_profile, approved);
        CHECK(charged.invocation.status == VmStatus::Success);
        CHECK(charged.accounting_cost == 522);
        CHECK(charged.invocation.executed_cost == 522);
    }
}
// POPCOUNT (97) and KECCAK256 (b7).
void ModularArithmetic() {
    const VmProfile full{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    // A 16-byte N literal (push of 16 bytes), or wider with `width`.
    auto num = [](int64_t v, size_t width = 16) {
        VmBytes out{uint8_t(width)};
        for (size_t i = 0; i < width; ++i)
            out.push_back(i < 8 ? uint8_t(uint64_t(v) >> (8 * i)) : (v < 0 ? 0xff : 0));
        return out;
    };
    auto script = [&](std::initializer_list<VmBytes> pushes, uint8_t op,
                      const VmBytes &expected) {
        VmBytes s;
        for (const auto &p : pushes) s.insert(s.end(), p.begin(), p.end());
        s.push_back(op);
        if (!expected.empty()) {
            s.insert(s.end(), expected.begin(), expected.end());
            s.push_back(0x91); // EQUAL
        }
        return s;
    };
    auto ok = [&](std::initializer_list<VmBytes> pushes, uint8_t op, const VmBytes &expected) {
        CHECK(EvaluateVm(script(pushes, op, expected), {}, full).status == VmStatus::Success);
    };
    auto bad = [&](std::initializer_list<VmBytes> pushes, uint8_t op) {
        VmBytes s = script(pushes, op, {});
        s.push_back(0x79);
        s.push_back(0x4e);
        CHECK(EvaluateVm(s, {}, full).status == VmStatus::Invalid);
    };
    // MULMOD (83): a b m -> (a*b) mod m in [0, m), at m's width.
    ok({num(3), num(5), num(7)}, 0x83, num(1));
    ok({num(-3), num(5), num(7)}, 0x83, num(6));   // Euclidean, not truncating
    ok({num(-3), num(-5), num(7)}, 0x83, num(1));
    ok({num(-7), num(5), num(7)}, 0x83, num(0));   // a multiple of m: 0, not m
    ok({num(-1), num(1), num(1000000007)}, 0x83, num(1000000006));
    ok({num(5), num(-3), num(1)}, 0x83, num(0)); // everything is 0 mod 1
    ok({num(123), num(456), num(1)}, 0x83, num(0));
    ok({num(6), num(7), num(1000, 32)}, 0x83, num(42, 32)); // width of m
    bad({num(3), num(5), num(0)}, 0x83);
    bad({num(3), num(5), num(-7)}, 0x83);
    bad({num(3), num(5)}, 0x83);
    // MODEXP (f9): base m e -> base^e mod m.
    ok({num(4), num(497), num(13)}, 0xf9, num(445));
    ok({num(-2), num(7), num(3)}, 0xf9, num(6));
    ok({num(0), num(7), num(0)}, 0xf9, num(1));   // 0^0 mod m = 1 mod m
    ok({num(0), num(1), num(0)}, 0xf9, num(0));
    ok({num(5), num(7), num(0)}, 0xf9, num(1));
    ok({num(3), num(1000000007), num(1000000005)}, 0xf9, num(333333336));
    bad({num(2), num(7), num(-1)}, 0xf9);
    bad({num(2), num(0), num(3)}, 0xf9);
    // MODINV (fa): a m -> a^-1 mod m; a script error without an inverse.
    ok({num(3), num(11)}, 0xfa, num(4));
    ok({num(-3), num(11)}, 0xfa, num(7));
    ok({num(5), num(1)}, 0xfa, num(0));
    ok({num(1000000005), num(1000000007)}, 0xfa, num(500000003));
    bad({num(2), num(4)}, 0xfa);
    bad({num(0), num(7)}, 0xfa);
    bad({num(3), num(0)}, 0xfa);
    bad({num(3), num(-11)}, 0xfa);

    // A constant exponent just before MODEXP is priced at its bit length;
    // otherwise every bit its size allows.
    const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
    auto charge = [&](const VmBytes &s, const std::vector<VmBytes> &args) {
        const auto r = EvaluateVmCharged(s, args, full, approved);
        CHECK(r.charged && r.invocation.status == VmStatus::Success);
        return r.accounting_cost;
    };
    VmBytes literal = script({num(3), num(1000000007), num(65537)}, 0xf9, {});
    literal.push_back(0x79);
    literal.push_back(0x4e);
    VmBytes computed = script({num(3), num(1000000007), num(65536)}, 0xf9, {});
    computed.insert(computed.end() - 1, 0x98); // 1ADD before the opcode
    computed.push_back(0x79);
    computed.push_back(0x4e);
    CHECK(charge(literal, {}) + 50 < charge(computed, {}));
    // MODEXP of base 3, m one limb, exponent 17 bits: base 3 + ceil(3 x
    // (operands + surcharge) / 1024) + 1.
    const size_t surcharge = (1 * 1 + 16 * 1 + 80 * 1 + 17 * (96 + 8)) * 16;
    const size_t expect = 3 + (3 * (48 + surcharge) + 16 + 1023) / 1024;
    // Structural bytes, three pushes at 2, the opcode, DROP and ONE at 2.
    CHECK(charge(literal, {}) == literal.size() + 3 * 2 + expect + 2 + 2);
}

void PopcountAndKeccak() {
    // The node's limits: 8,192-byte elements.
    const VmProfile full{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    auto run = [&](const VmBytes &script, const std::vector<VmBytes> &args) {
        return EvaluateVm(script, args, full);
    };
    // bytes -> N(count) EQUAL
    auto popcount_is = [&](const VmBytes &value, int64_t expected) {
        VmBytes script{0x97, 0x10};
        VmBytes n(16, 0);
        for (size_t i = 0; i < 8; ++i) n[i] = uint8_t(uint64_t(expected) >> (8 * i));
        script.insert(script.end(), n.begin(), n.end());
        script.push_back(0x91);
        CHECK(run(script, {value}).status == VmStatus::Success);
    };
    popcount_is({}, 0);
    popcount_is(Hex("00"), 0);
    popcount_is(Hex("01"), 1);
    popcount_is(Hex("ff"), 8);
    popcount_is(Hex("8001"), 2);
    popcount_is(Hex("0f0f0f0f"), 16);
    popcount_is(VmBytes(16, 0xff), 128);          // a 16-byte N(-1)
    popcount_is(VmBytes(8192, 0xff), 65536);      // the element limit
    popcount_is(VmBytes(8192, 0x00), 0);
    {
        VmBytes mixed(1000);
        int64_t bits = 0;
        for (size_t i = 0; i < mixed.size(); ++i) {
            mixed[i] = uint8_t(i * 37 + 11);
            bits += std::popcount(mixed[i]);
        }
        popcount_is(mixed, bits);
    }
    // Verify SWAR POPCOUNT bit-count parity across every length 0..64 and 8,192.
    for (size_t len = 0; len <= 64; ++len) {
        VmBytes buf(len);
        int64_t expected = 0;
        for (size_t i = 0; i < len; ++i) {
            buf[i] = uint8_t((i * 73 + len * 19 + 0x5a) & 0xff);
            expected += std::popcount(buf[i]);
        }
        popcount_is(buf, expected);
    }
    {
        VmBytes full_mixed(8192);
        int64_t bits = 0;
        for (size_t i = 0; i < full_mixed.size(); ++i) {
            full_mixed[i] = uint8_t((i * 131 + 29) & 0xff);
            bits += std::popcount(full_mixed[i]);
        }
        popcount_is(full_mixed, bits);
    }
    // The result is always a 16-byte N.
    CHECK(run(Hex("97 8c 10 10000000000000000000000000000000 92 79 4e"),
              {Hex("ff")}).status == VmStatus::Success);
    CHECK(run(Hex("97"), {}).status == VmStatus::Invalid); // empty stack

    auto keccak_is = [&](const VmBytes &value, const char *digest) {
        VmBytes script{0xb7, 0x20};
        const VmBytes d = Hex(digest);
        script.insert(script.end(), d.begin(), d.end());
        script.push_back(0x91);
        CHECK(run(script, {value}).status == VmStatus::Success);
    };
    keccak_is({}, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    keccak_is(Hex("616263"), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    auto pattern = [](size_t n) {
        VmBytes v(n);
        for (size_t i = 0; i < n; ++i) v[i] = uint8_t(i * 7 + 3);
        return v;
    };
    keccak_is(pattern(135), "00ef96af9cf4b24c7f269d922294444a197d0a33638c2e56634c57e892103a8f");
    keccak_is(pattern(136), "742061bcad767ed4c4f5883b1dcb1aad11afdcc140dc469d953759b127b9f9ed");
    keccak_is(pattern(137), "e3371f61e770abf254c34239c3b0099ad90594507415bc81dd0a10b9692bbf2a");
    keccak_is(pattern(8192), "b499a8ae22745f96b4c9571c01eafe199d6b9196afb038ebaadd71151ccfc5d7");
    CHECK(run(Hex("b7"), {}).status == VmStatus::Invalid);

    // SHA3_256 (0x84): FIPS 202 / NIST CAVP SHA3-256 (padding 0x06..0x80).
    auto sha3_is = [&](const VmBytes &value, const char *digest) {
        VmBytes script{0x84, 0x20};
        const VmBytes d = Hex(digest);
        script.insert(script.end(), d.begin(), d.end());
        script.push_back(0x91);
        CHECK(run(script, {value}).status == VmStatus::Success);
    };
    sha3_is({}, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    sha3_is(Hex("616263"), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    {
        const std::string cavp =
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        sha3_is(VmBytes(cavp.begin(), cavp.end()),
                "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376");
    }
    sha3_is(pattern(135), "d9dcf1f98e49a79b0643a9e68fef48079ff8777c5e7e7f93469ded65f192ac71");
    sha3_is(pattern(136), "743bd32e775ac7387a57d4d574c89ddef5ebcb08bb5cc6b88c55a27b5035cc45");
    sha3_is(pattern(137), "01d47e8d6dce6e3dcbf1baa6f845b6ace4ef74bd17da8176ecc49bc35dbe5d21");
    sha3_is(pattern(272), "ddeb5151c079739970e780e6257d0c4d52d83bf82c6aa8d47d5195530b5d5f4b");
    sha3_is(pattern(8192), "f4fc1861d1028876beca56a2459d625830c95f96eadb4684c89459d243bde2b3");
    CHECK(run(Hex("84"), {}).status == VmStatus::Invalid);

    // Charges under the approved schedule: base plus ceil(per-KiB x bound).
    const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
    auto charge = [&](const VmBytes &script, const std::vector<VmBytes> &args) {
        const auto charged = EvaluateVmCharged(script, args, full, approved);
        CHECK(charged.invocation.status == VmStatus::Success && charged.charged);
        return charged.accounting_cost;
    };
    // `97 79 4e` / `b7 79 4e` / `84 79 4e` against `79 79 4e`: the difference
    // is the opcode's own charge plus its result's DROP over the replaced DROP.
    const auto popcount_cost = charge(Hex("97794e"), {VmBytes(8192, 0xff)});
    const auto keccak_cost = charge(Hex("b7794e"), {VmBytes(8192, 0xff)});
    const auto sha3_cost = charge(Hex("84794e"), {VmBytes(8192, 0xff)});
    CHECK(popcount_cost == 3 + (1 + (6 * 8192 + 1023) / 1024) + 2 + 2);
    CHECK(keccak_cost == 3 + (3 + (16 * 8192 + 1023) / 1024) + 2 + 2);
    CHECK(sha3_cost == keccak_cost);
}
void NumericOpcodes() {
    using Signed = __int128_t;
    using Unsigned = __uint128_t;
    auto number = [](Signed value) {
        Unsigned bits = Unsigned(value);
        VmBytes encoded(16);
        for (auto &byte : encoded) {
            byte = uint8_t(bits);
            bits >>= 8;
        }
        return encoded;
    };
    auto check = [&](uint8_t opcode, const std::vector<VmBytes> &arguments,
                     Signed expected) {
        VmBytes script{opcode, 0x10};
        auto encoded = number(expected);
        script.insert(script.end(), encoded.begin(), encoded.end());
        script.insert(script.end(), {0x92, 0x4e});
        CHECK(EvaluateVm(script, arguments, PROFILE).status ==
              VmStatus::Success);
    };
    check(0xa1, {number(-7), number(3)}, -2);
    check(0xa2, {number(-7), number(3)}, -1);
    check(0xa1, {number(7), number(-3)}, -2);
    check(0xa2, {number(7), number(-3)}, 1);
    CHECK(EvaluateVm(Hex("a1"), {number(1), number(0)}, PROFILE).status ==
          VmStatus::Invalid);
    const Signed minimum = -Signed((Unsigned(1) << 127) - 1) - 1;
    CHECK(EvaluateVm(Hex("a2"), {number(minimum), number(-1)}, PROFILE)
              .status == VmStatus::Invalid);
    check(0xa3, {number(-7), number(-1)}, -3);
    check(0xa3, {number(3), number(4)}, 48);
    check(0xa3, {number(0), number(128)}, 0);
    check(0xa3, {number(1), number(-128)}, 0);
    CHECK(EvaluateVm(Hex("a3"), {number(1), number(128)}, PROFILE).status ==
          VmStatus::Invalid);
    check(0xa4, {number(1), number(0)}, 0);
    check(0xa5, {number(1), number(0)}, 1);
    CHECK(EvaluateVm(Hex("a4"), {number(2), number(1)}, PROFILE).status ==
          VmStatus::Invalid);
    check(0xad, {number(-5), number(2)}, -5);
    check(0xae, {number(-5), number(2)}, 2);
    check(0xaf, {number(4), number(3), number(5)}, 1);
    check(0xaf, {number(5), number(3), number(5)}, 0);
}
void MerkleProofBounds() {
    VmProfile wide = PROFILE;
    wide.max_element_bytes = VM_HARD_ELEMENT_BYTES;
    wide.max_vm_bytes = 9000;
    VmBytes leaf(32, 0x11);
    VmBytes key(32, 0xff);
    auto valid_sorted = EvaluateVm(Hex("c0794e"),
                                   {leaf, VmBytes(32 * 64, 0x22), Number(0)},
                                   wide);
    CHECK(valid_sorted.status == VmStatus::Success);
    auto excess_sorted = EvaluateVm(Hex("c0794e"),
                                    {leaf, VmBytes(32 * 65, 0x22), Number(0)},
                                    wide);
    CHECK(excess_sorted.status == VmStatus::Invalid &&
          excess_sorted.error == "Merkle proof framing");
    auto valid_indexed = EvaluateVm(
        Hex("c1794e"), {leaf, key, VmBytes(32 * 256, 0x22), Number(0)}, wide);
    CHECK(valid_indexed.status == VmStatus::Success);
    auto short_key = EvaluateVm(
        Hex("c1794e"), {leaf, Hex("ff"), VmBytes(32 * 9, 0x22), Number(0)},
        wide);
    CHECK(short_key.status == VmStatus::Invalid &&
          short_key.error == "Merkle proof framing");
    CHECK(EvaluateVm(Hex("c0794e"), {leaf, Hex("00"), Number(0)}, wide)
              .status == VmStatus::Invalid);
    CHECK(EvaluateVm(Hex("c0794e"), {leaf, {}, Number(4)}, wide)
              .status == VmStatus::Invalid);
    CHECK(EvaluateVm(Hex("c1794e"), {leaf, {}, {}, Number(0)}, wide)
              .status == VmStatus::Invalid);
}
void ContextFieldOpcodes() {
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    for (size_t i = 0; i < chain.size(); ++i) chain[i] = uint8_t(i);
    Transaction tx;
    tx.lock = (uint64_t(500) << 8) | 1;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x33);
    spend.prev_index = UINT32_MAX;
    spend.sequence = 5;
    spend.witnesses.push_back(BranchWitness{Hex("4e"), {}, {}});
    tx.inputs.push_back(spend);
    Output coin;
    coin.value = 2000;
    coin.branches = {BranchLeaf(spend.witnesses[0].script)};
    coin.paths = {{0}};
    ResolvedCoins resolved{coin};
    Output created = coin;
    created.value = 1000;
    created.branches[0].fill(0x44);
    tx.outputs.push_back(created);
    VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0, std::nullopt};
    auto run = [&](VmBytes script, std::vector<VmBytes> arguments = {}) {
        auto &witness = tx.inputs[0].witnesses[0];
        witness.script = std::move(script);
        witness.arguments = std::move(arguments);
        resolved[0]->branches[0] = BranchLeaf(witness.script);
        return EvaluateVmWithContext(witness.script, witness.arguments,
                                     PROFILE, ctx);
    };
    auto compare = [&](VmBytes prefix, const VmBytes &expected,
                       std::vector<VmBytes> arguments = {}) {
        CHECK(expected.size() <= 75);
        const bool retained_bytes = prefix.size() == 2 && prefix.back() == 0x8c;
        if (expected.empty())
            prefix.insert(prefix.end(), {0x4c, 0x00});
        else {
            prefix.push_back(uint8_t(expected.size()));
            prefix.insert(prefix.end(), expected.begin(), expected.end());
        }
        prefix.push_back(0x92);
        if (retained_bytes) prefix.push_back(0x79);
        prefix.push_back(0x4e);
        const uint8_t opcode = prefix.front();
        const auto result = run(std::move(prefix), std::move(arguments));
        if (result.status != VmStatus::Success)
            throw std::runtime_error("context opcode " +
                                     std::to_string(opcode) + ": " +
                                     result.error);
    };
    auto index = [](uint32_t value) {
        VmBytes encoded(16);
        for (size_t i = 0; i < 4; ++i)
            encoded[i] = uint8_t(value >> (8 * i));
        return encoded;
    };
    compare(Hex("c8"), Number(7));
    compare(Hex("cc"), index(500));
    compare(Hex("cd"), Number(1));
    compare(Hex("ce8c"), Number(32));
    compare(Hex("cf"), VmBytes(chain.begin(), chain.end()));
    compare(Hex("d2"), VmBytes(32, 0x33), {Number(0)});
    compare(Hex("d3"), index(UINT32_MAX), {Number(0)});
    compare(Hex("d4"), Number(5), {Number(0)});
    compare(Hex("d5"), Number(0), {Number(0)});
    compare(Hex("d6"), index(2000), {Number(0)});
    compare(Hex("d7"), VmBytes(32), {Number(0)});
    compare(Hex("d8"), Number(1), {Number(0)});
    compare(Hex("d98c"), Number(32), {Number(0), Number(0)});
    compare(Hex("da"), Number(1), {Number(0)});
    compare(Hex("db"), Hex("0100"), {Number(0), Number(0)});
    compare(Hex("dc8c"), Number(45), {Number(0)});
    compare(Hex("dd"), Number(0), {Number(0), VmBytes(32, 0x44)});
    compare(Hex("e0"), Number(0), {Number(0)});
    compare(Hex("e1"), index(1000), {Number(0)});
    compare(Hex("e2"), VmBytes(32), {Number(0)});
    compare(Hex("e3"), Number(1), {Number(0)});
    compare(Hex("e4"), VmBytes(32, 0x44), {Number(0), Number(0)});
    compare(Hex("e5"), Number(1), {Number(0)});
    compare(Hex("e6"), Hex("0100"), {Number(0), Number(0)});
    VmBytes output_bytes;
    std::string error;
    CHECK(EncodeOutput(tx.outputs[0], output_bytes, error));
    compare(Hex("e7"), output_bytes, {Number(0)});
    compare(Hex("e8"), Number(1), {Number(0), VmBytes(32, 0x44)});
    compare(Hex("e9"), Number(1), {Number(0), VmBytes(32, 0x44)});
    CHECK(run(Hex("e9794e"), {Number(0), Hex("00")}).error ==
          "exclusive root width");
    compare(Hex("f08c"), Number(22)); // bytecode includes this comparison
    compare(Hex("f1"), Number(1));
    compare(Hex("f28c"), Number(32));
    CHECK(run(Hex("f34e"), {Number(1), index(500)}).status ==
          VmStatus::Success);
    CHECK(run(Hex("f34e"), {Number(1), index(501)}).status ==
          VmStatus::Invalid);
    CHECK(run(Hex("f44e"), {Number(1), Number(5)}).status ==
          VmStatus::Success);
    CHECK(run(Hex("f44e"), {Number(1), Number(6)}).status ==
          VmStatus::Invalid);
    CHECK(run(Hex("d9"), {Number(0), index(UINT32_MAX)}).error ==
          "introspection index out of range");
    CHECK(run(Hex("e4"), {Number(0), index(UINT32_MAX)}).error ==
          "introspection index out of range");
    CHECK(run(Hex("db"), {Number(0), index(UINT32_MAX)}).error ==
          "introspection index out of range");
    CHECK(run(Hex("e6"), {Number(0), index(UINT32_MAX)}).error ==
          "introspection index out of range");
    VmBytes continuation = Hex("ea4e924e");
    tx.outputs[0].branches[0].fill(0x55);
    CHECK(run(continuation, {Number(0), VmBytes(32, 0x55)}).status ==
          VmStatus::Success);
    CHECK(run(continuation, {Number(0), VmBytes(32, 0x66)}).status ==
          VmStatus::Invalid);
    tx.outputs[0].flags = 2;
    tx.outputs[0].paths.clear();
    compare(Hex("ea"), Number(0), {Number(0), VmBytes(32, 0x55)});
    tx.outputs[0] = created;
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses.push_back(BranchWitness{Hex("794e"), {}, {}});
    mint.prev_txid = BranchLeaf(mint.witnesses[0].script);
    tx.inputs.push_back(mint);
    resolved.push_back(std::nullopt);
    CHECK(run(Hex("4ed8"), {}).error == "UTXO read at nonspend input");
    CHECK(run(Hex("4ed5"), {}).error == "path index at nonspend input");
    PositiveDelta delta{};
    delta[0] = 1;
    VmExecutionContext mint_ctx{tx, tx_profile, chain, resolved, 1, 0, delta};
    tx.inputs[1].witnesses[0].script = Hex("794ed8");
    tx.inputs[1].prev_txid = BranchLeaf(tx.inputs[1].witnesses[0].script);
    CHECK(EvaluateVmWithContext(tx.inputs[1].witnesses[0].script, {}, PROFILE,
                                mint_ctx)
              .error == "UTXO read at nonspend input");
    tx.inputs[1].witnesses[0].script = Hex("79ea4e");
    tx.inputs[1].witnesses[0].arguments = {Number(0), VmBytes(32, 0x44)};
    tx.inputs[1].prev_txid = BranchLeaf(tx.inputs[1].witnesses[0].script);
    const auto mint_continuation = EvaluateVmWithContext(
        tx.inputs[1].witnesses[0].script,
        {Number(0), VmBytes(32, 0x44)}, PROFILE, mint_ctx);
    if (mint_continuation.error != "continuation requires spend")
        throw std::runtime_error("mint continuation: " + mint_continuation.error);
}
void HashAndBounds() {
    Expect("03616263b820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff6"
           "1f20015ad91",
           VmStatus::Success); // SHA256('abc'), independently fixed
    Expect("03616263ba20"      // raw BLAKE3('abc')
           "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d8591",
           VmStatus::Success);
    Expect("0141be20", VmStatus::Invalid); // incomplete comparison push
    VmProfile tiny = PROFILE;
    tiny.max_script_bytes = 1;
    Expect("4e4e91", VmStatus::Invalid, {}, tiny);
    VmProfile small_element = PROFILE;
    small_element.max_element_bytes = 1;
    Expect("1000000000000000000000000000000000", VmStatus::Invalid, {},
           small_element);
    VmProfile tiny_bytes = PROFILE;
    tiny_bytes.max_vm_bytes = 16;
    Expect("4e4e91", VmStatus::Invalid, {}, tiny_bytes);
    Expect("5e", VmStatus::AutomaticSuccess, {}, tiny_bytes);
    VmProfile hard = PROFILE;
    hard.max_element_bytes = VM_HARD_ELEMENT_BYTES + 1;
    hard.max_vm_bytes = VM_HARD_ELEMENT_BYTES + 32;
    Expect("5e", VmStatus::OperationalError, {}, hard);
    hard.max_element_bytes = VM_HARD_ELEMENT_BYTES;
    hard.max_script_bytes = VM_HARD_ELEMENT_BYTES + 32;
    hard.max_stack_items = 2;
    Expect("794e", VmStatus::Success,
           {VmBytes(VM_HARD_ELEMENT_BYTES, 0x41)}, hard);
    Expect("794e", VmStatus::Invalid,
           {VmBytes(VM_HARD_ELEMENT_BYTES + 1, 0x41)}, hard);
}
VmCostProfile IllustrativeCost() {
    VmCostProfile schedule;
    schedule.max_invocation_cost = 10000000;
    schedule.structural_byte_cost = 1;
    for (auto &op : schedule.opcode)
        op = {1, 1, 1};
    return schedule;
}
void StateAndActiveIndexOpcodes() {
    // UTXOFLAGS (de), UTXOSTATEROOT (ee), OUTPUTSTATEROOT (ef),
    // ACTIVEBRANCHINDEX (f5) and ACTIVEWITNESSINDEX (f6).
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x31);
    spend.sequence = UINT32_MAX;
    // Path 0 selects branches 0 and 2; the second witness runs branch 2.
    spend.witnesses = {BranchWitness{Hex("4e"), {}, {}},
                       BranchWitness{Hex("4e"), {}, {}}};
    tx.inputs.push_back(spend);
    Output coin;
    coin.value = 5000;
    coin.branches.resize(3);
    coin.branches[1].fill(0x77);
    coin.paths = {{0, 2}, {1}};
    ResolvedCoins resolved{coin};
    Output plain;
    plain.value = 1000;
    plain.branches = {Hash{}};
    plain.branches[0].fill(0x44);
    plain.paths = {{0}};
    Output stateful = plain;
    stateful.flags = 4;
    stateful.state_root.fill(0xab);
    tx.outputs = {plain, stateful};
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    tx.inputs.push_back(mint);
    resolved.push_back(std::nullopt);

    // Every witness must authenticate against its branch for the context.
    auto sync = [&] {
        resolved[0]->branches[0] = BranchLeaf(tx.inputs[0].witnesses[0].script);
        resolved[0]->branches[2] = BranchLeaf(tx.inputs[0].witnesses[1].script);
        tx.inputs[1].prev_txid = BranchLeaf(tx.inputs[1].witnesses[0].script);
    };
    auto run = [&](size_t input, size_t witness, VmBytes script,
                   std::vector<VmBytes> args) {
        auto &w = tx.inputs[input].witnesses[witness];
        w.script = script;
        w.arguments = args;
        sync();
        PositiveDelta delta{};
        delta[0] = 1;
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, input,
                               witness, input == 1 ? std::optional(delta)
                                                   : std::nullopt};
        return EvaluateVmWithContext(w.script, w.arguments, PROFILE, ctx);
    };
    // Runs `op(args) expected EQUALVERIFY TRUE`.
    auto expect = [&](size_t input, size_t witness, uint8_t op,
                      std::vector<VmBytes> args, const VmBytes &expected) {
        VmBytes script;
        if (input == 1) script.push_back(0x79); // DROP the mint delta
        script.push_back(op);
        script.push_back(uint8_t(expected.size()));
        script.insert(script.end(), expected.begin(), expected.end());
        script.push_back(0x92); // EQUALVERIFY
        script.push_back(0x4e);
        const auto result = run(input, witness, script, args);
        if (result.status != VmStatus::Success)
            throw std::runtime_error("state opcode " + std::to_string(op) +
                                     ": " + result.error);
    };
    const VmBytes minus_one(16, 0xff);
    const VmBytes zeros(32, 0);
    const VmBytes root(32, 0xab);

    // A coin without HAS_STATE: flags 0, zero root.
    expect(0, 0, 0xde, {Number(0)}, Number(0));
    expect(0, 0, 0xee, {Number(0)}, zeros);
    // With HAS_STATE (and a token) the flags and root are visible.
    resolved[0]->flags = 5;
    resolved[0]->token_id.fill(0x09);
    resolved[0]->state_root.fill(0xab);
    expect(0, 0, 0xde, {Number(0)}, Number(5));
    expect(0, 0, 0xee, {Number(0)}, root);
    // Outputs: zeros without HAS_STATE, the root with it.
    expect(0, 0, 0xef, {Number(0)}, zeros);
    expect(0, 0, 0xef, {Number(1)}, root);
    expect(0, 0, 0xe0, {Number(1)}, Number(4)); // OUTPUTFLAGS shows 0x04
    // Active branch index is paths[path_index][witness_index].
    expect(0, 0, 0xf5, {}, Number(0));
    expect(0, 1, 0xf5, {}, Number(2));
    expect(0, 0, 0xf6, {}, Number(0));
    expect(0, 1, 0xf6, {}, Number(1));
    // Mint: no branch (-1), witness 0; UTXO reads at the mint fail.
    expect(1, 0, 0xf5, {}, minus_one);
    expect(1, 0, 0xf6, {}, Number(0));
    expect(0, 0, 0xf5, {}, Number(0));
    CHECK(run(0, 0, Hex("de4e"), {Number(1)}).error ==
          "UTXO read at nonspend input");
    CHECK(run(0, 0, Hex("ee4e"), {Number(1)}).error ==
          "UTXO read at nonspend input");
    CHECK(run(1, 0, Hex("de4e"), {Number(1)}).error ==
          "UTXO read at nonspend input");
    // Index bounds.
    CHECK(run(0, 0, Hex("de4e"), {Number(2)}).error ==
          "introspection index out of range");
    CHECK(run(0, 0, Hex("ee4e"), {Number(2)}).error ==
          "introspection index out of range");
    CHECK(run(0, 0, Hex("ef4e"), {Number(2)}).error ==
          "introspection index out of range");
    // Without an authenticated context: Unsupported.
    Expect("f5", VmStatus::Unsupported);
    Expect("f6", VmStatus::Unsupported);
    Expect("ef", VmStatus::Unsupported, {Number(0)});
    Expect("de", VmStatus::Unsupported, {Number(0)});
    // Static size pass: results are 16 (de/f5/f6) and 32 (ee/ef) bytes, so
    // the charged cost equals the measured cost.
    VmCostProfile cost;
    cost.max_invocation_cost = 1000000;
    cost.structural_byte_cost = 1;
    for (auto &op : cost.opcode) op = {1, 1, 1};
    for (const auto &[input, script, args] :
         std::vector<std::tuple<size_t, VmBytes, std::vector<VmBytes>>>{
             {0, Hex("de79ee79ef794e"), {Number(0), Number(0), Number(0)}},
             {0, Hex("f579f6794e"), {}},
             {1, Hex("79f579f6794e"), {}}}) {
        auto &w = tx.inputs[input].witnesses[0];
        w.script = script;
        w.arguments = args;
        sync();
        PositiveDelta delta{};
        delta[0] = 1;
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, input, 0,
                               input == 1 ? std::optional(delta)
                                          : std::nullopt};
        const auto charged =
            EvaluateVmCharged(script, args, PROFILE, cost,
                              uint16_t(tx.inputs.size()),
                              uint16_t(tx.outputs.size()), &ctx);
        if (charged.invocation.status != VmStatus::Success)
            throw std::runtime_error("charged state opcodes: " +
                                     charged.invocation.error);
        // Exact abstract sizes: static accounting equals the executed cost.
        if (!charged.charged ||
            charged.accounting_cost != charged.invocation.executed_cost)
            throw std::runtime_error(
                "state opcode static cost " +
                std::to_string(uint64_t(charged.accounting_cost)) + " vs " +
                std::to_string(uint64_t(charged.invocation.executed_cost)));
    }
}
void TokenBalance() {
    // TXTOKENBALANCE (ec): Bytes32(asset) -> N(in) N(out). Zero = native.
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    chain[0] = 9;
    auto amount = [](uint64_t v) {
        VmBytes out(16);
        for (size_t i = 0; i < 8; ++i) out[i] = uint8_t(v >> (8 * i));
        return out;
    };
    Hash token_t{};
    token_t.fill(0x71);
    Transaction tx;
    Input native_spend;
    native_spend.flags = 1;
    native_spend.prev_txid.fill(0x21);
    native_spend.sequence = UINT32_MAX;
    native_spend.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    Input token_spend = native_spend;
    token_spend.prev_txid.fill(0x22);
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses = {BranchWitness{Hex("794e"), {}, {}}};
    mint.prev_txid = BranchLeaf(mint.witnesses[0].script);
    const Hash token_m = mint.prev_txid;
    tx.inputs = {native_spend, token_spend, mint};
    Output native_coin;
    native_coin.value = 5000;
    native_coin.branches = {BranchLeaf(Hex("4e"))};
    native_coin.paths = {{0}};
    Output token_coin = native_coin;
    token_coin.flags = 1;
    token_coin.token_id = token_t;
    token_coin.value = 30;
    ResolvedCoins resolved{native_coin, token_coin, std::nullopt};
    Output pay = native_coin;
    pay.value = 1000;
    Output token_out = token_coin;
    token_out.value = 20;
    Output token_burn = token_coin;
    token_burn.flags = 3;
    token_burn.value = 10;
    token_burn.paths.clear();
    Output minted = token_coin;
    minted.token_id = token_m;
    minted.value = 7;
    tx.outputs = {pay, token_out, token_burn, minted};

    // `asset ec <out> EQUALVERIFY <in> EQUALVERIFY TRUE`
    auto script_for = [&](const VmBytes &asset, uint64_t in, uint64_t out) {
        VmBytes script{uint8_t(asset.size())};
        script.insert(script.end(), asset.begin(), asset.end());
        script.push_back(0xec);
        for (const uint64_t v : {out, in}) {
            const VmBytes n = amount(v);
            script.push_back(16);
            script.insert(script.end(), n.begin(), n.end());
            script.push_back(0x92);
        }
        script.push_back(0x4e);
        return script;
    };
    PreparedVmTransaction prepared;
    VmCostProfile cost;
    cost.max_invocation_cost = 1000000;
    cost.structural_byte_cost = 1;
    for (auto &op : cost.opcode) op = {1, 1, 1};
    auto run = [&](const VmBytes &script, bool use_prepared) {
        tx.inputs[0].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(script);
        if (use_prepared) {
            std::string error;
            CHECK(prepared.Prepare(tx, tx_profile, chain, resolved, cost,
                                   error));
            const auto ctx = prepared.Invocation(0, 0);
            return EvaluateVmCharged(script, {}, PROFILE, prepared.Cost(),
                                     uint16_t(tx.inputs.size()),
                                     uint16_t(tx.outputs.size()), &ctx)
                .invocation;
        }
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0,
                               std::nullopt};
        return EvaluateVmWithContext(script, {}, PROFILE, ctx);
    };
    const VmBytes native(32, 0);
    const VmBytes t(token_t.begin(), token_t.end());
    const VmBytes m(token_m.begin(), token_m.end());
    const VmBytes absent(32, 0x5a);
    for (const bool use_prepared : {false, true}) {
        // Native: spent native coin in, every native output out.
        CHECK(run(script_for(native, 5000, 1000), use_prepared).status ==
              VmStatus::Success);
        // Token: burn outputs count toward the output total.
        CHECK(run(script_for(t, 30, 30), use_prepared).status ==
              VmStatus::Success);
        // Mint: no input side, so out - in is the minted delta.
        CHECK(run(script_for(m, 0, 7), use_prepared).status ==
              VmStatus::Success);
        // Absent asset: 0 0.
        CHECK(run(script_for(absent, 0, 0), use_prepared).status ==
              VmStatus::Success);
        CHECK(run(script_for(t, 30, 31), use_prepared).status ==
              VmStatus::Invalid);
        // Asset must be exactly 32 bytes.
        for (const size_t width : {size_t(31), size_t(33), size_t(0)}) {
            VmBytes script;
            if (width == 0)
                script = Hex("4c00");
            else {
                script.push_back(uint8_t(width));
                script.insert(script.end(), width, 0x71);
            }
            script.insert(script.end(), {0xec, 0x4e});
            const auto result = run(script, use_prepared);
            CHECK(result.status == VmStatus::Invalid &&
                  result.error == "token balance asset width");
        }
    }
    Expect("ec", VmStatus::Unsupported, {VmBytes(32)});
}
void InputWitnessArg() {
    // INPUTWITNESSARG (df): i w a -> bytes, for any input (plan I-12).
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x41);
    spend.sequence = UINT32_MAX;
    spend.witnesses = {BranchWitness{Hex("4e"), {}, {}},
                       BranchWitness{Hex("4e"), {}, {Hex("b1"), Hex("b2b2")}}};
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses = {BranchWitness{Hex("79794e"), {}, {Hex("aa")}}};
    mint.prev_txid = BranchLeaf(mint.witnesses[0].script);
    tx.inputs = {spend, mint};
    Output coin;
    coin.value = 900;
    coin.branches.resize(2);
    coin.paths = {{0, 1}};
    ResolvedCoins resolved{coin, std::nullopt};
    resolved[0]->branches[1] = BranchLeaf(spend.witnesses[1].script);
    Output pay;
    pay.value = 100;
    pay.branches = {Hash{}};
    pay.branches[0].fill(0x45);
    pay.paths = {{0}};
    Output minted = pay;
    minted.flags = 1;
    minted.token_id = mint.prev_txid;
    minted.value = 1;
    tx.outputs = {pay, minted};

    VmCostProfile cost;
    cost.max_invocation_cost = 1000000;
    cost.structural_byte_cost = 1;
    for (auto &op : cost.opcode) op = {1, 1, 1};
    PreparedVmTransaction prepared;
    // Witness 0 arguments are {X, i, w, a}; df reads input i witness w
    // argument a and compares it with `expected`, leaving X to drop.
    auto run = [&](uint8_t i, uint8_t w, uint8_t a, const VmBytes &expected,
                   bool use_prepared = false) {
        VmBytes script{0xdf, uint8_t(expected.size())};
        script.insert(script.end(), expected.begin(), expected.end());
        script.insert(script.end(), {0x92, 0x79, 0x4e});
        auto &witness = tx.inputs[0].witnesses[0];
        witness.script = script;
        witness.arguments = {Hex("c0ffee"), Number(i), Number(w), Number(a)};
        resolved[0]->branches[0] = BranchLeaf(script);
        if (use_prepared) {
            std::string error;
            CHECK(prepared.Prepare(tx, tx_profile, chain, resolved, cost,
                                   error));
            const auto ctx = prepared.Invocation(0, 0);
            return EvaluateVmCharged(script, witness.arguments, PROFILE,
                                     prepared.Cost(), 2, 2, &ctx);
        }
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0,
                               std::nullopt};
        return EvaluateVmCharged(script, witness.arguments, PROFILE, cost, 2,
                                 2, &ctx);
    };
    auto ok = [&](uint8_t i, uint8_t w, uint8_t a, const VmBytes &expected) {
        for (const bool use_prepared : {false, true}) {
            const auto result = run(i, w, a, expected, use_prepared);
            if (result.invocation.status != VmStatus::Success)
                throw std::runtime_error("INPUTWITNESSARG " +
                                         result.invocation.error);
        }
    };
    auto fails = [&](uint8_t i, uint8_t w, uint8_t a) {
        const auto result = run(i, w, a, Hex("00"));
        CHECK(result.invocation.status == VmStatus::Invalid);
        return result.invocation.error;
    };
    ok(0, 0, 0, Hex("c0ffee"));         // own invocation's first argument
    ok(0, 0, 3, Number(3));             // own top argument (a itself)
    ok(0, 1, 0, Hex("b1"));             // sibling witness of the same input
    ok(0, 1, 1, Hex("b2b2"));
    ok(1, 0, 0, Hex("aa"));             // another input's (mint) argument
    CHECK(fails(0, 0, 4) == "introspection index out of range");
    CHECK(fails(0, 2, 0) == "introspection index out of range");
    CHECK(fails(1, 1, 0) == "introspection index out of range"); // mint w==0
    CHECK(fails(2, 0, 0) == "introspection index out of range");
    CHECK(run(0, 0, 0, Hex("c0ffef")).invocation.status ==
          VmStatus::Invalid); // the value really is compared
    // The size pass bounds the result by the element cap however the
    // script is run: a script has one charge, and it does not depend on
    // the other arguments in the transaction.
    const auto loose = run(0, 0, 0, Hex("c0ffee"));
    const auto tight = run(0, 0, 0, Hex("c0ffee"), true);
    if (!loose.charged || !tight.charged ||
        tight.accounting_cost != loose.accounting_cost)
        throw std::runtime_error(
            "INPUTWITNESSARG static bound " +
            std::to_string(uint64_t(tight.accounting_cost)) + " " +
            std::to_string(uint64_t(loose.accounting_cost)));
    CHECK(tight.invocation.executed_cost <= tight.accounting_cost);
    Expect("df", VmStatus::Unsupported, {Number(0), Number(0), Number(0)});
}
void StateHashAndVerify() {
    // STATEHASH (c3): item_1..item_k N(k) -> Hash32 under the
    // Lotus/contractstate tag. Expected digests come from the Python
    // reference (test_framework.messages.lotus_v2_tagged_hash).
    const VmProfile wide{8192, 64, 8192, 256, 256, 1048576, 64, 100000};
    auto check = [&](const std::string &pushes, const std::string &digest) {
        const auto script = Hex(pushes + "c3 20" + digest + "92 4e");
        const auto result = EvaluateVm(script, {}, wide);
        if (result.status != VmStatus::Success)
            throw std::runtime_error("STATEHASH " + pushes + ": " + result.error);
    };
    check("00", "96eee33bbe46bf236d8d62e0eed81c6f7695ac95df2071fab56229ff07b548c1");
    check("4c00 4e",
          "a21a3e0b769a1ad0436b71d2f44346b83bfaae60742b7271f5c0fbbabeb0206f");
    check("01aa 10000102030405060708090a0b0c0d0e0f 4f",
          "2459ef9db65892721e3e323af861f9c34df13b8003a0cbfce1bd50ceb6d45342");
    check("0101 4c00 020203 50",
          "32fea5ab7432774b343fa014c66d162363c1edf00c3431c30fe978d8dc702422");
    std::string sixty_four;
    for (int i = 0; i < 64; ++i) sixty_four += "4c00";
    const std::string n64 = "10 40000000000000000000000000000000";
    check(sixty_four + n64,
          "dccb34299c06fae7abc5fd3ffe75216eca873b89e9d819d05aa79292e13aa410");
    // k outside 0..64, or more items than the stack holds, is an error.
    CHECK(EvaluateVm(Hex(sixty_four + "4c00 10 41000000000000000000000000000000 c3 4e"),
                     {}, wide)
              .error == "STATEHASH item count");
    CHECK(EvaluateVm(Hex("4d c3 4e"), {}, wide).error == "STATEHASH item count");
    CHECK(EvaluateVm(Hex("01aa 4f c3 4e"), {}, wide).error == "stack underflow");
    // The streamed digest equals the materialized tagged hash, including
    // multi-chunk items and three-byte CompactSize lengths.
    for (const size_t length : {size_t(0), size_t(300), size_t(2000)}) {
        std::vector<VmBytes> items{VmBytes(length, 0x5c), Hex("01")};
        VmBytes preimage{2};
        for (const auto &item : items) {
            if (item.size() < 253)
                preimage.push_back(uint8_t(item.size()));
            else
                preimage.insert(preimage.end(), {253, uint8_t(item.size()),
                                                 uint8_t(item.size() >> 8)});
            preimage.insert(preimage.end(), item.begin(), item.end());
        }
        CHECK(ContractStateHash(items) ==
              TaggedHash(HashDomain::ContractState, preimage));
        CHECK(ContractStateHash(items) !=
              TaggedHash(HashDomain::State, preimage)); // separate tag (I-13)
    }
    // Static cost: a literal count gives exact sizes, so accounting equals
    // the executed cost; a dynamic count is bounded by the 64-item worst case.
    VmCostProfile cost;
    cost.max_invocation_cost = 100000000;
    cost.structural_byte_cost = 1;
    for (auto &op : cost.opcode) op = {1, 1, 1};
    const auto exact = EvaluateVmCharged(
        Hex("01aa 10000102030405060708090a0b0c0d0e0f 4f c3 79 4e"), {}, wide,
        cost);
    CHECK(exact.invocation.status == VmStatus::Success && exact.charged &&
          exact.accounting_cost == exact.invocation.executed_cost);
    const auto dynamic = EvaluateVmCharged(Hex("c3 79 4e"),
                                           {Hex("aa"), Number(1)}, wide, cost);
    CHECK(dynamic.invocation.status == VmStatus::Success && dynamic.charged &&
          dynamic.accounting_cost > dynamic.invocation.executed_cost);

    // STATEVERIFY (ed): Hash32 ->, against the spent coin's state root.
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x51);
    spend.sequence = UINT32_MAX;
    spend.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    tx.inputs = {spend, mint};
    Output coin;
    coin.value = 700;
    coin.branches = {Hash{}};
    coin.paths = {{0}};
    coin.flags = 4;
    const std::vector<VmBytes> state_items{Hex("01"), Hex("0203")};
    coin.state_root = ContractStateHash(state_items);
    ResolvedCoins resolved{coin, std::nullopt};
    Output pay = coin;
    pay.flags = 0;
    pay.state_root = Hash{};
    pay.branches[0].fill(0x46);
    tx.outputs = {pay};
    auto run = [&](size_t input, const VmBytes &script) {
        tx.inputs[input].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(tx.inputs[0].witnesses[0].script);
        tx.inputs[1].prev_txid = BranchLeaf(tx.inputs[1].witnesses[0].script);
        PositiveDelta delta{};
        delta[0] = 1;
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, input, 0,
                               input == 1 ? std::optional(delta)
                                          : std::nullopt};
        return EvaluateVmWithContext(script, {}, PROFILE, ctx);
    };
    VmBytes push_root{32};
    push_root.insert(push_root.end(), coin.state_root.begin(),
                     coin.state_root.end());
    auto with = [](VmBytes a, const std::string &tail) {
        const auto b = Hex(tail);
        a.insert(a.end(), b.begin(), b.end());
        return a;
    };
    CHECK(run(0, with(push_root, "ed 4e")).status == VmStatus::Success);
    // STATEHASH then STATEVERIFY: commit to the items behind the root.
    CHECK(run(0, Hex("0101 020203 4f c3 ed 4e")).status == VmStatus::Success);
    CHECK(run(0, Hex("0101 020204 4f c3 ed 4e")).error ==
          "STATEVERIFY mismatch");
    auto wrong = push_root;
    wrong.back() ^= 1;
    CHECK(run(0, with(wrong, "ed 4e")).error == "STATEVERIFY mismatch");
    CHECK(run(0, Hex("1f" + std::string(62, '0') + "ed 4e")).error ==
          "STATEVERIFY root width");
    CHECK(run(1, with(push_root, "ed 4e")).error ==
          "STATEVERIFY requires spend");
    resolved[0]->flags = 0;
    resolved[0]->state_root = Hash{};
    CHECK(run(0, with(push_root, "ed 4e")).error ==
          "STATEVERIFY coin lacks state");
    Expect("ed", VmStatus::Unsupported, {VmBytes(32)});
}
// Deferred records helpers: one claim / one authorization per record.
DeferredRecords ClaimRecords(
    std::initializer_list<std::pair<uint16_t, uint64_t>> claims) {
    DeferredRecords records;
    for (const auto &[j, amount] : claims)
        records.Add(kOutputClaimsKind, 0, OutputClaim{amount, {j}});
    return records;
}
DeferredRecords AuthorizeRecords(std::initializer_list<uint16_t> outputs) {
    DeferredRecords records;
    for (uint16_t j : outputs)
        records.Add(kStateAuthorizationKind, 0, StateAuthorization{{j}});
    return records;
}
// The consensus deferred checks over per-input records.
bool PostCheck(std::span<const Output> outputs,
               std::vector<DeferredRecords> per_input, std::string &error) {
    return RunDeferredChecks(DeferredCheckRegistry::Consensus(),
                             DeferredTxView{outputs, per_input.size()},
                             per_input, error) == DeferredOutcome::Accepted;
}
std::vector<OutputClaim> ClaimsOf(const DeferredRecords &records) {
    return OutputClaimsOf(records);
}
std::vector<uint16_t> AuthorizedOf(const DeferredRecords &records) {
    std::vector<uint16_t> out;
    for (const auto &record : StateAuthorizationsOf(records))
        out.insert(out.end(), record.outputs.begin(), record.outputs.end());
    return out;
}

void TransactionEffects() {
    // Order-free deferred records (plan I-11) and the consensus kinds.
    Output plain;
    plain.value = 100;
    plain.branches = {Hash{}};
    plain.branches[0].fill(0x61);
    plain.paths = {{0}};
    Output stateful = plain;
    stateful.flags = 4;
    stateful.state_root.fill(0x62);
    const std::vector<Output> outputs{plain, stateful};
    std::string error;
    CHECK(!PostCheck(outputs, {DeferredRecords{}}, error) &&
          error == "state-output-unauthorized");
    CHECK(PostCheck(outputs, {AuthorizeRecords({1})}, error));
    // Claims on one output sum across inputs, in any order.
    for (const bool ab : {true, false}) {
        auto a = ClaimRecords({{0, 60}});
        auto b = ClaimRecords({{0, 40}, {1, 100}});
        b.Merge(AuthorizeRecords({1}));
        std::vector<DeferredRecords> per_input;
        per_input.push_back(ab ? a : b);
        per_input.push_back(ab ? b : a);
        CHECK(PostCheck(outputs, per_input, error));
        per_input[0].Merge(ClaimRecords({{0, 1}}));
        CHECK(!PostCheck(outputs, per_input, error) &&
              error == "output-overclaimed");
    }
    // Claims cannot overflow the comparison.
    {
        auto huge = ClaimRecords({{0, UINT64_MAX}, {0, UINT64_MAX}});
        huge.Merge(AuthorizeRecords({1}));
        CHECK(!PostCheck(outputs, {huge}, error));
    }
    // Out-of-range indexes are rejected rather than ignored.
    CHECK(!PostCheck(outputs, {ClaimRecords({{2, 0}})}, error));
    CHECK(!PostCheck(outputs, {AuthorizeRecords({1, 2})}, error));

    // An invocation commits nothing on failure and nothing when no
    // record-producing opcode runs; the records live in the context, never
    // in the (reusable) prepared transaction.
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x63);
    spend.sequence = UINT32_MAX;
    spend.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    tx.inputs = {spend};
    tx.outputs = outputs;
    Output coin = plain;
    coin.value = 500;
    ResolvedCoins resolved{coin};
    const auto existing = ClaimRecords({{0, 5}});
    for (const auto &script : {Hex("4e"), Hex("4d")}) {
        tx.inputs[0].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(script);
        DeferredRecords accumulator = existing;
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0,
                               std::nullopt};
        ctx.effects = &accumulator;
        EvaluateVmWithContext(script, {}, PROFILE, ctx);
        CHECK(ClaimsOf(accumulator) == ClaimsOf(existing) &&
              AuthorizedOf(accumulator).empty());
    }
}
struct TemplateSpec {
    uint8_t value_mode = 0, token_mode = 0, paths_mode = 0;
    bool burn = false, wildcard = false;
    uint64_t value = 0;
    Hash token{};
    uint8_t branch_count = 0;
    uint16_t mask = 0, stack_mask = 0;
    uint8_t state_mode = 0, output_mode = 0;
    Hash state_root{};
    uint16_t output_index = 0;
    std::vector<Hash> branches;
    std::vector<std::vector<uint8_t>> paths;
};
VmBytes EncodeTemplate(const TemplateSpec &t) {
    VmBytes out{uint8_t(t.value_mode | t.token_mode << 2 | t.paths_mode << 4 |
                        uint8_t(t.burn) << 6 | uint8_t(t.wildcard) << 7)};
    auto le = [&](uint64_t v, size_t width) {
        for (size_t i = 0; i < width; ++i) out.push_back(uint8_t(v >> (8 * i)));
    };
    if (t.value_mode == 1 || t.value_mode == 2) le(t.value, 8);
    if (t.token_mode == 2) out.insert(out.end(), t.token.begin(), t.token.end());
    le(t.branch_count, 1);
    le(t.mask, 2);
    le(t.stack_mask, 2);
    le(t.state_mode, 1);
    le(t.output_mode, 1);
    if (t.state_mode == 1)
        out.insert(out.end(), t.state_root.begin(), t.state_root.end());
    if (t.output_mode == 1) le(t.output_index, 2);
    for (const auto &b : t.branches) out.insert(out.end(), b.begin(), b.end());
    if (t.paths_mode == 1) {
        out.push_back(uint8_t(t.paths.size()));
        for (const auto &path : t.paths) {
            out.push_back(uint8_t(path.size()));
            out.insert(out.end(), path.begin(), path.end());
        }
    }
    return out;
}
void PushBytes(VmBytes &script, const VmBytes &data) {
    if (data.empty()) {
        script.insert(script.end(), {0x4c, 0x00}); // 0x00 is N(0)
    } else if (data.size() <= 75) {
        script.push_back(uint8_t(data.size()));
    } else {
        CHECK(data.size() <= 255);
        script.insert(script.end(), {0x4c, uint8_t(data.size())});
    }
    script.insert(script.end(), data.begin(), data.end());
}

void EnforceOutput() {
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    const VmProfile vm{4096, 16, 1024, 64, 16, 65536, 16, 100000};
    ChainId chain{};
    auto fill = [](uint8_t b) {
        Hash h;
        h.fill(b);
        return h;
    };
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x81);
    spend.sequence = UINT32_MAX;
    spend.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses = {BranchWitness{Hex("79794e"), {}, {}}};
    tx.inputs = {spend, mint};
    Output coin;
    coin.value = 200;
    coin.branches = {Hash{}, fill(0xb1)};
    coin.paths = {{0}, {1}};
    ResolvedCoins resolved{coin, std::nullopt};
    const Hash state = fill(0x5e);
    Output o0;  // native 100, two branches
    o0.value = 100;
    o0.branches = {fill(0xa0), fill(0xa1)};
    o0.paths = {{0}, {1}};
    Output o1;  // continuation of the spent coin (synced per run)
    o1.value = 200;
    Output o2;  // minted token with state
    o2.flags = 5;
    o2.value = 5;
    o2.branches = {fill(0xa0)};
    o2.paths = {{0}};
    o2.state_root = state;
    Output o3;  // native burn
    o3.flags = 2;
    o3.value = 7;
    o3.branches = {fill(0xa2)};
    tx.outputs = {o0, o1, o2, o3};
    VmCostProfile cost;
    cost.max_invocation_cost = 100000000;
    cost.structural_byte_cost = 1;
    for (auto &op : cost.opcode) op = {1, 1, 1};
    cost.opcode[0xeb].per_tx_output = 5;

    struct Run {
        VmChargedResult charged;
        DeferredRecords effects;
    };
    // Runs `script` as input `input` (0 spend, 1 mint) with fresh effects.
    auto run = [&](size_t input, const VmBytes &script,
                   std::vector<VmBytes> args = {}, bool sync = true) {
        tx.inputs[input].witnesses[0].script = script;
        tx.inputs[input].witnesses[0].arguments = args;
        resolved[0]->branches[0] = BranchLeaf(tx.inputs[0].witnesses[0].script);
        tx.inputs[1].prev_txid = BranchLeaf(tx.inputs[1].witnesses[0].script);
        tx.outputs[2].token_id = tx.inputs[1].prev_txid;
        if (sync) {
            tx.outputs[1].branches = resolved[0]->branches;
            tx.outputs[1].paths = resolved[0]->paths;
        }
        PositiveDelta delta{};
        delta[0] = 5;
        Run r;
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, input, 0,
                               input == 1 ? std::optional(delta)
                                          : std::nullopt};
        ctx.effects = &r.effects;
        r.charged = EvaluateVmCharged(script, args, vm, cost, 2, 4, &ctx);
        return r;
    };
    // `<template> <claim> eb [drop delta] TRUE`: ENFORCEOUTPUT pushes
    // nothing; it records the claim and its match mask.
    using Mask = std::vector<uint16_t>;
    auto script_for = [&](const TemplateSpec &t, uint64_t claim,
                          bool for_mint = false, const VmBytes &prefix = {}) {
        VmBytes script = prefix;
        PushBytes(script, EncodeTemplate(t));
        VmBytes claim_n(16);
        for (size_t i = 0; i < 8; ++i) claim_n[i] = uint8_t(claim >> (8 * i));
        PushBytes(script, claim_n);
        script.push_back(0xeb);
        if (for_mint) script.push_back(0x79);
        script.push_back(0x4e);
        return script;
    };
    auto expect_match = [&](const TemplateSpec &t, const Mask &mask,
                            size_t input = 0, std::vector<VmBytes> args = {},
                            const VmBytes &prefix = {}) {
        const auto r = run(input, script_for(t, 0, input == 1, prefix), args);
        if (r.charged.invocation.status != VmStatus::Success)
            throw std::runtime_error("ENFORCEOUTPUT expected a match: " +
                                     r.charged.invocation.error);
        const auto claims = ClaimsOf(r.effects);
        CHECK(claims.size() == 1 && claims[0].matches == mask);
        // The stack is left as the script left it: `TRUE` alone.
        CHECK(r.charged.invocation.final_stack.size() == 1);
        return r;
    };
    auto expect_error = [&](const TemplateSpec &t, const std::string &error,
                            size_t input = 0, std::vector<VmBytes> args = {},
                            const VmBytes &prefix = {}) {
        const auto r = run(input, script_for(t, 0, input == 1, prefix), args);
        if (r.charged.invocation.status != VmStatus::Invalid ||
            r.charged.invocation.error != error)
            throw std::runtime_error("ENFORCEOUTPUT expected '" + error +
                                     "', got: " + r.charged.invocation.error);
        CHECK(r.effects.Empty()); // staged effects are discarded on failure
    };
    const std::string none = "ENFORCEOUTPUT no matching output";

    // Value modes: OMIT, EXACT, MIN, FROM_STACK. The mask holds every
    // non-burn, stateless output the template matches.
    TemplateSpec any;
    expect_match(any, {0, 1});
    TemplateSpec exact;
    exact.value_mode = 1;
    exact.value = 200;
    expect_match(exact, {1});
    exact.value = 201;
    expect_error(exact, none);
    TemplateSpec min;
    min.value_mode = 2;
    min.value = 101;
    expect_match(min, {1});
    TemplateSpec from_stack;
    from_stack.value_mode = 3;
    expect_match(from_stack, {0}, 0, {}, Hex("10 64000000000000000000000000000000"));
    // Burn: only burn outputs match burn templates.
    TemplateSpec burn;
    burn.burn = true;
    expect_match(burn, {3});
    burn.value_mode = 1;
    burn.value = 8;
    expect_error(burn, none);
    // Tokens: NATIVE, EXACT (zero = native), SELF from the mint invocation.
    TemplateSpec token;
    token.state_mode = 2; // o2 carries state
    token.token_mode = 2;
    auto state_push = [&] {
        VmBytes p;
        PushBytes(p, VmBytes(state.begin(), state.end()));
        return p;
    };
    token.token = BranchLeaf(Hex("4e")); // not the minted id
    expect_error(token, none, 0, {}, state_push());
    token.token_mode = 3; // SELF: the mint's own token id
    {
        const auto r = expect_match(token, {2}, 1, {}, state_push());
        CHECK(AuthorizedOf(r.effects) == std::vector<uint16_t>{2});
    }
    TemplateSpec native = any;
    native.token_mode = 1;
    expect_match(native, {0, 1});
    native.token_mode = 2; // EXACT with a zero id means native
    expect_match(native, {0, 1});
    // Branch count and static/stack pins (stack roots pushed ascending).
    TemplateSpec pins;
    pins.branch_count = 2;
    pins.mask = 1;
    pins.branches = {fill(0xa0)};
    // o0's path {1} omits branch 0, so OMIT paths cannot pin it (below);
    // these pin cases state the paths explicitly.
    pins.paths_mode = 1;
    pins.paths = {{0}, {1}};
    expect_match(pins, {0});
    pins.branches = {fill(0xa2)};
    expect_error(pins, none);
    TemplateSpec stack_pins;
    stack_pins.branch_count = 2;
    stack_pins.stack_mask = 3;
    stack_pins.paths_mode = 1;
    stack_pins.paths = {{0}, {1}};
    VmBytes roots;
    PushBytes(roots, VmBytes(32, 0xa0)); // slot 0 (deeper)
    PushBytes(roots, VmBytes(32, 0xa1)); // slot 1 (top, popped first)
    expect_match(stack_pins, {0}, 0, {}, roots);
    VmBytes swapped;
    PushBytes(swapped, VmBytes(32, 0xa1));
    PushBytes(swapped, VmBytes(32, 0xa0));
    expect_error(stack_pins, none, 0, {}, swapped);
    // Three stack roots and a stack value: pop order value, roots, state.
    {
        TemplateSpec three;
        three.value_mode = 3;
        three.stack_mask = 0b111;
        three.branch_count = 3;
        three.paths_mode = 1;
        three.paths = {{0}, {1}, {2}};
        tx.outputs[0].branches = {fill(0xa0), fill(0xa1), fill(0xa3)};
        tx.outputs[0].paths = {{0}, {1}, {2}};
        VmBytes prefix;
        PushBytes(prefix, VmBytes(32, 0xa0));
        PushBytes(prefix, VmBytes(32, 0xa1));
        PushBytes(prefix, VmBytes(32, 0xa3));
        PushBytes(prefix, Number(100));
        expect_match(three, {0}, 0, {}, prefix);
        tx.outputs[0] = o0;
    }
    // OMIT paths requires every pinned root on every path: o0's path {1}
    // lacks branch 0, so pinning only slot 0 fails for o0.
    TemplateSpec omit_paths;
    omit_paths.mask = 1;
    omit_paths.branches = {fill(0xa0)};
    tx.outputs[0].paths = {{0, 1}};
    expect_match(omit_paths, {0});
    tx.outputs[0].paths = {{0}, {1}};
    expect_error(omit_paths, none);
    tx.outputs[0] = o0;
    // EXPLICIT paths.
    TemplateSpec explicit_paths;
    explicit_paths.paths_mode = 1;
    explicit_paths.paths = {{0}, {1}};
    expect_match(explicit_paths, {0, 1});
    explicit_paths.paths = {{0, 1}};
    expect_error(explicit_paths, none);
    // INHERIT: same paths and branch count as the spent coin; unpinned
    // branches must also match unless the wildcard bit is set.
    TemplateSpec inherit;
    inherit.paths_mode = 2;
    expect_match(inherit, {1});
    {
        auto script = script_for(inherit, 0);
        tx.inputs[0].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(script);
        tx.outputs[1].branches = resolved[0]->branches;
        tx.outputs[1].paths = resolved[0]->paths;
        tx.outputs[1].branches[1] = fill(0xc1); // changed unpinned branch
        CHECK(run(0, script, {}, false).charged.invocation.error == none);
        inherit.wildcard = true;
        // o0 has the coin's paths too, so a wildcard alone also matches
        // it; an output pin narrows the mask to output 1.
        inherit.output_mode = 1;
        inherit.output_index = 1;
        const auto wild = script_for(inherit, 0);
        tx.inputs[0].witnesses[0].script = wild;
        resolved[0]->branches[0] = BranchLeaf(wild);
        tx.outputs[1].branches[0] = resolved[0]->branches[0];
        const auto wild_run = run(0, wild, {}, false);
        if (wild_run.charged.invocation.status != VmStatus::Success)
            throw std::runtime_error("wildcard: " +
                                     wild_run.charged.invocation.error);
        inherit.wildcard = false;
        inherit.output_mode = 0;
        // Unpinned, the wildcard matches every output with the coin's
        // paths and branch count.
        TemplateSpec wild_first;
        wild_first.paths_mode = 2;
        wild_first.wildcard = true;
        expect_match(wild_first, {0, 1});
    }
    expect_error(inherit, "template inherit in mint", 1);
    // State modes: NONE skips stateful outputs; TEMPLATE/STACK authorize.
    TemplateSpec stateful;
    stateful.state_mode = 1;
    stateful.state_root = state;
    {
        const auto r = expect_match(stateful, {2});
        CHECK(AuthorizedOf(r.effects) == std::vector<uint16_t>{2});
    }
    stateful.state_root = fill(0x5f);
    expect_error(stateful, none);
    TemplateSpec stack_state;
    stack_state.state_mode = 2;
    expect_match(stack_state, {2}, 0, {}, state_push());
    expect_error(stack_state, "ENFORCEOUTPUT zero state", 0, {},
                 [&] { VmBytes p; PushBytes(p, VmBytes(32)); return p; }());
    // Output pinning: in the template or from the stack.
    TemplateSpec pinned = any;
    pinned.output_mode = 1;
    pinned.output_index = 1;
    expect_match(pinned, {1});
    pinned.output_index = 3; // a burn: no match
    expect_error(pinned, none);
    pinned.output_index = 4;
    expect_error(pinned, "introspection index out of range");
    TemplateSpec stack_pinned = any;
    stack_pinned.output_mode = 2;
    {
        VmBytes prefix;
        PushBytes(prefix, Number(1));
        expect_match(stack_pinned, {1}, 0, {}, prefix);
    }
    // Malformed templates are script errors.
    auto raw_error = [&](const VmBytes &raw, const std::string &error) {
        VmBytes script;
        PushBytes(script, raw);
        PushBytes(script, Number(0));
        script.insert(script.end(), {0xeb, 0x4e});
        const auto r = run(0, script);
        if (r.charged.invocation.error != error)
            throw std::runtime_error("template '" + error + "' got " +
                                     r.charged.invocation.error);
    };
    const VmBytes good = EncodeTemplate(any);
    for (size_t n = 0; n < good.size(); ++n)
        raw_error(VmBytes(good.begin(), good.begin() + n), "template truncated");
    auto trailing = good;
    trailing.push_back(0);
    raw_error(trailing, "template trailing bytes");
    TemplateSpec bad;
    bad.paths_mode = 3;
    raw_error(EncodeTemplate(bad), "template paths mode");
    bad = {};
    bad.state_mode = 3;
    raw_error(EncodeTemplate(bad), "template state mode");
    bad = {};
    bad.mask = 1;
    bad.stack_mask = 1;
    bad.branches = {fill(1)};
    raw_error(EncodeTemplate(bad), "template mask overlap");
    bad = {};
    bad.branch_count = 1;
    bad.mask = 2;
    bad.branches = {fill(1)};
    raw_error(EncodeTemplate(bad), "template mask beyond branch count");
    bad = {};
    bad.branch_count = 17;
    raw_error(EncodeTemplate(bad), "template branch count");
    bad = {};
    bad.state_mode = 1;
    raw_error(EncodeTemplate(bad), "template zero state root");
    bad = {};
    bad.burn = true;
    bad.paths_mode = 2;
    raw_error(EncodeTemplate(bad), "template burn inherits paths");
    bad.paths_mode = 1;
    bad.paths = {{0}};
    raw_error(EncodeTemplate(bad), "template burn with paths");
    // Claim range.
    {
        VmBytes script;
        PushBytes(script, good);
        VmBytes big(16, 0);
        big[8] = 1; // 2^64
        PushBytes(script, big);
        script.insert(script.end(), {0xeb, 0x4e});
        CHECK(run(0, script).charged.invocation.error ==
              "ENFORCEOUTPUT claim range");
    }

    // Claims are recorded, not consumed (I-11), and assigned by maximum
    // flow in phase 2. `any` matches o0 (100) and o1 (200).
    {
        const auto first = run(0, script_for(any, 60));
        CHECK(first.charged.invocation.status == VmStatus::Success);
        const auto second = run(0, script_for(any, 40));
        std::vector<DeferredRecords> total{first.effects, second.effects};
        std::string error;
        CHECK(PostCheck(tx.outputs, total, error) == false &&
              error == "state-output-unauthorized"); // o2 still unauthorized
        total[1].Merge(AuthorizeRecords({2}));
        CHECK(PostCheck(tx.outputs, total, error));
        // 60 + 40 + 1 exceeds o0 but fits o0 + o1: a first-match rule
        // would have failed here; the assignment uses o1's room.
        total.push_back(run(0, script_for(any, 1)).effects);
        CHECK(PostCheck(tx.outputs, total, error));
        // A claim pinned to o1 shares o1 with the flow: 100 + 200 fits.
        pinned.output_index = 1;
        total.push_back(run(0, script_for(pinned, 199)).effects);
        CHECK(PostCheck(tx.outputs, total, error));
        // One more unit of either kind is infeasible (301 > 300).
        total.push_back(run(0, script_for(any, 1)).effects);
        CHECK(!PostCheck(tx.outputs, total, error) &&
              error == "output-overclaimed");
    }
    // A failing invocation commits nothing: `<enforce> FALSE`.
    {
        VmBytes script;
        PushBytes(script, good);
        PushBytes(script, Number(9));
        script.insert(script.end(), {0xeb, 0x4d});
        const auto r = run(0, script);
        CHECK(r.charged.invocation.status == VmStatus::Invalid &&
              r.effects.Empty());
    }
    // I-10: any invocation may authorize state with a zero claim, so state
    // authorization alone is not authentication (documented weakness).
    {
        TemplateSpec forged;
        forged.state_mode = 1;
        forged.state_root = state;
        const auto r = run(0, script_for(forged, 0));
        CHECK(r.charged.invocation.status == VmStatus::Success &&
              AuthorizedOf(r.effects) == std::vector<uint16_t>{2});
    }
    // Without a transaction-effects accumulator: Unsupported.
    {
        const auto script = script_for(any, 0);
        tx.inputs[0].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(script);
        tx.outputs[1].branches = resolved[0]->branches;
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0,
                               std::nullopt};
        CHECK(EvaluateVmWithContext(script, {}, vm, ctx).status ==
              VmStatus::Unsupported);
    }
    // Static cost: a literal template gives an exact charge including the
    // per-output scan; a dynamic template is charged the worst case.
    {
        const auto r = run(0, script_for(any, 0));
        CHECK(r.charged.charged &&
              r.charged.accounting_cost == r.charged.invocation.executed_cost);
        VmCostProfile no_scan = cost;
        no_scan.opcode[0xeb].per_tx_output = 0;
        const auto script = script_for(any, 0);
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0,
                               std::nullopt};
        DeferredRecords effects;
        ctx.effects = &effects;
        const auto cheaper = EvaluateVmCharged(script, {}, vm, no_scan, 2, 4, &ctx);
        CHECK(cheaper.accounting_cost + 5 * 4 == r.charged.accounting_cost);
        // The charge is flat per transaction output: a template pinned to
        // one output pays the same, and the meter equals the static charge.
        TemplateSpec one = any;
        one.output_mode = 1;
        one.output_index = 1;
        const auto pinned = run(0, script_for(one, 0));
        CHECK(pinned.charged.invocation.status == VmStatus::Success);
        CHECK(pinned.charged.accounting_cost ==
              pinned.charged.invocation.executed_cost);
        const auto pinned_free = [&] {
            const auto s = script_for(one, 0);
            DeferredRecords e;
            ctx.effects = &e;
            return EvaluateVmCharged(s, {}, vm, no_scan, 2, 4, &ctx);
        }();
        CHECK(pinned_free.accounting_cost + 5 * 4 ==
              pinned.charged.accounting_cost);
        VmBytes dynamic = Hex("eb 4e");
        const auto d = run(0, dynamic, {good, Number(0)});
        CHECK(d.charged.invocation.status == VmStatus::Success &&
              d.charged.accounting_cost > d.charged.invocation.executed_cost);
    }
    // Example: a vault that may only be spent into an exact continuation
    // of itself carrying at least its own value
    // (`d0 d6` = UTXOVALUE(this input), FROM_STACK value, INHERIT paths).
    {
        TemplateSpec vault;
        vault.value_mode = 3;
        vault.paths_mode = 2;
        expect_match(vault, {1}, 0, {}, Hex("d0 d6"));
        tx.outputs[1].value = 199;
        const auto script = script_for(vault, 0, false, Hex("d0 d6"));
        tx.inputs[0].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(script);
        tx.outputs[1].branches = resolved[0]->branches;
        CHECK(run(0, script, {}, false).charged.invocation.error == none);
        tx.outputs[1].value = 200;
    }
}
void ChargedAccounting() {
    auto schedule = IllustrativeCost();
    auto charge = [&](const std::string &script,
                      const std::vector<VmBytes> &args = {},
                      uint16_t inputs = 0, uint16_t outputs = 0) {
        return EvaluateVmCharged(Hex(script), args, PROFILE, schedule, inputs,
                                 outputs);
    };
    auto hash = charge("03616263b8");
    CHECK(hash.charged && hash.accounting_cost == 45 &&
          hash.enforcement_cost == 45 &&
          hash.invocation.executed_cost == 45);
    auto underflow = charge("b8");
    CHECK(underflow.charged && underflow.accounting_cost == 1282);
    auto loop = charge("4e69796a4e");
    CHECK(loop.charged && loop.accounting_cost == 74 &&
          loop.invocation.status == VmStatus::Success &&
          loop.invocation.executed_cost == 74);
    auto loop_five = charge("5269796a4e");
    CHECK(loop_five.charged && loop_five.accounting_cost == 56 + 5 * 18 &&
          loop_five.invocation.status == VmStatus::Success &&
          loop_five.invocation.executed_cost == 56 + 5 * 18);
    auto loop_dynamic = charge("69796a4e", {Number(1)});
    CHECK(loop_dynamic.charged && loop_dynamic.accounting_cost == 4646 &&
          loop_dynamic.invocation.status == VmStatus::Success &&
          loop_dynamic.invocation.executed_cost == 56);
    auto loop_break = charge("5269794e6b6a4e");
    CHECK(loop_break.charged &&
          loop_break.invocation.status == VmStatus::Success &&
          loop_break.invocation.executed_cost > 0 &&
          loop_break.invocation.executed_cost < loop_break.accounting_cost);
    auto ignored_suffix = charge("5e4cfd");
    CHECK(ignored_suffix.charged && ignored_suffix.accounting_cost == 3 &&
          ignored_suffix.invocation.status == VmStatus::AutomaticSuccess &&
          ignored_suffix.invocation.executed_cost == 3);
    CHECK(!charge("4cfd5e").charged); // bad push before success
    auto skipped = charge("0061b8634e64");
    CHECK(skipped.charged && skipped.accounting_cost > 128 &&
          skipped.invocation.status == VmStatus::Success &&
          skipped.invocation.executed_cost > 0 &&
          skipped.invocation.executed_cost < skipped.accounting_cost);
    // Merkle folding adds a conservative selected hash charge for every
    // bounded proof step. An unknown selector takes the maximum step price.
    const VmBytes leaf(32), empty, two_steps(64);
    auto sorted_zero = charge("00c0794e", {leaf, empty});
    auto sorted_two = charge("00c0794e", {leaf, two_steps});
    auto sorted_sha = charge("4fc0794e", {leaf, two_steps});
    auto sorted_unknown = charge("c0794e", {leaf, two_steps, Number(0)});
    CHECK(sorted_zero.charged && sorted_two.charged && sorted_sha.charged &&
          sorted_unknown.charged);
    CHECK(sorted_two.accounting_cost - sorted_zero.accounting_cost ==
          64 + 2 * (1 + 96 + 32));
    CHECK(sorted_two.accounting_cost - sorted_sha.accounting_cost ==
          2 * (96 - 64));
    CHECK(sorted_two.accounting_cost - sorted_unknown.accounting_cost ==
          1 + 16 + 1); // omitted N(0) push and its structural byte
    schedule.max_invocation_cost = 44;
    CHECK(!charge("03616263b8").charged); // cap checked before execution
    schedule.max_invocation_cost = 2;
    CHECK(!charge("5e4cfd").charged);
    schedule.max_invocation_cost = 3;
    CHECK(charge("5e4cfd").charged);
    // A zero-bound body can exceed the invocation cap before multiplication;
    // only the complete charge is capped, while every u128 intermediate is
    // still checked. The same body with one input exceeds the cap.
    schedule = IllustrativeCost();
    schedule.max_invocation_cost = 24;
    schedule.max_invocation_cost = 10000000;
    const auto zero_cost = charge("0069794e796a4e").accounting_cost;
    const auto one_cost = charge("4e69794e796a4e").accounting_cost;
    // Old fused-header charges (24, 76) plus the bound push and ENUMERATE's
    // 16-byte operand.
    CHECK(zero_cost == 24 + 34 && one_cost == 76 + 34);
    schedule.max_invocation_cost = zero_cost;
    auto zero_bound = charge("0069794e796a4e");
    CHECK(zero_bound.charged && zero_bound.accounting_cost == zero_cost &&
          zero_bound.invocation.status == VmStatus::Success);
    auto one_bound = charge("4e69794e796a4e");
    CHECK(!one_bound.charged &&
          one_bound.invocation.status == VmStatus::Invalid);
    schedule.max_invocation_cost = one_cost;
    one_bound = charge("4e69794e796a4e");
    CHECK(one_bound.charged && one_bound.accounting_cost == one_cost &&
          one_bound.invocation.status == VmStatus::Success);
    schedule = IllustrativeCost();
    schedule.opcode[0xbb].base = 0;
    CHECK(charge("5e").invocation.status == VmStatus::Unsupported);
    schedule = IllustrativeCost();
    schedule.max_invocation_cost = ~VmCostUnits(0);
    schedule.opcode[0xb8].per_operand_byte = UINT64_MAX;
    VmProfile huge = PROFILE;
    huge.max_element_bytes = SIZE_MAX;
    auto rejected_profile = EvaluateVmCharged(Hex("b8"), {}, huge, schedule);
    CHECK(!rejected_profile.charged &&
          rejected_profile.invocation.error == "invalid explicit VM profile");
}
// `TXINPUTCOUNT|TXOUTPUTCOUNT ENUMERATE` is the only input/output loop. Its
// static bound is min(256, count), so it charges exactly what a literal bound
// of the same count charges (the old fused 67/68 charge plus the count push
// and ENUMERATE's operand).
void EnumerateIdiom() {
    auto schedule = IllustrativeCost();
    // A count of 256 may occupy the full numeric width. The per-byte
    // schedule must cover the bytes consumed, even for a padded count.
    const VmProfile wide{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    VmBytes count_bytes(VM_MAX_NUMERIC_BYTES);
    count_bytes[1] = 1;
    const auto padded = EvaluateVmCharged(Hex("69796a4e"), {count_bytes},
                                          wide, schedule, 1, 1);
    CHECK(padded.charged && padded.invocation.status == VmStatus::Success);
    CHECK(padded.invocation.executed_cost == padded.accounting_cost);

    // With no stack bound, the count defaults to the numeric width even
    // under a smaller custom element limit. Isolate its operand charge.
    auto flat_count = schedule;
    flat_count.opcode[0x69] = {1, 0, 1};
    const auto missing = EvaluateVmCharged(Hex("69796a4e"), {}, PROFILE,
                                            schedule, 1, 1);
    const auto flat = EvaluateVmCharged(Hex("69796a4e"), {}, PROFILE,
                                         flat_count, 1, 1);
    CHECK(missing.charged && flat.charged);
    CHECK(missing.accounting_cost == flat.accounting_cost + VM_MAX_NUMERIC_BYTES);
    auto charge = [&](const std::string &script, uint16_t inputs,
                      uint16_t outputs = 0) {
        return EvaluateVmCharged(Hex(script), {}, PROFILE, schedule, inputs,
                                 outputs);
    };
    auto literal = [](unsigned n) {
        VmBytes push(16);
        push[0] = uint8_t(n);
        push[1] = uint8_t(n >> 8);
        std::string hex = "10";
        const char *digits = "0123456789abcdef";
        for (auto b : push) {
            hex.push_back(digits[b >> 4]);
            hex.push_back(digits[b & 15]);
        }
        return hex;
    };
    for (unsigned count : {0u, 1u, 2u, 255u, 256u}) {
        const auto idiom = charge("c969794e796a4e", uint16_t(count));
        CHECK(idiom.charged && idiom.invocation.status == VmStatus::Success);
        // A one-byte constant costs what TXINPUTCOUNT costs.
        if (count <= 16) {
            VmBytes script = Hex("69794e796a4e");
            script.insert(script.begin(), uint8_t(count ? 0x4d + count : 0));
            const auto constant =
                EvaluateVmCharged(script, {}, PROFILE, schedule, 0, 0);
            CHECK(constant.accounting_cost == idiom.accounting_cost);
        }
        // A 16-byte literal push differs only by its 16 extra script bytes.
        const auto pushed = charge(literal(count) + "69794e796a4e", 0);
        CHECK(pushed.accounting_cost == idiom.accounting_cost + 16);
        // Executed cost equals the static bound for this straight body.
        CHECK(idiom.invocation.executed_cost == idiom.accounting_cost);
    }
    CHECK(charge("c969794e796a4e", 1).accounting_cost == 76 + 34);
    // The static bound saturates at 256; at runtime 257 is out of range.
    const auto over = charge("c969794e796a4e", 257);
    CHECK(over.charged &&
          over.accounting_cost == charge("c969794e796a4e", 256).accounting_cost &&
          over.invocation.status == VmStatus::Invalid &&
          over.invocation.error == "loop bound");
    // Output idiom and nesting: both bounds come from the transaction.
    const auto nested = charge("c969ca69796a796a4e", 3, 4);
    const auto nested_constant = charge("5069 5169 796a796a4e", 0, 0);
    CHECK(nested.invocation.status == VmStatus::Success &&
          nested.accounting_cost == nested_constant.accounting_cost);
    // Only the instruction immediately before ENUMERATE counts.
    const auto separated = charge("c960 69794e796a4e", 1);
    CHECK(separated.accounting_cost > charge("c969794e796a4e", 256).accounting_cost);
    // Three nested loops never decode, whatever their bounds.
    Expect("c969c969c9696a6a6a4e", VmStatus::Invalid, {}, PROFILE, 1);
}
// BREAK (6b) pops N(depth) and always exits `depth` enclosing loops.
// COND_BREAK (6d) pops N(depth), then Boolean(cond), and exits only when the
// condition is N(1). Both require 1 <= depth <= the number of active loops,
// and COND_BREAK checks that before it reads the condition. Every status and
// every static charge asserted here was first obtained from the Python
// reference model (lotus_v2_reference.vm and .vm_cost).
void BreakAndCondBreak() {
    auto error_of = [](const char *script,
                       const std::vector<VmBytes> &args = {}) {
        const auto result = EvaluateVm(Hex(script), args, PROFILE);
        CHECK(result.status == VmStatus::Invalid);
        return result.error;
    };

    // BREAK. acc=0; up to 3 iterations of acc+=1, each followed by BREAK 1.
    Expect("00 5069 7998 4e6b 6a 4ea7 4e", VmStatus::Success);
    Expect("00 5069 7998 4e6b 66 6a 4ea7 4e", VmStatus::Success); // rest skipped
    // Depth 2 leaves both loops after one body; depth 1 leaves the inner
    // loop only, so the outer loop runs both of its iterations.
    Expect("00 4f69 79 4f69 7998 4f6b 6a6a 4ea7 4e", VmStatus::Success);
    Expect("00 4f69 79 4f69 7998 4e6b 6a6a 4fa7 4e", VmStatus::Success);
    // BREAK takes no condition: the item beneath the depth stays on the
    // stack, and a false one does not keep the loop running.
    Expect("4e69 79 4e 4e6b 6a", VmStatus::Success);
    CHECK(error_of("4e69 79 00 4e6b 6a 4e") == "unclean final stack");
    // Depth 0, a negative depth, a depth beyond the nesting, and BREAK
    // outside any loop (directly or inside a taken IF) all fail.
    for (const auto &bad : {"4e69 79 006b 6a 4e", "4e69 79 4d6b 6a 4e",
                            "4e69 79 4f6b 6a 4e", "4e6b 4e", "4e6b",
                            "4e 61 4e6b 64 4e"})
        CHECK(error_of(bad) == "BREAK depth");
    CHECK(error_of("4e69 79 6b 6a 4e") == "stack underflow");
    CHECK(error_of("6b") == "stack underflow");
    CHECK(error_of("4e69 79 0101 6b 6a 4e") == "operand is not N");
    // Skipped arms and zero-iteration loops never execute it.
    Expect("00 61 4d6b 64 4e", VmStatus::Success);
    Expect("00 69 4d6b 6a 4e", VmStatus::Success);

    // COND_BREAK with a false condition runs all three iterations; with a
    // true one it stops after the first.
    Expect("00 5069 7998 004e6d 6a 50a7 4e", VmStatus::Success);
    Expect("00 5069 7998 4e4e6d 6a 4ea7 4e", VmStatus::Success);
    Expect("00 5069 7998 4e4e6d 66 6a 4ea7 4e", VmStatus::Success);
    CHECK(error_of("00 5069 7998 004e6d 66 6a 4e") == "RETURN");
    // Depth 2 leaves both loops; with cond 0 all four bodies run.
    Expect("00 4f69 79 4f69 7998 4e4f6d 6a6a 4ea7 4e", VmStatus::Success);
    Expect("00 4f69 79 4f69 7998 004f6d 6a6a 51a7 4e", VmStatus::Success);
    Expect("00 4f69 79 4f69 7998 4e4e6d 6a6a 4fa7 4e", VmStatus::Success);
    // A depth out of range fails whatever the condition is, and before the
    // condition is read: a missing condition still reports the depth.
    for (const auto &bad : {"4e69 79 004f6d 6a 4e", "4e69 79 00006d 6a 4e",
                            "4e69 79 4e4d6d 6a 4e", "4e69 79 4e4f6d 6a 4e",
                            "4e69 79 4f6d 6a 4e", "004e6d 4e", "4e4e6d 4e",
                            "4e 61 004e6d 64 4e"})
        CHECK(error_of(bad) == "COND_BREAK depth");
    // Non-Boolean conditions fail; so does a missing operand.
    for (const auto &bad : {"4e69 79 4f4e6d 6a 4e", "4e69 79 4d4e6d 6a 4e"})
        CHECK(error_of(bad) == "noncanonical Boolean");
    VmBytes long_true(17);
    long_true[0] = 1;
    CHECK(error_of("4e69 79 7a 4e6d 6a 794e", {long_true}) ==
          "noncanonical Boolean");
    CHECK(error_of("4e69 79 4e6d 6a 4e") == "stack underflow");
    CHECK(error_of("6d") == "stack underflow");
    Expect("00 61 4d4d6d 64 4e", VmStatus::Success);
    Expect("00 69 4d4d6d 6a 4e", VmStatus::Success);

    // 0x6d is an assigned opcode. While it was unassigned, any script
    // containing it succeeded without running, whatever the witness.
    for (const auto &script : {"6d", "4e4e6d", "6d4c", "666d", "00616d644e"})
        CHECK(EvaluateVm(Hex(script), {}, PROFILE).status !=
              VmStatus::AutomaticSuccess);
    CHECK(ClassifyVmOpcode(0x6b) == VmOpcodeClass::Assigned &&
          ClassifyVmOpcode(0x6d) == VmOpcodeClass::Assigned &&
          ClassifyVmOpcode(0x6e) == VmOpcodeClass::Success);

    // Three scripts from a consensus review, with their static charge under
    // the illustrative schedule and under the approved one.
    //   4e4e6d            ONE ONE COND_BREAK outside a loop: bad depth.
    //   4e697a4e4e6d6a4e  one iteration: DUP, then a taken COND_BREAK, so
    //                     two copies of the index remain beneath the final ONE.
    //   4e697a4e6b6a4e    the same with BREAK.
    const auto illustrative = IllustrativeCost();
    const auto approved = ApprovedVmCostProfile(10'000'000);
    struct Reviewed {
        const char *script;
        const char *error;
        unsigned illustrative_cost, approved_cost;
    };
    for (const Reviewed &c :
         {Reviewed{"4e4e6d", "COND_BREAK depth", 70, 9},
          Reviewed{"4e697a4e4e6d6a4e", "unclean final stack", 6448, 28},
          Reviewed{"4e697a4e6b6a4e", "unclean final stack", 5166, 24}}) {
        const auto a = EvaluateVmCharged(Hex(c.script), {}, PROFILE, illustrative);
        const auto b = EvaluateVmCharged(Hex(c.script), {}, PROFILE, approved);
        CHECK(a.charged && a.invocation.status == VmStatus::Invalid &&
              a.invocation.error == c.error &&
              a.accounting_cost == c.illustrative_cost);
        CHECK(b.charged && b.invocation.status == VmStatus::Invalid &&
              b.invocation.error == c.error &&
              b.accounting_cost == c.approved_cost);
    }

    // Static charges of scripts that succeed, in both schedules.
    struct Priced {
        const char *script;
        unsigned illustrative_cost, approved_cost;
    };
    for (const Priced &c :
         {Priced{"5269794e6b6a4e", 318, 48},     // BREAK
          Priced{"5269794e4e6d6a4e", 484, 59},   // COND_BREAK, taken
          Priced{"00 5069 7998 4e6b 6a 4ea7 4e", 384, 54},
          Priced{"00 5069 7998 004e6d 6a 50a7 4e", 484, 61},
          Priced{"00 5069 7998 4e4e6d 6a 4ea7 4e", 484, 61},
          Priced{"00 4f69 79 4f69 7998 4f6b 6a6a 4ea7 4e", 577, 82},
          Priced{"00 4f69 79 4f69 7998 004f6d 6a6a 51a7 4e", 710, 91}}) {
        const auto a = EvaluateVmCharged(Hex(c.script), {}, PROFILE, illustrative);
        const auto b = EvaluateVmCharged(Hex(c.script), {}, PROFILE, approved);
        CHECK(a.charged && a.invocation.status == VmStatus::Success &&
              a.accounting_cost == c.illustrative_cost);
        CHECK(b.charged && b.invocation.status == VmStatus::Success &&
              b.accounting_cost == c.approved_cost);
    }

    // A COND_BREAK that falls through leaves a straight-line body, which is
    // charged exactly, work after the opcode included.
    const auto fall = EvaluateVmCharged(
        Hex("00 5069 7998 004e6d 03616263b879 6a 50a7 4e"), {}, PROFILE,
        illustrative);
    CHECK(fall.charged && fall.invocation.status == VmStatus::Success &&
          fall.accounting_cost == 709 &&
          fall.invocation.executed_cost == fall.accounting_cost);
    // A taken exit runs less than the static charge, for either opcode.
    for (const auto &script : {"00 5069 7998 4e4e6d 03616263b879 6a 4ea7 4e",
                               "00 5069 7998 4e6b 03616263b879 6a 4ea7 4e"}) {
        const auto taken =
            EvaluateVmCharged(Hex(script), {}, PROFILE, illustrative);
        CHECK(taken.charged && taken.invocation.status == VmStatus::Success &&
              taken.invocation.executed_cost < taken.accounting_cost);
    }
}
void AuthenticatedPayment() {
    const auto wire =
        Hex("07000000000000000000000001000100"
            "1111111111111111111111111111111111111111111111111111111111111111"
            "00000000ffffffff0100012220f9308a019258c31049344f85f89d5229b531c845"
            "836f99b08601f113bce036f9bb000140"
            "09e6e53f26ae3e88e7285ccd2b575765701337b6768ba6d3101ccd313160d97850"
            "36a837fcf9870de0bf5f32bdd94a016518ada0623ccfd164ef9a0f85f63ae0"
            "00e803000000000000015a4ea0e3643f8db37b6c44cf8b43426a4b54cabaa6e460"
            "bd25f2dc9e454facd3010100");
    const auto coin_wire = Hex("00d007000000000000015a4ea0e3643f8db37b6c44cf8b4"
                               "3426a4b54cabaa6e460bd25f2dc9e454facd3010100");
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    Transaction tx;
    Output coin;
    std::string error;
    CHECK(DecodeTransaction(wire, tx_profile, tx, error));
    CHECK(DecodeOutput(coin_wire, coin, error));
    ResolvedCoins resolved{coin};
    ChainId chain{};
    for (size_t i = 0; i < 32; ++i)
        chain[i] = uint8_t(i);
    VmExecutionContext context{tx, tx_profile, chain,       resolved,
                               0,  0,          std::nullopt};
    auto &witness = tx.inputs[0].witnesses[0];
    const auto original_args = witness.arguments;
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    const auto charged_payment =
        EvaluateVmCharged(witness.script, witness.arguments, PROFILE,
                          IllustrativeCost(), 0, 0, &context);
    CHECK(charged_payment.charged &&
          charged_payment.invocation.status == VmStatus::Success &&
          charged_payment.accounting_cost == charged_payment.enforcement_cost);
    witness.arguments[0].push_back(1); // explicit partial signing mode
    const auto partial_charge =
        EvaluateVmCharged(witness.script, witness.arguments, PROFILE,
                          IllustrativeCost(), 0, 0, &context);
    CHECK(partial_charge.charged &&
          partial_charge.accounting_cost ==
              charged_payment.accounting_cost + 1 &&
          partial_charge.invocation.status == VmStatus::Invalid);
    witness.arguments = original_args;
    auto wrong_args = witness.arguments;
    wrong_args[0][0] ^= 1;
    CHECK(EvaluateVmWithContext(witness.script, wrong_args, PROFILE, context)
              .status == VmStatus::OperationalError);
    witness.arguments = wrong_args;
    const auto nullfail_res =
        EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                              context);
    // The failing signature pushes false, which leaves an unclean stack.
    CHECK(nullfail_res.status == VmStatus::Invalid &&
          nullfail_res.error == "unclean final stack");
    // A CHECKSIG that is the last instruction is deferred to the batch
    // collector, which rejects the corrupted signature in VerifyAll() /
    // FirstFailingIndex().
    BatchSigCollector bad_batch;
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context, &bad_batch)
              .status == VmStatus::Success);
    CHECK(bad_batch.Size() == 1 && !bad_batch.VerifyAll());
    CHECK(bad_batch.FirstFailingIndex() == std::optional<size_t>{0});
    witness.arguments = original_args;
    BatchSigCollector good_batch;
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context, &good_batch)
              .status == VmStatus::Success);
    CHECK(good_batch.Size() == 1 && good_batch.VerifyAll());
    // An empty signature and a correctly sized failing one both push false
    // (P01): CHECKSIG NOT succeeds, CHECKSIGVERIFY fails.
    const auto original_script = witness.script;
    witness.script =
        Hex("20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9bb9c");
    witness.arguments = {VmBytes{}};
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    witness.arguments = wrong_args;
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    witness.script =
        Hex("20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9bc4e");
    witness.arguments = {VmBytes{}};
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .error == "CHECKSIGVERIFY false");
    witness.script = original_script;
    witness.arguments = original_args;
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(Hex("5e"), witness.arguments, PROFILE, context)
              .status == VmStatus::OperationalError);
    witness.script = Hex("5e");
    witness.siblings.clear();
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::AutomaticSuccess);
    const auto charged_success =
        EvaluateVmCharged(witness.script, witness.arguments, PROFILE,
                          IllustrativeCost(), 0, 0, &context);
    CHECK(charged_success.charged && charged_success.accounting_cost == 1 &&
          charged_success.invocation.status == VmStatus::AutomaticSuccess);
    auto wrong_success_args = witness.arguments;
    wrong_success_args.push_back(Hex("00"));
    CHECK(!EvaluateVmCharged(witness.script, wrong_success_args, PROFILE,
                             IllustrativeCost(), 0, 0, &context)
               .charged);
    witness.script = Hex("00f2e8"); // output 0 requires this branch root
    witness.arguments.clear();
    const auto root = BranchLeaf(witness.script);
    resolved[0]->branches[0] = root;
    tx.outputs[0].branches[0] = root;
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    tx.outputs[0].branches[0].front() ^= 1;
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Invalid);

    VmBytes sighash_script = Hex("00c28c10");
    const auto thirty_two = Number(32);
    sighash_script.insert(sighash_script.end(), thirty_two.begin(),
                          thirty_two.end());
    const auto finish = Hex("a68079");
    sighash_script.insert(sighash_script.end(), finish.begin(), finish.end());
    witness.script = sighash_script;
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    witness.script = Hex("00c200c291"); // two prepared messages, one snapshot
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    witness.script = Hex("cb0091"); // cached mint count for this invocation
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    witness.script = Hex("50c2"); // mode 03 rejects
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Invalid);

    witness.script = Hex("b820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb"
                         "410ff61f20015ad91");
    witness.arguments = {Hex("616263")};
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Success);
    witness.arguments = {Hex("616264")};
    CHECK(EvaluateVmWithContext(witness.script, witness.arguments, PROFILE,
                                context)
              .status == VmStatus::Invalid);

    Input mint;
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses.push_back(BranchWitness{Hex("5e"), {}, {}});
    mint.prev_txid = BranchLeaf(mint.witnesses[0].script);
    tx.inputs.push_back(mint);
    resolved.push_back(std::nullopt);
    PositiveDelta delta{};
    delta[0] = 1;
    VmExecutionContext mint_context{tx, tx_profile, chain, resolved,
                                    1,  0,          delta};
    CHECK(EvaluateVmWithContext(mint.witnesses[0].script, {}, PROFILE,
                                mint_context)
              .status == VmStatus::AutomaticSuccess);
    VmProfile underfunded = PROFILE;
    underfunded.max_vm_bytes = 15;
    CHECK(EvaluateVmWithContext(mint.witnesses[0].script, {}, underfunded,
                                mint_context)
              .status == VmStatus::Invalid);
}
// P01 "Exact CHECKSIG message" and validation.md "Signature-operand cases":
// a signature verifies only if it is exactly 64 bytes, or 65 bytes ending in
// mode 01 or 02, and passes BIP340. Every other operand (any other length,
// the empty one included, or another mode byte) and every correctly framed
// signature that fails is a signature that does not verify: CHECKSIG pushes
// false and CHECKSIGVERIFY fails. A malformed key is a script error in both.
// A batch collector must not change what a script observes.
void ChecksigOperandCases() {
    const auto wire =
        Hex("07000000000000000000000001000100"
            "1111111111111111111111111111111111111111111111111111111111111111"
            "00000000ffffffff0100012220f9308a019258c31049344f85f89d5229b531c845"
            "836f99b08601f113bce036f9bb000140"
            "09e6e53f26ae3e88e7285ccd2b575765701337b6768ba6d3101ccd313160d97850"
            "36a837fcf9870de0bf5f32bdd94a016518ada0623ccfd164ef9a0f85f63ae0"
            "00e803000000000000015a4ea0e3643f8db37b6c44cf8b43426a4b54cabaa6e460"
            "bd25f2dc9e454facd3010100");
    const auto coin_wire = Hex("00d007000000000000015a4ea0e3643f8db37b6c44cf8b4"
                               "3426a4b54cabaa6e460bd25f2dc9e454facd3010100");
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    Transaction tx;
    Output coin;
    std::string error;
    CHECK(DecodeTransaction(wire, tx_profile, tx, error));
    CHECK(DecodeOutput(coin_wire, coin, error));
    ResolvedCoins resolved{coin};
    ChainId chain{};
    for (size_t i = 0; i < 32; ++i)
        chain[i] = uint8_t(i);
    VmExecutionContext context{tx, tx_profile, chain,       resolved,
                               0,  0,          std::nullopt};
    auto &witness = tx.inputs[0].witnesses[0];
    auto run = [&](const VmBytes &script, const VmBytes &signature,
                   BatchSigCollector *batch = nullptr) {
        witness.script = script;
        witness.arguments = {signature};
        resolved[0]->branches[0] = BranchLeaf(script);
        return EvaluateVmWithContext(witness.script, witness.arguments,
                                     PROFILE, context, batch);
    };
    const std::string key =
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    // A 32-byte x coordinate with no point on the curve (BIP340 vectors).
    const std::string off_curve =
        "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34";
    const VmBytes checksig_not = Hex("20" + key + "bb9c");
    const VmBytes checksig_verify = Hex("20" + key + "bc4e");
    const VmBytes bad_key_not = Hex("20" + off_curve + "bb9c");
    const VmBytes short_key_not = Hex("1f" + key.substr(2) + "bb9c");

    auto sized = [](size_t n, uint8_t fill, std::optional<uint8_t> last = {}) {
        VmBytes out(n, fill);
        if (last) out.back() = *last;
        return out;
    };
    // Signatures that do not verify, malformed or failing: CHECKSIG pushes
    // false, so NOT makes the script succeed, with or without a batch.
    std::vector<VmBytes> failing{
        VmBytes{},          sized(1, 0x11),     sized(63, 0x11),
        sized(66, 0x11),    sized(65, 0x11, 0), sized(65, 0x11, 3),
        sized(65, 0x11, 0xff), sized(128, 0x11),
        sized(64, 0x00),    sized(64, 0xff),    sized(64, 0x11),
        sized(65, 0x11, 1), sized(65, 0x11, 2), sized(65, 0xff, 1)};
    for (const auto &signature : failing) {
        const auto result = run(checksig_not, signature);
        CHECK(result.status == VmStatus::Success);
        BatchSigCollector batch;
        CHECK(run(checksig_not, signature, &batch).status ==
              VmStatus::Success);
        CHECK(batch.Empty());
        const auto verify = run(checksig_verify, signature);
        CHECK(verify.status == VmStatus::Invalid);
        CHECK(verify.error == "CHECKSIGVERIFY false");
    }
    // An invalid key is a script error even with a well-framed signature.
    for (const auto &script : {bad_key_not, short_key_not}) {
        CHECK(run(script, sized(64, 0x11)).error == "CHECKSIG key encoding");
        CHECK(run(script, VmBytes{}).error == "CHECKSIG key encoding");
    }
    // A valid signature on a CHECKSIG that is not the last instruction:
    // with and without a batch collector the script sees true.
    std::array<uint8_t, 32> secret{};
    secret[31] = 1; // secret key 1: the x-only key is the generator's x
    const VmBytes gen_not_not =
        Hex("2079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            "bb9c9c");
    witness.script = gen_not_not;
    resolved[0]->branches[0] = BranchLeaf(gen_not_not);
    Hash message;
    CHECK(SigningMessage(tx, tx_profile, chain, resolved, 0, 0, 0,
                         std::nullopt, message, error));
    std::vector<uint8_t> signature;
    CHECK(SignBip340Message(secret, message, 0, {}, signature, error));
    CHECK(run(gen_not_not, signature).status == VmStatus::Success);
    BatchSigCollector batch;
    CHECK(run(gen_not_not, signature, &batch).status == VmStatus::Success);
    CHECK(batch.VerifyAll());
    auto flipped = signature;
    flipped[10] ^= 1;
    CHECK(run(gen_not_not, flipped).status == VmStatus::Invalid);
    BatchSigCollector flipped_batch;
    CHECK(run(gen_not_not, flipped, &flipped_batch).status ==
          VmStatus::Invalid);

    // A 2-of-3 counted with CHECKSIG: a signer who does not sign may supply
    // any operand, 64 zero bytes or the empty one; its CHECKSIG pushes false
    // and the two valid signatures satisfy the threshold.
    //   <k1> CHECKSIG SWAP <k2> CHECKSIG ADD SWAP <k3> CHECKSIG ADD 2 NUMEQUAL
    const std::string k1 =
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const std::string k2 =
        "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const VmBytes two_of_three = Hex("20" + k1 + "bb80" + "20" + k2 + "bb9e80" +
                                     "20" + key + "bb9e4fa6");
    witness.script = two_of_three;
    resolved[0]->branches[0] = BranchLeaf(two_of_three);
    CHECK(SigningMessage(tx, tx_profile, chain, resolved, 0, 0, 0,
                         std::nullopt, message, error));
    auto sign = [&](uint8_t secret_byte) {
        std::array<uint8_t, 32> sk{};
        sk[31] = secret_byte;
        std::vector<uint8_t> sig;
        CHECK(SignBip340Message(sk, message, 0, {}, sig, error));
        return sig;
    };
    const VmBytes s1 = sign(1), s3 = sign(3), zero(64, 0x00);
    auto multisig = [&](const VmBytes &a, const VmBytes &b, const VmBytes &c,
                        BatchSigCollector *batch = nullptr) {
        // The first CHECKSIG takes the top argument: k1's signature.
        witness.arguments = {c, b, a};
        return EvaluateVmWithContext(witness.script, witness.arguments,
                                     PROFILE, context, batch);
    };
    CHECK(multisig(s1, zero, s3).status == VmStatus::Success);
    {
        BatchSigCollector multisig_batch;
        CHECK(multisig(s1, zero, s3, &multisig_batch).status ==
              VmStatus::Success);
        CHECK(multisig_batch.VerifyAll());
    }
    CHECK(multisig(zero, zero, s3).status != VmStatus::Success);
    CHECK(multisig(s1, VmBytes{}, s3).status == VmStatus::Success);
    CHECK(multisig(VmBytes{}, VmBytes{}, s3).status == VmStatus::Invalid);
}
void AuthenticatedFieldSizeHints() {
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x55);
    spend.sequence = UINT32_MAX;
    spend.witnesses.push_back(BranchWitness{Hex("00e775"), {}, {}});
    tx.inputs.push_back(spend);
    Output coin;
    coin.value = 2000;
    coin.branches = {BranchLeaf(spend.witnesses[0].script), Hash32{}};
    coin.branches[1].fill(0x66);
    coin.paths = {{0}};
    ResolvedCoins resolved{coin};
    Output created = coin;
    created.value = 1000;
    tx.outputs.push_back(created);
    VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0, std::nullopt};
    std::vector<uint8_t> encoded;
    std::string error;
    CHECK(EncodeOutput(created, encoded, error));
    const size_t output_bytes = encoded.size();
    CHECK(EncodeOutput(coin, encoded, error));
    const size_t coin_bytes = encoded.size();
    auto charge = [&](std::map<uint8_t, std::vector<size_t>> hints) {
        auto schedule = IllustrativeCost();
        schedule.field_sizes = std::move(hints);
        const auto &witness = tx.inputs[0].witnesses[0];
        return EvaluateVmCharged(witness.script, witness.arguments, PROFILE,
                                 schedule, 0, 0, &ctx);
    };
    auto rejected = [&](const VmChargedResult &result, const char *message) {
        return !result.charged &&
               result.invocation.status == VmStatus::OperationalError &&
               result.invocation.error == message;
    };
    std::map<uint8_t, std::vector<size_t>> derived;
    std::string derive_error;
    CHECK(DeriveFieldSizes(ctx, derived, derive_error));
    CHECK(derived[0xe7] == std::vector<size_t>{output_bytes});
    CHECK(derived[0xe6] == std::vector<size_t>{2});
    // A spent coin's fields are never derived: a script is charged before
    // its coin is looked up.
    CHECK(!derived.count(0xdc) && !derived.count(0xdb));
    CHECK(output_bytes < PROFILE.max_element_bytes);
    CHECK(output_bytes < VM_HARD_ELEMENT_BYTES);
    const auto none = charge({});
    const auto exact = charge({{0xe7, {output_bytes}}, {0xdc, {coin_bytes}},
                               {0xe6, {2}}, {0xdb, {2}}});
    const auto wider = charge({{0xe7, {output_bytes + 10}}});
    const auto context_free =
        EvaluateVmCharged(tx.inputs[0].witnesses[0].script, {}, PROFILE,
                          IllustrativeCost());
    CHECK(none.charged && exact.charged && wider.charged &&
          context_free.charged);
    // An absent hint charges the derived size, not the element maximum.
    CHECK(none.accounting_cost == exact.accounting_cost);
    CHECK(exact.accounting_cost < wider.accounting_cost);
    CHECK(wider.accounting_cost < context_free.accounting_cost);
    CHECK(charge({{0xe7, {}}}).accounting_cost == none.accounting_cost);
    const char *below = "field-size hint below authenticated field";
    CHECK(rejected(charge({{0xe7, {output_bytes - 1}}}), below));
    CHECK(rejected(charge({{0xdc, {coin_bytes - 1}}}), below));
    CHECK(rejected(charge({{0xe6, {1}}}), below));
    CHECK(rejected(charge({{0xdb, {1, 1}}}), below));
    CHECK(rejected(charge({{0xe7, {output_bytes, output_bytes}}}),
                   "field-size hint count"));
    // Canonical single-branch output is 45 bytes; its one path pushes 2.
    Output small;
    small.value = 1000;
    small.branches = {Hash32{}};
    small.branches[0].fill(0x44);
    small.paths = {{0}};
    tx.outputs[0] = small;
    auto &witness = tx.inputs[0].witnesses[0];
    witness.script = Hex("00e7");
    witness.arguments.clear();
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    std::vector<uint8_t> small_encoded;
    CHECK(EncodeOutput(small, small_encoded, error));
    CHECK(small_encoded.size() == 45);
    CHECK(PathSerializedSize(small.paths[0]) == 2);
    const auto record = charge({});
    const auto record_wide = charge({{0xe7, {60}}});
    CHECK(record.charged && record_wide.charged);
    CHECK(record.accounting_cost == 2 + 17 + (1 + 16 + 45));
    CHECK(record.accounting_cost < record_wide.accounting_cost);
    CHECK(rejected(charge({{0xe7, {44}}}), below));
    witness.script = Hex("00e6");
    witness.arguments = {VmBytes(16)};
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    const auto path = charge({});
    const auto path_wide = charge({{0xe6, {9}}});
    CHECK(path.charged && path_wide.charged);
    CHECK(path.accounting_cost == 2 + 17 + (1 + 16 + 16 + 2));
    CHECK(path.accounting_cost < path_wide.accounting_cost);
    CHECK(rejected(charge({{0xe6, {1}}}), below));
    // Slot 1 is a longer path. A constant index uses that slot, not the max.
    small.branches.push_back(Hash32{});
    small.branches[1].fill(0x22);
    small.paths = {{0}, {0, 1}};
    tx.outputs[0] = small;
    CHECK(DeriveFieldSizes(ctx, derived, derive_error));
    CHECK(derived[0xe6] == (std::vector<size_t>{2, 3}));
    const auto slot0 = charge({});
    witness.script = Hex("4ee6");
    resolved[0]->branches[0] = BranchLeaf(witness.script);
    const auto slot1 = charge({});
    CHECK(slot0.charged && slot1.charged);
    CHECK(slot0.accounting_cost == 2 + 17 + (1 + 16 + 16 + 2));
    CHECK(slot1.accounting_cost == 2 + 17 + (1 + 16 + 16 + 3));
    Transaction with_mint = tx;
    ResolvedCoins with_resolved = resolved;
    Input mint_input;
    mint_input.flags = 3;
    with_mint.inputs.push_back(mint_input);
    with_resolved.emplace_back(std::nullopt);
    VmExecutionContext mint_ctx{with_mint, tx_profile, chain, with_resolved,
                                0,         0,          std::nullopt};
    CHECK(DeriveFieldSizes(mint_ctx, derived, derive_error));
    CHECK(!derived.count(0xdc) && !derived.count(0xdb));
    // UTXOOUTPUT and UTXOPATH are charged at the element limit with the coin
    // in hand, exactly as without it, and a hint can still lower them.
    {
        auto &coin_read = tx.inputs[0].witnesses[0];
        const auto saved = coin_read;
        for (const char *script : {"00dc75", "0000db75"}) {
            coin_read.script = Hex(script);
            coin_read.arguments.clear();
            resolved[0]->branches[0] = BranchLeaf(coin_read.script);
            const auto with_coin = charge({});
            const auto without =
                EvaluateVmCharged(coin_read.script, {}, PROFILE,
                                  IllustrativeCost());
            CHECK(with_coin.charged && without.charged);
            CHECK(with_coin.accounting_cost == without.accounting_cost);
        }
        coin_read.script = Hex("00dc75");
        resolved[0]->branches[0] = BranchLeaf(coin_read.script);
        std::vector<uint8_t> coin_encoded;
        CHECK(EncodeOutput(*resolved[0], coin_encoded, error));
        const auto hinted = charge({{0xdc, {coin_encoded.size()}}});
        CHECK(hinted.charged &&
              hinted.accounting_cost < charge({}).accounting_cost);
        coin_read = saved;
        resolved[0]->branches[0] = BranchLeaf(coin_read.script);
    }
    // Context-free charging keeps the earlier explicit-hint behavior.
    auto schedule = IllustrativeCost();
    schedule.field_sizes = {{0xe7, {1}}};
    CHECK(EvaluateVmCharged(Hex("00e775"), {}, PROFILE, schedule, 0, 1).charged);
    // A constant path slot uses that hint; a non-constant index uses the max.
    schedule.field_sizes = {{0xdb, {4, 50}}, {0xe6, {4, 50}}};
    const VmBytes wide(16, 0x11);
    const auto path0 =
        EvaluateVmCharged(Hex("00db"), {wide}, PROFILE, schedule);
    const auto path1 =
        EvaluateVmCharged(Hex("4edb"), {wide}, PROFILE, schedule);
    const auto path_any =
        EvaluateVmCharged(Hex("db"), {wide, wide}, PROFILE, schedule);
    const auto out0 =
        EvaluateVmCharged(Hex("00e6"), {wide}, PROFILE, schedule);
    CHECK(path0.charged && path1.charged && path_any.charged && out0.charged);
    CHECK(path0.accounting_cost == 2 + 17 + (1 + 16 + 16 + 4));
    CHECK(path1.accounting_cost == 2 + 17 + (1 + 16 + 16 + 50));
    CHECK(path_any.accounting_cost == 1 + (1 + 16 + 16 + 50));
    CHECK(out0.accounting_cost == path0.accounting_cost);
    CHECK(path0.accounting_cost < path_any.accounting_cost);
}
void PreparedTransactionOwnership() {
    const TxProfile tp{64, 64, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    ResolvedCoins coins;
    // Multiple invocations share exactly one whole-transaction preparation.
    for (size_t i = 0; i < 32; ++i) {
        Input input;
        input.flags = 1;
        input.prev_txid.fill(uint8_t(i + 1));
        input.sequence = UINT32_MAX;
        input.witnesses.push_back({Hex("4e"), {}, {}});
        tx.inputs.push_back(input);
        Output coin;
        coin.value = 1000;
        coin.branches = {BranchLeaf(Hex("4e"))};
        coin.paths = {{0}};
        coins.push_back(coin);
    }
    tx.outputs.push_back(*coins[0]);
    // A large unused authenticated field is legal with a tighter VM item
    // limit: only an opcode actually pushing it would exceed that limit.
    for (uint8_t i = 0; i < 3; ++i) {
        Hash branch{};
        branch.fill(uint8_t(0x90 + i));
        tx.outputs[0].branches.push_back(branch);
    }
    auto cost = IllustrativeCost();
    static_assert(!std::is_copy_constructible_v<PreparedVmTransaction>);
    static_assert(!std::is_copy_assignable_v<PreparedVmTransaction>);
    static_assert(!std::is_move_constructible_v<PreparedVmTransaction>);
    static_assert(!std::is_move_assignable_v<PreparedVmTransaction>);
    PreparedVmTransaction prepared;
    std::string error;
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
    const auto before = VmPreparationWorkCounts();
#endif
    CHECK(!prepared.MatchesIdentityAndCoins(Hash{}, chain, coins));
    CHECK(prepared.Prepare(tx, tp, chain, coins, cost, error));
    const auto txhash = prepared.Signing().Identities().txhash;
    // Independently allocated wrappers may share preparation only when every
    // authenticated coin field and the transaction/chain identity agree.
    const ResolvedCoins independent_coins = coins;
    CHECK(independent_coins.data() != coins.data());
    CHECK(prepared.MatchesIdentityAndCoins(txhash, chain, independent_coins));
    auto other_hash = txhash;
    other_hash[0] ^= 1;
    CHECK(!prepared.MatchesIdentityAndCoins(other_hash, chain, coins));
    auto other_chain = chain;
    other_chain[0] ^= 1;
    CHECK(!prepared.MatchesIdentityAndCoins(txhash, other_chain, coins));
    for (size_t field = 0; field < 8; ++field) {
        auto changed = coins;
        switch (field) {
        case 0: ++changed[0]->value; break;
        case 1: changed[0]->flags ^= OUTPUT_FLAG_IS_BURN; break;
        case 2: changed[0]->token_id[0] ^= 1; break;
        case 3: changed[0]->state_root[0] ^= 1; break;
        case 4: changed[0]->branches[0][0] ^= 1; break;
        case 5: changed[0]->paths[0][0] ^= 1; break;
        case 6: changed[0]->legacy_script = VmBytes{0x51}; break;
        case 7: changed[0].reset(); break;
        }
        CHECK(!prepared.MatchesIdentityAndCoins(txhash, chain, changed));
    }
    CHECK(prepared.MaxFieldBound(0xe7) > PROFILE.max_element_bytes);
    const auto original_context = VmExecutionContext{tx, tp, chain, coins, 0, 0, std::nullopt};
    const auto original = EvaluateVmCharged(Hex("4e"), {}, PROFILE, cost, 0, 0, &original_context);
    CHECK(original.invocation.status == VmStatus::Success);
    const auto *signing = &prepared.Signing();
    const auto *fields = &prepared.Cost();
    const auto first = prepared.Invocation(0, 0);
    const auto baseline = EvaluateVmCharged(Hex("4e"), {}, PROFILE, prepared.Cost(),
        0, 0, &first);
    // Destroy the caller's source objects. Evaluation must use the owned
    // immutable snapshot, including proof authentication and field bounds.
    tx.inputs.clear();
    tx.outputs.clear();
    coins.clear();
    cost.field_sizes = {{0xdc, {1}}};
    for (size_t i = 0; i < 32; ++i) {
        const auto context = prepared.Invocation(i, 0);
        CHECK(prepared.Owns(context));
        CHECK(&prepared.Signing() == signing && &prepared.Cost() == fields);
        const auto vm = EvaluateVmCharged(Hex("4e"), {}, PROFILE,
                                          prepared.Cost(), 0, 0, &context);
        CHECK(vm.invocation.status == VmStatus::Success && vm.charged);
        CHECK(vm.accounting_cost == baseline.accounting_cost);
    }
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
    const auto after = VmPreparationWorkCounts();
    CHECK(after.signing == before.signing + 2);
    CHECK(after.field_sizes == before.field_sizes + 2);
#endif
    // A cache pointer cannot authenticate caller-owned or foreign snapshot
    // references, even when the serialized bytes happen to be identical.
    const VmExecutionContext forged{tx, tp, chain, coins, 0, 0,
                                    std::nullopt, &prepared};
    const auto rejected = EvaluateVmCharged(Hex("4e"), {}, PROFILE,
                                           prepared.Cost(), 0, 0, &forged);
    CHECK(rejected.invocation.status == VmStatus::OperationalError);
    CHECK(rejected.invocation.error == "prepared transaction ownership mismatch");
}
void PreparedTransactionMoveOwnership() {
    const TxProfile tp{64, 64, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input input;
    input.flags = 1;
    input.prev_txid.fill(1);
    input.sequence = UINT32_MAX;
    input.witnesses.push_back({Hex("4e"), {}, {}});
    tx.inputs.push_back(std::move(input));
    Output coin;
    coin.value = 1000;
    coin.branches = {BranchLeaf(Hex("4e"))};
    coin.paths = {{0}};
    tx.outputs.push_back(coin);
    ResolvedCoins coins{coin};
    const auto *inputs = tx.inputs.data();
    const auto *witnesses = tx.inputs[0].witnesses.data();
    const auto *script = tx.inputs[0].witnesses[0].script.data();
    const auto *outputs = tx.outputs.data();
    PreparedVmTransaction prepared;
    std::string error;
    CHECK(prepared.PrepareChecked(std::move(tx), tp, chain, coins,
                                 IllustrativeCost(), error) ==
          SigningPreparationStatus::Ready);
    // Ownership transfers all nested storage, including the witness bytecode.
    // These are lifetime requirements, rather than a source-conversion check.
    const auto context = prepared.Invocation(0, 0);
    CHECK(context.tx.inputs.data() == inputs);
    CHECK(context.tx.inputs[0].witnesses.data() == witnesses);
    CHECK(context.tx.inputs[0].witnesses[0].script.data() == script);
    CHECK(context.tx.outputs.data() == outputs);
    tx = Transaction{};
    coins.clear();
    CHECK(prepared.Owns(context));
    const auto vm = EvaluateVmCharged(Hex("4e"), {}, PROFILE, prepared.Cost(),
                                    0, 0, &context);
    CHECK(vm.invocation.status == VmStatus::Success && vm.charged);
}
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
void TypedCryptoFailures() {
    SetVmCryptoFault(VmCryptoFault::Digest);
    CHECK(EvaluateVm(Hex("b8794e"), {VmBytes{1}}, PROFILE).status ==
          VmStatus::OperationalError);
    // Valid P-256 generator, public fixture signature framing. Provider faults
    // are injected after operand validation; no secret key material is used.
    const auto p256 = Hex(
        "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
    auto signature = VmBytes(64);
    signature[31] = 1;
    signature[63] = 1;
    SetVmCryptoFault(VmCryptoFault::P256Context);
    CHECK(EvaluateVm(Hex("bd794e"), {signature, VmBytes(32), p256, Number(1)},
                     PROFILE)
              .status == VmStatus::OperationalError);
    SetVmCryptoFault(VmCryptoFault::P256Verify);
    CHECK(EvaluateVm(Hex("bd794e"), {signature, VmBytes(32), p256, Number(1)},
                     PROFILE)
              .status == VmStatus::OperationalError);
    SetVmCryptoFault(VmCryptoFault::EdAllocation);
    CHECK(EvaluateVm(Hex("bd794e"),
                     {signature, VmBytes(32), VmBytes(32), Number(2)}, PROFILE)
              .status == VmStatus::OperationalError);
    SetVmCryptoFault(VmCryptoFault::None);
    // An empty signature and a wrong 64-byte one both push false
    // (demonstrated by NOT); CHECKDATASIGVERIFY fails on either.
    for (const auto &sig : {VmBytes{}, signature}) {
        CHECK(EvaluateVm(Hex("bd9c"), {sig, VmBytes(32), p256, Number(1)},
                         PROFILE)
                  .status == VmStatus::Success);
        const auto verify = EvaluateVm(
            Hex("c64e"), {sig, VmBytes(32), p256, Number(1)}, PROFILE);
        CHECK(verify.status == VmStatus::Invalid &&
              verify.error == "CHECKDATASIGVERIFY false");
    }
}
#endif
// A compressed P-256 key whose x is no point's (x = 1: x^3 - 3x + b is not a
// square mod p), or is not below p, is a malformed key: the script is invalid,
// as for any other bad key encoding, whatever the crypto provider says of it.
// It fails before the signature is looked at, so an empty signature does not
// turn it into false. An x that is a point's (x = 5) passes, either parity.
// CHECKDATASIGVERIFY leaves profile 2 checks to a batch verified together
// (VerifyEd25519Batch). For every vector of gen_ed25519_batch_vectors.py
// (torsion and small-order keys and commitments whose equation holds, the
// identity, S >= L, non-canonical encodings, a cancelling pair) the batch
// gives the verdict of the check alone, alone and mixed with valid
// signatures, and a failed batch names the first failing signature.
struct Ed25519Vector {
    const char *name, *key, *signature, *message;
    int verdict; // 1 verifies, 0 does not, -1 malformed key
};
const Ed25519Vector ED25519_BATCH_VECTORS[] = {
#include "vm_test/ed25519_batch_vectors.inc"
};
void Ed25519BatchEquivalence() {
    std::vector<std::vector<VmBytes>> valid, invalid;
    for (const auto &v : ED25519_BATCH_VECTORS) {
        const std::vector<VmBytes> args{Hex(v.signature), Hex(v.message),
                                        Hex(v.key), Number(2)};
        const auto plain = EvaluateVm(Hex("bd9c"), args, PROFILE);
        const auto inline_verify = EvaluateVm(Hex("c64e"), args, PROFILE);
        BatchSigCollector batch;
        const auto deferred =
            EvaluateVm(Hex("c64e"), args, PROFILE, 0, 0, &batch);
        if (v.verdict < 0) {
            for (const auto *result : {&plain, &inline_verify, &deferred})
                CHECK(result->status == VmStatus::Invalid &&
                      result->error == "CHECKDATASIG Ed25519 key encoding");
            CHECK(batch.Empty());
            continue;
        }
        // CHECKDATASIG NOT succeeds exactly when the signature fails.
        CHECK((plain.status == VmStatus::Success) == (v.verdict == 0));
        CHECK((inline_verify.status == VmStatus::Success) == (v.verdict == 1));
        if (v.verdict == 0)
            CHECK(inline_verify.error == "CHECKDATASIGVERIFY false");
        CHECK(deferred.status == VmStatus::Success);
        CHECK(batch.DeferredItems().size() == 1);
        CHECK(batch.VerifyAll() == (v.verdict == 1));
        CHECK(batch.FirstFailingIndex() ==
              (v.verdict == 1 ? std::nullopt : std::optional<size_t>{0}));
        (v.verdict == 1 ? valid : invalid).push_back(args);
    }
    CHECK(valid.size() >= 8 && invalid.size() >= 30);
    auto collect = [&](const std::vector<std::vector<VmBytes>> &set) {
        BatchSigCollector batch;
        for (const auto &args : set)
            CHECK(EvaluateVm(Hex("c64e"), args, PROFILE, 0, 0, &batch)
                      .status == VmStatus::Success);
        return batch;
    };
    CHECK(collect(valid).VerifyAll(1) && collect(valid).VerifyAll(4));
    // One failing signature among the valid ones, at every position.
    for (size_t k = 0; k < invalid.size(); ++k) {
        auto set = valid;
        const size_t at = k % (set.size() + 1);
        set.insert(set.begin() + at, invalid[k]);
        const auto batch = collect(set);
        CHECK(!batch.VerifyAll(1) && !batch.VerifyAll(3));
        CHECK(batch.FirstFailingIndex() == std::optional<size_t>{at});
    }
    // Every failing signature in one batch; the cancelling pair alone.
    auto all = valid;
    all.insert(all.end(), invalid.begin(), invalid.end());
    CHECK(!collect(all).VerifyAll(1));
    CHECK(collect(all).FirstFailingIndex() ==
          std::optional<size_t>{valid.size()});
    const std::vector<std::vector<VmBytes>> pair(invalid.end() - 2,
                                                 invalid.end());
    for (int round = 0; round < 8; ++round)
        CHECK(!collect(pair).VerifyAll(1));
}
// CHECKDATASIGVERIFY under every profile, left to one collector: BIP340
// and Ed25519 to their batches, both ECDSA kinds checked after the scripts
// in parallel. The collected verdict is the inline one, and a failure among
// them is found again by checking one at a time.
void DeferredDataSignaturesEveryProfile() {
    std::array<uint8_t, 32> secret{};
    secret[31] = 3; // x-only key f9308a01...
    lotus::v2::Hash digest{};
    digest.fill(0x5c);
    std::vector<uint8_t> bip340;
    std::string error;
    CHECK(SignBip340Message(secret, digest, 0, {}, bip340, error));
    const auto &ed = ED25519_BATCH_VECTORS[0];
    CHECK(ed.verdict == 1);
    const std::vector<std::vector<VmBytes>> valid{
        {bip340, VmBytes(digest.begin(), digest.end()),
         Hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"),
         Number(0)},
        // RFC 6979 A.2.5, P-256 with SHA-256, message "test".
        {Hex("f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
             "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"),
         Hex("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
         Hex("0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"),
         Number(1)},
        {Hex(ed.signature), Hex(ed.message), Hex(ed.key), Number(2)},
        // secp256k1 ECDSA, secret 7, low S, message 00 01 .. 1f.
        {Hex("5610d8e794eff759418a2b35ced2142befa58012425a89cecf8cc96426ac88c9"
             "57a8e69a7d78ddadbeb207f9668815832b98657bed41d621453fc95502c3dd86"),
         Hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
         Hex("025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"),
         Number(3)},
    };
    for (size_t bad = 0; bad <= valid.size(); ++bad) {
        BatchSigCollector batch;
        for (size_t k = 0; k < valid.size(); ++k) {
            auto args = valid[k];
            if (k == bad) args[1][0] ^= 0x01; // another message
            // Inline, each verdict is the signature's.
            CHECK((EvaluateVm(Hex("c64e"), args, PROFILE).status ==
                   VmStatus::Success) == (k != bad));
            CHECK((EvaluateVm(Hex("bd"), args, PROFILE).status ==
                   VmStatus::Success) == (k != bad));
            // Deferred, the script passes and the collector holds the check.
            CHECK(EvaluateVm(Hex("c64e"), args, PROFILE, 0, 0, &batch).status ==
                  VmStatus::Success);
        }
        CHECK(batch.Size() == 4 && batch.DeferredItems().size() == 3);
        const bool all_valid = bad == valid.size();
        for (const size_t threads : {size_t(1), size_t(3)})
            CHECK(batch.VerifyAll(threads) == all_valid);
        CHECK(batch.FirstFailingIndex().has_value() == !all_valid);
        // The plain form is never deferred.
        BatchSigCollector unused;
        CHECK(EvaluateVm(Hex("bd4e"), valid[1], PROFILE, 0, 0, &unused).status ==
                  VmStatus::Invalid &&
              unused.Empty());
    }
}
// CHECKDATASIG profiles 4 (ML-DSA-44), 5 (ML-DSA-65) and 6 (ML-DSA-87),
// FIPS 204 pure with
// an empty context. A key of the wrong size is a script error before the
// signature is looked at; a signature of any size other than the set's
// does not verify; both forms are checked inline, also with a collector.
uint64_t mldsa_test_rng = 0x2545f4914f6cdd1dULL;
void MlDsaTestRandom(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        mldsa_test_rng ^= mldsa_test_rng << 13;
        mldsa_test_rng ^= mldsa_test_rng >> 7;
        mldsa_test_rng ^= mldsa_test_rng << 17;
        out[i] = uint8_t(mldsa_test_rng);
    }
}
void MlDsaProfiles() {
    const VmProfile launch{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    SetMlDsaRandomSource(MlDsaTestRandom);
    const auto params_of = [](uint8_t algorithm) {
        return algorithm == 4   ? MlDsaParams::MlDsa44
               : algorithm == 5 ? MlDsaParams::MlDsa65
                                : MlDsaParams::MlDsa87;
    };
    for (const uint8_t algorithm : {uint8_t(4), uint8_t(5), uint8_t(6)}) {
        const MlDsaParams params = params_of(algorithm);
        std::vector<uint8_t> pk, sk;
        MlDsaKeypair(params, pk, sk);
        const VmBytes message(32, 0x5c);
        const VmBytes signature = MlDsaSign(params, sk, message, {});
        const VmBytes key(pk.begin(), pk.end());
        const std::vector<VmBytes> valid{signature, message, key,
                                         Number(algorithm)};
        CHECK(EvaluateVm(Hex("bd"), valid, launch).status == VmStatus::Success);
        CHECK(EvaluateVm(Hex("c64e"), valid, launch).status == VmStatus::Success);
        BatchSigCollector batch;
        CHECK(EvaluateVm(Hex("c64e"), valid, launch, 0, 0, &batch).status ==
                  VmStatus::Success &&
              batch.Empty());
        // A signature that does not verify: false in the plain form, a
        // failure in the VERIFY form, with or without a collector.
        auto other = message;
        other[0] ^= 1;
        auto truncated = signature;
        truncated.pop_back();
        auto extended = signature;
        extended.push_back(0);
        for (const auto &args : std::vector<std::vector<VmBytes>>{
                 {signature, other, key, Number(algorithm)},
                 {VmBytes{}, message, key, Number(algorithm)},
                 {VmBytes(64, 1), message, key, Number(algorithm)},
                 {truncated, message, key, Number(algorithm)},
                 {extended, message, key, Number(algorithm)}}) {
            CHECK(EvaluateVm(Hex("bd9c"), args, launch).status ==
                  VmStatus::Success);
            const auto verify = EvaluateVm(Hex("c64e"), args, launch);
            CHECK(verify.status == VmStatus::Invalid &&
                  verify.error == "CHECKDATASIGVERIFY false");
            BatchSigCollector unused;
            CHECK(EvaluateVm(Hex("c64e"), args, launch, 0, 0, &unused).status ==
                      VmStatus::Invalid &&
                  unused.Empty());
        }
        // Key sizes: one short, one long, the other sets', a 32-byte key.
        auto short_key = key;
        short_key.pop_back();
        auto long_key = key;
        long_key.push_back(0);
        std::vector<VmBytes> bad_keys{short_key, long_key, VmBytes(32)};
        for (const uint8_t other : {uint8_t(4), uint8_t(5), uint8_t(6)})
            if (other != algorithm)
                bad_keys.emplace_back(MlDsaPublicKeyBytes(params_of(other)), 7);
        for (const auto &bad_key : bad_keys)
            for (const auto &sig : {signature, VmBytes{}})
                for (const char *script : {"bd", "c64e"}) {
                    const auto result = EvaluateVm(
                        Hex(script), {sig, message, bad_key, Number(algorithm)},
                        launch);
                    CHECK(result.status == VmStatus::Invalid &&
                          result.error == "CHECKDATASIG ML-DSA key encoding");
                }
        // The message is exactly 32 bytes.
        const auto wide = EvaluateVm(
            Hex("bd"), {signature, VmBytes(33, 0x5c), key, Number(algorithm)},
            launch);
        CHECK(wide.status == VmStatus::Invalid &&
              wide.error == "CHECKDATASIG message width");
        // The signature is bound to its parameter set's selector.
        for (const uint8_t other : {uint8_t(4), uint8_t(5), uint8_t(6)}) {
            if (other == algorithm) continue;
            const auto swapped = EvaluateVm(
                Hex("bd"), {signature, message, key, Number(other)}, launch);
            CHECK(swapped.status == VmStatus::Invalid &&
                  swapped.error == "CHECKDATASIG ML-DSA key encoding");
        }
    }
    // Selectors beyond 9 are a script error, not a success.
    for (const char *script : {"bd", "c64e"}) {
        const auto unknown = EvaluateVm(
            Hex(script), {VmBytes{}, VmBytes(32), VmBytes(32), Number(10)},
            launch);
        CHECK(unknown.status == VmStatus::Invalid &&
              unknown.error == "CHECKDATASIG algorithm");
    }
    // ML-DSA-87 sizes (FIPS 204 Table 2).
    CHECK(MlDsaPublicKeyBytes(MlDsaParams::MlDsa87) == 2592 &&
          MlDsaSignatureBytes(MlDsaParams::MlDsa87) == 4627 &&
          MlDsaSecretKeyBytes(MlDsaParams::MlDsa87) == 4896);
}
// CHECKDATAMULTISIG (fd) and CHECKDATAMULTISIGVERIFY (fe): bitfield
// sig_1..sig_m message key_1..key_n N(m) N(n) N(algorithm). CHECKMULTISIG's
// counts and bitfield over one CHECKDATASIG profile; an unselected key is
// only checked for the profile's key size, a selected one through
// CHECKDATASIG's key check; a signature that does not verify is false. Only
// the VERIFY form defers, as CHECKDATASIGVERIFY does. The shared vectors
// (differential_data_multisig.py) cover every profile with distinct keys.
void DataMultisig() {
    const VmProfile launch{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    std::array<uint8_t, 32> secret{};
    secret[31] = 3; // x-only key f9308a01...
    std::array<uint8_t, 32> secret5{};
    secret5[31] = 5; // x-only key 2f8bde4d...
    lotus::v2::Hash digest{};
    digest.fill(0x5c);
    const VmBytes message(digest.begin(), digest.end());
    std::vector<uint8_t> bip340, bip340_5;
    std::string error;
    CHECK(SignBip340Message(secret, digest, 0, {}, bip340, error));
    CHECK(SignBip340Message(secret5, digest, 0, {}, bip340_5, error));
    const VmBytes key3 = Hex(
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    const VmBytes key5 = Hex(
        "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4");
    // args: bitfield, signatures, message, keys, then N(m) N(n) N(alg).
    auto args = [](VmBytes field, std::vector<VmBytes> sigs, VmBytes msg,
                   std::vector<VmBytes> keys, uint8_t m, uint8_t n,
                   uint8_t alg) {
        std::vector<VmBytes> out{std::move(field)};
        for (auto &sig : sigs) out.push_back(std::move(sig));
        out.push_back(std::move(msg));
        for (auto &key : keys) out.push_back(std::move(key));
        out.push_back(Number(m));
        out.push_back(Number(n));
        out.push_back(Number(alg));
        return out;
    };
    auto run = [&](const char *script, const std::vector<VmBytes> &a,
                   BatchSigCollector *batch = nullptr) {
        return EvaluateVm(Hex(script), a, launch, 0, 0, batch);
    };
    auto fails = [&](const char *script, const std::vector<VmBytes> &a,
                     const std::string &why) {
        const auto result = run(script, a);
        if (!(result.status == VmStatus::Invalid && result.error == why))
            throw std::runtime_error(std::string(script) + ": " + result.error +
                                     " (expected " + why + ")");
    };
    // 2-of-3 BIP340, keys 1 and 3; the middle key is not a point, which
    // only the size check sees.
    const VmBytes off_curve = Hex(
        "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34");
    const auto two_of_three =
        args(VmBytes{0x05}, {bip340, bip340_5}, message,
             {key3, off_curve, key5}, 2, 3, 0);
    CHECK(run("fd", two_of_three).status == VmStatus::Success);
    CHECK(run("fe4e", two_of_three).status == VmStatus::Success);
    // Swapped signatures, a signature of the wrong size, the empty one:
    // false in the plain form, a failure in the VERIFY form.
    for (const auto &bad : std::vector<std::vector<VmBytes>>{
             {bip340_5, bip340}, {bip340, VmBytes{}},
             {bip340, VmBytes(65, 1)}}) {
        const auto a = args(VmBytes{0x05}, bad, message,
                            {key3, off_curve, key5}, 2, 3, 0);
        CHECK(run("fd9c", a).status == VmStatus::Success);
        fails("fe4e", a, "CHECKDATAMULTISIGVERIFY false");
    }
    // Duplicate keys: the same key and signature twice.
    CHECK(run("fd", args(VmBytes{0x03}, {bip340, bip340}, message,
                         {key3, key3}, 2, 2, 0))
              .status == VmStatus::Success);
    // The malformed key selected: a script error, also after a failure.
    fails("fd", args(VmBytes{0x03}, {bip340, bip340}, message,
                     {key3, off_curve, key5}, 2, 3, 0),
          "CHECKDATASIG x-only key encoding");
    fails("fd", args(VmBytes{0x03}, {VmBytes{}, bip340}, message,
                     {key3, off_curve, key5}, 2, 3, 0),
          "CHECKDATASIG x-only key encoding");
    // Operand errors, in both forms.
    for (const char *script : {"fd", "fe"}) {
        fails(script, args(VmBytes{0x00}, {}, message, {key3}, 0, 1, 0),
              "CHECKDATAMULTISIG counts");
        fails(script, args(VmBytes{0x01}, {bip340, bip340}, message, {key3}, 2,
                           1, 0),
              "CHECKDATAMULTISIG counts");
        fails(script, args(VmBytes{0x01}, {bip340}, message, {key3}, 1, 65, 0),
              "CHECKDATAMULTISIG counts");
        fails(script, args(VmBytes{0x01}, {bip340}, message, {key3}, 1, 1, 10),
              "CHECKDATAMULTISIG algorithm");
        fails(script, args(VmBytes{0x01}, {bip340}, VmBytes(31, 0x5c), {key3},
                           1, 1, 0),
              "CHECKDATAMULTISIG message width");
        // An unselected key of the wrong size; a P-256 key under BIP340.
        fails(script, args(VmBytes{0x01}, {bip340}, message,
                           {key3, VmBytes(33, 2)}, 1, 2, 0),
              "CHECKDATAMULTISIG key width");
        fails(script, args(VmBytes{0x01, 0x00}, {bip340}, message,
                           {key3, key5}, 1, 2, 0),
              "CHECKDATAMULTISIG bitfield width");
        fails(script, args(VmBytes{}, {bip340}, message, {key3}, 1, 1, 0),
              "CHECKDATAMULTISIG bitfield width");
        fails(script, args(VmBytes{0x05}, {bip340, bip340}, message,
                           {key3, key5}, 2, 2, 0),
              "CHECKDATAMULTISIG bitfield range");
        fails(script, args(VmBytes{0x01}, {bip340, bip340}, message,
                           {key3, key5}, 2, 2, 0),
              "CHECKDATAMULTISIG bitfield count");
        fails(script, args(VmBytes{0x03}, {bip340}, message, {key3, key5}, 1,
                           2, 0),
              "CHECKDATAMULTISIG bitfield count");
        // Too few operands for the counts.
        fails(script, {Number(1), Number(2), Number(0)}, "stack underflow");
    }
    // One fixed valid signature per profile, selected among keys of the
    // right size (each a junk key for its profile, never selected).
    const auto &ed = ED25519_BATCH_VECTORS[0];
    struct Fixed {
        uint8_t algorithm;
        VmBytes signature, message, key;
    };
    SetMlDsaRandomSource(MlDsaTestRandom);
    std::vector<uint8_t> pk44, sk44;
    MlDsaKeypair(MlDsaParams::MlDsa44, pk44, sk44);
    const VmBytes mldsa = MlDsaSign(MlDsaParams::MlDsa44, sk44, message, {});
    std::vector<uint8_t> pk65, sk65;
    MlDsaKeypair(MlDsaParams::MlDsa65, pk65, sk65);
    const VmBytes mldsa65 = MlDsaSign(MlDsaParams::MlDsa65, sk65, message, {});
    std::vector<uint8_t> pk87, sk87;
    MlDsaKeypair(MlDsaParams::MlDsa87, pk87, sk87);
    const VmBytes mldsa87 = MlDsaSign(MlDsaParams::MlDsa87, sk87, message, {});
    const std::vector<Fixed> fixed{
        {0, bip340, message, key3},
        {1,
         Hex("f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
             "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"),
         Hex("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
         Hex("0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")},
        {2, Hex(ed.signature), Hex(ed.message), Hex(ed.key)},
        {3,
         Hex("5610d8e794eff759418a2b35ced2142befa58012425a89cecf8cc96426ac88c9"
             "57a8e69a7d78ddadbeb207f9668815832b98657bed41d621453fc95502c3dd86"),
         Hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
         Hex("025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc")},
        {4, mldsa, message, VmBytes(pk44.begin(), pk44.end())},
        {5, mldsa65, message, VmBytes(pk65.begin(), pk65.end())},
        {6, mldsa87, message, VmBytes(pk87.begin(), pk87.end())},
    };
    const std::array<size_t, 7> key_bytes{32, 33, 32, 33, 1312, 1952, 2592};
    for (const auto &f : fixed) {
        CHECK(f.key.size() == key_bytes[f.algorithm]);
        const VmBytes junk(key_bytes[f.algorithm], 0x07);
        // 1-of-3, the middle key selected; then 2-of-2 with it twice.
        const auto one = args(VmBytes{0x02}, {f.signature}, f.message,
                              {junk, f.key, junk}, 1, 3, f.algorithm);
        CHECK(run("fd", one).status == VmStatus::Success);
        CHECK(run("fe4e", one).status == VmStatus::Success);
        CHECK(run("fd", args(VmBytes{0x03}, {f.signature, f.signature},
                             f.message, {f.key, f.key}, 2, 2, f.algorithm))
                  .status == VmStatus::Success);
        // Another message: false, or a VERIFY failure.
        auto other = f.message;
        other[0] ^= 1;
        const auto wrong = args(VmBytes{0x02}, {f.signature}, other,
                                {junk, f.key, junk}, 1, 3, f.algorithm);
        CHECK(run("fd9c", wrong).status == VmStatus::Success);
        fails("fe4e", wrong, "CHECKDATAMULTISIGVERIFY false");
        // The signature of another profile's size is false.
        const VmBytes resized(f.algorithm == 4 ? 4627 : 2420, 1);
        CHECK(run("fd9c", args(VmBytes{0x02}, {resized}, f.message,
                               {junk, f.key, junk}, 1, 3, f.algorithm))
                  .status == VmStatus::Success);
        // Deferral: the VERIFY form leaves profiles 0 to 3 to the collector
        // and checks ML-DSA inline; the plain form never defers.
        BatchSigCollector batch;
        CHECK(run("fe4e", one, &batch).status == VmStatus::Success);
        CHECK(batch.Empty() == (f.algorithm >= 4));
        if (f.algorithm < 4) CHECK(batch.VerifyAll(1));
        BatchSigCollector deferred_wrong;
        if (f.algorithm < 4) {
            CHECK(run("fe4e", wrong, &deferred_wrong).status ==
                  VmStatus::Success);
            CHECK(!deferred_wrong.VerifyAll(1));
        } else {
            CHECK(run("fe4e", wrong, &deferred_wrong).status ==
                      VmStatus::Invalid &&
                  deferred_wrong.Empty());
        }
        BatchSigCollector unused;
        CHECK(run("fd", one, &unused).status == VmStatus::Success &&
              unused.Empty());
    }
    // Static and executed charges on the approved schedule: CHECKDATASIG's
    // price for the algorithm times m when `<m> <n> <alg>` are constants
    // pushed just before; 64 signatures when m is not; the dearest profile
    // when the algorithm is not.
    const VmCostProfile approved = ApprovedVmCostProfile(10'000'000);
    const std::array<VmCostUnits, 7> plain{320, 870, 49'400, 330,
                                           730, 1'150, 2'000};
    const std::array<VmCostUnits, 7> verify{320, 870, 41'000, 330,
                                            730, 1'150, 2'000};
    for (uint8_t alg = 0; alg <= 6; ++alg)
        for (const uint8_t op : {uint8_t(0xfd), uint8_t(0xfe)}) {
            // <bitfield> args: sig_1 sig_2 message key key; script pushes
            // 2 2 <alg> op, then DROP ONE (a plain result) or nothing.
            VmBytes script{0x4f, 0x4f, uint8_t(alg ? 0x4d + alg : 0x00), op};
            const auto charged = EvaluateVmCharged(
                script, {VmBytes{0x03}, VmBytes{}, VmBytes{}, message,
                         VmBytes(key_bytes[alg], 0x07),
                         VmBytes(key_bytes[alg], 0x07)},
                launch, approved);
            const VmCostUnits price = (op == 0xfd ? plain : verify)[alg];
            // 4 script bytes and three constants at 2 each.
            CHECK(charged.accounting_cost == 4 + 6 + 2 * price);
        }
    // m computed: 2 = 1 ADD1 (3 units), then 64 signatures of P-256.
    const auto computed = EvaluateVmCharged(
        Hex("4e 98 50 4e fd"),
        {VmBytes{0x05}, VmBytes{}, VmBytes{}, message, VmBytes(33, 7),
         VmBytes(33, 7), VmBytes(33, 7)},
        launch, approved);
    CHECK(computed.accounting_cost == 5 + 2 + 3 + 2 + 2 + 64 * 870);
    // The algorithm computed: 64 of the dearest, over the node's cap.
    const auto dearest = EvaluateVmCharged(
        Hex("4f 50 00 98 fd"),
        {VmBytes{0x05}, VmBytes{}, VmBytes{}, message, VmBytes(33, 7),
         VmBytes(33, 7), VmBytes(33, 7)},
        launch, approved);
    CHECK(dearest.accounting_cost == 5 + 2 + 2 + 2 + 3 + 64 * 49'400);
    CHECK(EvaluateVmCharged(Hex("4f 50 00 98 fd"), {}, launch,
                            ApprovedVmCostProfile(1'000'000))
              .invocation.status == VmStatus::Invalid);
}
void P256KeyOffTheCurve() {
    const auto off_curve = Hex(
        "020000000000000000000000000000000000000000000000000000000000000001");
    const auto at_p = Hex(
        "03ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    const auto on_curve_even = Hex(
        "020000000000000000000000000000000000000000000000000000000000000005");
    const auto on_curve_odd = Hex(
        "030000000000000000000000000000000000000000000000000000000000000005");
    auto signature = VmBytes(64);
    signature[31] = 1;
    signature[63] = 1;
    for (const auto &key : {off_curve, at_p}) {
        for (const auto &sig : {signature, VmBytes{}}) {
            const auto result = EvaluateVm(
                Hex("bd9c"), {sig, VmBytes(32), key, Number(1)}, PROFILE);
            CHECK(result.status == VmStatus::Invalid &&
                  result.error == "CHECKDATASIG P-256 key encoding");
        }
    }
    for (const auto &key : {on_curve_even, on_curve_odd}) {
        CHECK(EvaluateVm(Hex("bd9c"), {VmBytes{}, VmBytes(32), key, Number(1)},
                         PROFILE)
                  .status == VmStatus::Success);
    }
}
void BigIntAndZeroPadding() {
    VmProfile wide = PROFILE;
    wide.max_script_bytes = 8192;
    wide.max_element_bytes = 2048;
    wide.max_vm_bytes = 16384;
    wide.max_steps = 10000000;

    auto push_bytes = [](VmBytes &script, const VmBytes &data) {
        if (data.empty()) {
            script.push_back(0x4c);
            script.push_back(0);
        } else if (data.size() <= 75) {
            script.push_back(uint8_t(data.size()));
        } else if (data.size() < 0xfd) {
            script.push_back(0x4c);
            script.push_back(uint8_t(data.size()));
        } else {
            script.push_back(0x4c);
            script.push_back(0xfd);
            script.push_back(uint8_t(data.size() & 0xff));
            script.push_back(uint8_t((data.size() >> 8) & 0xff));
        }
        script.insert(script.end(), data.begin(), data.end());
    };
    auto check_wide = [&](uint8_t op, const std::vector<VmBytes> &args,
                          const std::vector<VmBytes> &expected) {
        VmBytes script{op};
        for (auto it = expected.rbegin(); it != expected.rend(); ++it) {
            push_bytes(script, *it);
            script.push_back(0x92);
        }
        script.push_back(0x4e);
        const auto res = EvaluateVm(script, args, wide);
        if (res.status != VmStatus::Success)
            throw std::runtime_error("BigIntAndZeroPadding failed op " +
                                     std::to_string(op) + ": " + res.error);
    };

    // SIMD bitwise & automatic zero-padding across 17B, 32B, 64B, 1024B
    for (size_t w : {size_t(17), size_t(31), size_t(32), size_t(64), size_t(1024)}) {
        VmBytes a(w, 0x5a), b(w / 2, 0xf0);
        VmBytes inv_a(w, uint8_t(~0x5a));
        check_wide(0x8d, {a}, {inv_a});
        VmBytes exp_and(w, 0), exp_or(w, 0x5a), exp_xor(w, 0x5a);
        for (size_t i = 0; i < b.size(); ++i) {
            exp_and[i] = a[i] & b[i];
            exp_or[i] = a[i] | b[i];
            exp_xor[i] = a[i] ^ b[i];
        }
        check_wide(0x8e, {a, b}, {exp_and});
        check_wide(0x8e, {b, a}, {exp_and});
        check_wide(0x8f, {a, b}, {exp_or});
        check_wide(0x8f, {b, a}, {exp_or});
        check_wide(0x90, {a, b}, {exp_xor});
        check_wide(0x90, {b, a}, {exp_xor});
    }

    // Mismatched-width unsigned fixed-width ops (ADDCARRY, SUBCARRY, MUL128_WIDE)
    check_wide(0xb0, {Hex("01"), Hex("0200"), Number(1)},
               {Number(4), Number(0)});
    check_wide(0xb1, {Hex("0500"), Hex("01"), Number(0)},
               {Number(4), Number(0)});
    check_wide(0xb2, {Hex("02"), Hex("0300")},
               {Number(0), Number(6)});

    // Multi-limb signed arithmetic across 32B, 64B, 256B, 512B, 1024B
    for (size_t w : {size_t(32), size_t(64), size_t(256), size_t(512), size_t(1024)}) {
        // a = 2^(8*(w-1)) (positive in w bytes), b = 3
        VmBytes a(w, 0);
        a[w - 2] = 1; // 2^(8*(w-2))
        VmBytes b = Number(3);
        VmBytes a_plus_1 = a;
        a_plus_1[0] = 1;
        check_wide(0x98, {a}, {a_plus_1});
        check_wide(0x99, {a_plus_1}, {a});
        VmBytes a_plus_b = a;
        a_plus_b[0] = 3;
        check_wide(0x9e, {a, b}, {a_plus_b});
        check_wide(0x9f, {a_plus_b, b}, {a});
        VmBytes prod(w, 0);
        prod[w - 2] = 3;
        check_wide(0xa0, {a, b}, {prod});
        check_wide(0xa1, {prod, b}, {a});
        VmBytes prod_plus_2 = prod;
        prod_plus_2[0] = 2;
        VmBytes rem2(w, 0);
        rem2[0] = 2;
        check_wide(0xa1, {prod_plus_2, b}, {a});
        check_wide(0xa2, {prod_plus_2, b}, {rem2});
        // Negative division & modulo (truncate toward zero)
        VmBytes neg_prod = prod_plus_2;
        check_wide(0x9a, {prod_plus_2}, { [&]() {
            VmBytes neg(w, 0xff);
            neg[0] = 0xfe;
            neg[w - 2] = uint8_t(~3);
            return neg;
        }() });
        // SQRT(2^(16*(w/2 - 1))) == 2^(8*(w/2 - 1))
        VmBytes sq(w, 0), root(w, 0);
        const size_t half = w / 2 - 1;
        sq[2 * half] = 1;
        root[half] = 1;
        check_wide(0xb4, {sq}, {root});
        // LOG(2^(8*(w-2))) == (8*(w-2)) << 64
        VmBytes expected_log(16, 0);
        uint64_t exp_val = uint64_t(8 * (w - 2));
        for (size_t i = 0; i < 8; ++i)
            expected_log[8 + i] = uint8_t((exp_val >> (8 * i)) & 0xff);
        check_wide(0xb3, {a}, {expected_log});
    }

    // 1024B * 1024B wide MUL producing 2048B product
    VmBytes max_pos_1024(1024, 0xff);
    max_pos_1024.back() = 0x7f;
    VmBytes two = Number(2);
    VmBytes dbl(1025, 0xff);
    dbl[0] = 0xfe;
    dbl[1023] = 0xff;
    dbl[1024] = 0x00;
    check_wide(0xa0, {max_pos_1024, two}, {dbl});

    // Reject 1025-byte numeric input to arithmetic
    CHECK(EvaluateVm(Hex("98"), {VmBytes(1025, 0)}, wide).status ==
          VmStatus::Invalid);
    CHECK(EvaluateVm(Hex("8b"), {VmBytes(1025, 0)}, wide).status ==
          VmStatus::Invalid);

    // LOG2_Q64 full-precision recurrence for e > 127 at half-ULP threshold:
    // floor(sqrt(2^255)) = 0xb504f333f9de6484597d89b3754abe9f, so
    // x_hi = 2 * floor(sqrt(2^255)) + 1 = 0x16a09e667f3bcc908b2fb1366ea957d3f (e=128)
    // has x_hi^2 > 2^256 (LOG = 0x808000000000000000), while x_lo = x_hi - 1
    // has x_lo^2 < 2^256 (LOG = 0x807fffffffffffffff).
    VmBytes x_hi = Hex("3f7d95ea6613fbb208c9bcf367e6096a01000000000000000000000000000000");
    VmBytes x_lo = Hex("3e7d95ea6613fbb208c9bcf367e6096a01000000000000000000000000000000");
    check_wide(0xb3, {x_hi}, {Hex("00000000000000808000000000000000")});
    check_wide(0xb3, {x_lo}, {Hex("ffffffffffffff7f8000000000000000")});

    // Quadratic static cost scaling for MUL / DIV / SQRT / LOG on >16B operands
    auto schedule = IllustrativeCost();
    const auto c16 = EvaluateVmCharged(Hex("a0794e"), {VmBytes(16, 1), VmBytes(16, 1)},
                                       wide, schedule);
    const auto c32 = EvaluateVmCharged(Hex("a0794e"), {VmBytes(32, 1), VmBytes(32, 1)},
                                       wide, schedule);
    const auto c64 = EvaluateVmCharged(Hex("a0794e"), {VmBytes(64, 1), VmBytes(64, 1)},
                                       wide, schedule);
    const auto c1024 = EvaluateVmCharged(Hex("a0794e"), {VmBytes(1024, 1), VmBytes(1024, 1)},
                                         wide, schedule);
    // Unknown state (pop on empty stack in untaken branch, then MUL) must charge >= Known 1024B
    const auto c_unk = EvaluateVmCharged(Hex("006179a0644e"), {}, wide, schedule);
    CHECK(c16.charged && c32.charged && c64.charged && c1024.charged && c_unk.charged);
    CHECK(c16.accounting_cost < c32.accounting_cost);
    CHECK(c32.accounting_cost < c64.accounting_cost);
    CHECK(c64.accounting_cost < c1024.accounting_cost);
    CHECK(c1024.accounting_cost <= c_unk.accounting_cost);
}

// STATEVERIFY (ed) is `Hash32 ->`: the static pass pops its operand, charges
// it at that slot's bound and pushes nothing, so the instructions after it
// keep exact bounds. It prices exactly like DROP, which has the same stack
// effect and, in every schedule here, the same price.
void StateVerifyCost() {
    const VmProfile launch{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    const auto approved = ApprovedVmCostProfile(1000000);
    const VmBytes root(32, 0x5a);
    auto push_root = [&](const std::string &tail) {
        VmBytes script{32};
        script.insert(script.end(), root.begin(), root.end());
        const auto rest = Hex(tail);
        script.insert(script.end(), rest.begin(), rest.end());
        return script;
    };
    auto cat = [](VmBytes a, const VmBytes &b) {
        a.insert(a.end(), b.begin(), b.end());
        return a;
    };
    auto charge = [&](const VmBytes &script, const std::vector<VmBytes> &args,
                      const VmCostProfile &cost) {
        const auto charged =
            EvaluateVmCharged(script, args, launch, cost, 1, 1);
        CHECK(charged.charged);
        return uint64_t(charged.accounting_cost);
    };
    // One byte of script, then 1 + ceil(32 / 1024) for the opcode.
    CHECK(charge(Hex("ed"), {root}, approved) == 3);
    // 35 bytes of script; the push, STATEVERIFY and the final 1 each cost 2.
    CHECK(charge(push_root("ed 4e"), {}, approved) == 41);
    // Straight-line work after it, inside both arms of a conditional, and
    // inside a loop: each charged as the same script with DROP in its place.
    VmCostProfile unit;
    unit.max_invocation_cost = 100000000;
    unit.structural_byte_cost = 1;
    for (auto &op : unit.opcode) op = {1, 1, 1};
    for (const auto &script : {
             push_root("ed 4e 4e 9e 03616263 b8 7a 88 ba 79 79 4e"),
             push_root("ed 10" + std::string(32, '1') + "a0 a0 79 4e"),
             cat(Hex("4e 61"), push_root("ed 63 60 64 4e")),
             cat(Hex("00 62 4e 63"), push_root("ed 64 4e")),
             cat(Hex("4f 69 79"), push_root("ed 6a 4e")),
             cat(Hex("c9 69 79 4e 61"), push_root("ed 64 6a 4e")),
             cat(Hex("4f 69 4f 69 79"), push_root("ed 6a 79 6a 4e")),
         }) {
        auto as_drop = script;
        // The only ed byte outside the pushed root is STATEVERIFY itself.
        for (size_t i = 0; i < as_drop.size(); ++i) {
            if (as_drop[i] == 32) {
                i += 32;
            } else if (as_drop[i] == 0xed) {
                as_drop[i] = 0x79;
            } else if (as_drop[i] == 0x10) {
                i += 16;
            } else if (as_drop[i] == 0x03) {
                i += 3;
            }
        }
        CHECK(as_drop != script);
        for (const VmCostProfile *cost : {&approved, static_cast<const VmCostProfile *>(&unit)})
            CHECK(charge(script, {}, *cost) == charge(as_drop, {}, *cost));
    }
    // Run against a coin that holds the root: sizes are exact, so the static
    // charge equals the metered work.
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x51);
    spend.sequence = UINT32_MAX;
    spend.witnesses = {BranchWitness{Hex("4e"), {}, {}}};
    tx.inputs = {spend};
    Output coin;
    coin.value = 700;
    coin.branches = {Hash{}};
    coin.paths = {{0}};
    coin.flags = 4;
    std::copy(root.begin(), root.end(), coin.state_root.begin());
    ResolvedCoins resolved{coin};
    Output pay = coin;
    pay.flags = 0;
    pay.state_root = Hash{};
    pay.branches[0].fill(0x46);
    tx.outputs = {pay};
    for (const auto &script : {
             push_root("ed 4e"),
             push_root("ed 4e 4e 9e 03616263 b8 79 79 4e"),
             cat(Hex("4e 61"), push_root("ed 63 60 64 4e")),
             cat(Hex("4f 69 79"), push_root("ed 6a 4e")),
         }) {
        tx.inputs[0].witnesses[0].script = script;
        resolved[0]->branches[0] = BranchLeaf(script);
        VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0,
                               std::nullopt};
        const auto run =
            EvaluateVmCharged(script, {}, launch, unit, 1, 1, &ctx);
        CHECK(run.invocation.status == VmStatus::Success && run.charged);
        if (run.accounting_cost != run.invocation.executed_cost)
            throw std::runtime_error(
                "STATEVERIFY script " + std::to_string(script.size()) +
                " bytes: static " + std::to_string(uint64_t(run.accounting_cost)) +
                " metered " + std::to_string(uint64_t(run.invocation.executed_cost)));
    }
}

#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
// The size pass's soundness obligation, checked step by step over random
// scripts: on entry to every instruction that execution reaches, failing
// ones included, the stacks have the heights the pass tracked and every item
// is no larger than the bound the pass gave its slot, on the main and the
// alternate stack alike. Where the pass is in its unknown state it claims
// nothing and charges the maximum.
void SizeBoundsHoldAtEveryStep() {
    namespace gen = lotus::v2::test_scripts;
    std::vector<uint16_t> assigned;
    for (unsigned op = 0; op < 256; ++op)
        if (op != VM_EXT2_PREFIX &&
            ClassifyVmOpcode(uint8_t(op)) == VmOpcodeClass::Assigned)
            assigned.push_back(uint16_t(op));
    // The launch limits, and a small element limit at which bounds clamp.
    const VmProfile launch{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    const VmProfile small{4096, 16, 512, 64, 16, 8192, 16, 1000000};
    const VmCostProfile cost = ApprovedVmCostProfile(~VmCostUnits(0) >> 8);
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    const ChainId chain{};
    std::mt19937_64 rng(20261214);
    const size_t kScripts = 40000;
    size_t steps = 0, known_steps = 0, completed = 0;
    std::set<uint8_t> known_ops;
    for (size_t n = 0; n < kScripts; ++n) {
        gen::Generator generator{rng, assigned, {}, {}, 0};
        for (size_t k = 1 + generator.Pick(12); k > 0; --k) generator.Step(0);
        const gen::Bytes script = gen::Assemble(generator.out);
        std::vector<VmBytes> arguments;
        for (size_t k = generator.Pick(3); k > 0; --k)
            arguments.push_back(VmBytes(generator.Pick(2) ? 16 : 300, 1));
        const VmProfile &profile = n % 3 == 2 ? small : launch;
        if (script.size() > profile.max_script_bytes) continue;
        // Input 0 spends a coin with state; input 1 mints.
        Transaction tx;
        tx.inputs.resize(2);
        for (auto &input : tx.inputs) {
            input.sequence = UINT32_MAX;
            input.witnesses = {BranchWitness{script, {}, arguments}};
        }
        tx.inputs[0].flags = 1;
        tx.inputs[0].prev_txid.fill(0x51);
        tx.inputs[1].flags = 3;
        tx.inputs[1].prev_txid = BranchLeaf(script);
        Output coin;
        coin.value = 100000;
        coin.branches = {BranchLeaf(script), Hash{}};
        coin.paths = {{0}, {0, 1}};
        coin.flags = 4;
        const auto root = gen::StateRoot();
        std::copy(root.begin(), root.end(), coin.state_root.begin());
        Output pay = coin;
        pay.flags = 0;
        pay.state_root = Hash{};
        pay.branches[1].fill(0x46);
        tx.outputs = {pay, coin};
        const ResolvedCoins resolved{coin, std::nullopt};
        for (size_t input = 0; input < 2; ++input) {
            PositiveDelta delta{};
            delta[0] = 1;
            VmExecutionContext ctx{tx, tx_profile, chain, resolved, input, 0,
                                   input == 1 ? std::optional(delta)
                                              : std::nullopt};
            VmSizeProbe probe;
            SetVmSizeProbe(&probe);
            const auto run = EvaluateVmCharged(script, arguments, profile,
                                               cost, 2, 2, &ctx);
            SetVmSizeProbe(nullptr);
            completed += run.invocation.status == VmStatus::Success ||
                         run.invocation.error == "unclean final stack";
            for (const auto &seen : probe.actual) {
                ++steps;
                if (seen.index >= probe.bounds.size() ||
                    !probe.bounds[seen.index])
                    throw std::runtime_error("size pass never visited a step");
                const auto &bound = *probe.bounds[seen.index];
                if (!bound.known) continue;
                ++known_steps;
                known_ops.insert(uint8_t(seen.op));
                std::string problem;
                if (bound.main.size() != seen.main.size() ||
                    bound.alt.size() != seen.alt.size())
                    problem = "stack height differs";
                for (size_t i = 0; problem.empty() && i < seen.main.size(); ++i)
                    if (seen.main[i] > bound.main[i]) problem = "main item larger";
                for (size_t i = 0; problem.empty() && i < seen.alt.size(); ++i)
                    if (seen.alt[i] > bound.alt[i]) problem = "alt item larger";
                if (!problem.empty()) {
                    std::string hex;
                    for (uint8_t b : script) {
                        const char *digits = "0123456789abcdef";
                        hex += digits[b >> 4];
                        hex += digits[b & 15];
                    }
                    throw std::runtime_error(
                        "size pass bound does not hold (" + problem + ")" +
                        " at instruction " + std::to_string(seen.index) +
                        " input " + std::to_string(input) + ": " + hex);
                }
            }
        }
    }
    std::cout << "size bounds held at " << known_steps << " of " << steps
              << " steps (" << completed << " runs completed)\n";
    CHECK(known_steps > steps / 2);
    CHECK(completed > kScripts / 4);
    // Every assigned opcode was reached with a bound the pass claimed. The
    // ELSE, ENDIF and ENDENUMERATE markers are not steps of their own.
    for (uint16_t op : assigned)
        if (op != 0x63 && op != 0x64 && op != 0x6a &&
            !known_ops.count(uint8_t(op)))
            throw std::runtime_error("opcode " + std::to_string(op) +
                                     " never reached with a known bound");
}
#endif
void WotsPkAndTweakMerkle() {
    const VmProfile full_profile{10000, 64, 8192, 256, 256, 65536, 16, 1000000};
    const VmCostProfile approved = ApprovedVmCostProfile(1000000);
    auto num_u32 = [](uint32_t v) {
        VmBytes out(16, 0);
        out[0] = uint8_t(v & 0xff);
        out[1] = uint8_t((v >> 8) & 0xff);
        out[2] = uint8_t((v >> 16) & 0xff);
        out[3] = uint8_t((v >> 24) & 0xff);
        return out;
    };
    auto push16 = [&](uint32_t v) {
        VmBytes s{0x10};
        auto n = num_u32(v);
        s.insert(s.end(), n.begin(), n.end());
        return s;
    };
    auto uncached_hash = [](uint8_t alg, const VmBytes &in, size_t n) {
        VmBytes out(32);
        if (alg == 0) {
            CSHA256 h;
            h.Write(in.data(), in.size());
            h.Finalize(out.data());
        } else {
            blake3_hasher h;
            blake3_hasher_init(&h);
            blake3_hasher_update(&h, in.data(), in.size());
            blake3_hasher_finalize(&h, out.data(), 32);
        }
        out.resize(n);
        return out;
    };
    auto tweaked_hash = [&](uint8_t alg, const VmBytes &pk_seed,
                            const VmBytes &adrs, const VmBytes &payload,
                            size_t n) {
        VmBytes pre(64, 0);
        std::copy(pk_seed.begin(), pk_seed.end(), pre.begin());
        pre.insert(pre.end(), adrs.begin(), adrs.end());
        pre.insert(pre.end(), payload.begin(), payload.end());
        return uncached_hash(alg, pre, n);
    };
    auto pack_wots = [](uint32_t hash_alg, uint32_t n_code, uint32_t w_code,
                        uint32_t mode, uint32_t adrs_mode,
                        uint32_t target_sum = 0) {
        return hash_alg | (n_code << 2) | (w_code << 3) | (mode << 5) |
               (adrs_mode << 7) | (target_sum << 9);
    };
    auto eval_op = [&](uint8_t op, const std::vector<VmBytes> &args) {
        return EvaluateVm(VmBytes{op, 0x79, 0x4e}, args, full_profile);
    };
    auto check_eq = [&](uint8_t op, const std::vector<VmBytes> &args,
                        const VmBytes &expected) {
        VmBytes script{op};
        if (expected.size() <= 0x4b) {
            script.push_back(uint8_t(expected.size()));
        } else {
            script.push_back(0x4c);
            script.push_back(uint8_t(expected.size()));
        }
        script.insert(script.end(), expected.begin(), expected.end());
        script.push_back(0x91); // EQUAL
        const auto res = EvaluateVm(script, args, full_profile);
        CHECK(res.status == VmStatus::Success);
    };

    // 1. WOTS_PK: BIP 363 WOTS+C (SHA-256 and BLAKE3, n=16, b=4, L=32, target_sum=240)
    for (uint8_t alg : {uint8_t(0), uint8_t(1)}) {
        const uint32_t params = pack_wots(alg, 0, 1, 1, 1, 240);
        const VmBytes pk_seed(16, 0x11);
        const VmBytes msg(32, 0x22);
        VmBytes adrs(22, 0);
        adrs[0] = 0x05;
        adrs[8] = 0x01;
        adrs[9] = 16; // SF_WOTS_C_HASH
        adrs[10] = 0xaa;
        adrs[13] = 0xbb;
        // Find a valid 16-bit counter whose nibbles sum to 240
        uint16_t ctr = 0;
        std::vector<uint8_t> idx(32);
        bool found = false;
        for (uint32_t c = 0; c < 65536; ++c) {
            VmBytes grind_adrs(adrs.begin(), adrs.begin() + 10);
            grind_adrs[9] = uint8_t(adrs[9] + 6);
            VmBytes payload = msg;
            payload.insert(payload.end(), 8, 0);
            payload.push_back(uint8_t(c >> 8));
            payload.push_back(uint8_t(c & 0xff));
            auto h = tweaked_hash(alg, pk_seed, grind_adrs, payload, 16);
            size_t sum = 0;
            for (size_t i = 0; i < 16; ++i) {
                idx[2 * i] = (h[i] >> 4) & 0xf;
                idx[2 * i + 1] = h[i] & 0xf;
                sum += idx[2 * i] + idx[2 * i + 1];
            }
            if (sum == 240) {
                ctr = uint16_t(c);
                found = true;
                break;
            }
        }
        CHECK(found);
        VmBytes sig;
        sig.push_back(uint8_t(ctr >> 8));
        sig.push_back(uint8_t(ctr & 0xff));
        VmBytes tips;
        for (size_t i = 0; i < 32; ++i) {
            VmBytes node(16, uint8_t(0x30 + i));
            sig.insert(sig.end(), node.begin(), node.end());
            VmBytes step_adrs = adrs;
            step_adrs[17] = uint8_t(i);
            for (uint32_t j = idx[i]; j < 15; ++j) {
                step_adrs[21] = uint8_t(j);
                node = tweaked_hash(alg, pk_seed, step_adrs, node, 16);
            }
            tips.insert(tips.end(), node.begin(), node.end());
        }
        VmBytes pk_adrs = adrs;
        pk_adrs[9] = uint8_t(adrs[9] + 1);
        const VmBytes expected_pk =
            tweaked_hash(alg, pk_seed, pk_adrs, tips, 16);
        check_eq(0xb5, {sig, msg, pk_seed, adrs, num_u32(params)}, expected_pk);

        // Exact static cost with preceding constant PUSH_16 params:
        // structural(19) + PUSH_16(1) + WOTS_PK(504) + DROP(1) + ONE(1) = 526
        VmBytes cost_script = push16(params);
        cost_script.push_back(0xb5);
        cost_script.push_back(0x79);
        cost_script.push_back(0x4e);
        const auto charged = EvaluateVmCharged(
            cost_script, {sig, msg, pk_seed, adrs}, full_profile, approved);
        CHECK(charged.invocation.status == VmStatus::Success);
        // structural=20, PUSH_16=1+1=2 (16B result -> ceil(16/1024)=1), WOTS_PK=504, DROP=1+1=2, ONE=1+1=2
        CHECK(charged.accounting_cost == 20 + 2 + 504 + 2 + 2);
        CHECK(charged.invocation.executed_cost <= charged.accounting_cost);

        // Wrong counter (constant-sum mismatch) -> Invalid
        uint16_t bad_ctr = ctr;
        for (uint32_t c = 0; c < 65536; ++c) {
            VmBytes grind_adrs(adrs.begin(), adrs.begin() + 10);
            grind_adrs[9] = uint8_t(adrs[9] + 6);
            VmBytes payload = msg;
            payload.insert(payload.end(), 8, 0);
            payload.push_back(uint8_t(c >> 8));
            payload.push_back(uint8_t(c & 0xff));
            auto h = tweaked_hash(alg, pk_seed, grind_adrs, payload, 16);
            size_t sum = 0;
            for (size_t i = 0; i < 16; ++i)
                sum += ((h[i] >> 4) & 0xf) + (h[i] & 0xf);
            if (sum != 240) {
                bad_ctr = uint16_t(c);
                break;
            }
        }
        VmBytes bad_sig = sig;
        bad_sig[0] = uint8_t(bad_ctr >> 8);
        bad_sig[1] = uint8_t(bad_ctr & 0xff);
        CHECK(eval_op(0xb5, {bad_sig, msg, pk_seed, adrs, num_u32(params)})
                  .status == VmStatus::Invalid);
    }

    // 2. WOTS_PK: BIP 363 WOTS-TW (n=16, b=4, L=35, static cost = 1074)
    {
        const uint32_t params = pack_wots(0, 0, 1, 0, 1, 0);
        const VmBytes pk_seed(16, 0x44);
        const VmBytes msg(16, 0x00); // all zeros -> max checksum
        VmBytes adrs(22, 0);
        adrs[9] = 0; // SL_WOTS_TW_HASH
        VmBytes sig(35 * 16, 0x55);
        VmBytes tips;
        // msg nibbles all 0; cs = 32*15 = 480 = 0x1e0 -> [1, 14, 0]
        std::vector<uint8_t> idx(35, 0);
        idx[32] = 1;
        idx[33] = 14;
        idx[34] = 0;
        for (size_t i = 0; i < 35; ++i) {
            VmBytes node(16, 0x55);
            VmBytes step_adrs = adrs;
            step_adrs[17] = uint8_t(i);
            for (uint32_t j = idx[i]; j < 15; ++j) {
                step_adrs[21] = uint8_t(j);
                node = tweaked_hash(0, pk_seed, step_adrs, node, 16);
            }
            tips.insert(tips.end(), node.begin(), node.end());
        }
        VmBytes pk_adrs = adrs;
        pk_adrs[9] = 1;
        const VmBytes expected_pk =
            tweaked_hash(0, pk_seed, pk_adrs, tips, 16);
        check_eq(0xb5, {sig, msg, pk_seed, adrs, num_u32(params)}, expected_pk);

        VmBytes cost_script = push16(params);
        cost_script.push_back(0xb5);
        cost_script.push_back(0x79);
        cost_script.push_back(0x4e);
        const auto charged = EvaluateVmCharged(
            cost_script, {sig, msg, pk_seed, adrs}, full_profile, approved);
        CHECK(charged.invocation.status == VmStatus::Success);
        CHECK(charged.accounting_cost == 20 + 2 + 1074 + 2 + 2);
    }

    // 3. WOTS_PK: Plain untweaked WOTS (n=32, b=4, L=67, static cost = 2082)
    for (uint8_t alg : {uint8_t(0), uint8_t(1)}) {
        const uint32_t params = pack_wots(alg, 1, 1, 2, 0, 0);
        const VmBytes msg(32, 0xff); // all 15s -> cs = 0 -> [0, 0, 0]
        const VmBytes sig(67 * 32, 0x77);
        VmBytes tips;
        for (size_t i = 0; i < 67; ++i) {
            VmBytes node(32, 0x77);
            const uint32_t start = i < 64 ? 15 : 0;
            for (uint32_t j = start; j < 15; ++j)
                node = uncached_hash(alg, node, 32);
            tips.insert(tips.end(), node.begin(), node.end());
        }
        const VmBytes expected_pk = uncached_hash(alg, tips, 32);
        check_eq(0xb5, {sig, msg, {}, {}, num_u32(params)}, expected_pk);

        VmBytes cost_script = push16(params);
        cost_script.push_back(0xb5);
        cost_script.push_back(0x79);
        cost_script.push_back(0x4e);
        const auto charged = EvaluateVmCharged(
            cost_script, {sig, msg, {}, {}}, full_profile, approved);
        CHECK(charged.invocation.status == VmStatus::Success);
        CHECK(charged.accounting_cost == 20 + 2 + 2082 + 2 + 2);
    }

    // 4. WOTS_PK: b=2 multi-chunk BLAKE3 T_pk (n=32, b=2, L=133, 4256B sig > 1024B chunk)
    {
        const uint32_t params = pack_wots(1, 1, 0, 0, 1, 0);
        const VmBytes pk_seed(32, 0x99);
        const VmBytes msg(32, 0xff); // all 3s -> cs = 0 -> 5 zeros
        VmBytes adrs(22, 0);
        adrs[9] = 0;
        const VmBytes sig(133 * 32, 0xaa);
        VmBytes tips;
        for (size_t i = 0; i < 133; ++i) {
            VmBytes node(32, 0xaa);
            const uint32_t start = i < 128 ? 3 : 0;
            VmBytes step_adrs = adrs;
            step_adrs[17] = uint8_t(i);
            for (uint32_t j = start; j < 3; ++j) {
                step_adrs[21] = uint8_t(j);
                node = tweaked_hash(1, pk_seed, step_adrs, node, 32);
            }
            tips.insert(tips.end(), node.begin(), node.end());
        }
        VmBytes pk_adrs = adrs;
        pk_adrs[9] = 1;
        const VmBytes expected_pk =
            tweaked_hash(1, pk_seed, pk_adrs, tips, 32);
        check_eq(0xb5, {sig, msg, pk_seed, adrs, num_u32(params)}, expected_pk);
    }

    // 5. WOTS_PK: invalid constant in unexecuted IF arm -> fallback 17,380 cu (no underflow)
    {
        // mode=1 with target_sum=65535 (invalid, > L*(w-1)) inside unexecuted IF
        const uint32_t bad_params = pack_wots(0, 0, 1, 1, 1, 65535);
        VmBytes s{0x00, 0x61}; // 0 IF
        auto p16 = push16(bad_params);
        s.insert(s.end(), p16.begin(), p16.end());
        s.push_back(0xb5); // WOTS_PK
        s.push_back(0x64); // ENDIF
        s.push_back(0x4e); // 1
        const auto charged = EvaluateVmCharged(s, {}, full_profile, approved);
        CHECK(charged.invocation.status == VmStatus::Success);
        // Must include the 17,380 fallback cost
        CHECK(charged.accounting_cost >= 17380);
        // Same script with non-constant params (NOP before WOTS_PK) has same WOTS_PK fallback
        VmBytes s_nonconst{0x00, 0x61};
        s_nonconst.insert(s_nonconst.end(), p16.begin(), p16.end());
        s_nonconst.push_back(0x60);
        s_nonconst.push_back(0xb5);
        s_nonconst.push_back(0x64);
        s_nonconst.push_back(0x4e);
        const auto charged2 =
            EvaluateVmCharged(s_nonconst, {}, full_profile, approved);
        CHECK(charged2.invocation.status == VmStatus::Success);
        // Only difference is 1 byte structural + 1 cu for NOP (0x60)
        CHECK(charged2.accounting_cost == charged.accounting_cost + 2);
    }

    // 6. WOTS_PK adversarial rejections
    {
        const VmBytes z16(16, 0), z22(22, 0), z32(32, 0);
        // mode==2 && n_code==0 (forbidden 16B untweaked WOTS)
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, {}, {},
                             num_u32(pack_wots(0, 0, 1, 2, 0, 0))})
                  .status == VmStatus::Invalid);
        // w_code==3 reserved
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, z22,
                             num_u32(pack_wots(0, 0, 3, 0, 1, 0))})
                  .status == VmStatus::Invalid);
        // hash_alg==2 reserved
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, z22,
                             num_u32(pack_wots(2, 0, 1, 0, 1, 0))})
                  .status == VmStatus::Invalid);
        // adrs_mode==0 with mode==0
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, z22,
                             num_u32(pack_wots(0, 0, 1, 0, 0, 0))})
                  .status == VmStatus::Invalid);
        // mode==0 with nonzero target_sum
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, z22,
                             num_u32(pack_wots(0, 0, 1, 0, 1, 1))})
                  .status == VmStatus::Invalid);
        // mode==1 with target_sum==0 or target_sum==480 (L*(w-1))
        CHECK(eval_op(0xb5, {VmBytes(2 + 32 * 16, 0), z32, z16, z22,
                             num_u32(pack_wots(0, 0, 1, 1, 1, 0))})
                  .status == VmStatus::Invalid);
        CHECK(eval_op(0xb5, {VmBytes(2 + 32 * 16, 0), z32, z16, z22,
                             num_u32(pack_wots(0, 0, 1, 1, 1, 480))})
                  .status == VmStatus::Invalid);
        // adrs_base[14..21] nonzero
        VmBytes bad_adrs(22, 0);
        bad_adrs[21] = 1;
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, bad_adrs,
                             num_u32(pack_wots(0, 0, 1, 0, 1, 0))})
                  .status == VmStatus::Invalid);
        // adrs_base[9] > 254 (mode==0) or > 249 (mode==1)
        VmBytes hi_adrs(22, 0);
        hi_adrs[9] = 255;
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, hi_adrs,
                             num_u32(pack_wots(0, 0, 1, 0, 1, 0))})
                  .status == VmStatus::Invalid);
        hi_adrs[9] = 250;
        CHECK(eval_op(0xb5, {VmBytes(2 + 32 * 16, 0), z32, z16, hi_adrs,
                             num_u32(pack_wots(0, 0, 1, 1, 1, 240))})
                  .status == VmStatus::Invalid);
        // bit 25 set
        CHECK(eval_op(0xb5, {VmBytes(35 * 16, 0), z16, z16, z22,
                             num_u32(pack_wots(0, 0, 1, 0, 1, 0) | (1u << 25))})
                  .status == VmStatus::Invalid);
    }

    // 7. TWEAK_MERKLE: adrs_mode=0 (FXMSS), adrs_mode=1 (XMSS & FORS), k=0/1/65/255
    for (uint8_t alg : {uint8_t(0), uint8_t(1)}) {
        // FXMSS 1-step (n=16, adrs_mode=0, hash_leaf=0, static cost = 5 cu)
        const uint32_t fxmss_p = alg;
        const VmBytes leaf(16, 0x11), auth(16, 0x22), pk_seed(16, 0x33);
        VmBytes adrs(22, 0);
        adrs[0] = 254;
        adrs[8] = 1; // odd -> right child
        adrs[9] = 18;
        VmBytes next_adrs = adrs;
        next_adrs[0] = 255;
        next_adrs[8] = 0;
        VmBytes pair = auth;
        pair.insert(pair.end(), leaf.begin(), leaf.end());
        const VmBytes expected = tweaked_hash(alg, pk_seed, next_adrs, pair, 16);
        check_eq(0xb6, {leaf, auth, pk_seed, adrs, num_u32(fxmss_p)}, expected);

        VmBytes cs{uint8_t(alg == 0 ? 0x00 : 0x4e), 0xb6, 0x79, 0x4e};
        const auto charged = EvaluateVmCharged(
            cs, {leaf, auth, pk_seed, adrs}, full_profile, approved);
        CHECK(charged.invocation.status == VmStatus::Success);
        // structural=4, push_lit=2, TWEAK_MERKLE=5, DROP=2, ONE=2 => 15
        CHECK(charged.accounting_cost == 4 + 2 + 5 + 2 + 2);

        // FORS 13-step (n=16, adrs_mode=1, hash_leaf=1 -> params = alg | 8 | 16 = alg + 24, cost = 31 cu)
        const uint32_t fors_p = alg | 8u | 16u;
        const VmBytes fors_auth(13 * 16, 0x44);
        VmBytes fors_adrs(22, 0);
        fors_adrs[9] = 3; // SL_FORS_TREE
        fors_adrs[21] = 0x05;
        VmBytes node = tweaked_hash(alg, pk_seed, fors_adrs, leaf, 16);
        uint32_t h = 0, idx = 5;
        for (size_t j = 0; j < 13; ++j) {
            const bool right = ((idx >> j) & 1u) != 0;
            VmBytes step_adrs = fors_adrs;
            const uint32_t hn = h + uint32_t(j) + 1;
            const uint32_t in = idx >> (j + 1);
            step_adrs[17] = uint8_t(hn);
            step_adrs[21] = uint8_t(in);
            VmBytes sib(16, 0x44);
            VmBytes p2 = right ? sib : node;
            const VmBytes &r2 = right ? node : sib;
            p2.insert(p2.end(), r2.begin(), r2.end());
            node = tweaked_hash(alg, pk_seed, step_adrs, p2, 16);
        }
        check_eq(0xb6, {leaf, fors_auth, pk_seed, fors_adrs, num_u32(fors_p)},
                 node);

        VmBytes fcs = push16(fors_p);
        fcs.push_back(0xb6);
        fcs.push_back(0x79);
        fcs.push_back(0x4e);
        const auto fcharged = EvaluateVmCharged(
            fcs, {leaf, fors_auth, pk_seed, fors_adrs}, full_profile, approved);
        CHECK(fcharged.invocation.status == VmStatus::Success);
        CHECK(fcharged.accounting_cost == 20 + 2 + 31 + 2 + 2);

        // k=0 with hash_leaf=0 returns leaf unchanged; k=0 with hash_leaf=1 returns F(leaf)
        check_eq(0xb6, {leaf, {}, pk_seed, adrs, num_u32(alg)}, leaf);
        check_eq(0xb6, {leaf, {}, pk_seed, fors_adrs, num_u32(fors_p)},
                 tweaked_hash(alg, pk_seed, fors_adrs, leaf, 16));
    }

    // 8. TWEAK_MERKLE: k=65 (shift >= 64 safety) and overflow checks
    {
        const VmBytes leaf(16, 0x01), pk_seed(16, 0x02);
        const VmBytes auth65(65 * 16, 0x03);
        VmBytes adrs(22, 0);
        adrs[8] = 0x01;
        CHECK(eval_op(0xb6, {leaf, auth65, pk_seed, adrs, num_u32(0)}).status ==
              VmStatus::Success);
        // adrs_mode=0 height overflow: start_height=255, k=1 -> 256 > 255
        VmBytes ov0(22, 0);
        ov0[0] = 255;
        CHECK(eval_op(0xb6, {leaf, VmBytes(16, 0), pk_seed, ov0, num_u32(0)})
                  .status == VmStatus::Invalid);
        // adrs_mode=1 height overflow: start_height=UINT32_MAX, k=1 -> overflow!
        VmBytes ov1(22, 0);
        ov1[14] = 0xff;
        ov1[15] = 0xff;
        ov1[16] = 0xff;
        ov1[17] = 0xff;
        CHECK(eval_op(0xb6, {leaf, VmBytes(16, 0), pk_seed, ov1, num_u32(8)})
                  .status == VmStatus::Invalid);
        // k=256 > 255 -> Invalid
        CHECK(eval_op(0xb6, {leaf, VmBytes(256 * 16, 0), pk_seed, VmBytes(22, 0),
                             num_u32(0)})
                  .status == VmStatus::Invalid);
        // params=32 -> Invalid
        CHECK(eval_op(0xb6, {leaf, {}, pk_seed, VmBytes(22, 0), num_u32(32)})
                  .status == VmStatus::Invalid);
    }
}
} // namespace
// Read inputs (kind 05): framing, identities, signature commitment, and the
// two introspection opcodes. Existing input opcodes never see a read coin.
void ReadInputs() {
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    ChainId chain{};
    for (size_t i = 0; i < chain.size(); ++i) chain[i] = uint8_t(i);
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x33);
    spend.prev_index = 1;
    spend.sequence = UINT32_MAX;
    spend.witnesses.push_back(BranchWitness{Hex("4e"), {}, {}});
    tx.inputs.push_back(spend);
    Output coin;
    coin.value = 2000;
    coin.branches = {BranchLeaf(spend.witnesses[0].script)};
    coin.paths = {{0}};
    Output created = coin;
    created.value = 1000;
    tx.outputs.push_back(created);
    ReadInput read0, read1;
    read0.prev_txid.fill(0x55);
    read0.prev_index = 0;
    read1.prev_txid.fill(0x66);
    read1.prev_index = 7;
    tx.reads = {read0, read1};

    // Framing: reads follow the inputs, 41 bytes each, counted in the
    // header's input count.
    std::vector<uint8_t> wire, plain_wire;
    std::string error;
    CHECK(EncodeTransaction(tx, tx_profile, wire, error));
    Transaction plain = tx;
    plain.reads.clear();
    CHECK(EncodeTransaction(plain, tx_profile, plain_wire, error));
    CHECK(wire.size() == plain_wire.size() + 2 * READ_INPUT_BYTES);
    CHECK(wire[12] == 3 && wire[13] == 0);
    Transaction decoded;
    CHECK(DecodeTransaction(wire, tx_profile, decoded, error));
    CHECK(decoded.reads == tx.reads && decoded.inputs.size() == 1);
    // A read is outpoint, sequence ffffffff and flags 05.
    {
        std::vector<uint8_t> encoded;
        EncodeReadInput(read1, encoded);
        CHECK(encoded.size() == READ_INPUT_BYTES);
        CHECK(std::search(wire.begin(), wire.end(), encoded.begin(),
                          encoded.end()) != wire.end());
        CHECK(encoded[36] == 0xff && encoded[39] == 0xff && encoded[40] == 5);
        // Any other sequence is refused.
        auto bad = wire;
        auto at = std::search(bad.begin(), bad.end(), encoded.begin(),
                              encoded.end());
        at[36] = 0xfe;
        Transaction out;
        CHECK(!DecodeTransaction(bad, tx_profile, out, error));
    }
    {
        // A spend after a read is refused: reads come last. Move the
        // first read in front of the spend.
        std::vector<uint8_t> a;
        EncodeReadInput(read0, a);
        std::vector<uint8_t> frame(wire.begin(), wire.begin() + 16);
        frame.insert(frame.end(), a.begin(), a.end());
        std::vector<uint8_t> rest(wire.begin() + 16, wire.end());
        auto pos = std::search(rest.begin(), rest.end(), a.begin(), a.end());
        CHECK(pos != rest.end());
        rest.erase(pos, pos + a.size());
        frame.insert(frame.end(), rest.begin(), rest.end());
        Transaction out;
        CHECK(!DecodeTransaction(frame, tx_profile, out, error));
        CHECK(error == "read input order");
    }
    {
        // An outpoint is named once, whether spent or read.
        Transaction duplicate = tx;
        duplicate.reads[0].prev_txid = spend.prev_txid;
        duplicate.reads[0].prev_index = spend.prev_index;
        std::vector<uint8_t> out;
        CHECK(!EncodeTransaction(duplicate, tx_profile, out, error));
        Hash32 a{}, b{};
        CHECK(!ComputeTransactionIdentities(duplicate, tx_profile, chain, a, b,
                                            error));
        Transaction twice = tx;
        twice.reads[1] = twice.reads[0];
        CHECK(!EncodeTransaction(twice, tx_profile, out, error));
    }
    // The identities commit to the reads.
    Hash32 txid{}, txhash{}, plain_txid{}, plain_txhash{};
    CHECK(ComputeTransactionIdentities(tx, tx_profile, chain, txid, txhash,
                                       error));
    CHECK(ComputeTransactionIdentities(plain, tx_profile, chain, plain_txid,
                                       plain_txhash, error));
    CHECK(txid != plain_txid && txhash != plain_txhash);
    {
        Transaction other = tx;
        other.reads[1].prev_index = 8;
        Hash32 a{}, b{};
        CHECK(ComputeTransactionIdentities(other, tx_profile, chain, a, b,
                                           error));
        CHECK(a != txid);
    }

    // Signatures: mode 00 commits through the TxID; modes 01 and 02 append
    // ReadsRoot, so nobody can add or remove a read. Without reads the
    // messages are unchanged.
    ResolvedCoins resolved{coin};
    for (uint8_t mode : {uint8_t(0), uint8_t(1), uint8_t(2)}) {
        Hash with{}, without{}, changed{};
        CHECK(SigningMessage(tx, tx_profile, chain, resolved, 0, 0, mode,
                             std::nullopt, with, error));
        CHECK(SigningMessage(plain, tx_profile, chain, resolved, 0, 0, mode,
                             std::nullopt, without, error));
        Transaction other = tx;
        other.reads.pop_back();
        CHECK(SigningMessage(other, tx_profile, chain, resolved, 0, 0, mode,
                             std::nullopt, changed, error));
        CHECK(with != without && with != changed && changed != without);
    }

    // Introspection.
    Output token_coin;
    token_coin.flags = 1 | 4;
    token_coin.value = 77;
    token_coin.token_id.fill(0xab);
    token_coin.state_root.fill(0xcd);
    token_coin.branches = {Hash32{}, Hash32{}};
    token_coin.branches[0].fill(0x01);
    token_coin.branches[1].fill(0x02);
    token_coin.paths = {{0}, {1}};
    Output native_coin;
    native_coin.value = 5;
    native_coin.branches = {Hash32{}};
    native_coin.paths = {{0}};
    ResolvedCoins read_coins{native_coin, token_coin};
    VmExecutionContext ctx{tx, tx_profile, chain, resolved, 0, 0, std::nullopt};
    ctx.reads = &read_coins;
    auto run = [&](VmBytes script, std::vector<VmBytes> arguments = {}) {
        auto &witness = tx.inputs[0].witnesses[0];
        witness.script = std::move(script);
        witness.arguments = std::move(arguments);
        resolved[0]->branches[0] = BranchLeaf(witness.script);
        return EvaluateVmWithContext(witness.script, witness.arguments,
                                     PROFILE, ctx);
    };
    auto compare = [&](uint8_t j, uint8_t field, const VmBytes &expected) {
        VmBytes script{0x86};
        CHECK(expected.size() <= 75);
        script.push_back(uint8_t(expected.size()));
        script.insert(script.end(), expected.begin(), expected.end());
        script.insert(script.end(), {0x92, 0x4e});
        const auto result = run(script, {Number(j), Number(field)});
        if (result.status != VmStatus::Success)
            throw std::runtime_error("READCOIN " + std::to_string(j) + "/" +
                                     std::to_string(field) + ": " +
                                     result.error);
    };
    CHECK(run(Hex("850110924e")).status == VmStatus::Invalid); // count is 2
    {
        VmBytes script{0x85, 0x10};
        const auto two = Number(2);
        script.insert(script.end(), two.begin(), two.end());
        script.insert(script.end(), {0x92, 0x4e});
        CHECK(run(script).status == VmStatus::Success);
    }
    compare(0, 0, Number(0));
    compare(0, 1, Number(5));
    compare(0, 2, VmBytes(32));
    compare(0, 3, VmBytes(32));
    compare(0, 4, Number(1));
    compare(1, 0, Number(5));
    compare(1, 1, Number(77));
    compare(1, 2, VmBytes(32, 0xab));
    compare(1, 3, VmBytes(32, 0xcd));
    compare(1, 4, Number(2));
    compare(1, 5, VmBytes(32, 0x01));
    compare(1, 6, VmBytes(32, 0x02));
    compare(1, 9, Number(2));
    compare(1, 11, VmBytes(32, 0x66));
    compare(1, 12, Number(7));
    {
        VmBytes encoded;
        CHECK(EncodeCoinOutput(native_coin, encoded, error));
        compare(0, 10, encoded);
    }
    // Out of range: the read, the branch, the field.
    CHECK(run(Hex("86794e"), {Number(2), Number(0)}).status == VmStatus::Invalid);
    CHECK(run(Hex("86794e"), {Number(1), Number(7)}).status == VmStatus::Invalid);
    CHECK(run(Hex("86794e"), {Number(0), Number(13)}).status ==
          VmStatus::Invalid);
    // The spent-input opcodes do not reach a read coin: index 1 is out of
    // range for INPUTVALUE (d6) with one spent input.
    CHECK(run(Hex("d6794e"), {Number(1)}).status == VmStatus::Invalid);
    // No read coins resolved: an operational error, never a verdict.
    ctx.reads = nullptr;
    CHECK(run(Hex("86794e"), {Number(0), Number(0)}).status ==
          VmStatus::OperationalError);
    ctx.reads = &read_coins;

    // A prepared transaction takes the read coins after the inputs' coins.
    {
        ResolvedCoins all{resolved[0], native_coin, token_coin};
        PreparedVmTransaction prepared;
        const auto status = prepared.PrepareChecked(
            tx, tx_profile, chain, all, ApprovedVmCostProfile(1000000), error);
        if (status != SigningPreparationStatus::Ready)
            throw std::runtime_error("read prepare: " + error);
        CHECK(prepared.ReadCoins().size() == 2);
        CHECK(prepared.MatchesIdentityAndCoins(
            prepared.Signing().Identities().txhash, chain, all));
        CHECK(!prepared.MatchesIdentityAndCoins(
            prepared.Signing().Identities().txhash, chain, resolved));
        const auto context = prepared.Invocation(0, 0);
        CHECK(context.reads && context.reads->size() == 2);
        CHECK(context.resolved.size() == 1);
    }
    // A read adds no script charge: it pays by its bytes.
    {
        VmCostProfile cost = ApprovedVmCostProfile(1000000);
        VmCostUnits with = 0, without = 0;
        CHECK(TransactionStaticInvocationCost(tx, tx_profile, PROFILE, cost,
                                              with, error));
        Transaction unread = tx;
        unread.reads.clear();
        CHECK(TransactionStaticInvocationCost(unread, tx_profile, PROFILE, cost,
                                              without, error));
        CHECK(with == without);
    }
}

// The read-input vector of docs/lotus/serialization.md and the SDKs: one
// spend of a 2,000-atom coin under an OP_TRUE leaf, two reads, one output,
// chain id 00..1f.
// A transaction of one spend and 255 reads decodes: a read is 41 bytes, so
// the count bound must not assume the 42-byte smallest spend. A 257th input
// of any kind is refused.
void ReadInputCountBound() {
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x11);
    spend.sequence = UINT32_MAX;
    spend.witnesses.push_back(BranchWitness{Hex("4e"), {}, {}});
    tx.inputs.push_back(spend);
    Output out;
    out.value = 1000;
    out.branches = {BranchLeaf(spend.witnesses[0].script)};
    out.paths = {{0}};
    tx.outputs.push_back(out);
    for (uint32_t i = 0; i < 255; ++i) {
        ReadInput r;
        r.prev_txid.fill(0x22);
        r.prev_index = i;
        tx.reads.push_back(r);
    }
    std::vector<uint8_t> wire;
    std::string error;
    CHECK(EncodeTransaction(tx, DefaultTxProfile, wire, error));
    Transaction decoded;
    CHECK(DecodeTransaction(wire, DefaultTxProfile, decoded, error));
    CHECK(decoded.reads.size() == 255);
    ReadInput extra;
    extra.prev_txid.fill(0x33);
    tx.reads.push_back(extra);
    CHECK(!EncodeTransaction(tx, DefaultTxProfile, wire, error));
}

void ReadInputVector() {
    ChainId chain{};
    for (size_t i = 0; i < chain.size(); ++i) chain[i] = uint8_t(i);
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x11);
    spend.sequence = UINT32_MAX;
    spend.witnesses.push_back(BranchWitness{Hex("4e"), {}, {}});
    tx.inputs.push_back(spend);
    Output out;
    out.value = 1000;
    out.branches = {BranchLeaf(spend.witnesses[0].script)};
    out.paths = {{0}};
    tx.outputs.push_back(out);
    ReadInput r0, r1;
    r0.prev_txid.fill(0x22);
    r0.prev_index = 1;
    r1.prev_txid.fill(0x33);
    r1.prev_index = 2;
    tx.reads = {r0, r1};
    auto hex = [](const auto &bytes) {
        static const char *digits = "0123456789abcdef";
        std::string s;
        for (uint8_t b : bytes) {
            s += digits[b >> 4];
            s += digits[b & 15];
        }
        return s;
    };
    std::vector<uint8_t> wire;
    std::string error;
    CHECK(EncodeTransaction(tx, DefaultTxProfile, wire, error));
    CHECK(hex(wire) ==
          "0700000000000000000000000300010011111111111111111111111111111111"
          "1111111111111111111111111111111100000000ffffffff010001014e000022"
          "2222222222222222222222222222222222222222222222222222222222222201"
          "000000ffffffff05333333333333333333333333333333333333333333333333"
          "333333333333333302000000ffffffff0500e8030000000000000146"
          "9dd82cc01ad4caaecfdcd5e079d365862f1c2f94052b7729cc36a59f53863e01"
          "0100");
    Hash32 txid{}, txhash{};
    CHECK(ComputeTransactionIdentities(tx, DefaultTxProfile, chain, txid,
                                       txhash, error));
    CHECK(hex(txid) ==
          "73cf20d92415fc0f48c34deec623c6008a6a9602172c4ae896b890e35dca5fc7");
    CHECK(hex(txhash) ==
          "5ee318d87056d9e81e3ba5f821634c6356e179c39e3b98c00be31bd57e390abc");
    CHECK(hex(ComputeReadsRoot(tx)) ==
          "3da5ae603c55a50b917c1180905d7a76a8989a29a26c612eaade38f6e59fb37d");
    Output coin = out;
    coin.value = 2000;
    const ResolvedCoins resolved{coin};
    const char *expected[] = {
        "96c71d37bcd8fbe63b564fb0dfcca3e03a88d4c5190813dcbda4eb8d7a69ba18",
        "6e2c9291932a9953b16ca203e757de5a8dd4306b6bd5b3a1b3db5e9a55594028",
        "9bcd3ab39222ac3da1a3106f2a395beb19d982fb7b07d9ca3dd581a912a030aa"};
    for (uint8_t mode = 0; mode < 3; ++mode) {
        Hash message{};
        CHECK(SigningMessage(tx, DefaultTxProfile, chain, resolved, 0, 0, mode,
                             std::nullopt, message, error));
        CHECK(hex(message) == expected[mode]);
    }
}

void RollDepthAndPersistentSizePass() {
    const VmProfile launch{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    const VmCostProfile approved = ApprovedVmCostProfile(10'000'000);
    auto push_num = [](VmBytes &s, int64_t v) {
        s.push_back(16);
        uint64_t u = uint64_t(v);
        for (int i = 0; i < 8; ++i) s.push_back(uint8_t(u >> (8 * i)));
        for (int i = 0; i < 8; ++i) s.push_back(v < 0 ? 0xff : 0x00);
    };
    // Literal ROLL depth surcharge: depth / 32 under approved pricing.
    // Depths 0..31 pay 0; depth 32 pays 1; depth 980 pays 30.
    for (const int64_t depth : {int64_t(0), int64_t(31), int64_t(32),
                                int64_t(63), int64_t(64), int64_t(980)}) {
        const size_t items = size_t(depth) + 1;
        std::vector<VmBytes> args(items, Number(1));
        VmBytes lit;
        push_num(lit, depth);
        lit.push_back(0x7e); // ROLL
        // Clean stack down to top item (which is Number(1)).
        for (size_t k = 1; k < items; ++k) lit.push_back(0x7b); // NIP
        const auto r = EvaluateVmCharged(lit, args, launch, approved);
        CHECK(r.charged && r.invocation.status == VmStatus::Success);
        // Static and metered costs must agree identically on straight-line literal ROLL.
        CHECK(r.accounting_cost == r.invocation.executed_cost);
        // Compare against depth = 0 on the same stack depth: exact delta is depth / 32.
        VmBytes zero_roll;
        push_num(zero_roll, 0);
        zero_roll.push_back(0x7e);
        for (size_t k = 1; k < items; ++k) zero_roll.push_back(0x7b);
        const auto rz = EvaluateVmCharged(zero_roll, args, launch, approved);
        CHECK(rz.charged && rz.invocation.status == VmStatus::Success);
        CHECK(r.accounting_cost == rz.accounting_cost + VmCostUnits(depth / 32));
    }
    // Computed (non-literal) ROLL in known state pays (main.size() - 1) / 32,
    // which bounds any runtime index in [0, main.size() - 1].
    {
        const size_t items = 100;
        std::vector<VmBytes> args(items, Number(1));
        VmBytes s;
        push_num(s, 10);
        s.push_back(0x60); // NOP breaks literal recognition
        s.push_back(0x7e); // computed ROLL: depth bound = 99 -> 99/32 = 3 cu
        for (size_t k = 1; k < items; ++k) s.push_back(0x7b);
        const auto r = EvaluateVmCharged(s, args, launch, approved);
        CHECK(r.charged && r.invocation.status == VmStatus::Success);
        CHECK(r.invocation.executed_cost <= r.accounting_cost);
        // Runtime index 10 pays 0 extra; static pays 3 extra (and no result byte).
        CHECK(r.accounting_cost >= r.invocation.executed_cost + 2);
    }
    // Unknown-state ROLL pays Worst(0x7e) including max_stack_items / 32.
    {
        // Underflow on empty stack enters UnknownSizes; compare against PICK.
        const auto roll_unk = EvaluateVmCharged(Hex("7e"), {}, launch, approved);
        const auto pick_unk = EvaluateVmCharged(Hex("7d"), {}, launch, approved);
        CHECK(roll_unk.charged && pick_unk.charged);
        CHECK(roll_unk.accounting_cost ==
              pick_unk.accounting_cost + VmCostUnits(launch.max_stack_items / 32));
    }
    // Persistent SizeStack boundary tests crossing 31/32/33/64/1024/1025 items
    // with IF/ELSE, SWAP, computed PICK/ROLL, COND_BREAK, and loop widening.
    for (const size_t n : {size_t(31), size_t(32), size_t(33), size_t(64),
                           size_t(1024), size_t(1025)}) {
        // Push n items, do IF 0 DROP ENDIF, IF SWAP ENDIF, computed PICK, computed ROLL.
        VmBytes s(n, 0x00);
        // Non-empty IF body + ELSE with different sizes on top item.
        s.push_back(0x00);
        s.push_back(0x61); // IF
        s.push_back(0x00);
        s.push_back(0x79); // DROP
        s.push_back(0x63); // ELSE
        s.push_back(0x80); // SWAP
        s.push_back(0x64); // ENDIF
        // Computed PICK then DROP.
        s.push_back(0x00);
        s.push_back(0x60);
        s.push_back(0x7d);
        s.push_back(0x79);
        // Computed ROLL.
        s.push_back(0x00);
        s.push_back(0x60);
        s.push_back(0x7e);
        // 1-iteration loop with COND_BREAK and widening CAT on top item.
        s.push_back(0x4e); // 1
        s.push_back(0x69); // ENUMERATE
        s.push_back(0x79); // DROP index
        s.push_back(0x00);
        s.push_back(0x4e);
        s.push_back(0x6d); // COND_BREAK
        s.push_back(0x7a); // DUP
        s.push_back(0x88); // CAT (widens top item!)
        s.push_back(0x6a); // END
        const auto r = EvaluateVmCharged(s, {}, launch, approved);
        CHECK(r.charged);
        if (n <= 990) {
            CHECK(r.invocation.executed_cost <= r.accounting_cost);
        }
    }
}

int main() {
    FramingAndSuccess();
    Ext2Framing();
    RegistryAllocation();
    ControlAndArithmetic();
    StackOpcodes();
    ByteOpcodes();
    SliceSpliceAndSmtRoot();
    WotsPkAndTweakMerkle();
    PopcountAndKeccak();
    BlsOpcodes();
    ModularArithmetic();
    NumericOpcodes();
    BigIntAndZeroPadding();
    MerkleProofBounds();
    ContextFieldOpcodes();
    ReadInputs();
    ReadInputVector();
    ReadInputCountBound();
    StateAndActiveIndexOpcodes();
    TokenBalance();
    InputWitnessArg();
    StateHashAndVerify();
    TransactionEffects();
    EnforceOutput();
    HashAndBounds();
    ChargedAccounting();
    EnumerateIdiom();
    BreakAndCondBreak();
    AuthenticatedPayment();
    ChecksigOperandCases();
    AuthenticatedFieldSizeHints();
    StateVerifyCost();
    PreparedTransactionOwnership();
    PreparedTransactionMoveOwnership();
    P256KeyOffTheCurve();
    Ed25519BatchEquivalence();
    DeferredDataSignaturesEveryProfile();
    MlDsaProfiles();
    DataMultisig();
    RollDepthAndPersistentSizePass();
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
    TypedCryptoFailures();
    SizeBoundsHoldAtEveryStep();
#endif
    CHECK(charge_breaches.empty());
    CHECK(charged_runs > 1000);
    std::cout << "Lotus V2 VM core vectors pass; " << charged_runs
              << " charged runs within their charge\n";
}
