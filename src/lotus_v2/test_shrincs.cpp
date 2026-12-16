// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Unit tests for Part B: CHECKSHRINCS (0xfb) and CHECKSHRINCSVERIFY (0xfc)
// soft-fork opcodes, BIP 363 v0.2.0 vector parity, C_account vs C_enforce
// separation, deferred BatchSigCollector verification, and simulation mode.

#include "shrincs.h"
#include "vm.h"
#include "vm_simulation.h"

#include <univalue.h>

#include <cassert>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace lotus::v2;

constexpr VmProfile kProfile{
    10'000, 64, 8'192, 1'000, 1'000, 1u << 20, 64, 1'000'000,
};

VmBytes Hex(const std::string &s) {
    VmBytes out;
    out.reserve(s.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return uint8_t(c - '0');
        if (c >= 'a' && c <= 'f') return uint8_t(10 + c - 'a');
        if (c >= 'A' && c <= 'F') return uint8_t(10 + c - 'A');
        std::abort();
    };
    for (size_t i = 0; i < s.size(); i += 2) {
        out.push_back(uint8_t((nib(s[i]) << 4) | nib(s[i + 1])));
    }
    return out;
}

VmBytes Num(int64_t v) {
    VmBytes out(16, v < 0 ? 0xff : 0x00);
    uint64_t u = static_cast<uint64_t>(v);
    for (size_t i = 0; i < 8; ++i) out[i] = uint8_t(u >> (8 * i));
    return out;
}

uint8_t ModeOp(int mode) {
    if (mode == 0) return 0x00;
    if (mode == 1) return 0x4e; // OP_1
    if (mode == 2) return 0x4f; // OP_2
    std::abort();
}

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__     \
                      << ": " << #cond << "\n";                                \
            std::exit(1);                                                      \
        }                                                                      \
    } while (0)

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <shrincs_part_b_vectors.json>\n";
        return 1;
    }
    std::ifstream in(argv[1]);
    CHECK(in.good());
    std::stringstream ss;
    ss << in.rdbuf();
    UniValue root;
    CHECK(root.read(ss.str()));

    const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);

    // 1. Pre-activation: 0xfb and 0xfc are OP_SUCCESS_N (AutomaticSuccess)
    // and ClassifyVmOpcode reports Success with VM_FORK_NONE, Assigned with
    // VM_FORK_SHRINCS.
    CHECK(ClassifyVmOpcode(0xfb, VM_FORK_NONE) == VmOpcodeClass::Success);
    CHECK(ClassifyVmOpcode(0xfc, VM_FORK_NONE) == VmOpcodeClass::Success);
    CHECK(ClassifyVmOpcode(0xfb, VM_FORK_SHRINCS) == VmOpcodeClass::Assigned);
    CHECK(ClassifyVmOpcode(0xfc, VM_FORK_SHRINCS) == VmOpcodeClass::Assigned);
    {
        // Even with garbage stack and trailing invalid bytes, pre-activation
        // scan stops at 0xfb / 0xfc and succeeds automatically with structural
        // cost only.
        for (uint8_t op : {uint8_t{0xfb}, uint8_t{0xfc}}) {
            const VmBytes script{op, 0x6c /* EMITLOG after OP_SUCCESS */};
            const auto pre = EvaluateVmCharged(script, {}, kProfile, approved,
                                               0, 0, nullptr, nullptr,
                                               VM_FORK_NONE);
            CHECK(pre.charged);
            CHECK(pre.invocation.status == VmStatus::AutomaticSuccess);
            CHECK(pre.accounting_cost == 2);
            CHECK(pre.enforcement_cost == 2);
        }
    }

    // 2. Valid BIP 363 v0.2.0 vectors (stateful UXMSS/BXMSS + stateless)
    const UniValue &valid = root["valid"];
    CHECK(valid.isArray() && valid.size() >= 7);
    BatchSigCollector deferred_batch;
    for (size_t i = 0; i < valid.size(); ++i) {
        const UniValue &v = valid[i];
        const std::string name = v["name"].get_str();
        const int mode = v["mode"].getInt<int>();
        const VmBytes pk = Hex(v["pubkey"].get_str());
        const VmBytes msg = Hex(v["msg"].get_str());
        const VmBytes ctx = Hex(v["ctx"].get_str());
        const VmBytes sig = Hex(v["sig"].get_str());

        // Direct API
        CHECK(VerifyShrincsSignature(msg, sig, ctx, pk, uint8_t(mode)));

        // CHECKSHRINCS (0xfb): script = <mode_op> 0xfb
        const VmBytes script_plain{ModeOp(mode), 0xfb};
        const std::vector<VmBytes> args{sig, msg, ctx, pk};
        const auto res_plain = EvaluateVmCharged(
            script_plain, args, kProfile, approved, 0, 0, nullptr, nullptr,
            VM_FORK_SHRINCS);
        CHECK(res_plain.charged);
        CHECK(res_plain.invocation.status == VmStatus::Success);
        CHECK(res_plain.accounting_cost == script_plain.size());
        CHECK(res_plain.enforcement_cost >= res_plain.accounting_cost);
        CHECK(res_plain.invocation.executed_cost <= res_plain.enforcement_cost);

        // CHECKSHRINCSVERIFY (0xfc) inline: script = <mode_op> 0xfc OP_1
        const VmBytes script_verify{ModeOp(mode), 0xfc, 0x4e};
        const auto res_verify = EvaluateVmCharged(
            script_verify, args, kProfile, approved, 0, 0, nullptr, nullptr,
            VM_FORK_SHRINCS);
        CHECK(res_verify.charged);
        CHECK(res_verify.invocation.status == VmStatus::Success);
        CHECK(res_verify.accounting_cost == script_verify.size());
        CHECK(res_verify.enforcement_cost >= res_verify.accounting_cost);
        CHECK(res_verify.invocation.executed_cost <= res_verify.enforcement_cost);

        // CHECKSHRINCSVERIFY (0xfc) deferred via BatchSigCollector
        const auto res_def = EvaluateVmCharged(
            script_verify, args, kProfile, approved, 0, 0, nullptr,
            &deferred_batch, VM_FORK_SHRINCS);
        CHECK(res_def.charged);
        CHECK(res_def.invocation.status == VmStatus::Success);

        // Spot-check exact static cost formula (§6.2)
        if (name == "uxmss_d4_ctr0_mode1" || name == "uxmss_d4_ctr0_empty_ctx") {
            // sig=548 B -> depth_bound=(548-532)/16=1 -> v_cu=10+2*(254+1)=520
            // msg=32 B, ctx=0 B -> h_msg_cu=ceil(5*32/1024)=1
            // script=2 B structural + 2 (mode literal push) + 521 = 525 cu
            CHECK(res_plain.enforcement_cost == 2 + 2 + 521);
        }
        if (name == "uxmss_d4_stateless_empty_ctx" ||
            name == "uxmss_d4_stateless_mode2") {
            // stateless: v_cu=5594, h_msg_cu=1 -> 2 + 2 + 5595 = 5599 cu
            CHECK(res_plain.enforcement_cost == 2 + 2 + 5595);
        }
    }
    CHECK(deferred_batch.ShrincsItems().size() == valid.size());
    CHECK(deferred_batch.VerifyAll());
    CHECK(!deferred_batch.FirstFailingIndex().has_value());

    // 3. Invalid/adversarial vectors: 0xfb pushes N(0), 0xfc fails
    const UniValue &invalid = root["invalid"];
    CHECK(invalid.isArray() && invalid.size() >= 10);
    for (size_t i = 0; i < invalid.size(); ++i) {
        const UniValue &v = invalid[i];
        const int mode = v["mode"].getInt<int>();
        const VmBytes pk = Hex(v["pubkey"].get_str());
        const VmBytes msg = Hex(v["msg"].get_str());
        const VmBytes ctx = Hex(v["ctx"].get_str());
        const VmBytes sig = Hex(v["sig"].get_str());

        CHECK(!VerifyShrincsSignature(msg, sig, ctx, pk, uint8_t(mode)));

        // 0xfb followed by NOT (0x9c) must SUCCEED (proves it pushed N(0), not
        // script error!)
        const VmBytes script_not{ModeOp(mode), 0xfb, 0x9c};
        const std::vector<VmBytes> args{sig, msg, ctx, pk};
        const auto res_not = EvaluateVmCharged(
            script_not, args, kProfile, approved, 0, 0, nullptr, nullptr,
            VM_FORK_SHRINCS);
        CHECK(res_not.charged);
        CHECK(res_not.invocation.status == VmStatus::Success);

        // 0xfc inline must FAIL
        const VmBytes script_verify{ModeOp(mode), 0xfc, 0x4e};
        const auto res_v = EvaluateVmCharged(
            script_verify, args, kProfile, approved, 0, 0, nullptr, nullptr,
            VM_FORK_SHRINCS);
        CHECK(res_v.invocation.status == VmStatus::Invalid);

        // 0xfc deferred: either fails framing immediately OR fails VerifyAll
        BatchSigCollector bad_batch;
        const auto res_def = EvaluateVmCharged(
            script_verify, args, kProfile, approved, 0, 0, nullptr, &bad_batch,
            VM_FORK_SHRINCS);
        if (res_def.invocation.status == VmStatus::Success) {
            CHECK(!bad_batch.VerifyAll());
            CHECK(bad_batch.FirstFailingIndex() == 0);
        }
    }

    // 4. Malformed non-signature operands: script error in BOTH 0xfb and 0xfc
    {
        const VmBytes good_pk(48, 0x11);
        const VmBytes good_msg(32, 0x22);
        const VmBytes good_sig(548, 0x00);
        struct BadCase {
            VmBytes pk;
            VmBytes ctx;
            VmBytes mode;
        };
        const std::vector<BadCase> bad_cases{
            {good_pk, {}, Num(-1)},
            {good_pk, {}, Num(3)},
            {VmBytes(47, 0x11), {}, Num(0)},
            {VmBytes(49, 0x11), {}, Num(0)},
            {good_pk, VmBytes(256, 0xaa), Num(0)},
        };
        for (const auto &bc : bad_cases) {
            // Even with `0xfb DROP OP_1`, malformed non-sig operand MUST fail!
            const VmBytes s_plain{0xfb, 0x79, 0x4e};
            const VmBytes s_verify{0xfc, 0x4e};
            const std::vector<VmBytes> args{good_sig, good_msg, bc.ctx, bc.pk,
                                            bc.mode};
            CHECK(EvaluateVmCharged(s_plain, args, kProfile, approved, 0, 0,
                                    nullptr, nullptr, VM_FORK_SHRINCS)
                      .invocation.status == VmStatus::Invalid);
            CHECK(EvaluateVmCharged(s_verify, args, kProfile, approved, 0, 0,
                                    nullptr, nullptr, VM_FORK_SHRINCS)
                      .invocation.status == VmStatus::Invalid);
        }
    }

    // 5. TransactionStaticInvocationCost (C_account) vs
    // TransactionEnforcementInvocationCost (C_enforce)
    {
        Transaction tx;
        Input inp;
        inp.flags = 1;
        BranchWitness w;
        w.script = {0x4e, 0xfb}; // OP_1 CHECKSHRINCS
        w.arguments = {VmBytes(548, 0x00), VmBytes(32, 0x00), {},
                       VmBytes(48, 0x00)};
        inp.witnesses.push_back(std::move(w));
        tx.inputs.push_back(std::move(inp));
        Output out;
        out.value = 1000;
        out.branches = {Hash32{}};
        out.paths = {{0}};
        tx.outputs.push_back(std::move(out));

        VmCostUnits c_account = 0, c_enforce = 0;
        std::string err;
        CHECK(TransactionStaticInvocationCost(tx, DefaultTxProfile, kProfile,
                                              approved, c_account, err));
        CHECK(TransactionEnforcementInvocationCost(
            tx, DefaultTxProfile, kProfile, approved, VM_FORK_SHRINCS,
            c_enforce, err));
        // C_account is structural only (2 B), C_enforce is 525 cu.
        CHECK(c_account == 2);
        CHECK(c_enforce == 525);
        CHECK(c_enforce >= c_account);
    }

    std::cout << "Lotus V2 SHRINCS Part B tests passed (" << valid.size()
              << " valid, " << invalid.size() << " invalid vectors)\n";
    return 0;
}
