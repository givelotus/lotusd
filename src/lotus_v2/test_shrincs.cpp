// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// CHECKSHRINCS (0xfb) and CHECKSHRINCSVERIFY (0xfc): BIP 363 v0.2.0 vectors
// through the verifier and both opcode forms (inline and deferred), the
// operand rules, and the static charge.
//
//   test_lotus_shrincs <shrincs_vectors.json>
//   test_lotus_shrincs --stdin
//
// With --stdin each input line is `mode pubkey msg ctx sig`, every field hex
// (`-` for empty; `mode` is the raw stack element), and each output line is
// four verdicts: the verifier (1/0, or - when an operand is not one it
// takes), CHECKSHRINCS (T, F, or E for a script error), CHECKSHRINCSVERIFY
// checked inline and deferred (O or X). vm_test/differential_shrincs.py
// compares them with the reference implementations.

#include "shrincs.h"
#include "signing.h"
#include "vm.h"

#include <univalue.h>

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
    if (s == "-") return out;
    out.reserve(s.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return uint8_t(c - '0');
        if (c >= 'a' && c <= 'f') return uint8_t(10 + c - 'a');
        if (c >= 'A' && c <= 'F') return uint8_t(10 + c - 'A');
        std::abort();
    };
    if (s.size() % 2) std::abort();
    for (size_t i = 0; i < s.size(); i += 2)
        out.push_back(uint8_t((nib(s[i]) << 4) | nib(s[i + 1])));
    return out;
}

VmBytes Num(int64_t v) {
    VmBytes out(16, v < 0 ? 0xff : 0x00);
    const uint64_t u = static_cast<uint64_t>(v);
    for (size_t i = 0; i < 8; ++i) out[i] = uint8_t(u >> (8 * i));
    return out;
}

// The push that leaves N(mode) on the stack, so the static pass reads it.
uint8_t ModeOp(int mode) {
    if (mode == 0) return 0x00;
    return uint8_t(0x4d + mode); // OP_1, OP_2
}

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__     \
                      << ": " << #cond << "\n";                                \
            std::exit(1);                                                      \
        }                                                                      \
    } while (0)

const VmCostProfile &Approved() {
    static const VmCostProfile approved = ApprovedVmCostProfile(1'000'000);
    return approved;
}

VmChargedResult Run(const VmBytes &script, const std::vector<VmBytes> &args,
                    BatchSigCollector *batch = nullptr) {
    return EvaluateVmCharged(script, args, kProfile, Approved(), 0, 0, nullptr,
                             batch);
}

// The four verdicts for one case; the mode is an argument, so its encoding
// is whatever the case supplies.
std::string Verdicts(const VmBytes &mode, const VmBytes &pk, const VmBytes &msg,
                     const VmBytes &ctx, const VmBytes &sig) {
    std::string out;
    // The verifier alone takes only a mode of 0, 1 or 2 (an N of 16 to
    // 1,024 bytes, as the VM reads numbers), a 48-byte key and a context
    // of at most 255 bytes.
    bool operands_ok = mode.size() >= 16 && mode.size() <= 1'024 &&
                       pk.size() == SHRINCS_PUBKEY_SIZE &&
                       ctx.size() <= SHRINCS_CTX_MAX_SIZE && mode[0] <= 2;
    for (size_t i = 1; operands_ok && i < mode.size(); ++i)
        operands_ok = mode[i] == 0;
    out += operands_ok
               ? (VerifyShrincsSignature(msg, sig, ctx, pk, mode[0]) ? "1" : "0")
               : "-";
    const std::vector<VmBytes> args{sig, msg, ctx, pk, mode};
    // CHECKSHRINCS, then a push of 1 so the stack ends true either way.
    const auto plain = Run(VmBytes{0xfb, 0x79, 0x4e}, args);
    if (plain.invocation.status != VmStatus::Success) {
        out += " E";
    } else {
        const auto as_bool = Run(VmBytes{0xfb}, args);
        out += as_bool.invocation.status == VmStatus::Success ? " T" : " F";
    }
    const VmBytes verify{0xfc, 0x4e};
    out += Run(verify, args).invocation.status == VmStatus::Success ? " O" : " X";
    BatchSigCollector batch;
    const auto deferred = Run(verify, args, &batch);
    out += deferred.invocation.status == VmStatus::Success && batch.VerifyAll()
               ? " O"
               : " X";
    return out;
}

int RunStdin() {
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        std::istringstream fields(line);
        std::string mode, pk, msg, ctx, sig;
        if (!(fields >> mode >> pk >> msg >> ctx >> sig)) return 2;
        std::cout << Verdicts(Hex(mode), Hex(pk), Hex(msg), Hex(ctx), Hex(sig))
                  << "\n";
    }
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "--stdin") return RunStdin();
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0]
                  << " <shrincs_vectors.json> | --stdin\n";
        return 1;
    }
    std::ifstream in(argv[1]);
    CHECK(in.good());
    std::stringstream ss;
    ss << in.rdbuf();
    UniValue root;
    CHECK(root.read(ss.str()));

    // Both bytes are ordinary assigned opcodes.
    CHECK(ClassifyVmOpcode(0xfb) == VmOpcodeClass::Assigned);
    CHECK(ClassifyVmOpcode(0xfc) == VmOpcodeClass::Assigned);
    CHECK(SHRINCS_SL_SIG_SIZE <= kProfile.max_element_bytes);

    // 1. Signatures that verify: the verifier, CHECKSHRINCS pushing true,
    // CHECKSHRINCSVERIFY inline, and one collector holding them all.
    const UniValue &valid = root["valid"];
    CHECK(valid.isArray() && valid.size() >= 7);
    BatchSigCollector deferred_batch;
    size_t deep = 0, stateless = 0;
    for (size_t i = 0; i < valid.size(); ++i) {
        const UniValue &v = valid[i];
        const int mode = v["mode"].getInt<int>();
        const VmBytes pk = Hex(v["pubkey"].get_str());
        const VmBytes msg = Hex(v["msg"].get_str());
        const VmBytes ctx = Hex(v["ctx"].get_str());
        const VmBytes sig = Hex(v["sig"].get_str());
        if (sig.size() > 1'024 && sig[0] != 0xff) ++deep;
        if (sig[0] == 0xff) ++stateless;
        CHECK(VerifyShrincsSignature(msg, sig, ctx, pk, uint8_t(mode)));
        CHECK(Verdicts(Num(mode), pk, msg, ctx, sig) == "1 T O O");

        const std::vector<VmBytes> args{sig, msg, ctx, pk};
        const VmBytes plain{ModeOp(mode), 0xfb};
        const auto res = Run(plain, args);
        CHECK(res.charged && res.invocation.status == VmStatus::Success);
        CHECK(res.invocation.executed_cost <= res.enforcement_cost);
        const VmBytes verify{ModeOp(mode), 0xfc, 0x4e};
        if (i == 0) {
            BatchSigCollector repeated;
            auto twice = args;
            twice.insert(twice.end(), args.begin(), args.end());
            const VmBytes both{ModeOp(mode), 0xfc, ModeOp(mode), 0xfc, 0x4e};
            CHECK(Run(both, twice, &repeated).invocation.status ==
                  VmStatus::Success);
            const auto &items = repeated.ShrincsItems();
            CHECK(items.size() == 2);
            CHECK(items[0].ctx == items[1].ctx);
            CHECK(items[0].msg == items[1].msg);
            CHECK(items[0].sig == items[1].sig);
            CHECK(repeated.VerifyAll());
        }
        CHECK(Run(verify, args, &deferred_batch).invocation.status ==
              VmStatus::Success);
    }
    CHECK(deep > 0 && stateless > 0);
    CHECK(deferred_batch.ShrincsItems().size() == valid.size());
    BatchSigCollector combined;
    combined.Merge(deferred_batch);
    CHECK(combined.ShrincsItems().front().sig->data() ==
          deferred_batch.ShrincsItems().front().sig->data());
    CHECK(combined.VerifyAll());
    CHECK(deferred_batch.VerifyAll());
    CHECK(!deferred_batch.FirstFailingIndex().has_value());

    // 2. Signatures that do not verify: CHECKSHRINCS pushes false and
    // CHECKSHRINCSVERIFY fails, inline or deferred.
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
        CHECK(Verdicts(Num(mode), pk, msg, ctx, sig) == "0 F X X");
        // A failing deferred check is found at its index.
        BatchSigCollector bad;
        const auto res =
            Run(VmBytes{ModeOp(mode), 0xfc, 0x4e}, {sig, msg, ctx, pk}, &bad);
        if (res.invocation.status == VmStatus::Success)
            CHECK(bad.FirstFailingIndex() == 0);
    }

    // 3. Malformed operands other than the signature are script errors in
    // both forms, whatever the signature.
    {
        const VmBytes pk(48, 0x11), msg(32, 0x22);
        const std::string sig_hex = valid[0]["sig"].get_str();
        for (const VmBytes &sig : {VmBytes{}, VmBytes(548, 0), Hex(sig_hex)}) {
            CHECK(Verdicts(Num(-1), pk, msg, {}, sig) == "- E X X");
            CHECK(Verdicts(Num(3), pk, msg, {}, sig) == "- E X X");
            CHECK(Verdicts(Num(0), VmBytes(47, 0x11), msg, {}, sig) ==
                  "- E X X");
            CHECK(Verdicts(Num(0), VmBytes(49, 0x11), msg, {}, sig) ==
                  "- E X X");
            CHECK(Verdicts(Num(0), pk, msg, VmBytes(256, 0xaa), sig) ==
                  "- E X X");
            // A mode that is not a canonical number is malformed too.
            CHECK(Verdicts(VmBytes{0x00}, pk, msg, {}, sig) == "- E X X");
        }
        // The longest context is an operand like any other.
        CHECK(Verdicts(Num(0), pk, msg, VmBytes(255, 0xaa), VmBytes{}) ==
              "0 F X X");
    }

    // 4. The static charge, from the formula in vm_cost.inc.
    {
        const VmCostUnits base = 2 /* script bytes */ + 2 /* the mode push */;
        const VmBytes pk(48, 0), msg32(32, 0);
        auto charge = [&](int mode, size_t sig, size_t msg, size_t ctx) {
            const auto r = Run(VmBytes{ModeOp(mode), 0xfb},
                               {VmBytes(sig, 0), VmBytes(msg, 0),
                                VmBytes(ctx, 0), pk});
            CHECK(r.charged);
            return r.enforcement_cost - base;
        };
        // Shallowest stateful signature, depth 1, 32-byte message.
        CHECK(charge(1, 548, 32, 0) == 800 + 2 * 1 + 1);
        // Deepest: 4,615 bytes, depth 255.
        CHECK(charge(0, 4'615, 32, 0) == 800 + 2 * 255 + 1);
        // A stateless-sized operand under mode 0 or 2, not under mode 1.
        CHECK(charge(0, 5'777, 32, 0) == 8'000 + 1);
        CHECK(charge(2, 5'777, 32, 0) == 8'000 + 1);
        CHECK(charge(1, 5'777, 32, 0) == 800 + 2 * 255 + 1);
        // Message and context: 5 cu per started KiB.
        CHECK(charge(2, 5'777, 8'192, 255) == 8'000 + 42);
    }

    std::cout << "SHRINCS tests passed (" << valid.size() << " valid, "
              << invalid.size() << " invalid vectors)\n";
    return 0;
}
