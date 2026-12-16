// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SHRINCS via CHECKDATASIG (0xbd) and CHECKDATASIGVERIFY (0xc6), algorithms
// 7 (either), 8 (stateful only), 9 (stateless only) with fixed empty BIP 363
// context, and CHECKDATAMULTISIG (0xfd) / CHECKDATAMULTISIGVERIFY (0xfe):
// BIP 363 v0.2.0 vectors through the verifier and both opcode forms (inline
// and deferred), the operand rules, and the static charge.
//
//   test_lotus_shrincs <shrincs_vectors.json>
//   test_lotus_shrincs --stdin
//
// With --stdin each input line is `alg pk msg sig`, every field hex
// (`-` for empty; `alg` is the raw stack element), and each output line is
// four verdicts: the verifier (1/0, or - when an operand is not one it
// takes), CHECKDATASIG (T, F, or E for a script error), CHECKDATASIGVERIFY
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

// The push that leaves N(alg) on the stack, so the static pass reads it.
uint8_t AlgOp(int alg) {
    if (alg == 0) return 0x00;
    return uint8_t(0x4d + alg); // OP_1..OP_16 (7..9 -> 0x54..0x56)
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

// The four verdicts for one case; the algorithm is an argument, so its encoding
// is whatever the case supplies.
std::string Verdicts(const VmBytes &alg, const VmBytes &pk, const VmBytes &msg,
                     const VmBytes &sig) {
    std::string out;
    // The SHRINCS verifier takes algorithm 7, 8 or 9 (an N of 16 to 1,024
    // bytes, as the VM reads numbers), a 48-byte key, and empty context.
    bool operands_ok = alg.size() >= 16 && alg.size() <= 1'024 &&
                       pk.size() == SHRINCS_PUBKEY_SIZE &&
                       alg[0] >= 7 && alg[0] <= 9;
    for (size_t i = 1; operands_ok && i < alg.size(); ++i)
        operands_ok = alg[i] == 0;
    out += operands_ok
               ? (VerifyShrincsSignature(msg, sig, {}, pk,
                                         uint8_t(alg[0] - 7))
                      ? "1"
                      : "0")
               : "-";
    const std::vector<VmBytes> args{sig, msg, pk, alg};
    // CHECKDATASIG, then a push of 1 so the stack ends true either way.
    const auto plain = Run(VmBytes{0xbd, 0x79, 0x4e}, args);
    if (plain.invocation.status != VmStatus::Success) {
        out += " E";
    } else {
        const auto as_bool = Run(VmBytes{0xbd}, args);
        out += as_bool.invocation.status == VmStatus::Success ? " T" : " F";
    }
    const VmBytes verify{0xc6, 0x4e};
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
        std::string alg, pk, msg, sig;
        if (!(fields >> alg >> pk >> msg >> sig)) return 2;
        std::cout << Verdicts(Hex(alg), Hex(pk), Hex(msg), Hex(sig)) << "\n";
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

    // 0xfb and 0xfc are unassigned again (OP_SUCCESS); SHRINCS lives in
    // CHECKDATASIG (0xbd/0xc6) and CHECKDATAMULTISIG (0xfd/0xfe) algorithms 7..9.
    CHECK(ClassifyVmOpcode(0xfb) == VmOpcodeClass::Success);
    CHECK(ClassifyVmOpcode(0xfc) == VmOpcodeClass::Success);
    CHECK(SHRINCS_SL_SIG_SIZE <= kProfile.max_element_bytes);

    // 1. Signatures that verify: the verifier, CHECKDATASIG pushing true,
    // CHECKDATASIGVERIFY inline, and one collector holding them all.
    const UniValue &valid = root["valid"];
    CHECK(valid.isArray() && valid.size() >= 7);
    BatchSigCollector deferred_batch;
    size_t deep = 0, stateless = 0;
    for (size_t i = 0; i < valid.size(); ++i) {
        const UniValue &v = valid[i];
        const int alg = v["algorithm"].getInt<int>();
        const uint8_t mode = uint8_t(alg - 7);
        const VmBytes pk = Hex(v["pubkey"].get_str());
        const VmBytes msg = Hex(v["msg"].get_str());
        const VmBytes sig = Hex(v["sig"].get_str());
        if (sig.size() > 1'024 && sig[0] != 0xff) ++deep;
        if (sig[0] == 0xff) ++stateless;
        CHECK(VerifyShrincsSignature(msg, sig, {}, pk, mode));
        CHECK(Verdicts(Num(alg), pk, msg, sig) == "1 T O O");

        const std::vector<VmBytes> args{sig, msg, pk};
        const VmBytes plain{AlgOp(alg), 0xbd};
        const auto res = Run(plain, args);
        CHECK(res.charged && res.invocation.status == VmStatus::Success);
        CHECK(res.invocation.executed_cost <= res.enforcement_cost);
        const VmBytes verify{AlgOp(alg), 0xc6, 0x4e};
        if (i == 0) {
            BatchSigCollector repeated;
            auto twice = args;
            twice.insert(twice.end(), args.begin(), args.end());
            const VmBytes both{AlgOp(alg), 0xc6, AlgOp(alg), 0xc6, 0x4e};
            CHECK(Run(both, twice, &repeated).invocation.status ==
                  VmStatus::Success);
            const auto &items = repeated.ShrincsItems();
            CHECK(items.size() == 2);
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

    // 1b. CHECKDATAMULTISIG (0xfd) and CHECKDATAMULTISIGVERIFY (0xfe) with
    // SHRINCS (algorithms 7..9), including deferred verification and pricing.
    {
        const UniValue &v0 = valid[0];
        const int alg = v0["algorithm"].getInt<int>();
        const VmBytes pk = Hex(v0["pubkey"].get_str());
        const VmBytes msg = Hex(v0["msg"].get_str());
        const VmBytes sig = Hex(v0["sig"].get_str());
        const VmBytes dummy_pk(48, 0x55);
        // 1-of-2 selecting key 0: bitfield sig msg key0 key1 N(1) N(2) N(alg)
        const std::vector<VmBytes> ms_args{VmBytes{0x01}, sig, msg, pk, dummy_pk};
        const VmBytes ms_plain{0x4e, 0x4f, AlgOp(alg), 0xfd};
        const VmBytes ms_verify{0x4e, 0x4f, AlgOp(alg), 0xfe, 0x4e};
        const auto r_plain = Run(ms_plain, ms_args);
        CHECK(r_plain.charged && r_plain.invocation.status == VmStatus::Success);
        CHECK(r_plain.invocation.executed_cost <= r_plain.enforcement_cost);
        BatchSigCollector ms_batch;
        const auto r_ver = Run(ms_verify, ms_args, &ms_batch);
        CHECK(r_ver.charged && r_ver.invocation.status == VmStatus::Success);
        CHECK(ms_batch.ShrincsItems().size() == 1 && ms_batch.VerifyAll());
        // 2-of-2 with mixed sig sizes: price uses max(sig_1, sig_2) * 2.
        const VmBytes small_sig(548, 0);
        const VmBytes big_sig(5'777, 0);
        const VmBytes ms2{0x4f, 0x4f, AlgOp(7), 0xfd};
        const auto r_ms2 = Run(ms2, {VmBytes{0x03}, small_sig, big_sig,
                                     VmBytes(32, 0), dummy_pk, dummy_pk});
        CHECK(r_ms2.charged);
        const VmCostUnits ms2_base = 4 + 6; // 4 script bytes + 3 const pushes
        CHECK(r_ms2.enforcement_cost - ms2_base == 2 * (8'000 + 1));
        // Under alg 8 (stateful only), 5777-byte sig still takes stateful cap.
        const VmBytes ms2_sf{0x4f, 0x4f, AlgOp(8), 0xfd};
        const auto r_ms2_sf = Run(ms2_sf, {VmBytes{0x03}, small_sig, big_sig,
                                           VmBytes(32, 0), dummy_pk, dummy_pk});
        CHECK(r_ms2_sf.charged);
        CHECK(r_ms2_sf.enforcement_cost - ms2_base == 2 * (800 + 2 * 255 + 1));
    }

    // 2. Signatures that do not verify: CHECKDATASIG pushes false and
    // CHECKDATASIGVERIFY fails, inline or deferred.
    const UniValue &invalid = root["invalid"];
    CHECK(invalid.isArray() && invalid.size() >= 10);
    for (size_t i = 0; i < invalid.size(); ++i) {
        const UniValue &v = invalid[i];
        const int alg = v["algorithm"].getInt<int>();
        const uint8_t mode = uint8_t(alg - 7);
        const VmBytes pk = Hex(v["pubkey"].get_str());
        const VmBytes msg = Hex(v["msg"].get_str());
        const VmBytes sig = Hex(v["sig"].get_str());
        CHECK(!VerifyShrincsSignature(msg, sig, {}, pk, mode));
        CHECK(Verdicts(Num(alg), pk, msg, sig) == "0 F X X");
        // A failing deferred check is found at its index.
        BatchSigCollector bad;
        const auto res =
            Run(VmBytes{AlgOp(alg), 0xc6, 0x4e}, {sig, msg, pk}, &bad);
        if (res.invocation.status == VmStatus::Success)
            CHECK(bad.FirstFailingIndex() == 0);
    }

    // 3. Malformed operands other than the signature are script errors in
    // both forms, whatever the signature.
    {
        const VmBytes pk(48, 0x11), msg(32, 0x22);
        const std::string sig_hex = valid[0]["sig"].get_str();
        for (const VmBytes &sig : {VmBytes{}, VmBytes(548, 0), Hex(sig_hex)}) {
            CHECK(Verdicts(Num(-1), pk, msg, sig) == "- E X X");
            CHECK(Verdicts(Num(10), pk, msg, sig) == "- E X X");
            CHECK(Verdicts(Num(7), VmBytes(47, 0x11), msg, sig) == "- E X X");
            CHECK(Verdicts(Num(7), VmBytes(49, 0x11), msg, sig) == "- E X X");
            // An algorithm that is not a canonical number is malformed too.
            CHECK(Verdicts(VmBytes{0x07}, pk, msg, sig) == "- E X X");
        }
        // Arbitrary-length messages (0 and 8,192 bytes) are valid operands.
        CHECK(Verdicts(Num(7), pk, {}, VmBytes{}) == "0 F X X");
        CHECK(Verdicts(Num(7), pk, VmBytes(8'192, 0xaa), VmBytes{}) ==
              "0 F X X");
    }

    // 4. The static charge, from the formula in vm_cost.inc.
    {
        const VmCostUnits base = 2 /* script bytes */ + 2 /* the alg push */;
        const VmBytes pk(48, 0);
        auto charge = [&](int alg, size_t sig, size_t msg) {
            const auto r = Run(VmBytes{AlgOp(alg), 0xbd},
                               {VmBytes(sig, 0), VmBytes(msg, 0), pk});
            CHECK(r.charged);
            return r.enforcement_cost - base;
        };
        // Shallowest stateful signature, depth 1, 32-byte message.
        CHECK(charge(8, 548, 32) == 800 + 2 * 1 + 1);
        // Deepest: 4,615 bytes, depth 255.
        CHECK(charge(7, 4'615, 32) == 800 + 2 * 255 + 1);
        // A stateless-sized operand under alg 7 or 9, not under alg 8.
        CHECK(charge(7, 5'777, 32) == 8'000 + 1);
        CHECK(charge(9, 5'777, 32) == 8'000 + 1);
        CHECK(charge(8, 5'777, 32) == 800 + 2 * 255 + 1);
        // Message: 5 cu per started KiB (context is fixed empty).
        CHECK(charge(9, 5'777, 8'192) == 8'000 + 40);
        // Non-constant algorithm keeps CHECKDATASIG fallback (49,400 / 41,000).
        const auto nonconst_plain =
            Run(VmBytes{0xbd}, {VmBytes(548, 0), VmBytes(32, 0), pk, Num(8)});
        CHECK(nonconst_plain.charged &&
              nonconst_plain.enforcement_cost == 1 + 49'400);
        const auto nonconst_verify =
            Run(VmBytes{0xc6, 0x4e},
                {VmBytes(548, 0), VmBytes(32, 0), pk, Num(8)});
        CHECK(nonconst_verify.charged &&
              nonconst_verify.enforcement_cost == 2 + 41'000 + 2);
    }

    std::cout << "SHRINCS tests passed (" << valid.size() << " valid, "
              << invalid.size() << " invalid vectors)\n";
    return 0;
}
