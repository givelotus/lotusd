// Included once inside vm.cpp's private namespace: the cost pass shares the
// exact scanner/structured instruction boundaries used by execution.
struct SizeState {
    bool known = true;
    std::vector<size_t> main;
    std::vector<size_t> alt;
};
struct SizeCharge {
    VmCostUnits cost = 0;
    VmCostUnits worst = 0;
    std::optional<SizeState> state;
    std::array<std::optional<SizeState>, 3> exits;
};
SizeState UnknownSizes() {
    return {false, {}, {}};
}
// `a` is taken by value so that a caller done with it can move it in and
// have it merged in place.
std::optional<SizeState> MergeSizes(std::optional<SizeState> a,
                                    const std::optional<SizeState> &b) {
    if (!a) return b;
    if (!b) return a;
    if (!a->known || !b->known || a->main.size() != b->main.size() ||
        a->alt.size() != b->alt.size())
        return UnknownSizes();
    for (size_t i = 0; i < a->main.size(); ++i)
        a->main[i] = std::max(a->main[i], b->main[i]);
    for (size_t i = 0; i < a->alt.size(); ++i)
        a->alt[i] = std::max(a->alt[i], b->alt[i]);
    return a;
}
bool SameHeight(const SizeState &a, const SizeState &b) {
    return a.known && b.known && a.main.size() == b.main.size() &&
           a.alt.size() == b.alt.size();
}
// What the size pass keeps of an enclosing loop's entry state: a BREAK
// compares only the stack heights with it.
struct SizeHeight {
    bool known = false;
    size_t main = 0, alt = 0;
};
SizeHeight HeightOf(const SizeState &state) {
    return {state.known, state.main.size(), state.alt.size()};
}
bool SameHeight(const SizeState &a, const SizeHeight &b) {
    return a.known && b.known && a.main.size() == b.main && a.alt.size() == b.alt;
}
bool SameSizes(const SizeState &a, const SizeState &b) {
    return a.known == b.known && a.main == b.main && a.alt == b.alt;
}
VmCostUnits CostAdd(VmCostUnits a, VmCostUnits b,
                    const VmCostProfile &profile) {
    (void)profile;
    VmCostUnits result;
    if (__builtin_add_overflow(a, b, &result))
        throw VmFailure("static cost u128 overflow");
    return result;
}
VmCostUnits CostMul(VmCostUnits a, VmCostUnits b,
                    const VmCostProfile &profile) {
    (void)profile;
    VmCostUnits result;
    if (__builtin_mul_overflow(a, b, &result))
        throw VmFailure("static cost u128 overflow");
    return result;
}
VmCostUnits RawAdd(VmCostUnits a, VmCostUnits b) {
    VmCostUnits result;
    return __builtin_add_overflow(a, b, &result) ? ~VmCostUnits(0) : result;
}
VmCostUnits RawMul(VmCostUnits a, VmCostUnits b) {
    VmCostUnits result;
    return __builtin_mul_overflow(a, b, &result) ? ~VmCostUnits(0) : result;
}
// Approved P05 prices that are not per-opcode table entries. Each signature
// profile has two prices. The plain form (CHECKSIG, CHECKDATASIG,
// CHECKMULTISIG) reports its answer, so it is checked when it runs, one
// signature at a time. The VERIFY form (CHECKSIGVERIFY, CHECKDATASIGVERIFY,
// CHECKMULTISIGVERIFY) fails the script instead, so its check is left to the
// collector: BIP340 and Ed25519 are verified together, the two ECDSA
// profiles one by one, in parallel, after the scripts.
//
// A price is 1.5 times the measured time in units of the reference hash, and
// it covers the costliest batch the charge can be checked in. That is a batch
// of one: a block, or a mempool acceptance, may hold a single deferred
// signature. Measured by test_vm_cost_work (`batch` group, medians of five
// runs on the M5 Max of 2026-12-15; the calibration record is in the lotus
// repository, docs/lotus/research/plans/lotus-v2-resource-calibration.md):
// one signature per script, BIP340 costs 207 checked at once and 207
// deferred alone; short batches are checked one by one, so deferring saves
// nothing until batches reach about a thousand signatures. P-256 653 to 703
// across its rows. Ed25519 48,468 checked at once, 40,083 deferred alone
// (the batch equation shares the doublings of [S]B and [h]A even for one
// signature). secp256k1 ECDSA 208 to 213 in either form.
constexpr VmCostUnits APPROVED_SIG_BIP340 = 210;
constexpr VmCostUnits APPROVED_SIG_BIP340_VERIFY = 210;
constexpr VmCostUnits APPROVED_SIG_P256 = 720;
constexpr VmCostUnits APPROVED_SIG_P256_VERIFY = 720;
constexpr VmCostUnits APPROVED_SIG_ED25519 = 49'400;
constexpr VmCostUnits APPROVED_SIG_ED25519_VERIFY = 41'000;
constexpr VmCostUnits APPROVED_SIG_ECDSA_K1 = 210;
constexpr VmCostUnits APPROVED_SIG_ECDSA_K1_VERIFY = 210;
// BLS_G1_MSM (f7) and BLS_PAIRING_CHECK (f8): a fixed charge plus one per
// term or pair, the count read from the constant pushed just before the
// opcode, and the most an instruction takes when it is not a constant.
// Measured by test_vm_cost_work (`bls` group) on the M5 Max of 2026-12-15,
// in two runs under load (10 to 20, then about 40), as 1.5 times the time in
// units of the hash timed beside each row. The slowest shape at each count
// (repeated points, negations, repeated scalars): a multiplication costs at
// most 1,022 alone, 2,233 for two terms, 3,711 for four, 14,121 for 16 and
// 37,764 for 64 (the bucket method shares work, so one term is the dearest
// per term). A pairing product costs at most 5,154 for one pair, 6,967 for
// two, 12,442 for four, 20,517 for eight and 39,980 for 16.
// Every point is decoded and subgroup-checked inside these times.
constexpr VmCostUnits APPROVED_BLS_MSM_BASE = 300;
constexpr VmCostUnits APPROVED_BLS_MSM_TERM = 1'300;
constexpr VmCostUnits APPROVED_BLS_PAIRING_BASE = 3'500;
constexpr VmCostUnits APPROVED_BLS_PAIRING_PAIR = 2'500;
// ML-DSA (profiles 4 to 6) is not batched: both forms check inline and
// cost the same. test_vm_cost_work mldsa, valid and failing signatures of
// the right size, one and eight per script, three runs (load average
// 14 to 20, the ratio taken against the hash timed beside each row):
// ML-DSA-44 475 to 630, ML-DSA-65 694 to 1,127.
constexpr VmCostUnits APPROVED_SIG_MLDSA44 = 650;
constexpr VmCostUnits APPROVED_SIG_MLDSA44_VERIFY = APPROVED_SIG_MLDSA44;
constexpr VmCostUnits APPROVED_SIG_MLDSA65 = 1'150;
constexpr VmCostUnits APPROVED_SIG_MLDSA65_VERIFY = APPROVED_SIG_MLDSA65;
// ML-DSA-87 (profile 6), the same way: rows of 924 to 1,563 outside load
// spikes over ten runs (load average 52 to 140) and 1,171 to 1,558 over
// eight more (10 to 18), ML-DSA-87 taking 1.5 to 1.76 times the time of
// ML-DSA-65 in the same runs; 2,000 is above every row.
constexpr VmCostUnits APPROVED_SIG_MLDSA87 = 2'000;
constexpr VmCostUnits APPROVED_SIG_MLDSA87_VERIFY = APPROVED_SIG_MLDSA87;
// SHRINCS verification pricing constants for CHECKDATASIG(VERIFY) and
// CHECKDATAMULTISIG(VERIFY) algorithms 7..9 (BIP 363, empty context).
// Calibrated with test_vm_cost_work shrincs (stateless 2,292..3,190,
// projected worst digits 4,336..6,035; stateful depth 255 785..937).
constexpr VmCostUnits APPROVED_SHRINCS_STATELESS = 8'000;
constexpr VmCostUnits APPROVED_SHRINCS_STATEFUL = 800;
constexpr VmCostUnits APPROVED_SHRINCS_LEVEL = 2;
constexpr VmCostUnits APPROVED_SHRINCS_MESSAGE_PER_KIB = 5;
constexpr VmCostUnits APPROVED_MERKLE_BASE = 3;
constexpr std::array<VmCostUnits, 4> APPROVED_MERKLE_STEP{2, 2, 2, 4};
constexpr VmCostUnits APPROVED_WOTS_PK_BASE = 4;
constexpr size_t WOTS_PK_FALLBACK_STEPS = 34 * 255 + 18;
// Per-signature SHRINCS cost (algorithms 7 either, 8 stateful only, 9
// stateless only; BIP 363 context fixed to empty):
//   V + ceil(5 * m / 1024)
// where V = 8,000 when alg is 7 or 9 and signature bound L >= 5,777, else
// 800 + 2 * min(255, (L - 532) / 16) (0 below 532).
VmCostUnits ApprovedShrincsUnitCost(Int algorithm, size_t sig_bound,
                                    size_t msg_bound) {
    const bool stateless =
        algorithm != 8 && sig_bound >= SHRINCS_SL_SIG_SIZE;
    VmCostUnits cost;
    if (stateless) {
        cost = APPROVED_SHRINCS_STATELESS;
    } else {
        const size_t depth =
            std::min<size_t>(255, sig_bound >= 532 ? (sig_bound - 532) / 16 : 0);
        cost = APPROVED_SHRINCS_STATEFUL +
               APPROVED_SHRINCS_LEVEL * VmCostUnits(depth);
    }
    const VmCostUnits hashed =
        APPROVED_SHRINCS_MESSAGE_PER_KIB * VmCostUnits(msg_bound);
    return cost + hashed / 1024 + (hashed % 1024 != 0);
}
// CHECKDATASIG (verify = false) or CHECKDATASIGVERIFY (verify = true).
// `operands` are byte bounds in pop order: algorithm, key, message, signature.
VmCostUnits ApprovedCheckDataSigCost(const std::optional<Int> &selector,
                                     bool verify,
                                     std::span<const size_t> operands = {}) {
    constexpr std::array<VmCostUnits, 7> plain{
        APPROVED_SIG_BIP340, APPROVED_SIG_P256, APPROVED_SIG_ED25519,
        APPROVED_SIG_ECDSA_K1, APPROVED_SIG_MLDSA44, APPROVED_SIG_MLDSA65,
        APPROVED_SIG_MLDSA87};
    constexpr std::array<VmCostUnits, 7> verifying{
        APPROVED_SIG_BIP340_VERIFY, APPROVED_SIG_P256_VERIFY,
        APPROVED_SIG_ED25519_VERIFY, APPROVED_SIG_ECDSA_K1_VERIFY,
        APPROVED_SIG_MLDSA44_VERIFY, APPROVED_SIG_MLDSA65_VERIFY,
        APPROVED_SIG_MLDSA87_VERIFY};
    const auto &table = verify ? verifying : plain;
    if (selector && *selector >= 0 && *selector <= 6)
        return table[size_t(*selector)];
    if (selector && *selector >= 7 && *selector <= 9) {
        const size_t msg =
            operands.size() > 2 ? operands[2] : VM_HARD_ELEMENT_BYTES;
        const size_t sig =
            operands.size() > 3 ? operands[3] : VM_HARD_ELEMENT_BYTES;
        return ApprovedShrincsUnitCost(*selector, sig, msg);
    }
    // A nonconstant selector pays the most expensive profile.
    return *std::max_element(table.begin(), table.end());
}
constexpr bool IsCheckMultisig(VmOpcode op) { return op == 0xc4 || op == 0xc5; }
constexpr bool IsCheckDataSig(VmOpcode op) { return op == 0xbd || op == 0xc6; }
constexpr bool IsCheckDataMultisig(VmOpcode op) {
    return op == VM_CHECKDATAMULTISIG || op == VM_CHECKDATAMULTISIGVERIFY;
}
// CHECKDATAMULTISIG's price depends on two constants, its algorithm and its
// signature count m; its selector carries both: 128 x algorithm + m, where
// an algorithm that is not a known profile (0 to 9) is 10 and an m that is
// not a count the opcode accepts (1 to 64) is 0.
Int DataMultisigSelector(const std::optional<Int> &algorithm,
                         const std::optional<Int> &m) {
    const Int a = algorithm && *algorithm >= 0 && *algorithm <= 9 ? *algorithm
                                                                  : 10;
    const Int count =
        m && *m >= 1 && *m <= Int(VM_CHECKMULTISIG_MAX_KEYS) ? *m : 0;
    return 128 * a + count;
}
// The profile a selector names, if any, and the signatures it pays for: m,
// or the most one instruction checks when m is not a constant.
std::optional<Int> DataMultisigAlgorithm(const std::optional<Int> &selector) {
    if (!selector || *selector < 0 || *selector / 128 > 9) return std::nullopt;
    return *selector / 128;
}
VmCostUnits DataMultisigRepeats(const std::optional<Int> &selector) {
    const Int m = selector && *selector >= 0 ? *selector % 128 : 0;
    return m >= 1 && m <= Int(VM_CHECKMULTISIG_MAX_KEYS)
               ? VmCostUnits(m)
               : VmCostUnits(VM_CHECKMULTISIG_MAX_KEYS);
}
// CHECKDATAMULTISIG(VERIFY): CHECKDATASIG(VERIFY)'s price for the algorithm,
// once per signature. For SHRINCS (algorithms 7 to 9), uses max_i bound(sig_i)
// across the m signatures (or VM_HARD_ELEMENT_BYTES when unknown).
// Pop order in `operands` is: alg, n, m, key_n..key_1, message, sig_m..sig_1,
// bitfield (length n + m + 5), so bitfield is at len-1, sigs at
// [len-1-m .. len-2], and message at len-2-m.
VmCostUnits ApprovedCheckDataMultisigCost(const std::optional<Int> &selector,
                                          bool verify,
                                          std::span<const size_t> operands) {
    const auto alg = DataMultisigAlgorithm(selector);
    const VmCostUnits m = DataMultisigRepeats(selector);
    if (alg && *alg >= 7 && *alg <= 9) {
        size_t msg = VM_HARD_ELEMENT_BYTES;
        size_t max_sig = VM_HARD_ELEMENT_BYTES;
        if (operands.size() >= size_t(m) + 5) {
            msg = operands[operands.size() - 2 - size_t(m)];
            max_sig = 0;
            for (size_t i = operands.size() - 1 - size_t(m);
                 i < operands.size() - 1; ++i) {
                max_sig = std::max(max_sig, operands[i]);
            }
        }
        return RawMul(ApprovedShrincsUnitCost(*alg, max_sig, msg), m);
    }
    return RawMul(ApprovedCheckDataSigCost(alg, verify), m);
}
constexpr bool IsBlsCounted(VmOpcode op) { return op == 0xf7 || op == 0xf8; }
// The term or pair count that prices a BLS opcode: the constant when it is
// one the opcode accepts, otherwise the most it accepts.
VmCostUnits BlsCount(VmOpcode op, const std::optional<Int> &selector) {
    const size_t cap =
        op == 0xf7 ? VM_BLS_MSM_MAX_TERMS : VM_BLS_PAIRING_MAX_PAIRS;
    return selector && *selector >= 1 && *selector <= Int(cap)
               ? VmCostUnits(*selector)
               : VmCostUnits(cap);
}
VmCostUnits OpCost(VmOpcode op, std::span<const size_t> operands,
                   std::span<const size_t> results,
                   const VmCostProfile &profile, bool enforce = true,
                   const std::optional<Int> &selector = std::nullopt) {
    const auto &formula = IsVmExt2(op) ? profile.ext_opcode[op & 0xff]
                                       : profile.opcode[op & 0xff];
    if (profile.approved_pricing && !IsVmExt2(op)) {
        if (IsCheckDataSig(op))
            return ApprovedCheckDataSigCost(selector, op == 0xc6, operands);
        // CHECKDATAMULTISIG(VERIFY): CHECKDATASIG(VERIFY)'s price for the
        // algorithm, once per signature.
        if (IsCheckDataMultisig(op))
            return ApprovedCheckDataMultisigCost(
                selector, op == VM_CHECKDATAMULTISIGVERIFY, operands);
        if (op == 0xb5) return APPROVED_WOTS_PK_BASE;
        if (op == 0xb6 || op == 0xc0 || op == 0xc1) return APPROVED_MERKLE_BASE;
        if (op == 0xf7)
            return APPROVED_BLS_MSM_BASE +
                   APPROVED_BLS_MSM_TERM * BlsCount(op, selector);
        if (op == 0xf8)
            return APPROVED_BLS_PAIRING_BASE +
                   APPROVED_BLS_PAIRING_PAIR * BlsCount(op, selector);
    }
    // CHECKMULTISIG and CHECKMULTISIGVERIFY pay their base once per
    // signature. `selector` is the signature count m; without a constant
    // count they pay for the most signatures one instruction can check.
    const VmCostUnits repeats =
        IsBlsCounted(op)          ? BlsCount(op, selector)
        : IsCheckDataMultisig(op) ? DataMultisigRepeats(selector)
        : !IsCheckMultisig(op)    ? 1
        : selector && *selector >= 1 &&
              *selector <= Int(VM_CHECKMULTISIG_MAX_KEYS)
            ? VmCostUnits(*selector)
            : VmCostUnits(VM_CHECKMULTISIG_MAX_KEYS);
    auto add = [&](VmCostUnits a, VmCostUnits b) {
        return enforce ? CostAdd(a, b, profile) : RawAdd(a, b);
    };
    auto mul = [&](VmCostUnits a, VmCostUnits b) {
        return enforce ? CostMul(a, b, profile) : RawMul(a, b);
    };
    VmCostUnits sized = 0;
    for (size_t bound : operands)
        sized = add(sized, mul(formula.per_operand_byte, bound));
    for (size_t bound : results)
        sized = add(sized, mul(formula.per_result_byte, bound));
    if (profile.approved_pricing) {
        // Coefficients are per KiB; a started unit is charged whole.
        sized = sized / 1024 + (sized % 1024 != 0);
    }
    return add(mul(formula.base, repeats), sized);
}
VmCostUnits WotsPkStepCost(const std::optional<WotsPkParams> &p,
                           const VmCostProfile &schedule, bool enforce = true) {
    if (schedule.approved_pricing) return 2;
    const std::array<size_t, 1> block{64}, digest{32};
    if (p)
        return OpCost(p->hash_alg == 1 ? 0xba : 0xb8, block, digest, schedule,
                      enforce);
    return std::max(OpCost(0xb8, block, digest, schedule, enforce),
                    OpCost(0xba, block, digest, schedule, enforce));
}
VmCostUnits WotsPkExtraCost(const std::optional<WotsPkParams> &p,
                            const VmCostProfile &schedule,
                            bool enforce = true) {
    const size_t steps =
        p ? (p->s_max + p->c_T + (p->mode == 1 ? 1 : 0))
          : WOTS_PK_FALLBACK_STEPS;
    const VmCostUnits step_cost = WotsPkStepCost(p, schedule, enforce);
    return enforce ? CostMul(step_cost, steps, schedule)
                   : RawMul(step_cost, steps);
}
VmCostUnits TweakMerkleStepCost(const std::optional<TweakMerkleParams> &p,
                                const VmCostProfile &schedule,
                                bool enforce = true) {
    if (schedule.approved_pricing) return (p && p->n == 16) ? 2 : 4;
    const std::array<size_t, 1> digest{32};
    if (p) {
        const std::array<size_t, 1> preimage{p->n == 32 ? size_t(128)
                                                        : size_t(64)};
        return OpCost(p->hash_alg == 1 ? 0xba : 0xb8, preimage, digest,
                      schedule, enforce);
    }
    const std::array<size_t, 1> preimage{128};
    return std::max(OpCost(0xb8, preimage, digest, schedule, enforce),
                    OpCost(0xba, preimage, digest, schedule, enforce));
}
VmCostUnits WorstOpCost(VmOpcode op, size_t limit,
                        const VmCostProfile &profile,
                        const std::optional<Int> &selector = std::nullopt) {
    std::vector<size_t> operands(6, limit);
    if (op == 0xeb) // ENFORCEOUTPUT: claim, template, value, 16 roots,
                    // state root and output index
        operands.assign(21, limit);
    if (op == 0xc3) { // STATEHASH: 64 items, the count and their framing
        operands.assign(VM_STATEHASH_MAX_ITEMS + 1, limit);
        operands.push_back(CompactSizeBytes(VM_STATEHASH_MAX_ITEMS) +
                           VM_STATEHASH_MAX_ITEMS * CompactSizeBytes(limit));
    }
    if (IsCheckMultisig(op)) // counts, keys, signatures, bitfield
        operands.assign(2 * VM_CHECKMULTISIG_MAX_KEYS + 3, limit);
    if (IsCheckDataMultisig(op)) // algorithm, counts, keys, message,
                                 // signatures, bitfield
        operands.assign(2 * VM_CHECKMULTISIG_MAX_KEYS + 5, limit);
    if (op == 0xf7) // count, then a point and a scalar per term
        operands.assign(2 * VM_BLS_MSM_MAX_TERMS + 1, limit);
    if (op == 0xf8) // count, then two points per pair
        operands.assign(2 * VM_BLS_PAIRING_MAX_PAIRS + 1, limit);
    if (op == 0xa0 || op == 0xa1 || op == 0xa2 || op == 0xb2 || op == 0xb3 ||
        op == 0xb4) {
        const size_t max_limbs = std::max<size_t>(
            1, (std::min<size_t>(limit, VM_MAX_NUMERIC_BYTES) + 15) / 16);
        const size_t quad = max_limbs * max_limbs;
        if (quad > 1) operands.push_back((quad - 1) * 16);
    }
    if (op == VM_MULMOD || op == VM_MODEXP || op == VM_MODINV) {
        const size_t l = NumericLimbs(limit);
        operands.push_back(
            op == VM_MULMOD   ? MulModSurcharge(l, l, l)
            : op == VM_MODEXP ? ModExpSurcharge(
                                    l, l, 8 * std::min<size_t>(limit, VM_MAX_NUMERIC_BYTES))
                              : ModInvSurcharge(l, l));
    }
    std::array<size_t, 4> results;
    results.fill(limit);
    return OpCost(op, operands, results, profile, false, selector);
}
void CheckCostProfile(const VmCostProfile &cost, const VmProfile &vm_profile) {
    if (!cost.max_invocation_cost || !cost.structural_byte_cost)
        throw VmFailure("invalid explicit cost profile",
                        VmStatus::OperationalError);
    // EMITLOG never executes on-chain (the scan rejects it) and EXT2 is a
    // prefix; neither needs a one-byte cost.
    for (unsigned op = 0; op <= 255; ++op)
        if (GenesisAssigned(uint8_t(op)) && op != OP_EMITLOG &&
            op != VM_EXT2_PREFIX && !cost.opcode[op].base)
            throw VmFailure("missing assigned opcode cost", true);
    for (unsigned selector = 0; selector <= 255; ++selector)
        if (GenesisAssignedExt(uint8_t(selector)) &&
            !cost.ext_opcode[selector].base)
            throw VmFailure("missing assigned opcode cost", true);
    for (const auto &[op, sizes] : cost.field_sizes) {
        if (op != 0xdb && op != 0xdc && op != 0xe6 && op != 0xe7 && op != 0xf0)
            throw VmFailure("invalid field-size opcode",
                            VmStatus::OperationalError);
        for (size_t size : sizes)
            if (size > vm_profile.max_element_bytes)
                throw VmFailure("invalid field-size bound",
                                VmStatus::OperationalError);
    }
}
// Field-size hints lower static charges below MAX_ELEMENT_BYTES, so they must
// never be smaller than the field the instruction can actually push. With an
// execution context, check every non-empty hint against the authenticated
// transaction outputs and resolved coins before charging. Indexed hints
// (complete outputs) need one entry per output/input. Path hints are indexed
// by path slot: the maximum must cover every path (non-constant selector),
// and an in-range entry must cover that slot on every input or output.
// Empty hints are ignored here; ApplyDerivedFieldSizes fills them.
void CheckFieldSizesAgainstContext(const VmCostProfile &cost,
                                   const VmExecutionContext &ctx) {
    auto output_size = [](const Output &output) {
        size_t size = 0;
        std::string error;
        if (!OutputSerializedSize(output, size, error))
            throw VmFailure("field-size output encoding",
                            VmStatus::OperationalError);
        return size;
    };
    auto coin = [&](size_t i) -> const Output * {
        return i < ctx.resolved.size() && ctx.resolved[i] ? &*ctx.resolved[i]
                                                          : nullptr;
    };
    for (const auto &[op, sizes] : cost.field_sizes) {
        if (sizes.empty() || op == 0xf0) continue; // f0 uses the script length
        if (op == 0xe7 || op == 0xdc) {
            const size_t count =
                op == 0xe7 ? ctx.tx.outputs.size() : ctx.tx.inputs.size();
            if (sizes.size() != count)
                throw VmFailure("field-size hint count",
                                VmStatus::OperationalError);
            for (size_t i = 0; i < count; ++i) {
                const Output *field =
                    op == 0xe7 ? &ctx.tx.outputs[i] : coin(i);
                if (field && sizes[i] < output_size(*field))
                    throw VmFailure("field-size hint below authenticated field",
                                    VmStatus::OperationalError);
            }
        } else {
            const size_t widest =
                *std::max_element(sizes.begin(), sizes.end());
            auto too_small = [&](const Output &output) {
                for (size_t slot = 0; slot < output.paths.size(); ++slot) {
                    const size_t encoded = PathSerializedSize(output.paths[slot]);
                    if (widest < encoded ||
                        (slot < sizes.size() && sizes[slot] < encoded))
                        return true;
                }
                return false;
            };
            if (op == 0xe6) {
                for (const auto &output : ctx.tx.outputs)
                    if (too_small(output))
                        throw VmFailure(
                            "field-size hint below authenticated field",
                            VmStatus::OperationalError);
            } else {
                for (size_t i = 0; i < ctx.tx.inputs.size(); ++i)
                    if (const Output *field = coin(i))
                        if (too_small(*field))
                            throw VmFailure(
                                "field-size hint below authenticated field",
                                VmStatus::OperationalError);
            }
        }
    }
}
// Reject a caller hint below the authenticated field, then fill any absent
// vector from that field. A larger hint is left in place and only overcharges.
void ApplyDerivedFieldSizes(VmCostProfile &cost, const VmExecutionContext &ctx) {
    CheckFieldSizesAgainstContext(cost, ctx);
    std::map<uint8_t, std::vector<size_t>> derived;
    std::string error;
    if (!DeriveFieldSizes(ctx, derived, error))
        throw VmFailure("field-size output encoding",
                        VmStatus::OperationalError);
    for (auto &[op, sizes] : derived) {
        if (sizes.empty()) continue;
        const auto found = cost.field_sizes.find(op);
        if (found == cost.field_sizes.end() || found->second.empty())
            cost.field_sizes[op] = std::move(sizes);
    }
}
std::optional<Int> LiteralValue(const Instruction *previous) {
    if (!previous) return std::nullopt;
    const auto op = previous->op;
    if ((op >= 1 && op <= 0x4c) && previous->data.size() == VM_MIN_NUMERIC_BYTES)
        return Numeric(previous->data);
    if (op == 0) return 0;
    if (op == 0x4d) return -1;
    if (op >= 0x4e && op <= 0x5d) return Int(op - 0x4d);
    return std::nullopt;
}

class SizePass {
    const std::vector<Instruction> &code;
    const VmCostProfile &schedule;
    const PreparedVmTransaction *prepared;
    size_t script_length;
    uint16_t input_count;
    uint16_t output_count;
    size_t limit;
    VmCostUnits ScanCost(VmOpcode op) const {
        // A flat charge per transaction output, identical to the meter.
        return op == 0xeb ? CostMul(schedule.opcode[0xeb].per_tx_output,
                                    output_count, schedule)
                          : 0;
    }
    // `previous` is the instruction just before `op`, when the caller has
    // it: under approved pricing a constant selector pushed there fixes the
    // signature profile or the Merkle hash.
    // CHECKMULTISIG's counts, when they are constants: `<m> <n> c4`, the two
    // instructions just before it, with 1 <= m <= n <= 64 (CHECKMULTISIGVERIFY,
    // c5, alike). `previous` is the instruction before the opcode. Two adjacent pushes always run
    // one after the other, so these are the values it pops.
    std::optional<std::pair<Int, Int>>
    MultisigCounts(const Instruction *previous) const {
        if (!previous || previous == code.data()) return std::nullopt;
        const auto n = LiteralValue(previous), m = LiteralValue(previous - 1);
        if (!n || !m || *n < 1 || *n > Int(VM_CHECKMULTISIG_MAX_KEYS) ||
            *m < 1 || *m > *n)
            return std::nullopt;
        return std::pair<Int, Int>{*m, *n};
    }
    // CHECKDATAMULTISIG's constants: `<m> <n> <algorithm> fd`, the three
    // instructions just before it (CHECKDATAMULTISIGVERIFY, fe, alike). The
    // counts are read only when the algorithm is a constant too, as they
    // are then the two instructions before it.
    std::optional<Int> DataMultisigConstantAlgorithm(
        const Instruction *previous) const {
        return LiteralValue(previous);
    }
    std::optional<std::pair<Int, Int>>
    DataMultisigCounts(const Instruction *previous) const {
        if (!previous || previous == code.data() ||
            !LiteralValue(previous))
            return std::nullopt;
        return MultisigCounts(previous - 1);
    }
    // The constant that sets the price of `op`: the signature count of
    // CHECKMULTISIG or CHECKMULTISIGVERIFY, the algorithm and signature
    // count of CHECKDATAMULTISIG(VERIFY) (DataMultisigSelector), or under
    // approved pricing the selector pushed just before.
    std::optional<Int> PriceSelector(VmOpcode op,
                                     const Instruction *previous) const {
        if (IsCheckMultisig(op)) {
            const auto counts = MultisigCounts(previous);
            return counts ? std::optional<Int>(counts->first) : std::nullopt;
        }
        if (IsCheckDataMultisig(op)) {
            const auto counts = DataMultisigCounts(previous);
            return DataMultisigSelector(
                DataMultisigConstantAlgorithm(previous),
                counts ? std::optional<Int>(counts->first) : std::nullopt);
        }
        // The count of a BLS opcode prices it under every schedule.
        if (IsBlsCounted(op)) return LiteralValue(previous);
        return schedule.approved_pricing ? LiteralValue(previous)
                                         : std::nullopt;
    }
    VmCostUnits Worst(VmOpcode op, const Instruction *previous = nullptr) const {
        const std::optional<Int> selector = PriceSelector(op, previous);
        VmCostUnits cost =
            CostAdd(WorstOpCost(op, limit, schedule, selector), ScanCost(op),
                    schedule);
        if (op == 0xb5) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeWotsPkParams(*lit) : std::nullopt;
            cost = CostAdd(cost, WotsPkExtraCost(p, schedule, true), schedule);
        } else if (op == 0xb6) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeTweakMerkleParams(*lit) : std::nullopt;
            const size_t n = p ? p->n : 16;
            const size_t leaf_step = (!p || p->hash_leaf) ? 1 : 0;
            const size_t steps = std::min<size_t>(255, limit / n) + leaf_step;
            cost = CostAdd(
                cost,
                CostMul(TweakMerkleStepCost(p, schedule, true), steps,
                        schedule),
                schedule);
        } else if (op == 0xc0 || op == 0xc1) {
            const size_t steps =
                op == 0xc0 ? (schedule.approved_pricing
                                  ? std::min<size_t>(64, limit / 32)
                                  : 64)
                           : std::min<size_t>(256, limit / 32);
            cost = CostAdd(cost,
                           CostMul(MerkleStepCost(selector), steps, schedule),
                           schedule);
        }
        return cost;
    }
    VmCostUnits MerkleStepCost(std::optional<Int> selector) const {
        if (schedule.approved_pricing) {
            if (selector && *selector >= 0 && *selector <= 3)
                return APPROVED_MERKLE_STEP[size_t(*selector)];
            return *std::max_element(APPROVED_MERKLE_STEP.begin(),
                                     APPROVED_MERKLE_STEP.end());
        }
        // Tagged nodes include their domain prefix and marker; 96 bytes is a
        // conservative bound for both branch and indexed-node preimages.
        const std::array<size_t, 1> tagged{96}, pair{64};
        const std::array<size_t, 1> digest{32};
        const std::array<VmCostUnits, 4> cost{
            OpCost(0xba, tagged, digest, schedule),
            OpCost(0xba, pair, digest, schedule),
            OpCost(0xb8, pair, digest, schedule),
            OpCost(0xb9, pair, digest, schedule)};
        if (selector && *selector >= 0 && *selector <= 3)
            return cost[size_t(*selector)];
        // The profile has no frozen ordering relation among its algorithms.
        // Taking all four preserves a bound even for unusual draft schedules.
        return *std::max_element(cost.begin(), cost.end());
    }
    struct TransferResult {
        SizeState state;
        VmCostUnits cost;
    };
    TransferResult Transfer(const Instruction &ins, SizeState state,
                            const Instruction *previous) const {
        const VmOpcode op = ins.op;
        if (!state.known) return {UnknownSizes(), Worst(op, previous)};
        auto &main = state.main;
        auto &alt = state.alt;
        std::vector<size_t> operands, results;
        size_t proof_bound = 0;
        auto pop = [&]() -> size_t {
            if (main.empty()) throw std::out_of_range("abstract underflow");
            size_t value = main.back();
            main.pop_back();
            operands.push_back(value);
            return value;
        };
        auto push = [&](size_t value) {
            value = std::min(value, limit);
            main.push_back(value);
            results.push_back(value);
        };
        try {
            if (op >= 1 && op <= 0x4c)
                push(ins.data.size());
            else if (op == 0 || (op >= 0x4d && op <= 0x5d))
                push(16);
            else if (op == 0x60 || op == 0x66) {
            } else if (op == 0x70)
                alt.push_back(pop());
            else if (op == 0x71) {
                if (alt.empty())
                    throw std::out_of_range("abstract alt underflow");
                size_t value = alt.back();
                alt.pop_back();
                operands.push_back(value);
                push(value);
            } else if (op == 0x72) {
                pop();
                pop();
            } else if (op >= 0x73 && op <= 0x75) {
                const size_t count = op == 0x74 ? 3 : 2;
                const size_t offset = op == 0x75 ? 4 : count;
                if (main.size() < offset)
                    throw std::out_of_range("abstract underflow");
                auto begin = main.end() - offset;
                std::vector<size_t> copied(begin, begin + count);
                for (size_t size : copied)
                    push(size);
            } else if (op == 0x76 || op == 0x77) {
                const size_t count = op == 0x76 ? 6 : 4;
                if (main.size() < count)
                    throw std::out_of_range("abstract underflow");
                auto begin = main.end() - count;
                operands.insert(operands.end(), begin, main.end());
                std::rotate(begin, begin + 2, main.end());
            } else if (op == 0x78)
                push(16);
            else if (op == 0x79)
                pop();
            else if (op == 0x7a) {
                if (main.empty()) throw std::out_of_range("abstract underflow");
                operands.push_back(main.back());
                push(main.back());
            } else if (op == 0x7b) {
                if (main.size() < 2)
                    throw std::out_of_range("abstract underflow");
                operands.push_back(main[main.size() - 2]);
                main.erase(main.end() - 2);
            } else if (op == 0x7c) {
                if (main.size() < 2)
                    throw std::out_of_range("abstract underflow");
                operands.push_back(main[main.size() - 2]);
                push(main[main.size() - 2]);
            } else if (op == 0x7d || op == 0x7e) {
                pop();
                const auto literal = LiteralValue(previous);
                if (literal && *literal >= 0 && *literal < Int(main.size())) {
                    const size_t index = size_t(*literal);
                    const size_t selected = main[main.size() - 1 - index];
                    operands.push_back(selected);
                    if (op == 0x7d)
                        push(selected);
                    else {
                        main.erase(main.end() - 1 - index);
                        push(selected);
                    }
                } else {
                    const size_t largest =
                        main.empty()
                            ? limit
                            : *std::max_element(main.begin(), main.end());
                    operands.push_back(largest);
                    if (op == 0x7d)
                        push(largest);
                    else
                        std::fill(main.begin(), main.end(), largest);
                }
            } else if (op == 0x7f || op == 0x80 || op == 0x81) {
                const size_t count = op == 0x7f ? 3 : 2;
                if (main.size() < count)
                    throw std::out_of_range("abstract underflow");
                auto begin = main.end() - count;
                operands.insert(operands.end(), begin, main.end());
                if (op == 0x7f)
                    std::rotate(begin, begin + 1, main.end());
                else if (op == 0x80)
                    std::swap(main[main.size() - 1], main[main.size() - 2]);
                else {
                    const size_t a = main[main.size() - 2], b = main.back();
                    main[main.size() - 2] = b;
                    main.back() = a;
                    push(b);
                }
            } else if (op == 0x88) {
                size_t b = pop(), a = pop();
                push(a > limit - std::min(b, limit) ? limit : a + b);
            } else if (op == 0x89) {
                pop();
                size_t value = pop();
                push(value);
                push(value);
            } else if (op == 0x8a) {
                pop();
                pop();
                auto width = LiteralValue(previous);
                push(width && *width >= 0 && *width <= Int(limit)
                         ? size_t(*width)
                         : limit);
            } else if (op == 0x8b) {
                size_t a = pop();
                push(std::clamp<size_t>(a, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == 0x8c) {
                if (main.empty()) throw std::out_of_range("abstract underflow");
                operands.push_back(main.back());
                push(16);
            } else if (op == 0x8d)
                push(pop());
            else if (op == 0x8e || op == 0x8f || op == 0x90 || op == 0x93) {
                size_t b = pop(), a = pop();
                push(std::max(a, b));
                if (op == 0x93) push(std::max(a, b));
            } else if (op == 0x91 || op == 0x92) {
                pop();
                pop();
                if (op == 0x91) push(16);
            } else if (op == 0x94) {
                pop();
                push(pop());
            } else if (op == VM_MULMOD) { // a b m -> (a*b) mod m
                const size_t m = pop(), b = pop(), a = pop();
                operands.push_back(MulModSurcharge(
                    NumericLimbs(a), NumericLimbs(b), NumericLimbs(m)));
                push(std::clamp<size_t>(m, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == VM_MODEXP) { // base m e -> base^e mod m
                const size_t e = pop(), m = pop(), b = pop();
                // A constant exponent just before is priced at its bit
                // length; otherwise at every bit its size allows.
                const auto literal = LiteralValue(previous);
                size_t bits = 8 * std::min<size_t>(e, VM_MAX_NUMERIC_BYTES);
                if (literal) {
                    bits = 0;
                    for (Int v = *literal; v > 0; v >>= 1) ++bits;
                }
                operands.push_back(
                    ModExpSurcharge(NumericLimbs(b), NumericLimbs(m), bits));
                push(std::clamp<size_t>(m, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == VM_MODINV) { // a m -> a^-1 mod m
                const size_t m = pop(), a = pop();
                operands.push_back(ModInvSurcharge(NumericLimbs(a), NumericLimbs(m)));
                push(std::clamp<size_t>(m, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES));
            } else if (op == 0x97) { // POPCOUNT: bytes -> N(count)
                pop();
                push(VM_MIN_NUMERIC_BYTES);
            } else if (op == 0x95) { // SLICE: bytes N(off) N(len) -> bytes[off:off+len]
                pop(); // len
                pop(); // off
                const size_t bytes_bound = pop();
                const auto length = LiteralValue(previous);
                if (length && *length >= 0 && *length <= Int(limit))
                    push(std::min<size_t>(size_t(*length), bytes_bound));
                else
                    push(bytes_bound);
            } else if (op == 0x96) { // SPLICE: bytes repl N(off) N(len) -> bytes'
                pop(); // len
                pop(); // off
                const size_t repl_bound = pop();
                const size_t bytes_bound = pop();
                const auto length = LiteralValue(previous);
                size_t reduced = bytes_bound;
                if (length && *length >= 0 && *length <= Int(limit)) {
                    const size_t cut = size_t(*length);
                    reduced = bytes_bound > cut ? bytes_bound - cut : 0;
                }
                push(reduced > limit - std::min(repl_bound, limit)
                         ? limit
                         : reduced + repl_bound);
            } else if (op == 0xf3 || op == 0xf4) {
                pop();
                pop();
            } else if ((op >= 0x98 && op <= 0x9d) || op == 0xb3 || op == 0xb4) {
                size_t a = pop();
                const size_t clamped_a =
                    std::clamp<size_t>(a, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                if (op == 0xb3 || op == 0xb4) {
                    const size_t limbs = std::max<size_t>(
                        1, ( std::min<size_t>(a, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                    if (limbs > 1) operands.push_back((limbs * limbs - 1) * 16);
                }
                if (op == 0x9c || op == 0x9d || op == 0xb3)
                    push(16);
                else
                    push(clamped_a);
            } else if ((op >= 0x9e && op <= 0xae)) {
                size_t b = pop(), a = pop();
                const size_t clamped_a =
                    std::clamp<size_t>(a, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                const size_t clamped_b =
                    std::clamp<size_t>(b, VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                if (op == 0xa0 || op == 0xa1 || op == 0xa2) {
                    const size_t limbs_a = std::max<size_t>(
                        1, (std::min<size_t>(a, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                    const size_t limbs_b = std::max<size_t>(
                        1, (std::min<size_t>(b, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                    const size_t quad = limbs_a * limbs_b;
                    if (quad > 1) operands.push_back((quad - 1) * 16);
                }
                if (op == 0xa0)
                    // A product is as wide as it needs to be, up to the sum
                    // of its operands' widths, and a later instruction is
                    // charged by that width.
                    push(std::min<size_t>(VM_MAX_MUL_BYTES,
                                          clamped_a + clamped_b));
                else if (op == 0xa3)
                    push(clamped_a);
                else if (op == 0x9e || op == 0x9f || op == 0xa1 || op == 0xa2 ||
                         op == 0xad || op == 0xae)
                    push(std::max(clamped_a, clamped_b));
                else if (op != 0xa7)
                    push(16);
            } else if (op == 0xaf || op == 0xb0 || op == 0xb1) {
                pop();
                size_t b = pop(), a = pop();
                if (op == 0xaf)
                    push(16);
                else {
                    push(std::clamp<size_t>(std::max(a, b), VM_MIN_NUMERIC_BYTES,
                                            VM_MAX_NUMERIC_BYTES));
                    push(16);
                }
            } else if (op == 0xb2) {
                size_t b = pop(), a = pop();
                const size_t limbs_a = std::max<size_t>(
                    1, (std::min<size_t>(a, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                const size_t limbs_b = std::max<size_t>(
                    1, (std::min<size_t>(b, VM_MAX_NUMERIC_BYTES) + 15) / 16);
                const size_t quad = limbs_a * limbs_b;
                if (quad > 1) operands.push_back((quad - 1) * 16);
                const size_t w = std::clamp<size_t>(
                    std::max(a, b), VM_MIN_NUMERIC_BYTES, VM_MAX_NUMERIC_BYTES);
                push(w);
                push(w);
            } else if (op == 0xb5) { // WOTS_PK: sig msg pk_seed adrs_base N(params) -> pk_out
                for (size_t i = 0; i < 5; ++i) pop();
                const auto lit = LiteralValue(previous);
                const auto p = lit ? DecodeWotsPkParams(*lit) : std::nullopt;
                push(p ? p->n : 32);
            } else if (op == 0xb6) { // TWEAK_MERKLE: leaf auth_path pk_seed adrs_base N(params) -> root
                for (size_t i = 0; i < 5; ++i) {
                    const size_t operand = pop();
                    if (i == 3) proof_bound = operand;
                }
                const auto lit = LiteralValue(previous);
                const auto p =
                    lit ? DecodeTweakMerkleParams(*lit) : std::nullopt;
                push(p ? p->n : 32);
            } else if ((op >= 0xb7 && op <= 0xba) ||
                       (op >= 0xbe && op <= 0xc2) || op == 0xc7 || op == 0xce ||
                       op == 0xcf || op == 0xd2 || op == 0xd7 || op == 0xd9 ||
                       op == 0xe2 || op == 0xe4 || op == 0xee || op == 0xef ||
                       op == 0xf2) {
                size_t arity = 1;
                if (op == 0xbf || op == 0xd9 || op == 0xe4) arity = 2;
                if (op == 0xc0) arity = 3;
                if (op == 0xc1 || op == 0xc7) arity = 4;
                if (op == 0xce || op == 0xcf || op == 0xf2) arity = 0;
                for (size_t i = 0; i < arity; ++i) {
                    const size_t operand = pop();
                    if ((op == 0xc0 || op == 0xc1) && i == 1)
                        proof_bound = operand;
                }
                push(32);
            } else if (op == 0xbb || op == 0xbc) {
                pop();
                pop();
                if (op == 0xbb) push(16);
            } else if (IsCheckDataSig(op)) {
                // CHECKDATASIG pushes its Boolean; CHECKDATASIGVERIFY
                // pushes nothing.
                pop();
                pop();
                pop();
                pop();
                if (op == 0xbd) push(16);
            } else if (IsCheckDataMultisig(op)) {
                const auto counts = DataMultisigCounts(previous);
                if (!counts) return {UnknownSizes(), Worst(op, previous)};
                // N(algorithm), N(n), N(m), n keys, the message, m
                // signatures and the bitfield; then the Boolean of
                // CHECKDATAMULTISIG, nothing for CHECKDATAMULTISIGVERIFY.
                for (Int k = 0; k < counts->first + counts->second + 5; ++k)
                    pop();
                if (op == VM_CHECKDATAMULTISIG) push(16);
            } else if (IsCheckMultisig(op)) {
                const auto counts = MultisigCounts(previous);
                if (!counts) return {UnknownSizes(), Worst(op)};
                // n, m, n keys, m signatures and the bitfield; then the
                // Boolean of CHECKMULTISIG, nothing for CHECKMULTISIGVERIFY.
                for (Int k = 0; k < counts->first + counts->second + 3; ++k)
                    pop();
                if (op == 0xc4) push(16);
            } else if (IsBlsCounted(op)) {
                // N(k), then 2k operands; a 48-byte point or a Boolean out.
                const auto k = LiteralValue(previous);
                const size_t cap = op == 0xf7 ? VM_BLS_MSM_MAX_TERMS
                                              : VM_BLS_PAIRING_MAX_PAIRS;
                if (!k || *k < 1 || *k > Int(cap))
                    return {UnknownSizes(), Worst(op, previous)};
                for (Int j = 0; j < 2 * *k + 1; ++j) pop();
                push(op == 0xf7 ? 48 : 16);
            } else if (op == 0xdd) {
                pop();
                pop();
                push(16);
            } else if (op == 0xeb) { // ENFORCEOUTPUT
                // Exact only for `<template push> <claim push> eb`; the
                // template then fixes how many operands are popped.
                const Instruction *self = &ins;
                std::optional<OutputTemplate> parsed;
                if (previous && previous == self - 1 &&
                    self - code.data() >= 2 && previous->op <= 0x5d) {
                    const Instruction &pushed = *(self - 2);
                    OutputTemplate t;
                    std::string error;
                    if (pushed.op >= 1 && pushed.op <= 0x4c &&
                        ParseOutputTemplate(pushed.data, t, error))
                        parsed = std::move(t);
                }
                if (!parsed) return {UnknownSizes(), Worst(op)};
                pop(); // claim
                pop(); // template
                if (parsed->value_mode == OutputTemplate::VALUE_FROM_STACK)
                    pop();
                for (uint16_t m = parsed->branch_stack_mask; m;
                     m &= uint16_t(m - 1))
                    pop();
                if (parsed->state_mode == OutputTemplate::STATE_STACK) pop();
                if (parsed->output_mode == OutputTemplate::OUTPUT_STACK) pop();
            } else if (op == 0xc3) { // STATEHASH
                const auto k = LiteralValue(previous);
                if (!k || *k < 0 || *k > Int(VM_STATEHASH_MAX_ITEMS))
                    return {UnknownSizes(), Worst(op)};
                pop();
                size_t framing = CompactSizeBytes(uint64_t(*k));
                for (Int i = 0; i < *k; ++i)
                    framing += CompactSizeBytes(pop());
                operands.push_back(framing);
                push(32);
            } else if (op == 0xdf) { // INPUTWITNESSARG
                pop();
                pop();
                pop();
                // Any argument of any witness: the element limit.
                push(limit);
            } else if (op == 0x86) { // READCOIN: j field -> item
                // A literal field just before fixes the item's size; any
                // other field is bounded by the element limit (field 10,
                // the coin's output, and a legacy coin's wire).
                const auto field = LiteralValue(previous);
                pop();
                pop();
                size_t size = limit;
                if (field) {
                    const Int f = *field;
                    if (f == 0 || f == 1 || f == 4 || f == 9 || f == 12)
                        size = 16;
                    else if (f == 2 || f == 3 || (f >= 5 && f <= 8) || f == 11)
                        size = 32;
                }
                push(size);
            } else if (op == 0xec) { // TXTOKENBALANCE
                pop();
                push(16);
                push(16);
            } else if (op == 0xed) { // STATEVERIFY: Hash32 ->
                // Pops the expected root (charged at its slot's bound) and
                // pushes nothing; every other item keeps its bound. It fails
                // unless that root is exactly 32 bytes.
                pop();
            } else if (op == 0xdb || op == 0xdc || op == 0xe6 || op == 0xe7 ||
                       op == 0xf0) {
                const auto literal = LiteralValue(previous);
                if (op != 0xf0) {
                    pop();
                    if (op == 0xdb || op == 0xe6) pop();
                }
                size_t size = limit;
                if (op == 0xf0)
                    size = script_length;
                else {
                    auto found = schedule.field_sizes.find(op);
                    if (found != schedule.field_sizes.end() &&
                        !found->second.empty()) {
                        // Top operand pushed immediately before the read.
                        // Complete outputs use the input/output index; path
                        // reads (db/e6) use the path slot.
                        if (literal && *literal >= 0 &&
                            *literal < Int(found->second.size()))
                            size = found->second[size_t(*literal)];
                        else
                            size = prepared ? prepared->MaxFieldBound(op) :
                                *std::max_element(found->second.begin(), found->second.end());
                    } else if (prepared && prepared->MaxFieldBound(op) > 0) {
                        size_t exact = 0;
                        if (literal && *literal >= 0 &&
                            prepared->TryGetFieldSizeAt(op, size_t(*literal),
                                                        exact)) {
                            size = exact;
                        } else {
                            size = prepared->MaxFieldBound(op);
                        }
                    }
                }
                push(size);
            } else if ((op >= 0xc8 && op <= 0xcd) || op == 0xd0 || op == 0xd1 ||
                       op == 0xd3 || op == 0xd4 || op == 0xd5 || op == 0xd6 ||
                       op == 0xd8 || op == 0xda || op == 0xe0 || op == 0xe1 ||
                       op == 0xe3 || op == 0xe5 || op == 0xe8 || op == 0xe9 ||
                       op == 0xea || op == 0xf1 || op == 0xde || op == 0xf5 ||
                       op == 0xf6 || op == 0x85) {
                if (op == 0xd1 || op == 0xd3 || op == 0xd4 || op == 0xd5 ||
                    op == 0xd6 || op == 0xd8 || op == 0xda || op == 0xde ||
                    op == 0xe0 ||
                    op == 0xe1 || op == 0xe3 || op == 0xe5)
                    pop();
                if (op == 0xe8 || op == 0xe9 || op == 0xea) {
                    pop();
                    pop();
                }
                push(16);
            } else
                return {UnknownSizes(), Worst(op)};
        } catch (const std::out_of_range &) {
            return {UnknownSizes(), Worst(op, previous)};
        }
        VmCostUnits charged = CostAdd(
            OpCost(op, operands, results, schedule, true,
                   IsCheckDataSig(op) || IsCheckMultisig(op) ||
                           IsCheckDataMultisig(op) || IsBlsCounted(op)
                       ? PriceSelector(op, previous)
                       : std::nullopt),
            ScanCost(op), schedule);
        if (op == 0xb5) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeWotsPkParams(*lit) : std::nullopt;
            charged =
                CostAdd(charged, WotsPkExtraCost(p, schedule, true), schedule);
        } else if (op == 0xb6) {
            const auto lit = LiteralValue(previous);
            const auto p = lit ? DecodeTweakMerkleParams(*lit) : std::nullopt;
            const size_t n = p ? p->n : 16;
            const size_t leaf_step = (!p || p->hash_leaf) ? 1 : 0;
            const size_t steps =
                std::min<size_t>(255, proof_bound / n) + leaf_step;
            charged = CostAdd(
                charged,
                CostMul(TweakMerkleStepCost(p, schedule, true), steps,
                        schedule),
                schedule);
        } else if (op == 0xc0 || op == 0xc1) {
            const size_t cap = op == 0xc0 ? 64 : 256;
            charged = CostAdd(
                charged,
                CostMul(MerkleStepCost(LiteralValue(previous)),
                        std::min(cap, proof_bound / 32), schedule),
                schedule);
        }
        return {std::move(state), charged};
    }
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
    // Record the entry bounds of instruction `i`, merged with earlier visits.
    void ProbeEntry(size_t i, const SizeState &entry) const {
        if (!vm_size_probe) return;
        auto &bounds = vm_size_probe->bounds;
        if (bounds.size() < code.size()) bounds.resize(code.size());
        std::optional<SizeState> previous;
        if (bounds[i])
            previous = SizeState{bounds[i]->known, bounds[i]->main,
                                 bounds[i]->alt};
        const auto merged = MergeSizes(previous, entry);
        bounds[i] = VmSizeProbe::Bounds{merged->known, merged->main,
                                        merged->alt};
    }
    // A loop body charged in the unknown state makes no claim about sizes.
    void ProbeForget(size_t begin, size_t end) const {
        if (!vm_size_probe) return;
        auto &bounds = vm_size_probe->bounds;
        for (size_t i = begin; i < end && i < bounds.size(); ++i)
            bounds[i] = VmSizeProbe::Bounds{};
    }
#endif
    // Pricing must take time linear in the script, as its charge is: the
    // state is worked on in place and moved, never copied per instruction,
    // and a loop body is walked a second time only when its first walk
    // widened a bound.
    SizeCharge Analyze(size_t begin, size_t end, SizeState state,
                       const std::vector<SizeHeight> &entries) const {
        SizeCharge out;
        out.state = std::move(state);
        const Instruction *previous = nullptr;
        // After a BREAK nothing in this sequence is reachable; the rest is
        // priced from the unknown state and its state is not kept.
        SizeState unreachable;
        for (size_t i = begin; i < end; ++i) {
            const auto &ins = code[i];
            const VmOpcode op = ins.op;
            if (!out.state) unreachable = UnknownSizes();
            SizeState &starting = out.state ? *out.state : unreachable;
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
            ProbeEntry(i, starting);
#endif
            VmCostUnits part = 0, worst = 0;
            if (op == 0x61 || op == 0x62) {
                SizeState arm_start = std::move(starting);
                const size_t condition =
                    arm_start.known && !arm_start.main.empty()
                        ? arm_start.main.back()
                        : limit;
                if (arm_start.known && !arm_start.main.empty())
                    arm_start.main.pop_back();
                else
                    arm_start = UnknownSizes();
                const bool has_else = ins.peer != ins.end;
                auto left = Analyze(i + 1, ins.peer, arm_start, entries);
                SizeCharge right;
                if (has_else)
                    right = Analyze(ins.peer + 1, ins.end, std::move(arm_start),
                                    entries);
                else
                    right.state = std::move(arm_start);
                const std::array<size_t, 1> condition_bound{condition};
                part = CostAdd(OpCost(op, condition_bound, {}, schedule),
                               OpCost(0x64, {}, {}, schedule), schedule);
                if (has_else)
                    part =
                        CostAdd(part, OpCost(0x63, {}, {}, schedule), schedule);
                part = CostAdd(part, std::max(left.cost, right.cost), schedule);
                worst =
                    RawAdd(Worst(op), OpCost(0x64, {}, {}, schedule, false));
                if (has_else)
                    worst =
                        RawAdd(worst, OpCost(0x63, {}, {}, schedule, false));
                worst = RawAdd(worst, std::max(left.worst, right.worst));
                if (out.state)
                    out.state = MergeSizes(std::move(left.state), right.state);
                for (size_t d = 1; d <= 2; ++d)
                    out.exits[d] =
                        MergeSizes(out.exits[d],
                                   MergeSizes(left.exits[d], right.exits[d]));
                i = ins.end;
                previous = nullptr;
            } else if (op == 0x69) {
                SizeState entry = std::move(starting);
                if (entry.known && !entry.main.empty())
                    entry.main.pop_back();
                else
                    entry = UnknownSizes();
                SizeState body_start = entry;
                if (body_start.known) body_start.main.push_back(16);
                auto inner_entries = entries;
                inner_entries.push_back(HeightOf(entry));
                auto body = Analyze(i + 1, ins.peer, body_start, inner_entries);
                auto joined = MergeSizes(body.state, body.exits[1]);
                SizeState post = UnknownSizes();
                if (joined && SameHeight(*joined, entry)) {
                    SizeState widened = entry;
                    for (size_t j = 0; j < widened.main.size(); ++j)
                        if (joined->main[j] > widened.main[j])
                            widened.main[j] = limit;
                    for (size_t j = 0; j < widened.alt.size(); ++j)
                        if (joined->alt[j] > widened.alt[j])
                            widened.alt[j] = limit;
                    // The walk is a function of its starting state alone, so
                    // when no bound grew the second walk is the first.
                    SizeCharge second;
                    if (SameSizes(widened, entry)) {
                        second = std::move(body);
                    } else {
                        SizeState second_start = widened;
                        second_start.main.push_back(16);
                        second = Analyze(i + 1, ins.peer,
                                         std::move(second_start), inner_entries);
                    }
                    auto second_joined =
                        MergeSizes(second.state, second.exits[1]);
                    bool stable =
                        second_joined && SameHeight(*second_joined, widened);
                    if (stable) {
                        for (size_t j = 0; j < widened.main.size(); ++j)
                            stable &= second_joined->main[j] <= widened.main[j];
                        for (size_t j = 0; j < widened.alt.size(); ++j)
                            stable &= second_joined->alt[j] <= widened.alt[j];
                    }
                    if (stable) {
                        body = std::move(second);
                        post = *MergeSizes(entry, second_joined);
                    } else {
                        body = std::move(second);
                        body.cost = body.worst;
                        for (auto &exit_state : body.exits)
                            if (exit_state) exit_state = UnknownSizes();
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
                        ProbeForget(i + 1, ins.peer);
#endif
                    }
                } else if (!joined) {
                    auto merged = MergeSizes(entry, body.exits[1]);
                    post = merged ? *merged : UnknownSizes();
                } else {
                    body.cost = body.worst;
                    for (auto &exit_state : body.exits)
                        if (exit_state) exit_state = UnknownSizes();
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
                    ProbeForget(i + 1, ins.peer);
#endif
                }
                const size_t bound = LoopBound(previous);
                const std::array<size_t, 1> loop_operand{16};
                part = OpCost(op, loop_operand, {}, schedule);
                VmCostUnits iter = CostAdd(OpCost(0x6a, {}, {}, schedule),
                                           body.cost, schedule);
                part = CostAdd(part, CostMul(bound, iter, schedule), schedule);
                worst = RawAdd(
                    Worst(op),
                    RawMul(bound, RawAdd(OpCost(0x6a, {}, {}, schedule, false),
                                         body.worst)));
                if (out.state) out.state = std::move(post);
                for (size_t d = 2; d <= 2; ++d)
                    out.exits[d - 1] =
                        MergeSizes(out.exits[d - 1], body.exits[d]);
                i = ins.peer;
                previous = nullptr;
            } else {
                if (op == 0x6b || op == 0x6d) {
                    // BREAK pops N(depth) and always exits, so nothing
                    // after it in this sequence is reachable. COND_BREAK
                    // also pops Boolean(cond) beneath the depth and falls
                    // through when it is false. Either way the exit state
                    // is recorded for every depth the instruction can name.
                    const size_t popped = op == 0x6b ? 1 : 2;
                    // The depth is charged at the bound of the stack entry
                    // it is popped from, and the condition likewise.
                    const size_t depth_bound =
                        starting.known && !starting.main.empty()
                            ? starting.main.back()
                            : limit;
                    const size_t cond_bound =
                        starting.known && starting.main.size() >= 2
                            ? starting.main[starting.main.size() - 2]
                            : limit;
                    // Pop in place: `starting` becomes the state after.
                    if (starting.known && starting.main.size() >= popped)
                        starting.main.resize(starting.main.size() - popped);
                    else
                        starting = UnknownSizes();
                    const SizeState &after = starting;
                    const auto literal = LiteralValue(previous);
                    const bool only_one =
                        literal && *literal == 1 && !entries.empty();
                    for (size_t depth = 1; depth <= entries.size(); ++depth) {
                        if (only_one && depth != 1) continue;
                        if (SameHeight(after, entries[entries.size() - depth]))
                            out.exits[depth] = MergeSizes(
                                std::move(out.exits[depth]), after);
                        else
                            out.exits[depth] = MergeSizes(
                                std::move(out.exits[depth]), UnknownSizes());
                    }
                    if (op == 0x6b) {
                        const std::array<size_t, 1> operand{depth_bound};
                        part = OpCost(op, operand, {}, schedule);
                        out.state = std::nullopt;
                    } else {
                        const std::array<size_t, 2> operands{depth_bound,
                                                             cond_bound};
                        part = OpCost(op, operands, {}, schedule);
                    }
                } else if (op == 0x65) {
                    const size_t bound =
                        starting.known && !starting.main.empty()
                            ? starting.main.back()
                            : limit;
                    if (starting.known && !starting.main.empty())
                        starting.main.pop_back();
                    else
                        starting = UnknownSizes();
                    const std::array<size_t, 1> operand{bound};
                    part = OpCost(op, operand, {}, schedule);
                } else {
                    auto changed = Transfer(ins, std::move(starting), previous);
                    part = changed.cost;
                    starting = std::move(changed.state);
                }
                worst = Worst(op, previous);
                previous = &ins;
            }
            out.cost = CostAdd(out.cost, part, schedule);
            out.worst = RawAdd(out.worst, worst);
        }
        return out;
    }

    // Static iteration bound of ENUMERATE. `TXINPUTCOUNT ENUMERATE` and
    // `TXOUTPUTCOUNT ENUMERATE` (the count opcode immediately before, in the
    // same sequence) are bounded by min(256, count), keeping the precision of
    // the retired fused loop headers (I-7). Otherwise a literal bound is
    // used, and failing that the maximum 256.
    size_t LoopBound(const Instruction *previous) const {
        if (previous && previous->op == 0xc9)
            return std::min<size_t>(256, input_count);
        if (previous && previous->op == 0xca)
            return std::min<size_t>(256, output_count);
        const auto lit = LiteralValue(previous);
        return lit && *lit >= 0 && *lit <= 256 ? size_t(*lit) : 256;
    }

public:
    SizePass(const std::vector<Instruction> &code, const VmProfile &vm,
             const VmCostProfile &schedule, size_t script_length,
             uint16_t input_count, uint16_t output_count,
             const PreparedVmTransaction *prepared = nullptr)
        : code(code), schedule(schedule), prepared(prepared), script_length(script_length),
          input_count(input_count), output_count(output_count),
          limit(vm.max_element_bytes) {}
    VmCostUnits Charge(const std::vector<VmBytes> &arguments, bool mint) const {
        SizeState initial;
        for (const auto &arg : arguments)
            initial.main.push_back(arg.size());
        if (mint) initial.main.push_back(16);
        return Analyze(0, code.size(), std::move(initial), {}).cost;
    }
};
