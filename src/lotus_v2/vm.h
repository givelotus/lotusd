// Copyright (c) 2026 The Lotus developers
// Candidate P03 execution core. This is not a consensus validation entrypoint:
// callers still need authenticated witness context and P05 static accounting.
#ifndef LOTUS_V2_VM_H
#define LOTUS_V2_VM_H

#include "deferred_checks.h"
#include "signing.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace lotus::v2 {
using VmBytes = std::vector<uint8_t>;
// Internal 16-bit opcode representation. A single wire byte b is 0x00bb; the
// EXT2 escape `ff xx` is 0xff00 | xx. 0x00ff itself is never an executable
// instruction: on the wire it always introduces a selector byte.
using VmOpcode = uint16_t;
constexpr uint8_t VM_EXT2_PREFIX = 0xff;
constexpr VmOpcode VmExt2(uint8_t selector) {
    return VmOpcode(0xff00 | selector);
}
constexpr bool IsVmExt2(VmOpcode op) { return op >= 0xff00; }
// P05's immutable per-item bound; caller profiles may only tighten it.
constexpr size_t VM_HARD_ELEMENT_BYTES = 8192;
constexpr size_t VM_MIN_NUMERIC_BYTES = 16;
constexpr size_t VM_MAX_NUMERIC_BYTES = 1024;
constexpr size_t VM_MAX_MUL_BYTES = 2048;

struct VmProfile {
    size_t max_script_bytes;
    size_t max_arguments;
    size_t max_element_bytes;
    size_t max_stack_items;
    size_t max_altstack_items;
    size_t max_vm_bytes;
    size_t max_ast_depth;
    size_t max_steps; // host-work guard; P05 cost is a separate obligation
};

// Candidate schedule is supplied explicitly. The coefficients must be
// nonnegative and monotonically bound the selected primitive's work; no
// mainnet schedule is selected here. All assigned bytes need positive base.
using VmCostUnits = __uint128_t;

enum class VmStatus {
    Success,
    AutomaticSuccess,
    Invalid,
    Unsupported,
    OperationalError
};
struct VmResult {
    VmStatus status = VmStatus::Invalid;
    std::string error;
    std::vector<VmBytes> final_stack;
    VmCostUnits executed_cost = 0;
};

class PreparedVmTransaction;

// Per-asset transaction totals. The zero key is the native asset; any other
// key is a token id. Spent coins count as inputs (mints contribute nothing);
// every output, including burns, counts as an output.
struct VmAssetTotals {
    __uint128_t inputs = 0;
    __uint128_t outputs = 0;
};
using VmAssetTotalsMap = std::map<Hash32, VmAssetTotals>;
bool AddVmAssetTotal(VmAssetTotalsMap &totals, const Output &output,
                     bool input, std::string &error);
bool ComputeVmAssetTotals(const Transaction &tx, const ResolvedCoins &resolved,
                          VmAssetTotalsMap &totals, std::string &error);

// Optional host-owned crypto verification, valid only during a synchronous VM
// invocation. Never retained by PreparedVmTransaction. A host may memoize only
// the exact signature/key/message operation; VM/context checks still run.
struct VmSignatureVerifier {
    void *opaque = nullptr;
    SignatureStatus (*verify_bip340)(void *, std::span<const uint8_t>,
                                    std::span<const uint8_t>, const Hash &,
                                    bool) = nullptr;
};

struct VmExecutionContext {
    const Transaction &tx;
    const TxProfile &tx_profile;
    const ChainId &chain_id;
    const ResolvedCoins &resolved;
    size_t input_index;
    size_t witness_index;
    std::optional<PositiveDelta> positive_delta;
    const PreparedVmTransaction *prepared = nullptr;
    BatchSigCollector *batch_sigs = nullptr;
    // Records for the deferred (two-phase) checks, merged here only when
    // the invocation succeeds; failures leave it unchanged. Null means
    // record-producing opcodes are Unsupported. One validation run owns it;
    // it is never stored in a PreparedVmTransaction, which is cached and
    // reused across runs.
    DeferredRecords *effects = nullptr;
    const VmSignatureVerifier *signature_verifier = nullptr;
};

struct VmOpcodeCost {
    uint64_t base = 0;
    uint64_t per_operand_byte = 0;
    uint64_t per_result_byte = 0;
    // ENFORCEOUTPUT (eb) only: a flat charge per output of the transaction,
    // whatever the template matches. It pays for the template scan and for
    // the claim's edges in the phase-2 assignment (at most one per output).
    // The static and the metered charge are the same.
    uint64_t per_tx_output = 0;
};
struct VmCostProfile {
    VmCostUnits max_invocation_cost = 0;
    uint64_t structural_byte_cost = 0;
    std::array<VmOpcodeCost, 256> opcode{};
    // Costs for two-byte `ff xx` opcodes, indexed by the selector byte. No
    // two-byte opcode is assigned yet, so every entry is currently unused.
    std::array<VmOpcodeCost, 256> ext_opcode{};
    // P05 field-size hints for db/dc/e6/e7. With an execution context, an
    // absent vector for the transaction's own outputs (e6, e7) is the
    // serialized field; a caller vector may only be larger. An absent vector
    // for a spent coin's fields (db, dc) uses MAX_ELEMENT_BYTES, as every
    // absent vector does without a context.
    std::map<uint8_t, std::vector<size_t>> field_sizes;
    // The approved P05 schedule. When set, per_operand_byte and
    // per_result_byte are cost units per KiB of operand and result bounds
    // (the sized part is rounded up to a whole unit), CHECKDATASIG is priced
    // by its constant signature profile selector, and a Merkle opcode pays a
    // fixed base plus a per-step price by its constant hash selector.
    bool approved_pricing = false;
};
// The approved P05 opcode schedule (resource pricing decision of 2026-11-18)
// with the given per-invocation cap.
VmCostProfile ApprovedVmCostProfile(VmCostUnits max_invocation_cost);
// Same schedule checks used by charged execution; useful for rejecting a local
// configuration before opening chainstate. Does not execute a program.
bool ValidateVmCostProfile(const VmProfile &, const VmCostProfile &, std::string &);

// SHA-256 of the P03 opcode registry snapshot (opcodes.json) this VM
// allocates, as recorded in vm_test/opcode_coverage.json.
inline constexpr const char *VM_OPCODE_REGISTRY_SHA256 =
    "373e25b08b6dbd6313248927a07d04e308efc3fcdb9830d662c726c2e07a274f";
// Soft-fork activation flags for the VM. Genesis enforcement uses VM_FORK_NONE;
// higher bits are set only when the corresponding height-gated soft fork is
// active on the chain.
enum VmForkFlags : uint32_t {
    VM_FORK_NONE = 0,
    // Part B soft fork: activates CHECKSHRINCS (0xfb) and CHECKSHRINCSVERIFY
    // (0xfc) in place of OP_SUCCESS_251 / OP_SUCCESS_252.
    VM_FORK_SHRINCS = (1U << 0),
};
// On-chain meaning of a single opcode byte in the current allocation.
enum class VmOpcodeClass {
    Success,        // unassigned: OP_SUCCESS_N
    Assigned,       // executed by the VM
    SimulationOnly, // EMITLOG: rejected at scan time on-chain
    Ext2Prefix,     // 0xff: introduces a two-byte opcode
};
VmOpcodeClass ClassifyVmOpcode(uint8_t op, uint32_t fork_flags = VM_FORK_NONE);
// Whether `ff selector` is assigned (otherwise it is OP_SUCCESS_EXT).
bool IsVmExt2Assigned(uint8_t selector);
// Commitment to a VM profile and cost schedule (every field, little-endian,
// tagged "Lotus/vmprofile"). Reported to compilers as the target profile
// digest; never part of consensus.
Hash VmProfileDigest(const VmProfile &, const VmCostProfile &);
// Owns an immutable transaction/coin/cost snapshot, prepared once before all
// invocations. Contexts must refer to this snapshot's exact objects; a cache
// from another transaction or mutable caller objects is never trusted.
#ifdef LOTUS_V2_VM_TEST_INSTRUMENTATION
enum class VmCryptoFault {
    None,
    Digest,
    P256Context,
    P256Verify,
    EdAllocation
};
void SetVmCryptoFault(VmCryptoFault);
struct VmPreparationCounts { size_t signing = 0; size_t field_sizes = 0; };
VmPreparationCounts VmPreparationWorkCounts();
// Soundness probe for the static size pass. While installed, the pass
// records, for each decoded instruction index, the stack-item size bounds it
// assumed on entry to that instruction (merged over every visit, and dropped
// to unknown where a loop body is charged in the unknown state), and the
// machine records the actual item sizes on entry to every instruction it
// runs, failing ones included.
struct VmSizeProbe {
    struct Bounds {
        bool known = false;
        std::vector<size_t> main, alt;
    };
    struct Actual {
        size_t index = 0;
        uint16_t op = 0;
        std::vector<size_t> main, alt;
    };
    std::vector<std::optional<Bounds>> bounds;
    std::vector<Actual> actual;
};
void SetVmSizeProbe(VmSizeProbe *);
#endif

class PreparedVmTransaction {
public:
    PreparedVmTransaction() = default;
    // Invocation contexts borrow these members and this object. Keep their
    // addresses stable for the complete lifetime of every borrowed context.
    PreparedVmTransaction(const PreparedVmTransaction &) = delete;
    PreparedVmTransaction &operator=(const PreparedVmTransaction &) = delete;
    PreparedVmTransaction(PreparedVmTransaction &&) = delete;
    PreparedVmTransaction &operator=(PreparedVmTransaction &&) = delete;
    SigningPreparationStatus
    PrepareChecked(const Transaction &, const TxProfile &, const ChainId &,
                   const ResolvedCoins &, const VmCostProfile &, std::string &,
                   const IdentityDigests *precomputed_identities = nullptr);
    // Consume an already-owned projection without copying its witness trees.
    // The prepared context still owns all bytes for every borrowed invocation.
    SigningPreparationStatus
    PrepareChecked(Transaction &&, const TxProfile &, const ChainId &,
                   const ResolvedCoins &, const VmCostProfile &, std::string &,
                   const IdentityDigests *precomputed_identities = nullptr);
    bool Prepare(const Transaction &, const TxProfile &, const ChainId &,
                 const ResolvedCoins &, const VmCostProfile &, std::string &);
    // Borrowed contexts are valid until this object is prepared again or
    // destroyed; callers must finish all invocations before either event.
    VmExecutionContext Invocation(size_t input, size_t witness,
        std::optional<PositiveDelta> delta = std::nullopt,
        BatchSigCollector *batch_sigs = nullptr) const {
        return {tx_, profile_, chain_, coins_, input, witness, delta, this,
                batch_sigs};
    }
    const VmCostProfile &Cost() const { return cost_; }
    size_t MaxFieldBound(uint8_t op) const { return field_maxima_[op]; }
    bool TryGetFieldSizeAt(uint8_t op, size_t idx, size_t &out_size) const;
    size_t MaxFieldBound() const { return max_field_bound_; }
    size_t MintCount() const { return mint_count_; }
    const VmAssetTotalsMap &AssetTotals() const { return asset_totals_; }
    const PreparedSigningContext &Signing() const { return signing_; }
    // Identity/coin binding only, not an execution verdict. Callers must keep
    // the transaction profile and cost schedule unchanged when reusing it.
    bool MatchesIdentityAndCoins(const Hash &txhash, const ChainId &chain,
                                 const ResolvedCoins &coins) const {
        return ready_ && signing_.Identities().txhash == txhash &&
               chain_ == chain && coins_ == coins;
    }
    bool Owns(const VmExecutionContext &context) const {
        return ready_ && &context.tx == &tx_ && &context.tx_profile == &profile_ &&
            &context.chain_id == &chain_ && &context.resolved == &coins_;
    }
private:
    SigningPreparationStatus PrepareStoredChecked(
        const TxProfile &, const ChainId &, const ResolvedCoins &,
        const VmCostProfile &, std::string &, const IdentityDigests *);
    Transaction tx_;
    TxProfile profile_{};
    ChainId chain_{};
    ResolvedCoins coins_;
    VmCostProfile cost_;
    PreparedSigningContext signing_;
    std::array<size_t, 256> field_maxima_{};
    size_t max_field_bound_ = 0;
    size_t mint_count_ = 0;
    VmAssetTotalsMap asset_totals_;
    bool ready_ = false;
};

struct VmChargedResult {
    VmResult invocation;
    VmCostUnits accounting_cost = 0;
    VmCostUnits enforcement_cost = 0;
    bool charged = false;
};

// `script` is exact revealed bytecode, `arguments` are already framed witness
// arguments. The caller must authenticate branch membership and enforce all
// transaction-wide bounds before invoking this standalone core.
VmResult EvaluateVm(std::span<const uint8_t> script,
                    const std::vector<VmBytes> &arguments,
                    const VmProfile &profile, uint16_t input_count = 0,
                    uint16_t output_count = 0,
                    BatchSigCollector *batch_sigs = nullptr,
                    uint32_t fork_flags = VM_FORK_NONE);

// This overload authenticates the active script/arguments and selected-branch
// membership before OP_SUCCESS scanning. It still requires P05 cost gating and
// transaction-wide validation by the caller. It prepares a signing snapshot
// once per invocation, then reuses it for every SIGHASH/CHECKSIG opcode.
VmResult EvaluateVmWithContext(std::span<const uint8_t> script,
                               const std::vector<VmBytes> &arguments,
                               const VmProfile &profile,
                               const VmExecutionContext &context,
                               BatchSigCollector *batch_sigs = nullptr,
                               uint32_t fork_flags = VM_FORK_NONE);

// Computes both the genesis accounting cost (C_account, pinned to genesis
// opcode assignment) and the active-fork enforcement cost (C_enforce, using
// `fork_flags`), enforces `max_invocation_cost` on C_enforce, and executes
// under `fork_flags`. When `fork_flags == VM_FORK_NONE`, C_account and
// C_enforce coincide.
VmChargedResult EvaluateVmCharged(std::span<const uint8_t> script,
                                  const std::vector<VmBytes> &arguments,
                                  const VmProfile &profile,
                                  const VmCostProfile &cost_profile,
                                  uint16_t input_count = 0,
                                  uint16_t output_count = 0,
                                  const VmExecutionContext *context = nullptr,
                                  BatchSigCollector *batch_sigs = nullptr,
                                  uint32_t fork_flags = VM_FORK_NONE);

// The static charge of every script `tx` reveals, summed, without executing
// anything and without the coins it spends: for each witness of each spend
// and mint input, what EvaluateVmCharged charges when it later runs that
// script. Sizes come from the script, its arguments and the transaction's own
// outputs; a read of the spent coin (UTXOPATH, UTXOOUTPUT) is bounded by the
// element limit. Whether a revealed script is the one its coin commits to is
// checked afterwards, when the coin is looked up and the script is run.
//
// Two kinds of witness are not VM scripts and are still charged from the
// input alone. A spend witness with an empty script, the form that spends a
// legacy pay-to-key-hash coin, is charged one signature check (the CHECKSIG
// base charge). A script the VM cannot charge (it is malformed or over the
// per-invocation cap) is charged its structural bytes only: it is either the
// redeem script of a legacy pay-to-script-hash coin, which the VM never
// runs, or the transaction is rejected when the script is run.
//
// Returns false only for a transaction or cost profile outside the VM's
// width limits.
bool TransactionStaticInvocationCost(const Transaction &tx,
                                     const TxProfile &tx_profile,
                                     const VmProfile &profile,
                                     const VmCostProfile &cost_profile,
                                     VmCostUnits &total, std::string &error);

// Active-fork enforcement invocation cost (sum of C_enforce over all revealed
// scripts of `tx` under `fork_flags`). Never used for monetary accounting
// (L(tx), fee floor, burns, coinbase claim, or StateRoot); used solely for
// post-activation block script-cost budget enforcement alongside C_account.
bool TransactionEnforcementInvocationCost(const Transaction &tx,
                                          const TxProfile &tx_profile,
                                          const VmProfile &profile,
                                          const VmCostProfile &cost_profile,
                                          uint32_t fork_flags,
                                          VmCostUnits &total,
                                          std::string &error);

} // namespace lotus::v2
#endif

