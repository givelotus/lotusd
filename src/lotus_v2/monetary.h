// Copyright (c) 2026 The Lotus developers
// Parameterized P05/P06/C16 arithmetic review model; not block validation.
#ifndef LOTUS_V2_MONETARY_H
#define LOTUS_V2_MONETARY_H

#include "ordinary_validation.h"

#include <boost/multiprecision/cpp_int.hpp>
#include <array>
#include <cstdint>
#include <vector>

namespace lotus::v2 {

using MonetaryInteger = boost::multiprecision::cpp_int;

struct MonetaryProfile {
    uint32_t boot_shift;
    uint32_t tx_knee_shift;
    uint32_t ema_shift;
    uint64_t ema_min;
    uint32_t linear_shift;
    uint32_t quad_shift;
    uint64_t tail_min;
    uint64_t tail_max;
    uint64_t dust_limit;
    uint64_t min_fee_per_kb;
    uint64_t genesis_tail;
    Hash genesis_work;
    // Tail formula version 2 (P06): ref_shift = k_ref > 0 pays the tail
    // against an average of work carried over 2^k_ref blocks, and the state
    // record is the 100-byte layout. 0 is version 1: the fixed reference
    // genesis_work, the 56-byte record and the tail_min/tail_max clip.
    // Version 2 has no clip, so its profiles must leave both bounds zero.
    uint32_t ref_shift{0};
    // Tail anchor T_idx of the P05 subsidy index, a constant of its own. When
    // it is set, ordinary byte fees and the transactions' share of the block
    // burn floor follow the subsidy paid per unit of work. 0 leaves the
    // profile on the fixed floors (the development profile).
    uint64_t index_tail{0};
};

struct MonetaryOrdinaryTx {
    MonetaryInteger native_inputs{}; // independently resolved u128 aggregate
    MonetaryInteger native_outputs{}; // all native outputs, including IS_BURN
    uint64_t serialized_bytes{};
    uint16_t token_outputs{}; // includes IS_BURN token outputs
    MonetaryInteger explicit_native_burn{}; // independently checked subset of outputs
};

struct MonetaryTransition {
    MonetaryState state{};
    uint64_t bootstrap_issued{};
    uint64_t subsidy{};
    MonetaryInteger total_fees{};
    MonetaryInteger token_burn{};
    MonetaryInteger burned_fees{};
    MonetaryInteger required_underclaim{};
    MonetaryInteger actual_underclaim{};
    MonetaryInteger spendable_supply_delta{}; // signed mathematical amount
    size_t expired_swept_count{};
    MonetaryInteger expired_burned_atoms{};
    MonetaryInteger cleaning_crew_bounty{};
    MonetaryInteger burned_total{};
};

// What a coinbase of a given size may pay in a block.
struct CoinbaseAllowance {
    uint64_t subsidy{};                    // S = B + T
    MonetaryInteger entitlement{};         // S + floor(G / 2) + bounty
    MonetaryInteger required_underclaim{}; // max(K, max(0, R - BurnedFees))
    MonetaryInteger max_claim{};           // entitlement - required_underclaim
};

inline constexpr uint64_t ABSOLUTE_TAIL_FORMULA_VERSION = 1;
inline constexpr uint64_t MOVING_TAIL_FORMULA_VERSION = 2;
inline constexpr uint32_t MAX_REF_SHIFT = 32;
// C16a: no single native amount, a block subsidy included, exceeds 2^62 atoms.
inline constexpr uint64_t MAX_MONEY_ATOMS = uint64_t{1} << 62;

constexpr uint64_t TailFormulaVersion(const MonetaryProfile &profile) noexcept {
    return profile.ref_shift == 0 ? ABSOLUTE_TAIL_FORMULA_VERSION
                                  : MOVING_TAIL_FORMULA_VERSION;
}
constexpr size_t MonetaryRecordBytes(const MonetaryProfile &profile) noexcept {
    return profile.ref_shift == 0 ? FIXED_REFERENCE_MONETARY_BYTES
                                  : MOVING_REFERENCE_MONETARY_BYTES;
}

// Throws std::invalid_argument unless the profile is well formed.
void ValidateMonetaryProfile(const MonetaryProfile &);

// Version 1: isqrt(T_g^2 * work / W_g), clipped to [tail_min, tail_max].
uint64_t AbsoluteTail(const MonetaryProfile &, const MonetaryInteger &work);
// Version 2: acc + work - (acc >> k_ref), the carried average after one block.
MonetaryInteger NextReference(const MonetaryProfile &,
                              const MonetaryInteger &acc,
                              const MonetaryInteger &work);
// Version 2: isqrt(T_g^2 * work / (acc >> k_ref)) where acc already includes
// work. Never clipped; at most T_g * 2^(k_ref / 2).
uint64_t MovingTail(const MonetaryProfile &, const MonetaryInteger &work,
                    const MonetaryInteger &acc);
// Largest tail a version 2 profile can pay: isqrt(T_g^2 << k_ref).
MonetaryInteger TailCeiling(const MonetaryProfile &);
// The tail the block built on this state pays, under the profile's formula.
// Throws when the state's layout does not belong to the profile.
uint64_t StateTail(const MonetaryProfile &, const MonetaryState &);
// Initial state of a profile: the anchors, and for version 2 the carried
// average W_g << k_ref.
MonetaryState GenesisMonetaryState(const MonetaryProfile &,
                                   const MonetaryInteger &bootstrap_reserve,
                                   uint64_t ema_block_cost);

MonetaryInteger ReferenceWorkInteger(const ReferenceWork &acc);

// Which issuance rules a chain follows. Regtest and the unit tests use the
// development profile; testnet and mainnet use the launch constants.
// RegtestLaunch is the launch rule set at regtest's trivial genesis target. It
// exists so tests can mine a chain that pays and charges as the launch
// networks do; no public network uses it.
enum class MonetaryNetwork { Development, Testnet, Mainnet, RegtestLaunch };

inline constexpr uint64_t ATOMS_PER_XPI = 1'000'000;
inline constexpr uint64_t LAUNCH_BOOTSTRAP_RESERVE_XPI = 42'000'000'000'000ULL;
// E_0 = E_min = 2^34 cu.
inline constexpr uint64_t LAUNCH_INITIAL_EMA_COST = uint64_t{1} << 34;

const MonetaryProfile &MonetaryProfileFor(MonetaryNetwork network) noexcept;
// Genesis record of a network: zero native issuance, the profile's anchors.
MonetaryState InitialMonetaryStateFor(MonetaryNetwork network);

// Startup-selected process network, immutable while node threads run.
MonetaryNetwork GetActiveMonetaryNetwork() noexcept;
void SetActiveMonetaryNetwork(MonetaryNetwork network) noexcept;
// Calling-thread override, for building another network's parameters.
class ScopedMonetaryNetwork final {
public:
    explicit ScopedMonetaryNetwork(MonetaryNetwork network) noexcept;
    ~ScopedMonetaryNetwork() noexcept;
    ScopedMonetaryNetwork(const ScopedMonetaryNetwork &) = delete;
    ScopedMonetaryNetwork &operator=(const ScopedMonetaryNetwork &) = delete;

private:
    MonetaryNetwork m_network;
    const MonetaryNetwork *m_previous;
};


// P05 subsidy index of one block, I = subsidy * W_g / (T_idx * work): the
// subsidy the block pays per unit of its parent's work, relative to T_idx per
// W_g. Kept as its two inputs; every use is an exact integer expression.
struct FeeIndex {
    uint64_t subsidy{};     // the block's S = B + T
    MonetaryInteger work{}; // its parent's per-block work, positive u256
};

// What an indexed profile needs beyond the parent state to price a block.
struct MonetaryFeeContext {
    // C_own under the enforcement schedule: the coinbase-only envelope plus
    // the coinbase's C_tx. Never indexed.
    MonetaryInteger enforce_own_cost{};
    // Index of the block COINBASE_MATURITY back (FeeIndexAncestorHeight),
    // which prices C14b byte fees.
    FeeIndex byte_fee_index{};
};

constexpr bool UsesSubsidyIndex(const MonetaryProfile &profile) noexcept {
    return profile.index_tail != 0;
}

// B = max(1, R >> k_boot) while the reserve lasts, then 0.
uint64_t BootstrapPayment(const MonetaryProfile &, MonetaryReserve reserve);
// Index of the block built on parent: the subsidy it pays and parent's work.
// Throws when parent's cached tail is not the one the profile derives.
FeeIndex SubsidyIndex(const MonetaryProfile &, const MonetaryState &parent);
// Height of the MonetaryState that prices block height's byte fees:
// max(0, height - coinbase_maturity - 1). Block h reads the index of block
// max(1, h - COINBASE_MATURITY), computed from the state one block earlier,
// so a reorg shallower than the maturity sees the same index on both branches.
uint64_t FeeIndexAncestorHeight(uint64_t height, uint64_t coinbase_maturity);
// Byte-fee index for the child of the block at parent_height. ancestor is the
// MonetaryState at FeeIndexAncestorHeight(parent_height + 1, maturity); it may
// be null only when that height is the parent's own, and the call throws
// otherwise rather than price the block from the wrong state.
FeeIndex ByteFeeIndex(const MonetaryProfile &, const MonetaryState &parent,
                      uint64_t parent_height, uint64_t coinbase_maturity,
                      const MonetaryState *ancestor);
// floor(value * sqrt(I)), exactly: isqrt(floor(floor(value^2 S W_g / W) / T_idx)).
MonetaryInteger IndexedLinear(const MonetaryInteger &value, const FeeIndex &,
                              const MonetaryProfile &);
// C14b: the ceiling square root of the same radicand at
// value = ceil(min_fee_per_kb * bytes / 1000).
uint64_t IndexedByteFee(uint64_t bytes, const FeeIndex &,
                        const MonetaryProfile &);
// Q = max(C^2 >> S_quad, floor(S * max(0, C - E_min)^2 / E_min^2)).
MonetaryInteger ConcentrationBurn(const MonetaryInteger &block_cost,
                                  uint64_t subsidy, const MonetaryProfile &);
// P05 floor R = L_own + L_tx + Q for the block priced by its own index.
// own_cost is never indexed. A block of 2^64 cu or more is invalid.
MonetaryInteger RequiredBlockBurn(const MonetaryInteger &own_cost,
                                  const MonetaryInteger &block_cost,
                                  uint64_t ema, const FeeIndex &,
                                  const MonetaryProfile &);

// Relay and wallet fee policy of P05 (not consensus): the fee that makes the
// burned half of a transaction's fee cover its share of the block floor.
struct FeeQuote {
    MonetaryInteger x_up{};      // ceil(C_tx * max(E, E_min) / 2^S_linear)
    MonetaryInteger radicand{};  // floor(floor(X^2 S W_g / W) / T_idx)
    MonetaryInteger linear{};    // its ceiling square root
    MonetaryInteger q_up{};      // Q rounded up at base + C_tx
    MonetaryInteger q_floor_base{}; // Q rounded down at base
    MonetaryInteger cu_share{};  // 2 * linear + 2 * (q_up - q_floor_base)
    uint64_t byte_fee{};         // IndexedByteFee at the lagged index
    MonetaryInteger token_burn{}; // 2 * DUST_LIMIT * token outputs
    MonetaryInteger fee{};       // max(byte_fee, token_burn + cu_share)
};
// transaction_cost is C_tx; base_cost the cost of the block already selected
// ahead of the transaction. cu_index is the index of the block the
// transaction is priced for, byte_fee_index the lagged one.
FeeQuote RecommendedFee(const MonetaryProfile &, uint64_t transaction_cost,
                        const MonetaryInteger &base_cost, uint64_t ema,
                        const FeeIndex &cu_index, const FeeIndex &byte_fee_index,
                        uint64_t serialized_bytes, uint16_t token_outputs);

// Throws std::invalid_argument for an invalid profile, state, range or rule.
// Genesis records the initial state without running an issuance step.
MonetaryState InitializeMonetaryGenesis(const MonetaryProfile &profile,
                                         const MonetaryState &initial,
                                         uint64_t coinbase_native_value);
MonetaryState DecodeMonetaryState(const std::vector<uint8_t> &wire);

uint64_t TransactionEffectiveCost(uint64_t linear_cost,
                                  const MonetaryProfile &profile);
MonetaryInteger BlockEffectiveCost(
    const MonetaryInteger &envelope_cost,
    const std::vector<uint64_t> &transaction_linear_costs,
    const MonetaryProfile &profile);
MonetaryInteger RequiredBlockBurn(const MonetaryInteger &block_cost,
                                  uint64_t ema, const MonetaryProfile &profile);

// This adapter derives output counts and explicit burn values from the native
// transaction. effects must come from a successful CheckOrdinaryCandidate;
// this function does not repeat authorization or UTXO resolution. An indexed
// profile needs the lagged byte-fee index.
MonetaryOrdinaryTx AccountValidatedOrdinary(
    const Transaction &tx, const OrdinaryCandidateEffects &effects,
    const TxProfile &tx_profile, const MonetaryProfile &profile,
    const uint64_t *precomputed_wire_bytes = nullptr,
    const FeeIndex *byte_fee_index = nullptr);

// Costs and frame byte counts are supplied by an independent block verifier.
// account_block_cost drives EMA; enforce_block_cost drives the burn floor.
// A profile that uses the subsidy index requires fee; without one the block
// is refused, never priced by the fixed floors.
MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    size_t expired_swept_count = 0,
    const MonetaryInteger &expired_burned_atoms = 0,
    const MonetaryFeeContext *fee = nullptr);

// The state a block leaves for its child. It depends only on the parent state,
// the block's work and its accounting cost, so a node can commit it before the
// coinbase is final. It checks no fee and no claim; AdvanceMonetary does.
MonetaryState NextMonetaryState(const MonetaryProfile &profile,
                                const MonetaryState &parent,
                                const MonetaryInteger &work,
                                const MonetaryInteger &account_block_cost);
// The most a coinbase of coinbase_bytes may pay over these transactions.
// Throws as AdvanceMonetary does, including when the required burn exceeds
// the entitlement, in which case no coinbase makes the block valid.
CoinbaseAllowance CoinbaseAllowanceFor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    uint64_t coinbase_bytes, uint64_t tx_frame_prefix_bytes,
    const MonetaryInteger &enforce_block_cost, size_t expired_swept_count = 0,
    const MonetaryFeeContext *fee = nullptr);
inline MonetaryTransition AdvanceMonetaryState(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    size_t expired_swept_count = 0,
    const MonetaryInteger &expired_burned_atoms = 0,
    const MonetaryFeeContext *fee = nullptr) {
    return AdvanceMonetary(profile, parent, work, transactions,
                           coinbase_native_outputs, coinbase_native_burn,
                           coinbase_bytes, tx_frame_prefix_bytes,
                           account_block_cost, enforce_block_cost,
                           expired_swept_count, expired_burned_atoms, fee);
}

} // namespace lotus::v2
#endif
