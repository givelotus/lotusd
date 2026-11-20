// Copyright (c) 2026 The Lotus developers
// Parameterized resource-cost, issuance and money-limit arithmetic; not block validation.
#ifndef LOTUS_V2_MONETARY_H
#define LOTUS_V2_MONETARY_H

#include "ordinary_validation.h"

#include <boost/multiprecision/cpp_int.hpp>
#include <array>
#include <cstdint>
#include <span>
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
    uint64_t dust_limit;
    uint64_t min_fee_per_kb;
    uint64_t genesis_tail;
    Hash genesis_work;
    // Paid per swept expired coin, within the block's fee limits.
    uint64_t cleaning_crew_reward = CLEANING_CREW_BASE_REWARD_ATOMS;

    bool operator==(const MonetaryProfile &) const noexcept = default;
};

// The largest valid native amount, 2^62 atoms. It limits amounts, not
// supply.
inline constexpr uint64_t MAX_NATIVE_AMOUNT = MAX_AMOUNT;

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

inline constexpr uint64_t ABSOLUTE_TAIL_FORMULA_VERSION = 1;
// T(W) = isqrt(floor(T_g^2 * W / W_g)), with no clip (C13). Throws
// std::invalid_argument for a tail that does not fit a u64; see the TODO in
// monetary.cpp.
uint64_t AbsoluteTail(const MonetaryProfile &, const MonetaryInteger &work);

// S_n = B_n + T_n for the block after the one whose state is parent: the
// bootstrap payment from the parent's reserve plus the parent's cached tail.
// Throws std::invalid_argument for an invalid profile or parent state.
uint64_t BlockSubsidy(const MonetaryProfile &profile,
                      const MonetaryState &parent);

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
struct TransactionCosts {
    uint64_t account_linear = 0;
    uint64_t enforce_linear = 0;
};
MonetaryInteger P05EnvelopeCost(uint64_t frame_prefix_bytes, uint32_t count);

struct P05PricedTransaction {
    uint64_t serialized_bytes;
    TransactionCosts linear_costs;
};

struct P05BlockCosts {
    uint64_t frame_prefix_bytes;
    uint64_t account_cost;
    uint64_t enforce_cost;
    uint64_t enforce_own_cost;
};

// Aggregate checked transaction prices in block order, with coinbase first.
P05BlockCosts ComputeP05BlockCosts(
    std::span<const P05PricedTransaction> transactions,
    const MonetaryProfile &profile);
// The least fee an ordinary transaction may pay: the byte fee of its
// serialization, and at least the burn of its token outputs.
MonetaryInteger OrdinaryFeeFloor(uint64_t serialized_bytes,
                                 uint32_t token_outputs,
                                 const MonetaryProfile &profile);

// The pricing block's subsidy and its parent's per-block work (little-endian).
// Ordinary byte fees use a lagged index. Block burn and the wallet's
// resource-cost share use the candidate block's own index.
struct FeeIndex {
    uint64_t subsidy{};
    Hash parent_work{};
};

// Bootstrap issuance is a deterministic function of the genesis reserve and
// the number of already-connected post-genesis blocks.
uint64_t BootstrapPayment(uint64_t reserve, uint32_t boot_shift);
uint64_t BootstrapReserveAfter(uint64_t reserve, uint32_t boot_shift,
                               uint64_t block_count);

// The byte fee for candidate height h uses the state one block before
// max(1,h-maturity).
uint64_t FeeIndexAncestorHeight(uint64_t candidate_height,
                                uint64_t coinbase_maturity);
FeeIndex SubsidyFeeIndex(const MonetaryProfile &profile,
                         const MonetaryState &parent);
FeeIndex SubsidyFeeIndex(const MonetaryProfile &profile,
                         uint64_t bootstrap_reserve, const Hash &parent_work);

struct WalletFeeQuote {
    uint64_t byte_fee{};
    MonetaryInteger token_burn{};
    MonetaryInteger cu_share{};
    MonetaryInteger required_fee{};
};

// Round up the square root after flooring the radicand.
uint64_t IndexedByteFee(uint64_t serialized_bytes, const FeeIndex &byte_index,
                        const MonetaryProfile &profile);
MonetaryInteger IndexedOrdinaryFeeFloor(uint64_t serialized_bytes,
                                       uint32_t token_outputs,
                                       const FeeIndex &byte_index,
                                       const MonetaryProfile &profile);

// own_cost is the coinbase-only cost including its envelope. block_cost adds
// all ordinary transaction costs and their framing, and must fit u64.
MonetaryInteger IndexedRequiredBlockBurn(
    const MonetaryInteger &own_cost, const MonetaryInteger &block_cost,
    uint64_t ema, const FeeIndex &cu_index, const MonetaryProfile &profile);

// Relay and wallet policy. transaction_cost includes its knee surcharge.
// base_cost is the cost already selected for the block. The quote prices the
// transaction's effective cost without the per-transaction envelope.
// Fee totals remain wide so an unaffordable quote cannot wrap.
WalletFeeQuote QuoteIndexedWalletFee(
    uint64_t serialized_bytes, uint32_t token_outputs,
    uint64_t transaction_cost, uint64_t base_cost, uint64_t ema,
    const FeeIndex &byte_index, const FeeIndex &cu_index,
    const MonetaryProfile &profile);

// This adapter derives output counts and explicit burn values from the native
// transaction. effects must come from a successful CheckOrdinaryCandidate;
// this function does not repeat authorization or UTXO resolution. With
// Deferred, the caller must enforce the indexed byte floor independently.
MonetaryOrdinaryTx AccountValidatedOrdinary(
    const Transaction &tx, const OrdinaryCandidateEffects &effects,
    const TxProfile &tx_profile, const MonetaryProfile &profile,
    const uint64_t *precomputed_wire_bytes = nullptr,
    OrdinaryByteFeeCheck byte_fee_check = OrdinaryByteFeeCheck::Fixed);

// Costs and frame byte counts are supplied by an independent block verifier.
// account_block_cost drives EMA; enforce_block_cost drives the burn floor.
MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    size_t expired_swept_count = 0,
    const MonetaryInteger &expired_burned_atoms = 0);

// As above, with the indexed ordinary fee floor and split block burn. The
// verifier supplies the lagged byte fee index from the candidate's ancestry
// and the enforcement cost of a block containing only this coinbase.
// The block burn index comes from the subsidy and work committed by its parent.
MonetaryTransition AdvanceIndexedMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    const MonetaryInteger &enforce_own_cost, const FeeIndex &byte_fee_index,
    size_t expired_swept_count = 0,
    const MonetaryInteger &expired_burned_atoms = 0);

// Advance issuance and the accounting EMA from the authenticated parent.
// The caller performs any coinbase and fee validation on the real block and
// supplies the next header-history root.
MonetaryState AdvanceMonetaryRecord(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const MonetaryInteger &work, const MonetaryInteger &account_block_cost);

// The most a block's coinbase may claim: its entitlement S_n + floor(G/2)
// plus the cleaning-crew bounty, less the required underclaim.
MonetaryInteger CoinbaseClaimLimit(const MonetaryTransition &transition);

// The amount the coinbase's payouts are split from (miner, staker, treasury):
// S_n + floor(G/2) - U_required, never below zero. The cleaning-crew bounty is
// not part of it; it goes to the miner on top of the miner's share.
MonetaryInteger CoinbaseShareBasis(const MonetaryTransition &transition);

inline MonetaryTransition AdvanceMonetaryState(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    size_t expired_swept_count = 0,
    const MonetaryInteger &expired_burned_atoms = 0) {
    return AdvanceMonetary(profile, parent, work, transactions,
                           coinbase_native_outputs, coinbase_native_burn,
                           coinbase_bytes, tx_frame_prefix_bytes,
                           account_block_cost, enforce_block_cost,
                           expired_swept_count, expired_burned_atoms);
}

} // namespace lotus::v2
#endif
