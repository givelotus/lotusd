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
    // it is set, the fee a node asks before it relays a transaction follows
    // the subsidy paid per unit of work, and a block owes no byte charge and
    // no burn floor: its coinbase claims the subsidy plus half of the fees.
    // 0 leaves the profile on the fixed floors (the development profile).
    // Its value does not price anything: indexed amounts are measured
    // against IndexReferenceSubsidy.
    uint64_t index_tail{0};
};

struct MonetaryOrdinaryTx {
    MonetaryInteger native_inputs{}; // independently resolved u128 aggregate
    MonetaryInteger native_outputs{}; // all native outputs, including IS_BURN
    uint64_t serialized_bytes{};
    uint16_t token_outputs{}; // includes IS_BURN token outputs
    MonetaryInteger explicit_native_burn{}; // independently checked subset of outputs
    // The transaction's cost L(tx) in cost units: 2 for each byte plus its
    // static script charge. What the fee floor is charged on.
    uint64_t cost{};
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
    MonetaryInteger burned_total{};
};

// What a coinbase of a given size may pay in a block.
struct CoinbaseAllowance {
    uint64_t subsidy{};                    // S = B + T
    MonetaryInteger entitlement{};         // S + floor(G / 2)
    MonetaryInteger required_underclaim{}; // 0; development: max(K, R - BurnedFees)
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

// There is one dust limit: profile.dust_limit moved by the chain's index
// (IndexedDustLimit below), read from the state of a block's parent. Two
// rules use it.
// C14c: a spendable native output of a block holds at least that block's
// dust limit.
// C14a: a transaction burns TokenOutputBurn for the token outputs it creates,
// twice that block's dust limit for each.
inline MonetaryInteger TokenOutputBurn(uint64_t dust_limit,
                                       const MonetaryInteger &token_outputs) {
    return MonetaryInteger(2) * dust_limit * token_outputs;
}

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


// The two inputs of the subsidy index of one block: the subsidy the block
// pays and its parent's work. Every use is an exact integer expression.
struct FeeIndex {
    uint64_t subsidy{};     // the block's S = B + T
    MonetaryInteger work{}; // its parent's per-block work, positive u256
};

constexpr bool UsesSubsidyIndex(const MonetaryProfile &profile) noexcept {
    return profile.index_tail != 0;
}

// B = max(1, R >> k_boot) while the reserve lasts, then 0.
uint64_t BootstrapPayment(const MonetaryProfile &, MonetaryReserve reserve);
// Index of the block built on parent: the subsidy it pays and parent's work.
// Throws when parent's cached tail is not the one the profile derives.
FeeIndex SubsidyIndex(const MonetaryProfile &, const MonetaryState &parent);

// The index. Three amounts follow it: the relay fee rate, the rent a coin
// pays for each block it stays in the set, and the dust limit. Each is a
// constant, set at launch, times one factor read from the parent block's
// committed monetary state:
//
//   factor = sqrt( (S / S_ref) * (R / W) )
//
// S is the subsidy the next block pays and W the parent's own work
// (SubsidyIndex). R is the reference work, the average of per-block work
// carried over 2^k_ref blocks (ref_work_acc >> k_ref): the same reference
// the tail subsidy is paid against, T = T_g * sqrt(W / R). S_ref is
// IndexReferenceSubsidy. S / W is XPI issued per unit of work. The chain
// cannot know the energy of a unit of work, so it measures against its own
// recent past: S_ref / R is what the same ratio would be at the launch
// subsidy and the average work. At genesis S = S_ref and R = W, so the
// factor is 1 and every indexed amount is its launch constant.
//
// Because R follows W, a lasting change in work per block moves the factor
// only until the average catches up, about 2^k_ref blocks. Hardware that
// does a hundred times the work for the same energy does not make every
// indexed amount ten times cheaper for good.
//
// Every input is the profile or the parent's state, so every node computes
// the same integers: rent and the dust limit can be consensus rules.

// S_ref: the subsidy of a launch network's first block, the first bootstrap
// payment plus the genesis tail. 12,413,580.322265 XPI on the launch
// profiles. Throws for a profile without a subsidy index.
uint64_t IndexReferenceSubsidy(const MonetaryProfile &);

enum class IndexRounding { Down, Up };
// amount * factor, as one exact integer expression:
//   N      = floor(floor(amount^2 * S * R / W) / S_ref)
//   result = isqrt(N), or the least integer whose square is at least N.
// `amount` carries whatever fixed-point scale the caller wants in the
// result, and is at most 2^128. This is the only place the index is
// computed. Throws std::invalid_argument for a profile without a subsidy
// index or a moving reference, or a state the profile does not derive.
MonetaryInteger IndexedAmount(const MonetaryProfile &,
                              const MonetaryState &parent,
                              const MonetaryInteger &amount, IndexRounding);

// Consensus. The fee floor: what each transaction of a block must pay for
// its cost, beyond its token burn. The floor is a rate per cost unit that
// every transaction of the block meets, and it rises with how full the
// block is:
//
//   K        = 2 * block_size_limit        capacity, in cost units
//   C        = the block's cost: the sum of L(tx) over its transactions
//              other than the coinbase. The header, the coinbase and the
//              framing are not counted.
//   f        = C / K                       how full the block is
//   rate(f)  = base + (2 * S / K) * f^9    atoms per cost unit
//
// S is the subsidy the block pays (SubsidyIndex of the parent's state) and
// base is FeeFloorBaseRate of the parent's state, 3.7 atoms per cost unit
// at launch. Summed over a block the floor is base * C + 2 * S * f^10: a
// quiet block pays the base rate, and a block at capacity owes two
// subsidies on top, half of which burns with every other fee.
//
// No fraction is ever rounded. With base_kcu the base rate in atoms per
// 1,000 cost units, the rate is the exact ratio M / D of two integers,
//
//   M = base_kcu * K^10 + 2000 * S * C^9
//   D = 1000 * K^10
//
// and a transaction of cost c owes ceil(c * M / D) atoms: it meets the
// floor exactly when fee * D >= c * M. M does not decrease as C grows and D
// does not depend on C, so adding a transaction to a block never lowers
// what any transaction in it owes, and removing one never raises it. C may
// exceed K when scripts are costly (the script budget is a second K), and
// the same expression holds there.
//
// This is the one definition. Block validation, the block assembler and
// the relay fee all take the floor from FeeFloorFor.
inline constexpr unsigned FEE_FLOOR_EXPONENT = 10;
// The base rate of the floor at the launch index, in atoms per 1,000 cost
// units: 0.0037 XPI. It follows the index like the dust limit and rent.
inline constexpr uint64_t FEE_FLOOR_BASE_PER_KCU = 37 * ATOMS_PER_XPI / 10'000;
static_assert(FEE_FLOOR_BASE_PER_KCU == 3700);
// What a node asks before it relays, as a multiple of the floor.
inline constexpr uint64_t RELAY_FLOOR_MULTIPLE = 4;
// Consensus. The largest coinbase transaction, in serialized bytes. A
// coinbase pays no fee and its bytes are not part of the block's cost, so
// without a limit a miner could fill a block with one for nothing. The
// network code reads the same number for the coinbase a sealed header
// carries.
inline constexpr uint64_t MAX_COINBASE_BYTES = 10'000;

// A transaction offered for a block: its cost L(tx) and its fee beyond its
// token burn, in atoms.
struct FeeFloorCandidate {
    uint64_t cost{};
    uint64_t fee{};
};
// Which candidates a block built on `parent` can hold together. Adding a
// transaction raises the floor for every transaction already chosen, so the
// choice is made on the whole set: the candidates are taken in descending
// order of fee per cost unit (ties in the order given), and the longest run
// from the top in which every member meets the floor at the run's total
// cost is kept. One flag for each candidate, in the order given. Every
// subset of the kept set also meets its own floor, which is lower, so a
// caller may drop kept members for other reasons.
std::vector<bool> SelectAtFeeFloor(
    const MonetaryProfile &, const MonetaryState &parent,
    uint64_t block_size_limit, const std::vector<FeeFloorCandidate> &);

// The block transitions of this library, which run without a node, keep no
// window of block sizes: they take the fee floor at the least size limit a
// node's block size rule gives, 32,000,000 bytes.
inline constexpr uint64_t STANDALONE_BLOCK_SIZE_LIMIT = 32'000'000;

// max(1, IndexedAmount(parent, FEE_FLOOR_BASE_PER_KCU, Up)), in atoms per
// 1,000 cost units. A profile without a moving reference to measure the
// index against has the constant.
uint64_t FeeFloorBaseRate(const MonetaryProfile &, const MonetaryState &parent);

struct FeeFloor {
    MonetaryInteger numerator{};   // M
    MonetaryInteger denominator{}; // D, positive
    // ceil(1000 * M / D): the rate in atoms per 1,000 cost units, rounded
    // up. A fee of ceil(cost * rate_per_kcu / 1000) meets the floor.
    MonetaryInteger rate_per_kcu{};
    // ceil(cost * M / D): the least fee, beyond its token burn, of a
    // transaction of this cost.
    MonetaryInteger Fee(uint64_t cost) const;
    // Whether `fee`, a transaction's fee beyond its token burn, is at least
    // Fee(cost): fee * D >= cost * M.
    bool Meets(uint64_t cost, const MonetaryInteger &fee) const;
};

// The floor of the block built on `parent` whose size limit is
// block_size_limit bytes and whose cost is block_cost. Throws
// std::invalid_argument for a profile without a subsidy index, a zero size
// limit or a state the profile does not derive.
FeeFloor FeeFloorFor(const MonetaryProfile &, const MonetaryState &parent,
                     uint64_t block_size_limit,
                     const MonetaryInteger &block_cost);

// Relay and wallet fee policy of P05: what a node asks before it accepts or
// relays a transaction, and publishes. It is the fee floor, asked early and
// with a margin. Both rates are in atoms per 1,000 cost units, for a
// transaction entering the block built on `tip`, with M / D the floor
// FeeFloorFor(tip, block_size_limit, recent_block_cost):
//   rate_per_kcu  = max(1, floor(RELAY_FLOOR_MULTIPLE * 1000 * M / D))
//   floor_per_kcu = ceil(1000 * M / D)
// block_size_limit is the size limit of that block and recent_block_cost is
// the node's measure of how full recent blocks were, as a block cost (the
// node uses twice the mean declared size of the last 8 blocks). The rate is
// what a transaction is asked for its cost; the floor rate is the least it
// pays whatever discount it earns, and is rounded up so that a fee at it
// meets the floor of a block as full as recent ones. On a quiet chain at
// the launch index the rate is 14,800, which asks 12,284 atoms (about
// 0.0123 XPI) of the standard 287-byte payment of 830 cost units.
struct RelayRates {
    uint64_t rate_per_kcu{};
    uint64_t floor_per_kcu{};
};
RelayRates IndexedRelayRates(const MonetaryProfile &, const MonetaryState &tip,
                             uint64_t block_size_limit,
                             const MonetaryInteger &recent_block_cost);

// Consensus. The dust limit of the block built on `parent`, in atoms: the
// least a spendable native output of that block may hold, and half of what
// a transaction in it burns for each token output.
//   max(1, IndexedAmount(parent, profile.dust_limit, Up)).
// Rounded up, never zero. 10,000 atoms at launch. A profile without a
// subsidy index, or without a moving reference to measure the index
// against, has nothing to follow: its limit is profile.dust_limit.
uint64_t IndexedDustLimit(const MonetaryProfile &, const MonetaryState &parent);

// Consensus. Rent: what one coin pays for each block of lifespan beyond the
// network's minimum, for coins created in the block built on `parent`, as a
// RentRate (atoms times 2^INDEXED_RENT_SHIFT):
//   max(1, IndexedAmount(parent, rent_atoms_per_block << 32, Up)).
// Rounded up. 1 atom per block (2^32) at launch; rent_atoms_per_block is
// the network's lifespan parameter. A profile without a subsidy index pays
// that flat rate. A coin lives min_blocks + IndexedRentLifetime(fee share,
// rate) blocks, at most max_blocks (ComputeCoinTerms), and its expiry is
// fixed when it is created. This is the one call every builder of a coin
// record makes for the rate.
RentRate IndexedRentPerBlock(const MonetaryProfile &,
                             const MonetaryState &parent);
// The same, for the active network's profile.
RentRate IndexedRentPerBlock(const MonetaryState &parent);

// The least a transaction of cost C_tx owes for its cost before a node
// relays it, whatever discount it earns:
//   ceil(C_tx * floor_per_kcu / 1000).
MonetaryInteger IndexedFloorFee(uint64_t transaction_cost,
                                uint64_t floor_per_kcu);

// The fee a transaction of cost C_tx owes at those rates:
//   token_burn + max(IndexedFloorFee(C_tx, floor_per_kcu),
//                    ceil(C_tx * rate / 1000) - dust_limit * coins_removed).
// token_burn is TokenOutputBurn for the block the transaction is to enter.
// coins_removed is how many more coins the transaction spends than it
// creates, zero if it creates as many or more: inputs that spend a coin (a
// coinbase input and a mint input spend none) less outputs that become coins
// (a burn output does not). Each coin removed from the set takes dust_limit
// off what the transaction owes for its cost, down to the floor and no
// further. The token burn is not discounted.
MonetaryInteger IndexedRelayFee(uint64_t transaction_cost,
                                uint64_t rate_per_kcu, uint64_t floor_per_kcu,
                                const MonetaryInteger &token_burn,
                                uint64_t coins_removed, uint64_t dust_limit);

// Throws std::invalid_argument for an invalid profile, state, range or rule.
// Genesis records the initial state without running an issuance step.
MonetaryState InitializeMonetaryGenesis(const MonetaryProfile &profile,
                                         const MonetaryState &initial,
                                         uint64_t coinbase_native_value);

// A block's cost: the envelope cost plus the cost L(tx) of each transaction.
// A transaction's cost is L(tx) and nothing more: there is no surcharge that
// grows with its size.
MonetaryInteger BlockEffectiveCost(
    const MonetaryInteger &envelope_cost,
    const std::vector<uint64_t> &transaction_linear_costs,
    const MonetaryProfile &profile);
MonetaryInteger RequiredBlockBurn(const MonetaryInteger &block_cost,
                                  uint64_t ema, const MonetaryProfile &profile);

// This adapter derives output counts and explicit burn values from the native
// transaction. effects must come from a successful CheckOrdinaryCandidate;
// this function does not repeat authorization or UTXO resolution. On a
// profile that uses the subsidy index the only fee floor of a transaction in
// a block is its token burn; the byte fee is relay policy there.
MonetaryOrdinaryTx AccountValidatedOrdinary(
    const Transaction &tx, const OrdinaryCandidateEffects &effects,
    const TxProfile &tx_profile, const MonetaryProfile &profile,
    const uint64_t *precomputed_wire_bytes = nullptr);

// Costs and frame byte counts are supplied by an independent block verifier.
// account_block_cost drives EMA. On a profile that uses the subsidy index (the
// launch profiles) a block owes no burn beyond half of its fees and its
// transactions owe no byte fee: required_underclaim is zero and
// enforce_block_cost is only range-checked. There, each transaction's fee
// beyond its token burn is at least the fee floor at the block's cost (the
// sum of the transactions' `cost`) and block_size_limit, the block's size
// limit in bytes, and the coinbase is at most MAX_COINBASE_BYTES. A block
// with no transaction but its coinbase owes nothing. The fixed-floor
// development profile keeps its original byte charge and burn floor on
// enforce_block_cost and reads neither `cost` nor block_size_limit. The
// limit has no usable default: a block with transactions on an indexed
// profile is refused ("zero block size limit") unless it is given.
MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost, uint64_t block_size_limit = 0);

// The state a block leaves for its child. It depends only on the parent state,
// the block's work and its accounting cost, so a node can commit it before the
// coinbase is final. It checks no fee and no claim; AdvanceMonetary does.
MonetaryState NextMonetaryState(const MonetaryProfile &profile,
                                const MonetaryState &parent,
                                const MonetaryInteger &work,
                                const MonetaryInteger &account_block_cost);
// What a block's coinbase is entitled to: the subsidy plus the half of the
// fees that does not burn, the fees counted after each transaction's token
// burn is taken out of them. Nothing else enters it. This is the one
// definition: the block rule (AdvanceMonetary), a template's claim and the
// coinbase split all start from it. Throws when the fees are below the token
// burn, which no valid block's are.
MonetaryInteger CoinbaseEntitlement(uint64_t subsidy,
                                    const MonetaryInteger &fees,
                                    const MonetaryInteger &token_burn);
// The most a coinbase of coinbase_bytes may pay over these transactions.
// Throws as AdvanceMonetary does. On the development profile that includes a
// required burn above the entitlement; on a launch profile nothing is
// required and the claim is the subsidy plus the unburned half of the fees.
CoinbaseAllowance CoinbaseAllowanceFor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    uint64_t coinbase_bytes, uint64_t tx_frame_prefix_bytes,
    const MonetaryInteger &enforce_block_cost, uint64_t block_size_limit = 0);
inline MonetaryTransition AdvanceMonetaryState(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    uint64_t block_size_limit = 0) {
    return AdvanceMonetary(profile, parent, work, transactions,
                           coinbase_native_outputs, coinbase_native_burn,
                           coinbase_bytes, tx_frame_prefix_bytes,
                           account_block_cost, enforce_block_cost,
                           block_size_limit);
}

} // namespace lotus::v2
#endif
