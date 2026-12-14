// Copyright (c) 2026 The Lotus developers
// Parameterized P05/P06/C16 arithmetic review model; not block validation.
#ifndef LOTUS_V2_MONETARY_H
#define LOTUS_V2_MONETARY_H

#include "sparse_state.h"
#include "unit.h"
#include "vm.h"

#include <boost/multiprecision/cpp_int.hpp>
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

namespace lotus::v2 {

using MonetaryInteger = boost::multiprecision::cpp_int;

// The constants of the issuance rules. Every network has the same rules;
// the networks differ only in genesis_work.
struct MonetaryProfile {
    // k_boot: a block pays max(1, R >> k_boot) from the bootstrap reserve R.
    uint32_t boot_shift;
    // The dust limit at the launch index, in atoms (IndexedDustLimit).
    uint64_t dust_limit;
    // T_g, the tail a block pays when its parent's work equals the
    // reference work.
    uint64_t genesis_tail;
    // W_g, the work of one block at the network's genesis target.
    Hash genesis_work;
    // k_ref: the tail is paid against an average of work carried over
    // 2^k_ref blocks. Between 1 and MAX_REF_SHIFT.
    uint32_t ref_shift;
    // T_idx, the tail anchor of the subsidy index. Positive. Its value does
    // not price anything: indexed amounts are measured against
    // IndexReferenceSubsidy.
    uint64_t index_tail;
};

struct MonetaryOrdinaryTx {
    MonetaryInteger native_inputs{}; // independently resolved u128 aggregate
    MonetaryInteger native_outputs{}; // all native outputs, including IS_BURN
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
    MonetaryInteger actual_underclaim{};
    MonetaryInteger spendable_supply_delta{}; // signed mathematical amount
    MonetaryInteger burned_total{};
};

inline constexpr uint32_t MAX_REF_SHIFT = 32;

// Throws std::invalid_argument unless the profile is well formed.
void ValidateMonetaryProfile(const MonetaryProfile &);

// acc + work - (acc >> k_ref), the carried average after one block.
MonetaryInteger NextReference(const MonetaryProfile &,
                              const MonetaryInteger &acc,
                              const MonetaryInteger &work);
// The tail: isqrt(T_g^2 * work / (acc >> k_ref)) where acc already includes
// work. Never clipped; at most T_g * 2^(k_ref / 2).
uint64_t MovingTail(const MonetaryProfile &, const MonetaryInteger &work,
                    const MonetaryInteger &acc);
// Largest tail a profile can pay: isqrt(T_g^2 << k_ref).
MonetaryInteger TailCeiling(const MonetaryProfile &);
// The tail the block built on this state pays.
uint64_t StateTail(const MonetaryProfile &, const MonetaryState &);
// Initial state of a profile: the anchors and the carried average
// W_g << k_ref.
MonetaryState GenesisMonetaryState(const MonetaryProfile &,
                                   const MonetaryInteger &bootstrap_reserve);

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

// Which network's genesis work the issuance rules are anchored to. The rules
// are the same on all three. Regtest's genesis target is the trivial one,
// so its blocks can be mined at once; no public network uses it.
enum class MonetaryNetwork { Regtest, Testnet, Mainnet };

inline constexpr uint64_t LAUNCH_BOOTSTRAP_RESERVE_XPI = 42'000'000'000'000ULL;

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

// S_ref: the subsidy of a network's first block, the first bootstrap
// payment plus the genesis tail: 12,413,580.322265 XPI.
uint64_t IndexReferenceSubsidy(const MonetaryProfile &);

enum class IndexRounding { Down, Up };
// amount * factor, as one exact integer expression:
//   N      = floor(floor(amount^2 * S * R / W) / S_ref)
//   result = isqrt(N), or the least integer whose square is at least N.
// `amount` carries whatever fixed-point scale the caller wants in the
// result, and is at most 2^128. This is the only place the index is
// computed. Throws std::invalid_argument for a state the profile does not
// derive.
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

// A set of candidates that grows a few at a time, and whether
// SelectAtFeeFloor would keep every one offered so far. It would exactly
// when the one that pays the least per cost unit meets the floor at the
// set's total cost, since every other pays at least that rate: the test
// SelectAtFeeFloor makes of its whole run. Each Add and each AllKept is
// O(1) per candidate, so a set grown layer by layer is never sorted again.
class FeeFloorSet {
public:
    void Add(const FeeFloorCandidate &);
    // Throws std::invalid_argument as FeeFloorFor does.
    bool AllKept(const MonetaryProfile &, const MonetaryState &parent,
                 uint64_t block_size_limit) const;

private:
    MonetaryInteger m_total{};
    std::optional<FeeFloorCandidate> m_least;
};

// max(1, IndexedAmount(parent, FEE_FLOOR_BASE_PER_KCU, Up)), in atoms per
// 1,000 cost units.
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
// std::invalid_argument for a zero size limit or a state the profile does
// not derive.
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
// Rounded up, never zero. 10,000 atoms at launch.
uint64_t IndexedDustLimit(const MonetaryProfile &, const MonetaryState &parent);

// Consensus. Rent: what one coin pays for each block of lifespan beyond the
// network's minimum, for coins created in the block built on `parent`, as a
// RentRate (atoms times 2^INDEXED_RENT_SHIFT):
//   max(1, IndexedAmount(parent, rent_atoms_per_block << 32, Up)).
// Rounded up. 1 atom per block (2^32) at launch; rent_atoms_per_block is
// the network's lifespan parameter. A coin lives min_blocks + IndexedRentLifetime(fee share,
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

// One issuance step, checked. A block owes no burn beyond half of its fees:
// no charge on the coinbase, the header or the framing. Each transaction's
// fee beyond its token burn is at least the fee floor at the block's cost
// (the sum of the transactions' `cost`) and block_size_limit, the block's
// size limit in bytes, and the coinbase is at most MAX_COINBASE_BYTES. A
// block with no transaction but its coinbase owes nothing. The limit has no
// usable default: a block with transactions is refused ("zero block size
// limit") unless it is given.
MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t block_size_limit = 0);

// The state a block leaves for its child. It depends only on the parent state
// and the block's work, so a node can commit it before the coinbase is final.
// It checks no fee and no claim; AdvanceMonetary does.
MonetaryState NextMonetaryState(const MonetaryProfile &profile,
                                const MonetaryState &parent,
                                const MonetaryInteger &work);
// What a block's coinbase is entitled to: the subsidy plus the half of the
// fees that does not burn, the fees counted after each transaction's token
// burn is taken out of them. Nothing else enters it. This is the one
// definition: the block rule (AdvanceMonetary), a template's claim and the
// coinbase split all start from it. Throws when the fees are below the token
// burn, which no valid block's are.
MonetaryInteger CoinbaseEntitlement(uint64_t subsidy,
                                    const MonetaryInteger &fees,
                                    const MonetaryInteger &token_burn);
// What a coinbase of coinbase_bytes may pay over these transactions.
// Throws as AdvanceMonetary does.
struct CoinbaseAllowance {
    uint64_t subsidy{};          // S = B + T
    MonetaryInteger max_claim{}; // S + floor(G / 2)
};
CoinbaseAllowance CoinbaseAllowanceFor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    uint64_t coinbase_bytes, uint64_t block_size_limit = 0);

} // namespace lotus::v2
#endif
