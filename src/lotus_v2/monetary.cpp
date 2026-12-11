// Copyright (c) 2026 The Lotus developers
#include "monetary.h"

#include <boost/multiprecision/integer.hpp>
#include <algorithm>
#include <atomic>
#include <cassert>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>

namespace lotus::v2 {
namespace {
using Int = MonetaryInteger;
const Int U64 = (Int(1) << 64) - 1;
const Int U128 = (Int(1) << 128) - 1;
const Int U256 = (Int(1) << 256) - 1;
const Int U384 = (Int(1) << 384) - 1;

void Require(bool valid, const char *message) {
    if (!valid) throw std::invalid_argument(message);
}
void Range(const Int &value, const Int &maximum, const char *name) {
    Require(value >= 0 && value <= maximum, name);
}
uint64_t AsU64(const Int &value, const char *name) {
    Range(value, U64, name);
    return value.convert_to<uint64_t>();
}
Int WorkInteger(const Hash &work);
const Int U288 = (Int(1) << 288) - 1;
void ValidateProfile(const MonetaryProfile &p) {
    const Int genesis_work = WorkInteger(p.genesis_work);
    Require(genesis_work != 0, "zero genesis work anchor");
    Require(p.min_fee_per_kb == 1000, "P05 byte fee rate");
    if (p.ref_shift == 0) {
        Require(p.genesis_tail >= p.tail_min && p.genesis_tail <= p.tail_max, "genesis tail anchor bounds");
        Require(p.tail_min > 0 && p.tail_min <= p.tail_max, "tail bounds");
        return;
    }
    Require(p.ref_shift <= MAX_REF_SHIFT, "reference shift range");
    Require(p.tail_min == 0 && p.tail_max == 0, "moving-reference tail has no bounds");
    Require(p.genesis_tail > 0, "zero genesis tail anchor");
    // W_g < 2^128 keeps the P05 subsidy-index radicands inside u384.
    Require(genesis_work <= U128, "genesis work anchor width");
    Require(p.ema_min > 0, "zero minimum EMA");
}
Int WorkInteger(const Hash &work) {
    Int value = 0;
    for (size_t i = work.size(); i > 0; --i) {
        value <<= 8;
        value += work[i - 1];
    }
    return value;
}
Hash WorkBytes(const Int &work) {
    Range(work, U256, "work width");
    Hash bytes{};
    Int value = work;
    for (auto &byte : bytes) {
        byte = static_cast<uint8_t>((value & 255).convert_to<unsigned>());
        value >>= 8;
    }
    return bytes;
}
Int Isqrt(const Int &n);
void ValidateState(const MonetaryProfile &p, const MonetaryState &s) {
    Require(WorkInteger(s.prev_work) != 0, "zero previous work");
    Require(s.HasMovingReference() == (p.ref_shift != 0),
            "monetary record layout does not match the tail formula");
    Require(p.ref_shift != 0 || s.bootstrap_reserve <= UINT64_MAX,
            "fixed-reference reserve width");
}
Int ReserveInteger(MonetaryReserve reserve) {
    return (Int(static_cast<uint64_t>(reserve >> 64)) << 64) +
           static_cast<uint64_t>(reserve);
}
MonetaryReserve ReserveValue(const Int &reserve) {
    Range(reserve, U128, "bootstrap reserve width");
    return (MonetaryReserve((reserve >> 64).convert_to<uint64_t>()) << 64) |
           (reserve & U64).convert_to<uint64_t>();
}
ReferenceWork ReferenceBytes(const Int &acc) {
    Range(acc, U288, "reference work width");
    ReferenceWork bytes{};
    Int value = acc;
    for (auto &byte : bytes) {
        byte = static_cast<uint8_t>((value & 255).convert_to<unsigned>());
        value >>= 8;
    }
    return bytes;
}
uint64_t ShiftU64(uint64_t value, uint32_t shift) {
    return shift >= 64 ? 0 : value >> shift;
}
void ValidateIndex(const FeeIndex &index) {
    Range(index.work, U256, "index work width");
    Require(index.work != 0, "zero index work");
}
Int CeilIsqrt(const Int &radicand);
Int CeilDiv(const Int &a, const Int &b) { return (a + b - 1) / b; }
uint64_t ByteFee(uint64_t bytes, const MonetaryProfile &p) {
    return AsU64((Int(bytes) * p.min_fee_per_kb + 999) / 1000,
                 "byte fee width");
}
Int Sum(const std::vector<Int> &values, const Int &maximum,
        const char *message) {
    Int sum = 0;
    for (const auto &value : values) {
        Range(value, maximum, message);
        sum += value;
        Range(sum, maximum, message);
    }
    return sum;
}
Int Isqrt(const Int &n) {
    if (n == 0) return 0;
    Int x = Int(1) << ((boost::multiprecision::msb(n) + 2) / 2);
    while (true) {
        Int next = (x + n / x) >> 1;
        if (next >= x) return x;
        x = std::move(next);
    }
}

// Regtest and the unit tests: tail formula version 1 with toy anchors.
constexpr MonetaryProfile kDevelopmentMonetaryProfile{
    2, 2, 4, 32, 60, 2, 2000, 3, 1000, 200, Hash{2}};

constexpr Hash WorkAnchor(uint64_t work) {
    Hash bytes{};
    for (size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<uint8_t>(work >> (8 * i));
    }
    return bytes;
}

// Issuance constants accepted on 2026-12-05 (P06, tail formula version 2):
// k_boot 22, T_g 2,400,000 XPI, k_ref 19, subsidy-index anchor 7,000 XPI,
// with 1 XPI = 10^6 atoms. The resource fields are the P05 values. W_g is the
// per-block work of each network's genesis target.
constexpr MonetaryProfile LaunchMonetaryProfile(uint64_t genesis_work) {
    MonetaryProfile profile{};
    profile.boot_shift = 22;
    profile.ema_shift = 10;
    profile.ema_min = LAUNCH_INITIAL_EMA_COST;
    profile.linear_shift = 32;
    profile.quad_shift = 32;
    profile.dust_limit = ATOMS_PER_XPI / 100; // 0.01 XPI
    profile.min_fee_per_kb = 1000;
    profile.genesis_tail = 2'400'000ULL * ATOMS_PER_XPI;
    profile.genesis_work = WorkAnchor(genesis_work);
    profile.ref_shift = 19;
    profile.index_tail = 7'000ULL * ATOMS_PER_XPI;
    return profile;
}

// Each network's W_g is the work of its genesis target. The chain parameters
// refuse to build a network whose genesis nBits has any other work.
// Mainnet: the genesis target 0x1a280830.
constexpr MonetaryProfile kMainnetMonetaryProfile =
    LaunchMonetaryProfile(1'800'000'641'450'944ULL);
// Testnet: the same rules at its own genesis target, 0x1d050000,
// which three processor cores meet about every two minutes.
constexpr MonetaryProfile kTestnetMonetaryProfile =
    LaunchMonetaryProfile(858'993'459ULL);

// Tests only: the same rules at regtest's genesis target, 0x207fffff.
constexpr MonetaryProfile kRegtestLaunchMonetaryProfile =
    LaunchMonetaryProfile(2);

std::atomic<MonetaryNetwork> g_active_monetary_network{
    MonetaryNetwork::Development};
thread_local const MonetaryNetwork *g_scoped_monetary_network{nullptr};
Int CeilIsqrt(const Int &radicand) {
    const Int root = Isqrt(radicand);
    return root * root < radicand ? Int(root + 1) : root;
}
} // namespace

uint64_t BootstrapPayment(const MonetaryProfile &p, MonetaryReserve reserve) {
    if (reserve == 0) return 0;
    const MonetaryReserve shifted = p.boot_shift >= 128 ? 0 : reserve >> p.boot_shift;
    Require(shifted <= UINT64_MAX, "bootstrap payment width");
    return std::max<uint64_t>(1, static_cast<uint64_t>(shifted));
}

FeeIndex SubsidyIndex(const MonetaryProfile &profile,
                      const MonetaryState &parent) {
    const uint64_t tail = StateTail(profile, parent);
    Require(parent.tail_subsidy == tail, "parent cached tail mismatch");
    return {AsU64(Int(BootstrapPayment(profile, parent.bootstrap_reserve)) + tail,
                  "subsidy width"),
            WorkInteger(parent.prev_work)};
}

uint64_t IndexReferenceSubsidy(const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Require(UsesSubsidyIndex(profile), "profile has no subsidy index");
    // What block 1 pays: the first bootstrap payment plus the genesis tail.
    const MonetaryReserve reserve =
        MonetaryReserve(LAUNCH_BOOTSTRAP_RESERVE_XPI) * ATOMS_PER_XPI;
    return AsU64(Int(BootstrapPayment(profile, reserve)) + profile.genesis_tail,
                 "reference subsidy width");
}

MonetaryInteger IndexedAmount(const MonetaryProfile &profile,
                              const MonetaryState &parent,
                              const MonetaryInteger &amount,
                              IndexRounding rounding) {
    ValidateProfile(profile);
    Require(UsesSubsidyIndex(profile), "profile has no subsidy index");
    Require(profile.ref_shift != 0, "the index needs a moving reference");
    Range(amount, U128, "indexed amount width");
    const FeeIndex index = SubsidyIndex(profile, parent);
    ValidateIndex(index);
    const Int reference =
        ReferenceWorkInteger(parent.ref_work_acc) >> profile.ref_shift;
    Require(reference != 0, "zero reference work");
    const Int radicand = amount * amount * index.subsidy * reference /
                         index.work / IndexReferenceSubsidy(profile);
    return rounding == IndexRounding::Up ? CeilIsqrt(radicand)
                                         : Isqrt(radicand);
}

RelayRates IndexedRelayRates(const MonetaryProfile &profile,
                             const MonetaryState &tip,
                             uint64_t block_size_limit,
                             const MonetaryInteger &recent_block_cost) {
    const FeeFloor floor =
        FeeFloorFor(profile, tip, block_size_limit, recent_block_cost);
    const Int rate = Int(RELAY_FLOOR_MULTIPLE) * 1000 * floor.numerator /
                     floor.denominator;
    return {std::max<uint64_t>(1, AsU64(rate, "indexed fee rate width")),
            AsU64(floor.rate_per_kcu, "relay floor rate width")};
}

uint64_t FeeFloorBaseRate(const MonetaryProfile &profile,
                          const MonetaryState &parent) {
    Require(UsesSubsidyIndex(profile), "profile has no subsidy index");
    if (profile.ref_shift == 0) {
        return FEE_FLOOR_BASE_PER_KCU;
    }
    return std::max<uint64_t>(
        1, AsU64(IndexedAmount(profile, parent, FEE_FLOOR_BASE_PER_KCU,
                               IndexRounding::Up),
                 "fee floor base rate width"));
}

MonetaryInteger FeeFloor::Fee(uint64_t cost) const {
    return CeilDiv(Int(cost) * numerator, denominator);
}

bool FeeFloor::Meets(uint64_t cost, const MonetaryInteger &fee) const {
    // The rounded-up rate decides most transactions in narrow integers: a
    // fee that covers it covers the exact floor.
    if (fee * 1000 >= Int(cost) * rate_per_kcu) {
        return true;
    }
    return fee * denominator >= Int(cost) * numerator;
}

FeeFloor FeeFloorFor(const MonetaryProfile &profile,
                     const MonetaryState &parent, uint64_t block_size_limit,
                     const MonetaryInteger &block_cost) {
    Require(block_size_limit != 0, "zero block size limit");
    Range(block_cost, U128, "block cost width");
    const uint64_t base = FeeFloorBaseRate(profile, parent);
    const uint64_t subsidy = SubsidyIndex(profile, parent).subsidy;
    const Int capacity = Int(2) * block_size_limit;
    Int capacity_power = 1, cost_power = 1;
    for (unsigned i = 0; i < FEE_FLOOR_EXPONENT; ++i) {
        capacity_power *= capacity;
    }
    for (unsigned i = 0; i + 1 < FEE_FLOOR_EXPONENT; ++i) {
        cost_power *= block_cost;
    }
    FeeFloor floor;
    floor.numerator =
        Int(base) * capacity_power + Int(2000) * subsidy * cost_power;
    floor.denominator = Int(1000) * capacity_power;
    floor.rate_per_kcu = CeilDiv(Int(1000) * floor.numerator, floor.denominator);
    return floor;
}

std::vector<bool> SelectAtFeeFloor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    uint64_t block_size_limit,
    const std::vector<FeeFloorCandidate> &candidates) {
    std::vector<size_t> order(candidates.size());
    for (size_t i = 0; i < order.size(); ++i) {
        order[i] = i;
    }
    // Descending fee per cost unit, compared exactly: fee_a / cost_a >
    // fee_b / cost_b when fee_a * cost_b > fee_b * cost_a.
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        using Wide = unsigned __int128;
        return Wide(candidates[a].fee) * candidates[b].cost >
               Wide(candidates[b].fee) * candidates[a].cost;
    });
    // Total cost of the first k in that order.
    std::vector<Int> total(order.size() + 1);
    for (size_t k = 0; k < order.size(); ++k) {
        total[k + 1] = total[k] + candidates[order[k]].cost;
    }
    // The first k can form a block when the k-th, which pays the least per
    // cost unit, meets the floor at their total cost; the others pay a rate
    // at least as high. That holds up to some k and for no larger one,
    // because the floor only rises with the total and the k-th rate only
    // falls: find it by bisection.
    const auto fits = [&](size_t k) {
        if (k == 0) {
            return true;
        }
        const FeeFloorCandidate &last = candidates[order[k - 1]];
        return FeeFloorFor(profile, parent, block_size_limit, total[k])
            .Meets(last.cost, last.fee);
    };
    size_t low = 0, high = order.size();
    while (low < high) {
        const size_t middle = low + (high - low + 1) / 2;
        if (fits(middle)) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    std::vector<bool> kept(candidates.size(), false);
    for (size_t k = 0; k < low; ++k) {
        kept[order[k]] = true;
    }
    return kept;
}

uint64_t IndexedDustLimit(const MonetaryProfile &profile,
                          const MonetaryState &parent) {
    // A profile with no index, or with no moving reference to measure the
    // index against, has the one constant.
    if (!UsesSubsidyIndex(profile) || profile.ref_shift == 0) {
        return profile.dust_limit;
    }
    return std::max<uint64_t>(
        1, AsU64(IndexedAmount(profile, parent, profile.dust_limit,
                               IndexRounding::Up),
                 "indexed dust limit width"));
}

RentRate IndexedRentPerBlock(const MonetaryProfile &profile,
                             const MonetaryState &parent) {
    const RentRate flat = FlatRentRate(UtxoLifespan());
    if (!UsesSubsidyIndex(profile)) {
        return flat;
    }
    const Int rent = std::max<Int>(
        1, IndexedAmount(profile, parent, Int(flat.per_block),
                         IndexRounding::Up));
    return {rent > U128 ? ~static_cast<unsigned __int128>(0)
                        : rent.convert_to<unsigned __int128>()};
}

RentRate IndexedRentPerBlock(const MonetaryState &parent) {
    return IndexedRentPerBlock(MonetaryProfileFor(GetActiveMonetaryNetwork()),
                               parent);
}

MonetaryInteger IndexedFloorFee(uint64_t transaction_cost,
                                uint64_t floor_per_kcu) {
    Require(floor_per_kcu != 0, "zero relay floor rate");
    return CeilDiv(Int(transaction_cost) * floor_per_kcu, 1000);
}

MonetaryInteger IndexedRelayFee(uint64_t transaction_cost,
                                uint64_t rate_per_kcu, uint64_t floor_per_kcu,
                                const MonetaryInteger &token_burn,
                                uint64_t coins_removed, uint64_t dust_limit) {
    Require(rate_per_kcu != 0, "zero indexed fee rate");
    const Int floor = IndexedFloorFee(transaction_cost, floor_per_kcu);
    const Int cost_fee = CeilDiv(Int(transaction_cost) * rate_per_kcu, 1000);
    const Int discount = Int(dust_limit) * coins_removed;
    return token_burn +
           (cost_fee > discount ? std::max(floor, Int(cost_fee - discount))
                                : floor);
}

const MonetaryProfile &MonetaryProfileFor(MonetaryNetwork network) noexcept {
    switch (network) {
        case MonetaryNetwork::Mainnet:
            return kMainnetMonetaryProfile;
        case MonetaryNetwork::Testnet:
            return kTestnetMonetaryProfile;
        case MonetaryNetwork::RegtestLaunch:
            return kRegtestLaunchMonetaryProfile;
        case MonetaryNetwork::Development:
            break;
    }
    return kDevelopmentMonetaryProfile;
}

MonetaryState InitialMonetaryStateFor(MonetaryNetwork network) {
    if (network == MonetaryNetwork::Development) {
        return GenesisMonetaryState(kDevelopmentMonetaryProfile, 9, 4);
    }
    // R_0 = 42,000,000,000,000 XPI: above 2^64 atoms, hence the u128 field.
    const MonetaryInteger reserve =
        MonetaryInteger(LAUNCH_BOOTSTRAP_RESERVE_XPI) * ATOMS_PER_XPI;
    return GenesisMonetaryState(MonetaryProfileFor(network), reserve,
                                LAUNCH_INITIAL_EMA_COST);
}

MonetaryNetwork GetActiveMonetaryNetwork() noexcept {
    return g_scoped_monetary_network ? *g_scoped_monetary_network
                                     : g_active_monetary_network.load();
}

void SetActiveMonetaryNetwork(MonetaryNetwork network) noexcept {
    g_active_monetary_network.store(network);
}

ScopedMonetaryNetwork::ScopedMonetaryNetwork(MonetaryNetwork network) noexcept
    : m_network(network), m_previous(g_scoped_monetary_network) {
    g_scoped_monetary_network = &m_network;
}

ScopedMonetaryNetwork::~ScopedMonetaryNetwork() noexcept {
    assert(g_scoped_monetary_network == &m_network);
    g_scoped_monetary_network = m_previous;
}

void ValidateMonetaryProfile(const MonetaryProfile &profile) {
    ValidateProfile(profile);
}

MonetaryInteger ReferenceWorkInteger(const ReferenceWork &acc) {
    Int value = 0;
    for (size_t i = acc.size(); i > 0; --i) {
        value <<= 8;
        value += acc[i - 1];
    }
    return value;
}

uint64_t AbsoluteTail(const MonetaryProfile &profile, const MonetaryInteger &work) {
    ValidateProfile(profile);
    Require(profile.ref_shift == 0, "fixed-reference tail under a moving-reference profile");
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Int numerator = Int(profile.genesis_tail) * profile.genesis_tail * work;
    Range(numerator, U384, "tail numerator width");
    Int raw = Isqrt(numerator / WorkInteger(profile.genesis_work));
    return AsU64(std::min(Int(profile.tail_max), std::max(Int(profile.tail_min), raw)), "tail width");
}

MonetaryInteger NextReference(const MonetaryProfile &profile,
                              const MonetaryInteger &acc,
                              const MonetaryInteger &work) {
    ValidateProfile(profile);
    Require(profile.ref_shift != 0, "moving reference needs a reference shift");
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Range(acc, U288, "reference work width");
    Int next = acc + work - (acc >> profile.ref_shift);
    Range(next, U288, "reference work width");
    return next;
}

uint64_t MovingTail(const MonetaryProfile &profile, const MonetaryInteger &work,
                    const MonetaryInteger &acc) {
    ValidateProfile(profile);
    Require(profile.ref_shift != 0, "moving tail needs a reference shift");
    Range(work, U256, "work width");
    Range(acc, U288, "reference work width");
    const Int reference = acc >> profile.ref_shift;
    Require(work != 0 && reference != 0, "zero work or reference");
    Int numerator = Int(profile.genesis_tail) * profile.genesis_tail * work;
    Range(numerator, U384, "tail numerator width");
    return AsU64(Isqrt(numerator / reference), "tail width");
}

MonetaryInteger TailCeiling(const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Require(profile.ref_shift != 0, "tail ceiling needs a reference shift");
    return Isqrt((Int(profile.genesis_tail) * profile.genesis_tail)
                 << profile.ref_shift);
}

uint64_t StateTail(const MonetaryProfile &profile, const MonetaryState &state) {
    ValidateProfile(profile);
    ValidateState(profile, state);
    if (profile.ref_shift == 0) {
        return AbsoluteTail(profile, WorkInteger(state.prev_work));
    }
    return MovingTail(profile, WorkInteger(state.prev_work),
                      ReferenceWorkInteger(state.ref_work_acc));
}

MonetaryState GenesisMonetaryState(const MonetaryProfile &profile,
                                   const MonetaryInteger &bootstrap_reserve,
                                   uint64_t ema_block_cost) {
    ValidateProfile(profile);
    MonetaryState state{};
    Range(bootstrap_reserve, profile.ref_shift == 0 ? U64 : U128,
          "bootstrap reserve width");
    state.bootstrap_reserve = ReserveValue(bootstrap_reserve);
    state.tail_subsidy = profile.genesis_tail;
    state.prev_work = profile.genesis_work;
    state.chain_work = profile.genesis_work;
    state.ema_block_cost = ema_block_cost;
    if (profile.ref_shift != 0) {
        state.ref_work_acc = ReferenceBytes(WorkInteger(profile.genesis_work)
                                            << profile.ref_shift);
    }
    return InitializeMonetaryGenesis(profile, state, 0);
}

MonetaryState InitializeMonetaryGenesis(const MonetaryProfile &profile,
                                         const MonetaryState &initial,
                                         uint64_t coinbase_native_value) {
    ValidateProfile(profile);
    ValidateState(profile, initial);
    Require(coinbase_native_value == 0, "genesis native issuance");
    Require(initial.tail_subsidy == profile.genesis_tail && initial.prev_work == profile.genesis_work, "genesis anchor mismatch");
    if (profile.ref_shift == 0) {
        Require(initial.tail_subsidy >= profile.tail_min &&
                initial.tail_subsidy <= profile.tail_max, "initial tail bounds");
        return initial; // Genesis does not advance R, T, W or E.
    }
    Require(ReferenceWorkInteger(initial.ref_work_acc) ==
                WorkInteger(profile.genesis_work) << profile.ref_shift,
            "genesis reference work mismatch");
    // C16a: the largest subsidy any block can pay stays inside MoneyRange.
    const Int reserve = ReserveInteger(initial.bootstrap_reserve);
    const Int first_bootstrap =
        reserve == 0 ? Int(0) : std::max(Int(1), Int(reserve >> profile.boot_shift));
    Require(first_bootstrap + TailCeiling(profile) <= MAX_MONEY_ATOMS,
            "largest subsidy exceeds the per-amount limit");
    return initial;
}

MonetaryInteger BlockEffectiveCost(
    const MonetaryInteger &envelope_cost,
    const std::vector<uint64_t> &transaction_linear_costs,
    const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Range(envelope_cost, U128, "envelope cost width");
    Int result = envelope_cost;
    for (uint64_t linear : transaction_linear_costs) {
        result += linear;
        Range(result, U128, "block cost width");
    }
    return result;
}

MonetaryInteger RequiredBlockBurn(const MonetaryInteger &block_cost,
                                  uint64_t ema, const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Range(block_cost, U128, "block cost width");
    return ((block_cost * std::max(ema, profile.ema_min)) >> profile.linear_shift) +
           ((block_cost * block_cost) >> profile.quad_shift);
}

MonetaryOrdinaryTx AccountValidatedOrdinary(
    const Transaction &tx, const OrdinaryCandidateEffects &effects,
    const TxProfile &tx_profile, const MonetaryProfile &profile,
    const uint64_t *precomputed_wire_bytes) {
    ValidateProfile(profile);
    uint64_t wire_size = 0;
    if (precomputed_wire_bytes != nullptr) {
        wire_size = *precomputed_wire_bytes;
    } else {
        std::vector<uint8_t> wire;
        std::string error;
        Require(EncodeTransaction(tx, tx_profile, wire, error),
                "ordinary framing");
        wire_size = static_cast<uint64_t>(wire.size());
    }
    Require(!tx.inputs.empty() && tx.inputs.front().flags != 2,
            "coinbase is not ordinary");
    uint32_t tokens = 0;
    Int explicit_burn = 0;
    Int total_outputs = 0;
    for (const Output &output : tx.outputs) {
        tokens += output.HasToken() ? 1 : 0;
        if (!output.HasToken()) {
            total_outputs += output.value;
            if (output.IsBurn()) explicit_burn += output.value;
        }
    }
    Range(total_outputs, U128, "native output sum width");
    Range(explicit_burn, U128, "explicit native burn width");
    Require(tokens <= 65535, "token output count");
    Int fee = effects.native_fee;
    Range(fee, U128, "native fee width");
    Int native_inputs = fee + total_outputs;
    Range(native_inputs, U128, "native input sum width");
    // On an indexed profile the burn follows the dust limit of the block,
    // which the candidate's validation applied and AdvanceMonetary checks
    // again from the parent's state.
    Int token_burn = UsesSubsidyIndex(profile)
                         ? Int(effects.token_output_burn_floor)
                         : TokenOutputBurn(profile.dust_limit, tokens);
    Range(token_burn, U128, "token burn width");
    Require(Int(effects.token_output_burn_floor) == token_burn,
            "ordinary token floor mismatch");
    // On an indexed profile the byte fee is relay policy, not a block rule.
    const uint64_t byte_floor =
        UsesSubsidyIndex(profile) ? 0 : ByteFee(wire_size, profile);
    Require(fee >= byte_floor && fee >= token_burn, "ordinary fee floor");
    return {native_inputs, total_outputs, wire_size,
            static_cast<uint16_t>(tokens), explicit_burn};
}

namespace {
// The part of an issuance step that the next block inherits. It depends on
// the parent state, the block's work and its accounting cost, and on nothing a
// transaction or the coinbase claims.
MonetaryState StateStep(const MonetaryProfile &profile,
                        const MonetaryState &parent, const Int &work,
                        const Int &account_block_cost) {
    const uint64_t bootstrap =
        BootstrapPayment(profile, parent.bootstrap_reserve);
    const MonetaryReserve reserve = parent.bootstrap_reserve - bootstrap;
    ReferenceWork acc{};
    uint64_t tail = 0;
    if (profile.ref_shift == 0) {
        tail = AbsoluteTail(profile, work);
    } else {
        // The block's own work enters the average before it sets the next
        // tail; that order is what bounds the tail.
        const Int next = NextReference(
            profile, ReferenceWorkInteger(parent.ref_work_acc), work);
        tail = MovingTail(profile, work, next);
        acc = ReferenceBytes(next);
    }
    const uint64_t ema = AsU64(Int(parent.ema_block_cost) -
        ShiftU64(parent.ema_block_cost, profile.ema_shift) +
        (account_block_cost >> profile.ema_shift), "next EMA width");
    // history_root stays zero: only the caller holds the block's history
    // frontier and must set it. Copying the parent's root would hide a
    // forgotten update.
    const Int chain_work = WorkInteger(parent.chain_work) + work;
    Range(chain_work, U256, "chain work width");
    return {reserve, tail, WorkBytes(work), ema, Hash{}, acc,
            WorkBytes(chain_work)};
}
} // namespace

MonetaryState NextMonetaryState(const MonetaryProfile &profile,
                                const MonetaryState &parent,
                                const MonetaryInteger &work,
                                const MonetaryInteger &account_block_cost) {
    ValidateProfile(profile);
    ValidateState(profile, parent);
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Range(account_block_cost, U128, "account block cost width");
    Require(parent.tail_subsidy == StateTail(profile, parent),
            "parent cached tail mismatch");
    return StateStep(profile, parent, work, account_block_cost);
}

MonetaryInteger CoinbaseEntitlement(uint64_t subsidy,
                                    const MonetaryInteger &fees,
                                    const MonetaryInteger &token_burn) {
    Require(fees >= token_burn, "ordinary fee floor");
    return Int(subsidy) + (fees - token_burn) / 2;
}

CoinbaseAllowance CoinbaseAllowanceFor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    uint64_t coinbase_bytes, uint64_t tx_frame_prefix_bytes,
    const MonetaryInteger &enforce_block_cost, uint64_t block_size_limit) {
    // A block that claims nothing passes every claim check, so its transition
    // carries the entitlement and the required underclaim of any coinbase of
    // this size. Work does not enter either.
    const MonetaryTransition t = AdvanceMonetary(
        profile, parent, 1, transactions, 0, 0, coinbase_bytes,
        tx_frame_prefix_bytes, enforce_block_cost, enforce_block_cost,
        block_size_limit);
    return {t.subsidy, t.actual_underclaim, t.required_underclaim,
            t.actual_underclaim - t.required_underclaim};
}

MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost, uint64_t block_size_limit) {
    ValidateProfile(profile);
    ValidateState(profile, parent);
    const bool indexed = UsesSubsidyIndex(profile);
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Range(account_block_cost, U128, "account block cost width");
    Range(enforce_block_cost, U128, "enforce block cost width");
    Require(enforce_block_cost >= account_block_cost, "enforcement below accounting");
    Require(profile.ref_shift != 0 ||
            (parent.tail_subsidy >= profile.tail_min &&
             parent.tail_subsidy <= profile.tail_max), "parent tail bounds");
    const uint64_t paid_tail = StateTail(profile, parent);
    Require(parent.tail_subsidy == paid_tail, "parent cached tail mismatch");
    // The dust limit of this block, the unit of its token burns.
    const uint64_t dust_limit = IndexedDustLimit(profile, parent);
    // The fee floor of this block: one rate, fixed by the cost of all of its
    // transactions, that each of them meets. A block of the coinbase alone
    // has no transaction to ask it of.
    std::optional<FeeFloor> fee_floor;
    if (indexed && !transactions.empty()) {
        Int block_cost = 0;
        for (const auto &tx : transactions) {
            block_cost += tx.cost;
        }
        fee_floor = FeeFloorFor(profile, parent, block_size_limit, block_cost);
    }
    std::vector<Int> fees, token_burns, explicit_burns;
    fees.reserve(transactions.size());
    token_burns.reserve(transactions.size());
    explicit_burns.reserve(transactions.size() + 1);
    for (const auto &tx : transactions) {
        Range(tx.native_inputs, U128, "native input sum width");
        Range(tx.native_outputs, U128, "native output sum width");
        Range(tx.explicit_native_burn, U128, "explicit burn width");
        Require(tx.native_outputs <= tx.native_inputs,
                "native conservation");
        Require(tx.explicit_native_burn <= tx.native_outputs,
                "ordinary explicit burn exceeds outputs");
        Int tx_fee = tx.native_inputs - tx.native_outputs;
        Int token_burn = TokenOutputBurn(dust_limit, tx.token_outputs);
        Range(token_burn, U128, "token burn width");
        // On an indexed profile a transaction in a block owes only its
        // token burn: the byte fee is what a node asks before it relays.
        const uint64_t byte_floor =
            indexed ? 0 : ByteFee(tx.serialized_bytes, profile);
        Require(tx_fee >= byte_floor && tx_fee >= token_burn,
                "ordinary fee floor");
        Require(!fee_floor || fee_floor->Meets(tx.cost, tx_fee - token_burn),
                "transaction fee below the floor");
        fees.push_back(tx_fee);
        token_burns.push_back(token_burn);
        explicit_burns.push_back(tx.explicit_native_burn);
    }
    Int fee = Sum(fees, U128, "total fee width");
    Int token_burn = Sum(token_burns, U128, "total token burn width");
    Int remaining = fee - token_burn;
    // Half of the fees left after the token burn is burned; the coinbase
    // may claim the other half. Nothing else enters the claim: in
    // particular it does not depend on which coins the block spends.
    Int burned_fees = remaining - remaining / 2;
    const uint64_t bootstrap = BootstrapPayment(profile, parent.bootstrap_reserve);
    uint64_t subsidy = AsU64(Int(bootstrap) + paid_tail, "subsidy width");
    Int entitlement = CoinbaseEntitlement(subsidy, fee, token_burn);
    Range(entitlement, U128, "coinbase entitlement width");
    uint64_t overhead = AsU64(Int(134) + 4 + tx_frame_prefix_bytes, "overhead width");
    uint64_t charged_bytes = AsU64(Int(coinbase_bytes) + overhead, "coinbase charge bytes");
    // An indexed profile requires no burn of a block beyond the burned half
    // of its fees: no charge on the coinbase, header or framing, and no floor
    // that follows the block's cost. A block is never invalid for what its
    // transactions cost or paid. The fixed-floor development profile is
    // frozen with its original charge K and its floor.
    Require(!indexed || coinbase_bytes <= MAX_COINBASE_BYTES,
            "coinbase size");
    Int k = indexed ? Int(0) : Int(ByteFee(charged_bytes, profile));
    Int floor = indexed
        ? Int(0)
        : RequiredBlockBurn(enforce_block_cost, parent.ema_block_cost, profile);
    Int burn_shortfall = floor - burned_fees;
    Int required = std::max(k, std::max(Int(0), burn_shortfall));
    Require(required <= entitlement, "insufficient entitlement");
    Range(coinbase_native_outputs, U128, "coinbase outputs width");
    Range(coinbase_native_burn, U128, "coinbase burn width");
    Require(coinbase_native_burn <= coinbase_native_outputs,
            "coinbase explicit burn exceeds outputs");
    Require(coinbase_native_outputs <= entitlement - required, "coinbase overclaim");
    Int underclaim = entitlement - coinbase_native_outputs;
    const MonetaryState next_state =
        StateStep(profile, parent, work, account_block_cost);
    explicit_burns.insert(explicit_burns.begin(), coinbase_native_burn);
    Int explicit_burn = Sum(explicit_burns, U128, "total explicit burn width");
    Int burned_total = token_burn + burned_fees + explicit_burn;
    Int delta = Int(subsidy) - token_burn - burned_fees - underclaim -
                explicit_burn;
    return {next_state,
            bootstrap,
            subsidy,
            fee,
            token_burn,
            burned_fees,
            required,
            underclaim,
            delta,
            burned_total};
}

} // namespace lotus::v2
