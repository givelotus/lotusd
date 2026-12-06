// Copyright (c) 2026 The Lotus developers
#include "monetary.h"

#include <boost/multiprecision/integer.hpp>
#include <algorithm>
#include <atomic>
#include <cassert>
#include <limits>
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
// floor(floor(value^2 * S * W_g / W) / T_idx) = floor(value^2 * I), in u384.
Int IndexRadicand(const Int &value, const FeeIndex &index,
                  const MonetaryProfile &p) {
    Require(UsesSubsidyIndex(p), "profile has no subsidy index");
    ValidateIndex(index);
    Require(value >= 0, "index value sign");
    const Int numerator =
        value * value * index.subsidy * WorkInteger(p.genesis_work);
    Range(numerator, U384, "index numerator width");
    return numerator / index.work / p.index_tail;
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
    2, 16, 2, 4, 32, 60, 2, 2000, 3, 1000, 200, Hash{2}};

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
    profile.tx_knee_shift = 18;
    profile.ema_shift = 10;
    profile.ema_min = LAUNCH_INITIAL_EMA_COST;
    profile.linear_shift = 32;
    profile.quad_shift = 32;
    profile.dust_limit = 546;
    profile.min_fee_per_kb = 1000;
    profile.genesis_tail = 2'400'000ULL * ATOMS_PER_XPI;
    profile.genesis_work = WorkAnchor(genesis_work);
    profile.ref_shift = 19;
    profile.index_tail = 7'000ULL * ATOMS_PER_XPI;
    return profile;
}

// Mainnet: the genesis target 0x1a280830.
constexpr MonetaryProfile kMainnetMonetaryProfile =
    LaunchMonetaryProfile(1'800'000'641'450'944ULL);
// Testnet: the same rules at its own genesis target, 0x1d00ffff.
constexpr MonetaryProfile kTestnetMonetaryProfile =
    LaunchMonetaryProfile(4'295'032'833ULL);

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

uint64_t FeeIndexAncestorHeight(uint64_t height, uint64_t coinbase_maturity) {
    Require(height != 0, "genesis has no ordinary transactions");
    return height - 1 > coinbase_maturity ? height - 1 - coinbase_maturity : 0;
}

FeeIndex ByteFeeIndex(const MonetaryProfile &profile,
                      const MonetaryState &parent, uint64_t parent_height,
                      uint64_t coinbase_maturity,
                      const MonetaryState *ancestor) {
    Require(parent_height != UINT64_MAX, "height overflow");
    if (ancestor == nullptr) {
        Require(FeeIndexAncestorHeight(parent_height + 1, coinbase_maturity) ==
                    parent_height,
                "fee index ancestor state required");
        ancestor = &parent;
    }
    ValidateState(profile, *ancestor);
    return SubsidyIndex(profile, *ancestor);
}

MonetaryInteger IndexedLinear(const MonetaryInteger &value,
                              const FeeIndex &index,
                              const MonetaryProfile &profile) {
    ValidateProfile(profile);
    return Isqrt(IndexRadicand(value, index, profile));
}

uint64_t IndexedByteFee(uint64_t bytes, const FeeIndex &index,
                        const MonetaryProfile &profile) {
    ValidateProfile(profile);
    return AsU64(CeilIsqrt(IndexRadicand(ByteFee(bytes, profile), index, profile)),
                 "byte fee width");
}

MonetaryInteger ConcentrationBurn(const MonetaryInteger &block_cost,
                                  uint64_t subsidy,
                                  const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Range(block_cost, U128, "block cost width");
    Require(profile.ema_min != 0, "zero minimum EMA");
    const Int excess = block_cost > profile.ema_min
                           ? Int(block_cost - profile.ema_min) : Int(0);
    const Int fixed = (block_cost * block_cost) >> profile.quad_shift;
    const Int by_subsidy =
        Int(subsidy) * excess * excess / (Int(profile.ema_min) * profile.ema_min);
    return std::max(fixed, by_subsidy);
}

MonetaryInteger RequiredBlockBurn(const MonetaryInteger &own_cost,
                                  const MonetaryInteger &block_cost,
                                  uint64_t ema, const FeeIndex &index,
                                  const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Range(block_cost, U128, "block cost width");
    Range(own_cost, U128, "own cost width");
    Require(own_cost <= block_cost, "own cost exceeds block cost");
    // Q alone would be at least 2^96, above anything a block can burn.
    Require(block_cost <= U64, "block cost of 2^64 cu or more cannot be paid");
    const Int price = std::max(ema, profile.ema_min);
    // The coinbase's cost counts in block_cost, for Q and the average, but
    // carries no linear charge: a miner is not billed for the coinbase, the
    // header or block framing.
    const Int txs = IndexedLinear(
        Int(((block_cost - own_cost) * price) >> profile.linear_shift), index,
        profile);
    return txs + ConcentrationBurn(block_cost, index.subsidy, profile);
}

FeeQuote RecommendedFee(const MonetaryProfile &profile,
                        uint64_t transaction_cost,
                        const MonetaryInteger &base_cost, uint64_t ema,
                        const FeeIndex &cu_index,
                        const FeeIndex &byte_fee_index,
                        uint64_t serialized_bytes, uint16_t token_outputs) {
    ValidateProfile(profile);
    Range(base_cost, U64, "base cost width");
    Require(profile.ema_min != 0, "zero minimum EMA");
    FeeQuote quote;
    const Int price = std::max(ema, profile.ema_min);
    // Rounding is up on the transaction's side and down on the base.
    quote.x_up = CeilDiv(Int(transaction_cost) * price,
                         Int(1) << profile.linear_shift);
    quote.radicand = IndexRadicand(quote.x_up, cu_index, profile);
    quote.linear = CeilIsqrt(quote.radicand);
    const Int floor_square = Int(profile.ema_min) * profile.ema_min;
    const Int total = base_cost + transaction_cost;
    const Int total_excess =
        total > profile.ema_min ? Int(total - profile.ema_min) : Int(0);
    quote.q_up = std::max(
        CeilDiv(total * total, Int(1) << profile.quad_shift),
        CeilDiv(Int(cu_index.subsidy) * total_excess * total_excess, floor_square));
    quote.q_floor_base =
        ConcentrationBurn(base_cost, cu_index.subsidy, profile);
    quote.cu_share = 2 * quote.linear + 2 * (quote.q_up - quote.q_floor_base);
    quote.byte_fee = IndexedByteFee(serialized_bytes, byte_fee_index, profile);
    quote.token_burn = Int(2) * profile.dust_limit * token_outputs;
    quote.fee = std::max(Int(quote.byte_fee),
                         Int(quote.token_burn + quote.cu_share));
    return quote;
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

uint64_t TransactionEffectiveCost(uint64_t linear_cost,
                                  const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Int square = Int(linear_cost) * linear_cost;
    Range(square, U128, "transaction square width");
    return AsU64(Int(linear_cost) + (square >> profile.tx_knee_shift),
                 "transaction effective cost width");
}

MonetaryInteger BlockEffectiveCost(
    const MonetaryInteger &envelope_cost,
    const std::vector<uint64_t> &transaction_linear_costs,
    const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Range(envelope_cost, U128, "envelope cost width");
    Int result = envelope_cost;
    for (uint64_t linear : transaction_linear_costs) {
        result += TransactionEffectiveCost(linear, profile);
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
    const uint64_t *precomputed_wire_bytes, const FeeIndex *byte_fee_index) {
    ValidateProfile(profile);
    Require(!UsesSubsidyIndex(profile) || byte_fee_index != nullptr,
            "byte fee index required");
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
    Int token_burn = Int(2) * profile.dust_limit * tokens;
    Range(token_burn, U128, "token burn width");
    Require(Int(effects.token_output_burn_floor) == token_burn,
            "ordinary token floor mismatch");
    const uint64_t byte_floor =
        UsesSubsidyIndex(profile)
            ? IndexedByteFee(wire_size, *byte_fee_index, profile)
            : ByteFee(wire_size, profile);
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
    return {reserve, tail, WorkBytes(work), ema, Hash{}, acc};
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

CoinbaseAllowance CoinbaseAllowanceFor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    uint64_t coinbase_bytes, uint64_t tx_frame_prefix_bytes,
    const MonetaryInteger &enforce_block_cost, size_t expired_swept_count,
    const MonetaryFeeContext *fee) {
    // A block that claims nothing passes every claim check, so its transition
    // carries the entitlement and the required underclaim of any coinbase of
    // this size. Work does not enter either.
    const MonetaryTransition t = AdvanceMonetary(
        profile, parent, 1, transactions, 0, 0, coinbase_bytes,
        tx_frame_prefix_bytes, enforce_block_cost, enforce_block_cost,
        expired_swept_count, 0, fee);
    return {t.subsidy, t.actual_underclaim, t.required_underclaim,
            t.actual_underclaim - t.required_underclaim};
}

MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    size_t expired_swept_count,
    const MonetaryInteger &expired_burned_atoms,
    const MonetaryFeeContext *fee_context) {
    ValidateProfile(profile);
    ValidateState(profile, parent);
    const bool indexed = UsesSubsidyIndex(profile);
    Require(!indexed || fee_context != nullptr, "fee index context required");
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Range(account_block_cost, U128, "account block cost width");
    Range(enforce_block_cost, U128, "enforce block cost width");
    Require(enforce_block_cost >= account_block_cost, "enforcement below accounting");
    Require(expired_swept_count <= MAX_EXPIRY_SWEEPS_PER_BLOCK,
            "expiry sweep count exceeds block cap");
    Range(expired_burned_atoms, U128, "expired burned atoms width");
    Require(profile.ref_shift != 0 ||
            (parent.tail_subsidy >= profile.tail_min &&
             parent.tail_subsidy <= profile.tail_max), "parent tail bounds");
    const uint64_t paid_tail = StateTail(profile, parent);
    Require(parent.tail_subsidy == paid_tail, "parent cached tail mismatch");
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
        Int token_burn = Int(2) * profile.dust_limit * tx.token_outputs;
        Range(token_burn, U128, "token burn width");
        const uint64_t byte_floor =
            indexed ? IndexedByteFee(tx.serialized_bytes,
                                     fee_context->byte_fee_index, profile)
                    : ByteFee(tx.serialized_bytes, profile);
        Require(tx_fee >= byte_floor && tx_fee >= token_burn,
                "ordinary fee floor");
        fees.push_back(tx_fee);
        token_burns.push_back(token_burn);
        explicit_burns.push_back(tx.explicit_native_burn);
    }
    Int fee = Sum(fees, U128, "total fee width");
    Int token_burn = Sum(token_burns, U128, "total token burn width");
    Int remaining = fee - token_burn;
    Int raw_burned_fees = remaining - remaining / 2;
    const size_t capped_swept_count =
        std::min<size_t>(expired_swept_count, MAX_EXPIRY_SWEEPS_PER_BLOCK);
    Int uncapped_bounty =
        Int(capped_swept_count) * CLEANING_CREW_BASE_REWARD_ATOMS;
    Int half_fee = fee / 2;
    Int cleaning_crew_bounty =
        std::min({uncapped_bounty, half_fee, raw_burned_fees});
    Int burned_fees = raw_burned_fees - cleaning_crew_bounty;
    const uint64_t bootstrap = BootstrapPayment(profile, parent.bootstrap_reserve);
    uint64_t subsidy = AsU64(Int(bootstrap) + paid_tail, "subsidy width");
    Int entitlement = Int(subsidy) + remaining / 2 + cleaning_crew_bounty;
    Range(entitlement, U128, "coinbase entitlement width");
    uint64_t overhead = AsU64(Int(134) + 4 + tx_frame_prefix_bytes, "overhead width");
    uint64_t charged_bytes = AsU64(Int(coinbase_bytes) + overhead, "coinbase charge bytes");
    // On an indexed profile the coinbase pays no byte fee and the header and
    // block framing are not charged. The fixed-floor development profile is
    // frozen with its original charge K on those bytes.
    Int k = indexed ? Int(0) : Int(ByteFee(charged_bytes, profile));
    // The floor is priced by the block's own index: its subsidy and its
    // parent's work.
    Int floor = indexed
        ? RequiredBlockBurn(fee_context->enforce_own_cost, enforce_block_cost,
                            parent.ema_block_cost,
                            FeeIndex{subsidy, WorkInteger(parent.prev_work)},
                            profile)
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
    Int burned_total =
        token_burn + burned_fees + explicit_burn + expired_burned_atoms;
    Int delta = Int(subsidy) - token_burn - burned_fees - underclaim -
                explicit_burn - expired_burned_atoms;
    return {next_state,
            bootstrap,
            subsidy,
            fee,
            token_burn,
            burned_fees,
            required,
            underclaim,
            delta,
            expired_swept_count,
            expired_burned_atoms,
            cleaning_crew_bounty,
            burned_total};
}

} // namespace lotus::v2
