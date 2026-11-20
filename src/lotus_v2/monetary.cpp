// Copyright (c) 2026 The Lotus developers
#include "monetary.h"

#include <boost/multiprecision/integer.hpp>
#include <algorithm>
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
void ValidateProfile(const MonetaryProfile &p) {
    Require(WorkInteger(p.genesis_work) != 0, "zero genesis work anchor");
    // P06: W_g < 2^128, so P05's subsidy-index radicands fit u384. (Not
    // against U128: profiles are validated during static initialization,
    // possibly before this file's constants are.)
    Require((WorkInteger(p.genesis_work) >> 128) == 0,
            "genesis work anchor width");
    Require(p.genesis_tail > 0, "zero genesis tail anchor");
    Require(p.genesis_tail <= MAX_NATIVE_AMOUNT, "genesis tail above MAX_MONEY");
    Require(p.min_fee_per_kb > 0, "byte fee rate");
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
void ValidateState(const MonetaryState &s) {
    Require(WorkInteger(s.prev_work) != 0, "zero previous work");
}
uint64_t ShiftU64(uint64_t value, uint32_t shift) {
    return shift >= 64 ? 0 : value >> shift;
}
uint64_t CheckedSubsidy(uint64_t reserve, uint32_t shift, uint64_t tail) {
    const Int subsidy = Int(BootstrapPayment(reserve, shift)) + tail;
    Require(subsidy <= MAX_NATIVE_AMOUNT, "subsidy above MAX_MONEY");
    return subsidy.convert_to<uint64_t>();
}
MonetaryState NextMonetaryRecord(const MonetaryProfile &profile,
                                 const MonetaryState &parent, const Int &work,
                                 const Int &account_block_cost,
                                 uint64_t bootstrap) {
    const uint64_t tail = AbsoluteTail(profile, work);
    const uint64_t ema = AsU64(Int(parent.ema_block_cost) -
        ShiftU64(parent.ema_block_cost, profile.ema_shift) +
        (account_block_cost >> profile.ema_shift), "next EMA width");
    // The caller appends the block to the header history frontier.
    return {parent.bootstrap_reserve - bootstrap, tail, WorkBytes(work), ema};
}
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

enum class FeeRounding { Down, Up };

Int RoundPowerOfTwo(const Int &value, uint32_t shift, FeeRounding rounding) {
    // Checking the least significant set bit avoids constructing 2^shift.
    const bool increment = rounding == FeeRounding::Up && value != 0 &&
                           boost::multiprecision::lsb(value) < shift;
    return (value >> shift) + increment;
}

Int IndexedLinear(const Int &value, const FeeIndex &index,
                  const MonetaryProfile &profile, FeeRounding rounding) {
    const Int work = WorkInteger(index.parent_work);
    Require(work != 0, "zero fee index work");
    // The price shifts in the specified profile keep this numerator in
    // u384. A caller with a different profile must still meet that bound.
    const Int numerator =
        value * value * index.subsidy * WorkInteger(profile.genesis_work);
    Range(numerator, U384, "fee index numerator width");
    const Int radicand = numerator / work / profile.genesis_tail;
    const Int root = Isqrt(radicand);
    return root + (rounding == FeeRounding::Up && root * root < radicand);
}

Int Concentration(const Int &cost, uint64_t subsidy,
                  const MonetaryProfile &profile, FeeRounding rounding) {
    const Int fixed = RoundPowerOfTwo(cost * cost, profile.quad_shift, rounding);
    if (cost <= profile.ema_min) return fixed;

    const Int excess = cost - profile.ema_min;
    const Int numerator = Int(subsidy) * excess * excess;
    const Int denominator = Int(profile.ema_min) * profile.ema_min;
    const Int subsidy_floor = numerator / denominator;
    const Int subsidy_component = subsidy_floor +
        (rounding == FeeRounding::Up && subsidy_floor * denominator < numerator);
    return std::max(fixed, subsidy_component);
}

Int TokenBurn(uint64_t dust_limit, uint32_t token_outputs) {
    return Int(2) * dust_limit * token_outputs;
}
} // namespace

uint64_t AbsoluteTail(const MonetaryProfile &profile, const MonetaryInteger &work) {
    ValidateProfile(profile);
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    // T_g < 2^63 and W < 2^256, so the numerator fits 382 bits.
    Int numerator = Int(profile.genesis_tail) * profile.genesis_tail * work;
    Range(numerator, U384, "tail numerator width");
    const Int tail = Isqrt(numerator / WorkInteger(profile.genesis_work));
    // TODO(constants audit X16): the spec does not yet say what happens when
    // T(W) exceeds u64 (W above about 2.4e21 W_g on Set A). This throws, so
    // such a parent has no valid child. A tail above MAX_MONEY (W above about
    // 1.5e20 W_g) already makes BlockSubsidy throw.
    return AsU64(tail, "tail width");
}

uint64_t BlockSubsidy(const MonetaryProfile &profile,
                      const MonetaryState &parent) {
    ValidateProfile(profile);
    ValidateState(parent);
    const uint64_t paid_tail =
        AbsoluteTail(profile, WorkInteger(parent.prev_work));
    Require(parent.tail_subsidy == paid_tail, "parent cached tail mismatch");
    return CheckedSubsidy(parent.bootstrap_reserve, profile.boot_shift,
                          paid_tail);
}

uint64_t BootstrapPayment(uint64_t reserve, uint32_t boot_shift) {
    return reserve == 0 ? 0
                        : std::max<uint64_t>(1, ShiftU64(reserve, boot_shift));
}

uint64_t BootstrapReserveAfter(uint64_t reserve, uint32_t boot_shift,
                               uint64_t block_count) {
    while (reserve != 0 && block_count != 0) {
        const uint64_t payment = BootstrapPayment(reserve, boot_shift);
        if (payment == 1) {
            return reserve - std::min(reserve, block_count);
        }
        // For payment >= 2, a shift of fewer than 64 bits produced the
        // payment. The reserve can pay it until that quotient changes.
        const uint64_t band_start = payment << boot_shift;
        const uint64_t run = (reserve - band_start) / payment + 1;
        const uint64_t steps = std::min(run, block_count);
        reserve -= steps * payment;
        block_count -= steps;
    }
    return reserve;
}

uint64_t FeeIndexAncestorHeight(uint64_t candidate_height,
                                uint64_t coinbase_maturity) {
    Require(candidate_height != 0, "genesis has no ordinary transactions");
    return candidate_height > coinbase_maturity
               ? candidate_height - coinbase_maturity - 1
               : 0;
}

FeeIndex SubsidyFeeIndex(const MonetaryProfile &profile,
                         const MonetaryState &parent) {
    return {BlockSubsidy(profile, parent), parent.prev_work};
}

FeeIndex SubsidyFeeIndex(const MonetaryProfile &profile,
                         uint64_t bootstrap_reserve, const Hash &parent_work) {
    const uint64_t tail = AbsoluteTail(profile, WorkInteger(parent_work));
    return {CheckedSubsidy(bootstrap_reserve, profile.boot_shift, tail),
            parent_work};
}

MonetaryState InitializeMonetaryGenesis(const MonetaryProfile &profile,
                                         const MonetaryState &initial,
                                         uint64_t coinbase_native_value) {
    ValidateProfile(profile);
    ValidateState(initial);
    Require(coinbase_native_value == 0, "genesis native issuance");
    Require(initial.tail_subsidy == profile.genesis_tail && initial.prev_work == profile.genesis_work, "genesis anchor mismatch");
    // P06 (C16a): max(1, R_0 >> k_boot) + T_g <= MAX_MONEY, so block 1's
    // subsidy is in MoneyRange.
    Require(Int(std::max<uint64_t>(1, ShiftU64(initial.bootstrap_reserve,
                                                profile.boot_shift))) +
                    profile.genesis_tail <=
                MAX_NATIVE_AMOUNT,
            "genesis subsidy above MAX_MONEY");
    return initial; // Genesis does not advance R, T, W or E.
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

MonetaryInteger P05EnvelopeCost(uint64_t frame_prefix_bytes, uint32_t count) {
    Require(count > 0, "empty block cost");
    // Includes the header/count, transaction tree, and the three header
    // hashes plus StateRoot. Transaction bytes are charged in L(tx).
    return Int(286) + 2 * Int(frame_prefix_bytes) + 7 * Int(count);
}

P05BlockCosts ComputeP05BlockCosts(
    std::span<const P05PricedTransaction> transactions,
    const MonetaryProfile &profile) {
    Require(!transactions.empty(), "empty block cost");
    Require(transactions.size() <= std::numeric_limits<uint32_t>::max(),
            "block transaction count width");
    uint64_t frames = 0;
    Int account = 0;
    Int enforce = 0;
    uint64_t coinbase_enforce = 0;
    for (size_t i = 0; i < transactions.size(); ++i) {
        const auto &tx = transactions[i];
        Require(tx.serialized_bytes != 0, "empty transaction cost");
        const auto &linear = tx.linear_costs;
        Require(linear.enforce_linear >= linear.account_linear,
                "transaction enforcement below accounting");
        const uint64_t tx_account =
            TransactionEffectiveCost(linear.account_linear, profile);
        const uint64_t tx_enforce = linear.enforce_linear == linear.account_linear
            ? tx_account : TransactionEffectiveCost(linear.enforce_linear, profile);
        if (i == 0) coinbase_enforce = tx_enforce;
        frames += CompactSizeWidth(tx.serialized_bytes);
        account += tx_account;
        enforce += tx_enforce;
    }
    const Int envelope =
        P05EnvelopeCost(frames, static_cast<uint32_t>(transactions.size()));
    account += envelope;
    enforce += envelope;
    Require(enforce <= std::numeric_limits<uint64_t>::max(), "block cost width");
    const Int own = coinbase_enforce + P05EnvelopeCost(
        CompactSizeWidth(transactions.front().serialized_bytes), 1);
    return {frames, account.convert_to<uint64_t>(), enforce.convert_to<uint64_t>(),
            own.convert_to<uint64_t>()};
}
MonetaryInteger OrdinaryFeeFloor(uint64_t serialized_bytes,
                                 uint32_t token_outputs,
                                 const MonetaryProfile &profile) {
    ValidateProfile(profile);
    return std::max(Int(ByteFee(serialized_bytes, profile)),
                    Int(2) * profile.dust_limit * token_outputs);
}

MonetaryInteger RequiredBlockBurn(const MonetaryInteger &block_cost,
                                  uint64_t ema, const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Range(block_cost, U128, "block cost width");
    return ((block_cost * std::max(ema, profile.ema_min)) >> profile.linear_shift) +
           ((block_cost * block_cost) >> profile.quad_shift);
}

uint64_t IndexedByteFee(uint64_t serialized_bytes, const FeeIndex &byte_index,
                        const MonetaryProfile &profile) {
    ValidateProfile(profile);
    return AsU64(IndexedLinear(ByteFee(serialized_bytes, profile), byte_index,
                               profile, FeeRounding::Up),
                 "indexed byte fee width");
}

MonetaryInteger IndexedOrdinaryFeeFloor(uint64_t serialized_bytes,
                                       uint32_t token_outputs,
                                       const FeeIndex &byte_index,
                                       const MonetaryProfile &profile) {
    return std::max(Int(IndexedByteFee(serialized_bytes, byte_index, profile)),
                    TokenBurn(profile.dust_limit, token_outputs));
}

MonetaryInteger IndexedRequiredBlockBurn(
    const MonetaryInteger &own_cost, const MonetaryInteger &block_cost,
    uint64_t ema, const FeeIndex &cu_index, const MonetaryProfile &profile) {
    ValidateProfile(profile);
    Require(profile.ema_min > 0, "zero minimum EMA");
    Range(block_cost, U64, "indexed block cost width");
    Range(own_cost, block_cost, "own cost exceeds block cost");
    const uint64_t price = std::max(ema, profile.ema_min);
    const Int own_linear = (own_cost * price) >> profile.linear_shift;
    const Int ordinary_linear =
        ((block_cost - own_cost) * price) >> profile.linear_shift;
    return own_linear +
           IndexedLinear(ordinary_linear, cu_index, profile, FeeRounding::Down) +
           Concentration(block_cost, cu_index.subsidy, profile, FeeRounding::Down);
}

WalletFeeQuote QuoteIndexedWalletFee(
    uint64_t serialized_bytes, uint32_t token_outputs,
    uint64_t transaction_cost, uint64_t base_cost, uint64_t ema,
    const FeeIndex &byte_index, const FeeIndex &cu_index,
    const MonetaryProfile &profile) {
    const uint64_t byte_fee = IndexedByteFee(serialized_bytes, byte_index, profile);
    Require(profile.ema_min > 0, "zero minimum EMA");
    const Int block_cost = Int(base_cost) + transaction_cost;
    Range(block_cost, U64, "indexed block cost width");
    const uint64_t price = std::max(ema, profile.ema_min);
    const Int linear = RoundPowerOfTwo(Int(transaction_cost) * price,
                                     profile.linear_shift, FeeRounding::Up);
    const Int indexed = IndexedLinear(linear, cu_index, profile, FeeRounding::Up);
    const Int marginal =
        Concentration(block_cost, cu_index.subsidy, profile, FeeRounding::Up) -
        Concentration(base_cost, cu_index.subsidy, profile, FeeRounding::Down);
    const Int cu_share = 2 * (indexed + marginal);
    const Int token_burn = TokenBurn(profile.dust_limit, token_outputs);
    const Int fee = token_burn + cu_share;
    return {byte_fee, token_burn, cu_share, std::max(Int(byte_fee), fee)};
}

MonetaryOrdinaryTx AccountValidatedOrdinary(
    const Transaction &tx, const OrdinaryCandidateEffects &effects,
    const TxProfile &tx_profile, const MonetaryProfile &profile,
    const uint64_t *precomputed_wire_bytes,
    OrdinaryByteFeeCheck byte_fee_check) {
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
    Int token_burn = Int(2) * profile.dust_limit * tokens;
    Range(token_burn, U128, "token burn width");
    Require(Int(effects.token_output_burn_floor) == token_burn,
            "ordinary token floor mismatch");
    Require(fee >= token_burn &&
                (byte_fee_check == OrdinaryByteFeeCheck::Deferred ||
                 fee >= ByteFee(wire_size, profile)),
            "ordinary fee floor");
    return {native_inputs, total_outputs, wire_size,
            static_cast<uint16_t>(tokens), explicit_burn};
}

namespace {
struct IndexedMonetaryRules {
    const Int &enforce_own_cost;
    const FeeIndex &byte_fee_index;
};

MonetaryTransition ApplyMonetaryTransition(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    size_t expired_swept_count,
    const MonetaryInteger &expired_burned_atoms,
    const IndexedMonetaryRules *indexed) {
    ValidateProfile(profile);
    ValidateState(parent);
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Range(account_block_cost, U128, "account block cost width");
    Range(enforce_block_cost, U128, "enforce block cost width");
    Require(enforce_block_cost >= account_block_cost, "enforcement below accounting");
    Require(expired_swept_count <= MAX_EXPIRY_SWEEPS_PER_BLOCK,
            "expiry sweep count exceeds block cap");
    Range(expired_burned_atoms, U128, "expired burned atoms width");
    const uint64_t subsidy = BlockSubsidy(profile, parent);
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
        const Int floor = indexed
            ? IndexedOrdinaryFeeFloor(tx.serialized_bytes, tx.token_outputs,
                                      indexed->byte_fee_index, profile)
            : OrdinaryFeeFloor(tx.serialized_bytes, tx.token_outputs, profile);
        Require(tx_fee >= floor, "ordinary fee floor");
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
        Int(capped_swept_count) * profile.cleaning_crew_reward;
    Int half_fee = fee / 2;
    Int cleaning_crew_bounty =
        std::min({uncapped_bounty, half_fee, raw_burned_fees});
    Int burned_fees = raw_burned_fees - cleaning_crew_bounty;
    const uint64_t bootstrap = subsidy - parent.tail_subsidy;
    Int entitlement = Int(subsidy) + remaining / 2 + cleaning_crew_bounty;
    Range(entitlement, U128, "coinbase entitlement width");
    uint64_t overhead = AsU64(Int(134) + 4 + tx_frame_prefix_bytes, "overhead width");
    uint64_t charged_bytes = AsU64(Int(coinbase_bytes) + overhead, "coinbase charge bytes");
    Int k = ByteFee(charged_bytes, profile);
    Int floor = indexed
        ? IndexedRequiredBlockBurn(indexed->enforce_own_cost, enforce_block_cost,
                                  parent.ema_block_cost, {subsidy, parent.prev_work},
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
    const auto record =
        NextMonetaryRecord(profile, parent, work, account_block_cost, bootstrap);
    explicit_burns.insert(explicit_burns.begin(), coinbase_native_burn);
    Int explicit_burn = Sum(explicit_burns, U128, "total explicit burn width");
    Int burned_total =
        token_burn + burned_fees + explicit_burn + expired_burned_atoms;
    Int delta = Int(subsidy) - token_burn - burned_fees - underclaim -
                explicit_burn - expired_burned_atoms;
    return {record,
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
} // namespace

MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost, size_t expired_swept_count,
    const MonetaryInteger &expired_burned_atoms) {
    return ApplyMonetaryTransition(
        profile, parent, work, transactions, coinbase_native_outputs,
        coinbase_native_burn, coinbase_bytes, tx_frame_prefix_bytes,
        account_block_cost, enforce_block_cost, expired_swept_count,
        expired_burned_atoms, nullptr);
}

MonetaryTransition AdvanceIndexedMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t tx_frame_prefix_bytes, const MonetaryInteger &account_block_cost,
    const MonetaryInteger &enforce_block_cost,
    const MonetaryInteger &enforce_own_cost, const FeeIndex &byte_fee_index,
    size_t expired_swept_count, const MonetaryInteger &expired_burned_atoms) {
    const IndexedMonetaryRules indexed{enforce_own_cost, byte_fee_index};
    return ApplyMonetaryTransition(
        profile, parent, work, transactions, coinbase_native_outputs,
        coinbase_native_burn, coinbase_bytes, tx_frame_prefix_bytes,
        account_block_cost, enforce_block_cost, expired_swept_count,
        expired_burned_atoms, &indexed);
}

MonetaryState AdvanceMonetaryRecord(
    const MonetaryProfile &profile, const MonetaryState &parent,
    const MonetaryInteger &work, const MonetaryInteger &account_block_cost) {
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Range(account_block_cost, U128, "account block cost width");
    const uint64_t subsidy = BlockSubsidy(profile, parent);
    return NextMonetaryRecord(profile, parent, work, account_block_cost,
                              subsidy - parent.tail_subsidy);
}

MonetaryInteger CoinbaseClaimLimit(const MonetaryTransition &transition) {
    // AdvanceMonetary has checked that the requirement fits the entitlement.
    return MonetaryInteger(transition.subsidy) +
           (transition.total_fees - transition.token_burn) / 2 +
           transition.cleaning_crew_bounty - transition.required_underclaim;
}

MonetaryInteger CoinbaseShareBasis(const MonetaryTransition &transition) {
    const MonetaryInteger fee_share =
        (transition.total_fees - transition.token_burn) / 2;
    const MonetaryInteger basis = MonetaryInteger(transition.subsidy) +
                                  fee_share - transition.required_underclaim;
    return std::max(MonetaryInteger(0), basis);
}

} // namespace lotus::v2
