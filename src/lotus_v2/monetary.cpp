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
    Require(p.ref_shift != 0 && p.ref_shift <= MAX_REF_SHIFT,
            "reference shift range");
    Require(p.genesis_tail > 0, "zero genesis tail anchor");
    // W_g < 2^128 keeps the P05 subsidy-index radicands inside u384.
    Require(genesis_work <= U128, "genesis work anchor width");
    Require(p.index_tail != 0, "zero index tail anchor");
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
    (void)p;
    Require(WorkInteger(s.prev_work) != 0, "zero previous work");
    Require(s.ref_work_acc != ReferenceWork{}, "zero reference work");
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
void ValidateIndex(const FeeIndex &index) {
    Range(index.work, U256, "index work width");
    Require(index.work != 0, "zero index work");
}
Int CeilIsqrt(const Int &radicand);
Int CeilDiv(const Int &a, const Int &b) { return (a + b - 1) / b; }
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

constexpr Hash WorkAnchor(uint64_t work) {
    Hash bytes{};
    for (size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<uint8_t>(work >> (8 * i));
    }
    return bytes;
}

// Issuance constants accepted on 2026-12-05 (P06): k_boot 22, T_g 2,400,000
// XPI, k_ref 19, subsidy-index anchor 7,000 XPI, with 1 XPI = 10^6 atoms.
// W_g is the per-block work of each network's genesis target, and the only
// constant that differs between networks.
constexpr MonetaryProfile LaunchMonetaryProfile(uint64_t genesis_work) {
    MonetaryProfile profile{};
    profile.boot_shift = 22;
    profile.dust_limit = ATOMS_PER_XPI / 100; // 0.01 XPI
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

// Regtest: the same rules at its genesis target, 0x207fffff, which any
// hash meets half of the time.
constexpr MonetaryProfile kRegtestMonetaryProfile = LaunchMonetaryProfile(2);

// Until a network is selected, which only a test that selects none leaves
// so, the rules are anchored to regtest.
std::atomic<MonetaryNetwork> g_active_monetary_network{
    MonetaryNetwork::Regtest};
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

namespace {
// Fee per cost unit, compared exactly: fee_a / cost_a > fee_b / cost_b when
// fee_a * cost_b > fee_b * cost_a.
bool PaysMorePerCost(const FeeFloorCandidate &a, const FeeFloorCandidate &b) {
    using Wide = unsigned __int128;
    return Wide(a.fee) * b.cost > Wide(b.fee) * a.cost;
}

// Whether a run of candidates whose costs total `total` can form a block,
// given `least`, the member paying the least per cost unit: the others pay a
// rate at least as high, so they meet the floor if it does.
bool RunMeetsFeeFloor(const MonetaryProfile &profile,
                      const MonetaryState &parent, uint64_t block_size_limit,
                      const Int &total, const FeeFloorCandidate &least) {
    return FeeFloorFor(profile, parent, block_size_limit, total)
        .Meets(least.cost, least.fee);
}
} // namespace

void FeeFloorSet::Add(const FeeFloorCandidate &candidate) {
    m_total += candidate.cost;
    if (!m_least || PaysMorePerCost(*m_least, candidate)) {
        m_least = candidate;
    }
}

bool FeeFloorSet::AllKept(const MonetaryProfile &profile,
                          const MonetaryState &parent,
                          uint64_t block_size_limit) const {
    return !m_least || RunMeetsFeeFloor(profile, parent, block_size_limit,
                                        m_total, *m_least);
}

std::vector<bool> SelectAtFeeFloor(
    const MonetaryProfile &profile, const MonetaryState &parent,
    uint64_t block_size_limit,
    const std::vector<FeeFloorCandidate> &candidates) {
    std::vector<size_t> order(candidates.size());
    for (size_t i = 0; i < order.size(); ++i) {
        order[i] = i;
    }
    // Descending fee per cost unit.
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return PaysMorePerCost(candidates[a], candidates[b]);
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
        return RunMeetsFeeFloor(profile, parent, block_size_limit, total[k],
                                candidates[order[k - 1]]);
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
    return std::max<uint64_t>(
        1, AsU64(IndexedAmount(profile, parent, profile.dust_limit,
                               IndexRounding::Up),
                 "indexed dust limit width"));
}

RentRate IndexedRentPerBlock(const MonetaryProfile &profile,
                             const MonetaryState &parent) {
    const Int rent = std::max<Int>(
        1, IndexedAmount(profile, parent,
                         Int(LaunchRentRate(UtxoLifespan()).per_block),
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
        case MonetaryNetwork::Regtest:
            break;
    }
    return kRegtestMonetaryProfile;
}

MonetaryState InitialMonetaryStateFor(MonetaryNetwork network) {
    // R_0 = 42,000,000,000,000 XPI: above 2^64 atoms, hence the u128 field.
    const MonetaryInteger reserve =
        MonetaryInteger(LAUNCH_BOOTSTRAP_RESERVE_XPI) * ATOMS_PER_XPI;
    return GenesisMonetaryState(MonetaryProfileFor(network), reserve);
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

MonetaryInteger NextReference(const MonetaryProfile &profile,
                              const MonetaryInteger &acc,
                              const MonetaryInteger &work) {
    ValidateProfile(profile);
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
    return Isqrt((Int(profile.genesis_tail) * profile.genesis_tail)
                 << profile.ref_shift);
}

uint64_t StateTail(const MonetaryProfile &profile, const MonetaryState &state) {
    ValidateProfile(profile);
    ValidateState(profile, state);
    return MovingTail(profile, WorkInteger(state.prev_work),
                      ReferenceWorkInteger(state.ref_work_acc));
}

MonetaryState GenesisMonetaryState(const MonetaryProfile &profile,
                                   const MonetaryInteger &bootstrap_reserve) {
    ValidateProfile(profile);
    MonetaryState state{};
    state.bootstrap_reserve = ReserveValue(bootstrap_reserve);
    state.tail_subsidy = profile.genesis_tail;
    state.prev_work = profile.genesis_work;
    state.ref_work_acc = ReferenceBytes(WorkInteger(profile.genesis_work)
                                        << profile.ref_shift);
    return InitializeMonetaryGenesis(profile, state, 0);
}

MonetaryState InitializeMonetaryGenesis(const MonetaryProfile &profile,
                                         const MonetaryState &initial,
                                         uint64_t coinbase_native_value) {
    ValidateProfile(profile);
    ValidateState(profile, initial);
    Require(coinbase_native_value == 0, "genesis native issuance");
    Require(initial.tail_subsidy == profile.genesis_tail && initial.prev_work == profile.genesis_work, "genesis anchor mismatch");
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

namespace {
// The part of an issuance step that the next block inherits. It depends on
// the parent state and the block's work, and on nothing a transaction or the
// coinbase claims.
MonetaryState StateStep(const MonetaryProfile &profile,
                        const MonetaryState &parent, const Int &work) {
    const uint64_t bootstrap =
        BootstrapPayment(profile, parent.bootstrap_reserve);
    const MonetaryReserve reserve = parent.bootstrap_reserve - bootstrap;
    // The block's own work enters the average before it sets the next tail;
    // that order is what bounds the tail.
    const Int next = NextReference(
        profile, ReferenceWorkInteger(parent.ref_work_acc), work);
    const uint64_t tail = MovingTail(profile, work, next);
    // history_root stays zero: only the caller holds the block's history
    // frontier and must set it. Copying the parent's root would hide a
    // forgotten update.
    return {reserve, tail, WorkBytes(work), Hash{}, ReferenceBytes(next)};
}
} // namespace

MonetaryState NextMonetaryState(const MonetaryProfile &profile,
                                const MonetaryState &parent,
                                const MonetaryInteger &work) {
    ValidateProfile(profile);
    ValidateState(profile, parent);
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    Require(parent.tail_subsidy == StateTail(profile, parent),
            "parent cached tail mismatch");
    return StateStep(profile, parent, work);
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
    uint64_t coinbase_bytes, uint64_t block_size_limit) {
    // A block that claims nothing passes every claim check, so its transition
    // carries what any coinbase of this size may claim. Work does not enter
    // it.
    const MonetaryTransition t = AdvanceMonetary(
        profile, parent, 1, transactions, 0, 0, coinbase_bytes,
        block_size_limit);
    return {t.subsidy, t.actual_underclaim};
}

MonetaryTransition AdvanceMonetary(const MonetaryProfile &profile,
    const MonetaryState &parent, const MonetaryInteger &work,
    const std::vector<MonetaryOrdinaryTx> &transactions,
    const MonetaryInteger &coinbase_native_outputs,
    const MonetaryInteger &coinbase_native_burn, uint64_t coinbase_bytes,
    uint64_t block_size_limit) {
    ValidateProfile(profile);
    ValidateState(profile, parent);
    Range(work, U256, "work width");
    Require(work != 0, "zero work");
    const uint64_t paid_tail = StateTail(profile, parent);
    Require(parent.tail_subsidy == paid_tail, "parent cached tail mismatch");
    // The dust limit of this block, the unit of its token burns.
    const uint64_t dust_limit = IndexedDustLimit(profile, parent);
    // The fee floor of this block: one rate, fixed by the cost of all of its
    // transactions, that each of them meets. A block of the coinbase alone
    // has no transaction to ask it of.
    std::optional<FeeFloor> fee_floor;
    if (!transactions.empty()) {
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
        Require(tx_fee >= token_burn, "ordinary fee floor");
        Require(fee_floor->Meets(tx.cost, tx_fee - token_burn),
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
    // particular it does not depend on which coins the block spends, and a
    // block owes no charge for its coinbase, header or framing.
    Int burned_fees = remaining - remaining / 2;
    const uint64_t bootstrap = BootstrapPayment(profile, parent.bootstrap_reserve);
    uint64_t subsidy = AsU64(Int(bootstrap) + paid_tail, "subsidy width");
    Int entitlement = CoinbaseEntitlement(subsidy, fee, token_burn);
    Range(entitlement, U128, "coinbase entitlement width");
    Require(coinbase_bytes <= MAX_COINBASE_BYTES, "coinbase size");
    Range(coinbase_native_outputs, U128, "coinbase outputs width");
    Range(coinbase_native_burn, U128, "coinbase burn width");
    Require(coinbase_native_burn <= coinbase_native_outputs,
            "coinbase explicit burn exceeds outputs");
    Require(coinbase_native_outputs <= entitlement, "coinbase overclaim");
    Int underclaim = entitlement - coinbase_native_outputs;
    const MonetaryState next_state = StateStep(profile, parent, work);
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
            underclaim,
            delta,
            burned_total};
}

} // namespace lotus::v2
