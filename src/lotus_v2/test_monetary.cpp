#include "monetary.h"

#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>

using namespace lotus::v2;
using Int = MonetaryInteger;

namespace {
void Check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}
void Reject(const std::function<void()> &fn, const char *message) {
    try { fn(); } catch (const std::invalid_argument &) { return; }
    throw std::runtime_error(message);
}
const MonetaryProfile P{2, 2, 4, 3, 5, 2, 2000, 3, 1000, 200, Hash{9}};
MonetaryState State(uint64_t reserve, uint64_t tail, Int work, uint64_t ema) {
    Hash bytes{};
    for (auto &byte : bytes) {
        byte = static_cast<uint8_t>((work & 255).convert_to<unsigned>());
        work >>= 8;
    }
    return {reserve, tail, bytes, ema};
}
MonetaryTransition Step(const MonetaryState &parent,
                        const std::vector<MonetaryOrdinaryTx> &txs = {},
                        Int payout = 0, Int cb_burn = 0,
                        Int account = 4, Int enforce = 4, Int work = 9) {
    return AdvanceMonetary(P, parent, work, txs, payout, cb_burn,
                           1, 1, account, enforce);
}
void HandCalculated() {
    MonetaryState state = InitializeMonetaryGenesis(P, State(9, 200, 9, 4), 0);
    auto wire = EncodeMonetaryState(state);
    Check(wire[0] == 9 && wire[8] == 200 && wire[16] == 9 &&
          wire[48] == 4, "state wire positions");
    auto decoded = DecodeMonetaryState({wire.begin(), wire.end()});
    Check(decoded.bootstrap_reserve == 9 && decoded.tail_subsidy == 200 &&
          decoded.prev_work[0] == 9 && decoded.ema_block_cost == 4,
          "state wire roundtrip");
    Reject([&] { InitializeMonetaryGenesis(P, state, 1); }, "genesis issuance");
    Reject([&] { DecodeMonetaryState(std::vector<uint8_t>(55)); }, "short state");
    auto block1 = Step(state);
    Check(block1.bootstrap_issued == 2 && block1.subsidy == 202 &&
          block1.state.bootstrap_reserve == 7 && block1.state.tail_subsidy == 200,
          "height-one recurrence");
    uint64_t reserve = 9, issued = 0;
    while (reserve) {
        uint64_t b = std::max<uint64_t>(1, reserve >> 2);
        reserve -= b;
        issued += b;
    }
    Check(issued == 9, "telescoping reserve");
    Check(Step(State(0, 200, 9, 4)).bootstrap_issued == 0, "empty reserve");
    Check(Step(state, {}, 0, 0, 4, 4, 1).state.tail_subsidy == 66,
          "tail low rounding");
    Check(Step(state, {}, 0, 0, 4, 4, 18).state.tail_subsidy == 282,
          "tail isqrt rounding");
    // The largest work a block can have fits the cumulative work only on a
    // chain with none before it.
    auto workless = state;
    workless.chain_work = Hash{};
    Check(Step(workless, {}, 0, 0, 4, 4, (Int(1) << 256) - 1)
              .state.tail_subsidy == 2000, "tail maximum clamp");

    Check(AbsoluteTail(P, 10) == 210 && AbsoluteTail(P, 9) == 200,
          "absolute rounding returns to anchor");
    auto upper = P; upper.tail_max = 300;
    Check(AbsoluteTail(upper, 36) == 300 && AbsoluteTail(upper, 9) == 200,
          "upper clipping recovery");
    auto lower = P; lower.tail_min = 180;
    Check(AbsoluteTail(lower, 1) == 180 && AbsoluteTail(lower, 9) == 200,
          "lower clipping recovery");
    auto wide = P; wide.genesis_tail = UINT64_MAX; wide.tail_max = UINT64_MAX;
    wide.genesis_work = Hash{1};
    Check(AbsoluteTail(wide, (Int(1) << 256) - 1) == UINT64_MAX,
          "wide numerator clamps before narrowing");
    auto zero = P; zero.genesis_work = {};
    Reject([&] { AbsoluteTail(zero, 9); }, "zero genesis anchor");
    zero = P; zero.genesis_tail = 0;
    Reject([&] { AbsoluteTail(zero, 9); }, "zero genesis tail");
    zero = P; zero.tail_min = 0;
    Reject([&] { AbsoluteTail(zero, 9); }, "zero tail lower bound");
    zero.genesis_tail = 0;
    Reject([&] { AbsoluteTail(zero, 9); }, "zero lower bound and anchor");
    auto smallest = P; smallest.tail_min = 1; smallest.genesis_tail = 1;
    smallest.genesis_work = Hash{1};
    Check(AbsoluteTail(smallest, 1) == 1, "positive minimum anchor accepted");
    Reject([&] { Step(State(9, 199, 9, 4)); }, "tampered cached tail");
    Reject([&] { InitializeMonetaryGenesis(P, State(9, 201, 9, 4), 0); },
           "initial anchor mismatch");
    auto saturated = Step(workless, {}, 0, 0, 4, 4, (Int(1) << 256) - 1);
    Reject([&] { Step(saturated.state); }, "cumulative work past 2^256 - 1");
    saturated.state.chain_work = Hash{};
    auto returned = Step(saturated.state);
    Check(returned.subsidy == 2001 && returned.state.tail_subsidy == 200,
          "lag and return from saturation");
    // A transaction's cost is its linear cost: no size surcharge.
    Check(BlockEffectiveCost(5, {3, 4}, P) == 12 &&
          RequiredBlockBurn(8, 4, P) == 6, "P05 cost algebra");
    auto base = Step(State(9, 200, 9, 8), {}, 0, 0, 8, 8);
    auto strict = Step(State(9, 200, 9, 8), {}, 0, 0, 8, 64);
    Check(base.state.ema_block_cost == 8 && strict.state.ema_block_cost == 8 &&
          strict.required_underclaim > base.required_underclaim,
          "frozen accounting versus enforcement");
    MonetaryOrdinaryTx tx{100, 87, 10, 1, 2};
    auto result = Step(state, {tx}, 60);
    Check(result.subsidy == 202 && result.total_fees == 13 &&
          result.token_burn == 6 && result.burned_fees == 4 &&
          result.required_underclaim == 140 &&
          result.actual_underclaim == 145 &&
          result.spendable_supply_delta == 45, "odd fee and token burn once");
    auto explicit_coinbase = Step(state, {tx}, 60, 10);
    auto extra_underclaim = Step(state, {tx}, 50);
    Check(explicit_coinbase.spendable_supply_delta ==
          extra_underclaim.spendable_supply_delta &&
          explicit_coinbase.actual_underclaim == 145,
          "explicit burn versus underclaim");
    Reject([&] { Step(state, {tx}, 66); }, "coinbase overclaim");
    Reject([&] { Step(state, {tx}, 66, 66); },
           "explicit burn cannot fund mandatory underclaim");
    Reject([&] { Step(State(0, 2, 1, 0)); }, "insufficient entitlement");
    Reject([&] { Step(state, {}, 0, 0, 8, 7); },
           "enforcement below frozen accounting");
    Reject([&] { Step(state, {}, 0, 0, 4, 4, 0); }, "zero work");
    Reject([&] { Step(State(0, 200, 0, 0)); }, "zero previous work");
    Reject([&] { Step(State(0, 200, 1, std::numeric_limits<uint64_t>::max()),
                     {}, 0, 0, (Int(1) << 128) - 1, (Int(1) << 128) - 1); },
           "EMA overflow");
    Reject([&] { BlockEffectiveCost((Int(1) << 128) - 1, {1}, P); },
           "block u128 sum overflow");
    auto two_max = Step(State(0, 66, 1, 0),
        {{2 * ((Int(1) << 64) - 1), 0, 1, 0, 0}});
    Check(two_max.total_fees == 2 * ((Int(1) << 64) - 1),
          "u128 fee aggregate above u64");
    Reject([&] { Step(State(0, 66, 1, 0),
        {{(Int(1) << 128) - 1, 0, 1, 0, 0},
         {(Int(1) << 128) - 1, 0, 1, 0, 0}}); },
        "aggregate fee overflow");
    Reject([&] { Step(state, {{10, 5, 1, 0, 6}}); },
           "ordinary explicit burn exceeds outputs");
    Reject([&] { Step(state, {{5, 10, 1, 0, 0}}); },
           "native inflation");
    MonetaryProfile wide_shift = P;
    wide_shift.boot_shift = 10000;
    wide_shift.ema_shift = 10000;
    wide_shift.linear_shift = 10000;
    wide_shift.quad_shift = 10000;
    Check(BlockEffectiveCost(0, {1}, wide_shift) == 1, "large profile shift");
    Check(Step(state).state.bootstrap_reserve == 7, "original profile intact");
}
void NativeTransactionAdapter() {
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    Transaction tx;
    Input spend;
    spend.prev_txid[0] = 1;
    spend.sequence = UINT32_MAX;
    spend.flags = 1;
    spend.witnesses = {BranchWitness{{0x51}, {}, {}}};
    tx.inputs.push_back(spend);
    Output burned;
    burned.flags = 2;
    burned.value = 17;
    burned.branches = {Hash32{}};
    tx.outputs.push_back(burned);
    OrdinaryCandidateEffects effects;
    effects.native_fee = 1000;
    auto accounted = AccountValidatedOrdinary(tx, effects, tx_profile, P);
    std::vector<uint8_t> wire;
    std::string error;
    Check(EncodeTransaction(tx, tx_profile, wire, error), "adapter fixture encode");
    Check(accounted.serialized_bytes == wire.size() &&
          accounted.native_inputs == 1017 && accounted.native_outputs == 17 &&
          accounted.token_outputs == 0 &&
          accounted.explicit_native_burn == 17,
          "native transaction adapter derives framing and burn outputs");
    effects.native_fee = wire.size() - 1;
    Reject([&] { AccountValidatedOrdinary(tx, effects, tx_profile, P); },
           "adapter byte fee floor");
    effects.native_fee = 1000;
    effects.token_output_burn_floor = 1;
    Reject([&] { AccountValidatedOrdinary(tx, effects, tx_profile, P); },
           "adapter token floor mismatch");
    tx.inputs[0].flags = 2;
    tx.inputs[0].witnesses.clear();
    effects.token_output_burn_floor = 0;
    Reject([&] { AccountValidatedOrdinary(tx, effects, tx_profile, P); },
           "adapter rejects coinbase");
}
void MixedTokenBurnAdapter() {
    const TxProfile tx_profile{32, 32, 8, 8192, 16, 8192, 64};
    Transaction tx;
    Input spend;
    spend.prev_txid[0] = 1;
    spend.sequence = UINT32_MAX;
    spend.flags = 1;
    spend.witnesses = {BranchWitness{{0x4e}, {}, {}}};
    tx.inputs = {spend};
    Output native;
    native.flags = 2;
    native.value = 17;
    native.branches = {Hash32{}};
    Output token = native;
    token.flags = 3;
    token.value = 999999;
    token.token_id[0] = 3;
    tx.outputs = {native, token};
    OrdinaryCandidateEffects effects;
    effects.native_fee = 1000;
    effects.token_output_burn_floor = 2 * P.dust_limit;
    const auto record = AccountValidatedOrdinary(tx, effects, tx_profile, P);
    Check(record.native_inputs == 1017 && record.native_outputs == 17 &&
              record.explicit_native_burn == 17 && record.token_outputs == 1,
          "token amounts never enter native accounting");
    const auto state = State(9, 200, 9, 4);
    const auto result =
        AdvanceMonetary(P, state, 9, {record}, 0, 0, 0, 0, 0, 0);
    Check(result.spendable_supply_delta == -1017,
          "token burn does not destroy native token units");
}
// Test-side little-endian writer, independent of the codec under test.
void PutInt(std::vector<uint8_t> &out, Int value, size_t width) {
    for (size_t i = 0; i < width; ++i) {
        out.push_back(static_cast<uint8_t>((value & 255).convert_to<unsigned>()));
        value >>= 8;
    }
    Check(value == 0, "test integer width");
}
// The 132-byte record: the chain's cumulative work is its last field.
std::vector<uint8_t> MovingWire(const Int &reserve, const Int &tail,
                                const Int &work, const Int &acc, const Int &ema,
                                const Int &chain_work = 0) {
    std::vector<uint8_t> wire;
    PutInt(wire, reserve, 16);
    PutInt(wire, tail, 8);
    PutInt(wire, work, 32);
    PutInt(wire, acc, 36);
    PutInt(wire, ema, 8);
    PutInt(wire, chain_work, 32);
    return wire;
}
Int IntOf(std::span<const uint8_t> bytes) {
    Int value = 0;
    for (size_t i = bytes.size(); i > 0; --i) value = (value << 8) + bytes[i - 1];
    return value;
}
std::string Hex(std::span<const uint8_t> bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (uint8_t byte : bytes) { text += digits[byte >> 4]; text += digits[byte & 15]; }
    return text;
}
MonetaryProfile Moving(uint64_t tail, uint32_t ref_shift, const Int &work,
                       uint32_t boot_shift = 22) {
    MonetaryProfile p{boot_shift, 10, uint64_t{1} << 34, 32, 32, 0, 0, 10'000,
                      1000, tail, Hash{}, ref_shift, 0};
    Int value = work;
    for (auto &byte : p.genesis_work) {
        byte = static_cast<uint8_t>((value & 255).convert_to<unsigned>());
        value >>= 8;
    }
    return p;
}
// Tail formula version 2 on the accepted constants (P06, 2026-12-05).
void MovingReference() {
    const Int work = Int("1800000641450944");
    const uint64_t tail = 2'400'000ULL * ATOMS_PER_XPI;
    const MonetaryProfile &launch = MonetaryProfileFor(MonetaryNetwork::Mainnet);
    Check(launch.boot_shift == 22 && launch.ref_shift == 19 &&
          launch.genesis_tail == tail && launch.index_tail == 7'000'000'000ULL &&
          IntOf(launch.genesis_work) == work && launch.tail_min == 0 &&
          launch.tail_max == 0 && TailFormulaVersion(launch) == 2 &&
          MonetaryRecordBytes(launch) == 132, "accepted mainnet constants");
    const MonetaryProfile &testnet = MonetaryProfileFor(MonetaryNetwork::Testnet);
    Check(testnet.ref_shift == 19 && testnet.genesis_tail == tail &&
          IntOf(testnet.genesis_work) == Int("4295032833"),
          "testnet uses the accepted constants at its own genesis work");
    Check(TailFormulaVersion(MonetaryProfileFor(MonetaryNetwork::Development)) == 1,
          "development profile keeps formula version 1");
    const MonetaryState genesis = InitialMonetaryStateFor(MonetaryNetwork::Mainnet);
    const Int reserve = Int("42000000000000000000");
    const auto wire = EncodeMonetaryState(genesis);
    // The genesis state's chain work is the genesis block's own work.
    Check(wire.size() == 132 &&
          std::vector<uint8_t>(wire.begin(), wire.end()) ==
              MovingWire(reserve, tail, work, work << 19, Int(1) << 34, work),
          "132-byte genesis record");
    Check(DecodeMonetaryState({wire.begin(), wire.end()}) == genesis,
          "132-byte record round trip");
    Check(StateTail(launch, genesis) == tail, "T_0 is the base tail");
    Check(EncodeMonetaryState(InitialMonetaryStateFor(MonetaryNetwork::Development))
              .size() == 88, "development record is 88 bytes");
    // Steady work pays the base tail at any level.
    for (const Int mult : {Int(1), Int(1000), Int(1000000000)}) {
        Check(MovingTail(launch, work * mult, (work * mult) << 19) == tail,
              "steady work pays the base tail");
    }
    // Hard ceiling: 724 times the base tail at any work.
    const Int ceiling = TailCeiling(launch);
    Check(ceiling > Int(724) * tail && ceiling < Int(725) * tail, "724x ceiling");
    for (const Int w : {Int(1), (Int(1) << 19) - 1, Int(1) << 19, (Int(1) << 20) - 1,
                        Int(1) << 200, (Int(1) << 256) - 1}) {
        for (const Int acc : {Int(1) << 19, Int(work << 19)}) {
            Check(MovingTail(launch, w, NextReference(launch, acc, w)) <= ceiling,
                  "tail never exceeds the ceiling");
        }
    }
    // The reference never reaches zero.
    Int acc = Int(1) << 19;
    for (int i = 0; i < 1000; ++i) {
        acc = NextReference(launch, acc, 1);
        Check((acc >> 19) >= 1, "reference stays positive");
    }
    // One issuance step from genesis: B_0 = R_0 >> 22, T_0 = T_g.
    const auto block1 = AdvanceMonetary(launch, genesis, work, {}, 0, 0, 300, 1,
                                        2000, 2000);
    Check(block1.bootstrap_issued == 10'013'580'322'265ULL &&
          block1.subsidy == 10'013'580'322'265ULL + tail &&
          block1.state.tail_subsidy == tail &&
          block1.state.bootstrap_reserve == genesis.bootstrap_reserve - 10'013'580'322'265ULL &&
          block1.state.ref_work_acc == genesis.ref_work_acc &&
          block1.state.HasMovingReference(), "first moving-reference step");
    // A 100-fold rise in work pays just under ten times the base tail.
    const auto leap = AdvanceMonetary(launch, genesis, work * 100, {}, 0, 0, 300,
                                      1, 2000, 2000);
    Check(leap.state.tail_subsidy > Int(999) * tail / 100 &&
          leap.state.tail_subsidy < Int(10) * tail, "tail follows a rise in work");
    Check(StateTail(launch, leap.state) == leap.state.tail_subsidy,
          "cached tail matches the carried reference");
    // Layout and formula must agree.
    Reject([&] { StateTail(launch, State(9, 200, 9, 4)); },
           "88-byte record under a moving-reference profile");
    Reject([&] { StateTail(P, genesis); },
           "132-byte record under the fixed-reference profile");
    Reject([&] { AbsoluteTail(launch, 9); }, "fixed formula under version 2");
    Reject([&] { MovingTail(P, 9, 9); }, "moving formula under version 1");
    auto tampered = genesis; tampered.tail_subsidy += 1;
    Reject([&] { AdvanceMonetary(launch, tampered, work, {}, 0, 0, 300, 1, 2000,
                                 2000); }, "tampered moving tail");
    tampered = genesis; tampered.ref_work_acc[0] ^= 1;
    Reject([&] { InitializeMonetaryGenesis(launch, tampered, 0); },
           "genesis reference mismatch");
    auto bounded = launch; bounded.tail_max = 1;
    Reject([&] { ValidateMonetaryProfile(bounded); }, "version 2 has no clip");
    auto wide_shift = launch; wide_shift.ref_shift = 33;
    Reject([&] { ValidateMonetaryProfile(wide_shift); }, "reference shift range");
    auto wide_work = launch; wide_work.genesis_work[16] = 1;
    Reject([&] { ValidateMonetaryProfile(wide_work); }, "W_g below 2^128");
    // C16a: the largest subsidy must fit the per-amount limit.
    Reject([&] { GenesisMonetaryState(launch, Int(1) << 100, 1); },
           "first bootstrap payment above the per-amount limit");
    Reject([&] { DecodeMonetaryState(std::vector<uint8_t>(132)); },
           "zero work in a 132-byte record");
    auto zero_acc = MovingWire(1, 1, 1, 0, 1);
    Reject([&] { DecodeMonetaryState(zero_acc); }, "zero reference work");
    auto with_history = MovingWire(1, 2, 3, 4, 5);
    with_history.resize(164, 7);
    const auto decoded = DecodeMonetaryState(with_history);
    Check(decoded.history_root == [] { Hash h; h.fill(7); return h; }() &&
          decoded.ema_block_cost == 5 && decoded.ref_work_acc[0] == 4,
          "164-byte record with history root");
    // The committed form is what the state root hashes: a moving-reference
    // state is 164 bytes whether or not its history root is zero, and the
    // decoder inverts it.
    Check(EncodeCommittedMonetaryState(decoded) == with_history,
          "committed form round trip");
    const auto no_history = DecodeMonetaryState(MovingWire(1, 2, 3, 4, 5));
    const auto committed_zero = EncodeCommittedMonetaryState(no_history);
    Check(committed_zero.size() == 164 &&
              std::vector<uint8_t>(committed_zero.begin() + 132,
                                   committed_zero.end()) ==
                  std::vector<uint8_t>(32, 0) &&
              DecodeMonetaryState(committed_zero) == no_history,
          "committed form with a zero history root");
    MonetaryState fixed = State(9, 200, 9, 4);
    Check(EncodeCommittedMonetaryState(fixed).size() == 88,
          "fixed-reference committed form without a history root");
    fixed.history_root.fill(3);
    Check(EncodeCommittedMonetaryState(fixed).size() == 120 &&
              DecodeMonetaryState(EncodeCommittedMonetaryState(fixed)) == fixed,
          "fixed-reference committed form with a history root");
    MonetaryState too_wide = State(9, 200, 9, 4);
    too_wide.bootstrap_reserve = MonetaryReserve(1) << 64;
    Reject([&] { EncodeMonetaryState(too_wide); }, "88-byte reserve width");
}
std::vector<uint8_t> Unhex(const std::string &text) {
    std::vector<uint8_t> out;
    auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        out.push_back(static_cast<uint8_t>(digit(text[i]) * 16 + digit(text[i + 1])));
    }
    return out;
}
// The subsidy index (P05) on the accepted constants.
void SubsidyIndexRules() {
    const MonetaryProfile &launch = MonetaryProfileFor(MonetaryNetwork::Mainnet);
    const Int work = Int("1800000641450944");
    const uint64_t anchor = 7'000ULL * ATOMS_PER_XPI;
    Check(UsesSubsidyIndex(launch) && launch.index_tail == anchor &&
          !UsesSubsidyIndex(P), "only the launch profiles index fees");
    // Block 1: S = B_0 + T_g at W_g, I about 1,773 and sqrt(I) about 42.1.
    const MonetaryState genesis = InitialMonetaryStateFor(MonetaryNetwork::Mainnet);
    const FeeIndex first = SubsidyIndex(launch, genesis);
    Check(first.subsidy == 10'013'580'322'265ULL + launch.genesis_tail &&
          first.work == work, "launch index");
    // The relay rate: one integer per tip, 14,800 atoms per 1,000 cost units
    // at E = E_min where the subsidy per unit of work is that of block 1,
    // scaling with the square root of that ratio.
    const uint64_t reference = IndexReferenceSubsidy(launch);
    Check(reference == first.subsidy &&
              IndexReferenceSubsidy(MonetaryProfileFor(MonetaryNetwork::Testnet)) == reference &&
              IndexReferenceSubsidy(MonetaryProfileFor(MonetaryNetwork::RegtestLaunch)) == reference,
          "the reference subsidy is what block 1 pays");
    Reject([] { IndexReferenceSubsidy(P); },
           "the development profile has no reference subsidy");
    // At genesis the work is the reference work, so the factor is 1.
    const uint64_t limit = 32'000'000;
    Check(IndexedRelayRates(launch, genesis, limit, 0).rate_per_kcu == 14'800 &&
              IndexedRelayRates(launch, genesis, limit, 0).floor_per_kcu == 3'700 &&
              FeeFloorBaseRate(launch, genesis) == 3'700 &&
              IndexedDustLimit(launch, genesis) == 10'000 &&
              Int(IndexedRentPerBlock(launch, genesis).per_block) == Int(1) << INDEXED_RENT_SHIFT &&
              IndexedAmount(launch, genesis, 1000, IndexRounding::Down) == 1000,
          "indexed amounts at block 1");
    // A state whose reference is a quarter of its work: the tail doubles,
    // and the factor is sqrt(S / S_ref / 4).
    {
        MonetaryState quarter = genesis;
        Int acc = (work / 4) << launch.ref_shift;
        for (auto &byte : quarter.ref_work_acc) {
            byte = static_cast<uint8_t>((acc & 255).convert_to<unsigned>());
            acc >>= 8;
        }
        quarter.tail_subsidy = StateTail(launch, quarter);
        Check(quarter.tail_subsidy == 2 * launch.genesis_tail, "tail at four times the reference");
        const Int s = Int(10'013'580'322'265ULL) + 2 * launch.genesis_tail;
        const Int k = FEE_FLOOR_BASE_PER_KCU;
        Int root = sqrt(k * k * s * (work / 4) / work / reference);
        if (root * root < k * k * s * (work / 4) / work / reference) ++root;
        Check(FeeFloorBaseRate(launch, quarter) == root &&
                  FeeFloorBaseRate(launch, quarter) == 2'021 &&
                  IndexedRelayRates(launch, quarter, limit, 0).rate_per_kcu == 8'084 &&
                  IndexedRelayRates(launch, quarter, limit, 0).floor_per_kcu == 2'021,
              "the rates at four times the reference work");
        Check(IndexedDustLimit(launch, quarter) == 5'462, "dust rounds up");
    }
    Reject([&] { IndexedRelayRates(P, genesis, limit, 0); },
           "unindexed profile has no relay rate");
    // The token burn: twice the block's dust limit for each token output.
    Check(TokenOutputBurn(10'000, 0) == 0 && TokenOutputBurn(10'000, 1) == 20'000 &&
              TokenOutputBurn(4'398, 3) == 26'388,
          "token burn");
    // The relay fee: the token burn plus the cost at the rate, rounded up once.
    Check(IndexedRelayFee(1'000'000, 14'800, 3700, 20'000, 0, 10'000) == 14'800'000 + 20'000 &&
              IndexedRelayFee(830, 14'800, 3700, 0, 0, 10'000) == 12'284 &&
              IndexedRelayFee(1, 1, 1, 0, 0, 10'000) == 1 &&
              IndexedRelayFee(0, 14'800, 3700, 40'000, 0, 10'000) == 40'000,
          "relay fee");
    // Each coin removed takes the dust limit off the cost part, down to a
    // quarter of it (rounded up) and never off the token burn. A hundred
    // keyhash coins into one cost 61,922 cu: 916,446 atoms undiscounted.
    Check(IndexedFloorFee(61'922, 3'700) == 229'112 &&
              IndexedFloorFee(1, 1) == 1 && IndexedFloorFee(0, 3'700) == 0 &&
              IndexedRelayFee(1'358, 14'800, 3700, 0, 1, 10'000) == 20'099 - 10'000 &&
              IndexedRelayFee(61'922, 14'800, 3700, 0, 68, 10'000) == 916'446 - 680'000 &&
              IndexedRelayFee(61'922, 14'800, 3700, 0, 69, 10'000) == 229'112 &&
              IndexedRelayFee(61'922, 14'800, 3700, 0, 99, 10'000) == 229'112 &&
              IndexedRelayFee(61'922, 14'800, 3700, 60'000, 99, 10'000) == 60'000 + 229'112 &&
              IndexedRelayFee(1, 1, 1, 0, 1, 10'000) == 1,
          "relay fee discount for coins removed");
    Reject([&] { IndexedRelayFee(1, 0, 0, 0, 0, 10'000); }, "the relay rate is at least 1");
    // The fee floor. S is the subsidy of block 1 and K = 64,000,000 cost
    // units, the capacity at a 32 MB limit.
    {
        const Int S = first.subsidy, K = 2 * Int(limit);
        const auto power = [](Int x, unsigned n) {
            Int r = 1;
            while (n-- > 0) r *= x;
            return r;
        };
        // An empty block: the base rate exactly.
        const FeeFloor empty = FeeFloorFor(launch, genesis, limit, 0);
        Check(empty.numerator == 3'700 * power(K, 10) &&
                  empty.denominator == 1'000 * power(K, 10) &&
                  empty.rate_per_kcu == 3'700 && empty.Fee(830) == 3'071 &&
                  empty.Fee(0) == 0 && empty.Fee(1) == 4,
              "fee floor of an empty block");
        // The definition, at several fills: M = base K^10 + 2000 S C^9.
        for (const Int &cost : std::vector<Int>{Int(830), Int(K / 100), Int(K / 10), Int(K / 4),
                                               Int(K / 2), K, Int(2 * K)}) {
            const FeeFloor floor = FeeFloorFor(launch, genesis, limit, cost);
            const Int m = 3'700 * power(K, 10) + 2'000 * S * power(cost, 9);
            const Int d = 1'000 * power(K, 10);
            Check(floor.numerator == m && floor.denominator == d &&
                      floor.rate_per_kcu == (1'000 * m + d - 1) / d &&
                      floor.Fee(830) == (830 * m + d - 1) / d,
                  "fee floor definition");
            const Int owed = floor.Fee(830);
            Check(floor.Meets(830, owed) && !floor.Meets(830, owed - 1) &&
                      floor.Meets(0, 0),
                  "a fee meets the floor exactly from the rounded-up amount");
        }
        // By hand, for the standard payment of 830 cost units. Any
        // transaction in the block makes the fullness term positive, and the
        // requirement rounds up: 3,071 atoms exactly at the base rate
        // becomes 3,072.
        Check(FeeFloorFor(launch, genesis, limit, 830).Fee(830) == 3'072 &&
                  FeeFloorFor(launch, genesis, limit, 6'400'000).Fee(830) == 3'072 &&
                  FeeFloorFor(launch, genesis, limit, 16'000'000).Fee(830) == 4'300 &&
                  FeeFloorFor(launch, genesis, limit, 32'000'000).Fee(830) == 631'933 &&
                  FeeFloorFor(launch, genesis, limit, 64'000'000).Fee(830) == 321'980'311 &&
                  FeeFloorFor(launch, genesis, limit, 32'000'000).rate_per_kcu == 761'365 &&
                  FeeFloorFor(launch, genesis, limit, 64'000'000).rate_per_kcu == 387'928'086,
              "fee floor by hand");
        // A full block owes the base rate on its cost and two subsidies.
        Check(FeeFloorFor(launch, genesis, limit, K).Fee(64'000'000) ==
                  2 * S + 3'700 * K / 1'000,
              "a full block owes two subsidies above the base rate");
        // A larger limit makes the same block emptier, never dearer.
        Check(FeeFloorFor(launch, genesis, 2 * limit, 32'000'000).Fee(830) <
                  FeeFloorFor(launch, genesis, limit, 32'000'000).Fee(830),
              "the floor falls as the limit grows");
        // Monotone in the block's cost: a transaction added to a block
        // never lowers what any transaction in it owes.
        uint64_t seed = 0x9e3779b97f4a7c15ULL;
        const auto next = [&seed] {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            return seed;
        };
        for (int i = 0; i < 2'000; ++i) {
            const uint64_t size = 1 + next() % (uint64_t{1} << (1 + next() % 40));
            const Int a = next() % (4 * size + 1), b = a + next() % (size + 1);
            const uint64_t c = next() % (uint64_t{1} << (1 + next() % 30));
            const FeeFloor low = FeeFloorFor(launch, genesis, size, a);
            const FeeFloor high = FeeFloorFor(launch, genesis, size, b);
            Check(low.denominator == high.denominator &&
                      low.numerator <= high.numerator &&
                      low.Fee(c) <= high.Fee(c) &&
                      low.rate_per_kcu <= high.rate_per_kcu,
                  "the floor never falls as the block's cost grows");
        }
        // Choosing a block's transactions: the longest run, in descending
        // fee per cost unit, whose last member meets the floor at the run's
        // total cost. Every member of it then meets the floor, the block it
        // makes is valid, and one more transaction would not be.
        for (int i = 0; i < 400; ++i) {
            const uint64_t size = 500 + next() % 20'000;
            const Int capacity = Int(2) * size;
            std::vector<FeeFloorCandidate> offered(next() % 12);
            for (FeeFloorCandidate &tx : offered) {
                tx.cost = 1 + next() % (size / 2);
                // From nothing to more than a full block asks.
                const Int most = FeeFloorFor(launch, genesis, size, capacity).Fee(tx.cost);
                tx.fee = (most * (next() % 1200) / 1000 >> (next() % 40)).convert_to<uint64_t>();
            }
            const std::vector<bool> kept = SelectAtFeeFloor(launch, genesis, size, offered);
            Int total = 0;
            std::vector<MonetaryOrdinaryTx> block;
            for (size_t k = 0; k < offered.size(); ++k) {
                if (!kept[k]) continue;
                total += offered[k].cost;
                MonetaryOrdinaryTx tx;
                tx.native_inputs = offered[k].fee;
                tx.serialized_bytes = 1;
                tx.cost = offered[k].cost;
                block.push_back(tx);
            }
            bool all_meet = true, one_more = false;
            for (size_t k = 0; k < offered.size(); ++k) {
                if (kept[k]) {
                    all_meet = all_meet && FeeFloorFor(launch, genesis, size, total)
                                               .Meets(offered[k].cost, offered[k].fee);
                    continue;
                }
                // A transaction left out pays no better than any kept one,
                // and the best of those left out cannot be added.
                bool best = true;
                for (size_t j = 0; j < offered.size(); ++j) {
                    using Wide = unsigned __int128;
                    const bool better = Wide(offered[j].fee) * offered[k].cost >
                                        Wide(offered[k].fee) * offered[j].cost;
                    best = best && (kept[j] || !better);
                    Check(!kept[j] || !(Wide(offered[k].fee) * offered[j].cost >
                                        Wide(offered[j].fee) * offered[k].cost),
                          "a transaction left out pays no better than one kept");
                }
                one_more = one_more ||
                           (best && FeeFloorFor(launch, genesis, size, total + offered[k].cost)
                                        .Meets(offered[k].cost, offered[k].fee));
            }
            Check(all_meet, "every chosen transaction meets the floor of the block");
            Check(!one_more, "the choice is the longest run");
            AdvanceMonetary(launch, genesis, work, block, 0, 0, 300, 2, 2000, 2000, size);
        }
        Check(SelectAtFeeFloor(launch, genesis, limit, {}).empty(), "no transaction, no choice");
        Reject([&] { FeeFloorFor(launch, genesis, 0, 1); }, "zero block size limit");
        Reject([&] { FeeFloorFor(P, genesis, limit, 1); },
               "the development profile has no fee floor");
        // The relay rate is four times the floor at recent fullness, rounded
        // down; the floor rate it clamps discounts at is rounded up.
        const RelayRates quiet = IndexedRelayRates(launch, genesis, limit, 600);
        const RelayRates half = IndexedRelayRates(launch, genesis, limit, 32'000'000);
        Check(quiet.rate_per_kcu == 14'800 && quiet.floor_per_kcu == 3'701 &&
                  half.rate_per_kcu == 3'045'459 && half.floor_per_kcu == 761'365,
              "relay rates follow the floor");
    }
    // A block on a launch profile: every transaction pays the floor for its
    // cost, at the cost of the whole block; half of the fees burn.
    const auto block1 =
        AdvanceMonetary(launch, genesis, work, {}, 0, 0, 300, 1, 2000, 2000);
    Check(block1.required_underclaim == 0 && block1.subsidy == first.subsidy,
          "coinbase-only block");
    const Int huge = Int(launch.ema_min) * 1000;
    // Two transactions of 830 cost units: 3,072 atoms each (3,071 and a
    // fraction, rounded up).
    const MonetaryOrdinaryTx exact_fee{1000 + 3'072, 1000, 287, 0, 0, 830};
    const MonetaryOrdinaryTx one_short{1000 + 3'071, 1000, 287, 0, 0, 830};
    const MonetaryOrdinaryTx unpaid{1000, 1000, 287, 0, 0, 830};
    const auto paid = AdvanceMonetary(launch, genesis, work, {exact_fee, exact_fee},
                                      first.subsidy + 3'072, 0, 300, 2, huge, huge,
                                      limit);
    Check(paid.required_underclaim == 0 && paid.total_fees == 6'144 &&
              paid.burned_fees == 3'072 && paid.actual_underclaim == 0,
          "a block whose transactions pay the floor");
    Reject([&] { AdvanceMonetary(launch, genesis, work, {exact_fee, one_short}, 0, 0,
                                 300, 2, huge, huge, limit); },
           "one atom below the floor");
    Reject([&] { AdvanceMonetary(launch, genesis, work, {exact_fee, unpaid}, 0, 0, 300,
                                 2, huge, huge, limit); },
           "a transaction that pays nothing");
    Reject([&] { AdvanceMonetary(launch, genesis, work, {exact_fee}, 0, 0, 300, 2,
                                 huge, huge); },
           "a block with transactions needs its size limit");
    Reject([&] { AdvanceMonetary(launch, genesis, work, {exact_fee, exact_fee},
                                 first.subsidy + 3'073, 0, 300, 2, huge, huge, limit); },
           "the coinbase claims at most the subsidy and half the fees");
    Check(CoinbaseAllowanceFor(launch, genesis, {exact_fee, exact_fee}, 300, 0, huge,
                               limit)
                  .max_claim == first.subsidy + 3'072,
          "claim allowance is the subsidy plus half the fees");
    // The floor is the block's: a transaction that fills a quarter of the
    // capacity raises what the small one beside it owes to 4,300 atoms.
    {
        const uint64_t big_cost = 16'000'000 - 830;
        const Int big_fee = FeeFloorFor(launch, genesis, limit, 16'000'000).Fee(big_cost);
        Check(big_fee == 82'872'727, "what the large transaction owes");
        const MonetaryOrdinaryTx big{1000 + big_fee, 1000, 7'999'585, 0, 0, big_cost};
        const MonetaryOrdinaryTx small{1000 + 4'300, 1000, 287, 0, 0, 830};
        const MonetaryOrdinaryTx small_short{1000 + 4'299, 1000, 287, 0, 0, 830};
        AdvanceMonetary(launch, genesis, work, {big, small}, 0, 0, 300, 2, huge, huge,
                        limit);
        Reject([&] { AdvanceMonetary(launch, genesis, work, {big, small_short}, 0, 0,
                                     300, 2, huge, huge, limit); },
               "the floor rises with the block's cost");
        Reject([&] { AdvanceMonetary(launch, genesis, work, {big, exact_fee}, 0, 0, 300,
                                     2, huge, huge, limit); },
               "the quiet fee is not enough in a fuller block");
        // At four times the limit the same block is a sixteenth full and
        // the small transaction's floor is back at the base.
        AdvanceMonetary(launch, genesis, work, {big, exact_fee}, 0, 0, 300, 2, huge,
                        huge, 4 * limit);
    }
    // The coinbase has a size limit of its own.
    AdvanceMonetary(launch, genesis, work, {}, 0, 0, MAX_COINBASE_BYTES, 1, 2000, 2000);
    Reject([&] { AdvanceMonetary(launch, genesis, work, {}, 0, 0, MAX_COINBASE_BYTES + 1,
                                 1, 2000, 2000); },
           "coinbase over the size limit");
    // The token burn is still owed by a transaction in a block.
    const MonetaryOrdinaryTx token{1000 + 2 * launch.dust_limit - 1, 1000, 250, 1, 0};
    Reject([&] { AdvanceMonetary(launch, genesis, work, {token}, 0, 0, 300, 2,
                                 4000, 4000, limit); },
           "token burn floor");
    // The floor is owed beyond the token burn, not out of it.
    const MonetaryOrdinaryTx token_paid{1000 + 2 * launch.dust_limit + 3'072, 1000, 287, 1, 0, 830};
    const MonetaryOrdinaryTx token_short{1000 + 2 * launch.dust_limit + 3'071, 1000, 287, 1, 0, 830};
    Check(AdvanceMonetary(launch, genesis, work, {token_paid}, 0, 0, 300, 2, 4000, 4000,
                          limit).token_burn == 2 * launch.dust_limit,
          "token burn and floor together");
    Reject([&] { AdvanceMonetary(launch, genesis, work, {token_short}, 0, 0, 300, 2,
                                 4000, 4000, limit); },
           "the token burn does not pay the floor");
    // The burn is twice the dust limit of the block, which follows the
    // index: where the limit is 5,462 a token output burns 10,924.
    {
        MonetaryState quarter = genesis;
        Int acc = (work / 4) << launch.ref_shift;
        for (auto &byte : quarter.ref_work_acc) {
            byte = static_cast<uint8_t>((acc & 255).convert_to<unsigned>());
            acc >>= 8;
        }
        quarter.tail_subsidy = StateTail(launch, quarter);
        // No cost, so no floor: only the burn is at issue here.
        const MonetaryOrdinaryTx exact{1000 + 10'924, 1000, 250, 1, 0};
        const MonetaryOrdinaryTx short_by_one{1000 + 10'923, 1000, 250, 1, 0};
        Check(AdvanceMonetary(launch, quarter, work, {exact}, 0, 0, 300, 2, 4000, 4000,
                              limit)
                      .token_burn == 10'924,
              "token burn at the block's dust limit");
        Reject([&] { AdvanceMonetary(launch, quarter, work, {short_by_one}, 0, 0, 300, 2,
                                     4000, 4000, limit); },
               "token burn floor at the block's dust limit");
    }
}
MonetaryProfile Indexed(std::istream &in) {
    uint64_t tg, idx; uint32_t k, boot; Int wg;
    in >> tg >> k >> wg >> boot >> idx;
    auto profile = Moving(tg, k, wg, boot);
    profile.index_tail = idx;
    return profile;
}
// Differential rows for check_reference.py: the P05 fee rules.
void FeeVectors() {
    std::string op;
    while (std::cin >> op) {
        try {
            if (op == "quote") {
                // The relay fee of one transaction: its rate and what it owes.
                const auto profile = Indexed(std::cin);
                std::string tip; uint64_t cost, limit; unsigned tokens, removed;
                Int recent;
                std::cin >> tip >> cost >> tokens >> removed >> limit >> recent;
                const MonetaryState state = DecodeMonetaryState(Unhex(tip));
                const RelayRates rates = IndexedRelayRates(profile, state, limit, recent);
                const uint64_t dust = IndexedDustLimit(profile, state);
                std::cout << rates.rate_per_kcu << ' ' << rates.floor_per_kcu << ' '
                          << IndexedRelayFee(cost, rates.rate_per_kcu, rates.floor_per_kcu,
                                             TokenOutputBurn(dust, tokens),
                                             removed, dust) << ' '
                          << dust << ' '
                          << Int(IndexedRentPerBlock(profile, state).per_block) << '\n';
            } else if (op == "floor") {
                // The fee floor of a block and what one transaction owes.
                const auto profile = Indexed(std::cin);
                std::string parent_hex; uint64_t limit, cost; Int block_cost;
                std::cin >> parent_hex >> limit >> block_cost >> cost;
                const FeeFloor floor = FeeFloorFor(
                    profile, DecodeMonetaryState(Unhex(parent_hex)), limit, block_cost);
                std::cout << floor.numerator << ' ' << floor.denominator << ' '
                          << floor.rate_per_kcu << ' ' << floor.Fee(cost) << '\n';
            } else if (op == "block") {
                const auto profile = Indexed(std::cin);
                std::string parent_hex; Int work, enforce, account;
                Int payout, cb_burn; uint64_t cb_bytes, prefix, limit; size_t count;
                std::cin >> parent_hex >> work >> enforce >> account
                         >> payout >> cb_burn >> cb_bytes >> prefix >> limit >> count;
                std::vector<MonetaryOrdinaryTx> txs;
                for (size_t i = 0; i < count; ++i) {
                    Int in, out, burn; uint64_t bytes, cost; unsigned tokens;
                    std::cin >> in >> out >> bytes >> tokens >> burn >> cost;
                    txs.push_back({in, out, bytes, static_cast<uint16_t>(tokens), burn,
                                   cost});
                }
                const auto parent = DecodeMonetaryState(Unhex(parent_hex));
                const auto r = AdvanceMonetary(profile, parent, work, txs, payout, cb_burn,
                                               cb_bytes, prefix, account, enforce, limit);
                const auto wire = EncodeMonetaryState(r.state);
                std::cout << Hex({wire.data(), wire.size()}) << ' ' << r.bootstrap_issued
                          << ' ' << r.subsidy << ' ' << r.total_fees << ' ' << r.token_burn
                          << ' ' << r.burned_fees << ' ' << r.required_underclaim << ' '
                          << r.actual_underclaim << ' ' << r.spendable_supply_delta << '\n';
            } else {
                throw std::runtime_error("unknown vector operation");
            }
        } catch (const std::invalid_argument &) {
            std::cout << "ERR\n";
        }
    }
}
// Differential rows for check_reference.py, one operation per line.
void MovingVectors() {
    std::string op;
    while (std::cin >> op) {
        try {
            if (op == "tail") {
                uint64_t tg; uint32_t k; Int wg, work, acc;
                std::cin >> tg >> k >> wg >> work >> acc;
                std::cout << MovingTail(Moving(tg, k, wg), work, acc) << '\n';
            } else if (op == "next") {
                uint64_t tg; uint32_t k; Int wg, acc, work;
                std::cin >> tg >> k >> wg >> acc >> work;
                std::cout << NextReference(Moving(tg, k, wg), acc, work) << '\n';
            } else if (op == "root") {
                std::string chain_hex, utxo_hex, history_hex; uint64_t height;
                Int reserve, tail, work, acc, ema;
                std::cin >> chain_hex >> height >> utxo_hex >> history_hex
                         >> reserve >> tail >> work >> acc >> ema;
                const auto chain = Unhex(chain_hex), utxo = Unhex(utxo_hex),
                           history = Unhex(history_hex);
                if (chain.size() != 32 || utxo.size() != 32 ||
                    history.size() != 32)
                    throw std::invalid_argument("hash width");
                Hash chain_id{}, utxo_root{};
                std::copy(chain.begin(), chain.end(), chain_id.begin());
                std::copy(utxo.begin(), utxo.end(), utxo_root.begin());
                auto committed = DecodeMonetaryState(
                    MovingWire(reserve, tail, work, acc, ema));
                std::copy(history.begin(), history.end(),
                          committed.history_root.begin());
                const Hash root =
                    StateRoot(chain_id, height, utxo_root, committed);
                std::cout << Hex({root.data(), root.size()}) << '\n';
            } else if (op == "enc") {
                Int reserve, tail, work, acc, ema;
                std::cin >> reserve >> tail >> work >> acc >> ema;
                const auto state = DecodeMonetaryState(MovingWire(reserve, tail, work, acc, ema));
                const auto wire = EncodeMonetaryState(state);
                std::cout << Hex({wire.data(), wire.size()}) << '\n';
            } else if (op == "adv") {
                uint64_t tg; uint32_t k, boot; Int wg, reserve, tail, prev, acc, ema, work;
                std::cin >> tg >> k >> wg >> boot >> reserve >> tail >> prev >> acc >> ema >> work;
                const auto profile = Moving(tg, k, wg, boot);
                const auto parent = DecodeMonetaryState(MovingWire(reserve, tail, prev, acc, ema));
                const auto r = AdvanceMonetary(profile, parent, work, {}, 0, 0, 300, 1, 2000, 2000);
                const auto wire = EncodeMonetaryState(r.state);
                std::cout << Hex({wire.data(), wire.size()}) << ' '
                          << r.bootstrap_issued << ' ' << r.subsidy << '\n';
            } else {
                throw std::runtime_error("unknown vector operation");
            }
        } catch (const std::invalid_argument &) {
            std::cout << "ERR\n";
        }
    }
}
void Vectors() {
    uint64_t r, t, w, e, work, fee, bytes, tokens, burn, payout, cb_burn;
    uint64_t cb_bytes, prefix, account, enforce;
    while (std::cin >> r >> t >> w >> e >> work >> fee >> bytes >> tokens >> burn
                    >> payout >> cb_burn >> cb_bytes >> prefix >> account >> enforce) {
        try {
            Check(tokens <= 65535, "vector token count");
            MonetaryOrdinaryTx tx{fee + 100, 100, bytes,
                                  static_cast<uint16_t>(tokens), burn};
            auto result = AdvanceMonetary(P, State(r, t, w, e), work,
                {tx}, payout, cb_burn, cb_bytes, prefix, account, enforce);
            std::cout << uint64_t(result.state.bootstrap_reserve) << ' '
                      << result.state.tail_subsidy << ' '
                      << static_cast<unsigned>(result.state.prev_work[0]) << ' '
                      << result.state.ema_block_cost << ' '
                      << result.bootstrap_issued << ' ' << result.subsidy << ' '
                      << result.total_fees << ' ' << result.token_burn << ' '
                      << result.burned_fees << ' ' << result.required_underclaim
                      << ' ' << result.actual_underclaim << ' '
                      << result.spendable_supply_delta << '\n';
        } catch (const std::invalid_argument &) {
            std::cout << "ERR\n";
        }
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--vectors") {
            Vectors();
            return EXIT_SUCCESS;
        }
        if (argc == 2 && std::string(argv[1]) == "--moving-vectors") {
            MovingVectors();
            return EXIT_SUCCESS;
        }
        if (argc == 2 && std::string(argv[1]) == "--fee-vectors") {
            FeeVectors();
            return EXIT_SUCCESS;
        }
        HandCalculated();
        MovingReference();
        SubsidyIndexRules();
        NativeTransactionAdapter();
        MixedTokenBurnAdapter();
        std::cout << "monetary arithmetic checks passed\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return EXIT_FAILURE;
    }
}
