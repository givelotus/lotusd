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
const MonetaryProfile P{2, 3, 2, 4, 3, 5, 2, 2000, 3, 1000, 200, Hash{9}};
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
    Check(Step(state, {}, 0, 0, 4, 4, (Int(1) << 256) - 1)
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
    auto saturated = Step(state, {}, 0, 0, 4, 4, (Int(1) << 256) - 1);
    auto returned = Step(saturated.state);
    Check(returned.subsidy == 2001 && returned.state.tail_subsidy == 200,
          "lag and return from saturation");
    Check(TransactionEffectiveCost(3, P) == 4 &&
          TransactionEffectiveCost(4, P) == 6 &&
          BlockEffectiveCost(5, {3, 4}, P) == 15 &&
          RequiredBlockBurn(8, 4, P) == 6, "P05 parabolic algebra");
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
    Reject([&] { TransactionEffectiveCost(std::numeric_limits<uint64_t>::max(), P); },
           "transaction effective cost overflow");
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
    wide_shift.tx_knee_shift = 10000;
    wide_shift.linear_shift = 10000;
    wide_shift.quad_shift = 10000;
    Check(TransactionEffectiveCost(1, wide_shift) == 1,
          "large profile shift");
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
std::vector<uint8_t> MovingWire(const Int &reserve, const Int &tail,
                                const Int &work, const Int &acc, const Int &ema) {
    std::vector<uint8_t> wire;
    PutInt(wire, reserve, 16);
    PutInt(wire, tail, 8);
    PutInt(wire, work, 32);
    PutInt(wire, acc, 36);
    PutInt(wire, ema, 8);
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
    MonetaryProfile p{boot_shift, 18, 10, uint64_t{1} << 34, 32, 32, 0, 0, 546,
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
          MonetaryRecordBytes(launch) == 100, "accepted mainnet constants");
    const MonetaryProfile &testnet = MonetaryProfileFor(MonetaryNetwork::Testnet);
    Check(testnet.ref_shift == 19 && testnet.genesis_tail == tail &&
          IntOf(testnet.genesis_work) == Int("4295032833"),
          "testnet uses the accepted constants at its own genesis work");
    Check(TailFormulaVersion(MonetaryProfileFor(MonetaryNetwork::Development)) == 1,
          "development profile keeps formula version 1");
    const MonetaryState genesis = InitialMonetaryStateFor(MonetaryNetwork::Mainnet);
    const Int reserve = Int("42000000000000000000");
    const auto wire = EncodeMonetaryState(genesis);
    Check(wire.size() == 100 &&
          std::vector<uint8_t>(wire.begin(), wire.end()) ==
              MovingWire(reserve, tail, work, work << 19, Int(1) << 34),
          "100-byte genesis record");
    Check(DecodeMonetaryState({wire.begin(), wire.end()}) == genesis,
          "100-byte record round trip");
    Check(StateTail(launch, genesis) == tail, "T_0 is the base tail");
    Check(EncodeMonetaryState(InitialMonetaryStateFor(MonetaryNetwork::Development))
              .size() == 56, "development record stays 56 bytes");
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
    // A coinbase-only block of 2,000 cu; its byte-fee index is unused.
    const MonetaryFeeContext coinbase_only{2000, SubsidyIndex(launch, genesis)};
    // One issuance step from genesis: B_0 = R_0 >> 22, T_0 = T_g.
    const auto block1 = AdvanceMonetary(launch, genesis, work, {}, 0, 0, 300, 1,
                                        2000, 2000, 0, 0, &coinbase_only);
    Check(block1.bootstrap_issued == 10'013'580'322'265ULL &&
          block1.subsidy == 10'013'580'322'265ULL + tail &&
          block1.state.tail_subsidy == tail &&
          block1.state.bootstrap_reserve == genesis.bootstrap_reserve - 10'013'580'322'265ULL &&
          block1.state.ref_work_acc == genesis.ref_work_acc &&
          block1.state.HasMovingReference(), "first moving-reference step");
    // A 100-fold rise in work pays just under ten times the base tail.
    const auto leap = AdvanceMonetary(launch, genesis, work * 100, {}, 0, 0, 300,
                                      1, 2000, 2000, 0, 0, &coinbase_only);
    Check(leap.state.tail_subsidy > Int(999) * tail / 100 &&
          leap.state.tail_subsidy < Int(10) * tail, "tail follows a rise in work");
    Check(StateTail(launch, leap.state) == leap.state.tail_subsidy,
          "cached tail matches the carried reference");
    // Layout and formula must agree.
    Reject([&] { StateTail(launch, State(9, 200, 9, 4)); },
           "56-byte record under a moving-reference profile");
    Reject([&] { StateTail(P, genesis); },
           "100-byte record under the fixed-reference profile");
    Reject([&] { AbsoluteTail(launch, 9); }, "fixed formula under version 2");
    Reject([&] { MovingTail(P, 9, 9); }, "moving formula under version 1");
    auto tampered = genesis; tampered.tail_subsidy += 1;
    Reject([&] { AdvanceMonetary(launch, tampered, work, {}, 0, 0, 300, 1, 2000,
                                 2000, 0, 0, &coinbase_only); }, "tampered moving tail");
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
    Reject([&] { DecodeMonetaryState(std::vector<uint8_t>(100)); },
           "zero work in a 100-byte record");
    auto zero_acc = MovingWire(1, 1, 1, 0, 1);
    Reject([&] { DecodeMonetaryState(zero_acc); }, "zero reference work");
    auto with_history = MovingWire(1, 2, 3, 4, 5);
    with_history.resize(132, 7);
    const auto decoded = DecodeMonetaryState(with_history);
    Check(decoded.history_root == [] { Hash h; h.fill(7); return h; }() &&
          decoded.ema_block_cost == 5 && decoded.ref_work_acc[0] == 4,
          "132-byte record with history root");
    // The committed form is what the state root hashes: a moving-reference
    // state is 132 bytes whether or not its history root is zero, and the
    // decoder inverts it.
    Check(EncodeCommittedMonetaryState(decoded) == with_history,
          "committed form round trip");
    const auto no_history = DecodeMonetaryState(MovingWire(1, 2, 3, 4, 5));
    const auto committed_zero = EncodeCommittedMonetaryState(no_history);
    Check(committed_zero.size() == 132 &&
              std::vector<uint8_t>(committed_zero.begin() + 100,
                                   committed_zero.end()) ==
                  std::vector<uint8_t>(32, 0) &&
              DecodeMonetaryState(committed_zero) == no_history,
          "committed form with a zero history root");
    MonetaryState fixed = State(9, 200, 9, 4);
    Check(EncodeCommittedMonetaryState(fixed).size() == 56,
          "fixed-reference committed form without a history root");
    fixed.history_root.fill(3);
    Check(EncodeCommittedMonetaryState(fixed).size() == 88 &&
              DecodeMonetaryState(EncodeCommittedMonetaryState(fixed)) == fixed,
          "fixed-reference committed form with a history root");
    MonetaryState too_wide = State(9, 200, 9, 4);
    too_wide.bootstrap_reserve = MonetaryReserve(1) << 64;
    Reject([&] { EncodeMonetaryState(too_wide); }, "56-byte reserve width");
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
    // I = 1: 7,000 XPI of subsidy at W_g. Everything indexed is then unscaled.
    const FeeIndex one{anchor, work};
    Check(IndexedByteFee(287, one, launch) == 287 &&
          IndexedLinear(12345, one, launch) == 12345, "I = 1 is the identity");
    // I = 4 doubles; I = 1/4 halves, the byte fee rounding up.
    Check(IndexedByteFee(287, {4 * anchor, work}, launch) == 574 &&
          IndexedLinear(12345, {4 * anchor, work}, launch) == 24690 &&
          IndexedByteFee(287, {anchor, 4 * work}, launch) == 144 &&
          IndexedLinear(12345, {anchor, 4 * work}, launch) == 6172,
          "square-root scaling and rounding direction");
    // Block 1: S = B_0 + T_g at W_g, I about 1,773 and sqrt(I) about 42.1.
    const MonetaryState genesis = InitialMonetaryStateFor(MonetaryNetwork::Mainnet);
    const FeeIndex first = SubsidyIndex(launch, genesis);
    Check(first.subsidy == 10'013'580'322'265ULL + launch.genesis_tail &&
          first.work == work && IndexedByteFee(1000, first, launch) == 42112,
          "launch index");
    Check(FeeIndexAncestorHeight(1, 100) == 0 && FeeIndexAncestorHeight(101, 100) == 0 &&
          FeeIndexAncestorHeight(102, 100) == 1 && FeeIndexAncestorHeight(5, 0) == 4,
          "byte-fee index lag");
    Reject([] { FeeIndexAncestorHeight(0, 100); }, "genesis has no fee index");
    // Q: the fixed branch below E_min, the subsidy branch above it.
    const uint64_t e_min = launch.ema_min;
    Check(ConcentrationBurn(e_min, anchor, launch) == (Int(e_min) * e_min) >> 32 &&
          ConcentrationBurn(Int(3) * e_min, first.subsidy, launch) ==
              Int(4) * first.subsidy, "concentration branches");
    // A coinbase-only block: the coinbase carries no linear charge, so R is
    // Q alone, which is zero for any coinbase below 2^16 cu and stays tiny
    // above it.
    Check(RequiredBlockBurn(684, 684, e_min, first, launch) == 0 &&
              RequiredBlockBurn(65535, 65535, e_min, first, launch) == 0 &&
              RequiredBlockBurn(65536, 65536, e_min, first, launch) == 1,
          "a coinbase-only block burns nothing");
    Check(RequiredBlockBurn(684, 2819, e_min, one, launch) ==
              ((Int(2135) * e_min) >> 32),
          "floor at I = 1");
    Reject([&] { RequiredBlockBurn(685, 684, e_min, one, launch); },
           "own cost above block cost");
    Reject([&] { RequiredBlockBurn(0, Int(1) << 64, e_min, one, launch); },
           "block of 2^64 cu");
    Reject([&] { IndexedByteFee(1, {1, 0}, launch); }, "zero index work");
    Reject([&] { IndexedByteFee(1, one, P); }, "unindexed profile has no index");
    // An indexed profile refuses a block priced without its fee context.
    Reject([&] { AdvanceMonetary(launch, genesis, work, {}, 0, 0, 300, 1, 2000, 2000); },
           "missing fee context");
    const MonetaryFeeContext context{2000, first};
    const auto block1 = AdvanceMonetary(launch, genesis, work, {}, 0, 0, 300, 1,
                                        2000, 2000, 0, 0, &context);
    Check(block1.required_underclaim == 0 &&
          block1.subsidy == first.subsidy, "coinbase-only block under the index");
    // The byte fee of an ordinary transaction follows the lagged index.
    const MonetaryOrdinaryTx cheap{1000 + 250, 1000, 250, 0, 0};
    Reject([&] { AdvanceMonetary(launch, genesis, work, {cheap}, 0, 0, 300, 2,
                                 4000, 4000, 0, 0, &context); },
           "unindexed byte fee is below the launch floor");
    const MonetaryFeeContext flat{2000, one};
    Check(AdvanceMonetary(launch, genesis, work, {cheap}, 0, 0, 300, 2, 4000,
                          4000, 0, 0, &flat).total_fees == 250,
          "byte fee at I = 1");
}
MonetaryProfile Indexed(std::istream &in) {
    uint64_t tg, idx; uint32_t k, boot; Int wg;
    in >> tg >> k >> wg >> boot >> idx;
    auto profile = Moving(tg, k, wg, boot);
    profile.index_tail = idx;
    return profile;
}
FeeIndex IndexOf(const MonetaryProfile &profile, const std::string &state_hex) {
    return SubsidyIndex(profile, DecodeMonetaryState(Unhex(state_hex)));
}
// Differential rows for check_reference.py: the P05 fee rules.
void FeeVectors() {
    std::string op;
    while (std::cin >> op) {
        try {
            if (op == "quote") {
                const auto profile = Indexed(std::cin);
                uint64_t cost, ema, bytes; unsigned tokens; Int base;
                std::string cu_state, byte_state;
                std::cin >> cost >> base >> ema >> cu_state >> byte_state >> bytes >> tokens;
                const auto q = RecommendedFee(profile, cost, base, ema,
                                              IndexOf(profile, cu_state),
                                              IndexOf(profile, byte_state), bytes,
                                              static_cast<uint16_t>(tokens));
                std::cout << q.byte_fee << ' ' << q.x_up << ' ' << q.radicand << ' '
                          << q.linear << ' ' << q.q_up << ' ' << q.q_floor_base << ' '
                          << q.cu_share << ' ' << q.token_burn << ' ' << q.fee << '\n';
            } else if (op == "burn") {
                const auto profile = Indexed(std::cin);
                Int own, block; uint64_t ema; std::string state;
                std::cin >> own >> block >> ema >> state;
                const auto index = IndexOf(profile, state);
                const Int price = std::max(ema, profile.ema_min);
                const Int x_txs = ((block - own) * price) >> profile.linear_shift;
                // The coinbase carries no linear charge.
                std::cout << 0 << ' ' << x_txs << ' '
                          << IndexedLinear(x_txs, index, profile) << ' '
                          << ConcentrationBurn(block, index.subsidy, profile) << ' '
                          << RequiredBlockBurn(own, block, ema, index, profile) << '\n';
            } else if (op == "block") {
                const auto profile = Indexed(std::cin);
                std::string parent_hex, byte_state; Int work, own, enforce, account;
                Int payout, cb_burn; uint64_t cb_bytes, prefix; size_t count;
                std::cin >> parent_hex >> byte_state >> work >> own >> enforce >> account
                         >> payout >> cb_burn >> cb_bytes >> prefix >> count;
                std::vector<MonetaryOrdinaryTx> txs;
                for (size_t i = 0; i < count; ++i) {
                    Int in, out, burn; uint64_t bytes; unsigned tokens;
                    std::cin >> in >> out >> bytes >> tokens >> burn;
                    txs.push_back({in, out, bytes, static_cast<uint16_t>(tokens), burn});
                }
                const auto parent = DecodeMonetaryState(Unhex(parent_hex));
                const MonetaryFeeContext context{own, IndexOf(profile, byte_state)};
                const auto r = AdvanceMonetary(profile, parent, work, txs, payout, cb_burn,
                                               cb_bytes, prefix, account, enforce, 0, 0,
                                               &context);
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
