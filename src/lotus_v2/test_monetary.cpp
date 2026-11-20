#include "monetary.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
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
const MonetaryProfile P{2, 3, 2, 4, 3, 5, 3, 1000, 200, Hash{9}};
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
    // No T_max: the tail follows work. One past u64 has no child (X16).
    Check(Step(state, {}, 0, 0, 4, 4, 36).state.tail_subsidy == 400,
          "tail doubles with four times the work");
    Reject([&] { Step(state, {}, 0, 0, 4, 4, (Int(1) << 256) - 1); },
           "tail beyond u64");
    Check(AbsoluteTail(P, 10) == 210 && AbsoluteTail(P, 9) == 200,
          "absolute rounding returns to anchor");
    // No clip on either side (C13).
    Check(AbsoluteTail(P, 36) == 400 && AbsoluteTail(P, 1) == 66,
          "unclipped tail above and below the anchor");
    // The widest anchors are T_g = MAX_MONEY and W_g = 2^128 - 1. At the
    // anchor work the tail is T_g exactly; at the largest work the numerator
    // T_g^2 * W needs 380 bits, must not narrow before the division, and the
    // tail (about 2^126) does not fit u64 (X16).
    auto wide = P; wide.genesis_tail = MAX_NATIVE_AMOUNT;
    for (size_t i = 0; i < 16; ++i) wide.genesis_work[i] = 0xff;
    Check(AbsoluteTail(wide, (Int(1) << 128) - 1) == MAX_NATIVE_AMOUNT,
          "widest anchors at the anchor work");
    Reject([&] { AbsoluteTail(wide, (Int(1) << 256) - 1); },
           "wide numerator: tail above u64");
    auto zero = P; zero.genesis_work = {};
    Reject([&] { AbsoluteTail(zero, 9); }, "zero genesis anchor");
    zero = P; zero.genesis_tail = 0;
    Reject([&] { AbsoluteTail(zero, 9); }, "zero genesis tail");
    auto smallest = P; smallest.genesis_tail = 1;
    smallest.genesis_work = Hash{1};
    Check(AbsoluteTail(smallest, 1) == 1, "positive minimum anchor accepted");
    Reject([&] { Step(State(9, 199, 9, 4)); }, "tampered cached tail");
    Reject([&] { InitializeMonetaryGenesis(P, State(9, 201, 9, 4), 0); },
           "initial anchor mismatch");
    // P06: 0 < W_g < 2^128, so the subsidy-index radicands fit u384.
    auto anchor128 = P;
    anchor128.genesis_work = Hash{};
    anchor128.genesis_work[16] = 1; // 2^128
    Reject([&] { AbsoluteTail(anchor128, 9); }, "genesis work at 2^128");
    anchor128.genesis_work[16] = 0;
    for (size_t i = 0; i < 16; ++i) anchor128.genesis_work[i] = 0xff; // 2^128 - 1
    Check(AbsoluteTail(anchor128, 9) == 0, "genesis work below 2^128 accepted");
    // P06 (C16a): max(1, R_0 >> k_boot) + T_g <= MAX_MONEY, so block 1's
    // subsidy is in MoneyRange.
    auto rich = P;
    rich.genesis_tail = MAX_NATIVE_AMOUNT;
    Reject([&] { InitializeMonetaryGenesis(rich, State(0, MAX_NATIVE_AMOUNT, 9, 4), 0); },
           "genesis tail plus minimum bootstrap above MAX_MONEY");
    rich.genesis_tail = MAX_NATIVE_AMOUNT - 1;
    InitializeMonetaryGenesis(rich, State(0, MAX_NATIVE_AMOUNT - 1, 9, 4), 0);
    InitializeMonetaryGenesis(rich, State(7, MAX_NATIVE_AMOUNT - 1, 9, 4), 0);
    rich.genesis_tail = MAX_NATIVE_AMOUNT - 2;
    Reject([&] {
        InitializeMonetaryGenesis(
            rich, State(uint64_t{3} << rich.boot_shift, MAX_NATIVE_AMOUNT - 2, 9, 4), 0);
    }, "genesis bootstrap plus tail above MAX_MONEY");
    InitializeMonetaryGenesis(
        rich, State(uint64_t{2} << rich.boot_shift, MAX_NATIVE_AMOUNT - 2, 9, 4), 0);
    auto raised = Step(state, {}, 0, 0, 4, 4, 36);
    auto returned = Step(raised.state);
    Check(returned.subsidy == 401 && returned.state.tail_subsidy == 200,
          "lag and return to the anchor");
    Check(TransactionEffectiveCost(3, P) == 4 &&
          TransactionEffectiveCost(4, P) == 6 &&
          BlockEffectiveCost(5, {3, 4}, P) == 15 &&
          RequiredBlockBurn(8, 4, P) == 6, "parabolic burn algebra");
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
// The coinbase payouts are split from R = S_n + floor(G/2) - U_required. The
// cleaning-crew bounty is not part of R: it raises only what the miner may
// claim.
void ShareBasisAndBounty() {
    const MonetaryState state =
        InitializeMonetaryGenesis(P, State(9, 200, 9, 4), 0);
    const MonetaryOrdinaryTx tx{100, 87, 10, 1, 2};
    const auto plain = AdvanceMonetary(P, state, 9, {tx}, 0, 0, 1, 1, 4, 4);
    // 202 + floor((13 - 6) / 2) - 140.
    Check(CoinbaseShareBasis(plain) == 65 && CoinbaseClaimLimit(plain) == 65,
          "share basis is the net claimable reward");
    const auto swept =
        AdvanceMonetary(P, state, 9, {tx}, 0, 0, 1, 1, 4, 4, 1);
    // min(2000 per coin, floor(13 / 2), the 4 burned fee atoms).
    Check(swept.cleaning_crew_bounty == 4 &&
          swept.required_underclaim == plain.required_underclaim,
          "a sweep with the byte charge binding");
    Check(CoinbaseShareBasis(swept) == CoinbaseShareBasis(plain) &&
          CoinbaseClaimLimit(swept) == CoinbaseClaimLimit(plain) + 4,
          "the bounty goes to the miner only");
    // Everything claimable can be claimed, and no more.
    AdvanceMonetary(P, state, 9, {tx}, CoinbaseClaimLimit(swept), 0, 1, 1, 4,
                    4, 1);
    Reject([&] { AdvanceMonetary(P, state, 9, {tx}, CoinbaseClaimLimit(swept) + 1,
                                 0, 1, 1, 4, 4, 1); },
           "claim beyond the limit");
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
    const auto deferred = AccountValidatedOrdinary(
        tx, effects, tx_profile, P, nullptr, OrdinaryByteFeeCheck::Deferred);
    Check(deferred.native_inputs - deferred.native_outputs == wire.size() - 1,
          "adapter preserves the below-fixed fee for indexed enforcement");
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
void StateOnlyRecurrence() {
    auto parent = State(9, 200, 9, 4);
    parent.history_root[0] = 0x7a;

    // Cost 128 yields a 576-atom burn requirement. This is affordable by the
    // actual block's 900-atom fee, but the subsidy alone is only 202 atoms.
    const auto validated = Step(parent, {{1000, 100, 1, 0, 0}},
                                0, 0, 128, 128, 36);
    const MonetaryState expected = State(7, 400, 36, 35);
    Check(validated.state == expected, "validated high-cost recurrence");
    Check(AdvanceMonetaryRecord(P, parent, 36, 128) == expected,
          "state-only recurrence has no artificial fee or coinbase");
    Reject([&] { AdvanceMonetaryRecord(P, parent, 0, 128); },
           "state-only recurrence rejects zero work");
    Reject([&] { AdvanceMonetaryRecord(P, parent, 36, Int(1) << 129); },
           "state-only recurrence rejects oversized cost");
    --parent.tail_subsidy;
    Reject([&] { AdvanceMonetaryRecord(P, parent, 36, 128); },
           "state-only recurrence rejects inconsistent authenticated parent");
}

void FeeIndexContextInputs() {
    Check(FeeIndexAncestorHeight(1, 100) == 0 &&
              FeeIndexAncestorHeight(101, 100) == 0 &&
              FeeIndexAncestorHeight(102, 100) == 1,
          "first maturity-lagged fee index uses genesis");
    const uint64_t last = std::numeric_limits<uint64_t>::max();
    Check(FeeIndexAncestorHeight(8, 0) == 7 &&
              FeeIndexAncestorHeight(8, last) == 0,
          "fee lag clamps without unsigned underflow");
    Reject([&] { FeeIndexAncestorHeight(0, 100); },
           "genesis has no priced ordinary transactions");

    const auto live = SubsidyFeeIndex(P, State(9, 200, 9, 4));
    Check(live.subsidy == 202 && live.parent_work == Hash{9},
          "candidate fee index uses its authenticated parent's state");
    const auto archived = SubsidyFeeIndex(P, 1, Hash{36});
    Check(archived.subsidy == 401 && archived.parent_work == Hash{36},
          "historical fee index uses reserve and authenticated header work");
    Reject([&] { SubsidyFeeIndex(P, 1, Hash{}); },
           "fee index rejects zero header work");

    // Compare run-skipping to the one-block reserve recurrence, including
    // shifts outside the word width and disappearance of the last atom.
    const std::array<uint64_t, 5> reserves{0, 1, 11, 1001, last};
    for (const auto shift : {0U, 1U, 2U, 7U, 63U, 64U, 100U}) {
        for (const uint64_t initial : reserves) {
            uint64_t expected = initial;
            for (uint64_t steps = 0; steps <= 64; ++steps) {
                Check(BootstrapReserveAfter(initial, shift, steps) == expected,
                      "jumped bootstrap reserve matches a one-block step");
                if (expected != 0) {
                    expected -= std::max<uint64_t>(
                        1, shift < 64 ? (expected >> shift) : 0);
                }
            }
        }
    }
    Check(BootstrapReserveAfter(last, 64, last - 7) == 7,
          "the one-atom tail jumps across large heights exactly");
}

void IndexedFees() {
    const FeeIndex raised{450, Hash{9}}; // I = 9/4.
    const FeeIndex reduced{200, Hash{36}}; // I = 1/4.
    const FeeIndex anchor{200, Hash{9}};
    // The 3-atom fee has radicand floor(9 * 9/4) = 20.
    Check(IndexedByteFee(3, raised, P) == 5, "indexed byte fee rounds up");
    // Floor the radicand before rounding its square root.
    Check(IndexedByteFee(1, reduced, P) == 0 &&
          IndexedByteFee(2, reduced, P) == 1,
          "indexed byte fee undershoots and perfect squares");
    Check(IndexedOrdinaryFeeFloor(3, 1, raised, P) == 6 &&
          IndexedOrdinaryFeeFloor(12, 1, raised, P) == 18,
          "ordinary indexed byte fee and token burn are separate floors");

    // M=8, L_own=5, X=7, L_tx=floor(sqrt(110))=10. The subsidy
    // branch of Q binds: floor(450 * 8^2 / 4^2)=1800.
    Check(IndexedRequiredBlockBurn(5, 12, 8, raised, P) == 1815,
          "indexed cost split and subsidy concentration floor");
    // Without a subsidy, Q's fixed square term still prices the block.
    Check(IndexedRequiredBlockBurn(5, 8, 4, {0, Hash{9}}, P) == 4,
          "fixed concentration floor");
    Check(IndexedRequiredBlockBurn(4, 4, 4, raised, P) == 2,
          "coinbase-only linear burn is unindexed");

    // Lagged byte index gives ceil(sqrt(floor(9/4)))=2. The live
    // wallet X rounds up to 2, its indexed square root is 3, and
    // Q_up(4+3)-Q_floor(4)=254. The 6-atom token burn adds to cu share.
    const auto quote = QuoteIndexedWalletFee(3, 1, 3, 4, 0, reduced, raised, P);
    Check(quote.byte_fee == 2 && quote.token_burn == 6 &&
          quote.cu_share == 514 && quote.required_fee == 520,
          "wallet quote prices two indices with marginal rounding");
    // Above E_min, the subsidy part of Q is rounded down for the base
    // and up after adding the transaction: 450 - 253, plus 2 indexed CU.
    Check(QuoteIndexedWalletFee(1, 0, 1, 7, 0, anchor, raised, P).cu_share == 398,
          "marginal subsidy concentration subtracts the floored base");
    // Both lanes retain their own rounding when the byte floor dominates.
    const auto byte_bound = QuoteIndexedWalletFee(9, 0, 0, 0, 0,
                                                   raised, reduced, P);
    Check(byte_bound.byte_fee == 14 && byte_bound.cu_share == 0 &&
          byte_bound.required_fee == 14, "wallet quote honors indexed byte floor");

    const uint64_t last = std::numeric_limits<uint64_t>::max();
    Check(IndexedByteFee(last, anchor, P) == last, "last representable byte fee");
    Reject([&] { IndexedByteFee(last, raised, P); }, "indexed byte fee overflow");
    Reject([&] { IndexedByteFee(0, {1, {}}, P); }, "zero fee-index work");
    Reject([&] { IndexedRequiredBlockBurn(5, 4, 0, anchor, P); },
           "own cost above total block cost");
    Reject([&] { IndexedRequiredBlockBurn(0, Int(last) + 1, 0, anchor, P); },
           "block cost at 2^64 cannot be paid");
    Reject([&] { QuoteIndexedWalletFee(1, 0, 1, last, 0, anchor, anchor, P); },
           "selected block plus transaction cost cannot overflow");
    auto zero_ema = P;
    zero_ema.ema_min = 0;
    Reject([&] { IndexedRequiredBlockBurn(0, 0, 0, anchor, zero_ema); },
           "concentration denominator must be positive");

    auto wide = P;
    wide.genesis_work = State(0, 0, (Int(1) << 128) - 1, 0).prev_work;
    wide.genesis_tail = 1;
    wide.linear_shift = 32;
    wide.ema_min = last;
    const FeeIndex huge{last, Hash{1}};
    Check(IndexedRequiredBlockBurn(0, last, last, huge, wide) > last,
          "wide radicand and block fee do not narrow");
    const auto wide_quote = QuoteIndexedWalletFee(0, 0, last, 0, last,
                                                   huge, huge, wide);
    Check(wide_quote.required_fee == wide_quote.cu_share &&
          wide_quote.cu_share > last, "unaffordable fee quote does not wrap");
    wide.linear_shift = 0;
    Reject([&] { IndexedRequiredBlockBurn(0, last, last, huge, wide); },
           "profile must respect the u384 radicand bound");
}

void IndexedTransition() {
    auto profile = P;
    profile.cleaning_crew_reward = 3;
    const auto parent = State(9, 400, 36, 512);
    const FeeIndex lagged{200, Hash{36}}; // I = 1/4.
    const FeeIndex raised{450, Hash{9}}; // I = 9/4.
    const MonetaryOrdinaryTx tx{300, 90, 300, 1, 2};
    auto advance = [&](Int payout, Int own, const FeeIndex &byte_index,
                       Int work = 9, size_t swept = 0, Int expired = 0) {
        return AdvanceIndexedMonetary(profile, parent, work, {tx}, payout,
                                      /*coinbase_native_burn=*/1,
                                      /*coinbase_bytes=*/1,
                                      /*tx_frame_prefix_bytes=*/4,
                                      /*account_block_cost=*/4,
                                      /*enforce_block_cost=*/7, own,
                                      byte_index, swept, expired);
    };

    // The lagged byte floor is 150, below the fee of 210. Old pricing
    // demands 300, and a raised index demands 450. The current block uses
    // its parent's work and subsidy 402, giving I = 402/800. With M = 512,
    // the own and ordinary linear terms are 192 and floor(sqrt(256^2 * I))
    // = 181. Q is floor(402 * (7 - 4)^2 / 4^2) = 226.
    Check(IndexedOrdinaryFeeFloor(300, 1, lagged, profile) == 150,
          "lagged index below dust-independent legacy byte floor");
    const auto result = advance(7, 3, lagged);
    Check(result.subsidy == 402 && result.total_fees == 210 &&
          result.token_burn == 6 && result.burned_fees == 102 &&
          result.required_underclaim == 497 && result.actual_underclaim == 497 &&
          result.burned_total == 111 && CoinbaseClaimLimit(result) == 7,
          "indexed fee floor and split burn determine exact coinbase claim");
    Check(result.state == State(7, 200, 9, 385),
          "frozen accounting cost drives EMA and current work drives next tail");
    const auto different_work = advance(7, 3, lagged, 36);
    Check(different_work.required_underclaim == result.required_underclaim &&
          different_work.state == State(7, 400, 36, 385),
          "candidate work changes next state without repricing the same block");
    Reject([&] { advance(7, 3, raised); }, "lagged index rejects low ordinary fee");
    Reject([&] { advance(8, 3, lagged); }, "indexed coinbase overclaim");
    Reject([&] { advance(7, 8, lagged); }, "indexed own cost exceeds total");

    const auto swept = advance(7, 3, lagged, 9, 1, 10);
    Check(swept.cleaning_crew_bounty == 3 && swept.burned_fees == 99 &&
          swept.expired_burned_atoms == 10 && swept.required_underclaim == 500 &&
          swept.burned_total == 118 && CoinbaseClaimLimit(swept) == 7,
          "indexed pricing preserves sweep bounty and expired burn accounting");

    const auto coinbase_only = AdvanceIndexedMonetary(
        profile, State(9, 200, 9, 4), 9, {}, 62, 0, 1, 1, 4, 4, 4, raised);
    Check(coinbase_only.required_underclaim == 140 &&
          CoinbaseClaimLimit(coinbase_only) == 62,
          "coinbase-only liveness keeps the byte deduction unindexed");
}

void IndexedFeeVectors() {
    MonetaryProfile profile{};
    Int genesis_work;
    Check(bool(std::cin >> profile.boot_shift >> profile.tx_knee_shift >>
               profile.ema_shift >> profile.ema_min >> profile.linear_shift >>
               profile.quad_shift >> profile.dust_limit >> profile.min_fee_per_kb >>
               profile.genesis_tail >> genesis_work), "indexed fee vector profile");
    profile.genesis_work = State(0, 0, genesis_work, 0).prev_work;
    uint64_t size, linear, base, ema, byte_subsidy, cu_subsidy;
    uint32_t tokens;
    Int byte_work, cu_work, own_cost, block_cost;
    while (std::cin >> size >> linear >> base >> ema >> tokens >>
           byte_subsidy >> byte_work >> cu_subsidy >> cu_work >> own_cost >>
           block_cost) {
        const FeeIndex byte_index{byte_subsidy, State(0, 0, byte_work, 0).prev_work};
        const FeeIndex cu_index{cu_subsidy, State(0, 0, cu_work, 0).prev_work};
        const auto cost = TransactionEffectiveCost(linear, profile);
        const auto quote =
            QuoteIndexedWalletFee(size, tokens, cost, base, ema, byte_index,
                                  cu_index, profile);
        std::cout << cost << ' ' << quote.byte_fee << ' ' << quote.token_burn
                  << ' ' << IndexedOrdinaryFeeFloor(size, tokens, byte_index, profile)
                  << ' ' << quote.cu_share << ' ' << quote.required_fee
                  << ' ' << IndexedRequiredBlockBurn(own_cost, block_cost, ema,
                                                      cu_index, profile)
                  << ' ' << IndexedRequiredBlockBurn(own_cost, own_cost, ema,
                                                      cu_index, profile)
                  << '\n';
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
            std::cout << result.state.bootstrap_reserve << ' '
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
        if (argc == 2 && std::string(argv[1]) == "--indexed-fees") {
            IndexedFeeVectors();
            return EXIT_SUCCESS;
        }
        HandCalculated();
        ShareBasisAndBounty();
        NativeTransactionAdapter();
        MixedTokenBurnAdapter();
        StateOnlyRecurrence();
        FeeIndexContextInputs();
        IndexedFees();
        IndexedTransition();
        std::cout << "monetary arithmetic checks passed\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return EXIT_FAILURE;
    }
}
