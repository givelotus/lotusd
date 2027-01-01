// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A script is charged before it runs, from its bytes alone. That is only
// safe if the charge bounds the work: whatever a script does when it runs,
// the work the VM meters must never exceed what the script was charged. This
// test generates scripts over every assigned opcode, runs each one inside a
// transaction, and fails if the meter ever passes the charge.

#include <consensus/consensus.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/test_script_generator.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/vm.h>
#include <node/blockfitter.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace lotus::v2;
using namespace lotus::v2::test_scripts;

namespace {

// The launch networks' VM limits and prices.
const VmProfile kProfile{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
const VmCostUnits kInvocationCap = 1000000;

Output CoinFor(const Bytes &script) {
    Output coin;
    coin.value = 100000;
    coin.branches = {BranchLeaf(script), Hash32{}};
    coin.paths = {{0}, {0, 1}};
    // Every spent coin holds state, which STATEVERIFY checks.
    coin.flags = 4;
    const Bytes root = StateRoot();
    std::copy(root.begin(), root.end(), coin.state_root.begin());
    return coin;
}

struct Outcome {
    bool charged = false;
    bool completed = false;
    VmCostUnits charge = 0;
    VmCostUnits metered = 0;
    // What the transaction is charged for all of its scripts, and what its
    // scripts were charged one by one when they ran.
    bool priced = false;
    VmCostUnits transaction_charge = 0;
    VmCostUnits sum_of_charges = 0;
};

// Run `script` as the first input of a two-input, two-output transaction.
Outcome Run(const Bytes &script, const std::vector<Bytes> &arguments) {
    static const VmCostProfile cost = ApprovedVmCostProfile(kInvocationCap);
    const Bytes other{0x79, 0x4e}; // DROP 1
    Transaction tx;
    tx.inputs.resize(2);
    for (size_t i = 0; i < 2; ++i) {
        tx.inputs[i].prev_txid.fill(uint8_t(i + 1));
        tx.inputs[i].flags = 1;
        tx.inputs[i].sequence = UINT32_MAX;
        tx.inputs[i].witnesses.resize(1);
    }
    tx.inputs[0].witnesses[0].script = script;
    tx.inputs[0].witnesses[0].arguments = arguments;
    tx.inputs[1].witnesses[0].script = other;
    tx.inputs[1].witnesses[0].arguments = {Bytes(700, 7)};
    Output small;
    small.value = 1000;
    small.branches = {BranchLeaf(other)};
    small.paths = {{0}};
    Output wide = small;
    wide.value = 2000;
    Hash32 third{};
    third.fill(5);
    wide.branches = {BranchLeaf(script), BranchLeaf(other), third};
    wide.paths = {{0}, {0, 1, 2}, {1, 2}};
    tx.outputs = {small, wide};
    const ResolvedCoins coins{CoinFor(script), CoinFor(other)};

    Outcome outcome;
    std::string error;
    PreparedVmTransaction prepared;
    if (!prepared.Prepare(tx, DefaultTxProfile, ChainId{}, coins, cost,
                          error)) {
        BOOST_ERROR("the test transaction did not prepare: " << error);
        return outcome;
    }
    bool all_charged = true;
    for (size_t i = 0; i < 2; ++i) {
        VmExecutionContext context = prepared.Invocation(i, 0);
        DeferredRecords records;
        context.effects = &records;
        const VmChargedResult result = EvaluateVmCharged(
            tx.inputs[i].witnesses[0].script,
            tx.inputs[i].witnesses[0].arguments, kProfile, prepared.Cost(), 2,
            2, &context);
        all_charged &= result.charged;
        outcome.sum_of_charges += result.accounting_cost;
        if (i == 0) {
            outcome.charged = result.charged;
            outcome.charge = result.accounting_cost;
            outcome.metered = result.invocation.executed_cost;
            outcome.completed =
                result.invocation.status == VmStatus::Success ||
                result.invocation.error == "unclean final stack";
        }
    }
    VmCostUnits total = 0;
    outcome.priced = all_charged && TransactionStaticInvocationCost(
                                        tx, DefaultTxProfile, kProfile, cost,
                                        total, error);
    outcome.transaction_charge = total;
    return outcome;
}

std::string Describe(const std::vector<Token> &tokens) {
    std::string text;
    for (const Token &token : tokens) {
        if (token.op == 0x100) {
            text += "push" + std::to_string(token.data.size()) + " ";
        } else if (token.op == VM_EXT2_PREFIX && !token.data.empty()) {
            text += strprintf("ff%02x ", token.data[0]);
        } else {
            text += strprintf("%02x ", token.op);
        }
    }
    return text;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(lotus_v2_static_cost_bound_tests, BasicTestingSetup)

// The cases an audit found, each of which ran more work than it was charged
// for before the charge was corrected.
BOOST_AUTO_TEST_CASE(known_underpriced_scripts_are_now_bounded) {
    const auto check = [](const std::vector<Token> &tokens,
                          const std::string &what) {
        const Outcome outcome = Run(Assemble(tokens), {});
        BOOST_CHECK_MESSAGE(!outcome.charged ||
                                outcome.metered <= outcome.charge,
                            what << ": metered " << uint64_t(outcome.metered)
                                 << " charged " << uint64_t(outcome.charge));
        return outcome;
    };
    const Token n16{0x100, Number(3)};
    Bytes large = Number(0);
    large[15] = 0x01; // 2^120
    // A product of two 16-byte numbers is 32 bytes wide; the next
    // instruction is charged for 32.
    const Outcome product = check(
        {{0x100, large}, {0x100, large}, {0xa0, {}}, n16, {0xab, {}}},
        "MUL then a comparison");
    BOOST_CHECK(product.completed);
    // Squaring six times grows 16 bytes to 1,024. A loop over the result
    // used to be charged as if it were still 16 bytes; it is now charged
    // more than an invocation may cost, and does not run.
    std::vector<Token> grow{{0x100, large}};
    for (int i = 0; i < 6; ++i) {
        grow.push_back({0x7a, {}});
        grow.push_back({0xa0, {}});
    }
    for (int i = 0; i < 2; ++i) {
        grow.push_back({0x100, Number(256)});
        grow.push_back({0x69, {}});
        grow.push_back({0x79, {}});
    }
    grow.push_back({0x7a, {}});
    grow.push_back({0xb3, {}});
    grow.push_back({0x79, {}});
    grow.push_back({0x6a, {}});
    grow.push_back({0x6a, {}});
    const Outcome grown = Run(Assemble(grow), {});
    BOOST_CHECK(!grown.completed);
    BOOST_CHECK_EQUAL(uint64_t(grown.metered), 0U);
    // A break whose depth is a 1,024-byte number.
    check({{0x4e, {}}, {0x69, {}}, {0x79, {}}, {0x4e, {}},
           {0x100, Number(1, 1024)}, {0x6d, {}}, {0x6a, {}}, {0x4e, {}}},
          "COND_BREAK with a wide depth");
    // A signature check under each algorithm is metered at that
    // algorithm's price, not at the dearest one.
    const auto key_size = [](int algorithm) -> size_t {
        switch (algorithm) {
            case 0:
            case 2: return 32;
            case 4: return 1312; // ML-DSA-44
            case 5: return 1952; // ML-DSA-65
            case 6: return 2592; // ML-DSA-87
            default: return 33;
        }
    };
    for (int algorithm = 0; algorithm < 7; ++algorithm) {
        const Outcome sig = check(
            {{0x100, {}},
             {0x100, Bytes(32, 9)},
             {0x100, Bytes(key_size(algorithm), 2)},
             {0x100, Number(algorithm)},
             {0xbd, {}}},
            strprintf("CHECKDATASIG algorithm %d", algorithm));
        BOOST_CHECK(sig.charged);
    }
}

// STATEVERIFY pops its root and pushes nothing. The charge follows it, so a
// state check costs what its root costs, and what comes after it is charged
// at its own sizes rather than at the element limit.
BOOST_AUTO_TEST_CASE(stateverify_is_charged_for_its_root) {
    Bytes push_root{32};
    const Bytes root = StateRoot();
    push_root.insert(push_root.end(), root.begin(), root.end());
    const auto with = [&](std::initializer_list<uint8_t> tail) {
        Bytes script = push_root;
        script.insert(script.end(), tail);
        return script;
    };
    // 35 bytes, then 2 each for the push, STATEVERIFY and the final 1.
    const Outcome alone = Run(with({0xed, 0x4e}), {});
    BOOST_CHECK(alone.completed);
    BOOST_CHECK_EQUAL(uint64_t(alone.charge), 41U);
    BOOST_CHECK_EQUAL(uint64_t(alone.metered), 41U);
    // Arithmetic and a hash after it: charged exactly what they meter.
    const Outcome after = Run(
        with({0xed, 0x4e, 0x4e, 0x9e, 0x03, 'a', 'b', 'c', 0xb8, 0x79, 0x79,
              0x4e}),
        {});
    BOOST_CHECK(after.completed);
    BOOST_CHECK_EQUAL(uint64_t(after.charge), uint64_t(after.metered));
    // The root as the witness argument: one byte of script and 2 for it.
    const Outcome argument = Run({0xed}, {root});
    BOOST_CHECK_EQUAL(uint64_t(argument.charge), 3U);
}

// A ROLL moves one item up and every item above it down one place. The charge
// has to follow each item to its new place, also in stacks tall enough to be
// kept as a tree. A script that rolls and then hashes the items it finds at
// some depths is charged for those hashes what a script without the rolls is
// charged on a stack that is already in that order.
BOOST_AUTO_TEST_CASE(a_roll_moves_the_size_of_every_item_above_it) {
    const VmProfile tall{10000, 10000, 8192, 16384, 16384, 1U << 26, 64, 1U << 22};
    const auto cost = ApprovedVmCostProfile(VmCostUnits(1) << 100);
    const auto push_depth = [](Bytes &script, uint32_t depth) {
        script.push_back(0x10);
        for (size_t i = 0; i < 16; ++i) {
            script.push_back(i < 4 ? uint8_t(depth >> (8 * i)) : 0);
        }
    };
    const auto charge = [&](const Bytes &script, const std::vector<VmBytes> &stack) {
        const auto run = EvaluateVmCharged(script, stack, tall, cost);
        BOOST_REQUIRE(run.charged);
        return uint64_t(run.accounting_cost);
    };
    for (const size_t height : {40U, 1000U, 1100U, 3000U}) {
        for (const bool some_blocks_even : {false, true}) {
            std::vector<VmBytes> before;
            for (size_t i = 0; i < height; ++i) {
                const bool even = some_blocks_even && i / 32 % 2 == 0;
                before.emplace_back(VmBytes(even ? 16 : 1 + i * i % 2039, 1));
            }
            std::vector<VmBytes> after = before;
            Bytes rolls;
            for (const size_t depth :
                 {height - 1, height / 2, size_t{31}, size_t{32}, size_t{33},
                  height - 33, height - 1, height * 2 / 3}) {
                push_depth(rolls, depth);
                rolls.push_back(0x7e);
                const auto item = after.end() - 1 - depth;
                std::rotate(item, item + 1, after.end());
            }
            size_t wrong = 0;
            for (size_t first = 0; first < height; first += 300) {
                // <depth> PICK KECCAK256 DROP
                Bytes probes;
                for (size_t d = first; d < std::min(first + 300, height); ++d) {
                    push_depth(probes, d);
                    probes.insert(probes.end(), {0x7d, 0xb7, 0x79});
                }
                Bytes script = rolls;
                script.insert(script.end(), probes.begin(), probes.end());
                wrong += charge(script, before) - charge(rolls, before) !=
                         charge(probes, after);
            }
            BOOST_CHECK_MESSAGE(wrong == 0, "height " << height << ": " << wrong
                                                     << " wrong charges");
        }
    }
}

BOOST_AUTO_TEST_CASE(witness_over_the_byte_cap_pays_its_bytes) {
    const auto cost = ApprovedVmCostProfile(kInvocationCap);
    Transaction tx;
    tx.inputs.resize(1);
    tx.inputs.front().flags = 1;
    auto &witness = tx.inputs.front().witnesses.emplace_back();
    witness.script = {0x60}; // NOP
    witness.arguments.assign(8, Bytes(8192));
    auto price = [&] {
        VmCostUnits total = 0;
        std::string error;
        BOOST_REQUIRE(TransactionStaticInvocationCost(
            tx, DefaultTxProfile, kProfile, cost, total, error));
        return uint64_t(total);
    };
    BOOST_CHECK_EQUAL(price(), 2U); // 65536 bytes fit.
    witness.arguments.push_back({1});
    BOOST_CHECK_EQUAL(price(), 1U); // Only the script byte remains.

    tx.inputs.front().flags = 3;
    witness.arguments.pop_back();
    witness.arguments.back().resize(8192 - 16);
    BOOST_CHECK_EQUAL(price(), 2U); // 65,520 bytes plus the mint amount.
    witness.arguments.back().push_back(1);
    BOOST_CHECK_EQUAL(price(), 1U); // 65,521 bytes leave too little room.
}

// A witness with more arguments than the stack holds never runs, so it is
// not priced: it pays for its script bytes, as a script over the framing
// limits does. A mint's delta counts as one more item.
BOOST_AUTO_TEST_CASE(witness_over_the_stack_cap_pays_its_bytes) {
    static const VmCostProfile cost = ApprovedVmCostProfile(kInvocationCap);
    const Bytes script(100, 0x60); // 100 NOPs
    auto price = [&](uint8_t flags, size_t arguments) {
        Transaction tx;
        Input input;
        input.flags = flags;
        input.prev_txid.fill(0x11);
        input.sequence = UINT32_MAX;
        input.witnesses.push_back(
            BranchWitness{script, {}, std::vector<Bytes>(arguments)});
        tx.inputs.push_back(input);
        Output created;
        created.value = 1000;
        created.branches = {Hash32{}};
        created.branches[0].fill(0x44);
        created.paths = {{0}};
        tx.outputs.push_back(created);
        VmCostUnits total = 0;
        std::string error;
        BOOST_REQUIRE(TransactionStaticInvocationCost(
            tx, DefaultTxProfile, kProfile, cost, total, error));
        return uint64_t(total);
    };
    const size_t cap = kProfile.max_stack_items;
    // 100 bytes, and 100 NOPs at 1 each.
    BOOST_CHECK_EQUAL(price(1, cap), 200U);
    BOOST_CHECK_EQUAL(price(1, cap + 1), 100U);
    BOOST_CHECK_EQUAL(price(1, 65535), 100U);
    BOOST_CHECK_EQUAL(price(3, cap - 1), 200U);
    BOOST_CHECK_EQUAL(price(3, cap), 100U);
}

// One charge: what a transaction is charged for its scripts is the sum of
// what each script is charged when it runs, whatever the scripts read.
BOOST_AUTO_TEST_CASE(the_transaction_charge_is_the_sum_of_its_scripts) {
    // Read argument 0 of the other input's witness and hash it.
    const Outcome outcome =
        Run(Assemble({{0x4e, {}}, {0x00, {}}, {0x00, {}}, {0xdf, {}},
                      {0xba, {}}, {0x79, {}}, {0x4e, {}}}),
            {});
    BOOST_REQUIRE(outcome.priced);
    BOOST_CHECK(outcome.completed);
    BOOST_CHECK_EQUAL(uint64_t(outcome.transaction_charge),
                      uint64_t(outcome.sum_of_charges));
}

BOOST_AUTO_TEST_CASE(metered_work_never_exceeds_the_static_charge) {
    // Every assigned opcode, one-byte and two-byte.
    std::vector<uint16_t> assigned;
    for (unsigned op = 0; op < 256; ++op) {
        if (op != VM_EXT2_PREFIX &&
            ClassifyVmOpcode(uint8_t(op)) == VmOpcodeClass::Assigned) {
            assigned.push_back(uint16_t(op));
        }
        if (IsVmExt2Assigned(uint8_t(op))) {
            assigned.push_back(uint16_t(0x100 | op));
        }
    }
    BOOST_REQUIRE_GT(assigned.size(), 150U);

    // A fixed seed and a fixed count: the same scripts on every run.
    std::mt19937_64 rng(20261211);
    const size_t kScripts = 40000;
    std::set<uint16_t> charged_with, completed_with;
    size_t charged = 0, completed = 0, over_cap = 0, priced = 0, failures = 0;
    for (size_t n = 0; n < kScripts; ++n) {
        Generator generator{rng, assigned, {}, {}, 0};
        for (size_t steps = 1 + generator.Pick(12); steps > 0; --steps) {
            generator.Step(0);
        }
        const Bytes script = Assemble(generator.out);
        if (script.size() > kProfile.max_script_bytes) continue;
        std::vector<Bytes> arguments;
        for (size_t k = generator.Pick(3); k > 0; --k) {
            arguments.push_back(Bytes(generator.Pick(2) ? 16 : 300, 1));
        }
        const Outcome outcome = Run(script, arguments);
        if (!outcome.charged) {
            ++over_cap;
            continue;
        }
        ++charged;
        completed += outcome.completed;
        for (const Token &token : generator.out) {
            const uint16_t op =
                token.op == 0x100
                    ? uint16_t(token.data.size() <= 75 ? token.data.size()
                                                       : 0x4c)
                    : token.op == VM_EXT2_PREFIX && !token.data.empty()
                          ? uint16_t(0x100 | token.data[0])
                          : token.op;
            charged_with.insert(op);
            if (outcome.completed) completed_with.insert(op);
        }
        // The property. It holds for a script that fails part way too: the
        // work done before the failure was charged for.
        if (outcome.metered > outcome.charge) {
            if (++failures <= 10) {
                BOOST_ERROR("metered " << uint64_t(outcome.metered)
                                       << " exceeds the charge "
                                       << uint64_t(outcome.charge) << ": "
                                       << Describe(generator.out));
            }
        }
        // And the transaction is charged what its scripts are.
        if (outcome.priced) {
            ++priced;
            if (outcome.transaction_charge != outcome.sum_of_charges &&
                ++failures <= 10) {
                BOOST_ERROR("transaction charged "
                            << uint64_t(outcome.transaction_charge)
                            << ", its scripts "
                            << uint64_t(outcome.sum_of_charges) << ": "
                            << Describe(generator.out));
            }
        }
    }
    BOOST_CHECK_EQUAL(failures, 0U);
    BOOST_TEST_MESSAGE("scripts charged " << charged << ", completed "
                                          << completed << ", refused before "
                                          << "running " << over_cap
                                          << ", priced as transactions "
                                          << priced);
    BOOST_CHECK_GT(completed, kScripts / 4);
    BOOST_CHECK_GT(priced, kScripts / 2);
    // No opcode is left out: each assigned opcode was in a script that was
    // charged and run.
    for (uint16_t op : assigned) {
        BOOST_CHECK_MESSAGE(charged_with.count(op),
                            strprintf("opcode %03x was never run", op));
    }
    BOOST_TEST_MESSAGE("opcodes in a script that ran to the end: "
                       << completed_with.size() << " of " << assigned.size());
}

// The budget for a block's scripts follows the maximum block size, as the
// signature-check budget does, and the block assembler keeps within it.
BOOST_AUTO_TEST_CASE(block_script_cost_budget) {
    BOOST_CHECK_EQUAL(GetMaxBlockScriptCost(DEFAULT_MAX_BLOCK_SIZE),
                      64'000'000U);
    BOOST_CHECK_EQUAL(GetMaxBlockScriptCost(1'000'000), 2'000'000U);
    BOOST_CHECK_EQUAL(GetMaxBlockScriptCost(UINT64_MAX), UINT64_MAX);
    // A block of the maximum size holding nothing but signature checks at
    // the most the signature-check budget allows is within it.
    BOOST_CHECK_LT(GetMaxBlockSigChecksCount(DEFAULT_MAX_BLOCK_SIZE) * 210,
                   GetMaxBlockScriptCost(DEFAULT_MAX_BLOCK_SIZE));

    ::node::BlockFitter::Options options;
    options.nBlockSizeLimit = DEFAULT_MAX_BLOCK_SIZE;
    options.nMaxGeneratedBlockSize = 2'000'000;
    ::node::BlockFitter fitter(options);
    const uint64_t budget = GetMaxBlockScriptCost(2'000'000);
    BOOST_CHECK(fitter.testTxFits(100, 0, budget - 1));
    BOOST_CHECK(!fitter.testTxFits(100, 0, budget));
    fitter.addTx(100, 0, budget - 1000, Amount::zero());
    BOOST_CHECK(fitter.testTxFits(100, 0, 999));
    BOOST_CHECK(!fitter.testTxFits(100, 0, 1000));
    BOOST_CHECK(!fitter.testTxFits(100, 0, UINT64_MAX));
    fitter.removeTxUnchecked(100, 0, budget - 1000, Amount::zero());
    BOOST_CHECK(fitter.testTxFits(100, 0, 1000));
    fitter.addTx(100, 0, 5000, Amount::zero());
    fitter.resetBlock();
    BOOST_CHECK_EQUAL(fitter.nBlockScriptCost, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
