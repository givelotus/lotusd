// Copyright (c) 2026 The Lotus developers
#include "block_cost.h"
#include "block_wire.h"

#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace lotus::v2;

namespace {
const TxProfile TX{256, 256, 256, 8192, 64, 8192, 64};
const VmProfile VM{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
const VmCostProfile PREPARATION_COST = [] {
    VmCostProfile cost;
    cost.max_invocation_cost = 1000000;
    cost.structural_byte_cost = 1;
    for (auto &op : cost.opcode) op.base = 1;
    return cost;
}();
const MonetaryProfile MONETARY{2, 18, 10, 1ULL << 34, 32, 32,
                              10, 1000, 200, Hash{9}};

void Check(bool ok, const std::string &message) {
    if (!ok) throw std::runtime_error(message);
}

template <typename Test>
void Reject(Test test, const std::string &message) {
    try {
        test();
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error(message);
}

void CheckOuterCosts() {
    const BlockCostProfile development{1, 1, 1, 1};
    Check(AuthenticatedEnvelopeCost(1, 1, development) == 993,
          "development envelope retains its existing schedule");
    // 286 fixed, 7 per transaction, and 2 per frame-prefix byte.
    Check(P05EnvelopeCost(4, 2) == 308 && P05EnvelopeCost(1, 1) == 295,
          "P05 envelope with mixed frame widths");
    Reject([] { P05EnvelopeCost(0, 0); }, "block without coinbase");
    const std::array<P05PricedTransaction, 2> block{{
        {103, {389, 389}},
        {253, {755, 900}},
    }};
    const auto costs = ComputeP05BlockCosts(block, MONETARY);
    Check(costs.frame_prefix_bytes == 4 && costs.account_cost == 1454 &&
              costs.enforce_cost == 1600 && costs.enforce_own_cost == 684,
          "P05 block sums effective costs and separates coinbase envelope");
    Reject([&] { ComputeP05BlockCosts({}, MONETARY); }, "missing coinbase cost");
    auto invalid = block;
    invalid[1].linear_costs.enforce_linear = 754;
    Reject([&] { ComputeP05BlockCosts(invalid, MONETARY); },
           "enforcement must include accounting");
    auto flat = MONETARY;
    flat.tx_knee_shift = 128;
    invalid[1].linear_costs = {UINT64_MAX, UINT64_MAX};
    Reject([&] { ComputeP05BlockCosts(invalid, flat); }, "block cost must fit u64");

    Transaction tx;
    tx.inputs.emplace_back();
    tx.inputs[0].flags = 2;
    tx.inputs[0].prev_index = 1;
    tx.inputs[0].sequence = UINT32_MAX;
    tx.outputs.emplace_back();
    auto &output = tx.outputs[0];
    output.value = 10;
    output.branches = {Hash{}};
    output.paths = {{0}};
    // The 103-byte transaction pays 206 wire CU, 30 hash CU, 151
    // state CU, and two records. A burned output writes no state key.
    Check(P05TransactionLinearCost(tx, TX, {}, {}) == 389,
          "coinbase pays outer work with no invocation or resolution");
    output.flags = 2;
    output.paths.clear();
    // Burning omits the state key and encodes a path vector without entries.
    Check(P05TransactionLinearCost(tx, TX, {}, {}) == 234,
          "burn output contributes its own wire and no state key");
    Check(AuthenticatedTransactionCostsResolved(tx, TX, {}, 1, 0, 0,
                                                development).account_linear == 1570,
          "development transaction retains its existing schedule");

    output.flags = 0;
    output.paths = {{0}};
    tx.inputs[0].flags = 1;
    tx.inputs[0].prev_txid[0] = 1;
    tx.inputs[0].witnesses = {BranchWitness{{0x4e}, {}, {}}};
    Coin spent;
    spent.outpoint = {tx.inputs[0].prev_txid, tx.inputs[0].prev_index};
    spent.output = output;
    const auto cost = P05TransactionLinearCost(tx, TX, {spent}, {2});
    Check(P05TransactionLinearCost(tx, TX, {spent}, {5}) == cost + 3,
          "independently priced invocation is added once");
    Reject([&] { P05TransactionLinearCost(tx, TX, {}, {2}); },
           "missing resolved coin");
    Reject([&] { P05TransactionLinearCost(tx, TX, {spent, spent}, {2}); },
           "extra resolved coin");
    Reject([&] { P05TransactionLinearCost(tx, TX, {spent}, {~VmCostUnits(0)}); },
           "transaction linear cost must fit u64");
    spent.outpoint.index = 0;
    Reject([&] { P05TransactionLinearCost(tx, TX, {spent}, {2}); },
           "resolved coin for the wrong spend");
}

void CheckAuthenticatedPrice() {
    Transaction tx;
    auto &spend = tx.inputs.emplace_back();
    spend.flags = 1;
    spend.prev_txid[0] = 1;
    spend.sequence = UINT32_MAX;
    spend.witnesses = {BranchWitness{{0x4e}, {}, {}}};
    auto &output = tx.outputs.emplace_back();
    output.value = 10;
    output.branches = {BranchLeaf(spend.witnesses[0].script)};
    output.paths = {{0}};
    Coin spent;
    spent.outpoint = {spend.prev_txid, spend.prev_index};
    spent.output = output;
    auto check_price = [&](VmCostUnits invocation_cost) {
        const auto price = PriceP05Transaction(tx, TX, {}, {spent}, VM,
                                               PREPARATION_COST);
        std::string error;
        std::vector<uint8_t> wire;
        Check(EncodeTransaction(tx, TX, wire, error), error);
        Check(price.serialized_bytes == wire.size(), "canonical priced width");
        const auto expected = P05TransactionLinearCost(tx, TX, {spent},
                                                       {invocation_cost});
        Check(price.linear_costs.account_linear == expected &&
                  price.linear_costs.enforce_linear == expected,
              "approved invocation charge must reach both genesis views: expected " +
                  std::to_string(expected) + ", got " +
                  std::to_string(price.linear_costs.account_linear) + " and " +
                  std::to_string(price.linear_costs.enforce_linear));
    };

    check_price(3); // TRUE charges one CU each for framing, base, and result.
    spend.witnesses[0].script = {0x5e, 0x4c, 0xfd};
    Reject([&] { PriceP05Transaction(tx, TX, {}, {spent}, VM, PREPARATION_COST); },
           "OP_SUCCESS still requires an authenticated branch");
    spent.output.branches[0] = BranchLeaf(spend.witnesses[0].script);
    check_price(3); // OP_SUCCESS charges the full byte length, including suffix.

    auto &mint = tx.inputs.emplace_back();
    mint.flags = 3;
    mint.sequence = UINT32_MAX;
    mint.witnesses = {BranchWitness{{0x79, 0x4e}, {}, {}}};
    mint.prev_txid = BranchLeaf(mint.witnesses[0].script);
    auto &issued = tx.outputs.emplace_back(tx.outputs.front());
    issued.flags = OUTPUT_FLAG_HAS_TOKEN;
    issued.token_id = mint.prev_txid;
    check_price(9); // Mint adds DROP(16-byte delta) and TRUE for six CU.
    Reject([&] { PriceP05Transaction(tx, TX, {}, {}, VM, PREPARATION_COST); },
           "missing spend cannot supply a mint slot");

    spent.output.legacy_script = VmBytes{0x51};
    bool bridge_unsupported = false;
    try {
        PriceP05Transaction(tx, TX, {}, {spent}, VM, PREPARATION_COST);
    } catch (const std::domain_error &) {
        bridge_unsupported = true;
    }
    Check(bridge_unsupported, "legacy bridge requires an approved charge");
}

void CheckVectors() {
    std::string tx_hex, coinbase_hex;
    uint64_t invocation;
    size_t count;
    while (std::cin >> tx_hex >> coinbase_hex >> invocation >> count) {
        Transaction tx, coinbase;
        std::string error;
        const auto tx_bytes = ParseHex(tx_hex);
        const auto cb_bytes = ParseHex(coinbase_hex);
        Check(DecodeTransaction(tx_bytes, TX, tx, error), error);
        Check(DecodeTransaction(cb_bytes, TX, coinbase, error), error);
        Check(count <= tx.inputs.size(), "vector has too many resolved coins");
        std::vector<Coin> spends;
        for (size_t i = 0; i < count; ++i) {
            Coin coin;
            std::string txid, output_hex;
            size_t record_size;
            const bool parsed = bool(std::cin >> txid >> coin.outpoint.index >>
                                     output_hex >> record_size);
            Check(parsed, "incomplete resolved coin vector");
            const auto txid_bytes = ParseHex(txid);
            Check(txid_bytes.size() == coin.outpoint.tx_id.size(), "vector outpoint");
            std::copy(txid_bytes.begin(), txid_bytes.end(), coin.outpoint.tx_id.begin());
            const bool decoded = DecodeCoinOutput(ParseHex(output_hex), coin.output, error);
            Check(decoded, error);
            std::vector<uint8_t> encoded;
            Check(EncodeCoin(coin, encoded) && encoded.size() == record_size,
                  "reference Coin record size");
            spends.push_back(std::move(coin));
        }
        const uint64_t wire_size = tx_bytes.size();
        const auto cost = P05TransactionLinearCost(tx, TX, spends, {invocation});
        Check(P05TransactionLinearCost(tx, TX, spends, {invocation}, &wire_size) == cost,
              "canonical cached size yields identical cost");
        const auto cb_cost = P05TransactionLinearCost(coinbase, TX, {}, {});
        const auto priced_coinbase = PriceP05Transaction(coinbase, TX, {}, {}, VM,
                                                        PREPARATION_COST);
        Check(priced_coinbase.serialized_bytes == cb_bytes.size() &&
                  priced_coinbase.linear_costs.account_linear == cb_cost &&
                  priced_coinbase.linear_costs.enforce_linear == cb_cost,
              "coinbase uses its outer cost without VM preparation");
        if (std::none_of(spends.begin(), spends.end(), [](const Coin &coin) {
                return coin.output.legacy_script.has_value();
            })) {
            const auto price = PriceP05Transaction(tx, TX, {}, spends, VM,
                                                   PREPARATION_COST);
            Check(price.serialized_bytes == wire_size &&
                      price.linear_costs.account_linear == cost &&
                      price.linear_costs.enforce_linear == cost,
                  "native or mint vector must match independently priced VM work");
        }
        const std::array<P05PricedTransaction, 2> block{{
            {cb_bytes.size(), {cb_cost, cb_cost}},
            {wire_size, {cost, cost}},
        }};
        const auto summary = ComputeP05BlockCosts(block, MONETARY);
        std::cout << wire_size << ' ' << cost << ' ' << cb_cost << ' '
                  << summary.frame_prefix_bytes << ' ' << summary.account_cost
                  << ' ' << summary.enforce_own_cost << '\n';
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--vectors") {
            CheckVectors();
        } else {
            CheckOuterCosts();
            CheckAuthenticatedPrice();
            std::cout << "P05 outer cost checks passed\n";
        }
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
