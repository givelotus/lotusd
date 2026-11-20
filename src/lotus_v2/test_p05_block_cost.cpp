// Copyright (c) 2026 The Lotus developers
#include "block_cost.h"
#include "block_wire.h"

#include <util/strencodings.h>

#include <algorithm>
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
        const auto cb_frame = CompactSizeWidth(cb_bytes.size());
        const auto full_frames = cb_frame + CompactSizeWidth(tx_bytes.size());
        std::cout << tx_bytes.size() << ' ' << cost << ' ' << cb_cost << ' '
                  << P05EnvelopeCost(cb_frame, 1) << ' '
                  << P05EnvelopeCost(full_frames, 2) << '\n';
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--vectors") {
            CheckVectors();
        } else {
            CheckOuterCosts();
            std::cout << "P05 outer cost checks passed\n";
        }
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
