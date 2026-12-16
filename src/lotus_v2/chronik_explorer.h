// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_CHRONIK_EXPLORER_H
#define LOTUS_V2_CHRONIK_EXPLORER_H
#include "transaction.h"
#include <span>
namespace lotus::v2 {
struct ChronikWireRange {
    uint64_t offset{}, length{};
    bool operator==(const ChronikWireRange &) const = default;
};
struct ChronikWitness {
    ChronikWireRange script, siblings_table;
    uint32_t siblings_count{};
    ChronikWireRange arguments_table;
    uint32_t arguments_count{};
};
// The selector an input has in Chronik's index: 1 spend, 2 coinbase and 3
// mint as on the wire; 4 and 5 are the spend and the coinbase of a legacy
// (version 1 or 2) transaction; 6 is an expired spend, which is kind 4 on
// the wire; 7 is a read input, which is kind 5 on the wire and consumes
// nothing.
inline constexpr uint8_t CHRONIK_EXPIRED_SPEND = 6;
inline constexpr uint8_t CHRONIK_READ = 7;
struct ChronikFullInput {
    Hash32 prev_txid{};
    uint32_t prev_index{}, sequence{};
    uint8_t flags{}, path_index{};
    bool has_coinbase_data{};
    ChronikWireRange coinbase_data;
    std::vector<ChronikWitness> witnesses;
};
// Derive locations only from a native-decoded transaction. Re-encoding must
// match the entire exact source frame before any facts are published. This
// does not parse unknown bytes or resolve historical coins; DB staging owns
// resolution against its historical outputs and in-block writes.
bool MakeChronikExplorerFacts(const Transaction &, const TxProfile &,
                              std::span<const uint8_t> source,
                              std::vector<uint8_t> &wire,
                              std::vector<ChronikFullInput> &inputs,
                              std::string &error);
} // namespace lotus::v2
#endif
