// The chain profile a header index is opened with.
#ifndef LOTUS_V2_HEADER_CONTEXT_H
#define LOTUS_V2_HEADER_CONTEXT_H
#include "header.h"
#include <optional>
#include <string>
#include <vector>
namespace lotus::v2 {
struct HeaderChainProfile {
    ChainId chain_id{};
    uint32_t version{};
    uint64_t genesis_time{};
    uint32_t genesis_bits{};
    Hash pow_limit{};
    int64_t half_life_seconds{};
    int64_t spacing_seconds{};
    // Exact manifest genesis. Zero permits synthetic module fixtures only;
    // daemon initialization must require a nonzero anchor before opening state.
    Hash genesis_id{};
};
} // namespace lotus::v2
#endif
