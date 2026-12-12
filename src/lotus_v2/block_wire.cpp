// Copyright (c) 2026 The Lotus developers
#include "block_wire.h"
namespace lotus::v2 {
uint64_t CompactSizeWidth(uint64_t v) {
    return v < 253 ? 1 : v <= 65535 ? 3 : v <= UINT32_MAX ? 5 : 9;
}
} // namespace lotus::v2
