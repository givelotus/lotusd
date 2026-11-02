// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef LOTUS_SNOWSTORM_TEST_V2_IMPL_HEAP_H
#define LOTUS_SNOWSTORM_TEST_V2_IMPL_HEAP_H

#include <cstdint>

namespace snowstorm::v2 {
/** Bytes this thread has asked of the heap so far. */
std::uint64_t heap_bytes() noexcept;
/** Whether heap_bytes sees an allocation at all, so a test can't pass by reading zero. */
bool heap_bytes_visible() noexcept;
} // namespace snowstorm::v2

#endif
