// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <cstdint>
namespace snowstorm_math_test {
/** Self-contained seeded stream, so a failing trial reproduces from its seed. */
class Rng {
    std::uint64_t state_;
public:
    explicit Rng(std::uint64_t seed) : state_(seed) {}
    std::uint64_t next() noexcept {
        auto value = state_ += 0x9e3779b97f4a7c15ULL;
        value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
        value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
        return value ^ (value >> 31);
    }
    std::uint64_t nonzero() noexcept {
        auto value = next();
        while (value == 0) value = next();
        return value;
    }
    std::uint64_t bounded(std::uint64_t exclusive) noexcept { return next() % exclusive; }
};
/** A value that changes when this thread allocates: a count of calls in a build replacing
 * operator new, and jemalloc's allocated-byte counter in a build using jemalloc.
 */
std::uint64_t heap_probe() noexcept;
/** Whether a direct allocation moves the probe. A test depending on it must fail if not. */
bool heap_probe_sees_allocation() noexcept;
} // namespace snowstorm_math_test
