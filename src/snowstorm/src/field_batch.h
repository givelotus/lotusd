// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/gf64.h>
#include <cstddef>
#include <cstdint>
#include <span>
namespace snowstorm::gf64::detail {
struct OddPowers {
    std::uint64_t cube{};
    std::uint64_t fifth{};
};
/** x^3 and x^5 through the runtime-selected backend, with its multiply inlined. */
OddPowers odd_powers(std::uint64_t x) noexcept;
/** The same over a span. Sizes must match: otherwise capacity and no output. */
Error odd_powers_batch(std::span<const std::uint64_t> input, std::span<OddPowers> output) noexcept;
/** Explicit backend, for equality tests and benchmarks of each kernel. A backend this
 * CPU lacks returns invalid_argument. batch_inv keeps gf64::batch_inv's checks. */
Error odd_powers_batch_backend(Backend backend, std::span<const std::uint64_t> input,
                               std::span<OddPowers> output) noexcept;
Error batch_inv_backend(Backend backend, std::span<const std::uint64_t> input,
                        std::span<std::uint64_t> output, std::span<std::uint64_t> scratch) noexcept;
Error inv_backend(Backend backend, std::uint64_t x, std::uint64_t &output) noexcept;
/** Whether a backend routes to carry-less kernels, not the software ones. */
bool kernels_are_hardware(Backend backend) noexcept;
/** output[i] = a[i]*b[i], with one inlined multiply per element. Sizes must match. */
Error mul_batch_backend(Backend backend, std::span<const std::uint64_t> a, std::span<const std::uint64_t> b,
                        std::span<std::uint64_t> output) noexcept;
} // namespace snowstorm::gf64::detail
