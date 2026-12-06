// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "../src/field_batch.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <snowstorm/cell.h>
#include <algorithm>
#include <vector>
#if defined(__aarch64__) && defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__aarch64__) && defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#elif defined(__x86_64__)
#include <cpuid.h>
#endif

namespace {
using namespace snowstorm;
using namespace snowstorm::gf64;
using snowstorm_math_test::Rng;

/** Schoolbook GF(2^64) product, independent of every multiply and table in the library. */
std::uint64_t reference_mul(std::uint64_t a, std::uint64_t b) {
    std::uint64_t result = 0;
    for (int bit = 0; bit < 64; ++bit) {
        if (b & 1) result ^= a;
        a = (a << 1) ^ ((a >> 63) * 0x1b);
        b >>= 1;
    }
    return result;
}
std::vector<Backend> backends() {
    std::vector<Backend> result;
    for (const auto backend : {Backend::portable, Backend::pmull, Backend::pclmul}) {
        if (backend_available(backend)) result.push_back(backend);
    }
    return result;
}
/** The CPU's capability, read here without the library's own detection. */
bool cpu_has_carryless_multiply() {
#if defined(__aarch64__) && defined(__APPLE__)
    int available = 0;
    std::size_t size = sizeof(available);
    return sysctlbyname("hw.optional.arm.FEAT_PMULL", &available, &size, nullptr, 0) == 0 && available != 0;
#elif defined(__aarch64__) && defined(__linux__)
    return (getauxval(AT_HWCAP) & HWCAP_PMULL) != 0;
#elif defined(__x86_64__)
    unsigned eax{}, ebx{}, ecx{}, edx{};
    return __get_cpuid(1, &eax, &ebx, &ecx, &edx) != 0 && (ecx & bit_PCLMUL) != 0;
#else
    return false;
#endif
}
std::vector<std::uint64_t> edge_values(Rng &rng, std::size_t count) {
    std::vector<std::uint64_t> values{1, 2, 3, 0x1b, ~std::uint64_t{0}, std::uint64_t{1} << 63,
                                      0x8000000000000001ULL, 0xaaaaaaaaaaaaaaaaULL, 0x5555555555555555ULL};
    while (values.size() < count) values.push_back(rng.nonzero());
    return values;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_field)

// A hardware backend must be present here, or the equality test proves nothing about
// it. The portable backend is the fallback every other CPU uses.
BOOST_AUTO_TEST_CASE(dispatch_selects_available_hardware) {
    const auto selected = backend();
    BOOST_REQUIRE(backend_available(selected));
    BOOST_TEST_MESSAGE("selected backend " << static_cast<int>(selected) << "; available " << backends().size());
    // Wrong kernels still give right answers, only slowly, so check the routing itself.
    BOOST_CHECK(!detail::kernels_are_hardware(Backend::portable));
    if (cpu_has_carryless_multiply()) {
        BOOST_CHECK(selected != Backend::portable);
        BOOST_CHECK(detail::kernels_are_hardware(selected));
    } else {
        BOOST_TEST_MESSAGE("this CPU has no carry-less multiply: only the software kernels ran");
        BOOST_CHECK(selected == Backend::portable);
    }
}

// Zero is outside the inverse tests' domain, but not the multiply's.
BOOST_AUTO_TEST_CASE(multiply_by_zero_on_every_backend) {
    Rng rng(0xf1e10000);
    const auto values = edge_values(rng, 64);
    const std::vector<std::uint64_t> zeros(values.size(), 0);
    std::vector<std::uint64_t> output(values.size(), 1);
    for (const auto backend : backends()) {
        BOOST_REQUIRE(detail::mul_batch_backend(backend, values, zeros, output) == Error::ok);
        BOOST_CHECK(output == zeros);
        std::fill(output.begin(), output.end(), 1);
        BOOST_REQUIRE(detail::mul_batch_backend(backend, zeros, values, output) == Error::ok);
        BOOST_CHECK(output == zeros);
    }
}

BOOST_AUTO_TEST_CASE(every_kernel_matches_reference_on_every_backend) {
    Rng rng(0xf1e10001);
    const auto values = edge_values(rng, 20000);
    auto other = values;
    std::reverse(other.begin(), other.end());
    for (const auto backend : backends()) {
        std::vector<detail::OddPowers> powers(values.size());
        BOOST_REQUIRE(detail::odd_powers_batch_backend(backend, values, powers) == Error::ok);
        std::vector<std::uint64_t> products(values.size());
        BOOST_REQUIRE(detail::mul_batch_backend(backend, values, other, products) == Error::ok);
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto x = values[i];
            const auto squared = reference_mul(x, x);
            const auto cube = reference_mul(squared, x);
            BOOST_REQUIRE_EQUAL(powers[i].cube, cube);
            BOOST_REQUIRE_EQUAL(powers[i].fifth, reference_mul(cube, squared));
            std::uint64_t inverse{};
            BOOST_REQUIRE(detail::inv_backend(backend, x, inverse) == Error::ok);
            BOOST_REQUIRE_EQUAL(reference_mul(inverse, x), 1U);
            BOOST_REQUIRE_EQUAL(products[i], reference_mul(x, other[i]));
        }
    }
}

BOOST_AUTO_TEST_CASE(batch_inverse_matches_on_every_backend) {
    Rng rng(0xf1e10002);
    for (const std::size_t size : {std::size_t{1}, std::size_t{2}, std::size_t{3}, std::size_t{64}, std::size_t{1000}}) {
        const auto input = edge_values(rng, std::max<std::size_t>(size, 9));
        const auto used = std::span(input).first(size);
        std::vector<std::uint64_t> first_output;
        for (const auto backend : backends()) {
            std::vector<std::uint64_t> output(size), scratch(size);
            BOOST_REQUIRE(detail::batch_inv_backend(backend, used, output, scratch) == Error::ok);
            for (std::size_t i = 0; i < size; ++i) BOOST_REQUIRE_EQUAL(reference_mul(output[i], used[i]), 1U);
            if (first_output.empty()) first_output = output;
            BOOST_CHECK(output == first_output);
        }
    }
}

// The public checks stay in front of every kernel.
BOOST_AUTO_TEST_CASE(batch_inverse_refuses_bad_input_on_every_backend) {
    for (const auto backend : backends()) {
        std::vector<std::uint64_t> input{1, 0, 3}, output(3), scratch(3), small(2);
        BOOST_CHECK(detail::batch_inv_backend(backend, input, output, scratch) == Error::zero_inverse);
        BOOST_CHECK(detail::batch_inv_backend(backend, input, small, scratch) == Error::capacity);
        input[1] = 2;
        BOOST_CHECK(detail::batch_inv_backend(backend, input, output, input) == Error::invalid_argument);
        std::uint64_t ignored{};
        BOOST_CHECK(detail::inv_backend(backend, 0, ignored) == Error::zero_inverse);
    }
    const std::vector<std::uint64_t> values{1};
    std::vector<detail::OddPowers> none;
    BOOST_CHECK(detail::odd_powers_batch(values, none) == Error::capacity);
}

BOOST_AUTO_TEST_CASE(item_powers_uses_selected_backend_correctly) {
    Rng rng(0xf1e10003);
    for (int i = 0; i < 100000; ++i) {
        const auto x = rng.nonzero();
        const auto powers = item_powers(x);
        const auto squared = reference_mul(x, x);
        BOOST_REQUIRE_EQUAL(powers.item, x);
        BOOST_REQUIRE_EQUAL(powers.cube, reference_mul(squared, x));
        BOOST_REQUIRE_EQUAL(powers.fifth, reference_mul(powers.cube, squared));
    }
}

BOOST_AUTO_TEST_SUITE_END()
