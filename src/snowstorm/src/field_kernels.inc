// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Batch kernels, included once per backend inside its own namespace. The includer
// defines KERNEL_ATTRIBUTES plus KERNEL_MUL and KERNEL_SQUARE, so that the carry-less
// multiply inlines into the loop: a target-attributed instruction cannot inline into
// a function without that target, which rules out a shared template. Results match
// mul and square on every backend, and the tests compare them.

KERNEL_ATTRIBUTES OddPowers odd_powers_one(std::uint64_t x) noexcept {
    const auto squared = KERNEL_SQUARE(x);
    return {KERNEL_MUL(squared, x), KERNEL_MUL(KERNEL_SQUARE(squared), x)};
}

KERNEL_ATTRIBUTES void odd_powers_many(const std::uint64_t *input, OddPowers *output, std::size_t count) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
        const auto x = input[i];
        const auto squared = KERNEL_SQUARE(x);
        output[i] = {KERNEL_MUL(squared, x), KERNEL_MUL(KERNEL_SQUARE(squared), x)};
    }
}

KERNEL_ATTRIBUTES void mul_many(const std::uint64_t *a, const std::uint64_t *b, std::uint64_t *output,
                                std::size_t count) noexcept {
    for (std::size_t i = 0; i < count; ++i) output[i] = KERNEL_MUL(a[i], b[i]);
}

/** Repeated squaring helper (plain function avoids GCC vs Clang lambda attribute ordering). */
KERNEL_ATTRIBUTES std::uint64_t square_repeat(std::uint64_t value, unsigned count) noexcept {
    for (unsigned i = 0; i < count; ++i) value = KERNEL_SQUARE(value);
    return value;
}

/** Itoh-Tsujii, as in inv(): beta_k=x^(2^k-1) built to k=32, then concatenated. */
KERNEL_ATTRIBUTES std::uint64_t inverse_one(std::uint64_t x) noexcept {
    constexpr std::array<unsigned, 5> lengths{1, 2, 4, 8, 16};
    std::array<std::uint64_t, lengths.size() + 1> powers{};
    powers[0] = x;
    for (std::size_t i = 0; i < lengths.size(); ++i)
        powers[i + 1] = KERNEL_MUL(square_repeat(powers[i], lengths[i]), powers[i]);
    auto result = powers.back();
    for (std::size_t i = lengths.size(); i != 0; --i)
        result = KERNEL_MUL(square_repeat(result, lengths[i - 1]), powers[i - 1]);
    return KERNEL_SQUARE(result);
}

/** Montgomery's trick. Callers have checked sizes, overlap and absence of zero. */
KERNEL_ATTRIBUTES void batch_inverse(const std::uint64_t *input, std::uint64_t *output,
                                     std::uint64_t *scratch, std::size_t count) noexcept {
    std::uint64_t product = 1;
    for (std::size_t i = 0; i < count; ++i) {
        scratch[i] = product;
        product = KERNEL_MUL(product, input[i]);
    }
    auto inverse = inverse_one(product);
    for (std::size_t i = count; i != 0; --i) {
        const auto original = input[i - 1];
        output[i - 1] = KERNEL_MUL(inverse, scratch[i - 1]);
        inverse = KERNEL_MUL(inverse, original);
    }
}
