// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Prints rows of run_table_default.inc. Rows are independent, so they may be generated in
// parallel and concatenated in ascending K:
//
//   seq 3 64 | xargs -P6 -I{} sh -c 'snowstorm-gen-run-table {} > rows/{}.inc'
//   for k in $(seq 3 64); do cat rows/$k.inc; done > src/v2/run_table_default.inc
//
// Offline only. The core never runs this; it consults the resulting table (§8.3).
#include <snowstorm/v2/evidence.h>
#include <cstdio>
#include <cstdlib>
#include <string>
namespace snowstorm::v2::detail {
ApiError run_table_row_text(std::uint32_t k, Rational beta, Rational epsilon, std::string &out);
}
int main(int argc, char **argv) {
    if (argc != 2 && argc != 4) {
        std::fprintf(stderr, "usage: %s K [beta_den epsilon_den]\n", argv[0]);
        return 2;
    }
    using namespace snowstorm::v2;
    const auto k = static_cast<std::uint32_t>(std::strtoul(argv[1], nullptr, 10));
    const Rational beta{1, argc == 4 ? std::strtoull(argv[2], nullptr, 10) : 5};
    const Rational epsilon{1, argc == 4 ? std::strtoull(argv[3], nullptr, 10) : 1000000000};
    std::string text;
    if (detail::run_table_row_text(k, beta, epsilon, text) != ApiError::ok) {
        std::fprintf(stderr, "no row for K=%u\n", k);
        return 1;
    }
    std::fputs(text.c_str(), stdout);
    return 0;
}
