// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Produces the canonical table bytes and digest with the second, independent generator.
// Usage: snowstorm-v2-run-table [first_k last_k [beta_num beta_den eps_num eps_den [jobs [out]]]]
#include "run_table_model.h"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <thread>

using namespace snowstorm_v2_oracle;
using namespace snowstorm_v2_oracle::run_table;

int main(int argc, char **argv) {
    u32 first = 3, last = 64, jobs = 4;
    Ratio beta{1, 5}, eps{1, 1000000000};
    if (argc > 2) {
        first = static_cast<u32>(std::strtoul(argv[1], nullptr, 10));
        last = static_cast<u32>(std::strtoul(argv[2], nullptr, 10));
    }
    if (argc > 6) {
        beta = {std::strtoull(argv[3], nullptr, 10), std::strtoull(argv[4], nullptr, 10)};
        eps = {std::strtoull(argv[5], nullptr, 10), std::strtoull(argv[6], nullptr, 10)};
    }
    if (argc > 7) jobs = static_cast<u32>(std::strtoul(argv[7], nullptr, 10));
    Table table;
    table.beta = beta;
    table.epsilon = eps;
    table.first_k = first;
    table.last_k = last;
    table.entries.resize(last - first + 1);
    std::atomic<u32> next{last};
    std::atomic<bool> failed{false};
    // Largest K first, so the heavy ones are spread across workers.
    const auto worker = [&] {
        for (;;) {
            const u32 k = next.fetch_sub(1);
            if (k < first || k > last) return;
            if (build_k(k, beta, eps, table.entries[k - first]) != Build::ok) failed = true;
        }
    };
    std::vector<std::thread> threads;
    for (u32 i = 0; i < jobs; ++i) threads.emplace_back(worker);
    for (auto &thread : threads) thread.join();
    if (failed) {
        std::fprintf(stderr, "infeasible or invalid\n");
        return 2;
    }
    u64 work = 0;
    for (const auto &e : table.entries) {
        std::printf("K=%u a=%u e_a=%u e_k=%u R_root=%u R_item=%u work=%llu\n", e.k, e.a, e.e.front(), e.e.back(), e.root.run_max,
                    e.item.run_max, static_cast<unsigned long long>(e.work));
        work += e.work;
    }
    const auto bytes = canonical_bytes(table);
    if (argc > 8) {
        std::ofstream out(argv[8], std::ios::binary);
        out.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    std::printf("work=%llu bytes=%zu sha256=%s\n", static_cast<unsigned long long>(work), bytes.size(), hex(sha256(bytes)).c_str());
    return 0;
}
