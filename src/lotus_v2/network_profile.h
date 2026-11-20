// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef LOTUS_V2_NETWORK_PROFILE_H
#define LOTUS_V2_NETWORK_PROFILE_H

#include "monetary.h"

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace lotus::v2 {

/**
 * The monetary, resource and stake constants of one network. This is the only
 * place a network's values are written down; the node, the mempool and block
 * building all read them from here.
 *
 * Issuance: R_0, k_boot, T_g and W_g. Resources:
 * S_tx_knee, w, E_0, E_min, S_linear, S_quad, the cu weights and C_envelope.
 *
 * A field that is std::nullopt is a constant the specification hasn't fixed
 * yet. A network with any unset constant has no usable profile, and the node
 * refuses to start on it (see UnsetMonetaryConstants).
 */
struct NetworkMonetaryConstants {
    const char *network;

    uint64_t bootstrap_reserve; // R_0, atoms
    uint32_t boot_shift;        // k_boot
    uint64_t genesis_tail;      // T_g, atoms
    Hash genesis_work;          // W_g, little-endian

    std::optional<uint32_t> tx_knee_shift; // S_tx_knee
    std::optional<uint32_t> ema_shift;     // w
    std::optional<uint64_t> initial_ema;   // E_0, cu
    std::optional<uint64_t> ema_min;       // E_min, cu
    std::optional<uint32_t> linear_shift;  // S_linear
    std::optional<uint32_t> quad_shift;    // S_quad

    // The cu weights and C_envelope are not fixed for any launch network.
    // A development network may instead use these labelled stand-ins:
    // L = serialized bytes + 64 * (inputs + outputs), and
    // C_envelope = 138 + 64 * transaction count.
    bool cost_stand_ins;

    // Fee and dust floors, atoms. MIN_FEE_PER_KB, DUST_LIMIT (doubled, the
    // token-output burn) and the cleaning-crew reward per
    // swept expired coin.
    uint64_t min_fee_per_kb;
    uint64_t dust_limit;
    uint64_t cleaning_crew_reward;

    // Avalanche policy, not consensus: the smallest stake a proof may hold and
    // the stake a usable quorum needs, atoms.
    uint64_t stake_dust;
    uint64_t min_quorum_stake;
    bool p05_costs{false};
};

constexpr Hash WorkFromU64(uint64_t work) {
    Hash bytes{};
    for (size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<uint8_t>(work >> (8 * i));
    }
    return bytes;
}

/**
 * Set A, the launch issuance (issuance calibration note), approved by the
 * owner. The tail follows work with no clip: there is no T_min or T_max.
 * S_tx_knee = 18 is the approved knee (P05, constants audit): 2^18 =
 * 262,144 cu. w = 10 is the specification's candidate. The fee floor and
 * dust limit are the owner's: the specification's original 1000 atoms/kB
 * and 546 atoms, as on regtest.
 * The stake dust and quorum are the owner's 100,000 and 10,000,000 XPI.
 * E_0 = E_min = 2^34 cu and the 2,000-atom cleaning-crew reward are the
 * owner's. S_linear, S_quad, the cu weights and C_envelope are still unset.
 */
inline constexpr NetworkMonetaryConstants MainnetMonetaryConstants{
    "main",
    /*bootstrap_reserve=*/157'286'400'000'000'000, // 157,286,400,000 XPI
    /*boot_shift=*/20,
    /*genesis_tail=*/378'000'000,                 // 378 XPI
    /*genesis_work=*/WorkFromU64(1'800'000'641'450'944), // bits 0x1a280830
    /*tx_knee_shift=*/18, // approved (P05)
    /*ema_shift=*/10,     // candidate
    /*initial_ema=*/uint64_t{1} << 34, // 17,179,869,184 cu
    /*ema_min=*/uint64_t{1} << 34,
    /*linear_shift=*/std::nullopt,
    /*quad_shift=*/std::nullopt,
    /*cost_stand_ins=*/false,
    /*min_fee_per_kb=*/1'000,
    /*dust_limit=*/546,
    /*cleaning_crew_reward=*/2'000,
    /*stake_dust=*/100'000'000'000,         // 100,000 XPI
    /*min_quorum_stake=*/10'000'000'000'000, // 10,000,000 XPI
};

/** Testnet uses Set A unchanged, so it rehearses the launch values. */
inline constexpr NetworkMonetaryConstants TestnetMonetaryConstants = [] {
    NetworkMonetaryConstants constants = MainnetMonetaryConstants;
    constants.network = "test";
    return constants;
}();

/**
 * The regtest variant of the development profile, stated in
 * docs/lotus-v2/development-profile.md ("Regtest variant"). It keeps the
 * development knee, EMA and burn shifts and its fee and dust floors, has no
 * bootstrap reserve, and pays a tail of 5,000 XPI, the 5,000,000,000 atoms
 * regtest blocks have always paid: regtest does not retarget, so its work,
 * and with it the tail, stays at the genesis anchor. Its cost model is the
 * stand-ins.
 */
inline constexpr NetworkMonetaryConstants RegtestMonetaryConstants{
    "regtest",
    /*bootstrap_reserve=*/0,
    /*boot_shift=*/20,
    /*genesis_tail=*/5'000'000'000,
    /*genesis_work=*/WorkFromU64(2), // bits 0x207fffff
    /*tx_knee_shift=*/18,
    /*ema_shift=*/10,
    /*initial_ema=*/65'536,
    /*ema_min=*/65'536,
    /*linear_shift=*/64,
    /*quad_shift=*/32,
    /*cost_stand_ins=*/true,
    /*min_fee_per_kb=*/1'000,
    /*dust_limit=*/546,
    /*cleaning_crew_reward=*/2'000,
    /*stake_dust=*/10'000'000'000,         // 10,000 XPI
    /*min_quorum_stake=*/1'000'000'000'000, // 1,000,000 XPI
};

// The private native-only preview shares regtest issuance. Its monetary
// accounting uses the approved P05 curve rather than development burn shifts.
inline constexpr NetworkMonetaryConstants IndexedRegtestMonetaryConstants = [] {
    auto profile = RegtestMonetaryConstants;
    profile.network = "regtest-v2-indexed";
    profile.initial_ema = uint64_t{1} << 34;
    profile.ema_min = profile.initial_ema;
    profile.linear_shift = 32;
    profile.cost_stand_ins = false;
    profile.p05_costs = true;
    return profile;
}();

/** Names of the consensus constants this network leaves unset. */
inline std::vector<std::string>
UnsetMonetaryConstants(const NetworkMonetaryConstants &c) {
    std::vector<std::string> unset;
    if (!c.tx_knee_shift) unset.emplace_back("S_tx_knee");
    if (!c.ema_shift) unset.emplace_back("w");
    if (!c.initial_ema) unset.emplace_back("E_0");
    if (!c.ema_min) unset.emplace_back("E_min");
    if (!c.linear_shift) unset.emplace_back("S_linear");
    if (!c.quad_shift) unset.emplace_back("S_quad");
    if (!c.cost_stand_ins && !c.p05_costs) {
        unset.emplace_back("cu weights");
        unset.emplace_back("C_envelope");
    }
    return unset;
}

/** Throws std::logic_error naming the unset constants, if there are any. */
inline MonetaryProfile
ResolveMonetaryProfile(const NetworkMonetaryConstants &c) {
    const std::vector<std::string> unset = UnsetMonetaryConstants(c);
    if (!unset.empty()) {
        std::string names;
        for (const std::string &name : unset) {
            names += (names.empty() ? "" : ", ") + name;
        }
        throw std::logic_error(std::string("Lotus V2 network '") + c.network +
                               "' has unset consensus constants: " + names);
    }
    return MonetaryProfile{c.boot_shift,
                            *c.tx_knee_shift,
                            *c.ema_shift,
                            *c.ema_min,
                            *c.linear_shift,
                            *c.quad_shift,
                            c.dust_limit,
                            c.min_fee_per_kb,
                            c.genesis_tail,
                            c.genesis_work,
                            c.cleaning_crew_reward};
}

/**
 * The MonetaryState committed by genesis, which includes E_0. An unset E_0 is
 * written as zero; a network with unset constants never runs, so that state
 * only appears in its placeholder genesis.
 */
inline MonetaryState GenesisMonetaryState(const NetworkMonetaryConstants &c) {
    MonetaryState state{};
    state.bootstrap_reserve = c.bootstrap_reserve;
    state.tail_subsidy = c.genesis_tail;
    state.prev_work = c.genesis_work;
    state.ema_block_cost = c.initial_ema.value_or(0);
    return state;
}

/**
 * The network the node runs on. Chain parameter selection sets it; before
 * that it is regtest. Parameter construction uses ScopedV2MonetaryNetwork.
 */
const NetworkMonetaryConstants &ActiveV2MonetaryNetwork() noexcept;
void SetActiveV2MonetaryNetwork(const NetworkMonetaryConstants &constants);

// Reconstruct the bootstrap reserve committed at an indexed height.
uint64_t GetV2BootstrapReserveAtHeight(int32_t height);

class ScopedV2MonetaryNetwork final {
public:
    explicit ScopedV2MonetaryNetwork(const NetworkMonetaryConstants &constants);
    ~ScopedV2MonetaryNetwork() noexcept;
    ScopedV2MonetaryNetwork(const ScopedV2MonetaryNetwork &) = delete;
    ScopedV2MonetaryNetwork &operator=(const ScopedV2MonetaryNetwork &) = delete;

private:
    const void *m_previous;
};

} // namespace lotus::v2

#endif
