// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
/** @file
 * Test-only controls of the v2 core. No production host calls these, and none changes what the
 * contract specifies. Each is process-wide and read at the start of the operation it controls, so a
 * test sets it before driving a node and restores the default after. */
#include <cstdint>
namespace snowstorm::v2::testing {
/** §12 (Q40, v5.28): the claim capacity a peel starts from, for inbound and reply peels alike. */
enum class InitialClaims : std::uint8_t {
    /** The default: 2 claims per received cell plus 16, grown on demand up to the claim limit. */
    grown,
    /** The whole claim limit, reserved before the run, as before v5.28. */
    full_limit,
    /** One claim, so nearly every peel grows, to exercise the growth path. */
    one,
};
/** Sets the starting capacity of every later peel in this process. */
void set_initial_claims(InitialClaims capacity) noexcept;
InitialClaims initial_claims() noexcept;
/** How many times a peel in this process has rerun with a larger reservation. Never reset. */
std::uint64_t claim_regrowths() noexcept;
/** §8.3 [v5.44]: whether a node may freeze by adoption, for comparing with and without it on the
 * same seeds. Unlike the controls above, turning it off changes what a node decides; on is the
 * contract's. */
void set_batch_adoption(bool enabled) noexcept;
} // namespace snowstorm::v2::testing
