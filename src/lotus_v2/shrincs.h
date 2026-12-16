// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// BIP 363 (SHRINCS) v0.2.0 signature verifier (pinned to bitcoin/bips PR #2407
// commit 0e04c857ad30c1fd26f7875e1981f64cf35f0c91).
//
// Supports both the stateful path (FXMSS + WOTS+C, indicator 0x00..0xfe) and
// the embedded stateless fallback path (custom-parameter SLH-DSA, indicator
// 0xff). Standalone FIPS-205 SLH-DSA parameter sets are intentionally excluded.
#ifndef LOTUS_V2_SHRINCS_H
#define LOTUS_V2_SHRINCS_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace lotus::v2 {

inline constexpr size_t SHRINCS_PUBKEY_SIZE = 48;
inline constexpr size_t SHRINCS_CTX_MAX_SIZE = 255;
inline constexpr size_t SHRINCS_SF_SIG_MIN_SIZE = 548;
inline constexpr size_t SHRINCS_SF_SIG_MAX_SIZE = 4615;
inline constexpr size_t SHRINCS_SL_SIG_SIZE = 5777;

// SHRINCS mode selector values (CHECKDATASIG / CHECKDATAMULTISIG algorithms
// 7, 8, and 9 map to modes 0, 1, and 2 respectively):
//   0: accept either stateful or stateless signatures
//   1: accept stateful signatures only (indicator < 0xff)
//   2: accept stateless signatures only (indicator == 0xff)
inline constexpr uint8_t SHRINCS_MODE_ANY = 0;
inline constexpr uint8_t SHRINCS_MODE_STATEFUL = 1;
inline constexpr uint8_t SHRINCS_MODE_STATELESS = 2;

// Cheap framing check (no hashing) for deferred SHRINCS verification
// (CHECKDATASIGVERIFY / CHECKDATAMULTISIGVERIFY algorithms 7..9): checks that
// `signature` is non-empty, matches `mode`, and has an exact valid BIP 363
// length and in-range stateful leaf_index.
bool CheckShrincsSignatureFraming(std::span<const uint8_t> signature,
                                  uint8_t mode);

// Full BIP 363 v0.2.0 verification. Caller must validate non-signature operands
// (`mode <= 2`, `pubkey.size() == 48`, `ctx.size() <= 255`) beforehand if it
// distinguishes operand errors from signature rejection; this function also
// returns false on any malformed operand or signature.
bool VerifyShrincsSignature(std::span<const uint8_t> message,
                            std::span<const uint8_t> signature,
                            std::span<const uint8_t> ctx,
                            std::span<const uint8_t> pubkey,
                            uint8_t mode = SHRINCS_MODE_ANY,
                            size_t *chain_steps = nullptr);
// `chain_steps`, when given, receives the number of Winternitz chain steps
// the check took, the part of its work that depends on the signature
// (test_vm_cost_work prices the worst case from it).

} // namespace lotus::v2

#endif // LOTUS_V2_SHRINCS_H
