// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef LOTUS_V2_MULTISIG_H
#define LOTUS_V2_MULTISIG_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace lotus::v2 {

// The m-of-n spending template of CHECKMULTISIG (c4):
//
//   script   <key_1> ... <key_n> <m> <n> CHECKMULTISIG
//   witness  bitfield sig_1 ... sig_m
//
// Keys are 32-byte x-only public keys, 1 <= m <= n <= 64. m and n are the
// shortest constants, directly before the opcode, so the static cost charges
// m signature checks and no more. An address commits to the script as one
// branch leaf: a version 0 address of BranchLeaf(script).
constexpr size_t MAX_MULTISIG_KEYS = 64;

using MultisigKey = std::array<uint8_t, 32>;

struct MultisigPolicy {
    size_t required{};
    std::vector<MultisigKey> keys;
    bool operator==(const MultisigPolicy &) const = default;
};

// Fails, with a reason in error, unless 1 <= required <= keys <= 64.
bool MultisigProgram(const MultisigPolicy &policy, std::vector<uint8_t> &script,
                     std::string &error);
// The policy of a script that is exactly MultisigProgram(policy).
std::optional<MultisigPolicy>
ParseMultisigProgram(std::span<const uint8_t> script);

// The witness arguments that spend `policy` with the given signatures, each
// under the index of its key in the script. Bit i of the bitfield (byte i/8,
// bit i%8) selects key i; the bitfield is ceil(n/8) bytes; the signatures
// follow in ascending key order. Of more than m signatures the m of the
// lowest keys are used. Fails with fewer than m, or an index that names no
// key.
bool MultisigArguments(
    const MultisigPolicy &policy,
    const std::map<uint16_t, std::vector<uint8_t>> &signatures,
    std::vector<std::vector<uint8_t>> &arguments, std::string &error);

// Arguments of the sizes MultisigArguments gives, for pricing a spend before
// it is signed: a zero bitfield and m signatures of signature_bytes zeros.
std::vector<std::vector<uint8_t>>
MultisigArgumentShape(const MultisigPolicy &policy, size_t signature_bytes);

} // namespace lotus::v2

#endif // LOTUS_V2_MULTISIG_H
