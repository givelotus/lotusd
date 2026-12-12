// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "multisig.h"

#include <algorithm>

namespace lotus::v2 {
namespace {
    constexpr uint8_t OP_PUSH_32 = 0x20;
    constexpr uint8_t OP_PUSH_16 = 0x10;
    constexpr uint8_t OP_CHECKMULTISIG = 0xc4;
    // The one-byte constants 1..16 are 0x4e..0x5d.
    constexpr uint8_t OP_CONSTANT_BASE = 0x4d;

    // The shortest constant: one byte for 1..16, else a 16-byte number.
    void Constant(std::vector<uint8_t> &script, size_t value) {
        if (value <= 16) {
            script.push_back(uint8_t(OP_CONSTANT_BASE + value));
            return;
        }
        script.push_back(OP_PUSH_16);
        script.push_back(uint8_t(value));
        script.insert(script.end(), 15, 0);
    }

    bool ValidCounts(size_t required, size_t keys) {
        return required >= 1 && required <= keys && keys <= MAX_MULTISIG_KEYS;
    }
} // namespace

bool MultisigProgram(const MultisigPolicy &policy, std::vector<uint8_t> &script,
                     std::string &error) {
    if (!ValidCounts(policy.required, policy.keys.size())) {
        error = "a multisig needs 1 to 64 keys and 1 to that many signatures";
        return false;
    }
    std::vector<uint8_t> out;
    for (const MultisigKey &key : policy.keys) {
        out.push_back(OP_PUSH_32);
        out.insert(out.end(), key.begin(), key.end());
    }
    Constant(out, policy.required);
    Constant(out, policy.keys.size());
    out.push_back(OP_CHECKMULTISIG);
    script = std::move(out);
    return true;
}

std::optional<MultisigPolicy>
ParseMultisigProgram(std::span<const uint8_t> script) {
    MultisigPolicy policy;
    size_t at = 0;
    while (script.size() - at > 33 && script[at] == OP_PUSH_32 &&
           policy.keys.size() < MAX_MULTISIG_KEYS) {
        MultisigKey key;
        std::copy_n(script.begin() + at + 1, key.size(), key.begin());
        policy.keys.push_back(key);
        at += 33;
    }
    // The first count: every encoding is compared with the canonical
    // program below, so only its value is read here.
    if (at >= script.size()) return std::nullopt;
    if (script[at] == OP_PUSH_16) {
        if (script.size() - at < 2) return std::nullopt;
        policy.required = script[at + 1];
    } else {
        policy.required = size_t(script[at]) - OP_CONSTANT_BASE;
    }
    std::vector<uint8_t> program;
    std::string error;
    if (!MultisigProgram(policy, program, error) ||
        !std::equal(script.begin(), script.end(), program.begin(),
                    program.end())) {
        return std::nullopt;
    }
    return policy;
}

bool MultisigArguments(
    const MultisigPolicy &policy,
    const std::map<uint16_t, std::vector<uint8_t>> &signatures,
    std::vector<std::vector<uint8_t>> &arguments, std::string &error) {
    if (!ValidCounts(policy.required, policy.keys.size())) {
        error = "a multisig needs 1 to 64 keys and 1 to that many signatures";
        return false;
    }
    if (!signatures.empty() &&
        signatures.rbegin()->first >= policy.keys.size()) {
        error = "multisig signature names a key outside the script";
        return false;
    }
    if (signatures.size() < policy.required) {
        error = "multisig has " + std::to_string(signatures.size()) + " of " +
                std::to_string(policy.required) + " required signatures";
        return false;
    }
    std::vector<std::vector<uint8_t>> out(1);
    out[0].assign((policy.keys.size() + 7) / 8, 0);
    // std::map iterates in ascending key index: the order the VM pairs
    // signatures with selected keys.
    for (const auto &[index, signature] : signatures) {
        if (out.size() > policy.required) break;
        out[0][index / 8] |= uint8_t(1u << (index % 8));
        out.push_back(signature);
    }
    arguments = std::move(out);
    return true;
}

std::vector<std::vector<uint8_t>>
MultisigArgumentShape(const MultisigPolicy &policy, size_t signature_bytes) {
    std::vector<std::vector<uint8_t>> shape(
        1 + policy.required, std::vector<uint8_t>(signature_bytes, 0));
    shape[0].assign((policy.keys.size() + 7) / 8, 0);
    return shape;
}

} // namespace lotus::v2
