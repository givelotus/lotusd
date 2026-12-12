// Copyright (c) 2014-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>

#include <base58.h>
#include <cashaddrenc.h>
#include <chainparams.h>
#include <config.h>
#include <lotus_v2/commitment.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <stdexcept>

namespace {
class DestinationEncoder {
private:
    const CChainParams &m_params;

public:
    explicit DestinationEncoder(const CChainParams &params)
        : m_params(params) {}

    std::string operator()(const PKHash &id) const {
        std::vector<uint8_t> data =
            m_params.Base58Prefix(CChainParams::PUBKEY_ADDRESS);
        data.insert(data.end(), id.begin(), id.end());
        return EncodeBase58Check(data);
    }

    std::string operator()(const ScriptHash &id) const {
        std::vector<uint8_t> data =
            m_params.Base58Prefix(CChainParams::SCRIPT_ADDRESS);
        data.insert(data.end(), id.begin(), id.end());
        return EncodeBase58Check(data);
    }

    std::string operator()(const NativeDestination &) const { return {}; }

    std::string operator()(const CNoDestination &no) const { return {}; }
};

CTxDestination DecodeLegacyDestination(const std::string &str,
                                       const CChainParams &params) {
    std::vector<uint8_t> data;
    uint160 hash;
    if (!DecodeBase58Check(str, data, 21)) {
        return CNoDestination();
    }
    // base58-encoded Bitcoin addresses.
    // Public-key-hash-addresses have version 0 (or 111 testnet).
    // The data vector contains RIPEMD160(SHA256(pubkey)), where pubkey is
    // the serialized public key.
    const std::vector<uint8_t> &pubkey_prefix =
        params.Base58Prefix(CChainParams::PUBKEY_ADDRESS);
    if (data.size() == hash.size() + pubkey_prefix.size() &&
        std::equal(pubkey_prefix.begin(), pubkey_prefix.end(), data.begin())) {
        std::copy(data.begin() + pubkey_prefix.size(), data.end(),
                  hash.begin());
        return PKHash(hash);
    }
    // Script-hash-addresses have version 5 (or 196 testnet).
    // The data vector contains RIPEMD160(SHA256(cscript)), where cscript is
    // the serialized redemption script.
    const std::vector<uint8_t> &script_prefix =
        params.Base58Prefix(CChainParams::SCRIPT_ADDRESS);
    if (data.size() == hash.size() + script_prefix.size() &&
        std::equal(script_prefix.begin(), script_prefix.end(), data.begin())) {
        std::copy(data.begin() + script_prefix.size(), data.end(),
                  hash.begin());
        return ScriptHash(hash);
    }
    return CNoDestination();
}
} // namespace

CKey DecodeSecret(const std::string &str) {
    return DecodeSecret(str, Params());
}

CKey DecodeSecret(const std::string &str, const CChainParams &params) {
    CKey key;
    std::vector<uint8_t> data;
    if (DecodeBase58Check(str, data, 34)) {
        const std::vector<uint8_t> &privkey_prefix =
            params.Base58Prefix(CChainParams::SECRET_KEY);
        if ((data.size() == 32 + privkey_prefix.size() ||
             (data.size() == 33 + privkey_prefix.size() && data.back() == 1)) &&
            std::equal(privkey_prefix.begin(), privkey_prefix.end(),
                       data.begin())) {
            bool compressed = data.size() == 33 + privkey_prefix.size();
            key.Set(data.begin() + privkey_prefix.size(),
                    data.begin() + privkey_prefix.size() + 32, compressed);
        }
    }
    if (!data.empty()) {
        memory_cleanse(data.data(), data.size());
    }
    return key;
}

std::string EncodeSecret(const CKey &key) {
    return EncodeSecret(key, Params());
}

std::string EncodeSecret(const CKey &key, const CChainParams &params) {
    assert(key.IsValid());
    std::vector<uint8_t> data = params.Base58Prefix(CChainParams::SECRET_KEY);
    data.insert(data.end(), key.begin(), key.end());
    if (key.IsCompressed()) {
        data.push_back(1);
    }
    std::string ret = EncodeBase58Check(data);
    memory_cleanse(data.data(), data.size());
    return ret;
}

CExtPubKey DecodeExtPubKey(const std::string &str) {
    CExtPubKey key;
    std::vector<uint8_t> data;
    if (DecodeBase58Check(str, data, 78)) {
        const std::vector<uint8_t> &prefix =
            Params().Base58Prefix(CChainParams::EXT_PUBLIC_KEY);
        if (data.size() == BIP32_EXTKEY_SIZE + prefix.size() &&
            std::equal(prefix.begin(), prefix.end(), data.begin())) {
            key.Decode(data.data() + prefix.size());
        }
    }
    return key;
}

std::string EncodeExtPubKey(const CExtPubKey &key) {
    std::vector<uint8_t> data =
        Params().Base58Prefix(CChainParams::EXT_PUBLIC_KEY);
    size_t size = data.size();
    data.resize(size + BIP32_EXTKEY_SIZE);
    key.Encode(data.data() + size);
    std::string ret = EncodeBase58Check(data);
    return ret;
}

CExtKey DecodeExtKey(const std::string &str) {
    CExtKey key;
    std::vector<uint8_t> data;
    if (DecodeBase58Check(str, data, 78)) {
        const std::vector<uint8_t> &prefix =
            Params().Base58Prefix(CChainParams::EXT_SECRET_KEY);
        if (data.size() == BIP32_EXTKEY_SIZE + prefix.size() &&
            std::equal(prefix.begin(), prefix.end(), data.begin())) {
            key.Decode(data.data() + prefix.size());
        }
    }
    return key;
}

std::string EncodeExtKey(const CExtKey &key) {
    std::vector<uint8_t> data =
        Params().Base58Prefix(CChainParams::EXT_SECRET_KEY);
    size_t size = data.size();
    data.resize(size + BIP32_EXTKEY_SIZE);
    key.Encode(data.data() + size);
    std::string ret = EncodeBase58Check(data);
    memory_cleanse(data.data(), data.size());
    return ret;
}

lotus::v2::AddressNetwork NativeAddressNetwork(const CChainParams &params) {
    switch (params.GetChainType()) {
        case ChainType::MAIN:
            return lotus::v2::AddressNetwork::MAINNET;
        case ChainType::REGTEST:
            return lotus::v2::AddressNetwork::REGTEST;
        default:
            return lotus::v2::AddressNetwork::TESTNET;
    }
}

lotus::v2::Hash32 NativeDestinationRoot(const NativeDestination &dest) {
    lotus::v2::Hash32 payload;
    std::copy(dest.payload.begin(), dest.payload.end(), payload.begin());
    return dest.type == 1 ? lotus::v2::KeyHashRoot(payload) : payload;
}

NativeDestination NativeKeyHashDestination(const CPubKey &pubkey) {
    if (!pubkey.IsFullyValid() || !pubkey.IsCompressed()) {
        throw std::invalid_argument(
            "Native keyhash addresses require a compressed public key");
    }
    const auto hash = lotus::v2::NativeKeyHash(
        std::span<const uint8_t, 32>(pubkey.data() + 1, 32));
    NativeDestination dest;
    dest.type = 1;
    std::copy(hash.begin(), hash.end(), dest.payload.begin());
    return dest;
}

NativeDestination NativeScriptDestination(std::span<const uint8_t> script) {
    const auto root = lotus::v2::BranchLeaf(script);
    NativeDestination dest;
    std::copy(root.begin(), root.end(), dest.payload.begin());
    return dest;
}

CScript NativePayeeScript(const CTxDestination &dest) {
    const auto *native = std::get_if<NativeDestination>(&dest);
    if (native == nullptr || native->type != 1) {
        return CScript();
    }
    lotus::v2::Hash32 key_hash;
    std::copy(native->payload.begin(), native->payload.end(),
              key_hash.begin());
    const std::vector<uint8_t> program = lotus::v2::KeyHashProgram(key_hash);
    return CScript(program.begin(), program.end());
}

std::optional<NativeDestination> NativePayeeDestination(const CScript &script) {
    const auto key_hash = lotus::v2::KeyHashOfProgram(
        std::span<const uint8_t>(script.data(), script.size()));
    if (!key_hash) {
        return std::nullopt;
    }
    NativeDestination dest;
    dest.type = 1;
    std::copy(key_hash->begin(), key_hash->end(), dest.payload.begin());
    return dest;
}

std::string EncodeDestination(const CTxDestination &dest,
                              const Config &config) {
    const CChainParams &params = config.GetChainParams();
    if (const auto *native = std::get_if<NativeDestination>(&dest)) {
        lotus::v2::Hash32 payload;
        std::copy(native->payload.begin(), native->payload.end(),
                  payload.begin());
        return native->type == 1 ? lotus::v2::EncodeKeyHashAddress(
                                       NativeAddressNetwork(params), payload)
                                 : lotus::v2::EncodeAddress(
                                       NativeAddressNetwork(params), payload);
    }
    return config.UseCashAddrEncoding() ? EncodeCashAddr(dest, params)
                                        : EncodeLegacyAddr(dest, params);
}

CTxDestination DecodeDestination(const std::string &addr,
                                 const CChainParams &params) {
    std::string native_error;
    if (const auto native = lotus::v2::DecodeAddress(addr, native_error)) {
        if (native->network != NativeAddressNetwork(params))
            return CNoDestination();
        NativeDestination dest;
        dest.type = native->type;
        std::copy(native->root.begin(), native->root.end(),
                  dest.payload.begin());
        return dest;
    }
    CTxDestination dst = DecodeCashAddr(addr, params);
    if (IsValidDestination(dst)) {
        return dst;
    }
    return DecodeLegacyAddr(addr, params);
}

bool IsValidDestinationString(const std::string &str,
                              const CChainParams &params) {
    return IsValidDestination(DecodeDestination(str, params));
}

std::string EncodeLegacyAddr(const CTxDestination &dest,
                             const CChainParams &params) {
    return std::visit(DestinationEncoder(params), dest);
}

CTxDestination DecodeLegacyAddr(const std::string &str,
                                const CChainParams &params) {
    return DecodeLegacyDestination(str, params);
}
