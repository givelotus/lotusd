// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KEY_IO_H
#define BITCOIN_KEY_IO_H

#include <addresstype.h>
#include <key.h>
#include <lotus_v2/address.h>
#include <pubkey.h>

#include <span>
#include <string>

class Config;
class CChainParams;

lotus::v2::AddressNetwork NativeAddressNetwork(const CChainParams &params);
lotus::v2::Hash32 NativeDestinationRoot(const NativeDestination &dest);
NativeDestination NativeKeyHashDestination(const CPubKey &pubkey);
/**
 * The address that commits to one native script: a root address of the
 * script's branch leaf. A coin paid to it is spent by a witness that reveals
 * the script.
 */
NativeDestination NativeScriptDestination(std::span<const uint8_t> script);
/**
 * The native script a payee named by script is paid through: the key-hash
 * program of a native key-hash address. Proofs and treasury slates name their
 * payees this way, and a coinbase pays one with the single-branch output over
 * that script (V0LeafOutput). Empty for every other destination: a root
 * address names a branch, not a script, and a legacy address names no native
 * output.
 */
CScript NativePayeeScript(const CTxDestination &dest);
/** The key-hash address a native payee script pays, if it is one. */
std::optional<NativeDestination> NativePayeeDestination(const CScript &script);

CKey DecodeSecret(const std::string &str);
CKey DecodeSecret(const std::string &str, const CChainParams &params);
std::string EncodeSecret(const CKey &key);
std::string EncodeSecret(const CKey &key, const CChainParams &params);

CExtKey DecodeExtKey(const std::string &str);
std::string EncodeExtKey(const CExtKey &extkey);
CExtPubKey DecodeExtPubKey(const std::string &str);
std::string EncodeExtPubKey(const CExtPubKey &extpubkey);

std::string EncodeDestination(const CTxDestination &dest, const Config &config);
CTxDestination DecodeDestination(const std::string &addr, const CChainParams &);
bool IsValidDestinationString(const std::string &str,
                              const CChainParams &params);

std::string EncodeLegacyAddr(const CTxDestination &dest,
                             const CChainParams &params);
CTxDestination DecodeLegacyAddr(const std::string &str,
                                const CChainParams &params);

#endif // BITCOIN_KEY_IO_H
