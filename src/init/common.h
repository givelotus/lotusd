// Copyright (c) 2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! @file
//! @brief Common init functions shared by bitcoin-node, bitcoin-wallet, etc.

#ifndef BITCOIN_INIT_COMMON_H
#define BITCOIN_INIT_COMMON_H

#include <util/fs.h>

#include <optional>

class ArgsManager;
struct bilingual_str;

namespace init {
void AddLoggingArgs(ArgsManager &args);
void SetLoggingOptions(const ArgsManager &args);
void SetLoggingCategories(const ArgsManager &args);
void SetLoggingLevel(const ArgsManager &args);
bool StartLogging(const ArgsManager &args);
void LogPackageVersion();
std::optional<bilingual_str> CheckNotLegacyLotusDataDir(const fs::path &base_dir,
                                                        const fs::path &net_dir);
} // namespace init

#endif // BITCOIN_INIT_COMMON_H
