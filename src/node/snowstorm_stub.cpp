// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Built in place of the host when ENABLE_SNOWSTORM is off.

#include <node/snowstorm.h>

namespace node {

bool SnowstormCompiled() {
    return false;
}

bool SnowstormDecidesTransactions(const ArgsManager &) {
    return false;
}

std::unique_ptr<SnowstormInterface> MakeSnowstormHost(const ArgsManager &,
                                                      SnowstormDependencies) {
    return nullptr;
}

} // namespace node
