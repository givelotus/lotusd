// Copyright (c) 2021 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <currencyunit.h>

#include <common/args.h>

void SetupCurrencyUnitOptions(ArgsManager &argsman) {
    // V2 has one denomination, XPI. The inherited option survives as a
    // regtest-only way to state amounts in XEC for tests written for eCash;
    // start-up refuses it on every other chain.
    argsman.AddArg("-ecash",
                   "State RPC amounts in XEC (100 atoms) instead of XPI. "
                   "Regtest only, for legacy tests; it does not select an "
                   "eCash chain.",
                   ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY,
                   OptionsCategory::OPTIONS);
}
