// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_WALLET_RPC_NATIVE_PSBT_H
#define BITCOIN_WALLET_RPC_NATIVE_PSBT_H

#include <string>

class CMutableTransaction;
class CWallet;
class JSONRPCRequest;
class UniValue;

UniValue WalletProcessNativePsbtRPC(const JSONRPCRequest &request,
                                    const CWallet &wallet);
/** A native PSBT for a funded version-7 transaction, with the wallet's
 * argument and signature-request records and trusted coins; with `sign`,
 * also the wallet's own signatures. */
std::string WalletCreateNativePsbt(const JSONRPCRequest &request,
                                   const CWallet &wallet,
                                   const CMutableTransaction &tx,
                                   bool sign = false);
#endif
