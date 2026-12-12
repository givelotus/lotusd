// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_WALLET_RPC_NATIVE_PSBT_H
#define BITCOIN_WALLET_RPC_NATIVE_PSBT_H

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <wallet/transaction.h>

#include <set>
#include <string>
#include <utility>
#include <vector>

class CWallet;
class JSONRPCRequest;
class UniValue;

UniValue WalletProcessNativePsbtRPC(const JSONRPCRequest &request,
                                    const CWallet &wallet);
UniValue WalletCreateFundedNativePsbtRPC(const JSONRPCRequest &request,
                                         CWallet &wallet);
/**
 * Pay each (address, amount) with one version 7 transaction: fund it with
 * the builder walletcreatefundednativepsbt uses, sign it with this wallet's
 * keys, and commit it, which offers it to the mempool. `subtract` holds the
 * indices of the payments the fee is taken from. Returns the transaction.
 * Throws JSONRPCError: an address that is not native, not enough confirmed
 * native coins, a locked wallet, or the mempool's refusal.
 */
CTransactionRef
SendNativePayment(const JSONRPCRequest &request, CWallet &wallet,
                  const std::vector<std::pair<std::string, Amount>> &payments,
                  const std::set<size_t> &subtract, mapValue_t map_value);
#endif
