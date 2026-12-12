// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Copyright (c) 2018-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_FEES_H
#define BITCOIN_WALLET_FEES_H

#include <consensus/amount.h>
#include <util/result.h>
#include <feerate.h>

class CCoinControl;
class CTransaction;
class CWallet;

/**
 * What the wallet pays for a transaction it builds.
 *
 * `tx` is the transaction as it will be sent, signed or signed with
 * placeholders of full size. The fee is what the node asks before it relays
 * that transaction (interfaces::Chain::relayFeeToPay), which mempool
 * admission accepts. A user may choose to pay more, as a rate per kilobyte
 * (-paytxfee, settxfee, or a fee rate given with the request); the wallet
 * never pays less than the node asks. An error when the node cannot price
 * the transaction.
 */
util::Result<Amount> GetWalletFee(const CWallet &wallet, const CTransaction &tx,
                                  const CCoinControl &coin_control);

/**
 * A rate per kilobyte for comparing coins during selection: the node's price
 * of 1,000 bytes, or the user's rate if it is higher. It prices no
 * transaction.
 */
CFeeRate GetCoinSelectionFeeRate(const CWallet &wallet,
                                 const CCoinControl &coin_control);

#endif // BITCOIN_WALLET_FEES_H
