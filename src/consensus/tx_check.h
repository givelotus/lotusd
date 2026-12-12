// Copyright (c) 2017-2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_TX_CHECK_H
#define BITCOIN_CONSENSUS_TX_CHECK_H

/**
 * Context-independent transaction checking code that can be called outside the
 * bitcoin server and doesn't depend on chain or mempool state. Transaction
 * verification code that does call server functions or depend on server state
 * belongs in tx_verify.h/cpp instead.
 */

class CTransaction;
class CTxOut;
class TxValidationState;

/**
 * The one decision on the amount of a single output (consensus rule C16a):
 * every amount, native or token, spendable or burned, is from 0 to MAX_MONEY.
 * Fails with bad-txns-vout-negative or bad-txns-vout-toolarge. Every check of
 * a transaction's outputs calls this: the context-free checks below, which
 * mempool admission and block validation both run, and the per-asset totals
 * of Consensus::CheckTxInputs.
 */
bool CheckOutputAmount(const CTxOut &txout, TxValidationState &state);

/**
 * Context-independent validity checks for coinbase and non-coinbase
 * transactions.
 */

bool CheckRegularTransaction(const CTransaction &tx, TxValidationState &state);
bool CheckCoinbase(const CTransaction &tx, TxValidationState &state);

#endif // BITCOIN_CONSENSUS_TX_CHECK_H
