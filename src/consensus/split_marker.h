// Copyright (c) 2026 The Lotusia Stewardship
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_SPLIT_MARKER_H
#define BITCOIN_CONSENSUS_SPLIT_MARKER_H

#include <primitives/transaction.h>

/**
 * The split marker (ADR 004, rule 1).
 *
 * Every non-coinbase transaction ends with one fixed output carrying the
 * marker script and a value of -2 satoshis. Only the marker's presence is
 * what wallets append without knowing the gate; the shape rules (the marker
 * script may appear only as the last output, with exactly this value, and
 * the coinbase may not carry the script at all) activate at the gate in
 * ContextualCheckTransaction, while the every-height checks in
 * CheckTransactionCommon merely exclude the template output from the value
 * sum and keep every other negative value rejected.
 *
 * The marker is excluded from value sums and is never a coin. The value is
 * -2 and not -1 because CTxOut::SetNull() uses -1.
 *
 * The shape definitions (the marker script, the value and the output
 * predicate) live with CTxOut in primitives/transaction.h; this header is
 * the consensus-side entry point for them.
 */

#endif // BITCOIN_CONSENSUS_SPLIT_MARKER_H
