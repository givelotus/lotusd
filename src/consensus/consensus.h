// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CONSENSUS_H
#define BITCOIN_CONSENSUS_CONSENSUS_H

#include <cstddef>
#include <cstdint>

/** 1MB */
static const uint64_t ONE_MEGABYTE = 1000000;
/**
 * The largest serialized transaction, in bytes: 33,554,432 (2^25). Consensus.
 * A larger transaction is invalid ("bad-txns-oversize"), and a block that
 * frames one cannot be decoded, so it is invalid on every node.
 *
 * The value is the one the block reader enforced before the rule had a name
 * (the general bound on a decoded length, MAX_SIZE). The rule is this
 * constant, not that bound: the block reader reads the frame length without
 * the general bound and compares it with this. The input, output and witness
 * caps alone would allow a version 7 transaction of about 81 MB; a peer
 * message carries at most 2 MiB, so a transaction above that only ever
 * arrives inside a block.
 */
static constexpr uint64_t MAX_TX_SIZE{33'554'432};
/** The minimum allowed size for a transaction, in bytes */
static const uint64_t MIN_TX_SIZE = 100;
/** The maximum allowed size for a block, before the UAHF */
static const uint64_t LEGACY_MAX_BLOCK_SIZE = ONE_MEGABYTE;
/** Default setting for maximum allowed size for a block, in bytes */
static const uint64_t DEFAULT_MAX_BLOCK_SIZE = 32 * ONE_MEGABYTE;
/** Allowed number of signature check operations per transaction. */
static const uint64_t MAX_TX_SIGCHECKS = 3000;
/**
 * The ratio between the maximum allowable block size and the maximum allowable
 * SigChecks (executed signature check operations) in the block. (network rule).
 */
static const int BLOCK_MAXBYTES_MAXSIGCHECKS_RATIO = 141;
/**
 * Coinbase transaction outputs can only be spent after this number of new
 * blocks (network rule).
 */
static const int COINBASE_MATURITY = 100;
/** Coinbase scripts have their own script size limit. */
static const int MAX_COINBASE_SCRIPTSIG_SIZE = 100;

/** Flags for nSequence and nLockTime locks */
/** Interpret sequence numbers as relative lock-time constraints. */
static constexpr unsigned int LOCKTIME_VERIFY_SEQUENCE = (1 << 0);

/**
 * Compute the maximum number of sigchecks that can be contained in a block
 * given the MAXIMUM block size as parameter. The maximum sigchecks scale
 * linearly with the maximum block size and do not depend on the actual
 * block size. The returned value is rounded down (there are no fractional
 * sigchecks so the fractional part is meaningless).
 */
inline uint64_t GetMaxBlockSigChecksCount(uint64_t maxBlockSize) {
    return maxBlockSize / BLOCK_MAXBYTES_MAXSIGCHECKS_RATIO;
}

/**
 * Script cost a block may hold for each byte of the maximum block size.
 *
 * A transaction is charged 2 cost units per byte, so a block's scripts may
 * be charged at most what a block of the maximum size is charged for its
 * bytes. A signature check is charged 210 units and the signature-check
 * budget is one per 141 bytes, 1.49 units per byte, so the densest honest
 * block, one that spends a coin with every input and does nothing else,
 * fits with a third to spare.
 */
static const uint64_t BLOCK_MAXBYTES_SCRIPT_COST_RATIO = 2;

/**
 * The most the scripts of one block may be charged in total, given the
 * MAXIMUM block size. Like the signature-check budget it scales with the
 * maximum block size and not with the block's own size. A script's charge is
 * read from the transaction that reveals it, before anything runs, so a
 * block over the budget is rejected without executing a script.
 *
 * At 32 MB this is 64,000,000 units. Scripts that are charged honestly run
 * at between 12 and 264 ms per million units on one core, so the scripts of
 * a block take at most about 17 seconds of one core, where without the
 * budget a 32 MB block of small inputs each charged the per-script cap of
 * 1,000,000 units (some 300,000 of them) took about an hour. At 100,000
 * standard payments a second a two-minute block is 3.4 GB and its scripts
 * cost 3.1 billion units (256 each) against a budget of 6.9 billion: the
 * ratio of use to budget, 45%, is the same at every block size.
 */
inline uint64_t GetMaxBlockScriptCost(uint64_t maxBlockSize) {
    return maxBlockSize > UINT64_MAX / BLOCK_MAXBYTES_SCRIPT_COST_RATIO
               ? UINT64_MAX
               : maxBlockSize * BLOCK_MAXBYTES_SCRIPT_COST_RATIO;
}

/** Lotus V2 (nVersion 7) transactions have at most 256 inputs and 256
 * outputs (lotus::v2::MAX_TX_INPUTS / MAX_TX_OUTPUTS). */
static constexpr size_t MAX_V2_TX_INPUTS = 256;
static constexpr size_t MAX_V2_TX_OUTPUTS = 256;

#endif // BITCOIN_CONSENSUS_CONSENSUS_H
