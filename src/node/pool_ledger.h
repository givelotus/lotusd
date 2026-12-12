// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_POOL_LEDGER_H
#define BITCOIN_NODE_POOL_LEDGER_H

#include <consensus/amount.h>
#include <lotus_v2/output.h>
#include <primitives/blockhash.h>
#include <protocol.h>
#include <serialize.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <utility>
#include <vector>

/**
 * The mining pool's ledger of carried balances.
 *
 * A coinbase holds fewer outputs than a pool may have workers, so a block
 * the pool finds cannot pay everyone it credits. The ledger carries the
 * difference: what each payee has earned and not yet been paid, in atoms.
 *
 * The pool never holds money: every block pays its whole worker reward to
 * workers. The balances therefore always sum to zero. A positive balance is
 * owed to the payee out of blocks the pool finds later; a negative one was
 * paid ahead of being earned and is worked off by the payee's later credits.
 */
namespace lotus::v2::node {

/** Who a worker payout goes to: the branch root of its one-leaf output. */
using PoolPayee = Hash32;

struct PoolLedgerEntry {
    //! Atoms owed to the payee; negative when it was paid ahead.
    Amount balance{Amount::zero()};
    //! Since when the payee has waited: the height of the pool block that
    //! opened the entry, or one above that of the block that last paid it.
    int32_t since{0};

    friend bool operator==(const PoolLedgerEntry &a,
                           const PoolLedgerEntry &b) {
        return a.balance == b.balance && a.since == b.since;
    }

    SERIALIZE_METHODS(PoolLedgerEntry, obj) {
        READWRITE(obj.balance, obj.since);
    }
};

/** Every payee with a nonzero balance. */
using PoolLedger = std::map<PoolPayee, PoolLedgerEntry>;

/** What one pool block does for one payee. */
struct PoolSettlementItem {
    PoolPayee payee{};
    //! The payee's share of the block's worker reward.
    Amount credit{Amount::zero()};
    //! What the block's coinbase pays it; zero for no output.
    Amount paid{Amount::zero()};

    friend bool operator==(const PoolSettlementItem &a,
                           const PoolSettlementItem &b) {
        return a.payee == b.payee && a.credit == b.credit && a.paid == b.paid;
    }

    SERIALIZE_METHODS(PoolSettlementItem, obj) {
        READWRITE(obj.payee, obj.credit, obj.paid);
    }
};

/**
 * What one pool block credits and pays, ordered by payee. The credits and
 * the payments each sum to the worker reward, or the settlement is empty.
 */
using PoolSettlement = std::vector<PoolSettlementItem>;

/** PPLNS weight per payee; the weights sum to less than 2^64. */
using PoolWindow = std::map<PoolPayee, uint64_t>;

/**
 * How many worker outputs a pool coinbase has room for.
 *
 * @param base_size      the coinbase's size with its required outputs only
 * @param required_count how many outputs that is
 * @param output_size    the size of one worker output
 */
size_t PoolWorkerOutputCapacity(uint64_t base_size, size_t required_count,
                                uint64_t output_size);

/**
 * The one rule for what a pool block credits and pays.
 *
 * Nothing is credited or paid when the reward is below the dust limit, when
 * no worker output fits, or when the window is empty.
 *
 * Credit: each window payee gets floor(reward * weight / total weight); the
 * atoms left over go to the payee with the greatest weight (the lowest
 * payee of equals).
 *
 * Candidates are the payees whose balance with this block's credit is at
 * least the dust limit, in the order they have waited: lowest `since`
 * first (a payee new to the ledger has waited since this block), then
 * lowest payee. The rest stay as they are and keep their place.
 *
 * Payees: the first max_outputs candidates. When those are owed less than
 * the reward and more candidates exist, the last of them give way one at a
 * time to the candidates owed the most (the longest waiting of equals)
 * until the payees are owed the reward. The longest-waiting candidate never
 * gives way.
 *
 * Payment: in waiting order each payee is paid its whole balance while the
 * reward lasts. The payee the reward runs out on gets the rest of it and
 * stays owed the difference, unless the rest is below the dust limit.
 *
 * Paid ahead: whatever of the reward is then still unpaid is added to the
 * payments of the payees credited by this block, in proportion to their
 * credit (leftover atoms to the greatest credit, the lowest payee of
 * equals). Their balances go negative by that much. When no payee is
 * credited by this block, the payee with the greatest credit takes it all
 * in an output of its own. If the amount is below the dust limit the last
 * payee paid is paid that much less, and stays owed it; if that would put
 * its own payment below the dust limit, or there is no output to spare, it
 * is not paid in this block at all.
 */
PoolSettlement ComputePoolSettlement(const PoolLedger &ledger,
                                     const PoolWindow &window, Amount reward,
                                     size_t max_outputs, Amount dust,
                                     int32_t height);

/** A payee's ledger entry before a settlement, if it had one. */
struct PoolLedgerUndoItem {
    PoolPayee payee{};
    bool existed{false};
    PoolLedgerEntry before;

    SERIALIZE_METHODS(PoolLedgerUndoItem, obj) {
        READWRITE(obj.payee, obj.existed, obj.before);
    }
};

/** What a settlement replaced in the ledger. */
using PoolLedgerUndo = std::vector<PoolLedgerUndoItem>;

/**
 * Enter a settlement of the pool block at `height` in the ledger: every
 * balance takes its credit less its payment, a payee paid anything has
 * waited since height + 1, and a balance of zero leaves the ledger.
 */
PoolLedgerUndo ApplyPoolSettlement(PoolLedger &ledger,
                                   const PoolSettlement &settlement,
                                   int32_t height);

/** Take back the most recently applied settlement. */
void UndoPoolSettlement(PoolLedger &ledger, const PoolLedgerUndo &undo);

/** A block the pool found, and what it means for the ledger. */
struct PoolBlockRecord {
    BlockHash hash;
    int32_t height{0};
    PoolSettlement settlement;
    //! Only of a block entered in the ledger.
    PoolLedgerUndo undo;

    SERIALIZE_METHODS(PoolBlockRecord, obj) {
        READWRITE(obj.hash, obj.height, obj.settlement, obj.undo);
    }
};

/** The ledger and the pool's recent blocks, as kept on disk. */
struct PoolLedgerState {
    PoolLedger ledger;
    //! The pool's blocks entered in the ledger, lowest first. They are the
    //! pool's blocks on the chain the ledger last saw.
    std::vector<PoolBlockRecord> applied;
    //! The pool's blocks that are not on that chain.
    std::vector<PoolBlockRecord> pending;

    SERIALIZE_METHODS(PoolLedgerState, obj) {
        READWRITE(obj.ledger, obj.applied, obj.pending);
    }
};

/**
 * How far below the tip the ledger still follows the chain. A pool block
 * deeper than this is final for the ledger.
 */
extern const int POOL_LEDGER_REORG_DEPTH;

/**
 * Make the ledger say what the chain says: take back the pool's blocks that
 * have left the chain, enter those that have joined it, and forget the ones
 * too deep to change.
 *
 * @param on_chain   whether the block is on the active chain
 * @param tip_height the active chain's height
 * @return whether the state changed
 */
bool ReconcilePoolLedger(PoolLedgerState &state,
                         const std::function<bool(const BlockHash &)> &on_chain,
                         int tip_height);

/** The version of the ledger file this node reads and writes. */
extern const uint32_t POOL_LEDGER_FILE_VERSION;

/**
 * Replace the ledger file: written beside it, flushed, renamed over it.
 * @return false, having logged why, when the file could not be replaced
 */
bool WritePoolLedger(const fs::path &path,
                     const CMessageHeader::MessageMagic &magic,
                     const PoolLedgerState &state);

/**
 * Read the ledger file.
 * @return nothing when there is no file
 * @throws std::runtime_error when the file is for another network, of
 *         another version, cut short or otherwise damaged
 */
std::optional<PoolLedgerState>
ReadPoolLedger(const fs::path &path, const CMessageHeader::MessageMagic &magic);

} // namespace lotus::v2::node

#endif // BITCOIN_NODE_POOL_LEDGER_H
