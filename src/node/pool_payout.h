// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_POOL_PAYOUT_H
#define BITCOIN_NODE_POOL_PAYOUT_H

#include <consensus/amount.h>
#include <lotus_v2/output.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <protocol.h>
#include <serialize.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <ios>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

/**
 * Whom a block of the mining pool pays.
 *
 * The pool pays its workers in the coinbase of each block it finds. It keeps
 * the shares it has not paid, by weight, until a block pays them, and a
 * share is paid once. Nothing is kept in atoms: no balance, nothing owed,
 * nobody paid ahead. A coinbase has room for fewer outputs than a pool may
 * have workers, so a block pays as many recipients as fit.
 */
namespace lotus::v2::node {

/** Who a worker payout goes to: the branch root of its one-leaf output. */
using PoolPayee = Hash32;

/** A block pays a recipient for this part of its unpaid work. */
inline constexpr uint64_t POOL_PAYOUT_DIVISOR = 8;
/**
 * Unpaid work this many pool blocks old is dropped if what its recipient
 * has unpaid is worth less than the dust limit.
 */
inline constexpr uint32_t POOL_UNPAID_EXPIRY_ROUNDS = 128;
/** A recipient's unpaid work is kept by round for this many rounds. */
inline constexpr size_t POOL_UNPAID_ROUNDS_PER_PAYEE = 16;
/** No more than this many recipients have unpaid work at a time. */
inline constexpr size_t POOL_UNPAID_MAX_PAYEES = 16384;
/** All unpaid weight together stays below this. */
inline constexpr uint64_t POOL_UNPAID_MAX_WEIGHT = uint64_t{1} << 62;

/**
 * The unpaid work: weight by recipient and by round. A round is the work
 * between two blocks of the pool; its number is how many blocks of the pool
 * had been entered when the share was accepted, and never goes back.
 */
struct PoolUnpaid {
    std::map<PoolPayee, std::map<uint32_t, uint64_t>> work;
    //! All of the weight in work.
    uint64_t weight{0};

    friend bool operator==(const PoolUnpaid &a, const PoolUnpaid &b) {
        return a.work == b.work && a.weight == b.weight;
    }

    template <typename Stream> void Serialize(Stream &s) const { s << work; }
    template <typename Stream> void Unserialize(Stream &s) {
        s >> work;
        weight = 0;
        for (const auto &[payee, rounds] : work) {
            for (const auto &[round, round_weight] : rounds) {
                if (round_weight == 0 ||
                    round_weight >= POOL_UNPAID_MAX_WEIGHT - weight) {
                    throw std::ios_base::failure("unpaid weight out of range");
                }
                weight += round_weight;
            }
        }
    }
};

/** Some weight of one recipient's work in one round. */
struct PoolWork {
    PoolPayee payee{};
    uint32_t round{0};
    uint64_t weight{0};

    friend bool operator==(const PoolWork &a, const PoolWork &b) {
        return a.payee == b.payee && a.round == b.round &&
               a.weight == b.weight;
    }

    SERIALIZE_METHODS(PoolWork, obj) {
        READWRITE(obj.payee, obj.round, obj.weight);
    }
};

/** One worker output of a pool coinbase. */
struct PoolPayment {
    PoolPayee payee{};
    Amount amount{Amount::zero()};

    friend bool operator==(const PoolPayment &a, const PoolPayment &b) {
        return a.payee == b.payee && a.amount == b.amount;
    }
};

/** What a pool block pays, and the unpaid work that it takes. */
struct PoolSettlement {
    //! The worker outputs, ordered by payee. Each is at least the dust
    //! limit and they sum to the worker reward, unless there are none.
    std::vector<PoolPayment> payments;
    //! The work the payments are for, ordered by payee and round.
    std::vector<PoolWork> paid;
    //! Expired work that is dropped unpaid, in the same order.
    std::vector<PoolWork> dropped;
};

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
 * Record an accepted share as unpaid work of the round.
 *
 * A recipient with POOL_UNPAID_ROUNDS_PER_PAYEE rounds unpaid has the share
 * added to its newest. When POOL_UNPAID_MAX_PAYEES recipients have unpaid
 * work and the share is a new recipient's, the least unpaid work loses its
 * place: the share is not recorded if it weighs no more than the lightest
 * recipient's unpaid work, and otherwise that recipient's work is dropped
 * (of equal weights the one with the newest work, then the highest payee).
 * A share that would take the total to POOL_UNPAID_MAX_WEIGHT is not
 * recorded.
 */
void AddPoolShare(PoolUnpaid &unpaid, uint32_t round, const PoolPayee &payee,
                  uint64_t weight);

/**
 * The one rule for what a pool block pays.
 *
 * Nothing is paid, taken or dropped when the reward is below the dust
 * limit, when no worker output fits, or when there is no unpaid work.
 *
 * The block pays each recipient for a POOL_PAYOUT_DIVISOR-th of its unpaid
 * weight, rounded up: floor(reward * weight / total) by the weight paid for,
 * and the atoms the division leaves to the most work paid for (the lowest
 * payee of equals).
 *
 * When there are more recipients than outputs, those with the most unpaid
 * weight are paid (of equals the one with the oldest work, then the lowest
 * payee); the others keep all their work.
 *
 * A recipient whose payment would be less than the dust limit is paid for all
 * its work instead. If that is less too it is not paid and keeps its work;
 * what of it is older than POOL_UNPAID_EXPIRY_ROUNDS is dropped.
 *
 * @param round the round that new shares are in
 */
PoolSettlement ComputePoolSettlement(const PoolUnpaid &unpaid, uint32_t round,
                                     Amount reward, size_t max_outputs,
                                     Amount dust);

/**
 * Take work out of the unpaid work, as much of each item as is there.
 * @return what was taken, for RestorePoolWork
 */
std::vector<PoolWork> TakePoolWork(PoolUnpaid &unpaid,
                                   const std::vector<PoolWork> &work);

/**
 * Put back work that was taken. An item that would take the total to
 * POOL_UNPAID_MAX_WEIGHT is not put back.
 */
void RestorePoolWork(PoolUnpaid &unpaid, const std::vector<PoolWork> &taken);

/** A block the pool found, and the unpaid work it takes. */
struct PoolBlockRecord {
    BlockHash hash;
    int32_t height{0};
    //! The work the block pays for and the expired work it drops.
    std::vector<PoolWork> work;
    //! What was taken for it; only of a block that is entered.
    std::vector<PoolWork> taken;

    SERIALIZE_METHODS(PoolBlockRecord, obj) {
        READWRITE(obj.hash, obj.height, obj.work, obj.taken);
    }
};

/** The unpaid work and the pool's recent blocks, as kept on disk. */
struct PoolUnpaidState {
    //! How many blocks of the pool are entered, final ones included.
    uint32_t round{0};
    PoolUnpaid unpaid;
    //! The pool's blocks entered, lowest first: its blocks on the chain
    //! that was last seen.
    std::vector<PoolBlockRecord> applied;
    //! The pool's blocks that are not on that chain.
    std::vector<PoolBlockRecord> pending;

    SERIALIZE_METHODS(PoolUnpaidState, obj) {
        READWRITE(obj.round, obj.unpaid, obj.applied, obj.pending);
    }
};

/**
 * How far below the tip the unpaid work still follows the chain. A pool
 * block deeper than this is final.
 */
extern const int POOL_REORG_DEPTH;

/**
 * Make the unpaid work say what the chain says: put back the work of the
 * pool's blocks that have left the chain, take that of those that have
 * joined it, and forget the blocks too deep to change.
 *
 * @param on_chain   whether the block is on the active chain
 * @param tip_height the active chain's height
 * @return whether the state changed
 */
bool ReconcilePoolUnpaid(PoolUnpaidState &state,
                         const std::function<bool(const BlockHash &)> &on_chain,
                         int tip_height);

/** The version of the file this node reads and writes. */
extern const uint32_t POOL_UNPAID_FILE_VERSION;

/**
 * Replace the file of unpaid work: written beside it, flushed, renamed
 * over it.
 * @return false, having logged why, when the file could not be replaced
 */
bool WritePoolUnpaid(const fs::path &path,
                     const CMessageHeader::MessageMagic &magic,
                     const PoolUnpaidState &state);

/**
 * Read the file of unpaid work.
 * @return nothing when there is no file
 * @throws std::runtime_error when the file is for another network, of
 *         another version, cut short or otherwise damaged
 */
std::optional<PoolUnpaidState>
ReadPoolUnpaid(const fs::path &path, const CMessageHeader::MessageMagic &magic);

/** A block the pool has found and may not submit yet, as kept on disk. */
struct PoolHeldBlock {
    std::shared_ptr<CBlock> block{std::make_shared<CBlock>()};
    //! The unpaid work it takes, as in PoolBlockRecord.
    std::vector<PoolWork> work;
    //! The worker that found it.
    std::string worker_key;
    //! The first second at which the real time target allows it. A node that
    //! stopped without a clean shutdown no longer knows when it received the
    //! last blocks, and could not work it out again.
    int64_t release_time{0};

    SERIALIZE_METHODS(PoolHeldBlock, obj) {
        READWRITE(*obj.block, obj.work, obj.worker_key, obj.release_time);
    }
};

/** The version of the held block's file this node reads and writes. */
extern const uint32_t POOL_HELD_BLOCK_FILE_VERSION;

/** Replace the file of the held block, as WritePoolUnpaid does its own. */
bool WritePoolHeldBlock(const fs::path &path,
                        const CMessageHeader::MessageMagic &magic,
                        const PoolHeldBlock &held);

/**
 * Read the file of the held block.
 * @return nothing when there is no file, or, having logged why, when it
 *         cannot be used
 */
std::optional<PoolHeldBlock>
ReadPoolHeldBlock(const fs::path &path,
                  const CMessageHeader::MessageMagic &magic);

} // namespace lotus::v2::node

#endif // BITCOIN_NODE_POOL_PAYOUT_H
