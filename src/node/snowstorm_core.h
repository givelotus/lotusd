// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_CORE_H
#define BITCOIN_NODE_SNOWSTORM_CORE_H

#include <node/snowstorm.h>

#include <snowstorm/v2/node.h>

#include <functional>
#include <memory>

class ArgsManager;

namespace node {

/**
 * The part of the sans-IO core the host calls. It exists so that tests can give
 * the host a core that delivers actions and stalls on demand, which is the only
 * way to force a particular interleaving of the owner and its workers.
 */
class SnowstormCore {
public:
    virtual ~SnowstormCore() = default;
    virtual snowstorm::v2::Actions apply(const snowstorm::v2::Event &event,
                                         snowstorm::Time now) = 0;
    virtual snowstorm::v2::ApiError last_error() const = 0;
    virtual snowstorm::v2::Stats stats() const = 0;
    //! Replies matched to a poll still open in its round, without copying stats().
    virtual uint64_t CorrelatedPollReplies() const = 0;
    //! The monotone counters alone, in constant time (for metrics)
    virtual snowstorm::v2::Counters counters() const { return stats().counters; }
};

using SnowstormCoreFactory =
    std::function<std::unique_ptr<SnowstormCore>(snowstorm::v2::Config)>;

/** Where the admission worker calls the hold hook. */
enum class SnowstormHoldPoint {
    //! With no lock held, after ordinary admission refused a body and before
    //! each step of trying the holding set, the first included.
    STEP,
    //! With cs_main and the mempool lock held, after the body validated and
    //! its room was planned, just before the last check and its insertion.
    COMMIT,
    //! With no lock held, on the jobs thread, between two steps of moving a
    //! named body's room.
    ROOM_STEP,
    //! With cs_main held, on the jobs thread, after a drop's winner was offered
    //! to the mempool and before the drop looks at the result.
    MOVE_IN,
    //! With no lock held, on the jobs thread, before a mempool capture.
    CAPTURE,
};
/**
 * Called by the worker at each SnowstormHoldPoint. Only tests set
 * it: a change between steps, or one that needs no consensus lock, such as a
 * freeze, during a step, can't be forced otherwise.
 */
using SnowstormHoldHook = std::function<void(SnowstormHoldPoint)>;

/** MakeSnowstormHost, with a core chosen by the caller. */
std::unique_ptr<SnowstormInterface>
MakeSnowstormHostWithCore(const ArgsManager &args, SnowstormDependencies deps,
                          const SnowstormCoreFactory &factory,
                          SnowstormHoldHook hold_hook = {});

} // namespace node

#endif // BITCOIN_NODE_SNOWSTORM_CORE_H
