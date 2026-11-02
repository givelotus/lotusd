// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Shared shapes for the v2 acceptance cases. It holds fixtures only: every expected value in a
// case comes from the contract, a hand count or an independent oracle, never from this file.
//
// Fixture facts every case relies on (contract v4.1):
//  - D<3 opens no round [D7], so a polling case has at least three pollable peers.
//  - An ID in U never appears on the wire. A holder only discloses x once x is active there,
//    so the shared set is seeded through the tip's `surviving`, and a body one node should
//    recover is given to its holders before their first cut.
//  - A recipient with empty W is idle and keeps a dormant record, outside P and Ref (§7.1).
//    A case waiting on Pending state therefore gives the recovering node a common body `c`,
//    cut first.
//  - A root run with K=3 needs a long unanimous run before it freezes, which the common body's
//    root does not reach in a short case. A case that must not freeze asserts it.
#pragma once
#include "../harness/host.h"
#include "../harness/scripted.h"
#include <boost/test/unit_test.hpp>
#include <optional>
#include <vector>

/** Marks a case that depends on a rule under simulation ([SIM]). Run with --run_test=@sim, or
 * exclude with --run_test=!@sim. */
#define SNOWSTORM_SIM (*boost::unit_test::label("sim"))
/** Marks a case pinning v4.1 behaviour that a design in progress may change: the variant stall,
 * losing-prefix isolation, and "no repair" for short-ID collisions. Run with
 * --run_test=@design_pending, or exclude with --run_test=!@design_pending. */
#define SNOWSTORM_DESIGN_PENDING (*boost::unit_test::label("design_pending"))
#define SNOWSTORM_SIM_DESIGN_PENDING (*boost::unit_test::label("sim") * boost::unit_test::label("design_pending"))

namespace snowstorm::v2::test {
/** Tip at `height` whose complete live set is `surviving`. */
TipSpec tip_with(std::vector<TxHandle> surviving, std::uint64_t height = 0);
/** N full-mesh live nodes, all starting from one tip with `common` live. */
struct Mesh {
    Host host;
    std::vector<Connection> links;
    std::vector<TxHandle> common;
    explicit Mesh(std::uint64_t seed, std::size_t nodes = 4, std::uint64_t max_set_size = 4096,
                  std::vector<TxHandle> common_bodies = {}, LinkOptions link = {}, HostOptions options = {},
                  const std::function<void(Config &)> &configure = {});
    /** Every node's link to one peer, for a partition. */
    std::vector<Connection> links_of(NodeId node) const;
    /** Admits the body at each listed node. */
    void admit_at(const std::vector<NodeId> &nodes, const TxHandle &body);
    void tip_all(const TipSpec &tip);
    /** Connection between two nodes. */
    const Connection &link(NodeId a, NodeId b) const;
};
/** One live node and N scripted wire peers. */
struct Scripted {
    Host host;
    NodeId node{};
    std::vector<PeerId> peers;
    /** Handler-free by default: a scripted peer answers only what the case sends. */
    explicit Scripted(std::uint64_t seed, std::size_t scripted_peers = 3, std::uint64_t max_set_size = 4096,
                      std::vector<TxHandle> surviving = {}, const std::function<void(Config &)> &configure = {},
                      LinkOptions link = {});
    /** Advances until the node has a round open, and returns it. Throws on a deadline. */
    const Stats open_round(Time deadline = 60000000);
    /** Latest recorded poll per slot of the current round. */
    std::vector<PollRecord> current_polls() const;
    /** The latest poll sent to one peer, or null. */
    std::optional<PollRecord> last_poll(PeerId peer) const;
};
std::optional<PollRecord> last_poll_of(const Host &host, NodeId node, PeerId peer);
/** Keys and IDs of a Stats, for assertions. */
const BodyObservation *find_body(const Stats &stats, const TxKey &key);
const ItemObservation *find_item(const Stats &stats, ShortId item);
const RecordObservation *find_record(const Stats &stats, ShortId item);
bool holds(const std::vector<ShortId> &list, ShortId id);
/** Every Send of a call's actions. */
std::vector<Send> sends_in(const Actions &actions);
/** First poll sent to any peer in one call's actions. */
std::optional<oracle_wire::Poll> poll_in(const Send &send);
/** All nodes hold the same frozen overlay root at the same epoch. */
bool converged_frozen(const Host &host, std::uint64_t min_epoch = 1);
/** Run until every node's W holds the set (by ID), or the deadline. */
bool run_until_working(Host &host, const std::vector<NodeId> &nodes, const std::vector<ShortId> &ids, Time deadline);
} // namespace snowstorm::v2::test
