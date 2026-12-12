// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Shared shapes for the v2 acceptance cases. It holds fixtures only: every expected value in a
// case comes from the contract, a hand count or an independent oracle, never from this file.
//
// Fixture facts every case relies on (contract v4.1, and v5.37 for the peer count):
//  - Snowstorm is on for a tip only with D>=37 at its TipChanged, and a round opens only with D>=37 (§8.1), so a
//    polling case has at least 37 pollable peers.
//  - An ID in U never appears on the wire. A holder only discloses x once x is active there,
//    so the shared set is seeded through the tip's `surviving`, and a body one node should
//    recover is given to its holders before their first cut.
//  - A recipient with empty W is idle and keeps a dormant record, outside P and Ref (§7.1).
//    A case waiting on Pending state therefore gives the recovering node a common body `c`,
//    cut first.
//  - A root run at K=37 qualifies in 3 rounds with every round at y from 35 to 37 (§8.1), so a case
//    that must not freeze asserts it.
#pragma once
#include "../harness/host.h"
#include "../harness/scripted.h"
#include <boost/test/unit_test.hpp>
#include <array>
#include <optional>
#include <vector>

/** Marks a case that depends on a rule under simulation ([SIM]). Run with --run_test=@sim, or
 * exclude with --run_test=!@sim. */
#define SNOWSTORM_SIM (*boost::unit_test::label("sim"))
/** Names a case the contract hasn't settled, so that it isn't lost. Contract v5.1's review lists them: what
 * hold_limit does with two tracked spenders, the denial lift's clock, and FINAL-out or a retired ID in catch-up.
 * Run with --run_test=@design_pending, or exclude with --run_test=!@design_pending. */
#define SNOWSTORM_DESIGN_PENDING (*boost::unit_test::label("design_pending"))

namespace snowstorm::v2::test {
/** §8.1: K is 37, and Snowstorm is on only with D>=37, so a node needs 37 peers, and a full mesh 38 nodes. */
inline constexpr std::size_t MIN_PEERS = 37, MIN_NODES = 38;
/** Tip at `height` whose complete live set is `surviving`. */
TipSpec tip_with(std::vector<TxHandle> surviving, std::uint64_t height = 0);
/** N full-mesh live nodes, all starting from one tip with `common` live. */
struct Mesh {
    Host host;
    std::vector<Connection> links;
    std::vector<TxHandle> common;
    explicit Mesh(std::uint64_t seed, std::size_t nodes = MIN_NODES, std::uint64_t max_set_size = 4096,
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
    explicit Scripted(std::uint64_t seed, std::size_t scripted_peers = MIN_PEERS, std::uint64_t max_set_size = 4096,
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
/** `held`, filled to a full mesh of 38 nodes with bystanders holding `bystander`, so a case's shape stays
 * and every node has the 37 peers §8.1 needs. */
inline std::vector<std::vector<TxHandle>> with_bystanders(std::vector<std::vector<TxHandle>> held, const std::vector<TxHandle> &bystander) {
    while (held.size() < MIN_NODES) held.push_back(bystander);
    return held;
}
/** 37 silent wire peers on `node`, §8.1's least. */
std::array<PeerId, MIN_PEERS> silent_peers(Host &host, NodeId node);
/** Silent wire peers until `node` has §8.1's 37 pollable peers, so a case's own peers keep every slot of each round's
 * sample, as they had at K=D before v5.37. Returns those added. */
std::vector<PeerId> top_up(Host &host, NodeId node);
/** The same with peers that answer every poll REPLY_ABSTAIN(resource_limited) at once. Abstentions aren't unanswered
 * slots, so they don't grow the round duration as silent peers do (§6.9), and a case that needs many rounds stays fast. */
std::vector<PeerId> top_up_abstaining(Host &host, NodeId node);
/** Keys and IDs of a Stats, for assertions. */
const BodyObservation *find_body(const Stats &stats, const TxKey &key);
const ItemObservation *find_item(const Stats &stats, ShortId item);
/** v5.41 §10: stats() exposes "whether it is its conflict set's incumbent". A core whose Stats has no
 * such field fails every case that asks. */
template <typename Observation> bool is_incumbent(const Observation &body) {
    if constexpr (requires { body.incumbent; }) {
        return static_cast<bool>(body.incumbent);
    } else {
        BOOST_ERROR("Stats reports no incumbency (v5.41 §10)");
        return false;
    }
}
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
