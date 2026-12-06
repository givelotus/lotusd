// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "fixture_v2.h"
#include <algorithm>
#include <stdexcept>

namespace snowstorm::v2::test {
std::array<PeerId, MIN_PEERS> silent_peers(Host &host, NodeId node) {
    std::array<PeerId, MIN_PEERS> peers{};
    for (auto &peer : peers) peer = host.connect_wire(node, silent_peer());
    return peers;
}
std::vector<PeerId> top_up(Host &host, NodeId node) {
    std::vector<PeerId> added;
    while (host.pollable_peers(node) < MIN_PEERS) added.push_back(host.connect_wire(node, silent_peer()));
    return added;
}
std::vector<PeerId> top_up_abstaining(Host &host, NodeId node) {
    std::vector<PeerId> added;
    while (host.pollable_peers(node) < MIN_PEERS) added.push_back(host.connect_wire(node, abstaining_peer(oracle_wire::RESOURCE_LIMITED)));
    return added;
}
TipSpec tip_with(std::vector<TxHandle> surviving, std::uint64_t height) {
    auto tip = default_tip(height);
    tip.surviving = std::move(surviving);
    return tip;
}
Mesh::Mesh(std::uint64_t seed, std::size_t nodes, std::uint64_t max_set_size, std::vector<TxHandle> common_bodies,
           LinkOptions link_options, HostOptions options, const std::function<void(Config &)> &configure)
    : host(seed, options), common(std::move(common_bodies)) {
    for (std::size_t n = 0; n < nodes; ++n) {
        auto config = default_config(max_set_size, seed * 1000003 + n);
        if (configure) configure(config);
        host.add_node(std::move(config), tip_with(common));
    }
    for (std::size_t a = 0; a < nodes; ++a) {
        for (std::size_t b = a + 1; b < nodes; ++b) links.push_back(host.connect(a, b, link_options));
    }
}
std::vector<Connection> Mesh::links_of(NodeId node) const {
    std::vector<Connection> out;
    for (const auto &c : links) {
        if (c.left == node || c.right == node) out.push_back(c);
    }
    return out;
}
void Mesh::admit_at(const std::vector<NodeId> &nodes, const TxHandle &body) {
    for (const auto n : nodes) host.admit(n, body);
}
void Mesh::tip_all(const TipSpec &tip) {
    for (NodeId n = 0; n < host.size(); ++n) host.change_tip(n, tip);
}
const Connection &Mesh::link(NodeId a, NodeId b) const {
    for (const auto &c : links) {
        if ((c.left == a && c.right == b) || (c.left == b && c.right == a)) return c;
    }
    throw std::logic_error("no such link");
}
Scripted::Scripted(std::uint64_t seed, std::size_t scripted_peers, std::uint64_t max_set_size, std::vector<TxHandle> surviving,
                   const std::function<void(Config &)> &configure, LinkOptions link)
    : host(seed) {
    auto config = default_config(max_set_size, seed * 1000003);
    if (configure) configure(config);
    node = host.add_node(std::move(config), tip_with(std::move(surviving)));
    for (std::size_t i = 0; i < scripted_peers; ++i) peers.push_back(host.connect_wire(node, silent_peer(), link));
}
const Stats Scripted::open_round(Time deadline) {
    if (!host.run_until([&](const Host &h) { return h.stats(node).round.open; }, deadline)) {
        throw std::runtime_error("no round opened before the deadline");
    }
    return host.stats(node);
}
std::optional<PollRecord> Scripted::last_poll(PeerId peer) const { return last_poll_of(host, node, peer); }
std::vector<PollRecord> Scripted::current_polls() const {
    std::vector<PollRecord> out;
    for (const auto &slot : host.stats(node).round.slots) {
        const auto record = host.poll_record(node, slot.peer, slot.poll_id);
        if (record) out.push_back(*record);
    }
    return out;
}
std::optional<PollRecord> last_poll_of(const Host &host, NodeId node, PeerId peer) { return host.last_poll(node, peer); }
const BodyObservation *find_body(const Stats &stats, const TxKey &key) {
    const auto it = std::find_if(stats.bodies.begin(), stats.bodies.end(), [&](const auto &b) { return b.key == key; });
    return it == stats.bodies.end() ? nullptr : &*it;
}
const ItemObservation *find_item(const Stats &stats, ShortId item) {
    const auto it = std::find_if(stats.items.begin(), stats.items.end(), [&](const auto &b) { return b.item == item; });
    return it == stats.items.end() ? nullptr : &*it;
}
const RecordObservation *find_record(const Stats &stats, ShortId item) {
    const auto it = std::find_if(stats.records.begin(), stats.records.end(), [&](const auto &b) { return b.item == item; });
    return it == stats.records.end() ? nullptr : &*it;
}
bool holds(const std::vector<ShortId> &list, ShortId id) { return std::find(list.begin(), list.end(), id) != list.end(); }
std::vector<Send> sends_in(const Actions &actions) {
    std::vector<Send> out;
    for (const auto &action : actions) {
        if (const auto *send = std::get_if<Send>(&action)) out.push_back(*send);
    }
    return out;
}
std::optional<oracle_wire::Poll> poll_in(const Send &send) {
    const auto parsed = oracle_wire::parse(send.bytes);
    if (parsed.verdict != oracle_wire::Verdict::ok) return std::nullopt;
    const auto *poll = std::get_if<oracle_wire::Poll>(&*parsed.message);
    if (!poll) return std::nullopt;
    return *poll;
}
bool converged_frozen(const Host &host, std::uint64_t min_epoch) {
    if (host.size() == 0) return true;
    const auto first = host.stats(0);
    if (first.batches.size() < min_epoch) return false;
    for (NodeId n = 1; n < host.size(); ++n) {
        const auto other = host.stats(n);
        if (other.batches.size() != first.batches.size() || other.prefix_root != first.prefix_root) return false;
    }
    return true;
}
bool run_until_working(Host &host, const std::vector<NodeId> &nodes, const std::vector<ShortId> &ids, Time deadline) {
    return host.run_until(
        [&](const Host &h) {
            for (const auto n : nodes) {
                const auto s = h.stats(n);
                for (const auto id : ids) {
                    if (!holds(s.advertised_ids, id) || holds(s.exclusions, id)) return false;
                }
            }
            return true;
        },
        deadline);
}
} // namespace snowstorm::v2::test
