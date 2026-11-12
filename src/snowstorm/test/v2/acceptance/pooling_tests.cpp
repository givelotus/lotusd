// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T9 and T10: recovery through peers, ported from the v1 pooling cases under the retirement map.
// Every expected value here is a hand count from §§6.6, 7.1 and 7.3.
#include "fixture_v2.h"
#include "../harness/stats_v537.h"
#include <algorithm>
#include <map>
#include <random>

namespace {
using snowstorm::Byte;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using snowstorm::TxHash;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;

Root filled(Byte value) {
    Root root;
    root.fill(value);
    return root;
}
/** A first-class POLL from a peer holding `ids`: §6.4 step 7 makes the poller a donor of whatever
 * the node lacks. This registers a donor at a chosen instant, with no sampling involved. */
Bytes disclosure_poll(const Stats &stats, std::uint64_t poll_id, const std::set<ShortId> &ids, std::uint64_t cells = 16) {
    oracle_wire::Poll poll;
    poll.header.tip = stats.tip_context;
    poll.header.epoch = stats.epoch;
    poll.header.prefix = stats.prefix_root;
    poll.header.poll_id = poll_id;
    poll.nonce.fill(0x31);
    poll.root = filled(0xd1);
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = cells;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(ids.begin(), ids.end()), 0, cells);
    return oracle_wire::encode(poll);
}
std::shared_ptr<PeerClaim> claim_of(const std::set<ShortId> &ids, Byte root_fill = 0xa7) {
    auto claim = std::make_shared<PeerClaim>();
    claim->raw = ids;
    claim->candidates = ids;
    claim->root = filled(root_fill);
    return claim;
}
/** Live nodes, each starting from its own complete live set. */
struct Live {
    Host host;
    std::vector<Connection> links;
    Live(std::uint64_t seed, const std::vector<std::vector<TxHandle>> &sets, std::uint64_t m = 64, HostOptions options = {},
         const std::function<void(Config &)> &configure = {})
        : host(seed, options) {
        for (std::size_t n = 0; n < sets.size(); ++n) {
            auto config = default_config(m, seed * 1000003 + n);
            if (configure) configure(config);
            host.add_node(std::move(config), tip_with(sets[n]));
        }
    }
    void mesh(NodeId first = 0) {
        for (NodeId a = first; a < host.size(); ++a) {
            for (NodeId b = a + 1; b < host.size(); ++b) links.push_back(host.connect(a, b));
        }
    }
    /** A node's own PeerId for each of its links. */
    std::map<NodeId, PeerId> peers_of(NodeId node) const {
        std::map<NodeId, PeerId> out;
        for (const auto &c : links) {
            if (c.left == node) out[c.right] = c.left_peer;
            if (c.right == node) out[c.left] = c.right_peer;
        }
        return out;
    }
};
std::size_t fetch_count(const Host &host, NodeId node, ShortId id, std::optional<PeerId> peer = std::nullopt) {
    std::size_t count = 0;
    for (const auto &fetch : host.ledger(node).fetches) {
        if (fetch.short_id == id && (!peer || fetch.peer == *peer)) ++count;
    }
    return count;
}
bool reported(const Host &host, NodeId node, PeerId peer, std::optional<Misbehavior> reason = std::nullopt) {
    for (const auto &report : host.ledger(node).reports) {
        if (report.peer == peer && (!reason || report.reason == *reason)) return true;
    }
    return false;
}
/** `id` has no tracked state beyond its failure mark. */
void require_absent_everywhere(const Stats &stats, ShortId id) {
    BOOST_CHECK(!holds(stats.advertised_ids, id));
    BOOST_CHECK(!holds(stats.exclusions, id));
    BOOST_CHECK(!holds(stats.reference, id));
    BOOST_CHECK(find_record(stats, id) == nullptr);
    for (const auto &body : stats.bodies) BOOST_CHECK(body.item != id);
}
std::set<TxKey> cumulative_set(const Stats &stats) {
    std::set<TxKey> out;
    for (const auto &body : stats.bodies) {
        if (body.body_class == BodyClass::frozen || (body.body_class == BodyClass::active && body.effective_in)) out.insert(body.key);
    }
    return out;
}
BodyRule failed(BodyStatus status, BodyBinding binding, Time delay, std::optional<TxHash> hash = std::nullopt) {
    BodyRule rule;
    rule.status = status;
    rule.binding = binding;
    rule.result_delay = delay;
    rule.deliver_admission = false;
    rule.body_tx_hash = hash;
    return rule;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a node that pools by refetching on each disclosure fails the one-fetch-per-ID count; a
// node deriving K from the population fails K=37 at 100 nodes; one sampling sticky peers fails the
// sampled-then-absent check.
BOOST_AUTO_TEST_CASE(T9_full_mesh_5_20_100_nodes_with_always_on_pooling) {
    // Zero jitter is the contract's case. The small jitter stays as a second shape, not a workaround, and
    // at 100 nodes K<D anyway, so that size runs once for its cost.
    for (const Time jitter : {Time{0}, Time{100}})
    // §8.1 (v5.37): K is 37 and a node is on only with D>=37, so the smallest mesh is 38 nodes (D=K) and 100 has K<D.
    for (const std::size_t nodes : {MIN_NODES, std::size_t{100}}) {
        if (nodes == 100 && jitter != 0) continue;
        BOOST_TEST_CONTEXT("T9 nodes=" << nodes << " jitter=" << jitter) {
            // Full audit on every call, without retaining quadratic histories.
            Host host(0x74396d657368ULL + nodes, {false, false});
            for (NodeId n = 0; n < nodes; ++n) {
                auto config = default_config(256, 0x7439ULL * 1000003 + n);
                host.add_node(std::move(config), tip_with({}));
            }
            // §8.1: the mesh connects before the tips, which the first admission delivers.
            for (NodeId a = 0; a < nodes; ++a) {
                for (NodeId b = a + 1; b < nodes; ++b) host.connect(a, b, LinkOptions{500, jitter, 0, 1000});
            }
            std::mt19937_64 assignment(0x7439706f6f6cULL + nodes);
            std::uint64_t admissions = 0;
            for (std::size_t i = 0; i < 60; ++i) {
                const auto body = make_body(assignment());
                // Bernoulli(2/3) holders, conditioned on at least two holders and one nonholder.
                std::vector<NodeId> holders;
                do {
                    holders.clear();
                    for (NodeId n = 0; n < nodes; ++n) {
                        if (assignment() % 3 != 0) holders.push_back(n);
                    }
                } while (holders.size() < 2 || holders.size() == nodes);
                for (const auto n : holders) host.admit(n, body);
                admissions += holders.size();
            }
            bool saw_rare_sample = false;
            std::vector<std::set<PeerId>> samples;
            Time last_start = -1;
            std::map<std::pair<NodeId, ShortId>, std::size_t> fetches;
            std::map<std::tuple<NodeId, std::uint64_t, ShortId>, std::size_t> positives;
            std::uint64_t positive_count = 0;
            host.observe([&](const Observation &o) {
                if (o.after.round.open) {
                    BOOST_CHECK_EQUAL(o.after.round.k, SNOWSTORM_K);
                    if (nodes == 100 && o.after.round.population == 99 && o.after.round.k == SNOWSTORM_K) saw_rare_sample = true;
                    if (nodes == 100 && o.node == 0 && o.after.round.start != last_start && samples.size() < 8 &&
                        o.after.round.population == 99 && o.after.round.slots.size() == SNOWSTORM_K) {
                        last_start = o.after.round.start;
                        std::set<PeerId> sampled;
                        for (const auto &slot : o.after.round.slots) sampled.insert(slot.peer);
                        samples.push_back(std::move(sampled));
                    }
                }
                std::set<ShortId> fetched_now;
                for (const auto &action : o.actions) {
                    if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                        ++fetches[{o.node, fetch->short_id}];
                        fetched_now.insert(fetch->short_id);
                    }
                }
                // Item state and records restart at each performed cut, so a repeat is judged within
                // one cut's lifetime, and only with W nonempty (the idle column has its own rows).
                for (const auto &entry : o.after.last_call.decodes) {
                    for (unsigned i = 0; i < entry.decode.decoded.size; ++i) {
                        const auto &item = entry.decode.decoded.items[i];
                        if (static_cast<int>(item.sign) != 1) continue;
                        ++positive_count;
                        auto &seen = positives[{o.node, o.before.counters.cuts_performed, item.item}];
                        if (seen++ == 0 || o.before.idle) continue;
                        bool retired_or_frozen = false;
                        for (const auto &body : o.before.bodies) {
                            if (body.item == item.item && (body.body_class == BodyClass::retired || body.body_class == BodyClass::frozen)) {
                                retired_or_frozen = true;
                            }
                        }
                        BOOST_CHECK(retired_or_frozen || holds(o.before.reference, item.item));
                        BOOST_CHECK(!fetched_now.contains(item.item));
                        if (find_record(o.before, item.item) == nullptr) BOOST_CHECK(find_record(o.after, item.item) == nullptr);
                    }
                }
            });
            const auto quiescent = [&] {
                if (nodes == 100 && samples.size() < 4) return false;
                const auto root = cumulative_set(host.stats(0));
                for (NodeId n = 0; n < nodes; ++n) {
                    const auto s = host.stats(n);
                    if (cumulative_set(s) != root) return false;
                    for (const auto &record : s.records) {
                        if (record.state == RecordState::in_flight) return false;
                    }
                }
                return true;
            };
            // The predicate reads every node, so it is sampled on simulated time.
            bool done = false;
            for (Time t = 0; t < 60000000 && !done; t += 10000) {
                host.run_for(10000, 2000000);
                done = quiescent();
            }
            BOOST_REQUIRE(done);
            if (nodes == 100) {
                BOOST_CHECK(saw_rare_sample);
                BOOST_REQUIRE_GE(samples.size(), 4U);
                bool sampled_then_absent_for_three_rounds = false;
                for (const auto peer : samples[0]) {
                    if (!samples[1].contains(peer) && !samples[2].contains(peer) && !samples[3].contains(peer)) {
                        sampled_then_absent_for_three_rounds = true;
                    }
                }
                BOOST_CHECK(sampled_then_absent_for_three_rounds);
            }
            BOOST_CHECK_GT(positive_count, 0U);
            BOOST_CHECK_GT(host.traffic().decode_checks, 0U);
            BOOST_CHECK_GT(admissions, 0U);
            for (const auto &[where, count] : fetches) BOOST_CHECK_LE(count, 1U);
            for (NodeId n = 0; n < nodes; ++n) {
                BOOST_CHECK(host.ledger(n).reports.empty());
                const auto truth = host.truth(n);
                const auto s = host.stats(n);
                for (const auto &body : s.bodies) {
                    if (body.effective_in) BOOST_CHECK(truth.contains(body.item));
                }
            }
            host.audit();
        }
    }
}

// Mutation: a node counting a peer's silence about a Pending x as an abstention, not NO, has 18+2 votes, under a=23,
// so no round counts and the OUT count stays zero; a node reading -x from a DIFF fails the check that -x comes only
// from a scripted REPLY.
BOOST_AUTO_TEST_CASE(T9_three_node_pending_reference_holder_and_absent_peer) {
    for (const bool fifth_holds : {false, true}) {
        BOOST_TEST_CONTEXT("node 19 holds x: " << fifth_holds) {
            const auto c = make_body(770);
            const auto x = make_body(777);
            // §8.1 (v5.37): K=37 and D=37 at node 0, so every peer is in each sample: 35 nodes and two scripted peers.
            // Holders 1..18, plus 19 when it holds. Node 0 is the recovering node, and 19..35 are otherwise absent.
            std::vector<std::vector<TxHandle>> sets(36, std::vector<TxHandle>{c});
            for (NodeId n = 1; n <= (fifth_holds ? 19U : 18U); ++n) sets[n] = {c, x};
            Live f(0x743970656e64ULL + fifth_holds, sets);
            const auto id = f.host.id_of(0, x);
            const auto c_id = f.host.id_of(0, c);
            f.mesh();
            BodyRule delayed;
            delayed.body = x;
            delayed.result_delay = 500000;
            for (const auto &[remote, peer] : f.peers_of(0)) f.host.body_rule(0, peer, id, delayed);
            // An absent peer stays absent: its own fetch of x never completes in this window.
            BodyRule slow = delayed;
            slow.result_delay = 100000000;
            for (NodeId n = fifth_holds ? 20 : 19; n < 36; ++n) {
                for (const auto &[remote, peer] : f.peers_of(n)) f.host.body_rule(n, peer, id, slow);
            }
            // Two scripted absent peers. Each answers only with a fallback REPLY of its raw set {c}, so
            // peeling it against Ref={c,x} yields -x. With K=37 and holders 1..18 the absent side is 18:19, under
            // t_out=19, so x stays OUT. With node 19 holding, it is 19:18, which reaches t_out (§8.2).
            auto absent = claim_of({c_id});
            const auto absent_handler = [absent](const WireInput &input) -> std::vector<WireReply> {
                if (input.poll == nullptr) return {};
                return {{fallback_reply(input.poll->poll, *absent, 16), 500}};
            };
            const auto scripted_a = f.host.connect_wire(0, absent_handler);
            const auto scripted_b = f.host.connect_wire(0, absent_handler);
            for (NodeId n = 1; n < 36; ++n) top_up(f.host, n);
            BOOST_CHECK(holds(f.host.stats(0).advertised_ids, c_id)); // c was cut first, at the tip.
            std::uint64_t negative = 0;
            f.host.observe([&](const Observation &o) {
                if (o.node != 0) return;
                for (const auto &entry : o.after.last_call.decodes) {
                    for (unsigned i = 0; i < entry.decode.decoded.size; ++i) {
                        const auto &item = entry.decode.decoded.items[i];
                        if (item.item != id || static_cast<int>(item.sign) != -1) continue;
                        BOOST_CHECK(!entry.inbound);
                        BOOST_CHECK(entry.peer == scripted_a || entry.peer == scripted_b);
                        ++negative;
                    }
                }
            });
            BOOST_REQUIRE(f.host.run_until([&](const Host &h) {
                const auto s = h.stats(0);
                return find_record(s, id) != nullptr && holds(s.reference, id);
            }, 100000));
            BOOST_CHECK(!f.host.truth(0).contains(id));
            f.host.run_for(50000);
            const auto s = f.host.stats(0);
            BOOST_CHECK(!f.host.truth(0).contains(id));
            const auto *item = find_item(s, id);
            // §7.2: once holders shed x, every root is {c} and a freeze can roll the epoch over, which leaves the
            // record dormant: out of P and Ref, with no item.
            const auto *record = find_record(s, id);
            const bool current = record != nullptr && record->recovery_epoch == s.epoch;
            if (fifth_holds) {
                // §8.2: x can be shed or end by FINAL-out, depending on the replies. While the record stands in this
                // epoch, it stays in Ref, and the IN count is pinned.
                if (current) {
                    BOOST_CHECK(holds(s.reference, id));
                    BOOST_REQUIRE(item != nullptr);
                    BOOST_CHECK_GT(item->count_in, 0U);
                }
            } else if (item != nullptr) {
                BOOST_CHECK_LE(item->count_in, item->count_out);
                BOOST_CHECK_GT(item->count_out, 0U);
                BOOST_CHECK(item->preference == Preference::out);
            } else {
                // 18 holders of 36 nodes fall short of t_in=24 at the holders, who can shed x. Then a unanimous
                // NO at this node reaches FINAL-out, which ends a Pending item with its record (§8.4).
                BOOST_CHECK(!current);
            }
            BOOST_CHECK_GT(negative, 0U);
            f.host.audit();
        }
    }
}

// Mutation: leaving a failed ID in Ref fails the no-failed-reference watch; retrying after
// invalid/matched fails the second donor's zero fetch count; dropping alternates fails its one fetch
// on the not_found path; refetching an unavailable donor fails the fetch count of one.
BOOST_AUTO_TEST_CASE(T10_fake_failures_cleanup_all_references_and_repeated_sources) {
    for (const auto status : {BodyStatus::not_found, BodyStatus::invalid}) {
        BOOST_TEST_CONTEXT("status " << static_cast<unsigned>(status)) {
            const auto c = make_body(8000);
            const auto real = make_body(8001);
            const auto fake = make_body(8002);
            Live f(0x743a66616b65ULL + static_cast<unsigned>(status), with_bystanders({{c}}, {c, real}));
            const auto c_id = f.host.id_of(0, c);
            const auto real_id = f.host.id_of(0, real);
            const auto fake_id = f.host.id_of(0, fake);
            f.mesh();
            const auto claimed = std::set<ShortId>{c_id, real_id, fake_id};
            const auto malicious = f.host.connect_wire(0, honest_peer(claim_of(claimed), 500));
            const auto is_invalid = status == BodyStatus::invalid;
            // §8.4: 37 NO votes take the fake ID FINAL-out near t=4000, which ends its record, so the outcome lands first.
            const auto first = failed(status, is_invalid ? BodyBinding::matched : BodyBinding::unbound, 2000,
                                      is_invalid ? std::optional<TxHash>{fake->tx_hash()} : std::nullopt);
            f.host.body_rule(0, malicious, fake_id, first);
            BodyRule valid;
            valid.body = real;
            f.host.body_rule(0, malicious, real_id, valid);
            bool failure_seen = false;
            f.host.observe([&](const Observation &o) {
                if (o.node != 0) return;
                if (holds(o.after.probation, fake_id) || holds(o.after.rejected, fake_id)) failure_seen = true;
                if (failure_seen) {
                    BOOST_CHECK(!holds(o.after.reference, fake_id));
                    BOOST_CHECK(!holds(o.after.advertised_ids, fake_id));
                }
            });
            BOOST_REQUIRE(f.host.run_until([&](const Host &h) {
                const auto s = h.stats(0);
                return find_record(s, fake_id) != nullptr && holds(s.reference, fake_id);
            }, 1000000));
            BOOST_CHECK(!f.host.truth(0).contains(fake_id));
            BOOST_CHECK_EQUAL(fetch_count(f.host, 0, fake_id), 1U);
            // The second claim arrives while the first is in flight: §7.1 row 1 registers an alternate.
            const auto second = f.host.connect_wire(0, honest_peer(claim_of(claimed), 500));
            auto retry = first;
            retry.result_delay = 500;
            f.host.body_rule(0, second, fake_id, retry);
            f.host.body_rule(0, second, real_id, valid);
            f.host.inject(0, second, disclosure_poll(f.host.stats(0), 1, claimed));
            const auto registered = f.host.stats(0);
            BOOST_REQUIRE(find_record(registered, fake_id) != nullptr);
            const auto &donors = find_record(registered, fake_id)->donors;
            BOOST_CHECK(std::find(donors.begin(), donors.end(), second) != donors.end());
            BOOST_CHECK_EQUAL(fetch_count(f.host, 0, fake_id, second), 0U);
            BOOST_REQUIRE(f.host.run_until([&](const Host &h) {
                const auto s = h.stats(0);
                return find_record(s, fake_id) == nullptr && (holds(s.probation, fake_id) || holds(s.rejected, fake_id));
            }, f.host.now() + 1000000));
            BOOST_CHECK(reported(f.host, 0, malicious, is_invalid ? Misbehavior::invalid_body : Misbehavior::body_not_found));
            if (is_invalid) {
                BOOST_CHECK_EQUAL(fetch_count(f.host, 0, fake_id, second), 0U);
                BOOST_CHECK(!reported(f.host, 0, second));
            } else {
                BOOST_CHECK_EQUAL(fetch_count(f.host, 0, fake_id, second), 1U);
                BOOST_CHECK(reported(f.host, 0, second, Misbehavior::body_not_found));
            }
            f.host.run_for(20000);
            const auto after = f.host.stats(0);
            BOOST_CHECK(f.host.truth(0).contains(real_id));
            BOOST_CHECK(!f.host.truth(0).contains(fake_id));
            BOOST_CHECK(!holds(after.reference, fake_id));
            BOOST_CHECK(!holds(after.advertised_ids, fake_id));
            BOOST_CHECK(find_record(after, fake_id) == nullptr);
            // The peers keep claiming it. Neither failed donor is asked twice.
            BOOST_CHECK_EQUAL(fetch_count(f.host, 0, fake_id, malicious), 1U);
            BOOST_CHECK_LE(fetch_count(f.host, 0, fake_id, second), 1U);
            if (is_invalid) {
                BOOST_CHECK(holds(after.rejected, fake_id));
            } else {
                BOOST_CHECK(holds(after.probation, fake_id));
            }
            f.host.audit();
        }
    }
}

// Mutation: letting a failure clear a probation mark at admission, or dropping an ID from Ref on the
// mark alone, fails A/Ref/probation holding at once; waiting for a later round to retry fails the
// fetch in the failing call; charging the honest donor fails its empty report list.
BOOST_AUTO_TEST_CASE(T10_done_honest_donor_survives_false_not_found) {
    const auto c = make_body(8900);
    const auto x = make_body(8901);
    Live f(0x743a646f6e65ULL, with_bystanders({{c}}, {c, x}), 32);
    const auto id = f.host.id_of(0, x);
    const auto c_id = f.host.id_of(0, c);
    const auto hostile = std::set<ShortId>{c_id, id};
    const auto bad = f.host.connect_wire(0, honest_peer(claim_of(hostile), 500));
    f.host.body_rule(0, bad, id, failed(BodyStatus::not_found, BodyBinding::unbound, 4000));
    // §8.1: the mesh connects before the tip, which stats() delivers. The bad donor is first, by construction: it
    // discloses before any honest peer has replied, since no time has passed.
    f.mesh();
    f.host.inject(0, bad, disclosure_poll(f.host.stats(0), 1, hostile));
    BOOST_REQUIRE(find_record(f.host.stats(0), id) != nullptr);
    BOOST_CHECK(holds(f.host.stats(0).reference, id));
    const auto honest = f.peers_of(0);
    bool checked_failure_call = false;
    f.host.observe([&](const Observation &o) {
        if (o.node != 0 || checked_failure_call || !holds(o.after.probation, id)) return;
        checked_failure_call = true;
        bool retried = false;
        for (const auto &action : o.actions) {
            if (const auto *fetch = std::get_if<FetchBody>(&action); fetch && fetch->short_id == id && fetch->peer != bad) retried = true;
        }
        BOOST_CHECK(retried);
    });
    // Honest peers name x as `missing` in a verified DIFF, before the failure, and are registered.
    f.host.run_for(3000);
    const auto waiting = f.host.stats(0);
    BOOST_REQUIRE(find_record(waiting, id) != nullptr);
    bool honest_registered = false;
    for (const auto peer : find_record(waiting, id)->donors) {
        if (peer != bad) honest_registered = true;
    }
    BOOST_CHECK(honest_registered);
    BOOST_CHECK_EQUAL(fetch_count(f.host, 0, id), 1U);
    BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return holds(h.stats(0).advertised_ids, id); }, f.host.now() + 1000000));
    BOOST_CHECK(checked_failure_call);
    const auto s = f.host.stats(0);
    BOOST_CHECK(holds(s.reference, id));
    BOOST_CHECK(holds(s.probation, id));
    BOOST_CHECK(f.host.truth(0).contains(id));
    BOOST_CHECK(reported(f.host, 0, bad, Misbehavior::body_not_found));
    for (const auto &[remote, peer] : honest) BOOST_CHECK(!reported(f.host, 0, peer));
    f.host.audit();
}

// Mutation: holding the failed donor's slot fails fetching the next donor; treating the ninth claim
// as over a donor limit fails honest recovery; clearing the mark at admission fails the §7.3 check.
BOOST_AUTO_TEST_CASE(T10_failed_donor_slots_released_for_honest_ninth) {
    const auto c = make_body(9000);
    const auto x = make_body(9001);
    Live f(0x743a6e696e65ULL, {{c}, {c, x}}, 64);
    const auto id = f.host.id_of(0, x);
    const auto claimed = std::set<ShortId>{f.host.id_of(0, c), id};
    // §8.1 (v5.37): both nodes are on for the tip, which needs 37 pollable peers at each before it's delivered. Each
    // bad donor abstains on a poll and only discloses, through its own POLL. Three more silent peers keep node 0 at
    // D>=37 after three of them disconnect, so it polls the honest peer when that connects.
    std::vector<PeerId> bad_peers;
    for (unsigned source = 0; source < 9; ++source) bad_peers.push_back(f.host.connect_wire(0, abstaining_peer(oracle_wire::PREFIX_MISMATCH, 500)));
    top_up(f.host, 0);
    for (unsigned extra = 0; extra < 3; ++extra) f.host.connect_wire(0, silent_peer());
    top_up(f.host, 1);
    for (unsigned source = 0; source < 9; ++source) {
        BOOST_TEST_CONTEXT("donor " << source) {
            const auto bad = bad_peers[source];
            f.host.body_rule(0, bad, id, failed(BodyStatus::not_found, BodyBinding::unbound, 500));
            f.host.inject(0, bad, disclosure_poll(f.host.stats(0), source + 1, claimed));
            BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return reported(h, 0, bad, Misbehavior::body_not_found); },
                                           f.host.now() + 1000000));
            BOOST_CHECK_EQUAL(fetch_count(f.host, 0, id, bad), 1U);
            const auto s = f.host.stats(0);
            require_absent_everywhere(s, id);
            BOOST_CHECK(holds(s.probation, id));
            // Three disconnect and six stay connected, so failure alone has to release their slots.
            if (source < 3) f.host.disconnect_peer(0, bad);
        }
    }
    const auto honest = f.host.connect(0, 1);
    BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return h.truth(0).contains(id); }, f.host.now() + 1000000));
    BOOST_CHECK_GT(fetch_count(f.host, 0, id, honest.left_peer), 0U);
    BOOST_CHECK(!reported(f.host, 0, honest.left_peer));
    // §7.3: the mark lasts until tip reset, even after the body is admitted.
    BOOST_CHECK(holds(f.host.stats(0).probation, id));
    f.host.audit();
}

// Mutation: treating a refusal as fraud fails the empty reports; treating an unbound body as a global
// rejection fails honest recovery; branching on RefusalReason fails the equal signatures; counting a
// refusal as a fault mark fails the charges; letting a refusal block host admission fails the tracked body.
BOOST_AUTO_TEST_CASE(T10_wrong_body_is_peer_local_and_policy_rejection_is_not_fraud) {
    const auto c = make_body(9100);
    const auto x = make_body(9101);
    const std::uint64_t seed = 0x743a62696e64ULL;
    {
        // A body that hashes elsewhere: this peer's fault, and nothing against the ID.
        Live f(seed, with_bystanders({{c}}, {c, x}), 32);
        const auto id = f.host.id_of(0, x);
        const auto claimed = std::set<ShortId>{f.host.id_of(0, c), id};
        const auto bad = f.host.connect_wire(0, honest_peer(claim_of(claimed), 500));
        f.host.body_rule(0, bad, id, failed(BodyStatus::invalid, BodyBinding::unbound, 500));
        f.mesh(); // §8.1: the peers connect before the tip, which stats() below delivers.
        f.host.inject(0, bad, disclosure_poll(f.host.stats(0), 1, claimed));
        BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return holds(h.stats(0).probation, id); }, 1000000));
        BOOST_CHECK(!holds(f.host.stats(0).rejected, id));
        BOOST_CHECK(reported(f.host, 0, bad, Misbehavior::wrong_body_binding));
        BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return h.truth(0).contains(id); }, f.host.now() + 1000000));
    }
    using Signature = std::tuple<std::size_t, std::uint64_t, std::vector<ShortId>, std::vector<ShortId>, std::vector<ShortId>, std::uint64_t>;
    std::vector<Signature> signatures;
    for (const auto reason : {RefusalReason::policy, RefusalReason::resource, RefusalReason::context}) {
        BOOST_TEST_CONTEXT("reason " << static_cast<unsigned>(reason)) {
            Live f(seed, with_bystanders({{c}}, {c, x}), 32);
            const auto id = f.host.id_of(0, x);
            const auto claimed = std::set<ShortId>{f.host.id_of(0, c), id};
            const auto bad = f.host.connect_wire(0, honest_peer(claim_of(claimed), 500));
            auto refusal = failed(BodyStatus::refused, BodyBinding::matched, 500, x->tx_hash());
            refusal.refusal = reason;
            f.host.body_rule(0, bad, id, refusal);
            f.mesh();
            f.host.inject(0, bad, disclosure_poll(f.host.stats(0), 1, claimed));
            BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return holds(h.stats(0).local_rejected, id); }, 1000000));
            auto s = f.host.stats(0);
            // §7.3 (v5.37): the live record becomes `refused`, and the ID is in Ref: a refusing node follows the majority.
            BOOST_CHECK(v537::has_refused_record(s, id));
            BOOST_CHECK(holds(s.reference, id));
            BOOST_CHECK(!holds(s.rejected, id));
            BOOST_CHECK(!holds(s.probation, id));
            BOOST_CHECK(f.host.ledger(0).reports.empty());
            const auto peer_entry = std::find_if(s.peers.begin(), s.peers.end(), [&](const auto &p) { return p.peer == bad; });
            BOOST_REQUIRE(peer_entry != s.peers.end());
            BOOST_CHECK_EQUAL(peer_entry->refusal_marks_charged, 1U);
            BOOST_CHECK_EQUAL(peer_entry->fault_marks_charged, 0U);
            const auto requests = fetch_count(f.host, 0, id);
            BOOST_CHECK_EQUAL(requests, 1U);
            // Honest peers keep claiming it: §7.1 row 1 registers them, and a locally rejected ID isn't fetched again
            // within the tip (§7.3). Its item votes with theirs, so it may freeze as an absent member (§5.5).
            f.host.run_for(20000);
            BOOST_CHECK_EQUAL(fetch_count(f.host, 0, id), requests);
            s = f.host.stats(0);
            BOOST_CHECK(holds(s.local_rejected, id));
            BOOST_CHECK(f.host.ledger(0).reports.empty());
            signatures.emplace_back(f.host.ledger(0).fetches.size(), f.host.ledger(0).sends, s.local_rejected, s.probation, s.rejected, s.round.start);
            // An independent admission is the host's fact, and the body is tracked: §7.4 row 1 makes a refused
            // ID's body active with its item, and a frozen absent member's body is frozen (§5.5).
            f.host.admit(0, x);
            BOOST_CHECK(f.host.truth(0).contains(id));
            const auto admitted = f.host.stats(0);
            const auto *tracked = find_body(admitted, key_of(x));
            BOOST_REQUIRE(tracked != nullptr);
            BOOST_CHECK(tracked->body_class == BodyClass::active || tracked->body_class == BodyClass::frozen);
            BOOST_CHECK(find_record(admitted, id) == nullptr);
            if (tracked->body_class == BodyClass::active) BOOST_CHECK(holds(admitted.advertised_ids, id));
            BOOST_CHECK_EQUAL(fetch_count(f.host, 0, id), requests);
        }
    }
    BOOST_CHECK(signatures[0] == signatures[1]);
    BOOST_CHECK(signatures[1] == signatures[2]);
}

// Mutation: applying a canceled token's outcome rejects a good ID, fails `rejected` and the old
// donor's report; associating by ID and not by the exact incarnation fails the current incarnation.
BOOST_AUTO_TEST_CASE(T10_late_failed_token_cannot_poison_reconnected_honest_admission) {
    const auto c = make_body(9200);
    const auto x = make_body(9201);
    Live f(0x743a6c617465ULL, with_bystanders({{c}}, {c, x}), 32);
    const auto id = f.host.id_of(0, x);
    const auto claimed = std::set<ShortId>{f.host.id_of(0, c), id};
    const auto old_peer = f.host.connect_wire(0, silent_peer());
    f.host.body_rule(0, old_peer, id, failed(BodyStatus::invalid, BodyBinding::matched, 30000, x->tx_hash()));
    // §8.1: the mesh connects before the tip, which stats() delivers, and the old peer still discloses first.
    f.mesh();
    f.host.inject(0, old_peer, disclosure_poll(f.host.stats(0), 1, claimed));
    BOOST_REQUIRE_EQUAL(fetch_count(f.host, 0, id), 1U);
    f.host.disconnect_peer(0, old_peer);
    const auto honest = f.peers_of(0);
    for (const auto &[remote, peer] : honest) BOOST_CHECK_NE(peer, old_peer);
    // An independent valid admission, then removal and readmission as a new incarnation, all before
    // the old outcome arrives.
    const auto first_incarnation = f.host.admit(0, x);
    f.host.remove(0, key_of(x));
    const auto incarnation = f.host.admit(0, x);
    BOOST_CHECK_GT(incarnation, first_incarnation);
    const auto failures_before = f.host.ledger(0).reports.size();
    const auto stale_before = f.host.stats(0).counters.stale_body_outcomes;
    f.host.run_for(40000);
    const auto s = f.host.stats(0);
    BOOST_CHECK(f.host.truth(0).contains(id));
    BOOST_CHECK(!holds(s.rejected, id));
    BOOST_CHECK(!holds(s.probation, id));
    const auto *body = find_body(s, key_of(x));
    BOOST_REQUIRE(body != nullptr);
    // Row 2 has made it active by now. A unanimous run may already have frozen it.
    BOOST_CHECK(body->body_class == BodyClass::active || body->body_class == BodyClass::frozen);
    BOOST_CHECK_EQUAL(body->incarnation, incarnation);
    BOOST_CHECK_EQUAL(f.host.ledger(0).reports.size(), failures_before);
    BOOST_CHECK_GT(s.counters.stale_body_outcomes, stale_before);
    BOOST_CHECK(!reported(f.host, 0, old_peer));
    for (const auto &[remote, peer] : honest) BOOST_CHECK(!reported(f.host, 0, peer));
    f.host.audit();
}

BOOST_AUTO_TEST_SUITE_END()
