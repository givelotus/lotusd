// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.36 §6.11 "Behind and apart", the owner's decision "query the previous epoch": a node behind its peers
// keeps polling its own epoch, and peers that froze it answer from that batch (§6.4 step 3's historical state). From
// v5.44 (the owner's decision of 2026-12-13) a node whose root never matches theirs, as one that retired a member of
// their batch, freezes that batch by adoption; a node apart where adoption's conditions fail, as one that froze a
// different batch, stays so until the tip. T27 holds the retired-child row and the B/B0 race, T32 the prefix cases. Every expected root comes from the independent root oracle, never from the core.
#include "fixture_v2.h"
#include "peer_script.h"
#include "round_driver.h"
#include "vote_script.h"
#include <map>
#include <set>

using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace ow = oracle_wire;

namespace {
std::set<TxKey> keys(const std::vector<TxHandle> &bodies) {
    std::set<TxKey> out;
    for (const auto &body : bodies) out.insert(key_of(body));
    return out;
}
IdSet ids_of(const Host &host, NodeId node, const std::vector<TxHandle> &bodies) {
    IdSet out;
    for (const auto &body : bodies) out.insert(host.id_of(node, body));
    return out;
}
std::set<TxKey> batch_keys(const Frozen &frozen) {
    std::set<TxKey> out;
    for (const auto &entry : frozen.batch) out.insert(entry.key);
    return out;
}
/** §6.4 step 3's historical state of a peer that froze `batch` as epoch e: raw and candidates IDs(E_e), root ρ(O_e). */
PeerClaim historical(const Host &host, NodeId node, const std::vector<TxHandle> &batch, const std::vector<TxHandle> &through) {
    PeerClaim claim;
    claim.raw = ids_of(host, node, batch);
    claim.candidates = claim.raw;
    claim.root = claim_root(through);
    return claim;
}
/** Every slot of the open round answers from `claim`: MATCH when the poll's root is the claim's, else a DIFF. */
void answer_from(Driver &d, const PeerClaim &claim) {
    for (const auto &poll : d.polls()) d.send(poll, honest_reply(poll, claim));
}
/** Freezes `node`'s first batch through MIN_PEERS scripted peers holding `bodies`, then disconnects them. */
void freeze_alone(Host &host, NodeId node, const std::vector<TxHandle> &bodies) {
    auto claim = std::make_shared<PeerClaim>();
    claim->raw = ids_of(host, node, bodies);
    claim->candidates = claim->raw;
    claim->root = claim_root(bodies);
    std::vector<PeerId> peers;
    for (std::size_t i = 0; i < MIN_PEERS; ++i) peers.push_back(host.connect_wire(node, honest_peer(claim, 500)));
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.ledger(node).frozen.empty(); }, host.now() + 60000000));
    for (const auto peer : peers) host.disconnect_peer(node, peer);
}
void connect_to(Host &host, NodeId node, NodeId first, NodeId last) {
    for (NodeId n = first; n < last; ++n) host.connect(node, n);
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §6.11's row for a retired child, v5.44, and its "Freeze by adoption" steps 1 to 6 (the owner's decision of 2026-12-13,
// "majority votes for a different overlay tip root should pull the node forward"): a node with W={B} that retired its
// child B0, while peers froze {B,B0} as epoch 1, freezes the peers' batch by adoption, which takes the retired member
// back to active. Peers answer its epoch-1 polls from that batch, so every reply decodes in full, excludes nothing and
// reports R=ρ({B,B0}). The run on R qualifies by the root thresholds; at that round end the node sends each peer one
// proof poll at epoch 2, prefix and root R, whose cell encodes A_cap without S, here the empty set; peers that froze R
// answer from epoch 2, idle, with the empty set's MATCH; at the next round end S={B,B0} freezes as epoch 1. What must
// still hold: no item's finality changes (§8.4: B0 stays FINAL-out until the freeze ends its item), nothing is cut or
// fetched, B0 is frozen exactly once and in the same batch as its parent, so a block takes the pair whole or neither,
// and the node agrees with its peers before the tip: its prefix is theirs and it polls their epoch. At the tip, with
// neither mined, both survive, the new epoch starts fresh, and they freeze again, together, once.
// Mutation: with adoption off (`set_batch_adoption(false)`) the node never freezes before the tip, which fails the
// first part; a node that changes B0's finality, refetches it, cuts, freezes {B} alone, or freezes B0 again in epoch 2
// fails the checks after the freeze; one that adopts before the run qualifies, or a round later, fails the timing.
BOOST_AUTO_TEST_CASE(T27_a_node_that_retired_a_child_peers_froze_adopts_their_batch_before_the_tip) {
    const std::uint32_t k = 37;
    const auto parent = make_body(0x27c000), child = make_child(0x27c001, {parent});
    Scripted s(0x27c000, k + 1, 512, {parent, child}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idb = s.host.id_of(s.node, parent), id0 = s.host.id_of(s.node, child);
    // This node alone sees an OUT run on the child.
    auto after = s.host.stats(s.node);
    for (unsigned round = 0; round < 8 && observed(after, child).body_class != BodyClass::retired; ++round) {
        d.await();
        vote(d, k, {{idb, k}, {id0, 0}});
        after = s.host.stats(s.node);
    }
    BOOST_REQUIRE(observed(after, child).body_class == BodyClass::retired);
    BOOST_REQUIRE(find_item(after, id0) == nullptr || find_item(after, id0)->finality == Finality::final_out);
    BOOST_REQUIRE(after.working_root == oracle_root({key_of(parent)}));
    BOOST_REQUIRE_EQUAL(after.epoch, 1U);
    BOOST_REQUIRE_EQUAL(after.counters.batches_adopted, 0U);
    const auto cuts = after.counters.cuts_performed;
    const auto fetches = s.host.ledger(s.node).fetches.size();
    const auto *parent_item = find_item(after, idb);
    const auto parent_finality = parent_item ? std::optional<Finality>(parent_item->finality) : std::nullopt;
    // §8.4: no item's finality changes while epoch 1 lasts; B0 is never anything but FINAL-out.
    bool finality_changed = false;
    auto cuts_in_epoch_1 = cuts;
    s.host.observe([&](const Observation &o) {
        if (o.node != s.node || o.after.epoch != 1) return;
        cuts_in_epoch_1 = o.after.counters.cuts_performed;
        if (const auto *item = find_item(o.after, id0)) finality_changed = finality_changed || item->finality != Finality::final_out;
        if (const auto *item = find_item(o.after, idb)) finality_changed = finality_changed || (parent_finality && item->finality != *parent_finality);
    });
    // Proof polls: the POLLs this node sends at the next epoch, answered by the case in the round after.
    std::vector<std::pair<PeerId, ow::Poll>> proofs;
    s.host.observe_actions([&](NodeId node, Time, std::string_view, std::span<const Action> actions) {
        if (node != s.node) return;
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto parsed = ow::parse(send->bytes);
            if (!parsed.message) continue;
            if (const auto *poll = std::get_if<ow::Poll>(&*parsed.message); poll && poll->header.epoch == 2) proofs.emplace_back(send->peer, *poll);
        }
    });
    // Peers froze {B,B0} as epoch 1, so every reply to this node's epoch-1 polls is the historical state.
    const auto peers_batch = historical(s.host, s.node, {parent, child}, {parent, child});
    const Root r = oracle_root(keys({parent, child}));
    // When: the run on R qualifies after `q` rounds of k replies reporting R (the independent root law); the proof polls
    // go out at that round end, are answered in round q+1, and the batch freezes at its end.
    const auto law = root_law(k);
    std::uint32_t q = 0;
    for (std::uint64_t sum = 0; q == 0 || !law.qualifies(q, sum);) sum += law.score(k), ++q;
    BOOST_REQUIRE_LE(q, law.run_max);
    unsigned rounds = 0;
    std::size_t first_proof_round = 0;
    for (; rounds < 24 && frozen_count(s.host, s.node) == 0; ++rounds) {
        d.await();
        // Proof polls carry prefix and root R, and the empty set: A_cap={B} without S={B,B0}.
        for (const auto &[peer, poll] : proofs) {
            BOOST_CHECK(poll.header.prefix == r);
            BOOST_CHECK(poll.root == r);
            BOOST_CHECK_EQUAL(poll.set_size, 0U);
            s.host.inject(s.node, peer, match_reply(poll, {}));
        }
        if (!proofs.empty() && first_proof_round == 0) first_proof_round = rounds;
        proofs.clear();
        answer_from(d, peers_batch);
    }
    // What: the peers' batch, B with B0 taken back, as epoch 1; when: one round after the run qualifies.
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    BOOST_CHECK_EQUAL(first_proof_round, q);
    BOOST_CHECK_EQUAL(rounds, q + 1);
    after = s.host.stats(s.node);
    const auto &adopted = s.host.ledger(s.node).frozen.front();
    BOOST_CHECK_EQUAL(adopted.epoch, 1U);
    BOOST_CHECK(batch_keys(adopted) == keys({parent, child}));
    BOOST_CHECK(adopted.overlay_root == r);
    BOOST_CHECK(adopted.prefix_root == oracle_root({}));
    BOOST_CHECK_EQUAL(after.counters.batches_adopted, 1U);
    BOOST_CHECK_EQUAL(after.counters.adoption_proof_polls, k);
    BOOST_CHECK_EQUAL(after.counters.adoption_proofs, k);
    BOOST_CHECK_EQUAL(after.counters.adoption_retries, 0U);
    // What must still hold: no finality changed, nothing cut in epoch 1 or fetched, B0 frozen (taken back from retired).
    BOOST_CHECK(!finality_changed);
    BOOST_CHECK_EQUAL(cuts_in_epoch_1, cuts);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches);
    BOOST_CHECK(observed(after, child).body_class == BodyClass::frozen);
    BOOST_CHECK(observed(after, parent).body_class == BodyClass::frozen);
    // Converged before the tip: its prefix is the peers' and it is at their epoch, so their active state answers it.
    BOOST_CHECK_EQUAL(after.epoch, 2U);
    BOOST_CHECK(after.prefix_root == r);
    // Epoch 2 at peers that froze {B,B0}: nothing more. The node freezes neither body again on this tip.
    PeerClaim next;
    next.root = r;
    for (unsigned round = 0; round < 8; ++round) {
        try {
            d.await(4000000);
        } catch (const std::runtime_error &) {
            break;  // Idle: W is empty, nothing to poll.
        }
        for (const auto &poll : d.polls()) {
            BOOST_CHECK_EQUAL(poll.poll.header.epoch, 2U);
            BOOST_CHECK(poll.poll.header.prefix == r);
        }
        answer_from(d, next);
    }
    std::map<TxKey, unsigned> times_frozen;
    for (const auto &batch : s.host.ledger(s.node).frozen) {
        for (const auto &entry : batch.batch) ++times_frozen[entry.key];
    }
    BOOST_CHECK_EQUAL(times_frozen[key_of(parent)], 1U);
    BOOST_CHECK_EQUAL(times_frozen[key_of(child)], 1U);
    // The tip, mining neither: both survive it, the new epoch starts fresh, and they freeze again together, once.
    s.host.change_tip(s.node, tip_with({parent, child}, 1));
    const auto idb1 = s.host.id_of(s.node, parent), id01 = s.host.id_of(s.node, child);
    const IdSet both{idb1, id01};
    const auto generation = s.host.stats(s.node).tip_generation;
    for (unsigned round = 0; round < 64 && frozen_count(s.host, s.node) == 1; ++round) {
        d.await();
        d.answer_match(both);
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 2U);
    const auto &refrozen = s.host.ledger(s.node).frozen.back();
    BOOST_CHECK(refrozen.tip_generation == generation);
    BOOST_CHECK_EQUAL(refrozen.epoch, 1U);
    BOOST_CHECK(batch_keys(refrozen) == keys({parent, child}));
    BOOST_CHECK(refrozen.overlay_root == r);
}

// §6.11's row for a retired child, its last sentence, and the V2 map's B/B0 race: peers froze {B,B0} as epoch 1 while
// this node has W_1={B}, and B0 reaches it late, fetched from a historical reply or admitted into U. Its own-prefix polls
// draw historical replies listing B0: it activates B0, flips it IN and freezes {B,B0} at ρ(O_1), and B0 is never
// FINAL-out or retired here. Mutation: a node that waits for a mode of its own, or polls a later epoch, never freezes;
// one that retires B0 before it arrives freezes {B} or nothing; one that freezes a root other than ρ({B,B0}) fails the
// batch and the prefix.
BOOST_AUTO_TEST_CASE(T27_a_node_that_has_not_retired_b0_freezes_b_and_b0_through_historical_replies) {
    for (const bool admitted : {false, true}) {
        BOOST_TEST_CONTEXT((admitted ? "B0 admitted late into U" : "B0 fetched from a historical reply")) {
            const std::uint32_t k = 37;
            const auto parent = make_body(0x27d000 + admitted), child = make_child(0x27d100 + admitted, {parent});
            Scripted s(0x27d000 + admitted, k, 512, {parent}, {});
            Driver d(s.host, s.node);
            const auto id0 = s.host.id_of(s.node, child);
            BodyRule late;
            late.body = child;
            // Admitted: the fetch never completes first, and the host's own admission brings B0 into U.
            late.result_delay = admitted ? 1000000000 : 20000;
            rule_all(s.host, s.node, s.peers, id0, late);
            bool ever_out = false;
            s.host.observe([&](const Observation &o) {
                if (o.node != s.node) return;
                if (const auto *item = find_item(o.after, id0)) ever_out = ever_out || item->finality == Finality::final_out;
                if (const auto *body = find_body(o.after, key_of(child))) ever_out = ever_out || body->body_class == BodyClass::retired;
            });
            const auto peers_batch = historical(s.host, s.node, {parent, child}, {parent, child});
            d.await();
            BOOST_REQUIRE(s.host.stats(s.node).working_root == oracle_root({key_of(parent)}));
            answer_from(d, peers_batch);
            if (admitted) s.host.admit(s.node, child);
            for (unsigned round = 0; round < 400 && frozen_count(s.host, s.node) == 0; ++round) {
                d.await();
                answer_from(d, peers_batch);
            }
            BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
            const auto &frozen = s.host.ledger(s.node).frozen.front();
            BOOST_CHECK_EQUAL(frozen.epoch, 1U);
            BOOST_CHECK(batch_keys(frozen) == keys({parent, child}));
            BOOST_CHECK(frozen.overlay_root == oracle_root(keys({parent, child})));
            BOOST_CHECK(s.host.stats(s.node).prefix_root == oracle_root(keys({parent, child})));
            BOOST_CHECK(!ever_out);
            BOOST_CHECK(s.host.ledger(s.node).reports.empty());
        }
    }
}

// §6.11 v5.36: "The node fetches and votes on the members that historical replies list as usual, freezes when it matches
// ρ(O_e), and polls its next epoch the same way", and a responder "retains every overlay of the current tip". Eight live
// nodes froze E_1={A}, E_2={C} and E_3={D}; a ninth with only A, behind all three, freezes each in order from their
// historical service, which creates no record at a responder and rewrites no batch. Mutation: a responder keeping a
// shorter window than the tip strands the node at E_2 or E_3; one selecting by the epoch hint answers nothing; a node
// polling its peers' epoch never matches; a responder that records or fetches fails its unchanged state.
BOOST_AUTO_TEST_CASE(T32_a_node_three_epochs_behind_freezes_each_in_order_through_historical_service, SNOWSTORM_SIM) {
    const auto A = make_body(0x32e000), C = make_body(0x32e001), D = make_body(0x32e002);
    Mesh m(0x32e000, MIN_NODES, 4096, {A});
    std::vector<NodeId> peers;
    for (NodeId n = 0; n < MIN_NODES; ++n) peers.push_back(n);
    const auto frozen_everywhere = [&](std::size_t batches) {
        return m.host.run_until([&](const Host &h) {
            for (const auto n : peers) {
                if (h.stats(n).batches.size() < batches) return false;
            }
            return true;
        }, m.host.now() + 600000000, 200000000);
    };
    BOOST_REQUIRE(frozen_everywhere(1));
    m.admit_at(peers, C);
    BOOST_REQUIRE(frozen_everywhere(2));
    m.admit_at(peers, D);
    BOOST_REQUIRE(frozen_everywhere(3));
    const auto served = m.host.stats(0);
    BOOST_REQUIRE_EQUAL(served.batches.size(), 3U);
    BOOST_REQUIRE(served.batches[0].overlay_root == oracle_root(keys({A})));
    BOOST_REQUIRE(served.batches[1].overlay_root == oracle_root(keys({A, C})));
    BOOST_REQUIRE(served.batches[2].overlay_root == oracle_root(keys({A, C, D})));
    const auto behind = m.host.add_node(default_config(4096, 0x32e0ff), tip_with({A}));
    connect_to(m.host, behind, 0, MIN_NODES);
    BOOST_REQUIRE(m.host.run_until([&](const Host &h) { return h.ledger(behind).frozen.size() >= 3; }, m.host.now() + 600000000, 200000000));
    const auto &frozen = m.host.ledger(behind).frozen;
    BOOST_REQUIRE_EQUAL(frozen.size(), 3U);
    const std::vector<std::vector<TxHandle>> batches{{A}, {C}, {D}};
    for (std::size_t e = 0; e < 3; ++e) {
        BOOST_TEST_CONTEXT("E_" << e + 1) {
            BOOST_CHECK_EQUAL(frozen[e].epoch, e + 1);
            BOOST_CHECK(batch_keys(frozen[e]) == keys(batches[e]));
            BOOST_CHECK(frozen[e].overlay_root == served.batches[e].overlay_root);
        }
    }
    const auto s = m.host.stats(behind);
    BOOST_CHECK(s.prefix_root == served.prefix_root);
    BOOST_CHECK_EQUAL(s.epoch, served.epoch);
    for (const auto n : peers) {
        const auto now = m.host.stats(n);
        BOOST_CHECK(now.records.empty());
        BOOST_REQUIRE_EQUAL(now.batches.size(), 3U);
        for (std::size_t e = 0; e < 3; ++e) BOOST_CHECK(now.batches[e].overlay_root == served.batches[e].overlay_root);
        BOOST_CHECK(m.host.ledger(n).reports.empty());
    }
    BOOST_CHECK(m.host.ledger(behind).reports.empty());
}

// §6.4 step 3 and §6.11 v5.36: "A peer that retains no record of the poll's prefix abstains, and an abstention gives no
// evidence." The node froze {A} alone. Eight live peers froze {A,C} (epoch 2, no record of ρ(A)), and four never opened a
// round (epoch 1, below the poll's epoch 2). So the first draw prefix_mismatch and the others behind_epoch, and X, which
// the node holds alone, gets no vote, no run and no fetch. Mutation: a responder serving its active state, or one taking
// the reason from the prefix alone, fails the causes; a poller counting an abstention as NO fails X's counters.
BOOST_AUTO_TEST_CASE(T32_a_responder_without_the_polls_prefix_abstains_and_the_slot_gives_no_evidence, SNOWSTORM_SIM) {
    const auto A = make_body(0x32f000), C = make_body(0x32f001), X = make_body(0x32f002);
    constexpr std::size_t ahead = MIN_NODES, idle = 4;
    Host host(0x32f000ULL);
    for (std::size_t n = 0; n < ahead + idle; ++n) host.add_node(default_config(4096, 0x32f000 + n), tip_with({A, C}));
    for (NodeId a = 0; a < ahead; ++a) {
        for (NodeId b = a + 1; b < ahead; ++b) host.connect(a, b);
    }
    // §8.1: the idle nodes are on for the tip too, with silent peers, so they answer from state.
    for (NodeId n = ahead; n < ahead + idle; ++n) top_up(host, n);
    BOOST_REQUIRE(host.run_until([&](const Host &h) {
        for (NodeId n = 0; n < ahead; ++n) {
            if (h.ledger(n).frozen.empty()) return false;
        }
        return true;
    }, 600000000, 200000000));
    const auto node = host.add_node(default_config(4096, 0x32f0ff), tip_with({A}));
    freeze_alone(host, node, {A});
    BOOST_REQUIRE(host.stats(node).prefix_root == oracle_root(keys({A})));
    BOOST_REQUIRE_EQUAL(host.stats(node).epoch, 2U);
    for (NodeId n = 0; n < ahead; ++n) BOOST_REQUIRE_EQUAL(host.stats(n).epoch, 2U);
    for (NodeId n = ahead; n < ahead + idle; ++n) BOOST_REQUIRE_EQUAL(host.stats(n).epoch, 1U);
    std::map<PeerId, TerminalCause> expected;
    for (NodeId n = 0; n < ahead + idle; ++n) {
        const auto link = host.connect(node, n);
        expected[link.left_peer] = n < ahead ? TerminalCause::abstain_prefix_mismatch : TerminalCause::abstain_behind_epoch;
    }
    const auto fetches = host.ledger(node).fetches.size();
    host.admit(node, X);
    const auto idx = host.id_of(node, X);
    std::set<std::pair<PeerId, snowstorm::PollId>> resolved;
    host.observe([&](const Observation &o) {
        if (o.node != node) return;
        for (const auto &slot : o.after.round.slots) {
            if (slot.state == SlotState::unanswered) continue;
            BOOST_CHECK(slot.state == SlotState::terminal);
            const auto want = expected.find(slot.peer);
            BOOST_REQUIRE(want != expected.end());
            BOOST_CHECK(slot.cause == want->second);
            resolved.insert({slot.peer, slot.poll_id});
        }
    });
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return find_item(h.stats(node), idx) != nullptr && resolved.size() >= 8 * expected.size(); },
                                 host.now() + 120000000, 200000000));
    const auto s = host.stats(node);
    const auto *item = find_item(s, idx);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
    BOOST_CHECK_EQUAL(item->run_length, 0U);
    BOOST_CHECK(item->finality == Finality::none);
    BOOST_CHECK_EQUAL(s.root_run_length, 0U);
    BOOST_CHECK_EQUAL(host.ledger(node).frozen.size(), 1U);
    BOOST_CHECK_EQUAL(host.ledger(node).fetches.size(), fetches);
    BOOST_CHECK(s.records.empty());
    for (NodeId n = 0; n < ahead + idle; ++n) {
        BOOST_CHECK(host.stats(n).records.empty());
        BOOST_CHECK(host.ledger(n).reports.empty());
    }
    BOOST_CHECK(host.ledger(node).reports.empty());
}

// §6.11's subset row and §5.7's last paragraph, v5.36: a node that froze {A,B} while its peers froze {A,B,C} "stays apart
// until the tip": no peer retains ρ(A,B), so every poll draws prefix_mismatch, it freezes nothing more though D reaches
// everyone, and it fetches nothing. The tip resets everyone to one live set, and the node freezes with its peers again.
// Mutation: an exception for an AB prefix, a cumulative mode or a rewritten batch freezes the node before the tip; a tip
// that keeps the old prefix leaves it apart after it.
BOOST_AUTO_TEST_CASE(T32_a_node_that_froze_a_subset_stays_apart_until_the_tip_and_recovers_at_the_tip, SNOWSTORM_SIM) {
    const auto A = make_body(0x32a100), B = make_body(0x32a101), C = make_body(0x32a102), D = make_body(0x32a103);
    Mesh m(0x32a100, MIN_NODES, 4096, {A, B, C});
    std::vector<NodeId> peers;
    for (NodeId n = 0; n < MIN_NODES; ++n) peers.push_back(n);
    BOOST_REQUIRE(m.host.run_until([&](const Host &h) {
        for (const auto n : peers) {
            if (h.ledger(n).frozen.empty()) return false;
        }
        return true;
    }, 600000000, 200000000));
    BOOST_REQUIRE(m.host.ledger(0).frozen.front().overlay_root == oracle_root(keys({A, B, C})));
    const auto subset = m.host.add_node(default_config(4096, 0x32a1ff), tip_with({A, B}));
    freeze_alone(m.host, subset, {A, B});
    BOOST_REQUIRE(batch_keys(m.host.ledger(subset).frozen.front()) == keys({A, B}));
    std::set<PeerId> links;
    for (const auto n : peers) links.insert(m.host.connect(subset, n).left_peer);
    const auto fetches = m.host.ledger(subset).fetches.size();
    m.admit_at(peers, D);
    m.host.admit(subset, D);
    std::set<std::pair<PeerId, snowstorm::PollId>> abstained;
    m.host.observe([&](const Observation &o) {
        if (o.node != subset) return;
        for (const auto &slot : o.after.round.slots) {
            if (slot.state == SlotState::unanswered || !links.contains(slot.peer)) continue;
            BOOST_CHECK(slot.cause == TerminalCause::abstain_prefix_mismatch);
            abstained.insert({slot.peer, slot.poll_id});
        }
    });
    // The peers freeze D as epoch 2, and the node stays where it is.
    BOOST_REQUIRE(m.host.run_until([&](const Host &h) {
        for (const auto n : peers) {
            if (h.ledger(n).frozen.size() < 2) return false;
        }
        return true;
    }, m.host.now() + 600000000, 200000000));
    m.host.run_for(60000000, 200000000);
    BOOST_CHECK_EQUAL(m.host.ledger(subset).frozen.size(), 1U);
    BOOST_CHECK(m.host.stats(subset).prefix_root == oracle_root(keys({A, B})));
    BOOST_CHECK_EQUAL(m.host.ledger(subset).fetches.size(), fetches);
    BOOST_CHECK_GE(abstained.size(), links.size());
    BOOST_CHECK(m.host.ledger(subset).reports.empty());
    m.host.observe([](const Observation &) {});
    // The tip: every node starts from {A,B,C,D}, and the node freezes with its peers.
    const auto tip = tip_with({A, B, C, D}, 1);
    for (NodeId n = 0; n < m.host.size(); ++n) m.host.change_tip(n, tip);
    const auto before = m.host.ledger(subset).frozen.size();
    BOOST_REQUIRE(m.host.run_until([&](const Host &h) {
        for (NodeId n = 0; n < h.size(); ++n) {
            if (h.stats(n).batches.empty()) return false;
        }
        return true;
    }, m.host.now() + 600000000, 200000000));
    BOOST_CHECK_EQUAL(m.host.ledger(subset).frozen.size(), before + 1);
    const auto root = oracle_root(keys({A, B, C, D}));
    BOOST_CHECK(m.host.ledger(subset).frozen.back().overlay_root == root);
    for (const auto n : peers) BOOST_CHECK(m.host.stats(n).prefix_root == m.host.stats(subset).prefix_root);
}

BOOST_AUTO_TEST_SUITE_END()
