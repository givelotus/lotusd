// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.36 §6.11 "Behind and apart", the owner's decision "query the previous epoch": a node behind its peers
// keeps polling its own epoch, peers that froze it answer from that batch (§6.4 step 3's historical state), and a
// node apart from its peers stays so until the tip. T27 holds the retired-child row and the B/B0 race. Every
// expected root comes from the independent root oracle, never from the core.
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
std::function<void(Config &)> sample(std::uint32_t k) {
    return [k](Config &config) { config.sample_size = k; };
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §6.11's row for a retired child, v5.36: "Stays apart until the tip. FINAL-out is immutable, W={B} keeps an idle cut
// away, and its root never matches ρ(O ∪ {B,B0})." Peers answer from the batch {B,B0} they froze in this epoch.
// Mutation: un-retiring B0 on historical YES, fetching it, cutting, or freezing {B} or {B,B0} before the tip fails
// the first part. A tip reset that keeps B0's FINAL-out, or doesn't start the new epoch fresh, fails the second.
BOOST_AUTO_TEST_CASE(T27_a_node_that_retired_a_child_peers_froze_stays_apart_until_the_tip) {
    const std::uint32_t k = 32;
    const auto parent = make_body(0x27c000), child = make_child(0x27c001, {parent});
    Scripted s(0x27c000, k + 1, 512, {parent, child}, sample(k), long_first_round());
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
    const auto cuts = after.counters.cuts_performed;
    const auto fetches = s.host.ledger(s.node).fetches.size();
    // Peers froze {B,B0} as epoch 1, so every reply to this node's epoch-1 polls is the historical state.
    const auto peers_batch = historical(s.host, s.node, {parent, child}, {parent, child});
    for (unsigned round = 0; round < 24; ++round) {
        d.await();
        answer_from(d, peers_batch);
    }
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
    BOOST_CHECK_EQUAL(after.epoch, 1U);
    BOOST_CHECK_EQUAL(after.counters.cuts_performed, cuts);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches);
    BOOST_CHECK(observed(after, child).body_class == BodyClass::retired);
    BOOST_CHECK(after.working_root == oracle_root({key_of(parent)}));
    BOOST_CHECK(!after.idle);
    // The tip: both survive it, the new epoch starts fresh, and the node and its peers agree again.
    s.host.change_tip(s.node, tip_with({parent, child}, 1));
    const auto idb1 = s.host.id_of(s.node, parent), id01 = s.host.id_of(s.node, child);
    const IdSet both{idb1, id01};
    for (unsigned round = 0; round < 64 && frozen_count(s.host, s.node) == 0; ++round) {
        d.await();
        d.answer_match(both);
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    BOOST_CHECK(batch_keys(s.host.ledger(s.node).frozen.front()) == keys({parent, child}));
    BOOST_CHECK(s.host.ledger(s.node).frozen.front().overlay_root == oracle_root(keys({parent, child})));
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
            const std::uint32_t k = 8;
            const auto parent = make_body(0x27d000 + admitted), child = make_child(0x27d100 + admitted, {parent});
            Scripted s(0x27d000 + admitted, k, 512, {parent}, sample(k));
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

BOOST_AUTO_TEST_SUITE_END()
