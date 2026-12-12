// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§5.3,5.5,5.6 (T20): frozen history. Every root is recomputed by the harness's separate
// from-scratch commitment code; proofs and basis checks come from test/v2/oracle.
#include "fixture_v2.h"
#include "peer_script.h"
#include "round_driver.h"
#include <string>

using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace o = snowstorm_v2_oracle;

namespace {
constexpr std::uint32_t K37 = 37;
std::set<TxKey> keys_of(const std::vector<TxHandle> &bodies) {
    std::set<TxKey> out;
    for (const auto &body : bodies) out.insert(key_of(body));
    return out;
}
IdSet ids_of(const Host &host, NodeId node, const std::vector<TxHandle> &bodies) {
    IdSet out;
    for (const auto &body : bodies) out.insert(host.id_of(node, body));
    return out;
}
std::vector<std::uint64_t> listed(const IdSet &ids) { return std::vector<std::uint64_t>(ids.begin(), ids.end()); }
/** Three unanimous MATCH rounds on the current W, the shortest run that qualifies at K=37 (§8.3). `next` is
 * admitted before the last, so the rollover's cut selects it. Returns the batch's event. */
Frozen freeze_epoch(Scripted &s, Driver &d, const IdSet &candidates, const std::vector<TxHandle> &next = {}) {
    const auto before = frozen_count(s.host, s.node);
    for (unsigned round = 0; round < 3; ++round) {
        BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), before);
        d.await();
        if (round == 2) {
            for (const auto &body : next) s.host.admit(s.node, body);
        }
        d.answer_match(candidates);
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), before + 1);
    return s.host.ledger(s.node).frozen.back();
}
void check_batch_equals(const Frozen &frozen, const std::set<TxKey> &expected) {
    std::set<TxKey> actual;
    for (const auto &entry : frozen.batch) actual.insert(entry.key);
    BOOST_CHECK(actual == expected);
    for (std::size_t i = 1; i < frozen.batch.size(); ++i) BOOST_CHECK(frozen.batch[i - 1].key < frozen.batch[i].key);
}
oracle_wire::Poll poll_for(const Stats &stats, const Root &prefix, std::uint64_t epoch, const Root &root, const IdSet &ids, std::uint64_t cells = 16) {
    oracle_wire::Poll poll;
    poll.header.tip = stats.tip_context;
    poll.header.epoch = epoch;
    poll.header.prefix = prefix;
    poll.header.poll_id = 7;
    poll.nonce.fill(0x53);
    poll.root = root;
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = cells;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(ids.begin(), ids.end()), 0, cells);
    return poll;
}
oracle_wire::Message ask(Scripted &s, PeerId peer, const oracle_wire::Poll &poll) {
    s.host.inject(s.node, peer, oracle_wire::encode(poll));
    const auto sends = sends_in(s.host.last_actions(s.node));
    const auto it = std::find_if(sends.begin(), sends.end(), [&](const Send &send) { return send.peer == peer; });
    BOOST_REQUIRE(it != sends.end());
    const auto parsed = oracle_wire::parse(it->bytes);
    BOOST_REQUIRE(parsed.verdict == oracle_wire::Verdict::ok);
    return *parsed.message;
}
void check_match(const oracle_wire::Message &message, const oracle_wire::Poll &poll, const IdSet &candidates) {
    const auto *match = std::get_if<oracle_wire::Match>(&message);
    BOOST_REQUIRE(match != nullptr);
    BOOST_CHECK(match->header == poll.header);
    BOOST_CHECK(match->proof == o::candidate_proof(poll.nonce, listed(candidates)));
}
/** The state a historical answer must leave alone, including what a mistaken fetch or vote touches. */
void check_read_only(const Stats &before, const Stats &after) {
    BOOST_CHECK_EQUAL(after.epoch, before.epoch);
    BOOST_CHECK(after.prefix_root == before.prefix_root);
    BOOST_CHECK(after.working_root == before.working_root);
    BOOST_CHECK(after.reference == before.reference);
    BOOST_CHECK(after.advertised_ids == before.advertised_ids);
    BOOST_CHECK(after.exclusions == before.exclusions);
    BOOST_CHECK_EQUAL(after.records.size(), before.records.size());
    BOOST_CHECK_EQUAL(after.probation.size(), before.probation.size());
    BOOST_CHECK_EQUAL(after.root_run_length, before.root_run_length);
    BOOST_CHECK_EQUAL(after.root_run_score, before.root_run_score);
    BOOST_CHECK_EQUAL(after.total_requested_bytes, before.total_requested_bytes);
    BOOST_REQUIRE_EQUAL(after.items.size(), before.items.size());
    for (std::size_t i = 0; i < after.items.size(); ++i) {
        BOOST_CHECK_EQUAL(after.items[i].item, before.items[i].item);
        BOOST_CHECK_EQUAL(after.items[i].count_in, before.items[i].count_in);
        BOOST_CHECK_EQUAL(after.items[i].count_out, before.items[i].count_out);
        BOOST_CHECK_EQUAL(after.items[i].run_length, before.items[i].run_length);
    }
    BOOST_REQUIRE_EQUAL(after.batches.size(), before.batches.size());
    BOOST_REQUIRE_EQUAL(after.round.slots.size(), before.round.slots.size());
    BOOST_CHECK_EQUAL(after.round.retained_reply_cells, before.round.retained_reply_cells);
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: erasing a removed body from its batch, recomputing a root over live bodies only, or
// letting removal free the conflict it blocked fails the roots, the class or the open conflict.
BOOST_AUTO_TEST_CASE(T20_batches_immutable_under_removal_and_later_voting) {
    const auto a = make_body(20001), b = make_body(200011), n = make_body(200012);
    Scripted s(20001, K37, 512, {a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idn = s.host.id_of(s.node, n);
    const auto first = freeze_epoch(s, d, {ida, idb}, {n});
    const auto o1 = oracle_root(keys_of({a, b}));
    BOOST_CHECK(first.overlay_root == o1);
    const auto record = s.host.stats(s.node).batches.at(0);
    // Removal marks it not live, with no epoch effect and no change in history.
    s.host.remove(s.node, key_of(a));
    {
        const auto view = s.host.stats(s.node);
        const auto *body = find_body(view, key_of(a));
        BOOST_REQUIRE(body != nullptr);
        BOOST_CHECK(!body->live);
        BOOST_CHECK(body->body_class == BodyClass::frozen);
        BOOST_REQUIRE_EQUAL(view.batches.size(), 1U);
        BOOST_CHECK(view.batches[0].overlay_root == record.overlay_root);
        BOOST_CHECK(view.batches[0].prefix_root == record.prefix_root);
        BOOST_CHECK_EQUAL(view.batches[0].size, 2U);
        BOOST_CHECK(view.prefix_root == o1);
        BOOST_CHECK(view.working_root == oracle_root(keys_of({a, b, n})));
    }
    // A conflict with a removed frozen body still may not be selected: membership is what counts.
    const auto rival = make_conflict(200013, a);
    s.host.admit(s.node, rival);
    // Later voting, and a disclosure of the removed ID: §7.1 row 1 makes it a no-op.
    d.await();
    auto polls = d.polls();
    PeerClaim claim;
    claim.raw = {idn, ida};
    claim.candidates = {idn};
    claim.root = other_root(polls[0].poll.root);
    d.send(polls[0], diff_reply(polls[0], claim));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, ida), 0U);
    d.end_round();
    const auto second = freeze_epoch(s, d, {idn});
    check_batch_equals(second, keys_of({n}));
    BOOST_CHECK(second.prefix_root == o1);
    BOOST_CHECK(second.overlay_root == oracle_root(keys_of({a, b, n})));
    const auto view = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(view.batches.size(), 2U);
    BOOST_CHECK(view.batches[0].overlay_root == record.overlay_root);
    BOOST_CHECK(view.batches[0].prefix_root == record.prefix_root);
    BOOST_CHECK_EQUAL(view.batches[0].size, 2U);
    BOOST_CHECK(find_body(view, key_of(rival))->body_class == BodyClass::open);
    // The retained batch still serves its removed member.
    const auto poll = poll_for(view, oracle_root({}), 1, o1, {ida, idb});
    check_match(ask(s, s.peers[0], poll), poll, {ida, idb});
    // Removing an unrelated later member changes nothing earlier either.
    s.host.remove(s.node, key_of(n));
    BOOST_CHECK(s.host.stats(s.node).batches[1].overlay_root == second.overlay_root);
}

// Mutation: a root over only the latest batch, a prefix root taken from the working set or a working
// root missing the prefix fails the independent recomputation at a later epoch.
BOOST_AUTO_TEST_CASE(T20_cumulative_and_prefix_roots_equal_independent_oracle) {
    const std::vector<std::vector<TxHandle>> batches{
        {make_body(20002)},
        {make_body(200021), make_body(200022), make_body(200023)},
        {make_body(200024), make_body(200025)},
        {make_body(200026)},
    };
    Scripted s(20002, K37, 512, batches[0], no_min_time, long_first_round());
    Driver d(s.host, s.node);
    std::set<TxKey> overlay;
    BOOST_CHECK(s.host.stats(s.node).prefix_root == oracle_root({}));
    BOOST_CHECK(s.host.stats(s.node).working_root == oracle_root(keys_of(batches[0])));
    for (std::size_t e = 0; e + 1 < batches.size(); ++e) {
        const auto prefix = oracle_root(overlay);
        const auto frozen = freeze_epoch(s, d, ids_of(s.host, s.node, batches[e]), batches[e + 1]);
        const auto batch = keys_of(batches[e]);
        overlay.insert(batch.begin(), batch.end());
        const auto expected = oracle_root(overlay);
        BOOST_CHECK_EQUAL(frozen.epoch, e + 1);
        check_batch_equals(frozen, batch);
        BOOST_CHECK(frozen.prefix_root == prefix);
        BOOST_CHECK(frozen.overlay_root == expected);
        BOOST_REQUIRE(frozen.overlay_view != nullptr);
        BOOST_CHECK(frozen.overlay_view->root() == expected);
        BOOST_CHECK_EQUAL(frozen.overlay_view->size(), overlay.size());
        const auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.epoch, e + 2);
        BOOST_CHECK(after.prefix_root == expected);
        auto working = overlay;
        const auto next = keys_of(batches[e + 1]);
        working.insert(next.begin(), next.end());
        BOOST_CHECK(after.working_root == oracle_root(working));
        BOOST_REQUIRE_EQUAL(after.batches.size(), e + 1);
        BOOST_CHECK(after.batches[e].overlay_root == expected);
        BOOST_CHECK(after.batches[e].prefix_root == prefix);
        BOOST_CHECK_EQUAL(after.batches[e].size, batches[e].size());
        // The polls of the next round carry this prefix and root.
        d.await();
        const auto polls = d.polls();
        BOOST_CHECK(polls[0].poll.header.prefix == expected);
        BOOST_CHECK(polls[0].poll.root == oracle_root(working));
        BOOST_CHECK_EQUAL(polls[0].poll.header.epoch, e + 2);
        // Prefix members stay out of what is advertised.
        BOOST_CHECK(polls[0].a_cap == ids_of(s.host, s.node, batches[e + 1]));
        d.end_round();
    }
}

// Mutation: selecting by the epoch hint fails epoch 99; raw set O_e instead of E_e fails the proof, the
// lists and the basis check; a fetch of `wanted` or any retained state fails the read-only comparison.
BOOST_AUTO_TEST_CASE(T20_historical_polls_answer_batches_read_only) {
    const auto a = make_body(20003), b = make_body(200031), n = make_body(200032), z = make_body(200033), u = make_body(200034);
    Scripted s(20003, K37, 512, {a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idn = s.host.id_of(s.node, n), idz = s.host.id_of(s.node, z),
               idu = s.host.id_of(s.node, u);
    freeze_epoch(s, d, {ida, idb}, {n});
    freeze_epoch(s, d, {idn}, {z});
    // Epoch 3 is working, with z active and a round open that holds evidence.
    d.await();
    d.answer_match({idz}, threshold(K37));
    const auto o0 = oracle_root({}), o1 = oracle_root(keys_of({a, b})), o2 = oracle_root(keys_of({a, b, n}));
    const auto start = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(start.epoch, 3U);
    BOOST_REQUIRE(start.round.open);
    const auto fetches = s.host.ledger(s.node).fetches.size();
    std::size_t peer = 0;
    const auto check_untouched = [&] {
        check_read_only(start, s.host.stats(s.node));
        BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches);
        BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    };
    for (const std::uint64_t hint : {std::uint64_t{1}, std::uint64_t{3}, std::uint64_t{99}}) {
        // E_1 on an equal root: the proof is over E_1 alone.
        const auto first = poll_for(start, o0, hint, o1, {ida, idb});
        check_match(ask(s, s.peers[peer++], first), first, {ida, idb});
        // E_2: candidates exclude the frozen prefix, so this proof is over n alone.
        const auto second = poll_for(start, o1, hint, o2, {idn});
        check_match(ask(s, s.peers[peer++], second), second, {idn});
        check_untouched();
        // A differing root peels against raw E_1. `wanted` is evidence and never a fetch, even
        // for u, which the active state would have fetched; n is in O_2 yet outside E_1.
        auto other = poll_for(start, o0, hint, other_root(o1), {ida, idu, idn}, 32);
        const auto reply = ask(s, s.peers[peer++], other);
        const auto *diff = std::get_if<oracle_wire::Diff>(&reply);
        BOOST_REQUIRE(diff != nullptr);
        BOOST_CHECK(diff->header == other.header);
        BOOST_CHECK(diff->root_vote == o1);
        BOOST_CHECK_EQUAL(diff->set_size, 2U);
        BOOST_CHECK(diff->missing == std::vector<std::uint64_t>{idb});
        BOOST_CHECK(diff->wanted == listed({idn, idu}));
        BOOST_CHECK_EQUAL(diff->exclusion_count, 0U);
        BOOST_CHECK(diff->payload.empty());
        BOOST_CHECK_EQUAL(diff->basis_check, o::basis_check(other.nonce, listed({ida, idb})));
        check_untouched();
    }
    // The active prefix still answers from the active state, with its own candidates.
    const auto active = poll_for(start, o2, 3, oracle_root(keys_of({a, b, n, z})), {idz});
    check_match(ask(s, s.peers[peer++], active), active, {idz});
    // A prefix with no retained record: the hint picks the reason, and nothing else happens.
    const auto unknown = other_root(o1);
    const auto ahead = ask(s, s.peers[peer++], poll_for(start, unknown, 4, o1, {ida}));
    BOOST_REQUIRE(std::holds_alternative<oracle_wire::Abstain>(ahead));
    BOOST_CHECK_EQUAL(std::get<oracle_wire::Abstain>(ahead).reason, oracle_wire::BEHIND_EPOCH);
    const auto aside = ask(s, s.peers[peer++], poll_for(start, unknown, 2, o1, {ida}));
    BOOST_REQUIRE(std::holds_alternative<oracle_wire::Abstain>(aside));
    BOOST_CHECK_EQUAL(std::get<oracle_wire::Abstain>(aside).reason, oracle_wire::PREFIX_MISMATCH);
    check_untouched();
}

// Mutation: retaining O_e per epoch makes a membership resource grow with the square of the epoch and
// fails the doubling comparison, for records and for payload bytes.
BOOST_AUTO_TEST_CASE(T20_memory_excludes_per_epoch_copies) {
    constexpr std::size_t PER_EPOCH = 4, EPOCHS = 64;
    const auto batch_of = [](std::size_t epoch) {
        std::vector<TxHandle> out;
        for (std::size_t i = 0; i < PER_EPOCH; ++i) out.push_back(make_body(200400 + 10 * epoch + i));
        return out;
    };
    Scripted s(20004, K37, 4096, batch_of(1), no_min_time, long_first_round());
    Driver d(s.host, s.node);
    struct Snapshot {
        std::map<std::string, std::pair<std::uint64_t, std::uint64_t>> resources;
        std::uint64_t total{};
    };
    std::map<std::size_t, Snapshot> at;
    for (std::size_t epoch = 1; epoch <= EPOCHS; ++epoch) {
        freeze_epoch(s, d, ids_of(s.host, s.node, batch_of(epoch)), batch_of(epoch + 1));
        const auto view = s.host.stats(s.node);
        BOOST_REQUIRE_EQUAL(view.batches.size(), epoch);
        BOOST_CHECK_EQUAL(view.batches.back().size, PER_EPOCH);
        if (epoch == 16 || epoch == 32 || epoch == 64) {
            auto &snapshot = at[epoch];
            snapshot.total = view.total_requested_bytes;
            for (const auto &allocation : view.allocations) {
                snapshot.resources[std::string(allocation.resource)] = {allocation.live_records, allocation.variable_bytes};
                BOOST_CHECK_LE(allocation.live_records, allocation.maximum_records);
            }
        }
    }
    // Twice the epochs costs about twice the growth, where a cumulative copy costs four times.
    const auto compare = [](std::uint64_t low, std::uint64_t mid, std::uint64_t high, std::uint64_t slack) {
        BOOST_REQUIRE_GE(mid, low);
        BOOST_REQUIRE_GE(high, mid);
        BOOST_CHECK_LE(high - mid, 3 * (mid - low) + slack);
    };
    compare(at[16].total, at[32].total, at[64].total, 4096);
    for (const auto &[name, value] : at[16].resources) {
        BOOST_TEST_CONTEXT("resource " << name) {
            BOOST_REQUIRE(at[32].resources.contains(name));
            BOOST_REQUIRE(at[64].resources.contains(name));
            compare(value.first, at[32].resources[name].first, at[64].resources[name].first, 8);
            compare(value.second, at[32].resources[name].second, at[64].resources[name].second, 4096);
        }
    }
    // Every body is tracked once: the 64 batches, and the next one active.
    const auto view = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(view.bodies.size(), EPOCHS * PER_EPOCH + PER_EPOCH);
}

// Mutation: a Frozen naming the wrong generation, a skipped or repeated epoch, a prefix not equal to the
// last overlay root, carrying item state over a rollover, or surviving a tip fails its check here.
BOOST_AUTO_TEST_CASE(T20_frozen_chain_checks) {
    const auto c = make_body(20005), out = make_body(200051), n = make_body(200052), m = make_body(200053);
    Scripted s(20005, K37, 512, {c, out}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ido = s.host.id_of(s.node, out), idn = s.host.id_of(s.node, n), idm = s.host.id_of(s.node, m);
    const auto generation = s.host.stats(s.node).tip_generation;
    const auto tip = s.host.stats(s.node).tip_context;
    // Every peer excludes `out`, so it leaves W, and the batch is W alone.
    d.await();
    PeerClaim claim;
    claim.raw = {idc, ido};
    claim.candidates = {idc};
    claim.root = {};
    d.answer_diff(claim);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_length, 0U);
    for (unsigned round = 0; round < 8 && frozen_count(s.host, s.node) == 0; ++round) {
        d.await();
        if (round == 0) s.host.admit(s.node, n);
        d.answer_match({idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    const auto first = s.host.ledger(s.node).frozen.back();
    BOOST_CHECK_EQUAL(first.epoch, 1U);
    BOOST_CHECK(first.tip == tip);
    BOOST_CHECK_EQUAL(first.tip_generation, generation);
    BOOST_CHECK(first.prefix_root == oracle_root({}));
    check_batch_equals(first, {key_of(c)});
    BOOST_REQUIRE_EQUAL(first.batch.size(), 1U);
    BOOST_REQUIRE(first.batch[0].tx != nullptr);
    BOOST_CHECK(first.batch[0].tx->txid() == key_of(c).txid);
    BOOST_CHECK(first.batch[0].tx->tx_hash() == key_of(c).tx_hash);
    BOOST_CHECK_EQUAL(first.batch[0].incarnation, *s.host.incarnation_of(s.node, key_of(c)));
    // `out` went back to U, and the rollover's cut started it over: no evidence carries across.
    {
        const auto view = s.host.stats(s.node);
        const auto *body = find_body(view, key_of(out));
        BOOST_REQUIRE(body != nullptr);
        BOOST_CHECK(body->body_class == BodyClass::active);
        BOOST_CHECK(body->effective_in);
        const auto *item = find_item(view, ido);
        BOOST_REQUIRE(item != nullptr);
        BOOST_CHECK_EQUAL(item->count_in, 0U);
        BOOST_CHECK_EQUAL(item->count_out, 0U);
        BOOST_CHECK_EQUAL(item->run_length, 0U);
        BOOST_CHECK(item->finality == Finality::none);
        BOOST_CHECK(item->preference == Preference::in);
        BOOST_CHECK_EQUAL(view.root_run_length, 0U);
    }
    const auto second = freeze_epoch(s, d, {ido, idn}, {m});
    BOOST_CHECK_EQUAL(second.epoch, 2U);
    BOOST_CHECK(second.tip == tip);
    BOOST_CHECK_EQUAL(second.tip_generation, generation);
    BOOST_CHECK(second.prefix_root == first.overlay_root);
    check_batch_equals(second, keys_of({out, n}));
    const auto third = freeze_epoch(s, d, {idm});
    BOOST_CHECK_EQUAL(third.epoch, 3U);
    BOOST_CHECK(third.prefix_root == second.overlay_root);
    // Each batch emits once: empty W polls on and freezes nothing.
    BOOST_CHECK(s.host.stats(s.node).idle);
    for (unsigned round = 0; round < 5; ++round) {
        d.await();
        d.answer_match({});
    }
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 3U);
    // A tip reset releases history and starts a new chain from the empty prefix.
    s.host.change_tip(s.node, tip_with({m}, 1));
    auto reset = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(reset.epoch, 1U);
    BOOST_CHECK(reset.batches.empty());
    BOOST_CHECK(reset.prefix_root == oracle_root({}));
    BOOST_CHECK_GT(reset.tip_generation, generation);
    BOOST_CHECK(find_body(reset, key_of(c)) == nullptr);
    const auto idm_after = s.host.id_of(s.node, m);
    // The old history no longer answers under the new tip's context.
    const auto historical = poll_for(reset, first.overlay_root, 2, second.overlay_root, {ido, idn});
    const auto reply = ask(s, s.peers[0], historical);
    BOOST_REQUIRE(std::holds_alternative<oracle_wire::Abstain>(reply));
    BOOST_CHECK_EQUAL(std::get<oracle_wire::Abstain>(reply).reason, oracle_wire::BEHIND_EPOCH);
    const auto restarted = freeze_epoch(s, d, {idm_after});
    BOOST_CHECK_EQUAL(restarted.epoch, 1U);
    BOOST_CHECK_EQUAL(restarted.tip_generation, reset.tip_generation);
    BOOST_CHECK(restarted.prefix_root == oracle_root({}));
    BOOST_CHECK(restarted.overlay_root == oracle_root(keys_of({m})));
}

// v5.27 retirement map, "Historical fallback REPLY, poller side" (§§6.4, 6.6, 6.7): node B froze epoch 1 and moved to
// epoch 2. Poller A is still in epoch 1 under the same tip, so A's poll selects B's retained record: B answers from
// raw IDs(E_1) and root ρ(O_1) with no exclusions, echoing A's header with epoch 1. A decodes that REPLY against its
// captured scope and set over the dense prefix, and votes as §6.6 says: YES on its captured items in Ŝ, NO on the
// others, and the IDs only B holds are fetched from B. Mutation: decoding against B's own epoch or prefix, or reading
// the cells at the probe indices of A's poll, leaves the reply undecoded and casts no vote; treating the absent
// exclusion list as "exclude everything" votes NO on the shared items.
BOOST_AUTO_TEST_CASE(T20_a_historical_fallback_reply_decodes_and_votes_at_the_poller) {
    std::vector<TxHandle> shared, only_b, only_a;
    for (unsigned i = 0; i < 3; ++i) shared.push_back(make_body(20500 + i));
    for (unsigned i = 0; i < 6; ++i) only_b.push_back(make_body(20510 + i));
    for (unsigned i = 0; i < 2; ++i) only_a.push_back(make_body(20520 + i));
    auto b_bodies = shared;
    b_bodies.insert(b_bodies.end(), only_b.begin(), only_b.end());
    auto a_bodies = shared;
    a_bodies.insert(a_bodies.end(), only_a.begin(), only_a.end());
    // B, the responder: epoch 1 freezes all of its bodies, and B moves on to epoch 2.
    Scripted b(20500, K37, 512, b_bodies, no_min_time, long_first_round());
    Driver db(b.host, b.node);
    freeze_epoch(b, db, ids_of(b.host, b.node, b_bodies));
    const auto b_view = b.host.stats(b.node);
    BOOST_REQUIRE_EQUAL(b_view.epoch, 2U);
    // A, the poller, at epoch 1 under the same default tip, so short IDs agree.
    Scripted a(20501, K37, 512, a_bodies, no_min_time, long_first_round());
    Driver da(a.host, a.node);
    BOOST_REQUIRE(a.host.stats(a.node).tip_context == b_view.tip_context);
    BOOST_REQUIRE(ids_of(a.host, a.node, shared) == ids_of(b.host, b.node, shared));
    da.await();
    const auto polls = da.polls();
    const auto &poll = polls.front();
    BOOST_REQUIRE_EQUAL(poll.poll.header.epoch, 1U);
    BOOST_REQUIRE(poll.poll.header.prefix == oracle_root({}));
    const auto captured = poll.a_cap;
    BOOST_REQUIRE(captured == ids_of(a.host, a.node, a_bodies));
    // B serves each of A's polls, from a peer of its own, out of its historical state. One vote is no majority of 32,
    // so every slot gets B's answer to its own poll.
    BOOST_REQUIRE_LE(polls.size(), b.peers.size());
    std::vector<std::vector<std::uint8_t>> answers;
    for (std::size_t i = 0; i < polls.size(); ++i) {
        b.host.inject(b.node, b.peers[i], oracle_wire::encode(polls[i].poll));
        const auto sends = sends_in(b.host.last_actions(b.node));
        const auto sent = std::find_if(sends.begin(), sends.end(), [&](const Send &send) { return send.peer == b.peers[i]; });
        BOOST_REQUIRE(sent != sends.end());
        const auto parsed = oracle_wire::parse(sent->bytes);
        BOOST_REQUIRE(parsed.verdict == oracle_wire::Verdict::ok);
        const auto *reply = std::get_if<oracle_wire::Reply>(&*parsed.message);
        BOOST_REQUIRE_MESSAGE(reply != nullptr, "B must answer with a fallback REPLY: its peel of A's probe can't finish");
        BOOST_CHECK(reply->header == polls[i].poll.header);
        BOOST_CHECK_NE(reply->header.epoch, b_view.epoch);
        BOOST_CHECK(reply->root_vote == oracle_root(keys_of(b_bodies)));
        BOOST_CHECK_EQUAL(reply->set_size, b_bodies.size());
        BOOST_CHECK(reply->exclusions.empty());
        BOOST_REQUIRE(!reply->cells.empty());
        answers.push_back(sent->bytes);
    }
    BOOST_CHECK_EQUAL(b.host.stats(b.node).epoch, b_view.epoch);
    BOOST_CHECK(b.host.stats(b.node).prefix_root == b_view.prefix_root);
    // A receives each as its sampled peer's reply.
    const auto before = a.host.stats(a.node);
    for (std::size_t i = 0; i < polls.size(); ++i) a.host.inject(a.node, polls[i].peer, answers[i]);
    const auto after = a.host.stats(a.node);
    for (const auto &slot : after.round.slots) {
        BOOST_CHECK(slot.state == SlotState::voted);
        BOOST_CHECK(slot.cause == TerminalCause::none);
    }
    for (const auto &body : only_b) {
        const auto id = a.host.id_of(a.node, body);
        BOOST_CHECK_EQUAL(fetches_of(a.host, a.node, id), 1U);
        const auto &fetches = a.host.ledger(a.node).fetches;
        const auto it = std::find_if(fetches.begin(), fetches.end(), [&](const FetchBody &f) { return f.short_id == id; });
        if (it != fetches.end()) BOOST_CHECK_EQUAL(it->peer, poll.peer);
    }
    da.end_round();
    const auto ended = a.host.stats(a.node);
    const auto delta = [&](ShortId id, bool in) {
        const auto *was = find_item(before, id);
        const auto *now = find_item(ended, id);
        BOOST_REQUIRE(was != nullptr && now != nullptr);
        return in ? now->count_in - was->count_in : now->count_out - was->count_out;
    };
    for (const auto id : ids_of(a.host, a.node, shared)) {
        BOOST_CHECK_EQUAL(delta(id, true), 1U);
        BOOST_CHECK_EQUAL(delta(id, false), 0U);
    }
    for (const auto id : ids_of(a.host, a.node, only_a)) {
        BOOST_CHECK_EQUAL(delta(id, true), 0U);
        BOOST_CHECK_EQUAL(delta(id, false), 1U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
