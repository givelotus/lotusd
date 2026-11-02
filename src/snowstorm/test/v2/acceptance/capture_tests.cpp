// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§6.2,6.5,6.7 (T22): the immutable capture, the DIFF decoding basis, retained residuals and
// frame correlation. Votes and residual states come from test/v2/oracle (vote_model and
// capture_model), never from the node.
#include "../../oracle/schedule.h"
#include "../oracle/capture_model.h"
#include "../oracle/vote_model.h"
#include "fixture_v2.h"
#include "peer_script.h"
#include "round_driver.h"

using snowstorm::Byte;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace o = snowstorm_v2_oracle;

namespace {
constexpr std::uint32_t K8 = 8;
ov::ItemState stored_in() {
    ov::ItemState state;
    state.stored_in = true;
    return state;
}
PeerClaim claim_for(const PollRecord &poll, IdSet raw, IdSet candidates) {
    PeerClaim claim;
    claim.raw = std::move(raw);
    claim.candidates = std::move(candidates);
    claim.root = other_root(poll.poll.root);
    return claim;
}
std::vector<std::uint64_t> listed(const IdSet &ids) { return std::vector<std::uint64_t>(ids.begin(), ids.end()); }
IdSet without(IdSet ids, ShortId id) {
    ids.erase(id);
    return ids;
}
IdSet with(IdSet ids, ShortId id) {
    ids.insert(id);
    return ids;
}
IdSet set_of(const std::vector<ShortId> &ids) { return IdSet(ids.begin(), ids.end()); }
/** Keeps a fetch of `id` outstanding at every peer for far longer than one case. */
void hold_fetches(Scripted &s, ShortId id) {
    BodyRule hold;
    hold.status = BodyStatus::not_found;
    hold.binding = BodyBinding::unbound;
    hold.result_delay = 1000000000;
    rule_all(s.host, s.node, s.peers, id, hold);
}
oracle_wire::Message reply_to(Scripted &s, PeerId peer) {
    const auto sends = sends_in(s.host.last_actions(s.node));
    const auto it = std::find_if(sends.begin(), sends.end(), [&](const Send &send) { return send.peer == peer; });
    BOOST_REQUIRE(it != sends.end());
    const auto parsed = oracle_wire::parse(it->bytes);
    BOOST_REQUIRE(parsed.verdict == oracle_wire::Verdict::ok);
    return *parsed.message;
}
/** One prefix-mode poll, as a peer holding `ids` under the node's own context would send. */
oracle_wire::Poll poll_from(const Stats &stats, const IdSet &ids, std::uint64_t cells, std::uint64_t poll_id = 7) {
    oracle_wire::Poll poll;
    poll.header.tip = stats.tip_context;
    poll.header.epoch = stats.epoch;
    poll.header.prefix = stats.prefix_root;
    poll.header.poll_id = poll_id;
    poll.nonce.fill(0x37);
    poll.root.fill(0xd7);
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = cells;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(ids.begin(), ids.end()), 0, cells);
    return poll;
}
o::capture::PeelOutcome peel_model(const o::capture::ResidualModel &model) {
    std::vector<std::uint64_t> indices(model.residual().size());
    for (std::size_t i = 0; i < indices.size(); ++i) indices[i] = i;
    return o::capture::peel(model.residual(), indices, model.ref());
}
/** The oracle agrees that the residual finds nothing yet. */
void require_stalled(const o::capture::PeelOutcome &outcome) {
    BOOST_REQUIRE(!outcome.complete.has_value());
    BOOST_REQUIRE(!outcome.contradiction);
    BOOST_REQUIRE(outcome.partial.positive.empty());
    BOOST_REQUIRE(outcome.partial.negative.empty());
}
void require_decodes(const o::capture::PeelOutcome &outcome, const IdSet &positive) {
    BOOST_REQUIRE(outcome.complete.has_value());
    BOOST_REQUIRE(outcome.complete->positive == std::set<std::uint64_t>(positive.begin(), positive.end()));
    BOOST_REQUIRE(outcome.complete->negative.empty());
}
void check_reference(const Stats &stats, const o::capture::ResidualModel &model) {
    const auto ids = set_of(stats.reference);
    BOOST_CHECK(std::set<std::uint64_t>(ids.begin(), ids.end()) == model.ref());
}
std::vector<PeerId> fetch_peers(const Host &host, NodeId node, ShortId id) {
    std::vector<PeerId> out;
    for (const auto &fetch : host.ledger(node).fetches) {
        if (fetch.short_id == id) out.push_back(fetch.peer);
    }
    return out;
}
/** One round's YES and NO counts per captured item, from the oracle's votes of each slot. */
struct Tally {
    std::map<std::uint64_t, std::uint32_t> yes, no;
    void add(const ov::Votes &votes) {
        for (const auto &[id, vote] : votes) {
            if (vote == ov::Vote::yes) ++yes[id];
            if (vote == ov::Vote::no) ++no[id];
        }
    }
};
void add_diff_votes(Tally &tally, const PollRecord &poll, const PeerClaim &claim) {
    std::vector<std::uint64_t> missing, wanted, exclusions;
    std::set_difference(claim.raw.begin(), claim.raw.end(), poll.a_cap.begin(), poll.a_cap.end(), std::back_inserter(missing));
    std::set_difference(poll.a_cap.begin(), poll.a_cap.end(), claim.raw.begin(), claim.raw.end(), std::back_inserter(wanted));
    std::set_difference(claim.raw.begin(), claim.raw.end(), claim.candidates.begin(), claim.candidates.end(), std::back_inserter(exclusions));
    const ov::Captured captured{std::set<std::uint64_t>(poll.a_cap.begin(), poll.a_cap.end()),
                                std::set<std::uint64_t>(poll.candidates.begin(), poll.candidates.end()),
                                std::set<std::uint64_t>(poll.pending.begin(), poll.pending.end())};
    tally.add(ov::votes_for_diff(captured, wanted, missing, exclusions));
}
void check_after_round(const Stats &stats, ShortId id, const Tally &tally) {
    auto model = stored_in();
    const auto count = [&](const std::map<std::uint64_t, std::uint32_t> &map) {
        const auto found = map.find(id);
        return found == map.end() ? 0U : found->second;
    };
    model.round(K8, count(tally.yes), count(tally.no), item_law(K8));
    check_item(stats, id, model);
}
std::uint64_t arrival_counters(const Stats &stats) { return stats.counters.duplicate_replies + stats.counters.stale_replies; }
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: checking `wanted` against the live A, or dropping the capture when a body leaves, turns
// the slots terminal as diff_mismatch; voting a removed item or a body admitted after capture fails
// the zero counters.
BOOST_AUTO_TEST_CASE(T22_capture_survives_live_set_change) {
    const auto c = make_body(22001), gone = make_body(220011), later = make_body(220012), x = make_body(220013);
    Scripted s(22001, K8, 512, {c, gone}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idg = s.host.id_of(s.node, gone), idl = s.host.id_of(s.node, later),
               idx = s.host.id_of(s.node, x);
    hold_fetches(s, idx);
    const auto opened = d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K8);
    BOOST_REQUIRE(polls[0].a_cap == (IdSet{idc, idg}));
    // The live set changes twice while the round is open.
    s.host.remove(s.node, key_of(gone));
    s.host.admit(s.node, later);
    const auto changed = s.host.stats(s.node);
    BOOST_CHECK(!holds(changed.advertised_ids, idg));
    BOOST_CHECK(find_body(changed, key_of(later))->body_class == BodyClass::open);
    BOOST_CHECK(changed.round.open);
    BOOST_CHECK(changed.round.captured_root == opened.round.captured_root);
    BOOST_CHECK_EQUAL(changed.round.captured_records, opened.round.captured_records);
    // `gone` is still in A_cap, so a peer without it names it in `wanted`, and with the disclosed x
    // the size check still comes out against the capture: 2 + 1 - 1.
    const IdSet raw{idc, idx};
    for (std::size_t i = 0; i < 6; ++i) d.send(polls[i], diff_reply(polls[i], claim_for(polls[i], raw, raw)));
    const auto after = s.host.stats(s.node);
    for (std::size_t i = 0; i < 6; ++i) {
        const auto *slot = slot_of(after, polls[i].peer);
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->state == SlotState::voted);
        BOOST_CHECK(slot->cause == TerminalCause::none);
    }
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idx), 1U);
    d.end_round();
    const auto ended = s.host.stats(s.node);
    auto model = stored_in();
    model.round(K8, 6, 0, item_law(K8));
    check_item(ended, idc, model);
    // A removed lifetime gets nothing, and a body first appearing after capture has no item.
    if (const auto *item = find_item(ended, idg)) {
        BOOST_CHECK_EQUAL(item->count_in, 0U);
        BOOST_CHECK_EQUAL(item->count_out, 0U);
        BOOST_CHECK_EQUAL(item->run_length, 0U);
    }
    BOOST_CHECK(find_item(ended, idl) == nullptr);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: ranking exclusions against the live A shifts every position once the lowest ID leaves,
// which votes NO on the wrong item; a basis built from A_cap alone, ignoring wanted and missing,
// shifts the second group's positions and fails the same counts.
BOOST_AUTO_TEST_CASE(T22_basis_immutable) {
    std::vector<TxHandle> bodies;
    for (std::uint64_t i = 0; i < 6; ++i) bodies.push_back(make_body(22002 + 100 * i));
    Scripted s(22002, K8, 512, bodies, {}, long_first_round());
    Driver d(s.host, s.node);
    std::map<ShortId, TxHandle> by_id;
    for (const auto &body : bodies) by_id.emplace(s.host.id_of(s.node, body), body);
    std::vector<ShortId> order;
    for (const auto &[id, body] : by_id) order.push_back(id);
    const auto lowest = order[0], w = order[1], z = order[5];
    const auto late = make_body(220021), extra = make_body(220022);
    const auto idm = s.host.id_of(s.node, extra);
    hold_fetches(s, idm);
    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K8);
    const IdSet a_cap(order.begin(), order.end());
    BOOST_REQUIRE(polls[0].a_cap == a_cap);
    // The body at the first position leaves A, and the DIFFs below change Ref.
    s.host.remove(s.node, key_of(by_id.at(lowest)));
    s.host.admit(s.node, late);
    Tally tally;
    const std::array<std::uint8_t, 3> encodings{oracle_wire::RAW, oracle_wire::BITMAP, oracle_wire::RANK};
    for (std::size_t i = 0; i < 6; ++i) {
        // Half use the plain basis, and half one reshaped by this message's own lists.
        const bool reshaped = i >= 3;
        const IdSet raw = reshaped ? with(without(a_cap, w), idm) : a_cap;
        const auto claim = claim_for(polls[i], raw, without(raw, z));
        DiffOptions options;
        options.encoding = encodings[i % 3];
        d.send(polls[i], diff_reply(polls[i], claim, options));
        add_diff_votes(tally, polls[i], claim);
    }
    const auto answered = s.host.stats(s.node);
    for (std::size_t i = 0; i < 6; ++i) BOOST_CHECK(slot_of(answered, polls[i].peer)->state == SlotState::voted);
    d.end_round();
    const auto ended = s.host.stats(s.node);
    // Hand count of what the oracle's votes must come to.
    BOOST_REQUIRE_EQUAL(tally.yes[w], 3U);
    BOOST_REQUIRE_EQUAL(tally.no[w], 3U);
    BOOST_REQUIRE_EQUAL(tally.yes[z], 0U);
    BOOST_REQUIRE_EQUAL(tally.no[z], 6U);
    BOOST_REQUIRE_EQUAL(tally.yes[order[2]], 6U);
    for (const auto id : order) {
        if (id != lowest) check_after_round(ended, id, tally);
    }
    if (const auto *item = find_item(ended, lowest)) {
        BOOST_CHECK_EQUAL(item->count_in, 0U);
        BOOST_CHECK_EQUAL(item->count_out, 0U);
    }
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

/** A REPLY frame over `raw`, with `exclusions` and `cells` cells. */
Bytes reply_over(const oracle_wire::Poll &poll, const std::set<std::uint64_t> &raw, std::vector<std::uint64_t> exclusions, std::uint64_t cells) {
    oracle_wire::Reply reply;
    reply.header = poll.header;
    reply.root_vote = other_root(poll.root);
    reply.set_size = raw.size();
    reply.exclusions = std::move(exclusions);
    reply.cells = snowstorm_oracle::encode(raw, 0, cells);
    return oracle_wire::encode(reply);
}

// §6.6: fully decoded, `X_j ⊄ Ŝ_j` makes the slot terminal with no penalty. Mutation: an exclusion naming a non-member
// passes, and the peer's reply votes.
BOOST_AUTO_TEST_CASE(T22_a_decoded_reply_excluding_a_non_member_is_terminal) {
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 4; ++i) bodies.push_back(make_body(22700 + i));
    Scripted s(22700, MIN_PEERS, 256, bodies, [](Config &config) { config.sample_size = MIN_PEERS; });
    Driver d(s.host, s.node);
    d.await(120000000, 0);
    std::set<std::uint64_t> raw;
    for (const auto &body : bodies) raw.insert(s.host.id_of(s.node, body));
    const auto polls = d.polls();
    const auto before = s.host.stats(s.node).counters.reconstruction_mismatches;
    d.send(polls.front(), reply_over(polls.front().poll, raw, {0x1234567ULL}, 32));
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.reconstruction_mismatches, before + 1);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// §6.6: partially decoded, "NO ... on captured items in X_j". Mutation: such an item abstains, so a round of these
// replies has y+n below a and moves nothing.
BOOST_AUTO_TEST_CASE(T22_a_partially_decoded_reply_votes_no_on_an_exclusion) {
    bool found = false;
    // Enough cells for a partial peel of a difference of 40, at the one size where each reply gets there.
    for (std::uint64_t cells = 6; cells < 90 && !found; ++cells) {
        const auto c = make_body(22800), other = make_body(22801);
        Scripted s(22800, MIN_PEERS, 2048, {c, other}, [](Config &config) { config.sample_size = MIN_PEERS; });
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ido = s.host.id_of(s.node, other);
        d.await(120000000, 0);
        const auto before = find_item(s.host.stats(s.node), idc)->count_out;
        const auto polls = d.polls();
        unsigned partial = 0;
        for (std::size_t i = 0; i < polls.size(); ++i) {
            std::set<std::uint64_t> raw{idc, ido};
            for (std::uint64_t j = 1; j <= 40; ++j) raw.insert(0x77000000ULL + (i + 1) * 100000 + j * 977);
            d.send(polls[i], reply_over(polls[i].poll, raw, {idc}, cells));
            const auto now = s.host.stats(s.node);
            if (now.round.open && !now.last_call.decodes.empty() && now.last_call.decodes.size() < 40) ++partial;
        }
        if (partial < threshold(MIN_PEERS)) continue;
        found = true;
        BOOST_CHECK_EQUAL(find_item(s.host.stats(s.node), idc)->count_out, before + 1);
    }
    BOOST_CHECK(found);
}

// Mutation: comparing set sizes or the count of cell 0 to skip the peel, as a "no difference" shortcut,
// sends a minimal reply and fails both responder arms; rejecting a DIFF whose size equals |A_cap| fails
// the poller arm.
BOOST_AUTO_TEST_CASE(T22_equal_sizes_with_nonzero_difference_decode_and_get_no_minimal_reply) {
    { // Responder, one ID different on each side.
        const auto a = make_body(22003), b = make_body(220031), c = make_body(220032), other = make_body(220033);
        Scripted s(22003, K8, 512, {a, b, c}, {}, long_first_round());
        const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c),
                   idd = s.host.id_of(s.node, other);
        hold_fetches(s, idd);
        const auto poll = poll_from(s.host.stats(s.node), {ida, idc, idd}, 8);
        const auto peer = s.peers[0];
        s.host.inject(s.node, peer, oracle_wire::encode(poll));
        const auto message = reply_to(s, peer);
        const auto *diff = std::get_if<oracle_wire::Diff>(&message);
        BOOST_REQUIRE(diff != nullptr);
        BOOST_CHECK(diff->header == poll.header);
        BOOST_CHECK(diff->missing == std::vector<std::uint64_t>{idb});
        BOOST_CHECK(diff->wanted == std::vector<std::uint64_t>{idd});
        BOOST_CHECK_EQUAL(diff->set_size, 3U);
        BOOST_CHECK_EQUAL(diff->exclusion_count, 0U);
        BOOST_CHECK_EQUAL(diff->basis_check, o::basis_check(poll.nonce, listed({ida, idb, idc})));
        BOOST_CHECK(diff->root_vote == oracle_root({key_of(a), key_of(b), key_of(c)}));
        // The poller's only body is a positive, so §7.1 fetches it from the poller.
        const auto peers = fetch_peers(s.host, s.node, idd);
        BOOST_REQUIRE_EQUAL(peers.size(), 1U);
        BOOST_CHECK_EQUAL(peers[0], peer);
    }
    { // Responder, three IDs different on each side, so cell 0's count is still equal.
        std::vector<TxHandle> mine, theirs;
        for (std::uint64_t i = 0; i < 8; ++i) mine.push_back(make_body(220034 + i));
        for (std::uint64_t i = 0; i < 3; ++i) theirs.push_back(make_body(220050 + i));
        Scripted s(220034, K8, 512, mine, {}, long_first_round());
        IdSet own, poller;
        for (const auto &body : mine) own.insert(s.host.id_of(s.node, body));
        std::vector<ShortId> own_order(own.begin(), own.end());
        poller = own;
        IdSet only_mine{own_order[0], own_order[3], own_order[6]}, only_theirs;
        for (const auto id : only_mine) poller.erase(id);
        for (const auto &body : theirs) {
            const auto id = s.host.id_of(s.node, body);
            only_theirs.insert(id);
            poller.insert(id);
            hold_fetches(s, id);
        }
        BOOST_REQUIRE_EQUAL(poller.size(), own.size());
        const auto poll = poll_from(s.host.stats(s.node), poller, 64);
        // A difference of six decodes with this many cells, as the independent peeler confirms.
        std::vector<std::uint64_t> indices(64);
        for (std::size_t i = 0; i < 64; ++i) indices[i] = i;
        std::vector<oracle_wire::Cell> residual;
        const auto encoded = snowstorm_oracle::encode(std::set<std::uint64_t>(own.begin(), own.end()), 0, 64);
        for (std::size_t i = 0; i < 64; ++i) residual.push_back(snowstorm_oracle::subtract(poll.cells[i], encoded[i]));
        const auto peeled = o::capture::peel(residual, indices, std::set<std::uint64_t>(own.begin(), own.end()));
        BOOST_REQUIRE(peeled.complete.has_value());
        s.host.inject(s.node, s.peers[1], oracle_wire::encode(poll));
        const auto message = reply_to(s, s.peers[1]);
        const auto *diff = std::get_if<oracle_wire::Diff>(&message);
        BOOST_REQUIRE(diff != nullptr);
        BOOST_CHECK(diff->missing == listed(only_mine));
        BOOST_CHECK(diff->wanted == listed(only_theirs));
        BOOST_CHECK_EQUAL(diff->set_size, own.size());
    }
    { // Poller: a DIFF with |raw| = |A_cap| and nonzero difference is a full vote.
        const auto a = make_body(220060), b = make_body(220061), c = make_body(220062), other = make_body(220063);
        Scripted s(220060, K8, 512, {a, b, c}, {}, long_first_round());
        Driver d(s.host, s.node);
        const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c),
                   idd = s.host.id_of(s.node, other);
        hold_fetches(s, idd);
        d.await();
        const auto polls = d.polls();
        BOOST_REQUIRE_EQUAL(polls.size(), K8);
        const IdSet raw{ida, idc, idd};
        for (const auto &poll : polls) {
            const auto bytes = diff_reply(poll, claim_for(poll, raw, raw));
            BOOST_REQUIRE_EQUAL(poll.a_cap.size(), raw.size());
            d.send(poll, bytes);
        }
        const auto after = s.host.stats(s.node);
        auto yes = stored_in(), no = stored_in();
        yes.round(K8, K8, 0, item_law(K8));
        no.round(K8, 0, K8, item_law(K8));
        check_item(after, ida, yes);
        check_item(after, idc, yes);
        check_item(after, idb, no);
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idd), 1U);
        BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    }
}

// Mutation: skipping basis_check applies a positional exclusion to the wrong ID, which the alias
// slots turn into extra votes and fail run_score; punishing the mismatch fails the report count.
BOOST_AUTO_TEST_CASE(T22_basis_check_alias) {
    const auto a = make_body(22004), b = make_body(220041), c = make_body(220042), g = make_body(220043), f = make_body(220044),
               e = make_body(220045);
    Scripted s(22004, K8, 512, {a, b, c, g}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c), idg = s.host.id_of(s.node, g),
               idf = s.host.id_of(s.node, f), ide = s.host.id_of(s.node, e);
    hold_fetches(s, idf);
    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K8);
    // Lists that say the raw set is {a,b,c,f}. An aliased peer's real raw set has e in f's place, so
    // its lists pass every size check and only basis_check reveals the difference.
    const IdSet implied{ida, idb, idc, idf}, truly{ida, idb, idc, ide};
    Tally tally;
    for (std::size_t i = 0; i < 6; ++i) {
        const auto claim = claim_for(polls[i], implied, without(implied, idc));
        DiffOptions options;
        options.encoding = oracle_wire::RANK;
        d.send(polls[i], diff_reply(polls[i], claim, options));
        add_diff_votes(tally, polls[i], claim);
    }
    const std::array<std::uint8_t, 2> positional{oracle_wire::BITMAP, oracle_wire::RANK};
    for (std::size_t i = 0; i < 2; ++i) {
        const auto &poll = polls[6 + i];
        DiffOptions options;
        options.encoding = positional[i];
        options.basis_check = o::basis_check(poll.poll.nonce, listed(truly));
        BOOST_REQUIRE_NE(*options.basis_check, o::basis_check(poll.poll.nonce, listed(implied)));
        d.send(poll, diff_reply(poll, claim_for(poll, implied, without(implied, ida)), options));
        // The round is still open to read the slot, until the last one resolves.
        if (i == 0) {
            const auto slot_stats = s.host.stats(s.node);
            const auto *slot = slot_of(slot_stats, poll.peer);
            BOOST_REQUIRE(slot != nullptr);
            BOOST_CHECK(slot->state == SlotState::terminal);
            BOOST_CHECK(slot->cause == TerminalCause::basis_check_mismatch);
        }
    }
    const auto after = s.host.stats(s.node);
    for (const auto id : {ida, idb, idc, idg}) check_after_round(after, id, tally);
    BOOST_REQUIRE_EQUAL(tally.yes[ida], 6U);
    BOOST_REQUIRE_EQUAL(tally.no[idc], 6U);
    BOOST_REQUIRE_EQUAL(tally.no[idg], 6U);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: each net Ref change must touch the retained residual exactly once. The oracle shows, below,
// that a node missing the removal decodes too early, a node missing the re-admission never decodes, and
// a node updating again on a Pending-to-A move also never decodes. Each fails a fetch count here.
BOOST_AUTO_TEST_CASE(T22_residual_invariant_under_ref_changes) {
    const auto c = make_body(22005), x1 = make_body(220051), x2 = make_body(220052), x3 = make_body(220053), x4 = make_body(220054),
               x5 = make_body(220055);
    Scripted s(22005, K8, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), id1 = s.host.id_of(s.node, x1), id2 = s.host.id_of(s.node, x2), id3 = s.host.id_of(s.node, x3),
               id4 = s.host.id_of(s.node, x4), id5 = s.host.id_of(s.node, x5);
    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K8);
    const auto p0 = polls[0].peer, p1 = polls[1].peer, p2 = polls[2].peer;
    // x1: the first donor has lost it and an alternate holds it. x2 is admitted while Pending.
    BodyRule not_found;
    not_found.status = BodyStatus::not_found;
    not_found.binding = BodyBinding::unbound;
    not_found.result_delay = 1000;
    s.host.body_rule(s.node, p1, id1, not_found);
    BodyRule alternate;
    alternate.body = x1;
    alternate.result_delay = 1000000;
    s.host.body_rule(s.node, p2, id1, alternate);
    BodyRule soon;
    soon.body = x2;
    soon.result_delay = 2000;
    rule_all(s.host, s.node, s.peers, id2, soon);
    hold_fetches(s, id3);
    hold_fetches(s, id4);
    hold_fetches(s, id5);
    // One cell decodes at most two unknowns (§4.1), so five stay stuck.
    const IdSet raw{idc, id1, id2, id3, id4, id5};
    const std::uint64_t cells = 1;
    const auto stuck = claim_for(polls[0], raw, raw);
    const auto wire_cells = snowstorm_oracle::encode(std::set<std::uint64_t>(raw.begin(), raw.end()), 0, cells);
    o::capture::ResidualModel model(wire_cells, {idc});
    require_stalled(peel_model(model));
    d.send(polls[0], fallback_reply(polls[0].poll, stuck, cells));
    {
        const auto view = s.host.stats(s.node);
        BOOST_CHECK(slot_of(view, p0)->state == SlotState::voted);
        BOOST_CHECK_EQUAL(view.round.retained_reply_cells, cells);
        check_reference(view, model);
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id4), 0U);
    }
    // +x1: first donor p1, alternate p2.
    const IdSet with_x1{idc, id1};
    d.send(polls[1], diff_reply(polls[1], claim_for(polls[1], with_x1, with_x1)));
    d.send(polls[2], diff_reply(polls[2], claim_for(polls[2], with_x1, with_x1)));
    model.reference_add(id1);
    require_stalled(peel_model(model));
    check_reference(s.host.stats(s.node), model);
    BOOST_REQUIRE(model.invariant_holds());
    BOOST_CHECK(fetch_peers(s.host, s.node, id1) == std::vector<PeerId>{p1});
    // -x1: p1's not_found puts it in probation, out of Ref, and the alternate is retried.
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return holds(h.stats(s.node).probation, id1); }, s.host.now() + 100000));
    model.reference_remove(id1);
    BOOST_REQUIRE(model.invariant_holds());
    check_reference(s.host.stats(s.node), model);
    BOOST_CHECK((fetch_peers(s.host, s.node, id1) == std::vector<PeerId>{p1, p2}));
    // +x2 and +x3. The unknowns are now x1, x4 and x5, which one cell cannot decode.
    const IdSet with_more{idc, id2, id3};
    d.send(polls[3], diff_reply(polls[3], claim_for(polls[3], with_more, with_more)));
    model.reference_add(id2);
    model.reference_add(id3);
    BOOST_REQUIRE(model.invariant_holds());
    require_stalled(peel_model(model));
    {
        const auto view = s.host.stats(s.node);
        check_reference(view, model);
        BOOST_CHECK_EQUAL(view.round.retained_reply_cells, cells);
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id4), 0U);
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id5), 0U);
    }
    // Independent mutation proof: a residual that missed the removal has only x4 and x5 left,
    // so it would have decoded at this exact point. Starting from raw - Encode({c,x1,x2,x3}) gives
    // that array, and the correct array differs from it.
    o::capture::ResidualModel missed_removal(wire_cells, {idc, id1, id2, id3});
    BOOST_REQUIRE(missed_removal.invariant_holds());
    require_decodes(peel_model(missed_removal), {id4, id5});
    BOOST_REQUIRE(missed_removal.residual() != model.residual());
    // x2 moves from Pending to A while keeping Ref membership, which needs no update.
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return holds(h.stats(s.node).advertised_ids, id2); }, s.host.now() + 100000));
    {
        const auto view = s.host.stats(s.node);
        check_reference(view, model);
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id4), 0U);
    }
    // +x1 by actual admission from the alternate: it returns to Ref through A, despite its mark.
    o::capture::ResidualModel missed_return = model;
    model.reference_add(id1);
    BOOST_REQUIRE(model.invariant_holds());
    require_decodes(peel_model(model), {id4, id5});
    // A node that skipped this return stays stuck, and one that updated again on x2's move does too.
    require_stalled(peel_model(missed_return));
    auto updated_twice = model.residual();
    for (const auto index : snowstorm_oracle::schedule(id2, cells - 1)) {
        if (index < updated_twice.size()) snowstorm_oracle::add(updated_twice[index], id2, -1);
    }
    std::vector<std::uint64_t> only_cell{0};
    require_stalled(o::capture::peel(updated_twice, only_cell, model.ref()));
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return holds(h.stats(s.node).advertised_ids, id1); }, s.host.now() + 10000000));
    // §6.7: a retry waits for the end of an apply at least rescue_interval after the last one.
    s.host.run_for(Config{}.rescue_interval);
    s.host.timer(s.node);
    const auto last = s.host.stats(s.node);
    BOOST_REQUIRE(last.round.open);
    BOOST_CHECK(holds(last.probation, id1));
    // The decode's positives became Pending, so they joined Ref as well.
    model.reference_add(id4);
    model.reference_add(id5);
    check_reference(last, model);
    // A full decode releases the reply and starts fetches from its replier.
    BOOST_CHECK_EQUAL(last.round.retained_reply_cells, 0U);
    BOOST_CHECK(fetch_peers(s.host, s.node, id4) == std::vector<PeerId>{p0});
    BOOST_CHECK(fetch_peers(s.host, s.node, id5) == std::vector<PeerId>{p0});
}

// Mutation: remembering the first attempt's "-x" as a decoded negative, or never re-adding x when it
// returns, gives a reference that the retained cells do not match, and y and w stay undecoded or
// decode wrongly when x finally leaves.
BOOST_AUTO_TEST_CASE(T22_minus_then_plus_across_attempts) {
    const auto c = make_body(22006), x = make_body(220061), y = make_body(220062), z = make_body(220063), w = make_body(220064);
    Scripted s(22006, K8, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x), idy = s.host.id_of(s.node, y), idz = s.host.id_of(s.node, z),
               idw = s.host.id_of(s.node, w);
    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K8);
    const auto p0 = polls[0].peer, p1 = polls[1].peer, p2 = polls[2].peer;
    BodyRule lost;
    lost.status = BodyStatus::not_found;
    lost.binding = BodyBinding::unbound;
    lost.result_delay = 1000;
    s.host.body_rule(s.node, p1, idx, lost);
    BodyRule alternate;
    alternate.body = x;
    alternate.result_delay = 2000;
    s.host.body_rule(s.node, p2, idx, alternate);
    hold_fetches(s, idy);
    hold_fetches(s, idz);
    hold_fetches(s, idw);
    // Ref gains x first, so the retained reply from a peer without x holds -x among its unknowns.
    const IdSet with_x{idc, idx};
    d.send(polls[1], diff_reply(polls[1], claim_for(polls[1], with_x, with_x)));
    d.send(polls[2], diff_reply(polls[2], claim_for(polls[2], with_x, with_x)));
    const IdSet raw{idc, idy, idz, idw};
    const auto wire_cells = snowstorm_oracle::encode(std::set<std::uint64_t>(raw.begin(), raw.end()), 0, 1);
    o::capture::ResidualModel model(wire_cells, {idc, idx});
    // Unknowns +y +z +w -x.
    require_stalled(peel_model(model));
    check_reference(s.host.stats(s.node), model);
    d.send(polls[0], fallback_reply(polls[0].poll, claim_for(polls[0], raw, raw), 1));
    BOOST_CHECK_EQUAL(s.host.stats(s.node).round.retained_reply_cells, 1U);
    // Attempt: -x leaves. Unknowns +y +z +w.
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return holds(h.stats(s.node).probation, idx); }, s.host.now() + 100000));
    model.reference_remove(idx);
    require_stalled(peel_model(model));
    check_reference(s.host.stats(s.node), model);
    // Attempt: x is admitted from the alternate and returns. Unknowns +y +z +w -x once more.
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return holds(h.stats(s.node).advertised_ids, idx); }, s.host.now() + 100000));
    model.reference_add(idx);
    BOOST_REQUIRE(model.invariant_holds());
    require_stalled(peel_model(model));
    check_reference(s.host.stats(s.node), model);
    // Attempt: z is disclosed. Unknowns +y +w -x, still three.
    const IdSet with_z{idc, idz};
    d.send(polls[3], diff_reply(polls[3], claim_for(polls[3], with_z, with_z)));
    model.reference_add(idz);
    require_stalled(peel_model(model));
    check_reference(s.host.stats(s.node), model);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idy), 0U);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idw), 0U);
    // Attempt: x leaves for good by removal. Unknowns +y +w, which decode.
    s.host.remove(s.node, key_of(x));
    model.reference_remove(idx);
    BOOST_REQUIRE(model.invariant_holds());
    require_decodes(peel_model(model), {idy, idw});
    // §6.7: a retry waits for the end of an apply at least rescue_interval after the last one.
    s.host.run_for(Config{}.rescue_interval);
    s.host.timer(s.node);
    const auto last = s.host.stats(s.node);
    BOOST_REQUIRE(last.round.open);
    // The decode's positives became Pending, so they joined Ref as well.
    model.reference_add(idy);
    model.reference_add(idw);
    check_reference(last, model);
    BOOST_CHECK_EQUAL(last.round.retained_reply_cells, 0U);
    BOOST_CHECK(fetch_peers(s.host, s.node, idy) == std::vector<PeerId>{p0});
    BOOST_CHECK(fetch_peers(s.host, s.node, idw) == std::vector<PeerId>{p0});
    // Rescue adds no observation: the undecoded reply cast no vote on c.
    d.end_round();
    const auto item_stats = s.host.stats(s.node);
    const auto *item = find_item(item_stats, idc);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
}

// Mutation: parsing before correlating penalizes an uncorrelated frame; correlating by poll_id without
// the peer lets one peer resolve another's slot; reading poll_id from a parsed header lets a corrupt
// body escape as a free non-answer; a short frame treated as ignorable loses its report.
BOOST_AUTO_TEST_CASE(T22_correlation_by_fixed_offsets) {
    const auto c = make_body(22007);
    Scripted s(22007, K8, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K8);
    const auto state_of = [&](std::size_t i) { return *slot_of(s.host.stats(s.node), polls[i].peer); };
    const auto counted = [&] { return arrival_counters(s.host.stats(s.node)); };
    const auto estimate_before = peer_of(s.host.stats(s.node), polls[0].peer)->reply_estimate;
    // A correlated frame that does not parse: terminal, reported, and a reply-time measurement.
    auto corrupt = match_reply(polls[0].poll, {idc});
    corrupt.pop_back();
    d.send(polls[0], corrupt);
    BOOST_CHECK(state_of(0).state == SlotState::terminal);
    BOOST_CHECK(state_of(0).cause == TerminalCause::malformed);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[0].peer), 1U);
    BOOST_CHECK_NE(peer_of(s.host.stats(s.node), polls[0].peer)->reply_estimate, estimate_before);
    // The first correlated arrival resolved it. A later good one is counted and changes nothing.
    auto before = counted();
    d.send(polls[0], match_reply(polls[0].poll, {idc}));
    BOOST_CHECK_EQUAL(counted(), before + 1);
    BOOST_CHECK(state_of(0).cause == TerminalCause::malformed);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[0].peer), 1U);
    // Another peer's poll ID, from this connection: no slot, no penalty.
    before = counted();
    s.host.inject(s.node, polls[1].peer, match_reply(polls[2].poll, {idc}));
    BOOST_CHECK_EQUAL(counted(), before + 1);
    BOOST_CHECK(state_of(1).state == SlotState::unanswered);
    BOOST_CHECK(state_of(2).state == SlotState::unanswered);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[1].peer), 0U);
    // An uncorrelated frame is not parsed, however broken its body is.
    Bytes garbage;
    auto unknown_header = polls[1].poll.header;
    unknown_header.poll_id = 0x7fffffffffffffffULL;
    oracle_wire::put_header(garbage, oracle_wire::REPLY, unknown_header);
    garbage.insert(garbage.end(), 5, Byte{0xee});
    before = counted();
    s.host.inject(s.node, polls[1].peer, garbage);
    BOOST_CHECK_EQUAL(counted(), before + 1);
    BOOST_CHECK(state_of(1).state == SlotState::unanswered);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[1].peer), 0U);
    // A parsed reply correlated by its bytes whose other header fields differ from the slot's.
    const auto mismatch = [&](std::size_t i, const std::function<void(oracle_wire::Header &)> &edit) {
        auto poll = polls[i].poll;
        edit(poll.header);
        d.send(polls[i], match_reply(poll, {idc}));
        BOOST_CHECK(state_of(i).state == SlotState::terminal);
        BOOST_CHECK(state_of(i).cause == TerminalCause::header_mismatch);
        BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[i].peer), 1U);
    };
    mismatch(2, [](oracle_wire::Header &header) { header.tip[0] ^= 0x01; });
    mismatch(3, [](oracle_wire::Header &header) { header.prefix[31] ^= 0x80; });
    mismatch(4, [](oracle_wire::Header &header) { header.epoch += 1; });
    // Frames that cannot correlate at all: a wrong version is ignored, and a short version-3 or
    // empty frame is malformed without touching a slot.
    auto wrong_version = match_reply(polls[5].poll, {idc});
    wrong_version[0] = Byte{2};
    d.send(polls[5], wrong_version);
    BOOST_CHECK(state_of(5).state == SlotState::unanswered);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[5].peer), 0U);
    auto short_frame = match_reply(polls[5].poll, {idc});
    short_frame.resize(81);
    d.send(polls[5], short_frame);
    BOOST_CHECK(state_of(5).state == SlotState::unanswered);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[5].peer), 1U);
    d.send(polls[5], Bytes{});
    BOOST_CHECK(state_of(5).state == SlotState::unanswered);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[5].peer), 2U);
    // Exactly 82 bytes correlates, and a bare header is then a malformed reply.
    auto bare = match_reply(polls[6].poll, {idc});
    bare.resize(82);
    d.send(polls[6], bare);
    BOOST_CHECK(state_of(6).state == SlotState::terminal);
    BOOST_CHECK(state_of(6).cause == TerminalCause::malformed);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[6].peer), 1U);
    // None of that used up slot 5, which can still vote, and slot 1 remains open.
    d.send(polls[5], match_reply(polls[5].poll, {idc}));
    BOOST_CHECK(state_of(5).state == SlotState::voted);
    BOOST_CHECK_EQUAL(reports_against(s.host, s.node, polls[5].peer), 2U);
    BOOST_CHECK(state_of(1).state == SlotState::unanswered);
    BOOST_CHECK(s.host.stats(s.node).round.open);
}

// Mutation: scoring a MATCH against the current root, or crediting the run with a MATCH whose captured
// root is gone, fails the zero run; discarding it as item evidence too fails the count on c. A run
// that stays cleared after the change fails the second round.
BOOST_AUTO_TEST_CASE(T22_w_change_invalidates_root_scoring) {
    for (const bool change : {false, true}) {
        const auto c = make_body(22008), gone = make_body(220081);
        Scripted s(22008, K8, 512, {c, gone}, {}, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idg = s.host.id_of(s.node, gone);
        const auto law = item_law(K8), root = root_law(K8);
        d.await();
        if (change) {
            s.host.remove(s.node, key_of(gone));
            const auto view = s.host.stats(s.node);
            BOOST_REQUIRE(view.round.open);
            BOOST_CHECK(view.working_root != view.round.captured_root);
            BOOST_CHECK(view.working_root == oracle_root({key_of(c)}));
        }
        // Proofs over the captured candidates, as an honest peer holding the captured root sends.
        // t_in of K=8, not a: 6 of 8 is a root success, and would also count against a stored-IN item.
        const std::uint32_t stay_in = ov::thresholds(K8, threshold(K8)).t_in;
        d.answer_match({idc, idg}, stay_in);
        const auto polls = d.polls();
        for (std::size_t i = 0; i < stay_in; ++i) BOOST_CHECK(slot_of(s.host.stats(s.node), polls[i].peer)->state == SlotState::voted);
        d.end_round();
        const auto first = s.host.stats(s.node);
        auto model = stored_in();
        model.round(K8, stay_in, 0, law);
        check_item(first, idc, model);
        ov::RootRun run;
        if (!change) run.round(stay_in, root);
        BOOST_CHECK_EQUAL(first.root_run_length, run.length);
        BOOST_CHECK_EQUAL(first.root_run_score, run.score);
        BOOST_CHECK(s.host.ledger(s.node).reports.empty());
        if (!change) continue;
        // A round captured on the new root scores it.
        d.await();
        d.answer_match({idc}, threshold(K8));
        d.end_round();
        const auto second = s.host.stats(s.node);
        model.round(K8, threshold(K8), 0, law);
        check_item(second, idc, model);
        run.round(threshold(K8), root);
        BOOST_CHECK_EQUAL(second.root_run_length, run.length);
        BOOST_CHECK_EQUAL(second.root_run_score, run.score);
    }
}

BOOST_AUTO_TEST_SUITE_END()
