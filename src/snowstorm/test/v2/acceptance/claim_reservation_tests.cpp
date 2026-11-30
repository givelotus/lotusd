// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §12 v5.28 (Q40): a peel's claim reservation may grow on demand, and growth never changes which replies decode: the result,
// the committed claims and their order equal a peel with the whole limit reserved. The test-only control in
// <snowstorm/v2/testing.h> starts every peel from the default, from the full limit, or from one claim, which forces growth.
// Without that header the case fails as "not available" rather than failing to compile.
#include "fixture_v2.h"
#include "round_driver.h"
#include "vote_script.h"
#include <sstream>
#if __has_include(<snowstorm/v2/testing.h>)
#include <snowstorm/v2/testing.h>
#define SNOWSTORM_HAVE_TESTING_HOOKS 1
#endif

using snowstorm::ShortId;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
#ifdef SNOWSTORM_HAVE_TESTING_HOOKS
namespace vt = snowstorm::v2::testing;
/** Sets the process-wide starting reservation for one run and restores the default. */
struct InitialClaimsScope {
    explicit InitialClaimsScope(vt::InitialClaims mode) { vt::set_initial_claims(mode); }
    ~InitialClaimsScope() { vt::set_initial_claims(vt::InitialClaims::grown); }
};
/** Every committed decode of every call, in order, and the node's final items and records. */
std::string transcript(vt::InitialClaims mode) {
    InitialClaimsScope scope(mode);
    constexpr std::uint32_t k = 8;
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 16; ++i) bodies.push_back(make_body(0x40e000 + i));
    Scripted s(0x40e000, k + 1, 256, bodies, [](Config &config) { config.sample_size = k; });
    Driver d(s.host, s.node);
    std::ostringstream out;
    s.host.observe([&](const Observation &o) {
        for (const auto &decode : o.after.last_call.decodes) {
            out << o.call << ' ' << decode.peer << ' ' << decode.inbound << ' ' << decode.decode.index << ' ' << decode.decode.pass << ' '
                << static_cast<int>(decode.decode.decoded.kind);
            for (unsigned i = 0; i < decode.decode.decoded.size; ++i) {
                out << ' ' << decode.decode.decoded.items[i].item << ':' << static_cast<int>(decode.decode.decoded.items[i].sign);
            }
            out << '\n';
        }
    });
    IdSet held;
    for (const auto &body : bodies) held.insert(s.host.id_of(s.node, body));
    // Replies naming the 16 tracked IDs and an increasing number of IDs the node lacks, each decoded in a fallback whose
    // length leaves room for every one, so each peel commits many claims. One more round drops half the tracked IDs, so
    // the peel commits negatives too.
    for (unsigned round = 0; round < 4; ++round) {
        d.await(120000000, 0);
        const auto polls = d.polls();
        for (std::size_t slot = 0; slot < polls.size(); ++slot) {
            IdSet named = held;
            if (round == 3) {
                for (unsigned i = 0; i < 8; ++i) named.erase(s.host.id_of(s.node, bodies[i]));
            }
            for (unsigned extra = 0; extra < 8 + 8 * round + slot; ++extra) named.insert(s.host.id_of(s.node, make_body(0x40f000 + 64 * round + extra)));
            d.send(polls[slot], fallback_reply(polls[slot].poll, PeerClaim{named, named, other_root(polls[slot].poll.root)}, 128));
        }
    }
    s.host.observe({});
    const auto st = s.host.stats(s.node);
    for (const auto &item : st.items) out << "item " << item.item << ' ' << item.count_in << ' ' << item.count_out << '\n';
    for (const auto &record : st.records) out << "record " << record.item << ' ' << static_cast<int>(record.state) << ' ' << record.donors.size() << '\n';
    return out.str();
}
#endif
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a peel that stops at its smaller reservation decodes fewer claims under `one` and fails the transcript; a regrown
// peel that commits in another order, or reruns with its first attempt's claims kept, fails it too; no growth fails the count.
BOOST_AUTO_TEST_CASE(T12_a_grown_claim_reservation_peels_as_the_full_limit_does) {
#ifdef SNOWSTORM_HAVE_TESTING_HOOKS
    const auto full = transcript(vt::InitialClaims::full_limit);
    const auto grown = transcript(vt::InitialClaims::grown);
    const auto before = vt::claim_regrowths();
    const auto one = transcript(vt::InitialClaims::one);
    BOOST_CHECK_GT(vt::claim_regrowths(), before); // The `one` run exercised growth.
    BOOST_CHECK_GT(std::count(full.begin(), full.end(), '\n'), 40); // Many committed claims.
    BOOST_CHECK(grown == full);
    BOOST_CHECK(one == full);
    BOOST_CHECK(vt::initial_claims() == vt::InitialClaims::grown);
#else
    BOOST_FAIL("snowstorm/v2/testing.h is not available");
#endif
}

BOOST_AUTO_TEST_SUITE_END()
