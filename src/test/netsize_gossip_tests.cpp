// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/netsize_gossip.h>

#include <chain.h>
#include <random.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cmath>
#include <deque>
#include <memory>

using namespace netsize;

namespace {

/** A chain of block indexes with random hashes */
struct Chain {
    std::deque<BlockHash> hashes;
    std::deque<CBlockIndex> blocks;

    explicit Chain(int n, FastRandomContext &rng) {
        for (int i = 0; i < n; ++i) {
            Extend(rng);
        }
    }
    const CBlockIndex &Extend(FastRandomContext &rng) {
        hashes.emplace_back(rng.rand256());
        CBlockIndex &b{blocks.emplace_back()};
        b.phashBlock = &hashes.back();
        b.nHeight = int(blocks.size()) - 1;
        b.pprev = blocks.size() > 1 ? &blocks[blocks.size() - 2] : nullptr;
        return b;
    }
    const CBlockIndex &Tip() const { return blocks.back(); }
};

struct Sent {
    std::vector<std::pair<NodeId, Claim>> claims;
    Gossip::SendFn Fn() {
        return [this](NodeId p, const Claim &c) { claims.emplace_back(p, c); };
    }
};

CKey NewKey() {
    CKey k;
    k.MakeNewKey(true);
    return k;
}

/** A claim for `block` whose id is smaller than `than` (or any) */
Claim ClaimBelow(const BlockHash &block, std::optional<arith_uint256> than) {
    for (;;) {
        auto c{MakeClaim(NewKey(), block)};
        if (!than || ClaimId(c->gamma) < *than) {
            return *c;
        }
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(netsize_gossip_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(claim_validation) {
    FastRandomContext rng{true};
    Chain chain{100, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.OnTip(chain.Tip());

    const BlockHash tip{chain.Tip().GetBlockHash()};
    const auto own{gossip.GetMinima().front()};
    BOOST_CHECK(own.block == tip);
    BOOST_REQUIRE(own.min_id);
    BOOST_CHECK(own.own);
    // One change per block for the own claims
    const uint64_t own_changes{gossip.m_minimum_changes.load()};
    BOOST_CHECK_GT(own_changes, 0U);

    // Good and smaller: improved
    const Claim good{ClaimBelow(tip, own.min_id)};
    BOOST_CHECK(gossip.OnClaim(1, good) == ClaimResult::IMPROVED);
    BOOST_CHECK(*gossip.GetMinima().front().min_id == ClaimId(good.gamma));
    // The same again, or anything larger: not an improvement, no penalty
    BOOST_CHECK(gossip.OnClaim(1, good) == ClaimResult::NOT_IMPROVED);

    // Bad proof on a claim that would improve: misbehaviour
    Claim bad{ClaimBelow(tip, ClaimId(good.gamma))};
    bad.s[31] ^= 1;
    BOOST_CHECK(gossip.OnClaim(1, bad) == ClaimResult::BAD_PROOF);

    // A proof made for another block in the window, labelled with the tip
    {
        const BlockHash other{chain.blocks[90].GetBlockHash()};
        Claim wrong{*MakeClaim(NewKey(), other)};
        wrong.block = tip;
        // Grind until it would improve, so that it is checked
        while (!(ClaimId(wrong.gamma) < ClaimId(good.gamma))) {
            wrong = *MakeClaim(NewKey(), other);
            wrong.block = tip;
        }
        BOOST_CHECK(gossip.OnClaim(1, wrong) == ClaimResult::BAD_PROOF);
    }

    // A block the node does not know, or outside the window: dropped
    BOOST_CHECK(gossip.OnClaim(1, *MakeClaim(NewKey(),
                                             BlockHash{rng.rand256()})) ==
                ClaimResult::UNKNOWN_BLOCK);
    const BlockHash old{
        chain.blocks[chain.blocks.size() - 1 - WINDOW_BLOCKS].GetBlockHash()};
    BOOST_CHECK(gossip.OnClaim(1, *MakeClaim(NewKey(), old)) ==
                ClaimResult::UNKNOWN_BLOCK);
    const BlockHash last{
        chain.blocks[chain.blocks.size() - WINDOW_BLOCKS].GetBlockHash()};
    BOOST_CHECK(gossip.OnClaim(1, ClaimBelow(last, std::nullopt)) !=
                ClaimResult::UNKNOWN_BLOCK);

    // What checking took: two bad proofs; the first good claim checked and
    // the second copy of it not, nor the two unknown blocks; the last claim
    // is checked only if it happens to beat the block's own id.
    BOOST_CHECK_EQUAL(gossip.m_received.load(), 7U);
    BOOST_CHECK_EQUAL(gossip.m_bad_proof.load(), 2U);
    BOOST_CHECK_EQUAL(gossip.m_verified.load() + gossip.m_unverified.load() +
                          gossip.m_held_claims.load(),
                      5U);
    BOOST_CHECK_GE(gossip.m_verified.load(), 1U);
    BOOST_CHECK_GE(gossip.m_unverified.load() + gossip.m_held_claims.load(),
                   3U);
    BOOST_CHECK_GT(gossip.m_verify_ns.load(), 0U);
    // Each verified claim changed its block's minimum
    BOOST_CHECK_EQUAL(gossip.m_minimum_changes.load() - own_changes,
                      gossip.m_verified.load());
}

BOOST_AUTO_TEST_CASE(forwards_improvements_only) {
    FastRandomContext rng{true};
    Chain chain{10, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.OnTip(chain.Tip());
    const CBlockIndex &below{*chain.Tip().pprev};
    const BlockHash block{below.GetBlockHash()};

    // A new peer is sent the minimum of every block of the window but the
    // tip
    gossip.AddPeer(1);
    gossip.AddPeer(2, /*inbound=*/true);
    // Added twice: counted once
    gossip.AddPeer(2, /*inbound=*/true);
    BOOST_CHECK_EQUAL(gossip.m_peers_outbound.load(), 1U);
    BOOST_CHECK_EQUAL(gossip.m_peers_inbound.load(), 1U);
    BOOST_CHECK_EQUAL(sent.claims.size(), 2 * (chain.blocks.size() - 1));
    sent.claims.clear();

    // Peer 1 improves a block: it goes to peer 2 only
    const auto minima{gossip.GetMinima()};
    const Claim better{ClaimBelow(block, minima[1].min_id)};
    BOOST_CHECK(gossip.OnClaim(1, better) == ClaimResult::IMPROVED);
    BOOST_REQUIRE_EQUAL(sent.claims.size(), 1U);
    BOOST_CHECK_EQUAL(sent.claims[0].first, 2);
    BOOST_CHECK(sent.claims[0].second == better);
    sent.claims.clear();

    // Something worse from peer 2: nothing is sent, and peer 2 is not sent
    // the minimum again (it was already sent it)
    Claim worse{*MakeClaim(NewKey(), block)};
    while (!(ClaimId(better.gamma) < ClaimId(worse.gamma))) {
        worse = *MakeClaim(NewKey(), block);
    }
    BOOST_CHECK(gossip.OnClaim(2, worse) == ClaimResult::NOT_IMPROVED);
    BOOST_CHECK(sent.claims.empty());

    // An improvement for the tip waits for the next block
    const BlockHash tip{chain.Tip().GetBlockHash()};
    const Claim at_tip{ClaimBelow(tip, minima[0].min_id)};
    BOOST_CHECK(gossip.OnClaim(1, at_tip) == ClaimResult::IMPROVED);
    BOOST_CHECK(sent.claims.empty());

    // A new block: the previous tip's minimum to the peers that lack it
    gossip.OnTip(chain.Extend(rng));
    BOOST_REQUIRE_EQUAL(sent.claims.size(), 1U);
    BOOST_CHECK_EQUAL(sent.claims[0].first, 2);
    BOOST_CHECK(sent.claims[0].second == at_tip);
    sent.claims.clear();
    // and then our claim for it, to each peer
    gossip.OnTip(chain.Extend(rng));
    BOOST_CHECK_EQUAL(sent.claims.size(), 2U);
    sent.claims.clear();

    // A gone peer is sent nothing
    gossip.RemovePeer(2);
    gossip.RemovePeer(2);
    BOOST_CHECK_EQUAL(gossip.m_peers_inbound.load(), 0U);
    BOOST_CHECK_EQUAL(gossip.m_peers_outbound.load(), 1U);
    gossip.OnTip(chain.Extend(rng));
    BOOST_REQUIRE_EQUAL(sent.claims.size(), 1U);
    BOOST_CHECK_EQUAL(sent.claims[0].first, 1);
}

BOOST_AUTO_TEST_CASE(window_bounded_and_follows_reorg) {
    FastRandomContext rng{true};
    Chain chain{WINDOW_BLOCKS * 3, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.AddPeer(1);
    for (int i = 0; i < 10; ++i) {
        gossip.OnTip(chain.Extend(rng));
    }
    // Claims for the whole window were made at the first tip and sent but
    // the tip's; then one per block.
    const auto minima{gossip.GetMinima()};
    BOOST_CHECK_EQUAL(minima.size(), size_t(WINDOW_BLOCKS));
    BOOST_CHECK(minima.front().block == chain.Tip().GetBlockHash());
    BOOST_CHECK_EQUAL(sent.claims.size(), size_t(WINDOW_BLOCKS) - 1 + 9);

    // A reorganisation onto a sibling of the tip: the old tip leaves the
    // window, the sibling enters it.
    const BlockHash old_tip{chain.Tip().GetBlockHash()};
    BlockHash sibling_hash{rng.rand256()};
    CBlockIndex sibling;
    sibling.phashBlock = &sibling_hash;
    sibling.nHeight = chain.Tip().nHeight;
    sibling.pprev = chain.Tip().pprev;
    gossip.OnTip(sibling);
    const auto after{gossip.GetMinima()};
    BOOST_CHECK_EQUAL(after.size(), size_t(WINDOW_BLOCKS));
    BOOST_CHECK(after.front().block == sibling_hash);
    for (const auto &m : after) {
        BOOST_CHECK(m.block != old_tip);
    }
    BOOST_CHECK(gossip.OnClaim(1, *MakeClaim(NewKey(), old_tip)) ==
                ClaimResult::UNKNOWN_BLOCK);
}

namespace {
/** Per-block minima of T uniform ids, as fractions */
std::vector<double> Minima(FastRandomContext &rng, int nodes, int blocks) {
    std::vector<double> out;
    for (int b = 0; b < blocks; ++b) {
        double m{1};
        for (int i = 0; i < nodes; ++i) {
            m = std::min(m, IdFraction(UintToArith256(rng.rand256())));
        }
        out.push_back(m);
    }
    return out;
}
} // namespace

BOOST_AUTO_TEST_CASE(estimator) {
    FastRandomContext rng{true};
    for (const int nodes : {5, 50, 1000}) {
        // Many blocks: within 15% (the median's relative spread is about
        // 1.44 / sqrt(blocks), 4.6% at 1000 blocks: over 3 sigma).
        const auto many{EstimateFromMinima(Minima(rng, nodes, 1000))};
        BOOST_REQUIRE(many.size);
        BOOST_CHECK_EQUAL(many.blocks, 1000U);
        BOOST_TEST_MESSAGE("T=" << nodes << " 1000 blocks: " << *many.size);
        BOOST_CHECK(std::abs(*many.size / nodes - 1) < 0.15);

        // One window's worth of settled blocks: within a factor of 2
        // (spread about 18%, a factor of 2 is about 3.7 sigma).
        const int window{WINDOW_BLOCKS - SETTLED_DEPTH};
        for (int run = 0; run < 20; ++run) {
            const auto est{EstimateFromMinima(Minima(rng, nodes, window))};
            BOOST_REQUIRE(est.size);
            BOOST_CHECK(*est.size > nodes / 2.0 && *est.size < nodes * 2.0);
        }

        // One absurdly small id in one block does not move it
        auto minima{Minima(rng, nodes, window)};
        const double before{*EstimateFromMinima(minima).size};
        minima[7] = 0x1p-250;
        const double after{*EstimateFromMinima(minima).size};
        BOOST_CHECK(after / before < 1.1);
        // (a zero id included)
        minima[8] = 0;
        BOOST_CHECK(*EstimateFromMinima(minima).size / before < 1.2);
    }
    // Too few blocks: no estimate, not zero
    const auto few{EstimateFromMinima(Minima(rng, 50, MIN_ESTIMATE_BLOCKS - 1))};
    BOOST_CHECK(!few.size);
    BOOST_CHECK_EQUAL(few.blocks, MIN_ESTIMATE_BLOCKS - 1);
    BOOST_CHECK(EstimateFromMinima(Minima(rng, 50, MIN_ESTIMATE_BLOCKS)).size);
    BOOST_CHECK(!EstimateFromMinima({}).size);
}

BOOST_AUTO_TEST_CASE(estimate_uses_settled_blocks) {
    FastRandomContext rng{true};
    Chain chain{MIN_ESTIMATE_BLOCKS + SETTLED_DEPTH - 1, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.OnTip(chain.Tip());
    // Every block has a minimum (ours), but only those SETTLED_DEPTH deep
    // count: one short of the minimum.
    auto est{gossip.GetEstimate()};
    BOOST_CHECK(!est.size);
    BOOST_CHECK_EQUAL(est.blocks, MIN_ESTIMATE_BLOCKS - 1);
    gossip.OnTip(chain.Extend(rng));
    est = gossip.GetEstimate();
    BOOST_CHECK_EQUAL(est.blocks, MIN_ESTIMATE_BLOCKS);
    // A node alone has no estimate: every block is its own minimum alone
    BOOST_CHECK(!est.size);
    BOOST_CHECK_EQUAL(est.covered, 0U);
    // One peer's claim covers one block: still none
    gossip.AddPeer(1);
    const auto minima{gossip.GetMinima()};
    const Gossip::BlockMinimum &deep{minima.back()};
    BOOST_CHECK(gossip.OnClaim(1, ClaimBelow(deep.block, deep.min_id)) == ClaimResult::IMPROVED);
    est = gossip.GetEstimate();
    BOOST_CHECK_EQUAL(est.covered, 1U);
    BOOST_CHECK(!est.size);
    BOOST_CHECK_EQUAL(est.blocks, MIN_ESTIMATE_BLOCKS);
    // A claim that improves nothing covers its block too
    const Gossip::BlockMinimum &next{minima[minima.size() - 2]};
    BOOST_CHECK(gossip.OnClaim(1, MakeClaim(NewKey(), next.block).value()) != ClaimResult::BAD_PROOF);
    BOOST_CHECK_EQUAL(gossip.GetEstimate().covered, 2U);
}

namespace {
/** Every claim `from` sent to `to_id`, delivered to `to` */
void Deliver(Sent &sent, NodeId to_id, Gossip &to, NodeId from_id) {
    auto claims{std::move(sent.claims)};
    sent.claims.clear();
    for (const auto &[peer, claim] : claims) {
        if (peer == to_id) to.OnClaim(from_id, claim);
    }
}
} // namespace

// A node that comes back to a chain it has must take its peers' minima for
// that chain at once, not count its own claims alone for a window's length.
BOOST_AUTO_TEST_CASE(a_restarted_node_takes_its_peers_minima) {
    FastRandomContext rng{true};
    Chain chain{WINDOW_BLOCKS + 10, rng};
    // Eight others, as one gossip holding the best of eight keys per block
    Sent sent_b;
    Gossip b{NewKey(), sent_b.Fn()};
    b.OnTip(chain.Tip());
    for (int i = 0; i < 7; ++i) {
        for (const auto &m : b.GetMinima()) b.OnClaim(9, MakeClaim(NewKey(), m.block).value());
    }
    for (const bool seeded : {true, false}) {
        Sent sent_a;
        Gossip a{NewKey(), sent_a.Fn()};
        // Seeded: the window is set from the chain before peers connect.
        // Not: the peer's claims arrive first, and are held for the window.
        if (seeded) a.OnTip(chain.Tip());
        a.AddPeer(1);
        sent_b.claims.clear();
        b.RemovePeer(2);
        b.AddPeer(2);
        Deliver(sent_b, 2, a, 1);
        if (!seeded) {
            BOOST_CHECK(!a.GetEstimate().size);
            a.OnTip(chain.Tip());
        }
        const auto est{a.GetEstimate()};
        BOOST_CHECK_EQUAL(est.blocks, size_t(WINDOW_BLOCKS - SETTLED_DEPTH));
        BOOST_CHECK_EQUAL(est.covered, est.blocks);
        BOOST_REQUIRE(est.size);
        BOOST_CHECK(*est.size > 3 && *est.size < 30);
        // Settled blocks agree with the peer's, the tip's below it excepted
        const auto ours{a.GetMinima()}, theirs{b.GetMinima()};
        for (size_t i = 1; i < ours.size(); ++i) {
            BOOST_CHECK(ours[i].min_id <= theirs[i].min_id);
        }
    }
}

// Blocks that enter the window while a peer is connected are covered at once.
BOOST_AUTO_TEST_CASE(blocks_entering_with_a_peer_are_covered) {
    FastRandomContext rng{true};
    Chain chain{MIN_ESTIMATE_BLOCKS + SETTLED_DEPTH, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.AddPeer(1);
    gossip.OnTip(chain.Tip());
    const auto est{gossip.GetEstimate()};
    BOOST_CHECK_EQUAL(est.covered, MIN_ESTIMATE_BLOCKS);
    BOOST_CHECK(est.size);
}

// The estimate for a tip is the same whether or not the gossip has seen it.
BOOST_AUTO_TEST_CASE(estimate_for_a_height) {
    FastRandomContext rng{true};
    Chain chain{WINDOW_BLOCKS + 5, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.AddPeer(1);
    gossip.OnTip(chain.Tip());
    const int height{chain.Tip().nHeight};
    const auto before{gossip.GetEstimate(height + 1)};
    BOOST_CHECK_EQUAL(gossip.GetEstimate(height).blocks, size_t(WINDOW_BLOCKS - SETTLED_DEPTH));
    gossip.OnTip(chain.Extend(rng));
    const auto after{gossip.GetEstimate()};
    BOOST_CHECK_EQUAL(before.blocks, after.blocks);
    BOOST_CHECK_EQUAL(before.covered, after.covered);
    BOOST_CHECK(before.size == after.size);
}

// A node that could not be polled relays claims but makes none.
BOOST_AUTO_TEST_CASE(a_node_that_does_not_claim) {
    FastRandomContext rng{true};
    Chain chain{20, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn(), /*claims=*/false};
    gossip.AddPeer(1);
    gossip.AddPeer(2);
    gossip.OnTip(chain.Tip());
    for (const auto &m : gossip.GetMinima()) BOOST_CHECK(!m.min_id);
    BOOST_CHECK(sent.claims.empty());
    const auto deep{gossip.GetMinima().back()};
    BOOST_CHECK(gossip.OnClaim(1, MakeClaim(NewKey(), deep.block).value()) == ClaimResult::IMPROVED);
    // Passed on to the other peer
    BOOST_REQUIRE_EQUAL(sent.claims.size(), 1U);
    BOOST_CHECK_EQUAL(sent.claims[0].first, 2);
}

BOOST_AUTO_TEST_SUITE_END()
