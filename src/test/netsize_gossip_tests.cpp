// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/netsize_gossip.h>

#include <chain.h>
#include <random.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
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
    gossip.OnTip(chain.Tip(), true);
    gossip.AddPeer(1);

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
    BOOST_CHECK_EQUAL(gossip.m_verified.load() + gossip.m_unverified.load(),
                      5U);
    BOOST_CHECK_GE(gossip.m_verified.load(), 1U);
    BOOST_CHECK_GE(gossip.m_unverified.load(), 3U);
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
    gossip.OnTip(chain.Tip(), true);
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
    gossip.OnTip(chain.Extend(rng), true);
    BOOST_REQUIRE_EQUAL(sent.claims.size(), 1U);
    BOOST_CHECK_EQUAL(sent.claims[0].first, 2);
    BOOST_CHECK(sent.claims[0].second == at_tip);
    sent.claims.clear();
    // and then our claim for it, to each peer
    gossip.OnTip(chain.Extend(rng), true);
    BOOST_CHECK_EQUAL(sent.claims.size(), 2U);
    sent.claims.clear();

    // A gone peer is sent nothing
    gossip.RemovePeer(2);
    gossip.RemovePeer(2);
    BOOST_CHECK_EQUAL(gossip.m_peers_inbound.load(), 0U);
    BOOST_CHECK_EQUAL(gossip.m_peers_outbound.load(), 1U);
    gossip.OnTip(chain.Extend(rng), true);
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
        gossip.OnTip(chain.Extend(rng), true);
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
    gossip.OnTip(sibling, true);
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

namespace {
/** The smallest of `nodes` fresh claims for `block` */
Claim BestOf(const BlockHash &block, int nodes) {
    Claim best{*MakeClaim(NewKey(), block)};
    for (int i = 1; i < nodes; ++i) {
        Claim c{*MakeClaim(NewKey(), block)};
        if (ClaimId(c.gamma) < ClaimId(best.gamma)) best = c;
    }
    return best;
}
/** An id no smaller than half the range, its proof broken: no curve work */
Claim Garbage(const BlockHash &block) {
    Claim c{*MakeClaim(NewKey(), block)};
    while (ClaimId(c.gamma) < (arith_uint256{1} << 255)) c = *MakeClaim(NewKey(), block);
    c.s[31] ^= 1;
    return c;
}
/** A node and one peer, peer 1, that stands for `others` nodes: as each
 * block arrives, the peer sends the best of their claims for the one
 * before it, as a node does. */
struct Network {
    FastRandomContext rng{true};
    Chain chain;
    Sent sent;
    Gossip gossip;
    int others;
    Network(int start, int others_, bool claims = true)
        : chain{start, rng}, gossip{NewKey(), sent.Fn(), claims}, others{others_} {}
    void Block(bool at_front = true) {
        gossip.OnTip(chain.Extend(rng), at_front);
        Feed(*chain.Tip().pprev);
    }
    void Feed(const CBlockIndex &block) {
        if (others > 0) gossip.OnClaim(1, BestOf(block.GetBlockHash(), others));
    }
    size_t SeenAtTip() const {
        size_t n{0};
        for (const auto &m : gossip.GetMinima()) n += m.seen_at_tip;
        return n;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(estimate_uses_settled_blocks_seen_at_the_tip) {
    Network net{WINDOW_BLOCKS, 8};
    net.gossip.OnTip(net.chain.Tip(), true);
    net.gossip.AddPeer(1);
    // The window as it starts was not seen at the tip, however its claims come.
    for (const auto &m : net.gossip.GetMinima()) net.gossip.OnClaim(1, BestOf(m.block, 8));
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 0U);
    BOOST_CHECK(!net.gossip.GetEstimate().size);
    // From here each block is seen at the tip; the estimate needs 16 settled.
    int blocks{0};
    while (!net.gossip.GetEstimate().size) {
        net.Block();
        ++blocks;
    }
    BOOST_CHECK_EQUAL(blocks, int(MIN_ESTIMATE_BLOCKS) + SETTLED_DEPTH);
    BOOST_CHECK_EQUAL(net.gossip.GetEstimate().blocks, MIN_ESTIMATE_BLOCKS);
    for (int i = 0; i < WINDOW_BLOCKS; ++i) net.Block();
    const auto est{net.gossip.GetEstimate()};
    BOOST_CHECK_EQUAL(est.blocks, size_t(WINDOW_BLOCKS - SETTLED_DEPTH));
    BOOST_REQUIRE(est.size);
    BOOST_CHECK(*est.size > 3 && *est.size < 30);
}

// R2b 1(b, c): claims with any id and a broken proof, which cost the sender no
// curve work, change nothing and are each the sender's fault.
BOOST_AUTO_TEST_CASE(garbage_claims_change_nothing) {
    Network net{WINDOW_BLOCKS, 0};
    net.gossip.OnTip(net.chain.Tip(), true);
    net.gossip.AddPeer(1);
    const auto before{net.gossip.GetMinima()};
    for (const auto &m : before) {
        BOOST_CHECK(net.gossip.OnClaim(1, Garbage(m.block)) == ClaimResult::BAD_PROOF);
    }
    // Nor do they make the peer a source: no new block counts.
    for (int i = 0; i < WINDOW_BLOCKS; ++i) {
        net.gossip.OnTip(net.chain.Extend(net.rng), true);
        BOOST_CHECK(net.gossip.OnClaim(1, Garbage(net.chain.Tip().pprev->GetBlockHash())) == ClaimResult::BAD_PROOF);
    }
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 0U);
    BOOST_CHECK(!net.gossip.GetEstimate().size);
}

// R2b 1(a), 5: a peer that sets the service bit and sends nothing, or a node
// that relays but makes no claims and has nothing to relay, makes no block count.
BOOST_AUTO_TEST_CASE(a_peer_that_sends_nothing_makes_no_block_count) {
    Network net{WINDOW_BLOCKS, 0};
    net.gossip.AddPeer(1);
    for (int i = 0; i < 2 * WINDOW_BLOCKS; ++i) net.Block();
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 0U);
    BOOST_CHECK(!net.gossip.GetEstimate().size);
    // Once it delivers one valid claim (any, even one that improves nothing),
    // the blocks after are seen at the tip.
    const auto deep{net.gossip.GetMinima().back()};
    Claim worse{*MakeClaim(NewKey(), deep.block)};
    while (ClaimId(worse.gamma) < *deep.min_id) worse = *MakeClaim(NewKey(), deep.block);
    BOOST_CHECK(net.gossip.OnClaim(1, worse) == ClaimResult::NOT_IMPROVED);
    net.Block();
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 1U);
    // A gone source counts no more.
    net.gossip.RemovePeer(1);
    net.Block();
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 1U);
}

// R2b 4 (restart): a restarted node has no estimate until 16 blocks that
// arrived since are settled, however many claims its peers send for the rest.
BOOST_AUTO_TEST_CASE(a_restarted_node_waits_for_blocks_seen_at_the_tip) {
    Network net{WINDOW_BLOCKS + 10, 8};
    net.gossip.AddPeer(1);
    // Its first tip: the window, none of it seen at the tip (no source yet).
    net.gossip.OnTip(net.chain.Tip(), true);
    for (const auto &m : net.gossip.GetMinima()) net.gossip.OnClaim(1, BestOf(m.block, 8));
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 0U);
    int blocks{0};
    while (!net.gossip.GetEstimate().size && blocks < 100) {
        net.Block();
        ++blocks;
    }
    BOOST_TEST_MESSAGE("blocks to an estimate after a restart: " << blocks);
    BOOST_CHECK_EQUAL(blocks, int(MIN_ESTIMATE_BLOCKS) + SETTLED_DEPTH);
}

// R2b 4 (IBD exit, hours offline, multi-block jumps): blocks that connect
// behind the front are not seen at the tip, and of the blocks a jump brings in only the
// tip can be.
BOOST_AUTO_TEST_CASE(blocks_behind_the_front_are_not_seen_at_the_tip) {
    Network net{WINDOW_BLOCKS, 8};
    net.gossip.AddPeer(1);
    net.gossip.OnTip(net.chain.Tip(), true);
    net.Feed(*net.chain.Tip().pprev);
    // Catching up one block at a time with better headers known: none counts.
    for (int i = 0; i < 2 * WINDOW_BLOCKS; ++i) net.Block(/*at_front=*/false);
    BOOST_CHECK_EQUAL(net.SeenAtTip(), 0U);
    BOOST_CHECK(!net.gossip.GetEstimate().size);
    // A jump of ten blocks to the front: the new tip alone.
    for (int i = 0; i < 9; ++i) net.chain.Extend(net.rng);
    net.gossip.OnTip(net.chain.Extend(net.rng), true);
    const auto minima{net.gossip.GetMinima()};
    BOOST_CHECK(minima[0].seen_at_tip);
    for (size_t i = 1; i < minima.size(); ++i) BOOST_CHECK(!minima[i].seen_at_tip);
}

// R2b 4 (one-block disconnect): the block that comes back at the bottom of the
// window was not seen at the tip, and the estimate for the tip is the same before the
// gossip sees the disconnect and after.
BOOST_AUTO_TEST_CASE(a_one_block_disconnect) {
    Network net{WINDOW_BLOCKS, 8};
    net.gossip.AddPeer(1);
    net.gossip.OnTip(net.chain.Tip(), true);
    net.Feed(*net.chain.Tip().pprev);
    for (int i = 0; i < WINDOW_BLOCKS + 5; ++i) net.Block();
    const CBlockIndex &back{*net.chain.Tip().pprev};
    const auto first{net.gossip.GetEstimate(back.GetBlockHash(), back.nHeight)};
    net.gossip.OnTip(back, true);
    const auto after{net.gossip.GetEstimate(back.GetBlockHash(), back.nHeight)};
    BOOST_CHECK_EQUAL(first.blocks, after.blocks);
    BOOST_CHECK_EQUAL(first.seen_at_tip, after.seen_at_tip);
    BOOST_CHECK(first.size == after.size);
    BOOST_CHECK_EQUAL(after.seen_at_tip, size_t(WINDOW_BLOCKS - SETTLED_DEPTH - 1));
    BOOST_CHECK(!net.gossip.GetMinima().back().seen_at_tip);
}

// R2b 3, 4 (reorganisations): the blocks below the new tip that a reorg
// brings in were not seen at the tip; the common blocks keep theirs. Before the gossip
// sees a tip that is not one above its own, that tip has no estimate.
BOOST_AUTO_TEST_CASE(a_reorg_of_four) {
    Network net{WINDOW_BLOCKS, 8};
    net.gossip.AddPeer(1);
    net.gossip.OnTip(net.chain.Tip(), true);
    net.Feed(*net.chain.Tip().pprev);
    for (int i = 0; i < WINDOW_BLOCKS; ++i) net.Block();
    BOOST_REQUIRE(net.gossip.GetEstimate().size);
    // A branch of four from four below the tip, the same height.
    const CBlockIndex *fork{&net.chain.Tip()};
    for (int i = 0; i < 4; ++i) fork = fork->pprev;
    std::deque<BlockHash> hashes;
    std::deque<CBlockIndex> branch;
    const CBlockIndex *prev{fork};
    for (int i = 0; i < 4; ++i) {
        hashes.emplace_back(net.rng.rand256());
        CBlockIndex &b{branch.emplace_back()};
        b.phashBlock = &hashes.back();
        b.nHeight = prev->nHeight + 1;
        b.pprev = const_cast<CBlockIndex *>(prev);
        prev = &b;
    }
    const CBlockIndex &tip{branch.back()};
    BOOST_CHECK(!net.gossip.GetEstimate(tip.GetBlockHash(), tip.nHeight).size);
    net.gossip.OnTip(tip, true);
    const auto minima{net.gossip.GetMinima()};
    BOOST_CHECK(minima[0].seen_at_tip);
    for (size_t i = 1; i < 4; ++i) BOOST_CHECK(!minima[i].seen_at_tip);
    for (size_t i = 4; i < minima.size(); ++i) BOOST_CHECK(minima[i].seen_at_tip);
    const auto est{net.gossip.GetEstimate(tip.GetBlockHash(), tip.nHeight)};
    // Settled: depth 3 to 63, of which depth 3 is the branch's first block.
    BOOST_CHECK_EQUAL(est.seen_at_tip, size_t(WINDOW_BLOCKS - SETTLED_DEPTH - 1));
    BOOST_CHECK(est.size);
}

// The estimate for the next tip is the same whether or not the gossip has
// seen it.
BOOST_AUTO_TEST_CASE(estimate_for_the_next_tip) {
    Network net{WINDOW_BLOCKS, 8};
    net.gossip.AddPeer(1);
    net.gossip.OnTip(net.chain.Tip(), true);
    net.Feed(*net.chain.Tip().pprev);
    for (int i = 0; i < WINDOW_BLOCKS; ++i) net.Block();
    const CBlockIndex &next{net.chain.Extend(net.rng)};
    const auto before{net.gossip.GetEstimate(next.GetBlockHash(), next.nHeight)};
    net.gossip.OnTip(next, true);
    const auto after{net.gossip.GetEstimate(next.GetBlockHash(), next.nHeight)};
    BOOST_CHECK_EQUAL(before.blocks, after.blocks);
    BOOST_CHECK(before.size == after.size);
    BOOST_CHECK(after.size == net.gossip.GetEstimate().size);
    // Two above: none until it is seen.
    net.chain.Extend(net.rng);
    const CBlockIndex &far{net.chain.Extend(net.rng)};
    BOOST_CHECK(!net.gossip.GetEstimate(far.GetBlockHash(), far.nHeight).size);
}

// R2b 4 (-listen=0): a node that makes no claims has a minimum only where a
// peer sent one, and needs one for most of its blocks seen at the tip.
BOOST_AUTO_TEST_CASE(a_node_that_does_not_claim_needs_most_blocks_seen_at_the_tip) {
    Network net{WINDOW_BLOCKS, 8, /*claims=*/false};
    net.gossip.AddPeer(1);
    net.gossip.OnTip(net.chain.Tip(), true);
    net.Feed(*net.chain.Tip().pprev);
    // Blocks seen at the tip, the peer claiming for only one in three of them.
    for (int i = 0; i < WINDOW_BLOCKS; ++i) {
        net.gossip.OnTip(net.chain.Extend(net.rng), true);
        if (i % 3 == 0) net.Feed(*net.chain.Tip().pprev);
    }
    auto est{net.gossip.GetEstimate()};
    BOOST_CHECK_EQUAL(est.seen_at_tip, size_t(WINDOW_BLOCKS - SETTLED_DEPTH));
    BOOST_CHECK_GE(est.blocks, MIN_ESTIMATE_BLOCKS);
    BOOST_CHECK(!est.size);
    // Claims for every one: an estimate.
    for (int i = 0; i < WINDOW_BLOCKS; ++i) net.Block();
    est = net.gossip.GetEstimate();
    BOOST_CHECK_EQUAL(est.blocks, est.seen_at_tip);
    BOOST_REQUIRE(est.size);
    BOOST_CHECK(*est.size > 3 && *est.size < 30);
}

// A node that could not be polled relays claims but makes none.
BOOST_AUTO_TEST_CASE(a_node_that_does_not_claim) {
    FastRandomContext rng{true};
    Chain chain{20, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn(), /*claims=*/false};
    gossip.AddPeer(1);
    gossip.AddPeer(2);
    gossip.OnTip(chain.Tip(), true);
    for (const auto &m : gossip.GetMinima()) BOOST_CHECK(!m.min_id);
    BOOST_CHECK(sent.claims.empty());
    const auto deep{gossip.GetMinima().back()};
    BOOST_CHECK(gossip.OnClaim(1, MakeClaim(NewKey(), deep.block).value()) == ClaimResult::IMPROVED);
    // Passed on to the other peer
    BOOST_REQUIRE_EQUAL(sent.claims.size(), 1U);
    BOOST_CHECK_EQUAL(sent.claims[0].first, 2);
}

// R2c: replaying one valid claim that improves nothing has its proof checked
// at most once: never from a peer that was not added (one that did not
// advertise the service), once from one that was, which it makes a source.
BOOST_AUTO_TEST_CASE(a_replayed_claim_is_checked_at_most_once) {
    FastRandomContext rng{true};
    Chain chain{WINDOW_BLOCKS, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn()};
    gossip.OnTip(chain.Tip(), true);
    const auto deep{gossip.GetMinima().back()};
    Claim worse{*MakeClaim(NewKey(), deep.block)};
    while (ClaimId(worse.gamma) < *deep.min_id) worse = *MakeClaim(NewKey(), deep.block);
    constexpr int N{50};
    // (a) Not added: ignored, nothing checked, not even counted as received.
    for (int i = 0; i < N; ++i) BOOST_CHECK(gossip.OnClaim(7, worse) == ClaimResult::UNKNOWN_PEER);
    // A broken proof from it is not checked either, so not the sender's fault.
    Claim broken{worse};
    broken.s[31] ^= 1;
    BOOST_CHECK(gossip.OnClaim(7, broken) == ClaimResult::UNKNOWN_PEER);
    BOOST_CHECK_EQUAL(gossip.m_checked.load(), 0U);
    BOOST_CHECK_EQUAL(gossip.m_received.load(), 0U);
    // (b) Added: checked once, then it is a source and the rest are not.
    gossip.AddPeer(1);
    for (int i = 0; i < N; ++i) BOOST_CHECK(gossip.OnClaim(1, worse) == ClaimResult::NOT_IMPROVED);
    BOOST_CHECK_EQUAL(gossip.m_checked.load(), 1U);
    BOOST_CHECK_EQUAL(gossip.m_received.load(), uint64_t(N));
    // A gone peer is not heard again.
    gossip.RemovePeer(1);
    BOOST_CHECK(gossip.OnClaim(1, worse) == ClaimResult::UNKNOWN_PEER);
    BOOST_CHECK_EQUAL(gossip.m_checked.load(), 1U);
}

// A peer can make keys and send its claims for a block largest id first, so
// that each improves on the last: each would have its proof checked and be
// passed on to every other peer. A peer has a bounded number of claims
// checked per tip.
BOOST_AUTO_TEST_CASE(a_peer_has_few_claims_checked_per_tip) {
    FastRandomContext rng{true};
    Chain chain{WINDOW_BLOCKS, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn(), /*claims=*/false};
    gossip.AddPeer(1);
    gossip.AddPeer(2);
    gossip.OnTip(chain.Tip(), true);
    const BlockHash block{gossip.GetMinima()[10].block};
    const size_t budget{MAX_PEER_CHECKS_PER_TIP};
    std::vector<Claim> claims;
    for (size_t i = 0; i < 3 * budget; ++i) {
        claims.push_back(*MakeClaim(NewKey(), block));
    }
    std::sort(claims.begin(), claims.end(), [](const Claim &a, const Claim &b) {
        return ClaimId(b.gamma) < ClaimId(a.gamma);
    });
    for (size_t i = 0; i < claims.size(); ++i) {
        BOOST_CHECK(gossip.OnClaim(1, claims[i]) ==
                    (i < budget ? ClaimResult::IMPROVED
                                : ClaimResult::OVER_BUDGET));
    }
    BOOST_CHECK_EQUAL(gossip.m_checked.load(), budget);
    // Each checked one improved the block and went to the other peer.
    BOOST_CHECK_EQUAL(sent.claims.size(), budget);
    // At the next tip the peer is heard again.
    gossip.OnTip(chain.Extend(rng), true);
    const uint64_t checked{gossip.m_checked.load()};
    const Claim better{ClaimBelow(block, ClaimId(claims[budget - 1].gamma))};
    BOOST_CHECK(gossip.OnClaim(1, better) == ClaimResult::IMPROVED);
    BOOST_CHECK_EQUAL(gossip.m_checked.load(), checked + 1);
}

// The budget of an inbound peer is its network group's, and lasts the tip:
// reconnecting, or connecting again from the same group, does not renew it.
// A peer of another group, or an outbound peer, has its own.
BOOST_AUTO_TEST_CASE(claim_budget_is_per_group_for_inbound_peers) {
    FastRandomContext rng{true};
    Chain chain{WINDOW_BLOCKS, rng};
    Sent sent;
    Gossip gossip{NewKey(), sent.Fn(), /*claims=*/false};
    constexpr uint64_t GROUP{0x1234}, OTHER{0x5678};
    gossip.AddPeer(1, /*inbound=*/true, GROUP);
    gossip.OnTip(chain.Tip(), true);
    const BlockHash block{gossip.GetMinima()[10].block};
    const size_t budget{MAX_PEER_CHECKS_PER_TIP};
    std::vector<Claim> claims;
    for (size_t i = 0; i < budget + 8; ++i) {
        claims.push_back(*MakeClaim(NewKey(), block));
    }
    std::sort(claims.begin(), claims.end(), [](const Claim &a, const Claim &b) {
        return ClaimId(b.gamma) < ClaimId(a.gamma);
    });
    size_t next{0};
    for (; next < budget; ++next) {
        BOOST_CHECK(gossip.OnClaim(1, claims[next]) == ClaimResult::IMPROVED);
    }
    BOOST_CHECK(gossip.OnClaim(1, claims[next]) == ClaimResult::OVER_BUDGET);
    // Reconnected, and a second connection from the group.
    gossip.RemovePeer(1);
    gossip.AddPeer(2, /*inbound=*/true, GROUP);
    gossip.AddPeer(3, /*inbound=*/true, GROUP);
    BOOST_CHECK(gossip.OnClaim(2, claims[next]) == ClaimResult::OVER_BUDGET);
    BOOST_CHECK(gossip.OnClaim(3, claims[next]) == ClaimResult::OVER_BUDGET);
    BOOST_CHECK_EQUAL(gossip.m_checked.load(), budget);
    // Others are heard.
    gossip.AddPeer(4, /*inbound=*/true, OTHER);
    BOOST_CHECK(gossip.OnClaim(4, claims[next++]) == ClaimResult::IMPROVED);
    gossip.AddPeer(5, /*inbound=*/false, GROUP);
    BOOST_CHECK(gossip.OnClaim(5, claims[next++]) == ClaimResult::IMPROVED);
    // And the group again at the next tip.
    gossip.OnTip(chain.Extend(rng), true);
    BOOST_CHECK(gossip.OnClaim(2, claims[next++]) == ClaimResult::IMPROVED);
}

BOOST_AUTO_TEST_SUITE_END()
