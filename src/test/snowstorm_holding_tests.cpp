// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snowstorm_holding.h>

#include <lotus_v2/transaction.h>
#include <core_memusage.h>
#include <memusage.h>
#include <primitives/transaction.h>
#include <primitives/v2_outputs.h>
#include <script/script.h>
#include <random.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <optional>
#include <set>
#include <vector>

using node::SnowstormHolding;

namespace {

TxId TxIdOf(uint8_t n) {
    uint256 value;
    *value.begin() = n;
    return TxId{value};
}

/** A body spending these outpoints, one output, of about `pad` bytes. */
CTransactionRef Body(std::vector<COutPoint> inputs, uint32_t salt = 0, size_t pad = 100) {
    CMutableTransaction mtx;
    mtx.nLockTime = salt;
    for (const auto &in : inputs) mtx.vin.emplace_back(in);
    const std::vector<uint8_t> script(pad, 0x51);
    mtx.vout.emplace_back(SATOSHI, CScript(script.begin(), script.end()));
    return MakeTransactionRef(std::move(mtx));
}

/**
 * A native body: its TxId leaves out the witness, so another `witness` gives a
 * variant, with the same TxId, inputs and outputs and another hash.
 */
CTransactionRef Native(std::vector<COutPoint> inputs, uint8_t witness, uint32_t salt = 0,
                       size_t outputs = 1) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    mtx.nLockTime = salt;
    for (const auto &in : inputs) {
        CTxIn txin{in};
        txin.nFlags = 1;
        lotus::v2::BranchWitness branch;
        branch.script = {V2_OP_TRUE};
        branch.arguments = {{witness}};
        txin.vWitnesses = {branch};
        mtx.vin.push_back(std::move(txin));
    }
    for (size_t n{0}; n < outputs; ++n) mtx.vout.push_back(OpTrueOutput(SATOSHI));
    return MakeTransactionRef(std::move(mtx));
}

void Add(SnowstormHolding &set, const CTransactionRef &tx, Amount fee, NodeId donor = 1) {
    static uint64_t next_id{0};
    SnowstormHolding::Body body;
    body.tx = tx;
    body.entry_id = ++next_id;
    body.fee = fee;
    body.first_donor = donor;
    set.Insert(std::move(body));
}

const auto NOT_FROZEN{[](const SnowstormHolding::Key &) { return false; }};
const auto NOT_NAMED{[](const SnowstormHolding::Key &, uint64_t) { return false; }};

SnowstormHolding::Limits Small(size_t bodies) {
    SnowstormHolding::Limits limits;
    limits.max_bodies = bodies;
    return limits;
}

} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_holding_tests)

BOOST_AUTO_TEST_CASE(limits_follow_the_set_size) {
    BOOST_CHECK_EQUAL(SnowstormHolding::LimitsFor(64).max_bodies, 16U);
    BOOST_CHECK_EQUAL(SnowstormHolding::LimitsFor(64).max_per_donor, 4U);
    BOOST_CHECK_EQUAL(SnowstormHolding::LimitsFor(1 << 20).max_bodies, 131072U);
    BOOST_CHECK_EQUAL(SnowstormHolding::LimitsFor(1 << 20).max_per_donor, 16384U);
}

BOOST_AUTO_TEST_CASE(outpoint_limit_frees_a_place_and_lists_only_the_full_outpoint) {
    // §1.5 item 11: at most 3 bodies in the pool at once per spent outpoint,
    // the mempool's included, and a body that leaves frees its place.
    SnowstormHolding set{Small(16)};
    const COutPoint full{TxIdOf(1), 0};
    const COutPoint open{TxIdOf(2), 0};
    const auto mempool_body{Body({full}, 1)};
    set.OnMempoolAdd(mempool_body, 1);
    const auto second{Body({full}, 2)};
    const auto third{Body({full}, 3)};
    BOOST_CHECK(set.OutpointsAtLimit(*second).empty());
    Add(set, second, 100 * SATOSHI);
    BOOST_CHECK(set.OutpointsAtLimit(*third).empty());
    Add(set, third, 100 * SATOSHI);

    const auto fourth{Body({open, full}, 4)};
    const auto over{set.OutpointsAtLimit(*fourth)};
    BOOST_REQUIRE_EQUAL(over.size(), 1U);
    BOOST_CHECK(over[0] == full);
    // A body already in the pool takes no other place.
    BOOST_CHECK(set.OutpointsAtLimit(*second).empty());
    // A held spender leaving frees a place, and the fourth fits.
    BOOST_CHECK(set.Remove(SnowstormHolding::KeyOf(*second)));
    BOOST_CHECK(set.OutpointsAtLimit(*fourth).empty());
    Add(set, fourth, 100 * SATOSHI);
    BOOST_CHECK_EQUAL(set.OutpointsAtLimit(*Body({full}, 5)).size(), 1U);
    // So does the mempool's body leaving.
    set.OnMempoolRemove(*mempool_body);
    BOOST_CHECK(set.OutpointsAtLimit(*Body({full}, 5)).empty());
}

BOOST_AUTO_TEST_CASE(a_full_set_displaces_named_then_cheaper_never_frozen) {
    SnowstormHolding set{Small(3)};
    const auto cheap{Body({COutPoint{TxIdOf(1), 0}})};
    const auto middle{Body({COutPoint{TxIdOf(2), 0}})};
    const auto dear{Body({COutPoint{TxIdOf(3), 0}})};
    Add(set, cheap, 100 * SATOSHI);
    Add(set, middle, 200 * SATOSHI);
    Add(set, dear, 300 * SATOSHI);
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const size_t size{cheap->GetTotalSize()};

    // Below everything held, and nothing named: no room.
    BOOST_CHECK(!set.PlanRoom(size, 50 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED));
    // Above the cheapest, it goes.
    auto plan{set.PlanRoom(size, 150 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED)};
    BOOST_REQUIRE(plan);
    BOOST_REQUIRE_EQUAL(plan->size(), 1U);
    BOOST_CHECK((*plan)[0] == key(cheap));
    // A named body goes first, whatever its rate and the new body's.
    const auto name_dear{[&](const SnowstormHolding::Key &k, uint64_t) { return k == key(dear); }};
    plan = set.PlanRoom(size, 50 * SATOSHI, {}, NOT_FROZEN, name_dear);
    BOOST_REQUIRE(plan);
    BOOST_CHECK((*plan)[0] == key(dear));
    // A frozen body stays, so the next cheapest goes.
    const auto freeze_cheap{[&](const SnowstormHolding::Key &k) { return k == key(cheap); }};
    plan = set.PlanRoom(size, 250 * SATOSHI, {}, freeze_cheap, NOT_NAMED);
    BOOST_REQUIRE(plan);
    BOOST_CHECK((*plan)[0] == key(middle));
    // So does a new body's own ancestor.
    const auto own_cheap{[&](const SnowstormHolding::Key &k) { return k == key(cheap); }};
    plan = set.PlanRoom(size, 250 * SATOSHI, own_cheap, NOT_FROZEN, NOT_NAMED);
    BOOST_REQUIRE(plan);
    BOOST_CHECK((*plan)[0] == key(middle));
}

BOOST_AUTO_TEST_CASE(a_plan_walks_each_held_body_about_once) {
    // A held chain whose leaf is frozen, cheapest at the top: each body's cone
    // reaches the leaf, so none can go. Walking each cone afresh would visit
    // about N*N/2 bodies under the consensus locks.
    constexpr size_t N{60};
    SnowstormHolding set{Small(N + 1)};
    std::vector<CTransactionRef> chain{Body({COutPoint{TxIdOf(1), 0}})};
    for (size_t n{1}; n < N; ++n) chain.push_back(Body({COutPoint{chain.back()->GetId(), 0}}));
    for (size_t n{0}; n < N; ++n) Add(set, chain[n], int64_t(100 + n) * SATOSHI);
    const auto other{Body({COutPoint{TxIdOf(2), 0}})};
    Add(set, other, 1000 * SATOSHI);
    const auto leaf{SnowstormHolding::KeyOf(*chain.back())};
    const auto frozen{[&](const SnowstormHolding::Key &k) { return k == leaf; }};
    const uint64_t before{set.PlanVisits()};
    const auto plan{set.PlanRoom(other->GetTotalSize(), 2000 * SATOSHI, {}, frozen, NOT_NAMED)};
    BOOST_REQUIRE(plan);
    BOOST_REQUIRE_EQUAL(plan->size(), 1U);
    BOOST_CHECK((*plan)[0] == SnowstormHolding::KeyOf(*other));
    BOOST_CHECK_LE(set.PlanVisits() - before, 3 * N);
}

BOOST_AUTO_TEST_CASE(evicting_a_parent_takes_its_held_descendants_children_first) {
    SnowstormHolding set{Small(3)};
    const auto parent{Body({COutPoint{TxIdOf(1), 0}})};
    const auto child{Body({COutPoint{parent->GetId(), 0}})};
    const auto grandchild{Body({COutPoint{child->GetId(), 0}})};
    Add(set, parent, 100 * SATOSHI);
    Add(set, child, 900 * SATOSHI);
    Add(set, grandchild, 900 * SATOSHI);
    BOOST_CHECK_EQUAL(set.HeldAncestors(*grandchild).size(), 2U);
    const auto plan{set.PlanRoom(parent->GetTotalSize(), 500 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED)};
    BOOST_REQUIRE(plan);
    BOOST_REQUIRE_EQUAL(plan->size(), 3U);
    BOOST_CHECK((*plan)[0] == SnowstormHolding::KeyOf(*grandchild));
    BOOST_CHECK((*plan)[2] == SnowstormHolding::KeyOf(*parent));
    // A frozen descendant keeps the whole cone.
    const auto keep{[&](const SnowstormHolding::Key &k) {
        return k == SnowstormHolding::KeyOf(*child);
    }};
    BOOST_CHECK(!set.PlanRoom(parent->GetTotalSize(), 500 * SATOSHI, {}, keep, NOT_NAMED));
}

BOOST_AUTO_TEST_CASE(a_plan_counts_a_bodys_entries_in_the_map) {
    // §1.5 item 11: an outpoint's entry in the map is charged with the usage
    // of the body spending it, so a plan fits the entries as well as the body.
    std::vector<COutPoint> inputs;
    for (uint32_t n{0}; n < 64; ++n) inputs.emplace_back(TxIdOf(1), n);
    const auto wide{Body(inputs)};
    const auto narrow{Body({inputs[0]}, 1)};
    const size_t entry{memusage::MallocUsage(sizeof(memusage::unordered_node<
                                             std::pair<const COutPoint, std::vector<TxHash>>>))};
    BOOST_CHECK_GE(SnowstormHolding::UsageOf(*wide),
                   RecursiveDynamicUsage(*wide) + 64 * entry);
    BOOST_CHECK_GE(SnowstormHolding::UsageOf(*wide) - SnowstormHolding::UsageOf(*narrow),
                   63 * entry);
    SnowstormHolding set{Small(16)};
    const size_t empty{set.Usage()};
    Add(set, wide, 100 * SATOSHI);
    BOOST_CHECK_GE(set.Usage() - empty, SnowstormHolding::UsageOf(*wide));
}

BOOST_AUTO_TEST_CASE(an_outpoints_entry_lives_while_a_body_spends_it) {
    // §1.5 item 11: an entry lives exactly as long as some body in the pool,
    // held or in the mempool part, spends its outpoint, with no persistence
    // to the tip.
    SnowstormHolding set{Small(16)};
    const size_t empty{set.Usage()};
    std::vector<COutPoint> inputs;
    for (uint32_t n{0}; n < 64; ++n) inputs.emplace_back(TxIdOf(1), n);
    const auto held{Body(inputs)};
    const auto mempool_body{Body({inputs[0]}, 1)};
    Add(set, held, 100 * SATOSHI);
    set.OnMempoolAdd(mempool_body, 7);
    BOOST_CHECK_EQUAL(set.MapSize(), 64U);
    // The held body leaves: only the outpoint the mempool's body spends stays.
    BOOST_CHECK(set.Remove(SnowstormHolding::KeyOf(*held)));
    BOOST_CHECK_EQUAL(set.MapSize(), 1U);
    BOOST_CHECK_EQUAL(set.Usage(), empty);
    set.OnMempoolRemove(*mempool_body);
    BOOST_CHECK_EQUAL(set.MapSize(), 0U);
    BOOST_CHECK(set.OutpointsAtLimit(*Body({inputs[0]}, 2)).empty());
}

BOOST_AUTO_TEST_CASE(a_mempool_part_bodys_entries_count_in_its_usage) {
    // §1.5 item 11: an entry is charged with the usage of the body spending
    // it, so a mempool-part body's entries in the map, and its node in the
    // pool, count in the mempool part's usage rather than holding's.
    SnowstormHolding set{Small(16)};
    const size_t empty{set.Usage()};
    std::vector<COutPoint> inputs;
    for (uint32_t n{0}; n < 64; ++n) inputs.emplace_back(TxIdOf(1), n);
    const auto wide{Body(inputs)};
    const auto narrow{Body({COutPoint{TxIdOf(2), 0}}, 1)};
    const size_t entry{memusage::MallocUsage(sizeof(memusage::unordered_node<
                                             std::pair<const COutPoint, std::vector<TxHash>>>))};
    BOOST_CHECK_GE(SnowstormHolding::MempoolUsageOf(*wide), 64 * entry);
    BOOST_CHECK_EQUAL(set.MempoolPartUsage(), 0U);
    set.OnMempoolAdd(wide, 1);
    set.OnMempoolAdd(narrow, 2);
    const size_t both{SnowstormHolding::MempoolUsageOf(*wide) +
                      SnowstormHolding::MempoolUsageOf(*narrow)};
    BOOST_CHECK_EQUAL(set.MempoolPartUsage(), both);
    BOOST_CHECK_EQUAL(set.Usage(), empty);
    // The same body again adds nothing, and a held body is holding's.
    set.OnMempoolAdd(wide, 1);
    Add(set, Body({COutPoint{TxIdOf(3), 0}}, 3), 100 * SATOSHI);
    BOOST_CHECK_EQUAL(set.MempoolPartUsage(), both);
    // A body leaving takes its charge with it.
    set.OnMempoolRemove(*wide);
    BOOST_CHECK_EQUAL(set.MempoolPartUsage(), SnowstormHolding::MempoolUsageOf(*narrow));
    set.OnMempoolClear();
    BOOST_CHECK_EQUAL(set.MempoolPartUsage(), 0U);
}

BOOST_AUTO_TEST_CASE(size_limit_counts_bytes_too) {
    auto limits{Small(100)};
    const auto big{Body({COutPoint{TxIdOf(1), 0}}, 0, 900)};
    limits.max_bytes = big->GetTotalSize() + 10;
    SnowstormHolding set{limits};
    Add(set, big, 100 * SATOSHI);
    BOOST_CHECK(!set.PlanRoom(big->GetTotalSize(), 50 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED));
    BOOST_CHECK(set.PlanRoom(10, 50 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED));
    BOOST_CHECK(!set.PlanRoom(limits.max_bytes + 1, 900000 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED));
}

BOOST_AUTO_TEST_CASE(donors_are_counted_while_bodies_stay) {
    auto limits{Small(100)};
    limits.max_per_donor = 2;
    SnowstormHolding set{limits};
    const auto first{Body({COutPoint{TxIdOf(1), 0}})};
    Add(set, first, SATOSHI, 7);
    BOOST_CHECK(!set.DonorAtLimit(7));
    Add(set, Body({COutPoint{TxIdOf(2), 0}}), SATOSHI, 7);
    BOOST_CHECK(set.DonorAtLimit(7));
    BOOST_CHECK(!set.DonorAtLimit(8));
    set.Remove(SnowstormHolding::KeyOf(*first));
    BOOST_CHECK(!set.DonorAtLimit(7));
}

BOOST_AUTO_TEST_CASE(script_budget_prefers_a_higher_fee_rate_and_refills) {
    auto limits{Small(16)};
    limits.budget_rate = 80;
    limits.donor_rate_divisor = 8;
    SnowstormHolding set{limits};
    const int64_t floor{1000};
    const Amount low{100 * SATOSHI};
    const Amount high{800 * SATOSHI};
    // A donor gets a tenth-of-a-second burst here: 10 at the floor.
    for (int i{0}; i < 10; ++i) {
        BOOST_CHECK(set.ChargeScripts(1, low, 100, 1, floor, 0));
    }
    BOOST_CHECK(!set.ChargeScripts(1, low, 100, 1, floor, 0));
    // Refused charges cost nothing, and another donor still has its own.
    BOOST_CHECK(set.ChargeScripts(2, low, 100, 1, floor, 0));
    // An eighth at 8x the floor, which fits where a floor body doesn't.
    SnowstormHolding other{limits};
    for (int i{0}; i < 80; ++i) {
        BOOST_CHECK(other.ChargeScripts(3, high, 100, 1, floor, 0));
    }
    BOOST_CHECK(!other.ChargeScripts(3, high, 100, 1, floor, 0));
    // More inputs cost more, up to a full bucket.
    SnowstormHolding wide{limits};
    BOOST_CHECK(wide.ChargeScripts(4, low, 100, 10, floor, 0));
    // It refills with time, up to one second's worth.
    BOOST_CHECK(!wide.ChargeScripts(4, low, 100, 1, floor, 0));
    BOOST_CHECK(wide.ChargeScripts(4, low, 100, 10, floor, 2000000));
    BOOST_CHECK(!wide.ChargeScripts(4, low, 100, 1, floor, 2000000));
    // The node's rate caps what donors can take together.
    SnowstormHolding node{limits};
    int charged{0};
    for (NodeId donor{0}; donor < 100; ++donor) {
        charged += node.ChargeScripts(donor, low, 100, 1, floor, 0);
    }
    BOOST_CHECK_EQUAL(charged, 80);
}

BOOST_AUTO_TEST_CASE(a_short_script_budget_says_whose_bucket) {
    auto limits{Small(16)};
    limits.budget_rate = 80;
    limits.donor_rate_divisor = 8;
    const int64_t floor{1000};
    const Amount low{100 * SATOSHI};
    // One donor runs out of its own bucket while the node's has room.
    SnowstormHolding set{limits};
    for (int i{0}; i < 10; ++i) BOOST_CHECK(set.ChargeScripts(1, low, 100, 1, floor, 0));
    bool node_short{true};
    BOOST_CHECK(!set.ChargeScripts(1, low, 100, 1, floor, 0, &node_short));
    BOOST_CHECK(!node_short);
    // Many donors together empty the node's bucket.
    SnowstormHolding node{limits};
    for (NodeId donor{0}; donor < 8; ++donor) {
        for (int i{0}; i < 10; ++i) BOOST_CHECK(node.ChargeScripts(donor, low, 100, 1, floor, 0));
    }
    node_short = false;
    BOOST_CHECK(!node.ChargeScripts(100, low, 100, 1, floor, 0, &node_short));
    BOOST_CHECK(node_short);
}

BOOST_AUTO_TEST_CASE(a_short_bucket_says_when_it_has_room_for_the_charge) {
    // §1.5 item 11: a bucket has room again once refilled to the refused charge.
    auto limits{Small(16)};
    limits.budget_rate = 80;
    limits.donor_rate_divisor = 8;
    const int64_t floor{1000};
    const Amount low{100 * SATOSHI};
    SnowstormHolding set{limits};
    // The donor's bucket holds 10 and refills at 10 a second.
    for (int i{0}; i < 10; ++i) BOOST_CHECK(set.ChargeScripts(1, low, 100, 1, floor, 0));
    int64_t room_at{-1};
    BOOST_CHECK(!set.ChargeScripts(1, low, 100, 2, floor, 0, nullptr, &room_at));
    // A charge of 2 takes 0.2 s to refill.
    BOOST_CHECK_EQUAL(room_at, 200000);
    BOOST_CHECK(!set.ChargeScripts(1, low, 100, 2, floor, 199999));
    BOOST_CHECK(set.ChargeScripts(1, low, 100, 2, floor, 200010));
}

BOOST_AUTO_TEST_CASE(a_charge_over_a_bucket_is_capped_at_a_full_bucket) {
    // Contract v5.16: a charge larger than a bucket would otherwise never fit.
    auto limits{Small(16)};
    limits.budget_rate = 80;
    limits.donor_rate_divisor = 8;
    const int64_t floor{1000};
    const Amount low{100 * SATOSHI};
    SnowstormHolding set{limits};
    // The donor's bucket holds 10. A charge of 11 takes the full bucket.
    BOOST_CHECK(set.ChargeScripts(1, low, 100, 11, floor, 0));
    int64_t room_at{-1};
    BOOST_CHECK(!set.ChargeScripts(1, low, 100, 11, floor, 0, nullptr, &room_at));
    // It waits for the bucket to fill again, a second.
    BOOST_CHECK_EQUAL(room_at, 1000000);
    BOOST_CHECK(!set.ChargeScripts(1, low, 100, 11, floor, 999000));
    BOOST_CHECK(set.ChargeScripts(1, low, 100, 11, floor, 1000010));
}

BOOST_AUTO_TEST_CASE(the_map_lists_every_spender_in_both_parts) {
    // §1.5 item 11: one lookup finds every body in the pool spending an outpoint.
    SnowstormHolding set{Small(16)};
    const COutPoint shared{TxIdOf(1), 0};
    const auto in_mempool{Body({shared})};
    const auto held_a{Body({shared, COutPoint{TxIdOf(2), 0}})};
    const auto held_b{Body({shared, COutPoint{TxIdOf(3), 0}})};
    set.OnMempoolAdd(in_mempool, 1000);
    Add(set, held_a, SATOSHI);
    Add(set, held_b, SATOSHI);
    const auto *spenders{set.SpendersOf(shared)};
    BOOST_REQUIRE(spenders);
    BOOST_CHECK_EQUAL(spenders->size(), 3U);
    BOOST_CHECK(set.MapMatches({in_mempool}));
    BOOST_CHECK(!set.MapMatches({}));
    // Leaving either part takes its entries out, and an empty entry goes.
    set.Remove(SnowstormHolding::KeyOf(*held_b));
    BOOST_CHECK(!set.SpendersOf(COutPoint{TxIdOf(3), 0}));
    BOOST_CHECK_EQUAL(set.SpendersOf(shared)->size(), 2U);
    set.OnMempoolRemove(*in_mempool);
    BOOST_CHECK_EQUAL(set.SpendersOf(shared)->size(), 1U);
    BOOST_CHECK(set.SpendersOf(shared)->front().held);
    BOOST_CHECK(set.MapMatches({}));
    // A clear of the mempool keeps the held entries, and a tip drops them.
    set.OnMempoolAdd(in_mempool, 1000);
    set.OnMempoolClear();
    BOOST_CHECK(set.MapMatches({}));
    set.ClearForTip();
    BOOST_CHECK_EQUAL(set.MapSize(), 0U);
}

BOOST_AUTO_TEST_CASE(links_join_parents_and_children_in_both_parts) {
    // §1.5 item 11: for each body in the pool, its parents and children there.
    SnowstormHolding set{Small(16)};
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const auto parent{Body({COutPoint{TxIdOf(1), 0}})};
    const auto held_child{Body({COutPoint{parent->GetId(), 0}, COutPoint{TxIdOf(2), 0}})};
    const auto grandchild{Body({COutPoint{held_child->GetId(), 0}})};
    set.OnMempoolAdd(parent, 1000);
    Add(set, held_child, SATOSHI);
    Add(set, grandchild, SATOSHI);
    BOOST_CHECK(set.FindNode(key(held_child))->parents == std::vector{key(parent)});
    BOOST_CHECK(set.ChildrenOf(key(parent)) == std::vector{key(held_child)});
    BOOST_CHECK(set.ChildAfter(key(held_child), std::nullopt) == key(grandchild));
    BOOST_CHECK(!set.ChildAfter(key(held_child), key(grandchild)));
    BOOST_CHECK(set.HeldParents(*grandchild).front()->tx == held_child);
    BOOST_CHECK(set.MapMatches({parent}));
    // A parent leaving for a block leaves its child, without the link.
    set.OnMempoolRemove(*parent);
    BOOST_CHECK(set.FindNode(key(held_child))->parents.empty());
    BOOST_CHECK(set.MapMatches({}));
    // Coming back in a reorg under its child, it's linked again.
    set.OnMempoolAdd(parent, 1001);
    BOOST_CHECK(set.FindNode(key(held_child))->parents == std::vector{key(parent)});
    BOOST_CHECK(set.MapMatches({parent}));
    BOOST_CHECK_EQUAL(set.PoolSize(), 3U);
}

BOOST_AUTO_TEST_CASE(a_child_of_variants_links_to_one) {
    // §1.5 item 11, variants: the mempool part's, else the earliest held.
    const auto mempool_variant{Native({COutPoint{TxIdOf(1), 0}}, 1)};
    const auto held_early{Native({COutPoint{TxIdOf(1), 0}}, 2)};
    const auto held_late{Native({COutPoint{TxIdOf(1), 0}}, 3)};
    BOOST_REQUIRE(mempool_variant->GetId() == held_early->GetId());
    BOOST_REQUIRE(mempool_variant->GetHash() != held_early->GetHash());
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const auto child{Body({COutPoint{held_early->GetId(), 0}})};
    {
        SnowstormHolding set{Small(16)};
        Add(set, held_early, SATOSHI);
        Add(set, held_late, SATOSHI);
        set.OnMempoolAdd(mempool_variant, 1000);
        BOOST_CHECK(set.ParentLinksFor(*child) == std::vector{key(mempool_variant)});
        BOOST_CHECK(set.HeldParents(*child).empty());
        BOOST_CHECK_EQUAL(set.Variants(child->vin[0].prevout.GetTxId())->size(), 3U);
    }
    {
        SnowstormHolding set{Small(16)};
        Add(set, held_early, SATOSHI);
        Add(set, held_late, SATOSHI);
        BOOST_CHECK(set.ParentLinksFor(*child) == std::vector{key(held_early)});
        Add(set, child, SATOSHI);
        // Its link stays with the variant it took, and the other has no child.
        BOOST_CHECK(set.ChildrenOf(key(held_early)) == std::vector{key(child)});
        BOOST_CHECK(set.ChildrenOf(key(held_late)).empty());
        BOOST_CHECK(set.WithDescendants(key(held_late)) == std::vector{key(held_late)});
        BOOST_CHECK(set.MapMatches({}));
    }
}

BOOST_AUTO_TEST_CASE(a_cone_comes_parents_first_across_branches) {
    // R -> A -> X -> Y -> C and R -> B -> C: a walk by levels reaches C from B
    // before Y, its other parent. Removal takes a cone in reverse, children
    // first, so the cone must put every parent before its children.
    SnowstormHolding set{Small(16)};
    const auto r{Body({COutPoint{TxIdOf(1), 0}})};
    const auto a{Body({COutPoint{r->GetId(), 0}})};
    const auto b{Body({COutPoint{r->GetId(), 1}})};
    const auto x{Body({COutPoint{a->GetId(), 0}})};
    const auto y{Body({COutPoint{x->GetId(), 0}})};
    const auto c{Body({COutPoint{y->GetId(), 0}, COutPoint{b->GetId(), 0}})};
    std::map<TxId, CTransactionRef> by_id;
    for (const auto &tx : {r, a, b, x, y, c}) {
        Add(set, tx, SATOSHI);
        by_id[tx->GetId()] = tx;
    }
    const auto cone{set.WithDescendants(SnowstormHolding::KeyOf(*r))};
    BOOST_REQUIRE_EQUAL(cone.size(), 6U);
    BOOST_CHECK(cone[0] == SnowstormHolding::KeyOf(*r));
    std::map<TxId, size_t> at;
    for (size_t i{0}; i < cone.size(); ++i) at[cone[i].txid] = i;
    for (size_t i{0}; i < cone.size(); ++i) {
        for (const CTxIn &in : by_id.at(cone[i].txid)->vin) {
            const auto parent{at.find(in.prevout.GetTxId())};
            if (parent != at.end()) BOOST_CHECK_LT(parent->second, i);
        }
    }
}

BOOST_AUTO_TEST_CASE(a_persistent_set_keeps_old_copies_and_reads_in_steps) {
    struct Less {
        bool operator()(int a, int b) const { return a < b; }
    };
    struct Priority {
        uint64_t operator()(int k) const { return uint64_t(k) * 0x9e3779b97f4a7c15ULL; }
    };
    node::PersistentSet<int, Less, Priority> a;
    for (int k : {5, 1, 9, 3, 7}) BOOST_CHECK(a.insert(k));
    BOOST_CHECK(!a.insert(3));
    auto b{a};
    BOOST_CHECK(b.SameAs(a));
    BOOST_CHECK(b.insert(4));
    BOOST_CHECK(!a.contains(4));
    BOOST_CHECK(b.contains(4));
    BOOST_CHECK_EQUAL(a.size(), 5U);
    BOOST_CHECK_EQUAL(b.size(), 6U);
    std::vector<int> read;
    size_t at{0};
    while (at < b.size()) at += b.ForEach(at, 2, [&](int k) { read.push_back(k); });
    BOOST_CHECK((read == std::vector<int>{1, 3, 4, 5, 7, 9}));
}

using Status = SnowstormHolding::AncestryResult::Status;
constexpr size_t NO_WALK_LIMIT{std::numeric_limits<size_t>::max()};

BOOST_AUTO_TEST_CASE(a_held_chain_nests_its_ancestry_sets) {
    // §1.5 item 11, incremental structure: a chain merges nothing.
    SnowstormHolding set{Small(16)};
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const auto mempool_parent{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(mempool_parent, 1000);
    auto tip{Body({COutPoint{mempool_parent->GetId(), 0}})};
    Add(set, tip, SATOSHI);
    for (int depth{1}; depth < 6; ++depth) {
        const auto next{Body({COutPoint{tip->GetId(), 0}})};
        const auto built{set.BuildAncestry(*next, NO_WALK_LIMIT)};
        BOOST_CHECK(built.status == Status::OK);
        BOOST_CHECK_EQUAL(built.merged, 0U);
        BOOST_CHECK_EQUAL(built.set->size(), size_t(depth) + 2);
        BOOST_CHECK(built.set->contains(key(mempool_parent)));
        Add(set, next, SATOSHI);
        tip = next;
    }
    BOOST_CHECK(set.AncestryOf(key(tip))->contains(key(mempool_parent)));
    BOOST_CHECK(set.MapMatches({mempool_parent}));
}

/** Run a body's progress to the end in steps of `units`, returning the largest step. */
size_t StepToEnd(SnowstormHolding &set, SnowstormHolding::Progress &progress, size_t units,
                 size_t walk_limit = std::numeric_limits<size_t>::max()) {
    size_t largest{0};
    while (progress.stage != SnowstormHolding::Progress::Stage::DONE) {
        largest = std::max(largest, set.Advance(progress, units, walk_limit));
    }
    return largest;
}

/** Hold a body with the ancestry its finished progress built, then end the progress. */
void HoldFrom(SnowstormHolding &set, SnowstormHolding::Progress &progress, uint64_t entry_id) {
    BOOST_REQUIRE(set.Revalidate(progress));
    auto result{set.ResultOf(progress)};
    BOOST_REQUIRE(result.status == SnowstormHolding::AncestryResult::Status::OK);
    SnowstormHolding::Body body;
    body.tx = progress.tx;
    body.entry_id = entry_id;
    body.fee = SATOSHI;
    body.first_donor = 1;
    body.parents = std::move(result.parents);
    body.ancestry = std::move(result.set);
    body.walk_refs = std::move(result.walk_refs);
    const auto key{SnowstormHolding::KeyOf(*progress.tx)};
    BOOST_REQUIRE(set.Insert(std::move(body)));
    set.EndProgress(key);
}

std::vector<SnowstormHolding::Key> Members(const SnowstormHolding::Ancestry &set) {
    std::vector<SnowstormHolding::Key> members;
    set.ForEach(0, set.size(), [&](const SnowstormHolding::Key &k) { members.push_back(k); });
    return members;
}

BOOST_AUTO_TEST_CASE(a_walk_set_lives_while_a_progress_or_a_body_uses_it) {
    // §1.5 item 11, walk sets: one goes only with the last body that uses it,
    // and progress over several steps keeps it meanwhile.
    SnowstormHolding set{Small(16)};
    const uint256 tip{uint256::ONE};
    // A mempool chain of 20 under one mempool parent.
    auto top{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(top, 1000);
    std::vector<CTransactionRef> mempool{top};
    for (uint64_t n{1}; n < 20; ++n) {
        top = Body({COutPoint{top->GetId(), 0}});
        set.OnMempoolAdd(top, 1000 + n);
        mempool.push_back(top);
    }
    const SnowstormHolding::WalkRef walk{SnowstormHolding::KeyOf(*top), 1019};
    const auto first{Body({COutPoint{top->GetId(), 0}, COutPoint{TxIdOf(2), 0}})};
    auto &progress{set.ProgressFor(first, tip)};
    // The walk ends in an early step, and later steps still find the set.
    while (progress.stage == SnowstormHolding::Progress::Stage::SOURCES) {
        set.Advance(progress, 4, NO_WALK_LIMIT);
    }
    BOOST_CHECK_EQUAL(progress.walked, 20U);
    BOOST_CHECK_EQUAL(set.WalkSetUsers(walk), 1U);
    StepToEnd(set, progress, 4);
    BOOST_CHECK(set.MapMatches(mempool));
    HoldFrom(set, progress, 1);
    BOOST_CHECK_EQUAL(set.WalkSetUsers(walk), 1U);
    BOOST_CHECK(set.MapMatches(mempool));
    // A sibling walks nothing.
    const auto second{Body({COutPoint{top->GetId(), 0}, COutPoint{TxIdOf(3), 0}})};
    auto &sibling{set.ProgressFor(second, tip)};
    StepToEnd(set, sibling, 4);
    BOOST_CHECK_EQUAL(sibling.walked, 0U);
    BOOST_CHECK_EQUAL(set.WalkSetUsers(walk), 2U);
    BOOST_CHECK(set.MapMatches(mempool));
    // A progress that ends without a body gives its reference back.
    set.EndProgress(SnowstormHolding::KeyOf(*second));
    BOOST_CHECK_EQUAL(set.WalkSetUsers(walk), 1U);
    // A walk that passes its limit holds nothing once ended.
    const auto limited{Body({COutPoint{mempool[5]->GetId(), 0}}, 9)};
    auto &stopped{set.ProgressFor(limited, tip)};
    StepToEnd(set, stopped, 2, 3);
    BOOST_CHECK(set.ResultOf(stopped).status == Status::WALK_LIMIT);
    set.EndProgress(SnowstormHolding::KeyOf(*limited));
    BOOST_CHECK_EQUAL(set.WalkSetCount(), 1U);
    set.Remove(SnowstormHolding::KeyOf(*first));
    BOOST_CHECK_EQUAL(set.WalkSetCount(), 0U);
    BOOST_CHECK(set.MapMatches(mempool));
}

BOOST_AUTO_TEST_CASE(sets_walk_sets_and_progress_count_in_holdings_room) {
    // §1.5 item 11, steps, progress and commit: set nodes and walk sets count
    // against holding's room, and so does kept progress, until each ends.
    SnowstormHolding set{Small(16)};
    const uint256 tip{uint256::ONE};
    auto top{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(top, 1000);
    for (uint64_t n{1}; n < 200; ++n) {
        top = Body({COutPoint{top->GetId(), 0}});
        set.OnMempoolAdd(top, 1000 + n);
    }
    BOOST_CHECK_EQUAL(set.Usage(), 0U);
    const auto first{Body({COutPoint{top->GetId(), 0}, COutPoint{TxIdOf(2), 0}})};
    auto &progress{set.ProgressFor(first, tip)};
    while (progress.stage == SnowstormHolding::Progress::Stage::SOURCES) {
        set.Advance(progress, 16, NO_WALK_LIMIT);
    }
    // A walk of 200 bodies is at least 200 set nodes, and the progress keeps it.
    const size_t walking{set.Usage()};
    BOOST_CHECK_GT(walking, 0U);
    BOOST_CHECK_GE(set.SetNodeUsage(), 200 * sizeof(SnowstormHolding::Key));
    BOOST_CHECK_GT(set.ProgressUsage(), 0U);
    BOOST_CHECK_GT(walking, set.SetNodeUsage() + set.ProgressUsage());
    StepToEnd(set, progress, 16);
    HoldFrom(set, progress, 1);
    // The body holds its set and the walk set; the progress has ended.
    BOOST_CHECK_EQUAL(set.ProgressUsage(), 0U);
    BOOST_CHECK_GE(set.Usage(), SnowstormHolding::UsageOf(*first) + set.SetNodeUsage());
    // A second body over the same walk set adds little more than itself.
    const size_t one{set.Usage()};
    const auto second{Body({COutPoint{top->GetId(), 0}, COutPoint{TxIdOf(3), 0}})};
    auto &sibling{set.ProgressFor(second, tip)};
    StepToEnd(set, sibling, 16);
    HoldFrom(set, sibling, 2);
    BOOST_CHECK_LT(set.Usage() - one, (one - SnowstormHolding::UsageOf(*first)) / 2 +
                                          SnowstormHolding::UsageOf(*second));
    // When the last user goes, everything goes with it.
    set.Remove(SnowstormHolding::KeyOf(*second));
    set.Remove(SnowstormHolding::KeyOf(*first));
    BOOST_CHECK_EQUAL(set.WalkSetCount(), 0U);
    BOOST_CHECK_EQUAL(set.SetNodeUsage(), 0U);
    BOOST_CHECK_EQUAL(set.Usage(), 0U);
}

BOOST_AUTO_TEST_CASE(kept_progress_goes_only_to_more_charged_work_least_first) {
    // §1.5 item 11: kept progress is evictable only by more charged work. An
    // evictor's credit must exceed the progress's tokens, each eviction spends
    // them, and the least charged goes first.
    SnowstormHolding set{Small(16)};
    const uint256 tip{uint256::ONE};
    std::vector<SnowstormHolding::Key> keys;
    for (uint8_t n{0}; n < 3; ++n) {
        const auto tx{Body({COutPoint{TxIdOf(10 + n), 0}})};
        set.ProgressFor(tx, tip).tokens = 10 * (n + 1);
        keys.push_back(SnowstormHolding::KeyOf(*tx));
    }
    const SnowstormHolding::Key self{SnowstormHolding::KeyOf(*Body({COutPoint{TxIdOf(20), 0}}))};
    const auto plan{[&](uint64_t credit, size_t need) {
        SnowstormHolding::ProgressCredit made{credit, self, {}, 0};
        set.PlanProgressEvictions(made, need);
        return made;
    }};
    const size_t all{std::numeric_limits<size_t>::max()};
    // 25 buys the 10, and what's left of it isn't more than 20.
    auto made{plan(25, all)};
    BOOST_CHECK(made.evict == std::vector<SnowstormHolding::Key>{keys[0]});
    BOOST_CHECK_EQUAL(made.spent, 10U);
    BOOST_CHECK_EQUAL(made.credit, 15U);
    made = plan(31, all);
    BOOST_CHECK((made.evict == std::vector<SnowstormHolding::Key>{keys[0], keys[1]}));
    BOOST_CHECK_EQUAL(made.spent, 30U);
    // Equal credit buys nothing: the most charged walk is never evicted.
    BOOST_CHECK(plan(10, all).evict.empty());
    // No more than the room needs.
    BOOST_CHECK_EQUAL(plan(1000, 1).evict.size(), 1U);
    // Never the evictor's own.
    made = SnowstormHolding::ProgressCredit{1000, keys[0], {}, 0};
    set.PlanProgressEvictions(made, all);
    BOOST_CHECK((made.evict == std::vector<SnowstormHolding::Key>{keys[1], keys[2]}));
}

BOOST_AUTO_TEST_CASE(room_goes_from_named_then_progress_then_by_fee_rate) {
    // §1.5 item 11: making room goes in this order: bodies named by
    // HeldEvictable, then kept progress so evictable, then held bodies below
    // the evictor's fee rate.
    SnowstormHolding set{Small(16)};
    const uint256 tip{uint256::ONE};
    const auto cheap{Body({COutPoint{TxIdOf(1), 0}}, 1)};
    Add(set, cheap, 1 * SATOSHI);
    const auto waiting{Body({COutPoint{TxIdOf(2), 0}}, 2)};
    set.ProgressFor(waiting, tip).tokens = 5;
    const auto arrival{Body({COutPoint{TxIdOf(3), 0}}, 3)};
    const size_t usage{SnowstormHolding::UsageOf(*arrival)};
    // One byte short.
    const size_t limit{set.Usage() + usage - 1};
    // Without credit, the cheap body goes.
    auto plan{set.PlanRoom(arrival->GetTotalSize(), 1000 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED,
                           limit, usage)};
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->size(), 1U);
    // With more credit than the waiting progress has tokens, its progress goes
    // instead, and the cheap body stays.
    SnowstormHolding::ProgressCredit credit{6, SnowstormHolding::KeyOf(*arrival), {}, 0};
    plan = set.PlanRoom(arrival->GetTotalSize(), 1000 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED, limit,
                        usage, &credit);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->empty());
    BOOST_CHECK(credit.evict == std::vector<SnowstormHolding::Key>{SnowstormHolding::KeyOf(*waiting)});
    // Too little credit: the cheap body again.
    credit = SnowstormHolding::ProgressCredit{5, SnowstormHolding::KeyOf(*arrival), {}, 0};
    plan = set.PlanRoom(arrival->GetTotalSize(), 1000 * SATOSHI, {}, NOT_FROZEN, NOT_NAMED, limit,
                        usage, &credit);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->size(), 1U);
    BOOST_CHECK(credit.evict.empty());
    // A named body goes before the progress.
    const auto name_cheap{[&](const SnowstormHolding::Key &key, uint64_t) {
        return key == SnowstormHolding::KeyOf(*cheap);
    }};
    credit = SnowstormHolding::ProgressCredit{6, SnowstormHolding::KeyOf(*arrival), {}, 0};
    plan = set.PlanRoom(arrival->GetTotalSize(), 1000 * SATOSHI, {}, NOT_FROZEN, name_cheap, limit,
                        usage, &credit);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->size(), 1U);
    BOOST_CHECK(credit.evict.empty());
}

BOOST_AUTO_TEST_CASE(a_walk_set_of_a_returned_body_is_its_own) {
    // A mempool body that leaves for a block and comes back is a new
    // incarnation: its new walk set isn't freed by the old one's users.
    SnowstormHolding set{Small(16)};
    const uint256 tip{uint256::ONE};
    const auto m{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(m, 1000);
    const auto a{Body({COutPoint{m->GetId(), 0}, COutPoint{TxIdOf(2), 0}})};
    auto &for_a{set.ProgressFor(a, tip)};
    StepToEnd(set, for_a, 4);
    HoldFrom(set, for_a, 1);
    // Leaves, keeping its held child, as for a block, and comes back.
    set.OnMempoolRemove(*m);
    set.OnMempoolAdd(m, 2000);
    const auto b{Body({COutPoint{m->GetId(), 0}, COutPoint{TxIdOf(3), 0}})};
    auto &for_b{set.ProgressFor(b, tip)};
    StepToEnd(set, for_b, 4);
    BOOST_CHECK_EQUAL(for_b.walked, 1U);
    const SnowstormHolding::WalkRef old_set{SnowstormHolding::KeyOf(*m), 1000};
    const SnowstormHolding::WalkRef new_set{SnowstormHolding::KeyOf(*m), 2000};
    BOOST_CHECK_EQUAL(set.WalkSetUsers(old_set), 1U);
    BOOST_CHECK_EQUAL(set.WalkSetUsers(new_set), 1U);
    set.Remove(SnowstormHolding::KeyOf(*a));
    BOOST_CHECK_EQUAL(set.WalkSetUsers(old_set), 0U);
    BOOST_CHECK_EQUAL(set.WalkSetUsers(new_set), 1U);
    HoldFrom(set, for_b, 2);
    BOOST_CHECK_EQUAL(set.WalkSetUsers(new_set), 1U);
    BOOST_CHECK(set.MapMatches({m}));
}

BOOST_AUTO_TEST_CASE(a_walk_copies_a_known_walk_set_within_its_units) {
    // §1.5 item 11, steps: a known walk set met in a walk is copied a member a
    // unit, within the step, and its members count toward the walk limit.
    SnowstormHolding set{Small(16)};
    const uint256 tip{uint256::ONE};
    auto top{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(top, 1000);
    std::vector<CTransactionRef> mempool{top};
    for (uint64_t n{1}; n < 40; ++n) {
        top = Body({COutPoint{top->GetId(), 0}});
        set.OnMempoolAdd(top, 1000 + n);
        mempool.push_back(top);
    }
    // A held body under the 21st keeps that body's walk set of 21.
    const auto low{Body({COutPoint{mempool[20]->GetId(), 0}, COutPoint{TxIdOf(2), 0}})};
    auto &for_low{set.ProgressFor(low, tip)};
    StepToEnd(set, for_low, 1000);
    HoldFrom(set, for_low, 1);
    // A body under the 40th walks 19 and copies 21, four units a step at most.
    const auto high{Body({COutPoint{top->GetId(), 0}, COutPoint{TxIdOf(3), 0}})};
    auto &for_high{set.ProgressFor(high, tip)};
    while (for_high.stage == SnowstormHolding::Progress::Stage::SOURCES) {
        BOOST_CHECK_LE(set.Advance(for_high, 4, NO_WALK_LIMIT), 4U);
        BOOST_CHECK(set.MapMatches(mempool));
    }
    StepToEnd(set, for_high, 4);
    BOOST_CHECK(set.ResultOf(for_high).status == Status::OK);
    BOOST_CHECK_EQUAL(for_high.walked, 40U);
    BOOST_CHECK_EQUAL(set.ResultOf(for_high).set->size(), 41U);
    set.EndProgress(SnowstormHolding::KeyOf(*high));
    // With a limit of 30, the copied members pass it.
    const auto limited{Body({COutPoint{top->GetId(), 0}, COutPoint{TxIdOf(4), 0}})};
    auto &for_limited{set.ProgressFor(limited, tip)};
    StepToEnd(set, for_limited, 4, 30);
    BOOST_CHECK(set.ResultOf(for_limited).status == Status::WALK_LIMIT);
    set.EndProgress(SnowstormHolding::KeyOf(*limited));
    BOOST_CHECK_EQUAL(set.WalkSetCount(), 1U);
    BOOST_CHECK(set.MapMatches(mempool));
}

BOOST_AUTO_TEST_CASE(choosing_variants_keeps_within_its_units) {
    // §1.5 item 11, steps: each test of a variant against a source is a unit.
    SnowstormHolding set{Small(32)};
    const uint256 tip{uint256::ONE};
    std::vector<COutPoint> inputs;
    std::vector<CTransactionRef> mempool;
    for (uint8_t n{1}; n <= 8; ++n) {
        const auto held{Native({COutPoint{TxIdOf(n), 0}}, 1, 0, 2)};
        const auto in_mempool{Native({COutPoint{TxIdOf(n), 0}}, 2, 0, 2)};
        Add(set, held, SATOSHI);
        set.OnMempoolAdd(in_mempool, 1000 + n);
        mempool.push_back(in_mempool);
        inputs.emplace_back(held->GetId(), 0);
    }
    const auto child{Body(inputs)};
    auto &progress{set.ProgressFor(child, tip)};
    while (progress.stage == SnowstormHolding::Progress::Stage::SOURCES) {
        set.Advance(progress, 2, NO_WALK_LIMIT);
    }
    BOOST_REQUIRE(progress.stage == SnowstormHolding::Progress::Stage::VARIANTS);
    size_t calls{0};
    while (progress.stage == SnowstormHolding::Progress::Stage::VARIANTS) {
        BOOST_CHECK_LE(set.Advance(progress, 2, NO_WALK_LIMIT), 2U);
        ++calls;
    }
    // Eight parents, a variant each, tested against eight sources.
    BOOST_CHECK_GE(calls, 16U);
    StepToEnd(set, progress, 2);
    BOOST_CHECK(set.Revalidate(progress));
    const auto stepped{set.ResultOf(progress)};
    const auto whole{set.BuildAncestry(*child, NO_WALK_LIMIT)};
    BOOST_CHECK(stepped.status == whole.status);
    BOOST_CHECK(stepped.parents == whole.parents);
    set.EndProgress(SnowstormHolding::KeyOf(*child));
    BOOST_CHECK(set.MapMatches(mempool));
}

BOOST_AUTO_TEST_CASE(an_ancestry_that_spends_one_coin_twice_is_a_conflict) {
    // §1.5 item 11, ancestry consistency.
    SnowstormHolding set{Small(16)};
    const COutPoint coin{TxIdOf(1), 0};
    // The losing side in the mempool, with a mempool child.
    const auto loser{Body({coin})};
    const auto loser_child{Body({COutPoint{loser->GetId(), 0}})};
    set.OnMempoolAdd(loser, 1000);
    set.OnMempoolAdd(loser_child, 1001);
    // The winner, held.
    const auto winner{Body({coin}, 1)};
    Add(set, winner, SATOSHI);
    // A child of both sides can't exist: the mempool child's set brings the
    // loser, whose lookup finds the winner.
    const auto both{Body({COutPoint{winner->GetId(), 0}, COutPoint{loser_child->GetId(), 0}})};
    BOOST_CHECK(set.BuildAncestry(*both, NO_WALK_LIMIT).status == Status::CONFLICT);
    // A body displacing its own ancestor: it spends the coin and the loser's child.
    const auto displaces{Body({coin, COutPoint{loser_child->GetId(), 0}}, 2)};
    BOOST_CHECK(set.BuildAncestry(*displaces, NO_WALK_LIMIT).status == Status::CONFLICT);
    // An honest descendant of the losing side has the loser in its ancestry,
    // but not its held rival: no conflict.
    const auto honest{Body({COutPoint{loser_child->GetId(), 0}, COutPoint{TxIdOf(5), 0}})};
    BOOST_CHECK(set.BuildAncestry(*honest, NO_WALK_LIMIT).status == Status::OK);
    // Two held parents that conflict.
    const auto rival{Body({coin}, 3)};
    Add(set, rival, SATOSHI);
    const auto of_two{Body({COutPoint{winner->GetId(), 0}, COutPoint{rival->GetId(), 0}})};
    BOOST_CHECK(set.BuildAncestry(*of_two, NO_WALK_LIMIT).status == Status::CONFLICT);
}

BOOST_AUTO_TEST_CASE(a_body_whose_rebuilt_ancestry_conflicts_is_not_held) {
    // A body held again without a built ancestry, as a trimmed winner is, gets
    // it built on insertion; a conflict there means it isn't held.
    SnowstormHolding set{Small(16)};
    const COutPoint coin{TxIdOf(1), 0};
    const auto one{Body({coin}, 1)};
    const auto two{Body({coin}, 2)};
    Add(set, one, SATOSHI);
    Add(set, two, SATOSHI);
    const auto child{Body({COutPoint{one->GetId(), 0}, COutPoint{two->GetId(), 0}})};
    SnowstormHolding::Body body;
    body.tx = child;
    body.entry_id = 99;
    set.Insert(std::move(body));
    BOOST_CHECK(!set.Find(SnowstormHolding::KeyOf(*child)));
    BOOST_CHECK(set.MapMatches({}));
}

BOOST_AUTO_TEST_CASE(a_variant_in_the_ancestry_is_the_one_linked) {
    // §1.5 item 11, variants: the one already in its ancestry through another
    // input, so a child never has both.
    SnowstormHolding set{Small(16)};
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const auto held_variant{Native({COutPoint{TxIdOf(1), 0}}, 1, 0, 2)};
    const auto mempool_variant{Native({COutPoint{TxIdOf(1), 0}}, 2, 0, 2)};
    BOOST_REQUIRE(held_variant->GetId() == mempool_variant->GetId());
    Add(set, held_variant, SATOSHI);
    const auto held_child{Body({COutPoint{held_variant->GetId(), 0}})};
    Add(set, held_child, SATOSHI);
    set.OnMempoolAdd(mempool_variant, 1000);
    // Through its other input it already has the held variant.
    const auto child{Body({COutPoint{held_variant->GetId(), 1}, COutPoint{held_child->GetId(), 0}})};
    BOOST_CHECK(set.ParentLinksFor(*child).front() == key(mempool_variant));
    const auto built{set.BuildAncestry(*child, NO_WALK_LIMIT)};
    BOOST_CHECK(built.status == Status::OK);
    BOOST_CHECK(std::count(built.parents.begin(), built.parents.end(), key(held_variant)) == 1);
    BOOST_CHECK(!built.set->contains(key(mempool_variant)));
    Add(set, child, SATOSHI);
    BOOST_CHECK(set.FindNode(key(child))->parents == built.parents);
    BOOST_CHECK(set.MapMatches({mempool_variant}));
}

BOOST_AUTO_TEST_CASE(a_replaced_loser_stands_for_its_winner_in_old_sets) {
    // A mempool body replaced in place by its frozen variant keeps its
    // children; sets built before still list the loser, and read it as the
    // winner until the tip.
    SnowstormHolding set{Small(16)};
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const COutPoint coin{TxIdOf(1), 0};
    const auto loser{Native({coin}, 1, 0, 2)};
    const auto winner{Native({coin}, 2, 0, 2)};
    BOOST_REQUIRE(loser->GetId() == winner->GetId());
    set.OnMempoolAdd(loser, 1000);
    const auto held_child{Body({COutPoint{loser->GetId(), 0}})};
    Add(set, held_child, SATOSHI);
    // Built before the replacement, held after it.
    const auto late{Body({COutPoint{loser->GetId(), 1}}, 4)};
    const auto built{set.BuildAncestry(*late, NO_WALK_LIMIT)};
    BOOST_REQUIRE(built.status == Status::OK);
    BOOST_REQUIRE(built.parents == std::vector<SnowstormHolding::Key>{key(loser)});
    // The replacement, as the mempool reports it.
    set.OnMempoolRemove(*loser);
    set.OnMempoolAdd(winner, 1000);
    const size_t before{set.Usage()};
    set.Substitute(key(loser), 1000, key(winner), 1000);
    BOOST_CHECK_EQUAL(set.Substitutions(), 1U);
    BOOST_CHECK_GT(set.Usage(), before);
    BOOST_CHECK(set.Canon(key(loser)) == key(winner));
    BOOST_CHECK(set.Canon(key(held_child)) == key(held_child));
    const auto *old{set.AncestryOf(key(held_child))};
    BOOST_REQUIRE(old);
    BOOST_CHECK(old->contains(key(loser)) && !old->contains(key(winner)));
    BOOST_CHECK(set.InSet(*old, key(winner)));
    BOOST_CHECK(set.FindNode(key(held_child))->parents ==
                std::vector<SnowstormHolding::Key>{key(winner)});
    // A held rival of the winner, and a body of both: the old set brings the
    // loser, which conflicts as its winner would, both ways round.
    // Its held parent makes its set as large as the old one, so that set is
    // the base when it comes first, and the loser is looked up instead.
    const auto rival_parent{Body({COutPoint{TxIdOf(9), 0}})};
    Add(set, rival_parent, SATOSHI);
    const auto rival{Body({coin, COutPoint{rival_parent->GetId(), 0}}, 7)};
    Add(set, rival, SATOSHI);
    BOOST_REQUIRE(set.Find(key(rival)));
    const auto both{Body({COutPoint{held_child->GetId(), 0}, COutPoint{rival->GetId(), 0}})};
    BOOST_CHECK(set.BuildAncestry(*both, NO_WALK_LIMIT).status == Status::CONFLICT);
    const auto both_late{Body({COutPoint{rival->GetId(), 0}, COutPoint{held_child->GetId(), 0}}, 5)};
    BOOST_CHECK(set.BuildAncestry(*both_late, NO_WALK_LIMIT).status == Status::CONFLICT);
    // A body whose parents were read before links to the winner.
    SnowstormHolding::Body body;
    body.tx = late;
    body.entry_id = 77;
    body.fee = SATOSHI;
    body.parents = built.parents;
    body.ancestry = built.set;
    BOOST_REQUIRE(set.Insert(std::move(body)));
    BOOST_CHECK(set.FindNode(key(late))->parents == std::vector<SnowstormHolding::Key>{key(winner)});
    BOOST_CHECK(set.MapMatches({winner}));
    // The tip clears every set, and so the substitutions.
    set.ClearForTip();
    BOOST_CHECK_EQUAL(set.Substitutions(), 0U);
    BOOST_CHECK(set.Canon(key(loser)) == key(loser));
}

BOOST_AUTO_TEST_CASE(a_progress_over_a_replaced_loser_commits_without_a_redo) {
    // Substitution alone never redoes kept work: a parent recorded as the
    // loser is current while its winner is at the incarnation it had then.
    SnowstormHolding set{Small(16)};
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    const COutPoint coin{TxIdOf(1), 0};
    const auto loser{Native({coin}, 1, 0, 2)};
    const auto winner{Native({coin}, 2, 0, 2)};
    set.OnMempoolAdd(loser, 1000);
    const auto child{Body({COutPoint{loser->GetId(), 0}})};
    auto &progress{set.ProgressFor(child, uint256::ONE)};
    while (progress.stage != SnowstormHolding::Progress::Stage::DONE) {
        set.Advance(progress, 1000, NO_WALK_LIMIT);
    }
    BOOST_REQUIRE(progress.parents == std::vector<SnowstormHolding::Key>{key(loser)});
    set.OnMempoolRemove(*loser);
    set.OnMempoolAdd(winner, 1000);
    set.Substitute(key(loser), 1000, key(winner), 1000);
    BOOST_CHECK(set.Revalidate(progress));
    BOOST_CHECK(progress.stage == SnowstormHolding::Progress::Stage::DONE);
    // The winner leaving and coming back is a change, as for any parent.
    set.OnMempoolRemove(*winner);
    set.OnMempoolAdd(winner, 1001);
    BOOST_CHECK(!set.Revalidate(progress));
    set.EndProgress(key(child));
}

BOOST_AUTO_TEST_CASE(progress_in_small_steps_reaches_the_same_ancestry) {
    // §1.5 item 11, steps and progress: one unit at a time, kept between calls.
    SnowstormHolding set{Small(16)};
    const auto key{[](const CTransactionRef &tx) { return SnowstormHolding::KeyOf(*tx); }};
    auto top{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(top, 1000);
    std::vector<CTransactionRef> mempool{top};
    for (uint64_t n{1}; n < 12; ++n) {
        top = Body({COutPoint{top->GetId(), 0}});
        set.OnMempoolAdd(top, 1000 + n);
        mempool.push_back(top);
    }
    const auto held{Body({COutPoint{TxIdOf(2), 0}})};
    Add(set, held, SATOSHI);
    const auto body{Body({COutPoint{top->GetId(), 0}, COutPoint{held->GetId(), 0}})};
    const auto whole{set.BuildAncestry(*body, NO_WALK_LIMIT)};
    const uint256 tip{uint256::ONE};
    auto &progress{set.ProgressFor(body, tip)};
    size_t steps{0};
    while (progress.stage != SnowstormHolding::Progress::Stage::DONE) {
        BOOST_REQUIRE_LE(set.Advance(progress, 1, NO_WALK_LIMIT), 3U);
        ++steps;
    }
    BOOST_CHECK_GT(steps, 12U);
    BOOST_CHECK(set.Revalidate(progress));
    const auto stepped{set.ResultOf(progress)};
    BOOST_CHECK(stepped.status == Status::OK);
    BOOST_CHECK(Members(*stepped.set) == Members(*whole.set));
    BOOST_CHECK(stepped.parents == whole.parents);
    // The same body on the same tip keeps it; another tip starts afresh.
    BOOST_CHECK(&set.ProgressFor(body, tip) == &progress);
    BOOST_CHECK(progress.stage == SnowstormHolding::Progress::Stage::DONE);
    // A held parent that left and came back is a new incarnation: read again.
    set.Remove(key(held));
    Add(set, held, SATOSHI);
    BOOST_CHECK(!set.Revalidate(progress));
    BOOST_CHECK(progress.stage == SnowstormHolding::Progress::Stage::SOURCES);
    while (progress.stage != SnowstormHolding::Progress::Stage::DONE) {
        set.Advance(progress, 4, NO_WALK_LIMIT);
    }
    BOOST_CHECK(set.Revalidate(progress));
    BOOST_CHECK(Members(*set.ResultOf(progress).set) == Members(*whole.set));
    BOOST_CHECK(&set.ProgressFor(body, uint256::ZERO) == &progress);
    BOOST_CHECK(progress.stage == SnowstormHolding::Progress::Stage::SOURCES);
    set.EndProgress(key(body));
    BOOST_CHECK_EQUAL(set.ProgressCount(), 0U);
}

BOOST_AUTO_TEST_CASE(held_descendants_come_parents_first_across_branches) {
    // R in the mempool; held A and B spend it; A -> X -> Y, and C spends both
    // Y and B. Whichever branch is walked first, C comes after Y and B.
    SnowstormHolding set{Small(16)};
    const auto r{Body({COutPoint{TxIdOf(1), 0}})};
    set.OnMempoolAdd(r, 1000);
    const auto a{Body({COutPoint{r->GetId(), 0}})};
    const auto b{Body({COutPoint{r->GetId(), 1}})};
    const auto x{Body({COutPoint{a->GetId(), 0}})};
    const auto y{Body({COutPoint{x->GetId(), 0}})};
    const auto c{Body({COutPoint{y->GetId(), 0}, COutPoint{b->GetId(), 0}})};
    for (const auto &tx : {a, b, x, y, c}) Add(set, tx, SATOSHI);
    const auto found{set.HeldDescendantsOf(SnowstormHolding::KeyOf(*r))};
    BOOST_REQUIRE_EQUAL(found.size(), 5U);
    std::map<SnowstormHolding::Key, size_t> at;
    for (size_t i{0}; i < found.size(); ++i) at[found[i]] = i;
    for (const auto &key : found) {
        for (const auto &parent : set.FindNode(key)->parents) {
            if (at.count(parent)) BOOST_CHECK_LT(at[parent], at[key]);
        }
    }
}

BOOST_AUTO_TEST_CASE(clearing_returns_children_before_parents) {
    SnowstormHolding set{Small(16)};
    const auto parent{Body({COutPoint{TxIdOf(1), 0}})};
    const auto child{Body({COutPoint{parent->GetId(), 0}})};
    Add(set, parent, SATOSHI);
    Add(set, child, SATOSHI);
    const auto ordered{set.Ordered()};
    BOOST_CHECK(ordered[0]->tx == parent);
    BOOST_CHECK(ordered[1]->tx == child);
    const auto bodies{set.ClearForTip()};
    BOOST_REQUIRE_EQUAL(bodies.size(), 2U);
    BOOST_CHECK(bodies[0].tx == child);
    BOOST_CHECK(bodies[1].tx == parent);
    BOOST_CHECK_EQUAL(set.Size(), 0U);
    BOOST_CHECK_EQUAL(set.Bytes(), 0U);
    BOOST_CHECK(!set.Spends(COutPoint{TxIdOf(1), 0}));
    BOOST_CHECK(!set.FindByTxId(parent->GetId()));
}

BOOST_AUTO_TEST_SUITE_END()
