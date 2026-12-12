// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <config.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <core_io.h>
#include <lotus_v2/mempool_overlay.h>
#include <mempool_args.h>
#include <node/transaction.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <script/script.h>
#include <txmempool.h>
#include <lotus_v2/block_cost.h>
#include <lotus_v2/block_transition.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/transaction.h>
#include <pow/pow.h>
#include <test/data/fee_vectors.json.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <set>
#include <string>
#include <vector>

#include <univalue.h>

using namespace lotus::v2;

namespace {
std::string ProfileDigestHex(MonetaryNetwork network) {
    const MonetaryProfile &monetary = MonetaryProfileFor(network);
    const OrdinaryCandidateProfile ordinary{
        DefaultTxProfile,     NodeV2VmProfile(),
        NodeV2VmCost(),       0,
        0,                    COINBASE_MATURITY,
        monetary.dust_limit,  std::numeric_limits<VmCostUnits>::max()};
    const lotus::v2::Hash digest = BlockValidationProfileDigest(
        HeaderChainProfile{}, ordinary, monetary, BlockCostProfile{1, 1, 1, 1});
    return HexStr(digest);
}
MonetaryNetwork NetworkNamed(const std::string &name) {
    if (name == "mainnet") return MonetaryNetwork::Mainnet;
    if (name == "testnet") return MonetaryNetwork::Testnet;
    BOOST_REQUIRE_EQUAL(name, "regtest-launch");
    return MonetaryNetwork::RegtestLaunch;
}

MonetaryInteger Integer(const UniValue &value) {
    return MonetaryInteger(value.get_str());
}

// The shared vectors predate the record's last field, the cumulative chain
// work, which no fee rule reads: it is added here as zero.
MonetaryState StateOf(const UniValue &hex) {
    std::vector<uint8_t> record = ParseHex(hex.get_str());
    record.resize(record.size() + 32);
    return DecodeMonetaryState(record);
}

// floor(2^256 / (target + 1)), the work of one block at a compact target.
MonetaryInteger WorkOfCompact(uint32_t bits) {
    CBlockIndex index;
    index.nBits = bits;
    return MonetaryInteger("0x" + GetBlockProof(index).GetHex());
}

const UniValue &SharedVectors() {
    static const UniValue vectors = [] {
        UniValue parsed;
        BOOST_REQUIRE(parsed.read(json_tests::fee_vectors));
        BOOST_REQUIRE(parsed.isObject());
        return parsed;
    }();
    return vectors;
}
} // namespace

namespace {
// The rent rate as an integer: atoms times 2^INDEXED_RENT_SHIFT per block.
MonetaryInteger RentPerBlock(const MonetaryProfile &profile,
                             const MonetaryState &state) {
    return MonetaryInteger(IndexedRentPerBlock(profile, state).per_block);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(indexed_fee_tests, BasicTestingSetup)

// The validation profile digests of the public networks. They cover every
// profile field, so they last changed when the unused surcharge shift left
// the profile and the dust limit became 10,000 atoms.
BOOST_AUTO_TEST_CASE(profile_digests) {
    BOOST_CHECK_EQUAL(
        ProfileDigestHex(MonetaryNetwork::Testnet),
        "510f240c6d82f54be9f2a3b3d09e0721dd226dcc45dc8fb2fa4117ed93be2e52");
    BOOST_CHECK_EQUAL(
        ProfileDigestHex(MonetaryNetwork::Mainnet),
        "40605db402573fe663a2d68459ebaac9e07683745fb57ab85cf2e309d358c20c");
    // The issuance anchors the digest binds are the ones it always bound.
    const auto work = [](MonetaryNetwork network) {
        const lotus::v2::Hash &bytes =
            MonetaryProfileFor(network).genesis_work;
        uint64_t value = 0;
        for (size_t i = 8; i > 0; --i) value = (value << 8) | bytes[i - 1];
        return value;
    };
    BOOST_CHECK_EQUAL(work(MonetaryNetwork::Testnet), 4'295'032'833ULL);
    BOOST_CHECK_EQUAL(work(MonetaryNetwork::Mainnet), 1'800'000'641'450'944ULL);
    for (const auto network :
         {MonetaryNetwork::Testnet, MonetaryNetwork::Mainnet}) {
        BOOST_CHECK_EQUAL(MonetaryProfileFor(network).min_fee_per_kb, 1000U);
        BOOST_CHECK_EQUAL(MonetaryProfileFor(network).index_tail,
                          7'000ULL * ATOMS_PER_XPI);
    }
}

BOOST_AUTO_TEST_CASE(the_development_profile_has_no_index) {
    const MonetaryProfile &development =
        MonetaryProfileFor(MonetaryNetwork::Development);
    const MonetaryState state =
        InitialMonetaryStateFor(MonetaryNetwork::Development);
    BOOST_CHECK_THROW(IndexedFeeRatePerKcu(development, state),
                      std::invalid_argument);
    // The two consensus amounts keep their base values there.
    BOOST_CHECK_EQUAL(IndexedDustLimit(development, state),
                      development.dust_limit);
    BOOST_CHECK(IndexedRentPerBlock(development, state) ==
                FlatRentRate(UtxoLifespan()));
    BOOST_CHECK_THROW(IndexReferenceSubsidy(development),
                      std::invalid_argument);
}

// The reference subsidy is what block 1 pays under launch conditions: the
// first bootstrap payment plus the genesis tail, the same on every launch
// network, and derived from the profile rather than stored in it.
BOOST_AUTO_TEST_CASE(reference_subsidy_is_the_first_subsidy) {
    for (const auto network :
         {MonetaryNetwork::Mainnet, MonetaryNetwork::Testnet,
          MonetaryNetwork::RegtestLaunch}) {
        const MonetaryProfile &profile = MonetaryProfileFor(network);
        const MonetaryState genesis = InitialMonetaryStateFor(network);
        BOOST_CHECK_EQUAL(IndexReferenceSubsidy(profile),
                          12'413'580'322'265ULL);
        BOOST_CHECK_EQUAL(IndexReferenceSubsidy(profile),
                          SubsidyIndex(profile, genesis).subsidy);
        // It is not the profile's index tail, which prices nothing.
        BOOST_CHECK(IndexReferenceSubsidy(profile) != profile.index_tail);
    }
}

namespace {
// The state after a block of the given work on `state`, as far as the index
// reads it: the reserve pays its bootstrap, the average takes the work in,
// and the tail is the one the new state pays.
MonetaryState AfterBlock(const MonetaryProfile &profile, MonetaryState state,
                         const MonetaryInteger &work) {
    state.bootstrap_reserve -=
        BootstrapPayment(profile, state.bootstrap_reserve);
    const MonetaryInteger acc = NextReference(
        profile, ReferenceWorkInteger(state.ref_work_acc), work);
    for (auto &byte : state.prev_work) {
        byte = 0;
    }
    MonetaryInteger w = work;
    for (auto &byte : state.prev_work) {
        byte = static_cast<uint8_t>((w & 255).convert_to<unsigned>());
        w >>= 8;
    }
    MonetaryInteger a = acc;
    for (auto &byte : state.ref_work_acc) {
        byte = static_cast<uint8_t>((a & 255).convert_to<unsigned>());
        a >>= 8;
    }
    state.tail_subsidy = MovingTail(profile, work, acc);
    return state;
}
} // namespace

// At genesis the work is the reference and the subsidy the reference
// subsidy, so the factor is 1 on every launch network: the rate is 14,800,
// rent is 1 atom per block and the dust limit is 10,000 atoms.
BOOST_AUTO_TEST_CASE(indexed_amounts_at_launch) {
    for (const auto network :
         {MonetaryNetwork::Mainnet, MonetaryNetwork::Testnet,
          MonetaryNetwork::RegtestLaunch}) {
        const MonetaryProfile &profile = MonetaryProfileFor(network);
        const MonetaryState genesis = InitialMonetaryStateFor(network);
        BOOST_CHECK_EQUAL(IndexedFeeRatePerKcu(profile, genesis), 14800U);
        BOOST_CHECK_EQUAL(IndexedDustLimit(profile, genesis), 10000U);
        BOOST_CHECK(RentPerBlock(profile, genesis) ==
                    MonetaryInteger(1) << INDEXED_RENT_SHIFT);
        BOOST_CHECK(IndexedAmount(profile, genesis, 1'000'000,
                                  IndexRounding::Down) == 1'000'000);
        BOOST_CHECK(IndexedAmount(profile, genesis, 1'000'000,
                                  IndexRounding::Up) == 1'000'000);
    }
}

// The factor is measured against the average of work the tail is paid
// against, not against a fixed anchor. When work per block jumps a hundred
// times, every indexed amount falls at once, and comes back as the average
// catches up.
BOOST_AUTO_TEST_CASE(indexed_amounts_recover_after_a_jump_in_work) {
    const MonetaryProfile &profile =
        MonetaryProfileFor(MonetaryNetwork::Mainnet);
    const MonetaryState genesis =
        InitialMonetaryStateFor(MonetaryNetwork::Mainnet);
    const MonetaryInteger launch_work("1800000641450944");
    const MonetaryInteger jumped = 100 * launch_work;
    MonetaryState state = AfterBlock(profile, genesis, jumped);
    // Right after: work is 100 times the reference. The tail is ten times
    // the genesis tail, so S is about 2.74 S_ref and the factor is
    // sqrt(2.74 / 100), about 0.166.
    const uint64_t rate_after = IndexedFeeRatePerKcu(profile, state);
    const uint64_t dust_after = IndexedDustLimit(profile, state);
    const MonetaryInteger rent_after = RentPerBlock(profile, state);
    BOOST_CHECK_EQUAL(rate_after, 2450U);
    BOOST_CHECK_EQUAL(dust_after, 1656U);
    BOOST_CHECK(rent_after < (MonetaryInteger(1) << 32) / 6);
    BOOST_CHECK(rent_after > (MonetaryInteger(1) << 32) / 7);
    // While the average catches up, over the first million blocks, every
    // amount rises and none falls back. (After that the slow decline of the
    // bootstrap payment is all that is left to move them.)
    uint64_t rate = rate_after, dust = dust_after;
    MonetaryInteger rent = rent_after;
    for (int block = 0; block < 4'000'000; ++block) {
        state = AfterBlock(profile, state, jumped);
        if (block % 100'000 != 0) continue;
        const uint64_t next_rate = IndexedFeeRatePerKcu(profile, state);
        if (block <= 1'000'000) {
            BOOST_REQUIRE_GE(next_rate, rate);
            BOOST_REQUIRE_GE(IndexedDustLimit(profile, state), dust);
            BOOST_REQUIRE(RentPerBlock(profile, state) >= rent);
        }
        rate = next_rate;
        dust = IndexedDustLimit(profile, state);
        rent = RentPerBlock(profile, state);
    }
    rate = IndexedFeeRatePerKcu(profile, state);
    // After 4,000,000 blocks (7.6 times the averaging window, 15 years) the
    // reference is the new work again. What is left of the fall is the
    // bootstrap reserve having paid out for that long, not the jump: the
    // same state with the work it started at reads the same.
    BOOST_CHECK_GT(rate, 4 * rate_after);
    MonetaryState steady = genesis;
    for (int block = 0; block <= 4'000'000; ++block) {
        steady = AfterBlock(profile, steady, launch_work);
    }
    const uint64_t steady_rate = IndexedFeeRatePerKcu(profile, steady);
    BOOST_CHECK_LE(rate, steady_rate);
    BOOST_CHECK_GE(rate + steady_rate / 500, steady_rate);
    BOOST_CHECK_LE(IndexedDustLimit(profile, steady) -
                       IndexedDustLimit(profile, state),
                   1U);
}

// The calibration point of the rule: E = E_min and factor 1 give 14,800
// atoms per 1,000 cost units, and the fee of a transaction is its token burn
// plus its cost at that rate, rounded up once.
BOOST_AUTO_TEST_CASE(rate_and_fee_by_hand) {
    const MonetaryProfile &launch =
        MonetaryProfileFor(MonetaryNetwork::Mainnet);
    const MonetaryState genesis =
        InitialMonetaryStateFor(MonetaryNetwork::Mainnet);
    BOOST_CHECK_EQUAL(IndexedFeeRatePerKcu(launch, genesis), 14800U);
    // The standard payment costs 830 units: 12,284 atoms at 14,800 per
    // 1,000.
    BOOST_CHECK(IndexedRelayFee(830, 14800, 0, 0, 10000) == 12284);
    // E below E_min prices at E_min; E above it scales the rate.
    MonetaryState loaded = genesis;
    loaded.ema_block_cost = 2 * launch.ema_min;
    BOOST_CHECK_EQUAL(IndexedFeeRatePerKcu(launch, loaded), 29600U);
    loaded.ema_block_cost = 1;
    BOOST_CHECK_EQUAL(IndexedFeeRatePerKcu(launch, loaded), 14800U);
    // Load does not move rent or the dust limit.
    loaded.ema_block_cost = 2 * launch.ema_min;
    BOOST_CHECK_EQUAL(IndexedDustLimit(launch, loaded), 10000U);
    BOOST_CHECK(RentPerBlock(launch, loaded) ==
                MonetaryInteger(1) << INDEXED_RENT_SHIFT);

    // The token burn is twice the dust limit for each token output and is
    // added whole.
    BOOST_CHECK(TokenOutputBurn(10000, 2) == 40000);
    BOOST_CHECK(IndexedRelayFee(830, 14800, 40000, 0, 10000) ==
                12284 + 40000);
    BOOST_CHECK(IndexedRelayFee(1, 1, 0, 0, 10000) == 1);
    BOOST_CHECK(IndexedRelayFee(0, 14800, 0, 0, 10000) == 0);
    BOOST_CHECK(IndexedRelayFee(1001, 2617, 0, 0, 10000) == 2620);
    // Each coin removed takes the dust limit off the cost part. Two keyhash
    // coins into one (1,358 units, 20,099 atoms) remove one coin.
    BOOST_CHECK(IndexedRelayFee(1358, 14800, 0, 1, 10000) == 10099);
    // The discount stops at a quarter of the undiscounted fee, rounded up.
    // A hundred keyhash coins into one cost 61,922 units: 916,446 atoms
    // undiscounted, a quarter of which is 229,112. The 99 coins removed are
    // worth more than the other three quarters.
    BOOST_CHECK(IndexedFloorFee(61922, 14800) == 229112);
    BOOST_CHECK(IndexedRelayFee(61922, 14800, 0, 68, 10000) ==
                916446 - 680000);
    BOOST_CHECK(IndexedRelayFee(61922, 14800, 0, 69, 10000) == 229112);
    BOOST_CHECK(IndexedRelayFee(61922, 14800, 0, 99, 10000) == 229112);
    // It leaves the token burn alone.
    BOOST_CHECK(IndexedRelayFee(61922, 14800, 40000, 99, 10000) ==
                229112 + 40000);
    // It uses the dust limit it is given.
    BOOST_CHECK(IndexedRelayFee(1358, 14800, 0, 1, 4398) == 20099 - 4398);
    BOOST_CHECK_THROW(IndexedRelayFee(1, 0, 0, 0, 10000),
                      std::invalid_argument);
    BOOST_CHECK_THROW(IndexedAmount(launch, genesis,
                                    (MonetaryInteger(1) << 128),
                                    IndexRounding::Up),
                      std::invalid_argument);
    MonetaryState wrong_tail = genesis;
    ++wrong_tail.tail_subsidy;
    BOOST_CHECK_THROW(IndexedFeeRatePerKcu(launch, wrong_tail),
                      std::invalid_argument);
}

// Shared vectors (tools/lotus-v2-reference/vectors/fee_vectors.json of the
// monorepo; src/test/data/fee_vectors.json is a byte-identical copy).
BOOST_AUTO_TEST_CASE(shared_rate_vectors) {
    const UniValue &shared = SharedVectors();
    BOOST_REQUIRE_EQUAL(shared["schema"].get_str(), "lotus/fee-vectors/7");
    const UniValue &rows = shared["rate_vectors"];
    BOOST_REQUIRE_GE(rows.size(), 15U);
    std::set<std::string> networks;
    // The cap on a broadcast that names no maximum is shared with wallets.
    BOOST_CHECK_EQUAL(shared["broadcast_fee_cap_multiple"].getInt<uint32_t>(),
                      DEFAULT_MAX_INDEXED_FEE_MULTIPLE);
    for (size_t i = 0; i < rows.size(); ++i) {
        const UniValue &row = rows[i];
        BOOST_TEST_CONTEXT(row["name"].get_str()) {
            const MonetaryNetwork network =
                NetworkNamed(row["network"].get_str());
            networks.insert(row["network"].get_str());
            const MonetaryProfile &profile = MonetaryProfileFor(network);
            const MonetaryState state = StateOf(row["monetary_state_hex"]);
            const FeeIndex index = SubsidyIndex(profile, state);
            BOOST_CHECK(MonetaryInteger(index.subsidy) ==
                        Integer(row["subsidy"]));
            BOOST_CHECK(index.work == Integer(row["tip_work"]));
            BOOST_CHECK(ReferenceWorkInteger(state.ref_work_acc) >>
                            profile.ref_shift ==
                        Integer(row["reference_work"]));
            BOOST_CHECK(MonetaryInteger(IndexReferenceSubsidy(profile)) ==
                        Integer(row["reference_subsidy"]));
            BOOST_CHECK(MonetaryInteger(IndexedFeeRatePerKcu(profile, state)) ==
                        Integer(row["rate_per_kcu"]));
            BOOST_CHECK(MonetaryInteger(IndexedDustLimit(profile, state)) ==
                        Integer(row["dust_limit_atoms"]));
            BOOST_CHECK(RentPerBlock(profile, state) ==
                        Integer(row["rent_per_block_q32"]));
        }
    }
    BOOST_CHECK_EQUAL(networks.size(), 3U);
}

BOOST_AUTO_TEST_CASE(shared_fee_rule_vectors) {
    const UniValue &rows = SharedVectors()["fee_rule_vectors"];
    BOOST_REQUIRE_GE(rows.size(), 100U);
    const MonetaryProfile &profile =
        MonetaryProfileFor(MonetaryNetwork::Mainnet);
    size_t differing = 0, with_tokens = 0, discounted = 0;
    for (size_t i = 0; i < rows.size(); ++i) {
        const UniValue &row = rows[i];
        const uint64_t cost =
            Integer(row["transaction_cost_cu"]).convert_to<uint64_t>();
        const uint64_t rate =
            Integer(row["rate_per_kcu"]).convert_to<uint64_t>();
        const uint64_t tokens = row["token_outputs"].getInt<uint64_t>();
        const uint64_t removed = row["coins_removed"].getInt<uint64_t>();
        const uint64_t spent = row["coins_spent"].getInt<uint64_t>();
        const uint64_t created = row["coins_created"].getInt<uint64_t>();
        BOOST_CHECK_EQUAL(removed, spent > created ? spent - created : 0);
        const uint64_t dust =
            Integer(row["dust_limit_atoms"]).convert_to<uint64_t>();
        BOOST_CHECK(TokenOutputBurn(dust, tokens) ==
                    Integer(row["token_burn_atoms"]));
        BOOST_CHECK(IndexedFloorFee(cost, rate) ==
                    Integer(row["floor_fee_atoms"]));
        BOOST_CHECK_MESSAGE(
            IndexedRelayFee(cost, rate, TokenOutputBurn(dust, tokens),
                            removed, dust) == Integer(row["fee_atoms"]),
            "C_tx " << cost << " rate " << rate << " tokens " << tokens
                    << " coins removed " << removed);
        discounted += row["removal_discount_atoms"].get_str() != "0";
        // Rows where rounding twice, as the replaced rule did, differs.
        differing += row["fee_atoms"].get_str() !=
                     row["two_step_fee_atoms"].get_str();
        with_tokens += tokens != 0;
    }
    BOOST_CHECK_GE(differing, 10U);
    BOOST_CHECK_GE(with_tokens, 10U);
    BOOST_CHECK_GE(discounted, 10U);
}

BOOST_AUTO_TEST_CASE(shared_transaction_vectors) {
    const UniValue &rows = SharedVectors()["vectors"];
    BOOST_REQUIRE_GE(rows.size(), 30U);
    size_t testnet = 0, tokens_seen = 0, loaded = 0;
    for (size_t i = 0; i < rows.size(); ++i) {
        const UniValue &row = rows[i];
        BOOST_TEST_CONTEXT(row["name"].get_str()) {
            const MonetaryNetwork network =
                NetworkNamed(row["network"].get_str());
            const MonetaryProfile &profile = MonetaryProfileFor(network);
            const MonetaryState state =
                StateOf(row["inputs"]["monetary_state_hex"]);
            const uint64_t rate = IndexedFeeRatePerKcu(profile, state);
            BOOST_CHECK(MonetaryInteger(rate) == Integer(row["rate_per_kcu"]));
            const uint64_t linear =
                row["cost"]["linear_cost_cu"].getInt<uint64_t>();
            // L(tx) is read from the transaction's bytes alone: 2 per byte
            // plus the static charge of its scripts. The coins the vector
            // lists are not consulted.
            const std::vector<uint8_t> wire =
                ParseHex(row["transaction_hex"].get_str());
            Transaction tx;
            std::string error;
            BOOST_REQUIRE(DecodeTransaction(wire, DefaultTxProfile, tx, error));
            VmCostUnits invocation = 0;
            BOOST_REQUIRE(TransactionStaticInvocationCost(
                tx, DefaultTxProfile, NodeV2VmProfile(),
                ApprovedVmCostProfile(1000000), invocation, error));
            uint64_t recorded_invocation = 0;
            const UniValue &charges = row["cost"]["invocation_charges_cu"];
            for (size_t k = 0; k < charges.size(); ++k) {
                recorded_invocation += charges[k].getInt<uint64_t>();
            }
            BOOST_CHECK_EQUAL(uint64_t(invocation), recorded_invocation);
            BOOST_CHECK_EQUAL(TransactionLinearCost(wire.size(), invocation),
                              linear);
            BOOST_CHECK_EQUAL(linear, 2 * wire.size() + recorded_invocation);
            // A transaction's cost is L(tx) and nothing more.
            const uint64_t cost = linear;
            BOOST_CHECK_EQUAL(
                cost, row["cost"]["transaction_cost_cu"].getInt<uint64_t>());
            const uint64_t tokens = row["token_outputs"].getInt<uint64_t>();
            // The coins the transaction spends and the coins it creates.
            uint64_t spent = 0, created = 0;
            for (const Input &input : tx.inputs) {
                spent += input.SpendsCoin();
            }
            for (const Output &output : tx.outputs) {
                created += !output.IsBurn();
            }
            BOOST_CHECK_EQUAL(spent, row["coins_spent"].getInt<uint64_t>());
            BOOST_CHECK_EQUAL(created,
                              row["coins_created"].getInt<uint64_t>());
            const uint64_t removed = spent > created ? spent - created : 0;
            BOOST_CHECK_EQUAL(removed,
                              row["coins_removed"].getInt<uint64_t>());
            const uint64_t dust = IndexedDustLimit(profile, state);
            BOOST_CHECK(TokenOutputBurn(dust, tokens) ==
                        Integer(row["token_burn_atoms"]));
            BOOST_CHECK(IndexedRelayFee(cost, rate,
                                        TokenOutputBurn(dust, tokens),
                                        removed, dust) ==
                        Integer(row["relay_fee_atoms"]));
            testnet += network == MonetaryNetwork::Testnet;
            tokens_seen += tokens != 0;
            loaded += state.ema_block_cost > profile.ema_min;
        }
    }
    BOOST_CHECK_GE(testnet, 1U);
    BOOST_CHECK_GE(tokens_seen, 3U);
    BOOST_CHECK_GE(loaded, 3U);
}

// The first blocks of mainnet at the hash rate the launch is designed for, at
// a hundred times it and at a hundredth of it. Each block arrives after the
// time its target takes at that hash rate. The difficulty rule, the subsidy
// and the index all start from the one genesis target, so at the
// designed hash rate nothing moves, and away from it the block time returns
// to two minutes while the subsidy and the rate follow the work.
BOOST_AUTO_TEST_CASE(first_blocks_at_three_hash_rates) {
    const auto params = CreateChainParams(*m_node.args, ChainType::MAIN);
    const MonetaryNetwork network = MonetaryNetwork::Mainnet;
    const MonetaryProfile &profile = MonetaryProfileFor(network);
    // The work of the genesis target, which the index starts from.
    const MonetaryInteger anchor("1800000641450944");
    const uint64_t reference = IndexReferenceSubsidy(profile);
    const int64_t spacing = params->GetConsensus().nPowTargetSpacing;
    BOOST_REQUIRE_EQUAL(spacing, 120);
    const int blocks = 12'000;

    struct Run {
        const char *name;
        // Hash rate as a fraction of the designed one, W_g per spacing.
        int64_t num, den;
    };
    for (const Run &run : {Run{"designed", 1, 1}, Run{"100x", 100, 1},
                           Run{"1/100", 1, 100}}) {
        const BlockHash genesis_hash = params->GenesisBlock().GetHash();
        std::vector<CBlockIndex> chain(blocks + 1);
        chain[0] = CBlockIndex{params->GenesisBlock()};
        chain[0].phashBlock = &genesis_hash;
        chain[0].nHeight = 0;
        chain[0].BuildSkip();
        MonetaryState state = InitialMonetaryStateFor(network);
        int64_t time = params->GenesisBlock().GetBlockTime();
        int64_t last_gap = 0;
        uint64_t last_subsidy = 0, last_rate = 0;
        for (int h = 1; h <= blocks; ++h) {
            CBlockIndex &block = chain[h];
            block.pprev = &chain[h - 1];
            block.nHeight = h;
            CBlockHeader header;
            block.nBits = GetNextWorkRequired(block.pprev, &header, *params);
            const MonetaryInteger work = WorkOfCompact(block.nBits);
            // Seconds to find the block: work / (hash rate), at least one.
            const MonetaryInteger seconds =
                work * spacing * run.den / (anchor * run.num);
            const int64_t gap =
                std::max<int64_t>(1, seconds.convert_to<int64_t>());
            time += gap;
            block.nTime = uint32_t(time);
            block.BuildSkip();

            const uint64_t subsidy = SubsidyIndex(profile, state).subsidy;
            const uint64_t rate = IndexedFeeRatePerKcu(profile, state);
            if (h == 1) {
                // Block one of every run is the calibration point: the
                // genesis target, the reference subsidy and the base rate,
                // which prices a standard 830-unit payment at 12,284 atoms.
                BOOST_CHECK_EQUAL(block.nBits, params->GenesisBlock().nBits);
                BOOST_CHECK_EQUAL(subsidy, reference);
                BOOST_CHECK_EQUAL(rate, 14800U);
                BOOST_CHECK(IndexedRelayFee(830, rate, 0, 0, 0) == 12284);
            }
            if (run.num == run.den) {
                // At the designed hash rate the block time and the target
                // never move, and the rate stays at its base but for the
                // slow decline of the bootstrap subsidy.
                BOOST_CHECK_EQUAL(gap, spacing);
                BOOST_CHECK_EQUAL(block.nBits, params->GenesisBlock().nBits);
                BOOST_CHECK_GE(rate, 14780U);
                BOOST_CHECK_LE(rate, 14800U);
            }
            if (h == 1 || h == 10 || h == 100 || h == 1000 || h == blocks) {
                BOOST_TEST_MESSAGE(strprintf(
                    "%s height %d: block time %d s, bits %08x, subsidy %d "
                    "atoms, relay rate %d atoms per 1000 cost units",
                    run.name, h, gap, block.nBits, subsidy, rate));
            }
            last_gap = gap;
            last_subsidy = subsidy;
            last_rate = rate;
            state = NextMonetaryState(profile, state, work, 0);
        }
        BOOST_CHECK_GT(last_subsidy, 0U);
        if (run.num > run.den) {
            // Blocks start a second apart and slow towards the spacing as
            // the target falls. The rate is in atoms per unit of cost and
            // falls as the work per block rises above its moving average.
            BOOST_CHECK_GT(last_gap, 60);
            BOOST_CHECK_LE(last_gap, spacing);
            BOOST_CHECK_LT(last_rate, 14800U);
        } else if (run.num < run.den) {
            // Blocks start 12,000 seconds apart and speed up to the spacing
            // as the target rises; with less work per block the rate rises.
            BOOST_CHECK_GE(last_gap, spacing);
            BOOST_CHECK_LE(last_gap, spacing + 2);
            BOOST_CHECK_GT(last_rate, 14800U);
        }
    }
}

// The script charge is read from each input's witness alone, before the coin
// it spends is known.
BOOST_AUTO_TEST_CASE(script_charge_needs_no_coin) {
    const VmCostProfile cost = ApprovedVmCostProfile(1000000);
    const auto charge = [&](std::vector<uint8_t> script,
                            std::vector<VmBytes> arguments) {
        Transaction tx;
        Input spend;
        spend.flags = 1;
        spend.prev_txid.fill(0x55);
        spend.witnesses.push_back(
            BranchWitness{std::move(script), {}, std::move(arguments)});
        tx.inputs.push_back(spend);
        Output out;
        out.value = 1000;
        out.branches = {Hash32{}};
        out.paths = {{0}};
        tx.outputs = {out, out};
        VmCostUnits total = 0;
        std::string error;
        BOOST_REQUIRE(TransactionStaticInvocationCost(
            tx, DefaultTxProfile, NodeV2VmProfile(), cost, total, error));
        return uint64_t(total);
    };
    // The standard payment script: DUP BLAKE3 PUSH32 EQUALVERIFY CHECKSIG.
    std::vector<uint8_t> keyhash = ParseHex("7aba20");
    keyhash.resize(35, 0);
    keyhash.push_back(0x92);
    keyhash.push_back(0xbb);
    BOOST_CHECK_EQUAL(charge(keyhash, {VmBytes(64), VmBytes(32)}), 256U);
    // An empty script is the form that spends a legacy pay-to-key-hash
    // coin: one signature check.
    BOOST_CHECK_EQUAL(charge({}, {VmBytes(64), VmBytes(33)}), 210U);
    // A script the VM will not run pays for its bytes: a truncated push,
    // an opcode that is never valid on chain, and an unassigned opcode.
    BOOST_CHECK_EQUAL(charge(ParseHex("20aabb"), {}), 3U);
    BOOST_CHECK_EQUAL(charge(ParseHex("6c"), {}), 1U);
    BOOST_CHECK_EQUAL(charge(ParseHex("5e"), {}), 1U);
    // A read of the spent coin is charged at the element limit, so it costs
    // more than the same read of one of the transaction's own outputs.
    BOOST_CHECK_GT(charge(ParseHex("00dcba75"), {}),
                   charge(ParseHex("00e7ba75"), {}));
    BOOST_CHECK_EQUAL(TransactionLinearCost(287, 256), 830U);
    BOOST_CHECK_THROW(
        TransactionLinearCost(std::numeric_limits<uint64_t>::max(), 1),
        std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
// A regtest chain under the launch rule set, whose relay fee follows the
// subsidy index, with spendable anyone-can-spend coins.
struct LaunchFeeSetup : public TestChain100Setup {
    const CScript redeem{CScript() << OP_1};
    const CScript pay_to{GetScriptForDestination(ScriptHash(redeem))};
    std::vector<CTransactionRef> coins;
    size_t next_coin{0};

    LaunchFeeSetup()
        : TestChain100Setup(ChainType::REGTEST, {"-regtestlaunchissuance"}) {
        for (int i = 0; i < 12; ++i) {
            coins.push_back(CreateAndProcessBlock({}, pay_to).vtx[0]);
        }
        mineBlocks(COINBASE_MATURITY);
    }

    Chainstate &Active() { return m_node.chainman->ActiveChainstate(); }

    // A spend of the next unused coin that pays `fee`.
    CTransactionRef Spend(const CTransactionRef &coin, Amount fee) const {
        CMutableTransaction tx;
        tx.vin = {CTxIn(coin->GetId(), 0)};
        tx.vin[0].scriptSig =
            CScript() << std::vector<uint8_t>(redeem.begin(), redeem.end());
        // The data output brings the transaction to the minimum size.
        tx.vout = {CTxOut(coin->vout[0].nValue - fee, pay_to),
                   CTxOut(Amount::zero(),
                          CScript() << OP_RETURN << std::vector<uint8_t>(60))};
        return MakeTransactionRef(std::move(tx));
    }

    V2IndexedFeeRate Rate() {
        LOCK(cs_main);
        return *Assert(GetV2IndexedFeeRate(Active().m_chain.Tip()));
    }

    // What the node asks of a spend of `coin`; amounts do not change it.
    Amount Required(const CTransactionRef &coin) {
        const CTransactionRef draft = Spend(coin, 1000 * SATOSHI);
        LOCK(cs_main);
        return *Assert(V2IndexedRelayFee(*draft, Active().m_chain.Tip()));
    }

    MempoolAcceptResult Admit(const CTransactionRef &tx,
                              const MempoolAdmissionLimits &limits = {}) {
        LOCK(cs_main);
        return AcceptToMemoryPool(Active(), tx, GetTime(),
                                  /*bypass_limits=*/false,
                                  /*test_accept=*/false, 0, limits);
    }

    PackageMempoolAcceptResult
    AdmitBatch(const std::vector<CTransactionRef> &txs,
               const CFeeRate &max_rate = CFeeRate(Amount::zero()),
               uint32_t multiple = 0) {
        LOCK(cs_main);
        return ProcessRawTxBatch(Active(), *m_node.mempool, txs,
                                 /*test_accept=*/false, max_rate, nullptr,
                                 multiple);
    }

    std::string TooLow(Amount required, Amount paid) {
        return strprintf("required=%d paid=%d rate=%d", required / SATOSHI,
                         paid / SATOSHI, Rate().atoms_per_kcu);
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(indexed_fee_admission_tests, LaunchFeeSetup)

// One rate per tip, from the tip's own state, also right after a new tip.
BOOST_AUTO_TEST_CASE(rate_follows_the_tip) {
    const MonetaryProfile &profile = GetDefaultV2MonetaryProfile();
    BOOST_REQUIRE(UsesSubsidyIndex(profile));
    const auto expected = [&] {
        LOCK(cs_main);
        const CBlockIndex *tip = Active().m_chain.Tip();
        MonetaryState state;
        BOOST_REQUIRE(GetV2CommittedMonetaryState(
            tip->GetBlockHash(), uint64_t(tip->nHeight), state));
        return std::pair{
            IndexedFeeRatePerKcu(profile, state), tip->nHeight};
    };
    for (int round = 0; round < 3; ++round) {
        const V2IndexedFeeRate rate = Rate();
        BOOST_CHECK_EQUAL(rate.atoms_per_kcu, expected().first);
        BOOST_CHECK_EQUAL(rate.height, expected().second);
        // The same tip gives the same answer.
        BOOST_CHECK_EQUAL(Rate().atoms_per_kcu, rate.atoms_per_kcu);
        mineBlocks(1);
        BOOST_CHECK_EQUAL(Rate().height, rate.height + 1);
    }
    // Launch regtest is a launch network at its anchor: the index is 1 at
    // block 1 and falls slowly as the bootstrap decays.
    BOOST_CHECK_GT(Rate().atoms_per_kcu, 14'780U);
    BOOST_CHECK_LE(Rate().atoms_per_kcu, 14'800U);
    // No tip, no price: refused, not guessed.
    BOOST_CHECK_THROW(GetV2IndexedFeeRate(nullptr), std::runtime_error);
}

// The fee of a transaction that removes no coin is exactly
// token_burn + ceil(C_tx * rate / 1000): the spend here takes one coin and
// makes one (its data output is not a coin).
BOOST_AUTO_TEST_CASE(required_fee_is_cost_at_the_rate) {
    const CTransactionRef draft = Spend(coins[0], 1000 * SATOSHI);
    LOCK(cs_main);
    const std::optional<uint64_t> linear = V2TransactionLinearCost(*draft);
    BOOST_REQUIRE(linear);
    // The whole cost: 2 per byte, and one signature check for the coin this
    // transaction of the inherited format spends.
    BOOST_CHECK_EQUAL(*linear, 2 * draft->GetTotalSize() + 210);
    const uint64_t cost = *linear;
    const CBlockIndex *tip = Active().m_chain.Tip();
    const uint64_t rate = GetV2IndexedFeeRate(tip)->atoms_per_kcu;
    const int64_t dust = int64_t(GetV2IndexedFeeRate(tip)->dust_limit_atoms);
    BOOST_CHECK_EQUAL(CoinsRemoved(*draft), 0U);
    const Amount fee = *V2IndexedRelayFee(*draft, tip);
    BOOST_CHECK_EQUAL(fee / SATOSHI, int64_t((cost * rate + 999) / 1000));
    BOOST_CHECK(V2IndexedRelayFee(*linear, 0, 0, tip) == fee);
    // A coin removed would take the dust limit off it, down to a quarter:
    // this transaction costs less than a dust limit, so it would pay the
    // quarter.
    BOOST_CHECK_LT(fee / SATOSHI, dust);
    BOOST_CHECK_EQUAL(*V2IndexedRelayFee(*linear, 0, 1, tip) / SATOSHI,
                      int64_t((cost * rate + 3999) / 4000));
    // Each token output adds twice the dust limit of the next block.
    BOOST_CHECK(*V2IndexedRelayFee(*linear, 3, 0, tip) ==
                fee + 6 * dust * SATOSHI);
}

// An expired spend takes a coin out of the set as the owner's spend does:
// both count as coins spent. It runs no script, so it adds nothing to the
// script charge. What earns the discount is spending more coins than the
// transaction creates; a burn output creates none.
BOOST_AUTO_TEST_CASE(coins_removed_are_spends_beyond_new_coins) {
    const auto input = [](uint8_t kind, uint8_t fill) {
        Input in;
        in.flags = kind;
        in.prev_txid.fill(fill);
        in.sequence = 0xffffffff;
        if (kind == 1) {
            in.witnesses.push_back(BranchWitness{{0x51}, {}, {}});
        }
        return in;
    };
    Output out;
    out.value = 100000;
    out.branches = {Hash32{}};
    out.paths = {{0}};
    Output burn = out;
    burn.flags = 2;
    burn.paths.clear();
    const auto priced = [&](std::vector<Input> inputs,
                            std::vector<Output> outputs) {
        Transaction tx;
        tx.inputs = std::move(inputs);
        tx.outputs = std::move(outputs);
        return CTransaction(CMutableTransaction::FromV2Transaction(tx));
    };
    const CTransaction owner = priced({input(1, 0x11)}, {out});
    const CTransaction expired = priced({input(4, 0x22)}, {out});
    const CTransaction both = priced({input(1, 0x11), input(4, 0x22)}, {out});
    const CTransaction split = priced({input(1, 0x11)}, {out, out});
    const CTransaction burned = priced({input(4, 0x22)}, {burn});
    std::vector<Input> hundred;
    for (uint8_t i = 0; i < 100; ++i) {
        hundred.push_back(input(4, i));
    }
    const CTransaction sweep = priced(hundred, {out});
    BOOST_REQUIRE(V2TransactionScriptCost(owner));
    BOOST_CHECK_EQUAL(*Assert(V2TransactionScriptCost(expired)), 0U);
    BOOST_CHECK_EQUAL(*Assert(V2TransactionScriptCost(both)),
                      *V2TransactionScriptCost(owner));
    LOCK(cs_main);
    const CBlockIndex *tip = Active().m_chain.Tip();
    const V2IndexedFeeRate rate = *Assert(GetV2IndexedFeeRate(tip));
    for (const auto &[tx, removed] :
         {std::pair{&owner, 0}, {&expired, 0}, {&split, 0}, {&both, 1},
          {&burned, 1}, {&sweep, 99}}) {
        BOOST_CHECK_EQUAL(CoinsRemoved(*tx), size_t(removed));
        const uint64_t linear = *Assert(V2TransactionLinearCost(*tx));
        BOOST_CHECK(*V2IndexedRelayFee(*tx, tip) ==
                    *V2IndexedRelayFee(linear, 0, removed, tip));
        const int64_t full = int64_t(
            (linear * rate.accepted_atoms_per_kcu + 999) / 1000);
        const int64_t quarter = int64_t(
            (linear * rate.accepted_atoms_per_kcu + 3999) / 4000);
        BOOST_CHECK_EQUAL(
            *V2IndexedRelayFee(*tx, tip) / SATOSHI,
            std::max(quarter, full - removed * int64_t(
                                             rate.accepted_dust_limit_atoms)));
    }
    // The cost of taking expired coins, which is two units per byte and no
    // script: one coin into one output, and a hundred into one.
    BOOST_CHECK_EQUAL(expired.GetTotalSize(), 102U);
    BOOST_CHECK_EQUAL(*V2TransactionLinearCost(expired), 204U);
    BOOST_CHECK_EQUAL(sweep.GetTotalSize(), 4161U);
    BOOST_CHECK_EQUAL(*V2TransactionLinearCost(sweep), 8322U);
}

// A network with the indexed fee has no other fee rule: the fee rate per
// kilobyte that the development chain asks is zero here and cannot be set.
BOOST_AUTO_TEST_CASE(the_indexed_fee_is_the_only_fee_rule) {
    BOOST_CHECK(m_node.mempool->m_opts.min_relay_feerate ==
                CFeeRate(Amount::zero()));
    ArgsManager args;
    args.ForceSetArg("-minrelaytxfee", "0.00002");
    kernel::MemPoolOptions launch_options;
    const auto refused = ApplyArgsManOptions(args, Params(), launch_options);
    BOOST_REQUIRE(refused);
    BOOST_CHECK(refused->original.find("development chain") !=
                std::string::npos);
    // The development chain keeps it, as its only fee rule.
    const auto development = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(!UsesSubsidyIndex(
        MonetaryProfileFor(development->GetMonetaryNetwork())));
    kernel::MemPoolOptions development_options;
    BOOST_CHECK(!ApplyArgsManOptions(args, *development, development_options));
    BOOST_CHECK(development_options.min_relay_feerate ==
                CFeeRate(20 * SATOSHI));
    BOOST_CHECK(kernel::MemPoolOptions{}.min_relay_feerate ==
                CFeeRate(DEFAULT_MIN_RELAY_TX_FEE_PER_KB));
}

BOOST_AUTO_TEST_CASE(single_admission_enforces_the_exact_fee) {
    const Amount required = Required(coins[0]);
    BOOST_REQUIRE(required > Amount::zero());

    const MempoolAcceptResult below =
        Admit(Spend(coins[0], required - SATOSHI));
    BOOST_CHECK(below.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(below.m_state.GetRejectReason(), "indexed-fee-too-low");
    BOOST_CHECK_EQUAL(below.m_state.GetDebugMessage(),
                      TooLow(required, required - SATOSHI));
    BOOST_CHECK_EQUAL(below.m_state.ToString(),
                      "indexed-fee-too-low, " +
                          TooLow(required, required - SATOSHI));

    const MempoolAcceptResult exact = Admit(Spend(coins[0], required));
    BOOST_CHECK_MESSAGE(exact.m_result_type ==
                            MempoolAcceptResult::ResultType::VALID,
                        exact.m_state.ToString());
    BOOST_CHECK(m_node.mempool->exists(Spend(coins[0], required)->GetId()));
}

// One fee rule: a transaction handed over by a peer and one submitted by RPC
// get the same verdict at the required fee, one atom below and one above.
BOOST_AUTO_TEST_CASE(peer_and_rpc_submission_get_the_same_verdict) {
    const Amount required = Required(coins[0]);
    GlobalConfig config;
    const auto rpc = [&](const std::string &method, const CTransactionRef &tx) {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = UniValue(UniValue::VARR);
        if (method == "testmempoolaccept") {
            UniValue txs(UniValue::VARR);
            txs.push_back(EncodeHexTx(*tx));
            request.params.push_back(std::move(txs));
        } else {
            request.params.push_back(EncodeHexTx(*tx));
        }
        return tableRPC.execute(config, request);
    };
    size_t coin = 0;
    for (const int64_t offset : {-1, 0, 1}) {
        const Amount fee = required + offset * SATOSHI;
        const bool expected = offset >= 0;
        // As a peer's transaction arrives.
        const CTransactionRef from_peer = Spend(coins[coin++], fee);
        const MempoolAcceptResult peer = WITH_LOCK(
            cs_main, return m_node.chainman->ProcessTransaction(from_peer));
        BOOST_CHECK_EQUAL(peer.m_result_type ==
                              MempoolAcceptResult::ResultType::VALID,
                          expected);
        // The same fee through testmempoolaccept and sendrawtransaction.
        const CTransactionRef from_rpc = Spend(coins[coin++], fee);
        const UniValue tested = rpc("testmempoolaccept", from_rpc);
        BOOST_CHECK_EQUAL(tested[0].find_value("allowed").get_bool(), expected);
        bool sent = true;
        std::string why;
        try {
            rpc("sendrawtransaction", from_rpc);
        } catch (const UniValue &error) {
            sent = false;
            why = error.find_value("message").get_str();
        }
        BOOST_CHECK_EQUAL(sent, expected);
        BOOST_CHECK_EQUAL(m_node.mempool->exists(from_rpc->GetId()), expected);
        BOOST_CHECK_EQUAL(m_node.mempool->exists(from_peer->GetId()), expected);
        if (!expected) {
            BOOST_CHECK_EQUAL(peer.m_state.ToString(),
                              "indexed-fee-too-low, " + TooLow(required, fee));
            BOOST_CHECK(why.find("indexed-fee-too-low") != std::string::npos);
            BOOST_CHECK_EQUAL(tested[0].find_value("reject-reason").get_str(),
                              "indexed-fee-too-low");
        }
    }
}

BOOST_AUTO_TEST_CASE(single_admission_caps_the_fee_at_a_multiple) {
    const Amount required = Required(coins[0]);
    // A fixed maximum far below the indexed fee, as the per-kB defaults are.
    const MempoolAdmissionLimits absolute{SATOSHI, 0};
    const MempoolAdmissionLimits multiple{SATOSHI,
                                          DEFAULT_MAX_INDEXED_FEE_MULTIPLE};
    BOOST_CHECK_EQUAL(DEFAULT_MAX_INDEXED_FEE_MULTIPLE, 100U);

    // The caller's fixed maximum keeps its meaning when it names no multiple.
    BOOST_CHECK_EQUAL(
        Admit(Spend(coins[0], required), absolute).m_state.GetRejectReason(),
        "max-fee-exceeded");
    // With the multiple: one atom above a hundred times the fee is refused,
    // exactly a hundred times is accepted, and so is the fee itself.
    BOOST_CHECK_EQUAL(Admit(Spend(coins[0], 100 * required + SATOSHI), multiple)
                          .m_state.GetRejectReason(),
                      "max-fee-exceeded");
    BOOST_CHECK(Admit(Spend(coins[0], 100 * required), multiple).m_result_type ==
                MempoolAcceptResult::ResultType::VALID);
    BOOST_CHECK(Admit(Spend(coins[1], required), multiple).m_result_type ==
                MempoolAcceptResult::ResultType::VALID);
    // The cap does not lower the floor.
    BOOST_CHECK_EQUAL(Admit(Spend(coins[2], required - SATOSHI), multiple)
                          .m_state.GetRejectReason(),
                      "indexed-fee-too-low");

    // The helper every cap goes through.
    BOOST_CHECK(*MaxAdmissionFee(multiple, required) == 100 * required);
    BOOST_CHECK(*MaxAdmissionFee(absolute, required) == SATOSHI);
    BOOST_CHECK(*MaxAdmissionFee(multiple, std::nullopt) == SATOSHI);
    BOOST_CHECK(!MaxAdmissionFee({}, required));
    BOOST_CHECK(*MaxAdmissionFee(multiple, MAX_MONEY) == MAX_MONEY);
    BOOST_CHECK(!ExceedsMaxAdmissionFee(multiple, 100 * required, required));
    BOOST_CHECK(ExceedsMaxAdmissionFee(multiple, 100 * required + SATOSHI,
                                       required));
}

BOOST_AUTO_TEST_CASE(batch_admission_enforces_the_exact_fee) {
    const Amount required = Required(coins[0]);

    const CTransactionRef cheap = Spend(coins[0], required - SATOSHI);
    const PackageMempoolAcceptResult below = AdmitBatch({cheap});
    BOOST_CHECK(!below.m_state.IsValid());
    const auto refused = below.m_tx_results.find(cheap->GetId());
    BOOST_REQUIRE(refused != below.m_tx_results.end());
    BOOST_CHECK_EQUAL(refused->second.m_state.GetRejectReason(),
                      "indexed-fee-too-low");
    BOOST_CHECK_EQUAL(refused->second.m_state.GetDebugMessage(),
                      TooLow(required, required - SATOSHI));
    BOOST_CHECK(!m_node.mempool->exists(cheap->GetId()));

    // Two transactions, each paying exactly its fee, under the default cap.
    const std::vector<CTransactionRef> paid{Spend(coins[0], required),
                                            Spend(coins[1], required)};
    const CFeeRate fixed_rate{SATOSHI};
    const PackageMempoolAcceptResult exact =
        AdmitBatch(paid, fixed_rate, DEFAULT_MAX_INDEXED_FEE_MULTIPLE);
    BOOST_CHECK_MESSAGE(exact.m_state.IsValid(), exact.m_state.ToString());
    BOOST_CHECK(m_node.mempool->exists(paid[0]->GetId()));
    BOOST_CHECK(m_node.mempool->exists(paid[1]->GetId()));

    // A fixed maximum without the multiple keeps its meaning.
    const CTransactionRef third = Spend(coins[2], required);
    const PackageMempoolAcceptResult fixed = AdmitBatch({third}, fixed_rate);
    BOOST_CHECK_EQUAL(fixed.m_state.GetRejectReason(), "max-fee-exceeded");

    // A hundred times the fee passes and one atom more does not.
    const CTransactionRef over = Spend(coins[2], 100 * required + SATOSHI);
    const PackageMempoolAcceptResult above =
        AdmitBatch({over}, fixed_rate, DEFAULT_MAX_INDEXED_FEE_MULTIPLE);
    BOOST_CHECK_EQUAL(above.m_state.GetRejectReason(), "max-fee-exceeded");
    BOOST_CHECK(!m_node.mempool->exists(over->GetId()));
    const CTransactionRef most = Spend(coins[2], 100 * required);
    BOOST_CHECK(AdmitBatch({most}, fixed_rate,
                           DEFAULT_MAX_INDEXED_FEE_MULTIPLE)
                    .m_state.IsValid());
    BOOST_CHECK(m_node.mempool->exists(most->GetId()));
}

// Staged admission pre-verifies outside the lock and commits serially; its
// verdicts are those of the single path.
BOOST_AUTO_TEST_CASE(staged_admission_enforces_the_exact_fee) {
    const Amount required = Required(coins[0]);
    const CTransactionRef cheap = Spend(coins[0], required - SATOSHI);
    const CTransactionRef paid = Spend(coins[1], required);
    const auto staged = AcceptToMemoryPoolStaged(
        *m_node.chainman, {cheap, paid}, StagedAdmissionOptions{});
    BOOST_REQUIRE(staged[0] && staged[1]);
    BOOST_CHECK_EQUAL(staged[0]->m_state.GetRejectReason(),
                      "indexed-fee-too-low");
    BOOST_CHECK_EQUAL(staged[0]->m_state.GetDebugMessage(),
                      TooLow(required, required - SATOSHI));
    BOOST_CHECK(staged[1]->m_result_type ==
                MempoolAcceptResult::ResultType::VALID);
}

// A broadcast that names no maximum is capped at the multiple, so it can
// pay the indexed fee; one that names a maximum keeps it.
BOOST_AUTO_TEST_CASE(broadcast_default_cap_lets_the_indexed_fee_through) {
    const Amount required = Required(coins[0]);
    std::string error;
    // A fixed maximum below the indexed fee, as a per-kB default can be.
    const Amount per_kb_default = 1000 * SATOSHI;
    BOOST_REQUIRE(per_kb_default < required);
    BOOST_CHECK(::node::BroadcastTransaction(
                    m_node, Spend(coins[0], required), error, per_kb_default,
                    /*relay=*/false, /*wait_callback=*/false) ==
                ::node::TransactionError::MAX_FEE_EXCEEDED);
    BOOST_CHECK(::node::BroadcastTransaction(
                    m_node, Spend(coins[0], 100 * required + SATOSHI), error,
                    per_kb_default, /*relay=*/false, /*wait_callback=*/false,
                    false, DEFAULT_MAX_INDEXED_FEE_MULTIPLE) ==
                ::node::TransactionError::MAX_FEE_EXCEEDED);
    BOOST_CHECK(::node::BroadcastTransaction(
                    m_node, Spend(coins[0], required), error, per_kb_default,
                    /*relay=*/false, /*wait_callback=*/false, false,
                    DEFAULT_MAX_INDEXED_FEE_MULTIPLE) ==
                ::node::TransactionError::OK);
    error.clear();
    BOOST_CHECK(::node::BroadcastTransaction(
                    m_node, Spend(coins[1], required - SATOSHI), error,
                    per_kb_default, /*relay=*/false, /*wait_callback=*/false,
                    false, DEFAULT_MAX_INDEXED_FEE_MULTIPLE) ==
                ::node::TransactionError::MEMPOOL_REJECTED);
    BOOST_CHECK_EQUAL(error, "indexed-fee-too-low, " +
                                 TooLow(required, required - SATOSHI));
}

BOOST_AUTO_TEST_CASE(getfeerateinfo_reports_the_indexed_rate) {
    GlobalConfig config;
    const auto call = [&] {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = "getfeerateinfo";
        request.params = UniValue(UniValue::VARR);
        return tableRPC.execute(config, request);
    };
    const UniValue before = call();
    const V2IndexedFeeRate rate = Rate();
    BOOST_CHECK_EQUAL(
        before.find_value("indexed_feerate_per_kcu").getInt<uint64_t>(),
        rate.atoms_per_kcu);
    BOOST_CHECK_EQUAL(before.find_value("indexed_feerate_height").getInt<int>(),
                      rate.height);
    // It is the only fee rate the node reports: the tiers are gone.
    for (const char *gone :
         {"consensus_floor_per_kcu", "p2p_relay_feerate_per_kcu",
          "rpc_admission_feerate_per_kcu", "recommended_sdk_feerate_per_kcu",
          "marginal_burn_feerate_per_kcu", "hysteresis_window_ms",
          "hysteresis_discount_permille"}) {
        BOOST_CHECK(before.find_value(gone).isNull());
    }
    mineBlocks(1);
    const UniValue after = call();
    BOOST_CHECK_EQUAL(after.find_value("indexed_feerate_height").getInt<int>(),
                      rate.height + 1);
    BOOST_CHECK_EQUAL(
        after.find_value("indexed_feerate_per_kcu").getInt<uint64_t>(),
        Rate().atoms_per_kcu);
    BOOST_CHECK_EQUAL(
        before.find_value("adaptive_max_block_size").getInt<uint64_t>(),
        after.find_value("adaptive_max_block_size").getInt<uint64_t>());
}

BOOST_AUTO_TEST_SUITE_END()

// A chain with fixed fee floors has no indexed rate and no indexed cap.
BOOST_FIXTURE_TEST_CASE(fixed_floor_chain_reports_no_indexed_rate,
                        TestChain100Setup) {
    BOOST_CHECK(!UsesSubsidyIndex(GetDefaultV2MonetaryProfile()));
    {
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveChain().Tip();
        BOOST_CHECK(!GetV2IndexedFeeRate(tip));
        BOOST_CHECK(!V2IndexedRelayFee(uint64_t{832}, 0, 1, tip));
    }
    GlobalConfig config;
    JSONRPCRequest request;
    request.context = &m_node;
    request.strMethod = "getfeerateinfo";
    request.params = UniValue(UniValue::VARR);
    const UniValue info = tableRPC.execute(config, request);
    BOOST_CHECK(info.find_value("indexed_feerate_per_kcu").isNull());
    BOOST_CHECK(info.find_value("indexed_feerate_height").isNull());
    BOOST_CHECK(!info.find_value("adaptive_max_block_size").isNull());
}
